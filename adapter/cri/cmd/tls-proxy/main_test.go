package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTLSProxyForwardsAuthorizationAndFlushesWatch(t *testing.T) {
	const bearer = "Bearer synthetic-test-token"
	sent := make(chan struct{})
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != bearer || r.URL.RawQuery != "watch=true" {
			http.Error(w, "unauthorized", 401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{\"type\":\"ADDED\"}\n")
		w.(http.Flusher).Flush()
		close(sent)
		<-release
	}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)
	proxy := httptest.NewUnstartedServer(proxyHandler(target))
	proxy.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	proxy.StartTLS()
	defer func() { close(release); proxy.CloseClientConnections(); proxy.Close() }()
	roots := x509.NewCertPool()
	roots.AddCert(proxy.Certificate())
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}, Timeout: 2 * time.Second}
	req, _ := http.NewRequest("GET", proxy.URL+"/api/v1/pods?watch=true", nil)
	req.Header.Set("Authorization", bearer)
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("bad response: %d", res.StatusCode)
	}
	if res.TLS == nil || res.TLS.Version != tls.VersionTLS13 {
		t.Fatal("not TLS 1.3")
	}
	buf := make([]byte, len("{\"type\":\"ADDED\"}\n"))
	if _, err := io.ReadFull(res.Body, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "{\"type\":\"ADDED\"}\n" {
		t.Fatal("watch output mismatch")
	}
	<-sent
}

func testProxy(t *testing.T, upstreamHandler http.HandlerFunc, limits transportLimits, configure func(*http.Server)) (*httptest.Server, *http.Client) {
	t.Helper()
	upstream := httptest.NewServer(upstreamHandler)
	t.Cleanup(upstream.Close)
	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewUnstartedServer(proxyHandlerWithLimits(target, limits))
	proxy.Config = server(proxyHandlerWithLimits(target, limits))
	if configure != nil {
		configure(proxy.Config)
	}
	proxy.TLS = proxy.Config.TLSConfig
	proxy.StartTLS()
	t.Cleanup(func() { proxy.CloseClientConnections(); proxy.Close() })
	roots := x509.NewCertPool()
	roots.AddCert(proxy.Certificate())
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
		ForceAttemptHTTP2: true,
	}
	t.Cleanup(tr.CloseIdleConnections)
	return proxy, &http.Client{Transport: tr, Timeout: 3 * time.Second}
}

func doStatus(t *testing.T, client *http.Client, req *http.Request, want int) string {
	t.Helper()
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != want {
		t.Fatalf("status %d, want %d; response: %q", res.StatusCode, want, body)
	}
	if res.TLS == nil || res.TLS.Version != tls.VersionTLS13 || res.ProtoMajor != 1 {
		t.Fatal("expected TLS 1.3 / HTTP 1.1")
	}
	return string(body)
}

func TestTLSBodyHeaderAndTargetLimits(t *testing.T) {
	limits := defaultLimits
	limits.bodyBytes = 64
	limits.targetBytes = 128
	limits.headerBytes = 512
	limits.headerFields = 8
	var forwarded atomic.Int32
	proxy, client := testProxy(t, func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil || int64(len(body)) != r.ContentLength || len(r.TransferEncoding) != 0 {
			http.Error(w, "unexpected upstream framing", 500)
			return
		}
		if r.Header.Get("Authorization") != "Bearer synthetic" {
			http.Error(w, "missing auth", 401)
			return
		}
		w.Write(body)
	}, limits, nil)

	request := func(method, path, body string) *http.Request {
		t.Helper()
		req, err := http.NewRequest(method, proxy.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer synthetic")
		return req
	}
	exact := strings.Repeat("x", 64)
	if got := doStatus(t, client, request("POST", "/body", exact), 200); got != exact {
		t.Fatal("exact-size body was modified")
	}
	chunked := request("POST", "/body", exact)
	chunked.ContentLength = -1
	if got := doStatus(t, client, chunked, 200); got != exact {
		t.Fatal("chunked body was modified")
	}
	tooBig := strings.Repeat("x", 65)
	doStatus(t, client, request("POST", "/body", tooBig), 413)
	chunked = request("POST", "/body", tooBig)
	chunked.ContentLength = -1
	doStatus(t, client, chunked, 413)
	doStatus(t, client, request("GET", "/"+strings.Repeat("p", 129), ""), 414)

	header := request("GET", "/body", "")
	header.Header.Set("X-Large", strings.Repeat("x", 600))
	doStatus(t, client, header, 431)
	fields := request("GET", "/body", "")
	for i := 0; i < 12; i++ {
		fields.Header.Add(fmt.Sprintf("X-Field-%d", i), "x")
	}
	doStatus(t, client, fields, 431)
	doStatus(t, client, request("GET", "/body?x=%ZZ", ""), 400)
	compressed := request("POST", "/body", "small")
	compressed.Header.Set("Content-Encoding", "gzip")
	doStatus(t, client, compressed, 415)
	trailered := request("POST", "/body", "small")
	trailered.ContentLength = -1
	trailered.Trailer = http.Header{"X-Trailer": {"x"}}
	doStatus(t, client, trailered, 400)
	upgrade := request("GET", "/body", "")
	upgrade.Header.Set("Connection", "Upgrade")
	upgrade.Header.Set("Upgrade", "websocket")
	doStatus(t, client, upgrade, 405)
	if got := forwarded.Load(); got != 2 {
		t.Fatalf("oversized/invalid requests reached upstream: %d", got)
	}
}

func TestTLSActiveRequestCapacityAndRecovery(t *testing.T) {
	limits := defaultLimits
	limits.active = 2
	limits.watches = 1
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	proxy, client := testProxy(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			entered <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
		w.Write([]byte("ok"))
	}, limits, nil)

	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			res, err := client.Get(proxy.URL + "/hold")
			if err == nil {
				defer res.Body.Close()
				_, err = io.ReadAll(res.Body)
				if err == nil && res.StatusCode != 200 {
					err = fmt.Errorf("unexpected %d", res.StatusCode)
				}
			}
			results <- err
		}()
	}
	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("request did not enter upstream")
		}
	}
	req, _ := http.NewRequest("GET", proxy.URL+"/normal", nil)
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 429 || res.Header.Get("Retry-After") != "1" {
		t.Fatal("active request capacity not enforced")
	}
	once.Do(func() { close(release) })
	for i := 0; i < 2; i++ {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	req, _ = http.NewRequest("GET", proxy.URL+"/normal", nil)
	doStatus(t, client, req, 200)
}

func TestTLSWatchCapacityReservesOrdinaryAndCancels(t *testing.T) {
	limits := defaultLimits
	limits.active = 3
	limits.watches = 1
	cancelled := make(chan struct{}, 1)
	proxy, client := testProxy(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/watch" {
			io.WriteString(w, "{\"type\":\"ADDED\"}\n")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			cancelled <- struct{}{}
			return
		}
		io.WriteString(w, "ordinary")
	}, limits, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", proxy.URL+"/watch?watch=true", nil)
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	event := make([]byte, len("{\"type\":\"ADDED\"}\n"))
	if _, err := io.ReadFull(res.Body, event); err != nil {
		t.Fatal(err)
	}
	req, _ = http.NewRequest("GET", proxy.URL+"/watch?watch=1", nil)
	doStatus(t, client, req, 429)
	req, _ = http.NewRequest("GET", proxy.URL+"/normal", nil)
	doStatus(t, client, req, 200)
	cancel()
	res.Body.Close()
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("upstream watch was not cancelled")
	}
	// There can be a tiny scheduling gap between upstream cancellation and
	// releasing the proxy's semaphore; wait for it without starting a new
	// indefinitely blocking watch.
	deadline := time.Now().Add(time.Second)
	for {
		res, err := client.Get(proxy.URL + "/normal?watch=1")
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode == 200 {
			break
		}
		if res.StatusCode != 429 || time.Now().After(deadline) {
			t.Fatalf("watch slot was not released: %d", res.StatusCode)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTLSRequestDeadlineCancelsUpstream(t *testing.T) {
	limits := defaultLimits
	limits.normalTTL = 100 * time.Millisecond
	limits.writeGrace = time.Second
	cancelled := make(chan struct{}, 1)
	proxy, client := testProxy(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			<-r.Context().Done()
			cancelled <- struct{}{}
			return
		}
		io.WriteString(w, "ok")
	}, limits, nil)
	req, _ := http.NewRequest("GET", proxy.URL+"/slow", nil)
	doStatus(t, client, req, 504)
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("expired request did not cancel upstream")
	}
	req, _ = http.NewRequest("GET", proxy.URL+"/fast", nil)
	doStatus(t, client, req, 200)
}

func TestTLSWatchSurvivesRequestReadTimeout(t *testing.T) {
	limits := defaultLimits
	proxy, client := testProxy(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "first\n")
		w.(http.Flusher).Flush()
		time.Sleep(250 * time.Millisecond)
		io.WriteString(w, "second\n")
	}, limits, func(s *http.Server) {
		s.ReadHeaderTimeout = 100 * time.Millisecond
		s.ReadTimeout = 100 * time.Millisecond
	})
	req, _ := http.NewRequest("GET", proxy.URL+"/watch?watch=true", nil)
	if got := doStatus(t, client, req, 200); got != "first\nsecond\n" {
		t.Fatalf("watch was truncated by body read timeout: %q", got)
	}
}

func TestTLSPartialRequestHeaderTimeout(t *testing.T) {
	var forwarded atomic.Int32
	proxy, _ := testProxy(t, func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		io.WriteString(w, "unexpected")
	}, defaultLimits, func(s *http.Server) {
		s.ReadHeaderTimeout = 100 * time.Millisecond
		s.ReadTimeout = 200 * time.Millisecond
	})
	roots := x509.NewCertPool()
	roots.AddCert(proxy.Certificate())
	target, _ := url.Parse(proxy.URL)
	conn, err := tls.Dial("tcp", target.Host, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("GET /healthz HTTP/1.1\r\nHost:")); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(time.Second))
	data, err := io.ReadAll(conn)
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatal("partial request escaped header timeout")
	}
	if strings.Contains(string(data), "unexpected") || forwarded.Load() != 0 {
		t.Fatal("partial request reached upstream")
	}
}

func TestConnectionCapAndCloseUnblocksAccept(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	capped := limitListener(listener, 1)
	defer capped.Close()
	client1, err := net.Dial("tcp", capped.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client1.Close()
	conn1, err := capped.Accept()
	if err != nil {
		t.Fatal(err)
	}
	client2, err := net.Dial("tcp", capped.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client2.Close()
	got := make(chan net.Conn, 1)
	go func() {
		conn, _ := capped.Accept()
		got <- conn
	}()
	select {
	case <-got:
		t.Fatal("accepted connection beyond cap")
	case <-time.After(50 * time.Millisecond):
	}
	conn1.Close()
	conn1.Close() // must not release a second token.
	var conn2 net.Conn
	select {
	case conn2 = <-got:
		if conn2 == nil {
			t.Fatal("expected second connection")
		}
	case <-time.After(time.Second):
		t.Fatal("connection slot not released")
	}
	defer conn2.Close()
	go func() {
		conn, _ := capped.Accept()
		got <- conn
	}()
	capped.Close()
	select {
	case conn := <-got:
		if conn != nil {
			conn.Close()
			t.Fatal("accepted after listener closed")
		}
	case <-time.After(time.Second):
		t.Fatal("listener close did not unblock capacity wait")
	}
}

func TestSelfReviewRefusesImpersonationBeforeHopHeaderRemoval(t *testing.T) {
	var forwarded atomic.Int32
	proxy, client := testProxy(t, func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		w.WriteHeader(http.StatusCreated)
	}, defaultLimits, nil)
	for _, header := range []string{"Impersonate-User", "impersonate-group", "Impersonate-Extra-scopes"} {
		req, _ := http.NewRequest(http.MethodPost, proxy.URL+selfReviewPath, strings.NewReader("{}"))
		req.Header.Set(header, "synthetic")
		req.Header.Set("Connection", header)
		doStatus(t, client, req, http.StatusForbidden)
	}
	req, _ := http.NewRequest(http.MethodPost, proxy.URL+selfReviewPath, strings.NewReader(strings.Repeat("x", 8193)))
	doStatus(t, client, req, http.StatusRequestEntityTooLarge)
	req, _ = http.NewRequest(http.MethodPost, proxy.URL+selfReviewPath, strings.NewReader("{}"))
	doStatus(t, client, req, http.StatusCreated)
	if forwarded.Load() != 1 {
		t.Fatalf("invalid review reached native backend: %d", forwarded.Load())
	}
}
