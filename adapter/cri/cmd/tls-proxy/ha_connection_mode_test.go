package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

func modeProxy(t *testing.T, handler http.HandlerFunc, single bool) (*httptest.Server, *tls.Config) {
	t.Helper()
	upstream := httptest.NewServer(handler)
	t.Cleanup(upstream.Close)
	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewUnstartedServer(proxyHandler(target))
	proxy.Config = serverMode(proxyHandler(target), single)
	proxy.TLS = proxy.Config.TLSConfig
	proxy.StartTLS()
	t.Cleanup(func() { proxy.CloseClientConnections(); proxy.Close() })
	roots := x509.NewCertPool()
	roots.AddCert(proxy.Certificate())
	return proxy, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}}
}

func TestHAProxyAdmitsExactlyOneRequestPerTLSConnection(t *testing.T) {
	var calls atomic.Int32
	proxy, cfg := modeProxy(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get(haConnectionModeHeader) != "" {
			t.Error("untrusted client mode header reached native")
		}
		// A native/forwarded marker must not determine connection mode.
		w.Header().Add(haConnectionModeHeader, "forged-upstream")
		io.WriteString(w, "ok")
	}, true)
	conn, err := tls.Dial("tcp", proxy.Listener.Addr().String(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	// Pipeline a second valid request before the first even completes. It
	// must not be admitted after the one-request connection is drained.
	_, err = fmt.Fprintf(conn, "GET /leaderz HTTP/1.1\r\nHost: %s\r\n%s: forged-client\r\n\r\nGET /api/v1/namespaces HTTP/1.1\r\nHost: %s\r\n\r\n", proxy.Listener.Addr(), haConnectionModeHeader, proxy.Listener.Addr())
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("first admitted request did not finish: %v", err)
	}
	marker := response.Header.Values(haConnectionModeHeader)
	if !response.Close || len(marker) != 1 || marker[0] != haConnectionModeValue || response.ProtoMajor != 1 {
		t.Fatal("missing exact listener-generated single-request mode/close")
	}
	_, err = http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err == nil {
		t.Fatal("second pipelined request was served")
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("connection did not close after first request")
	}
	if calls.Load() != 1 {
		t.Fatal("second pipelined request reached native backend")
	}
}

func TestModeMarkerCannotBeForgedByNativeOrStandalone(t *testing.T) {
	for _, single := range []bool{false, true} {
		proxy, cfg := modeProxy(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set(haConnectionModeHeader, haConnectionModeValue)
			io.WriteString(w, "ok")
		}, single)
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 3 * time.Second}
		for _, path := range []string{"/leaderz", "/leaderz?extra=1", "/api/v1/namespaces"} {
			response, err := client.Get(proxy.URL + path)
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(io.Discard, response.Body)
			response.Body.Close()
			marker := response.Header.Values(haConnectionModeHeader)
			if single && path == "/leaderz" {
				if len(marker) != 1 || marker[0] != haConnectionModeValue || !response.Close {
					t.Fatal("exact HA proof marker missing")
				}
			} else if len(marker) != 0 {
				t.Fatal("forged/non-health mode marker exposed")
			}
		}
	}
}

func TestHAOneRequestStillFlushesAdmittedWatch(t *testing.T) {
	release := make(chan struct{})
	proxy, cfg := modeProxy(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "first\n")
		w.(http.Flusher).Flush()
		<-release
		io.WriteString(w, "last\n")
	}, true)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 3 * time.Second}
	response, err := client.Get(proxy.URL + "/api/v1/namespaces?watch=true")
	if err != nil {
		close(release)
		t.Fatal(err)
	}
	reader := bufio.NewReader(response.Body)
	first, err := reader.ReadString('\n')
	close(release)
	if err != nil || first != "first\n" {
		response.Body.Close()
		t.Fatal("watch was not flushed before completion")
	}
	rest, err := io.ReadAll(reader)
	response.Body.Close()
	if err != nil || string(rest) != "last\n" || !response.Close {
		t.Fatal("admitted watch did not finish on single request connection")
	}
}
