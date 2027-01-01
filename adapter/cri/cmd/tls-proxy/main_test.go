package main

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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
