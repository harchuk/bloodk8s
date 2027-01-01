// The Blood HTTP Exchange currently has no integrated server TLS transport.
// This adapter handles only TLS and streaming HTTP forwarding. Authentication,
// admission, API storage, watches, reconciliation and runtime decisions remain
// in the Blood process. Both sockets are loopback-only.
package main

import (
	"crypto/tls"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"time"
)

const listenAddr = "127.0.0.1:6443"
const backendURL = "http://127.0.0.1:8080"

func proxyHandler(target *url.URL) *httputil.ReverseProxy {
	p := httputil.NewSingleHostReverseProxy(target)
	p.FlushInterval = -1 // Watches must deliver each event without buffering.
	p.Transport = &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		Proxy:                 nil, // Never route local credentials through environment proxies.
		DisableCompression:    true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   64,
		MaxConnsPerHost:       64,
		IdleConnTimeout:       60 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	return p
}

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: blood-tls CERT KEY")
	}
	target, err := url.Parse(backendURL)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           proxyHandler(target),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
		// A global WriteTimeout would terminate valid long-running watches.
	}
	if err := srv.ListenAndServeTLS(os.Args[1], os.Args[2]); err != nil {
		log.Fatal(err)
	}
}
