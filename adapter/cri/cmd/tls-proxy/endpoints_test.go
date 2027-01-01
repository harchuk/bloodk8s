package main

import "testing"

func TestExplicitLoopbackEndpoints(t *testing.T) {
	l, u, err := endpoints([]string{"cert", "key"})
	if err != nil || l != listenAddr || u != backendURL {
		t.Fatal("default endpoints changed")
	}
	l, u, err = endpoints([]string{"cert", "key", "16443", "18080"})
	if err != nil || l != "127.0.0.1:16443" || u != "http://127.0.0.1:18080" {
		t.Fatal("wrong loopback endpoint")
	}
	for _, args := range [][]string{{"cert"}, {"cert", "key", "16443"}, {"cert", "key", "06443", "18080"}, {"cert", "key", "127.0.0.1:16443", "18080"}, {"cert", "key", "80", "18080"}, {"cert", "key", "65536", "18080"}, {"cert", "key", "18080", "18080"}, {"cert", "key", "0", "18080"}, {"cert", "key", "+16443", "18080"}} {
		if _, _, err := endpoints(args); err == nil {
			t.Fatalf("invalid port args accepted: %v", args)
		}
	}
}
