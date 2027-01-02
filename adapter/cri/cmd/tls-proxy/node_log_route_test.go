package main

import (
	"net/http"
	"strings"
	"testing"
)

func TestNodeLogRouteExactScope(t *testing.T) {
	epoch := strings.Repeat("a", 64)
	ident := strings.Repeat("b", 64)
	base := []string{"worker-a", "session", epoch, "log-requests"}
	if !nodeLogRoute(base, http.MethodGet) || nodeLogRoute(base, http.MethodPost) {
		t.Fatal("wrong GET scope")
	}
	reply := append(append([]string{}, base...), ident)
	if !nodeLogRoute(reply, http.MethodPost) || nodeLogRoute(reply, http.MethodGet) {
		t.Fatal("wrong reply scope")
	}
	for _, parts := range [][]string{{"worker-a", "session", epoch, "log-requests", "bad"}, {"worker-a", "session", "bad", "log-requests", ident}, append(reply, "extra"), {"worker-a", "session", epoch, "runtime-status", ident}} {
		if nodeLogRoute(parts, http.MethodPost) {
			t.Fatalf("accepted invalid route %#v", parts)
		}
	}
}
