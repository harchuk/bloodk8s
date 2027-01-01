package main

import (
	"net/http"
	"strings"
	"testing"
)

func TestNodeServiceRouteExactGet(t *testing.T) {
	epoch := strings.Repeat("a", 64)
	path := []string{"node-a", "session", epoch, "service-plan"}
	if !nodeServiceRoute(path, http.MethodGet) {
		t.Fatal("exact authenticated Service plan GET rejected")
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead} {
		if nodeServiceRoute(path, method) {
			t.Fatalf("unexpected Service plan method: %s", method)
		}
	}
	for _, p := range [][]string{
		{"node-a", "session", "short", "service-plan"},
		{"node-a", "session", strings.Repeat("A", 64), "service-plan"},
		{"node-a", "session", epoch, "service-plan", "ack"},
		{"node-a", "session", epoch, "service-plan", ""},
		{"node-a", "session", "service-plan"},
		{"node-a", "other", epoch, "service-plan"},
	} {
		if nodeServiceRoute(p, http.MethodGet) {
			t.Fatalf("unexpected Service path: %v", p)
		}
	}
}
