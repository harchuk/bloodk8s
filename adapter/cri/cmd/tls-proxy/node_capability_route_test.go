package main

import (
	"net/http"
	"strings"
	"testing"
)

func TestNodeCapabilityRouteScope(t *testing.T) {
	epoch := strings.Repeat("a", 64)
	path := []string{"worker-a", "session", epoch, "execution-capability"}
	if !nodeCapabilityRoute(path, http.MethodGet) || !nodeCapabilityRoute(path, http.MethodPost) {
		t.Fatal("valid capability route rejected")
	}
	for _, method := range []string{http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if nodeCapabilityRoute(path, method) {
			t.Fatal("unexpected capability method")
		}
	}
	if nodeCapabilityRoute([]string{"worker-a", "session", "old", "execution-capability"}, http.MethodPost) || nodeCapabilityRoute(append(path, "extra"), http.MethodPost) {
		t.Fatal("invalid capability route accepted")
	}
}
