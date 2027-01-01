package main

import (
	"net/http"
	"strings"
	"testing"
)

func TestNodeWorkloadRouteScope(t *testing.T) {
	epoch := strings.Repeat("a", 64)
	valid := []struct {
		parts  []string
		method string
	}{
		{[]string{"worker-a", "session", epoch, "workloads"}, http.MethodGet},
		{[]string{"worker-a", "session", epoch, "workloads", "default", "pod.a"}, http.MethodGet},
		{[]string{"worker-a", "session", epoch, "workloads", "default", "pod.a", "status"}, http.MethodPost},
		{[]string{"worker-a", "session", epoch, "workloads", "default", "pod.a", "runtime-status"}, http.MethodPost},
		{[]string{"worker-a", "session", epoch, "workloads", "default", "pod.a", "runtime-spec", "bloodk8s-9", "9"}, http.MethodGet},
	}
	for _, v := range valid {
		if !nodeWorkloadRoute(v.parts, v.method) {
			t.Fatalf("rejected valid route %v", v.parts)
		}
	}
	invalid := []struct {
		parts  []string
		method string
	}{
		{[]string{"worker-a", "session", epoch, "workloads"}, http.MethodPost},
		{[]string{"worker-a", "session", "old", "workloads"}, http.MethodGet},
		{[]string{"worker-a", "session", epoch, "workloads", "default", "pod", "status"}, http.MethodGet},
		{[]string{"worker-a", "session", epoch, "workloads", "default", "pod", "runtime-status"}, http.MethodGet},
		{[]string{"worker-a", "session", epoch, "workloads", "default", "../pod"}, http.MethodGet},
		{[]string{"worker-a", "session", epoch, "workloads", "bad.ns", "pod"}, http.MethodGet},
		{[]string{"worker-a", "session", epoch, "workloads", "default", "pod", "status", "extra"}, http.MethodPost},
		{[]string{"worker-a", "session", epoch, "workloads", "default", "pod", "runtime-spec", "bloodk8s-9", "09"}, http.MethodGet},
		{[]string{"worker-a", "session", epoch, "workloads", "default", "pod", "runtime-spec", "bloodk8s-9", "9"}, http.MethodPost},
	}
	for _, v := range invalid {
		if nodeWorkloadRoute(v.parts, v.method) {
			t.Fatalf("accepted invalid route %v", v.parts)
		}
	}
}
