package main

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestLatencyMetricsAuthorizedNativeScrapeAndRealDuration(t *testing.T) {
	const token = "Bearer test-metrics-token"
	proxy, client := testProxy(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/metrics":
			if r.Header.Get("Authorization") != token {
				w.WriteHeader(401)
				return
			}
			const text = "# HELP bloodk8s_fixture Fixture.\n# TYPE bloodk8s_fixture gauge\nbloodk8s_fixture 1\n"
			w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
			w.Header().Set("Content-Length", fmt.Sprint(len(text)))
			io.WriteString(w, text)
		case "/synthetic-read":
			time.Sleep(30 * time.Millisecond)
			io.WriteString(w, "ok")
		case "/synthetic-watch":
			w.WriteHeader(200)
			io.WriteString(w, "start\n")
			w.(http.Flusher).Flush()
			time.Sleep(35 * time.Millisecond)
			io.WriteString(w, "end\n")
		default:
			w.WriteHeader(404)
		}
	}, defaultLimits, nil)
	request := func(path string, authorized bool) *http.Request {
		r, _ := http.NewRequest("GET", proxy.URL+path, nil)
		if authorized {
			r.Header.Set("Authorization", token)
		}
		return r
	}
	doStatus(t, client, request("/synthetic-read", true), 200)
	doStatus(t, client, request("/synthetic-watch?watch=true", true), 200)
	doStatus(t, client, request("/not-a-real-resource-private-name", false), 404)
	unauth := doStatus(t, client, request("/metrics", false), 401)
	if strings.Contains(unauth, "bloodk8s_api_request_duration_seconds") {
		t.Fatal("unauthenticated scrape leaked transport telemetry")
	}
	getMetrics := func() string { return doStatus(t, client, request("/metrics", true), 200) }
	text := getMetrics()
	for _, want := range []string{
		"bloodk8s_fixture 1",
		"bloodk8s_api_request_duration_seconds_bucket{verb=\"GET\",status_class=\"2xx\",le=\"0.025\"} 0",
		"bloodk8s_api_request_duration_seconds_bucket{verb=\"GET\",status_class=\"2xx\",le=\"+Inf\"} 1",
		"bloodk8s_api_request_duration_seconds_count{verb=\"WATCH\",status_class=\"2xx\"} 1",
		"bloodk8s_api_request_duration_seconds_bucket{verb=\"WATCH\",status_class=\"2xx\",le=\"0.025\"} 0",
		"bloodk8s_api_request_duration_seconds_count{verb=\"GET\",status_class=\"4xx\"} 1",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing actual duration series %s; %s", want, text)
		}
	}
	if strings.Contains(text, "private-name") || strings.Contains(text, token) {
		t.Fatal("private metadata leaked in metrics")
	}
	// Stock kubectl --request-timeout=10s get --raw /metrics adds this hint.
	withTimeout := doStatus(t, client, request("/metrics?timeout=10s", true), 200)
	if withTimeout != text {
		t.Fatal("kubectl timeout query lost transport metrics")
	}
	withTimeoutDenied := doStatus(t, client, request("/metrics?timeout=10s", false), 401)
	if strings.Contains(withTimeoutDenied, "bloodk8s_api_request_duration_seconds") {
		t.Fatal("timeout query bypassed native auth")
	}
	for _, query := range []string{"timeout=10s&timeout=20s", "timeout=invalid", "timeout=-1s", "timeout=10s&other=yes", "other=yes"} {
		unexpected := doStatus(t, client, request("/metrics?"+query, true), 200)
		if strings.Contains(unexpected, "bloodk8s_api_request_duration_seconds") {
			t.Fatalf("unexpected query accepted: %s", query)
		}
	}
	second := getMetrics()
	if second != text {
		t.Fatal("metrics scrape counted itself")
	}
}
