package main

import (
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The TLS transport observes the actual HTTP handler lifetime, including
// native-reactor wait and response writes. No estimated queue latency. WATCH
// is a separate verb (full stream lifetime) and /metrics is never measured.
var latencyBuckets = [...]time.Duration{
	time.Millisecond, 5 * time.Millisecond, 10 * time.Millisecond, 25 * time.Millisecond,
	50 * time.Millisecond, 100 * time.Millisecond, 250 * time.Millisecond, 500 * time.Millisecond,
	time.Second, 2500 * time.Millisecond, 5 * time.Second, 10 * time.Second, 30 * time.Second,
	60 * time.Second, 120 * time.Second, 300 * time.Second, 600 * time.Second,
}
var latencyBucketLabels = [...]string{
	"0.001", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "10", "30", "60", "120", "300", "600",
}
var metricVerbs = [...]string{"GET", "WATCH", "POST", "PUT", "PATCH", "DELETE", "OTHER"}
var metricClasses = [...]string{"2xx", "3xx", "4xx", "5xx", "none", "other"}

type requestLabel struct{ verb, statusClass string }
type latencyHistogram struct {
	buckets      [len(latencyBuckets)]uint64
	count, sumNS uint64
}

type proxyMetrics struct {
	mu   sync.Mutex
	rows map[requestLabel]latencyHistogram
}

func metricVerb(r *http.Request) string {
	switch r.Method {
	case http.MethodGet:
		if watch := r.URL.Query().Get("watch"); watch == "true" || watch == "1" {
			return "WATCH"
		}
		return "GET"
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return r.Method
	default:
		return "OTHER"
	}
}

func metricClass(status int) string {
	switch {
	case status >= 200 && status < 300:
		return "2xx"
	case status >= 300 && status < 400:
		return "3xx"
	case status >= 400 && status < 500:
		return "4xx"
	case status >= 500 && status < 600:
		return "5xx"
	case status == 0:
		return "none"
	default:
		return "other"
	}
}

func saturated(a, b uint64) uint64 {
	if math.MaxUint64-a < b {
		return math.MaxUint64
	}
	return a + b
}

func (m *proxyMetrics) observe(label requestLabel, elapsed time.Duration) {
	if elapsed < 0 {
		elapsed = 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rows == nil {
		m.rows = make(map[requestLabel]latencyHistogram)
	}
	h := m.rows[label]
	h.count = saturated(h.count, 1)
	h.sumNS = saturated(h.sumNS, uint64(elapsed))
	for i, limit := range latencyBuckets {
		if elapsed <= limit {
			h.buckets[i] = saturated(h.buckets[i], 1)
		}
	}
	m.rows[label] = h
}

func (m *proxyMetrics) exposition() string {
	m.mu.Lock()
	rows := make(map[requestLabel]latencyHistogram, len(m.rows))
	for k, v := range m.rows {
		rows[k] = v
	}
	m.mu.Unlock()
	var out strings.Builder
	const family = "bloodk8s_api_request_duration_seconds"
	out.WriteString("# HELP " + family + " TLS HTTP handler lifetime including native wait and response writes; WATCH is full stream duration; metrics scrapes excluded.\n")
	out.WriteString("# TYPE " + family + " histogram\n")
	for _, verb := range metricVerbs {
		for _, class := range metricClasses {
			h, ok := rows[requestLabel{verb, class}]
			if !ok {
				continue
			}
			labels := fmt.Sprintf("verb=%q,status_class=%q", verb, class)
			for i, limit := range latencyBucketLabels {
				fmt.Fprintf(&out, "%s_bucket{%s,le=%q} %d\n", family, labels, limit, h.buckets[i])
			}
			fmt.Fprintf(&out, "%s_bucket{%s,le=\"+Inf\"} %d\n", family, labels, h.count)
			fmt.Fprintf(&out, "%s_sum{%s} %d.%09d\n", family, labels, h.sumNS/1e9, h.sumNS%1e9)
			fmt.Fprintf(&out, "%s_count{%s} %d\n", family, labels, h.count)
		}
	}
	return out.String()
}

// ResponseController can unwrap to the real writer for write deadlines and
// flushing. This is essential for streaming watches. A transport/parser
// failure that occurs before ServeHTTP is not observed by this histogram.
type observedWriter struct {
	http.ResponseWriter
	status int
}

func (w *observedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *observedWriter) WriteHeader(status int) {
	if w.status == 0 && (status < 100 || status >= 200) {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}
func (w *observedWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

func (m *proxyMetrics) instrument(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics" {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		verb := metricVerb(r)
		observed := &observedWriter{ResponseWriter: w}
		defer func() { m.observe(requestLabel{verb, metricClass(observed.status)}, time.Since(start)) }()
		next.ServeHTTP(observed, r)
	})
}

type appendedMetricsBody struct {
	io.Reader
	io.Closer
}

// The stock kubectl raw client adds a single timeout query when
// --request-timeout is set. Accept that transport hint, but no other query
// shape: native authorization and successful metrics response remain required.
func metricsQuery(raw string) bool {
	if raw == "" {
		return true
	}
	q, err := url.ParseQuery(raw)
	if err != nil || len(q) != 1 || len(q["timeout"]) != 1 {
		return false
	}
	d, err := time.ParseDuration(q["timeout"][0])
	return err == nil && d > 0
}

// The only exposition path is the exact native-authorized GET /metrics.
// Do not expose a second listener, change the native auth decision, append
// to a forbidden response, or disclose request paths, tokens or errors.
func (m *proxyMetrics) appendExposition(resp *http.Response) error {
	if resp.Request == nil || resp.Request.Method != http.MethodGet ||
		resp.Request.URL.Path != "/metrics" || !metricsQuery(resp.Request.URL.RawQuery) ||
		resp.StatusCode != http.StatusOK || resp.Body == nil ||
		!strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") ||
		resp.Header.Get("Content-Encoding") != "" {
		return nil
	}
	text := m.exposition()
	resp.Body = &appendedMetricsBody{Reader: io.MultiReader(resp.Body, strings.NewReader(text)), Closer: resp.Body}
	if resp.ContentLength >= 0 {
		resp.ContentLength += int64(len(text))
		resp.Header.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	} else {
		resp.Header.Del("Content-Length")
	}
	return nil
}
