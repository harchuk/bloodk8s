// The Blood HTTP Exchange currently has no integrated server TLS transport.
// This adapter handles only TLS, bounded streaming HTTP forwarding and wire decoding.
// Authentication, authorization, admission, API storage, watches,
// reconciliation and runtime decisions remain in the Blood process.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const listenAddr = "127.0.0.1:6443"
const backendURL = "http://127.0.0.1:8080"
const selfReviewPath = "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"

type transportLimits struct {
	bodyBytes    int64
	targetBytes  int
	headerBytes  int
	headerFields int
	active       int
	watches      int
	connections  int
	normalTTL    time.Duration
	watchTTL     time.Duration
	writeGrace   time.Duration
}

var defaultLimits = transportLimits{
	bodyBytes: 1 << 20, targetBytes: 4096,
	// Leave space for generated HTTP/1.1 framing within the native Blood
	// parser's 8 KiB head / 32-field limits.
	headerBytes: 6 << 10, headerFields: 24,
	active: 48, watches: 24, connections: 64,
	normalTTL: 60 * time.Second, watchTTL: 610 * time.Second,
	writeGrace: 5 * time.Second,
}

func status(w http.ResponseWriter, code int, reason, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"kind": "Status", "apiVersion": "v1", "status": "Failure",
		"reason": reason, "message": message, "code": code,
	})
}

func reject(w http.ResponseWriter, r *http.Request, code int, reason, message string) {
	// Do not reuse a connection with an unread/untrusted request body.
	r.Close = true
	w.Header().Set("Connection", "close")
	if code == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "1")
	}
	status(w, code, reason, message)
}

func take(capacity chan struct{}) bool {
	select {
	case capacity <- struct{}{}:
		return true
	default:
		return false
	}
}

func validHeaders(r *http.Request, limits transportLimits) bool {
	// Include request line and Host (net/http removes Host from Header).
	total := len(r.Method) + len(r.RequestURI) + len(r.Proto) + 4 + len(r.Host) + 8
	fields := 1
	for key, values := range r.Header {
		for _, value := range values {
			fields++
			total += len(key) + len(value) + 4
			if fields > limits.headerFields || total > limits.headerBytes {
				return false
			}
		}
	}
	return fields <= limits.headerFields && total <= limits.headerBytes
}

func proxyHandler(target *url.URL) http.Handler {
	return proxyHandlerWithLimits(target, defaultLimits)
}

func proxyHandlerWithLimits(target *url.URL, limits transportLimits) http.Handler {
	return proxyHandlerWithNodeGateway(target, limits, nil)
}

func proxyHandlerWithNodeGateway(target *url.URL, limits transportLimits, nodes *nodeGateway) http.Handler {
	meters := &proxyMetrics{}
	p := &httputil.ReverseProxy{
		ModifyResponse: func(response *http.Response) error {
			// The HA connection-mode marker is generated only by the TLS
			// listener that actually disables client connection reuse.
			response.Header.Del(haConnectionModeHeader)
			return meters.appendExposition(response)
		},
		Rewrite: func(pr *httputil.ProxyRequest) {
			// Do not trust or add forwarded identity headers. Native Blood
			// authenticates the original bearer credential. The validated
			// query is retained exactly; no auth interpretation here.
			pr.SetURL(target)
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			pr.Out.Header.Del(haConnectionModeHeader)
		},
		FlushInterval: -1, // Watches deliver each event without buffering.
		ErrorLog:      log.New(io.Discard, "", 0),
		Transport: &http.Transport{
			DialContext:            (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			Proxy:                  nil, // Never route local credentials via environment proxies.
			DisableCompression:     true,
			MaxIdleConns:           16,
			MaxIdleConnsPerHost:    16,
			MaxConnsPerHost:        limits.active,
			IdleConnTimeout:        20 * time.Second,
			ResponseHeaderTimeout:  30 * time.Second,
			MaxResponseHeaderBytes: 64 << 10,
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var networkError net.Error
			if errors.Is(err, context.DeadlineExceeded) ||
				(errors.As(err, &networkError) && networkError.Timeout()) {
				status(w, http.StatusGatewayTimeout, "Timeout", "API response deadline exceeded")
				return
			}
			// Never include a raw upstream URL, request, token, or error.
			status(w, http.StatusBadGateway, "ServiceUnavailable", "Native API unavailable")
		},
	}
	active := make(chan struct{}, limits.active)
	watches := make(chan struct{}, limits.watches)
	return meters.instrument(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		if err := rc.SetWriteDeadline(time.Now().Add(limits.writeGrace)); err != nil {
			// The production listener is HTTP/1.1, which supports this.
			reject(w, r, http.StatusServiceUnavailable, "ServiceUnavailable", "Transport deadline unavailable")
			return
		}
		defer rc.SetWriteDeadline(time.Time{}) // reset before keep-alive reuse

		if len(r.RequestURI) > limits.targetBytes {
			reject(w, r, http.StatusRequestURITooLong, "RequestURITooLong", "Request target exceeds limit")
			return
		}
		if !validHeaders(r, limits) {
			reject(w, r, http.StatusRequestHeaderFieldsTooLarge, "RequestHeaderFieldsTooLarge", "Request headers exceed limit")
			return
		}
		// This endpoint reviews only the original authenticated principal.
		// Refuse unsupported impersonation before ReverseProxy removes
		// Connection-nominated hop-by-hop headers. Native does the same
		// check for direct loopback requests.
		if r.URL.Path == selfReviewPath && r.Method == http.MethodPost {
			for key := range r.Header {
				if strings.HasPrefix(strings.ToLower(key), "impersonate-") {
					reject(w, r, http.StatusForbidden, "Forbidden", "Impersonation is unsupported for authorization review")
					return
				}
			}
		}
		identity, nodeStatus := nodes.identify(r)
		if nodeStatus != 0 {
			if nodeStatus == http.StatusUnauthorized {
				reject(w, r, nodeStatus, "Unauthorized", "A verified node client certificate is required")
			} else {
				reject(w, r, nodeStatus, "Forbidden", "Node identity is not permitted on this route")
			}
			return
		}
		if r.Method == http.MethodConnect || r.Header.Get("Upgrade") != "" {
			reject(w, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "Connection upgrades are unsupported")
			return
		}
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			reject(w, r, http.StatusBadRequest, "BadRequest", "Malformed query")
			return
		}
		bodyLimit := limits.bodyBytes
		if r.Method == http.MethodPost && r.URL.Path == selfReviewPath && bodyLimit > 8192 {
			bodyLimit = 8192
		}
		if identity != nil {
			nodeLimit := int64(4096)
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, nodePathPrefix), "/")
			if len(parts) == 7 && (parts[6] == "runtime-status" || parts[6] == "cleanup-ack") && nodeWorkloadRoute(parts, r.Method) {
				nodeLimit = 16384
			}
			if len(parts) == 5 && nodeLogRoute(parts, r.Method) {
				nodeLimit = 98304
			}
			if bodyLimit > nodeLimit {
				bodyLimit = nodeLimit
			}
		}
		if r.ContentLength > bodyLimit {
			reject(w, r, http.StatusRequestEntityTooLarge, "RequestEntityTooLarge", "Request body exceeds limit")
			return
		}
		enc := r.Header.Values("Content-Encoding")
		if len(enc) > 1 || (len(enc) == 1 && enc[0] != "" && !strings.EqualFold(enc[0], "identity")) {
			reject(w, r, http.StatusUnsupportedMediaType, "UnsupportedMediaType", "Compressed request bodies are unsupported")
			return
		}
		if len(r.Trailer) != 0 || r.Header.Get("Trailer") != "" {
			reject(w, r, http.StatusBadRequest, "BadRequest", "Request trailers are unsupported")
			return
		}

		ttl := limits.normalTTL
		watch := r.Method == http.MethodGet && (query.Get("watch") == "true" || query.Get("watch") == "1")
		if watch {
			if !take(watches) {
				reject(w, r, http.StatusTooManyRequests, "TooManyRequests", "Watch capacity exhausted")
				return
			}
			defer func() { <-watches }()
			ttl = limits.watchTTL
		}
		if !take(active) {
			reject(w, r, http.StatusTooManyRequests, "TooManyRequests", "Request capacity exhausted")
			return
		}
		defer func() { <-active }()

		// Bound a slow downstream writer, including a watch that never
		// consumes its events. A small grace permits writing a timeout
		// status if no response has started.
		if err := rc.SetWriteDeadline(time.Now().Add(ttl + limits.writeGrace)); err != nil {
			reject(w, r, http.StatusServiceUnavailable, "ServiceUnavailable", "Transport deadline unavailable")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), ttl)
		defer cancel()

		protobufBody, mediaErr := wantsProtobuf(r)
		if mediaErr != nil {
			rejectProtobuf(w, r, mediaErr)
			return
		}
		if protobufBody && (r.Body == nil || r.Body == http.NoBody) {
			rejectProtobuf(w, r, errBadWire)
			return
		}
		// Fully validate the bounded decoded body before dispatching any
		// bytes upstream. This guarantees 413 for oversized chunked input,
		// not a partial write to the native API followed by a proxy error.
		var nodeBody []byte
		if r.Body != nil && r.Body != http.NoBody {
			limited := http.MaxBytesReader(w, r.Body, bodyLimit)
			body, err := io.ReadAll(limited)
			_ = limited.Close()
			if err != nil {
				var tooLarge *http.MaxBytesError
				var networkError net.Error
				switch {
				case errors.As(err, &tooLarge):
					reject(w, r, http.StatusRequestEntityTooLarge, "RequestEntityTooLarge", "Request body exceeds limit")
				case errors.As(err, &networkError) && networkError.Timeout():
					reject(w, r, http.StatusRequestTimeout, "Timeout", "Request body read timed out")
				default:
					reject(w, r, http.StatusBadRequest, "BadRequest", "Invalid request body")
				}
				return
			}
			if len(r.Trailer) != 0 {
				reject(w, r, http.StatusBadRequest, "BadRequest", "Request trailers are unsupported")
				return
			}
			if protobufBody {
				body, err = translateProtobuf(r, body, limits.bodyBytes)
				if err != nil {
					rejectProtobuf(w, r, err)
					return
				}
				r.Header.Set("Content-Type", "application/json")
				r.Header.Del("Content-Length")
			}
			if identity != nil {
				nodeBody = body
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
			r.TransferEncoding = nil
			r.Trailer = nil
			r.Header.Del("Trailer")
			r.Header.Del("Expect")
		}
		if err := nodes.attach(r, identity, nodeBody); err != nil {
			reject(w, r, http.StatusServiceUnavailable, "ServiceUnavailable", "Node identity bridge unavailable")
			return
		}
		p.ServeHTTP(w, r.WithContext(ctx))
	}))
}

// Limit accepted TCP connections before net/http starts TLS handshakes or
// waits for headers. At capacity we leave additional connections in the
// kernel's bounded listen backlog; there is no HTTP response before a
// connection has been accepted and parsed.
type cappedListener struct {
	net.Listener
	slots chan struct{}
	done  chan struct{}
	once  sync.Once
}
type cappedConn struct {
	net.Conn
	release func()
	once    sync.Once
}

func limitListener(listener net.Listener, capacity int) *cappedListener {
	return &cappedListener{Listener: listener, slots: make(chan struct{}, capacity), done: make(chan struct{})}
}
func (l *cappedListener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	conn, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &cappedConn{Conn: conn, release: func() { <-l.slots }}, nil
}
func (l *cappedListener) Close() error {
	var err error
	l.once.Do(func() {
		close(l.done)
		err = l.Listener.Close()
	})
	return err
}
func (c *cappedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

func server(handler http.Handler) *http.Server {
	// This local endpoint deliberately negotiates HTTP/1.1 only so its
	// per-connection bounds remain auditable; standard kubectl falls back to
	// it. No unbounded multiplexed streams or upgrade/hijack paths.
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http.Server{
		Addr:              listenAddr,
		Handler:           handler,
		Protocols:         protocols,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
		// Per-request WriteDeadline preserves streaming watches.
	}
}

const haConnectionModeHeader = "X-Blood-HA-Connection-Mode"
const haConnectionModeValue = "single-request-v1"

// Non-disruptive TCP LB draining is safe only when the HA ingress accepts
// exactly one HTTP/1 request per TLS connection. The original admitted
// response/watch can finish; no pipelined/reused request can enter a marked
// down backend on that socket. Native storage/owner fencing is unchanged.
func serverMode(handler http.Handler, oneRequest bool) *http.Server {
	if !oneRequest {
		return server(handler)
	}
	srv := server(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.EscapedPath() == "/leaderz" && r.URL.RawQuery == "" {
			w.Header().Set(haConnectionModeHeader, haConnectionModeValue)
		}
		handler.ServeHTTP(w, r)
	}))
	srv.SetKeepAlivesEnabled(false)
	return srv
}

// The HA mode is explicit and requires distinct canonical loopback ports.
// The ordinary standalone and alternate-port argument forms are unchanged.
func endpointsMode(args []string) (string, string, bool, error) {
	oneRequest := len(args) == 5 && args[4] == "--ha-one-request"
	if oneRequest {
		args = args[:4]
	}
	listen, upstream, err := endpoints(args)
	return listen, upstream, oneRequest, err
}

// Only explicit canonical unprivileged loopback ports may override the
// defaults. No arbitrary proxy target or public listener is introduced.
func endpoints(args []string) (string, string, error) {
	if len(args) == 2 {
		return listenAddr, backendURL, nil
	}
	if len(args) != 4 {
		return "", "", errors.New("usage: blood-tls CERT KEY [TLS_PORT NATIVE_PORT [--ha-one-request]]")
	}
	tlsPort, err1 := strconv.Atoi(args[2])
	nativePort, err2 := strconv.Atoi(args[3])
	if err1 != nil || err2 != nil || strconv.Itoa(tlsPort) != args[2] || strconv.Itoa(nativePort) != args[3] ||
		tlsPort < 1024 || tlsPort > 65535 || nativePort < 1024 || nativePort > 65535 || tlsPort == nativePort {
		return "", "", errors.New("invalid distinct loopback ports")
	}
	return net.JoinHostPort("127.0.0.1", args[2]), "http://" + net.JoinHostPort("127.0.0.1", args[3]), nil
}

func main() {
	listen, backend, oneRequest, err := endpointsMode(os.Args[1:])
	if err != nil {
		log.Fatal(err)
	}
	target, err := url.Parse(backend)
	if err != nil {
		log.Fatal(err)
	}
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		log.Fatal(err)
	}
	nodes, err := loadNodeGateway(filepath.Dir(os.Args[1]))
	if err != nil {
		log.Fatal("Node TLS provisioning invalid")
	}
	srv := serverMode(proxyHandlerWithNodeGateway(target, defaultLimits, nodes), oneRequest)
	srv.Addr = listen
	nodes.configureTLS(srv.TLSConfig)
	if err := srv.ServeTLS(limitListener(listener, defaultLimits.connections), os.Args[1], os.Args[2]); err != nil {
		log.Fatal(err)
	}
}
