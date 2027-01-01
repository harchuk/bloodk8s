package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const nodePathPrefix = "/internal/v1/nodes/"
const nodeHeader = "X-Blood-Node-Name"
const nodeFingerprint = "X-Blood-Node-Fingerprint"
const nodeProof = "X-Blood-Node-Proof"

type nodeGateway struct {
	keyPath string
	roots   *x509.CertPool
}
type nodeIdentity struct{ name, fingerprint string }

// Server-side only. The node trust root and bridge secret are separate from
// kubeconfig/admin credentials, and are never supplied as process arguments.
func privateFile(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || int(st.Uid) != os.Geteuid() || info.Size() < 1 || info.Size() > max {
		return nil, errors.New("invalid node identity file ownership or size")
	}
	return os.ReadFile(path)
}
func hex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func dnsLabel(s string) bool {
	if len(s) == 0 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' {
			return false
		}
	}
	return true
}
func nodeName(s string) bool { return s != "bloodk8s" && dnsLabel(s) }
func podName(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if !dnsLabel(part) {
			return false
		}
	}
	return true
}
func nodeMeshRoute(parts []string, method string) bool {
	if len(parts) != 4 && len(parts) != 5 {
		return false
	}
	if parts[1] != "session" || !hex64(parts[2]) || parts[3] != "mesh-plan" {
		return false
	}
	return (len(parts) == 4 && method == http.MethodGet) || (len(parts) == 5 && parts[4] == "ack" && method == http.MethodPost)
}

// Service plan transport is a single exact GET in the authenticated node
// session. Native code still verifies the current writer/mesh ACK/proofs.
func nodeCapabilityRoute(parts []string, method string) bool {
	return len(parts) == 4 && parts[1] == "session" && hex64(parts[2]) && parts[3] == "execution-capability" && (method == http.MethodGet || method == http.MethodPost)
}
func nodeServiceRoute(parts []string, method string) bool {
	return len(parts) == 4 && parts[1] == "session" && hex64(parts[2]) &&
		parts[3] == "service-plan" && method == http.MethodGet
}
func nodeRuntimeUID(s string) bool {
	if !strings.HasPrefix(s, "bloodk8s-") {
		return false
	}
	raw := strings.TrimPrefix(s, "bloodk8s-")
	v, err := strconv.ParseUint(raw, 10, 64)
	return err == nil && v > 0 && strconv.FormatUint(v, 10) == raw
}
func nodeWorkloadRoute(parts []string, method string) bool {
	if len(parts) != 4 && len(parts) != 6 && len(parts) != 7 && len(parts) != 9 {
		return false
	}
	if parts[1] != "session" || !hex64(parts[2]) || parts[3] != "workloads" {
		return false
	}
	if len(parts) == 4 {
		return method == http.MethodGet
	}
	if !dnsLabel(parts[4]) || !podName(parts[5]) {
		return false
	}
	if len(parts) == 9 && method == http.MethodGet && parts[6] == "runtime-spec" && nodeRuntimeUID(parts[7]) {
		v, err := strconv.ParseUint(parts[8], 10, 64)
		return err == nil && v > 0 && strconv.FormatUint(v, 10) == parts[8]
	}
	return (len(parts) == 6 && method == http.MethodGet) || (len(parts) == 7 && method == http.MethodPost && (parts[6] == "status" || parts[6] == "runtime-status"))
}
func nodeBridgeKey(path string) ([]byte, error) {
	raw, err := privateFile(path, 65)
	if err != nil {
		return nil, err
	}
	s := strings.TrimSuffix(string(raw), "\n")
	if !hex64(s) {
		return nil, errors.New("invalid node bridge key")
	}
	return []byte(s), nil
}
func loadNodeGateway(dir string) (*nodeGateway, error) {
	ca, key := filepath.Join(dir, "node-ca.crt"), filepath.Join(dir, "node-bridge.token")
	_, caErr := os.Lstat(ca)
	_, keyErr := os.Lstat(key)
	if os.IsNotExist(caErr) && os.IsNotExist(keyErr) {
		return nil, nil
	}
	if caErr != nil || keyErr != nil {
		return nil, errors.New("incomplete node TLS provisioning")
	}
	pem, err := privateFile(ca, 65536)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("invalid node CA")
	}
	if _, err = nodeBridgeKey(key); err != nil {
		return nil, err
	}
	return &nodeGateway{keyPath: key, roots: roots}, nil
}
func (g *nodeGateway) configureTLS(c *tls.Config) {
	if g == nil {
		return
	}
	// Admin bearer clients need not hold a node cert. Any presented client
	// certificate must actually validate under the dedicated node CA.
	c.ClientAuth = tls.VerifyClientCertIfGiven
	c.ClientCAs = g.roots
	// No resumption of a previously authenticated node TLS session across
	// changed trust state. Each connection authenticates the cert chain.
	c.SessionTicketsDisabled = true
}
func stripNodeHeaders(h http.Header) {
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-blood-node-") {
			h.Del(k)
		}
	}
}
func (g *nodeGateway) identify(r *http.Request) (*nodeIdentity, int) {
	stripNodeHeaders(r.Header)
	isNodeRoute := strings.HasPrefix(r.URL.Path, nodePathPrefix)
	hasCert := r.TLS != nil && len(r.TLS.PeerCertificates) > 0
	if !isNodeRoute {
		// A node certificate never confers ordinary Kubernetes user or admin
		// rights, even if the request also contains a bearer credential.
		if hasCert {
			return nil, http.StatusForbidden
		}
		return nil, 0
	}
	if g == nil || !hasCert || len(r.TLS.VerifiedChains) == 0 {
		return nil, http.StatusUnauthorized
	}
	if r.Header.Get("Authorization") != "" || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || strings.Contains(r.RequestURI, "%") {
		return nil, http.StatusForbidden
	}
	cert := r.TLS.PeerCertificates[0]
	if len(cert.URIs) != 1 || cert.IsCA || len(cert.ExtKeyUsage) != 1 || len(cert.UnknownExtKeyUsage) != 0 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		return nil, http.StatusForbidden
	}
	uri := cert.URIs[0]
	if uri.Scheme != "spiffe" || uri.Host != "bloodk8s" || uri.User != nil || uri.RawQuery != "" || uri.Fragment != "" || uri.RawPath != "" || !strings.HasPrefix(uri.Path, "/node/") {
		return nil, http.StatusForbidden
	}
	name := strings.TrimPrefix(uri.Path, "/node/")
	if !nodeName(name) {
		return nil, http.StatusForbidden
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, nodePathPrefix), "/")
	if len(parts) < 2 || parts[0] != name {
		return nil, http.StatusForbidden
	}
	legacy := len(parts) == 2 && ((r.Method == http.MethodGet && parts[1] == "session") || (r.Method == http.MethodPost && (parts[1] == "register" || parts[1] == "heartbeat")))
	if !legacy && !nodeWorkloadRoute(parts, r.Method) && !nodeMeshRoute(parts, r.Method) && !nodeServiceRoute(parts, r.Method) && !nodeCapabilityRoute(parts, r.Method) {
		return nil, http.StatusForbidden
	}
	hash := sha256.Sum256(cert.Raw)
	return &nodeIdentity{name: name, fingerprint: hex.EncodeToString(hash[:])}, 0
}
func bridgeMessage(method, path, name, fingerprint string, body []byte) []byte {
	h := sha256.Sum256(body)
	return []byte("bloodk8s.node.bridge.v1\n" + method + "\n" + path + "\n" + name + "\n" + fingerprint + "\n" + hex.EncodeToString(h[:]))
}
func (g *nodeGateway) attach(r *http.Request, id *nodeIdentity, body []byte) error {
	if id == nil {
		return nil
	}
	// Read per request: replacing the key fails closed immediately on both
	// sides if the operator has not coordinated rotation.
	key, err := nodeBridgeKey(g.keyPath)
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(bridgeMessage(r.Method, r.URL.Path, id.name, id.fingerprint, body))
	r.Header.Set(nodeHeader, id.name)
	r.Header.Set(nodeFingerprint, id.fingerprint)
	r.Header.Set(nodeProof, hex.EncodeToString(mac.Sum(nil)))
	return nil
}
