package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"
)

func makeTLSFixture(t *testing.T, template, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (tls.Certificate, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if parent == nil {
		parent = template
		parentKey = key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}, parsed, key
}

func TestNodeCertificateExpiresOnExistingTLSConnection(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	_, ca, caKey := makeTLSFixture(t, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-node-ca"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}, nil, nil)
	server, _, _ := makeTLSFixture(t, &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"localhost"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, ca, caKey)
	uri, err := url.Parse("spiffe://bloodk8s/node/worker-a")
	if err != nil {
		t.Fatal(err)
	}
	deadline := now.Add(4 * time.Second)
	client, _, _ := makeTLSFixture(t, &x509.Certificate{SerialNumber: big.NewInt(3), URIs: []*url.URL{uri}, NotBefore: now.Add(-time.Minute), NotAfter: deadline, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, ca, caKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	g := &nodeGateway{roots: roots}
	sc := &tls.Config{Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13}
	g.configureTLS(sc)
	cc := &tls.Config{Certificates: []tls.Certificate{client}, RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS13}
	// Real TLS 1.3 client/server handshake over one full-duplex connection.
	// net.Pipe avoids host listeners and keeps the same session for both HTTP
	// requests; TLS itself does not perform another handshake after expiry.
	sp, cp := net.Pipe()
	defer sp.Close()
	defer cp.Close()
	end := time.Now().Add(15 * time.Second)
	sp.SetDeadline(end)
	cp.SetDeadline(end)
	sv, cl := tls.Server(sp, sc), tls.Client(cp, cc)
	done := make(chan error, 1)
	go func() {
		if err := sv.Handshake(); err != nil {
			done <- err
			return
		}
		reader := bufio.NewReader(sv)
		for i := 0; i < 2; i++ {
			r, err := http.ReadRequest(reader)
			if err != nil {
				done <- err
				return
			}
			tlsState := sv.ConnectionState()
			r.TLS = &tlsState
			id, status := g.identify(r)
			if status == 0 && id != nil && id.name == "worker-a" {
				status = 200
			}
			if status == 0 {
				status = 500
			}
			if _, err := fmt.Fprintf(sv, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\n\r\n", status, http.StatusText(status)); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	if err := cl.Handshake(); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(cl)
	request := func() int {
		r, err := http.NewRequest("GET", "https://localhost/internal/v1/nodes/worker-a/session", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err = r.Write(cl); err != nil {
			t.Fatal(err)
		}
		res, err := http.ReadResponse(reader, r)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if status := request(); status != 200 {
		t.Fatalf("valid node certificate refused: %d", status)
	}
	if wait := time.Until(deadline.Add(100 * time.Millisecond)); wait > 0 {
		time.Sleep(wait)
	}
	if status := request(); status != 403 {
		t.Fatalf("expired certificate on existing TLS connection accepted: %d", status)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestNodeVerifiedChainWallRegressionFailsClosed(t *testing.T) {
	now := time.Now().UTC()
	c := &x509.Certificate{NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute)}
	g := &nodeGateway{}
	chain := [][]*x509.Certificate{{c}}
	if !g.verifiedChainsAtLocked(chain, now) {
		t.Fatal("valid chain refused")
	}
	if g.verifiedChainsAtLocked(chain, now.Add(-time.Second)) {
		t.Fatal("regressed wall clock accepted")
	}
	if g.verifiedChainsAtLocked(chain, c.NotAfter) {
		t.Fatal("expired chain accepted")
	}
	if g.verifiedChainsAtLocked(chain, now.Add(time.Second)) {
		t.Fatal("regressed clock revived expired chain")
	}
	// An expired intermediate/root cannot be ignored even with valid leaf.
	g = &nodeGateway{}
	expired := &x509.Certificate{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(-time.Second)}
	if g.verifiedChainsAtLocked([][]*x509.Certificate{{c, expired}}, now) {
		t.Fatal("expired CA accepted")
	}
	if g.verifiedChainsAtLocked(nil, now) {
		t.Fatal("empty verified chain accepted")
	}
}
