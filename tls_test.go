package main

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/big"
	"net"
	"testing"
	"time"
)

func tlsFixtureCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return tlsFixtureCertWithKey(t, key)
}

func tlsFixtureCertWithKey(t *testing.T, key crypto.Signer) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"example.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return tls.Certificate{
		Certificate: [][]byte{der}, PrivateKey: key,
		OCSPStaple: []byte{0x30, 0x00}, SignedCertificateTimestamps: [][]byte{{0, 1}},
	}, roots
}

func startTLSFixture(t *testing.T, cert tls.Certificate, groups []tls.CurveID, expectedSNI string) string {
	t.Helper()
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert}, CurvePreferences: groups, MinVersion: tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(attemptTimeout))
			s := conn.(*tls.Conn)
			if s.Handshake() == nil {
				if state := s.ConnectionState(); state.ServerName != expectedSNI {
					t.Errorf("unexpected SNI %q", state.ServerName)
				}
				if n, _ := s.Read(make([]byte, 1)); n != 0 {
					t.Error("received TLS application data")
				}
			}
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() { _ = listener.Close(); <-done })
	return listener.Addr().String()
}

func TestTLSPeerRSAKeyPolicy(t *testing.T) {
	for _, tc := range []struct {
		name string
		bits int
		want outcome
	}{
		{"below minimum", 1024, identity},
		{"at minimum", 2048, success},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := rsa.GenerateKey(rand.Reader, tc.bits)
			if err != nil {
				t.Fatal(err)
			}
			cert, roots := tlsFixtureCertWithKey(t, key)
			address := startTLSFixture(t, cert, []tls.CurveID{tls.X25519MLKEM768}, "example.test")
			for _, strict := range []bool{true, false} {
				a := probeTLS(context.Background(), endpoint{host: "example.test"}, address, strict, roots)
				if a.outcome != tc.want || (tc.want == identity && a.identityState != "key policy rejected") {
					t.Fatalf("strict=%t: attempt = %+v; want %s", strict, a, tc.want)
				}
			}
		})
	}
}

func TestTLSVerifiedChainKeyPolicy(t *testing.T) {
	cert := func(bits uint) *x509.Certificate {
		return &x509.Certificate{PublicKey: &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), bits-1)}}
	}
	leaf, weak, strong := cert(2048), cert(1024), cert(2048)
	state := tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf, weak}}}
	if verifyTLSPeerKeys(state) != errTLSPeerKeyPolicy {
		t.Fatal("accepted a chain with an undersized issuer key")
	}
	state.VerifiedChains = append(state.VerifiedChains, []*x509.Certificate{leaf, strong})
	if err := verifyTLSPeerKeys(state); err != nil {
		t.Fatalf("rejected eligible verified chain: %v", err)
	}
}

func TestTLSProbe(t *testing.T) {
	cert, roots := tlsFixtureCert(t)
	hybrid := startTLSFixture(t, cert, []tls.CurveID{tls.X25519MLKEM768}, "example.test")
	classical := startTLSFixture(t, cert, []tls.CurveID{tls.X25519}, "example.test")
	for _, tc := range []struct {
		name, address, host, kex string
		roots                    *x509.CertPool
		strict                   bool
		want                     outcome
	}{
		{"hybrid", hybrid, "example.test", tlsHybrid, roots, true, success},
		{"strict mismatch", classical, "example.test", "", roots, true, rejection},
		{"classical diagnostic", classical, "example.test", "X25519", roots, false, success},
		{"untrusted", hybrid, "example.test", "", x509.NewCertPool(), true, identity},
		{"untrusted diagnostic", classical, "example.test", "", x509.NewCertPool(), false, identity},
		{"wrong host", hybrid, "other.test", "", roots, true, identity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := probeTLS(context.Background(), endpoint{host: tc.host}, tc.address, tc.strict, tc.roots)
			if a.outcome != tc.want || a.kex != tc.kex {
				t.Fatalf("attempt = %+v; want %s, KEX %q", a, tc.want, tc.kex)
			}
			if a.outcome == success && (a.protocol != "TLS 1.3" || a.cipher == "" || a.identityState != "verified" || a.authAlgorithm != "") {
				t.Fatalf("unexpected negotiated evidence: %+v", a)
			}
			if tc.strict {
				if len(a.peerDetails) != 0 {
					t.Fatal("strict attempt collected diagnostic-only metadata")
				}
				return
			}
			fields := detailValues(a)
			if fields["Dial address"] != tc.address || fields["Presented leaf SHA-256"] != fmt.Sprintf("%x", sha256.Sum256(cert.Certificate[0])) ||
				fields["Presented certificate count"] != "1" || fields["Leaf public key algorithm"] != "Ed25519" {
				t.Fatalf("incorrect leaf evidence: %v", fields)
			}
			if tc.want == success && (fields["Stapled OCSP response received"] != "yes" || fields["Received SCT count"] != "1") {
				t.Fatalf("missing TLS feature evidence: %v", fields)
			}
		})
	}
}
