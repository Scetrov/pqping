package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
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
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"example.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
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
