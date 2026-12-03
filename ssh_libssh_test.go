//go:build cgo && unix

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func fixtureSSHKey(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func startSSHFixture(t *testing.T, key ssh.Signer, kex string) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			raw, err := l.Accept()
			if err != nil {
				return
			}
			_ = raw.SetDeadline(time.Now().Add(attemptTimeout))
			cfg := &ssh.ServerConfig{
				Config: ssh.Config{KeyExchanges: []string{kex}}, NoClientAuth: true,
				ServerVersion: "SSH-2.0-pqping-fixture secret-banner-comment",
				AuthLogCallback: func(_ ssh.ConnMetadata, method string, _ error) {
					t.Errorf("unexpected user-auth request: %s", method)
				},
			}
			cfg.AddHostKey(key)
			if s, _, _, err := ssh.NewServerConn(raw, cfg); err == nil {
				t.Error("SSH login completed, which would allow channels")
				_ = s.Close()
			}
			_ = raw.Close()
		}
	}()
	t.Cleanup(func() { _ = l.Close(); <-done })
	return l.Addr().String()
}

func TestSSHHandshakeDeadline(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	address := l.Addr().String()
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if got := probeSSH(ctx, endpoint{"ssh", "fixture.invalid", port}, address, true, sshTrust{}); got.outcome != timedOut {
		t.Fatalf("got %+v; want timeout", got)
	}
}

func TestSSHHostKeyPolicy(t *testing.T) {
	modern := fixtureSSHKey(t).PublicKey()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weak, err := ssh.NewPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate := func(host, authority ssh.PublicKey, format string) *ssh.Certificate {
		return &ssh.Certificate{Key: host, SignatureKey: authority, Signature: &ssh.Signature{Format: format}}
	}
	for _, tc := range []struct {
		name string
		key  ssh.PublicKey
		want bool
	}{
		{"modern host key", modern, true},
		{"undersized host key", weak, false},
		{"modern host certificate", certificate(modern, modern, ssh.KeyAlgoED25519), true},
		{"undersized certificate key", certificate(weak, modern, ssh.KeyAlgoED25519), false},
		{"undersized authority key", certificate(modern, weak, ssh.KeyAlgoRSASHA256), false},
		{"legacy certificate signature", certificate(modern, modern, ssh.KeyAlgoRSA), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := permittedSSHHostKey(tc.key); got != tc.want {
				t.Fatalf("permittedSSHHostKey = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSSHProbe(t *testing.T) {
	key := fixtureSSHKey(t)
	classical := ssh.KeyExchangeCurve25519
	for _, tc := range []struct {
		name, serverKEX, wantKEX, trustState string
		strict                               bool
		want                                 outcome
	}{
		{"trusted hybrid", sshHybrid, sshHybrid, "verified", true, success},
		{"strict mismatch", classical, "", "", true, mismatch},
		{"classical diagnostic", classical, classical, "verified", false, success},
		{"unknown key", sshHybrid, sshHybrid, "unknown host key", true, identity},
		{"changed key", sshHybrid, sshHybrid, "changed host key", true, identity},
		{"revoked key", sshHybrid, sshHybrid, "revoked host key", true, identity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			address := startSSHFixture(t, key, tc.serverKEX)
			_, port, err := net.SplitHostPort(address)
			if err != nil {
				t.Fatal(err)
			}
			e := endpoint{"ssh", "fixture.invalid", port}
			dir := t.TempDir()
			trust := sshTrust{user: filepath.Join(dir, "known_hosts"), global: filepath.Join(dir, "global")}
			pub := key.PublicKey()
			if tc.trustState == "changed host key" {
				pub = fixtureSSHKey(t).PublicKey()
			}
			content := ""
			if tc.trustState != "unknown host key" {
				content = knownhosts.Line([]string{e.authority()}, pub) + "\n"
			}
			global := ""
			if tc.trustState == "revoked host key" {
				global = "@revoked " + content
			}
			files := map[string]string{trust.user: content, trust.global: global}
			for name, data := range files {
				if err := os.WriteFile(name, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			a := probeSSH(context.Background(), e, address, tc.strict, trust)
			if a.outcome != tc.want || a.kex != tc.wantKEX || a.identityState != tc.trustState {
				t.Fatalf("attempt = %+v; want %q / %q / %q", a, tc.want, tc.wantKEX, tc.trustState)
			}
			if a.outcome == success && (a.protocol != "SSH 2.0" || a.cipher == "" || a.authAlgorithm != ssh.KeyAlgoED25519) {
				t.Fatalf("wrong negotiated evidence: %+v", a)
			}
			if !tc.strict {
				fields := detailValues(a)
				if fields["Dial address"] != address || fields["SSH server identification"] != "SSH-2.0-pqping-fixture" ||
					fields["Presented host key fingerprint"] != ssh.FingerprintSHA256(key.PublicKey()) ||
					fields["Negotiated inbound MAC"] == "" || fields["Negotiated outbound MAC"] == "" {
					t.Fatalf("missing SSH evidence: %v", fields)
				}
			}
			for name, expected := range files {
				after, err := os.ReadFile(name)
				if err != nil || string(after) != expected {
					t.Errorf("trust file changed: %s: %v", name, err)
				}
			}
		})
	}
}
