//go:build integration && cgo && unix

package main

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestCLIEndToEnd(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "pqping")
	buildCtx, cancelBuild := context.WithTimeout(context.Background(), time.Minute)
	defer cancelBuild()
	if out, err := exec.CommandContext(buildCtx, "go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v\n%s", err, out)
	}
	cert, _ := tlsFixtureCert(t)
	tlsHybridAddress := startTLSFixture(t, cert, []tls.CurveID{tls.X25519MLKEM768}, "")
	tlsClassicalAddress := startTLSFixture(t, cert, []tls.CurveID{tls.X25519}, "")
	roots := filepath.Join(dir, "roots.pem")
	if err := os.WriteFile(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	serverKey := fixtureSSHKey(t)
	sshAddress := startSSHFixture(t, serverKey, sshHybrid)
	sshClassicalAddress := startSSHFixture(t, serverKey, ssh.KeyExchangeCurve25519)
	knownDir := filepath.Join(dir, ".ssh")
	if err := os.Mkdir(knownDir, 0700); err != nil {
		t.Fatal(err)
	}
	knownFile := filepath.Join(knownDir, "known_hosts")
	for _, tc := range []struct {
		name, uri, verdict, detail string
		status                     int
	}{
		{"HTTPS hybrid", "https://" + tlsHybridAddress + "/path?token=secret", pass, "", 0},
		{"HTTPS classical", "https://" + tlsClassicalAddress, fail, "Presented leaf SHA-256:", 1},
		{"SSH hybrid", "ssh://" + sshAddress, pass, "", 0},
		{"SSH classical", "ssh://" + sshClassicalAddress, fail, "SSH server identification: SSH-2.0-pqping-fixture", 1},
		{"SSH revoked", "ssh://" + sshAddress, inconclusive, "", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			line := knownhosts.Line([]string{sshAddress}, serverKey.PublicKey()) + "\n"
			if tc.name == "SSH revoked" {
				line += "@revoked " + line
			}
			line += knownhosts.Line([]string{sshClassicalAddress}, serverKey.PublicKey()) + "\n"
			if err := os.WriteFile(knownFile, []byte(line), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bin, tc.uri)
			cmd.Env = append(os.Environ(), "HOME="+dir, "SSL_CERT_FILE="+roots, "TERM=xterm-256color")
			out, err := cmd.CombinedOutput()
			status := 0
			if err != nil {
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) {
					t.Fatal(err)
				}
				status = exitErr.ExitCode()
			}
			text := string(out)
			if status != tc.status || !strings.Contains(text, tc.verdict) || strings.Contains(text, "Diagnostic peer evidence:") != (tc.detail != "") ||
				!strings.Contains(text, tc.detail) || strings.Contains(text, "secret") || strings.Contains(text, "\x1b") {
				t.Fatalf("exit %d, output:\n%s", status, text)
			}
		})
	}
}
