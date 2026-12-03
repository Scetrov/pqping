package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func withoutReportStyles(s string) string {
	return strings.NewReplacer("\x1b[1m", "", "\x1b[31m", "", "\x1b[32m", "", "\x1b[33m", "", "\x1b[0m", "").Replace(s)
}

func TestRenderEvidence(t *testing.T) {
	e, err := parseEndpoint("https://example.test:8443/private?token=secret#fragment")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	strict := attempt{when: at, offer: tlsHybrid, outcome: rejection}
	diagnostic := attempt{when: at, offer: "default", protocol: "TLS 1.3", kex: "X25519",
		cipher: "TLS_AES_128_GCM_SHA256\x1b\r\nabc\u202E", identityState: "verified", outcome: success}
	for verdict, code := range map[string]string{pass: "32", fail: "31", inconclusive: "33"} {
		t.Run(verdict, func(t *testing.T) {
			r := report{strict: strict, diagnostic: &diagnostic, verdict: verdict}
			var plain, colored bytes.Buffer
			render(&plain, e, r, displayOptions{})
			render(&colored, e, r, displayOptions{color: true})
			if withoutReportStyles(colored.String()) != plain.String() {
				t.Fatalf("styled table does not match plain layout: %q", &colored)
			}
			for _, want := range []string{"\x1b[" + code + "m" + verdict + "\x1b[0m", "\x1b[1mTarget:\x1b[0m example.test:8443", "\x1b[1mAttempt\x1b[0m", "\x1b[1mSignature scheme\x1b[0m", "\x1b[1mStrict\x1b[0m", "\x1b[1mDiagnostic\x1b[0m"} {
				if !strings.Contains(colored.String(), want) {
					t.Errorf("missing styled text %q from %q", want, &colored)
				}
			}
			for _, want := range []string{"Target: example.test:8443", "2026-01-02T03:04:05Z", "Signature scheme", "unavailable", "Diagnostic", tlsHybrid, `\x1b\r\nabc\u202e`} {
				if !strings.Contains(plain.String(), want) {
					t.Errorf("missing %q from table %q", want, &plain)
				}
			}
			for _, unwanted := range []string{"private", "secret", "fragment", "\x1b", "\r", "\u202e"} {
				if strings.Contains(plain.String(), unwanted) {
					t.Errorf("unsanitized content %q in %q", unwanted, &plain)
				}
			}
		})
	}
}

func TestColorPolicy(t *testing.T) {
	if !colorAllowed(true, "xterm-256color", "") || colorAllowed(true, "xterm-256color", "0") ||
		colorAllowed(true, "dumb", "") || colorAllowed(true, "", "") || colorAllowed(false, "xterm", "") {
		t.Fatal("wrong terminal colour policy")
	}
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "")
	f, err := os.Create(filepath.Join(t.TempDir(), "redirected"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	for _, opts := range []displayOptions{displayFor(f), displayFor(writer), displayFor(new(bytes.Buffer))} {
		if opts != (displayOptions{}) {
			t.Fatalf("redirected output got terminal options: %+v", opts)
		}
	}
}

func TestRenderTerminalWidths(t *testing.T) {
	e := endpoint{scheme: "https", host: "example.test", port: "443"}
	r := report{verdict: fail, strict: attempt{offer: tlsHybrid, outcome: mismatch}, diagnostic: &attempt{
		kex: "X25519", cipher: "TLS_AES_128_GCM_SHA256", identityState: "verified", outcome: success,
	}}
	var table bytes.Buffer
	render(&table, e, r, displayOptions{})
	tableWidth := 0
	for _, line := range strings.Split(table.String(), "\n") {
		tableWidth = max(tableWidth, len(line))
	}
	for _, width := range []int{1, 9, 24, 40, 80, tableWidth - 1, tableWidth, tableWidth + 1} {
		t.Run(strconv.Itoa(width), func(t *testing.T) {
			var plain, colored bytes.Buffer
			render(&plain, e, r, displayOptions{width: width})
			render(&colored, e, r, displayOptions{width: width, color: true})
			for _, line := range strings.Split(plain.String(), "\n") {
				if len(line) > width {
					t.Fatalf("line exceeds width %d: %q", width, line)
				}
			}
			if withoutReportStyles(colored.String()) != plain.String() || !strings.Contains(colored.String(), "\x1b[31m") {
				t.Fatal("colour changed the text layout or dropped the verdict style")
			}
			if (plain.String() == table.String()) != (width >= tableWidth) {
				t.Fatalf("wrong layout for width %d; table width is %d", width, tableWidth)
			}
			if width >= 40 && width < tableWidth {
				if !strings.Contains(colored.String(), "\x1b[1mStrict\x1b[0m\n  \x1b[1mVerdict:\x1b[0m \x1b[31mFAIL\x1b[0m") {
					t.Error("list did not style the heading, key and verdict separately")
				}
				for _, want := range []string{"Strict\n  Verdict: FAIL", "Diagnostic\n  Time (UTC):", "Negotiated KEX: X25519", "Signature scheme: unavailable"} {
					if !strings.Contains(plain.String(), want) {
						t.Errorf("list omitted %q: %s", want, &plain)
					}
				}
			}
		})
	}
}

func TestRenderDiagnosticPeerEvidence(t *testing.T) {
	e := endpoint{scheme: "ssh", host: "example.test", port: "22"}
	r := report{verdict: fail, strict: attempt{outcome: mismatch}, diagnostic: &attempt{
		outcome: success, peerDetails: []evidenceField{
			{"Peer algorithm advertisements", ""},
			{"SSH server identification", "SSH-2.0-example\x1b\r\n"},
			{"Fingerprint", strings.Repeat("a", 300)},
		},
	}}
	for _, width := range []int{0, 40, 240} {
		t.Run(strconv.Itoa(width), func(t *testing.T) {
			var out bytes.Buffer
			render(&out, e, r, displayOptions{width: width})
			text := out.String()
			if strings.ContainsAny(text, "\x1b\r") || !strings.Contains(text, `SSH-2.0-example\x1b\r\n`) ||
				!strings.Contains(strings.Join(strings.Fields(text), " "), "Peer algorithm advertisements: unavailable") {
				t.Fatalf("wrong or unsanitized supplemental evidence: %q", text)
			}
			if width > 0 {
				var colored bytes.Buffer
				render(&colored, e, r, displayOptions{width: width, color: true})
				title := "Peer evidence:"
				if width == 240 {
					title = "Diagnostic peer evidence:"
				}
				if withoutReportStyles(colored.String()) != text ||
					!strings.Contains(colored.String(), "\x1b[1m"+title+"\x1b[0m") ||
					!strings.Contains(colored.String(), "\x1b[1mFingerprint:\x1b[0m\n") {
					t.Errorf("wrong styling for supplemental evidence: %q", &colored)
				}
				for _, line := range strings.Split(text, "\n") {
					if len(line) > width {
						t.Errorf("line exceeds width %d: %q", width, line)
					}
				}
			}
		})
	}
}

func TestLongTargetFallsBackToList(t *testing.T) {
	e := endpoint{scheme: "ssh", host: strings.Repeat("a", 240) + ".test", port: "22"}
	r := report{verdict: inconclusive, strict: attempt{outcome: transport}}
	const width = 200 // The table fits but the target heading does not.
	var out bytes.Buffer
	render(&out, e, r, displayOptions{width: width})
	if !strings.HasPrefix(out.String(), "Target:\n") || !strings.Contains(out.String(), "\nStrict\n") {
		t.Fatalf("expected list for oversized target: %s", &out)
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if len(line) > width {
			t.Fatalf("line exceeds width %d: %q", width, line)
		}
	}
}
