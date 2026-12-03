package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestParseEndpoint(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"https://example.org:8443/path?token=secret#ignored", "example.org:8443"},
		{"https://example.org/", "example.org:443"},
		{"ssh://example.org", "example.org:22"},
		{"ssh://[::1]:00222", "[::1]:222"},
		{"https://[::1]", "[::1]:443"},
		{"https:///missing", ""}, {"https://:443", ""}, {"ssh:opaque", ""},
		{"https://host:", ""}, {"https://host:0", ""}, {"ssh://host:65536", ""},
		{"ssh://host:bad", ""}, {"ssh://[foo]", ""}, {"ssh://::1", ""},
		{"https://user:secret@example.org", ""}, {"ftp://example.org", ""},
	} {
		e, err := parseEndpoint(tc.input)
		if tc.want == "" {
			if err == nil {
				t.Errorf("parseEndpoint(%q) accepted invalid input", tc.input)
			}
			continue
		}
		if err != nil || e.authority() != tc.want {
			t.Errorf("parseEndpoint(%q) = %q, %v; want %q", tc.input, e.authority(), err, tc.want)
		}
	}
}

func TestUsageDoesNotEchoInput(t *testing.T) {
	for _, arg := range []string{"https://user:secret@example.org", "ssh://host:secret", "invalid%secret"} {
		var out, errOut bytes.Buffer
		if status := run([]string{arg}, &out, &errOut); status != 2 || out.Len() != 0 || strings.Contains(errOut.String(), "secret") {
			t.Errorf("status %d, stdout %q, stderr %q", status, &out, &errOut)
		}
	}
}
