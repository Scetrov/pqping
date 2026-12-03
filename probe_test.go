package main

import (
	"context"
	"crypto/tls"
	"net"
	"reflect"
	"testing"
	"time"
)

func detailValues(a attempt) map[string]string {
	values := make(map[string]string, len(a.peerDetails))
	for _, d := range a.peerDetails {
		values[d.label] = d.value
	}
	return values
}

func TestCollectEvidence(t *testing.T) {
	tlsClassical := attempt{outcome: success, protocol: "TLS 1.3", kex: tls.X25519.String(), identityState: "verified"}
	tlsApproved := attempt{outcome: success, protocol: "TLS 1.3", kex: tlsHybrid, identityState: "verified"}
	for _, tc := range []struct {
		name, scheme, verdict string
		strict, fallback      attempt
		calls                 int
	}{
		{"positive", "https", pass, tlsApproved, attempt{}, 1},
		{"wrong strict KEX", "https", inconclusive, tlsClassical, attempt{}, 1},
		{"local KEX unavailable", "ssh", inconclusive, attempt{outcome: localPolicy}, attempt{}, 1},
		{"timeout", "https", inconclusive, attempt{outcome: timedOut}, attempt{}, 1},
		{"bad identity", "https", inconclusive, attempt{outcome: identity}, attempt{}, 1},
		{"ambiguous alert", "https", inconclusive, attempt{outcome: rejection}, attempt{outcome: transport}, 2},
		{"diagnostic hybrid cannot pass", "https", inconclusive, attempt{outcome: rejection}, tlsApproved, 2},
		{"controlled classical fallback", "https", fail, attempt{outcome: rejection}, tlsClassical, 2},
		{"explicit mismatch", "ssh", fail, attempt{outcome: mismatch}, attempt{outcome: timedOut}, 2},
		{"SSH unrelated rejection", "ssh", inconclusive, attempt{outcome: rejection}, attempt{outcome: success, kex: "curve25519-sha256", identityState: "verified"}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := endpoint{tc.scheme, "fixture.invalid", "1234"}
			const addr = "127.0.0.1:1234"
			calls, resolutions := 0, 0
			r := collectEvidence(context.Background(), e, func(_ context.Context, target endpoint) (string, error) {
				resolutions++
				if target != e {
					t.Fatal("resolver received different endpoint")
				}
				return addr, nil
			}, func(_ context.Context, target endpoint, address string, strict bool) attempt {
				calls++
				if target != e || address != addr || strict != (calls == 1) || calls > tc.calls {
					t.Fatalf("unexpected attempt %d to %+v (%q), strict=%v", calls, target, address, strict)
				}
				if strict {
					return tc.strict
				}
				return tc.fallback
			})
			if calls != tc.calls || resolutions != 1 || !reflect.DeepEqual(r.strict, tc.strict) || r.verdict != tc.verdict {
				t.Fatalf("%+v, %d attempts, %d resolutions", r, calls, resolutions)
			}
			if r.diagnostic == nil && calls == 2 || r.diagnostic != nil && (calls != 2 || !reflect.DeepEqual(*r.diagnostic, tc.fallback)) {
				t.Fatalf("wrong diagnostic evidence: %+v", r.diagnostic)
			}
		})
	}
}

func TestTLSHandshakeDeadline(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	// Leave the connection in the listener's backlog; no peer handshake can arrive.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	a := probeTLS(ctx, endpoint{host: "localhost"}, l.Addr().String(), true, nil)
	if a.outcome != timedOut {
		t.Fatalf("got %+v; want timeout", a)
	}
}
