package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"time"
)

const attemptTimeout = 5 * time.Second

type outcome string

const (
	success     outcome = "verified"
	identity    outcome = "identity not verified"
	mismatch    outcome = "no common key exchange"
	rejection   outcome = "negotiation rejected"
	timedOut    outcome = "timeout"
	transport   outcome = "transport error"
	localPolicy outcome = "local policy unavailable"
)

type evidenceField struct {
	label, value string
}

type attempt struct {
	when                         time.Time
	offer, protocol, kex, cipher string
	authAlgorithm, identityState string
	outcome                      outcome
	peerDetails                  []evidenceField
}

type report struct {
	strict     attempt
	diagnostic *attempt
	verdict    string
}

const (
	pass         = "PASS"
	fail         = "FAIL"
	inconclusive = "INCONCLUSIVE"
)

func resolveAddress(ctx context.Context, e endpoint) (string, error) {
	if ip, err := netip.ParseAddr(e.host); err == nil {
		return net.JoinHostPort(ip.String(), e.port), nil
	}
	ctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", e.host)
	if err != nil {
		return "", err
	}
	if len(ips) == 0 {
		return "", errors.New("no addresses")
	}
	return net.JoinHostPort(ips[0].String(), e.port), nil
}

func strictOffer(e endpoint) string {
	if e.scheme == "ssh" {
		return sshHybrid
	}
	return tlsHybrid
}

// collectEvidence never resolves again or retries anything except a negotiation rejection.
func collectEvidence(ctx context.Context, e endpoint, resolve func(context.Context, endpoint) (string, error),
	probe func(context.Context, endpoint, string, bool) attempt) report {
	r := report{verdict: inconclusive}
	address, err := resolve(ctx, e)
	if err != nil {
		r.strict = attempt{when: time.Now(), offer: strictOffer(e), outcome: networkOutcome(err)}
		return r
	}
	r.strict = probe(ctx, e, address, true)
	switch r.strict.outcome {
	case success:
		if r.strict.kex == strictOffer(e) && r.strict.identityState == "verified" {
			r.verdict = pass
		}
	case mismatch, rejection:
		diagnostic := probe(ctx, e, address, false)
		r.diagnostic = &diagnostic
		if r.strict.outcome == mismatch || (e.scheme == "https" && tlsClassicalEvidence(diagnostic)) {
			r.verdict = fail
		}
	}
	return r
}

func tlsClassicalEvidence(a attempt) bool {
	if a.outcome != success || a.identityState != "verified" || a.protocol != "TLS 1.3" {
		return false
	}
	switch a.kex {
	case tls.X25519.String(), tls.CurveP256.String(), tls.CurveP384.String(), tls.CurveP521.String():
		return true
	default:
		return false
	}
}
