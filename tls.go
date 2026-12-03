package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"
)

const tlsHybrid = "X25519MLKEM768"

var errTLSPeerKeyPolicy = errors.New("no verified certificate chain meets the TLS peer key policy")

func permittedPeerPublicKey(publicKey any) bool {
	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		return key.N.BitLen() >= 2048
	case *ecdsa.PublicKey:
		return key.Curve.Params().BitSize >= 224
	case ed25519.PublicKey:
		return len(key) == ed25519.PublicKeySize
	default:
		return false
	}
}

// This supplements Go's hostname and trust-root checks rather than replacing
// them. An alternate chain may be used only if Go verified that chain too.
func verifyTLSPeerKeys(state tls.ConnectionState) error {
	for _, chain := range state.VerifiedChains {
		if len(chain) == 0 {
			continue
		}
		permitted := true
		for _, cert := range chain {
			if !permittedPeerPublicKey(cert.PublicKey) {
				permitted = false
				break
			}
		}
		if permitted {
			return nil
		}
	}
	return errTLSPeerKeyPolicy
}

func probeTLS(ctx context.Context, e endpoint, address string, strict bool, roots *x509.CertPool) (a attempt) {
	a = attempt{when: time.Now(), offer: "Go TLS 1.3 default groups"}
	var state tls.ConnectionState
	if !strict {
		defer func() { a.peerDetails = tlsPeerDetails(address, state) }()
	}
	host := e.host
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() != "" {
		host = ip.WithZone("").String()
	}
	cfg := &tls.Config{
		ServerName: host, RootCAs: roots,
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		SessionTicketsDisabled: true,
		VerifyConnection:       verifyTLSPeerKeys,
	}
	if strict {
		a.offer = tlsHybrid
		cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	ctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	var dialer net.Dialer
	raw, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		a.outcome = networkOutcome(err)
		return a
	}
	defer raw.Close()
	conn := tls.Client(raw, cfg)
	err = conn.HandshakeContext(ctx)
	state = conn.ConnectionState()
	if err != nil {
		var certErr *tls.CertificateVerificationError
		var peerErr *net.OpError
		switch {
		case errors.Is(err, errTLSPeerKeyPolicy):
			a.outcome, a.identityState = identity, "key policy rejected"
		case errors.As(err, &certErr):
			state.PeerCertificates = certErr.UnverifiedCertificates
			a.outcome, a.identityState = identity, "untrusted"
		case err.Error() == "tls: no supported key exchange methods (CurveIDs)":
			a.outcome = localPolicy
		case errors.As(err, &peerErr) && peerErr.Op == "remote error":
			a.outcome = rejection
		default:
			a.outcome = networkOutcome(err)
		}
		return a
	}
	a.protocol = tls.VersionName(state.Version)
	if state.CurveID != 0 {
		a.kex = state.CurveID.String()
	}
	a.cipher = tls.CipherSuiteName(state.CipherSuite)
	if !state.HandshakeComplete || state.DidResume || len(state.VerifiedChains) == 0 {
		a.outcome = transport
		return a
	}
	a.outcome, a.identityState = success, "verified"
	return a
}

func tlsPeerDetails(address string, state tls.ConnectionState) []evidenceField {
	var fingerprint, keyAlgorithm, certSignature, validFrom, validUntil, certCount, sctCount string
	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		fingerprint = fmt.Sprintf("%x", sha256.Sum256(leaf.Raw))
		keyAlgorithm = leaf.PublicKeyAlgorithm.String()
		certSignature = leaf.SignatureAlgorithm.String()
		validFrom = leaf.NotBefore.UTC().Format(time.RFC3339)
		validUntil = leaf.NotAfter.UTC().Format(time.RFC3339)
		certCount = strconv.Itoa(len(state.PeerCertificates))
	}
	if state.HandshakeComplete || len(state.SignedCertificateTimestamps) > 0 {
		sctCount = strconv.Itoa(len(state.SignedCertificateTimestamps))
	}
	return []evidenceField{
		{"Dial address", address},
		{"Peer algorithm advertisements", ""},
		{"Presented leaf SHA-256", fingerprint},
		{"Leaf public key algorithm", keyAlgorithm},
		{"Leaf certificate signature", certSignature},
		{"Leaf valid from (UTC)", validFrom},
		{"Leaf valid until (UTC)", validUntil},
		{"Presented certificate count", certCount},
		{"Negotiated ALPN", state.NegotiatedProtocol},
		{"Session resumed", observedFlag(state.HandshakeComplete, state.DidResume)},
		{"ECH accepted", observedFlag(state.HandshakeComplete, state.ECHAccepted)},
		{"TLS HelloRetryRequest received", observedFlag(state.HandshakeComplete, state.HelloRetryRequest)},
		{"Stapled OCSP response received", observedFlag(state.HandshakeComplete, len(state.OCSPResponse) > 0)},
		{"Received SCT count", sctCount},
	}
}

// Positive signals can be observed before a completed handshake; absence can only
// be inferred once the handshake has finished.
func observedFlag(complete, present bool) string {
	if present {
		return "yes"
	}
	if complete {
		return "no"
	}
	return ""
}

func networkOutcome(err error) outcome {
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return timedOut
	}
	return transport
}
