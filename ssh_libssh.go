//go:build cgo && unix

package main

/*
#cgo pkg-config: libssh
#include <stdbool.h>
#include <stdlib.h>
#include <libssh/libssh.h>

#if LIBSSH_VERSION_INT < SSH_VERSION_INT(0, 12, 2)
#error pqping requires libssh 0.12.2 or later
#endif

static int probe_library_ok(void) {
    return ssh_version(SSH_VERSION_INT(0, 12, 2)) != NULL;
}

static int probe_options(ssh_session s, const char *host,
                         unsigned int port, long timeout_ms) {
    bool process_config = false;
    long seconds = timeout_ms / 1000;
    long useconds = (timeout_ms % 1000) * 1000;
    // Match libssh's modern non-FIPS defaults without inheriting CBC or
    // SHA-1 MACs from a different provider policy. KEX remains independent.
    const char *ciphers = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,"
                          "aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr";
    const char *macs = "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,"
                       "hmac-sha2-256,hmac-sha2-512";
    return ssh_options_set(s, SSH_OPTIONS_PROCESS_CONFIG, &process_config) != SSH_OK ||
           ssh_options_set(s, SSH_OPTIONS_CIPHERS_C_S, ciphers) != SSH_OK ||
           ssh_options_set(s, SSH_OPTIONS_CIPHERS_S_C, ciphers) != SSH_OK ||
           ssh_options_set(s, SSH_OPTIONS_HMAC_C_S, macs) != SSH_OK ||
           ssh_options_set(s, SSH_OPTIONS_HMAC_S_C, macs) != SSH_OK ||
           ssh_options_set(s, SSH_OPTIONS_HOST, host) != SSH_OK ||
           ssh_options_set(s, SSH_OPTIONS_KNOWNHOSTS, "/dev/null") != SSH_OK ||
           ssh_options_set(s, SSH_OPTIONS_GLOBAL_KNOWNHOSTS, "/dev/null") != SSH_OK ||
           ssh_options_set(s, SSH_OPTIONS_PORT, &port) != SSH_OK ||
           ssh_options_set(s, SSH_OPTIONS_TIMEOUT, &seconds) != SSH_OK ||
           ssh_options_set(s, SSH_OPTIONS_TIMEOUT_USEC, &useconds) != SSH_OK;
}
*/
import "C"

import (
	"context"
	"encoding/base64"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/crypto/ssh"
)

const sshSupported = true

func probeSSH(ctx context.Context, e endpoint, address string, strict bool, trust sshTrust) (a attempt) {
	a = attempt{when: time.Now(), offer: sshOffer(strict), outcome: localPolicy}
	var s C.ssh_session
	var key ssh.PublicKey
	connected := false
	defer func() {
		if !strict {
			a.peerDetails = sshPeerDetails(address, s, connected, key)
		}
		if s != nil {
			if connected {
				C.ssh_disconnect(s)
			}
			C.ssh_free(s)
		}
	}()
	if C.probe_library_ok() == 0 {
		return a
	}
	s = C.ssh_new()
	if s == nil {
		return a
	}
	setString := func(option C.enum_ssh_options_e, value string) bool {
		v := C.CString(value)
		defer C.free(unsafe.Pointer(v))
		return C.ssh_options_set(s, option, unsafe.Pointer(v)) == C.SSH_OK
	}
	if strict && !setString(C.SSH_OPTIONS_KEY_EXCHANGE, sshHybrid) {
		return a
	}
	ctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	ip, number, err := net.SplitHostPort(address)
	if err != nil {
		return a
	}
	remoteIP, err := netip.ParseAddr(ip)
	if err != nil {
		return a // Never let libssh resolve the supplied target again.
	}
	host := C.CString(ip)
	defer C.free(unsafe.Pointer(host))
	port, err := strconv.ParseUint(number, 10, 16)
	if err != nil || port == 0 || number != e.port {
		return a
	}
	deadline, _ := ctx.Deadline()
	remaining := time.Until(deadline)
	if remaining <= 0 || ctx.Err() != nil {
		a.outcome = timedOut
		return a
	}
	if C.probe_options(s, host, C.uint(port), C.long(remaining.Milliseconds()+1)) != 0 {
		return a
	}
	if C.ssh_connect(s) != C.SSH_OK {
		msg := C.GoString(C.ssh_get_error(unsafe.Pointer(s)))
		switch {
		case ctx.Err() != nil || !time.Now().Before(deadline) || strings.HasPrefix(msg, "Timeout connecting to "):
			a.outcome = timedOut
		// A host-key algorithm mismatch is not KEX evidence. If libssh's
		// wording changes, leave unrecognised failures inconclusive.
		case strings.HasPrefix(msg, "kex error : no match for method kex algos:"):
			a.outcome = mismatch
		case strings.HasPrefix(msg, "kex error : no match for method "):
			a.outcome = rejection
		default:
			a.outcome = transport
		}
		return a
	}
	connected = true
	a.protocol = "SSH 2.0"
	a.kex = C.GoString(C.ssh_get_kex_algo(s))
	in, out := C.GoString(C.ssh_get_cipher_in(s)), C.GoString(C.ssh_get_cipher_out(s))
	a.cipher = in
	if in != out {
		a.cipher = "in=" + in + ", out=" + out
	}
	key = serverPublicKey(s)
	if key == nil {
		a.outcome, a.identityState = identity, "host key unavailable"
		return a
	}
	a.authAlgorithm = key.Type()
	if !permittedSSHHostKey(key) {
		a.outcome, a.identityState = identity, "key policy rejected"
		return a
	}
	peer := &net.TCPAddr{IP: remoteIP.AsSlice(), Port: int(port), Zone: remoteIP.Zone()}
	a.outcome, a.identityState = verifySSHHost(e.authority(), peer, key, trust)
	if ctx.Err() != nil || !time.Now().Before(deadline) {
		a.outcome = timedOut
	}
	return a
}

// The SSH handshake checks the host signature. Also check the strength of
// keys in the known_hosts verification path, including any host certificate CA.
func permittedSSHHostKey(key ssh.PublicKey) bool {
	if cert, ok := key.(*ssh.Certificate); ok {
		if cert.Signature == nil || !permittedSSHRawKey(cert.SignatureKey) {
			return false
		}
		switch cert.Signature.Format {
		case ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512,
			ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
			ssh.KeyAlgoED25519, ssh.KeyAlgoSKECDSA256, ssh.KeyAlgoSKED25519:
			key = cert.Key
		default:
			return false
		}
	}
	return permittedSSHRawKey(key)
}

func permittedSSHRawKey(key ssh.PublicKey) bool {
	publicKey, ok := key.(ssh.CryptoPublicKey)
	return ok && permittedPeerPublicKey(publicKey.CryptoPublicKey())
}

func sshPeerDetails(address string, session C.ssh_session, connected bool, key ssh.PublicKey) []evidenceField {
	var ident, fingerprint, inboundMAC, outboundMAC, gssKEX string
	if session != nil {
		// The optional free-form comment is not needed for diagnosis.
		ident, _, _ = strings.Cut(C.GoString(C.ssh_get_serverbanner(session)), " ")
	}
	if connected {
		inboundMAC = C.GoString(C.ssh_get_hmac_in(session))
		outboundMAC = C.GoString(C.ssh_get_hmac_out(session))
		gssKEX = observedFlag(true, bool(C.ssh_session_kex_is_gss(session)))
	}
	if key != nil {
		fingerprint = ssh.FingerprintSHA256(key)
	}
	return []evidenceField{
		{"Dial address", address},
		{"Peer algorithm advertisements", ""},
		{"SSH server identification", ident},
		{"Presented host key fingerprint", fingerprint},
		{"Negotiated inbound MAC", inboundMAC},
		{"Negotiated outbound MAC", outboundMAC},
		{"GSSAPI key exchange", gssKEX},
	}
}

func serverPublicKey(session C.ssh_session) ssh.PublicKey {
	var key C.ssh_key
	if C.ssh_get_server_publickey(session, &key) != C.SSH_OK {
		return nil
	}
	defer C.ssh_key_free(key)
	var value *C.char
	if C.ssh_pki_export_pubkey_base64(key, &value) != C.SSH_OK {
		return nil
	}
	defer C.ssh_string_free_char(value)
	blob, err := base64.StdEncoding.DecodeString(C.GoString(value))
	if err != nil {
		return nil
	}
	pub, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return nil
	}
	return pub
}
