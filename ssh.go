package main

const sshHybrid = "mlkem768x25519-sha256"

func sshOffer(strict bool) string {
	if strict {
		return sshHybrid
	}
	return "libssh default KEX"
}

type sshTrust struct {
	user, global string // Empty paths use the backend's standard known_hosts files.
}
