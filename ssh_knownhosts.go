//go:build cgo && unix

package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func verifySSHHost(authority string, remote net.Addr, key ssh.PublicKey, trust sshTrust) (outcome, string) {
	if trust.user == "" {
		if home, err := os.UserHomeDir(); err == nil {
			trust.user = filepath.Join(home, ".ssh", "known_hosts")
		}
	}
	if trust.global == "" {
		trust.global = "/etc/ssh/ssh_known_hosts"
	}
	var files []string
	for _, path := range []string{trust.user, trust.global} {
		if path == "" {
			continue
		}
		info, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() {
			return identity, "known_hosts verification error"
		}
		files = append(files, path)
	}
	verify, err := knownhosts.New(files...)
	if err != nil {
		return identity, "known_hosts verification error"
	}
	var changed *knownhosts.KeyError
	var revoked *knownhosts.RevokedError
	err = verify(authority, remote, key)
	switch {
	case err == nil:
		return success, "verified"
	case errors.As(err, &revoked):
		return identity, "revoked host key"
	case errors.As(err, &changed):
		if len(changed.Want) == 0 {
			return identity, "unknown host key"
		}
		return identity, "changed host key"
	default:
		return identity, "known_hosts verification error"
	}
}
