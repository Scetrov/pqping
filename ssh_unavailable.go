//go:build !cgo || !unix

package main

import (
	"context"
	"time"
)

const sshSupported = false

func probeSSH(_ context.Context, _ endpoint, _ string, strict bool, _ sshTrust) attempt {
	return attempt{when: time.Now(), offer: sshOffer(strict), outcome: localPolicy}
}
