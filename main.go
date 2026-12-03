package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
)

type endpoint struct {
	scheme string
	host   string
	port   string
}

func (e endpoint) authority() string { return net.JoinHostPort(e.host, e.port) }

func parseEndpoint(input string) (endpoint, error) {
	u, err := url.Parse(input)
	if err != nil || u.Opaque != "" || u.User != nil || u.Host == "" {
		return endpoint{}, errors.New("expected an HTTPS or SSH URI without user information")
	}
	var port string
	switch u.Scheme {
	case "https":
		port = "443"
	case "ssh":
		port = "22"
	default:
		return endpoint{}, errors.New("unsupported URI scheme; use https or ssh")
	}
	host := u.Hostname()
	_, ipErr := netip.ParseAddr(host)
	if host == "" || (strings.HasPrefix(u.Host, "[") && (ipErr != nil || !strings.Contains(host, ":"))) ||
		(!strings.HasPrefix(u.Host, "[") && strings.Contains(host, ":")) {
		return endpoint{}, errors.New("invalid URI host")
	}
	if explicit := u.Port(); explicit != "" {
		n, err := strconv.ParseUint(explicit, 10, 16)
		if err != nil || n == 0 {
			return endpoint{}, errors.New("invalid URI port")
		}
		port = strconv.FormatUint(n, 10)
	} else if strings.HasSuffix(u.Host, ":") {
		return endpoint{}, errors.New("invalid URI port")
	}
	return endpoint{u.Scheme, host, port}, nil
}

func run(args []string, out, errOut io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(errOut, "usage: pqping <https://host[:port] | ssh://host[:port]>")
		return 2
	}
	e, err := parseEndpoint(args[0])
	if err != nil {
		fmt.Fprintln(errOut, "pqping:", err)
		return 2
	}
	r := probeEndpoint(context.Background(), e)
	render(out, e, r, displayFor(out))
	switch r.verdict {
	case pass:
		return 0
	case fail:
		return 1
	default:
		return 3
	}
}

func probeEndpoint(ctx context.Context, e endpoint) report {
	if e.scheme == "ssh" && !sshSupported {
		return report{strict: probeSSH(ctx, e, "", true, sshTrust{}), verdict: inconclusive}
	}
	return collectEvidence(ctx, e, resolveAddress, func(ctx context.Context, e endpoint, address string, strict bool) attempt {
		if e.scheme == "ssh" {
			return probeSSH(ctx, e, address, strict, sshTrust{})
		}
		return probeTLS(ctx, e, address, strict, nil)
	})
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
