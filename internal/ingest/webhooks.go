package ingest

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// errDestination is a webhook address that is neither public nor in a
// network the operator allows.
var errDestination = errors.New("not a public address; --webhook-allow can allow its network")

// webhookClient is the default client of the webhooks. It posts directly,
// not through a proxy of the environment, which would hide the address
// posted to; it follows no redirect, since a redirect would post the alert
// to a destination the rule does not name; and it connects only to public
// unicast addresses and to the networks of allow. The address is checked
// on each connection, after name resolution, so that a name that resolves
// to a private address is refused too.
func webhookClient(allow []netip.Prefix) *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		return checkDestination(address, allow)
	}}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{DialContext: d.DialContext, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 5 * time.Second,
			MaxIdleConns: webhookPosts, IdleConnTimeout: 90 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// checkDestination accepts a dialed address (IP and port) that is public
// or in one of the allowed networks.
func checkDestination(address string, allow []netip.Prefix) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("webhook address %q: %w", address, err)
	}
	a := ap.Addr().Unmap().WithZone("")
	if publicAddr(a) {
		return nil
	}
	for _, p := range allow {
		if p.Contains(a) {
			return nil
		}
	}
	return fmt.Errorf("%s is %w", a, errDestination)
}

// nonPublic are the global unicast ranges that are no public destination:
// "this network", the shared address space (carrier NAT, where some clouds
// put their metadata services), IETF protocol assignments, benchmarking,
// the reserved range, the NAT64 and 6to4 prefixes (they embed an IPv4
// address, which may be a private one) and the deprecated IPv6 site-local
// range.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fec0::/10"),
}

// publicAddr reports an address that a webhook may reach without the
// operator's leave: global unicast, not private (RFC 1918, RFC 4193) and
// not in nonPublic. Loopback, link-local (and with it the cloud metadata
// address 169.254.169.254), multicast and unspecified addresses are not
// global unicast.
func publicAddr(a netip.Addr) bool {
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// ParseNets reads a comma-separated list of networks, each a CIDR prefix
// or a single address, the value of --webhook-allow. An empty list is
// none. IPv4 networks are written in their IPv4 form: the addresses
// checked are unmapped.
func ParseNets(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for f := range strings.SplitSeq(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		var p netip.Prefix
		var err error
		if strings.Contains(f, "/") {
			p, err = netip.ParsePrefix(f) // refuses a zone
		} else {
			var a netip.Addr
			if a, err = netip.ParseAddr(f); err == nil && a.Zone() != "" {
				err = errors.New("a network has no zone")
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		switch {
		case err != nil:
			return nil, fmt.Errorf("network %q: %w", f, err)
		case p.Addr().Is4In6():
			return nil, fmt.Errorf("network %q: write an IPv4 network in its IPv4 form", f)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}
