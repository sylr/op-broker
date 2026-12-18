package api

import (
	"net/netip"
	"regexp"
	"strings"

	"tailscale.com/util/dnsname"
)

// PrivatePrefix separates the HTTPS-only API from older servers.
const PrivatePrefix = "/private"

var stableID = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func ValidNodeID(id string) bool { return stableID.MatchString(id) }

func ValidServerName(name string) bool {
	_, err := netip.ParseAddr(name)
	return err != nil && strings.Contains(name, ".") && !strings.HasSuffix(name, ".") && dnsname.ValidHostname(name) == nil
}
