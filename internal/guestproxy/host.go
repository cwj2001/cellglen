package guestproxy

import (
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
)

// NormalizeSandboxDomain accepts a DNS suffix, never a URL or an IP address.
// The empty suffix disables Host routing.
func NormalizeSandboxDomain(domain string) (string, error) {
	if domain == "" {
		return "", nil
	}
	if _, err := netip.ParseAddr(domain); err == nil || len(domain) > 253 {
		return "", errors.New("invalid sandboxDomain")
	}
	for label := range strings.SplitSeq(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid sandboxDomain")
		}
		for i := range len(label) {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return "", errors.New("invalid sandboxDomain")
			}
		}
	}
	return strings.ToLower(domain), nil
}

// ParseSandboxHost preserves the case of the execution ID. Only the configured
// DNS suffix is case insensitive; the optional listener port is not a selector.
func ParseSandboxHost(rawHost, domain string) (int, string, bool) {
	if domain == "" || rawHost == "" || rawHost[0] == '[' {
		return 0, "", false
	}
	host, listener, hasPort := strings.Cut(rawHost, ":")
	if hasPort && parseStrictPort(listener) == 0 {
		return 0, "", false
	}
	host = strings.TrimSuffix(host, ".")
	prefix, suffix, ok := strings.Cut(host, ".")
	if !ok || len(suffix) != len(domain) || !strings.EqualFold(suffix, domain) {
		return 0, "", false
	}
	portText, id, ok := strings.Cut(prefix, "-")
	port := parseStrictPort(portText)
	if !ok || port == 0 || !isValidIdentifier(id) {
		return 0, "", false
	}
	return port, id, true
}

func HasHostSelection(r *http.Request, domain string) bool {
	if r == nil || domain == "" {
		return false
	}
	_, _, ok := ParseSandboxHost(r.Host, domain)
	return ok
}

// NormalizePublicAppPorts takes an immutable copy of the operator opt-in.
func NormalizePublicAppPorts(ports []int) ([]int, error) {
	if len(ports) == 0 {
		return nil, nil
	}
	ports = slices.Clone(ports)
	slices.Sort(ports)
	for i, port := range ports {
		if port < 1 || port > 65535 || port == core.EnvdPort || i > 0 && port == ports[i-1] {
			return nil, errors.New("publicAppPorts must contain distinct application ports in 1..65535, excluding envd")
		}
	}
	return ports, nil
}
