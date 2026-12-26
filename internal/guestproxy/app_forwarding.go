package guestproxy

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

func ingressScheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

// RewriteAppForwarding replaces client metadata with the actual ingress
// authority, treating an empty pinnedHost as no pin.
func RewriteAppForwarding(out, in *http.Request, pinnedHost string) {
	RewriteAppForwardingPinned(out, in, pinnedHost, pinnedHost != "")
}

// RewriteAppForwardingPinned accepts a pin even when the public Host was empty.
// Only an authenticated relay may supply a pin and use the accompanying
// forwarding values installed by the gateway.
func RewriteAppForwardingPinned(out, in *http.Request, pinnedHost string, hasPinned bool) {
	host, scheme := in.Host, ingressScheme(in)
	var peer string
	if hasPinned {
		host = pinnedHost
		scheme = in.Header.Get("X-Forwarded-Proto")
		peer = in.Header.Get("X-Forwarded-For")
	} else if ip, _, err := net.SplitHostPort(in.RemoteAddr); err == nil {
		peer = ip
	} else {
		peer = in.RemoteAddr
	}
	out.Host = host
	if out.Header == nil {
		out.Header = make(http.Header, 3)
	}
	stripForwardingFields(out.Header)
	stripForwardingFields(out.Trailer)
	if addr, err := netip.ParseAddr(peer); err == nil {
		out.Header.Set("X-Forwarded-For", addr.WithZone("").String())
	}
	out.Header.Set("X-Forwarded-Host", host)
	if scheme == "https" || scheme == "http" {
		out.Header.Set("X-Forwarded-Proto", scheme)
	}
}

func stripForwardingFields(h http.Header) {
	const prefix = "X-Forwarded-"
	for key := range h {
		if strings.EqualFold(key, "Forwarded") || len(key) >= len(prefix) && strings.EqualFold(key[:len(prefix)], prefix) {
			delete(h, key)
		}
	}
}
