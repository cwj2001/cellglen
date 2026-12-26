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
// authority. Only an authenticated relay may supply a pinned public host and
// use the forwarding values the gateway installed alongside it.
func RewriteAppForwarding(out, in *http.Request, pinnedHost string) {
	host, scheme := in.Host, ingressScheme(in)
	var peer string
	if pinnedHost != "" {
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
