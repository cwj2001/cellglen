package guestproxy

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
)

func connectionUpgrade(header http.Header) bool {
	return connectionHasToken(header, "upgrade")
}

func connectionHasToken(header http.Header, want string) bool {
	for _, value := range header["Connection"] {
		for token := range strings.SplitSeq(value, ",") {
			if strings.EqualFold(strings.TrimSpace(token), want) {
				return true
			}
		}
	}
	return false
}

// HasUpgradeIntent includes malformed or empty upgrade headers.
func HasUpgradeIntent(r *http.Request) bool {
	_, upgrade := r.Header["Upgrade"]
	return upgrade || connectionUpgrade(r.Header)
}

// IsValidWebSocketUpgrade checks the RFC 6455 handshake and, when present,
// requires an Origin matching the request Host and scheme. It trusts no relay metadata.
func IsValidWebSocketUpgrade(r *http.Request) bool {
	if !validWebSocketHandshake(r) {
		return false
	}
	origin, valid := webSocketOrigin(r)
	return valid && ValidateWebSocketOriginWithDomain(origin, nil, r.Host, "", webSocketRequestScheme(r)) == nil
}

// A pinned client also inspects outbound requests before sending them. Only
// there does URL.Scheme describe the connection rather than an absolute-form
// request-target supplied by an untrusted HTTP client.
func webSocketRequestScheme(r *http.Request) string {
	if r.RequestURI == "" && r.URL != nil && r.URL.Scheme == "https" {
		return "https"
	}
	return ingressScheme(r)
}

func validWebSocketHandshake(r *http.Request) bool {
	if r == nil || r.Method != http.MethodGet || r.ContentLength > 0 || len(r.TransferEncoding) != 0 ||
		r.ContentLength < 0 && r.Body != nil && r.Body != http.NoBody ||
		!strings.EqualFold(singleHeader(r.Header["Upgrade"]), "websocket") || !connectionUpgrade(r.Header) ||
		singleHeader(r.Header["Sec-Websocket-Version"]) != "13" {
		return false
	}
	key := singleHeader(r.Header["Sec-Websocket-Key"])
	if len(key) != base64.StdEncoding.EncodedLen(16) {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(key)
	return err == nil && len(decoded) == 16
}

func webSocketOrigin(r *http.Request) (string, bool) {
	origin, present := strictHeader(r.Header, "Origin")
	// ReverseProxy drops headers nominated by Connection before rewriting.
	return origin, !present || origin != "" && !connectionHasToken(r.Header, "Origin")
}

// Only the pinned gateway transport emits this header, after separating
// client-supplied metadata and checking the original public authority. Only
// the authenticated node relay reads it; private headers never reach guests.
const relayWebSocketOriginHeader = "X-Cellglen-Websocket-Origin"

type relayWebSocketOriginKey struct{}
type relayWebSocketOriginPin struct {
	id, origin string
	port       int
}

func gatewayWebSocketPin(r *http.Request, req *Request) (*OutboundBinding, bool) {
	b, _ := r.Context().Value(outboundBindingKey{}).(*OutboundBinding)
	return b, b != nil && b.verified && b.req.WebSocket &&
		b.req.ID == req.ID && b.req.GuestPort == req.GuestPort
}

func inspectWebSocketUpgrade(r *http.Request, req *Request, opts InspectOptions, relay bool) bool {
	if !validWebSocketHandshake(r) {
		return false
	}
	origin, valid := webSocketOrigin(r)
	if !valid {
		return false
	}
	req.webSocketOrigin = origin
	if b, ok := gatewayWebSocketPin(r, req); ok {
		return origin == b.req.webSocketOrigin
	}
	if pinned, ok := r.Context().Value(relayWebSocketOriginKey{}).(relayWebSocketOriginPin); ok {
		return req.ID == pinned.id && req.GuestPort == pinned.port && origin == pinned.origin
	}
	if relay {
		if pinned, present := strictHeader(r.Header, relayWebSocketOriginHeader); present {
			return origin != "" && origin == pinned && ValidateWebSocketOrigin(origin, []string{pinned}, "") == nil
		}
	}
	return ValidateWebSocketOriginWithDomain(origin, opts.AllowedWebSocketOrigins, r.Host, opts.SandboxDomain, webSocketRequestScheme(r)) == nil
}

func bindRelayWebSocketOrigin(r *http.Request, req *Request, relay bool) {
	if _, ok := gatewayWebSocketPin(r, req); ok {
		r.Header.Set(relayWebSocketOriginHeader, req.webSocketOrigin)
	} else if relay {
		// Carry the checked Origin into the relay's own private Host rewrite.
		pin := relayWebSocketOriginPin{id: req.ID, origin: req.webSocketOrigin, port: req.GuestPort}
		*r = *r.WithContext(context.WithValue(r.Context(), relayWebSocketOriginKey{}, pin))
	}
}
