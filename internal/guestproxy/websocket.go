package guestproxy

import (
	"encoding/base64"
	"net/http"
	"strings"
)

func connectionUpgrade(header http.Header) bool {
	for _, value := range header["Connection"] {
		for token := range strings.SplitSeq(value, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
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

// IsValidWebSocketUpgrade checks the RFC 6455 opening handshake, not just the
// protocol name. In particular, no request body may precede the frame stream.
func IsValidWebSocketUpgrade(r *http.Request) bool {
	if r.Method != http.MethodGet || r.ContentLength > 0 || len(r.TransferEncoding) != 0 ||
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
