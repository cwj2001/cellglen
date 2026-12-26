package guestproxy

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

const (
	DefaultMaxSandboxHTTPPorts = 128
	legacyMaxSandboxHTTPPorts  = 16
)

// HTTPPortsMetadata optionally narrows a live execution's HTTP exposure. Its
// value is a JSON array of guest ports; it never adds an execution mapping.
const HTTPPortsMetadata = "cellglen.httpPorts"

func validSandboxHTTPPort(port int) bool {
	return port >= 1 && port <= 65535 && port != core.EnvdPort
}

// NormalizeSandboxHTTPPorts limits distinct application ports, not declarations.
func NormalizeSandboxHTTPPorts(ports []int, maxPorts int) ([]int, error) {
	if maxPorts < 0 {
		return nil, errors.New("maxPorts must not be negative")
	}
	if maxPorts == 0 {
		maxPorts = DefaultMaxSandboxHTTPPorts
	}
	return normalizeSandboxHTTPPorts(slices.Clone(ports), maxPorts)
}

func normalizeSandboxHTTPPorts(ports []int, maxPorts int) ([]int, error) {
	if len(ports) == 0 {
		return nil, nil
	}
	for _, port := range ports {
		if !validSandboxHTTPPort(port) {
			return nil, fmt.Errorf("invalid httpPorts entry %d: expected 1..65535 excluding envd (%d)", port, core.EnvdPort)
		}
	}
	slices.Sort(ports)
	ports = slices.Compact(ports)
	if len(ports) > maxPorts {
		return nil, fmt.Errorf("httpPorts exceeds the limit of %d distinct ports", maxPorts)
	}
	return ports, nil
}

func allowsSandboxHTTPPort(i *core.Instance, port int, direct bool) bool {
	raw, declared := i.Metadata[HTTPPortsMetadata]
	if !declared {
		return true
	}
	var ports []int
	if json.Unmarshal([]byte(raw), &ports) != nil || ports == nil {
		return false
	}
	limit := legacyMaxSandboxHTTPPorts
	if direct {
		limit = DefaultMaxSandboxHTTPPorts
	}
	ports, err := normalizeSandboxHTTPPorts(ports, limit)
	if err != nil {
		return false
	}
	allowed := false
	for _, p := range ports {
		if !direct && !i.HasGuestPort(p) {
			return false
		}
		allowed = allowed || p == port
	}
	return allowed
}

var (
	ErrInvalidScopedPortToken = errors.New("invalid scoped port token")
	ErrExpiredScopedPortToken = errors.New("expired scoped port token")
)

func validScopedPortTarget(accessToken, sandboxID string, port int) bool {
	return accessToken != "" && isValidIdentifier(sandboxID) && validSandboxHTTPPort(port)
}

func scopedPortSignature(accessToken, sandboxID string, port int, exp string) string {
	// A colon after the domain would overlap file claims for IDs "read" and "write".
	mac := hmac.New(sha256.New, []byte(accessToken))
	mac.Write([]byte("scoped_port_v2\x00" + sandboxID + ":" + strconv.Itoa(port) + ":" + exp))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// MintScopedPortToken binds one sandbox application port to a Unix-second expiry.
func MintScopedPortToken(accessToken, sandboxID string, port int, expiresAt time.Time) (string, error) {
	sec := expiresAt.Unix()
	if !validScopedPortTarget(accessToken, sandboxID, port) || sec <= 0 {
		return "", ErrInvalidScopedPortToken
	}
	exp := strconv.FormatInt(sec, 10)
	return "v2_" + exp + "." + scopedPortSignature(accessToken, sandboxID, port, exp), nil
}

// VerifyScopedPortToken reports expiry only for an authenticated claim.
func VerifyScopedPortToken(accessToken, token, sandboxID string, port int, now time.Time) error {
	body, ok := strings.CutPrefix(token, "v2_")
	if !ok || !validScopedPortTarget(accessToken, sandboxID, port) {
		return ErrInvalidScopedPortToken
	}
	exp, sig, ok := strings.Cut(body, ".")
	if !ok || len(sig) != base64.RawURLEncoding.EncodedLen(sha256.Size) || strings.Contains(sig, ".") {
		return ErrInvalidScopedPortToken
	}
	sec, ok := parseSignedExpiration(exp)
	if !ok {
		return ErrInvalidScopedPortToken
	}
	expected := scopedPortSignature(accessToken, sandboxID, port, exp)
	if subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) != 1 {
		return ErrInvalidScopedPortToken
	}
	if now.Unix() >= sec {
		return ErrExpiredScopedPortToken
	}
	return nil
}

// webSocketOriginHost accepts only a DNS name, IPv4 or bracketed IPv6, with
// an optional strict port. An empty host denotes an invalid authority.
func webSocketOriginHost(authority string, defaultPort int) (string, int) {
	port := defaultPort
	if i := strings.LastIndexByte(authority, ':'); i >= 0 && !strings.HasSuffix(authority, "]") {
		port = parseStrictPort(authority[i+1:])
		if port == 0 {
			return "", 0
		}
		authority = authority[:i]
	}
	if len(authority) >= 2 && authority[0] == '[' && authority[len(authority)-1] == ']' {
		addr, err := netip.ParseAddr(authority[1 : len(authority)-1])
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", 0
		}
		return addr.String(), port
	}
	host := strings.TrimSuffix(authority, ".")
	if name, err := NormalizeSandboxDomain(host); err == nil {
		return name, port
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.Is4() {
		return host, port
	}
	return "", 0
}

// ValidateWebSocketOrigin allows non-browser clients to omit Origin. Any
// supplied value must be a bare HTTP(S) origin, never a URL with a path.
func ValidateWebSocketOrigin(origin string, allowedOrigins []string, sandboxHost string) error {
	return ValidateWebSocketOriginWithDomain(origin, allowedOrigins, sandboxHost, "", "")
}

// ValidateWebSocketOriginWithDomain compares the ingress scheme and authority.
// Only the same hostname below sandboxDomain may differ in listener port.
// sandboxScheme can be empty when only a bare authority is available.
func ValidateWebSocketOriginWithDomain(origin string, allowedOrigins []string, sandboxHost, sandboxDomain, sandboxScheme string) error {
	if origin == "" {
		return nil
	}
	scheme, authority, _ := strings.Cut(origin, "://")
	scheme = strings.ToLower(scheme)
	var defaultPort int
	switch scheme {
	case "http":
		defaultPort = 80
	case "https":
		defaultPort = 443
	default:
		return errors.New("invalid WebSocket origin scheme")
	}
	host, port := webSocketOriginHost(authority, defaultPort)
	if host == "" {
		return errors.New("invalid WebSocket origin host")
	}
	matches := func(raw string) bool {
		h, p := webSocketOriginHost(raw, defaultPort)
		return h == host && p == port
	}
	if sandboxHost != "" && (sandboxScheme == "" || scheme == sandboxScheme) {
		h, p := webSocketOriginHost(sandboxHost, defaultPort)
		if h == host && (p == port || sandboxDomain != "" && strings.HasSuffix(host, "."+strings.ToLower(sandboxDomain))) {
			return nil
		}
	}
	for _, allowed := range allowedOrigins {
		s, raw, ok := strings.Cut(allowed, "://")
		if ok && strings.ToLower(s) == scheme && matches(raw) {
			return nil
		}
	}
	return errors.New("WebSocket origin not allowed")
}
