package guestproxy

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

const (
	HeaderTCPSNIExp = "X-CellGlen-TCP-SNI-Exp"
	HeaderTCPSNISig = "X-CellGlen-TCP-SNI-Sig"
	tcpSNIEpoch     = 1735689600 // 2025-01-01T00:00:00Z
)

var (
	tcpSNIEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
	errTCPSNI      = errors.New("invalid TCP SNI claim")
)

// TCPSNIAuth is a bearer claim, not a verified credential. Only the current
// execution owner knows the signing key. Never log a claim or its hostname.
type TCPSNIAuth struct {
	SandboxID string
	Port      uint16
	ExpUnix   int64
	Signature [12]byte
}

type tcpSNIKey struct{}

func WithTCPSNIAuth(ctx context.Context, auth TCPSNIAuth) context.Context {
	return context.WithValue(ctx, tcpSNIKey{}, auth)
}

func TCPSNIAuthFromContext(ctx context.Context) (TCPSNIAuth, bool) {
	auth, ok := ctx.Value(tcpSNIKey{}).(TCPSNIAuth)
	return auth, ok
}

func (a TCPSNIAuth) signature(token string) [12]byte {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte("tcp_sni_v1\x00" + a.SandboxID + ":" + strconv.Itoa(int(a.Port)) + ":" + strconv.FormatInt(a.ExpUnix, 10)))
	return [12]byte(mac.Sum(nil))
}

func (a TCPSNIAuth) validTarget() bool {
	_, ok := core.ExecutionIDTag(a.SandboxID)
	return ok && a.SandboxID[0] == 's' && validSandboxHTTPPort(int(a.Port)) &&
		a.ExpUnix >= tcpSNIEpoch && a.ExpUnix <= tcpSNIEpoch+math.MaxUint32
}

func MintTCPSNIHost(accessToken, sandboxID string, port uint16, domain string, expiresAt time.Time) (string, error) {
	auth := TCPSNIAuth{SandboxID: sandboxID, Port: port, ExpUnix: expiresAt.Unix()}
	domain, err := NormalizeSandboxDomain(domain)
	if err != nil || domain == "" || accessToken == "" || !auth.validTarget() {
		return "", errTCPSNI
	}
	var raw [40]byte
	raw[0] = 1
	binary.BigEndian.PutUint16(raw[1:3], port)
	// A final zero base32 digit left-aligns the seven route digits in 40 bits.
	// ExecutionIDTag has already checked the alphabet and canonical identity.
	tcpSNIEncoding.Decode(raw[3:8], []byte(sandboxID[1:8]+"a"))
	tcpSNIEncoding.Decode(raw[8:24], []byte(sandboxID[9:]))
	binary.BigEndian.PutUint32(raw[24:28], uint32(auth.ExpUnix-tcpSNIEpoch))
	sig := auth.signature(accessToken)
	copy(raw[28:], sig[:])
	host := "t" + new(big.Int).SetBytes(raw[:]).Text(36) + "." + domain
	if len(host) > 253 {
		return "", errTCPSNI
	}
	return host, nil
}

// ParseTCPSNIHost checks the routing envelope before TLS completes. It cannot
// verify the MAC, and callers must not turn this result into an HTTP grant.
func ParseTCPSNIHost(serverName, domain string, now time.Time) (TCPSNIAuth, error) {
	label, suffix, ok := strings.Cut(serverName, ".")
	if !ok || len(serverName) > 253 || len(label) < 2 || len(label) > 63 || label[0] != 't' || label[1] == '0' || domain == "" || !strings.EqualFold(suffix, domain) {
		return TCPSNIAuth{}, errTCPSNI
	}
	if _, err := NormalizeSandboxDomain(domain); err != nil || len(suffix) != len(domain) {
		return TCPSNIAuth{}, errTCPSNI
	}
	for _, c := range label[1:] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z') {
			return TCPSNIAuth{}, errTCPSNI
		}
	}
	var raw [40]byte
	n, ok := new(big.Int).SetString(label[1:], 36)
	if !ok || n.BitLen() > len(raw)*8 {
		return TCPSNIAuth{}, errTCPSNI
	}
	n.FillBytes(raw[:])
	port := binary.BigEndian.Uint16(raw[1:3])
	exp := tcpSNIEpoch + int64(binary.BigEndian.Uint32(raw[24:28]))
	if raw[0] != 1 || raw[7]&31 != 0 || !validSandboxHTTPPort(int(port)) || now.Unix() >= exp {
		return TCPSNIAuth{}, errTCPSNI
	}
	id := "s" + tcpSNIEncoding.EncodeToString(raw[3:8])[:7] + "-" + tcpSNIEncoding.EncodeToString(raw[8:24])
	return TCPSNIAuth{SandboxID: id, Port: port, ExpUnix: exp, Signature: [12]byte(raw[28:])}, nil
}

func VerifyTCPSNI(accessToken string, auth TCPSNIAuth, now time.Time) error {
	if accessToken == "" || !auth.validTarget() || now.Unix() >= auth.ExpUnix {
		return errTCPSNI
	}
	want := auth.signature(accessToken)
	if !hmac.Equal(want[:], auth.Signature[:]) {
		return errTCPSNI
	}
	return nil
}

// pinRelayTCPSNI runs only on the authenticated owner relay. Pin the claim on
// the original request so the final, post-lease tunnel check sees the same MAC.
func pinRelayTCPSNI(r *http.Request) *Error {
	exp, hasExp := strictHeader(r.Header, http.CanonicalHeaderKey(HeaderTCPSNIExp))
	sig, hasSig := strictHeader(r.Header, http.CanonicalHeaderKey(HeaderTCPSNISig))
	if !hasExp && !hasSig {
		return nil
	}
	id, _ := strictHeader(r.Header, "E2b-Sandbox-Id")
	port, _ := strictHeader(r.Header, "E2b-Sandbox-Port")
	sec, ok := parseSignedExpiration(exp)
	auth := TCPSNIAuth{SandboxID: id, Port: uint16(parseStrictPort(port)), ExpUnix: sec}
	if !ok || !auth.validTarget() || len(sig) != hex.EncodedLen(len(auth.Signature)) {
		return invalidCredentials()
	}
	if _, err := hex.Decode(auth.Signature[:], []byte(sig)); err != nil {
		return invalidCredentials()
	}
	*r = *r.WithContext(WithTCPSNIAuth(r.Context(), auth))
	return nil
}
