package guestproxy

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// SignedFileAuth is a parsed claim. Only the current execution owner can
// authenticate it against the live sandbox token.
type SignedFileAuth struct {
	Path       string
	Operation  string
	Username   string
	Signature  string
	Expiration string
}

type signedFileKey struct{}
type publicAppKey struct{}

func WithSignedFileAuth(ctx context.Context, auth SignedFileAuth) context.Context {
	return context.WithValue(ctx, signedFileKey{}, auth)
}

func SignedFileAuthFromContext(ctx context.Context) (SignedFileAuth, bool) {
	auth, ok := ctx.Value(signedFileKey{}).(SignedFileAuth)
	return auth, ok
}

func WithPublicAppAccess(ctx context.Context) context.Context {
	return context.WithValue(ctx, publicAppKey{}, true)
}

func IsPublicAppAccess(ctx context.Context) bool {
	public, _ := ctx.Value(publicAppKey{}).(bool)
	return public
}

func validSignedFilePath(p string) bool {
	if p == "" || len(p) > 4096 || strings.ContainsAny(p, "\x00\r\n") {
		return false
	}
	for {
		n := strings.IndexAny(p, `/\`)
		if n < 0 {
			return p != ".."
		}
		if p[:n] == ".." {
			return false
		}
		p = p[n+1:]
	}
}

func validSignedUsername(user string) bool {
	return len(user) <= 128 && !strings.ContainsAny(user, "\r\n\x00:")
}

func parseSignedExpiration(exp string) (int64, bool) {
	if exp == "" || exp[0] < '1' || exp[0] > '9' {
		return 0, false
	}
	sec, err := strconv.ParseInt(exp, 10, 64)
	return sec, err == nil && sec > 0
}

func (a SignedFileAuth) checkExpiration(now time.Time) *Error {
	if a.Expiration == "" && strings.HasPrefix(a.Signature, "v1_") {
		return nil
	}
	sec, ok := parseSignedExpiration(a.Expiration)
	if !ok {
		return invalidCredentials()
	}
	if now.Unix() >= sec {
		return &Error{Status: http.StatusUnauthorized, Message: "signed URL expired"}
	}
	return nil
}

// ParseSignedFileQuery never uses URL.Query, which silently drops malformed
// fields. All signed fields must be unambiguous across both proxy hops.
func ParseSignedFileQuery(method, rawQuery string, now time.Time) (SignedFileAuth, *Error) {
	var auth SignedFileAuth
	switch method {
	case http.MethodGet:
		auth.Operation = "read"
	case http.MethodPost:
		auth.Operation = "write"
	default:
		return SignedFileAuth{}, invalidCredentials()
	}
	q, err := url.ParseQuery(rawQuery)
	// A file signature grants one file, never an archive's directory tree.
	if err != nil || q.Has("extract") || len(q["path"]) != 1 || len(q["signature"]) != 1 || len(q["username"]) > 1 || len(q["signature_expiration"]) > 1 {
		return SignedFileAuth{}, invalidCredentials()
	}
	auth.Path, auth.Username = q.Get("path"), q.Get("username")
	auth.Signature, auth.Expiration = q.Get("signature"), q.Get("signature_expiration")
	if auth.Path == "" || !validSignedUsername(auth.Username) ||
		(!strings.HasPrefix(auth.Signature, "v1_") && !strings.HasPrefix(auth.Signature, "v2_")) {
		return SignedFileAuth{}, invalidCredentials()
	}
	if !validSignedFilePath(auth.Path) {
		return SignedFileAuth{}, &Error{Status: http.StatusBadRequest, Message: "invalid file path"}
	}
	if problem := auth.checkExpiration(now); problem != nil {
		return SignedFileAuth{}, problem
	}
	return auth, nil
}

// SignFileV1 uses the E2B SDK's unpadded standard-base64 SHA-256 wire format.
func SignFileV1(accessToken, filePath, operation, username, expiration string) string {
	raw := make([]byte, 0, len(filePath)+len(operation)+len(username)+len(accessToken)+len(expiration)+4)
	raw = append(raw, filePath...)
	raw = append(raw, ':')
	raw = append(raw, operation...)
	raw = append(raw, ':')
	raw = append(raw, username...)
	raw = append(raw, ':')
	raw = append(raw, accessToken...)
	if expiration != "" {
		raw = append(raw, ':')
		raw = append(raw, expiration...)
	}
	sum := sha256.Sum256(raw)
	clear(raw)
	return "v1_" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func SignFileHMAC(accessToken, filePath, operation, username, expiration string) string {
	mac := hmac.New(sha256.New, []byte(accessToken))
	mac.Write([]byte(filePath + ":" + operation + ":" + username + ":" + expiration))
	return "v2_" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// ValidSignedFileTarget applies the same input bounds before signing and at
// live verification. It does not authenticate the claim.
func ValidSignedFileTarget(filePath, operation, username string) bool {
	return (operation == "read" || operation == "write") && validSignedFilePath(filePath) && validSignedUsername(username)
}

func VerifySignedFile(accessToken string, auth SignedFileAuth, now time.Time) bool {
	if accessToken == "" || !ValidSignedFileTarget(auth.Path, auth.Operation, auth.Username) || auth.checkExpiration(now) != nil {
		return false
	}
	var expected string
	switch {
	case strings.HasPrefix(auth.Signature, "v1_"):
		expected = SignFileV1(accessToken, auth.Path, auth.Operation, auth.Username, auth.Expiration)
	case strings.HasPrefix(auth.Signature, "v2_"):
		expected = SignFileHMAC(accessToken, auth.Path, auth.Operation, auth.Username, auth.Expiration)
	default:
		return false
	}
	return subtle.ConstantTimeCompare([]byte(auth.Signature), []byte(expected)) == 1
}
