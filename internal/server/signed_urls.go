package server

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
)

// SandboxHost returns the authority used by the SDK's getHost(port).
func SandboxHost(port int, sandboxID, domain string) (string, error) {
	domain, err := guestproxy.NormalizeSandboxDomain(domain)
	if err != nil || domain == "" {
		return "", errors.New("invalid sandbox domain")
	}
	host := strconv.Itoa(port) + "-" + sandboxID + "." + domain
	if p, id, ok := guestproxy.ParseSandboxHost(host, domain); !ok || p != port || id != sandboxID {
		return "", errors.New("invalid sandbox port or ID")
	}
	return host, nil
}

// SignedFileURLOptions selects either an SDK sandbox domain or an explicit
// gateway authority (which requires separate sandbox routing headers).
type SignedFileURLOptions struct {
	Scheme        string // Defaults to https.
	Host          string
	SandboxDomain string
	SandboxID     string
	AccessToken   string
	Path          string
	Username      string
	Operation     string // read or write
	ExpiresAt     time.Time
	UseHMAC       bool // Use v2 instead of the E2B v1 format; requires ExpiresAt.
}

func validGatewayHost(host string) bool {
	u, err := url.Parse("https://" + host)
	if err != nil || u.Host != host || u.Hostname() == "" || strings.HasSuffix(host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return false
		}
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		return ip.Is6() == strings.HasPrefix(host, "[")
	}
	_, err = guestproxy.NormalizeSandboxDomain(u.Hostname())
	return err == nil && !strings.HasPrefix(host, "[")
}

// BuildSignedFileURL signs the decoded path and username, then URL-encodes
// each field exactly once. The access token itself is never put in the URL.
func BuildSignedFileURL(opts SignedFileURLOptions) (string, error) {
	if opts.Scheme == "" {
		opts.Scheme = "https"
	}
	if opts.Scheme != "https" && opts.Scheme != "http" {
		return "", errors.New("invalid signed URL scheme")
	}
	if opts.SandboxDomain != "" {
		host, err := SandboxHost(core.EnvdPort, opts.SandboxID, opts.SandboxDomain)
		if err != nil {
			return "", err
		}
		opts.Host = host
	} else if !validGatewayHost(opts.Host) {
		return "", errors.New("invalid signed URL host")
	}
	if opts.AccessToken == "" || !guestproxy.ValidSignedFileTarget(opts.Path, opts.Operation, opts.Username) {
		return "", errors.New("invalid signed file parameters")
	}
	q := url.Values{"path": {opts.Path}}
	if opts.Username != "" {
		q.Set("username", opts.Username)
	}
	var expiration string
	if !opts.ExpiresAt.IsZero() {
		if opts.ExpiresAt.Unix() <= 0 {
			return "", errors.New("invalid signed URL expiration")
		}
		expiration = strconv.FormatInt(opts.ExpiresAt.Unix(), 10)
		q.Set("signature_expiration", expiration)
	}
	sign := guestproxy.SignFileV1
	if opts.UseHMAC {
		if expiration == "" {
			return "", errors.New("HMAC signed URLs require expiration")
		}
		sign = guestproxy.SignFileHMAC
	}
	q.Set("signature", sign(opts.AccessToken, opts.Path, opts.Operation, opts.Username, expiration))
	u := url.URL{Scheme: opts.Scheme, Host: opts.Host, Path: "/files", RawQuery: q.Encode()}
	return u.String(), nil
}

func SignDownloadURL(opts SignedFileURLOptions) (string, error) {
	opts.Operation = "read"
	return BuildSignedFileURL(opts)
}

func SignUploadURL(opts SignedFileURLOptions) (string, error) {
	opts.Operation = "write"
	return BuildSignedFileURL(opts)
}

// VerifySignedFileRequest verifies the signed file claim, not sandbox liveness.
func VerifySignedFileRequest(accessToken string, r *http.Request, now time.Time) (guestproxy.SignedFileAuth, *guestproxy.Error) {
	if r == nil || r.URL == nil || r.URL.Path != "/files" {
		return guestproxy.SignedFileAuth{}, &guestproxy.Error{Status: http.StatusUnauthorized, Message: "invalid sandbox credentials"}
	}
	auth, problem := guestproxy.ParseSignedFileQuery(r.Method, r.URL.RawQuery, now)
	if problem != nil {
		return guestproxy.SignedFileAuth{}, problem
	}
	if !guestproxy.VerifySignedFile(accessToken, auth, now) {
		return guestproxy.SignedFileAuth{}, &guestproxy.Error{Status: http.StatusUnauthorized, Message: "invalid sandbox credentials"}
	}
	return auth, nil
}
