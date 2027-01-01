package guestproxy

import (
	"context"
	"errors"
	"mime"
	"net/http"
	"strings"
)

const (
	PortCookieBootstrapPath = "/_cellglen/auth"
	securePortCookieName    = "__Host-cellglen_port_token"
	insecurePortCookieName  = "cellglen_port_token"
)

// NormalizeScopedPortCookieSameSite validates the listener's cookie policy.
func NormalizeScopedPortCookieSameSite(site string, secureTLS bool) (string, error) {
	switch site {
	case "", "lax":
		return "lax", nil
	case "none":
		if secureTLS {
			return site, nil
		}
		return "", errors.New("scopedPortCookieSameSite none requires secure TLS")
	default:
		return "", errors.New("scopedPortCookieSameSite must be lax or none")
	}
}

func (o InspectOptions) IsPortCookieBootstrap(r *http.Request) bool {
	if !o.AllowScopedPortCookie || r.URL.EscapedPath() != PortCookieBootstrapPath {
		return false
	}
	port, _, ok := ParseSandboxHost(r.Host, o.SandboxDomain)
	return ok && validSandboxHTTPPort(port)
}

func (o InspectOptions) portCookieName() string {
	if o.ScopedPortCookieInsecure {
		return insecurePortCookieName
	}
	return securePortCookieName
}

func (o InspectOptions) NewScopedPortCookie(token string) *http.Cookie {
	site := http.SameSiteLaxMode
	if o.ScopedPortCookieSameSite == "none" {
		site = http.SameSiteNoneMode
	}
	return &http.Cookie{Name: o.portCookieName(), Value: token, Path: "/", Secure: !o.ScopedPortCookieInsecure, HttpOnly: true, SameSite: site}
}

const PortCookieFormLimit = 4 << 10

// bootstrapFormToken reads only the method-specific source. ParseForm also
// retains the GET query for the gateway to validate the redirect separately.
// The gateway caps the body before inspection.
func bootstrapFormToken(r *http.Request) (string, *Error) {
	if r.Method == http.MethodPost {
		mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		var err error
		if mediaType == "multipart/form-data" {
			err = r.ParseMultipartForm(PortCookieFormLimit)
		} else {
			err = r.ParseForm()
		}
		if err != nil {
			return "", &Error{Status: http.StatusBadRequest, Message: "invalid sandbox authentication form"}
		}
		return singleHeader(r.PostForm["token"]), nil
	}
	if err := r.ParseForm(); err != nil {
		return "", &Error{Status: http.StatusBadRequest, Message: "invalid sandbox authentication query"}
	}
	return singleHeader(r.Form["token"]), nil
}

type portCookieAuthKey struct{}

// WithPortCookieAuth pins a scoped credential mode already selected by the
// gateway, or decoded on the authenticated node relay. It never trusts headers.
func WithPortCookieAuth(ctx context.Context, bootstrap bool) context.Context {
	return context.WithValue(ctx, portCookieAuthKey{}, bootstrap)
}

func (r *Request) pinPortCookieAuth(ctx context.Context) {
	if bootstrap, ok := ctx.Value(portCookieAuthKey{}).(bool); ok {
		r.BootstrapPortCookie = bootstrap
		r.CookieToken = !bootstrap
	}
}

// StripScopedPortCookies drops both reserved credentials without touching
// other cookies, including quoted values and repeated application names.
func StripScopedPortCookies(h http.Header) {
	values := h.Values("Cookie")
	kept := 0
	for _, line := range values {
		var clean strings.Builder
		removed := false
		offset := 0
		for raw := range strings.SplitSeq(line, ";") {
			field := strings.TrimSpace(raw)
			name, _, _ := strings.Cut(field, "=")
			switch strings.TrimSpace(name) {
			case securePortCookieName, insecurePortCookieName:
				if !removed {
					clean.WriteString(strings.TrimSpace(strings.TrimRight(line[:offset], "; \t")))
					removed = true
				}
			default:
				if field != "" && removed {
					if clean.Len() > 0 {
						clean.WriteString("; ")
					}
					clean.WriteString(field)
				}
			}
			offset += len(raw) + 1
		}
		if removed {
			line = clean.String()
			if line == "" {
				continue
			}
		}
		values[kept] = line
		kept++
	}
	if kept == 0 {
		h.Del("Cookie")
	} else {
		clear(values[kept:])
		h["Cookie"] = values[:kept]
	}
}
