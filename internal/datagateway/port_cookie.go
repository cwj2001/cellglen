package datagateway

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode"

	"github.com/cwj2001/cellglen/internal/guestproxy"
)

func (h Handler) servePortCookieBootstrap(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodPost && r.Body != nil && r.Body != http.NoBody {
		r.Body = http.MaxBytesReader(w, r.Body, guestproxy.PortCookieFormLimit)
	}
	validated, problem := guestproxy.InspectValidatedWithOptions(r, r.URL.EscapedPath(), h.policy)
	if problem != nil {
		if problem.Status == http.StatusMethodNotAllowed {
			w.Header().Set("Allow", "GET, POST")
		}
		reject(w, problem.Status, problem.Message)
		return
	}
	selection := validated.Request()
	var next string
	if r.Method == http.MethodGet {
		var ok bool
		if r.ParseForm() == nil {
			next, ok = portCookieRedirect(r.Form["next"])
		}
		if !ok {
			reject(w, http.StatusBadRequest, "invalid sandbox authentication redirect")
			return
		}
	}
	node, ok := h.resolveSelected(w, selection.ID)
	if !ok {
		return
	}
	ctx := guestproxy.WithPortCookieAuth(r.Context(), true)
	target, transport, err := node.DataTarget(ctx, selection.ID, selection.Token, selection.GuestPort)
	if err != nil {
		targetError(w, err, selection.GuestPort)
		return
	}
	// Send only the authorization probe to the pinned owner. Neither the
	// browser's headers nor its form, query, or redirect cross the node hop.
	target.Path += guestproxy.PortCookieBootstrapPath
	probe := (&http.Request{Method: r.Method, URL: &target}).WithContext(ctx)
	resp, err := transport.RoundTrip(probe)
	if err != nil {
		targetError(w, err, selection.GuestPort)
		return
	}
	if resp.Body != nil {
		defer resp.Body.Close()
		// The pinned owner answers this authorization probe; the guest
		// never sees it. Preserve the same terminal refusal as local lookup.
		if resp.StatusCode == http.StatusGone {
			body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
			if err == nil {
				if problem := guestproxy.ParseTerminalRefusal(resp.StatusCode, body); problem != nil {
					problem.WriteJSON(w)
					return
				}
			}
		}
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		if resp.StatusCode >= 400 && resp.StatusCode < 600 {
			reject(w, resp.StatusCode, http.StatusText(resp.StatusCode))
		} else {
			reject(w, http.StatusBadGateway, "invalid sandbox authentication response")
		}
		return
	}
	http.SetCookie(w, h.policy.NewScopedPortCookie(selection.Token))
	if r.Method == http.MethodGet {
		w.Header().Set("Location", next)
		w.WriteHeader(http.StatusSeeOther)
	} else {
		w.WriteHeader(http.StatusNoContent)
	}
}

func portCookieRedirect(values []string) (string, bool) {
	if len(values) == 0 || len(values) == 1 && values[0] == "" {
		return "/", true
	}
	if len(values) != 1 || !strings.HasPrefix(values[0], "/") {
		return "", false
	}
	next := values[0]
	decoded, err := url.PathUnescape(next)
	if err != nil || strings.HasPrefix(decoded, "//") || strings.Contains(decoded, `\`) || strings.ContainsFunc(decoded, unicode.IsControl) {
		return "", false
	}
	u, err := url.Parse(next)
	if err != nil || u.Host != "" {
		return "", false
	}
	return u.String(), true
}
