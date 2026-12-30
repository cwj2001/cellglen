package controlstreams

import (
	"context"
	"crypto/x509"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func Retryable(status int) bool {
	return status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
}

// Watch follows exactly one stream. Its retry clock, connection failures and
// cursor are independent of every other stream. A failed apply never advances
// the cursor. A non-nil connectionState receives true only after an accepted
// 304 or a successfully applied 200, and false after all replicas fail.
// Never follow redirects carrying the client's mTLS identity.
func Watch(ctx context.Context, transport *http.Transport, urls func() []string, path string, revision func() uint64, apply func([]byte) error, connectionState func(bool), peer ...func(*x509.Certificate) bool) {
	client := http.Client{Transport: transport, Timeout: 40 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	var lastWarning time.Time
	warn := func(status int, reason string) {
		if now := time.Now(); now.Sub(lastWarning) >= 30*time.Second {
			lastWarning = now
			// Do not log origins, response bodies or errors that may contain credentials.
			slog.WarnContext(ctx, "control stream watch replica failed", "status", status, "reason", reason)
		}
	}
	var start int
	backoff := time.Second
	for ctx.Err() == nil {
		origins := urls()
		connected, progress := false, false
		for i := range origins {
			index := (i + start) % len(origins)
			url := strings.TrimSuffix(origins[index], "/") + path + sep + "watch=1&since=" + strconv.FormatUint(revision(), 10)
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			if err != nil {
				warn(0, "invalid request")
				continue
			}
			res, err := client.Do(req)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				warn(0, "request failed")
				continue
			}
			var body []byte
			if res.StatusCode == http.StatusOK {
				body, err = io.ReadAll(io.LimitReader(res.Body, MaxBytes+1))
			}
			res.Body.Close()
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				warn(res.StatusCode, "response read failed")
				continue
			}
			// A long poll can finish on a connection established before a
			// parallel identity update revoked this peer.
			if len(peer) > 0 && (res.TLS == nil || len(res.TLS.PeerCertificates) == 0 || !peer[0](res.TLS.PeerCertificates[0])) {
				transport.CloseIdleConnections()
				warn(res.StatusCode, "peer rejected")
				continue
			}
			if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusNotModified {
				warn(res.StatusCode, "unexpected response status")
				continue
			}
			if len(body) > MaxBytes {
				warn(res.StatusCode, "response too large")
				continue
			}
			// A reachable peer can serve a stale snapshot. Keep the normal
			// poll cadence, but never prefer it or advance the cursor on rejection.
			backoff = time.Second
			if res.StatusCode == http.StatusOK {
				if apply(body) != nil {
					warn(res.StatusCode, "apply failed")
					continue
				}
				progress = true
			}
			start = index
			connected = true
			break
		}
		if !connected && len(origins) != 0 {
			start = (start + 1) % len(origins)
		}
		if connectionState != nil {
			connectionState(connected)
		}
		if progress {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff + rand.N(250*time.Millisecond)):
		}
		backoff = min(15*time.Second, backoff*2)
	}
}
