package controlstreams

import (
	"context"
	"crypto/x509"
	"io"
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
// the cursor. Never follow redirects carrying the client's mTLS identity.
func Watch(ctx context.Context, transport *http.Transport, urls func() []string, path string, revision func() uint64, apply func([]byte) error, disconnected func(), peer ...func(*x509.Certificate) bool) {
	client := http.Client{Transport: transport, Timeout: 40 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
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
				break
			}
			res, err := client.Do(req)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				continue
			}
			body, err := io.ReadAll(io.LimitReader(res.Body, MaxBytes+1))
			res.Body.Close()
			if err != nil || Retryable(res.StatusCode) {
				continue
			}
			// A long poll can finish on a connection established before a
			// parallel identity update revoked this peer.
			if len(peer) > 0 && (res.TLS == nil || len(res.TLS.PeerCertificates) == 0 || !peer[0](res.TLS.PeerCertificates[0])) {
				transport.CloseIdleConnections()
				continue
			}
			start = index
			connected = res.StatusCode == http.StatusOK || res.StatusCode == http.StatusNotModified
			if res.StatusCode == http.StatusOK && len(body) <= MaxBytes {
				progress = apply(body) == nil
			}
			break
		}
		if !connected && disconnected != nil {
			disconnected()
		}
		if connected {
			backoff = time.Second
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
