package egressbroker

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"sync"

	"golang.org/x/net/http/httpguts"
)

func isWebSocketUpgrade(r *http.Request) bool {
	h := r.Header
	if r.ProtoMajor != 1 || r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) != 0 ||
		!httpguts.HeaderValuesContainsToken(h.Values("Connection"), "upgrade") ||
		len(h.Values("Upgrade")) != 1 || !strings.EqualFold(h.Get("Upgrade"), "websocket") ||
		len(h.Values("Sec-WebSocket-Version")) != 1 || h.Get("Sec-WebSocket-Version") != "13" ||
		len(h.Values("Sec-WebSocket-Key")) != 1 {
		return false
	}
	key := h.Get("Sec-WebSocket-Key")
	if len(key) != base64.StdEncoding.EncodedLen(16) {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(key)
	return err == nil && len(decoded) == 16
}

func setWebSocketUpgrade(h http.Header) {
	h.Set("Connection", "Upgrade")
	h.Set("Upgrade", "websocket")
	for name := range h {
		if strings.HasPrefix(strings.ToLower(name), "proxy-") {
			delete(h, name)
		}
	}
}

// Only the handshake is header-redacted. The upgraded stream is opaque: it
// carries binary, masked WebSocket frames, not an HTTP entity to redact.
func relayWebSocket(ctx context.Context, w http.ResponseWriter, upstream io.ReadWriteCloser, headers http.Header, allowed func()) error {
	client, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		_ = upstream.Close()
		return err
	}
	closeBoth := sync.OnceFunc(func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer closeBoth()
	// Hijack untracks the socket. Transfer custody BEFORE exposing the 101.
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	if ctx.Err() != nil {
		return nil
	}
	setWebSocketUpgrade(headers)
	headers.Del("Content-Length")
	if _, err := rw.WriteString("HTTP/1.1 101 Switching Protocols\r\n"); err != nil || headers.Write(rw) != nil {
		return nil
	}
	if _, err := rw.WriteString("\r\n"); err != nil || rw.Flush() != nil {
		return nil
	}
	allowed()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer closeBoth()
		// The HTTP parser may already have buffered the first frame.
		_, _ = io.Copy(upstream, rw.Reader)
	}()
	_, _ = io.Copy(client, upstream)
	closeBoth()
	<-done
	return nil
}
