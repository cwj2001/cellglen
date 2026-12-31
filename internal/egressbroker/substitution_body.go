package egressbroker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const maxBodySubstitutionBytes = 1 << 20

// Only buffer requests for which a body rule actually applies. All encoding
// lines matter; an identity prefix does not make a compressed stack readable.
func substitutionMedia(h http.Header) string {
	for _, line := range h.Values("Content-Encoding") {
		for coding := range strings.SplitSeq(line, ",") {
			coding = strings.TrimSpace(coding)
			if coding != "" && !strings.EqualFold(coding, "identity") {
				return ""
			}
		}
	}
	media, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil {
		return ""
	}
	if media == "application/x-www-form-urlencoded" {
		return media
	}
	subtype, app := strings.CutPrefix(media, "application/")
	if app && (subtype == "json" || len(subtype) > len("+json") && strings.HasSuffix(subtype, "+json")) &&
		(params["charset"] == "" || strings.EqualFold(params["charset"], "utf-8")) {
		return "application/json"
	}
	return ""
}

// The deadline belongs to this read only. In particular, the request's normal
// deferred cancellation must not poison a reused HTTP/1 connection. A callback
// already running owns the controller until it signals completion.
func readSubstitutionBody(ctx context.Context, w http.ResponseWriter, r *http.Request, expires time.Time, limit int) ([]byte, error) {
	rc := http.NewResponseController(w)
	deadlineErr := rc.SetReadDeadline(expires)
	if deadlineErr != nil && !errors.Is(deadlineErr, errors.ErrUnsupported) {
		return nil, deadlineErr
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = rc.SetReadDeadline(time.Now())
		close(done)
	})
	data, err := io.ReadAll(io.LimitReader(r.Body, int64(limit)+1))
	if !stop() {
		<-done
	}
	if deadlineErr == nil && ctx.Err() == nil {
		if resetErr := rc.SetReadDeadline(time.Time{}); err == nil {
			err = resetErr
		}
	}
	return data, err
}

// A nil result keeps the original streaming reader. A non-nil result transfers
// ownership of the replay buffer to the caller, including an empty payload.
func (p *substitutionPlan) bufferBody(ctx context.Context, w http.ResponseWriter, r *http.Request, grant AuthGrant, maxRequest int64) ([]byte, *substitutionDenial) {
	if !p.body || r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	media := substitutionMedia(r.Header)
	if media == "" {
		return nil, nil
	}
	listed := connectionListedHeaders(r.Header)
	_, stripType := listed["content-type"]
	_, stripEncoding := listed["content-encoding"]
	if stripType || stripEncoding {
		return nil, invalidSubstitutionHeader
	}
	limit := int(min(maxRequest, maxBodySubstitutionBytes))
	if r.ContentLength > int64(limit) {
		return nil, substitutionBodyTooLarge
	}
	raw, err := readSubstitutionBody(ctx, w, r, grant.ExpiresAt, limit)
	if err != nil || ctx.Err() != nil || grant.StreamCtx != nil && grant.StreamCtx.Err() != nil {
		clear(raw)
		if grant.StreamCtx != nil && grant.StreamCtx.Err() != nil {
			return nil, &substitutionDenial{403, "revoked", "egress broker authorization revoked"}
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) || !time.Now().Before(grant.ExpiresAt) {
			return nil, &substitutionDenial{410, "lease_expired", "sandbox lease expired"}
		}
		return nil, invalidSubstitutionBody
	}
	if len(raw) > limit {
		clear(raw)
		return nil, substitutionBodyTooLarge
	}
	if len(raw) == 0 {
		return raw, nil
	}
	var rewritten []byte
	var denied *substitutionDenial
	if media == "application/json" {
		rewritten, denied = p.rewriteJSON(raw, limit)
	} else {
		rewritten, denied = p.rewritePairs(string(raw), SurfaceBody, limit)
	}
	if denied == nil && rewritten == nil {
		return raw, nil
	}
	clear(raw)
	return rewritten, denied
}

// Encoder buffers the entire value before calling Write. Account for the
// quotes and SetEscapeHTML(false) escapes before handing it a large string.
func fitsJSONString(v string, remaining int) bool {
	remaining -= 2
	if 6*len(v) <= remaining {
		return true
	}
	remaining -= len(v)
	for i, r := range v {
		switch r {
		case '"', '\\', '\b', '\f', '\n', '\r', '\t':
			remaining--
		case '\u2028', '\u2029':
			remaining -= 3 // three UTF-8 bytes become six ASCII bytes
		case utf8.RuneError:
			if _, n := utf8.DecodeRuneInString(v[i:]); n == 1 {
				remaining -= 5 // invalid byte becomes \ufffd
			}
		default:
			if r < 0x20 {
				remaining -= 5
			}
		}
		if remaining < 0 {
			return false
		}
	}
	return remaining >= 0
}

func quoteJSONString(v string) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)                // encoding a string into a bytes.Buffer cannot fail
	return buf.Bytes()[:buf.Len()-1] // exclude the encoder's newline
}

// json.Valid enforces the grammar and nesting bound. The scanner need only
// locate string literals; the first non-space byte after a key must be ':'.
// Copy untouched ranges verbatim, including whitespace, duplicate keys and
// numbers that would lose precision in an interface{} round trip.
func (p *substitutionPlan) rewriteJSON(raw []byte, limit int) ([]byte, *substitutionDenial) {
	if !json.Valid(raw) {
		hit, denied := p.inspect(string(raw), SurfaceBody, "")
		if denied != nil {
			return nil, denied
		}
		if hit {
			return nil, invalidSubstitutionBody
		}
		return nil, nil
	}
	var out []byte
	start := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] != '"' {
			continue
		}
		begin := i
		escaped := false
		for i++; raw[i] != '"'; i++ {
			if raw[i] == '\\' {
				escaped = true
				i++
			}
		}
		var v string
		if escaped {
			if json.Unmarshal(raw[begin:i+1], &v) != nil {
				clear(out)
				return nil, invalidSubstitutionBody
			}
		} else {
			v = string(raw[begin+1 : i])
		}
		surface := SurfaceBody
		rest := bytes.TrimLeft(raw[i+1:], " \t\r\n")
		if len(rest) != 0 && rest[0] == ':' {
			surface = ""
		}
		hit, denial := p.inspect(v, surface, "")
		if denial != nil {
			clear(out)
			return nil, denial
		}
		if !hit {
			continue
		}
		remaining := limit - len(out) - (begin - start)
		replaced, ok := p.replace(v, SurfaceBody, remaining-2)
		if !ok || !fitsJSONString(replaced, remaining) {
			clear(out)
			return nil, substitutionBodyTooLarge
		}
		quoted := quoteJSONString(replaced)
		out = append(out, raw[start:begin]...)
		out = append(out, quoted...)
		clear(quoted)
		start = i + 1
	}
	if out == nil {
		return nil, nil
	}
	if len(out)+len(raw)-start > limit {
		clear(out)
		return nil, substitutionBodyTooLarge
	}
	return append(out, raw[start:]...), nil
}

// RoundTripper may close the request asynchronously, even after returning an
// error, or concurrently with Read. Both the caller and transport must release
// their ownership before wiping the payload.
type substitutionBody struct {
	mu               sync.Mutex
	data             []byte
	offset           int
	closed, returned bool
}

func (b *substitutionBody) Read(dst []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.offset == len(b.data) {
		return 0, io.EOF
	}
	n := copy(dst, b.data[b.offset:])
	b.offset += n
	return n, nil
}

func (b *substitutionBody) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	if b.returned {
		clear(b.data)
		b.data = nil
	}
	return nil
}

func (b *substitutionBody) release() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.returned = true
	if b.closed {
		clear(b.data)
		b.data = nil
	}
}
