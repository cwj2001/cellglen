package egressbroker

import (
	"io"
	"net/http"
	"slices"
	"strings"
)

const redactReadSize = 32 << 10

// Both response headers and the body use the same longest-first, distinct
// patterns. Sort ties so a route at the cap is independent of map iteration.
func boundedRedactionPatterns(values []string) []string {
	slices.SortFunc(values, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	values = slices.Compact(values)
	return values[:min(len(values), MaxRedactPatternsPerRoute)]
}

func redactHeaders(h http.Header, secrets []string) {
	if len(secrets) == 0 || len(h) == 0 {
		return
	}
	var patterns [MaxRedactPatternsPerRoute]string
	lowerSecrets := patterns[:0]
	for _, secret := range secrets {
		if secret != "" {
			lowerSecrets = append(lowerSecrets, strings.ToLower(secret))
		}
	}
	if len(lowerSecrets) == 0 {
		return
	}
headers:
	for k, values := range h {
		lower := strings.ToLower(k)
		for _, secret := range lowerSecrets {
			if strings.Contains(lower, secret) {
				delete(h, k)
				continue headers
			}
		}
		for _, secret := range secrets {
			if secret != "" {
				for i, value := range values {
					values[i] = strings.ReplaceAll(value, secret, "[REDACTED]")
				}
			}
		}
	}
}

// RedactingReader replaces the leftmost non-overlapping occurrences of secrets
// in r, choosing the longest match at each position. It ignores empty secrets
// and returns r unchanged if none remain. Replacement bytes are not rescanned.
//
// For N input bytes and distinct secrets of total length S, scanning takes
// O(N*S) time plus the cost of writing the output. The reader stores a fixed
// read buffer, at most one longest secret minus one byte of carry, and one
// string header per distinct secret, independent of the stream length.
func RedactingReader(r io.Reader, secrets []string, replacement string) io.Reader {
	var patterns []string
	for _, s := range secrets {
		if s != "" && !slices.Contains(patterns, s) {
			patterns = append(patterns, s)
		}
	}
	if len(patterns) == 0 {
		return r
	}
	slices.SortFunc(patterns, func(a, b string) int { return len(b) - len(a) })
	return newRedactingReader(r, patterns, replacement)
}

func newRedactingReader(r io.Reader, patterns []string, replacement string) *redactingReader {
	return &redactingReader{
		src:         r,
		secrets:     patterns,
		replacement: replacement,
		buf:         make([]byte, redactReadSize+len(patterns[0])-1),
	}
}

type redactingReader struct {
	src         io.Reader
	secrets     []string
	replacement string
	buf         []byte
	input       []byte // unread window into buf
	pending     string // unwritten suffix of a replacement
	err         error  // terminal source error, reported after draining
}

// A prefix of a longer secret takes precedence even over a complete shorter
// match. Only a terminal read rules out extending that prefix.
func (r *redactingReader) match() (size int, needMore bool) {
	for _, s := range r.secrets {
		if len(r.input) < len(s) {
			if r.err == nil && string(r.input) == s[:len(r.input)] {
				return 0, true
			}
		} else if string(r.input[:len(s)]) == s {
			return len(s), false
		}
	}
	return 0, false
}

func (r *redactingReader) Read(p []byte) (int, error) {
	n := 0
	for r.err == nil || len(r.input) > 0 || r.pending != "" {
		if n == len(p) {
			return n, nil
		}
		if r.pending != "" {
			m := copy(p[n:], r.pending)
			n += m
			r.pending = r.pending[m:]
			continue
		}

		size, needMore := r.match()
		switch {
		case needMore:
			// Don't wait for the upstream when we already have safe output.
			if n > 0 {
				return n, nil
			}
			carry := copy(r.buf, r.input)
			m, err := r.src.Read(r.buf[carry : carry+redactReadSize])
			r.input, r.err = r.buf[:carry+m], err
			if m == 0 && err == nil {
				return 0, nil
			}
		case size > 0:
			r.input = r.input[size:]
			r.pending = r.replacement
		default:
			p[n] = r.input[0]
			n++
			r.input = r.input[1:]
		}
	}

	clear(r.buf)
	clear(r.secrets)
	*r = redactingReader{err: r.err}
	if n > 0 {
		return n, nil
	}
	return 0, r.err
}
