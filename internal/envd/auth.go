// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const accessTokenHeader = "X-Access-Token"

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

type tokenStore struct {
	mu    sync.RWMutex
	token []byte
}

func (t *tokenStore) IsSet() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.token) > 0
}

func (t *tokenStore) Equals(candidate string) bool {
	if candidate == "" {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if len(t.token) == 0 || len(candidate) != len(t.token) {
		return false
	}
	return subtle.ConstantTimeCompare(t.token, []byte(candidate)) == 1
}

func (t *tokenStore) Set(next []byte) {
	dup := make([]byte, len(next))
	copy(dup, next)
	t.mu.Lock()
	old := t.token
	t.token = dup
	t.mu.Unlock()
	wipeBytes(old)
}

func (t *tokenStore) VerifyFileSignature(path, operation, username, signature, expiration string, now time.Time) bool {
	if strings.HasPrefix(signature, "v2_") {
		expSec, err := strconv.ParseInt(expiration, 10, 64)
		if err != nil || expSec <= 0 || expiration != strconv.FormatInt(expSec, 10) || now.Unix() >= expSec {
			return false
		}
		t.mu.RLock()
		if len(t.token) == 0 {
			t.mu.RUnlock()
			return false
		}
		mac := hmac.New(sha256.New, t.token)
		t.mu.RUnlock()
		mac.Write([]byte(path + ":" + operation + ":" + username + ":" + expiration))
		expected := "v2_" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
		return subtle.ConstantTimeCompare([]byte(signature), []byte(expected)) == 1
	}
	if !strings.HasPrefix(signature, "v1_") {
		return false
	}
	if expiration != "" {
		expSec, err := strconv.ParseInt(expiration, 10, 64)
		if err != nil || now.Unix() > expSec {
			return false
		}
	}
	t.mu.RLock()
	if len(t.token) == 0 {
		t.mu.RUnlock()
		return false
	}
	raw := make([]byte, 0, len(path)+len(operation)+len(username)+len(t.token)+len(expiration)+4)
	raw = append(raw, path...)
	raw = append(raw, ':')
	raw = append(raw, operation...)
	raw = append(raw, ':')
	raw = append(raw, username...)
	raw = append(raw, ':')
	raw = append(raw, t.token...)
	if expiration != "" {
		raw = append(raw, ':')
		raw = append(raw, expiration...)
	}
	t.mu.RUnlock()

	sum := sha256.Sum256(raw)
	wipeBytes(raw)
	expected := "v1_" + base64.RawStdEncoding.EncodeToString(sum[:])
	return len(signature) == len(expected) && subtle.ConstantTimeCompare([]byte(signature), []byte(expected)) == 1
}

type ctxLock struct {
	ch chan struct{}
}

func newCtxLock() *ctxLock {
	ch := make(chan struct{}, 1)
	ch <- struct{}{}
	return &ctxLock{ch: ch}
}

func (l *ctxLock) Acquire(ctx context.Context) error {
	select {
	case <-l.ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *ctxLock) TryAcquire() bool {
	select {
	case <-l.ch:
		return true
	default:
		return false
	}
}

func (l *ctxLock) Release() {
	l.ch <- struct{}{}
}

func (s *Server) authorizeHTTP(r *http.Request, allowFileSignature string) bool {
	if !s.initialized.Load() {
		return false
	}
	if !s.tokens.IsSet() {
		return true
	}
	if token := r.Header.Get(accessTokenHeader); token != "" && s.tokens.Equals(token) {
		return true
	}
	if allowFileSignature != "" {
		q := r.URL.Query()
		sig := q.Get("signature")
		if sig != "" {
			exp := q.Get("signature_expiration")
			path := q.Get("path")
			// Verify against the exact username query parameter (empty when
			// omitted by official E2B SDKs for envd >= 0.4.0); user fallback
			// for filesystem paths/ownership stays in resolveHTTPUser.
			user := q.Get("username")
			if s.tokens.VerifyFileSignature(path, allowFileSignature, user, sig, exp, time.Now()) {
				return true
			}
		}
	}
	return false
}
