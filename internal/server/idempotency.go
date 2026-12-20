package server

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/managementjson"
)

var errIdempotencyConflict = errors.New("Idempotency-Key already used with a different request body")

func validIdempotencyKey(values []string) bool {
	if len(values) != 1 || len(values[0]) > 128 || strings.TrimSpace(values[0]) == "" {
		return false
	}
	for i := range len(values[0]) {
		if b := values[0][i]; b < 0x20 || b > 0x7e {
			return false
		}
	}
	return true
}

// Consume the entire HTTP framing before reserving a key. The buffered decode
// below has no socket, so only this read may arm or clear its deadline.
func (s *sandboxGateway) readCreateBody(w http.ResponseWriter, r *http.Request) (body []byte, ok bool) {
	rc := http.NewResponseController(w)
	defer func() {
		if !ok && r.ProtoMajor == 1 {
			r.Close = true
			w.Header().Set("Connection", "close")
			_ = rc.SetReadDeadline(time.Now())
		}
	}()
	allowance, err := managementjson.Allowance(s.cfg.ManagementBodyTimeoutSeconds)
	if err != nil {
		return nil, false
	}
	deadline := time.Now().Add(allowance)
	deadlineErr := rc.SetReadDeadline(deadline)
	// In-process recorders have no connection. A real server must support deadlines.
	if deadlineErr != nil && (!errors.Is(deadlineErr, http.ErrNotSupported) || r.Context().Value(http.ServerContextKey) != nil) {
		return nil, false
	}
	body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil || !time.Now().Before(deadline) {
		return nil, false
	}
	if deadlineErr == nil && rc.SetReadDeadline(time.Time{}) != nil {
		return nil, false
	}
	return body, true
}

type createCapture struct {
	bytes.Buffer
	header http.Header
	status int
}

func (w *createCapture) Header() http.Header            { return w.header }
func (w *createCapture) WriteHeader(status int)         { w.status = status }
func (*createCapture) SetReadDeadline(time.Time) error  { return nil }
func (*createCapture) SetWriteDeadline(time.Time) error { return nil }

type createEntry struct {
	key         string
	fingerprint [sha256.Size]byte
	done        chan struct{}
	waiters     int
	cancel      context.CancelFunc
	canceled    bool
	expires     time.Time
	status      int
	body        []byte
	trace       string
}

type idempotencyStore struct {
	pg         *sql.DB // When set, PostgreSQL is authoritative; no local replay cache.
	mu         sync.Mutex
	entries    map[string]*createEntry
	completed  list.List // FIFO by completion, never by last replay.
	now        func() time.Time
	maxEntries int
}

func (c *idempotencyStore) evictOldest() {
	old := c.completed.Remove(c.completed.Front()).(*createEntry)
	delete(c.entries, old.key)
}

// Only the first waiter receives a work context. A different fingerprint does
// not join the flight, and a full store never evicts work still in progress.
func (c *idempotencyStore) join(ctx context.Context, key string, fingerprint [sha256.Size]byte) (*createEntry, context.Context) {
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]*createEntry)
		if c.now == nil {
			c.now = time.Now
		}
		if c.maxEntries == 0 {
			c.maxEntries = 8192
		}
	}
	for {
		now := c.now()
		for front := c.completed.Front(); front != nil && !now.Before(front.Value.(*createEntry).expires); front = c.completed.Front() {
			c.evictOldest()
		}
		e := c.entries[key]
		if e == nil {
			break
		}
		if e.cancel != nil && e.canceled {
			// The abandoned worker may still publish a live sandbox.
			done := e.done
			c.mu.Unlock()
			select {
			case <-done:
				c.mu.Lock()
				continue
			case <-ctx.Done():
				return nil, nil
			}
		}
		if e.cancel != nil && e.fingerprint == fingerprint {
			e.waiters++
		}
		c.mu.Unlock()
		return e, nil
	}
	defer c.mu.Unlock()
	if len(c.entries) >= c.maxEntries {
		if c.completed.Len() == 0 {
			return nil, nil
		}
		c.evictOldest()
	}
	work, cancel := context.WithCancel(context.WithoutCancel(ctx))
	e := &createEntry{key: key, fingerprint: fingerprint, done: make(chan struct{}), waiters: 1, cancel: cancel}
	c.entries[key] = e
	return e, work
}

func (e *createEntry) capture(r *http.Request, next http.HandlerFunc) {
	w := &createCapture{header: make(http.Header)}
	next(w, r)
	e.status, e.body, e.trace = w.status, w.Bytes(), w.header.Get(phaseTraceHeader)
}

func (e *createEntry) respond(w http.ResponseWriter, r *http.Request) {
	if e.status == 0 {
		reject(w, http.StatusServiceUnavailable, "sandbox initialization failed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if e.trace != "" && r.Header.Get(phaseTraceHeader) == "1" {
		w.Header().Set(phaseTraceHeader, e.trace)
	}
	w.WriteHeader(e.status)
	_, _ = w.Write(e.body)
}

func (s *sandboxGateway) runKeyedCreate(e *createEntry, r *http.Request, next http.HandlerFunc) {
	defer e.cancel()
	if s.wakeBaseCtx != nil {
		stop := context.AfterFunc(s.wakeBaseCtx, e.cancel)
		defer stop()
	}
	if r.Context().Err() == nil && (s.wakeBaseCtx == nil || s.wakeBaseCtx.Err() == nil) {
		e.capture(r, next)
	}
	c := &s.idempotency
	c.mu.Lock()
	defer c.mu.Unlock()
	if e.status == http.StatusCreated && (s.wakeBaseCtx == nil || s.wakeBaseCtx.Err() == nil) {
		e.expires = c.now().Add(10 * time.Minute)
		c.completed.PushBack(e)
	} else {
		delete(c.entries, e.key)
	}
	e.cancel = nil // Do not retain the request context in the replay cache.
	close(e.done)
}

func (s *sandboxGateway) withCreateIdempotency(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		values, present := r.Header["Idempotency-Key"]
		if !present {
			next(w, r)
			return
		}
		if !validIdempotencyKey(values) {
			reject(w, http.StatusBadRequest, "invalid Idempotency-Key header")
			return
		}
		raw, ok := s.readCreateBody(w, r)
		if !ok {
			reject(w, http.StatusBadRequest, "invalid creation request")
			return
		}
		if r.Context().Err() != nil {
			return
		}
		fingerprint := sha256.Sum256(raw)
		c := &s.idempotency
		if c.pg != nil {
			e := createEntry{key: values[0], fingerprint: fingerprint}
			s.postgresKeyedCreate(w, r, &e, raw, next)
			return
		}
		e, work := c.join(r.Context(), values[0], fingerprint)
		if e == nil {
			if r.Context().Err() != nil {
				return
			}
			reject(w, http.StatusServiceUnavailable, "too many in-flight creation requests")
			return
		}
		if e.fingerprint != fingerprint {
			reject(w, http.StatusConflict, errIdempotencyConflict.Error())
			return
		}
		if work != nil {
			req := r.WithContext(work)
			req.Body = io.NopCloser(bytes.NewReader(raw))
			go s.runKeyedCreate(e, req, next)
		}
		select {
		case <-r.Context().Done():
			c.mu.Lock()
			if e.cancel != nil {
				e.waiters--
				if e.waiters == 0 {
					e.canceled = true
					e.cancel()
				}
			}
			c.mu.Unlock()
		case <-e.done:
			e.respond(w, r)
		}
	}
}
