// Package observability exports factual runtime events to external consumers.
package observability

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
)

// EventType identifies the runtime observation carried by an event.
type EventType string

const (
	// EventSandboxAccepted records durable admission, not readiness.
	EventSandboxAccepted EventType = "sandbox.accepted"
	// EventSandboxCreated records creation of a sandbox.
	EventSandboxCreated EventType = "sandbox.created"
	// EventSandboxSuspended records suspension of a sandbox.
	EventSandboxSuspended EventType = "sandbox.suspended"
	// EventSandboxResumed records resumption of a sandbox.
	EventSandboxResumed EventType = "sandbox.resumed"
	// EventSandboxDeleted records deletion of a sandbox.
	EventSandboxDeleted EventType = "sandbox.deleted"
	// EventSandboxTerminated records committed removal after an unexpected exit.
	EventSandboxTerminated EventType = "sandbox.terminated"
	// EventEgressAudit records an outbound request decision.
	EventEgressAudit EventType = "egress.audit"
	// EventVolumeAttached records attachment of a volume to a sandbox.
	EventVolumeAttached EventType = "volume.attached"
	// EventVolumeDetached records detachment of a volume from a sandbox.
	EventVolumeDetached EventType = "volume.detached"
)

// RuntimeEvent describes one observation at the given time.
type RuntimeEvent struct {
	EventID    string           `json:"eventId,omitempty"`
	Type       EventType        `json:"type"`
	Time       time.Time        `json:"time"`
	SandboxID  string           `json:"sandboxID"`
	NodeID     string           `json:"nodeID,omitempty"`
	TemplateID string           `json:"templateID,omitempty"`
	VolumeID   string           `json:"volumeID,omitempty"`
	Reason     string           `json:"reason,omitempty"`
	OOMKilled  bool             `json:"oomKilled,omitempty"`
	Egress     *EgressAuditInfo `json:"egress,omitempty"`
	Resources  ResourceCounters `json:"resources,omitzero"`
}

func (ev *RuntimeEvent) ensureID() {
	if ev.EventID == "" {
		ev.EventID = rand.Text()
	}
}

// EgressAuditInfo records request metadata and the decision, not headers or bodies.
type EgressAuditInfo struct {
	Host          string `json:"host,omitempty"`
	Method        string `json:"method,omitempty"`
	Route         string `json:"route,omitempty"`
	Status        int    `json:"status,omitempty"`
	Allowed       bool   `json:"allowed"`
	BytesSent     int64  `json:"bytesSent,omitempty"`
	BytesReceived int64  `json:"bytesReceived,omitempty"`
}

// ResourceCounters holds sandbox capacity and observed usage counters.
type ResourceCounters struct {
	VCPUs      int   `json:"vcpus,omitempty"`
	MemoryMB   int   `json:"memoryMB,omitempty"`
	DiskMB     int   `json:"diskMB,omitempty"`
	CPUTimeMs  int64 `json:"cpuTimeMs,omitempty"`
	NetRxBytes int64 `json:"netRxBytes,omitempty"`
	NetTxBytes int64 `json:"netTxBytes,omitempty"`
}

// Backend receives ordered batches. Write must not retain the batch slice
// after returning and should abort promptly when its context is canceled.
type Backend interface {
	Write(ctx context.Context, batch []RuntimeEvent) error
	Close() error
}

// AsyncSinkOptions configures the queue and worker. Nonpositive sizes and
// intervals select the defaults.
type AsyncSinkOptions struct {
	// QueueSize is the number of waiting events (default 1024).
	QueueSize int
	// BatchSize is the maximum number of events per write (default 128).
	BatchSize int
	// FlushInterval bounds the wait for a partial batch (default one second).
	FlushInterval time.Duration
	// OnError receives write failures on the worker. It must return promptly.
	OnError func(error)
}

// AsyncEventSink forwards accepted events in order through one worker.
type AsyncEventSink struct {
	queue  *batchQueue[RuntimeEvent]
	file   *JSONLFileBackend
	outbox *DurableOutboxBackend
}

// NewAsyncEventSink starts a worker and takes ownership of backend.
func NewAsyncEventSink(backend Backend, opts AsyncSinkOptions) *AsyncEventSink {
	return newAsyncEventSink(backend, opts, backend.Close)
}

func newAsyncEventSink(backend Backend, opts AsyncSinkOptions, release func() error) *AsyncEventSink {
	if opts.QueueSize <= 0 {
		opts.QueueSize = 1024
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = 128
	}
	if opts.FlushInterval <= 0 {
		opts.FlushInterval = time.Second
	}
	write := func(ctx context.Context, batch []RuntimeEvent) error {
		err := backend.Write(ctx, batch)
		if err != nil && opts.OnError != nil {
			opts.OnError(err)
		}
		return err
	}
	file, _ := backend.(*JSONLFileBackend)
	outbox, _ := backend.(*DurableOutboxBackend)
	return &AsyncEventSink{
		queue:  newBatchQueue(opts.QueueSize, opts.BatchSize, opts.FlushInterval, write, release),
		file:   file,
		outbox: outbox,
	}
}

// PrepareJSONLReload creates a separate queue for the same pinned destination.
// Both generations share one rotation owner while the previous queue drains.
// The caller closes the replacement if it does not publish it.
func (s *AsyncEventSink) PrepareJSONLReload(maxBytes int64, maxBackups int, opts AsyncSinkOptions) (*AsyncEventSink, func(), error) {
	b := s.file
	if b == nil {
		return nil, nil, errors.New("event sink has no JSONL destination to reload")
	}
	b.mu.Lock()
	if b.refs == 0 {
		b.mu.Unlock()
		return nil, nil, os.ErrClosed
	}
	b.refs++
	b.mu.Unlock()
	return NewAsyncEventSink(b, opts), func() {
		b.mu.Lock()
		b.maxBytes, b.maxBackups = maxBytes, maxBackups
		b.mu.Unlock()
	}, nil
}

// Emit queues a snapshot without waiting for space, shutdown, or the backend.
// It supplies a stable ID and the current UTC time when omitted.
func (s *AsyncEventSink) Emit(ev RuntimeEvent) bool {
	return s.queue.offerPrepared(func() RuntimeEvent {
		ev.ensureID()
		if ev.Time.IsZero() {
			ev.Time = time.Now().UTC()
		}
		if ev.Egress != nil {
			audit := *ev.Egress
			ev.Egress = &audit
		}
		return ev
	})
}

// DroppedCount returns the number of events rejected by Emit.
func (s *AsyncEventSink) DroppedCount() uint64 { return s.queue.rejected.Load() }

// Close stops admission, flushes accepted events and returns the backend's
// close error. If ctx expires, Close cancels the worker's writes and returns
// ctx.Err(). Repeated calls wait for the same shutdown.
func (s *AsyncEventSink) Close(ctx context.Context) error { return s.queue.Close(ctx) }

// JSONLFileBackend appends newline-delimited events to a rotating file.
type JSONLFileBackend struct {
	mu         sync.Mutex
	refs       int
	path       string
	maxBytes   int64
	maxBackups int
	file       *os.File
	size       int64
}

// NewJSONLFileBackend opens path with mode 0600 in a caller-managed directory.
// Nonpositive maxBytes disables rotation. Zero backups discards the old file's
// contents on rotation. A single oversized record is never split.
func NewJSONLFileBackend(path string, maxBytes int64, maxBackups int) (*JSONLFileBackend, error) {
	b := &JSONLFileBackend{refs: 1, path: path, maxBytes: maxBytes, maxBackups: maxBackups}
	if err := b.open(); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *JSONLFileBackend) open() error {
	f, err := os.OpenFile(b.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err == nil && info.Mode().Perm() != 0o600 {
		err = f.Chmod(0o600)
	}
	if err != nil {
		f.Close()
		return err
	}
	b.file, b.size = f, info.Size()
	return nil
}

// Write appends one complete JSON line per event, rotating between records.
func (b *JSONLFileBackend) Write(ctx context.Context, batch []RuntimeEvent) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.file == nil {
		return os.ErrClosed
	}
	var line bytes.Buffer
	enc := json.NewEncoder(&line)
	for i := range batch {
		if err := ctx.Err(); err != nil {
			return err
		}
		line.Reset()
		if err := enc.Encode(&batch[i]); err != nil {
			return err
		}
		if b.maxBytes > 0 && b.size > 0 && int64(line.Len()) > b.maxBytes-b.size {
			if err := b.rotate(); err != nil {
				return err
			}
		}
		n, err := b.file.Write(line.Bytes())
		b.size += int64(n)
		if err != nil {
			return err
		}
	}
	return nil
}

func (b *JSONLFileBackend) rotate() error {
	if b.maxBackups <= 0 {
		if err := b.file.Truncate(0); err != nil {
			return err
		}
		b.size = 0
		return nil
	}
	// Rename replaces the oldest backup before shifting the newer ones.
	next := b.path + "." + strconv.Itoa(b.maxBackups)
	for i := b.maxBackups - 1; i > 0; i-- {
		prev := b.path + "." + strconv.Itoa(i)
		if err := os.Rename(prev, next); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		next = prev
	}
	if err := os.Rename(b.path, next); err != nil {
		return err
	}
	if err := b.closeFile(); err != nil {
		return err
	}
	return b.open()
}

// Close syncs and closes the current file.
func (b *JSONLFileBackend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.refs != 0 {
		b.refs--
	}
	if b.refs == 0 {
		return b.closeFile()
	}
	return nil
}

func (b *JSONLFileBackend) closeFile() error {
	if b.file == nil {
		return nil
	}
	err := errors.Join(b.file.Sync(), b.file.Close())
	b.file = nil
	return err
}

const eventHTTPTimeout = 10 * time.Second

// HTTPBatchBackend posts a JSON envelope containing one batch per request.
type HTTPBatchBackend struct {
	endpoint   string
	client     *http.Client
	headers    http.Header
	ownsClient bool
}

// NewHTTPBatchBackend copies headers and uses the supplied client unchanged.
// A nil client selects a ten-second timeout and disables redirects.
func NewHTTPBatchBackend(endpoint string, client *http.Client, headers http.Header) *HTTPBatchBackend {
	if client == nil {
		client = &http.Client{
			Timeout: eventHTTPTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &HTTPBatchBackend{endpoint: endpoint, client: client, headers: headers.Clone()}
}

// OpenHTTPBatchBackend loads a private client when export files are configured.
// Without those files it preserves the default event delivery transport.
func OpenHTTPBatchBackend(endpoint, headersFile, caFile string) (*HTTPBatchBackend, error) {
	if headersFile == "" && caFile == "" {
		return NewHTTPBatchBackend(endpoint, nil, nil), nil
	}
	client, headers, err := LoadHTTPExportClient(endpoint, headersFile, caFile, eventHTTPTimeout)
	if err != nil {
		return nil, err
	}
	return &HTTPBatchBackend{endpoint: endpoint, client: client, headers: headers, ownsClient: true}, nil
}

// Write posts batch once. Only 2xx responses are successful.
func (b *HTTPBatchBackend) Write(ctx context.Context, batch []RuntimeEvent) error {
	if batch == nil {
		batch = []RuntimeEvent{}
	}
	body, err := json.Marshal(struct {
		Events []RuntimeEvent `json:"events"`
	}{Events: batch})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	for key, values := range b.headers {
		for _, value := range values {
			req.Header.Add(key, value)
		}
	}
	req.Header.Set("Content-Type", "application/json")
	if id, ok := ctx.Value(outboxBatchKey{}).(string); ok {
		req.Header.Set("X-CellGlen-Outbox-Batch", id)
	}
	resp, err := b.client.Do(req)
	if err != nil {
		if b.ownsClient {
			return errors.New("event export request failed")
		}
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP status %d", resp.StatusCode)
	}
	return nil
}

// Close retires the private transport, leaving caller and shared clients available.
func (b *HTTPBatchBackend) Close() error {
	if b.ownsClient {
		b.client.CloseIdleConnections()
	}
	return nil
}
