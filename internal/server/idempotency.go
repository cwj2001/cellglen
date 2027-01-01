package server

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

var errIdempotencyConflict = errors.New("Idempotency-Key already used with a different request body")

const minBoundIdempotencyRetention = time.Hour

func boundIdempotencyRetention(operationTimeoutSeconds int) time.Duration {
	opTimeout := time.Duration(operationTimeoutSeconds) * time.Second
	return max(minBoundIdempotencyRetention, 2*opTimeout)
}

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

// An unresolved dispatch can be replayed at its original owner while retained,
// even after the flight or its controller claim lease ends.
type createOwner struct {
	ownerNodeID, ownerIncarnation string
	sandboxID, operationID        string
}

type createEntry struct {
	createOwner
	claimToken  string
	bindErr     error
	replaying   bool
	remote      bool
	terminal    bool // The owner settled this dispatch; retain its failure like a success.
	key         string
	fingerprint [sha256.Size]byte
	done        chan struct{}
	waiters     int
	cancel      context.CancelFunc
	canceled    bool
	expires     time.Time
	fifoElem    *list.Element
	status      int
	body        []byte
	trace       string
	location    string
}

type idempotencyStore struct {
	pg           *sql.DB
	guardFn      func() controllerWriteGuard
	onShed       func()
	mu           sync.Mutex
	entries      map[string]*createEntry
	completed    list.List // FIFO by completion, never by last replay.
	pendingBound list.List // Only settled flights; a retry unlinks its predecessor.
	now          func() time.Time
	maxEntries   int
	boundTTL     time.Duration
}

func (c *idempotencyStore) boundRetention() time.Duration {
	return max(minBoundIdempotencyRetention, c.boundTTL)
}

func (c *idempotencyStore) evictOldest(fifo *list.List) {
	old := fifo.Remove(fifo.Front()).(*createEntry)
	old.fifoElem = nil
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
	var owner createOwner
	for {
		now := c.now()
		for _, fifo := range [...]*list.List{&c.completed, &c.pendingBound} {
			for front := fifo.Front(); front != nil && !now.Before(front.Value.(*createEntry).expires); front = fifo.Front() {
				c.evictOldest(fifo)
			}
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
		if e.fingerprint == fingerprint {
			if e.cancel == nil && !e.completed() {
				// Previous waiters may still be reading the failed response.
				// Give the retry a new flight, not a mutable copy of its result.
				c.pendingBound.Remove(e.fifoElem)
				e.fifoElem = nil
				owner = e.createOwner
				break
			}
			if e.cancel != nil {
				e.waiters++
			}
		}
		c.mu.Unlock()
		return e, nil
	}
	defer c.mu.Unlock()
	if owner.ownerNodeID == "" && len(c.entries) >= c.maxEntries {
		switch {
		case c.completed.Len() != 0:
			c.evictOldest(&c.completed)
		case c.pendingBound.Len() != 0:
			c.evictOldest(&c.pendingBound)
		default:
			return nil, nil
		}
	}
	work, cancel := context.WithCancel(context.WithoutCancel(ctx))
	e := &createEntry{createOwner: owner, key: key, fingerprint: fingerprint, done: make(chan struct{}), waiters: 1, cancel: cancel}
	c.entries[key] = e
	return e, work
}

func (e *createEntry) completed() bool {
	return e.terminal || e.status == http.StatusCreated || e.status == http.StatusAccepted
}

func (e *createEntry) capture(r *http.Request, next http.HandlerFunc) {
	e.replaying = e.ownerNodeID != ""
	r = r.WithContext(context.WithValue(r.Context(), createEntryKey{}, e))
	w := &createCapture{header: make(http.Header)}
	next(w, r)
	e.status, e.body, e.trace = w.status, w.Bytes(), w.header.Get(phaseTraceHeader)
	e.location = w.header.Get("Location")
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
	if e.status == http.StatusAccepted {
		acceptedHeaders(w, r, e.location)
		if bytes.Contains(e.body, []byte(`"buildID":`)) {
			var response struct{ BuildID string }
			if json.Unmarshal(e.body, &response) == nil && response.BuildID != "" {
				w.Header().Set("Retry-After", "2")
			}
		}
	}
	w.WriteHeader(e.status)
	_, _ = w.Write(e.body)
}

func (s *sandboxGateway) respondKeyedCreate(e *createEntry, w http.ResponseWriter, r *http.Request) {
	// A waiter or PG claim can outlive the parent even when auth succeeded
	// before joining it. Do not replay a credential-bearing success then.
	if principal := spawnPrincipal(r.Context()); principal != nil && e.status == http.StatusCreated {
		if _, live := s.liveSpawnDeadline(w, r.Context(), principal.claims); !live {
			return
		}
	}
	e.respond(w, r)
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
	switch {
	case e.completed():
		e.expires = c.now().Add(10 * time.Minute)
		e.fifoElem = c.completed.PushBack(e)
	case e.ownerNodeID == "":
		delete(c.entries, e.key)
	default:
		e.expires = c.now().Add(c.boundRetention())
		e.fifoElem = c.pendingBound.PushBack(e)
	}
	e.cancel = nil // Do not retain the request context in the replay cache.
	close(e.done)
}

type createEntryKey struct{}

func keyedEntry(ctx context.Context) *createEntry {
	e, _ := ctx.Value(createEntryKey{}).(*createEntry)
	return e
}

// Replays do not compete for fresh placement. Even a full or draining node
// can return its existing operation. A replacement incarnation cannot.
func (d *executionRouter) boundCreateNode(e *createEntry, requiresPlaceholderSubstitutions bool) (*executionNode, func(), error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := d.byID[e.ownerNodeID]
	if n == nil || d.closed {
		return nil, nil, nodeagent.ErrNotFound
	}
	if birth := n.info.Owner.Incarnation; birth != e.ownerIncarnation {
		// A missing or incomplete observation isn't evidence of replacement.
		e.terminal = n.capabilityObserved && birth != "" && n.info.Owner.NodeID == e.ownerNodeID && n.info.Heartbeat.Incarnation == birth
		return nil, nil, nodeagent.ErrNotFound
	}
	if requiresPlaceholderSubstitutions && !n.supportsPlaceholderSubstitutions() {
		return nil, nil, errors.New("bound execution node does not support dynamic placeholder substitutions")
	}
	complete, err := d.trackSelection(n)
	return n, complete, err
}

// A failed instance settles the original async dispatch, even when the
// accompanying error is a raw exit cause rather than a mutation refusal.
func (s *sandboxGateway) rejectFailedCreate(w http.ResponseWriter, entry *createEntry, instance core.Instance, err error) {
	if entry != nil {
		entry.terminal = true
	}
	s.rejectIfFailed(w, instance, err)
}

// A refusal of a later attempt (for example, a closed node) does not prove
// that the original, ambiguous dispatch never executed.
func (e *createEntry) recordRefusal(err error) {
	var refusal *nodeagent.Error
	if !errors.As(err, &refusal) || refusal.Pending || !refusal.CleanupComplete() ||
		e.remote && !refusal.AuthenticatedDisposition() || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return
	}
	// A journaled startup can fail before the native creator is called.
	// A placement refusal, in contrast, only describes this attempt.
	if refusal.NativeStarted() || refusal.Code == "execution_failed" || refusal.Code == "template_build_failed" || refusal.Code == "storage_busy" ||
		refusal.Code == "instance_cancelled" || refusal.Code == "expired" || refusal.Code == "not_found" ||
		!e.replaying && refusal.Code == "operation_conflict" {
		e.terminal = true
	} else if !e.replaying {
		e.createOwner = createOwner{}
	}
}

// Build IDs can contain hyphens. Strip the fixed key fingerprint from the
// right rather than splitting on a delimiter inside the immutable build ID.
func (e *createEntry) importBuildID() string {
	rest, ok := strings.CutPrefix(e.operationID, "import-")
	if !ok {
		return ""
	}
	key := sha256.Sum256([]byte(e.key))
	build, ok := strings.CutSuffix(rest, "-"+hex.EncodeToString(key[:]))
	if !ok || !templatebuild.ValidBuildID(build) {
		return ""
	}
	return build
}

// The delivery record was written before the owner binding. Reconstruct the
// original command even if the first controller died before sending it. If a
// rebuild has retired that generation, only a read of the original owner is
// permitted; there is no publication left to authorize a new admission.
func (s *sandboxGateway) boundImport(w http.ResponseWriter, r *http.Request, e *createEntry, build string) (templatebuild.BuildRecord, bool) {
	if build == "" {
		reject(w, http.StatusConflict, "invalid bound import identity")
		return templatebuild.BuildRecord{}, false
	}
	if metadata, ok := s.templateMetadata.(interface {
		LookupTemplateInstall(context.Context, string, string) (templatebuild.BuildRecord, error)
	}); ok {
		rec, err := metadata.LookupTemplateInstall(r.Context(), e.ownerNodeID, build)
		if err == nil && rec.BuildID == build && (rec.Status == templatebuild.StatusReady || rec.Status == templatebuild.StatusBuilding) {
			return rec, true
		}
		if err != nil && !errors.Is(err, templatebuild.ErrNotFound) {
			templateBuildError(w, err)
			return templatebuild.BuildRecord{}, false
		}
	}
	node, release, err := s.router.boundCreateNode(e, false) // this path only reads the bound sandbox
	if err != nil {
		s.creationError(w, err)
		return templatebuild.BuildRecord{}, false
	}
	defer release()
	id, err := core.ExecutionIDForOperation(node.info.RouteTag, false, e.operationID+":"+hex.EncodeToString(e.fingerprint[:]))
	if err != nil || id != e.sandboxID {
		reject(w, http.StatusConflict, "invalid bound sandbox identity")
		return templatebuild.BuildRecord{}, false
	}
	instance, err := node.service.Instance(r.Context(), id)
	switch {
	case err != nil && instance.State != "failed":
		s.creationError(w, err)
	case instance.ID != id || instance.Owner != node.info.Owner:
		reject(w, http.StatusConflict, "bound import owner changed")
	case instance.State == "failed":
		s.rejectFailedCreate(w, e, instance, err)
	default:
		s.writeCreateResponse(w, r, instance, "create:"+e.operationID, build)
	}
	return templatebuild.BuildRecord{}, false
}

// Both ordinary creates and snapshot creates pass here before node I/O. Sync
// creates retain a unique operation per key lifetime. Async identities also
// survive a cold controller cache at the same authority.
func (s *sandboxGateway) createRequestFor(r *http.Request, node *executionNode, templateID string, seconds int, awaitBuild string) (nodeagent.CreateRequest, error) {
	e := keyedEntry(r.Context())
	async := asyncRequested(r) || awaitBuild != ""
	if e != nil {
		// A new flight (including PostgreSQL takeover) only inherits identity.
		e.remote = node.config.Address != ""
	}
	if e != nil && e.replaying {
		if e.ownerNodeID != node.config.ID || e.ownerIncarnation != node.info.Owner.Incarnation ||
			awaitBuild != "" && !strings.HasPrefix(e.operationID, "import-"+awaitBuild+"-") {
			return nodeagent.CreateRequest{}, nodeagent.ErrNotFound
		}
		return nodeagent.CreateRequest{ID: e.sandboxID, OperationID: e.operationID, TemplateID: templateID, TimeoutSeconds: seconds, Async: async}, nil
	}
	var q nodeagent.CreateRequest
	var err error
	if e != nil && async {
		key := sha256.Sum256([]byte(e.key))
		op := "async-" + hex.EncodeToString(key[:])
		if awaitBuild != "" {
			op = "import-" + awaitBuild + "-" + hex.EncodeToString(key[:])
		}
		q = nodeagent.CreateRequest{OperationID: op, TemplateID: templateID, TimeoutSeconds: seconds}
		q.ID, err = core.ExecutionIDForOperation(node.info.RouteTag, false, op+":"+hex.EncodeToString(e.fingerprint[:]))
	} else {
		q, err = s.requestForTemplate(node, templateID, seconds)
	}
	q.Async = async
	if err != nil || e == nil {
		return q, err
	}
	e.createOwner = createOwner{node.config.ID, node.info.Owner.Incarnation, q.ID, q.OperationID}
	if s.idempotency.pg != nil {
		if err = s.idempotency.bindPostgres(r.Context(), e); err != nil {
			// No command was dispatched. Finalization may delete only our own
			// claim, even if the UPDATE succeeded but its reply was lost.
			e.createOwner = createOwner{}
			e.bindErr = err
		}
	}
	return q, err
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
		async := asyncRequested(r)
		fingerprintBody := raw
		if async {
			// A synchronous request cannot join a flight returning 202.
			fingerprintBody = append(raw, 0)
		}
		fingerprint := sha256.Sum256(fingerprintBody)
		key := values[0]
		if principal := spawnPrincipal(r.Context()); principal != nil {
			// Public keys cannot contain control characters, so a caller
			// cannot alias an internal namespace with a crafted header.
			key = "\x01spawn:" + scopedSpawnIdentity(principal, key)
		}
		c := &s.idempotency
		if c.pg != nil {
			e := createEntry{key: key, fingerprint: fingerprint}
			s.postgresKeyedCreate(w, r, &e, raw, next)
			return
		}
		e, work := c.join(r.Context(), key, fingerprint)
		if e == nil {
			if r.Context().Err() != nil {
				return
			}
			s.rejectCapacity(w, "too many in-flight creation requests")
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
			s.respondKeyedCreate(e, w, r)
		}
	}
}
