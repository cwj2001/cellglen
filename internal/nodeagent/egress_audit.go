package nodeagent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress/nflog"
	"github.com/cwj2001/cellglen/internal/egressaudit"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
	"golang.org/x/sync/singleflight"
)

type EgressAuditQuery struct {
	SandboxID string `json:"sandboxID"`
	Cursor    string `json:"cursor,omitempty"`
	Limit     int    `json:"limit,omitempty"`
}
type EgressAuditResult struct {
	Owner core.ExecutionOwner `json:"owner"`
	Page  egressaudit.Page    `json:"page"`
}
type EgressAuditService interface {
	EgressAudit(context.Context, EgressAuditQuery) (EgressAuditResult, error)
}

func validEgressAuditQuery(q EgressAuditQuery) bool {
	return identifier.MatchString(q.SandboxID) && q.Limit >= 0 && q.Limit <= egressaudit.MaxPage && len(q.Cursor) <= 2048
}
func (s *serviceMethods) EgressAudit(ctx context.Context, q EgressAuditQuery) (EgressAuditResult, error) {
	if !validEgressAuditQuery(q) {
		return EgressAuditResult{}, &Error{Code: "invalid_request", Cleaned: true}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	r, err := s.invoke(ctx, command{Operation: "egressAudit", Audit: &q})
	if err != nil {
		return EgressAuditResult{}, err
	}
	if r.Audit == nil || r.Audit.Owner != r.Owner || !ValidateEgressAudit(q, *r.Audit) {
		return EgressAuditResult{}, &Error{Code: "diagnostics_unavailable", Cleaned: true}
	}
	return *r.Audit, nil
}
func ValidateEgressAudit(q EgressAuditQuery, r EgressAuditResult) bool {
	limit := q.Limit
	if limit == 0 {
		limit = 25
	}
	if r.Page.Version != 1 || len(r.Page.Records) > limit || len(r.Page.NextCursor) > 2048 || !egressaudit.ValidCounters(r.Page.Counters) {
		return false
	}
	if r.Page.AttachmentUnavailable && r.Page.LostCountKnown {
		return false
	}
	var last int64
	for _, v := range r.Page.Records {
		if v.SandboxID != q.SandboxID || v.ID <= last || !egressaudit.ValidRecord(v) {
			return false
		}
		last = v.ID
	}
	return true
}

type egressAuditProblem struct {
	slot  int
	birth string
}

type egressAuditStream struct {
	id       string
	helperID string
	slot     int
	birth    string
	stream   *firecracker.AuditStream
	receipt  atomic.Pointer[firecracker.NetworkReceipt]
	cancel   context.CancelFunc
	life     context.Context
	stopping bool

	// One poller owns the delta baseline, including diagnostics and teardown.
	activity chan struct{}
	polls    chan counterRequest
}

type counterRequest struct {
	ctx  context.Context
	done chan struct{}
}

type egressAuditAttach struct {
	cancel context.CancelFunc
}

type egressAuditRuntime struct {
	store                      *egressaudit.Store
	collector                  *egressaudit.Collector
	mu                         sync.Mutex
	closed                     bool
	streams                    map[string]*egressAuditStream
	attaching                  map[string]*egressAuditAttach
	degraded                   map[string]egressAuditProblem
	integrity                  map[string]bool
	wg                         sync.WaitGroup
	ctx                        context.Context
	counterSlots               chan struct{}
	counterIdle, counterActive time.Duration

	auditMu     sync.Mutex
	auditClosed bool
	auditQueue  chan egressaudit.Record
	auditDone   chan struct{}
	auditCancel context.CancelFunc

	probeGroup   singleflight.Group
	probeOKUntil time.Time // guarded by mu
	probeNow     func() time.Time
	probeFn      func(context.Context) error
}

func (a *Agent) stopEgressAudit() {
	a.stopEgressBroker()
	r := a.egressAudit
	if r != nil {
		r.stopBrokerAudit()
	}
	a.stopEgressDNS()
	if r == nil {
		return
	}
	r.mu.Lock()
	r.closed = true
	r.probeOKUntil = time.Time{}
	for key, pending := range r.attaching {
		pending.cancel()
		delete(r.attaching, key)
	}
	for _, stream := range r.streams {
		stream.stopping = true
		stream.cancel()
	}
	r.mu.Unlock()
	r.wg.Wait()
	r.collector.Close()
	r.store.Close()
}
func (a *Agent) startEgressAudit(ctx context.Context) error {
	s, err := egressaudit.Open(a.cfg.StateDir)
	if err != nil {
		return err
	}
	a.egressAudit = &egressAuditRuntime{
		store: s, streams: make(map[string]*egressAuditStream), attaching: make(map[string]*egressAuditAttach),
		degraded: make(map[string]egressAuditProblem), integrity: make(map[string]bool), ctx: ctx,
		counterSlots: make(chan struct{}, 8), counterIdle: 120 * time.Second, counterActive: 30 * time.Second,
	}
	a.egressDNS = newEgressDNSRuntime(ctx)
	if err := a.loadEgressIntegrityFences(); err != nil {
		a.stopEgressDNS()
		a.egressDNS = nil
		a.egressAudit = nil
		s.Close()
		return err
	}
	a.egressAudit.startBrokerAudit(s.Put)
	a.egressAudit.collector = egressaudit.NewCollector(context.WithoutCancel(ctx), s, a.cfg.ID, a.egressBindingForSlot)
	if engine, ok := a.engine.(interface {
		SetBrokerProvider(worker.BrokerProvider)
	}); ok {
		engine.SetBrokerProvider(a)
	}
	if engine, ok := a.engine.(interface {
		SetEgressAuditObserver(func(context.Context, string, string, int, firecracker.NetworkReceipt) error, func(int, string)) error
	}); ok {
		// Registration reattaches existing slots; one unavailable reader must
		// not discard the node's journal/recovery/deletion authority. The same
		// callback keeps strict pre-boot failures after registration completes.
		var registering atomic.Bool
		registering.Store(true)
		attach := func(call context.Context, helper, id string, slot int, receipt firecracker.NetworkReceipt) error {
			err := a.AttachEgressAudit(call, helper, id, slot, receipt)
			if err != nil {
				a.recordAuditAttachmentFailure(id, slot, receipt.Birth, err)
				s.Loss("attach", 0, time.Now().UTC())
				if registering.Load() {
					return nil
				}
			}
			return err
		}
		err = engine.SetEgressAuditObserver(attach, a.DetachEgressAudit)
		registering.Store(false)
		if err != nil {
			// A directory/registration failure may not identify a slot. Preserve
			// node authority and explicitly retain the unknown observation gap.
			s.Loss("attach", 0, time.Now().UTC())
		}
	}
	return nil
}

// egressAuditPersistenceProbeTimeout bounds the SQLite persistence health
// probe during sandbox creation. 100ms proved too tight under 600+ active audit
// streams contending on the single SQLite writer mutex; 1s (aligned with
// egressaudit's _busy_timeout=1000) tolerates brief write contention while
// still failing fast on wedged storage.
const egressAuditPersistenceProbeTimeout = time.Second
const egressAuditPersistenceProbeTTL = 500 * time.Millisecond

func storeAvailable(r *egressAuditRuntime) bool {
	return r.store == nil || r.store.Snapshot().PersistenceAvailable
}

func (r *egressAuditRuntime) cachedPersistenceProbe(now func() time.Time) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false, egressaudit.ErrPersistenceUnavailable
	}
	if !r.probeOKUntil.IsZero() && now().Before(r.probeOKUntil) {
		if storeAvailable(r) {
			return true, nil
		}
		// A failed write or store close overrides even a recent success.
		r.probeOKUntil = time.Time{}
	}
	return false, nil
}

func (a *Agent) checkEgressAuditPersistence(ctx context.Context) error {
	r := a.egressAudit
	if r == nil {
		return egressaudit.ErrPersistenceUnavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	now := r.probeNow
	if now == nil {
		now = time.Now
	}
	if ok, err := r.cachedPersistenceProbe(now); ok || err != nil {
		return err
	}

	ch := r.probeGroup.DoChan("persistence", func() (any, error) {
		// A previous flight may have completed since the initial miss.
		if ok, err := r.cachedPersistenceProbe(now); ok || err != nil {
			return nil, err
		}
		// The runtime owns the write. Each caller can independently stop waiting.
		base := r.ctx
		if base == nil {
			base = context.Background()
		}
		probe, cancel := context.WithTimeout(base, egressAuditPersistenceProbeTimeout)
		defer cancel()
		probeFn := r.probeFn
		if probeFn == nil {
			probeFn = r.store.CheckPersistence
		}
		err := probeFn(probe)
		r.mu.Lock()
		if err == nil && !r.closed && storeAvailable(r) {
			r.probeOKUntil = now().Add(egressAuditPersistenceProbeTTL)
		} else {
			r.probeOKUntil = time.Time{}
		}
		r.mu.Unlock()
		return nil, err
	})
	select {
	case res := <-ch:
		if res.Err != nil {
			return res.Err
		}
		r.mu.Lock()
		closed := r.closed
		r.mu.Unlock()
		if closed || !storeAvailable(r) {
			return egressaudit.ErrPersistenceUnavailable
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (a *Agent) nativeIDFor(id string) string {
	if engine, ok := a.engine.(interface{ NativeIDFor(string) string }); ok {
		return cmp.Or(engine.NativeIDFor(id), id)
	}
	return id
}

// AttachEgressAudit finishes attachment before guest execution.
func (a *Agent) AttachEgressAudit(ctx context.Context, helper, id string, slot int, receipt firecracker.NetworkReceipt) error {
	r := a.egressAudit
	if r == nil {
		return errors.New("egress audit unavailable")
	}
	a.mu.Lock()
	if a.closed || a.selfFenced.Load() {
		a.mu.Unlock()
		return ErrClosed
	}
	_, phase, readErr := a.journal.instance(id)
	a.mu.Unlock()
	reattaching := readErr == nil && (phase == "ready" || phase == "paused")
	if err := a.checkEgressAuditPersistence(ctx); err != nil {
		// Reattaching an already running/resident-paused guest must not revoke
		// its installed policy or discard its execution/recovery authority.
		if !reattaching {
			return err
		}
	}
	if err := a.BindEgressReceipt(id, slot, receipt); err != nil {
		return err
	}
	if err := a.attachEgressDNS(ctx, helper, id, slot, receipt); err != nil {
		return err
	}
	if err := a.attachEgressBroker(ctx, id, slot, receipt); err != nil {
		if !reattaching {
			a.detachEgressDNS(slot, receipt.Birth)
		}
		return err
	}
	key := receipt.Birth
	r.mu.Lock()
	if r.closed || a.selfFenced.Load() {
		r.mu.Unlock()
		return ErrClosed
	}
	if _, ok := r.streams[key]; ok {
		delete(r.degraded, id)
		r.mu.Unlock()
		return nil
	}
	if prev := r.attaching[key]; prev != nil {
		prev.cancel()
	}
	life, cancel := a.withFenceCancellation(a.cfg.Worker.HelperContext(r.ctx))
	token := &egressAuditAttach{cancel: cancel}
	r.attaching[key] = token
	r.mu.Unlock()

	// Attach outside r.mu so concurrent startups can open readers in parallel.
	helperID := a.nativeIDFor(id)
	stream, err := firecracker.OpenAudit(life, helper, helperID, id, slot, receipt)
	if err != nil {
		cancel()
		r.mu.Lock()
		superseded := r.attaching[key] != token
		if !superseded {
			delete(r.attaching, key)
		}
		_, alreadyActive := r.streams[key]
		r.mu.Unlock()
		if !reattaching && !superseded && !alreadyActive {
			a.detachEgressBroker(slot, key)
			a.detachEgressDNS(slot, key)
		}
		return err
	}
	a.mu.Lock()
	r.mu.Lock()
	if a.closed || a.selfFenced.Load() || r.closed || r.attaching[key] != token || life.Err() != nil {
		_, alreadyActive := r.streams[key]
		anotherAttaching := r.attaching[key] != nil && r.attaching[key] != token
		if r.attaching[key] == token {
			delete(r.attaching, key)
		}
		r.mu.Unlock()
		a.mu.Unlock()
		cancel()
		_ = stream.Close()
		if alreadyActive || anotherAttaching {
			return nil
		}
		if !reattaching {
			a.detachEgressBroker(slot, key)
			a.detachEgressDNS(slot, key)
		}
		return errors.New("egress audit detached during attach")
	}
	a.startEgressAuditStreamLocked(life, cancel, helper, helperID, id, slot, receipt, stream)
	r.mu.Unlock()
	a.mu.Unlock()
	return nil
}

// Publish both consumers together so shutdown cannot miss either of them.
func (a *Agent) startEgressAuditStreamLocked(life context.Context, cancel context.CancelFunc, helper, helperID, id string, slot int, receipt firecracker.NetworkReceipt, stream *firecracker.AuditStream) {
	r := a.egressAudit
	entry := &egressAuditStream{id: id, helperID: helperID, slot: slot, birth: receipt.Birth, stream: stream, cancel: cancel, life: life}
	entry.receipt.Store(&receipt)
	delete(r.attaching, entry.birth)
	delete(r.degraded, id)
	r.streams[entry.birth] = entry
	if helper != "" {
		entry.activity = make(chan struct{}, 1)
		entry.polls = make(chan counterRequest)
		r.wg.Go(func() {
			r.pollEgressCountersDynamic(entry, helper, func(ctx context.Context, helper, helperID string, slot int, receipt firecracker.NetworkReceipt) (nflog.CounterSnapshot, error) {
				return firecracker.ReadAuditCounters(a.cfg.Worker.HelperContext(ctx), helper, helperID, slot, receipt)
			})
		})
	}
	r.wg.Go(func() {
		defer cancel()
		err := r.consumeAudit(entry)
		a.finishEgressAuditStream(entry, err)
	})
}

// Preserve Collector.Consume's ownership and loss reporting, but observe
// activity before it disappears into the asynchronous, node-wide queue.
func (r *egressAuditRuntime) consumeAudit(s *egressAuditStream) error {
	defer s.stream.Close()
	for {
		if err := s.life.Err(); err != nil {
			return err
		}
		m, err := s.stream.Next()
		if err != nil {
			r.store.Loss("detach", 0, time.Now())
			return err
		}
		s.offer(r.collector, m)
	}
}

func (s *egressAuditStream) offer(collector *egressaudit.Collector, m firecracker.AuditMessage) {
	if !collector.Offer(s.slot, m) || m.Kind == "loss" || (m.Kind == "packet" && m.Verdict == "deny") {
		select {
		case s.activity <- struct{}{}:
		default:
		}
	}
}

// reattachEgressAudit refreshes an in-process reader without releasing its
// group. Legacy readers must be replaced after a runtime net-update.
func (a *Agent) reattachEgressAudit(ctx context.Context, helper, id string, slot int, receipt firecracker.NetworkReceipt) error {
	r := a.egressAudit
	if r == nil || helper == "" || receipt.Validate() != nil {
		return nil
	}
	helperID := a.nativeIDFor(id)
	key := receipt.Birth
	a.mu.Lock()
	if a.closed || a.selfFenced.Load() {
		a.mu.Unlock()
		return ErrClosed
	}
	a.mu.Unlock()
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return ErrClosed
	}
	old := r.streams[key]
	_, degraded := r.degraded[id]
	if old != nil && old.stream.IsInProcess() {
		// Leave the reader registered while the helper proves the new policy.
		// Detach and shutdown must still be able to find and stop it.
		r.mu.Unlock()
		rules, err := firecracker.RefreshAuditRules(a.cfg.Worker.HelperContext(ctx), helper, helperID, slot, receipt)
		if errors.Is(err, firecracker.ErrNetworkIntegrity) {
			return err
		}
		a.mu.Lock()
		r.mu.Lock()
		if r.closed || a.closed || a.selfFenced.Load() {
			r.mu.Unlock()
			a.mu.Unlock()
			return ErrClosed
		}
		if err == nil && r.streams[key] == old && !old.stopping {
			if uerr := old.stream.UpdateReceipt(receipt, rules); uerr != nil {
				r.mu.Unlock()
				a.mu.Unlock()
				return uerr
			}
			old.receipt.Store(&receipt)
			delete(r.degraded, id)
			r.mu.Unlock()
			a.mu.Unlock()
			return nil
		}
		a.mu.Unlock()
		old = r.streams[key]
		_, degraded = r.degraded[id]
	}
	if old == nil && !degraded {
		r.mu.Unlock()
		return nil
	}
	wasInProcess := old != nil && old.stream.IsInProcess()
	if old != nil {
		old.stopping = true
		delete(r.streams, key)
	}
	if prev := r.attaching[key]; prev != nil {
		prev.cancel()
	}
	// Reserve the replacement before unlocking so a concurrent detach can
	// cancel it even while we wait for the old group to be unbound.
	life, cancel := a.withFenceCancellation(a.cfg.Worker.HelperContext(r.ctx))
	token := &egressAuditAttach{cancel: cancel}
	r.attaching[key] = token
	r.mu.Unlock()

	if old != nil {
		old.cancel()
	}
	var stream *firecracker.AuditStream
	var err error
	if wasInProcess {
		_ = old.stream.Close()
		stream, err = firecracker.OpenAudit(life, helper, helperID, id, slot, receipt)
	} else {
		// A cancelled sudo reader can still hold the recorded PID lock.
		for attempt := range 40 {
			stream, err = firecracker.OpenAudit(life, helper, helperID, id, slot, receipt)
			if err == nil || attempt == 39 || ctx.Err() != nil || life.Err() != nil {
				break
			}
			select {
			case <-time.After(50 * time.Millisecond):
			case <-ctx.Done():
				err = ctx.Err()
			case <-life.Done():
				err = life.Err()
			}
			if ctx.Err() != nil || life.Err() != nil {
				break
			}
		}
	}
	if err != nil {
		var markDegraded bool
		r.mu.Lock()
		if r.attaching[key] == token {
			delete(r.attaching, key)
			if !r.closed && life.Err() == nil && r.streams[key] == nil {
				r.degraded[id] = egressAuditProblem{slot: slot, birth: key}
				markDegraded = true
			}
		}
		r.mu.Unlock()
		cancel()
		if markDegraded {
			r.store.Loss("attach", 0, time.Now().UTC())
		}
		return err
	}
	a.mu.Lock()
	r.mu.Lock()
	if a.closed || a.selfFenced.Load() || r.closed || r.attaching[key] != token || life.Err() != nil {
		if r.attaching[key] == token {
			delete(r.attaching, key)
		}
		r.mu.Unlock()
		a.mu.Unlock()
		cancel()
		_ = stream.Close()
		return errors.New("egress audit detached during reattach")
	}
	a.startEgressAuditStreamLocked(life, cancel, helper, helperID, id, slot, receipt, stream)
	r.mu.Unlock()
	a.mu.Unlock()
	return nil
}

func (a *Agent) DetachEgressAudit(slot int, birth string) {
	a.detachEgressBroker(slot, birth)
	a.detachEgressDNS(slot, birth)
	r := a.egressAudit
	if r == nil {
		return
	}
	r.mu.Lock()
	if pending := r.attaching[birth]; pending != nil {
		pending.cancel()
		delete(r.attaching, birth)
	}
	stream := r.streams[birth]
	flush := stream != nil && !r.closed && r.store != nil && stream.polls != nil
	if stream != nil {
		stream.stopping = true
		delete(r.degraded, stream.id)
		delete(r.streams, birth)
	}
	for id, problem := range r.degraded {
		if problem.slot == slot && problem.birth == birth {
			delete(r.degraded, id)
		}
	}
	r.mu.Unlock()
	if stream != nil {
		// The helper still owns the namespace until this callback returns.
		// Never hold the registry lock across a helper read or wait for a
		// wedged poller indefinitely on the deletion path.
		if flush {
			ctx, cancel := context.WithTimeout(r.ctx, 500*time.Millisecond)
			stream.refreshCounters(ctx)
			cancel()
		}
		stream.cancel()
	}
}
func (a *Agent) egressAuditCommand(ctx context.Context, q command, owner *core.ExecutionOwner) response {
	if !validCommand(q) {
		return refused("invalid_request")
	}
	if owner == nil {
		local := a.owner(1)
		owner = &local
	}
	select {
	case a.diagnosticSlots <- struct{}{}:
		defer func() { <-a.diagnosticSlots }()
	default:
		return refused("diagnostics_busy")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	r := a.egressAudit
	if r == nil {
		return refused("diagnostics_unavailable")
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return refused("diagnostics_unavailable")
	}
	r.wg.Add(1)
	defer r.wg.Done()
	var streams []*egressAuditStream
	for _, s := range r.streams {
		if s.id == q.Audit.SandboxID && !s.stopping && s.polls != nil {
			streams = append(streams, s)
		}
	}
	r.mu.Unlock()
	for _, s := range streams {
		s.refreshCounters(ctx)
	}
	scope := fmt.Sprintf("%s/%s/%d/%s", owner.NodeID, owner.Incarnation, owner.Generation, q.Audit.SandboxID)
	page, err := r.store.QueryScoped(ctx, q.Audit.SandboxID, q.Audit.Cursor, q.Audit.Limit, scope)
	if errors.Is(err, egressaudit.ErrInvalidCursor) {
		return refused("invalid_request")
	}
	if err != nil {
		return refused("diagnostics_unavailable")
	}
	r.mu.Lock()
	_, page.AttachmentUnavailable = r.degraded[q.Audit.SandboxID]
	r.mu.Unlock()
	if page.AttachmentUnavailable {
		page.LostCountKnown = false
	}
	return response{Audit: &EgressAuditResult{Owner: *owner, Page: page}}
}

func (s *egressAuditStream) refreshCounters(ctx context.Context) {
	req := counterRequest{ctx: ctx, done: make(chan struct{})}
	select {
	case <-ctx.Done():
		return
	case <-s.life.Done():
		return
	case s.polls <- req:
	}
	select {
	case <-req.done:
	case <-s.life.Done():
	case <-ctx.Done():
	}
}

type counterReader func(context.Context, string, string, int, firecracker.NetworkReceipt) (nflog.CounterSnapshot, error)

func (r *egressAuditRuntime) pollEgressCountersDynamic(s *egressAuditStream, helper string, read counterReader) {
	// Establish the baseline within one active interval. Spread consecutive
	// slots across 30 buckets, then stagger successive cohorts inside each.
	phase := (s.slot%30+1)*30 - (s.slot/30)%30
	timer := time.NewTimer(r.counterActive * time.Duration(phase) / 900)
	defer timer.Stop()
	var tracker nflog.CounterTracker
	poll := func(ctx context.Context, required bool) bool {
		return r.pollEgressCounterOnce(ctx, &tracker, helper, s, read, required)
	}
	// While active, leave at most one signal queued until the next tick.
	// A packet storm must not generate a helper call per packet.
	wake := s.activity
	for {
		activity := false
		select {
		case <-s.life.Done():
			return
		case req := <-s.polls:
			changed := poll(req.ctx, true)
			close(req.done)
			if changed && wake != nil {
				wake = nil
				timer.Reset(r.counterActive)
			}
			continue
		case <-wake:
			activity = true
		case <-timer.C:
			select {
			case <-s.activity:
				activity = true
			default:
			}
		}
		if poll(s.life, false) || activity {
			wake = nil
			timer.Reset(r.counterActive)
		} else {
			wake = s.activity
			timer.Reset(r.counterIdle)
		}
	}
}

func (r *egressAuditRuntime) pollEgressCounterOnce(ctx context.Context, tracker *nflog.CounterTracker, helper string, s *egressAuditStream, read counterReader, required bool) bool {
	if required {
		select {
		case r.counterSlots <- struct{}{}:
		case <-ctx.Done():
			r.store.Loss("counter_busy", 0, time.Now())
			return false
		case <-s.life.Done():
			return false
		}
	} else {
		select {
		case r.counterSlots <- struct{}{}:
		default:
			r.store.Loss("counter_busy", 0, time.Now())
			return false
		}
	}
	call, cancel := context.WithTimeout(ctx, 3*time.Second)
	if required {
		stop := context.AfterFunc(s.life, cancel)
		defer stop()
	}
	receipt := s.receipt.Load()
	snapshot, err := read(call, helper, cmp.Or(s.helperID, s.id), s.slot, *receipt)
	cancel()
	<-r.counterSlots
	if err != nil {
		r.store.Loss("counter_unavailable", 0, time.Now())
		return false
	}
	// The helper verified the full receipt. Counter objects live for the
	// filter epoch, including across published-port receipt advances.
	snapshot.Generation = receipt.FilterGeneration()
	denied, suppressed, unknown := tracker.Delta(snapshot)
	if unknown {
		r.store.Loss("counter_discontinuity", 0, snapshot.ObservedAt)
		return false
	}
	if denied != 0 {
		r.store.Loss("denied_packets", denied, snapshot.ObservedAt)
	}
	if suppressed != 0 {
		r.store.Loss("suppressed", suppressed, snapshot.ObservedAt)
	}
	return denied != 0 || suppressed != 0
}
