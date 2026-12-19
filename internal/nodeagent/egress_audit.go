package nodeagent

import (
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
	slot     int
	birth    string
	stream   *firecracker.AuditStream
	receipt  atomic.Pointer[firecracker.NetworkReceipt]
	cancel   context.CancelFunc
	life     context.Context
	stopping bool
}

type egressAuditAttach struct {
	cancel context.CancelFunc
}

type egressAuditRuntime struct {
	store        *egressaudit.Store
	collector    *egressaudit.Collector
	mu           sync.Mutex
	closed       bool
	streams      map[string]*egressAuditStream
	attaching    map[string]*egressAuditAttach
	degraded     map[string]egressAuditProblem
	integrity    map[string]bool
	wg           sync.WaitGroup
	ctx          context.Context
	counterSlots chan struct{}

	probeGroup   singleflight.Group
	probeOKUntil time.Time // guarded by mu
	probeNow     func() time.Time
	probeFn      func(context.Context) error
}

func (a *Agent) stopEgressAudit() {
	a.stopEgressBroker()
	a.stopEgressDNS()
	r := a.egressAudit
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
	a.egressAudit = &egressAuditRuntime{store: s, streams: make(map[string]*egressAuditStream), attaching: make(map[string]*egressAuditAttach), degraded: make(map[string]egressAuditProblem), integrity: make(map[string]bool), ctx: ctx, counterSlots: make(chan struct{}, 8)}
	a.egressDNS = newEgressDNSRuntime(ctx)
	if err := a.loadEgressIntegrityFences(); err != nil {
		a.stopEgressDNS()
		a.egressDNS = nil
		a.egressAudit = nil
		s.Close()
		return err
	}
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

// AttachEgressAudit finishes attachment before guest execution.
func (a *Agent) AttachEgressAudit(ctx context.Context, helper, id string, slot int, receipt firecracker.NetworkReceipt) error {
	r := a.egressAudit
	if r == nil {
		return errors.New("egress audit unavailable")
	}
	a.mu.Lock()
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
	if r.closed {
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
	life, cancel := context.WithCancel(r.ctx)
	token := &egressAuditAttach{cancel: cancel}
	r.attaching[key] = token
	r.mu.Unlock()

	// Attach outside r.mu so concurrent startups can open readers in parallel.
	stream, err := firecracker.OpenAudit(life, helper, id, slot, receipt)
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
	r.mu.Lock()
	if r.closed || r.attaching[key] != token || life.Err() != nil {
		_, alreadyActive := r.streams[key]
		anotherAttaching := r.attaching[key] != nil && r.attaching[key] != token
		r.mu.Unlock()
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
	a.startEgressAuditStreamLocked(life, cancel, helper, id, slot, receipt, stream)
	r.mu.Unlock()
	return nil
}

// Publish both consumers together so shutdown cannot miss either of them.
func (a *Agent) startEgressAuditStreamLocked(life context.Context, cancel context.CancelFunc, helper, id string, slot int, receipt firecracker.NetworkReceipt, stream *firecracker.AuditStream) {
	r := a.egressAudit
	entry := &egressAuditStream{id: id, slot: slot, birth: receipt.Birth, stream: stream, cancel: cancel, life: life}
	entry.receipt.Store(&receipt)
	delete(r.attaching, entry.birth)
	delete(r.degraded, id)
	r.streams[entry.birth] = entry
	r.wg.Go(func() {
		defer cancel()
		err := r.collector.Consume(life, slot, stream)
		a.finishEgressAuditStream(entry, err)
	})
	r.wg.Go(func() {
		a.pollEgressCountersDynamic(life, helper, id, slot, func() firecracker.NetworkReceipt {
			return *entry.receipt.Load()
		})
	})
}

// reattachEgressAudit refreshes an in-process reader without releasing its
// group. Legacy readers must be replaced after a runtime net-update.
func (a *Agent) reattachEgressAudit(ctx context.Context, helper, id string, slot int, receipt firecracker.NetworkReceipt) error {
	r := a.egressAudit
	if r == nil || helper == "" || receipt.Validate() != nil {
		return nil
	}
	key := receipt.Birth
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
		rules, err := firecracker.RefreshAuditRules(ctx, helper, id, slot, receipt)
		if errors.Is(err, firecracker.ErrNetworkIntegrity) {
			return err
		}
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return ErrClosed
		}
		if err == nil && r.streams[key] == old && !old.stopping {
			if uerr := old.stream.UpdateReceipt(receipt, rules); uerr != nil {
				r.mu.Unlock()
				return uerr
			}
			old.receipt.Store(&receipt)
			delete(r.degraded, id)
			r.mu.Unlock()
			return nil
		}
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
	life, cancel := context.WithCancel(r.ctx)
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
		stream, err = firecracker.OpenAudit(life, helper, id, slot, receipt)
	} else {
		// A cancelled sudo reader can still hold the recorded PID lock.
		for attempt := range 40 {
			stream, err = firecracker.OpenAudit(life, helper, id, slot, receipt)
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
	r.mu.Lock()
	if r.closed || r.attaching[key] != token || life.Err() != nil {
		r.mu.Unlock()
		cancel()
		_ = stream.Close()
		return errors.New("egress audit detached during reattach")
	}
	a.startEgressAuditStreamLocked(life, cancel, helper, id, slot, receipt, stream)
	r.mu.Unlock()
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
	if stream := r.streams[birth]; stream != nil {
		stream.stopping = true
		stream.cancel()
		delete(r.degraded, stream.id)
		delete(r.streams, birth)
	}
	for id, problem := range r.degraded {
		if problem.slot == slot && problem.birth == birth {
			delete(r.degraded, id)
		}
	}
	r.mu.Unlock()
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
	if a.egressAudit == nil {
		return refused("diagnostics_unavailable")
	}
	scope := fmt.Sprintf("%s/%s/%d/%s", owner.NodeID, owner.Incarnation, owner.Generation, q.Audit.SandboxID)
	page, err := a.egressAudit.store.QueryScoped(ctx, q.Audit.SandboxID, q.Audit.Cursor, q.Audit.Limit, scope)
	if errors.Is(err, egressaudit.ErrInvalidCursor) {
		return refused("invalid_request")
	}
	if err != nil {
		return refused("diagnostics_unavailable")
	}
	a.egressAudit.mu.Lock()
	_, page.AttachmentUnavailable = a.egressAudit.degraded[q.Audit.SandboxID]
	a.egressAudit.mu.Unlock()
	if page.AttachmentUnavailable {
		page.LostCountKnown = false
	}
	return response{Audit: &EgressAuditResult{Owner: *owner, Page: page}}
}

func (a *Agent) pollEgressCounters(ctx context.Context, helper, id string, slot int, receipt firecracker.NetworkReceipt) {
	a.pollEgressCountersDynamic(ctx, helper, id, slot, func() firecracker.NetworkReceipt { return receipt })
}

func (a *Agent) pollEgressCountersDynamic(ctx context.Context, helper, id string, slot int, receiptFn func() firecracker.NetworkReceipt) {
	r := a.egressAudit
	// Spread the first poll across the first 30s period (1s..30s) so parallel
	// startup reattachments do not herd on counterSlots without delaying any
	// slot's baseline past the original 30s interval.
	const period = 30 * time.Second
	offset := slot % 30
	if offset < 0 {
		offset += 30
	}
	firstDelay := time.Duration(offset+1) * time.Second
	timer := time.NewTimer(firstDelay)
	select {
	case <-ctx.Done():
		timer.Stop()
		return
	case <-timer.C:
	}
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	var tracker nflog.CounterTracker
	for {
		a.pollEgressCounterOnce(ctx, r, &tracker, helper, id, slot, receiptFn())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (a *Agent) pollEgressCounterOnce(ctx context.Context, r *egressAuditRuntime, tracker *nflog.CounterTracker, helper, id string, slot int, receipt firecracker.NetworkReceipt) {
	select {
	case r.counterSlots <- struct{}{}:
	default:
		r.store.Loss("counter_busy", 0, time.Now())
		return
	}
	read, cancel := context.WithTimeout(ctx, 3*time.Second)
	snapshot, err := firecracker.ReadAuditCounters(read, helper, id, slot, receipt)
	cancel()
	<-r.counterSlots
	if err != nil {
		r.store.Loss("counter_unavailable", 0, time.Now())
		return
	}
	denied, suppressed, unknown := tracker.Delta(snapshot)
	if unknown {
		r.store.Loss("counter_discontinuity", 0, snapshot.ObservedAt)
		return
	}
	r.store.Loss("denied_packets", denied, snapshot.ObservedAt)
	r.store.Loss("suppressed", suppressed, snapshot.ObservedAt)
}
