package nodeagent

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"strconv"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
)

const (
	brokerCACheckInterval = time.Hour
	brokerCARenewalMargin = 48 * time.Hour
	brokerCARetryMin      = 5 * time.Second
	brokerCARetryMax      = 5 * time.Minute
	brokerCAPushTimeout   = 5 * time.Second
)

type brokerCARefresher interface {
	RefreshBrokerCA(context.Context, core.Instance, int, firecracker.NetworkReceipt, worker.BrokerInitData) error
}

type brokerCAAttempt struct {
	cancel context.CancelFunc
	done   chan struct{}
}

func newBrokerCATimer(delay time.Duration) (<-chan time.Time, func()) {
	timer := time.NewTimer(delay)
	return timer.C, func() { timer.Stop() }
}

// Called with b.mu held. Only sessions with a bound guest need a timer.
func (a *Agent) bindBrokerCARenewalLocked(b *egressBrokerRuntime, s *sandboxBrokerSession, binding *egressBrokerBinding, reconcile bool) {
	if s == nil || binding == nil || s.caBinding == binding {
		return
	}
	if s.caAttempt != nil {
		s.caAttempt.cancel()
	}
	s.caBinding = binding
	s.caPending = s.caPending || reconcile
	if s.caLoopStarted {
		return
	}
	refresher, ok := a.engine.(brokerCARefresher)
	if !ok {
		return
	}
	s.caLoopStarted = true
	firstCheck := brokerCACheckInterval
	if s.caPending {
		// A recovered resident can still trust a root from the old process.
		firstCheck = 0
	}
	b.wg.Add(1)
	go a.runBrokerCARenewal(b, s, refresher, firstCheck)
}

func (b *egressBrokerRuntime) unbindBrokerCARenewalLocked(binding *egressBrokerBinding) {
	if s := b.sessions[binding.id]; s != nil && s.caBinding == binding {
		s.caBinding = nil
	}
	if binding.caAttempt != nil {
		binding.caAttempt.cancel()
	}
}

func (b *egressBrokerRuntime) updateBrokerCAReceiptLocked(binding *egressBrokerBinding, receipt firecracker.NetworkReceipt) {
	if binding.receipt == receipt {
		return
	}
	if binding.caAttempt != nil {
		binding.caAttempt.cancel()
	}
	binding.receipt = receipt
}

// Once UpdateNetwork sets active, no new renewal can be admitted. Finish any
// already-admitted request before staging or purging guest trust on that VM.
func (a *Agent) waitBrokerCAPush(ctx context.Context, sandboxID string) error {
	b := a.egressBroker
	if b == nil {
		return nil
	}
	b.mu.Lock()
	var done <-chan struct{}
	if s := b.sessions[sandboxID]; s != nil && s.caAttempt != nil {
		done = s.caAttempt.done
	}
	b.mu.Unlock()
	if done == nil {
		return ctx.Err()
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
	return ctx.Err()
}

func (a *Agent) runBrokerCARenewal(b *egressBrokerRuntime, s *sandboxBrokerSession, target brokerCARefresher, delay time.Duration) {
	defer b.wg.Done()
	ctx := s.streamCtx
	retry := brokerCARetryMin
	for ctx.Err() == nil {
		tick, stop := b.newCATimer(delay)
		select {
		case <-ctx.Done():
			stop()
			return
		case <-tick:
			stop()
		}

		stage := a.refreshBrokerCA(ctx, b, s, target)
		if stage == "" {
			delay, retry = brokerCACheckInterval, brokerCARetryMin
			b.mu.Lock()
			if s.caPending {
				delay = brokerCARetryMax // For example, a recovered guest is still paused.
			}
			b.mu.Unlock()
			continue
		}
		if ctx.Err() == nil {
			// Report only local identifiers and an enumerated stage. Neither a
			// guest response nor a transport error belongs in this warning.
			slog.WarnContext(ctx, "broker CA renewal pending", "sandboxID", s.sandboxID, "stage", stage, "retryIn", retry)
		}
		delay = retry
		retry = min(retry*2, brokerCARetryMax)
	}
}

func (a *Agent) refreshBrokerCA(ctx context.Context, b *egressBrokerRuntime, s *sandboxBrokerSession, target brokerCARefresher) string {
	b.mu.Lock()
	if b.sessions[s.sandboxID] != s || s.caBinding == nil || (!s.caPending && !s.ca.NeedsRenewal(brokerCARenewalMargin)) {
		b.mu.Unlock()
		return ""
	}
	// A recreated session can reuse the same living listener. Do not
	// overtake its old session's canceled request on the same guest.
	if previous := s.caBinding.caAttempt; previous != nil {
		b.mu.Unlock()
		select {
		case <-ctx.Done():
			return ""
		case <-previous.done:
		}
	} else {
		b.mu.Unlock()
	}
	select {
	case <-ctx.Done():
		return ""
	case b.caPushSlots <- struct{}{}:
	}
	defer func() { <-b.caPushSlots }()

	a.mu.Lock()
	b.mu.Lock()
	// Authorize against the live slot and READY lease under the same lock as
	// data-stream custody, not just a SID or a stale listener snapshot.
	binding := s.caBinding
	if a.closed || a.selfFenced.Load() || b.closed || ctx.Err() != nil || b.sessions[s.sandboxID] != s || binding == nil || binding.caAttempt != nil ||
		b.listeners[binding.receipt.Birth] != binding || a.active[s.sandboxID] || a.egressIntegrityFencedLocked(s.sandboxID) {
		b.mu.Unlock()
		a.mu.Unlock()
		return ""
	}
	var raw []byte
	var applied egressSlotBinding
	i, phase, err := a.journal.cachedInstance(s.sandboxID)
	if err != nil || phase != "ready" || i.ID != s.sandboxID || i.Owner.Generation == 0 || i.Owner != a.owner(i.Owner.Generation) ||
		!i.Egress.HasBroker() || a.instanceExpired(i) || i.Egress.Digest != binding.receipt.PolicyDigest ||
		a.journal.db.QueryRow("SELECT value FROM authority WHERE key=?", "egressSlot:"+strconv.Itoa(binding.slot)).Scan(&raw) != nil ||
		strictPersisted(raw, &applied) != nil || applied.Version != 1 || applied.SandboxID != i.ID ||
		applied.Owner != i.Owner || applied.Receipt != binding.receipt {
		b.mu.Unlock()
		a.mu.Unlock()
		return ""
	}
	pushCtx, cancel := context.WithTimeout(ctx, brokerCAPushTimeout)
	pushCtx, finish, err := a.registerDataStreamLocked(pushCtx, i)
	if err != nil {
		cancel()
		b.mu.Unlock()
		a.mu.Unlock()
		return ""
	}
	var caPEM []byte
	if s.ca.NeedsRenewal(brokerCARenewalMargin) {
		caPEM, err = s.ca.Renew()
		if err != nil {
			b.mu.Unlock()
			a.mu.Unlock()
			cancel()
			finish()
			return "root_reissue"
		}
	} else {
		caPEM = s.ca.CertPEM()
	}
	// Reuse the exact existing placeholders so older guests do not delete
	// them on a /broker/ca update. No actual credential enters the payload.
	init := worker.BrokerInitData{CAPEM: string(caPEM), EnvVars: maps.Clone(s.envVars)}
	s.caPending = true
	attempt := &brokerCAAttempt{cancel: cancel, done: make(chan struct{})}
	s.caAttempt, binding.caAttempt = attempt, attempt
	slot, receipt := binding.slot, binding.receipt
	b.mu.Unlock()
	a.mu.Unlock()

	err = target.RefreshBrokerCA(pushCtx, i, slot, receipt, init)
	b.mu.Lock()
	contextErr := pushCtx.Err()
	if err == nil && contextErr == nil {
		s.caPending = false
	}
	s.caAttempt, binding.caAttempt = nil, nil
	close(attempt.done)
	b.mu.Unlock()
	finish()
	cancel()
	if (err != nil || contextErr != nil) && !errors.Is(contextErr, context.Canceled) {
		return "guest_push"
	}
	return ""
}
