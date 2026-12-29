package nodeagent

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

type custodyPlan func(context.Context) (egress.Captured, error)

func (p custodyPlan) PlanEgress(ctx context.Context, id string, _ egress.Request, mode string, _ core.Storage) (egress.Captured, error) {
	if id != "egress-custody" || mode != "none" {
		return egress.Captured{}, errors.New("unexpected foreground plan")
	}
	return p(ctx)
}

type custodyEngine struct {
	admissionPeerEngine
	egressPlanner
}

func shortEgressRetry(t *testing.T) {
	previous := egressFenceRetryInterval
	egressFenceRetryInterval = 5 * time.Millisecond
	t.Cleanup(func() { egressFenceRetryInterval = previous })
}

func TestEgressFenceAutomaticRecovery(t *testing.T) {
	shortEgressRetry(t)
	policy, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Allow}, egress.Request{})
	mustOK(t, err)
	for _, mode := range []string{"remote", "local"} {
		for _, reason := range []string{"egress_ceiling_unavailable", "egress_ceiling_changed_requires_drain"} {
			t.Run(mode+"/"+reason, func(t *testing.T) {
				h := peerAdmissionHarness(t)
				h.cfg.UnexpectedExitSweepSeconds = -1
				h.cfg.Worker.OperationTimeoutSeconds = 12
				h.engine.cfg = h.cfg.Worker
				var retained string
				if reason == "egress_ceiling_changed_requires_drain" {
					a := openPeerAgent(t, h)
					i, err := a.Create(t.Context(), h.request())
					mustOK(t, err)
					retained = i.ID
					h.stop()
				}

				// Fail both startup and the first retry. With a retained binding,
				// even a healthy helper must not suffice until removal completes.
				var calls atomic.Int32
				gate := newStampedeStage()
				plan := custodyPlan(func(ctx context.Context) (egress.Captured, error) {
					n := calls.Add(1)
					if n <= 2 && retained == "" {
						return egress.Captured{}, errors.New("helper unavailable")
					}
					if n == 3 {
						if d, ok := ctx.Deadline(); !ok || time.Until(d) > 5*time.Second {
							t.Error("retry did not cap the helper deadline at five seconds")
						}
						if err := gate.enter(ctx, "probe"); err != nil {
							return egress.Captured{}, err
						}
					}
					return policy, nil
				})
				s := startRemoteSuspensionHarness(t, h, custodyEngine{admissionPeerEngine{h.engine}, plan}, mode == "local")
				awaitFenceEvent(t, gate.entered, "retry after initial failed probe")
				if got := h.agent.infoEnvelope.current.Load(); got.admissionReason != reason || got.slots != 0 {
					t.Fatalf("gate before recovery: %q (%d slots)", got.admissionReason, got.slots)
				}
				if retained != "" {
					mustOK(t, s.Remove(t.Context(), retained))
				}
				close(gate.resume)
				if mode == "remote" {
					awaitFenceEvent(t, h.agent.heartbeatWake, "heartbeat on recovery")
				} else {
					deadline := time.Now().Add(3 * time.Second)
					for h.agent.infoEnvelope.current.Load().admissionReason != "" {
						if time.Now().After(deadline) {
							t.Fatal("local gate did not reopen")
						}
						time.Sleep(time.Millisecond)
					}
				}
				requirePeerSlots(t, h.agent, h.cfg.MaxInstances)
				var raw []byte
				var saved egressCustody
				mustOK(t, h.agent.journal.db.QueryRow("SELECT value FROM authority WHERE key='egressCustody'").Scan(&raw))
				mustOK(t, strictPersisted(raw, &saved))
				if saved.CeilingDigest != policy.CeilingDigest {
					t.Fatal("placement reopened without persisting the replacement ceiling")
				}
			})
		}
	}
}

// Block in policy evidence, not just the planner. Admission must remain
// responsive through both calls and recheck its generation after both.
type delayedCustodyEvidence struct {
	ctx  context.Context
	gate *stampedeStage
}

func (e delayedCustodyEvidence) EgressPolicy() (firecracker.JailConfig, []netip.Addr, error) {
	_ = e.gate.enter(e.ctx, "inventory")
	return firecracker.JailConfig{}, nil, errors.New("no transition evidence")
}

func delayCustodyProbe(t *testing.T, a *Agent, policy egress.Captured) func() {
	t.Helper()
	gate := newStampedeStage()
	finished := make(chan struct{})
	plan := custodyPlan(func(context.Context) (egress.Captured, error) { return policy, nil })
	a.wg.Go(func() {
		defer close(finished)
		ctx, cancel := context.WithTimeout(a.lifeCtx, 3*time.Second)
		defer cancel()
		a.reconcileEgressFence(plan, delayedCustodyEvidence{ctx, gate})
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Error("admission blocked behind off-lock policy inventory")
		}
	})
	awaitFenceEvent(t, gate.entered, "off-lock policy inventory")
	return func() {
		close(gate.resume)
		awaitFenceEvent(t, finished, "probe completion")
	}
}

func TestEgressProbeLosesToNewerAdmission(t *testing.T) {
	for _, during := range []string{"create", "policy", "self-fence", "custom fence"} {
		t.Run(during, func(t *testing.T) {
			h := peerAdmissionHarness(t)
			a := openPeerAgent(t, h)
			i, err := a.Create(t.Context(), h.request())
			mustOK(t, err)
			accept := func(digest string) {
				t.Helper()
				a.mu.Lock()
				err := a.acceptEgressCeilingWithEvidenceLocked(t.Context(), digest, nil)
				a.mu.Unlock()
				mustOK(t, err)
			}
			accept(strings.Repeat("a", 64))
			finish := delayCustodyProbe(t, a, i.Egress)
			want := "egress_ceiling_changed_requires_drain"
			switch during {
			case "create":
				// Another foreground validation reopens admission. A Create
				// completes and a new transition fences it again (ABA).
				accept(i.Egress.CeilingDigest)
				_, err := a.Create(t.Context(), h.request())
				mustOK(t, err)
				accept(strings.Repeat("a", 64))
			case "policy":
				accept(strings.Repeat("b", 64))
			case "self-fence":
				a.markSelfFenced()
			case "custom fence":
				want = "private fence"
				a.mu.Lock()
				a.egressAdmissionFence = want
				a.mu.Unlock()
			}
			finish()
			a.mu.Lock()
			got := a.egressAdmissionFence
			a.mu.Unlock()
			if got != want {
				t.Fatalf("stale probe replaced %q with %q", want, got)
			}
			requirePeerSlots(t, a, 0)
		})
	}
}

func TestEgressProbeRequiresIdleRecoverableFence(t *testing.T) {
	h := peerAdmissionHarness(t)
	a := openPeerAgent(t, h)
	plan := custodyPlan(func(context.Context) (egress.Captured, error) {
		t.Fatal("probed when custody was not eligible for recovery")
		return egress.Captured{}, nil
	})
	for _, reason := range []string{"", AdmissionFenceNodeFenced, AdmissionFenceBootVerify, "private fence"} {
		a.mu.Lock()
		a.egressAdmissionFence = reason
		a.mu.Unlock()
		a.reconcileEgressFence(plan, nil)
		a.mu.Lock()
		got := a.egressAdmissionFence
		a.mu.Unlock()
		if got != reason {
			t.Fatalf("replaced non-recoverable fence %q with %q", reason, got)
		}
	}
	a.mu.Lock()
	a.egressAdmissionFence = "egress_ceiling_unavailable"
	a.addForegroundCreateLocked(1)
	a.mu.Unlock()
	a.reconcileEgressFence(plan, nil)
	a.mu.Lock()
	a.addForegroundCreateLocked(-1)
	a.journal.admittingKeys = map[string]journalAdmission{"in-flight": {}}
	a.mu.Unlock()
	a.reconcileEgressFence(plan, nil)
	a.mu.Lock()
	delete(a.journal.admittingKeys, "in-flight")
	a.mu.Unlock()
}

func TestEgressProbeReadsRetainedCustodyWhileWriterBusy(t *testing.T) {
	h := peerAdmissionHarness(t)
	a := openPeerAgent(t, h)
	i, err := a.Create(t.Context(), h.request())
	mustOK(t, err)
	a.mu.Lock()
	a.setEgressAdmissionFenceLocked("egress_ceiling_unavailable")
	a.mu.Unlock()

	tx, err := a.journal.db.BeginTx(t.Context(), nil)
	mustOK(t, err)
	defer tx.Rollback()
	replacement := i.Egress
	replacement.CeilingDigest = strings.Repeat("f", 64)
	plan := custodyPlan(func(context.Context) (egress.Captured, error) { return replacement, nil })
	done := make(chan struct{})
	a.wg.Go(func() {
		defer close(done)
		a.reconcileEgressFence(plan, nil)
	})
	awaitFenceEvent(t, done, "egress custody probe while the writer is occupied")
	a.mu.Lock()
	got := a.egressAdmissionFence
	a.mu.Unlock()
	if got != "egress_ceiling_changed_requires_drain" {
		t.Fatalf("retained work did not fence the replacement ceiling: %q", got)
	}
}

func TestEgressCustodyLoadLosesToShutdownOrFence(t *testing.T) {
	for _, during := range []string{"close", "self-fence", "private fence"} {
		for _, result := range []string{"replacement", "unavailable"} {
			t.Run(during+"/"+result, func(t *testing.T) {
				h := peerAdmissionHarness(t)
				gate := newStampedeStage()
				release := sync.OnceFunc(func() { close(gate.resume) })
				defer release()
				var calls atomic.Int32
				plan := custodyPlan(func(ctx context.Context) (egress.Captured, error) {
					if calls.Add(1) == 1 {
						return egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
					}
					if err := gate.enter(ctx, "reload"); err != nil {
						return egress.Captured{}, err
					}
					if result == "unavailable" {
						return egress.Captured{}, errors.New("helper unavailable")
					}
					return egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Allow}, egress.Request{})
				})
				a, err := New(h.cfg, custodyEngine{admissionPeerEngine{h.engine}, plan}, h.resources)
				mustOK(t, err)
				h.agent = a
				reload := func() error {
					a.mu.Lock()
					defer a.mu.Unlock()
					return a.loadEgressCustody(t.Context())
				}
				done := make(chan error, 1)
				go func() { done <- reload() }()
				awaitFenceEvent(t, gate.entered, "custody reload")
				wantFence := ""
				switch during {
				case "close":
					// Dispose the journal before returning the helper result.
					mustOK(t, a.Close())
				case "self-fence":
					a.markSelfFenced()
				case "private fence":
					wantFence = during
					a.mu.Lock()
					a.egressAdmissionFence = wantFence
					a.mu.Unlock()
				}
				release()
				for _, err := range []error{<-done, reload()} {
					if wantFence == "" && !errors.Is(err, ErrClosed) || wantFence != "" && (err == nil || err.Error() != wantFence) {
						t.Fatalf("reload did not respect %s: %v", during, err)
					}
				}
				a.mu.Lock()
				defer a.mu.Unlock()
				if calls.Load() != 2 || a.egressAdmissionFence != wantFence {
					t.Fatalf("reload crossed fence: calls=%d fence=%q", calls.Load(), a.egressAdmissionFence)
				}
				if !a.closed {
					saved, err := readEgressCustody(t.Context(), a.journal.db)
					mustOK(t, err)
					initial, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
					mustOK(t, err)
					if saved.CeilingDigest != initial.CeilingDigest {
						t.Fatal("late helper result changed persisted custody")
					}
				}
			})
		}
	}
}

func TestEgressProbeCanceledAndJoinedByClose(t *testing.T) {
	shortEgressRetry(t)
	h := peerAdmissionHarness(t)
	policy, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
	mustOK(t, err)
	entered, canceled, resume := make(chan struct{}), make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	var startup atomic.Bool
	plan := custodyPlan(func(ctx context.Context) (egress.Captured, error) {
		if !startup.Swap(true) {
			return egress.Captured{}, errors.New("helper unavailable")
		}
		if d, ok := ctx.Deadline(); !ok || time.Until(d) > time.Duration(h.cfg.Worker.OperationTimeoutSeconds)*time.Second {
			t.Error("retry lacked the shorter operation deadline")
		}
		close(entered)
		<-ctx.Done()
		close(canceled)
		<-resume
		return policy, nil // A late success is not authority to clear a closed node.
	})
	a, err := New(h.cfg, custodyEngine{admissionPeerEngine{h.engine}, plan}, h.resources)
	mustOK(t, err)
	h.agent = a
	awaitFenceEvent(t, entered, "in-flight helper probe")
	done := make(chan error, 1)
	go func() { done <- a.Close() }()
	awaitFenceEvent(t, canceled, "probe cancellation")
	select {
	case <-done:
		t.Fatal("Close did not join the probe")
	default:
	}
	release()
	mustOK(t, <-done)
	if a.egressAdmissionFence != "egress_ceiling_unavailable" {
		t.Fatal("a late result reopened admission during shutdown")
	}
}
