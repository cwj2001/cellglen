package firecracker

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func TestNetworkMutationCaps(t *testing.T) {
	for _, tc := range []struct{ cpus, total, create int }{
		{1, 8, 6}, {4, 8, 6}, {8, 8, 6}, {9, 9, 6}, {16, 16, 12},
		{24, 24, 18}, {25, 25, 18}, {32, 32, 24}, {48, 48, 36}, {64, 64, 48}, {128, 64, 48},
	} {
		if total, create := networkMutationCaps(tc.cpus); total != tc.total || create != tc.create {
			t.Errorf("%d CPUs: got (%d, %d), want (%d, %d)", tc.cpus, total, create, tc.total, tc.create)
		}
	}
}

// Hold each admitted helper until released. Wait until every contender is
// blocked either inside its helper or on a permit before counting admissions.
func holdNetworkHelpers(t *testing.T, l networkMutationLimiter, verb string, n int, release <-chan struct{}) <-chan struct{} {
	entered := make(chan struct{}, n)
	for range n {
		go func() {
			err := l.run(context.Background(), verb, func() error {
				entered <- struct{}{}
				<-release
				return nil
			})
			if err != nil {
				t.Errorf("%s: %v", verb, err)
			}
		}()
	}
	synctest.Wait()
	return entered
}

func TestNetworkMutationsReserveTeardownAndUpdateSlots(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newNetworkMutationLimiter(8)
		release := make(chan struct{})
		defer close(release)
		up := holdNetworkHelpers(t, l, "net-up", 7, release)
		if len(up) != 6 {
			t.Fatalf("admitted %d creates, want 6 with one waiting", len(up))
		}
		down := holdNetworkHelpers(t, l, "net-down", 1, release)
		update := holdNetworkHelpers(t, l, "net-update", 1, release)
		excess := holdNetworkHelpers(t, l, "net-down", 1, release)
		if len(down) != 1 || len(update) != 1 || len(excess) != 0 {
			t.Fatalf("reserved admissions: down=%d update=%d excess=%d, want 1, 1, 0", len(down), len(update), len(excess))
		}
	})
}

func TestNetworkTeardownCanUseFullCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newNetworkMutationLimiter(8)
		release := make(chan struct{})
		defer close(release)
		down := holdNetworkHelpers(t, l, "net-down", 9, release)
		if len(down) != 8 {
			t.Fatalf("admitted %d teardowns, want 8 with one waiting", len(down))
		}
		release <- struct{}{}
		synctest.Wait()
		if len(down) != 9 {
			t.Fatal("waiting teardown did not acquire the released slot")
		}
	})
}

func TestNetworkMutationCancellation(t *testing.T) {
	for _, stage := range []string{"create", "all"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := networkMutationLimiter{all: make(chan struct{}, 1), create: make(chan struct{}, 1)}
				if stage == "create" {
					l.create <- struct{}{}
				} else {
					l.all <- struct{}{}
				}
				beforeAll, beforeCreate := len(l.all), len(l.create)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() {
					done <- l.run(ctx, "net-up", func() error {
						t.Error("canceled waiter started the helper")
						return nil
					})
				}()
				synctest.Wait()
				if len(done) != 0 || len(l.create) != 1 || len(l.all) != beforeAll {
					t.Fatalf("not waiting on %s: create=%d all=%d", stage, len(l.create), len(l.all))
				}
				cancel()
				synctest.Wait()
				select {
				case err := <-done:
					if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrNetworkHelperNotDispatched) {
						t.Fatalf("waiter returned %v, want canceled and not dispatched", err)
					}
				default:
					t.Fatal("canceled waiter did not return while the slot was held")
				}
				if len(l.all) != beforeAll || len(l.create) != beforeCreate {
					t.Fatalf("permit imbalance after cancellation: create=%d all=%d", len(l.create), len(l.all))
				}
			})
		})
	}
}

func TestClaimStandbyNetworkWaitsForMutationCapacity(t *testing.T) {
	const socket = "/test/standby-helper.sock"
	t.Setenv(HelperDaemonSocketEnv, socket)
	for _, holder := range []string{"net-up", "net-down"} {
		t.Run(holder, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := networkMutationLimiter{all: make(chan struct{}, 2), create: make(chan struct{}, 1)}
				prev := networkMutations
				networkMutations = l
				t.Cleanup(func() { networkMutations = prev })

				release := make(chan struct{})
				defer close(release)
				holders := 1
				if holder == "net-down" {
					holders = 2
				}
				holdNetworkHelpers(t, l, holder, holders, release)
				beforeAll, beforeCreate := len(l.all), len(l.create)

				dialErr := errors.New("test helper unavailable")
				var dials int
				setHelperDaemonDialContextForTest(t, func(context.Context, string, string) (net.Conn, error) {
					dials++
					return nil, dialErr
				})
				d := Driver{Helper: "/test/helper"}
				run := RunIdentity{PID: 234, StartTicks: 456}
				plan := NetworkPlan{Policy: policyCapture(t)}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() {
					_, err := d.ClaimStandbyNetwork(ctx, "vm", 7, run, plan)
					done <- err
				}()

				synctest.Wait()
				if dials != 0 || len(done) != 0 {
					t.Fatalf("network claim did not queue behind %s: dials=%d returned=%t", holder, dials, len(done) != 0)
				}
				cancel()
				synctest.Wait()
				select {
				case err := <-done:
					if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrNetworkHelperNotDispatched) ||
						ClaimRejected(err) || ClaimNotDispatched(err) || dials != 0 {
						t.Fatalf("queued claim cancellation: dials=%d err=%v rejected=%t claim-not-dispatched=%t",
							dials, err, ClaimRejected(err), ClaimNotDispatched(err))
					}
				default:
					t.Fatal("canceled claim did not return while the limiter was saturated")
				}
				if len(l.all) != beforeAll || len(l.create) != beforeCreate {
					t.Fatalf("queued claim leaked a permit: all=%d create=%d, want %d/%d", len(l.all), len(l.create), beforeAll, beforeCreate)
				}

				release <- struct{}{}
				synctest.Wait()
				nextCtx, stop := context.WithTimeout(t.Context(), time.Second)
				defer stop()
				_, err := d.ClaimStandbyNetwork(nextCtx, "vm", 7, run, plan)
				if !errors.Is(err, dialErr) || dials != 1 {
					t.Fatalf("network claim after a permit was released: dials=%d err=%v", dials, err)
				}
			})
		})
	}
}

func TestOtherHelpersBypassNetworkLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := networkMutationLimiter{all: make(chan struct{}, 1), create: make(chan struct{}, 1)}
		l.create <- struct{}{}
		l.all <- struct{}{}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		for _, verb := range []string{"net-dns", "clean", "net-plan", "net-inspect", "status", "kill", "spawn", "boot", "list", "adopt", "net-audit", "audit-counters"} {
			called := false
			err := l.run(ctx, verb, func() error {
				called = true
				return nil
			})
			if err != nil || !called {
				t.Fatalf("%s blocked by a full network limit: %v", verb, err)
			}
		}
	})
}

func TestRunNetworkHelperPreStartCancellationIsNotDispatched(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, verb := range []string{"net-plan", "net-update", "net-down"} {
		err := RunNetworkHelper(ctx, "/nonexistent-helper", verb, nil, nil, nil)
		if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrNetworkHelperNotDispatched) {
			t.Errorf("%s pre-start cancel = %v, want canceled and not dispatched", verb, err)
		}
	}
}
