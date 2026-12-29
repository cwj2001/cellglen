package nodeagent

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/egressdns"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
)

type fencedNetworkEngine struct {
	*stateEngine
	native  func(context.Context, core.Instance, egress.Captured)
	removed chan struct{}
	once    sync.Once
}

func (e *fencedNetworkEngine) UpdateNetwork(ctx context.Context, i core.Instance, c egress.Captured, _ worker.BrokerInitData) (int, firecracker.NetworkReceipt, error) {
	if e.native != nil {
		e.native(ctx, i, c)
	}
	return 1, domainTestReceipt("network-birth", c.Digest), nil
}

func (e *fencedNetworkEngine) Remove(ctx context.Context, i core.Instance) error {
	err := e.stateEngine.Remove(ctx, i)
	e.once.Do(func() { close(e.removed) })
	return err
}

func TestNetworkUpdateBindsOnlyExplicitlyReauthorizedOrigin(t *testing.T) {
	h, _ := fenceTestHarness(t)
	e := &fencedNetworkEngine{stateEngine: h.engine, removed: make(chan struct{})}
	s := startRemoteSuspensionHarness(t, h, e, false)
	a := h.agent
	a.egressDNS.listen = loopbackDNSListen
	a.egressBroker.listen = loopbackBrokerListen
	waitBalloonCapacity(t, a)
	i, err := s.Create(t.Context(), h.request())
	mustOK(t, err)
	change := func(origin string) {
		t.Helper()
		mustOK(t, a.egressBroker.broker.ReplaceDynamicRoutes([]egressbroker.CredentialRouteConfig{{
			Name: "team", Origin: origin, Secretless: true,
		}}))
	}
	check := func(origin string) {
		t.Helper()
		grant, err := a.authorizeEgressBroker(t.Context(), 1, "network-birth", false, nil)
		mustOK(t, err)
		want := egress.CredentialRouteGrant{Name: "team", Origin: origin, Secretless: true}
		if grant.RouteGrants["team"] != want {
			t.Fatalf("broker authorized %+v, want %+v", grant.RouteGrants, want)
		}
	}
	req := UpdateNetworkRequest{ID: i.ID, OperationID: "grant", Egress: egress.Request{CredentialRoutes: []string{"team"}}}
	change("https://api.example.test:443")
	old, err := h.client.UpdateNetwork(t.Context(), req)
	mustOK(t, err)
	check("https://api.example.test")
	change("https://api.example.test:8443")
	check("https://api.example.test")
	req.OperationID = "reauthorize"
	next, err := h.client.UpdateNetwork(t.Context(), req)
	mustOK(t, err)
	check("https://api.example.test:8443")
	if old.Egress.Digest == next.Egress.Digest || !egress.SameBasePolicy(old.Egress, next.Egress) {
		t.Fatal("reauthorization must change only the broker projection")
	}
	t.Run("custody-fence", func(t *testing.T) {
		if _, ok := a.authorizeEgressDNSQuery(t.Context(), 1, "network-birth"); !ok {
			t.Fatal("expected an authorized DNS slot before fencing")
		}
		a.fenceCustody(i.ID)
		if _, ok := a.authorizeEgressDNSQuery(t.Context(), 1, "network-birth"); ok {
			t.Fatal("DNS authorized an unproven slot")
		}
		if _, err := a.authorizeEgressBroker(t.Context(), 1, "network-birth", false, nil); err != egressbroker.ErrUnauthorized {
			t.Fatalf("broker did not refuse unproven custody: %v", err)
		}
		req.OperationID = "fenced"
		if out := a.executeUpdateNetwork(t.Context(), command{ID: i.ID, UpdateNetwork: &req}); out.Code != "egress_not_permitted" {
			t.Fatalf("fenced network update: %+v", out)
		}
	})
}

func TestFenceConvergesAcrossNetworkMutationAndListenerPublication(t *testing.T) {
	for _, stage := range []string{"native", "listener"} {
		t.Run(stage, func(t *testing.T) {
			h, _ := fenceTestHarness(t)
			e := &fencedNetworkEngine{stateEngine: h.engine, removed: make(chan struct{})}
			s := startRemoteSuspensionHarness(t, h, e, false)
			a := h.agent
			waitBalloonCapacity(t, a)
			i, err := s.Create(t.Context(), h.request())
			mustOK(t, err)
			const origin = "https://api.example.test:8443"
			mustOK(t, a.egressBroker.broker.ReplaceDynamicRoutes([]egressbroker.CredentialRouteConfig{{Name: "team", Origin: origin, Secretless: true}}))
			entered, release, cancelled := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var once sync.Once
			defer once.Do(func() { close(release) })
			if stage == "native" {
				e.native = func(ctx context.Context, inst core.Instance, _ egress.Captured) {
					close(entered)
					select {
					case <-ctx.Done():
						close(cancelled)
					case <-release:
						return
					}
					<-release
					// A late engine return can reintroduce the execution after
					// the first native removal, even though it was cancelled.
					e.mu.Lock()
					e.live[inst.ID] = inst
					e.mu.Unlock()
				}
			} else {
				a.egressDNS.listen = func(slot int, handler egressdns.QueryHandler) (slotDNSListener, error) {
					close(entered)
					<-release
					return loopbackDNSListen(slot, handler)
				}
			}
			q := UpdateNetworkRequest{ID: i.ID, OperationID: "replace", Egress: egress.Request{CredentialRoutes: []string{"team"}}}
			result := make(chan response, 1)
			go func() { result <- a.executeUpdateNetwork(t.Context(), command{ID: i.ID, UpdateNetwork: &q}) }()
			wait := func(ch <-chan struct{}, event string) {
				t.Helper()
				select {
				case <-ch:
				case <-time.After(3 * time.Second):
					t.Fatalf("timed out waiting for %s", event)
				}
			}
			wait(entered, stage)
			if stage == "listener" {
				updated, _, err := a.journal.instance(i.ID)
				mustOK(t, err)
				want := []egress.CredentialRouteGrant{{Name: "team", Origin: origin, Secretless: true}}
				if !slices.Equal(updated.Egress.CredentialRouteGrants, want) {
					t.Fatal("network update did not persist the selected immutable route")
				}
			}
			settled := make(chan struct{})
			go func() { a.selfFenceNode(ErrorCodeNodeIncarnationFenced); close(settled) }()
			wait(e.removed, "initial removal")
			if stage == "native" {
				wait(cancelled, "engine cancellation")
			}
			select {
			case <-settled:
				t.Fatal("fence declared convergence with a network effect still pending")
			default:
			}
			once.Do(func() { close(release) })
			wait(settled, "convergence")
			out := <-result
			if !out.Pending || out.CleanupConfirmed {
				t.Fatalf("claimed a settled network change after fencing: %+v", out)
			}
			if live, err := e.IsRunning(t.Context(), i); err != nil || live {
				t.Fatal("late execution survived the fence")
			}
			if stage == "native" {
				current, _, err := a.journal.instance(i.ID)
				mustOK(t, err)
				if current.Egress.Digest != i.Egress.Digest {
					t.Fatal("late native return committed a new policy after fencing")
				}
			}
			a.egressDNS.mu.Lock()
			dns := len(a.egressDNS.listeners)
			a.egressDNS.mu.Unlock()
			a.egressBroker.mu.Lock()
			broker := len(a.egressBroker.listeners) + len(a.egressBroker.sessions)
			a.egressBroker.mu.Unlock()
			if dns != 0 || broker != 0 {
				t.Fatalf("late network publication after fence: DNS=%d broker=%d", dns, broker)
			}
		})
	}
}
