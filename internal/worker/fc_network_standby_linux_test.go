//go:build linux

package worker

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/qos"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

// Exercise real worker-to-helper transport and JSON validation without needing
// namespaces or a VMM. The fixture driver supplies exact, mutable slot status.
type networkStandbyHelper struct {
	dir        string
	tenant     firecracker.NetworkResult
	anonymous  egress.Captured
	prepareLog []string
}

func networkStandbyFixture(t *testing.T) (*Firecracker, *fcStandbyTestDriver, core.Instance, fcValidatedTemplate, networkStandbyHelper) {
	t.Helper()
	f, d, i, tpl := standbyEngineForTransport(t, "", Guaranteed, false)
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv(firecracker.HelperDaemonSocketEnv, "off")
	t.Setenv("STANDBY_FIXTURE", dir)
	f.w.config.Helper = filepath.Join(dir, "helper")
	d.networkDriver = &fcDriverAdapter{&firecracker.Driver{Root: f.w.config.Home, Helper: f.w.config.Helper}}
	fcMust(t, os.WriteFile(filepath.Join(dir, "sudo"), []byte(`#!/bin/sh
set -eu
[ "$1" = -n ] && [ "$4" = --id ]
verb=$3
id=$5
printf '%s\n' "${*}" >> "$STANDBY_FIXTURE/commands"
if [ "$verb" = status ] && [ "$#" = 5 ]; then
  if [ -f "$STANDBY_FIXTURE/1.slot" ]; then
    exec /bin/cat "$STANDBY_FIXTURE/1.slot"
  fi
  printf '{"slot":0}\n'
  exit 0
fi
[ "$6" = --slot ]
/bin/cat > "$STANDBY_FIXTURE/$verb.$id.in"
case "$verb" in
  status)
    if [ -p "$STANDBY_FIXTURE/publish" ]; then
      exec 9>>"$STANDBY_FIXTURE/$7.lock"
      # Require contention on the same slot before signalling recovery.
      if /usr/bin/flock -n 9; then exit 2; fi
      printf s > "$STANDBY_FIXTURE/events"
      /usr/bin/flock 9
      exec /bin/cat "$STANDBY_FIXTURE/$7.slot"
    fi
    printf '{"slot":0}\n' ;;
  net-plan)
    if [ "${STANDBY_FAIL_PLAN:-}" = yes ]; then
      echo 'network planner unavailable' >&2
      exit 1
    fi
    exec /bin/cat "$STANDBY_FIXTURE/$verb.$id.json" ;;
  net-up)
    if [ -p "$STANDBY_FIXTURE/publish" ]; then
      exec 9>>"$STANDBY_FIXTURE/$7.lock"
      /usr/bin/flock 9
      printf u > "$STANDBY_FIXTURE/events"
      read -r signal < "$STANDBY_FIXTURE/publish"
      printf '{"slot":%s}\n' "$7" > "$STANDBY_FIXTURE/$7.slot"
      exit 1 # The old agent never received the receipt.
    fi
    exec /bin/cat "$STANDBY_FIXTURE/net-up.json" ;;
  spawn)
    if [ "${STANDBY_FAIL_SPAWN:-}" = lost ]; then
      exit 1
    fi
    if [ "${STANDBY_FAIL_SPAWN:-}" = yes ]; then
      printf 'spawn: no live child\n'
      exit 1
    fi
    exec /bin/cat "$STANDBY_FIXTURE/birth.json" ;;
  net-claim)
    case "${STANDBY_FAIL_CLAIM:-}" in
      refusal) echo 'tenant policy exceeds current ceiling' >&2; exit 1 ;;
      proof) printf 'claim-resume: rejected before resume, VMM exited\n'; exit 1 ;;
    esac
    exec /bin/cat "$STANDBY_FIXTURE/net-claim.json" ;;
  claim-resume)
    if [ "${STANDBY_FAIL_RESUME:-}" = yes ]; then
      echo 'resume response lost' >&2
      exit 1
    fi ;;
  net-down)
    if [ -p "$STANDBY_FIXTURE/publish" ] || [ "${STANDBY_LOSE_DOWN_ACK:-}" = yes ]; then
      [ "$7" = 1 ]
      /bin/rm "$STANDBY_FIXTURE/1.slot"
      [ "${STANDBY_LOSE_DOWN_ACK:-}" != yes ]
    fi ;;
  boot) ;;
  *) exit 2 ;;
esac
`), 0700))
	domain := egress.DomainRule{Domain: "example.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}
	ceiling := egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Allowlist, Domains: []egress.DomainRule{domain},
		DNSServers: []netip.Addr{netip.MustParseAddr("8.8.8.8")}, IPv6: egress.IPv6{Enabled: true}}
	anonymous, err := egress.Resolve(ceiling, egress.Request{Native: &egress.Selection{Mode: egress.Deny}})
	fcMust(t, err)
	i.Egress, err = egress.Resolve(ceiling, egress.Request{Native: &egress.Selection{Mode: egress.Allowlist, Domains: []egress.DomainRule{domain}}})
	fcMust(t, err)
	result := func(p egress.Captured, birth string) firecracker.NetworkResult {
		return firecracker.NetworkResult{Namespace: "cgvm-1", Tap: "tap0", GuestMAC: "06:00:ac:1e:00:02", Guest: guestSlot(p, 1).Guest,
			Receipt: firecracker.NetworkReceipt{Version: 1, Birth: birth, Generation: 1, BootID: "00000000-0000-0000-0000-000000000001",
				NamespaceDevice: 2, NamespaceInode: 3, PolicyDigest: p.Digest, CompilerVersion: egress.CompilerVersion,
				PlanDigest: strings.Repeat("a", 64), EnforcementDigest: strings.Repeat("b", 64)}}
	}
	tenant := result(i.Egress, "tenant-birth")
	for name, value := range map[string]any{
		"net-plan." + testStandbyID: firecracker.NetworkPlan{Policy: anonymous},
		"net-plan." + i.ID:          firecracker.NetworkPlan{Policy: i.Egress},
		"net-up":                    result(anonymous, "anonymous-birth"),
		"net-claim":                 tenant,
		"birth":                     firecracker.RunIdentity(d.birth),
	} {
		data, err := json.Marshal(value)
		fcMust(t, err)
		fcMust(t, os.WriteFile(filepath.Join(dir, name+".json"), data, 0600))
	}
	return f, d, i, tpl, networkStandbyHelper{dir: dir, tenant: tenant, anonymous: anonymous,
		prepareLog: []string{"net-plan", "net-up", "spawn", "boot"}}
}

func (h networkStandbyHelper) input(t *testing.T, verb, id string, dst any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(h.dir, verb+"."+id+".in"))
	fcMust(t, err)
	fcMust(t, json.Unmarshal(data, dst))
}

func (h networkStandbyHelper) commands(t *testing.T, helper string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(h.dir, "commands"))
	fcMust(t, err)
	return strings.Split(strings.TrimSuffix(strings.ReplaceAll(string(data), "-n "+helper+" ", ""), "\n"), "\n")
}

func (h networkStandbyHelper) verbs(t *testing.T, helper string, want []string) {
	t.Helper()
	if len(want) == 0 {
		if _, err := os.Stat(filepath.Join(h.dir, "commands")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected no helper commands, got stat error %v", err)
		}
		return
	}
	commands := h.commands(t, helper)
	verbs := make([]string, 0, len(commands))
	for _, argv := range commands {
		verb, _, _ := strings.Cut(argv, " ")
		verbs = append(verbs, verb)
	}
	if !slices.Equal(verbs, want) {
		t.Fatalf("helper verbs = %v, want %v", verbs, want)
	}
}

func (h networkStandbyHelper) assertDeadDown(t *testing.T, f *Firecracker, run fcRun) {
	t.Helper()
	commands := h.commands(t, f.w.config.Helper)
	want := fmt.Sprintf("net-down --id %s --slot 1 --pid %d --start-ticks %d", testStandbyID, run.PID, run.StartTicks)
	if got := commands[len(commands)-1]; got != want {
		t.Fatalf("cleanup invocation = %q, want %q", got, want)
	}
}

func TestNetworkStandbyPreparesAnonymousAndAttachesBeforeResume(t *testing.T) {
	f, d, i, tpl, helper := networkStandbyFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	admitted, err := f.PlanEgress(ctx, i.ID, i.Egress.Request, "none", core.Storage{})
	fcMust(t, err)
	i.Egress = admitted
	i.Ports = append([]core.PortMapping{{GuestPort: 8080}}, i.Ports...)
	ranges := []egress.PortRange{{9090, 9092}}
	ctx = WithPublishedTCPRanges(ctx, ranges)

	meta, ok := f.StandbyTemplate(tpl.id, tpl.identity)
	if !ok || meta.Manifest.Vsock {
		t.Fatalf("networked file template not available: %+v", meta)
	}
	standby, err := f.PrepareStandby(ctx, testStandbyID, tpl.id, tpl.identity)
	fcMust(t, err)
	assertNativeState(t, f.w.resources, "", nativeStandby)
	stored, err := f.readNetwork(standby.NativeID)
	fcMust(t, err)
	if stored.Index != 1 || stored.Vsock || stored.Namespace != "cgvm-1" || stored.TapName != "tap0" || stored.GuestMAC != "06:00:ac:1e:00:02" ||
		stored.Receipt != (firecracker.NetworkReceipt{}) || stored.Guest != (firecracker.GuestNetwork{}) {
		t.Fatalf("networked preparation did not remain anonymous: %+v", stored)
	}
	var request firecracker.NetworkRequest
	helper.input(t, "net-plan", standby.NativeID, &request)
	if want := (firecracker.NetworkRequest{Request: egress.Request{Native: &egress.Selection{Mode: egress.Deny}}}); !reflect.DeepEqual(request, want) {
		t.Fatalf("anonymous planner request = %+v", request)
	}
	var plan firecracker.NetworkPlan
	helper.input(t, "net-up", standby.NativeID, &plan)
	if plan.Policy.Digest != helper.anonymous.Digest || !plan.Policy.IPv6 || plan.Restore || len(plan.PublishedTCP) != 0 || len(plan.PublishedTCPRanges) != 0 ||
		len(plan.HostStoragePorts) != 0 || len(plan.CredentialBrokerPorts) != 0 || plan.RequestedConnLimit != nil {
		t.Fatalf("preparation did not install the host's anonymous deny plan: %+v", plan)
	}
	var spawn firecracker.SpawnConfiguration
	helper.input(t, "spawn", standby.NativeID, &spawn)
	helper.verbs(t, f.w.config.Helper, []string{"net-plan", "net-plan", "net-up", "spawn", "boot"})
	commands := helper.commands(t, f.w.config.Helper)
	wantSpawn := fmt.Sprintf("spawn --id %s --slot 1 --snapshot %s", standby.NativeID, filepath.Base(tpl.cacheDir))
	wantBoot := fmt.Sprintf("boot --id %s --slot 1 --mode standby --pid %d --start-ticks %d", standby.NativeID, d.birth.PID, d.birth.StartTicks)
	if spawn.Vsock != nil || commands[3] != wantSpawn || commands[4] != wantBoot || d.resumes != 0 {
		t.Fatalf("adapter did not load a paused NIC template: %+v %v", spawn, commands)
	}

	var attached, initialized int
	fcMust(t, f.SetEgressAuditObserver(func(_ context.Context, path, id string, slot int, receipt firecracker.NetworkReceipt) error {
		attached++
		if id == standby.NativeID {
			return errors.New("anonymous standby exposed an audit receipt")
		}
		assertNativeState(t, f.w.resources, testLogicalSID, nativeClaiming)
		n, err := f.readNetwork(id)
		fcMust(t, err)
		if d.resumes != 0 || path != f.w.config.Helper || id != i.ID || slot != standby.Slot || f.NativeIDFor(id) != standby.NativeID ||
			n.Receipt != helper.tenant.Receipt || n.Receipt != receipt || !reflect.DeepEqual(n.Guest, helper.tenant.Guest) {
			t.Fatalf("observer attached without a paused, durable tenant binding: id=%s slot=%d record=%+v", id, slot, n)
		}
		if _, err := os.Stat(f.netPathByNativeID(i.ID)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("tenant receipt persisted outside the physical slot: %v", err)
		}
		return nil
	}, func(int, string) { t.Fatal("detached a successful activation") }))
	if attached != 0 {
		t.Fatal("observer reattached anonymous standby during registration")
	}
	peer, err := firecracker.SlotPeerAddr(standby.Slot)
	fcMust(t, err)
	wantHost := netip.AddrPortFrom(peer, core.EnvdPort).String()
	f.w.client = &http.Client{Transport: suspensionTransport(func(r *http.Request) (*http.Response, error) {
		initialized++
		assertNativeState(t, f.w.resources, testLogicalSID, nativeClaiming)
		if attached != 1 || d.resumes != 1 || r.Method != http.MethodPost || r.URL.Path != "/init" || r.URL.Host != wantHost {
			t.Fatalf("unexpected guest execution: %s %s (attachments=%d resumes=%d)", r.Method, r.URL, attached, d.resumes)
		}
		var init struct{ GuestNetwork guestNetworkPayload }
		fcMust(t, json.NewDecoder(r.Body).Decode(&init))
		if !slices.Equal(init.GuestNetwork.Resolvers, []string{firecracker.GuestHostAlias}) || init.GuestNetwork.IPv6 == nil {
			t.Fatalf("guest initialization lost DNS or IPv6: %+v", init)
		}
		h := make(http.Header)
		h.Set("X-Envd-Process-Env-Mode", "explicit-v1")
		h.Set("X-Envd-Init-Ready", "ready-v1")
		h.Set("X-Envd-Guest-Network", "applied-v1")
		h.Set("X-Envd-Version", tpl.manifest.Bootstrap.EnvdVersion)
		return &http.Response{StatusCode: http.StatusNoContent, Header: h, Body: http.NoBody}, nil
	})}

	drive := &firecracker.DriveRateLimit{OpsPerSec: 500, FastRefillOps: true}
	network := &firecracker.NetworkRateLimitConfig{RX: &qos.TokenBucketLimit{BytesPerSec: 2 << 20}}
	conn := &egress.ConnLimit{MaxConcurrentConns: 32}
	ctx = WithEffectiveQoS(ctx, qos.WorkloadQoS{DriveRateLimit: drive, NetworkRateLimit: network, NetworkConnLimit: conn})
	activated, err := f.ProvisionStandby(ctx, i, core.Storage{}, standby, mustReserveStandby(t, f, standby, i.ID))
	fcMust(t, err)
	if initialized != 1 || activated.EnvdVersion != tpl.manifest.Bootstrap.EnvdVersion || d.downs+d.stops+d.kills+d.cleans != 0 {
		t.Fatalf("in-place activation failed: %+v", activated)
	}
	assertNativeState(t, f.w.resources, i.ID, nativeClaimed)
	birth, found, err := f.w.resources.ResidentRunIdentity(ctx, i.ID, f.w.config.Home)
	fcMust(t, err)
	if !found || birth != standby.Birth || f.takeNetworkPlan(i.ID) != nil {
		t.Fatalf("activation lost custody or retained cached planning: %v %+v", found, birth)
	}
	var tenantPlan firecracker.NetworkPlan
	helper.input(t, "net-claim", standby.NativeID, &tenantPlan)
	wantPlan := firecracker.NetworkPlan{Policy: admitted, PublishedTCP: []uint16{core.EnvdPort}, PublishedTCPRanges: ranges, RequestedConnLimit: conn}
	if !reflect.DeepEqual(tenantPlan, wantPlan) {
		t.Fatalf("network claim plan = %+v, want %+v", tenantPlan, wantPlan)
	}
	var cfg firecracker.ClaimConfiguration
	helper.input(t, "claim-resume", standby.NativeID, &cfg)
	if want := (firecracker.ClaimConfiguration{DriveRateLimit: drive, NetworkRateLimit: network, ExpectedReceipt: &helper.tenant.Receipt}); !reflect.DeepEqual(cfg, want) {
		t.Fatalf("resume did not require installed tenant receipt and QoS: %+v", cfg)
	}
	helper.verbs(t, f.w.config.Helper, []string{"net-plan", "net-plan", "net-up", "spawn", "boot", "net-claim", "claim-resume"})
}

func TestNetworkStandbyRetirementFollowsResumeEvidence(t *testing.T) {
	for _, tt := range []struct {
		name       string
		stage      string
		stop       bool
		rejected   bool
		fenced     bool
		attached   bool
		resumeWire bool
	}{
		{name: "tenant-policy-refusal", stage: "policy", stop: true},
		{name: "helper-rejection-proof", stage: "proof", rejected: true},
		{name: "attach-failure", stage: "attach", stop: true, attached: true},
		{name: "resume-not-dispatched", stage: "no-dispatch", stop: true, attached: true},
		{name: "ambiguous-live-resume", stage: "live", fenced: true, attached: true, resumeWire: true},
		{name: "ambiguous-dead-resume", stage: "dead", attached: true, resumeWire: true},
		{name: "guest-failure-after-resume", stage: "guest", stop: true, attached: true, resumeWire: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, d, i, tpl, helper := networkStandbyFixture(t)
			standby := mustPrepareStandby(t, f, tpl)
			fault := errors.New("test activation failure")
			var attaches, detaches, guestCalls int
			f.auditAttach = func(context.Context, string, string, int, firecracker.NetworkReceipt) error {
				attaches++
				if tt.stage == "attach" {
					return fault
				}
				return nil
			}
			f.auditDetach = func(slot int, birth string) {
				detaches++
				st, err := d.Status(t.Context(), standby.NativeID)
				fcMust(t, err)
				if slot != standby.Slot || birth != helper.tenant.Receipt.Birth || st.Alive || d.downs != 0 {
					t.Fatalf("detached audit before death or after namespace removal: %+v", st)
				}
			}
			f.w.client = &http.Client{Transport: suspensionTransport(func(*http.Request) (*http.Response, error) {
				guestCalls++
				return nil, fault
			})}
			switch tt.stage {
			case "policy":
				t.Setenv("STANDBY_FAIL_CLAIM", "refusal")
			case "proof":
				t.Setenv("STANDBY_FAIL_CLAIM", "proof")
			case "no-dispatch", "live", "dead":
				t.Setenv("STANDBY_FAIL_RESUME", "yes")
				d.claim = func() error {
					ctx := t.Context()
					if tt.stage == "no-dispatch" {
						cancelled, cancel := context.WithCancel(ctx)
						cancel()
						ctx = cancelled
					}
					if tt.stage == "dead" {
						d.mu.Lock()
						d.status.Alive = false
						d.mu.Unlock()
					}
					return d.networkDriver.ClaimStandby(ctx, standby.NativeID, standby.Slot, firecracker.RunIdentity(d.birth), d.claimConfig)
				}
			}
			_, err := f.ProvisionStandby(t.Context(), i, core.Storage{}, standby, mustReserveStandby(t, f, standby, i.ID))
			var startup *StartupError
			if !errors.As(err, &startup) || !startup.NativeStarted() || startup.CleanupComplete() == tt.fenced || startup.IndeterminateCustody() != tt.fenced ||
				errors.Is(err, ErrStandbyNotTransferred) || errors.Is(err, ErrStandbyRejected) != tt.rejected ||
				firecracker.ClaimNotDispatched(err) != (tt.stage == "no-dispatch") || d.cleans+d.kills != 0 || (d.stops == 1) != tt.stop ||
				(attaches == 1) != tt.attached || (guestCalls == 1) != (tt.stage == "guest") {
				t.Fatalf("wrong startup/retirement disposition: %v (stop=%d attach=%d guest=%d)", err, d.stops, attaches, guestCalls)
			}
			if tt.stage == "policy" && !strings.Contains(err.Error(), "tenant policy exceeds current ceiling") ||
				tt.stage == "attach" && !errors.Is(err, fault) {
				t.Fatalf("original refusal lost: %v", err)
			}
			want := append(helper.prepareLog, "net-claim")
			if tt.resumeWire {
				want = append(want, "claim-resume")
			}
			if tt.fenced {
				if !f.w.resources.NativeCustodyUnknown(i.ID) || d.downs != 0 || detaches != 0 {
					t.Fatal("ambiguous live resume did not preserve tenant observation/custody")
				}
				n, err := f.readNetwork(i.ID)
				fcMust(t, err)
				if n.Receipt != helper.tenant.Receipt {
					t.Fatal("ambiguous live resume discarded tenant receipt")
				}
			} else {
				want = append(want, "net-down")
				if d.downs != 1 || (detaches == 1) != tt.attached {
					t.Fatalf("retired network/audit %d/%d times", d.downs, detaches)
				}
				assertStandbyRetired(t, f, d, standby)
				helper.assertDeadDown(t, f, d.birth)
			}
			helper.verbs(t, f.w.config.Helper, want)
		})
	}
}

func TestNetworkStandbyPreparationRetiresExactFailedSpawn(t *testing.T) {
	for _, stage := range []string{"plan", "network-only", "dead-birth"} {
		t.Run(stage, func(t *testing.T) {
			f, d, _, tpl, helper := networkStandbyFixture(t)
			want := []string{"net-plan"}
			if stage == "plan" {
				t.Setenv("STANDBY_FAIL_PLAN", "yes")
			} else {
				t.Setenv("STANDBY_FAIL_SPAWN", "yes")
				d.prepareDead = true // No spawn ACK, but status proves a dead slot.
				if stage == "network-only" {
					d.birth = fcRun{}
				}
				want = append(want, "net-up", "spawn", "net-down")
			}
			standby, err := f.PrepareStandby(t.Context(), testStandbyID, tpl.id, tpl.identity)
			var startup *StartupError
			if standby != nil || !errors.As(err, &startup) || !startup.NativeStarted() || !startup.CleanupComplete() || IsIndeterminateCustody(err) ||
				d.resumes+d.stops+d.cleans+d.kills != 0 || (d.downs == 1) != (stage != "plan") {
				t.Fatalf("failed preparation did not clean proven custody: %+v %v", standby, err)
			}
			assertStandbyRetired(t, f, d, &Standby{NativeID: testStandbyID, Slot: 1})
			helper.verbs(t, f.w.config.Helper, want)
			if stage != "plan" {
				helper.assertDeadDown(t, f, d.birth)
			}
		})
	}
}

func TestNetworkStandbyRecoveryBeforeAndAfterSpawnDispatch(t *testing.T) {
	for _, stage := range []string{"reserved-before-net-up", "network-only", "missing-published-slot", "lost-spawn-ack", "wrong-slot", "unexpected-birth"} {
		t.Run(stage, func(t *testing.T) {
			f, d, _, tpl, helper := networkStandbyFixture(t)
			n := f.w.resources
			// Close the actual ledger at the crash boundary. No Finish or
			// compensation write can subsequently alter what restart sees.
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := []string{"net-plan", "net-up"}
			reserved := stage == "reserved-before-net-up"
			lostACK := stage == "lost-spawn-ack"
			if reserved {
				want = nil
				n.nativeSync = func(file *os.File) error {
					if err := file.Sync(); err != nil {
						return err
					}
					if file.Name() == filepath.Join(f.w.config.Home, "networks") {
						// The slot reservation is durable, but net-up has not run.
						fcMust(t, n.Close())
						cancel()
					}
					return nil
				}
			} else if lostACK {
				t.Setenv("STANDBY_FAIL_SPAWN", "lost")
				d.prepared = func(fcSnapshot, string, fcNetwork) { fcMust(t, n.Close()) }
				want = append(want, "spawn")
			} else {
				d.beforeClone = func() {
					fcMust(t, n.Close())
					cancel()
				}
			}
			vm, err := f.PrepareStandby(ctx, testStandbyID, tpl.id, tpl.identity)
			if vm != nil || !errors.Is(err, errResourcesClosed) || firecracker.SpawnACKLost(err) != lostACK {
				t.Fatalf("did not interrupt preparation at %s: %+v, %v", stage, vm, err)
			}
			helper.verbs(t, f.w.config.Helper, want)

			// The helper can report the same empty birth on either side
			// of dispatch. Only the durable intent distinguishes these cases.
			f = restartNativeEngine(t, f)
			n = f.w.resources
			observed := &exitCustodyDriver{
				status:  firecracker.Status{Slot: 1},
				entries: []firecracker.ListEntry{{ID: testStandbyID, Slot: 1, Namespace: "cgvm-1"}},
			}
			f.driver = struct {
				*exitCustodyDriver
				fcSlotStatusDriver
			}{observed, d.networkDriver}
			switch stage {
			case "reserved-before-net-up", "missing-published-slot":
				observed.status, observed.entries = firecracker.Status{}, nil
				want = append(want, "status")
				network, err := f.readNetwork(testStandbyID)
				fcMust(t, err)
				if network.Index != 1 || (network.Namespace == "") != reserved {
					t.Fatalf("wrong durable reservation at %s: %+v", stage, network)
				}
			case "wrong-slot":
				observed.status.Slot++
			case "unexpected-birth":
				observed.status.Run = firecracker.RunIdentity(d.birth)
			}
			assertNativeState(t, n, "", nativeFilling)
			run, tracked, err := n.ResidentRunIdentity(t.Context(), testStandbyID, f.w.config.Home)
			if err != nil || !tracked || run != (RunIdentity{}) || n.runtimeCPU != nil || !n.NativeCustodyUnknown(testStandbyID) {
				t.Fatalf("missing fenced zero-birth resident after reopen: %+v, %v, %v", run, tracked, err)
			}
			_, err = f.RecoverNativeRuns(t.Context(), nil)
			fcMust(t, err)
			if observed.kills != 0 || observed.uffdKills != 0 || observed.statusID != testStandbyID {
				t.Fatalf("recovery did not use dead-only native custody: %+v", observed)
			}
			if !reserved && stage != "network-only" {
				helper.verbs(t, f.w.config.Helper, want)
				assertNativeState(t, n, "", nativeFilling)
				fenced, err := f.FencedStandby(t.Context(), testStandbyID)
				if err != nil || !fenced || n.Status().CommittedMemoryBytes == 0 || f.netUsed[1] != testStandbyID {
					t.Fatalf("ambiguous spawn or contradictory slot released custody: %v, %v", fenced, err)
				}
				return
			}
			if reserved {
				helper.verbs(t, f.w.config.Helper, want)
			} else {
				helper.verbs(t, f.w.config.Helper, append(want, "net-down"))
				helper.assertDeadDown(t, f, fcRun{})
			}
			fcMust(t, f.proveNoVMResidue(testStandbyID))
			assertNativeState(t, n, "", "")
			if retained, err := n.HasResponsibility(); err != nil || retained || n.NativeCustodyUnknown(testStandbyID) || len(f.netUsed) != 0 {
				t.Fatalf("pre-spawn crash stranded capacity: retained=%v err=%v status=%+v", retained, err, n.Status())
			}
		})
	}
}

func TestRemoveFencedOrdinaryRuntimeCPULostNetDownACK(t *testing.T) {
	f, d, i, _, helper := networkStandbyFixture(t)
	ctx := t.Context()
	n := custodyTestAuthority(t, Guaranteed)
	claim, run, child := runtimeCPURetirementClaimForSID(t, n, i.ID)
	fcBindRuntimeCPUFencedHome(t, claim, &run.receipt, f.w.config.Home, firecracker.RunIdentity{})
	runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\n")
	n = reopenRuntimeCPUStartup(t, n, n.runtimeCPU.receipt, 0)
	fcMust(t, n.loadNativeBindings(ctx))
	if n.nativeFor(i.ID).NativeID != "" || !n.NativeCustodyUnknown(i.ID) {
		t.Fatal("expected a fenced ordinary sandbox without a standby owner")
	}
	allowRuntimeCPURemoval(t, n.runtimeCPU.runs[i.ID], child)
	f.w.resources, f.driver = n, d.networkDriver
	network := fcNetwork{Index: 1, Namespace: helper.tenant.Namespace, Receipt: helper.tenant.Receipt, Guest: helper.tenant.Guest}
	fcMust(t, f.writeNetwork(i.ID, network))
	slot := filepath.Join(helper.dir, "1.slot")
	fcMust(t, os.WriteFile(slot, []byte(`{"slot":1}`), 0600))
	t.Setenv("STANDBY_LOSE_DOWN_ACK", "yes")

	if err := f.RemoveFenced(ctx, i); !errors.Is(err, errIndeterminateCustody) {
		t.Fatalf("lost net-down ACK did not retain custody: %v", err)
	}
	if _, err := os.Stat(slot); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("helper did not complete net-down: %v", err)
	}
	stored, err := f.readNetwork(i.ID)
	fcMust(t, err)
	if stored.Namespace != "cgvm-1" || f.retiringNet[i.ID] != 1 || !n.NativeCustodyUnknown(i.ID) {
		t.Fatal("lost ACK released the local network reservation")
	}

	// An empty slot on retry does not replace the original cgroup proof.
	runtimeCPUTestWrite(t, child, "cgroup.events", "populated 1\n")
	if err := f.RemoveFenced(ctx, i); !errors.Is(err, errRuntimeCPURetireBusy) {
		t.Fatalf("retry did not authenticate cgroup occupancy: %v", err)
	}
	runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\n")
	fcMust(t, f.RemoveFenced(ctx, i))
	status := "status --id " + i.ID
	probe := status + " --slot 1"
	want := []string{status, "net-down --id " + i.ID + " --slot 1 --pid 0 --start-ticks 0", status, probe, status, probe}
	if got := helper.commands(t, f.w.config.Helper); !slices.Equal(got, want) {
		t.Fatalf("retry must probe the exact slot without repeating teardown: %v", got)
	}
	fcMust(t, f.proveNoVMResidue(i.ID))
	if retained, err := n.HasResponsibility(); err != nil || retained || len(f.netUsed) != 0 {
		t.Fatalf("ordinary retry stranded custody: retained=%v err=%v", retained, err)
	}
}

func TestRemoveFencedWaitsForInFlightStandbyNetUp(t *testing.T) {
	t.Run("plain", func(t *testing.T) { testFencedStandbyNetUp(t, false) })
	t.Run("runtimeCPU", func(t *testing.T) { testFencedStandbyNetUp(t, true) })
}

func testFencedStandbyNetUp(t *testing.T, withCPU bool) {
	f, d, _, tpl, helper := networkStandbyFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	pipe := func(name string) *os.File {
		t.Helper()
		path := filepath.Join(helper.dir, name)
		fcMust(t, unix.Mkfifo(path, 0600))
		file, err := os.OpenFile(path, os.O_RDWR|unix.O_NONBLOCK, 0)
		fcMust(t, err)
		t.Cleanup(func() { file.Close() })
		return file
	}
	events, publish := pipe("events"), pipe("publish")
	deadline, _ := ctx.Deadline()
	fcMust(t, events.SetReadDeadline(deadline))
	await := func(want byte) {
		t.Helper()
		var event [1]byte
		_, err := events.Read(event[:])
		fcMust(t, err)
		if event[0] != want {
			t.Fatalf("helper event %q, want %q", event[0], want)
		}
	}

	fill := make(chan error, 1)
	want := []string{"net-plan", "net-up", "status", "status", "net-down"}
	var reopened *Firecracker
	if withCPU {
		// Model the configured, empty cgroup with temporary control files.
		// Reopen the real ledger while the same helper holds the slot lock.
		n := custodyTestAuthority(t, Guaranteed)
		claim, run, child := runtimeCPURetirementClaimForSID(t, n, testStandbyID)
		home := f.w.config.Home
		fcBindRuntimeCPUFencedHome(t, claim, &run.receipt, home, firecracker.RunIdentity{})
		runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\n")
		owner := nativeOwner{NativeID: testStandbyID, Home: home, PoolUUID: n.identity, VCPUs: 1, State: nativeFilling}
		fcMust(t, singleTransaction(ctx, n.db, func(tx *sql.Tx) error { return changeNative(tx, nativeOwner{}, owner) }, nil))
		fcMust(t, n.loadNativeBindings(ctx))
		f.w.resources = n
		slot, err := f.reserveNetwork(testStandbyID)
		fcMust(t, err)
		want = want[1:] // Use the fixture's already resolved anonymous policy.
		go func() {
			_, err := firecracker.ApplyNetwork(ctx, f.w.config.Helper, testStandbyID, slot.Index, firecracker.NetworkPlan{Policy: helper.anonymous}, nil)
			fill <- err
		}()
		await('u')
		next := reopenRuntimeCPUStartup(t, n, n.runtimeCPU.receipt, 0)
		fcMust(t, next.loadNativeBindings(ctx))
		recovered := next.runtimeCPU.runs[testStandbyID]
		if recovered == nil || !next.NativeCustodyUnknown(testStandbyID) {
			t.Fatal("missing fenced runtimeCPU group after reopen")
		}
		allowRuntimeCPURemoval(t, recovered, child)
		reopened = &Firecracker{w: &Worker{resources: next, config: f.w.config}, maxSlots: 16}
	} else {
		go func() {
			_, err := f.PrepareStandby(ctx, testStandbyID, tpl.id, tpl.identity)
			fill <- err
		}()
		await('u') // net-up holds the slot lock but has not published its record.
		reopened = restartNativeEngine(t, f)
	}
	reopened.driver = d.networkDriver
	removed := make(chan error, 1)
	go func() { removed <- reopened.RemoveFenced(ctx, core.Instance{ID: testStandbyID}) }()
	await('s') // ID lookup missed; the exact-slot lookup reached the held lock.
	assertNativeState(t, reopened.w.resources, "", nativeFilling)
	network, err := reopened.readNetwork(testStandbyID)
	fcMust(t, err)
	if network.Index != 1 || network.Namespace != "" {
		t.Fatalf("lost the unpublished reservation: %+v", network)
	}
	_, err = publish.WriteString("publish\n")
	fcMust(t, err)
	if err := <-fill; err == nil || !withCPU && !errors.Is(err, errResourcesClosed) {
		t.Fatalf("original fill unexpectedly settled: %v", err)
	}
	fcMust(t, <-removed)
	helper.verbs(t, f.w.config.Helper, want)
	helper.assertDeadDown(t, reopened, fcRun{})
	if _, err := os.Stat(filepath.Join(helper.dir, "1.slot")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("late helper slot was not retired: %v", err)
	}
	fcMust(t, reopened.proveNoVMResidue(testStandbyID))
	assertNativeState(t, reopened.w.resources, "", "")
	if retained, err := reopened.w.resources.HasResponsibility(); err != nil || retained {
		t.Fatalf("late net-up stranded capacity: retained=%v err=%v", retained, err)
	}
}

func TestNetworkStandbyTakeoverAuthenticatesSlotTransportAndBirth(t *testing.T) {
	for _, mismatch := range []string{"namespace", "transport", "slot", "birth", "geometry"} {
		t.Run(mismatch, func(t *testing.T) {
			f, d, i, tpl, helper := networkStandbyFixture(t)
			standby := mustPrepareStandby(t, f, tpl)
			geometry := standby.Geometry
			switch mismatch {
			case "namespace":
				record, err := f.readNetwork(standby.NativeID)
				fcMust(t, err)
				record.Namespace = "cgvm-2"
				fcMust(t, f.writeNetwork(standby.NativeID, record))
			case "transport":
				d.status.AirGapped = true
			case "slot":
				d.status.Slot++
			case "birth":
				d.status.Run.StartTicks++
			case "geometry":
				geometry.MemoryBytes++
			}
			x, err := f.ClaimStandby(t.Context(), standby.NativeID, i.ID, geometry, standby.Birth)
			if x != nil || err == nil {
				t.Fatalf("transferred networked standby despite wrong %s: %v", mismatch, err)
			}
			assertNativeState(t, f.w.resources, "", nativeStandby)
			if d.stops+d.resumes+d.downs+d.kills+d.cleans != 0 {
				t.Fatal("failed custody proof caused native effects")
			}
			helper.verbs(t, f.w.config.Helper, helper.prepareLog)
		})
	}
}

func TestProvisionNetworkStandbyRefusesIneligibleWork(t *testing.T) {
	for _, name := range []string{"host-port", "broker", "storage", "volumes", "shared-dirs", "existing-mount", "no-auditor"} {
		t.Run(name, func(t *testing.T) {
			f, d, i, tpl, helper := networkStandbyFixture(t)
			standby := mustPrepareStandby(t, f, tpl)
			f.auditAttach = func(context.Context, string, string, int, firecracker.NetworkReceipt) error {
				t.Fatal("ineligible request reached audit attachment")
				return nil
			}
			ctx := t.Context()
			var storage core.Storage
			switch name {
			case "host-port":
				i.Ports[0].HostPort = 12345
			case "broker":
				policy, err := egress.Resolve(egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny},
					egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"broker"}}})
				fcMust(t, err)
				i.Egress = policy
			case "storage":
				i.StorageMode, i.StorageBindingID = "binding", "mounted"
				storage = core.Storage{Endpoint: "https://storage.example.com", Bucket: "example"}
			case "volumes":
				ctx = WithVolumeDrives(ctx, []FCVolumeDrive{{}})
			case "shared-dirs":
				ctx = WithSharedDirMounts(ctx, []firecracker.SharedDirMountSpec{{Name: "shared", GuestPath: "/mnt/shared"}})
			case "existing-mount":
				ctx = WithVolumeMountMode(ctx, MountRequireExisting)
			case "no-auditor":
				f.auditAttach = nil
			}
			_, err := f.ProvisionStandby(ctx, i, storage, standby, mustReserveStandby(t, f, standby, i.ID))
			var startup *StartupError
			if !errors.Is(err, ErrStandbyNotTransferred) || !errors.As(err, &startup) || startup.NativeStarted() || !startup.CleanupComplete() ||
				d.resumes != 0 || d.stops != 1 || d.downs != 1 || d.cleans+d.kills != 0 {
				t.Fatalf("ineligible workload was not rejected before transfer: %v", err)
			}
			assertStandbyRetired(t, f, d, standby)
			helper.verbs(t, f.w.config.Helper, append(helper.prepareLog, "net-down"))
		})
	}
}

func TestNetworkStandbyEligibility(t *testing.T) {
	for _, tt := range []struct {
		name string
		inst core.Instance
		want bool
	}{
		{name: "networked-deny", inst: core.Instance{Egress: guestCapture(t, false, true, 0), Ports: []core.PortMapping{{GuestPort: core.EnvdPort}}}, want: true},
		{name: "networked-allow-ipv6", inst: core.Instance{Egress: guestCapture(t, true, false, 0), Ports: []core.PortMapping{{GuestPort: 8080}}}, want: true},
		{name: "route-intent", inst: core.Instance{Egress: egress.Captured{Request: egress.Request{CredentialRoutes: []string{"broker"}}}}},
		{name: "broker-grant", inst: core.Instance{Egress: egress.Captured{CredentialRoutes: []string{"broker"}}}},
		{name: "broker-host", inst: core.Instance{Egress: egress.Captured{BrokerHosts: []string{"example.com"}}}},
		{name: "non-direct-port", inst: core.Instance{Ports: []core.PortMapping{{GuestPort: core.EnvdPort}, {GuestPort: 8080, HostPort: 12345}}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := NetworkStandbyEligible(tt.inst); got != tt.want {
				t.Fatalf("networked standby eligibility = %t, want %t", got, tt.want)
			}
		})
	}
}
