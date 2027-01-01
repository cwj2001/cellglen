package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

type fcAbsentDriver struct{ kills, aliveChecks int }

func (d *fcAbsentDriver) Restore(context.Context, string, fcSnapshot, string, fcNetwork, RuntimeCPUPlacement) (fcRun, error) {
	return fcRun{}, errors.New("unexpected Restore")
}
func (d *fcAbsentDriver) Pause(context.Context, string) error { return errors.New("unexpected Pause") }
func (d *fcAbsentDriver) Resume(context.Context, string) error {
	return errors.New("unexpected Resume")
}
func (d *fcAbsentDriver) CreateSnapshot(context.Context, string, string) error {
	return errors.New("unexpected CreateSnapshot")
}
func (d *fcAbsentDriver) CreateEphemeralSnapshot(context.Context, string, string) error {
	return errors.New("unexpected CreateEphemeralSnapshot")
}
func (d *fcAbsentDriver) CreateEphemeralDiffSnapshot(context.Context, string, string) error {
	return errors.New("unexpected CreateEphemeralDiffSnapshot")
}
func (d *fcAbsentDriver) State(context.Context, string) (string, error) {
	return "", errors.New("unexpected State")
}
func (d *fcAbsentDriver) Kill(context.Context, string) error { d.kills++; return nil }
func (d *fcAbsentDriver) Alive(string) (fcRun, bool, error) {
	d.aliveChecks++
	return fcRun{}, false, nil
}
func (d *fcAbsentDriver) List() ([]string, error) { return nil, nil }

func TestFirecrackerIsRunningForwardsCancellation(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sudo"), []byte("#!/bin/sh\necho '{\"alive\":true}'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	f := &Firecracker{driver: fcDriverAdapter{&firecracker.Driver{Root: dir, Helper: "/helper"}}}
	i := core.Instance{ID: "running"}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if alive, err := f.IsRunning(ctx, i); alive || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled status: alive=%t err=%v", alive, err)
	}
	if alive, err := f.IsRunning(t.Context(), i); !alive || err != nil {
		t.Fatalf("live status: alive=%t err=%v", alive, err)
	}
}

func TestFirecrackerStartupPreservesExistingArtifacts(t *testing.T) {
	for _, network := range []bool{false, true} {
		t.Run(map[bool]string{false: "vm", true: "network"}[network], func(t *testing.T) {
			home := t.TempDir()
			n := openNumeric(t, filepath.Join(t.TempDir(), "resources"), Guaranteed, 8<<30, numericReader())
			driver := &fcAbsentDriver{}
			f := &Firecracker{driver: driver, w: &Worker{resources: n, config: Config{Home: home, CPUCount: 1, MemoryMB: 512, DiskSizeMB: 512, OperationTimeoutSeconds: 2}}}
			f.w.config.TemplateDir = t.TempDir()
			fcSparseDisk(t, filepath.Join(f.Config().TemplateDir, "rootfs.ext4"), 512<<20)
			i := core.Instance{ID: "preserve", StorageMode: "none", AccessToken: strings.Repeat("a", 64), CPUCount: 1, MemoryMB: 512, DiskSizeMB: 512, Ports: []core.PortMapping{{GuestPort: 49983, HostPort: 24983}}}
			var path string
			if network {
				path = f.netPath(i.ID)
				if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(path, []byte("owned elsewhere"), 0600); e != nil {
					t.Fatal(e)
				}
			} else {
				path = f.vmDir(i.ID)
				if e := os.MkdirAll(path, 0700); e != nil {
					t.Fatal(e)
				}
			}
			_, e := f.Provision(context.Background(), i, core.Storage{})
			var startup *StartupError
			if !errors.As(e, &startup) || !startup.CleanupComplete() || startup.NativeStarted() {
				t.Fatalf("unexpected startup outcome: %v", e)
			}
			if driver.kills != 0 {
				t.Fatal("removed preexisting native artifacts")
			}
			if driver.aliveChecks != 1 {
				t.Fatal("skipped status despite preexisting native state")
			}
			if _, e = os.Stat(path); e != nil {
				t.Fatal("preexisting artifact removed:", e)
			}
			if n.Status().CommittedMemoryBytes != 0 {
				t.Fatal("pre-native failure leaked resource claim")
			}
		})
	}
}

func TestFirecrackerResourceRefusalIsCleanBeforeNativeCreation(t *testing.T) {
	n := openNumeric(t, filepath.Join(t.TempDir(), "resources"), Guaranteed, 8<<30, numericReader())
	n.cfg.StartupOverflow = &StartupOverflowConfig{Mode: "queue", MaxQueued: 1, MaxWaitSeconds: 1}
	first := acquireResource(t, n, "first", 4000, 1<<30)
	defer finishResource(t, first, false, false)
	driver := &fcAbsentDriver{}
	f := &Firecracker{driver: driver, w: &Worker{resources: n, config: Config{Home: t.TempDir(), CPUCount: 1, MemoryMB: 512, DiskSizeMB: 512, OperationTimeoutSeconds: 2}}}
	f.w.config.TemplateDir = t.TempDir()
	fcSparseDisk(t, filepath.Join(f.Config().TemplateDir, "rootfs.ext4"), 512<<20)
	i := core.Instance{ID: "refused", StorageMode: "none", AccessToken: strings.Repeat("a", 64), CPUCount: 1, MemoryMB: 512, DiskSizeMB: 512, Ports: []core.PortMapping{{GuestPort: 49983, HostPort: 24983}}}
	_, err := f.Provision(context.Background(), i, core.Storage{})
	var startup *StartupError
	if !errors.Is(err, ErrResourceUnavailable) || !errors.As(err, &startup) || !startup.CleanupComplete() || startup.NativeStarted() || driver.kills != 0 {
		t.Fatalf("resource refusal lost pre-native disposition: %v", err)
	}
	var rows int
	if err := n.db.QueryRow("SELECT COUNT(*) FROM resident WHERE sid=?", i.ID).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("refusal left a ledger row: rows=%d err=%v", rows, err)
	}
}

func TestSetEgressAuditObserverParallelAndOrdered(t *testing.T) {
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "networks"), 0700); err != nil {
		t.Fatal(err)
	}
	f := &Firecracker{w: &Worker{config: Config{Home: home, Helper: "/helper"}}}
	const count = 20
	for i := range count {
		id := fmt.Sprintf("vm-%02d", i)
		n := fcNetwork{Index: count - i, Receipt: firecracker.NetworkReceipt{Birth: id}}
		if err := f.writeNetwork(id, n); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.writeNetwork("reserved", fcNetwork{Index: count + 1}); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"healthy", "malformed", "unreadable"} {
		t.Run(mode, func(t *testing.T) {
			// This name sorts between live records, not at the end of the scan.
			bad := f.netPath("vm-08-bad")
			switch mode {
			case "malformed":
				if err := os.WriteFile(bad, []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
				defer os.Remove(bad)
			case "unreadable":
				if err := os.Mkdir(bad, 0700); err != nil {
					t.Fatal(err)
				}
				defer os.Remove(bad)
			}
			synctest.Test(t, func(t *testing.T) {
				first := errors.New("first file, last to finish")
				started := make(chan string, count+1)
				release, releaseFirst := make(chan struct{}), make(chan struct{})
				done := make(chan error, 1)
				attach := func(_ context.Context, helper, id string, slot int, receipt firecracker.NetworkReceipt) error {
					if helper != "/helper" || id != receipt.Birth || id != fmt.Sprintf("vm-%02d", count-slot) {
						t.Errorf("wrong attachment for %q slot %d", id, slot)
					}
					started <- id
					if id == "vm-00" {
						<-releaseFirst
						return first
					}
					<-release
					if id == "vm-01" {
						return errors.New("later file")
					}
					return nil
				}
				go func() { done <- f.SetEgressAuditObserver(attach, nil) }()
				synctest.Wait()
				if n := len(started); n < 2 || n > 16 {
					t.Errorf("got %d concurrent attachments, want 2..16", n)
				}
				close(release)
				synctest.Wait()
				close(releaseFirst)
				err := <-done
				if mode == "healthy" {
					if err != first {
						t.Fatalf("wrong first attachment error: %v", err)
					}
				} else if err == nil || err.Error() != "audit network custody unavailable" {
					t.Fatalf("expected custody error before attachment errors, got %v", err)
				}
				close(started)
				seen := make(map[string]bool)
				for id := range started {
					seen[id] = true
				}
				if len(seen) != count {
					t.Fatalf("attached %d distinct live slots, want %d", len(seen), count)
				}
			})
		})
	}
}

func TestFirecrackerNetworkCleanupUsesHelperCustody(t *testing.T) {
	dir := t.TempDir()
	trace := filepath.Join(dir, "trace")
	for name, script := range map[string]string{
		"sudo":   "#!/bin/sh\n[ \"$1\" = -n ] || exit 1\nshift\nexec \"$@\"\n",
		"helper": "#!/bin/sh\nprintf '%s\\n' \"$1\" >> \"$TRACE\"\ncase $1 in\nstatus) [ \"$STATUS_FAIL\" != 1 ] || exit 1; printf '%s' \"$STATUS\";;\nnet-down) exit 0;;\n*) exit 1;;\nesac\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("TRACE", trace)
	f := &Firecracker{w: &Worker{config: Config{Helper: filepath.Join(dir, "helper")}}}
	for _, tc := range []struct {
		name, status, fail, want string
		ok                       bool
	}{
		{"rolled-back", `{"slot":0}`, "", "status\n", true},
		{"owned", `{"slot":3}`, "", "status\nnet-down\n", true},
		{"foreign", `{"slot":4}`, "", "status\n", false},
		{"unknown-observation", `{}`, "1", "status\n", false},
		{"invalid-observation", `invalid`, "", "status\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("STATUS", tc.status)
			t.Setenv("STATUS_FAIL", tc.fail)
			if err := os.WriteFile(trace, nil, 0600); err != nil {
				t.Fatal(err)
			}
			err := f.downNetwork(context.Background(), "vm", 3)
			if (err == nil) != tc.ok {
				t.Fatalf("cleanup: %v", err)
			}
			b, e := os.ReadFile(trace)
			if e != nil || string(b) != tc.want {
				t.Fatalf("helper calls: %q %v", b, e)
			}
		})
	}
}

func TestFirecrackerHelperBoundsAndSanitizesDiagnostics(t *testing.T) {
	bin := t.TempDir()
	for name, script := range map[string]string{
		"sudo":   "#!/bin/sh\n[ \"$1\" = -n ] || exit 1\nshift\nexec \"$@\"\n",
		"helper": "#!/bin/sh\nprintf '%s' \"$HELPER_STDERR\" >&2\nprintf '%s' 'stdout-only'\nexit \"$HELPER_EXIT\"\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("HELPER_STDERR", "Cannot find device cgv3\n\x1b[31m\r"+strings.Repeat("x", 64<<10)+"TAIL-NOT-IN-EXCERPT")
	f := &Firecracker{w: &Worker{config: Config{Helper: filepath.Join(bin, "helper")}}}
	for _, exit := range []string{"0", "1"} {
		t.Run("exit-"+exit, func(t *testing.T) {
			t.Setenv("HELPER_EXIT", exit)
			out, err := f.helper(context.Background(), "net-down", "--id", "vm", "--slot", "3")
			if exit == "0" {
				if err != nil || string(out) != "stdout-only" {
					t.Fatalf("stderr interrupted helper or corrupted stdout: %q %v", out, err)
				}
				return
			}
			const prefix = "Firecracker network helper failed (net-down): "
			if err == nil || out != nil || !strings.HasPrefix(err.Error(), prefix+"Cannot find device cgv3  [31m ") {
				t.Fatalf("missing helper verb or sanitized diagnostic: %q %v", out, err)
			}
			excerpt := strings.TrimPrefix(err.Error(), prefix)
			if len(excerpt) > 200 || strings.Contains(excerpt, "TAIL-NOT-IN-EXCERPT") || strings.Contains(excerpt, "stdout-only") {
				t.Fatalf("diagnostic was not bounded to stderr: %q", excerpt)
			}
			for _, b := range []byte(excerpt) {
				if b < ' ' || b > '~' {
					t.Fatalf("unsafe diagnostic byte: %x", b)
				}
			}
		})
	}
}

type fcRestoreStartupDriver struct {
	fcAbsentDriver
	run fcRun
}

func (d *fcRestoreStartupDriver) Restore(context.Context, string, fcSnapshot, string, fcNetwork, RuntimeCPUPlacement) (fcRun, error) {
	return d.run, nil
}

func fcStartupNetwork(t *testing.T, bin string, policy egress.Captured) {
	t.Helper()
	planJSON, err := json.Marshal(firecracker.NetworkPlan{Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	resultJSON, err := json.Marshal(firecracker.NetworkResult{Namespace: "cgvm-1", Tap: "tap0", GuestMAC: "06:00:ac:1e:00:02", Guest: firecracker.GuestNetwork{Slot: 1, PolicyDigest: policy.Digest}, Receipt: firecracker.NetworkReceipt{Version: 1, Birth: "fixture-birth", BootID: "00000000-0000-0000-0000-000000000001", NamespaceInode: 1, PolicyDigest: policy.Digest, CompilerVersion: 1, PlanDigest: strings.Repeat("0", 64), EnforcementDigest: strings.Repeat("1", 64), Generation: 1}})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("N1_PLAN", string(planJSON))
	t.Setenv("N1_NETWORK", string(resultJSON))
	t.Setenv("N1_CALLS", filepath.Join(bin, "network-calls"))
	for name, script := range map[string]string{
		"sudo": "#!/bin/sh\n[ \"$1\" = -n ] || exit 1\nshift\nexec \"$@\"\n",
		"cp":   "#!/bin/sh\nexit 99\n",
		"helper": `#!/bin/sh
printf '%s\n' "$1" >> "$N1_CALLS"
slot=$5
case $1 in
net-plan) cat >/dev/null; printf '%s' "$N1_PLAN";;
net-up)
	cat >/dev/null
	printf '%s\n' "$N1_NETWORK" | sed "s/cgvm-1/cgvm-$slot/;s/\"slot\":1/\"slot\":$slot/"
	;;
status) printf '{"slot":%s}' "$slot";;
net-down) exit 0;;
*) exit 1;;
esac
`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
}

func TestFirecrackerRestoreThawFailureRetainsExecution(t *testing.T) {
	for _, failure := range []string{"fresh-network-bootstrap", "network-bootstrap", "before-thaw", "runtime-sync", "unfreeze-ack", "readiness"} {
		t.Run(failure, func(t *testing.T) {
			home, bin := t.TempDir(), t.TempDir()
			for _, dir := range []string{"vms", "networks", "snapshots/captured"} {
				if err := os.MkdirAll(filepath.Join(home, dir), 0700); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{"complete", "rootfs.ext4", "snapshot.mem", "snapshot.state"} {
				if err := os.WriteFile(filepath.Join(home, "snapshots/captured", name), []byte("snapshot"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			fcSparseDisk(t, filepath.Join(home, "snapshots/captured/rootfs.ext4"), 512<<20)
			policy, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
			if err != nil {
				t.Fatal(err)
			}
			planJSON, err := json.Marshal(firecracker.NetworkPlan{Policy: policy})
			if err != nil {
				t.Fatal(err)
			}
			resultJSON, err := json.Marshal(firecracker.NetworkResult{Namespace: "cgvm-1", Tap: "tap0", GuestMAC: "06:00:ac:1e:00:02", Guest: firecracker.GuestNetwork{Slot: 1, PolicyDigest: policy.Digest}, Receipt: firecracker.NetworkReceipt{Version: 1, Birth: "fixture-birth", BootID: "00000000-0000-0000-0000-000000000001", NamespaceInode: 1, PolicyDigest: policy.Digest, CompilerVersion: 1, PlanDigest: strings.Repeat("0", 64), EnforcementDigest: strings.Repeat("1", 64), Generation: 1}})
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("N1_PLAN", string(planJSON))
			t.Setenv("N1_NETWORK", string(resultJSON))
			for name, script := range map[string]string{
				"sudo": "#!/bin/sh\n[ \"$1\" = -n ] || exit 1\nshift\nexec \"$@\"\n",
				"cp":   "#!/bin/sh\nexit 99\n",
				"helper": `#!/bin/sh
case $1 in
net-plan) cat >/dev/null; printf '%s' "$N1_PLAN";;
net-up)
	[ "$*" = 'net-up --id restored --slot 1 --guest-port 8080 --guest-port 49983' ] || {
		printf 'unexpected net-up arguments: %s\n' "$*" >&2
		exit 1
	}
	cat >/dev/null
	printf '%s' "$N1_NETWORK"
	;;
status) printf '%s' '{"slot":1}';;
net-down) exit 0;;
*) exit 1;;
esac
`,
			} {
				if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
			n := openNumeric(t, filepath.Join(t.TempDir(), "resources"), Guaranteed, 8<<30, numericReader())
			counters, err := readProcessCounters(uint32(os.Getpid()))
			if err != nil {
				t.Fatal(err)
			}
			driver := &fcRestoreStartupDriver{run: fcRun{PID: os.Getpid(), StartTicks: counters.start}}
			i := core.Instance{ID: "restored", StorageMode: "none", AccessToken: strings.Repeat("a", 64), CPUCount: 1, MemoryMB: 512, DiskSizeMB: 512, Ports: []core.PortMapping{{GuestPort: 8080}, {GuestPort: core.EnvdPort}}}
			snap := core.Snapshot{ID: "captured", EngineRef: "platform-captured:capture", AccessToken: strings.Repeat("b", 64), StorageMode: "none"}
			i.Egress, snap.Egress = policy, policy
			thaws := 0
			initializations := 0
			bootstraps := 0
			currentToken := snap.AccessToken
			w := &Worker{resources: n, config: Config{Home: home, Helper: filepath.Join(bin, "helper"), Firecracker: "/pinned/native", CPUCount: 1, MemoryMB: 512, DiskSizeMB: 512, OperationTimeoutSeconds: 2}}
			fresh := failure == "fresh-network-bootstrap"
			if fresh {
				w.config.TemplateDir = filepath.Join(home, "snapshots/captured")
				w.templateManifest.Launch = &imagespec.RuntimePlan{Mode: imagespec.ApplicationMode, Command: []string{"/bin/user-app"}, User: "user", WorkingDir: "/home/user"}
				currentToken = i.AccessToken
			}
			w.client = &http.Client{Transport: suspensionTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host != testSlotOneEnvd {
					t.Errorf("startup envd request targeted %s", r.URL.Host)
				}
				status := http.StatusNoContent
				switch r.URL.Path {
				case "/health":
				case "/init":
					initializations++
					return &http.Response{StatusCode: 204, Header: http.Header{"X-Envd-Process-Env-Mode": []string{"explicit-v1"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
				case "/process.Process/Start":
					bootstraps++
					if r.Header.Get("X-Access-Token") != currentToken {
						t.Error("bootstrap lost expected runtime identity")
					}
					if _, err := io.CopyN(io.Discard, r.Body, 5); err != nil {
						t.Fatal(err)
					}
					var process struct{ Tag string }
					if json.NewDecoder(r.Body).Decode(&process) != nil || process.Tag != "_system" {
						t.Fatal("user application launched before bootstrap acknowledgement")
					}
					if failure == "network-bootstrap" || fresh {
						return nil, errors.New("network bootstrap acknowledgement lost")
					}
					return guestProcessResponse(0), nil
				case "/identity/rotate":
					if r.Header.Get("X-Access-Token") != currentToken {
						status = http.StatusUnauthorized
					} else if failure == "before-thaw" {
						return nil, errors.New("rotation failed before thaw")
					} else {
						currentToken = i.AccessToken
					}
				case "/bootstrap/runtime-sync-v1":
					if r.Header.Get("X-Access-Token") != currentToken {
						status = http.StatusUnauthorized
					} else if failure == "runtime-sync" {
						status = http.StatusServiceUnavailable
					}
				case "/files":
					status = http.StatusUnauthorized
					if r.Header.Get("X-Access-Token") == i.AccessToken {
						status = http.StatusOK
						if failure == "readiness" {
							return nil, errors.New("readiness observation lost after thaw")
						}
					}
				case "/unfreeze":
					thaws++
					if failure == "unfreeze-ack" {
						return nil, errors.New("thaw acknowledgement lost after execution")
					}
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL)
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
			})}
			f := &Firecracker{w: w, driver: driver}
			w.guestAddr = f.directPeerEndpoint
			if fresh {
				_, err = f.Provision(context.Background(), i, core.Storage{})
			} else {
				_, err = f.Restore(context.Background(), i, core.Storage{}, snap)
			}
			var startup *StartupError
			if !errors.As(err, &startup) || !startup.NativeStarted() {
				t.Fatalf("missing startup disposition: %v", err)
			}
			if (fresh && driver.aliveChecks != 0) || (!fresh && driver.aliveChecks != 1) {
				t.Fatalf("fresh=%t: status checks=%d", fresh, driver.aliveChecks)
			}
			retained := true
			if bootstraps != 1 {
				t.Fatalf("restore must rebind guest networking before token rotation or thaw: bootstraps=%d", bootstraps)
			}
			expectedInitializations := 0
			if fresh {
				expectedInitializations = 1
			}
			if initializations != expectedInitializations {
				t.Fatalf("fresh/restore initialization replay: %d", initializations)
			}
			expectedThaws := 1
			if fresh || failure == "network-bootstrap" || failure == "before-thaw" || failure == "runtime-sync" {
				expectedThaws = 0
			}
			if startup.CleanupComplete() == retained || (driver.kills == 0) != retained || thaws != expectedThaws {
				t.Fatalf("wrong bootstrap boundary: cleanup=%v kills=%d thaws=%d err=%v", startup.CleanupComplete(), driver.kills, thaws, err)
			}
			for _, path := range []string{f.vmDir(i.ID), f.netPath(i.ID)} {
				_, err := os.Stat(path)
				if (err == nil) != retained {
					t.Fatalf("artifact retention %s: %v", path, err)
				}
			}
			state := n.Status()
			if state.ClaimedCPU != 0 || (state.CommittedMemoryBytes != 0) != retained {
				t.Fatalf("startup CPU or resident memory disposition: %+v", state)
			}
		})
	}
}

// Remove deletes a network record after net-down without the reservation
// lock, so a record can vanish between ReadDir and ReadFile. That record has
// released its index; reservation must not fail a concurrent cold start.
func TestReserveNetworkToleratesRecordRemovedMidScan(t *testing.T) {
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "networks"), 0700); err != nil {
		t.Fatal(err)
	}
	f := &Firecracker{w: &Worker{config: Config{Home: home}}}
	if err := os.WriteFile(f.netPath("held"), []byte(`{"Index":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	// A dangling entry reads exactly like a record removed after ReadDir.
	if err := os.Symlink(filepath.Join(home, "gone"), f.netPath("removed")); err != nil {
		t.Fatal(err)
	}
	n, err := f.reserveNetwork("fresh")
	if err != nil {
		t.Fatalf("reservation failed on a concurrently removed record: %v", err)
	}
	if n.Index != 2 {
		t.Fatalf("index %d reused or skipped; want 2", n.Index)
	}
}

func TestNetworkPublicationPreservesOpenRecord(t *testing.T) {
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "networks"), 0700); err != nil {
		t.Fatal(err)
	}
	f := &Firecracker{w: &Worker{config: Config{Home: home}}}
	initial, err := f.reserveNetwork("held")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := os.Open(f.netPath("held"))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	complete := fcNetwork{Index: initial.Index, Namespace: "cgvm-1", TapName: "tap0", GuestMAC: "02:00:00:00:00:01"}
	if err := f.writeNetwork("held", complete); err != nil {
		t.Fatal(err)
	}
	var old, current fcNetwork
	if err := json.NewDecoder(reader).Decode(&old); err != nil || !reflect.DeepEqual(old, initial) {
		t.Fatalf("rewrite changed the already-open record: %+v %v", old, err)
	}
	raw, err := os.ReadFile(f.netPath("held"))
	if err != nil || json.Unmarshal(raw, &current) != nil || !reflect.DeepEqual(current, complete) {
		t.Fatalf("replacement is not a complete record: %q %v", raw, err)
	}
}

func TestReserveNetworkDuringAtomicRewrite(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "networks")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	f := &Firecracker{w: &Worker{config: Config{Home: home}}}
	held, err := f.reserveNetwork("held")
	if err != nil {
		t.Fatal(err)
	}
	// A partially written staging file must never enter a reservation scan.
	if err := os.WriteFile(filepath.Join(dir, ".network-incomplete"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		for range 128 {
			held.Namespace = strings.Repeat("namespace", 128)
			if err := f.writeNetwork("held", held); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	defer func() {
		if err := <-done; err != nil {
			t.Error("concurrent record rewrite:", err)
		}
	}()
	for j := range 64 {
		n, err := f.reserveNetwork(fmt.Sprintf("fresh-%d", j))
		if err != nil {
			t.Fatal("reservation observed a partial record:", err)
		}
		if n.Index != j+2 {
			t.Fatalf("reservation index=%d want=%d", n.Index, j+2)
		}
	}
}

type fcSlotTrackingDriver struct {
	fcAbsentDriver
	killSlotCalls int
	lastSlot      int
}

func (d *fcSlotTrackingDriver) KillSlot(_ context.Context, _ string, slot int) error {
	d.killSlotCalls++
	d.lastSlot = slot
	return nil
}

func TestReserveNetworkCachesAndReleasesSlotsAndRemovePassesSlot(t *testing.T) {
	home := t.TempDir()
	netDir := filepath.Join(home, "networks")
	if err := os.MkdirAll(netDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(netDir, "preexisting.json"), []byte(`{"index":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	nRes := openNumeric(t, filepath.Join(t.TempDir(), "resources"), Guaranteed, 8<<30, numericReader())
	driver := &fcSlotTrackingDriver{}
	// Fake helper returns absent slot custody so downNetwork succeeds cleanly.
	binDir := t.TempDir()
	for name, script := range map[string]string{
		"sudo":   "#!/bin/sh\n[ \"$1\" = -n ] || exit 1\nshift\nexec \"$@\"\n",
		"helper": "#!/bin/sh\nprintf '{\"run\":{},\"alive\":false,\"slot\":0}'\n",
	} {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	f := &Firecracker{driver: driver, maxSlots: 4, w: &Worker{resources: nRes, config: Config{Home: home, Helper: filepath.Join(binDir, "helper")}}}

	n2, err := f.reserveNetwork("sb-two")
	if err != nil || n2.Index != 2 {
		t.Fatalf("reserve sb-two: %+v %v", n2, err)
	}
	n3, err := f.reserveNetwork("sb-three")
	if err != nil || n3.Index != 3 {
		t.Fatalf("reserve sb-three: %+v %v", n3, err)
	}
	// Remove sb-two: must call KillSlot with slot 2 and release slot 2 in cache.
	if err := f.Remove(context.Background(), core.Instance{ID: "sb-two"}); err != nil {
		t.Fatal(err)
	}
	if driver.killSlotCalls != 1 || driver.lastSlot != 2 || driver.kills != 0 {
		t.Fatalf("Remove did not route through KillSlot(slot=2): slotCalls=%d lastSlot=%d fallbackKills=%d", driver.killSlotCalls, driver.lastSlot, driver.kills)
	}
	if _, taken := f.netUsed[2]; taken {
		t.Fatal("Remove retained slot 2 in the reservation cache")
	}
	// Only exhaustion should discover the external release of slot 1.
	if err := os.Remove(f.netPath("preexisting")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id   string
		want int
	}{{"sb-reuse", 2}, {"sb-overflow", 4}, {"sb-rescan", 1}} {
		if n, err := f.reserveNetwork(tc.id); err != nil || n.Index != tc.want {
			t.Fatalf("reserve %s: %+v %v (want index %d)", tc.id, n, err, tc.want)
		}
	}
	if _, err := f.reserveNetwork("sb-full"); !errors.Is(err, ErrFirecrackerSlotsExhausted) {
		t.Fatalf("reserve beyond slot limit: %v", err)
	}
}

func TestReserveSlotRefreshesValidatedLiveExpansion(t *testing.T) {
	home := t.TempDir()
	fcMust(t, os.Mkdir(filepath.Join(home, "networks"), 0700))
	path := filepath.Join(home, "vmm-helper.json")
	oldPath, oldLoad := firecracker.JailConfigPath, loadFCJailConfig
	t.Cleanup(func() { firecracker.JailConfigPath, loadFCJailConfig = oldPath, oldLoad })
	firecracker.JailConfigPath = path
	// The fixture is owned by the test user, not the privileged installer.
	loadFCJailConfig = func(path string) (firecracker.JailConfig, error) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return firecracker.JailConfig{}, err
		}
		return firecracker.DecodeJailConfig(raw)
	}
	c := firecracker.JailConfig{Home: home, NodeUID: 1004, UIDBase: 2000000, Slots: 2, StateDir: "/run/cellglen-vmm", CgroupRoot: "/sys/fs/cgroup/node", Firecracker: "/opt/firecracker", Kernel: "/opt/kernel", MaxCaptureMiB: 64, ControlAddresses: []netip.Addr{netip.MustParseAddr("192.0.2.10")}}
	publish := func(c firecracker.JailConfig) {
		t.Helper()
		raw, err := json.Marshal(c)
		fcMust(t, err)
		fcMust(t, os.WriteFile(path+".next", raw, 0600))
		fcMust(t, os.Rename(path+".next", path))
	}
	publish(c)
	initial, err := loadFCJailConfig(path)
	fcMust(t, err)
	f := &Firecracker{w: &Worker{config: Config{Home: home}}, jail: &initial, maxSlots: initial.Slots}
	fcMust(t, f.ReserveBuildSlots(2, 2))
	first, err := f.reserveNetwork("first")
	fcMust(t, err)
	if first.Index != 1 {
		t.Fatalf("unexpected initial slot %d", first.Index)
	}
	if _, err = f.reserveNetwork("full"); err == nil {
		t.Fatal("builder slot was reused")
	}
	for _, bad := range []firecracker.JailConfig{
		func() firecracker.JailConfig { b := c; b.Slots = 5; b.UIDBase++; return b }(),
		func() firecracker.JailConfig { b := c; b.Slots = 32768; return b }(),
	} {
		publish(bad)
		if _, err := f.reserveNetwork("invalid"); err == nil {
			t.Fatal("unvalidated expansion authorized a new slot")
		}
	}
	c.Slots = 6
	c.NetworkConnLimit = &egress.ConnLimit{NewConnsPerSecond: 2}
	c.DriveRateLimit = &firecracker.TokenBucketLimit{OpsPerSec: 100}
	publish(c)
	limits, err := f.HostQoS()
	fcMust(t, err)
	if !reflect.DeepEqual(limits.DriveRateLimit, c.DriveRateLimit) || !reflect.DeepEqual(limits.NetworkConnLimit, c.NetworkConnLimit.Normalize()) {
		t.Fatalf("admission saw stale helper limits: %+v", limits)
	}
	n, err := f.reserveSlot("specific", fcNetwork{Index: 6})
	fcMust(t, err)
	if n.Index != 6 {
		t.Fatalf("expanded explicit slot not honored: %d", n.Index)
	}
	type result struct {
		n   fcNetwork
		err error
	}
	results := make(chan result, 3)
	for i := range cap(results) {
		go func() {
			n, err := f.reserveSlot(fmt.Sprintf("new-%d", i), fcNetwork{Vsock: i%2 == 0})
			results <- result{n, err}
		}()
	}
	seen := make(map[int]bool)
	for range cap(results) {
		got := <-results
		fcMust(t, got.err)
		if index := got.n.Index; index < 3 || index > 5 || seen[index] {
			t.Fatalf("expanded range collided with existing custody: %d", index)
		} else {
			seen[index] = true
		}
	}
	if _, err = f.reserveNetwork("overflow"); err == nil {
		t.Fatal("expanded capacity exceeded")
	}
	c.Slots = 1
	publish(c)
	if _, err = f.reserveNetwork("shrunk"); err == nil || !strings.Contains(err.Error(), "drain") {
		t.Fatalf("live shrink reinterpreted existing assignments: %v", err)
	}
}

func TestReserveSlotProtectsWarmNetworkIndices(t *testing.T) {
	home := t.TempDir()
	fcMust(t, os.Mkdir(filepath.Join(home, "networks"), 0700))
	f := &Firecracker{w: &Worker{config: Config{Home: home}}, maxSlots: 9}
	fcMust(t, f.ReserveBuildSlots(8, 9))
	reserve := func(id string, vsock bool, want int) {
		t.Helper()
		n, err := f.reserveSlot(id, fcNetwork{Vsock: vsock})
		if err != nil || n.Index != want {
			t.Fatalf("reserve %s: %+v %v (want index %d)", id, n, err, want)
		}
	}
	reserve("air-a", true, 7)
	reserve("net-a", false, 1)
	reserve("air-b", true, 6)
	reserve("net-b", false, 2)
	reserve("air-c", true, 5)
	reserve("air-fallback", true, 4)
	reserve("net-c", false, 3)
	if _, err := f.reserveSlot("air-full", fcNetwork{Vsock: true}); err == nil {
		t.Fatal("air-gapped allocation used a reserved builder slot")
	}
	fcMust(t, os.Remove(f.netPath("air-b")))
	f.releaseNetworkIndex("air-b", 6)
	reserve("air-reuse", true, 6)
}

func TestReserveSlotVsockCapacity(t *testing.T) {
	const maxInstances = 8
	for _, slots := range []int{maxInstances, 64} {
		t.Run(fmt.Sprintf("slots-%d", slots), func(t *testing.T) {
			home := t.TempDir()
			fcMust(t, os.Mkdir(filepath.Join(home, "networks"), 0700))
			f := &Firecracker{w: &Worker{config: Config{Home: home}}, maxSlots: slots}
			if slots > maxInstances {
				fcMust(t, f.ReserveBuildSlots(maxInstances+1, maxInstances+2))
			}
			for want := slots; want > 0; want-- {
				if want == maxInstances+1 || want == maxInstances+2 {
					continue
				}
				n, err := f.reserveSlot(fmt.Sprintf("air-%d", want), fcNetwork{Vsock: true})
				if err != nil || n.Index != want {
					t.Fatalf("want slot %d, got %d: %v", want, n.Index, err)
				}
			}
			if _, err := f.reserveSlot("excess", fcNetwork{Vsock: true}); err == nil {
				t.Fatal("reserved beyond available slots")
			}
		})
	}
}

func TestReserveSlotAirGapSkipsBuilderLease(t *testing.T) {
	home := t.TempDir()
	fcMust(t, os.Mkdir(filepath.Join(home, "networks"), 0700))
	f := &Firecracker{w: &Worker{config: Config{Home: home}}, maxSlots: 3}
	lease, err := firecracker.ReserveBuildSlot(home, 3)
	fcMust(t, err)
	defer lease.Close()
	n, err := f.reserveSlot("air", fcNetwork{Vsock: true})
	if err != nil || n.Index != 2 {
		t.Fatalf("leased tail: %+v, %v", n, err)
	}
	if n, err := f.reserveSlot("fallback", fcNetwork{Vsock: true}); err != nil || n.Index != 1 {
		t.Fatalf("warm fallback: %+v, %v", n, err)
	}
	if _, err := f.reserveSlot("excess", fcNetwork{Vsock: true}); err == nil {
		t.Fatal("used the leased slot")
	}
}
