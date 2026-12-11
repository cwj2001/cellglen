package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

type fcAbsentDriver struct{ kills int }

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
func (d *fcAbsentDriver) State(context.Context, string) (string, error) {
	return "", errors.New("unexpected State")
}
func (d *fcAbsentDriver) Kill(context.Context, string) error { d.kills++; return nil }
func (d *fcAbsentDriver) Alive(string) (fcRun, bool, error)  { return fcRun{}, false, nil }
func (d *fcAbsentDriver) List() ([]string, error)            { return nil, nil }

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

func TestFirecrackerRestoreThawFailureRetainsExecution(t *testing.T) {
	for _, failure := range []string{"fresh-network-bootstrap", "network-bootstrap", "before-thaw", "unfreeze-ack", "readiness"} {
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
				"sudo":   "#!/bin/sh\n[ \"$1\" = -n ] || exit 1\nshift\nexec \"$@\"\n",
				"cp":     "#!/bin/sh\nshift\nexec /bin/cp \"$@\"\n",
				"helper": "#!/bin/sh\ncase $1 in\nnet-plan) cat >/dev/null; printf '%s' \"$N1_PLAN\";;\nnet-up) cat >/dev/null; printf '%s' \"$N1_NETWORK\";;\nstatus) printf '%s' '{\"slot\":1}';;\nnet-down) exit 0;;\n*) exit 1;;\nesac\n",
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
			i := core.Instance{ID: "restored", StorageMode: "none", AccessToken: strings.Repeat("a", 64), CPUCount: 1, MemoryMB: 512, DiskSizeMB: 512, Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 24983}}}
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
			if fresh {
				_, err = f.Provision(context.Background(), i, core.Storage{})
			} else {
				_, err = f.Restore(context.Background(), i, core.Storage{}, snap)
			}
			var startup *StartupError
			if !errors.As(err, &startup) || !startup.NativeStarted() {
				t.Fatalf("missing startup disposition: %v", err)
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
			if fresh || failure == "network-bootstrap" || failure == "before-thaw" {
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
	if err := json.NewDecoder(reader).Decode(&old); err != nil || old != initial {
		t.Fatalf("rewrite changed the already-open record: %+v %v", old, err)
	}
	raw, err := os.ReadFile(f.netPath("held"))
	if err != nil || json.Unmarshal(raw, &current) != nil || current != complete {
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
	f := &Firecracker{driver: driver, w: &Worker{resources: nRes, config: Config{Home: home, Helper: filepath.Join(binDir, "helper")}}}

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
	// Next reservation must immediately reuse released slot 2 without rescanning.
	nReuse, err := f.reserveNetwork("sb-reuse")
	if err != nil || nReuse.Index != 2 {
		t.Fatalf("reserve after release: %+v %v (want index 2)", nReuse, err)
	}
}
