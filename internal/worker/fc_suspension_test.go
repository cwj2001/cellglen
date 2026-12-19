package worker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

// fcSuspensionDriver models only the VMM state machine; every other effect is
// unexpected so a test fails loudly if suspension reaches it.
type fcSuspensionDriver struct {
	fcAbsentDriver
	run        fcRun
	state      string
	pauses     int
	pauseErr   error
	stateCalls int
}

func (d *fcSuspensionDriver) Alive(string) (fcRun, bool, error) { return d.run, true, nil }
func (d *fcSuspensionDriver) State(context.Context, string) (string, error) {
	d.stateCalls++
	return d.state, nil
}
func (d *fcSuspensionDriver) Pause(context.Context, string) error {
	d.pauses++
	d.state = "Paused" // the mutation lands even when its ACK is lost
	return d.pauseErr
}

func (d *fcSuspensionDriver) Resume(context.Context, string) error {
	d.state = "Running"
	return nil
}

func fcSuspensionFixture(t *testing.T) (*Firecracker, *fcSuspensionDriver, core.Instance, *int) {
	t.Helper()
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "worker-private"), 0700); err != nil {
		t.Fatal(err)
	}
	n := openNumeric(t, filepath.Join(t.TempDir(), "resources"), Guaranteed, 8<<30, numericReader())
	i := core.Instance{ID: "fc-suspend", StorageMode: "none", TemplateID: "qualified", AccessToken: strings.Repeat("a", 64), CPUCount: 1, MemoryMB: 512, DiskSizeMB: 512, Ports: []core.PortMapping{{GuestPort: core.EnvdPort}}, CreatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), Owner: core.ExecutionOwner{NodeID: "node-one", Incarnation: "incarnation-one", Generation: 1}}
	claim, err := n.Acquire(context.Background(), i.ID, home, 1000, 512<<20)
	if err != nil {
		t.Fatal(err)
	}
	finishResource(t, claim, true, true)
	counter, err := readProcessCounters(uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	// The test process stands in for the live accepted VMM run.
	if _, err = n.db.Exec("UPDATE resident SET pid=?,start_ticks=?,uid=?,exe_dev=1,exe_ino=2 WHERE sid=?", os.Getpid(), counter.start, os.Getuid(), i.ID); err != nil {
		t.Fatal(err)
	}
	freezes := new(int)
	driver := &fcSuspensionDriver{run: fcRun{PID: os.Getpid(), StartTicks: counter.start}, state: "Running"}
	w := &Worker{resources: n, config: Config{Home: home, CPUCount: 1, MemoryMB: 512, DiskSizeMB: 512, OperationTimeoutSeconds: 2}}
	w.client = &http.Client{Transport: suspensionTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPost || r.URL.Path != "/freeze" || r.URL.Host != testSlotOneEnvd {
			t.Errorf("unexpected guest effect during pause: %s %s", r.Method, r.URL)
			return nil, errors.New("unexpected guest effect")
		}
		*freezes++
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"frozen":2,"failed":0,"notFrozen":0,"unobservable":0,"requested":2,"mode":"legacy"}`))}, nil
	})}
	f := newTestPeerEngine(w, i.ID)
	f.driver = driver
	return f, driver, i, freezes
}

func TestFirecrackerPauseLostACKRedeliveryDoesNotRefreeze(t *testing.T) {
	f, driver, i, freezes := fcSuspensionFixture(t)
	intent := SuspensionIntent{Origin: "ready", OperationKey: "pause-one", FreezeKey: "pause-one"}
	driver.pauseErr = errors.New("pause ACK lost after mutation")
	if err := f.PauseResident(context.Background(), i, intent); err == nil {
		t.Fatal("lost pause ACK reported success")
	}
	record, err := f.w.readSuspension(i)
	if err != nil || record == nil || record.Phase != "pause-intent" || *freezes != 1 {
		t.Fatalf("lost ACK must leave pause-intent after exactly one freeze: %+v freezes=%d err=%v", record, *freezes, err)
	}
	if err = f.ProveResidentPaused(context.Background(), i); err == nil {
		t.Fatal("pause-intent proven paused without its ACK")
	}
	driver.pauseErr = nil
	if err = f.PauseResident(context.Background(), i, intent); err != nil {
		t.Fatal(err)
	}
	if *freezes != 1 || driver.pauses != 2 {
		t.Fatalf("redelivery replayed freeze or skipped idempotent pause: freezes=%d pauses=%d", *freezes, driver.pauses)
	}
	if err = f.ProveResidentPaused(context.Background(), i); err != nil {
		t.Fatal(err)
	}
	if err = f.PauseResident(context.Background(), i, SuspensionIntent{Origin: "ready", OperationKey: "pause-two", FreezeKey: "pause-two"}); err == nil {
		t.Fatal("different operation accepted over an unsettled pause cycle")
	}
}

func TestFirecrackerSuspensionCyclesAcrossLeaseChanges(t *testing.T) {
	f, driver, i, freezes := fcSuspensionFixture(t)
	freezeTransport := f.w.client.Transport
	f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/unfreeze" || r.URL.Path == "/health" {
			return &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header), Body: http.NoBody}, nil
		}
		return freezeTransport.RoundTrip(r)
	})
	first := SuspensionIntent{Origin: "ready", OperationKey: "pause-one", FreezeKey: "pause-one"}
	fcMust(t, f.PauseResident(t.Context(), i, first))

	// An existing v2 witness on disk is authenticated with its original
	// expiry and promoted on the next write, not discarded or re-frozen.
	record, err := f.w.readSuspension(i)
	fcMust(t, err)
	record.Identity = suspensionIdentityLegacyWithExpiry(i)
	raw, err := json.Marshal(record)
	fcMust(t, err)
	fcMust(t, os.WriteFile(f.w.suspensionPath(i), raw, 0600))
	fcMust(t, f.ProveResidentPaused(t.Context(), i))
	legacyV3 := *record
	legacyV3.Version, legacyV3.FrozenEnvdSHA256 = 3, strings.Repeat("a", 64)
	if !validSuspensionWitnessIdentity(i, &legacyV3) {
		t.Fatal("legacy portable witness rejected")
	}
	fcMust(t, f.ResumeResident(t.Context(), i, core.Storage{}, SuspensionIntent{Origin: "paused", OperationKey: "wake-one", FreezeKey: first.FreezeKey}))
	i.ExpiresAt = i.ExpiresAt.Add(-30 * time.Minute)
	if validSuspensionWitnessIdentity(i, record) {
		t.Fatal("legacy digest ignored the original expiry")
	}
	fcMust(t, f.PauseResident(t.Context(), i, SuspensionIntent{Origin: "ready", OperationKey: "pause-two", FreezeKey: "pause-two"}))
	i.ExpiresAt = i.ExpiresAt.Add(time.Hour)
	fcMust(t, f.ProveResidentPaused(t.Context(), i))
	second, err := f.w.readSuspension(i)
	fcMust(t, err)
	if second.Cycle != 2 || driver.pauses != 2 || *freezes != 2 || second.Identity != suspensionIdentity(i) {
		t.Fatal("new lease lost or duplicated a suspension cycle")
	}
	i.AccessToken = strings.Repeat("b", 64)
	if err := f.ProveResidentPaused(t.Context(), i); err == nil {
		t.Fatal("a different execution token reused the suspension witness")
	}
}

func TestFirecrackerPausedProofRequiresObservedVMState(t *testing.T) {
	f, driver, i, _ := fcSuspensionFixture(t)
	if err := f.PauseResident(context.Background(), i, SuspensionIntent{Origin: "ready", OperationKey: "pause-one", FreezeKey: "pause-one"}); err != nil {
		t.Fatal(err)
	}
	// The witness alone is not the VM: a VMM that resumed outside the platform
	// must not be reported as paused.
	driver.state = "Running"
	if err := f.ProveResidentPaused(context.Background(), i); err == nil {
		t.Fatal("paused witness accepted while VMM reports Running")
	}
}

func TestFirecrackerSuspensionRefusesDifferentRun(t *testing.T) {
	f, driver, i, freezes := fcSuspensionFixture(t)
	if _, err := f.w.resources.db.Exec("UPDATE resident SET start_ticks=start_ticks+1 WHERE sid=?", i.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.PauseResident(context.Background(), i, SuspensionIntent{Origin: "ready", OperationKey: "pause-one", FreezeKey: "pause-one"}); err == nil || !strings.Contains(err.Error(), "run-ended") {
		t.Fatal("paused a VMM that is not the accepted execution")
	}
	if *freezes != 0 || driver.pauses != 0 {
		t.Fatalf("effects reached an unaccepted run: freezes=%d pauses=%d", *freezes, driver.pauses)
	}
	if record, err := f.w.readSuspension(i); err != nil || record != nil {
		t.Fatalf("witness written for an unaccepted run: %+v %v", record, err)
	}
}

func TestForgetSuspensionRemovesWitnessIdempotently(t *testing.T) {
	f, _, i, _ := fcSuspensionFixture(t)
	if err := f.PauseResident(context.Background(), i, SuspensionIntent{Origin: "ready", OperationKey: "pause-one", FreezeKey: "pause-one"}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := f.ForgetSuspension(context.Background(), i); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Lstat(f.w.suspensionPath(i)); !os.IsNotExist(err) {
		t.Fatalf("witness remains after deletion: %v", err)
	}
	if err := f.ForgetSuspension(context.Background(), core.Instance{ID: "../escape"}); err == nil {
		t.Fatal("accepted an invalid instance identity")
	}
}

func TestSuspensionWitnessV1RequiresLegacyPort(t *testing.T) {
	i := core.Instance{Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 24983}}}
	identity, ok := suspensionIdentityV1(i)
	if !ok || identity == "" {
		t.Fatal("legacy execution lost its version 1 witness identity")
	}
	i.Ports[0].HostPort = 0
	if identity, ok := suspensionIdentityV1(i); identity != "" || ok {
		t.Fatal("direct execution acquired a legacy witness identity")
	}
}

// suspensionTransport stubs guest HTTP (envd) for engine unit tests.
type suspensionTransport func(*http.Request) (*http.Response, error)

func (f suspensionTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
