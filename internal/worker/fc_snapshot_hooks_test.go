package worker

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/envd"
	"github.com/cwj2001/cellglen/internal/fctemplate"
)

func TestSnapshotHooksCaptureAndAbort(t *testing.T) {
	// Drive the real authenticated guest endpoints. Stop at Pause, before any
	// host reflink or KVM operation, to exercise capture's failure cleanup.
	root, work := t.TempDir(), t.TempDir()
	for _, name := range []string{"user", "pty"} {
		fcMust(t, os.Mkdir(filepath.Join(root, name), 0700))
		fcMust(t, os.WriteFile(filepath.Join(root, name, "cgroup.events"), []byte("frozen 1\n"), 0600))
	}
	guest := envd.NewServer(envd.Config{CgroupRoot: root})
	defer guest.Close()
	server := httptest.NewServer(guest.Handler())
	defer server.Close()
	current, err := user.Current()
	fcMust(t, err)
	i := handshakeInstance(server.Listener.Addr().(*net.TCPAddr).Port)
	c, m := fcTemplateFixture(t, i.DiskSizeMB)
	m.LifecycleHooks = `{"beforeSnapshot":["/usr/bin/touch","before $(literal)"],"afterRestore":["/usr/bin/touch","after"],"timeoutMs":1000}`
	writeFCTemplateManifest(t, c.TemplateDir, m)
	manifest, err := fctemplate.Read(c.TemplateDir)
	fcMust(t, err)
	fcMust(t, os.MkdirAll(filepath.Join(c.Home, "snapshots"), 0700))
	w := &Worker{config: c, client: server.Client()}
	fcMust(t, w.expect(t.Context(), i, "POST", "/init", "", map[string]string{
		"accessToken": i.AccessToken, "defaultUser": current.Username, "defaultWorkdir": work,
	}, 204))
	driver := &fcSuspensionDriver{state: "Running", pauseErr: errors.New("pause failed")}
	f := &Firecracker{w: w, validatedTemplate: manifest, driver: driver}
	if _, err := f.Capture(t.Context(), i, "hooked"); !errors.Is(err, driver.pauseErr) {
		t.Fatalf("capture did not reach pause: %v", err)
	}
	if _, err := os.Stat(filepath.Join(work, "before $(literal)")); err != nil {
		t.Fatalf("direct argv was not executed in guest workdir: %v", err)
	}
	for _, path := range []string{filepath.Join(work, "after"), filepath.Join(c.Home, "snapshots", "hooked")} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected capture side effect at %q: %v", path, err)
		}
	}
	if data, err := os.ReadFile(filepath.Join(root, "user", "cgroup.freeze")); err != nil || string(data) != "0" {
		t.Fatalf("original guest not thawed: %q %v", data, err)
	}
	f.validatedTemplate.LifecycleHooks = ""
	i.Metadata = map[string]string{"cellglen.lifecycleHooks": `{"beforeSnapshot":["/bin/false"]}`}
	checkAbort := func(id string, clean bool) error {
		t.Helper()
		ref, err := f.Capture(t.Context(), i, id)
		var startup *StartupError
		if ref != "" || !errors.As(err, &startup) || startup.NativeStarted() || startup.CleanupComplete() != clean || driver.pauses != 1 {
			t.Fatalf("%s: wrong pre-freeze disposition: ref=%q pauses=%d err=%+v", id, ref, driver.pauses, err)
		}
		if _, statErr := os.Stat(filepath.Join(c.Home, "snapshots", id)); os.IsNotExist(statErr) != clean {
			t.Fatalf("%s: cleanup disagrees with directory: %v", id, statErr)
		}
		return err
	}
	if err := checkAbort("failed", true); !errors.Is(err, ErrLifecycleHookFailed) {
		t.Fatal(err)
	}
	i.Metadata["cellglen.lifecycleHooks"] = `{"beforeSnapshot":["/bin/sleep","5"],"timeoutMs":100}`
	if err := checkAbort("timeout", true); !strings.Contains(err.Error(), "timeout") {
		t.Fatal(err)
	}
	// An unreadable capture descriptor prevents safe directory cleanup.
	desc := filepath.Join(c.Home, "snapshots", "pending", fcDescriptorName)
	i.Metadata["cellglen.lifecycleHooks"] = fmt.Sprintf(`{"beforeSnapshot":["/usr/bin/touch",%q,"missing/file"]}`, desc)
	if err := checkAbort("pending", false); !errors.Is(err, ErrLifecycleHookFailed) {
		t.Fatal(err)
	}
}

func TestSnapshotHookCheckpointPolicy(t *testing.T) {
	const raw = `{"afterRestore":["/opt/restore","a b"],"timeoutMs":25}`
	f := &Firecracker{w: &Worker{config: Config{Home: t.TempDir()}}}
	i := core.Instance{ID: "source", Metadata: map[string]string{"cellglen.lifecycleHooks": raw}}
	policy, hooks, err := snapshotLifecycleHooks(i, "")
	if err != nil || hooks.AfterRestore[1] != "a b" || hooks.EffectiveTimeout().Milliseconds() != 25 {
		t.Fatalf("invalid restore policy: %+v %v", hooks, err)
	}
	if _, _, err := snapshotLifecycleHooks(i, raw); err == nil {
		t.Fatal("allowed snapshot metadata to override the template")
	}
	dir := t.TempDir()
	fcMust(t, f.publishCaptureDescriptor(dir, i, fcCheckpointDescriptor{LifecycleHooks: policy, Sizes: map[string]int64{
		"snapshot.mem": 1, "snapshot.state": 1, "rootfs.ext4": 1,
	}}))
	d, encoded, err := readFCDescriptor(dir)
	if err != nil || d.LifecycleHooks != raw || !json.Valid(encoded) {
		t.Fatalf("lost checkpoint hook: %s %v", encoded, err)
	}
	for _, invalid := range []fctemplate.LifecycleHooksJSON{
		`{"afterRestore":["/bin/sh","-c","false"]}`, `{"beforeSnapshot":["relative"]}`,
		`{"timeoutMs":60001}`, `{"timeoutMs":9223372036854775807}`, `{"beforeSnap":[]}`,
	} {
		d.LifecycleHooks = invalid
		if d.valid() {
			t.Errorf("accepted invalid checkpoint hooks: %s", invalid)
		}
	}
	d.LifecycleHooks = ""
	legacy, err := json.Marshal(d)
	if err != nil || strings.Contains(string(legacy), "lifecycleHooks") || !d.valid() {
		t.Fatalf("legacy descriptor changed: %s %v", legacy, err)
	}
}
