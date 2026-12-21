package worker

import (
	"encoding/json"
	"errors"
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
	if _, err := f.Capture(t.Context(), i, "failed"); !errors.Is(err, ErrLifecycleHookFailed) || driver.pauses != 1 {
		t.Fatalf("failed hook did not abort before pause: pauses=%d err=%v", driver.pauses, err)
	}
	i.Metadata["cellglen.lifecycleHooks"] = `{"beforeSnapshot":["/bin/sleep","5"],"timeoutMs":100}`
	if _, err := f.Capture(t.Context(), i, "timeout"); err == nil || !strings.Contains(err.Error(), "timeout") || driver.pauses != 1 {
		t.Fatalf("hook timeout not enforced before pause: pauses=%d err=%v", driver.pauses, err)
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
