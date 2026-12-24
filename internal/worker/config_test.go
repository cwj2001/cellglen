package worker

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func TestWorkerMemBackendSelection(t *testing.T) {
	cfg := Config{Firecracker: "/opt/firecracker", Kernel: "/opt/kernel", Helper: "/opt/helper", Home: "/home/node", TemplateDir: "/opt/tpl", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 512, OperationTimeoutSeconds: 60}
	engine := func(mode string, probe error) *Firecracker {
		t.Helper()
		c := cfg
		if err := json.Unmarshal([]byte(`{"memBackend":"`+mode+`"}`), &c); err != nil {
			t.Fatal(err)
		}
		if err := ValidateConfigFields(c); err != nil || c.MemBackend != mode || c.Equal(cfg) != (mode == "") {
			t.Fatalf("config %q: %+v, %v", mode, c, err)
		}
		f := &Firecracker{w: &Worker{config: c}, driver: &fcUFFDTestDriver{}}
		f.uffd.probe = func() error { return probe }
		f.ConfigureMemBackend()
		return f
	}
	check := func(f *Firecracker, want firecracker.MemBackend) {
		t.Helper()
		got, err := f.resolveMemBackend()
		if got != want || (err != nil) != (want == "") {
			t.Fatalf("backend %q, %v; want %q", got, err, want)
		}
	}
	t.Setenv(firecracker.MemBackendEnv, "") // restore the caller's state on cleanup
	if err := os.Unsetenv(firecracker.MemBackendEnv); err != nil {
		t.Fatal(err)
	}
	file, uffd := engine("file", nil), engine("uffd", nil)
	check(engine("", nil), firecracker.MemBackendFile)
	check(uffd, firecracker.MemBackendUffd)
	check(file, firecracker.MemBackendFile)
	check(engine("auto", nil), firecracker.MemBackendUffd)
	check(engine("auto", unix.EPERM), firecracker.MemBackendFile)
	check(engine("uffd", unix.EPERM), "")
	t.Setenv(firecracker.MemBackendEnv, "file")
	check(uffd, firecracker.MemBackendFile)
	t.Setenv(firecracker.MemBackendEnv, "uffd")
	check(file, firecracker.MemBackendUffd)
	t.Setenv(firecracker.MemBackendEnv, "")
	check(uffd, firecracker.MemBackendUffd)
	t.Setenv(firecracker.MemBackendEnv, " \t\n")
	check(uffd, firecracker.MemBackendUffd)
	t.Setenv(firecracker.MemBackendEnv, "bad")
	check(file, "")
	for _, invalid := range []string{"UFFD", " uffd", "other"} {
		cfg.MemBackend = invalid
		if ValidateConfigFields(cfg) == nil || ValidateTemplatesFields(cfg, false) == nil {
			t.Fatalf("accepted invalid worker backend %q", invalid)
		}
	}
}
