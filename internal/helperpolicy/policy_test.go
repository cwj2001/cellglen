package helperpolicy

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/testuserns"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func TestLockTightensModeOnlyWhenNeeded(t *testing.T) {
	if os.Geteuid() != 0 {
		testuserns.Require(t, "-Ur")
		cmd := exec.Command("unshare", "-Ur", os.Args[0], "-test.run=^"+t.Name()+"$")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("root-owned lock in user namespace: %v\n%s", err, out)
		}
		return
	}
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path+".lock", nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path+".lock", 0644); err != nil {
		t.Fatal(err)
	}
	lockStat := func(exclusive bool) unix.Stat_t {
		t.Helper()
		f, err := Lock(path, exclusive)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		var st unix.Stat_t
		if err := unix.Fstat(int(f.Fd()), &st); err != nil {
			t.Fatal(err)
		}
		if st.Mode&07777 != 0600 {
			t.Fatalf("lock mode = %04o, want 0600", st.Mode&07777)
		}
		return st
	}
	before := lockStat(false)
	// Cross a filesystem timestamp tick so a redundant chmod is observable.
	time.Sleep(20 * time.Millisecond)
	for _, exclusive := range []bool{false, true} {
		if after := lockStat(exclusive); after.Ctim != before.Ctim {
			t.Fatalf("locking a 0600 file changed ctime: %v -> %v", before.Ctim, after.Ctim)
		}
	}
}

func TestAtomicPublicationRetainsPrevious(t *testing.T) {
	directory := t.TempDir()
	pinned, err := os.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer pinned.Close()
	path := filepath.Join(directory, "policy.json")
	original := []byte("original policy")
	replacement := []byte("replacement policy")
	if err := os.WriteFile(path, original, 0644); err != nil {
		t.Fatal(err)
	}
	if err := publish(pinned, path, original, replacement); err != nil {
		t.Fatal(err)
	}
	for name, expected := range map[string][]byte{path: replacement, path + ".previous": original} {
		actual, err := os.ReadFile(name)
		if err != nil || !bytes.Equal(actual, expected) {
			t.Fatalf("publication %s: %q %v", name, actual, err)
		}
		info, err := os.Stat(name)
		if err != nil || info.Mode().Perm() != 0644 {
			t.Fatalf("unsafe publication mode: %v %v", info, err)
		}
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 2 {
		t.Fatalf("temporary publication retained: %v %v", entries, err)
	}
}

func TestDrainRefusesAnyRetainedSlotRecord(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "00003.lock"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	check := func() error {
		slots, err := os.Open(directory)
		if err != nil {
			return err
		}
		defer slots.Close()
		return recordsAbsent(slots)
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "00003.json"), []byte(`{"vmm":{"PID":0}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := check(); err == nil {
		t.Fatal("retained non-live slot record permitted bootstrap")
	}
}

func TestReplacementRefusesNonRoot(t *testing.T) {
	if os.Getuid() == 0 && os.Geteuid() == 0 {
		t.Skip("non-root replacement test")
	}
	if err := Replace(filepath.Join(t.TempDir(), "policy.json"), strings.NewReader("{}"), true); err == nil || !strings.Contains(err.Error(), "real UID") {
		t.Fatalf("non-root replacement accepted: %v", err)
	}
}

func TestRootPolicyReplacementAndInitialBootstrap(t *testing.T) {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		t.Skip("root-owned policy custody regression; no VM required")
	}
	original, err := os.ReadFile(filepath.Join("..", "..", "validation", "fixtures", "helper-policies", "egress.json"))
	if err != nil {
		t.Fatal(err)
	}
	var config firecracker.JailConfig
	if err := json.Unmarshal(original, &config); err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	config.StateDir = filepath.Join(directory, "state")
	configData, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "policy.json")
	if err := Replace(path, bytes.NewReader(configData), false); err == nil {
		t.Fatal("missing policy replaced without --initial")
	}
	if err := Replace(path, bytes.NewReader(configData), true); err != nil {
		t.Fatal(err)
	}
	replacement := append(bytes.Clone(configData), '\n')
	if err := Replace(path, bytes.NewReader(replacement), false); err != nil {
		t.Fatal(err)
	}
	actual, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(actual, replacement) {
		t.Fatalf("normal replacement failed: %q %v", actual, err)
	}
	predecessor, err := os.ReadFile(path + ".previous")
	if err != nil || !bytes.Equal(predecessor, configData) {
		t.Fatalf("normal predecessor lost: %q %v", predecessor, err)
	}
	shared, err := Lock(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := Replace(path, bytes.NewReader(configData), false); err == nil {
		t.Fatal("replacement bypassed shared boot lock")
	}
	shared.Close()
	if err := os.MkdirAll(filepath.Join(config.StateDir, "slots"), 0700); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(config.StateDir, "slots", "00003.json")
	if err := os.WriteFile(record, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, initial := range []bool{false, true} {
		if err := Replace(path, bytes.NewReader(configData), initial); err == nil {
			t.Fatalf("retained slot accepted, initial=%v", initial)
		}
	}
	other := config
	other.StateDir = filepath.Join(directory, "other-state")
	otherData, err := json.Marshal(other)
	if err != nil {
		t.Fatal(err)
	}
	if err := Replace(path, bytes.NewReader(otherData), true); err == nil {
		t.Fatal("proposed empty state hid retained old slots")
	}
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	legacy, err := json.Marshal(map[string]string{"stateDir": config.StateDir})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, legacy, 0644); err != nil {
		t.Fatal(err)
	}
	if err := Replace(path, bytes.NewReader(configData), false); err == nil {
		t.Fatal("legacy policy replaced without --initial")
	}
	t.Setenv("SUDO_UID", "1004")
	if err := Replace(path, bytes.NewReader(configData), true); err != nil {
		t.Fatal(err)
	}
	previous, err := os.ReadFile(path + ".previous")
	if err != nil || !bytes.Equal(previous, legacy) {
		t.Fatalf("legacy predecessor lost: %q %v", previous, err)
	}
	lock, err := os.OpenFile(path+".lock", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatalf("replacement retained policy lock: %v", err)
	}
}

func TestMissingCurrentPolicyRetainsPredecessorCustody(t *testing.T) {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		t.Skip("root-owned policy custody regression; no VM required")
	}
	fixture, err := os.ReadFile(filepath.Join("..", "..", "validation", "fixtures", "helper-policies", "egress.json"))
	if err != nil {
		t.Fatal(err)
	}
	var configuration firecracker.JailConfig
	if err := json.Unmarshal(fixture, &configuration); err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	path := filepath.Join(directory, "policy.json")
	configuration.StateDir = filepath.Join(directory, "shared-state")
	a, err := json.Marshal(configuration)
	if err != nil {
		t.Fatal(err)
	}
	if err := Replace(path, bytes.NewReader(a), true); err != nil {
		t.Fatal(err)
	}
	configuration.MaxCaptureMiB++
	b, err := json.Marshal(configuration)
	if err != nil {
		t.Fatal(err)
	}
	if err := Replace(path, bytes.NewReader(b), false); err != nil {
		t.Fatal(err)
	}
	slots := filepath.Join(configuration.StateDir, "slots")
	if err := os.MkdirAll(slots, 0700); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(slots, "00003.json")
	if err := os.WriteFile(record, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	configuration.StateDir = filepath.Join(directory, "empty-state")
	c, err := json.Marshal(configuration)
	if err != nil {
		t.Fatal(err)
	}
	if err := Replace(path, bytes.NewReader(c), true); err == nil {
		t.Fatal("missing current policy discarded predecessor's retained slot custody")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("refused bootstrap published current policy: %v", err)
	}
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{[]byte("invalid JSON"), []byte("{}")} {
		if err := os.WriteFile(path+".previous", invalid, 0644); err != nil {
			t.Fatal(err)
		}
		if err := Replace(path, bytes.NewReader(c), true); err == nil {
			t.Fatalf("unidentifiable predecessor accepted: %q", invalid)
		}
	}
	if err := os.Remove(path + ".previous"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(directory, "unreadable"), path+".previous"); err != nil {
		t.Fatal(err)
	}
	if err := Replace(path, bytes.NewReader(c), true); err == nil {
		t.Fatal("unreadable predecessor accepted")
	}
	if err := os.Remove(path + ".previous"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".previous", a, 0644); err != nil {
		t.Fatal(err)
	}
	if err := Replace(path, bytes.NewReader(c), true); err != nil {
		t.Fatalf("identified drained predecessor refused: %v", err)
	}
}
