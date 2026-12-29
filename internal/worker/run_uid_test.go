package worker

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

const jailUIDTestBase = 2000000

func writeJailUIDTestConfig(t *testing.T, path string, slots int, padding string) {
	t.Helper()
	data := fmt.Sprintf(`{"uidBase":%d,"slots":%d,"nodeUID":1004,"home":"/var/lib/cellglen","firecracker":"/opt/firecracker","kernel":"/opt/kernel","cgroupRoot":"/sys/fs/cgroup/node","stateDir":"/run/cellglen-vmm","maxCaptureMiB":64,"controlAddresses":["192.0.2.10"]}%s`, jailUIDTestBase, slots, padding)
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

// Non-root tests use the real policy decoder with a test-user-owned fixture.
func loadJailUIDTestConfig(path string) (firecracker.JailConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return firecracker.JailConfig{}, err
	}
	return firecracker.DecodeJailConfig(data)
}

func TestJailUIDCacheOnlineExpansion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vmm-helper.json")
	stamp := time.Unix(1700000000, 0)
	write := func(path string, slots int, padding string, mtime time.Time) {
		t.Helper()
		writeJailUIDTestConfig(t, path, slots, padding)
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	var cache jailUIDCache
	loads := 0
	load := func(path string) (firecracker.JailConfig, error) {
		loads++
		return loadJailUIDTestConfig(path)
	}
	check := func(slot int, want bool, wantLoads int) {
		t.Helper()
		if got := cache.owns(uint32(jailUIDTestBase+slot), path, load); got != want || loads != wantLoads {
			t.Fatalf("slot %d: accepted=%t, loads=%d; want accepted=%t, loads=%d", slot, got, loads, want, wantLoads)
		}
	}

	write(path, 1, "", stamp)
	check(1, true, 1)
	check(2, false, 1)

	// Same size and mtime: only the inode distinguishes this publication.
	write(path+".next", 2, "", stamp)
	if err := os.Rename(path+".next", path); err != nil {
		t.Fatal(err)
	}
	check(1, true, 1)
	check(2, true, 2)
	check(3, false, 2)

	// Also detect an in-place change, via mtime and then via size alone.
	stamp = stamp.Add(time.Second)
	write(path, 3, "", stamp)
	check(3, true, 3)
	write(path, 4, "\n", stamp)
	check(4, true, 4)
	check(0, false, 4)
	check(5, false, 4)
}

func TestJailUIDCacheRecoversFromUnavailablePolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vmm-helper.json")
	var cache jailUIDCache
	denied := true
	loads := 0
	load := func(path string) (firecracker.JailConfig, error) {
		loads++
		// Inject the read error so the permission case also works as root.
		if denied {
			return firecracker.JailConfig{}, os.ErrPermission
		}
		return loadJailUIDTestConfig(path)
	}
	const uid = jailUIDTestBase + 1
	if cache.owns(uid, path, load) || loads != 0 {
		t.Fatal("missing policy should deny without a load")
	}
	writeJailUIDTestConfig(t, path, 1, "")
	if cache.owns(uid, path, load) || loads != 1 {
		t.Fatal("unreadable policy should deny")
	}
	denied = false // Access recovers without changing the file metadata.
	if !cache.owns(uid, path, load) || loads != 2 {
		t.Fatal("readable policy should be retried and accepted")
	}
}

func TestRunUIDAcceptsDirectNodeUID(t *testing.T) {
	if accepted, jailed := runUID(uint32(os.Getuid())); !accepted || jailed {
		t.Fatalf("node UID: accepted=%t, jailed=%t", accepted, jailed)
	}
}
