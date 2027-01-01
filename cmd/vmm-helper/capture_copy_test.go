package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func TestCaptureCopyRejectsInvalidPairCounts(t *testing.T) {
	for _, count := range []int{0, 3} {
		err := new(authority).copyCaptureContents(os.Getegid(), make([]captureCopyPair, count))
		if err == nil || !strings.Contains(err.Error(), "invalid internal capture copy request") {
			t.Fatalf("%d pairs reached capture-copy dispatch: %v", count, err)
		}
	}
}

func TestCaptureBudgetCountsBothFiles(t *testing.T) {
	const limit = 1 << 20
	for _, sizes := range [][2]int64{{limit + 1, 0}, {700 << 10, 500 << 10}, {-1, 0}} {
		if err := captureBudget([2]captureStamp{{Size: sizes[0]}, {Size: sizes[1]}}, limit); err == nil {
			t.Fatalf("oversize capture pair accepted: %v", sizes)
		}
	}
	if err := captureBudget([2]captureStamp{{Size: limit}}, limit); err != nil {
		t.Fatal(err)
	}
}
func TestAdoptRejectsOversizeCapturePair(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("capture authority fixture requires root")
	}
	for _, tc := range []struct {
		name  string
		sizes [2]int64
	}{{"individual", [2]int64{2 << 20, 0}}, {"combined", [2]int64{700 << 10, 500 << 10}}} {
		t.Run(tc.name, func(t *testing.T) {
			dir, dest, _ := adoptFixture(t)
			current.config.MaxCaptureMiB = 1
			for i, name := range []string{"snapshot.mem", "snapshot.state"} {
				if err := os.Truncate(filepath.Join(dir, "out", name), tc.sizes[i]); err != nil {
					t.Fatal(err)
				}
			}
			if err := adopt(state{ID: "vm", Index: 3}, "capture"); err == nil || !strings.Contains(err.Error(), "maxCaptureMiB") {
				t.Fatalf("oversize capture was not refused: %v", err)
			}
			entries, err := os.ReadDir(dest)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatal("oversize capture allocated a destination")
			}
			for _, name := range []string{"snapshot.mem", "snapshot.state"} {
				if owner(t, filepath.Join(dir, "staging", "capture", name)) != 2000003 {
					t.Fatal("oversize source ownership was transferred")
				}
			}
		})
	}
}
func captureTmpfs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := unix.Mount("tmpfs", dir, "tmpfs", unix.MS_NOSUID|unix.MS_NOEXEC|unix.MS_NODEV, "size=4m,mode=0700"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(dir, 0); err != nil {
			t.Error(err)
		}
	})
	return dir
}
func captureIOFixture(t *testing.T) (writer, reader, dest *os.File) {
	t.Helper()
	h := helperFixture(t)
	srcDir, dstDir := captureTmpfs(t), captureTmpfs(t)
	if err := os.Chown(dstDir, h.config.NodeUID, h.gid); err != nil {
		t.Fatal(err)
	}
	var err error
	writer, err = os.OpenFile(filepath.Join(srcDir, "source"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { writer.Close() })
	if err = writer.Chown(2000003, 2000003); err != nil {
		t.Fatal(err)
	}
	reader, err = os.Open(writer.Name())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reader.Close() })
	dest, err = os.Open(dstDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dest.Close() })
	return
}

func TestCopyCaptureExtentsPreservesSparseSnapshotMemory(t *testing.T) {
	const size, pageSize = 64 << 20, 4 << 10
	for _, tc := range []struct {
		name         string
		dirtyPages   map[int64][]byte
		maxAllocated int64
	}{
		{
			name: "dirty-pages",
			dirtyPages: map[int64][]byte{
				0:                 bytes.Repeat([]byte{0x37}, pageSize),
				size / 2:          bytes.Repeat([]byte{0x6c}, pageSize),
				size - 2*pageSize: bytes.Repeat([]byte{0xa5}, pageSize),
			},
			maxAllocated: 64 << 10,
		},
		{name: "all-holes", maxAllocated: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			source, err := os.Create(filepath.Join(dir, "snapshot.mem"))
			if err != nil {
				t.Fatal(err)
			}
			defer source.Close()
			target, err := os.Create(filepath.Join(dir, "copy.mem"))
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()

			if err := source.Truncate(size); err != nil {
				t.Fatal(err)
			}
			for offset, page := range tc.dirtyPages {
				if _, err := source.WriteAt(page, offset); err != nil {
					t.Fatalf("write dirty page at %d: %v", offset, err)
				}
			}

			if err := copyCaptureExtents(source, target, size); err != nil {
				t.Fatal(err)
			}
			// The caller sets the logical length after copying the data extents.
			if err := target.Truncate(size); err != nil {
				t.Fatal(err)
			}
			st, err := statFile(target)
			if err != nil {
				t.Fatal(err)
			}
			if st.Size != size || st.Blocks*512 > tc.maxAllocated {
				t.Fatalf("copied memory size=%d allocated=%d; want size=%d and at most %d bytes allocated", st.Size, st.Blocks*512, size, tc.maxAllocated)
			}

			var got, zero [pageSize]byte
			for offset := int64(0); offset < size; offset += pageSize {
				if _, err := target.ReadAt(got[:], offset); err != nil {
					t.Fatalf("read copied page at %d: %v", offset, err)
				}
				want, dirty := tc.dirtyPages[offset]
				if !dirty {
					want = zero[:]
				}
				if !bytes.Equal(got[:], want) {
					t.Fatalf("copied page at %d differs from source (dirty=%t)", offset, dirty)
				}
			}
		})
	}
}

func TestCopyCaptureExtentsAvoidsPreallocOnLargeSparseRun(t *testing.T) {
	const size, pageSize = 16 << 20, 4 << 10
	dir := t.TempDir()
	source, err := os.Create(filepath.Join(dir, "snapshot.mem"))
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	target, err := os.Create(filepath.Join(dir, "copy.mem"))
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	if err := source.Truncate(size); err != nil {
		t.Fatal(err)
	}
	run := bytes.Repeat([]byte{0x4f}, 2<<20+pageSize)
	if _, err := source.WriteAt(run, 0); err != nil {
		t.Fatal(err)
	}
	tail := bytes.Repeat([]byte{0x9c}, pageSize)
	if _, err := source.WriteAt(tail, size-pageSize); err != nil {
		t.Fatal(err)
	}
	if err := copyCaptureExtents(source, target, size); err != nil {
		t.Fatal(err)
	}
	if err := target.Sync(); err != nil {
		t.Fatal(err)
	}
	st, err := statFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size != size || st.Blocks*512 >= 3<<20 {
		t.Fatalf("copyCaptureExtents densified holes: size=%d allocated=%d", st.Size, st.Blocks*512)
	}
}

func TestEnsureFileModePreservesCtimeWhenUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot.mem")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := ensureFileMode(f, firecracker.RestoreInputMode); err != nil {
		t.Fatal(err)
	}
	before, err := statFile(f)
	if err != nil {
		t.Fatal(err)
	}
	if os.FileMode(before.Mode)&07777 != firecracker.RestoreInputMode {
		t.Fatalf("mode=%#o, want %#o", before.Mode&07777, firecracker.RestoreInputMode)
	}
	if err := ensureFileMode(f, firecracker.RestoreInputMode); err != nil {
		t.Fatal(err)
	}
	after, err := statFile(f)
	if err != nil {
		t.Fatal(err)
	}
	if after.Ctim != before.Ctim {
		t.Fatalf("ensureFileMode bumped ctime on already-%#o file: %+v -> %+v", firecracker.RestoreInputMode, before.Ctim, after.Ctim)
	}
}

func TestCaptureHugeSparseFileRemainsSparse(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("sparse capture fixture requires root")
	}
	writer, source, dest := captureIOFixture(t)
	const size = int64(1) << 40
	current.config.MaxCaptureMiB = 1 << 20
	if err := writer.Truncate(size); err != nil {
		t.Fatal(err)
	}
	page := bytes.Repeat([]byte{0x5a}, 4096)
	for _, offset := range []int64{0, size / 2} {
		if _, err := writer.WriteAt(page, offset); err != nil {
			t.Fatal(err)
		}
	}
	st, err := statFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if err = copyCapture(source, dest, "snapshot.mem", captureStampOf(st), func(captureFile) error { return nil }); err != nil {
		t.Fatal(err)
	}
	copied, err := beneath(dest, "snapshot.mem", unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer copied.Close()
	dst, err := statFile(copied)
	if err != nil {
		t.Fatal(err)
	}
	if dst.Size != size || dst.Blocks*512 > 64<<10 {
		t.Fatalf("sparse capture densified: size=%d allocated=%d", dst.Size, dst.Blocks*512)
	}
	t.Logf("logical=%d allocated=%d uid=%d", dst.Size, dst.Blocks*512, dst.Uid)
	for _, offset := range []int64{0, size / 2} {
		got := make([]byte, 4096)
		if _, err = copied.ReadAt(got, offset); err != nil || !bytes.Equal(got, page) {
			t.Fatalf("data extent lost at %d: %v", offset, err)
		}
	}
}

func TestCaptureCopyBoundsMutationAndOwnership(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("mid-copy permission fixture requires root")
	}
	for _, change := range []string{"none", "growth", "mtime"} {
		t.Run(change, func(t *testing.T) {
			writer, source, dest := captureIOFixture(t)
			const size = int64(1) << 20
			if _, err := writer.Write(bytes.Repeat([]byte{0x41}, int(size))); err != nil {
				t.Fatal(err)
			}
			before, err := statFile(source)
			if err != nil {
				t.Fatal(err)
			}
			checked := captureStampOf(before)
			fanFD, err := unix.FanotifyInit(unix.FAN_CLASS_CONTENT|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK, unix.O_RDONLY|unix.O_LARGEFILE)
			if err != nil {
				t.Fatal(err)
			}
			fan := os.NewFile(uintptr(fanFD), "capture-permission")
			defer fan.Close()
			if err = unix.FanotifyMark(fanFD, unix.FAN_MARK_ADD, unix.FAN_ACCESS_PERM, unix.AT_FDCWD, writer.Name()); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				done <- copyCapture(source, dest, "snapshot.mem", checked, func(captureFile) error { return nil })
			}()
			finished := false
			pendingFD := -1
			defer func() {
				if pendingFD >= 0 {
					unix.Close(pendingFD)
				}
				fan.Close()
				if !finished {
					<-done
				}
			}()
			var held *os.File
			defer func() {
				if held != nil {
					held.Close()
				}
			}()
			var copyErr error
			var maxSize, maxBlocks int64
			events := 0
			nodeOwned, nodeCredentials, sourceSlotOwned := true, true, true
			deadline := time.Now().Add(15 * time.Second)
			for !finished && time.Now().Before(deadline) {
				poll := []unix.PollFd{{Fd: int32(fanFD), Events: unix.POLLIN}}
				n, e := unix.Poll(poll, 20)
				if errors.Is(e, unix.EINTR) {
					continue
				}
				if e != nil {
					t.Fatal(e)
				}
				if n > 0 {
					var event unix.FanotifyEventMetadata
					if e = binary.Read(fan, binary.NativeEndian, &event); e != nil {
						t.Fatal(e)
					}
					if event.Fd < 0 || event.Mask&unix.FAN_ACCESS_PERM == 0 {
						t.Fatalf("unexpected permission event: %+v", event)
					}
					pendingFD = int(event.Fd)
					if events == 0 {
						var sourceStat unix.Stat_t
						if e = unix.Fstat(int(event.Fd), &sourceStat); e != nil {
							t.Fatal(e)
						}
						sourceSlotOwned = sourceStat.Uid == 2000003
						entries, e := os.ReadDir(dest.Name())
						if e != nil {
							t.Fatal(e)
						}
						for _, entry := range entries {
							if strings.HasPrefix(entry.Name(), ".vmm-capture-") {
								held, e = beneath(dest, entry.Name(), unix.O_RDONLY, 0)
								if e != nil {
									t.Fatal(e)
								}
								break
							}
						}
						if held == nil {
							t.Fatal("copy had no observable temporary file")
						}
						temp, e := statFile(held)
						if e != nil {
							t.Fatal(e)
						}
						nodeOwned = int(temp.Uid) == current.config.NodeUID
						status, e := os.ReadFile(fmt.Sprintf("/proc/%d/status", event.Pid))
						if e != nil {
							t.Fatal(e)
						}
						uid, gid := current.config.NodeUID, current.gid
						nodeCredentials = strings.Contains(string(status), fmt.Sprintf("Uid:\t%d\t%d\t%d\t%d", uid, uid, uid, uid)) &&
							strings.Contains(string(status), fmt.Sprintf("Gid:\t%d\t%d\t%d\t%d", gid, gid, gid, gid)) &&
							strings.Contains(string(status), "CapEff:\t0000000000000000") &&
							strings.Contains(string(status), "CapPrm:\t0000000000000000") &&
							strings.Contains(string(status), "NoNewPrivs:\t1")
						if change == "growth" {
							if _, e = writer.WriteAt(bytes.Repeat([]byte{0x42}, int(size)), size); e != nil {
								t.Fatal(e)
							}
							if e = unix.UtimesNanoAt(unix.AT_FDCWD, writer.Name(), []unix.Timespec{checked.Mtime, checked.Mtime}, 0); e != nil {
								t.Fatal(e)
							}
						} else if change == "mtime" {
							changed := checked.Mtime
							changed.Sec++
							if e = unix.UtimesNanoAt(unix.AT_FDCWD, writer.Name(), []unix.Timespec{checked.Mtime, changed}, 0); e != nil {
								t.Fatal(e)
							}
						}
					}
					events++
					temp, e := statFile(held)
					if e != nil {
						t.Fatal(e)
					}
					if temp.Size > maxSize {
						maxSize = temp.Size
					}
					if temp.Blocks*512 > maxBlocks {
						maxBlocks = temp.Blocks * 512
					}
					if e = binary.Write(fan, binary.NativeEndian, unix.FanotifyResponse{Fd: event.Fd, Response: unix.FAN_ALLOW}); e != nil {
						t.Fatal(e)
					}
					unix.Close(pendingFD)
					pendingFD = -1
				}
				select {
				case copyErr = <-done:
					finished = true
				default:
				}
			}
			if !finished {
				t.Fatal("capture copy did not finish")
			}
			if events == 0 {
				t.Fatal("capture copy performed no observed data read")
			}
			if held != nil {
				temp, e := statFile(held)
				if e != nil {
					t.Fatal(e)
				}
				if temp.Size > maxSize {
					maxSize = temp.Size
				}
				if temp.Blocks*512 > maxBlocks {
					maxBlocks = temp.Blocks * 512
				}
			}
			if !sourceSlotOwned {
				t.Error("original VMM allocation was transferred to nodeUID")
			}
			if !nodeOwned {
				t.Error("mid-copy temporary inode was not node-owned")
			}
			if !nodeCredentials {
				t.Error("data allocation did not run under the expected unprivileged credentials")
			}
			if maxSize > size || maxBlocks > size {
				t.Fatalf("copier exceeded checked byte span: logical=%d allocated=%d limit=%d", maxSize, maxBlocks, size)
			}
			t.Logf("%s: reads=%d nodeOwned=%t nodeCredentials=%t sourceSlotOwned=%t maxLogical=%d maxAllocated=%d", change, events, nodeOwned, nodeCredentials, sourceSlotOwned, maxSize, maxBlocks)
			if change == "none" && copyErr != nil {
				t.Fatal(copyErr)
			}
			if change != "none" && (copyErr == nil || !strings.Contains(copyErr.Error(), "changed size or mtime")) {
				t.Fatalf("changed capture was not refused: %v", copyErr)
			}
		})
	}
}
