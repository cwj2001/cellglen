//go:build linux

package sharedfs

import (
	"bytes"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

// Stall just the first syscall at the filesystem seam. All calls (including
// the stalled one) use the real file descriptors and positional I/O.
func blockFirstIO(e *export, write bool) (<-chan int, func()) {
	entered := make(chan int, 1)
	resume := make(chan struct{})
	var first atomic.Bool
	call := &e.pread
	if write {
		call = &e.pwrite
	}
	do := *call
	*call = func(fd int, buf []byte, off int64) (int, error) {
		if first.CompareAndSwap(false, true) {
			entered <- fd
			<-resume
		}
		return do(fd, buf, off)
	}
	return entered, sync.OnceFunc(func() { close(resume) })
}

func TestBlockedIODoesNotStallOtherSandbox(t *testing.T) {
	for _, mode := range []string{"local", "external"} {
		for _, write := range []bool{false, true} {
			t.Run(mode+"/"+map[bool]string{false: "pread", true: "pwrite"}[write], func(t *testing.T) {
				root := t.TempDir()
				m := manager(t, ExportConfig{Name: "data", HostPath: root, MaxBytes: 8, QuotaMode: mode})
				entered, resume := blockFirstIO(m.exports["data"], write)
				defer resume()
				a, b := mount(t, m, "slow", false), mount(t, m, "fast", false)
				ha, _, err := a.Create("a", OpenFlagRdWr, 0600)
				must(t, err)
				hb, _, err := b.Create("b", OpenFlagRdWr, 0600)
				must(t, err)
				if !write {
					_, err = a.Write(ha, 0, []byte("slow"))
					must(t, err)
				}
				slow := make(chan error, 1)
				go func() {
					if write {
						_, err := a.Write(ha, 0, []byte("slow"))
						slow <- err
					} else {
						_, err := a.Read(ha, 0, 4)
						slow <- err
					}
				}()
				var fd int
				select {
				case fd = <-entered:
				case err := <-slow:
					t.Fatalf("I/O did not reach filesystem: %v", err)
				case <-time.After(3 * time.Second):
					t.Fatal("waiting for slow I/O")
				}
				fast := make(chan error, 1)
				go func() {
					if _, err := b.Write(hb, 0, []byte("fast")); err != nil {
						fast <- err
						return
					}
					buf, err := b.Read(hb, 0, 4)
					if err == nil && string(buf) != "fast" {
						err = errors.New("wrong fast file contents")
					}
					fast <- err
				}()
				select {
				case err := <-fast:
					must(t, err)
				case <-time.After(3 * time.Second):
					t.Fatal("unrelated sandbox blocked on export mutex")
				}
				if mode == "local" {
					_, err = b.Write(hb, 4, []byte("!"))
					wantErr(t, err, unix.ENOSPC) // Includes A's in-flight reservation.
				}
				closed := make(chan error, 1)
				go func() { closed <- m.StopSandbox("slow") }()
				wantErr(t, <-slow, unix.EIO) // Transport revoked; host syscall still in flight.
				must(t, unix.Fstat(fd, &unix.Stat_t{}))
				select {
				case <-closed:
					t.Fatal("server closed while I/O was live")
				default:
				}
				resume()
				must(t, <-closed)
				wantErr(t, unix.Fstat(fd, &unix.Stat_t{}), unix.EBADF)
				data, err := os.ReadFile(root + "/a")
				must(t, err)
				if string(data) != "slow" {
					t.Fatalf("close lost in-flight I/O: %q", data)
				}
			})
		}
	}
}

// CSFS serializes requests on the wire. Exercise concurrent dispatch directly
// so RELEASE really contends with a live syscall on the very same handle.
func TestReleaseRetiresHandleBeforeDrainingIO(t *testing.T) {
	m := manager(t, ExportConfig{Name: "data", HostPath: t.TempDir(), MaxOpenFiles: 1, MaxBytes: 4, MaxInodes: 1})
	s, err := m.NewServer("a", grantFor("data", false))
	must(t, err)
	synctest.Test(t, func(t *testing.T) {
		c := stream{grant: s.grants["data"], handles: make(map[uint64]*handle)}
		entered, resume := blockFirstIO(c.export, true)
		defer resume()
		b := frame(opCreate)
		req := request{op: opCreate, path: "live", flags: OpenFlagRdWr, mode: 0600}
		must(t, c.dispatch(req, &b))
		id := order.Uint64(b[headerSize:])
		writes, releases := make(chan error, 1), make(chan error, 1)
		go func() {
			reply := frame(opWrite)
			writes <- c.dispatch(request{op: opWrite, handle: id, data: []byte("data"), size: 4}, &reply)
		}()
		fd := <-entered
		must(t, c.dispatch(request{op: opUnlink, path: "live"}, &b))
		go func() { releases <- c.dispatch(request{op: opRelease, handle: id}, nil) }()
		synctest.Wait()
		wantErr(t, c.dispatch(request{op: opRead, handle: id, size: 1}, &b), unix.EBADF)
		wantErr(t, c.dispatch(req, &b), unix.EMFILE)
		must(t, unix.Fstat(fd, &unix.Stat_t{}))
		resume()
		must(t, <-writes)
		must(t, <-releases)
		wantErr(t, unix.Fstat(fd, &unix.Stat_t{}), unix.EBADF)
		b = frame(opCreate)
		must(t, c.dispatch(req, &b))
		next := order.Uint64(b[headerSize:])
		must(t, c.dispatch(request{op: opWrite, handle: next, data: []byte("next"), size: 4}, &b))
		must(t, c.release(next))
	})
}

func TestTruncationRevalidatesAfterBlockedWrite(t *testing.T) {
	for _, op := range []string{"open", "setattr", "handle"} {
		t.Run(op, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				root := t.TempDir()
				must(t, os.WriteFile(root+"/replacement", []byte("keep"), 0600))
				m := manager(t, ExportConfig{Name: "data", HostPath: root, MaxBytes: 8, MaxInodes: 2})
				entered, resume := blockFirstIO(m.exports["data"], true)
				defer resume()
				a, b, c := mount(t, m, "a", false), mount(t, m, "b", false), mount(t, m, "c", false)
				h, before, err := a.Create("file", OpenFlagRdWr, 0600)
				must(t, err)
				other, err := b.Open("file", OpenFlagRdWr)
				must(t, err)
				write, truncate := make(chan error, 1), make(chan error, 1)
				go func() {
					_, err := a.Write(h, 0, []byte("data"))
					write <- err
				}()
				<-entered
				go func() {
					var err error
					switch op {
					case "open":
						_, err = b.Open("file", OpenFlagRdWr|OpenFlagTrunc, before.Ino)
					case "setattr":
						_, err = b.Setattr("file", 0, Changes{Valid: SetSize, Size: 1}, before.Ino)
					case "handle":
						_, err = b.Setattr("", other, Changes{Valid: SetSize, Size: 1})
					}
					truncate <- err
				}()
				synctest.Wait()
				select {
				case err := <-truncate:
					t.Fatalf("truncate raced size reservation: %v", err)
				default:
				}
				must(t, c.Rename("replacement", "file", 0))
				resume()
				must(t, <-write)
				if op == "handle" {
					must(t, <-truncate)
					checkRead(t, a, h, "d")
				} else {
					wantErr(t, <-truncate, unix.ESTALE)
					checkRead(t, a, h, "data")
				}
				must(t, a.Release(h))
				must(t, b.Release(other))
				replacement, err := c.Open("file", OpenFlagRdOnly)
				must(t, err)
				checkRead(t, c, replacement, "keep")
				stats, err := c.Statfs()
				must(t, err)
				if stats.FreeBytes != 4 || stats.FreeInodes != 1 {
					t.Fatalf("unlinked write mischarged: %+v", stats)
				}
			})
		})
	}
}

func TestConcurrentAppendAndQuota(t *testing.T) {
	const count = 32
	for _, mode := range []string{"local", "external"} {
		t.Run(mode, func(t *testing.T) {
			m := manager(t, ExportConfig{Name: "data", HostPath: t.TempDir(), MaxBytes: 2 * count, QuotaMode: mode})
			a, b := mount(t, m, "a", false), mount(t, m, "b", false)
			ha, _, err := a.Create("file", OpenFlagRdWr|OpenFlagAppend, 0600)
			must(t, err)
			hb, err := b.Open("file", OpenFlagRdWr|OpenFlagAppend)
			must(t, err)
			done := make(chan error, 2)
			appendBytes := func(c *Client, h uint64, value byte) {
				for range count {
					if _, err := c.Write(h, 0, []byte{value}); err != nil {
						done <- err
						return
					}
				}
				done <- nil
			}
			go appendBytes(a, ha, 'a')
			go appendBytes(b, hb, 'b')
			must(t, <-done)
			must(t, <-done)
			data, err := a.Read(ha, 0, 2*count+1)
			must(t, err)
			if len(data) != 2*count || bytes.Count(data, []byte("a")) != count || bytes.Count(data, []byte("b")) != count {
				t.Fatalf("concurrent append lost data: %q", data)
			}
			if mode == "local" {
				_, err := a.Write(ha, 0, []byte("!"))
				wantErr(t, err, unix.ENOSPC)
			}
		})
	}
}

func TestWriteReservationRefundsShortAndFailedWrites(t *testing.T) {
	m := manager(t, ExportConfig{Name: "data", HostPath: t.TempDir(), MaxBytes: 8})
	m.exports["data"].pwrite = func(fd int, buf []byte, off int64) (int, error) {
		return unix.Pwrite(fd, buf[:1], off)
	}
	c := mount(t, m, "a", false)
	h, _, err := c.Create("file", OpenFlagRdWr, 0600)
	must(t, err)
	n, err := c.Write(h, 4, []byte("abcd"))
	must(t, err)
	if n != 1 {
		t.Fatalf("short write reported %d bytes", n)
	}
	ro, err := c.Open("file", OpenFlagRdOnly)
	must(t, err)
	_, err = c.Write(ro, 7, []byte("!"))
	wantErr(t, err, unix.EBADF)
	stats, err := c.Statfs()
	must(t, err)
	if stats.FreeBytes != 3 {
		t.Fatalf("leaked write reservation: %+v", stats)
	}
}
