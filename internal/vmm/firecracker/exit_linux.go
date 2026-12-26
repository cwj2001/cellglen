//go:build linux

package firecracker

import (
	"encoding/binary"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// Use the already pinned serial inode, never a fresh lookup of a reusable VM
// ID. An attribute cannot be forged by writing guest console bytes and does
// not create files that can race jail teardown. This is not custody evidence.
const exitAttribute = "user.cellglen.vm_exit"

func RecordVMExit(serial *os.File, status unix.WaitStatus, at time.Time) error {
	var buf [12]byte
	binary.LittleEndian.PutUint32(buf[:4], uint32(status))
	binary.LittleEndian.PutUint64(buf[4:], uint64(at.UnixNano()))
	return unix.Fsetxattr(int(serial.Fd()), exitAttribute, buf[:], unix.XATTR_CREATE)
}

// VMExit returns no observation for a running VM, a helper without wait
// custody, or a filesystem without user attributes. Never invent exit code 0.
func VMExit(serial *os.File) (unix.WaitStatus, time.Time, bool) {
	var buf [12]byte
	n, err := unix.Fgetxattr(int(serial.Fd()), exitAttribute, buf[:])
	if err != nil || n != len(buf) {
		return 0, time.Time{}, false
	}
	return unix.WaitStatus(binary.LittleEndian.Uint32(buf[:4])), time.Unix(0, int64(binary.LittleEndian.Uint64(buf[4:]))).UTC(), true
}
