package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

type captureStamp struct {
	Size  int64
	Mtime unix.Timespec
}

func captureStampOf(st unix.Stat_t) captureStamp { return captureStamp{Size: st.Size, Mtime: st.Mtim} }
func captureUnchanged(f *os.File, want captureStamp) error {
	st, err := statFile(f)
	if err != nil {
		return err
	}
	if st.Size != want.Size || st.Mtim != want.Mtime {
		return errors.New("capture source changed size or mtime")
	}
	return nil
}
func captureBudget(stamps [2]captureStamp, limit int64) error {
	var total int64
	for _, stamp := range stamps {
		if stamp.Size < 0 || stamp.Size > limit-total {
			return errors.New("capture exceeds configured maxCaptureMiB combined size")
		}
		total += stamp.Size
	}
	return nil
}

type captureCopySpec struct {
	UID, GID int
	// Each stamp describes one consecutive source/target FD pair, starting at FD 4.
	Checked []captureStamp
}

type captureCopyPair struct {
	source, target *os.File
	checked        captureStamp
}

type captureCopyFunc func(peerGID int, pairs []captureCopyPair) error

// The parent transfers the empty inode to nodeUID before any write. The child
// also drops all UIDs/groups and capabilities: root CAP_SYS_RESOURCE must not
// bypass the node's quota when reflinking or allocating data blocks.
func (h *authority) copyCaptureContents(peerGID int, pairs []captureCopyPair) error {
	var checked [2]captureStamp
	if len(pairs) < 1 || len(pairs) > len(checked) {
		return errors.New("invalid internal capture copy request")
	}
	parent, child, err := requestSocket()
	if err != nil {
		return err
	}
	defer parent.Close()
	defer child.Close()
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(executable, "capture-copy")
	cmd.ExtraFiles = make([]*os.File, 1, 1+2*len(pairs))
	cmd.ExtraFiles[0] = child
	for i, pair := range pairs {
		cmd.ExtraFiles = append(cmd.ExtraFiles, pair.source, pair.target)
		checked[i] = pair.checked
	}
	cmd.Stderr = &captureCopyErrors{}
	if err = cmd.Start(); err != nil {
		return err
	}
	spec := captureCopySpec{UID: h.config.NodeUID, GID: peerGID, Checked: checked[:len(pairs)]}
	if err = json.NewEncoder(parent).Encode(spec); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return err
	}
	child.Close()
	if err = cmd.Wait(); err != nil {
		return fmt.Errorf("capture copy: %w: %s", err, cmd.Stderr.(*captureCopyErrors).message)
	}
	return nil
}

// Only fixed diagnostic text is returned; do not accumulate arbitrary output
// while a source controlled by the VMM is being processed.
type captureCopyErrors struct{ message []byte }

func (b *captureCopyErrors) Write(p []byte) (int, error) {
	n := len(p)
	if len(b.message) < 4096 {
		left := 4096 - len(b.message)
		if len(p) > left {
			p = p[:left]
		}
		b.message = append(b.message, p...)
	}
	return n, nil
}

func runCaptureCopy(s captureCopySpec) error {
	if s.UID <= 0 || s.GID <= 0 || len(s.Checked) < 1 || len(s.Checked) > 2 {
		return errors.New("invalid internal capture copy request")
	}
	for _, checked := range s.Checked {
		if checked.Size < 0 {
			return errors.New("invalid internal capture copy request")
		}
	}
	runtime.LockOSThread()
	if err := syscall.Setgroups([]int{}); err != nil {
		return err
	}
	if err := syscall.Setgid(s.GID); err != nil {
		return err
	}
	if err := syscall.Setuid(s.UID); err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	var pairs [2]captureCopyPair
	for i, checked := range s.Checked {
		source := os.NewFile(uintptr(4+2*i), "capture-source")
		defer source.Close()
		target := os.NewFile(uintptr(5+2*i), "capture-target")
		defer target.Close()
		pairs[i] = captureCopyPair{source: source, target: target, checked: checked}
	}
	return copyCaptureFiles(pairs[:len(s.Checked)])
}

func copyCaptureFiles(pairs []captureCopyPair) error {
	for _, pair := range pairs {
		if err := copyCaptureFile(pair.source, pair.target, pair.checked); err != nil {
			return err
		}
	}
	return nil
}

func copyCaptureFile(source, target *os.File, checked captureStamp) error {
	if err := captureUnchanged(source, checked); err != nil {
		return err
	}
	if checked.Size > 0 {
		// A zero FICLONERANGE length means "to EOF", so never issue one for an
		// empty file. Every nonempty clone has an explicit, checked upper bound.
		err := unix.IoctlFileCloneRange(int(target.Fd()), &unix.FileCloneRange{Src_fd: int64(source.Fd()), Src_length: uint64(checked.Size)})
		if err != nil {
			switch err {
			case unix.EXDEV, unix.EOPNOTSUPP, unix.ENOTTY, unix.EINVAL:
				err = copyCaptureExtents(source, target, checked.Size)
			}
			if err != nil {
				return err
			}
		}
	}
	if err := target.Truncate(checked.Size); err != nil {
		return err
	}
	return captureUnchanged(source, checked)
}

func copyCaptureExtents(source, target *os.File, size int64) error {
	// Pre-size target before writing sparse runs so filesystems like XFS do not
	// trigger speculative EOF preallocation into unwritten neighbor holes.
	if err := target.Truncate(size); err != nil {
		return err
	}
	for offset := int64(0); offset < size; {
		data, err := unix.Seek(int(source.Fd()), offset, unix.SEEK_DATA)
		if errors.Is(err, unix.ENXIO) {
			break
		}
		if err != nil {
			return fmt.Errorf("capture SEEK_DATA: %w", err)
		}
		if data >= size {
			break
		}
		end, err := unix.Seek(int(source.Fd()), data, unix.SEEK_HOLE)
		if err != nil {
			return fmt.Errorf("capture SEEK_HOLE: %w", err)
		}
		if end > size {
			end = size
		}
		if data < offset || end <= data {
			return errors.New("capture filesystem returned invalid data extents")
		}
		if _, err = target.Seek(data, io.SeekStart); err != nil {
			return err
		}
		length := end - data
		if _, err = io.CopyN(target, io.NewSectionReader(source, data, length), length); err != nil {
			return err
		}
		offset = end
	}
	return nil
}
