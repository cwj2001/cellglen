// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"archive/tar"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// LimitedOutputBuffer retains a prefix of a stream without blocking its producer
// when full. Use Snapshot to read the counters while writes are in progress.
type LimitedOutputBuffer struct {
	mu       sync.Mutex
	buf      []byte
	maxBytes int64

	Truncated    bool
	DroppedBytes int64
}

func NewLimitedOutputBuffer(maxBytes int64) *LimitedOutputBuffer {
	return &LimitedOutputBuffer{maxBytes: max(0, maxBytes)}
}

func (b *LimitedOutputBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	keep := int(min(int64(len(p)), b.maxBytes-int64(len(b.buf))))
	if need := len(b.buf) + keep; need > cap(b.buf) {
		capacity := min(b.maxBytes, max(int64(need), 2*int64(cap(b.buf))))
		buf := make([]byte, len(b.buf), capacity)
		copy(buf, b.buf)
		b.buf = buf
	}
	b.buf = append(b.buf, p[:keep]...)
	if keep < len(p) {
		b.Truncated = true
		b.DroppedBytes += int64(len(p) - keep)
	}
	return len(p), nil
}

func (b *LimitedOutputBuffer) Snapshot() (data []byte, truncated bool, dropped int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	data = make([]byte, len(b.buf))
	copy(data, b.buf)
	return data, b.Truncated, b.DroppedBytes
}

func (b *LimitedOutputBuffer) Bytes() []byte {
	data, _, _ := b.Snapshot()
	return data
}

func (b *LimitedOutputBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

func (b *LimitedOutputBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.buf)
}

func (b *LimitedOutputBuffer) MaxBytes() int64 { return b.maxBytes }

const DefaultMaxCommandOutputBytes int64 = 4 << 20

// OutputLimits applies independently to each stream. Zero selects the default
// byte limit or, for Timeout, leaves the context's deadline unchanged.
type OutputLimits struct {
	MaxStdoutBytes int64
	MaxStderrBytes int64
	Timeout        time.Duration
}

type CommandOutputResult struct {
	Stdout             []byte `json:"stdout"`
	Stderr             []byte `json:"stderr"`
	StdoutTruncated    bool   `json:"stdoutTruncated"`
	StderrTruncated    bool   `json:"stderrTruncated"`
	StdoutDroppedBytes int64  `json:"stdoutDroppedBytes"`
	StderrDroppedBytes int64  `json:"stderrDroppedBytes"`
	ExitCode           int    `json:"exitCode"`
	TimedOut           bool   `json:"timedOut"`
}

type commandCapture struct {
	stdout, stderr *LimitedOutputBuffer
}

func newCommandCapture(limits OutputLimits) *commandCapture {
	if limits.MaxStdoutBytes == 0 {
		limits.MaxStdoutBytes = DefaultMaxCommandOutputBytes
	}
	if limits.MaxStderrBytes == 0 {
		limits.MaxStderrBytes = DefaultMaxCommandOutputBytes
	}
	return &commandCapture{NewLimitedOutputBuffer(limits.MaxStdoutBytes), NewLimitedOutputBuffer(limits.MaxStderrBytes)}
}

// Only after joining both readers: transfer the prefixes without another copy.
func (c *commandCapture) result(exitCode int, timedOut bool) *CommandOutputResult {
	return &CommandOutputResult{
		Stdout: c.stdout.buf, StdoutTruncated: c.stdout.Truncated, StdoutDroppedBytes: c.stdout.DroppedBytes,
		Stderr: c.stderr.buf, StderrTruncated: c.stderr.Truncated, StderrDroppedBytes: c.stderr.DroppedBytes,
		ExitCode: exitCode, TimedOut: timedOut,
	}
}

// RunCommandWithLimits runs an unstarted command and returns any output even on
// failure. ExitCode is -1 when the command did not exit normally.
func RunCommandWithLimits(ctx context.Context, cmd *exec.Cmd, limits OutputLimits) (*CommandOutputResult, error) {
	result := &CommandOutputResult{ExitCode: -1}
	switch {
	case ctx == nil:
		return result, errors.New("missing command context")
	case cmd == nil:
		return result, errors.New("missing command")
	case cmd.Process != nil:
		return result, errors.New("command already started")
	case limits.MaxStdoutBytes < 0 || limits.MaxStderrBytes < 0 || limits.Timeout < 0:
		return result, errors.New("negative command limit")
	}
	if limits.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, limits.Timeout)
		defer cancel()
	}
	if err := ctx.Err(); err != nil {
		result.TimedOut = errors.Is(err, context.DeadlineExceeded)
		return result, err
	}

	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	cmd.WaitDelay = 200 * time.Millisecond
	capture := newCommandCapture(limits)
	cmd.Stdout, cmd.Stderr = capture.stdout, capture.stderr
	if err := cmd.Start(); err != nil {
		result.TimedOut = errors.Is(err, context.DeadlineExceeded)
		return result, err
	}
	err := waitLimitedCommand(ctx, cmd)
	if err != nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	return capture.result(cmd.ProcessState.ExitCode(), errors.Is(err, context.DeadlineExceeded)), err
}

func waitLimitedCommand(ctx context.Context, cmd *exec.Cmd) error {
	if ctx.Done() == nil {
		return cmd.Wait()
	}
	// Observe exit without reaping: the PID must stay reserved until the
	// cancellation callback can no longer signal its process group.
	pid := cmd.Process.Pid
	kill := func() {
		if !(cmd.SysProcAttr.Setpgid || cmd.SysProcAttr.Setsid) || unix.Kill(-pid, unix.SIGKILL) != nil {
			_ = cmd.Process.Kill()
		}
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		kill()
		close(done)
	})
	var info unix.Siginfo
	var err error
	for {
		err = unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if err != unix.EINTR {
			break
		}
	}
	if !stop() {
		<-done
	} else if err == nil && ctx.Err() != nil {
		// A CommandContext may have killed just the leader first.
		kill()
	}
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return os.NewSyscallError("waitid", err)
	}
	return cmd.Wait()
}

// TarExtractLimits bounds archive entries, logical payload sizes, and nesting.
// Zero fields use the defaults in ExtractTarArchive.
type TarExtractLimits struct {
	MaxFiles      int
	MaxTotalBytes int64
	MaxFileBytes  int64
	MaxPathDepth  int
}

const tarDirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW

var (
	errTarLimit       = errors.New("tar extraction limit exceeded")
	errTarStreamLimit = fmt.Errorf("%w: stream exceeds byte limit", errTarLimit)
)

func (limits TarExtractLimits) withDefaults() (TarExtractLimits, error) {
	if limits.MaxFiles < 0 || limits.MaxTotalBytes < 0 || limits.MaxFileBytes < 0 || limits.MaxPathDepth < 0 {
		return TarExtractLimits{}, errors.New("negative tar limit")
	}
	if limits.MaxFiles == 0 {
		limits.MaxFiles = 4096
	}
	if limits.MaxTotalBytes == 0 {
		limits.MaxTotalBytes = 256 << 20
	}
	if limits.MaxFileBytes == 0 {
		limits.MaxFileBytes = 64 << 20
	}
	if limits.MaxPathDepth == 0 {
		limits.MaxPathDepth = 32
	}
	return limits, nil
}

func (limits TarExtractLimits) streamByteLimit() int64 {
	// Next consumes PAX and GNU metadata before returning a header. Bound
	// that work independently of the logical file sizes, without overflow.
	const perEntry, fixed = 64 << 10, 2 << 20
	if int64(limits.MaxFiles) > (math.MaxInt64-limits.MaxTotalBytes-fixed)/perEntry {
		return math.MaxInt64
	}
	return limits.MaxTotalBytes + int64(limits.MaxFiles)*perEntry + fixed
}

// ExtractTarArchive extracts regular files, directories and confined relative
// symlinks. Completed files are retained if a subsequent entry fails.
func ExtractTarArchive(r io.Reader, destDir string, limits TarExtractLimits) error {
	if r == nil || destDir == "" {
		return errors.New("missing tar reader or destination")
	}
	limits, err := limits.withDefaults()
	if err != nil {
		return err
	}
	return extractTarArchive(r, destDir, limits, nil)
}

func extractTarArchive(r io.Reader, destDir string, limits TarExtractLimits, owner *UserInfo) error {
	if owner != nil && os.Geteuid() != 0 {
		owner = nil
	}
	rootFD, err := openTarDestination(destDir, owner)
	if err != nil {
		return err
	}
	defer unix.Close(rootFD)

	raw := &io.LimitedReader{R: r, N: limits.streamByteLimit()}
	tr := tar.NewReader(tarRecords{raw})
	remaining := limits.MaxTotalBytes
	links := make(map[string]string)
	for count := 0; ; count++ {
		hdr, err := tr.Next()
		if raw.N == 0 {
			return errTarStreamLimit
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if count >= limits.MaxFiles {
			return fmt.Errorf("%w: too many tar entries", errTarLimit)
		}
		switch hdr.Typeflag {
		case tar.TypeReg, tar.TypeRegA, tar.TypeDir, tar.TypeSymlink:
		default:
			return fmt.Errorf("unsupported tar type %q", hdr.Typeflag)
		}
		for key := range hdr.PAXRecords {
			if strings.HasPrefix(key, "GNU.sparse.") {
				return errors.New("unsupported sparse tar entry")
			}
		}
		maxAllowed := min(limits.MaxFileBytes, remaining)
		if hdr.Size < 0 || hdr.Size > maxAllowed {
			return fmt.Errorf("%w: tar entry %q exceeds byte limit", errTarLimit, hdr.Name)
		}
		remaining -= hdr.Size
		name, err := tarEntryName(hdr, limits.MaxPathDepth)
		if err != nil {
			return fmt.Errorf("tar entry %q: %w", hdr.Name, err)
		}
		if name == "." {
			continue
		}
		if err := extractTarEntry(rootFD, name, hdr, tr, links, owner); err != nil {
			if raw.N == 0 {
				return errTarStreamLimit
			}
			return fmt.Errorf("extract %q: %w", name, err)
		}
	}
	// Tar readers stop at the end marker, before optional padding and
	// possibly before the gzip checksum. Consume the rest within the same
	// decompressed budget and reject anything but zero padding.
	if err := checkTarPadding(raw); err != nil {
		return err
	}

	// A later link can change the meaning of an earlier link's '..'. Check
	// the complete graph, including existing links, before publishing any.
	for name, target := range links {
		if err := checkTarLinkChain(rootFD, name, target, links); err != nil {
			return fmt.Errorf("tar symlink %q: %w", name, err)
		}
	}
	for name, target := range links {
		parent, leaf, err := openTarParent(rootFD, name, owner)
		if err != nil {
			return err
		}
		err = unix.Symlinkat(target, parent, leaf)
		if err == nil && owner != nil {
			err = chownTarSymlink(parent, leaf, owner)
		}
		if parent != rootFD {
			_ = unix.Close(parent)
		}
		if err != nil {
			return fmt.Errorf("symlink %q: %w", name, err)
		}
	}
	return nil
}

// tarRecords distinguishes a complete tar end marker from a request body
// that stops early, both of which archive/tar.Reader otherwise reports as EOF.
type tarRecords struct{ io.Reader }

func (r tarRecords) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func checkTarPadding(raw *io.LimitedReader) error {
	var buf [32 << 10]byte
	for {
		n, err := raw.Read(buf[:])
		if raw.N == 0 {
			return errTarStreamLimit
		}
		for _, b := range buf[:n] {
			if b != 0 {
				return errors.New("unexpected data after tar archive")
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func tarEntryName(hdr *tar.Header, maxDepth int) (string, error) {
	if hdr.Name == "" || strings.HasPrefix(hdr.Name, "/") || strings.ContainsAny(hdr.Name, "\x00\\") {
		return "", errors.New("invalid path")
	}
	depth := 0
	for part := range strings.SplitSeq(hdr.Name, "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			return "", errors.New("parent path segment")
		}
		depth++
		if depth > maxDepth {
			return "", errors.New("path too deep")
		}
	}
	if depth == 0 && hdr.Typeflag != tar.TypeDir {
		return "", errors.New("missing entry name")
	}
	if hdr.Typeflag == tar.TypeSymlink {
		link := hdr.Linkname
		if link == "" || len(link) >= unix.PathMax || strings.HasPrefix(link, "/") || strings.ContainsAny(link, "\x00\\") {
			return "", errors.New("invalid symlink target")
		}
		depth-- // Start in the link's parent, not at the link itself.
		for part := range strings.SplitSeq(link, "/") {
			switch part {
			case "", ".":
			case "..":
				depth--
				if depth < 0 {
					return "", errors.New("symlink escapes destination")
				}
			default:
				depth++
			}
		}
	}
	return path.Clean(hdr.Name), nil
}

func openTarDestination(dest string, owner *UserInfo) (int, error) {
	dest, err := filepath.Abs(dest)
	if err != nil {
		return -1, err
	}
	rootFD, err := unix.Open("/", tarDirFlags, 0)
	if err != nil || dest == "/" {
		return rootFD, err
	}
	defer unix.Close(rootFD)
	parent, leaf, err := openTarParent(rootFD, strings.TrimPrefix(dest, "/"), owner)
	if err != nil {
		return -1, err
	}
	if parent != rootFD {
		defer unix.Close(parent)
	}
	return openTarDirectory(parent, leaf, owner)
}

func openTarDirectory(parent int, name string, owner *UserInfo) (int, error) {
	fd, err := unix.Openat(parent, name, tarDirFlags, 0)
	if err != unix.ENOENT {
		return fd, err
	}
	mkdirErr := unix.Mkdirat(parent, name, 0o755)
	if mkdirErr != nil && mkdirErr != unix.EEXIST {
		return -1, mkdirErr
	}
	fd, err = unix.Openat(parent, name, tarDirFlags, 0)
	if err == nil && mkdirErr == nil && owner != nil {
		if err = unix.Fchown(fd, int(owner.UID), int(owner.GID)); err != nil {
			_ = unix.Close(fd)
			return -1, err
		}
	}
	return fd, err
}

// openTarParent returns either the borrowed rootFD or an owned directory FD.
func openTarParent(rootFD int, name string, owner *UserInfo) (int, string, error) {
	fd := rootFD
	for {
		part, rest, more := strings.Cut(name, "/")
		if !more {
			return fd, part, nil
		}
		next, err := openTarDirectory(fd, part, owner)
		if fd != rootFD {
			_ = unix.Close(fd)
		}
		if err != nil {
			return -1, "", err
		}
		fd, name = next, rest
	}
}

func extractTarEntry(rootFD int, name string, hdr *tar.Header, tr *tar.Reader, links map[string]string, owner *UserInfo) error {
	// Pending symlinks reserve their names just like on-disk symlinks.
	if len(links) != 0 {
		for p := name; p != "."; p = path.Dir(p) {
			if links[p] != "" {
				return unix.ELOOP
			}
		}
	}
	parent, leaf, err := openTarParent(rootFD, name, owner)
	if err != nil {
		return err
	}
	if parent != rootFD {
		defer unix.Close(parent)
	}
	perm := uint32(hdr.Mode & 0o777)
	if hdr.Typeflag == tar.TypeDir {
		if perm == 0 {
			perm = 0o755
		}
		fd, err := openTarDirectory(parent, leaf, owner)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return unix.Fchmod(fd, perm)
	}

	if hdr.Typeflag == tar.TypeSymlink {
		var st unix.Stat_t
		err := unix.Fstatat(parent, leaf, &st, unix.AT_SYMLINK_NOFOLLOW)
		switch err {
		case nil:
			return unix.EEXIST
		case unix.ENOENT:
			links[name] = hdr.Linkname
			return nil
		default:
			return err
		}
	}
	if perm == 0 {
		perm = 0o644
	}
	temp := ".cellglen-tar-" + rand.Text()
	fd, err := unix.Openat(parent, temp, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	_, err = io.CopyN(f, tr, hdr.Size)
	if err == nil && owner != nil {
		err = f.Chown(int(owner.UID), int(owner.GID))
	}
	if err == nil {
		err = f.Chmod(os.FileMode(perm))
	}
	if err == nil {
		err = setTarFileTimes(fd, hdr)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = publishTarFile(parent, temp, leaf)
	}
	if err != nil {
		_ = unix.Unlinkat(parent, temp, 0)
	}
	return err
}

func setTarFileTimes(fd int, hdr *tar.Header) error {
	var times [2]unix.Timespec
	for i, t := range [2]time.Time{hdr.AccessTime, hdr.ModTime} {
		if t.IsZero() {
			times[i].Nsec = unix.UTIME_OMIT
			continue
		}
		ts, err := unix.TimeToTimespec(t)
		if err != nil {
			return err
		}
		times[i] = ts
	}
	return unix.UtimesNanoAt(fd, "", times[:], unix.AT_EMPTY_PATH)
}

func publishTarFile(parent int, temp, leaf string) error {
	// Check the destination without opening a device or following a symlink.
	// Rename replaces the directory entry, never the inode behind a link.
	var st unix.Stat_t
	if err := unix.Fstatat(parent, leaf, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
			return errors.New("refusing to overwrite a special or multiply linked file")
		}
	} else if err != unix.ENOENT {
		return err
	}
	return unix.Renameat(parent, temp, parent, leaf)
}

func chownTarSymlink(parent int, leaf string, owner *UserInfo) error {
	fd, err := unix.Openat(parent, leaf, unix.O_PATH|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFLNK || st.Nlink != 1 {
		return errors.New("tar symlink was replaced")
	}
	return unix.Fchownat(fd, "", int(owner.UID), int(owner.GID), unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
}

func checkTarLinkChain(rootFD int, name, target string, links map[string]string) error {
	dir := path.Dir(name)
	var buf [unix.PathMax]byte
	followed := 1
	for target != "" {
		part, rest, _ := strings.Cut(target, "/")
		target = rest
		switch part {
		case "", ".":
			continue
		case "..":
			if dir == "." {
				return errors.New("symlink chain escapes destination")
			}
			dir = path.Dir(dir)
			continue
		}
		next := path.Join(dir, part)
		link := links[next]
		if link == "" {
			n, err := unix.Readlinkat(rootFD, next, buf[:])
			if err == unix.ENOENT || err == unix.EINVAL {
				dir = next // Missing (dangling) or not a symlink.
				continue
			}
			if err != nil {
				return err
			}
			if n == len(buf) || buf[0] == '/' {
				return errors.New("invalid existing symlink target")
			}
			link = string(buf[:n])
		}
		followed++
		if followed > 40 { // Linux's symlink traversal limit.
			return unix.ELOOP
		}
		// Expand before interpreting any '..' in the unconsumed suffix.
		target = link + "/" + target
	}
	return nil
}
