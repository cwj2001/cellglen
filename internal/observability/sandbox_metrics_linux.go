//go:build linux

package observability

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

type sandboxMetricsJSONL struct {
	mu         sync.Mutex
	refs       int
	dir        *os.File
	file       *os.File
	name       string
	maxBytes   int64
	maxBackups int
	line       bytes.Buffer
	closed     bool
}

func openSandboxMetricsJSONL(path string, maxBytes int64, maxBackups int) (_ *sandboxMetricsJSONL, resultErr error) {
	// Pin the directory without traversing a symlink, including in ancestors.
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	parent, name := filepath.Split(path)
	var st unix.Stat_t
	uid := uint32(os.Geteuid())
	if parent != "/" {
		for _, component := range strings.Split(strings.Trim(parent, "/"), "/") {
			if unix.Fstat(fd, &st) != nil || st.Uid != 0 && st.Uid != uid || st.Mode&0022 != 0 && st.Mode&unix.S_ISVTX == 0 {
				unix.Close(fd)
				return nil, errors.New("sandbox metrics requires trusted ancestor directory ownership and permissions")
			}
			next, openErr := unix.Openat(fd, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			unix.Close(fd)
			if openErr != nil {
				return nil, openErr
			}
			fd = next
		}
	}
	b := &sandboxMetricsJSONL{refs: 1, dir: os.NewFile(uintptr(fd), parent), name: name, maxBytes: maxBytes, maxBackups: maxBackups}
	defer func() {
		if resultErr != nil {
			_ = b.close()
		}
	}()
	if unix.Fstat(fd, &st) != nil || st.Mode&0777 != 0700 || st.Uid != uid {
		return nil, errors.New("sandbox metrics requires an owned private directory with mode 0700")
	}
	// Rotation spans multiple entries. Lock the directory for the sink's whole
	// lifetime so another local writer cannot invalidate the retention bound.
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, err
	}
	prefix := name + "."
	for {
		entries, err := b.dir.ReadDir(64)
		for _, entry := range entries {
			if entry.Name() == name {
				continue
			}
			suffix, ok := strings.CutPrefix(entry.Name(), prefix)
			if !ok || suffix == "" || suffix[0] == '0' || strings.IndexFunc(suffix, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
				return nil, errors.New("sandbox metrics requires a dedicated output directory")
			}
			index, parseErr := strconv.Atoi(suffix)
			if parseErr != nil || index > maxBackups {
				return nil, errors.New("existing sandbox metrics backup exceeds configured retention")
			}
			if _, err := b.stat(entry.Name()); err != nil {
				return nil, err
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	if err := b.open(false); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *sandboxMetricsJSONL) stat(name string) (unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(int(b.dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return st, err
	}
	return st, b.checkFile(st)
}

func (b *sandboxMetricsJSONL) checkFile(st unix.Stat_t) error {
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) {
		return errors.New("sandbox metrics output and backups must be private regular files without links")
	}
	if st.Size > b.maxBytes {
		return errors.New("existing sandbox metrics file exceeds configured maxBytes")
	}
	return nil
}

func (b *sandboxMetricsJSONL) open(exclusive bool) error {
	if _, err := b.stat(b.name); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	flags := unix.O_WRONLY | unix.O_CREAT | unix.O_APPEND | unix.O_NONBLOCK | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if exclusive {
		flags |= unix.O_EXCL
	}
	fd, err := unix.Openat(int(b.dir.Fd()), b.name, flags, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), b.name)
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	if err == nil {
		err = b.checkFile(st)
	}
	if err != nil {
		file.Close()
		return err
	}
	b.file = file
	return nil
}

func (b *sandboxMetricsJSONL) write(ctx context.Context, batch []SandboxMetricsSample) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return os.ErrClosed
	}
	enc := json.NewEncoder(&b.line)
	for i := range batch {
		if err := ctx.Err(); err != nil {
			return err
		}
		b.line.Reset()
		if err := enc.Encode(&batch[i]); err != nil {
			return err
		}
		lineBytes := int64(b.line.Len())
		if lineBytes > b.maxBytes {
			return errors.New("sandbox metrics record exceeds configured maxBytes")
		}
		if b.file == nil {
			// Rotation moved the active file aside but failed to create its replacement.
			if err := b.open(true); err != nil {
				return err
			}
		}
		named, err := b.stat(b.name)
		if err != nil {
			return err
		}
		var opened unix.Stat_t
		if err := unix.Fstat(int(b.file.Fd()), &opened); err != nil {
			return err
		}
		if err := b.checkFile(opened); err != nil {
			return err
		}
		if named.Ino != opened.Ino || named.Dev != opened.Dev {
			return errors.New("sandbox metrics active file was replaced")
		}
		size := opened.Size
		if lineBytes > b.maxBytes-size {
			if err := b.rotate(); err != nil {
				return err
			}
			size = 0
		}
		n, err := b.file.Write(b.line.Bytes())
		if err != nil {
			if n != 0 {
				err = errors.Join(err, b.file.Truncate(size))
			}
			return err
		}
	}
	return nil
}

func (b *sandboxMetricsJSONL) rotate() error {
	fd := int(b.dir.Fd())
	for i := 1; i <= b.maxBackups; i++ {
		if _, err := b.stat(b.name + "." + strconv.Itoa(i)); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
	}
	for i := b.maxBackups - 1; i > 0; i-- {
		old, next := b.name+"."+strconv.Itoa(i), b.name+"."+strconv.Itoa(i+1)
		if err := unix.Renameat(fd, old, fd, next); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
	}
	if err := unix.Renameat(fd, b.name, fd, b.name+".1"); err != nil {
		return err
	}
	err := b.file.Close()
	b.file = nil
	return errors.Join(err, b.open(true))
}

// A stricter policy must fit the existing files. Pin the exact validation
// result through commit: the old worker cannot append or rotate in between.
func (b *sandboxMetricsJSONL) prepareReload(maxBytes int64, maxBackups int) (func(), func(), error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, nil, os.ErrClosed
	}
	for i := 0; i <= b.maxBackups; i++ {
		name := b.name
		if i != 0 {
			name += "." + strconv.Itoa(i)
		}
		st, err := b.stat(name)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err == nil && (st.Size > maxBytes || i > maxBackups) {
			err = errors.New("existing sandbox metrics files exceed requested retention")
		}
		if err != nil {
			b.mu.Unlock()
			return nil, nil, err
		}
	}
	b.refs++
	return func() {
		b.maxBytes, b.maxBackups = maxBytes, maxBackups
		b.mu.Unlock()
	}, b.mu.Unlock, nil
}

func (b *sandboxMetricsJSONL) close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return os.ErrClosed
	}
	b.refs--
	if b.refs != 0 {
		return nil
	}
	b.closed = true
	var err error
	if b.file != nil {
		err = b.file.Close()
		b.file = nil
	}
	return errors.Join(err, b.dir.Close())
}
