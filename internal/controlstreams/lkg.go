package controlstreams

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const MaxBytes = 2 << 20

func privateDir(dir string) (*os.File, error) {
	if !filepath.IsAbs(dir) || dir != filepath.Clean(dir) || dir == "/" {
		return nil, errors.New("invalid LKG directory")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0777 != 0700 {
		f.Close()
		return nil, errors.New("LKG requires owned private 0700 directory")
	}
	return f, nil
}

func LoadLKG(dir, name string, out any) error {
	if !filepath.IsLocal(name) || filepath.Base(name) != name {
		return errors.New("invalid LKG name")
	}
	d, err := privateDir(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	fd, err := unix.Openat(int(d.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) || st.Size > MaxBytes {
		return errors.New("invalid private LKG file")
	}
	r := io.LimitedReader{R: f, N: MaxBytes + 1}
	dec := json.NewDecoder(&r)
	if dec.Decode(out) != nil || dec.Decode(new(any)) != io.EOF || r.N <= 0 {
		return errors.New("invalid LKG contents")
	}
	return nil
}

// SaveLKG persists the complete revision before the caller exposes a new
// runtime pointer. Both the temporary file and rename are relative to the
// same pinned directory, even if the configured path is replaced.
func SaveLKG(dir, name string, v any) error {
	if !filepath.IsLocal(name) || filepath.Base(name) != name {
		return errors.New("invalid LKG name")
	}
	data, err := json.Marshal(v)
	if err != nil || len(data) > MaxBytes {
		return errors.New("invalid or oversized LKG")
	}
	d, err := privateDir(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	dfd := int(d.Fd())
	var st unix.Stat_t
	if err := unix.Fstatat(dfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) {
			return errors.New("unsafe LKG destination")
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return err
	}
	tmp := "." + name + ".tmp"
	if err := unix.Unlinkat(dfd, tmp, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	fd, err := unix.Openat(dfd, tmp, unix.O_CLOEXEC|unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer unix.Unlinkat(dfd, tmp, 0)
	f := os.NewFile(uintptr(fd), tmp)
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err = unix.Renameat(dfd, tmp, dfd, name); err != nil {
		return err
	}
	return d.Sync()
}
