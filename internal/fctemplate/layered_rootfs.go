package fctemplate

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
)

const (
	whiteoutPrefix = ".wh."
	opaqueMarker   = ".wh..wh..opq"
	opaqueXattr    = "trusted.overlay.opaque"
)

// DeltaStats counts template entries and the deletion markers emitted separately.
type DeltaStats struct {
	Added, Modified, Unchanged int
	Whiteouts, OpaqueDirs      int
}

type deltaEntry struct {
	name string
	info os.FileInfo
	link string
}

type deltaPlan struct {
	root    string
	entries []deltaEntry
	stats   DeltaStats
}

func (e deltaEntry) matches(ctx context.Context, src, base string, old os.FileInfo) (bool, error) {
	if old == nil || old.Mode() != e.info.Mode() {
		return false, nil
	}
	a, b := old.Sys().(*syscall.Stat_t), e.info.Sys().(*syscall.Stat_t)
	if a.Uid != b.Uid || a.Gid != b.Gid {
		return false, nil
	}
	if old.IsDir() {
		return true, nil
	}
	if old.Mode()&os.ModeSymlink != 0 {
		link, err := os.Readlink(base)
		return link == e.link, err
	}
	if old.Size() != e.info.Size() {
		return false, nil
	}
	if old.Size() == 0 || os.SameFile(old, e.info) {
		return true, nil
	}
	before, err := hashFile(ctx, base)
	if err != nil {
		return false, err
	}
	after, err := hashFile(ctx, src)
	return before == after, err
}

func layerOpaque(dir string) (bool, error) {
	var value [1]byte
	n, err := syscall.Getxattr(dir, opaqueXattr, value[:])
	switch err {
	case nil:
		return n == 1 && value[0] == 'y', nil
	case syscall.ENODATA, syscall.ENOTSUP, syscall.EPERM, syscall.EACCES:
		return false, nil
	default:
		return false, &os.PathError{Op: "getxattr", Path: dir, Err: err}
	}
}

func whiteoutName(name string, mode os.FileMode) (string, error) {
	target, ok := strings.CutPrefix(name, whiteoutPrefix)
	if !ok {
		return "", nil
	}
	if !mode.IsRegular() || target == "" || target == "." || target == ".." {
		return "", fmt.Errorf("invalid OCI marker %q", name)
	}
	return target, nil
}

func (p *deltaPlan) whiteout(dir, name string) {
	p.entries = append(p.entries, deltaEntry{name: filepath.Join(dir, whiteoutPrefix+name)})
	p.stats.Whiteouts++
}

func (p *deltaPlan) scan(ctx context.Context, base, rel string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dir := filepath.Join(p.root, rel)
	children, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	opaque, err := layerOpaque(dir)
	if err != nil {
		return err
	}
	opaque = opaque || slices.ContainsFunc(children, func(d os.DirEntry) bool { return d.Name() == opaqueMarker })
	var lower map[string]os.DirEntry
	if base != "" && !opaque {
		entries, err := os.ReadDir(base)
		if err != nil {
			return err
		}
		lower = make(map[string]os.DirEntry, len(entries))
		for _, d := range entries {
			lower[d.Name()] = d
		}
	}
	replaced := rel != "" && len(lower) != 0
	for _, d := range children {
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		name := d.Name()
		src := filepath.Join(dir, name)
		target, err := whiteoutName(name, info.Mode())
		if err != nil {
			return err
		}
		if target != "" {
			if name != opaqueMarker {
				p.whiteout(rel, target)
				delete(lower, target)
			}
			continue
		}
		old := lower[name]
		delete(lower, name)
		e := deltaEntry{name: filepath.Join(rel, name), info: info}
		switch {
		case info.Mode()&os.ModeCharDevice != 0 && info.Sys().(*syscall.Stat_t).Rdev == 0:
			p.whiteout(rel, name)
			continue
		case info.Mode()&os.ModeSymlink != 0:
			e.link, err = os.Readlink(src)
			if err != nil {
				return err
			}
		case !info.IsDir() && !info.Mode().IsRegular():
			return fmt.Errorf("unsupported layer entry %s", src)
		}
		var prior os.FileInfo
		var lowerPath string
		if old != nil {
			prior, err = old.Info()
			if err != nil {
				return err
			}
			lowerPath = filepath.Join(base, name)
		}
		same, err := e.matches(ctx, src, lowerPath, prior)
		if err != nil {
			return err
		}
		start := len(p.entries)
		if info.IsDir() {
			if prior == nil || !prior.IsDir() {
				lowerPath = ""
			} else {
				replaced = false
			}
			if err := p.scan(ctx, lowerPath, e.name); err != nil {
				return err
			}
		}
		switch {
		case same:
			replaced = false
			p.stats.Unchanged++
			if len(p.entries) == start {
				continue
			}
		case prior == nil:
			p.stats.Added++
		default:
			p.stats.Modified++
		}
		p.entries = append(p.entries, e)
	}
	if opaque || replaced {
		p.entries = append(p.entries, deltaEntry{name: filepath.Join(rel, opaqueMarker)})
		p.stats.OpaqueDirs++
	} else {
		for name := range lower {
			p.whiteout(rel, name)
		}
	}
	return nil
}

func copyDeltaData(ctx context.Context, path string, dst io.Writer) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(dst, contextReader{ctx, f})
	return err
}

func (e deltaEntry) write(ctx context.Context, root, dest string) error {
	path := filepath.Join(dest, e.name)
	if e.info == nil {
		return os.WriteFile(path, nil, 0600)
	}
	mode := e.info.Mode()
	if mode.IsRegular() {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		if err := errors.Join(copyDeltaData(ctx, filepath.Join(root, e.name), f), f.Close()); err != nil {
			return err
		}
	} else if mode&os.ModeSymlink != 0 {
		if err := os.Symlink(e.link, path); err != nil {
			return err
		}
	}
	st := e.info.Sys().(*syscall.Stat_t)
	if err := os.Lchown(path, int(st.Uid), int(st.Gid)); err != nil {
		return err
	}
	if mode&os.ModeSymlink != 0 {
		return nil
	}
	return os.Chmod(path, mode)
}

// BuildLayeredDelta compares a complete template tree with a base tree. The
// separate output directory must be empty or absent. Markers use OCI names.
func BuildLayeredDelta(ctx context.Context, baseDir, templateDir, deltaDir string) (DeltaStats, error) {
	if err := ctx.Err(); err != nil {
		return DeltaStats{}, err
	}
	if baseDir == "" {
		return DeltaStats{}, errors.New("missing base directory")
	}
	info, err := os.Lstat(deltaDir)
	if err == nil {
		if !info.IsDir() {
			return DeltaStats{}, errors.New("delta output is not a directory")
		}
		items, err := os.ReadDir(deltaDir)
		if err != nil {
			return DeltaStats{}, err
		}
		if len(items) != 0 {
			return DeltaStats{}, errors.New("delta directory must be empty")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return DeltaStats{}, err
	}
	p := deltaPlan{root: templateDir}
	if err := p.scan(ctx, baseDir, ""); err != nil {
		return DeltaStats{}, err
	}
	if info == nil {
		if err := os.MkdirAll(deltaDir, 0755); err != nil {
			return DeltaStats{}, err
		}
	}
	for i := len(p.entries) - 1; i >= 0; i-- {
		e := p.entries[i]
		if e.info != nil && e.info.IsDir() {
			if err := os.Mkdir(filepath.Join(deltaDir, e.name), 0700); err != nil {
				return DeltaStats{}, err
			}
		}
	}
	for _, e := range p.entries {
		if err := ctx.Err(); err != nil {
			return DeltaStats{}, err
		}
		if err := e.write(ctx, templateDir, deltaDir); err != nil {
			return DeltaStats{}, err
		}
	}
	return p.stats, nil
}

// ConvertDeltaToNative replaces OCI markers in place before building the guest
// ext4 image. It requires CAP_MKNOD and, for opaque directories, CAP_SYS_ADMIN.
// A failed marker stays in place; do not mount the layer until conversion succeeds.
func ConvertDeltaToNative(ctx context.Context, deltaDir string) error {
	return filepath.WalkDir(deltaDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if path == deltaDir {
			if !d.IsDir() {
				return errors.New("delta root is not a directory")
			}
			return nil
		}
		name, err := whiteoutName(d.Name(), d.Type())
		if err != nil || name == "" {
			return err
		}
		dir := filepath.Dir(path)
		if d.Name() == opaqueMarker {
			err = syscall.Setxattr(dir, opaqueXattr, []byte("y"), 0)
		} else {
			err = syscall.Mknod(filepath.Join(dir, name), syscall.S_IFCHR|0600, 0)
		}
		if err != nil {
			return fmt.Errorf("convert %s: %w", path, err)
		}
		return os.Remove(path)
	})
}

type deltaByteCount int64

func (n *deltaByteCount) Write(p []byte) (int, error) {
	*n += deltaByteCount(len(p))
	return len(p), nil
}

func (e deltaEntry) header() *tar.Header {
	h := &tar.Header{Name: e.name, Typeflag: tar.TypeReg, Mode: 0600}
	if e.info == nil {
		return h
	}
	st := e.info.Sys().(*syscall.Stat_t)
	h.Mode, h.Uid, h.Gid = int64(st.Mode&07777), int(st.Uid), int(st.Gid)
	switch {
	case e.info.IsDir():
		h.Typeflag = tar.TypeDir
	case e.info.Mode()&os.ModeSymlink != 0:
		h.Typeflag, h.Linkname = tar.TypeSymlink, e.link
	default:
		h.Size = e.info.Size()
	}
	return h
}

// WriteDeltaTar streams a sorted, timestamp-independent OCI tar, including
// canonical whiteouts for native devices and opaque directories.
func WriteDeltaTar(ctx context.Context, deltaDir string, w io.Writer) (string, int64, error) {
	p := deltaPlan{root: deltaDir}
	if err := p.scan(ctx, "", ""); err != nil {
		return "", 0, err
	}
	slices.SortFunc(p.entries, func(a, b deltaEntry) int { return strings.Compare(a.name, b.name) })
	var count deltaByteCount
	hash := sha256.New()
	tw := tar.NewWriter(io.MultiWriter(w, hash, &count))
	for _, e := range p.entries {
		if err := ctx.Err(); err != nil {
			return "", 0, err
		}
		h := e.header()
		if err := tw.WriteHeader(h); err != nil {
			return "", 0, err
		}
		if h.Size != 0 {
			if err := copyDeltaData(ctx, filepath.Join(deltaDir, e.name), tw); err != nil {
				return "", 0, err
			}
		}
	}
	if err := tw.Close(); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(hash.Sum(nil)), int64(count), nil
}

// OverlayLayout identifies the guest's ordered virtio-block devices.
const OverlayLayout = "vda-base-ro+vdb-delta-ro+vdc-upper-rw"

const layeredRootfsName = "layered-rootfs.json"

var layeredDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// LayeredRootfsManifest binds the immutable base to the canonical delta tar.
type LayeredRootfsManifest struct {
	BaseID        string `json:"base_id"`
	BaseSHA256    string `json:"base_sha256"`
	DeltaSHA256   string `json:"delta_sha256"`
	DeltaBytes    int64  `json:"delta_bytes"`
	OverlayLayout string `json:"overlay_layout"`
}

// Validate requires a content-addressed base and the supported disk layout.
func (m LayeredRootfsManifest) Validate() error {
	if m.BaseID != m.BaseSHA256 || !layeredDigest.MatchString(m.BaseID) || !layeredDigest.MatchString(m.DeltaSHA256) || m.DeltaBytes < 1 || m.OverlayLayout != OverlayLayout {
		return errors.New("invalid layered rootfs manifest")
	}
	return nil
}

// WriteLayeredRootfsManifest atomically publishes a validated manifest in dir.
func WriteLayeredRootfsManifest(dir string, m LayeredRootfsManifest) error {
	if err := m.Validate(); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	f, err := os.CreateTemp(dir, ".layered-rootfs-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = json.NewEncoder(f).Encode(m); err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), filepath.Join(dir, layeredRootfsName)); err != nil {
		return err
	}
	return d.Sync()
}

// ReadLayeredRootfsManifest decodes exactly one validated manifest from dir.
func ReadLayeredRootfsManifest(dir string) (LayeredRootfsManifest, error) {
	var m LayeredRootfsManifest
	f, err := os.OpenFile(filepath.Join(dir, layeredRootfsName), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return m, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return m, err
	}
	if dec.Decode(new(any)) != io.EOF {
		return m, errors.New("trailing data in layered rootfs manifest")
	}
	return m, m.Validate()
}

// LayeredDrive is a Firecracker virtio-block drive configuration.
type LayeredDrive struct {
	DriveID      string `json:"drive_id"`
	PathOnHost   string `json:"path_on_host"`
	IsRootDevice bool   `json:"is_root_device"`
	IsReadOnly   bool   `json:"is_read_only"`
}

// LayeredDrives returns vda, vdb and vdc in attachment order. The kernel
// command line, rather than Firecracker, selects the initial root device.
func LayeredDrives(basePath, deltaPath, upperPath string) []LayeredDrive {
	return []LayeredDrive{
		{DriveID: "rootfs-base", PathOnHost: basePath, IsReadOnly: true},
		{DriveID: "delta", PathOnHost: deltaPath, IsReadOnly: true},
		{DriveID: "upper", PathOnHost: upperPath},
	}
}

// LayeredBootArgs tells guest init to mount lowerdir=/delta:/base (delta above
// base), upperdir=/upper/upper and workdir=/upper/work on the writable disk.
func LayeredBootArgs() string {
	return "root=/dev/vda ro rootfstype=ext4 cellglen.overlay=1 cellglen.lower=/dev/vdb:/dev/vda cellglen.upper=/dev/vdc"
}
