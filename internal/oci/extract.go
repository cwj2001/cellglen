// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	// .wh.* names are reserved in OCI; archive entries cannot use this as a directory.
	layerScratch        = ".wh.cellglen-layer"
	layerMaxDepth       = 128
	layerMaxPath        = 4095 // Linux PATH_MAX excludes the terminating NUL here.
	layerMaxSymlinkHops = 40
	layerWindow         = 64 << 20
)

var (
	errLayerBytes = errors.New("OCI layer exceeds decompressed byte limit")
	errLayerFiles = errors.New("OCI image exceeds file count limit")
)

// An extractor owns the contents of one initially empty, private root. The
// root must not be modified concurrently and must be discarded on failure.
type extractor struct {
	root            *os.Root
	limits          Limits
	stagingReadable bool
	totalBytes      int64
	files           int
	symlinks        map[string]string
	ownership       map[string]layerOwnership
	dirTimes        map[string]time.Time
}

type layerOwnership struct {
	uid, gid uint32
	mode     os.FileMode
}

// ownershipManifest describes the published rootfs, including the runtime
// spec added by the caller. It records guest metadata without host chowns.
func (e *extractor) ownershipManifest() []FileOwnership {
	manifest := make([]FileOwnership, 0, len(e.ownership)+2)
	if _, explicit := e.ownership["."]; !explicit {
		manifest = append(manifest, FileOwnership{Path: ".", Mode: 0o755})
	}
	manifest = append(manifest, FileOwnership{Path: RuntimeSpecFile, Mode: runtimeSpecMode})
	for name, owner := range e.ownership {
		manifest = append(manifest, FileOwnership{Path: name, UID: owner.uid, GID: owner.gid, Mode: owner.mode})
	}
	slices.SortFunc(manifest, func(a, b FileOwnership) int { return strings.Compare(a.Path, b.Path) })
	return manifest
}

func (e *extractor) rootMode() os.FileMode {
	if owner, explicit := e.ownership["."]; e.stagingReadable && explicit {
		return owner.mode | 0o700
	}
	return 0o755
}

func (e *extractor) restoreRootModTime() error {
	if mtime, ok := e.dirTimes["."]; ok {
		return e.root.Chtimes(".", mtime, mtime)
	}
	return nil
}

func (e *extractor) apply(ctx context.Context, blob io.Reader, mediaType string) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	defer func() {
		// Codecs may report truncation instead of the input's cancellation.
		if ctxErr := ctx.Err(); ctxErr != nil {
			err = ctxErr
		}
	}()
	budget := min(e.limits.MaxLayerBytes, e.limits.MaxTotalBytes-e.totalBytes)
	var decoded io.Reader = layerContextReader{ctx, blob}
	switch mediaType {
	case layerTar, dockerLayerTar:
	case layerGzip, dockerLayerGzip:
		gz, err := gzip.NewReader(decoded)
		if err != nil {
			return err
		}
		defer gz.Close()
		decoded = gz
	case layerZstd:
		zr, err := zstd.NewReader(decoded, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(layerWindow), zstd.WithDecoderMaxMemory(layerWindow))
		if err != nil {
			return err
		}
		defer zr.Close()
		decoded = zr
	default:
		return fmt.Errorf("unsupported layer media type %q", mediaType)
	}

	raw := &layerByteReader{r: layerContextReader{ctx, decoded}, remaining: budget}
	l := layerChanges{extractor: e, ctx: ctx}
	if err := l.read(raw); err != nil {
		return err
	}
	if err := l.replay(); err != nil {
		return err
	}
	e.totalBytes += budget - raw.remaining
	return nil
}

type layerContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r layerContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

type layerByteReader struct {
	r         io.Reader
	remaining int64
	err       error
}

func (r *layerByteReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.err != nil {
		return 0, r.err
	}
	if r.remaining == 0 {
		// Probe for EOF instead of treating a stream exactly at the limit as an error.
		n, err := r.r.Read(p[:1])
		if n != 0 {
			err = errLayerBytes
		}
		r.err = err
		return 0, err
	}
	n, err := r.r.Read(p[:min(int64(len(p)), r.remaining)])
	r.remaining -= int64(n)
	r.err = err
	return n, err
}

// archive/tar also returns EOF for missing end blocks. Require the actual two
// zero blocks, then read through any padding and the decoder checksum to EOF.
type layerTarRecords struct{ io.Reader }

func (r layerTarRecords) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

type layerEntry struct {
	name   string
	target string
	kind   byte
	owner  layerOwnership
	mtime  time.Time
}

type layerWhiteout struct {
	parent string
	leaf   string // Empty for an opaque whiteout.
}

type layerChanges struct {
	*extractor
	ctx          context.Context
	entries      []layerEntry
	whiteouts    []layerWhiteout
	explicitDirs map[string]struct{}
	// Existing checked directories need not be visited again during replay.
	// os.ModeDir marks a directory whose mode does not need restoration.
	dirs         map[string]os.FileMode
	staging      bool
	linksChanged bool
}

func (l *layerChanges) countFile() error {
	if l.files >= l.limits.MaxFiles {
		return errLayerFiles
	}
	l.files++
	return nil
}

func (l *layerChanges) read(raw *layerByteReader) error {
	archive := tar.NewReader(layerTarRecords{raw})
	var buf [32 << 10]byte
	for {
		h, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read layer tar: %w", err)
		}
		if h.Typeflag == tar.TypeXGlobalHeader {
			continue // Metadata is byte-bounded; no global attributes are applied.
		}
		if err := l.countFile(); err != nil {
			return err
		}
		if err := l.readEntry(raw, archive, h, buf[:]); err != nil {
			return fmt.Errorf("layer entry %q: %w", h.Name, err)
		}
	}

	var nonzero bool
	for {
		n, err := raw.Read(buf[:])
		if !nonzero {
			for _, b := range buf[:n] {
				if b != 0 {
					nonzero = true
					break
				}
			}
		}
		if err == io.EOF {
			if nonzero {
				return errors.New("unexpected data after layer tar")
			}
			return l.ctx.Err()
		}
		if err != nil {
			return fmt.Errorf("drain layer tar: %w", err)
		}
	}
}

func (l *layerChanges) readEntry(raw *layerByteReader, archive *tar.Reader, h *tar.Header, buf []byte) error {
	name, err := layerPath(h.Name)
	if err != nil {
		return err
	}
	if h.PAXRecords["path"] != "" || h.PAXRecords["GNU.sparse.name"] != "" {
		// Paths parsed from PAX can otherwise retain the entire metadata block.
		name = strings.Clone(name)
	}
	if h.Typeflag != tar.TypeDir && (name == "." || strings.HasSuffix(h.Name, "/")) {
		return errors.New("invalid non-directory path")
	}
	uid, err := layerID(h.Uid, h.PAXRecords["uid"])
	if err != nil {
		return fmt.Errorf("invalid UID: %w", err)
	}
	gid, err := layerID(h.Gid, h.PAXRecords["gid"])
	if err != nil {
		return fmt.Errorf("invalid GID: %w", err)
	}
	parent, leaf := path.Split(name)
	if strings.HasPrefix(leaf, ".wh.") {
		if h.Typeflag != tar.TypeReg || h.Size != 0 {
			return errors.New("whiteout must be an empty regular file")
		}
		leaf = strings.TrimPrefix(leaf, ".wh.")
		if leaf == ".wh..opq" {
			leaf = ""
		} else if leaf == "" || leaf == "." || leaf == ".." || strings.HasPrefix(leaf, ".wh.") {
			return errors.New("invalid whiteout target")
		} else if parent == "" && reservedLayerPath(leaf) {
			return errors.New("whiteout targets a reserved rootfs path")
		}
		l.whiteouts = append(l.whiteouts, layerWhiteout{strings.TrimSuffix(parent, "/"), leaf})
		return nil
	}

	entry := layerEntry{
		name:  name,
		kind:  h.Typeflag,
		owner: layerOwnership{uid: uid, gid: gid, mode: os.FileMode(h.Mode).Perm()},
	}
	if entry.kind != tar.TypeReg && entry.kind != tar.TypeGNUSparse && h.Size != 0 {
		return errors.New("non-regular entry has a data size")
	}
	switch entry.kind {
	case tar.TypeDir:
		entry.mtime = h.ModTime
		if h.Mode&0o1000 != 0 {
			entry.owner.mode |= os.ModeSticky
		}
		if name != "." {
			if l.explicitDirs == nil {
				l.explicitDirs = make(map[string]struct{})
			}
			l.explicitDirs[name] = struct{}{}
		}
	case tar.TypeSymlink:
		entry.target, err = layerSymlinkTarget(name, h.Linkname)
		if err != nil {
			return err
		}
		if h.PAXRecords["linkpath"] != "" && entry.target == h.Linkname {
			entry.target = strings.Clone(entry.target)
		}
	case tar.TypeLink:
		entry.target, err = layerPath(h.Linkname)
		if err != nil {
			return fmt.Errorf("invalid hardlink target: %w", err)
		}
		if entry.target == "." || entry.target == name || strings.HasPrefix(entry.target, name+"/") || strings.HasSuffix(h.Linkname, "/") || strings.HasPrefix(path.Base(entry.target), ".wh.") {
			return errors.New("invalid hardlink target")
		}
		if h.PAXRecords["linkpath"] != "" {
			entry.target = strings.Clone(entry.target)
		}
	case tar.TypeReg, tar.TypeGNUSparse:
		entry.kind = tar.TypeReg
		if h.Size < 0 || h.Size > raw.remaining {
			return errLayerBytes
		}
		// Copy the logical data rather than using an optimized sparse-file seek:
		// all logically expanded bytes, including holes, must fit the budget.
		before := raw.remaining
		if err := l.stageFile(archive, entry.owner.mode, h.ModTime, buf); err != nil {
			return err
		}
		raw.remaining -= h.Size - (before - raw.remaining)
	case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
		// Replay only the removal of any old node at this path.
	default:
		return fmt.Errorf("unsupported tar entry type %q", h.Typeflag)
	}
	l.entries = append(l.entries, entry)
	return nil
}

func layerID(id int, pax string) (uint32, error) {
	n := int64(id)
	if pax != "" {
		// archive/tar casts the parsed PAX value to int. Validate the
		// original number rather than relying on that conversion.
		var err error
		n, err = strconv.ParseInt(pax, 10, 64)
		if err != nil {
			return 0, err
		}
	}
	if n < 0 || n >= 1<<32-1 {
		return 0, errors.New("out of range")
	}
	return uint32(n), nil
}

func (l *layerChanges) stageFile(archive *tar.Reader, mode os.FileMode, mtime time.Time, buf []byte) error {
	if !l.staging {
		if err := l.root.Mkdir(layerScratch, 0o700); err != nil {
			return err
		}
		if err := l.root.Chmod(layerScratch, 0o700); err != nil {
			return err
		}
		l.staging = true
	}
	name := layerTempFile(len(l.entries))
	f, err := l.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	// Avoid File.ReadFrom's per-copy fallback buffer; reuse the layer buffer.
	_, err = io.CopyBuffer(struct{ io.Writer }{f}, layerContextReader{l.ctx, archive}, buf)
	if err == nil {
		if l.stagingReadable {
			mode |= 0o400
		}
		err = f.Chmod(mode)
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	// Update the newly created regular file while it is still in scratch.
	return l.root.Chtimes(name, mtime, mtime)
}

func layerTempFile(i int) string { return layerScratch + "/" + strconv.Itoa(i) }

func layerPath(name string) (string, error) {
	if name == "" || len(name) > layerMaxPath || strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\x00\\") {
		return "", errors.New("invalid archive path")
	}
	depth := 0
	for part := range strings.SplitSeq(name, "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			return "", errors.New("parent traversal in archive path")
		}
		depth++
		if depth > layerMaxDepth {
			return "", errors.New("archive path too deep")
		}
	}
	name = path.Clean(name)
	if reservedLayerPath(name) {
		return "", errors.New("reserved rootfs path")
	}
	parent, _ := path.Split(name)
	for part := range strings.SplitSeq(parent, "/") {
		if strings.HasPrefix(part, ".wh.") {
			return "", errors.New("whiteout path used as a directory")
		}
	}
	return name, nil
}

func reservedLayerPath(name string) bool {
	first, _, _ := strings.Cut(name, "/")
	return first == RuntimeSpecFile || first == OwnershipFile || first == EnvdInitFile
}

func layerSymlinkTarget(name, target string) (string, error) {
	if target == "" || len(target) > layerMaxPath || strings.ContainsAny(target, "\x00\\") {
		return "", errors.New("invalid symlink target")
	}
	if strings.HasPrefix(target, "/") {
		// Clean in guest-root coordinates (so '..' clamps at '/') and
		// encode the result relative to the link's real parent directory.
		var err error
		target, err = filepath.Rel("/"+path.Dir(name), path.Clean("/"+target))
		if err != nil || len(target) > layerMaxPath {
			return "", errors.New("invalid rebased symlink target")
		}
	}
	depth := strings.Count(name, "/")
	for part := range strings.SplitSeq(target, "/") {
		switch part {
		case "", ".":
		case "..":
			depth--
			if depth < 0 {
				return "", errors.New("symlink escapes layer root")
			}
		default:
			depth++
		}
	}
	return target, nil
}

func (l *layerChanges) replay() error {
	if len(l.entries) == 0 && len(l.whiteouts) == 0 {
		return nil
	}
	// Apply lower-only deletions before replaying any additions. Ancestor
	// deletions run first so a nested whiteout never traverses a removed path.
	slices.SortFunc(l.whiteouts, func(a, b layerWhiteout) int { return strings.Compare(a.parent, b.parent) })
	l.dirs = make(map[string]os.FileMode)
	if l.ownership == nil {
		l.ownership = make(map[string]layerOwnership)
	}
	for _, w := range l.whiteouts {
		if err := l.whiteout(w); err != nil {
			return fmt.Errorf("whiteout %q: %w", path.Join(w.parent, w.leaf), err)
		}
	}
	for _, w := range l.whiteouts {
		if w.leaf == "" && w.parent != "" {
			if err := l.parents(w.parent, true); err != nil {
				return err
			}
			if err := l.directory(w.parent, true, true); err != nil {
				return err
			}
		}
	}
	for i, entry := range l.entries {
		if err := l.install(i, entry); err != nil {
			return fmt.Errorf("extract %q: %w", entry.name, err)
		}
	}
	if l.staging {
		if err := l.root.Remove(layerScratch); err != nil {
			return err
		}
	}
	// A link from a previous layer can be altered by the creation or removal
	// of another link along its route, so validate the entire surviving graph.
	if l.linksChanged {
		if err := l.validateSymlinks(); err != nil {
			return err
		}
	}
	if err := l.restoreDirectories(); err != nil {
		return err
	}
	return l.restoreRootModTime()
}

func (l *layerChanges) whiteout(w layerWhiteout) error {
	name := w.leaf
	if w.parent != "" {
		name = path.Join(w.parent, w.leaf)
	}
	if name == "" { // Opaque marker at the root.
		name = "."
	}
	if err := l.parents(name, false); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if w.leaf != "" {
		return l.remove(name)
	}
	info, err := l.root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) || (err == nil && !info.IsDir()) {
		return nil // No lower children; the directory is installed after all whiteouts.
	}
	if err != nil {
		return err
	}
	if name != "." {
		if err := l.directory(name, false, false); err != nil {
			return err
		}
	}
	return l.removeChildren(name)
}

func (l *layerChanges) install(i int, e layerEntry) error {
	switch e.kind {
	case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
		if err := l.parents(e.name, false); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		return l.remove(e.name)
	}
	if err := l.parents(e.name, true); err != nil {
		return err
	}
	if e.kind == tar.TypeDir {
		// The staging root remains private; only its guest ownership and
		// mode are recorded here.
		if e.name != "." {
			if err := l.directory(e.name, true, true); err != nil {
				return err
			}
			mode := e.owner.mode
			if l.stagingReadable {
				mode |= 0o700
			}
			l.dirs[e.name] = mode
		}
		if l.dirTimes == nil {
			l.dirTimes = make(map[string]time.Time)
		}
		l.dirTimes[e.name] = e.mtime
		l.ownership[e.name] = e.owner
		return nil
	}
	if e.kind == tar.TypeLink {
		if err := l.parents(e.target, false); err != nil {
			return err
		}
		info, err := l.root.Lstat(e.target)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New("hardlink target is not a regular file")
		}
		e.owner = l.ownership[e.target]
	}
	if err := l.remove(e.name); err != nil {
		return err
	}
	switch e.kind {
	case tar.TypeReg:
		if err := l.root.Rename(layerTempFile(i), e.name); err != nil {
			return err
		}
	case tar.TypeLink:
		if err := l.root.Link(e.target, e.name); err != nil {
			return err
		}
	case tar.TypeSymlink:
		if err := l.root.Symlink(e.target, e.name); err != nil {
			return err
		}
		if l.symlinks == nil {
			l.symlinks = make(map[string]string)
		}
		l.symlinks[e.name] = e.target
		l.linksChanged = true
	}
	l.ownership[e.name] = e.owner
	return nil
}

func (l *layerChanges) parents(name string, create bool) error {
	if err := l.ctx.Err(); err != nil {
		return err
	}
	for i := range len(name) {
		if name[i] == '/' {
			if err := l.directory(name[:i], create, false); err != nil {
				return err
			}
		}
	}
	return nil
}

// Each component is Lstat'ed only after its ancestors have been checked as
// plain directories. os.Root provides a second, independent containment check.
func (l *layerChanges) directory(name string, create, replace bool) error {
	if _, known := l.dirs[name]; known {
		return nil
	}
	info, err := l.root.Lstat(name)
	if err == nil && info.IsDir() {
		mode := info.Mode() & (os.ModePerm | os.ModeSticky)
		if mode&0o700 == 0o700 {
			l.dirs[name] = os.ModeDir
			return nil
		}
		if err := l.root.Chmod(name, mode|0o700); err != nil {
			return err
		}
		l.dirs[name] = mode
		return nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		if !replace {
			if !create && info.Mode()&os.ModeSymlink == 0 {
				return os.ErrNotExist
			}
			return fmt.Errorf("layer ancestor %q is not a plain directory", name)
		}
		if err := l.remove(name); err != nil {
			return err
		}
	}
	if !create {
		return err
	}
	if _, explicit := l.explicitDirs[name]; !explicit {
		if err := l.countFile(); err != nil {
			return err
		}
	}
	if err := l.root.Mkdir(name, 0o700); err != nil {
		return err
	}
	if err := l.root.Chmod(name, 0o700); err != nil {
		return err
	}
	l.dirs[name] = 0o755
	l.ownership[name] = layerOwnership{mode: 0o755}
	return nil
}

func (l *layerChanges) remove(name string) error {
	if err := l.ctx.Err(); err != nil {
		return err
	}
	info, err := l.root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.IsDir() {
		if err := l.directory(name, false, false); err != nil {
			return err
		}
		if err := l.removeChildren(name); err != nil {
			return err
		}
		delete(l.dirs, name)
		delete(l.dirTimes, name)
	} else if info.Mode()&os.ModeSymlink != 0 {
		delete(l.symlinks, name)
		l.linksChanged = true
	}
	if err := l.root.Remove(name); err != nil {
		return err
	}
	delete(l.ownership, name)
	return nil
}

func (l *layerChanges) removeChildren(name string) error {
	dir, err := l.root.Open(name)
	if err != nil {
		return err
	}
	defer dir.Close()
	for {
		entries, err := dir.ReadDir(128)
		for _, e := range entries {
			if name == "." && e.Name() == layerScratch && l.staging {
				continue
			}
			if err := l.remove(path.Join(name, e.Name())); err != nil {
				return err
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

func (l *layerChanges) restoreDirectories() error {
	var changed []string
	for name, mode := range l.dirs {
		if _, timed := l.dirTimes[name]; timed || mode != os.ModeDir {
			changed = append(changed, name)
		}
	}
	slices.SortFunc(changed, func(a, b string) int { return strings.Compare(b, a) })
	for _, name := range changed { // Descendants must be restored before parents.
		if err := l.ctx.Err(); err != nil {
			return err
		}
		// The cache contains only checked plain directories and removal
		// invalidates it before any replacement. No symlinks are followed.
		if mtime, ok := l.dirTimes[name]; ok {
			if err := l.root.Chtimes(name, mtime, mtime); err != nil {
				return err
			}
		}
		if mode := l.dirs[name]; mode != os.ModeDir {
			if err := l.root.Chmod(name, mode); err != nil {
				return err
			}
		}
	}
	return nil
}

// A missing cache entry is unseen, zero hops is visiting, and positive hops
// is resolved. A resolved entry counts every traversal, including reuse.
type layerLinkResolution struct {
	path string
	hops int
}

func (l *layerChanges) validateSymlinks() error {
	if len(l.symlinks) == 0 {
		return nil
	}
	cache := make(map[string]layerLinkResolution, len(l.symlinks))
	for name, target := range l.symlinks {
		if _, err := l.resolveSymlink(cache, name, target, 1); err != nil {
			return err
		}
	}
	return nil
}

func (l *layerChanges) resolveSymlink(cache map[string]layerLinkResolution, name, target string, depth int) (layerLinkResolution, error) {
	if err := l.ctx.Err(); err != nil {
		return layerLinkResolution{}, err
	}
	// Bound recursion even before any traversal counts have been memoized.
	if depth > layerMaxSymlinkHops {
		return layerLinkResolution{}, fmt.Errorf("symlink %q has too many hops", name)
	}
	if result, ok := cache[name]; ok {
		if result.hops == 0 {
			return layerLinkResolution{}, fmt.Errorf("symlink %q has a loop", name)
		}
		return result, nil
	}
	cache[name] = layerLinkResolution{}
	result := layerLinkResolution{path: path.Dir(name), hops: 1}
	for part := range strings.SplitSeq(target, "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			if result.path == "." {
				return layerLinkResolution{}, fmt.Errorf("symlink %q escapes layer root", name)
			}
			result.path = path.Dir(result.path)
			continue
		}
		next := part
		if result.path != "." {
			next = result.path + "/" + part
		}
		if len(next) > layerMaxPath {
			return layerLinkResolution{}, fmt.Errorf("symlink %q resolves to an overlong path", name)
		}
		link, ok := l.symlinks[next]
		if !ok {
			result.path = next
			continue
		}
		// Resolve the link before applying any '..' in this target's suffix.
		child, err := l.resolveSymlink(cache, next, link, depth+1)
		if err != nil {
			return layerLinkResolution{}, err
		}
		result.hops += child.hops
		if result.hops > layerMaxSymlinkHops {
			return layerLinkResolution{}, fmt.Errorf("symlink %q has too many hops", name)
		}
		result.path = child.path
	}
	cache[name] = result
	return result, nil
}
