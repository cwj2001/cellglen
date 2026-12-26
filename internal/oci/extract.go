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
	"slices"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"
)

const (
	// .wh.* names are reserved in OCI; archive entries cannot use this as a directory.
	layerScratch  = ".wh.cellglen-layer"
	layerMaxDepth = 128
	layerMaxPath  = 4095 // Linux PATH_MAX excludes the terminating NUL here.
	layerWindow   = 64 << 20
)

var (
	errLayerBytes = errors.New("OCI layer exceeds decompressed byte limit")
	errLayerFiles = errors.New("OCI image exceeds file count limit")
)

// An extractor owns the contents of one initially empty, private root. The
// root must not be modified concurrently and must be discarded on failure.
type extractor struct {
	root       *os.Root
	limits     Limits
	totalBytes int64
	files      int
	symlinks   map[string]string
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
	mode   os.FileMode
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
		}
		l.whiteouts = append(l.whiteouts, layerWhiteout{strings.TrimSuffix(parent, "/"), leaf})
		return nil
	}

	entry := layerEntry{name: name, kind: h.Typeflag, mode: os.FileMode(h.Mode) & os.ModePerm}
	if entry.kind != tar.TypeReg && entry.kind != tar.TypeGNUSparse && h.Size != 0 {
		return errors.New("non-regular entry has a data size")
	}
	switch entry.kind {
	case tar.TypeDir:
		if name == "." {
			return nil // The caller's root itself remains private.
		}
		if h.Mode&0o1000 != 0 {
			entry.mode |= os.ModeSticky
		}
		if l.explicitDirs == nil {
			l.explicitDirs = make(map[string]struct{})
		}
		l.explicitDirs[name] = struct{}{}
	case tar.TypeSymlink:
		if err := layerSymlinkTarget(name, h.Linkname); err != nil {
			return err
		}
		entry.target = h.Linkname
		if h.PAXRecords["linkpath"] != "" {
			entry.target = strings.Clone(entry.target)
		}
	case tar.TypeLink:
		entry.target, err = layerPath(h.Linkname)
		if err != nil || entry.target == "." || entry.target == name || strings.HasPrefix(entry.target, name+"/") || strings.HasSuffix(h.Linkname, "/") || strings.HasPrefix(path.Base(entry.target), ".wh.") {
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
		if err := l.stageFile(archive, entry.mode, buf); err != nil {
			return err
		}
		raw.remaining -= h.Size - (before - raw.remaining)
	case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
		return nil // Never materialize special files.
	default:
		return fmt.Errorf("unsupported tar entry type %q", h.Typeflag)
	}
	l.entries = append(l.entries, entry)
	return nil
}

func (l *layerChanges) stageFile(archive *tar.Reader, mode os.FileMode, buf []byte) error {
	if !l.staging {
		if err := l.root.Mkdir(layerScratch, 0o700); err != nil {
			return err
		}
		if err := l.root.Chmod(layerScratch, 0o700); err != nil {
			return err
		}
		l.staging = true
	}
	f, err := l.root.OpenFile(layerTempFile(len(l.entries)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	// Avoid File.ReadFrom's per-copy fallback buffer; reuse the layer buffer.
	_, err = io.CopyBuffer(struct{ io.Writer }{f}, layerContextReader{l.ctx, archive}, buf)
	if err == nil {
		err = f.Chmod(mode)
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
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
	parent, _ := path.Split(name)
	for part := range strings.SplitSeq(parent, "/") {
		if strings.HasPrefix(part, ".wh.") {
			return "", errors.New("whiteout path used as a directory")
		}
	}
	return name, nil
}

func layerSymlinkTarget(name, target string) error {
	if target == "" || len(target) > layerMaxPath || strings.HasPrefix(target, "/") || strings.ContainsAny(target, "\x00\\") {
		return errors.New("invalid symlink target")
	}
	depth := strings.Count(name, "/")
	for part := range strings.SplitSeq(target, "/") {
		switch part {
		case "", ".":
		case "..":
			depth--
			if depth < 0 {
				return errors.New("symlink escapes layer root")
			}
		default:
			depth++
		}
	}
	return nil
}

func (l *layerChanges) replay() error {
	if len(l.entries) == 0 && len(l.whiteouts) == 0 {
		return nil
	}
	// Apply lower-only deletions before replaying any additions. Ancestor
	// deletions run first so a nested whiteout never traverses a removed path.
	slices.SortFunc(l.whiteouts, func(a, b layerWhiteout) int { return strings.Compare(a.parent, b.parent) })
	l.dirs = make(map[string]os.FileMode)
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
	return l.restoreModes()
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
	if err := l.parents(e.name, true); err != nil {
		return err
	}
	if e.kind == tar.TypeDir {
		if err := l.directory(e.name, true, true); err != nil {
			return err
		}
		l.dirs[e.name] = e.mode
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
	}
	if err := l.remove(e.name); err != nil {
		return err
	}
	switch e.kind {
	case tar.TypeReg:
		return l.root.Rename(layerTempFile(i), e.name)
	case tar.TypeLink:
		return l.root.Link(e.target, e.name)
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
	} else if info.Mode()&os.ModeSymlink != 0 {
		delete(l.symlinks, name)
		l.linksChanged = true
	}
	return l.root.Remove(name)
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

func (l *layerChanges) restoreModes() error {
	var changed []string
	for name, mode := range l.dirs {
		if mode != os.ModeDir {
			changed = append(changed, name)
		}
	}
	slices.SortFunc(changed, func(a, b string) int { return strings.Compare(b, a) })
	for _, name := range changed { // Descendants must be restored before parents.
		if err := l.ctx.Err(); err != nil {
			return err
		}
		if err := l.root.Chmod(name, l.dirs[name]); err != nil {
			return err
		}
	}
	return nil
}

func (l *layerChanges) validateSymlinks() error {
	for name, target := range l.symlinks {
		if err := l.ctx.Err(); err != nil {
			return err
		}
		dir := path.Dir(name)
		followed := 1
		for target != "" {
			part, rest, _ := strings.Cut(target, "/")
			target = rest
			switch part {
			case "", ".":
				continue
			case "..":
				if dir == "." {
					return fmt.Errorf("symlink %q escapes layer root", name)
				}
				dir = path.Dir(dir)
				continue
			}
			next := part
			if dir != "." {
				next = dir + "/" + part
			}
			if len(next) > layerMaxPath {
				return fmt.Errorf("symlink %q resolves to an overlong path", name)
			}
			link, ok := l.symlinks[next]
			if !ok {
				dir = next
				continue
			}
			followed++
			if followed > 40 {
				return fmt.Errorf("symlink %q has a loop or too many hops", name)
			}
			// Expand links before processing '..' in the unresolved suffix.
			if target != "" {
				link += "/" + target
			}
			target = link
		}
	}
	return nil
}
