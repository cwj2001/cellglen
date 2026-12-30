package nodeagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os"
	"strings"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/worker"
	"golang.org/x/sys/unix"
)

const rangePublishChunkSize = 1 << 20

var (
	rangeCompanionSem     = make(chan struct{}, 2)
	errRangeArchiveFormat = errors.New("unsupported archive format for range publication")
)

func rangeChunkFileBound(memBytes int64) (int64, error) {
	if memBytes <= 0 {
		return 0, checkpointstore.ErrInvalid
	}
	count := (memBytes-1)/rangePublishChunkSize + 1
	if count > math.MaxUint32 {
		return 0, checkpointstore.ErrInvalid
	}
	// The encoder uses raw bytes when compression grows, and never adds gaps.
	tail := count*(checkpointstore.RangeChunkIndexEntrySize+sha256.Size) + checkpointstore.RangeChunkFooterSize
	if memBytes > math.MaxInt64-tail {
		return 0, checkpointstore.ErrInvalid
	}
	return memBytes + tail, nil
}

func rangeMetaScratchLimit(maxArchiveBytes, archiveBytes int64) int64 {
	if archiveBytes <= 0 {
		return maxArchiveBytes
	}
	overhead := archiveBytes/4 + (16 << 20)
	if archiveBytes >= maxArchiveBytes-overhead {
		return maxArchiveBytes
	}
	return min(maxArchiveBytes, max(archiveBytes+overhead, 64<<20))
}

func (a *Agent) newRangeScratch(ctx context.Context, dirs int64, files ...int64) (string, func(), error) {
	block := int64(checkpointstore.SparsePageSize)
	if a.resources.DiskQuotaEnabled() {
		var fs unix.Statfs_t
		if err := unix.Statfs(a.cfg.StateDir, &fs); err != nil {
			return "", nil, err
		}
		block = max(block, int64(fs.Bsize), int64(fs.Frsize))
	}
	if dirs > math.MaxInt64/block {
		return "", nil, checkpointstore.ErrInvalid
	}
	size := dirs * block
	for _, file := range files {
		if file <= 0 {
			return "", nil, checkpointstore.ErrInvalid
		}
		blocks := (file-1)/block + 1
		if blocks > (math.MaxInt64-size)/block {
			return "", nil, checkpointstore.ErrInvalid
		}
		size += blocks * block
	}
	dir, _, cleanup, err := a.newCheckpointScratch(ctx, rangeScratchDirPrefix, rangeScratchPrefix, size, dirs+int64(len(files)))
	return dir, cleanup, err
}

type rangeMetadataWriter struct {
	out       io.Writer
	remaining int64
}

func (w *rangeMetadataWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.remaining {
		return 0, checkpointstore.ErrInvalid
	}
	n, err := w.out.Write(p)
	w.remaining -= int64(n)
	return n, err
}

func createUnlinkedTempFile(dir, pattern string) (*os.File, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return nil, err
	}
	if err := os.Remove(f.Name()); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

type rangePublishCompanions struct {
	ref                    checkpointstore.RangeRestoreRef
	meta, baseMeta, chunks *os.File
	cleanup, cleanupBase   func()
}

func (c *rangePublishCompanions) close() {
	for _, file := range []*os.File{c.meta, c.baseMeta, c.chunks} {
		if file != nil {
			file.Close()
		}
	}
	if c.cleanupBase != nil {
		c.cleanupBase()
	}
	if c.cleanup != nil {
		c.cleanup()
	}
	<-rangeCompanionSem
}

func (a *Agent) prepareRangeCompanions(ctx context.Context, backend checkpointBackend, record *checkpointPublication, template *stagedTemplateBase) (_ *rangePublishCompanions, err error) {
	select {
	case rangeCompanionSem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	c := &rangePublishCompanions{}
	defer func() {
		if err != nil {
			c.close()
		}
	}()

	spec := &record.Captured.Spec
	src, err := openRangeSource(record.ArchivePath)
	if err != nil {
		return nil, err
	}
	defer src.Close()

	magic := checkpointstore.ArchiveMagicFull
	if record.Parent != nil {
		magic = checkpointstore.ArchiveMagicDiff
	}
	var header [8]byte
	n, err := src.ReadAt(header[:], 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	format := string(header[:n])
	if !strings.HasPrefix(format, "FCSPRS") && !strings.HasPrefix(format, "FCSDF") {
		return nil, errRangeArchiveFormat
	}
	if format != magic || spec.Runtime.MemoryMB <= 0 || int64(spec.Runtime.MemoryMB) > math.MaxInt64>>20 {
		return nil, checkpointstore.ErrCorrupt
	}
	memBytes := int64(spec.Runtime.MemoryMB) << 20
	rangeBytes, err := rangeChunkFileBound(memBytes)
	if err != nil {
		return nil, err
	}
	maxArchiveBytes := a.cfg.CheckpointStore.MaxArchiveBytes
	var metaBytes int64
	if ref := spec.RangeRestore; ref != nil {
		metaBytes = min(maxArchiveBytes, ref.MetaArchive.Bytes)
	} else {
		metaBytes = rangeMetaScratchLimit(maxArchiveBytes, record.Archive.Bytes)
	}
	dir, cleanup, err := a.newRangeScratch(ctx, 1, memBytes, rangeBytes, metaBytes)
	if err != nil {
		return nil, err
	}
	c.cleanup = cleanup
	mem, err := createUnlinkedTempFile(dir, "range-mem-*")
	if err != nil {
		return nil, err
	}
	defer func() {
		if mem != nil {
			mem.Close()
		}
	}()
	if err := mem.Truncate(memBytes); err != nil {
		return nil, err
	}
	c.meta, err = createUnlinkedTempFile(dir, "range-meta-*")
	if err != nil {
		return nil, err
	}
	if record.Parent != nil {
		baseRef := c.ref.MetaArchive
		if spec.RangeRestore != nil {
			if spec.RangeRestore.BaseMetaArchive == nil {
				return nil, checkpointstore.ErrCorrupt
			}
			baseRef = *spec.RangeRestore.BaseMetaArchive
		}
		c.ref.BaseMetaArchive = &baseRef
	}

	metaHash := sha256.New()
	meta := &rangeMetadataWriter{out: io.MultiWriter(c.meta, metaHash), remaining: metaBytes}
	var preparedBase bool
	err = checkpointstore.SplitRangeArchive(ctx, src, magic, memBytes, meta, mem, func() error {
		preparedBase = true
		return a.prepareRangeBase(ctx, backend, record, template, c, mem)
	})
	if err != nil {
		return nil, err
	}
	if record.Parent != nil && !preparedBase {
		if err := a.prepareRangeBase(ctx, backend, record, template, c, nil); err != nil {
			return nil, err
		}
	}
	metaStat, err := c.meta.Stat()
	if err != nil {
		return nil, err
	}
	c.ref.FormatVersion = 2
	c.ref.MetaArchive.Bytes = metaStat.Size()
	c.ref.MetaArchive.SHA256 = hex.EncodeToString(metaHash.Sum(nil))
	c.chunks, err = createUnlinkedTempFile(dir, "range-uffd-*")
	if err != nil {
		return nil, err
	}
	c.ref.RangeObject.Bytes, c.ref.RangeObject.SHA256, c.ref.IndexSHA256, err = worker.EncodeMemoryToRangeChunkFile(ctx, mem, c.chunks, memBytes, rangePublishChunkSize)
	closeErr := mem.Close()
	mem = nil // Do not retain the materialized memory during delivery.
	if err := errors.Join(err, closeErr); err != nil {
		return nil, err
	}
	if committed := spec.RangeRestore; committed != nil && !committed.Equal(&c.ref) {
		return nil, checkpointstore.ErrCorrupt
	}
	return c, nil
}

func (a *Agent) ensureRangeCompanions(ctx context.Context, record *checkpointPublication, c *rangePublishCompanions) error {
	sha := record.Archive.SHA256
	// An unavailable companion must not mask verification/refresh of the other.
	metaErr := a.checkpoints.PutRangeMetaFile(ctx, sha, c.meta, c.ref.MetaArchive.Bytes, c.ref.MetaArchive.SHA256)
	chunkErr := a.checkpoints.PutRangeChunkV2File(ctx, sha, c.chunks, c.ref.RangeObject.Bytes, c.ref.RangeObject.SHA256)
	var baseErr error
	if c.baseMeta != nil {
		ref := c.ref.BaseMetaArchive
		baseErr = a.checkpoints.PutRangeMetaFile(ctx, record.Parent.BaseArchiveSHA256, c.baseMeta, ref.Bytes, ref.SHA256)
	}
	return errors.Join(metaErr, chunkErr, baseErr)
}

func openRangeSource(path string) (checkpointstore.ArchiveReader, error) {
	file, err := privateFile(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return checkpointstore.NewArchiveReader(file)
}

func (a *Agent) prepareRangeBase(ctx context.Context, backend checkpointBackend, record *checkpointPublication, template *stagedTemplateBase, c *rangePublishCompanions, mem *os.File) error {
	parent, spec := record.Parent, &record.Captured.Spec
	ref := c.ref.BaseMetaArchive
	memBytes := int64(spec.Runtime.MemoryMB) << 20
	if mem != nil {
		if local, ok := backend.(interface {
			CloneVerifiedIncrementalBaseMemory(context.Context, string, string, checkpointstore.RuntimeIdentity, *os.File) (bool, error)
		}); ok {
			cloned, err := local.CloneVerifiedIncrementalBaseMemory(ctx, parent.CheckpointID, spec.TemplateID, spec.Runtime, mem)
			if err != nil {
				return err
			}
			if cloned {
				mem = nil // Only metadata may still be needed from the full archive.
			}
		}
	}

	// Only a new publication discovers the parent's optional metadata pin.
	// A delivery retry already owns the base, independent of its manifest.
	if ref.SHA256 == "" && !strings.HasPrefix(parent.CheckpointID, "template-") {
		receipt, desc, err := a.checkpoints.LookupBase(ctx, parent.CheckpointID)
		if err != nil {
			return err
		}
		if desc.ArchiveSHA256 != parent.BaseArchiveSHA256 || desc.ArchiveBytes != parent.BaseArchiveBytes || desc.Runtime != spec.Runtime {
			return checkpointstore.ErrConflict
		}
		_, baseSpec, err := a.checkpoints.InspectFork(ctx, receipt)
		if err != nil {
			return err
		}
		if baseSpec.RangeRestore != nil {
			*ref = baseSpec.RangeRestore.MetaArchive
		}
	}
	writeMeta := ref.SHA256 == ""
	if !writeMeta {
		err := a.checkpoints.VerifyRangeMeta(ctx, parent.BaseArchiveSHA256, *ref)
		if err != nil && !errors.Is(err, checkpointstore.ErrNotFound) {
			return err
		}
		writeMeta = errors.Is(err, checkpointstore.ErrNotFound)
	}
	if mem == nil && !writeMeta {
		return nil
	}

	var out io.Writer
	hash := sha256.New()
	if writeMeta {
		maxArchiveBytes := a.cfg.CheckpointStore.MaxArchiveBytes
		var limit int64
		if ref.SHA256 != "" {
			limit = min(maxArchiveBytes, ref.Bytes)
		} else {
			limit = rangeMetaScratchLimit(maxArchiveBytes, parent.BaseArchiveBytes)
		}
		dir, cleanup, err := a.newRangeScratch(ctx, 1, limit)
		if err != nil {
			return err
		}
		c.cleanupBase = cleanup
		c.baseMeta, err = createUnlinkedTempFile(dir, "range-base-meta-*")
		if err != nil {
			return err
		}
		out = &rangeMetadataWriter{out: io.MultiWriter(c.baseMeta, hash), remaining: limit}
	}

	// Pristine template manifests intentionally carry no RangeRestore. Prefer
	// the archive just published (or regenerate from the local verified cache),
	// but only use it if it exactly matches the committed full archive.
	if template == nil && strings.HasPrefix(parent.CheckpointID, "template-") {
		if exporter, ok := backend.(templateBaseExportBackend); ok {
			unlock := lockTemplateBasePublish(a.cfg.ID + "\x00" + parent.CheckpointID)
			defer unlock()
			staged, err := a.stageTemplateBase(ctx, exporter, parent.CheckpointID, *spec)
			if errors.Is(err, worker.ErrResourceUnavailable) {
				return err
			}
			if err == nil {
				defer staged.cleanup()
				template = staged
			}
		}
	}
	var src checkpointstore.ArchiveReader
	if template != nil {
		expected := checkpointFile{SHA256: parent.BaseArchiveSHA256, Bytes: parent.BaseArchiveBytes}
		if _, err := hashCheckpointFile(ctx, template.path, &expected); err == nil {
			src, err = openRangeSource(template.path)
			if err != nil {
				return err
			}
		}
	}
	if src == nil {
		// Materialize may preallocate (and probes the stream for) one extra
		// byte. Keep its entire linked staging tree in a crash-swept scope.
		if parent.BaseArchiveBytes <= 0 || parent.BaseArchiveBytes == math.MaxInt64 {
			return checkpointstore.ErrCorrupt
		}
		dir, cleanup, err := a.newRangeScratch(ctx, 2, parent.BaseArchiveBytes+1)
		if err != nil {
			return err
		}
		defer cleanup()
		bundle, err := a.checkpoints.MaterializePinnedBase(ctx, *parent, dir)
		if err != nil {
			return err
		}
		defer bundle.Close()
		src, err = bundle.OpenReader(ctx)
		if err != nil {
			return err
		}
	}
	defer src.Close()

	if err := checkpointstore.SplitRangeArchive(ctx, src, checkpointstore.ArchiveMagicFull, memBytes, out, mem, nil); err != nil {
		return err
	}
	if writeMeta {
		info, err := c.baseMeta.Stat()
		if err != nil {
			return err
		}
		sha, size := hex.EncodeToString(hash.Sum(nil)), info.Size()
		if ref.SHA256 != "" && (ref.SHA256 != sha || ref.Bytes != size) {
			return checkpointstore.ErrCorrupt
		}
		ref.SHA256, ref.Bytes = sha, size
	}
	return nil
}
