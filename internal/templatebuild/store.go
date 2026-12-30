package templatebuild

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/cwj2001/cellglen/internal/fctemplate"
	"golang.org/x/sys/unix"
)

const (
	bundleObjectName       = "bundle.tar.zst"
	bundleManifestName     = "bundle.json"
	buildFailedSchema      = "cellglen.template.build-failed/1"
	bundleEnvelopeBytes    = 64 << 10 // File metadata and other fields outside templateManifest.
	maxBundleManifestBytes = fctemplate.MaxManifestBytes + bundleEnvelopeBytes
)

type ArtifactStore interface {
	Publish(ctx context.Context, templateID, buildID string, manifest BundleManifest, bundlePath string) error
	GetManifest(ctx context.Context, templateID, buildID string) (BundleManifest, error)
	OpenBundle(ctx context.Context, templateID, buildID string) (io.ReadCloser, BundleManifest, error)
	Delete(ctx context.Context, templateID, buildID string) error
}

// artifactFailureStore manages a generation-scoped terminal marker to wake
// execution nodes that are waiting for an archive which will never arrive.
type artifactFailureStore interface {
	markBuildFailed(ctx context.Context, templateID, buildID string) error
	deleteBuildFailure(ctx context.Context, templateID, buildID string) error
}

func failedBuildManifest(templateID, buildID string) BundleManifest {
	return BundleManifest{Schema: buildFailedSchema, TemplateID: templateID, BuildID: buildID}
}

type LocalArtifactStore struct{ root string }

func OpenStore(cfg StoreConfig) (ArtifactStore, error) {
	if err := cfg.validateLayout(); err != nil {
		return nil, err
	}
	if cfg.LocalDir != "" {
		dir, err := openBundleDirectory(cfg.LocalDir, true, nil)
		if err != nil {
			return nil, err
		}
		dir.Close()
		return &LocalArtifactStore{root: cfg.LocalDir}, nil
	}
	prefix := cfg.Prefix
	if prefix == "" {
		prefix = "templates"
	}
	return openS3ArtifactStore(*cfg.S3, prefix)
}

func checkBundleAddress(templateID, buildID string) error {
	if !ValidTemplateID(templateID) || !ValidBuildID(buildID) {
		return ErrInvalidSpec
	}
	return nil
}

func checkBuildStoreAddress(ctx context.Context, templateID, buildID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return checkBundleAddress(templateID, buildID)
}

func checkPublishedManifest(m BundleManifest, templateID, buildID string, limit int64) error {
	if err := checkBundleAddress(templateID, buildID); err != nil {
		return err
	}
	if err := m.Validate(); err != nil {
		return err
	}
	if m.TemplateID != templateID || m.BuildID != buildID {
		return errors.New("template bundle manifest does not match store address")
	}
	if m.BundleBytes > limit {
		return errors.New("template bundle exceeds store size limit")
	}
	return nil
}

func readPublishedManifest(ctx context.Context, r io.Reader, templateID, buildID string, limit int64) (BundleManifest, error) {
	var m BundleManifest
	limited := &io.LimitedReader{R: bundleContextReader{ctx, r}, N: maxBundleManifestBytes + 1}
	dec := json.NewDecoder(limited)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return BundleManifest{}, err
	}
	if err := dec.Decode(new(any)); err != io.EOF ||
		maxBundleManifestBytes+1-limited.N > m.TemplateManifest.ManifestLimit()+bundleEnvelopeBytes {
		if ctx.Err() != nil {
			return BundleManifest{}, ctx.Err()
		}
		return BundleManifest{}, errors.New("trailing data or size limit exceeded in template bundle manifest")
	}
	if m.Equal(failedBuildManifest(templateID, buildID)) {
		return BundleManifest{}, errors.Join(ErrNotFound, ErrBuildFailed)
	}
	if err := checkPublishedManifest(m, templateID, buildID, limit); err != nil {
		return BundleManifest{}, err
	}
	return m, nil
}

func copyVerifiedBundle(ctx context.Context, dst io.Writer, src io.Reader, m BundleManifest) error {
	sha := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, sha), io.LimitReader(bundleContextReader{ctx, src}, m.BundleBytes+1))
	if err != nil {
		return err
	}
	if n != m.BundleBytes || hex.EncodeToString(sha.Sum(nil)) != m.BundleSHA256 {
		return errors.New("template bundle upload size or SHA256 mismatch")
	}
	return nil
}

func writeBundleFile(dir *os.File, name string, write func(io.Writer) error) (err error) {
	f, err := createBundleFileAt(int(dir.Fd()), name)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if err := write(f); err != nil {
		return err
	}
	return f.Sync()
}

func (s *LocalArtifactStore) Publish(ctx context.Context, templateID, buildID string, m BundleManifest, bundlePath string) error {
	if err := checkPublishedManifest(m, templateID, buildID, maxBundleBytes); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	source, err := openBundleRegularPath(bundlePath)
	if err != nil {
		return err
	}
	defer source.Close()
	return s.publish(ctx, templateID, buildID, func(staging *os.File) error {
		if err := writeBundleFile(staging, bundleObjectName, func(w io.Writer) error { return copyVerifiedBundle(ctx, w, source, m) }); err != nil {
			return err
		}
		return writeBundleFile(staging, bundleManifestName, func(w io.Writer) error { return json.NewEncoder(w).Encode(m) })
	})
}

func (s *LocalArtifactStore) markBuildFailed(ctx context.Context, templateID, buildID string) error {
	if err := checkBundleAddress(templateID, buildID); err != nil {
		return err
	}
	return s.publish(ctx, templateID, buildID, func(staging *os.File) error {
		return writeBundleFile(staging, bundleManifestName, func(w io.Writer) error {
			return json.NewEncoder(w).Encode(failedBuildManifest(templateID, buildID))
		})
	})
}

func (s *LocalArtifactStore) deleteBuildFailure(ctx context.Context, templateID, buildID string) error {
	if err := checkBuildStoreAddress(ctx, templateID, buildID); err != nil {
		return err
	}
	parent, err := s.openBuildParent(templateID, false)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	defer parent.Close()
	dir, err := openBundleDirectoryAt(parent, buildID, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}

	// Reclaim only a validated failure marker and its empty build directory.
	// Leave any committed bundle, sibling logs, and the template parent alone.
	_, err = readLocalManifest(ctx, dir, templateID, buildID)
	if !errors.Is(err, ErrBuildFailed) {
		dir.Close()
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	}
	err = ctx.Err()
	if err == nil {
		err = unix.Unlinkat(int(dir.Fd()), bundleManifestName, 0)
		if err == nil || err == unix.ENOENT {
			err = dir.Sync()
		}
	}
	if err := errors.Join(err, dir.Close()); err != nil {
		return err
	}
	return removeEmptyBundleDir(parent, buildID)
}

func (s *LocalArtifactStore) publish(ctx context.Context, templateID, buildID string, write func(*os.File) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	root, err := openBundleDirectory(s.root, false, nil)
	if err != nil {
		return err
	}
	defer root.Close()
	parent, err := openBundleDirectoryAt(root, templateID, true)
	if err != nil {
		return err
	}
	defer parent.Close()

	// Stage both files together; no reader can observe a partially published
	// build. RENAME_NOREPLACE makes a build ID immutable across controllers.
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	temp := ".publish-" + hex.EncodeToString(nonce[:])
	parentFD := int(parent.Fd())
	if err := unix.Mkdirat(parentFD, temp, 0700); err != nil {
		return err
	}
	staging, err := openBundleDirectoryAt(parent, temp, false)
	if err != nil {
		_ = unix.Unlinkat(parentFD, temp, unix.AT_REMOVEDIR)
		return err
	}
	published := false
	defer func() {
		if !published {
			_ = unix.Unlinkat(int(staging.Fd()), bundleManifestName, 0)
			_ = unix.Unlinkat(int(staging.Fd()), bundleObjectName, 0)
			_ = unix.Unlinkat(parentFD, temp, unix.AT_REMOVEDIR)
		}
		staging.Close()
	}()
	if err := write(staging); err != nil {
		return err
	}
	if err := staging.Sync(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := unix.Renameat2(parentFD, temp, parentFD, buildID, unix.RENAME_NOREPLACE); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrConflict
		}
		return err
	}
	published = true
	return errors.Join(parent.Sync(), root.Sync())
}

func (s *LocalArtifactStore) openBuild(ctx context.Context, templateID, buildID string) (*os.File, error) {
	if err := checkBundleAddress(templateID, buildID); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := openBundleDirectory(s.root, false, nil)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	parent, err := openBundleDirectoryAt(root, templateID, false)
	if err != nil {
		return nil, localBundleError(err)
	}
	defer parent.Close()
	dir, err := openBundleDirectoryAt(parent, buildID, false)
	return dir, localBundleError(err)
}

func localBundleError(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	return err
}

func readLocalManifest(ctx context.Context, dir *os.File, templateID, buildID string) (BundleManifest, error) {
	file, err := openBundleRegularAt(int(dir.Fd()), bundleManifestName)
	if err != nil {
		return BundleManifest{}, localBundleError(err)
	}
	defer file.Close()
	return readPublishedManifest(ctx, file, templateID, buildID, maxBundleBytes)
}

func (s *LocalArtifactStore) GetManifest(ctx context.Context, templateID, buildID string) (BundleManifest, error) {
	dir, err := s.openBuild(ctx, templateID, buildID)
	if err != nil {
		return BundleManifest{}, err
	}
	defer dir.Close()
	return readLocalManifest(ctx, dir, templateID, buildID)
}

func (s *LocalArtifactStore) OpenBundle(ctx context.Context, templateID, buildID string) (io.ReadCloser, BundleManifest, error) {
	dir, err := s.openBuild(ctx, templateID, buildID)
	if err != nil {
		return nil, BundleManifest{}, err
	}
	defer dir.Close()
	m, err := readLocalManifest(ctx, dir, templateID, buildID)
	if err != nil {
		return nil, BundleManifest{}, err
	}
	file, err := openBundleRegularAt(int(dir.Fd()), bundleObjectName)
	if err != nil {
		return nil, BundleManifest{}, localBundleError(err)
	}
	info, err := file.Stat()
	if err != nil || info.Size() != m.BundleBytes {
		file.Close()
		return nil, BundleManifest{}, errors.New("invalid stored template bundle size")
	}
	return file, m, nil
}

func (s *LocalArtifactStore) openBuildParent(templateID string, create bool) (*os.File, error) {
	root, err := openBundleDirectory(s.root, false, nil)
	if err != nil {
		return nil, localBundleError(err)
	}
	defer root.Close()
	parent, err := openBundleDirectoryAt(root, templateID, create)
	return parent, localBundleError(err)
}

func (s *LocalArtifactStore) putLiveBuildLogs(ctx context.Context, templateID, buildID string, data []byte) error {
	return s.putBuildLogs(ctx, templateID, buildID, buildLogsLiveSuffix, data)
}

func (s *LocalArtifactStore) putFinalBuildLogs(ctx context.Context, templateID, buildID string, data []byte) error {
	return s.putBuildLogs(ctx, templateID, buildID, buildLogsFinalSuffix, data)
}

func buildLogTempPrefix(buildID string) string { return "." + buildID + ".logs-tmp-" }

func (s *LocalArtifactStore) putBuildLogs(ctx context.Context, templateID, buildID, suffix string, data []byte) error {
	if err := checkBuildStoreAddress(ctx, templateID, buildID); err != nil {
		return err
	}
	if err := checkStoredBuildLogsSize(int64(len(data))); err != nil {
		return err
	}
	parent, err := s.openBuildParent(templateID, true)
	if err != nil {
		return err
	}
	defer parent.Close()

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	temp := buildLogTempPrefix(buildID) + hex.EncodeToString(nonce[:])
	fd := int(parent.Fd())
	file, err := createBundleFileAt(fd, temp)
	if err != nil {
		return err
	}
	published := false
	defer func() {
		if !published {
			_ = unix.Unlinkat(fd, temp, 0)
		}
	}()
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if suffix == buildLogsFinalSuffix {
		err = unix.Renameat2(fd, temp, fd, buildID+suffix, unix.RENAME_NOREPLACE)
		if errors.Is(err, os.ErrExist) {
			return ErrConflict
		}
	} else {
		err = unix.Renameat(fd, temp, fd, buildID+suffix)
	}
	if err != nil {
		return err
	}
	published = true
	return parent.Sync()
}

func (s *LocalArtifactStore) getLiveBuildLogs(ctx context.Context, templateID, buildID string) ([]byte, error) {
	return s.getBuildLogs(ctx, templateID, buildID, buildLogsLiveSuffix)
}

func (s *LocalArtifactStore) getFinalBuildLogs(ctx context.Context, templateID, buildID string) ([]byte, error) {
	return s.getBuildLogs(ctx, templateID, buildID, buildLogsFinalSuffix)
}

func (s *LocalArtifactStore) getBuildLogs(ctx context.Context, templateID, buildID, suffix string) ([]byte, error) {
	if err := checkBuildStoreAddress(ctx, templateID, buildID); err != nil {
		return nil, err
	}
	parent, err := s.openBuildParent(templateID, false)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	file, err := openBundleRegularAt(int(parent.Fd()), buildID+suffix)
	if err != nil {
		return nil, localBundleError(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	return readBuildLogsData(ctx, file, info.Size())
}

func (s *LocalArtifactStore) deleteBuildLogs(ctx context.Context, templateID, buildID string) error {
	if err := checkBuildStoreAddress(ctx, templateID, buildID); err != nil {
		return err
	}
	parent, err := s.openBuildParent(templateID, false)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	defer parent.Close()

	// Only authoritative Delete may remove the template directory.
	return unlinkBuildLogsAt(ctx, parent, buildID)
}

func unlinkBuildLogsAt(ctx context.Context, parent *os.File, buildID string) error {
	var result error
	unlink := func(name string) {
		if err := unix.Unlinkat(int(parent.Fd()), name, 0); err != nil && err != unix.ENOENT && result == nil {
			result = err
		}
	}
	unlink(buildID + buildLogsFinalSuffix)
	unlink(buildID + buildLogsLiveSuffix)

	// A process crash can bypass the writer's deferred unlink. Build IDs
	// cannot contain dots, so this prefix cannot match another generation.
	prefix := buildLogTempPrefix(buildID)
	for ctx.Err() == nil {
		names, err := parent.Readdirnames(128)
		for _, name := range names {
			if strings.HasPrefix(name, prefix) {
				unlink(name)
			}
		}
		if err != nil {
			if err != io.EOF {
				result = errors.Join(result, err)
			}
			break
		}
	}
	return errors.Join(result, ctx.Err(), parent.Sync())
}

func (s *LocalArtifactStore) Delete(ctx context.Context, templateID, buildID string) error {
	if err := checkBuildStoreAddress(ctx, templateID, buildID); err != nil {
		return err
	}
	dir, err := openBundleDirectory(s.root, false, nil)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	parent, err := openBundleDirectoryAt(dir, templateID, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer parent.Close()
	build, err := openBundleDirectoryAt(parent, buildID, false)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if build != nil {
		defer build.Close()
		// Remove the commit marker first. Never traverse a directory entry
		// supplied by a listing, or follow a link at either level.
		for _, name := range [...]string{bundleManifestName, bundleObjectName} {
			if err := unix.Unlinkat(int(build.Fd()), name, 0); err != nil && err != unix.ENOENT {
				return err
			}
		}
		if err := build.Sync(); err != nil {
			return err
		}
		if err := removeEmptyBundleDir(parent, buildID); err != nil {
			return err
		}
	}
	if err := unlinkBuildLogsAt(ctx, parent, buildID); err != nil {
		return err
	}
	return removeEmptyBundleDir(dir, templateID)
}

func removeEmptyBundleDir(parent *os.File, name string) error {
	switch err := unix.Unlinkat(int(parent.Fd()), name, unix.AT_REMOVEDIR); err {
	case nil:
		return parent.Sync()
	case unix.ENOENT, unix.ENOTEMPTY, unix.EEXIST:
		return nil
	default:
		return err
	}
}
