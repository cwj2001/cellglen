package templatebuild

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/minio/minio-go/v7"
	"golang.org/x/sys/unix"
)

type S3ArtifactStore struct {
	client *minio.Client
	bucket string
	prefix string
	limit  int64
}

func openS3ArtifactStore(cfg checkpointstore.Config, prefix string) (*S3ArtifactStore, error) {
	client, err := checkpointstore.OpenS3Client(cfg)
	if err != nil {
		return nil, err
	}
	return &S3ArtifactStore{client: client, bucket: cfg.Bucket, prefix: prefix, limit: cfg.MaxArchiveBytes}, nil
}

func (s *S3ArtifactStore) key(templateID, buildID, name string) string {
	return s.prefix + "/" + templateID + "/" + buildID + "/" + name
}

func (s *S3ArtifactStore) Publish(ctx context.Context, templateID, buildID string, m BundleManifest, bundlePath string) error {
	if err := checkPublishedManifest(m, templateID, buildID, s.limit); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	file, err := openBundleRegularPath(bundlePath)
	if err != nil {
		return err
	}
	defer file.Close()
	var before unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &before); err != nil {
		return err
	}
	if before.Size != m.BundleBytes {
		return errors.New("template bundle upload size mismatch")
	}
	if err := copyVerifiedBundle(ctx, io.Discard, file, m); err != nil {
		return err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}

	// A conditional create on both keys protects immutable build IDs; the
	// manifest is the commit marker and is only written after the archive.
	bundleOpts := minio.PutObjectOptions{ContentType: "application/zstd"}
	bundleOpts.SetMatchETagExcept("*")
	if _, err := s.client.PutObject(ctx, s.bucket, s.key(templateID, buildID, bundleObjectName), file, m.BundleBytes, bundleOpts); err != nil {
		return artifactS3Error(ctx, err)
	}
	var after unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &after); err != nil {
		return err
	}
	if after.Size != before.Size || after.Mtim != before.Mtim || after.Ctim != before.Ctim || after.Nlink != 1 {
		return errors.New("template bundle changed during upload")
	}
	return s.putManifest(ctx, templateID, buildID, data)
}

func (s *S3ArtifactStore) markBuildFailed(ctx context.Context, templateID, buildID string) error {
	if err := checkBundleAddress(templateID, buildID); err != nil {
		return err
	}
	data, err := json.Marshal(failedBuildManifest(templateID, buildID))
	if err != nil {
		return err
	}
	return s.putManifest(ctx, templateID, buildID, data)
}

func (s *S3ArtifactStore) deleteBuildFailure(ctx context.Context, templateID, buildID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := s.GetManifest(ctx, templateID, buildID)
	if !errors.Is(err, ErrBuildFailed) {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	}
	return s.removeBuildObject(ctx, templateID, buildID, bundleManifestName)
}

func (s *S3ArtifactStore) putManifest(ctx context.Context, templateID, buildID string, data []byte) error {
	opts := minio.PutObjectOptions{ContentType: "application/json", DisableMultipart: true}
	opts.SetMatchETagExcept("*")
	_, err := s.client.PutObject(ctx, s.bucket, s.key(templateID, buildID, bundleManifestName), bytes.NewReader(data), int64(len(data)), opts)
	return artifactS3Error(ctx, err)
}

func (s *S3ArtifactStore) GetManifest(ctx context.Context, templateID, buildID string) (BundleManifest, error) {
	if err := checkBundleAddress(templateID, buildID); err != nil {
		return BundleManifest{}, err
	}
	r, info, _, err := (minio.Core{Client: s.client}).GetObject(ctx, s.bucket, s.key(templateID, buildID, bundleManifestName), minio.GetObjectOptions{})
	if err != nil {
		return BundleManifest{}, artifactS3Error(ctx, err)
	}
	defer r.Close()
	if info.Size < 1 || info.Size > maxBundleManifestBytes {
		return BundleManifest{}, errors.New("invalid stored template bundle manifest size")
	}
	return readPublishedManifest(ctx, r, templateID, buildID, s.limit)
}

func (s *S3ArtifactStore) OpenBundle(ctx context.Context, templateID, buildID string) (io.ReadCloser, BundleManifest, error) {
	m, err := s.GetManifest(ctx, templateID, buildID)
	if err != nil {
		return nil, BundleManifest{}, err
	}
	r, info, _, err := (minio.Core{Client: s.client}).GetObject(ctx, s.bucket, s.key(templateID, buildID, bundleObjectName), minio.GetObjectOptions{})
	if err != nil {
		return nil, BundleManifest{}, artifactS3Error(ctx, err)
	}
	if info.Size != m.BundleBytes {
		r.Close()
		return nil, BundleManifest{}, errors.New("invalid stored template bundle size")
	}
	return r, m, nil
}

func (s *S3ArtifactStore) putLiveBuildLogs(ctx context.Context, templateID, buildID string, data []byte) error {
	return s.putBuildLogs(ctx, templateID, buildID, buildLogsLiveObject, data)
}

func (s *S3ArtifactStore) putFinalBuildLogs(ctx context.Context, templateID, buildID string, data []byte) error {
	return s.putBuildLogs(ctx, templateID, buildID, buildLogsFinalObject, data)
}

func (s *S3ArtifactStore) putBuildLogs(ctx context.Context, templateID, buildID, name string, data []byte) error {
	if err := checkBuildStoreAddress(ctx, templateID, buildID); err != nil {
		return err
	}
	if err := checkStoredBuildLogsSize(int64(len(data))); err != nil {
		return err
	}
	opts := minio.PutObjectOptions{ContentType: "application/json", DisableMultipart: true}
	if name == buildLogsFinalObject {
		opts.SetMatchETagExcept("*")
	}
	_, err := s.client.PutObject(ctx, s.bucket, s.key(templateID, buildID, name), bytes.NewReader(data), int64(len(data)), opts)
	return artifactS3Error(ctx, err)
}

func (s *S3ArtifactStore) getLiveBuildLogs(ctx context.Context, templateID, buildID string) ([]byte, error) {
	return s.getBuildLogs(ctx, templateID, buildID, buildLogsLiveObject)
}

func (s *S3ArtifactStore) getFinalBuildLogs(ctx context.Context, templateID, buildID string) ([]byte, error) {
	return s.getBuildLogs(ctx, templateID, buildID, buildLogsFinalObject)
}

func (s *S3ArtifactStore) getBuildLogs(ctx context.Context, templateID, buildID, name string) ([]byte, error) {
	if err := checkBuildStoreAddress(ctx, templateID, buildID); err != nil {
		return nil, err
	}
	r, info, _, err := (minio.Core{Client: s.client}).GetObject(ctx, s.bucket, s.key(templateID, buildID, name), minio.GetObjectOptions{})
	if err != nil {
		return nil, artifactS3Error(ctx, err)
	}
	defer r.Close()
	return readBuildLogsData(ctx, r, info.Size)
}

func (s *S3ArtifactStore) deleteBuildLogs(ctx context.Context, templateID, buildID string) error {
	if err := checkBuildStoreAddress(ctx, templateID, buildID); err != nil {
		return err
	}
	return errors.Join(
		s.removeBuildObject(ctx, templateID, buildID, buildLogsFinalObject),
		s.removeBuildObject(ctx, templateID, buildID, buildLogsLiveObject),
	)
}

func (s *S3ArtifactStore) Delete(ctx context.Context, templateID, buildID string) error {
	if err := checkBuildStoreAddress(ctx, templateID, buildID); err != nil {
		return err
	}
	for _, name := range [...]string{bundleManifestName, bundleObjectName, buildLogsFinalObject, buildLogsLiveObject} {
		if err := s.removeBuildObject(ctx, templateID, buildID, name); err != nil {
			return err
		}
	}
	return nil
}

func (s *S3ArtifactStore) removeBuildObject(ctx context.Context, templateID, buildID, name string) error {
	err := artifactS3Error(ctx, s.client.RemoveObject(ctx, s.bucket, s.key(templateID, buildID, name), minio.RemoveObjectOptions{}))
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

func artifactS3Error(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	response := minio.ToErrorResponse(err)
	switch response.StatusCode {
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusConflict, http.StatusPreconditionFailed:
		return ErrConflict
	}
	return checkpointstore.ErrUnavailable
}
