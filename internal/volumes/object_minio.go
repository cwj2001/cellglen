package volumes

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/minio/minio-go/v7"
)

const (
	objectTransferTimeout = 60 * time.Second
	objectRequestTimeout  = 30 * time.Second
)

// MinIOObjectClient scopes all keys to one existing bucket.
type MinIOObjectClient struct {
	client *minio.Client
	bucket string
}

var _ ObjectClient = (*MinIOObjectClient)(nil)
var _ objectBatchDeleter = (*MinIOObjectClient)(nil)

func NewMinIOObjectClient(client *minio.Client, bucket string) (*MinIOObjectClient, error) {
	if client == nil || bucket == "" {
		return nil, invalid("MinIO client and bucket required")
	}
	return &MinIOObjectClient{client: client, bucket: bucket}, nil
}

func minioError(err error) error {
	if err == nil {
		return nil
	}
	r := minio.ToErrorResponse(err)
	switch {
	case r.Code == "PreconditionFailed" || r.Code == "ConditionalRequestConflict" || r.StatusCode == http.StatusPreconditionFailed:
		return fmt.Errorf("%w: %w", ErrPreconditionFailed, err)
	case r.Code == "NoSuchKey" || r.Code == "NoSuchObject" || r.Code == "NotFound":
		return fmt.Errorf("%w: %w", ErrNotFound, err)
	default:
		return err
	}
}

func (c *MinIOObjectClient) PutObject(ctx context.Context, key string, r io.Reader, size int64, opts PutOptions) (ObjectInfo, error) {
	// Conditions belong to the object PUT, not individual multipart uploads.
	options := minio.PutObjectOptions{ContentType: opts.ContentType, DisableMultipart: true}
	if opts.IfMatch != "" {
		options.SetMatchETag(opts.IfMatch)
	}
	if opts.IfNoneMatch != "" {
		options.SetMatchETagExcept(opts.IfNoneMatch)
	}
	ctx, cancel := context.WithTimeout(ctx, objectTransferTimeout)
	defer cancel()
	info, err := c.client.PutObject(ctx, c.bucket, key, r, size, options)
	if err != nil {
		return ObjectInfo{}, minioError(err)
	}
	return ObjectInfo{Key: key, Size: info.Size, ETag: info.ETag, LastModified: info.LastModified}, nil
}

func (c *MinIOObjectClient) GetObject(ctx context.Context, key string) (io.ReadCloser, ObjectInfo, error) {
	// Core exposes the GET response headers alongside its body, without a
	// separate HEAD request that could observe another generation.
	opCtx, cancel := context.WithTimeout(ctx, objectTransferTimeout)
	body, info, _, err := (minio.Core{Client: c.client}).GetObject(opCtx, c.bucket, key, minio.GetObjectOptions{})
	if err != nil {
		cancel()
		return nil, ObjectInfo{}, minioError(err)
	}
	return &cancelOnCloseReadCloser{ReadCloser: body, cancel: cancel}, ObjectInfo{Key: key, Size: info.Size, ETag: info.ETag, LastModified: info.LastModified}, nil
}

type cancelOnCloseReadCloser struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (r *cancelOnCloseReadCloser) Close() error {
	defer r.cancel()
	return r.ReadCloser.Close()
}

func (c *MinIOObjectClient) StatObject(ctx context.Context, key string) (ObjectInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, objectRequestTimeout)
	defer cancel()
	info, err := c.client.StatObject(ctx, c.bucket, key, minio.StatObjectOptions{})
	if err != nil {
		return ObjectInfo{}, minioError(err)
	}
	return ObjectInfo{Key: key, Size: info.Size, ETag: info.ETag, LastModified: info.LastModified}, nil
}

func (c *MinIOObjectClient) DeleteObject(ctx context.Context, key string) error {
	ctx, cancel := context.WithTimeout(ctx, objectRequestTimeout)
	defer cancel()
	return minioError(c.client.RemoveObject(ctx, c.bucket, key, minio.RemoveObjectOptions{}))
}

// DeleteObjects deletes keys in bounded S3 multi-delete requests and requires
// a result for every key, including keys that did not exist.
func (c *MinIOObjectClient) DeleteObjects(ctx context.Context, keys []string) error {
	ctx, cancel := context.WithTimeout(ctx, objectRequestTimeout)
	defer cancel()
	for batch := range slices.Chunk(keys, 1000) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := c.deleteBatch(ctx, batch); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (c *MinIOObjectClient) deleteBatch(ctx context.Context, keys []string) error {
	pending := make(map[string]struct{}, len(keys))
	objects := make(chan minio.ObjectInfo, len(keys))
	for _, key := range keys {
		if _, ok := pending[key]; !ok {
			pending[key] = struct{}{}
			objects <- minio.ObjectInfo{Key: key}
		}
	}
	close(objects)

	var firstErr error
	for result := range c.client.RemoveObjectsWithResult(ctx, c.bucket, objects, minio.RemoveObjectsOptions{}) {
		delete(pending, result.ObjectName)
		if err := minioError(result.Err); firstErr == nil && err != nil && !errors.Is(err, ErrNotFound) {
			firstErr = err
		}
	}
	// Never abandon the result stream: the SDK needs it drained to exit.
	if err := ctx.Err(); err != nil {
		return errors.Join(firstErr, err)
	}
	if len(pending) != 0 {
		for _, key := range keys {
			if _, missing := pending[key]; missing {
				return errors.Join(firstErr, fmt.Errorf("object delete missing receipt for %q (%d unacknowledged)", key, len(pending)))
			}
		}
	}
	return firstErr
}

func (c *MinIOObjectClient) ListObjectsPage(ctx context.Context, prefix, after string, limit int) ([]ObjectInfo, string, error) {
	ctx, cancel := context.WithTimeout(ctx, objectRequestTimeout)
	opts := minio.ListObjectsOptions{Prefix: prefix, StartAfter: after, Recursive: true, MaxKeys: limit + 1}
	stream := c.client.ListObjects(ctx, c.bucket, opts)
	defer stopObjectListing(cancel, stream)
	var objects []ObjectInfo
	for info := range stream {
		if info.Err != nil {
			return nil, "", minioError(info.Err)
		}
		if len(objects) == limit {
			return objects, objects[len(objects)-1].Key, nil
		}
		objects = append(objects, ObjectInfo{Key: info.Key, Size: info.Size, ETag: info.ETag, LastModified: info.LastModified})
	}
	return objects, "", ctx.Err()
}

func stopObjectListing(cancel context.CancelFunc, stream <-chan minio.ObjectInfo) {
	cancel()
	// MinIO sends a final error on cancellation. Drain it even when we
	// stopped at the page boundary so the listing goroutine can exit.
	for range stream {
	}
}

func (c *MinIOObjectClient) ListObjects(ctx context.Context, prefix string) ([]ObjectInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, objectRequestTimeout)
	stream := c.client.ListObjects(ctx, c.bucket, minio.ListObjectsOptions{Prefix: prefix, Recursive: true})
	defer stopObjectListing(cancel, stream)
	var objects []ObjectInfo
	for info := range stream {
		if info.Err != nil {
			return nil, minioError(info.Err)
		}
		objects = append(objects, ObjectInfo{Key: info.Key, Size: info.Size, ETag: info.ETag, LastModified: info.LastModified})
	}
	return objects, ctx.Err()
}
