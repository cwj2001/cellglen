package volumes

import (
	"context"
	"fmt"
	"io"
	"net/http"

	"github.com/minio/minio-go/v7"
)

// MinIOObjectClient scopes all keys to one existing bucket.
type MinIOObjectClient struct {
	client *minio.Client
	bucket string
}

var _ ObjectClient = (*MinIOObjectClient)(nil)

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
	info, err := c.client.PutObject(ctx, c.bucket, key, r, size, options)
	if err != nil {
		return ObjectInfo{}, minioError(err)
	}
	return ObjectInfo{Key: key, Size: info.Size, ETag: info.ETag, LastModified: info.LastModified}, nil
}

func (c *MinIOObjectClient) GetObject(ctx context.Context, key string) (io.ReadCloser, ObjectInfo, error) {
	// Core exposes the GET response headers alongside its body, without a
	// separate HEAD request that could observe another generation.
	body, info, _, err := (minio.Core{Client: c.client}).GetObject(ctx, c.bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return nil, ObjectInfo{}, minioError(err)
	}
	return body, ObjectInfo{Key: key, Size: info.Size, ETag: info.ETag, LastModified: info.LastModified}, nil
}

func (c *MinIOObjectClient) StatObject(ctx context.Context, key string) (ObjectInfo, error) {
	info, err := c.client.StatObject(ctx, c.bucket, key, minio.StatObjectOptions{})
	if err != nil {
		return ObjectInfo{}, minioError(err)
	}
	return ObjectInfo{Key: key, Size: info.Size, ETag: info.ETag, LastModified: info.LastModified}, nil
}

func (c *MinIOObjectClient) DeleteObject(ctx context.Context, key string) error {
	return minioError(c.client.RemoveObject(ctx, c.bucket, key, minio.RemoveObjectOptions{}))
}

func (c *MinIOObjectClient) listObjectPage(ctx context.Context, prefix, after string, limit int) ([]ObjectInfo, string, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var objects []ObjectInfo
	opts := minio.ListObjectsOptions{Prefix: prefix, StartAfter: after, Recursive: true, MaxKeys: limit + 1}
	for info := range c.client.ListObjects(ctx, c.bucket, opts) {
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

func (c *MinIOObjectClient) ListObjects(ctx context.Context, prefix string) ([]ObjectInfo, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var objects []ObjectInfo
	for info := range c.client.ListObjects(ctx, c.bucket, minio.ListObjectsOptions{Prefix: prefix, Recursive: true}) {
		if info.Err != nil {
			return nil, minioError(info.Err)
		}
		objects = append(objects, ObjectInfo{Key: info.Key, Size: info.Size, ETag: info.ETag, LastModified: info.LastModified})
	}
	return objects, ctx.Err()
}
