package checkpointstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"time"

	"github.com/minio/minio-go/v7"
)

const archivePartBytes int64 = 16 * 1024 * 1024
const maxArchiveParts int64 = 10000

// putArchiveMultipart owns exactly one multipart upload ID. The high-level
// v7.0.90 ReadAt path replaces completion options and drops conditional headers;
// Core.CompleteMultipartUpload instead passes the supplied options directly to
// completeMultipartUpload, whose opts.Header() includes If-None-Match: *.
// Parts stream serially over verified TLS without allocating a part-sized buffer.
func (s *Store) putArchiveMultipart(ctx context.Context, key string, reader io.Reader, ref objectRef) error {
	core := minio.Core{Client: s.client}
	options := minio.PutObjectOptions{ContentType: "application/octet-stream"}
	// Only the completion publishes an object. Initiation need not condition
	// an upload session on the current object's existence.
	uploadID, err := core.NewMultipartUpload(ctx, s.config.Bucket, key, options)
	if err != nil {
		return err
	}
	completed := false
	defer func() {
		if !completed {
			// Cancellation/lost ACK cannot leave our known incomplete upload
			// unattempted. Abort addresses only this upload ID, never an object
			// or another publisher's session. An already committed ID is absent.
			abortCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			_ = core.AbortMultipartUpload(abortCtx, s.config.Bucket, key, uploadID)
		}
	}()
	partBytes := max(archivePartBytes, (ref.Bytes+maxArchiveParts-1)/maxArchiveParts)
	partCount := (ref.Bytes + partBytes - 1) / partBytes
	parts := make([]minio.CompletePart, 0, int(partCount))
	hash := sha256.New()
	stream := io.TeeReader(contextReader{ctx, reader}, hash)
	remaining := ref.Bytes
	for number := 1; remaining > 0; number++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		length := min(partBytes, remaining)
		partReader := &io.LimitedReader{R: stream, N: length}
		part, err := core.PutObjectPart(ctx, s.config.Bucket, key, uploadID, number, partReader, length, minio.PutObjectPartOptions{DisableContentSha256: true})
		if err != nil {
			return err
		}
		if partReader.N != 0 {
			return ErrCorrupt
		}
		parts = append(parts, minio.CompletePart{PartNumber: number, ETag: part.ETag})
		remaining -= length
	}
	// Detect held-inode mutation after Publish's first hash BEFORE completing
	// even an otherwise unreferenced object. Conditional completion separately
	// fences concurrent uploads, including a valid winner already published.
	var extra [1]byte
	if n, err := io.ReadFull(contextReader{ctx, reader}, extra[:]); n != 0 || err != io.EOF {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrCorrupt
	}
	if hex.EncodeToString(hash.Sum(nil)) != ref.SHA256 {
		return ErrCorrupt
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	options.SetMatchETagExcept("*")
	if _, err := core.CompleteMultipartUpload(ctx, s.config.Bucket, key, uploadID, parts, options); err != nil {
		return err
	}
	completed = true
	return nil
}
