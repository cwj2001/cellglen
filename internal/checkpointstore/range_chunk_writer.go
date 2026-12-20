package checkpointstore

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"io"
	"math"
	"os"

	"github.com/klauspost/compress/zstd"
)

// EncodeRangeChunkedWriter streams exactly logicalSize input bytes as a v1 object.
// It returns the encoded size and SHA-256 without closing either stream.
func EncodeRangeChunkedWriter(ctx context.Context, r io.Reader, w io.Writer, logicalSize int64, chunkSize uint32, opts EncodeRangeChunkOptions) (int64, string, error) {
	return encodeRangeChunked(ctx, r, w, nil, logicalSize, chunkSize, opts)
}

// EncodeRangeChunkedToFile replaces dst's contents, leaving it open at EOF.
func EncodeRangeChunkedToFile(ctx context.Context, r io.Reader, dst *os.File, logicalSize int64, chunkSize uint32, opts EncodeRangeChunkOptions) (int64, string, error) {
	return encodeRangeChunked(ctx, r, nil, dst, logicalSize, chunkSize, opts)
}

func encodeRangeChunked(ctx context.Context, r io.Reader, w io.Writer, dst *os.File, logicalSize int64, chunkSize uint32, opts EncodeRangeChunkOptions) (int64, string, error) {
	if r == nil || (w == nil && dst == nil) || logicalSize <= 0 || chunkSize == 0 || opts.GapBytes < 0 {
		return 0, "", ErrInvalid
	}
	count := (logicalSize-1)/int64(chunkSize) + 1
	bufferSize := min(logicalSize, int64(chunkSize))
	if count > math.MaxUint32 || count > (math.MaxInt-RangeChunkFooterSize)/RangeChunkIndexEntrySize || bufferSize > math.MaxInt {
		return 0, "", ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return 0, "", err
	}
	if dst != nil {
		if _, err := dst.Seek(0, io.SeekStart); err != nil {
			return 0, "", err
		}
		if err := dst.Truncate(0); err != nil {
			return 0, "", err
		}
		w = dst
	}
	var encoder *zstd.Encoder
	var zbuf []byte
	if opts.Zstd {
		var err error
		encoder, err = zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
		if err != nil {
			return 0, "", err
		}
		defer encoder.Close()
	}

	hash := sha256.New()
	out := bufio.NewWriterSize(io.MultiWriter(w, hash), 64<<10)
	padding := make([]byte, min(opts.GapBytes, out.Size()))
	buf := make([]byte, bufferSize)
	source := &contextReader{ctx, r}
	// Keep only the wire-format index, not a second copy of its entries.
	tailSize := int(count)*RangeChunkIndexEntrySize + RangeChunkFooterSize
	tail := make([]byte, 0, tailSize)
	written := 0
	for remaining := logicalSize; remaining > 0; {
		chunk := buf[:min(remaining, bufferSize)]
		if _, err := io.ReadFull(source, chunk); err != nil {
			return 0, "", err
		}
		remaining -= int64(len(chunk))
		entry := RangeChunkIndexEntry{
			Offset: uint64(written), LogicalLength: uint32(len(chunk)), CRC32C: crc32.Checksum(chunk, rangeChunkCRC),
		}
		if opts.SparseZeros && len(bytes.Trim(chunk, "\x00")) == 0 {
			entry.Flags = RangeChunkFlagZero
		} else {
			payload := chunk
			if encoder != nil {
				zbuf = encoder.EncodeAll(chunk, zbuf[:0])
				if len(zbuf) < len(chunk) {
					payload, entry.Flags = zbuf, RangeChunkFlagZstd
				}
			}
			gap := 0
			if written != 0 {
				gap = opts.GapBytes
			}
			if gap > math.MaxInt-written-len(chunk) || gap > math.MaxInt-tailSize-written-len(payload) {
				return 0, "", ErrInvalid
			}
			for gap > 0 {
				if err := ctx.Err(); err != nil {
					return 0, "", err
				}
				n, err := out.Write(padding[:min(gap, len(padding))])
				if err != nil {
					return 0, "", err
				}
				gap -= n
				written += n
			}
			entry.Offset = uint64(written)
			entry.StoredLength = uint32(len(payload))
			if _, err := out.Write(payload); err != nil {
				return 0, "", err
			}
			written += len(payload)
		}
		var err error
		tail, err = binary.Append(tail, binary.LittleEndian, entry)
		if err != nil {
			return 0, "", err
		}
	}
	footer := rangeChunkFooter{
		Version: rangeChunkVersion, ChunkSize: chunkSize, ChunkCount: uint32(count), LogicalSize: uint64(logicalSize),
		IndexOffset: uint64(written), IndexLength: uint64(len(tail)), IndexCRC32C: crc32.Checksum(tail, rangeChunkCRC),
	}
	copy(footer.Magic[:], rangeChunkMagic)
	start := len(tail)
	tail, err := binary.Append(tail, binary.LittleEndian, footer)
	if err != nil {
		return 0, "", err
	}
	checksum := len(tail) - 4
	binary.LittleEndian.PutUint32(tail[checksum:], crc32.Checksum(tail[start:checksum], rangeChunkCRC))
	if _, err := out.Write(tail); err != nil {
		return 0, "", err
	}
	if err := out.Flush(); err != nil {
		return 0, "", err
	}
	if err := ctx.Err(); err != nil {
		return 0, "", err
	}
	return int64(written + len(tail)), hex.EncodeToString(hash.Sum(nil)), nil
}
