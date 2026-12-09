package nodeagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os"
)

type checkpointFile struct {
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

type checkpointContextReader struct {
	context context.Context
	reader  io.Reader
}

func (r checkpointContextReader) Read(buffer []byte) (int, error) {
	if err := r.context.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(buffer)
}

func checkpointMemberSize(file *os.File, expected *checkpointFile) (int64, error) {
	stat, err := file.Stat()
	if err != nil || stat.Size() < 0 || stat.Size() == math.MaxInt64 {
		return 0, errors.New("checkpoint member size invalid")
	}
	if expected != nil && (expected.Bytes < 0 || expected.Bytes == math.MaxInt64 || expected.Bytes != stat.Size()) {
		return 0, errors.New("checkpoint member size differs from manifest")
	}
	return stat.Size(), nil
}
func hashCheckpointFile(ctx context.Context, path string, expected *checkpointFile) (checkpointFile, error) {
	var actual checkpointFile
	if err := ctx.Err(); err != nil {
		return actual, err
	}
	file, err := privateFile(path)
	if err != nil {
		return actual, err
	}
	defer file.Close()
	size, err := checkpointMemberSize(file, expected)
	if err != nil {
		return actual, err
	}
	hash := sha256.New()
	count, err := io.Copy(hash, io.LimitReader(checkpointContextReader{ctx, file}, size+1))
	if err != nil {
		if ctx.Err() != nil {
			return actual, ctx.Err()
		}
		return actual, errors.New("checkpoint member unreadable")
	}
	if count != size {
		return actual, errors.New("checkpoint member size changed")
	}
	actual = checkpointFile{SHA256: hex.EncodeToString(hash.Sum(nil)), Bytes: count}
	if expected != nil && actual != *expected {
		return actual, errors.New("checkpoint member digest invalid")
	}
	return actual, nil
}
