package nodeagent

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckpointMemberRejectsSparseOversizeBeforeHashAndHonorsCancellation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sparse")
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	mustOK(t, err)
	mustOK(t, file.Truncate(1<<40))
	file.Close()
	expected := checkpointFile{Bytes: 1, SHA256: digestPayload([]byte("a"))}
	if _, err = hashCheckpointFile(context.Background(), path, &expected); err == nil || err.Error() != "checkpoint member size differs from manifest" {
		t.Fatal("sparse corrupt member was not rejected by held-FD size before hashing")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = hashCheckpointFile(ctx, path, nil); !errors.Is(err, context.Canceled) {
		t.Fatal("member hashing ignored cancellation")
	}
	ctx, cancel = context.WithCancel(context.Background())
	reader := &cancelAfterRead{reader: strings.NewReader(strings.Repeat("x", 128<<10)), cancel: cancel}
	if _, err = io.Copy(io.Discard, checkpointContextReader{ctx, reader}); !errors.Is(err, context.Canceled) {
		t.Fatal("stream hashing/copying cannot stop after cancellation")
	}
}

type cancelAfterRead struct {
	reader io.Reader
	cancel context.CancelFunc
}

func (r *cancelAfterRead) Read(buffer []byte) (int, error) {
	n, err := r.reader.Read(buffer)
	r.cancel()
	return n, err
}
