//go:build linux

package firecracker_test

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	fc "github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
)

type stalledRangeObject struct {
	data      []byte
	entered   chan struct{}
	release   chan struct{}
	recovered time.Time
}

func (s *stalledRangeObject) HeadObject(context.Context, string) (int64, string, error) {
	return int64(len(s.data)), "version", nil
}

func (s *stalledRangeObject) GetObjectRange(ctx context.Context, _ string, off, n int64, _ string) ([]byte, error) {
	if off == 0 { // Only payload reads stall, not the footer and index.
		select {
		case <-s.release:
		default:
			s.entered <- struct{}{}
			select {
			case <-s.release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if time.Now().Before(s.recovered) {
			return nil, checkpointstore.RangeStatusError{StatusCode: http.StatusServiceUnavailable, Message: "SlowDown"}
		}
	}
	return bytes.Clone(s.data[off : off+n]), nil
}

func TestUFFDRemoteWorkerLaneIsolation(t *testing.T) {
	page := bytes.Repeat([]byte{0x29}, os.Getpagesize())
	var data bytes.Buffer
	_, _, err := checkpointstore.EncodeRangeChunkedWriter(t.Context(), bytes.NewReader(page), &data, int64(len(page)), uint32(len(page)), checkpointstore.EncodeRangeChunkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	obj := &stalledRangeObject{data: data.Bytes(), entered: make(chan struct{}, 5), release: make(chan struct{})}
	var shard *fc.UFFDHandler
	startRemote := func() *fc.UFFDHandler {
		t.Helper()
		r, err := checkpointstore.OpenRangeChunkReader(t.Context(), obj, "ram", checkpointstore.RangeChunkReaderOptions{InitialTailReadBytes: checkpointstore.RangeChunkFooterSize})
		if err != nil {
			t.Fatal(err)
		}
		b, err := worker.NewRangeChunkUFFDBacking(t.Context(), r, nil, false, worker.WithRangeFaultRetryBudget(20*time.Second, 15*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		h, fault := fc.StartLaneTestFault(t, b, shard)
		fault()
		return h
	}
	var remote [4]*fc.UFFDHandler
	for i := range remote {
		remote[i] = startRemote()
		shard = remote[i]
		select {
		case <-obj.entered:
		case <-time.After(3 * time.Second):
			t.Fatal("remote read did not reach object storage")
		}
	}
	release := time.NewTimer(10 * time.Second)
	defer release.Stop()
	if fc.UFFDDemandActive() {
		t.Fatal("remote workers blocked local speculative I/O")
	}
	// A fifth request must queue, and detaching it must not wait for S3.
	queued := startRemote()
	deadline := time.Now().Add(time.Second)
	for queued.Stats().Faults == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if queued.Stats().Faults != 1 || queued.Close() != nil || len(obj.entered) != 0 {
		t.Fatal("remote lane exceeded its bound or lost queued cancellation")
	}
	path := filepath.Join(t.TempDir(), "snapshot.mem")
	if err := os.WriteFile(path, page, 0600); err != nil {
		t.Fatal(err)
	}
	local, err := fc.OpenSparseFileUFFDBacking(path)
	if err != nil {
		t.Fatal(err)
	}
	// A cold hot-set miss must use a local worker, not an inline RAM hit.
	h, fault := fc.StartLaneTestFault(t, &fc.HotSetUFFDBacking{SparseFileUFFDBacking: local, Hot: new(fc.TemplateHotSet)}, shard)
	start := time.Now()
	fault()
	select {
	case <-h.Done():
	case <-time.After(time.Second):
		t.Fatal("local fault stuck behind remote lane")
	}
	if elapsed := time.Since(start); elapsed >= 5*time.Millisecond || h.Err() != nil || h.Stats().PagesCopied != 1 {
		t.Fatalf("local fault: %v, %v, %+v", elapsed, h.Err(), h.Stats())
	}
	<-release.C
	// Keep returning 503 until the outage has lasted twelve seconds.
	// A successful COPY is observable here even on UFFD-restricted hosts.
	obj.recovered = time.Now().Add(2 * time.Second)
	close(obj.release)
	for _, h := range remote {
		select {
		case <-h.Done():
		case <-time.After(8 * time.Second):
			t.Fatal("released remote read stalled")
		}
		if h.Err() != nil || h.Stats().PagesCopied != 1 {
			t.Fatalf("remote fault failed: %v, %+v", h.Err(), h.Stats())
		}
	}
}
