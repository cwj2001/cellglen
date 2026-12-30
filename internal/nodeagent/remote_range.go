package nodeagent

import (
	"context"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/worker"
)

// A no-memory import has no local fallback. Its committed scope, not the
// current admission flag, determines whether dispatch requires remote RAM.
func (a *Agent) openImportedRangeReader(ctx context.Context, imported *checkpointImport) (context.Context, *worker.RemoteRangeReaderHolder, error) {
	ref := imported.Spec.RangeRestore
	if !imported.isRemoteUFFD() {
		if ref != nil {
			return ctx, nil, nil // Full import, including a pre-admission fallback.
		}
		return a.tryOpenRemoteRangeReader(ctx, imported.Receipt)
	}
	backend, ok := a.engine.(remoteUFFDCheckpointBackend)
	if !ok || !backend.UsesUFFDMemoryBackend() || a.checkpoints == nil {
		return ctx, nil, checkpointstore.ErrUnavailable
	}
	reader, err := a.checkpoints.OpenRangeChunkV2ForReceipt(ctx, imported.Receipt, ref, false)
	if err != nil {
		return ctx, nil, err
	}
	ctx, holder := worker.BindRemoteRangeReader(ctx, reader)
	return ctx, holder, nil
}

// Legacy CGUFFD1 is optional: its full archive still supplies local RAM.
func (a *Agent) tryOpenRemoteRangeReader(ctx context.Context, receipt checkpointstore.Receipt) (context.Context, *worker.RemoteRangeReaderHolder, error) {
	if !a.cfg.EnableRangeUFFDRestore || a.checkpoints == nil {
		return ctx, nil, nil
	}
	r, desc, _, err := a.checkpoints.OpenRangeChunkForReceipt(ctx, receipt, checkpointstore.RangeChunkReaderOptions{})
	if missingRangeCompanion(err) {
		return ctx, nil, nil
	}
	if err != nil {
		return ctx, nil, err
	}
	if r.LogicalSize() != uint64(desc.Runtime.MemoryMB)<<20 {
		r.Close()
		return ctx, nil, nil
	}
	ctx, holder := worker.BindRemoteRangeReader(ctx, r)
	return ctx, holder, nil
}

func (a *Agent) finishRangeRestore(id string, holder *worker.RemoteRangeReaderHolder, err error) {
	reader := holder.Take()
	if reader == nil {
		return
	}
	if err != nil {
		reader.Close()
		return
	}
	// Retain custody only for engines that did not take the reader. The
	// convergence pass must not race a late publication after native removal.
	a.mu.Lock()
	if !a.selfFenced.Load() {
		a.rangeReaders.Store(id, reader)
		reader = nil
	}
	a.mu.Unlock()
	if reader != nil {
		reader.Close()
	}
}

func (a *Agent) closeRemoteRangeReader(id string) {
	if reader, ok := a.rangeReaders.LoadAndDelete(id); ok {
		reader.(*checkpointstore.RangeChunkReader).Close()
	}
}
