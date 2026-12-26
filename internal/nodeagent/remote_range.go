package nodeagent

import (
	"context"
	"errors"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/worker"
)

// The companion supplies RAM only. The verified archive import still owns
// the VM state, disk, and graph fence; legacy archives use its RAM as well.
func (a *Agent) tryOpenRemoteRangeReader(ctx context.Context, receipt checkpointstore.Receipt) (context.Context, *worker.RemoteRangeReaderHolder, error) {
	if !a.cfg.EnableRangeUFFDRestore || a.checkpoints == nil {
		return ctx, nil, nil
	}
	r, desc, _, err := a.checkpoints.OpenRangeChunkForReceipt(ctx, receipt, checkpointstore.RangeChunkReaderOptions{})
	if errors.Is(err, checkpointstore.ErrNotFound) || errors.Is(err, checkpointstore.ErrCorrupt) {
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
