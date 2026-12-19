package nodeagent

import (
	"context"
	"errors"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/worker"
)

// The companion supplies RAM only. The verified archive import still owns
// the VM state, disk, and graph fence; legacy archives use its RAM as well.
func (a *Agent) tryOpenRemoteRangeReader(ctx context.Context, receipt checkpointstore.Receipt) (context.Context, *checkpointstore.RangeChunkReader, error) {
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
	return worker.WithRemoteRangeReader(ctx, r), r, nil
}

func (a *Agent) finishRangeRestore(id string, reader *checkpointstore.RangeChunkReader, err error) {
	if reader == nil {
		return
	}
	if err != nil {
		reader.Close()
		return
	}
	// The UFFD backing closes its reader too. Close is idempotent; retain
	// custody for engines that did not select UFFD at startup.
	a.rangeReaders.Store(id, reader)
}

func (a *Agent) closeRemoteRangeReader(id string) {
	if reader, ok := a.rangeReaders.LoadAndDelete(id); ok {
		reader.(*checkpointstore.RangeChunkReader).Close()
	}
}
