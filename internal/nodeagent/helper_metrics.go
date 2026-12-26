package nodeagent

import (
	"context"
	"io"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

const helperMetricsTimeout = 250 * time.Millisecond

func (a *Agent) writeHelperMetrics(ctx context.Context, w io.Writer) error {
	if a.cfg.Worker.Helper == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, helperMetricsTimeout)
	defer cancel()
	stats, ok, err := firecracker.ReadHelperStats(a.cfg.Worker.HelperContext(ctx), a.cfg.Worker.Helper)
	if err != nil || !ok {
		// The helper is optional and older daemons do not support this RPC.
		// Omit its series rather than inventing zeros or exposing error details.
		return nil
	}
	return stats.WritePrometheus(w)
}
