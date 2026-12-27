//go:build !linux

package worker

import (
	"context"

	"github.com/cwj2001/cellglen/internal/diagnostics"
)

func (*Firecracker) readVMExitMetadata(context.Context, string) *diagnostics.VMExit { return nil }

func (*Firecracker) readVMLogs(_ context.Context, id string, _ bool) vmLogRecord {
	return vmLogRecord{SandboxLogs: diagnostics.SandboxLogs{SandboxID: id}}
}
