//go:build !linux

package worker

import (
	"context"

	"github.com/cwj2001/cellglen/internal/diagnostics"
)

func (*Firecracker) readVMLogs(_ context.Context, id string, _ bool) diagnostics.SandboxLogs {
	return diagnostics.SandboxLogs{SandboxID: id}
}
