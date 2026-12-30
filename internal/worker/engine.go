package worker

import (
	"context"
	"net/netip"

	"github.com/cwj2001/cellglen/internal/core"
)

// Engine executes lifecycle operations on the instance's recorded execution node.
// Native URLs remain node-local; remote adapters own their authenticated relay.
type Engine interface {
	Provision(context.Context, core.Instance, core.Storage) (core.LifecycleResult, error)
	Restore(context.Context, core.Instance, core.Storage, core.Snapshot) (core.LifecycleResult, error)
	Capture(context.Context, core.Instance, string) (string, error)
	Unfreeze(context.Context, core.Instance) error
	Remove(context.Context, core.Instance) error
	RemoveSnapshot(context.Context, core.Snapshot) error
	IsRunning(context.Context, core.Instance) (bool, error)
	RunningIDs(context.Context) (map[string]bool, error)
	SyncCredentials(context.Context, core.Instance, core.Storage) error
	Config() Config
}

// FencedRemover retires a sandbox only after proving native execution has ended.
type FencedRemover interface {
	RemoveFenced(context.Context, core.Instance) error
}

// DirectPeerEngine resolves the node-local address for published guest ports.
type DirectPeerEngine interface {
	DirectPeerAddr(sandboxID string) (netip.Addr, error)
}

// SuspensionIntent identifies the node's accepted operation, its recorded origin
// (ready, paused or hibernated), and the original freeze operation of this cycle.
// Neither key is a SID-only key.
type SuspensionIntent struct {
	Origin       string
	OperationKey string
	FreezeKey    string
}

// SuspensionEngine is an optional same-node continuation capability. The node
// serializes each SID and owns operation identity, cancellation and expiry.
// Pause/Resume may redeliver the same accepted desired state after an uncertain
// ACK; capture and restore must never be blindly replayed.
type SuspensionEngine interface {
	// BeginResidentResume retains proof handles for one paused-origin invocation,
	// never proof results. The caller must release it; native CLI/Full operations
	// cannot run in this scope.
	BeginResidentResume(context.Context, core.Instance, SuspensionIntent) (context.Context, func(), error)
	PauseResident(context.Context, core.Instance, SuspensionIntent) error
	ResumeResident(context.Context, core.Instance, core.Storage, SuspensionIntent) error
	// CaptureSuspended returns success only after proving the accepted run
	// remains paused following the snapshot effect.
	CaptureSuspended(context.Context, core.Instance, string, SuspensionIntent) (string, error)
	RestoreSuspended(context.Context, core.Instance, core.Storage, core.Snapshot, SuspensionIntent) error
	ProveResidentPaused(context.Context, core.Instance) error
	// ProveResidentRunning checks accepted physical execution and envd health
	// only; remote storage/application readiness belongs to deep restore.
	ProveResidentRunning(context.Context, core.Instance) error
	// ProveSuspensionRunning returns optional metadata from its existing health
	// observation only after all continuation readiness guards succeed.
	ProveSuspensionRunning(context.Context, core.Instance, core.Storage, SuspensionIntent) (core.LifecycleResult, error)
}
