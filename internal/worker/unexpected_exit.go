package worker

import (
	"context"
	"errors"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

var ErrUnexpectedExitUnsupported = errors.New("read-only unexpected exit inspection unsupported")

// UnexpectedExitObservation is evidence for one accepted run, not authority
// to remove a sandbox after releasing its exclusive execution reservation.
type UnexpectedExitObservation struct {
	Exited     bool
	OOMKilled  bool
	Reason     string // oom_killed, signaled, exited, or process_missing
	Signal     int
	ExitCode   *int
	ObservedAt time.Time
	Run        RunIdentity
}

// UnexpectedExitInspector never repairs, fences or kills a run. Absence from
// inventory is only a hint; only a successful per-run proof can establish exit.
type UnexpectedExitInspector interface {
	ListLiveSandboxIDs(ctx context.Context) (map[string]bool, error)
	InspectUnexpectedExit(ctx context.Context, i core.Instance) (UnexpectedExitObservation, error)
}
