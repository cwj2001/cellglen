package worker

import "errors"

// ErrRuntimeCPUUnsupported means containment could not be established. Callers
// must not retry execution without containment or advertise CPU protection.
var ErrRuntimeCPUUnsupported = errors.New("runtime CPU containment unsupported")

// RuntimeCPULimit is an explicitly supplied ceiling, not an entitlement. Values
// are Linux cpu.max microseconds; unlimited quotas are deliberately unsupported.
type RuntimeCPULimit struct {
	QuotaUS  uint64
	PeriodUS uint64
}

// RuntimeCPURunSpec is immutable for the lifetime of a created group. The parent
// must durably bind all four identity fields to its original accepted operation
// BEFORE calling CreateRun. Name is one fresh directory component, never a SID
// lookup or a path through which an existing group can be adopted.
type RuntimeCPURunSpec struct {
	Name        string
	PoolID      string
	Home        string
	OperationID string
	Limit       RuntimeCPULimit
	Weight      uint64
}

// RuntimeCPUDirectoryIdentity is meaningful only alongside the original receipt
// authenticated by its resource authority. Numbers alone never authorize adoption.
type RuntimeCPUDirectoryIdentity struct {
	Device uint64
	Inode  uint64
}

// RuntimeCPUReceipt reports custody, including partial creation. A non-nil run
// returned with an error MUST remain in parent recovery custody. Created with a
// zero Child identity means creation happened but original identity capture
// failed: this module will not remove a subsequently observed directory.
// Receipts contain no promise/commitment accounting and are not another ledger.
// BootID, directory identities, Spec and ParentLimit are immutable. Recovery
// requires the authenticated persisted ORIGINAL receipt under the same resource
// database/lock authority that accepted the operation; a caller-assembled receipt
// or matching path/identity numbers are not ownership evidence.
type RuntimeCPUReceipt struct {
	BootID      string
	RootPath    string
	Root        RuntimeCPUDirectoryIdentity
	Child       RuntimeCPUDirectoryIdentity
	Spec        RuntimeCPURunSpec
	ParentLimit RuntimeCPULimit
	Created     bool
	Configured  bool
	Retired     bool
}

// RuntimeCPUStatus is bounded raw observation of the original owned group.
// Missing/malformed counters are errors, never zero-valued healthy evidence.
type RuntimeCPUStatus struct {
	Limit        RuntimeCPULimit
	Weight       uint64
	UsageUS      uint64
	UserUS       uint64
	SystemUS     uint64
	Periods      uint64
	Throttled    uint64
	ThrottledUS  uint64
	Populated    bool
	Frozen       bool
	ProcessCount int
}

// RuntimeCPUPlacement is the original child's name relative to the configured
// delegated root. The helper independently pins that root from its root-owned
// config; caller-supplied device/inode values are not privilege authority.
type RuntimeCPUPlacement struct{ Name string }
