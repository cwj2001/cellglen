package server

import "sync/atomic"

// RetryBudget is shared by all ordinary creates on one controller. Count in
// twentieths of an RPC so a primary earns exactly 15%, without rounding drift.
// The first four retries are an advance against future earnings, not a refill
// on completion (which would allow unbounded retries under serial overload).
type RetryBudget struct {
	primaries atomic.Uint64
	credits   atomic.Int64
}

const (
	retryCost  = 20
	retryEarn  = 3
	retryFloor = 4 * retryCost
	retryCap   = 32 * retryCost
)

func (b *RetryBudget) Deposit() {
	credit := int64(retryEarn)
	if n := b.primaries.Add(1); n <= retryFloor/retryEarn+1 {
		// Bootstrap up to one retry per primary, then wait for 15% to catch up.
		if n <= retryFloor/retryCost {
			credit = retryCost
		} else {
			credit = max(0, int64(n)*retryEarn-retryFloor)
		}
	}
	for old := b.credits.Load(); credit > 0 && old < retryCap; old = b.credits.Load() {
		if b.credits.CompareAndSwap(old, min(retryCap, old+credit)) {
			return
		}
	}
}

func (b *RetryBudget) TryRetry() bool {
	for old := b.credits.Load(); old >= retryCost; old = b.credits.Load() {
		if b.credits.CompareAndSwap(old, old-retryCost) {
			return true
		}
	}
	return false
}
