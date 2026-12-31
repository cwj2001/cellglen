//go:build linux

package worker

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"testing"
)

func TestRetireStandbyResolvesCancellationAtCommit(t *testing.T) {
	for _, tc := range []struct {
		name       string
		commitErr  error
		committed  bool
		unreadable bool
	}{
		{name: "rollback-canceled", commitErr: context.Canceled},
		{name: "rollback-deadline", commitErr: context.DeadlineExceeded},
		{name: "rollback-tx-done", commitErr: sql.ErrTxDone},
		{name: "commit-lost-ack", commitErr: context.Canceled, committed: true},
		{name: "commit-acknowledged", committed: true},
		{name: "unreadable-commit", commitErr: context.Canceled, committed: true, unreadable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, d, _, tpl := standbyEngineFixture(t, "")
			standby := mustPrepareStandby(t, f, tpl)
			n := f.w.resources
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			interruptNativeLedgerAck(t, n, func(_ driver.Conn, tx driver.Tx) error {
				if tc.committed {
					fcMust(t, tx.Commit())
				} else {
					fcMust(t, tx.Rollback())
				}
				if tc.unreadable {
					fcMust(t, n.readDB.Close())
				}
				cancel()
				return tc.commitErr
			})

			wantErr := tc.commitErr
			if wantErr == nil {
				wantErr = context.Canceled
			}
			err := f.RetireStandby(ctx, standby)
			if d.stops+d.cleans+d.kills != 0 {
				t.Fatalf("canceled retirement dispatched teardown: %v", err)
			}
			if tc.unreadable {
				if !errors.Is(err, errLedgerCommitUnproven) || !IsIndeterminateCustody(err) ||
					errors.Is(err, ErrStandbyRetirementRetry) || errors.Is(err, ctx.Err()) || !n.NativeCustodyUnknown(standby.NativeID) {
					t.Fatalf("unreadable WAL allowed retry or released custody: %v", err)
				}
				return
			}
			if !errors.Is(err, wantErr) || !errors.Is(err, ErrStandbyRetirementRetry) || IsIndeterminateCustody(err) {
				t.Fatalf("conclusive commit outcome was not retryable: %v", err)
			}
			if n.NativeCustodyUnknown(standby.NativeID) || !n.AdmissionWithDisk(1, 1, 1, 1).Accepting {
				t.Fatalf("conclusive commit outcome fenced custody or admission: %v", err)
			}
			state := nativeStandby
			if tc.committed {
				state = nativeRetiring
			}
			assertNativeState(t, n, "", state)
			fcMust(t, f.RetireStandby(t.Context(), standby))
			assertStandbyRetired(t, f, d, standby)
		})
	}
}

func TestNativeRetirementCancellationWithoutExactWALProofFencesCustody(t *testing.T) {
	for _, tc := range []struct{ name, damage string }{
		{name: "missing-native-owner", damage: `DELETE FROM metadata WHERE key LIKE 'native_owner:%'`},
		{name: "mismatched-logical-binding", damage: `UPDATE metadata SET value='foreign' WHERE key LIKE 'native_binding:%'`},
		{name: "wrong-authority", damage: `UPDATE metadata SET value='foreign' WHERE key='pool_uuid'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _, g := nativeStandbyFixture(t, Guaranteed)
			n, home := f.w.resources, f.w.config.Home
			claim, err := f.ClaimStandby(t.Context(), testStandbyID, testLogicalSID, g, testStandbyBirth)
			fcMust(t, err)
			fcMust(t, claim.Finish(true, true))
			original := n.nativeFor(testLogicalSID)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			interruptNativeLedgerAck(t, n, func(conn driver.Conn, tx driver.Tx) error {
				_, err := conn.(driver.ExecerContext).ExecContext(t.Context(), tc.damage, nil)
				fcMust(t, err)
				fcMust(t, tx.Commit())
				cancel()
				return sql.ErrTxDone
			})

			err = func() error {
				fcMust(t, n.beginResidentRemoval(testLogicalSID, home, true))
				defer n.endResidentRemoval(testLogicalSID)
				return n.beginNativeRetirement(ctx, testLogicalSID, home)
			}()
			if !errors.Is(err, errLedgerCommitUnproven) || !IsIndeterminateCustody(err) || errors.Is(err, sql.ErrTxDone) || errors.Is(err, ctx.Err()) {
				t.Fatalf("unproven commit was exposed as cancellation or success: %v", err)
			}
			n.mu.Lock()
			ledgerErr, recoverable := n.ledgerErr, n.ledgerErrRecoverable
			n.mu.Unlock()
			if !errors.Is(ledgerErr, errLedgerCommitUnproven) || recoverable || n.AdmissionWithDisk(1, 1, 1, 1).Accepting {
				t.Fatalf("unproven commit left admission open: %v", ledgerErr)
			}
			if n.nativeFor(testStandbyID) != original || n.nativeFor(testLogicalSID) != original {
				t.Fatalf("unproven commit changed indexed custody: %v", err)
			}
			if err := n.beginResidentRemoval(testLogicalSID, home, true); !IsIndeterminateCustody(err) {
				if err == nil {
					n.endResidentRemoval(testLogicalSID)
				}
				t.Fatalf("released removal guard allowed slot-directed teardown without proof: %v", err)
			}
		})
	}
}
