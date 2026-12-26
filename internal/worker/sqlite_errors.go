package worker

import (
	"errors"

	"github.com/mattn/go-sqlite3"
	"golang.org/x/sys/unix"
)

// IsStorageFullError recognizes lack of space or quota on the write path.
// An aggregate with any other failure does not authorize emergency cleanup
// or automatic reopening of the ledger.
func IsStorageFullError(err error) bool {
	return matchSQLiteErrorCauses(err, func(e sqlite3.Error) bool {
		return e.Code == sqlite3.ErrFull || e.Code == sqlite3.ErrIoErr && (e.SystemErrno == unix.ENOSPC || e.SystemErrno == unix.EDQUOT)
	}, func(err error) bool {
		return errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT)
	})
}

func isRetryableLedgerError(err error) bool {
	return IsStorageFullError(err) || isSQLiteContentionError(err)
}

func isSQLiteFullResult(err error) bool {
	return matchSQLiteErrorCauses(err, func(e sqlite3.Error) bool { return e.Code == sqlite3.ErrFull }, nil)
}

func isSQLiteContentionError(err error) bool {
	return matchSQLiteErrorCauses(err, func(e sqlite3.Error) bool {
		return e.Code == sqlite3.ErrBusy || e.Code == sqlite3.ErrLocked
	}, nil)
}

// Match every cause so a transient SQLite error cannot hide a structural one.
func matchSQLiteErrorCauses(err error, sqliteMatch func(sqlite3.Error) bool, otherMatch func(error) bool) bool {
	switch e := err.(type) {
	case nil:
		return false
	case sqlite3.Error:
		return sqliteMatch(e)
	case *sqlite3.Error:
		return e != nil && sqliteMatch(*e)
	case interface{ Unwrap() []error }:
		errs := e.Unwrap()
		for _, cause := range errs {
			if !matchSQLiteErrorCauses(cause, sqliteMatch, otherMatch) {
				return false
			}
		}
		return len(errs) != 0
	case interface{ Unwrap() error }:
		return matchSQLiteErrorCauses(e.Unwrap(), sqliteMatch, otherMatch)
	default:
		return otherMatch != nil && otherMatch(err)
	}
}
