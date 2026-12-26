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
	switch e := err.(type) {
	case nil:
		return false
	case sqlite3.Error:
		return e.Code == sqlite3.ErrFull || e.Code == sqlite3.ErrIoErr && (e.SystemErrno == unix.ENOSPC || e.SystemErrno == unix.EDQUOT)
	case *sqlite3.Error:
		return e != nil && IsStorageFullError(*e)
	case interface{ Unwrap() []error }:
		errs := e.Unwrap()
		for _, cause := range errs {
			if !IsStorageFullError(cause) {
				return false
			}
		}
		return len(errs) != 0
	case interface{ Unwrap() error }:
		return IsStorageFullError(e.Unwrap())
	default:
		return errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT)
	}
}
