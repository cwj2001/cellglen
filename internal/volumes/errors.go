package volumes

import "errors"

// Callers can use errors.Is even when an operation adds context.
var (
	ErrInvalidInput       = errors.New("invalid volume input")
	ErrNotFound           = errors.New("volume or object not found")
	ErrAlreadyExists      = errors.New("volume already exists")
	ErrVolumeBusy         = errors.New("volume busy")
	ErrVolumeInUse        = errors.New("volume in use")
	ErrAttachmentNotFound = errors.New("volume attachment not found")
	ErrStaleFenceToken    = errors.New("stale volume fence token")
	ErrRevisionConflict   = errors.New("volume revision conflict")
	ErrQuotaExceeded      = errors.New("volume quota exceeded")
	ErrCorrupt            = errors.New("volume integrity check failed")
	ErrUnsupportedState   = errors.New("unsupported volume lifecycle transition")
	ErrPreconditionFailed = errors.New("object write precondition failed")
)
