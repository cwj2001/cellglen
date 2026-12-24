// Package managementjson bounds management input before operation acceptance.
// It deliberately does not impose an execution or response deadline.
package managementjson

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

type allowanceKey struct{}

// NormalizeAllowanceSeconds defaults a zero policy and rejects values that
// cannot be used as a positive time.Duration in seconds.
func NormalizeAllowanceSeconds(seconds int) (int, error) {
	if seconds == 0 {
		return 10, nil
	}
	if seconds < 0 || int64(seconds) > (1<<63-1)/int64(time.Second) {
		return 0, errors.New("managementBodyTimeoutSeconds must be non-negative and representable as a duration")
	}
	return seconds, nil
}

// Allowance returns the effective read budget for a management JSON body.
func Allowance(seconds int) (time.Duration, error) {
	seconds, err := NormalizeAllowanceSeconds(seconds)
	if err != nil {
		return 0, err
	}
	return time.Duration(seconds) * time.Second, nil
}

// WithAllowance installs policy; the clock starts only when Decode reads input.
func WithAllowance(r *http.Request, allowance time.Duration) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), allowanceKey{}, allowance))
}

// Decode reads exactly one JSON value and its final HTTP framing. On success the
// read deadline is cleared before the caller can accept an effect. On failure an
// HTTP/1 connection is not reusable, and its original deadline stays armed to
// bound net/http's unread-body finalization. HTTP/2 keeps failures stream-local.
// Callers retain their established, secret-free pre-acceptance rejection format.
func Decode(w http.ResponseWriter, r *http.Request, value any, limit int64) error {
	return decode(w, r, value, limit, false)
}

// DecodeOptional has the same bounds as Decode but permits an empty body,
// including an empty stream whose framing must be read to confirm completion.
func DecodeOptional(w http.ResponseWriter, r *http.Request, value any, limit int64) error {
	if r.Body == nil || r.Body == http.NoBody {
		return nil
	}
	return decode(w, r, value, limit, true)
}

func decode(w http.ResponseWriter, r *http.Request, value any, limit int64, optional bool) (err error) {
	controller := http.NewResponseController(w)
	defer func() {
		if err != nil && r.ProtoMajor == 1 {
			r.Close = true
			w.Header().Set("Connection", "close")
			// Also stop unread-body finalization promptly on syntax/size errors.
			// Never clear a failed input's deadline and start an unbounded drain.
			_ = controller.SetReadDeadline(time.Now())
		}
	}()
	allowance, _ := r.Context().Value(allowanceKey{}).(time.Duration)
	if allowance <= 0 {
		return errors.New("management input allowance unavailable")
	}
	deadline := time.Now().Add(allowance)
	if err = controller.SetReadDeadline(deadline); err != nil {
		return errors.New("management input deadline unavailable")
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	switch err = decoder.Decode(value); {
	case err == nil:
		if err = decoder.Decode(&struct{}{}); err != io.EOF {
			return errors.New("request must contain exactly one JSON value")
		}
	case !optional || err != io.EOF:
		return err
	}
	// Buffered input can finish decoding after the wall-clock allowance. Never
	// transfer an already-expired input budget into consequential dispatch.
	if !time.Now().Before(deadline) {
		return errors.New("management input allowance exceeded")
	}
	if err = controller.SetReadDeadline(time.Time{}); err != nil {
		return errors.New("management input deadline reset unavailable")
	}
	return nil
}
