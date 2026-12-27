package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/cwj2001/cellglen/internal/core"
)

// envdResponse retains only the response values consumed by lifecycle callers.
// Unavailable version metadata does not change HTTP readiness or native custody.
type envdResponse struct {
	status          int
	body            []byte
	envdVersion     string
	guestNetworkCap string
}

// Duplicated or comma-joined headers are not an acknowledgement.
func hasEnvdCapability(header http.Header, name, want string) bool {
	values := header.Values(name)
	return len(values) == 1 && values[0] == want
}

func envdVersionHeader(header http.Header) string {
	if versions := header.Values("X-Envd-Version"); len(versions) == 1 && core.ValidEnvdVersion(versions[0]) {
		return versions[0]
	}
	return ""
}

func (w *Worker) response(ctx context.Context, i core.Instance, method, path, token string, body any) (envdResponse, error) {
	return w.responseWithClient(ctx, w.client, i, method, path, token, body)
}

func (w *Worker) responseWithClient(ctx context.Context, client *http.Client, i core.Instance, method, path, token string, body any) (envdResponse, error) {
	baseURL, err := w.envdURL(i)
	if err != nil {
		return envdResponse{}, err
	}
	var data []byte
	if body != nil {
		data, err = json.Marshal(body)
		if err != nil {
			if path == "/health" {
				logSuspensionFailure(ctx, i, "", "health", "request-encode", err, 0)
			}
			return envdResponse{}, errors.New("cannot encode internal envd request")
		}
	}
	r, err := http.NewRequestWithContext(ctx, method, baseURL+path, bytes.NewReader(data))
	if err != nil {
		if path == "/health" {
			logSuspensionFailure(ctx, i, "", "health", "request-construct", err, 0)
		}
		return envdResponse{}, errors.New("cannot construct internal envd request")
	}
	if token != "" {
		r.Header.Set("X-Access-Token", token)
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	res, err := client.Do(r)
	if err != nil {
		if ctx.Err() != nil {
			if path == "/health" {
				logSuspensionFailure(ctx, i, "", "health", "request-context", ctx.Err(), 0)
			}
			return envdResponse{}, ctx.Err()
		}
		if path == "/health" {
			logSuspensionFailure(ctx, i, "", "health", "transport", err, 0)
		}
		return envdResponse{}, errors.New("internal envd transport failed")
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 65537))
	if err != nil || len(b) > 65536 {
		if path == "/health" {
			reason := "response-size"
			if err != nil {
				reason = "response-read"
			}
			logSuspensionFailure(ctx, i, "", "health", reason, err, res.StatusCode)
		}
		return envdResponse{status: res.StatusCode}, errors.New("invalid internal envd response")
	}
	value := envdResponse{status: res.StatusCode, body: b}
	if path == "/health" {
		value.envdVersion = envdVersionHeader(res.Header)
		if hasEnvdCapability(res.Header, "X-Envd-Guest-Network", "native-v1") {
			value.guestNetworkCap = "native-v1"
		}
	}
	return value, nil
}
func (w *Worker) expectResponse(ctx context.Context, i core.Instance, method, path, token string, body any, want int) (envdResponse, error) {
	value, err := w.response(ctx, i, method, path, token, body)
	if err != nil {
		return envdResponse{}, err
	}
	if value.status != want {
		if path == "/health" {
			logSuspensionFailure(ctx, i, "", "health", "response-status", nil, value.status)
		}
		return envdResponse{}, fmt.Errorf("internal envd operation refused (HTTP %d)", value.status)
	}
	return value, nil
}
func (w *Worker) expect(ctx context.Context, i core.Instance, method, path, token string, body any, want int) error {
	_, err := w.expectResponse(ctx, i, method, path, token, body, want)
	return err
}
func (w *Worker) Unfreeze(ctx context.Context, i core.Instance) error {
	if !identifier.MatchString(i.ID) || core.ValidateGuestPortMappings(i.Ports) != nil || len(i.AccessToken) < 32 {
		return errors.New("invalid thaw instance")
	}
	return w.expect(ctx, i, http.MethodPost, "/unfreeze", i.AccessToken, nil, http.StatusNoContent)
}
func (w *Worker) freeze(ctx context.Context, i core.Instance) error {
	value, err := w.response(ctx, i, http.MethodPost, "/freeze?maxWaitMs=1000", i.AccessToken, nil)
	if err != nil {
		return err
	}
	if value.status != http.StatusOK {
		return errors.New("envd did not confirm workload freeze")
	}
	var r struct {
		Frozen       *int   `json:"frozen"`
		Failed       *int   `json:"failed"`
		NotFrozen    *int   `json:"notFrozen"`
		Unobservable *int   `json:"unobservable"`
		Requested    *int   `json:"requested"`
		Mode         string `json:"mode"`
	}
	if json.Unmarshal(value.body, &r) != nil || r.Frozen == nil || r.Failed == nil || r.NotFrozen == nil || r.Unobservable == nil || r.Requested == nil || *r.Frozen < 2 || *r.Failed != 0 || *r.NotFrozen != 0 || *r.Unobservable != 0 || *r.Requested != *r.Frozen || r.Mode != "legacy" {
		return errors.New("envd workload freeze is incomplete or unobservable")
	}
	return nil
}

func (r *RunIdentity) UnmarshalJSON(b []byte) error {
	var fields struct {
		PID   *uint32 `json:"pid"`
		Start *uint64 `json:"start_ticks"`
		UID   *uint32 `json:"uid"`
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&fields) != nil || fields.PID == nil || fields.Start == nil || fields.UID == nil {
		return errors.New("invalid accepted run identity")
	}
	*r = RunIdentity{PID: *fields.PID, StartTicks: *fields.Start, UID: *fields.UID}
	return nil
}

// StartupError reports whether a failed startup has no remaining native state
// owned by that attempt. Callers must retain reservations while cleanup is pending.
type StartupError struct {
	cause                error
	stage                string
	cleanupComplete      bool
	nativeStarted        bool
	indeterminateCustody bool
}

func (e *StartupError) Error() string         { return e.cause.Error() }
func (e *StartupError) Unwrap() error         { return e.cause }
func (e *StartupError) CleanupComplete() bool { return e.cleanupComplete }

// NativeStarted reports durable native mutation intent, even when the creator
// returned no receipt. It does not assert a live process or completed cleanup.
func (e *StartupError) NativeStarted() bool { return e.nativeStarted }

// IndeterminateCustody reports that the original run could not be verified.
// Removing by slot alone could kill a different process.
func (e *StartupError) IndeterminateCustody() bool { return e.indeterminateCustody }

// IsIndeterminateCustody recognizes the same refusal across native failures,
// wrapped errors and execution-node replies. Pending alone is not a refusal.
func IsIndeterminateCustody(err error) bool {
	disposition, ok := errors.AsType[interface {
		error
		IndeterminateCustody() bool
	}](err)
	return ok && disposition.IndeterminateCustody()
}

// StartupStage returns the controlled lifecycle label, never guest or transport
// error text, command arguments, endpoints or credentials.
func (e *StartupError) StartupStage() string { return e.stage }
