package nodeagent

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Start from a normally retired binding so native resources and background
// cleanup do not participate in these tests of mutation and codec behavior.
func mutationRetiredInstance(t *testing.T, h *harness, s Service, i core.Instance, reason, startupPhase string) {
	t.Helper()
	ctx := t.Context()
	if reason == "" && startupPhase == "" {
		mustOK(t, s.Remove(ctx, i.ID))
		return
	}
	mustOK(t, s.Remove(WithInternalRemove(ctx), i.ID))
	tx, err := h.agent.journal.db.BeginTx(ctx, nil)
	mustOK(t, err)
	defer tx.Rollback()
	var payload []byte
	mustOK(t, tx.QueryRowContext(ctx, "SELECT payload FROM bindings WHERE id=? AND kind='instance' AND phase='removed'", i.ID).Scan(&payload))
	if startupPhase == "" {
		obs := worker.UnexpectedExitObservation{
			Exited: true, Reason: reason, OOMKilled: reason == "oom_killed", ObservedAt: i.CreatedAt,
		}
		mustOK(t, writeTerminalFailureTx(tx, i.ID, payload, &obs, nil))
	} else {
		var descriptor instanceDTO
		mustOK(t, json.Unmarshal(payload, &descriptor))
		descriptor.State, descriptor.AccessToken = "queued", ""
		payload, err = json.Marshal(descriptor)
		mustOK(t, err)
		_, err = tx.ExecContext(ctx, "UPDATE bindings SET phase=?, payload=? WHERE id=? AND kind='instance'", startupPhase, payload, i.ID)
		mustOK(t, err)
		raw, err := json.Marshal(refused("template_build_failed"))
		mustOK(t, err)
		_, err = tx.ExecContext(ctx, "UPDATE operations SET result=? WHERE sid=? AND key GLOB 'create:*'", raw, i.ID)
		mustOK(t, err)
	}
	mustOK(t, tx.Commit())
}

func assertMutationRefusal(t *testing.T, err error, code string) {
	t.Helper()
	want := ErrFailed
	if code == "not_found" {
		want = ErrNotFound
	}
	var execution *Error
	if !errors.Is(err, want) || !errors.As(err, &execution) || execution.Code != code ||
		!execution.Cleaned || execution.Pending || execution.Started {
		t.Fatalf("refusal = %#v, want %s with confirmed cleanup and no native effect", err, code)
	}
}

func TestTerminalAuthorityReadFailureDoesNotCommitNotFound(t *testing.T) {
	h := batchHarness(t, 2, 4)
	ctx, a := t.Context(), h.agent
	i, err := a.Create(ctx, h.request())
	mustOK(t, err)
	mutationRetiredInstance(t, h, a, i, "oom_killed", "")
	// Only the writer sees this malformed shadow. A lookup outside the
	// lifetime transaction would incorrectly succeed on the WAL reader.
	catalogExec(t, a.journal.db, "CREATE TEMP TABLE authority(key TEXT PRIMARY KEY)")
	q := TimeoutRequest{ID: i.ID, OperationID: "retry", TimeoutSeconds: 60}
	_, err = h.client.SetTimeout(ctx, q)
	requirePending(t, err)
	var recorded bool
	mustOK(t, a.journal.reader().QueryRow(`SELECT EXISTS(SELECT 1 FROM operations WHERE key=?)`, "lifetimeSet:"+i.ID+":retry").Scan(&recorded))
	if recorded {
		t.Fatal("journaled a definitive answer after a failed authority lookup")
	}
	catalogExec(t, a.journal.db, "DROP TABLE temp.authority")
	_, err = h.client.SetTimeout(ctx, q)
	assertMutationRefusal(t, err, "sandbox_oom_killed")
}

func TestAsyncFailureAuthorityReadErrorsAreRetryable(t *testing.T) {
	h := batchHarness(t, 2, 4)
	ctx, a := t.Context(), h.agent
	i, err := a.Create(ctx, h.request())
	mustOK(t, err)
	mustOK(t, a.Remove(ctx, i.ID))
	i.State = "queued"
	catalogExec(t, a.journal.db, "UPDATE bindings SET payload=? WHERE id=?", fixtureJSON(t, instanceWire(i)), i.ID)
	// The binding and command identity are readable, but the result query
	// itself fails in SQLite (malformed JSON), rather than returning no row.
	catalogExec(t, a.journal.db, "UPDATE operations SET result='{' WHERE sid=? AND key GLOB 'create:*'", i.ID)
	_, err = a.Suspend(ctx, i.ID, "resident", "try")
	requirePending(t, err)
	_, err = a.UpdateNetwork(ctx, UpdateNetworkRequest{ID: i.ID, OperationID: "try"})
	requirePending(t, err)
	_, err = a.Capture(ctx, i.ID, "try")
	requirePending(t, err)
	_, err = a.RefreshStorage(ctx, i.ID, "try")
	requirePending(t, err)
	_, err = a.SetTimeout(ctx, TimeoutRequest{ID: i.ID, OperationID: "try", TimeoutSeconds: 60})
	requirePending(t, err)
	if _, err = a.ListSandboxVolumes(ctx, i.ID); err == nil || errors.Is(err, ErrNotFound) || errors.Is(err, ErrFailed) {
		t.Fatalf("volume lookup lost authority error: %v", err)
	}
	a.mu.Lock()
	_, err = a.rewindInstanceLocked(ctx, i.ID, false)
	a.mu.Unlock()
	if err == nil || errors.Is(err, ErrSandboxNotFound) || errors.Is(err, ErrFailed) {
		t.Fatalf("rewind lost authority error: %v", err)
	}
	_, _, err = a.DataTarget(guestproxy.WithNativeEnvdRoute(ctx), i.ID, i.AccessToken, core.EnvdPort)
	if !errors.Is(err, errTrafficCancelled) {
		t.Fatalf("expected retryable native traffic refusal, got %v", err)
	}
}

func TestLifecycleMutationsRefuseRetiredSandbox(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		for _, tc := range []struct {
			name, exit, startupPhase, code string
		}{
			{"oom", "oom_killed", "", "sandbox_oom_killed"},
			{"unexpected", "process_missing", "", "sandbox_failed"},
			{"healthy_delete", "", "", "not_found"},
			{"startup_cancelling", "", "cancelling", "sandbox_failed"},
			{"startup_removing", "", "removing", "sandbox_failed"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ctx := t.Context()
				i, err := s.Create(ctx, h.request())
				mustOK(t, err)
				lease := TimeoutRequest{ID: i.ID, OperationID: "original", TimeoutSeconds: 7200}
				original, err := s.SetTimeout(ctx, lease)
				mustOK(t, err)
				mutationRetiredInstance(t, h, s, i, tc.exit, tc.startupPhase)
				suspension := s.(SuspensionService)
				for _, level := range []string{"resident", "hibernate", "remote"} {
					_, err := suspension.Suspend(ctx, i.ID, level, "fresh")
					assertMutationRefusal(t, err, tc.code)
				}
				_, err = suspension.Resume(ctx, i.ID, "fresh")
				assertMutationRefusal(t, err, tc.code)
				_, err = s.Capture(ctx, i.ID, "capture-"+i.ID)
				assertMutationRefusal(t, err, tc.code)
				_, err = s.RefreshStorage(ctx, i.ID, "fresh")
				assertMutationRefusal(t, err, tc.code)
				_, err = s.(NetworkUpdateService).UpdateNetwork(ctx, UpdateNetworkRequest{ID: i.ID, OperationID: "fresh"})
				assertMutationRefusal(t, err, tc.code)
				_, err = s.SetTimeout(ctx, TimeoutRequest{ID: i.ID, OperationID: "fresh", TimeoutSeconds: 8000})
				assertMutationRefusal(t, err, tc.code)
				query := diagnostics.Query{Kind: "operation", Key: "lifetimeSet:" + i.ID + ":fresh"}
				report, err := s.(DiagnosticService).Diagnostics(ctx, query)
				mustOK(t, err)
				if report.Availability != "available" || report.ReasonCode != "" || len(report.Operations) != 1 ||
					report.Operations[0].State != "failed" || report.Operations[0].ReasonCode != tc.code {
					t.Fatalf("failed timeout reported as corrupt: %+v", report)
				}

				replayed, err := s.SetTimeout(ctx, lease)
				mustOK(t, err)
				if replayed.AccessToken != original.AccessToken || !replayed.ExpiresAt.Equal(original.ExpiresAt) {
					t.Fatalf("historical lifetime replay changed execution: deadline = %s, want %s", replayed.ExpiresAt, original.ExpiresAt)
				}
				lease.TimeoutSeconds++
				if _, err := s.SetTimeout(ctx, lease); !errors.Is(err, ErrConflict) {
					t.Fatalf("changed historical request returned %v, want ErrConflict", err)
				}

				v := s.(LiveVolumeService)
				checkVolume := func(err error) {
					t.Helper()
					// Local volumes return the sentinel directly, without an RPC disposition.
					if s == h.agent && tc.code == "not_found" {
						if !errors.Is(err, ErrNotFound) {
							t.Fatalf("deleted volume sandbox: got %v, want ErrNotFound", err)
						}
						return
					}
					assertMutationRefusal(t, err, tc.code)
				}
				_, err = v.AttachSandboxVolume(ctx, LiveVolumeAttachRequest{SandboxID: i.ID, VolumeID: "volume"})
				checkVolume(err)
				err = v.DetachSandboxVolume(ctx, LiveVolumeDetachRequest{SandboxID: i.ID, VolumeID: "volume"})
				checkVolume(err)
				_, err = v.ListSandboxVolumes(ctx, i.ID)
				checkVolume(err)

				status := http.StatusGone
				if tc.code == "not_found" {
					status = http.StatusNotFound
				}
				gen := strconv.FormatUint(i.Owner.Generation, 10)
				for _, route := range []string{"rewind", "checkpoints/step", "checkpoints/step/fork", "checkpoints/steps"} {
					checkMutationRewindHTTP(t, h, i.ID, route, gen, status, tc.code)
				}
				checkMutationRewindHTTP(t, h, i.ID, "rewind", strconv.FormatUint(i.Owner.Generation+1, 10), http.StatusForbidden, "")
				if status == http.StatusGone {
					wrong := i.Owner
					wrong.Generation++
					out := h.agent.executeLiveVolumeCommand(ctx, command{Operation: volumeListOperation, ID: i.ID}, &wrong)
					if out.Code != "owner_mismatch" {
						t.Fatalf("wrong owner learned volume failure: %s", out.Code)
					}
					backend := agentRewindBackend{h.agent}
					identity := rewindIdentity(i)
					identity.AccessToken = "wrong"
					if err := backend.VerifySandboxState(ctx, identity); !errors.Is(err, ErrRewindIdentityMismatch) {
						t.Fatalf("wrong identity learned rewind failure: %v", err)
					}
				}
			})
		}
	})
}

func checkMutationRewindHTTP(t *testing.T, h *harness, id, route, gen string, status int, errorCode string) {
	t.Helper()
	method, body := http.MethodPost, `{"step":"prior","count":1}`
	if route == "checkpoints/steps" {
		method, body = http.MethodGet, ""
	} else if route != "checkpoints/step/fork" {
		body = `{"step":"prior"}`
	}
	url := "/v1/sandboxes/" + id + "/" + route
	if h.server != nil {
		url = h.server.URL + url
	}
	r, err := http.NewRequestWithContext(t.Context(), method, url, strings.NewReader(body))
	mustOK(t, err)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(HeaderGeneration, gen)
	var res *http.Response
	if h.server != nil {
		res, err = h.client.http.Do(r)
		mustOK(t, err)
	} else {
		w := httptest.NewRecorder()
		h.agent.Handler().ServeHTTP(w, r)
		res = w.Result()
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	mustOK(t, err)
	if res.StatusCode != status {
		t.Fatalf("rewind %s: status = %d, want %d: %s", route, res.StatusCode, status, raw)
	}
	var reply struct {
		Code      int    `json:"code"`
		ErrorCode string `json:"error_code"`
		Message   string `json:"message"`
	}
	mustOK(t, json.Unmarshal(raw, &reply))
	if status == http.StatusGone {
		if reply.Code != status || reply.ErrorCode != errorCode || reply.Message == "" {
			t.Fatalf("rewind %s: incomplete terminal failure JSON: %s", route, raw)
		}
	} else if reply.ErrorCode != "" {
		t.Fatalf("rewind %s: disclosed failure in a %d response: %s", route, status, raw)
	}
}

func TestLiveVolumeTerminalFailureRejectsUnconfirmedCleanup(t *testing.T) {
	q := command{Operation: volumeAttachOperation, ID: "sandbox", VolumeID: "volume"}
	for _, code := range []string{"sandbox_oom_killed", "sandbox_failed"} {
		for _, flags := range []string{"", `,"pending":true,"nativeStarted":true`} {
			wire := `{"format":3,"owner":{"nodeId":"node","incarnation":"incarnation","generation":1},"code":"` + code + `"` + flags + `}`
			if _, err := decodeLiveVolumeResponse(strings.NewReader(wire), q); !errors.Is(err, errLiveVolumeWire) {
				t.Fatalf("accepted unconfirmed cleanup for %s: %v", wire, err)
			}
		}
	}
}
