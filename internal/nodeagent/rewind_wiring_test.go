package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestAgentStepHTTPIdentityOwnershipAndPurge(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		ctx := t.Context()
		i, err := s.Create(ctx, h.request())
		mustOK(t, err)
		call := func(path, body string, status int, generation string) map[string]any {
			t.Helper()
			method := http.MethodPost
			if body == "" {
				method = http.MethodGet
			}
			url := "/v1/sandboxes/" + i.ID + "/" + path
			if h.server != nil {
				url = h.server.URL + url
			}
			r, err := http.NewRequestWithContext(ctx, method, url, strings.NewReader(body))
			mustOK(t, err)
			r.Header.Set("Content-Type", "application/json; charset=utf-8")
			r.Header.Set(phaseTraceHeader, "1")
			if generation != "" {
				headers(r, h.cfg.ID, h.agent.Incarnation(), h.cfg.ClusterID, 0)
				r.Header.Set(HeaderGeneration, generation)
			}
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
			if res.StatusCode != status || strings.Contains(string(raw), i.AccessToken) || strings.Contains(string(raw), "platform-") || strings.Contains(string(raw), "engineRef") {
				t.Fatalf("%s: status=%d, unsafe or unexpected response", path, res.StatusCode)
			}
			var out map[string]any
			mustOK(t, json.Unmarshal(raw, &out))
			if status >= 400 {
				if len(out) != 1 || out["error"] == nil {
					t.Fatalf("invalid error contract: %v", out)
				}
			} else {
				var timings map[string]int64
				mustOK(t, json.Unmarshal([]byte(res.Header.Get(phaseBreakdownHeader)), &timings))
				if out["sandboxID"] != i.ID || len(timings) == 0 {
					t.Fatal("response lost identity or trace")
				}
			}
			return out
		}
		const capture = "checkpoints/step"
		first := call(capture, `{"step":"before"}`, 201, "")
		if first["name"] != "before" || first["sequence"] != float64(1) || first["active"] != true || !strings.HasPrefix(first["artifactRef"].(string), "step-p") || first["createdAt"] == nil || first["evictedSteps"] != nil {
			t.Fatalf("capture: %+v", first)
		}
		call(capture, `{"step":"before"}`, 409, "0")
		call(capture, `{"step":"after"}`, 201, "1")
		call("rewind", `{"step":"missing"}`, 404, "")
		mustOK(t, h.agent.validateStartupOwnership(ctx))
		extended, err := s.SetTimeout(ctx, TimeoutRequest{ID: i.ID, OperationID: "extend", TimeoutSeconds: 7200})
		mustOK(t, err)
		out := call("rewind", `{"step":"before"}`, 200, "0")
		if out["previousGeneration"] != float64(0) || out["generation"] != float64(1) || out["step"] != "before" || out["restoredAt"] == nil || out["identityPreserved"] != true {
			t.Fatalf("rewind response: %+v", out)
		}
		h.engine.mu.Lock()
		live := h.engine.live[i.ID]
		h.engine.mu.Unlock()
		if !rewindIdentity(live).Equal(rewindIdentity(extended)) || !slices.Equal(live.Ports, i.Ports) || !live.CreatedAt.Equal(i.CreatedAt) {
			t.Fatal("in-place restore changed native identity or lease")
		}
		list := call("checkpoints/steps", "", 200, "1")
		steps := list["steps"].([]any)
		if list["generation"] != float64(1) || len(steps) != 2 || steps[0].(map[string]any)["active"] != true || steps[1].(map[string]any)["active"] != false {
			t.Fatalf("list after rewind: %+v", list)
		}
		overwrite := call(capture, `{"step":"before","overwrite":true}`, 201, "")
		if overwrite["artifactRef"] == first["artifactRef"] || overwrite["sequence"] != float64(3) {
			t.Fatal("overwrite reused old artifact")
		}
		mustOK(t, s.Remove(ctx, i.ID))
		call("checkpoints/steps", "", 404, "")
		refs, err := h.engine.SnapshotRefs(ctx)
		mustOK(t, err)
		if _, err = h.agent.rewind.ListSteps(i.ID); !errors.Is(err, ErrSandboxNotFound) || len(refs) != 0 {
			t.Fatalf("steps survived removal: %v %v", refs, err)
		}
	})
}

func TestAgentStepRequestValidation(t *testing.T) {
	h, e := autoPauseHarness(t, 12000, 12003)
	s := startSuspensionHarness(t, h, e, true)
	i, err := s.Create(t.Context(), h.request())
	mustOK(t, err)
	request := func(id, path, media, body string, status int, headers ...string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/v1/sandboxes/"+id+"/"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", media)
		for n := 0; n < len(headers); n += 2 {
			r.Header.Add(headers[n], headers[n+1])
		}
		w := httptest.NewRecorder()
		h.agent.Handler().ServeHTTP(w, r)
		if w.Code != status || w.Header().Get(phaseBreakdownHeader) != "" || !json.Valid(w.Body.Bytes()) {
			t.Fatalf("%s: status=%d want=%d body=%s", path, w.Code, status, w.Body.String())
		}
	}
	const capture, media, good = "checkpoints/step", "application/json", `{"step":"safe"}`
	request("bad.id", capture, media, good, 400)
	request("missing", capture, media, good, 404)
	request(i.ID, capture, "text/plain", good, 400)
	request(i.ID, capture, "", good, 400)
	for _, body := range []string{`{`, `{}`, `{"step":"/bad"}`, `{"step":"a","other":1}`, good + `{}`, good + strings.Repeat(" ", 16<<10)} {
		request(i.ID, capture, media, body, 400)
	}
	request(i.ID, "rewind", media, `{"step":"safe","overwrite":false}`, 400)
	for _, name := range []string{HeaderNodeID, HeaderClusterID, HeaderIncarnation, HeaderGeneration} {
		request(i.ID, capture, media, good, 403, name, "wrong")
	}
	request(i.ID, capture, media, good, 403, HeaderGeneration, "2")
	request(i.ID, capture, media, good, 403, HeaderGeneration, "0", HeaderGeneration, "0")
	h.agent.mu.Lock()
	h.agent.active[i.ID] = true
	h.agent.mu.Unlock()
	request(i.ID, capture, media, good, 409)
	h.agent.mu.Lock()
	delete(h.agent.active, i.ID)
	h.agent.mu.Unlock()
	request(i.ID, capture, media, good, 201)
	e.removeErr = true
	request(i.ID, "rewind", media, good, 503)
	e.removeErr = false
	e.mu.Lock()
	clear(e.artifacts)
	e.mu.Unlock()
	request(i.ID, "rewind", media, good, 404)
	running, err := e.IsRunning(t.Context(), i)
	mustOK(t, err)
	if !running {
		t.Fatal("missing artifact destroyed the running VM")
	}
	mustOK(t, e.Remove(t.Context(), i))
	request(i.ID, capture, media, `{"step":"new"}`, 404)
	mustOK(t, s.Remove(t.Context(), i.ID))
}

func TestAgentStepRequiresControllerAndSurvivesOwnershipReopen(t *testing.T) {
	h := protocolHarness(t)
	i, err := h.agent.Create(t.Context(), h.request())
	mustOK(t, err)
	path := "/v1/sandboxes/" + i.ID + "/checkpoints/step"
	r := httptest.NewRequest(http.MethodPost, path, nil)
	w := httptest.NewRecorder()
	h.agent.Handler().ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("missing mTLS peer accepted")
	}
	tr, err := transport(h.ca.identity(t, "gateway"), "gateway", h.cfg.ID)
	mustOK(t, err)
	defer tr.CloseIdleConnections()
	res, err := (&http.Client{Transport: tr}).Post(h.server.URL+path, "application/json", strings.NewReader(`{"step":"test"}`))
	mustOK(t, err)
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatal("non-controller peer accepted")
	}
	_, err = h.agent.rewind.CaptureStep(t.Context(), CaptureStepRequest{Identity: rewindIdentity(i), Step: "restart"})
	mustOK(t, err)
	h.stop()
	h.start()
	mustOK(t, h.agent.Remove(t.Context(), i.ID))
	refs, err := h.engine.SnapshotRefs(t.Context())
	mustOK(t, err)
	if len(refs) != 0 {
		t.Fatal("restart orphaned step snapshots")
	}
}

func TestRewindRetryAfterReplacementFailure(t *testing.T) {
	h := protocolHarness(t)
	ctx := t.Context()
	i, err := h.agent.Create(ctx, h.request())
	mustOK(t, err)
	id := rewindIdentity(i)
	for _, name := range []string{"earlier", "retry", "later"} {
		rewindTestCapture(t, h.agent.rewind, id, name)
	}
	_, err = h.agent.rewind.Rewind(ctx, RewindRequest{Identity: id, Step: "earlier"})
	mustOK(t, err)
	// The engine rejects mismatched storage only at Provision, after Remove.
	h.engine.storage.CredentialsFile = "unavailable"
	_, err = h.agent.rewind.Rewind(ctx, RewindRequest{Identity: id, Step: "retry"})
	if err == nil {
		t.Fatal("replacement failure not surfaced")
	}
	live, err := h.engine.IsRunning(ctx, i)
	mustOK(t, err)
	if live {
		t.Fatal("failed replacement left the source running")
	}
	h.stop()
	h.engine.storage = h.cfg.StorageBindings[0].Storage
	h.start()
	pending, err := h.client.Instance(ctx, i.ID)
	if err == nil || pending.State != "rewind-pending" {
		t.Fatalf("lost rewind transition: %q, %v", pending.State, err)
	}
	stepCatalogHTTP(t, h, i.ID, "rewind", `{"step":"later"}`, http.StatusConflict, nil)
	stepCatalogHTTP(t, h, i.ID, "rewind", `{"step":"retry"}`, http.StatusOK, nil)
	list := stepCatalogList(t, h, i.ID)
	if list.Generation != 2 || len(list.Steps) != 3 || !list.Steps[1].Active {
		t.Fatalf("retry lost history or advanced generation twice: %+v", list)
	}
	current, err := h.client.Instance(ctx, i.ID)
	mustOK(t, err)
	if current.State != "running" || !rewindIdentity(current).Equal(id) {
		t.Fatal("retry changed identity or failed to publish readiness")
	}
	mustOK(t, h.agent.Remove(ctx, i.ID))
}

func TestRewindCaptureIntentSurvivesCrash(t *testing.T) {
	h := protocolHarness(t)
	ctx := t.Context()
	i, err := h.agent.Create(ctx, h.request())
	mustOK(t, err)
	kept := rewindTestCapture(t, h.agent.rewind, rewindIdentity(i), "kept")
	for _, acknowledged := range []bool{false, true} {
		snapID, err := h.agent.newID(true)
		mustOK(t, err)
		ref := ""
		if acknowledged {
			ref = stepEngineRef(snapID)
		}
		// The native snapshot exists, but no name commit identifies it.
		_, err = h.agent.journal.db.Exec("INSERT INTO authority VALUES(?,?)", stepOwnershipKey(i.ID, snapID), ref)
		mustOK(t, err)
		_, err = h.engine.Capture(ctx, i, snapID)
		mustOK(t, err)
	}
	h.stop()
	h.start()
	refs, err := h.engine.SnapshotRefs(ctx)
	mustOK(t, err)
	list := stepCatalogList(t, h, i.ID)
	if !slices.Equal(refs, []string{kept.Artifact.Meta["engineRef"]}) || len(list.Steps) != 1 || list.Steps[0].Name != kept.Name {
		t.Fatalf("recovery confused owned and named native steps: %v %+v", refs, list)
	}
	mustOK(t, h.agent.Remove(ctx, i.ID))
}

type nativeStepEngine struct {
	*stateEngine
	captured, restored string
}

func (e *nativeStepEngine) CaptureStepInPlace(ctx context.Context, i core.Instance, id string) (string, int64, error) {
	e.captured = id
	ref, err := e.Capture(ctx, i, id)
	return ref, 4096, err
}

func (e *nativeStepEngine) RestoreStepInPlace(ctx context.Context, i core.Instance, storage core.Storage, snap core.Snapshot) error {
	if snap.SourceID != i.ID || snap.Endpoint != storage.Endpoint || snap.Bucket != storage.Bucket || snap.Owner != i.Owner || snap.Egress.Digest != i.Egress.Digest || snap.State != "ready" {
		return errors.New("lost captured binding")
	}
	e.restored = snap.ID
	return e.ProveSnapshot(ctx, snap)
}

func TestAgentRewindRejectsChangedNetworkBeforeReplacement(t *testing.T) {
	ctx := t.Context()
	h, _ := autoPauseHarness(t, 12000, 12003)
	e := &struct {
		*nativeStepEngine
		rulesPolicy
		networkUpdateEngine
	}{&nativeStepEngine{stateEngine: h.engine}, rulesPolicy{}, &updateNetworkTestEngine{domainLifecycleEngine: &domainLifecycleEngine{}, genByID: make(map[string]uint32)}}
	s := startRemoteSuspensionHarness(t, h, e, true)
	a := h.agent
	a.egressDNS.listen = loopbackDNSListen
	a.egressBroker.listen = loopbackBrokerListen
	q := rulesRequest(h)
	q.AutoPause = false
	i, err := s.Create(ctx, q)
	mustOK(t, err)
	id := rewindIdentity(i)
	withBroker := rewindTestCapture(t, a.rewind, id, "broker")
	encoded, err := json.Marshal(withBroker.Artifact)
	mustOK(t, err)
	if strings.Contains(string(encoded), rulesSecret) {
		t.Fatal("step persisted a dynamic credential")
	}

	reject := func(step string, current core.Instance) {
		t.Helper()
		a.mu.Lock()
		stream, finish, err := a.registerDataStreamLocked(ctx, current)
		a.mu.Unlock()
		mustOK(t, err)
		defer finish()
		r := httptest.NewRequest(http.MethodPost, "/v1/sandboxes/"+i.ID+"/rewind", strings.NewReader(`{"step":"`+step+`"}`))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		live, phase, err := a.journal.instance(i.ID)
		mustOK(t, err)
		generation, err := a.rewind.Generation(i.ID)
		mustOK(t, err)
		if w.Code != http.StatusConflict || phase != "ready" || live.Egress.Digest != current.Egress.Digest ||
			e.restored != "" || generation != 0 || stream.Err() != nil {
			t.Fatalf("rejected rewind: HTTP %d, phase=%s restored=%q generation=%d stream=%v", w.Code, phase, e.restored, generation, stream.Err())
		}
	}

	// Removing only the dynamic hosts keeps the base policy, but changes
	// the broker grant that a same-ID rewind must match exactly.
	plain, err := a.UpdateNetwork(ctx, UpdateNetworkRequest{ID: i.ID, OperationID: "clear", Egress: q.Egress})
	mustOK(t, err)
	if !i.Egress.HasBroker() || plain.Egress.HasBroker() || !egress.SameBasePolicy(i.Egress, plain.Egress) || i.Egress.Digest == plain.Egress.Digest {
		t.Fatal("expected only the broker projection to change")
	}
	reject(withBroker.Name, plain)
	withoutBroker := rewindTestCapture(t, a.rewind, id, "plain")
	denied, err := a.UpdateNetwork(ctx, UpdateNetworkRequest{ID: i.ID, OperationID: "deny"})
	mustOK(t, err)
	if egress.SameBasePolicy(plain.Egress, denied.Egress) {
		t.Fatal("expected a different base policy")
	}
	reject(withoutBroker.Name, denied)

	// Rotated secret bytes are not part of the policy. Reinstating the exact
	// host grant permits the original step with the current broker session.
	rotated, err := a.UpdateNetwork(ctx, UpdateNetworkRequest{ID: i.ID, OperationID: "rotate", Egress: q.Egress,
		DynamicCredentials: []egressbroker.DynamicRoute{{Host: "api.example.com", Headers: map[string][]byte{"X-Api-Key": []byte("rotated-fixture")}}}})
	mustOK(t, err)
	result, err := a.rewind.Rewind(ctx, RewindRequest{Identity: id, Step: withBroker.Name})
	mustOK(t, err)
	if rotated.Egress.Digest != i.Egress.Digest || result.Generation != 1 || e.restored != withBroker.Artifact.Meta["snapshotID"] {
		t.Fatal("matching captured policy did not restore the original step")
	}
	checkRulesSession(t, a, i.ID, "rotated-fixture")
	mustOK(t, s.Remove(ctx, i.ID))
}

func TestAgentRewindOnlyFallsBackForMissingEgressMetadata(t *testing.T) {
	for _, malformed := range []bool{false, true} {
		name := "absent"
		if malformed {
			name = "malformed"
		}
		t.Run(name, func(t *testing.T) {
			h := protocolHarness(t)
			ctx := t.Context()
			i, err := h.agent.Create(ctx, h.request())
			mustOK(t, err)
			legacy := rewindTestCapture(t, h.agent.rewind, rewindIdentity(i), "old")
			rewindTestCapture(t, h.agent.rewind, rewindIdentity(i), "unrecoverable-name")
			if malformed {
				legacy.Artifact.Meta["egress"] = `{}`
			} else {
				delete(legacy.Artifact.Meta, "egress")
			}
			raw, err := json.Marshal(rewindTarget{Step: legacy, Generation: 3})
			mustOK(t, err)
			_, err = h.agent.journal.db.Exec(`INSERT INTO authority VALUES(?,?);
				UPDATE bindings SET phase='rewind-pending' WHERE id=?;
				DROP TABLE step_checkpoints; DROP TABLE step_catalogs; DELETE FROM authority WHERE key=?`,
				"rewind:"+i.ID, raw, i.ID, stepCatalogFormatKey)
			mustOK(t, err)
			h.stop()
			if malformed {
				a, err := New(h.cfg, h.engine, h.resources)
				if err == nil {
					a.Close()
					t.Fatal("corrupt legacy egress silently used current policy")
				}
				return
			}
			h.start()
			requireStepCatalogInstallation(t, h.agent.journal, true)
			_, phase, err := h.agent.journal.instance(i.ID)
			mustOK(t, err)
			if phase != "rewind-pending" {
				t.Fatalf("migration served an unverified target: phase=%q", phase)
			}
			stepCatalogHTTP(t, h, i.ID, "rewind", `{"step":"old"}`, http.StatusOK, nil)
			list := stepCatalogList(t, h, i.ID)
			if list.Generation != 4 || len(list.Steps) != 1 || list.Steps[0].ArtifactRef != legacy.Artifact.Ref {
				t.Fatalf("legacy pending target was not migrated: %+v", list)
			}
			mustOK(t, h.agent.Remove(ctx, i.ID))
		})
	}
}

func TestRewindStepConflicts(t *testing.T) {
	attached := errors.Join(ErrRewindVolumesAttached, errors.New("private"))
	for err, want := range map[error]string{
		attached:            "rewind_volumes_attached",
		ErrStepExists:       "Conflict",
		ErrRewindInProgress: "Conflict",
	} {
		w := httptest.NewRecorder()
		writeStepError(w, err)
		if w.Code != http.StatusConflict || strings.TrimSpace(w.Body.String()) != `{"error":"`+want+`"}` {
			t.Errorf("%v: %d %s", err, w.Code, w.Body)
		}
	}
}

func TestAgentStepRewindWritableVolumes(t *testing.T) {
	h, _ := autoPauseHarness(t, 12000, 12003)
	e := &nativeStepEngine{stateEngine: h.engine}
	s := startRemoteSuspensionHarness(t, h, e, true)
	ctx := t.Context()
	i, err := s.Create(ctx, h.request())
	mustOK(t, err)
	a, id := h.agent, rewindIdentity(i)
	attach := func(bindings ...volumeBinding) {
		defer a.sandboxLocks.Lock(i.ID)()
		a.shard(i.ID).volumes = map[string]*sandboxVolumes{i.ID: {bindings: bindings}}
	}
	noIntent := func(key string) {
		t.Helper()
		var exists bool
		mustOK(t, a.journal.db.QueryRow("SELECT EXISTS(SELECT 1 FROM authority WHERE key GLOB ?)", key).Scan(&exists))
		if exists {
			t.Fatalf("rejected operation left journal entry %q", key)
		}
	}
	ro := volumeBinding{Attachment: volumes.Attachment{ReadOnly: true}, staged: &volumes.StagedVolume{}}
	rw := volumeBinding{staged: &volumes.StagedVolume{}}
	req := CaptureStepRequest{Identity: id, Step: "one"}
	attach(ro, rw)
	if _, err := a.rewind.CaptureStep(ctx, req); !errors.Is(err, ErrRewindVolumesAttached) || e.captured != "" {
		t.Fatalf("capture with writable volume: captured=%q err=%v", e.captured, err)
	}
	noIntent("step:" + i.ID + ":*")

	attach()
	clean, err := a.rewind.CaptureStep(ctx, CaptureStepRequest{Identity: id, Step: "clean"})
	mustOK(t, err)
	attach(ro)
	step, err := a.rewind.CaptureStep(ctx, req)
	mustOK(t, err)
	if e.captured == "" || e.captured != step.Artifact.Meta["snapshotID"] {
		t.Fatal("read-only volume prevented native capture")
	}
	rejectFork := func(name string) {
		t.Helper()
		result, err := a.StepForker().ForkFromStep(ctx, ForkFromStepRequest{SourceSandboxID: i.ID, StepName: name, Count: 1})
		mustOK(t, err)
		if result.Created != 0 || result.Failed != 1 || !errors.Is(result.Branches[0].Err, ErrRewindVolumesAttached) || e.starts != 1 {
			t.Fatalf("step %q escaped volume fence: created=%d failed=%d", name, result.Created, result.Failed)
		}
	}
	rejectFork(clean.Name) // A live read-only slot also fences older steps.
	rejectFork(step.Name)
	attach()
	rejectFork(step.Name) // Detach cannot remove pages saved in the step.
	h.stop()
	s = startRemoteSuspensionHarness(t, h, e, true)
	a = h.agent
	rejectFork(step.Name) // Neither can an agent restart.
	attach(ro, rw)
	rewind := RewindRequest{Identity: id, Step: step.Name}
	if _, err := a.rewind.Rewind(ctx, rewind); !errors.Is(err, ErrRewindVolumesAttached) || e.restored != "" {
		t.Fatalf("rewind with writable volume: restored=%q err=%v", e.restored, err)
	}
	noIntent("rewind:" + i.ID)

	attach(ro)
	_, err = a.rewind.Rewind(ctx, rewind)
	mustOK(t, err)
	if e.restored != e.captured {
		t.Fatal("read-only rewind did not restore the captured step")
	}
	mustOK(t, s.Remove(ctx, i.ID))
}

func TestAgentNativeStepRewindInvalidatesStreams(t *testing.T) {
	h, _ := autoPauseHarness(t, 12000, 12003)
	e := &nativeStepEngine{stateEngine: h.engine}
	s := startRemoteSuspensionHarness(t, h, e, true)
	i, err := s.Create(t.Context(), h.request())
	mustOK(t, err)
	a, id := h.agent, rewindIdentity(i)
	step, err := a.rewind.CaptureStep(t.Context(), CaptureStepRequest{Identity: id, Step: "one"})
	mustOK(t, err)
	a.mu.Lock()
	stream, finish, err := a.registerDataStreamLocked(t.Context(), i)
	a.mu.Unlock()
	mustOK(t, err)
	defer finish()
	result, err := a.rewind.Rewind(t.Context(), RewindRequest{Identity: id, Step: step.Name})
	mustOK(t, err)
	if !result.Identity.Equal(id) || step.Artifact.SizeBytes != 4096 || e.restored != e.captured || e.restored == "" || e.starts != 1 {
		t.Fatal("native step was forked or lost identity")
	}
	select {
	case <-stream.Done():
		if !errors.Is(context.Cause(stream), errDataStreamRevoked) {
			t.Fatal("stream lost revocation cause")
		}
	case <-time.After(time.Second):
		t.Fatal("stale stream survived rewind")
	}
	mustOK(t, s.Remove(t.Context(), i.ID))
}

var _ worker.StepRewindEngine = (*nativeStepEngine)(nil)
