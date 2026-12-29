//go:build linux

package nodeagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
)

func TestForkOptionalConfigAndWire(t *testing.T) {
	for _, v := range []any{Config{}, CreateRequest{}} {
		data, err := json.Marshal(v)
		mustOK(t, err)
		for _, field := range []string{`"psi":`, `"sharedChunkCacheBytes":`, `"deterministic":`} {
			if bytes.Contains(data, []byte(field)) {
				t.Fatalf("unset %s sent to strict older peers", field)
			}
		}
	}
	if _, err := decodeNodeConfig(strings.NewReader(`{"sharedChunkCacheBytes":-1}`)); err == nil {
		t.Fatal("decoder accepted negative cache capacity")
	}
	h, _ := autoPauseHarness(t, 12000, 12003)
	h.cfg.SharedChunkCacheBytes = -1
	if _, err := NormalizeConfigFields(h.cfg, true); err == nil {
		t.Fatal("embedded config accepted negative cache capacity")
	}
	cfg, err := decodeNodeConfig(strings.NewReader(`{"sharedChunkCacheBytes":4096,"psi":{"enabled":true,"memoryHighEnter":8}}`))
	mustOK(t, err)
	if cfg.SharedChunkCacheBytes != 4096 || cfg.PSI == nil || !cfg.PSI.Enabled || cfg.PSI.MemoryHighEnter != 8 {
		t.Fatal("lost opt-in node settings")
	}
}

func checkForkRollout(t *testing.T, i core.Instance, seed, clock, branch string) {
	t.Helper()
	if i.EnvVars["CELLGLEN_ROLLOUT_SEED"] != seed || i.Metadata["cellglen.io/rollout-seed"] != seed ||
		i.EnvVars["CELLGLEN_FIXED_CLOCK_UNIX"] != clock || i.Metadata["cellglen.io/fixed-clock-unix"] != clock ||
		i.EnvVars["CELLGLEN_ROLLOUT_BRANCH"] != branch || i.Metadata["cellglen.io/rollout-branch"] != branch ||
		i.EnvVars["PRIVATE_VALUE"] != "restored-value" || i.Metadata["source"] != "captured" {
		t.Fatalf("wrong guest environment or metadata for branch %q", branch)
	}
}

func TestForkDeterministicCreateAndRestore(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		ctx := t.Context()
		q := createIntentRequest(h)
		q.EnvVars["CELLGLEN_ROLLOUT_SEED"] = "original"
		q.Deterministic = &DeterministicRolloutSpec{Seed: ^uint64(0), FixedClockUnix: maxRolloutClockUnix}
		src, err := s.Create(ctx, q)
		mustOK(t, err)
		checkForkRollout(t, src, "18446744073709551615", "9223372036", "")
		if q.EnvVars["CELLGLEN_ROLLOUT_SEED"] != "original" || len(q.Metadata) != 1 {
			t.Fatal("create mutated caller maps")
		}
		lookupCreateResult(t, s, q, true, "accepted", "ready")
		snap, err := s.Capture(ctx, src.ID, "rollout")
		mustOK(t, err)
		req := h.request()
		req.EnvVars, req.Metadata = nil, nil
		req.Deterministic = &DeterministicRolloutSpec{}
		child, err := s.RestoreSandbox(ctx, snap.ID, req)
		mustOK(t, err)
		checkForkRollout(t, child, "0", "0", "")
		again, err := s.RestoreSandbox(ctx, snap.ID, h.request())
		mustOK(t, err)
		checkForkRollout(t, again, "18446744073709551615", "9223372036", "")
		for _, id := range []string{child.ID, again.ID, src.ID} {
			mustOK(t, s.Remove(ctx, id))
		}
		mustOK(t, s.RemoveSnapshot(ctx, snap.ID))
	})
}

func TestCreateAndSnapshotRestoreRejectRolloutClockBeforeAdmission(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		requireInvalid := func(t *testing.T, err error) {
			t.Helper()
			var execution *Error
			if !errors.As(err, &execution) || execution.Code != "invalid_request" || !NotAccepted(err) {
				t.Fatalf("expected pre-admission invalid_request, got %v", err)
			}
		}
		ctx := t.Context()
		create := createIntentRequest(h)
		missing, err := core.NewExecutionID(h.agent.routeTag, true)
		mustOK(t, err)
		restore := h.request()
		restore.EnvVars, restore.Metadata = nil, nil
		for _, clock := range []int64{-1, maxRolloutClockUnix + 1} {
			t.Run(strconv.FormatInt(clock, 10), func(t *testing.T) {
				create.Deterministic = &DeterministicRolloutSpec{FixedClockUnix: clock}
				_, err := s.Create(ctx, create)
				requireInvalid(t, err)

				restore.Deterministic = &DeterministicRolloutSpec{FixedClockUnix: clock}
				_, err = s.RestoreSandbox(ctx, missing, restore)
				requireInvalid(t, err)
			})
		}
		// Invalid attempts must not consume the requested execution identities.
		create.Deterministic = &DeterministicRolloutSpec{}
		src, err := s.Create(ctx, create)
		mustOK(t, err)
		checkForkRollout(t, src, "0", "0", "")
		snap, err := s.Capture(ctx, src.ID, "rollout")
		mustOK(t, err)
		restore.Deterministic = &DeterministicRolloutSpec{FixedClockUnix: maxRolloutClockUnix}
		child, err := s.RestoreSandbox(ctx, snap.ID, restore)
		mustOK(t, err)
		checkForkRollout(t, child, "0", "9223372036", "")
		mustOK(t, s.Remove(ctx, child.ID))
		mustOK(t, s.Remove(ctx, src.ID))
		mustOK(t, s.RemoveSnapshot(ctx, snap.ID))
	})
}

func captureForkStep(t *testing.T, a *Agent, src core.Instance) StepCheckpoint {
	t.Helper()
	s, err := a.rewind.CaptureStep(t.Context(), CaptureStepRequest{Identity: rewindIdentity(src), Step: "base"})
	mustOK(t, err)
	return s
}

func TestForkLocalStepForker(t *testing.T) {
	h, e := autoPauseHarness(t, 12000, 12004)
	h.cfg.SharedChunkCacheBytes = 1 << 20
	s := startSuspensionHarness(t, h, e, true)
	a, ctx := h.agent, t.Context()
	q := h.request()
	q.AutoPause = true
	src, err := s.Create(ctx, q)
	mustOK(t, err)
	step := captureForkStep(t, a, src)
	wrong := src
	wrong.AccessToken = randomID()
	if _, _, err := a.LocalStepForker(ctx, wrong); !errors.Is(err, ErrRewindIdentityMismatch) {
		t.Fatalf("local fork with wrong identity: %v", err)
	}
	f, done, err := a.LocalStepForker(ctx, src)
	mustOK(t, err)
	result, err := f.ForkFromStep(ctx, ForkFromStepRequest{
		SourceSandboxID: src.ID, StepName: step.Name, Count: 2, Concurrency: 2,
		Deterministic: &DeterministicRolloutSpec{Seed: ^uint64(0), FixedClockUnix: 1700000000},
	})
	done()
	mustOK(t, err)
	if f != a.StepForker() || f.cache == nil || f.cache != a.SharedChunkCache() || result.Created != 2 || result.Failed != 0 {
		t.Fatal("local fork did not share the node cache or complete both branches")
	}
	for _, branch := range result.Branches {
		child, err := s.Instance(ctx, branch.Identity.SandboxID)
		mustOK(t, err)
		if !rewindIdentity(child).Equal(branch.Identity) || !child.AutoPause || child.AutoPauseTimeoutSeconds != q.TimeoutSeconds ||
			child.ExpiresAt.Sub(child.CreatedAt) != time.Hour {
			t.Fatal("local branch lost its identity or lease")
		}
		seed := ^uint64(0) + uint64(branch.Branch)
		checkForkRollout(t, child, strconv.FormatUint(seed, 10), "1700000000", strconv.Itoa(branch.Branch))
		mustOK(t, s.Remove(ctx, child.ID))
	}
	parent, err := s.Instance(ctx, src.ID)
	mustOK(t, err)
	if len(parent.EnvVars) != len(q.EnvVars) || len(parent.Metadata) != len(q.Metadata) {
		t.Fatal("local rollout mutated the source")
	}
	mustOK(t, s.Remove(ctx, src.ID))
	if _, _, err := a.LocalStepForker(ctx, src); !errors.Is(err, ErrSandboxNotFound) {
		t.Fatalf("removed source: %v", err)
	}
	h.stop()
	if _, _, err := a.LocalStepForker(ctx, src); !errors.Is(err, ErrRewindBackendUnavailable) {
		t.Fatalf("closed local agent: %v", err)
	}
}

func postStepFork(t *testing.T, h *harness, sid, body string, status int, code string, header ...string) stepForkResponse {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, h.server.URL+"/v1/sandboxes/"+sid+"/checkpoints/step/fork", strings.NewReader(body))
	mustOK(t, err)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(phaseTraceHeader, "1")
	for n := 0; n < len(header); n += 2 {
		r.Header.Add(header[n], header[n+1])
	}
	res, err := h.client.http.Do(r)
	mustOK(t, err)
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	mustOK(t, err)
	if res.StatusCode != status || res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("fork status %d, want %d with private JSON", res.StatusCode, status)
	}
	var result stepForkResponse
	if code != "" {
		if strings.TrimSpace(string(raw)) != `{"error":"`+code+`"}` {
			t.Fatalf("expected only fork error code %q", code)
		}
		return result
	}
	if res.Header.Get(phaseBreakdownHeader) == "" || bytes.Contains(raw, []byte("platform-")) || bytes.Contains(raw, []byte("PRIVATE_VALUE")) {
		t.Fatal("missing trace or leaked private artifact data")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	mustOK(t, d.Decode(&result))
	rolledBack := 0
	for _, b := range result.Branches {
		if b.RolledBack {
			rolledBack++
		}
	}
	if result.SourceSandboxID != sid || result.Step != "base" || result.Created+result.Failed+rolledBack != len(result.Branches) {
		t.Fatal("inconsistent fork response")
	}
	return result
}

type forkClockAdmissionEngine struct {
	*stateEngine
	unavailable atomic.Bool
}

func (e *forkClockAdmissionEngine) IsRunning(ctx context.Context, i core.Instance) (bool, error) {
	if e.unavailable.Load() {
		return false, ErrRewindBackendUnavailable
	}
	return e.stateEngine.IsRunning(ctx, i)
}

func TestForkMTLSRejectsRolloutClockBeforeEngineCheck(t *testing.T) {
	h, _ := autoPauseHarness(t, 12000, 12004)
	engine := &forkClockAdmissionEngine{stateEngine: h.engine}
	s := startRemoteSuspensionHarness(t, h, engine, false)
	src, err := s.Create(t.Context(), h.request())
	mustOK(t, err)
	captureForkStep(t, h.agent, src)

	body := func(clock int64) string {
		return `{"step":"base","count":1,"deterministic":{"fixedClockUnix":` + strconv.FormatInt(clock, 10) + `}}`
	}
	engine.unavailable.Store(true)
	postStepFork(t, h, src.ID, body(maxRolloutClockUnix), http.StatusServiceUnavailable, "Service Unavailable")
	for _, clock := range []int64{-1, maxRolloutClockUnix + 1} {
		postStepFork(t, h, src.ID, body(clock), http.StatusBadRequest, "Bad Request")
	}
	engine.unavailable.Store(false)
	result := postStepFork(t, h, src.ID, body(maxRolloutClockUnix), http.StatusOK, "")
	if result.Created != 1 {
		t.Fatalf("fork at maximum clock did not create a child: %+v", result)
	}
	child, err := s.Instance(t.Context(), result.Branches[0].SandboxID)
	mustOK(t, err)
	checkForkRollout(t, child, "0", "9223372036", "0")
}

func TestForkMTLSFanoutAndRecovery(t *testing.T) {
	h, _ := autoPauseHarness(t, 12000, 12015)
	h.cfg.HTTPPorts = []int{8080, 9090}
	h.cfg.EgressBroker = &egressbroker.Config{Routes: []egressbroker.CredentialRouteConfig{{
		Name: "parent", Origin: "https://api.example.test", HeaderName: "Authorization", HeaderPrefix: "Bearer ",
		SecretFile: writeBrokerTestSecret(t, t.TempDir(), "route.secret", randomID()), EnvVar: "PARENT_TOKEN",
	}}}
	h.start()
	a, ctx := h.agent, t.Context()
	q := h.request()
	q.Egress = egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"parent"}}}
	src, err := h.client.Create(ctx, q)
	mustOK(t, err)
	step := captureForkStep(t, a, src)
	if _, _, err := a.LocalStepForker(ctx, src); !errors.Is(err, ErrRewindBackendUnavailable) {
		t.Fatal("remote agent admitted the embedded adapter")
	}
	if a.SharedChunkCache() == nil || a.StepForker().cache != a.SharedChunkCache() || !src.Egress.HasCredentialRoutes() {
		t.Fatal("missing default shared cache or source route")
	}
	const body = `{"step":"base","count":4,"concurrency":4,"deterministic":{"seed":42,"fixedClockUnix":1700000000}}`
	result := postStepFork(t, h, src.ID, body, 200, "", HeaderNodeID, h.cfg.ID, HeaderClusterID, h.cfg.ClusterID, HeaderIncarnation, a.Incarnation(), HeaderGeneration, "1")
	if result.Created != 4 || result.Failed != 0 || result.ArtifactRef != step.Artifact.Ref {
		t.Fatalf("created %d, failed %d from unexpected checkpoint", result.Created, result.Failed)
	}
	ports, tokens := map[int]bool{}, map[string]bool{src.AccessToken: true}
	for _, p := range src.Ports {
		ports[p.HostPort] = true
	}
	for n, b := range result.Branches {
		if b.Branch != n || b.Error != "" || b.RolledBack || !a.acceptsID(b.SandboxID, false) || len(b.AccessToken) < 32 || len(b.AccessToken) > 512 || tokens[b.AccessToken] {
			t.Fatalf("branch %d: invalid identity or status", n)
		}
		tokens[b.AccessToken] = true
		i, err := h.client.Instance(ctx, b.SandboxID)
		mustOK(t, err)
		version, ok := i.EnvdVersion()
		if !ok || version != h.engine.restoreVersion || i.EnvdObservation.Origin.OperationKey != "restore:stepfork:"+i.ID ||
			i.State != "running" || i.AccessToken != b.AccessToken || i.Owner != a.owner(1) || !slices.Equal(i.GuestPorts(), src.GuestPorts()) || i.Egress.HasCredentialRoutes() {
			t.Fatalf("branch %d: invalid live binding, witness or inherited policy", n)
		}
		checkForkRollout(t, i, strconv.Itoa(42+n), "1700000000", strconv.Itoa(n))
		requireAutoPauseDeadline(t, a, i, i.ExpiresAt)
		for _, p := range i.Ports {
			if ports[p.HostPort] || p.HostPort < h.cfg.PortMin || p.HostPort > h.cfg.PortMax {
				t.Fatalf("duplicate or invalid port %d", p.HostPort)
			}
			ports[p.HostPort] = true
		}
		target, _, err := a.DataTarget(ctx, i.ID, b.AccessToken, core.EnvdPort)
		mustOK(t, err)
		if target.Port() != strconv.Itoa(testEnvdPort(i)) {
			t.Fatal("child routed to the wrong envd")
		}
		if _, _, err := a.DataTarget(ctx, i.ID, src.AccessToken, core.EnvdPort); err == nil {
			t.Fatal("parent credential granted access to child")
		}
	}
	parent, err := h.client.Instance(ctx, src.ID)
	mustOK(t, err)
	if len(parent.Metadata) != 1 || len(parent.EnvVars) != 1 || !parent.Egress.HasCredentialRoutes() {
		t.Fatal("fork mutated parent")
	}
	page, err := h.client.Instances(ctx, CatalogRequest{})
	mustOK(t, err)
	if !page.Complete || page.Running != 5 || len(page.Items) != 5 {
		t.Fatal("forked sandboxes missing from catalog")
	}
	mustOK(t, a.validateStartupOwnership(ctx))
	h.stop()
	h.start()
	mustOK(t, h.client.Remove(ctx, src.ID))
	for _, b := range result.Branches {
		i, err := h.client.Instance(ctx, b.SandboxID)
		mustOK(t, err)
		if _, ok := i.EnvdVersion(); !ok || i.AccessToken != b.AccessToken {
			t.Fatal("child lost its independent completion after restart and parent removal")
		}
		mustOK(t, h.client.Remove(ctx, i.ID))
		if _, err := h.client.Instance(ctx, i.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("removed fork still live: %v", err)
		}
	}
	mustOK(t, h.agent.validateStartupOwnership(ctx))
}

func TestForkMTLSCapacityRollbackAndPartialFailure(t *testing.T) {
	h, _ := autoPauseHarness(t, 12000, 12009)
	h.cfg.MaxInstances = 2
	h.start()
	ctx := t.Context()
	src, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	captureForkStep(t, h.agent, src)
	// Serialize the first batch so at least one child must actually be removed.
	postStepFork(t, h, src.ID, `{"step":"base","count":3,"concurrency":1,"rollbackOnError":true}`, 409, "fork_rolled_back")
	live, err := h.engine.RunningIDs(ctx)
	mustOK(t, err)
	if len(live) != 1 || !live[src.ID] {
		t.Fatal("rollback left native children or removed the parent")
	}
	mustOK(t, h.agent.validateStartupOwnership(ctx))
	result := postStepFork(t, h, src.ID, `{"step":"base","count":3,"concurrency":3,"rollbackOnError":false}`, 200, "")
	if result.Created != 1 || result.Failed != 2 {
		t.Fatalf("capacity after rollback: created %d, failed %d", result.Created, result.Failed)
	}
	var child string
	for n, b := range result.Branches {
		if b.Branch != n || b.RolledBack {
			t.Fatal("partial fork changed branch order or rolled back")
		}
		if b.Error == "" {
			if child != "" || b.SandboxID == "" || b.AccessToken == "" {
				t.Fatal("wrong number of live identities")
			}
			child = b.SandboxID
		} else if b.Error != "spawn_failed" || b.SandboxID != "" || b.AccessToken != "" {
			t.Fatal("unsafe partial failure response")
		}
	}
	mustOK(t, h.client.Remove(ctx, child))
	mustOK(t, h.client.Remove(ctx, src.ID))
}

type forkRollbackEngine struct{ *stateEngine }

func (e forkRollbackEngine) Remove(ctx context.Context, i core.Instance) error {
	if i.EnvVars["CELLGLEN_ROLLOUT_BRANCH"] == "1" {
		return errors.New("private native removal failed")
	}
	return e.stateEngine.Remove(ctx, i)
}

func TestForkMTLSPartialRollbackReportsLiveBranches(t *testing.T) {
	h, _ := autoPauseHarness(t, 12000, 12009)
	h.cfg.MaxInstances = 3
	s := startRemoteSuspensionHarness(t, h, forkRollbackEngine{h.engine}, false)
	ctx := t.Context()
	src, err := s.Create(ctx, h.request())
	mustOK(t, err)
	step := captureForkStep(t, h.agent, src)

	result := postStepFork(t, h, src.ID, `{"step":"base","count":4,"concurrency":1,"rollbackOnError":true,"deterministic":{"seed":42}}`, http.StatusInternalServerError, "")
	if result.Created != 1 || result.Failed != 2 || result.ArtifactRef != step.Artifact.Ref || len(result.Branches) != 4 {
		t.Fatalf("wrong partial rollback totals: created=%d failed=%d branches=%d", result.Created, result.Failed, len(result.Branches))
	}
	survivor := result.Branches[1]
	wantErrors := [...]string{"", "rollback_failed", "spawn_failed", "cancelled"}
	for n, b := range result.Branches {
		if b.Branch != n {
			t.Fatalf("branch %d out of order: %d", n, b.Branch)
		}
		if n == 1 {
			if b.RolledBack || b.Error != "rollback_failed" || b.SandboxID == "" || b.AccessToken == "" {
				t.Fatal("survivor did not retain its identity and rollback error")
			}
			continue
		}
		if b.SandboxID != "" || b.AccessToken != "" {
			t.Fatalf("branch %d exposed a non-live identity", n)
		}
		if b.RolledBack != (n == 0) || b.Error != wantErrors[n] {
			t.Fatalf("branch %d reported incorrect rollback outcome", n)
		}
	}
	live, err := h.engine.RunningIDs(ctx)
	mustOK(t, err)
	if len(live) != 2 || !live[src.ID] || !live[survivor.SandboxID] {
		t.Fatal("HTTP result disagrees with native deletion")
	}
	h.engine.mu.Lock()
	child := h.engine.live[survivor.SandboxID]
	h.engine.mu.Unlock()
	if child.AccessToken != survivor.AccessToken {
		t.Fatal("survivor credentials differ from the running child")
	}
	checkForkRollout(t, child, "43", "0", "1")
}

func TestForkMTLSValidationAndVolumes(t *testing.T) {
	h := protocolHarness(t)
	ctx, a := t.Context(), h.agent
	src, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	const body = `{"step":"base","count":1}`
	path := "/v1/sandboxes/" + src.ID + "/checkpoints/step/fork"
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
	if w.Code != 403 {
		t.Fatal("missing controller certificate accepted")
	}
	tr, err := transport(h.ca.identity(t, "gateway"), "gateway", h.cfg.ID)
	mustOK(t, err)
	defer tr.CloseIdleConnections()
	res, err := (&http.Client{Transport: tr}).Post(h.server.URL+path, "application/json", strings.NewReader(body))
	mustOK(t, err)
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatal("non-controller certificate accepted")
	}
	for _, name := range []string{HeaderNodeID, HeaderClusterID, HeaderIncarnation, HeaderGeneration} {
		postStepFork(t, h, src.ID, body, 403, "Forbidden", name, "wrong")
	}
	postStepFork(t, h, src.ID, body, 403, "Forbidden", HeaderGeneration, "0", HeaderGeneration, "0")
	postStepFork(t, h, "bad.id", body, 400, "Bad Request")
	postStepFork(t, h, "missing", body, 404, "Not Found")
	postStepFork(t, h, src.ID, body, 404, "Not Found", HeaderGeneration, "0")
	for _, bad := range []string{
		`{`, body + `{}`, `{"step":"bad/name","count":1}`, `{"step":"base"}`, `{"step":"base","count":0}`,
		`{"step":"base","count":65}`, `{"step":"base","count":1,"concurrency":-1}`, `{"step":"base","count":1,"overwrite":true}`,
		`{"step":"base","count":1,"deterministic":{"unknown":1}}`,
	} {
		postStepFork(t, h, src.ID, bad, 400, "Bad Request")
	}
	captureForkStep(t, a, src)
	postStepFork(t, h, src.ID, `{"step":"missing","count":1}`, 404, "Not Found")
	_, err = a.rewind.rewindBegin(src.ID)
	mustOK(t, err)
	postStepFork(t, h, src.ID, body, 409, "Conflict")
	a.rewind.rewindEnd(src.ID)
	installTestVolumes(t, a, "work")
	_, err = a.AttachSandboxVolumes(ctx, src.ID, []VolumeAttachmentRequest{{VolumeID: "work"}})
	mustOK(t, err)
	postStepFork(t, h, src.ID, body, 409, "rewind_volumes_attached")
	result, err := a.StepForker().ForkFromStep(ctx, ForkFromStepRequest{SourceSandboxID: src.ID, StepName: "base", Count: 1})
	mustOK(t, err)
	if result.Created != 0 || result.Failed != 1 || !errors.Is(result.Branches[0].Err, ErrRewindVolumesAttached) {
		t.Fatal("backend bypassed writable-volume fence")
	}
	mustOK(t, a.DetachSandboxVolumes(ctx, src.ID))
	mustOK(t, h.client.Remove(ctx, src.ID))
}

func TestForkNativeFailureReleasesAdmission(t *testing.T) {
	h, _ := autoPauseHarness(t, 12000, 12001)
	probe := &restoreProbe{Engine: h.engine, err: errors.Join(errors.New("private /host/engine/path"), startupDisposition{clean: true, started: true})}
	s := startRemoteSuspensionHarness(t, h, probe, false)
	ctx := t.Context()
	src, err := s.Create(ctx, h.request())
	mustOK(t, err)
	captureForkStep(t, h.agent, src)
	result := postStepFork(t, h, src.ID, `{"step":"base","count":1}`, 200, "")
	if result.Failed != 1 || result.Branches[0].Error != "spawn_failed" || probe.attempts.Load() != 1 {
		t.Fatal("native failure was leaked or restore was not attempted")
	}
	replacement, err := s.Create(ctx, h.request())
	mustOK(t, err)
	mustOK(t, s.Remove(ctx, replacement.ID))
	mustOK(t, s.Remove(ctx, src.ID))
}
