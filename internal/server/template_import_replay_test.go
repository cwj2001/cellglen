package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/testpg"
)

type tagResolver struct {
	calls atomic.Int32
	moved atomic.Bool
}

func (r *tagResolver) ResolveManifestDigest(_ context.Context, image, arch string) (string, string, error) {
	r.calls.Add(1)
	letter := "a"
	if r.moved.Load() {
		letter = "b"
	}
	digest := "sha256:" + strings.Repeat(letter, 64)
	return image + "@" + digest, digest, nil
}

type lostImportReply struct {
	*lostCreateReply
	nodeagent.TemplateSyncService
}

type retiredImportLookup struct {
	nodeagent.Service
	instance core.Instance
	cause    string
}

func (n *retiredImportLookup) Instance(_ context.Context, id string) (core.Instance, error) {
	if id != n.instance.ID {
		return core.Instance{}, nodeagent.ErrNotFound
	}
	return n.instance, &nodeagent.Error{Code: n.cause}
}

func TestRetiredAutoImportFailureReplay(t *testing.T) {
	for _, tc := range []struct {
		cause, code string
		foreign     bool
	}{
		{"oom_killed", "sandbox_oom_killed", false},
		{"unexpected_exit", "sandbox_failed", false},
		{"template_build_failed", "sandbox_failed", false},
		{"oom_killed", "", true},
	} {
		t.Run(tc.cause+"/"+tc.code, func(t *testing.T) {
			s, _ := keyedCreateServer(t)
			node := s.router.nodes()[0]
			const body = `{"image":"python:stable","autoImport":true}`
			e := &createEntry{key: "retired", fingerprint: sha256.Sum256([]byte(body))}
			ctx := context.WithValue(t.Context(), createEntryKey{}, e)
			r := httptest.NewRequestWithContext(ctx, "POST", "/v2/sandboxes", strings.NewReader(body))
			q, err := s.createRequestFor(r, node, "test", 30, "old-build")
			if err != nil {
				t.Fatal(err)
			}
			failed := core.Instance{ID: q.ID, Owner: node.info.Owner, State: "failed", ErrorCode: tc.cause}
			if tc.foreign {
				failed.Owner.Generation++
			}
			// The generation has no remaining publication. Replay must use
			// only the bound owner's instance, not dispatch another create.
			node.service = &retiredImportLookup{Service: node.service, instance: failed, cause: tc.cause}
			e.capture(r, s.managementInput(s.create))
			if tc.foreign {
				if e.status != http.StatusConflict || e.completed() || strings.Contains(string(e.body), tc.cause) {
					t.Fatalf("foreign failure disclosed: %d %s", e.status, e.body)
				}
				return
			}
			var problem struct {
				ErrorCode     string `json:"error_code"`
				Message, Hint string
			}
			if e.status != http.StatusGone || !e.completed() || json.Unmarshal(e.body, &problem) != nil ||
				problem.ErrorCode != tc.code || problem.Message == "" || problem.Hint == "" ||
				strings.Contains(string(e.body), "envdAccessToken") || strings.Contains(string(e.body), "outcome unknown") {
				t.Fatalf("retired import replay: %d %s", e.status, e.body)
			}
		})
	}
}

func TestBoundAutoImportReplayAfterPublicationChange(t *testing.T) {
	for _, change := range []string{"retag", "rebuild"} {
		t.Run(change, func(t *testing.T) {
			pg := testpg.New(t)
			db := store.Config{DataDir: pg.DataDir, DSNFile: pg.DSNFile, Schema: pg.Schema}
			var builds atomic.Int32
			gate := make(chan struct{})
			release := sync.OnceFunc(func() { close(gate) })
			defer release()
			cfg := &templatebuild.Config{Enabled: true, AutoSyncNodes: new(false), Builder: templatebuild.FakeBuilder{OnBuild: func(templatebuild.BuildRequest) { builds.Add(1); <-gate }}}
			a := onlineTemplateController(t, cfg, 1, db)
			n := a.app.router.nodes()[0]
			receiver := n.service
			lost := &lostImportReply{&lostCreateReply{Service: receiver, err: io.ErrUnexpectedEOF, before: func(q nodeagent.CreateRequest) {
				if !q.Async || q.AwaitTemplateBuildID == "" {
					t.Error("first admission did not bind a pending import")
				}
			}}, receiver.(nodeagent.TemplateSyncService)}
			n.service = lost
			db.DataDir = filepath.Join(t.TempDir(), "replica")
			b := onlineTemplatePeer(t, a, db)
			resolver := new(tagResolver)
			for _, peer := range []*controllerHTTPFixture{a, b} {
				peer.app.cfg.Worker.OperationTimeoutSeconds = 10
				peer.app.cfg.OCIImageResolver = resolver
				peer.app.wakeBaseCtx = t.Context()
				if err := peer.app.initTemplateCache(t.Context()); err != nil {
					t.Fatal(err)
				}
				if err := peer.app.idempotency.initPostgres(t.Context(), peer.app.policy.db.PostgresDB(), peer.app.policy.db.DefaultStatementTimeoutInjected()); err != nil {
					t.Fatal(err)
				}
				peer.app.handler = peer.app.routes()
			}
			const path = "/v2/sandboxes"
			const body = `{"image":"python:stable","autoImport":true}`
			if w := submitAsync(a, path, "", "same", body); w.Code != http.StatusBadGateway {
				t.Fatalf("lost admission reply: HTTP %d", w.Code)
			}
			old := lost.first
			release()
			awaitOnlineTemplate(t, a, map[string]any{"templateID": old.TemplateID, "buildID": old.AwaitTemplateBuildID}, "ready")
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			instance, err := receiver.(interface {
				WaitReady(context.Context, string) (core.Instance, error)
			}).WaitReady(ctx, old.ID)
			if err != nil || instance.State != "running" {
				t.Fatalf("first owner never settled: %s %v", instance.State, err)
			}
			if change == "rebuild" {
				// Simulate metadata retirement independent of the surviving node
				// journal. Only an owner read may recover this old generation.
				previous, err := a.app.policy.db.BeginTemplateDelete(ctx, old.TemplateID)
				if err != nil {
					t.Fatal(err)
				}
				if err := a.app.policy.db.CompleteTemplateDelete(ctx, previous); err != nil {
					t.Fatal(err)
				}
			} else {
				resolver.moved.Store(true)
			}
			next := a.request(a.public, "POST", "/v3/templates/pull", `{"image":"python:stable"}`, nil, 202)
			awaitOnlineTemplate(t, a, next, "ready")
			if (change == "rebuild") != (next["templateID"] == old.TemplateID) || next["buildID"] == old.AwaitTemplateBuildID {
				t.Fatal("expected distinct replacement publication")
			}
			if w := submitAsync(b, path, "", "same", body+" "); w.Code != 409 {
				t.Fatalf("fingerprint change: %d", w.Code)
			}
			for _, peer := range []*controllerHTTPFixture{b, a} {
				w := submitAsync(peer, path, "", "same", body)
				var got struct{ SandboxID, TemplateID, BuildID, EnvdAccessToken string }
				if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.SandboxID != old.ID || got.TemplateID != old.TemplateID || got.BuildID != old.AwaitTemplateBuildID || got.EnvdAccessToken != instance.AccessToken || w.Header().Get("Location") != path+"/"+old.ID {
					t.Fatalf("replay after %s lost the original sandbox: HTTP %d, sandbox=%s, build=%s", change, w.Code, got.SandboxID, got.BuildID)
				}
			}
			if resolver.calls.Load() != 2 || builds.Load() != 2 || (change == "rebuild" && lost.calls != 1) || (change == "retag" && lost.calls != 2) {
				t.Fatalf("unexpected replay work: resolutions=%d builds=%d dispatches=%d", resolver.calls.Load(), builds.Load(), lost.calls)
			}
		})
	}
}

func TestOCITagCacheExpiresAcrossControllers(t *testing.T) {
	pg := testpg.New(t)
	db := store.Config{DataDir: pg.DataDir, DSNFile: pg.DSNFile, Schema: pg.Schema}
	a := onlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, 1, db)
	resolver := new(tagResolver)
	a.app.cfg.OCIImageResolver = resolver
	const pull = `{"image":"python:stable"}`
	first := a.request(a.public, "POST", "/v3/templates/pull", pull, nil, 202)
	awaitOnlineTemplate(t, a, first, "ready")
	db.DataDir = filepath.Join(t.TempDir(), "peer")
	b := onlineTemplatePeer(t, a, db)
	if err := b.app.initTemplateCache(t.Context()); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	var elapsed atomic.Int64
	b.app.cfg.TemplateBuild.Clock = func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
	create := func(want any) {
		t.Helper()
		got := b.request(b.public, "POST", "/v2/sandboxes", pull, nil, 201)
		if got["templateID"] != want {
			t.Fatalf("tag resolved to %v, expected %v", got["templateID"], want)
		}
		b.request(b.public, "DELETE", "/sandboxes/"+got["sandboxID"].(string), "", nil, 204)
	}
	create(first["templateID"])
	resolver.moved.Store(true)
	next := a.request(a.public, "POST", "/v3/templates/pull", pull, nil, 202)
	awaitOnlineTemplate(t, a, next, "ready")
	elapsed.Store(int64(4 * time.Second))
	create(first["templateID"])
	elapsed.Store(int64(5 * time.Second))
	create(next["templateID"])
	if resolver.calls.Load() != 2 {
		t.Fatal("cache expiry contacted the registry instead of the shared mapping")
	}
}

type stalledImageResolver struct{}

func (stalledImageResolver) ResolveManifestDigest(ctx context.Context, image, arch string) (string, string, error) {
	<-ctx.Done()
	return "", "", ctx.Err()
}

func TestOCITagResolutionDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := sandboxGateway{cfg: Config{OCIImageResolver: stalledImageResolver{}}}
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		start := time.Now()
		_, err := s.pullImage(ctx, nil, ociLookup{image: "python:stable", key: templatebuild.OCITemplateKey{Arch: "amd64"}})
		if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil || time.Since(start) > 5*time.Second {
			t.Fatalf("tag resolution occupied the whole import budget: %v, %s", err, time.Since(start))
		}
	})
}

func TestOCIPullZeroGeometryUsesDefaults(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, 1)
	image := `"image":"alpine@sha256:` + strings.Repeat("a", 64) + `"`
	for _, bad := range []string{`"memoryMB":null`, `"cpuCount":-1`, `"diskSizeMB":null`, `"diskSizeMB":-12`, `"cpuCount":null`} {
		f.request(f.public, "POST", "/v3/templates/pull", `{`+image+`,`+bad+`}`, nil, 400)
	}
	zero := `{` + image + `,"cpuCount":0,"memoryMB":0,"diskSizeMB":0}`
	build := f.request(f.public, "POST", "/v3/templates/pull", zero, nil, 202)
	awaitOnlineTemplate(t, f, build, "ready")
	hit := f.request(f.public, "POST", "/v3/templates/pull", `{`+image+`}`, nil, 200)
	got := f.request(f.public, "POST", "/v2/sandboxes", zero, nil, 201)
	if hit["buildID"] != build["buildID"] || got["templateID"] != build["templateID"] {
		t.Fatal("explicit zeros diverged from omitted geometry")
	}
}
