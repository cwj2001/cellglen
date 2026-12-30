package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

type ociLazyInstallMetadata struct {
	*ociCacheMetadata
	templateNodeWorkStore
	install func(context.Context, templatebuild.BuildRecord) error
}

func (m *ociLazyInstallMetadata) RecordTemplateInstall(ctx context.Context, rec templatebuild.BuildRecord, _ string) error {
	return m.install(ctx, rec)
}

type ociLazyReceiver struct{ coldCheckpointReceiver }

func (r *ociLazyReceiver) Create(ctx context.Context, request nodeagent.CreateRequest) (core.Instance, error) {
	return r.RestoreCheckpoint(ctx, checkpointstore.Receipt{}, request)
}

func TestOCILazyInstallConflictFencesExactBuild(t *testing.T) {
	for _, path := range []string{"create", "checkpoint restore", "failover restore"} {
		for _, repopulate := range []bool{false, true} {
			name := path + "/evict retired build"
			if repopulate {
				name = path + "/preserve concurrently cached replacement"
			}
			t.Run(name, func(t *testing.T) {
				ctx, now := t.Context(), time.Now()
				s := ociCacheGateway(nil, func() time.Time { return now })
				s.cfg.DefaultTimeoutSeconds, s.cfg.MaxTimeoutSeconds = 60, 600
				s.cfg.DefaultStorageMode = "none"
				ref, err := s.imageLookup(ctx, TemplatePullRequest{Image: "python:stable"})
				if err != nil {
					t.Fatal(err)
				}
				digest := ociCacheDigest("a")
				old := ociCacheRecord(t, ref, digest, "old", templatebuild.StatusReady)
				next := old
				next.BuildID = "replacement"
				current := old
				m := &ociLazyInstallMetadata{ociCacheMetadata: &ociCacheMetadata{
					lookup: func(context.Context, string) (templatebuild.BuildRecord, error) { return current, nil },
					ref: func(context.Context, string, string, string) (string, string, string, error) {
						return digest, current.Spec.TemplateID, current.BuildID, nil
					},
					list: func(context.Context) ([]templatebuild.BuildRecord, error) {
						return []templatebuild.BuildRecord{current}, nil
					},
				}}
				s.templateMetadata = m
				var installs []string
				m.install = func(ctx context.Context, rec templatebuild.BuildRecord) error {
					installs = append(installs, rec.BuildID)
					if rec.BuildID == current.BuildID {
						return nil
					}
					if repopulate {
						// A refresh and new hit publish the replacement while the
						// stale install result is still in flight.
						if _, err := s.listManagedNamespace(ctx, nil); err != nil {
							t.Fatal(err)
						}
						got, err := s.cachedImage(ctx, ref)
						ociCacheRequireBuild(t, got, err, next.BuildID)
						ociCacheRequireEntry(t, s, ref, next.BuildID, digest)
					}
					return templatebuild.ErrConflict
				}

				authority := &checkpointHTTPAuthority{accepted: make(map[string]checkpointHTTPAccepted)}
				node := checkpointHTTPNode("target", authority)
				node.service = &ociLazyReceiver{coldCheckpointReceiver{checkpointHTTPAuthority: authority}}
				if err := s.router.install(node); err != nil {
					t.Fatal(err)
				}
				checkCommand := func(command nodeagent.CreateRequest) {
					t.Helper()
					if command.LazyTemplateSync == nil || *command.LazyTemplateSync != *syncRequest(next) || command.TemplateManifestSHA256 != old.ManifestSHA256 {
						t.Fatalf("retry did not request an exact lazy install of the replacement: %+v", command.LazyTemplateSync)
					}
				}
				var invoke func(want error)
				if path == "failover restore" {
					leases := new(InMemoryFailoverLeaseStore)
					app := &serverFailover{Server: &Server{sandboxGateway: s}, leases: leases}
					lease, held, err := leases.TryAcquireRelocationLease(ctx, "sandbox", "source", "controller", time.Minute)
					if err != nil || !held {
						t.Fatalf("take relocation lease: held=%t err=%v", held, err)
					}
					invoke = func(want error) {
						t.Helper()
						sb := FailoverSandbox{SandboxID: lease.SandboxID, SourceNodeID: lease.SourceNodeID, TemplateID: old.Spec.TemplateID}
						command, err := app.failoverRestoreCommand(ctx, node, sb, "replacement", lease, false)
						if !errors.Is(err, want) {
							t.Fatalf("failover restore: %v, want %v", err, want)
						}
						if want == nil {
							checkCommand(command)
						}
					}
				} else {
					invoke = func(want error) {
						t.Helper()
						w := httptest.NewRecorder()
						if path == "create" {
							r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/v2/sandboxes", strings.NewReader(`{"image":"python:stable"}`))
							s.managementInput(s.create)(day2Recorder{w}, r)
						} else {
							body := fmt.Sprintf(`{"manifestSHA256":%q,"templateID":%q}`, strings.Repeat("e", 64), old.Spec.TemplateID)
							r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/checkpoints/cp/restore", strings.NewReader(body))
							r.SetPathValue("id", "cp")
							s.managementInput(s.restoreCheckpoint)(day2Recorder{w}, r)
						}
						if want != nil {
							if w.Code != http.StatusConflict || len(authority.accepted) != 0 {
								t.Fatalf("stale publication reached the receiver or returned the wrong status: HTTP %d, accepted=%d, %s", w.Code, len(authority.accepted), w.Body.String())
							}
							return
						}
						if w.Code != http.StatusCreated || len(authority.accepted) != 1 {
							t.Fatalf("retry: HTTP %d, accepted=%d, %s", w.Code, len(authority.accepted), w.Body.String())
						}
						for _, accepted := range authority.accepted {
							checkCommand(accepted.request)
						}
					}
				}

				got, err := s.cachedImage(ctx, ref)
				ociCacheRequireBuild(t, got, err, old.BuildID)
				ociCacheRequireEntry(t, s, ref, old.BuildID, digest)
				current = next // The remote delete and rebuild do not notify this cache.
				invoke(templatebuild.ErrConflict)
				s.managedNamesMu.RLock()
				cached := s.managedNames[old.Spec.TemplateID]
				s.managedNamesMu.RUnlock()
				if repopulate {
					if cached == nil || cached.buildID != next.BuildID {
						t.Fatalf("late install conflict evicted new same-manifest publication: %+v", cached)
					}
					ociCacheRequireEntry(t, s, ref, next.BuildID, digest)
				} else {
					if cached != nil {
						t.Fatalf("stale managed publication survived install conflict: %s", cached.buildID)
					}
					ociCacheCheckLength(t, s, 0)
				}
				invoke(nil)
				if len(installs) != 2 || installs[0] != old.BuildID || installs[1] != next.BuildID {
					t.Fatalf("install generations: %v", installs)
				}
				got, err = s.cachedImage(ctx, ref)
				ociCacheRequireBuild(t, got, err, next.BuildID)
			})
		}
	}
}
