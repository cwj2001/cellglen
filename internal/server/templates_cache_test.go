package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

type templateCacheTestMetadata struct {
	records []templatebuild.BuildRecord
	lookup  func(context.Context, string) (templatebuild.BuildRecord, error)
}

func (m templateCacheTestMetadata) LookupTemplate(ctx context.Context, name string) (templatebuild.BuildRecord, error) {
	if m.lookup != nil {
		return m.lookup(ctx, name)
	}
	for _, rec := range m.records {
		if name == rec.Spec.TemplateID || name == rec.Spec.Alias {
			return rec, nil
		}
	}
	return templatebuild.BuildRecord{}, templatebuild.ErrNotFound
}

func (m templateCacheTestMetadata) ListManagedTemplates(context.Context) ([]templatebuild.BuildRecord, error) {
	return m.records, nil
}

func TestManagedTemplateCacheProjection(t *testing.T) {
	want := templatebuild.BuildRecord{
		Spec: templatebuild.BuildSpec{
			TemplateID: "runtime", Alias: "py", CPUCount: 2, MemoryMB: 256, DiskSizeMB: 1024,
		},
		BuildID: "build-1", Status: templatebuild.StatusReady, ManifestSHA256: "manifest", BundleSHA256: "bundle",
		CreatedAt: time.Unix(100, 0), UpdatedAt: time.Unix(101, 0),
	}
	full := want
	full.Spec.BaseImage = "python@sha256:" + strings.Repeat("a", 64)
	full.Spec.Dockerfile = strings.Repeat("#", 64<<10)
	full.Spec.BuildArgs = map[string]string{"VERSION": "1"}
	full.Spec.WithS3FS = true
	full.Spec.StartCmd, full.Spec.ReadyCmd = "start", "ready"
	full.Spec.ChromiumFlags = []string{"--incognito"}
	full.Spec.Tags = []string{"python"}
	full.SyncedNodes = []string{"node-a"}
	full.SyncErrors = map[string]string{"node-b": "failed to sync"}
	full.BundleBytes = 123456

	s := sandboxGateway{templateMetadata: templateCacheTestMetadata{records: []templatebuild.BuildRecord{full}}, cacheTemplates: true}
	listed, err := s.listManagedTemplates(t.Context())
	if err != nil || !reflect.DeepEqual(listed, []templatebuild.BuildRecord{full}) {
		t.Fatalf("listing did not preserve the full build: %v", err)
	}
	if byID := s.managedNames["runtime"]; byID == nil || byID != s.managedNames["py"] {
		t.Fatal("ID and alias do not share the cached publication")
	}
	s.templateMetadata = templateCacheTestMetadata{lookup: func(context.Context, string) (templatebuild.BuildRecord, error) {
		t.Fatal("cached publication reached metadata")
		return templatebuild.BuildRecord{}, templatebuild.ErrNotFound
	}}
	for _, name := range []string{"runtime", "py"} {
		got, err := s.lookupCachedTemplate(t.Context(), name, "")
		if err != nil || got.baseDigest != "" || !reflect.DeepEqual(got.record(), want) {
			t.Fatalf("lookup %q did not return only publication identity and geometry: %+v, %v", name, got, err)
		}
	}
}

func TestManagedTemplateColdReadFencesOnlyItsName(t *testing.T) {
	rec := templatebuild.BuildRecord{
		Spec:    templatebuild.BuildSpec{TemplateID: "runtime", Alias: "py"},
		BuildID: "build-a", Status: templatebuild.StatusReady,
	}
	for _, tc := range []struct {
		name       string
		fresh, aba bool
		reads      int
		wantErr    error
	}{
		{"lookup unrelated", false, false, 1, nil},
		{"fresh unrelated", true, false, 1, nil},
		{"lookup ABA", false, true, 1, templatebuild.ErrNotFound},
		{"fresh repeated ABA", true, true, 2, templatebuild.ErrConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := sandboxGateway{cacheTemplates: true, router: newExecutionRouter(time.Minute)}
			reads := 0
			s.templateMetadata = templateCacheTestMetadata{lookup: func(context.Context, string) (templatebuild.BuildRecord, error) {
				reads++
				// Interleave after the DB captured rec, before applying the result.
				s.managedNamesMu.Lock()
				defer s.managedNamesMu.Unlock()
				if tc.aba {
					c := newCachedTemplate(rec)
					s.rememberTemplateLocked(c)
					s.forgetTemplateLocked(c)
				} else {
					for _, id := range []string{"other", "another"} {
						other := rec
						other.Spec.TemplateID, other.Spec.Alias = id, id
						s.rememberTemplateLocked(newCachedTemplate(other))
					}
				}
				return rec, nil
			}}
			var got cachedTemplate
			var err error
			if tc.fresh {
				got, err = s.lookupCachedTemplateFresh(t.Context(), rec.Spec.Alias)
			} else {
				got, err = s.lookupCachedTemplate(t.Context(), rec.Spec.Alias, "")
			}
			if !errors.Is(err, tc.wantErr) || reads != tc.reads || len(s.managedNameFlights) != 0 {
				t.Fatalf("lookup: %v, reads=%d, flights=%d; want %v, %d, 0", err, reads, len(s.managedNameFlights), tc.wantErr, tc.reads)
			}
			if tc.aba {
				if got.buildID != "" || s.managedNames[rec.Spec.TemplateID] != nil || s.managedNames[rec.Spec.Alias] != nil {
					t.Fatal("late read resurrected the deleted build")
				}
			} else if got.buildID != rec.BuildID || s.managedNames[rec.Spec.Alias] == nil {
				t.Fatal("unrelated changes suppressed the cold publication")
			}
		})
	}
}

func TestLookupCachedTemplateWithUnrelatedNotification(t *testing.T) {
	const id, alias = "runtime", "py"
	building := templatebuild.BuildRecord{
		Spec:    templatebuild.BuildSpec{TemplateID: id, Alias: alias},
		BuildID: "build-a", Status: templatebuild.StatusBuilding,
		UpdatedAt: time.Unix(100, 0),
	}
	older, newer, ready, replacement := building, building, building, building
	older.UpdatedAt = building.UpdatedAt.Add(-time.Second)
	newer.UpdatedAt = building.UpdatedAt.Add(time.Second)
	ready.Status, ready.ManifestSHA256 = templatebuild.StatusReady, "manifest-a"
	replacement.BuildID, replacement.Status, replacement.ManifestSHA256 = "build-b", templatebuild.StatusReady, "manifest-b"
	var missing templatebuild.BuildRecord
	for _, tc := range []struct {
		name       string
		read, want templatebuild.BuildRecord
		err        error
	}{
		{"deletion", missing, missing, templatebuild.ErrNotFound},
		{"replacement", replacement, replacement, nil},
		{"preserve newer building progress", older, building, nil},
		{"accept newer building progress", newer, newer, nil},
		{"accept ready at the same timestamp", ready, ready, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := sandboxGateway{cacheTemplates: true}
			s.rememberTemplateLocked(newCachedTemplate(building))
			s.templateMetadata = templateCacheTestMetadata{lookup: func(context.Context, string) (templatebuild.BuildRecord, error) {
				// Deliver a notification for another name before applying this read.
				s.managedNamesMu.Lock()
				s.rememberTemplateLocked(newCachedTemplate(templatebuild.BuildRecord{
					Spec:    templatebuild.BuildSpec{TemplateID: "unrelated"},
					BuildID: "unrelated-build", Status: templatebuild.StatusReady,
				}))
				s.managedNamesMu.Unlock()
				return tc.read, tc.err
			}}
			got, err := s.lookupCachedTemplate(t.Context(), alias, "")
			if !errors.Is(err, tc.err) || !reflect.DeepEqual(got.record(), tc.want) {
				t.Fatalf("lookup returned %+v, %v; want %+v, %v", got.record(), err, tc.want, tc.err)
			}
			byID, byAlias := s.managedNames[id], s.managedNames[alias]
			if tc.err != nil {
				if byID != nil || byAlias != nil {
					t.Fatal("deleted build is still cached by ID or alias")
				}
			} else if byID == nil || byID != byAlias || !reflect.DeepEqual(byID.record(), tc.want) {
				t.Fatalf("lookup did not cache the same publication under ID and alias: %v, %v", byID, byAlias)
			}
		})
	}
}

func TestUnchangedTemplateLookupDoesNotSuppressListRefresh(t *testing.T) {
	for _, fresh := range []bool{false, true} {
		name := "lookup"
		if fresh {
			name = "fresh lookup"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			build := templatebuild.BuildRecord{
				Spec:      templatebuild.BuildSpec{TemplateID: "runtime", Alias: "py"},
				BuildID:   "build-a",
				Status:    templatebuild.StatusBuilding,
				CreatedAt: time.Unix(100, 0).UTC(),
				UpdatedAt: time.Unix(101, 0).UTC(),
			}
			listed := templatebuild.BuildRecord{
				Spec:    templatebuild.BuildSpec{TemplateID: "other", Alias: "new-alias"},
				BuildID: "other-build", Status: templatebuild.StatusReady,
				ManifestSHA256: "manifest",
			}
			s := sandboxGateway{cacheTemplates: true}
			current := newCachedTemplate(build)
			s.rememberTemplateLocked(current)
			lookup := build
			zone := time.FixedZone("offset", 3600)
			lookup.CreatedAt, lookup.UpdatedAt = build.CreatedAt.In(zone), build.UpdatedAt.In(zone)
			s.templateMetadata = pausedTemplateReads{
				MetadataReader: templateCacheTestMetadata{
					records: []templatebuild.BuildRecord{build, listed},
					lookup: func(_ context.Context, name string) (templatebuild.BuildRecord, error) {
						if name != build.Spec.Alias {
							t.Fatalf("unexpected metadata lookup for %q", name)
						}
						return lookup, nil
					},
				},
				afterLookup: func() {},
				afterList: func() {
					// The list already captured its snapshot and has not applied it.
					var err error
					if fresh {
						_, err = s.lookupCachedTemplateFresh(ctx, build.Spec.Alias)
					} else {
						_, err = s.lookupCachedTemplate(ctx, build.Spec.Alias, "")
					}
					if err != nil {
						t.Fatal(err)
					}
					if s.managedNames[build.Spec.TemplateID] != current || s.managedNames[build.Spec.Alias] != current {
						t.Fatal("unchanged lookup replaced the cached publication")
					}
				},
			}
			if _, err := s.listManagedTemplates(ctx); err != nil {
				t.Fatal(err)
			}
			id, manifest, buildID, err := s.resolveTemplate(ctx, listed.Spec.Alias)
			if err != nil || id != listed.Spec.TemplateID || manifest != listed.ManifestSHA256 || buildID != listed.BuildID {
				t.Fatalf("list refresh did not publish the new alias: %q/%q/%q, %v", id, manifest, buildID, err)
			}
		})
	}
}

func TestWarmCreateInvalidatesOnlyResolvedBuild(t *testing.T) {
	for _, tc := range []struct {
		name, replacement, wantBuild string
	}{
		{"same build", "", ""},
		{"replacement with the same manifest", "build-b", "build-b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, nodes := capacityTestRouter(t, 1)
			n := nodes[0]
			s := sandboxGateway{
				cfg:    Config{PlacementProfile: "capacity-v1", DefaultStorageMode: "none", DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 60},
				router: d, cacheTemplates: true,
				templateMetadata: templateCacheTestMetadata{},
			}
			publication := templatebuild.BuildRecord{
				Spec:    templatebuild.BuildSpec{TemplateID: n.config.TemplateID, Alias: "py"},
				BuildID: "build-a", Status: templatebuild.StatusReady, ManifestSHA256: "manifest",
			}
			s.rememberTemplateLocked(newCachedTemplate(publication))

			// Force a demand refresh after the request resolves build-a. The
			// node still has a different manifest, so warm placement must fail.
			info := n.info
			info.Placement = capacityTestProjection(info, n.placement.sequence+1, 7000)
			n.placement.resourceDeadline = time.Time{}
			n.service = &catalogInfoService{Service: n.service, info: func(context.Context) (nodeagent.NodeInfo, error) {
				if tc.replacement != "" {
					next := publication
					next.BuildID = tc.replacement
					s.managedNamesMu.Lock()
					s.rememberTemplateLocked(newCachedTemplate(next))
					s.managedNamesMu.Unlock()
				}
				return info, nil
			}}
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v2/sandboxes", strings.NewReader(`{"templateID":"py"}`))
			w := httptest.NewRecorder()
			s.managementInput(s.create)(day2Recorder{w}, r)
			if w.Code != http.StatusServiceUnavailable {
				t.Fatalf("warm create returned %d: %s", w.Code, w.Body.String())
			}
			_, _, buildID, err := s.resolveTemplate(t.Context(), publication.Spec.Alias)
			if err != nil || buildID != tc.wantBuild {
				t.Fatalf("after warm mismatch, alias resolves to build %q, %v; want %q", buildID, err, tc.wantBuild)
			}
		})
	}
}

func TestLookupCachedTemplateFresh(t *testing.T) {
	publication := func(id, buildID string) templatebuild.BuildRecord {
		return templatebuild.BuildRecord{
			Spec:    templatebuild.BuildSpec{TemplateID: id, Alias: id + "-alias"},
			BuildID: buildID, Status: templatebuild.StatusReady, ManifestSHA256: "shared-manifest",
			UpdatedAt: time.Unix(100, 0),
		}
	}
	const id, alias = "runtime", "runtime-alias"
	original, replacement, latest := publication(id, "build-a"), publication(id, "build-b"), publication(id, "build-c")
	unrelated := publication("other", "other-build")
	building := original
	building.Status = templatebuild.StatusBuilding
	removed := original
	removed.Status = ""
	newer := original
	newer.UpdatedAt = time.Unix(101, 0)
	unavailable := errors.New("metadata unavailable")
	var none templatebuild.BuildRecord
	type reply struct {
		read   templatebuild.BuildRecord
		err    error
		notify templatebuild.BuildRecord
	}
	for _, tc := range []struct {
		name      string
		seed      templatebuild.BuildRecord
		replies   []reply
		want      templatebuild.BuildRecord
		wantErr   error
		wantCache templatebuild.BuildRecord // Cache kept on error, if any.
	}{
		{"ready cache bypass", original, []reply{{replacement, nil, none}}, replacement, nil, none},
		{"unrelated change with replacement", original, []reply{{replacement, nil, unrelated}}, replacement, nil, none},
		{"unrelated change with deletion", original, []reply{{none, templatebuild.ErrNotFound, unrelated}}, none, templatebuild.ErrNotFound, none},
		{"unrelated change with unknown name", none, []reply{{none, templatebuild.ErrNotFound, unrelated}}, none, templatebuild.ErrNotFound, none},
		{"publication beats building snapshot", building, []reply{{building, nil, original}}, original, nil, none},
		{"publication beats concurrent building snapshot", building, []reply{{original, nil, building}}, original, nil, none},
		{"newer cache timestamp wins", original, []reply{{original, nil, newer}}, newer, nil, none},
		{"newer database timestamp wins", original, []reply{{newer, nil, original}}, newer, nil, none},
		{"same name changes once", original, []reply{{original, nil, replacement}, {replacement, nil, none}}, replacement, nil, none},
		{"same name deleted during lookup", original, []reply{{original, nil, removed}, {none, templatebuild.ErrNotFound, none}}, none, templatebuild.ErrNotFound, none},
		{"same name changes during reread", original, []reply{{original, nil, replacement}, {replacement, nil, latest}}, none, templatebuild.ErrConflict, latest},
		{"transient error never serves cache", original, []reply{{none, unavailable, none}}, none, unavailable, original},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := sandboxGateway{cacheTemplates: true}
			if tc.seed.BuildID != "" {
				s.rememberTemplateLocked(newCachedTemplate(tc.seed))
			}
			reads := 0
			s.templateMetadata = templateCacheTestMetadata{lookup: func(_ context.Context, name string) (templatebuild.BuildRecord, error) {
				if name != alias || reads == len(tc.replies) {
					t.Fatalf("unexpected metadata lookup %d for %q", reads+1, name)
				}
				reply := tc.replies[reads]
				reads++
				if reply.notify.BuildID != "" {
					// Interleave the notification after the result is captured,
					// before the lookup can apply it to the cache.
					if !s.managedNamesMu.TryLock() {
						t.Fatal("metadata lookup held the cache lock")
					}
					keys := s.rememberTemplateLocked(newCachedTemplate(reply.notify))
					s.managedNamesMu.Unlock()
					s.forgetOCIRefLookups(keys, "")
				}
				return reply.read, reply.err
			}}
			got, err := s.lookupCachedTemplateFresh(t.Context(), alias)
			if len(s.managedNameFlights) != 0 {
				t.Fatal("lookup retained its name after returning")
			}
			if !errors.Is(err, tc.wantErr) || !reflect.DeepEqual(got.record(), tc.want) || reads != len(tc.replies) {
				t.Fatalf("lookup returned %+v, %v after %d reads; want %+v, %v after %d reads", got, err, reads, tc.want, tc.wantErr, len(tc.replies))
			}
			wantCache := tc.wantCache
			if tc.wantErr == nil {
				wantCache = tc.want
			}
			for _, name := range []string{id, alias} {
				var cached templatebuild.BuildRecord
				if c := s.managedNames[name]; c != nil {
					cached = c.record()
				}
				if !reflect.DeepEqual(cached, wantCache) {
					t.Errorf("%q cached %+v, want %+v", name, cached, wantCache)
				}
			}
		})
	}
}

func readOnlyTemplateStatus(t *testing.T, s *sandboxGateway, id, buildID string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v3/templates/"+id+"/builds/"+buildID+"/status", nil)
	r.SetPathValue("templateID", id)
	r.SetPathValue("buildID", buildID)
	w := httptest.NewRecorder()
	s.templateBuildStatusV3(w, r)
	return w
}

func TestReadOnlyTemplateBuildStatus(t *testing.T) {
	full := templatebuild.BuildRecord{
		Spec:    templatebuild.BuildSpec{TemplateID: "runtime", Alias: "py", Tags: []string{"python", "testing"}},
		BuildID: "build-1", Status: templatebuild.StatusError, BundleBytes: 123456,
		SyncedNodes: []string{"node-a"}, SyncErrors: map[string]string{"node-b": "failed to sync"},
		Error: strings.Repeat("build error: ", 400),
	}
	s := sandboxGateway{templateMetadata: templateCacheTestMetadata{records: []templatebuild.BuildRecord{full}}, cacheTemplates: true}
	stale := full
	stale.Status = templatebuild.StatusReady
	s.rememberTemplateLocked(newCachedTemplate(stale))
	w := readOnlyTemplateStatus(t, &s, "runtime", "build-1")
	if w.Code != http.StatusOK {
		t.Fatalf("status: %d %s", w.Code, w.Body)
	}
	var got struct {
		Status      string
		Tags        []string
		SyncedNodes []string
		SyncErrors  map[string]string
		BundleBytes int64
		Error       string
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status != full.Status || !reflect.DeepEqual(got.Tags, full.Spec.Tags) || !reflect.DeepEqual(got.SyncedNodes, full.SyncedNodes) ||
		!reflect.DeepEqual(got.SyncErrors, full.SyncErrors) || got.BundleBytes != full.BundleBytes || got.Error != full.Error {
		t.Fatalf("status lost build metadata: status=%q tags=%v synced=%v errors=%v bytes=%d error length=%d",
			got.Status, got.Tags, got.SyncedNodes, got.SyncErrors, got.BundleBytes, len(got.Error))
	}
	for _, pair := range [][2]string{{"runtime", "wrong-build"}, {"py", "build-1"}} {
		if w := readOnlyTemplateStatus(t, &s, pair[0], pair[1]); w.Code != http.StatusNotFound {
			t.Errorf("status for %q: %d, want 404", pair, w.Code)
		}
	}
	s.templateMetadata = templateCacheTestMetadata{lookup: func(context.Context, string) (templatebuild.BuildRecord, error) {
		return templatebuild.BuildRecord{}, errors.New("metadata unavailable")
	}}
	if w := readOnlyTemplateStatus(t, &s, "runtime", "build-1"); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("metadata outage: %d, want 503", w.Code)
	}
	s.templateMetadata = nil
	if w := readOnlyTemplateStatus(t, &s, "runtime", "build-1"); w.Code != http.StatusNotFound {
		t.Fatalf("metadata not configured: %d, want 404", w.Code)
	}
}

func TestReadOnlyTemplateBuildStatusDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := sandboxGateway{templateMetadata: stalledTemplateReader{}, cacheTemplates: true}
		s.rememberTemplateLocked(newCachedTemplate(templatebuild.BuildRecord{
			Spec: templatebuild.BuildSpec{TemplateID: "runtime"}, BuildID: "build-1", Status: templatebuild.StatusReady,
		}))
		start := time.Now()
		w := readOnlyTemplateStatus(t, &s, "runtime", "build-1")
		if elapsed := time.Since(start); w.Code != http.StatusServiceUnavailable || elapsed != 2*time.Second {
			t.Fatalf("stalled status returned %d after %v; want 503 after 2s", w.Code, elapsed)
		}
	})
}
