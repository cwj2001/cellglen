package server

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/testpg"
)

// The gates surround metadata I/O, not the cache lock or the singleflight.
// Embeddings delegate unrelated operations to the real store in the HA test.
type ociCacheMetadata struct {
	templatebuild.MetadataReader
	ociMetadata
	lookup func(context.Context, string) (templatebuild.BuildRecord, error)
	list   func(context.Context) ([]templatebuild.BuildRecord, error)
	ref    func(context.Context, string, string, string) (string, string, string, error)
	upsert func(context.Context, string, string, string, string, string, string) error
	lock   func(context.Context, string, func() error) error
}

func (m *ociCacheMetadata) LookupTemplate(ctx context.Context, name string) (templatebuild.BuildRecord, error) {
	if m.lookup != nil {
		return m.lookup(ctx, name)
	}
	return m.MetadataReader.LookupTemplate(ctx, name)
}

func (m *ociCacheMetadata) ListManagedTemplates(ctx context.Context) ([]templatebuild.BuildRecord, error) {
	if m.list != nil {
		return m.list(ctx)
	}
	return m.MetadataReader.ListManagedTemplates(ctx)
}

func (m *ociCacheMetadata) LookupOCIRef(ctx context.Context, image, arch, geometry string) (string, string, string, error) {
	if m.ref != nil {
		return m.ref(ctx, image, arch, geometry)
	}
	return m.ociMetadata.LookupOCIRef(ctx, image, arch, geometry)
}

func (m *ociCacheMetadata) UpsertOCIRef(ctx context.Context, image, arch, geometry, digest, id, buildID string) error {
	if m.upsert != nil {
		return m.upsert(ctx, image, arch, geometry, digest, id, buildID)
	}
	return m.ociMetadata.UpsertOCIRef(ctx, image, arch, geometry, digest, id, buildID)
}

func (m *ociCacheMetadata) WithOCIImportLock(ctx context.Context, key string, resolve func() error) error {
	if m.lock != nil {
		return m.lock(ctx, key, resolve)
	}
	return m.ociMetadata.WithOCIImportLock(ctx, key, resolve)
}

const expectedOCIRefCapacity = 8192

func ociCacheDigest(letter string) string { return "sha256:" + strings.Repeat(letter, 64) }

func ociCacheTag() ociLookup {
	return ociLookup{image: "docker.io/library/python:stable", key: templatebuild.OCITemplateKey{Version: 1, Arch: "amd64", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 1}}
}

func ociCacheRecord(t *testing.T, ref ociLookup, digest, buildID, status string) templatebuild.BuildRecord {
	t.Helper()
	key := ref.key
	key.ManifestDigest = digest
	id, err := templatebuild.ComputeOCITemplateID(key)
	if err != nil {
		t.Fatal(err)
	}
	return templatebuild.BuildRecord{
		Spec: templatebuild.BuildSpec{TemplateID: id, Alias: id, CPUCount: key.CPUCount, MemoryMB: key.MemoryMB, DiskSizeMB: key.DiskSizeMB,
			BaseImage: "docker.io/library/python@" + digest},
		Status: status, BuildID: buildID, ManifestSHA256: strings.Repeat("c", 64), BundleSHA256: strings.Repeat("d", 64),
	}
}

func ociCacheGateway(m templatebuild.MetadataReader, clock func() time.Time) *sandboxGateway {
	return &sandboxGateway{cacheTemplates: true, templateMetadata: m, router: newExecutionRouter(time.Minute), cfg: Config{TemplateBuild: &templatebuild.Config{Clock: clock}}}
}

func ociCacheRemember(s *sandboxGateway, rec templatebuild.BuildRecord) {
	s.managedNamesMu.Lock()
	keys := s.rememberTemplateLocked(newCachedTemplate(rec))
	s.managedNamesMu.Unlock()
	s.forgetOCIRefLookups(keys, "")
}

func ociCacheRequireEntry(t *testing.T, s *sandboxGateway, ref ociLookup, build, digest string) {
	t.Helper()
	s.managedNamesMu.RLock()
	defer s.managedNamesMu.RUnlock()
	entry, found := s.ociRefsCache[ref]
	if found != (build != "") || found && (entry.buildID != build || entry.digest != digest) {
		t.Fatalf("OCI ref %q: present=%t build=%q digest=%q, want build=%q digest=%q", ref.image, found, entry.buildID, entry.digest, build, digest)
	}
}

func ociCacheCheckLength(t *testing.T, s *sandboxGateway, want int) {
	t.Helper()
	s.managedNamesMu.RLock()
	defer s.managedNamesMu.RUnlock()
	if n, order := len(s.ociRefsCache), s.ociRefsOrder.Len(); n != want || order != n || n > expectedOCIRefCapacity {
		t.Fatalf("OCI cache has %d entries and %d order nodes; want %d of each, at most 8192", n, order, want)
	}
}

func ociCachePut(t *testing.T, s *sandboxGateway, ref ociLookup, rec templatebuild.BuildRecord, digest string, observed time.Time, wantSize int) {
	t.Helper()
	s.managedNamesMu.Lock()
	s.ociRefSeq++
	s.putOCIRefLocked(ref, ociRefEntry{digest: digest, templateID: rec.Spec.TemplateID, buildID: rec.BuildID, observed: observed, seq: s.ociRefSeq})
	s.managedNamesMu.Unlock()
	ociCacheCheckLength(t, s, wantSize)
}

func ociCacheEvictByCapacity(t *testing.T, s *sandboxGateway, rec templatebuild.BuildRecord, digest string, now time.Time) {
	t.Helper()
	other := ociCacheTag()
	for i := range expectedOCIRefCapacity {
		other.image = fmt.Sprintf("docker.io/library/python:fill-%d", i)
		ociCachePut(t, s, other, rec, digest, now, min(i+2, expectedOCIRefCapacity))
	}
}

type ociCacheResult struct {
	rec cachedTemplate
	err error
}

func ociCacheAsync(read func() (cachedTemplate, error)) <-chan ociCacheResult {
	done := make(chan ociCacheResult, 1)
	go func() {
		rec, err := read()
		done <- ociCacheResult{rec, err}
	}()
	return done
}

func ociCacheRequireBuild(t *testing.T, rec cachedTemplate, err error, buildID string) {
	t.Helper()
	if err != nil || rec.buildID != buildID {
		t.Fatalf("read build %q, %v; want %q", rec.buildID, err, buildID)
	}
}

type ociCacheResolver func(context.Context, string, string) (string, string, error)

func (f ociCacheResolver) ResolveManifestDigest(ctx context.Context, image, arch string) (string, string, error) {
	return f(ctx, image, arch)
}

func TestOCIRefRejectsReusedTemplateID(t *testing.T) {
	ref, digest := ociCacheTag(), ociCacheDigest("a")
	next := ociCacheRecord(t, ref, digest, "replacement", templatebuild.StatusReady)
	// The mapping was read before a delete, the publication afterwards.
	mappedBuild := "retired"
	s := ociCacheGateway(&ociCacheMetadata{
		ref: func(context.Context, string, string, string) (string, string, string, error) {
			return digest, next.Spec.TemplateID, mappedBuild, nil
		},
		lookup: func(context.Context, string) (templatebuild.BuildRecord, error) { return next, nil },
	}, time.Now)
	if got, err := s.cachedImage(t.Context(), ref); !errors.Is(err, templatebuild.ErrNotFound) || got.buildID != "" {
		t.Fatalf("stale tag selected a different generation: %q, %v", got.buildID, err)
	}
	ociCacheCheckLength(t, s, 0)
	mappedBuild = next.BuildID
	got, err := s.cachedImage(t.Context(), ref)
	ociCacheRequireBuild(t, got, err, next.BuildID)
	ociCacheRequireEntry(t, s, ref, next.BuildID, digest)
}

func TestOCIPullRefreshesReadyGeneration(t *testing.T) {
	for _, path := range []string{"existing", "reservation conflict"} {
		t.Run(path, func(t *testing.T) {
			ctx, ref, digest := t.Context(), ociCacheTag(), ociCacheDigest("b")
			f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, 0)
			db, s := f.app.policy.db, f.app.sandboxGateway
			next := ociCacheRecord(t, ref, digest, "replacement", templatebuild.StatusReady)
			next.CreatedAt, next.UpdatedAt = time.Now().UTC(), time.Now().UTC()
			if err := db.ReserveTemplate(ctx, next); err != nil {
				t.Fatal(err)
			}
			if err := db.UpdateTemplateBuild(ctx, next); err != nil {
				t.Fatal(err)
			}
			m := &ociCacheMetadata{MetadataReader: db, ociMetadata: db}
			if path == "reservation conflict" {
				// Hide the winner only until StartBuild tries to reserve its ID.
				m.lookup = func(context.Context, string) (templatebuild.BuildRecord, error) {
					m.lookup = nil
					return templatebuild.BuildRecord{}, templatebuild.ErrNotFound
				}
			}
			s.templateMetadata, s.cacheTemplates, s.cfg.OCIImageResolver = m, true, new(countingImageResolver)
			old := next
			old.BuildID = "retired"
			ociCacheRemember(s, old)
			pulled, err := s.pullImage(ctx, m, ref)
			ociCacheRequireBuild(t, pulled, err, next.BuildID)
			ociCacheRequireEntry(t, s, ref, next.BuildID, digest)
			s.templateMetadata = stalledTemplateReader{}
			named, err := s.lookupCachedTemplate(ctx, next.Spec.TemplateID, "")
			ociCacheRequireBuild(t, named, err, next.BuildID)
		})
	}
}

func TestOCIImportRecheckDetachesEarlierMiss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, ref, digest := t.Context(), ociCacheTag(), ociCacheDigest("a")
		// Building publications need a flight even when their mapping is cached.
		rec := ociCacheRecord(t, ref, digest, "current", templatebuild.StatusBuilding)
		entered, resume := make(chan struct{}), make(chan struct{})
		release := sync.OnceFunc(func() { close(resume) })
		defer release()
		var calls atomic.Int32
		s := ociCacheGateway(&ociCacheMetadata{
			ref: func(context.Context, string, string, string) (string, string, string, error) {
				if calls.Add(1) == 1 {
					close(entered)
					<-resume
					return "", "", "", templatebuild.ErrNotFound
				}
				return digest, rec.Spec.TemplateID, rec.BuildID, nil
			},
			lookup: func(context.Context, string) (templatebuild.BuildRecord, error) { return rec, nil },
		}, time.Now)
		miss := ociCacheAsync(func() (cachedTemplate, error) { return s.cachedImage(ctx, ref) })
		<-entered
		found, err := s.cachedImageFresh(ctx, ref)
		ociCacheRequireBuild(t, found, err, rec.BuildID)
		wait, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		got, err := s.cachedImage(wait, ref)
		ociCacheRequireBuild(t, got, err, rec.BuildID)
		release()
		if old := <-miss; !errors.Is(old.err, templatebuild.ErrNotFound) {
			t.Fatalf("pre-lock caller lost its original result: %v", old.err)
		}
	})
}

func TestOCIImportRechecksAfterAdvisoryLock(t *testing.T) {
	pg := testpg.New(t)
	db := store.Config{DataDir: pg.DataDir, DSNFile: pg.DSNFile, Schema: pg.Schema}
	var builds atomic.Int32
	writer := onlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{OnBuild: func(templatebuild.BuildRequest) { builds.Add(1) }}}, 0, db)
	resolver := new(countingImageResolver)
	writer.app.cfg.OCIImageResolver = resolver
	first := writer.request(writer.public, "POST", "/v3/templates/pull", `{"image":"python:stable"}`, nil, 202)
	awaitOnlineTemplate(t, writer, first, "ready")
	id, oldID := first["templateID"].(string), first["buildID"].(string)
	db.DataDir = filepath.Join(t.TempDir(), "reader")
	reader := onlineTemplatePeer(t, writer, db)
	if err := reader.app.initTemplateCache(t.Context()); err != nil {
		t.Fatal(err)
	}
	reader.app.managedNamesMu.RLock()
	warmed := reader.app.managedNames[id]
	reader.app.managedNamesMu.RUnlock()
	if warmed == nil || warmed.status != templatebuild.StatusReady || warmed.buildID != oldID {
		t.Fatalf("reader did not start with the old ready publication: %+v", warmed)
	}
	resolver.calls.Store(0)
	builds.Store(0)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	ref, err := writer.app.imageLookup(ctx, TemplatePullRequest{Image: "python:stable"})
	if err != nil {
		t.Fatal(err)
	}
	readDB, writeDB := reader.app.policy.db, writer.app.policy.db
	negative, enteringLock := make(chan struct{}), make(chan struct{})
	releaseNegative := make(chan struct{})
	release := sync.OnceFunc(func() { close(releaseNegative) })
	defer release()
	var refs, templateReads atomic.Int32
	reader.app.templateMetadata = &ociCacheMetadata{
		MetadataReader: readDB, ociMetadata: readDB,
		ref: func(ctx context.Context, image, arch, geometry string) (string, string, string, error) {
			digest, mapped, buildID, err := readDB.LookupOCIRef(ctx, image, arch, geometry)
			if refs.Add(1) == 1 {
				close(negative)
				<-releaseNegative
			}
			return digest, mapped, buildID, err
		},
		lock: func(ctx context.Context, key string, resolve func() error) error {
			close(enteringLock)
			return readDB.WithOCIImportLock(ctx, key, resolve)
		},
		lookup: func(ctx context.Context, name string) (templatebuild.BuildRecord, error) {
			rec, err := readDB.LookupTemplate(ctx, name)
			if templateReads.Add(1) == 1 {
				// A change to another name must not mask the new generation.
				readDB.OnTemplateChange(templatebuild.BuildRecord{Spec: templatebuild.BuildSpec{TemplateID: "unrelated"}, BuildID: "other", Status: templatebuild.StatusBuilding})
			}
			return rec, err
		},
	}
	var oldRead, imported <-chan ociCacheResult
	var next cachedTemplate
	err = writeDB.WithOCIImportLock(ctx, ociLookupGroupKey(ref), func() error {
		prior, err := writeDB.BeginTemplateDelete(ctx, id)
		if err != nil {
			return err
		}
		if err := writeDB.CompleteTemplateDelete(ctx, prior); err != nil {
			return err
		}
		oldRead = ociCacheAsync(func() (cachedTemplate, error) { return reader.app.cachedImage(ctx, ref) })
		select {
		case <-negative:
		case <-ctx.Done():
			return ctx.Err()
		}
		imported = ociCacheAsync(func() (cachedTemplate, error) { return reader.app.importImage(ctx, ref, false) })
		select {
		case <-enteringLock:
		case <-ctx.Done():
			return ctx.Err()
		}
		next, err = writer.app.pullImage(ctx, writeDB, ref)
		return err
	})
	if err != nil || next.buildID == oldID || next.templateID != id || next.baseDigest != first["manifestDigest"] {
		t.Fatalf("remote same-digest rebuild: build=%q template=%q digest=%q err=%v", next.buildID, next.templateID, next.baseDigest, err)
	}
	select {
	case got := <-imported:
		ociCacheRequireBuild(t, got.rec, got.err, next.buildID)
	case <-ctx.Done():
		t.Fatal("import joined the older negative flight")
	}
	release()
	if old := <-oldRead; !errors.Is(old.err, templatebuild.ErrNotFound) {
		t.Fatalf("pre-lock lookup did not observe the old miss: %v", old.err)
	}
	awaitOnlineTemplate(t, writer, map[string]any{"templateID": id, "buildID": next.buildID}, "ready")
	if refs.Load() != 2 || templateReads.Load() != 1 || resolver.calls.Load() != 1 || builds.Load() != 1 {
		t.Fatalf("mapping lookups=%d, template lookups=%d, registry resolutions=%d, builds=%d", refs.Load(), templateReads.Load(), resolver.calls.Load(), builds.Load())
	}
}

func TestOCIRefSlowReadCannotUndoPull(t *testing.T) {
	for _, scenario := range []string{"same time", "clock rollback", "capacity eviction", "ambiguous commit"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, ref, now := t.Context(), ociCacheTag(), time.Now()
				a, b := ociCacheDigest("a"), ociCacheDigest("b")
				old := ociCacheRecord(t, ref, a, "old", templatebuild.StatusReady)
				next := ociCacheRecord(t, ref, b, "new", templatebuild.StatusReady)
				entered, resume := make(chan struct{}), make(chan struct{})
				release := sync.OnceFunc(func() { close(resume) })
				defer release()
				var reads atomic.Int32
				m := &ociCacheMetadata{
					ref: func(context.Context, string, string, string) (string, string, string, error) {
						if reads.Add(1) == 1 {
							close(entered)
							<-resume
							return a, old.Spec.TemplateID, old.BuildID, nil
						}
						return b, next.Spec.TemplateID, next.BuildID, nil
					},
					lookup: func(_ context.Context, id string) (templatebuild.BuildRecord, error) {
						if id == old.Spec.TemplateID {
							return old, nil
						}
						return next, nil
					},
					upsert: func(context.Context, string, string, string, string, string, string) error { return nil },
				}
				s := ociCacheGateway(m, func() time.Time { return now })
				s.cfg.OCIImageResolver = new(countingImageResolver)
				ociCacheRemember(s, next)
				stale := ociCacheAsync(func() (cachedTemplate, error) { return s.cachedImage(ctx, ref) })
				<-entered
				if scenario == "clock rollback" {
					now = now.Add(-time.Second)
				}
				if scenario == "ambiguous commit" {
					ociCacheRemember(s, old)
					ociCachePut(t, s, ref, old, a, now, 1)
					m.upsert = func(context.Context, string, string, string, string, string, string) error {
						return context.DeadlineExceeded
					}
				}
				pulled, err := s.pullImage(ctx, m, ref)
				if scenario == "ambiguous commit" {
					if !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("lost SQL error: %v", err)
					}
					ociCacheCheckLength(t, s, 0)
					// A new caller must not join the still-paused pre-write flight.
					wait, cancel := context.WithTimeout(ctx, time.Second)
					defer cancel()
					pulled, err = s.cachedImage(wait, ref)
				}
				ociCacheRequireBuild(t, pulled, err, next.BuildID)
				ociCacheRequireEntry(t, s, ref, next.BuildID, b)
				if scenario == "capacity eviction" {
					ociCacheEvictByCapacity(t, s, next, b, now)
				}
				release()
				got := <-stale
				ociCacheRequireBuild(t, got.rec, got.err, old.BuildID)
				if scenario == "capacity eviction" {
					ociCacheRequireEntry(t, s, ref, "", "")
				} else {
					ociCacheRequireEntry(t, s, ref, next.BuildID, b)
				}
				got.rec, got.err = s.cachedImage(ctx, ref)
				ociCacheRequireBuild(t, got.rec, got.err, next.BuildID)
			})
		})
	}
}

func TestOCIRefReadOrderingSurvivesEviction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, ref := t.Context(), ociCacheTag()
		a, b := ociCacheDigest("a"), ociCacheDigest("b")
		old := ociCacheRecord(t, ref, a, "old", templatebuild.StatusReady)
		next := ociCacheRecord(t, ref, b, "new", templatebuild.StatusReady)
		entered, resume := make(chan struct{}), make(chan struct{})
		release := sync.OnceFunc(func() { close(resume) })
		defer release()
		m := &ociCacheMetadata{
			ref: func(context.Context, string, string, string) (string, string, string, error) {
				select {
				case <-entered:
					return b, next.Spec.TemplateID, next.BuildID, nil
				default:
					close(entered)
					<-resume
					return a, old.Spec.TemplateID, old.BuildID, nil
				}
			},
			lookup: func(_ context.Context, id string) (templatebuild.BuildRecord, error) {
				if id == old.Spec.TemplateID {
					return old, nil
				}
				return next, nil
			},
		}
		s := ociCacheGateway(m, time.Now)
		stale := ociCacheAsync(func() (cachedTemplate, error) { return s.readOCIRef(ctx, ref) })
		<-entered
		got, err := s.readOCIRef(ctx, ref)
		ociCacheRequireBuild(t, got, err, next.BuildID)
		ociCacheRequireEntry(t, s, ref, next.BuildID, b)
		ociCacheEvictByCapacity(t, s, next, b, time.Now())
		release()
		previous := <-stale
		ociCacheRequireBuild(t, previous.rec, previous.err, old.BuildID)
		ociCacheRequireEntry(t, s, ref, "", "")
		if len(s.ociReadFlights) != 0 {
			t.Fatal("completed authoritative reads retained tickets")
		}
		got, err = s.cachedImage(ctx, ref)
		ociCacheRequireBuild(t, got, err, next.BuildID)
	})
}

func TestOCIRefReadCannotCacheAnUnboundRetiredBuild(t *testing.T) {
	ctx, ref, now := t.Context(), ociCacheTag(), time.Now()
	digest := ociCacheDigest("a")
	old := ociCacheRecord(t, ref, digest, "retired", templatebuild.StatusReady)
	m := &ociCacheMetadata{list: func(context.Context) ([]templatebuild.BuildRecord, error) { return nil, nil }}
	s := ociCacheGateway(m, func() time.Time { return now })
	ociCacheRemember(s, old)
	// Pause at the last boundary, after a read has already validated the build
	// but before installing its first cache entry for this ref.
	s.ociRefSeq++
	ticket, generation := s.ociRefSeq, s.ociRefsGen
	s.ociReadFlights = map[ociLookup]*ociReadFlight{ref: {count: 1, maxTicket: ticket}}
	s.cacheImageRefFromRead(ref, digest, old.Spec.TemplateID, old.BuildID, now.Add(-ociRefTTL), generation, ticket)
	ociCacheCheckLength(t, s, 0)
	if _, err := s.listManagedNamespace(ctx, nil); err != nil {
		t.Fatal(err)
	}
	s.cacheImageRefFromRead(ref, digest, old.Spec.TemplateID, old.BuildID, now, generation, ticket)
	ociCacheCheckLength(t, s, 0)
}

func TestOCIPullAndAutoImportOverlapInvalidate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, ref := t.Context(), ociCacheTag()
		ref.key.ManifestDigest = ociCacheDigest("f") // Index pins bypass the tag's advisory lock.
		ref.image = "docker.io/library/python@" + ref.key.ManifestDigest
		a, b := ociCacheDigest("a"), ociCacheDigest("b")
		first := ociCacheRecord(t, ref, a, "pull", templatebuild.StatusReady)
		second := ociCacheRecord(t, ref, b, "import", templatebuild.StatusReady)
		entered, resume := make(chan struct{}), make(chan struct{})
		autoMiss, commit, committed := make(chan struct{}), make(chan struct{}), make(chan struct{})
		release := sync.OnceFunc(func() { close(resume) })
		releaseCommit := sync.OnceFunc(func() { close(commit) })
		defer release()
		defer releaseCommit()
		// The first Upsert commits after the recheck observes a miss but
		// before the second Upsert commits. Its acknowledgment arrives last.
		var mappedDigest, mappedID, mappedBuildID string
		var misses atomic.Int32
		m := &ociCacheMetadata{
			lookup: func(_ context.Context, id string) (templatebuild.BuildRecord, error) {
				switch id {
				case first.Spec.TemplateID:
					return first, nil
				case second.Spec.TemplateID:
					return second, nil
				}
				return templatebuild.BuildRecord{}, templatebuild.ErrNotFound
			},
			ref: func(context.Context, string, string, string) (string, string, string, error) {
				if mappedID != "" {
					return mappedDigest, mappedID, mappedBuildID, nil
				}
				if misses.Add(1) == 2 {
					close(autoMiss)
					<-committed
				}
				return "", "", "", templatebuild.ErrNotFound
			},
			upsert: func(_ context.Context, _, _, _, digest, id, buildID string) error {
				if digest == a {
					close(entered)
					<-commit
					mappedDigest, mappedID, mappedBuildID = digest, id, buildID
					close(committed)
					<-resume
				} else {
					mappedDigest, mappedID, mappedBuildID = digest, id, buildID
				}
				return nil
			},
		}
		s := ociCacheGateway(m, time.Now)
		s.templateBuilds = new(templatebuild.Manager) // All child publications already exist.
		var resolutions atomic.Int32
		s.cfg.OCIImageResolver = ociCacheResolver(func(_ context.Context, _, _ string) (string, string, error) {
			digest := a
			if resolutions.Add(1) > 1 {
				digest = b
			}
			return "docker.io/library/python@" + digest, digest, nil
		})
		ociCacheRemember(s, first)
		ociCachePut(t, s, ref, first, a, time.Now(), 1)
		pull := ociCacheAsync(func() (cachedTemplate, error) { return s.importImage(ctx, ref, true) })
		synctest.Wait()
		select {
		case <-entered:
		default:
			t.Fatal("explicit pull did not reach Upsert")
		}
		auto := ociCacheAsync(func() (cachedTemplate, error) { return s.importImage(ctx, ref, false) })
		synctest.Wait()
		select {
		case <-autoMiss:
		default:
			t.Fatal("autoImport joined the pull or trusted the stale cache")
		}
		releaseCommit()
		imported := <-auto
		ociCacheRequireBuild(t, imported.rec, imported.err, second.BuildID)
		ociCacheCheckLength(t, s, 0)
		release()
		result := <-pull
		ociCacheRequireBuild(t, result.rec, result.err, first.BuildID)
		ociCacheCheckLength(t, s, 0)
		if len(s.ociPullActive) != 0 || resolutions.Load() != 2 {
			t.Fatalf("overlap did not drain: active=%v resolutions=%d", s.ociPullActive, resolutions.Load())
		}
		got, err := s.cachedImage(ctx, ref)
		ociCacheRequireBuild(t, got, err, second.BuildID)
	})
}

func TestOCIRefRepairDoesNotEvictNewerSameDigestEntry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, ref := t.Context(), ociCacheTag()
		digest := ociCacheDigest("a")
		rec := ociCacheRecord(t, ref, digest, "building", templatebuild.StatusBuilding)
		entered, resume := make(chan struct{}), make(chan struct{})
		release := sync.OnceFunc(func() { close(resume) })
		defer release()
		var templates, refs atomic.Int32
		var replacementSeq uint64
		m := &ociCacheMetadata{
			lookup: func(context.Context, string) (templatebuild.BuildRecord, error) {
				if templates.Add(1) == 1 {
					close(entered)
					<-resume
					return templatebuild.BuildRecord{}, templatebuild.ErrConflict
				}
				return rec, nil
			},
		}
		s := ociCacheGateway(m, time.Now)
		m.ref = func(context.Context, string, string, string) (string, string, string, error) {
			if refs.Add(1) == 2 {
				// Observe the earlier repair's CAS before it can hide an
				// ABA eviction by fetching a replacement.
				s.managedNamesMu.RLock()
				entry := s.ociRefsCache[ref]
				s.managedNamesMu.RUnlock()
				if entry.seq != replacementSeq {
					t.Errorf("repair evicted the reinserted ref: seq=%d, want %d", entry.seq, replacementSeq)
				}
				return "", "", "", templatebuild.ErrNotFound
			}
			return digest, rec.Spec.TemplateID, rec.BuildID, nil
		}
		ociCacheRemember(s, rec)
		ociCachePut(t, s, ref, rec, digest, time.Now(), 1)
		repair := ociCacheAsync(func() (cachedTemplate, error) { return s.cachedImage(ctx, ref) })
		<-entered
		result, err := s.readOCIRef(ctx, ref)
		ociCacheRequireBuild(t, result, err, rec.BuildID)
		s.managedNamesMu.RLock()
		replacementSeq = s.ociRefsCache[ref].seq
		s.managedNamesMu.RUnlock()
		release()
		if got := <-repair; !errors.Is(got.err, templatebuild.ErrNotFound) {
			t.Fatalf("repair did not perform one authoritative lookup: %v", got.err)
		}
		ociCacheRequireEntry(t, s, ref, rec.BuildID, digest)
		ociCacheCheckLength(t, s, 1)
	})
}

func TestOCIRefMissingBuildRepairRemainsSingleflight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, ref := t.Context(), ociCacheTag()
		a, b := ociCacheDigest("a"), ociCacheDigest("b")
		old := ociCacheRecord(t, ref, a, "missing", templatebuild.StatusBuilding)
		next := ociCacheRecord(t, ref, b, "replacement", templatebuild.StatusReady)
		entered, resume := make(chan struct{}), make(chan struct{})
		release := sync.OnceFunc(func() { close(resume) })
		defer release()
		var refs atomic.Int32
		m := &ociCacheMetadata{
			lookup: func(_ context.Context, id string) (templatebuild.BuildRecord, error) {
				if id == old.Spec.TemplateID {
					return templatebuild.BuildRecord{}, templatebuild.ErrNotFound
				}
				return next, nil
			},
			ref: func(context.Context, string, string, string) (string, string, string, error) {
				if refs.Add(1) == 1 {
					close(entered)
				}
				<-resume
				return b, next.Spec.TemplateID, next.BuildID, nil
			},
		}
		s := ociCacheGateway(m, time.Now)
		ociCacheRemember(s, old)
		ociCachePut(t, s, ref, old, a, time.Now(), 1)
		read := func() (cachedTemplate, error) { return s.cachedImage(ctx, ref) }
		first := ociCacheAsync(read)
		<-entered
		var waiters [16]<-chan ociCacheResult
		for i := range waiters {
			waiters[i] = ociCacheAsync(read)
		}
		synctest.Wait()
		release()
		for _, c := range waiters {
			got := <-c
			ociCacheRequireBuild(t, got.rec, got.err, next.BuildID)
		}
		got := <-first
		ociCacheRequireBuild(t, got.rec, got.err, next.BuildID)
		if refs.Load() != 1 {
			t.Fatalf("%d repair reads; forgetting the old build detached the running flight", refs.Load())
		}
		ociCacheRequireEntry(t, s, ref, next.BuildID, b)
		ociCacheCheckLength(t, s, 1)
	})
}

func TestOCIRefBuildingCacheRepairsDeadStatus(t *testing.T) {
	outage := errors.New("transient metadata failure")
	for _, change := range []struct {
		name   string
		err    error
		status string
	}{
		{name: "failed", status: templatebuild.StatusError},
		{name: "deleting", status: templatebuild.StatusDeleting},
		{name: "transient error", err: outage},
	} {
		t.Run(change.name, func(t *testing.T) {
			ctx, ref := t.Context(), ociCacheTag()
			digest := ociCacheDigest("a")
			rec := ociCacheRecord(t, ref, digest, "building", templatebuild.StatusBuilding)
			current := rec
			current.Status = change.status
			var refs atomic.Int32
			s := ociCacheGateway(&ociCacheMetadata{
				lookup: func(context.Context, string) (templatebuild.BuildRecord, error) { return current, change.err },
				ref: func(context.Context, string, string, string) (string, string, string, error) {
					refs.Add(1)
					return digest, rec.Spec.TemplateID, rec.BuildID, nil
				},
			}, time.Now)
			ociCacheRemember(s, rec)
			ociCachePut(t, s, ref, rec, digest, time.Now(), 1)
			got, err := s.cachedImage(ctx, ref)
			if change.err != nil {
				if !errors.Is(err, change.err) || refs.Load() != 0 {
					t.Fatalf("transient error=%v, authoritative mapping reads=%d", err, refs.Load())
				}
				ociCacheRequireEntry(t, s, ref, rec.BuildID, digest)
				ociCacheCheckLength(t, s, 1)
				return
			}
			if err != nil || got.status != change.status || refs.Load() != 1 {
				t.Fatalf("dead publication: status=%q err=%v authoritative mapping reads=%d", got.status, err, refs.Load())
			}
			ociCacheCheckLength(t, s, 0)
		})
	}
}

func TestOCIRefRefreshPreservesBuildingAndCoalescesReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, ref, start := t.Context(), ociCacheTag(), time.Now()
		digest := ociCacheDigest("a")
		rec := ociCacheRecord(t, ref, digest, "building", templatebuild.StatusBuilding)
		now := start.Add(5 * time.Second)
		entered, resume := make(chan struct{}), make(chan struct{})
		release := sync.OnceFunc(func() { close(resume) })
		defer release()
		var reads atomic.Int32
		m := &ociCacheMetadata{
			list: func(context.Context) ([]templatebuild.BuildRecord, error) {
				return []templatebuild.BuildRecord{rec}, nil
			},
			lookup: func(context.Context, string) (templatebuild.BuildRecord, error) {
				if reads.Add(1) == 1 {
					close(entered)
				}
				<-resume
				return rec, nil
			},
			ref: func(context.Context, string, string, string) (string, string, string, error) {
				t.Error("refresh lost a live reference; unexpectedly read the durable mapping")
				return digest, rec.Spec.TemplateID, rec.BuildID, nil
			},
		}
		s := ociCacheGateway(m, func() time.Time { return now })
		ociCacheRemember(s, rec)
		ociCachePut(t, s, ref, rec, digest, start.Add(time.Second), 1)
		if _, err := s.listManagedNamespace(ctx, nil); err != nil {
			t.Fatal(err)
		}
		ociCacheRequireEntry(t, s, ref, rec.BuildID, digest)
		var callers [64]<-chan ociCacheResult
		for i := range callers {
			callers[i] = ociCacheAsync(func() (cachedTemplate, error) { return s.cachedImage(ctx, ref) })
		}
		<-entered
		synctest.Wait()
		release()
		for _, result := range callers {
			got := <-result
			ociCacheRequireBuild(t, got.rec, got.err, rec.BuildID)
			if got.rec.status != templatebuild.StatusBuilding {
				t.Fatalf("building read reported %q", got.rec.status)
			}
		}
		if reads.Load() != 1 {
			t.Fatalf("concurrent building hits made %d template lookups, want 1", reads.Load())
		}
		now = start.Add(6 * time.Second)
		if _, err := s.listManagedNamespace(ctx, nil); err != nil {
			t.Fatal(err)
		}
		ociCacheCheckLength(t, s, 0)
	})
}

func TestOCIRefRefreshPrunesAndMaintainsOrder(t *testing.T) {
	ctx, ref, now := t.Context(), ociCacheTag(), time.Now()
	digest := ociCacheDigest("a")
	build := ociCacheRecord(t, ref, digest, "old", templatebuild.StatusReady)
	newBuild := build
	newBuild.BuildID = "replacement"
	stableDigest := ociCacheDigest("b")
	stable := ociCacheRecord(t, ref, stableDigest, "stable", templatebuild.StatusReady)
	stableRef := ref
	stableRef.image += "-stable"
	m := &ociCacheMetadata{}
	s := ociCacheGateway(m, func() time.Time { return now })
	for range 3 {
		ociCacheRemember(s, build)
		ociCacheRemember(s, stable)
		ociCachePut(t, s, ref, build, digest, now, 1)
		ociCachePut(t, s, stableRef, stable, stableDigest, now, 2)
		staleRef := ref
		staleRef.image += "-expired"
		ociCachePut(t, s, staleRef, build, digest, now.Add(-ociRefTTL), 3)
		m.list = func(context.Context) ([]templatebuild.BuildRecord, error) {
			// The list snapshot is stale, but TTL pruning still applies.
			ociCacheRemember(s, stable)
			return nil, nil
		}
		if _, err := s.listManagedNamespace(ctx, nil); err != nil {
			t.Fatal(err)
		}
		ociCacheRequireEntry(t, s, ref, build.BuildID, digest)
		ociCacheRequireEntry(t, s, staleRef, "", "")
		ociCacheCheckLength(t, s, 2)
		m.list = func(context.Context) ([]templatebuild.BuildRecord, error) {
			return []templatebuild.BuildRecord{newBuild, stable}, nil
		}
		if _, err := s.listManagedNamespace(ctx, nil); err != nil {
			t.Fatal(err)
		}
		ociCacheRequireEntry(t, s, ref, "", "")
		ociCacheRequireEntry(t, s, stableRef, stable.BuildID, stableDigest)
		ociCacheCheckLength(t, s, 1)
		ociCachePut(t, s, ref, newBuild, digest, now, 2)
		s.invalidateManagedTemplate(newBuild.Spec.TemplateID, newBuild.ManifestSHA256, newBuild.BuildID)
		ociCacheCheckLength(t, s, 1)
		s.invalidateManagedTemplate(stable.Spec.TemplateID, stable.ManifestSHA256, stable.BuildID)
		ociCacheCheckLength(t, s, 0)
	}
	ociCacheRemember(s, build)
	ociCachePut(t, s, ref, build, digest, now, 1)
	other := ref
	for i := range expectedOCIRefCapacity - 1 {
		other.image = fmt.Sprintf("docker.io/library/python:filled-%d", i)
		ociCachePut(t, s, other, build, digest, now, i+2)
	}
	// Updating a key must not duplicate its list node or leave it oldest.
	ociCachePut(t, s, ref, build, digest, now, expectedOCIRefCapacity)
	oldest := ref
	oldest.image = "docker.io/library/python:filled-0"
	other.image = "docker.io/library/python:overflow"
	ociCachePut(t, s, other, build, digest, now, expectedOCIRefCapacity)
	ociCacheRequireEntry(t, s, ref, build.BuildID, digest)
	ociCacheRequireEntry(t, s, oldest, "", "")
	ociCacheRequireEntry(t, s, other, build.BuildID, digest)
	s.invalidateManagedTemplate(build.Spec.TemplateID, build.ManifestSHA256, build.BuildID)
	ociCacheCheckLength(t, s, 0)
}

func TestOCIRefLookupCancellation(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		name := "nil lifecycle context"
		if shutdown {
			name = "service shutdown"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, ref := t.Context(), ociCacheTag()
				digest := ociCacheDigest("a")
				rec := ociCacheRecord(t, ref, digest, "ready", templatebuild.StatusReady)
				started, resume := make(chan struct{}), make(chan struct{})
				release := sync.OnceFunc(func() { close(resume) })
				defer release()
				var refs atomic.Int32
				s := ociCacheGateway(&ociCacheMetadata{
					lookup: func(context.Context, string) (templatebuild.BuildRecord, error) { return rec, nil },
					ref: func(work context.Context, _, _, _ string) (string, string, string, error) {
						if refs.Add(1) == 1 {
							close(started)
						}
						select {
						case <-work.Done():
							return "", "", "", work.Err()
						case <-resume:
							return digest, rec.Spec.TemplateID, rec.BuildID, nil
						}
					},
				}, time.Now)
				service, stop := context.WithCancel(ctx)
				defer stop()
				if shutdown {
					s.wakeBaseCtx = service
				}
				waitCtx, cancel := context.WithCancel(ctx)
				defer cancel()
				first := ociCacheAsync(func() (cachedTemplate, error) { return s.cachedImage(waitCtx, ref) })
				<-started
				second := ociCacheAsync(func() (cachedTemplate, error) { return s.cachedImage(ctx, ref) })
				synctest.Wait()
				cancel()
				if result := <-first; !errors.Is(result.err, context.Canceled) {
					t.Fatalf("cancelled waiter: %v", result.err)
				}
				if shutdown {
					stop()
					if result := <-second; !errors.Is(result.err, context.Canceled) {
						t.Fatalf("service shutdown read: %v", result.err)
					}
				} else {
					release()
					result := <-second
					ociCacheRequireBuild(t, result.rec, result.err, rec.BuildID)
				}
				if refs.Load() != 1 {
					t.Fatalf("waiters performed %d mapping lookups", refs.Load())
				}
				if len(s.ociReadFlights) != 0 {
					t.Fatal("lookup left read tickets after cancellation")
				}
			})
		})
	}
}
