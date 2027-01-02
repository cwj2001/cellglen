package templatebuild

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Gates at the store boundaries preserve real filesystem publication and reads.
type gatedBuildLogStore struct {
	*LocalArtifactStore
	liveGet, finalGet func(context.Context, string, string) ([]byte, error)
	livePut, finalPut func(context.Context, string, string, []byte) error
	deleteLogs        func(context.Context, string, string) error
	markFailed        func(context.Context, string, string) error
}

func (s *gatedBuildLogStore) getLiveBuildLogs(ctx context.Context, id, build string) ([]byte, error) {
	if s.liveGet != nil {
		return s.liveGet(ctx, id, build)
	}
	return s.LocalArtifactStore.getLiveBuildLogs(ctx, id, build)
}

func (s *gatedBuildLogStore) getFinalBuildLogs(ctx context.Context, id, build string) ([]byte, error) {
	if s.finalGet != nil {
		return s.finalGet(ctx, id, build)
	}
	return s.LocalArtifactStore.getFinalBuildLogs(ctx, id, build)
}

func (s *gatedBuildLogStore) putLiveBuildLogs(ctx context.Context, id, build string, data []byte) error {
	if s.livePut != nil {
		return s.livePut(ctx, id, build, data)
	}
	return s.LocalArtifactStore.putLiveBuildLogs(ctx, id, build, data)
}

func (s *gatedBuildLogStore) putFinalBuildLogs(ctx context.Context, id, build string, data []byte) error {
	if s.finalPut != nil {
		return s.finalPut(ctx, id, build, data)
	}
	return s.LocalArtifactStore.putFinalBuildLogs(ctx, id, build, data)
}

func (s *gatedBuildLogStore) deleteBuildLogs(ctx context.Context, id, build string) error {
	if s.deleteLogs != nil {
		return s.deleteLogs(ctx, id, build)
	}
	return s.LocalArtifactStore.deleteBuildLogs(ctx, id, build)
}

func (s *gatedBuildLogStore) markBuildFailed(ctx context.Context, id, build string) error {
	if s.markFailed != nil {
		return s.markFailed(ctx, id, build)
	}
	return s.LocalArtifactStore.markBuildFailed(ctx, id, build)
}

type gatedBuildLogMetadata struct {
	*memoryMetadata
	update   func(context.Context, BuildRecord) error
	begin    func(context.Context, string) (BuildRecord, error)
	complete func(context.Context, BuildRecord) error
}

func (m *gatedBuildLogMetadata) UpdateTemplateBuild(ctx context.Context, rec BuildRecord) error {
	if m.update != nil {
		return m.update(ctx, rec)
	}
	return m.memoryMetadata.UpdateTemplateBuild(ctx, rec)
}

func (m *gatedBuildLogMetadata) BeginTemplateDelete(ctx context.Context, id string) (BuildRecord, error) {
	if m.begin != nil {
		return m.begin(ctx, id)
	}
	return m.memoryMetadata.BeginTemplateDelete(ctx, id)
}

func (m *gatedBuildLogMetadata) CompleteTemplateDelete(ctx context.Context, rec BuildRecord) error {
	if m.complete != nil {
		return m.complete(ctx, rec)
	}
	return m.memoryMetadata.CompleteTemplateDelete(ctx, rec)
}

func newBuildLogMetadata() *memoryMetadata {
	return &memoryMetadata{names: make(map[string]*BuildRecord), deletingActive: make(map[string]bool)}
}

func newBuildLogManager(t *testing.T, cfg Config, metadata MetadataStore, ready OnReadyFunc, remove func(context.Context, BuildRecord) error) (*Manager, *gatedBuildLogStore) {
	t.Helper()
	m, err := NewManager(cfg, metadata, ready, remove)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	store := &gatedBuildLogStore{LocalArtifactStore: m.store.(*LocalArtifactStore)}
	m.store = store
	return m, store
}

func seedBuildLogRecord(t *testing.T, metadata *memoryMetadata, id, build, status string) BuildRecord {
	t.Helper()
	rec := BuildRecord{Spec: BuildSpec{TemplateID: id, Alias: id}, BuildID: build, Status: StatusBuilding}
	if err := metadata.ReserveTemplate(t.Context(), rec); err != nil {
		t.Fatal(err)
	}
	if status != StatusBuilding {
		rec.Status = status
		if err := metadata.UpdateTemplateBuild(t.Context(), rec); err != nil {
			t.Fatal(err)
		}
	}
	return rec
}

func seedStoredBuildLogs(t *testing.T, store *LocalArtifactStore, rec BuildRecord, final bool, lines ...string) {
	t.Helper()
	id, build := rec.Spec.TemplateID, rec.BuildID
	data := encodeTestBuildLogs(t, id, build, lines...)
	put := store.putLiveBuildLogs
	if final {
		put = store.putFinalBuildLogs
	}
	if err := put(t.Context(), id, build, data); err != nil {
		t.Fatal(err)
	}
}

func requireReplicaLogs(t *testing.T, got BuildRecord, status string, offset int, lines ...string) {
	t.Helper()
	if got.Status != status || got.LogOffset != offset || !slices.Equal(got.Logs, lines) || len(got.LogTimes) != len(lines) {
		t.Fatalf("status/offset/logs/timestamps = %s/%d/%q/%v, want %s/%d/%q and matching timestamps", got.Status, got.LogOffset, got.Logs, got.LogTimes, status, offset, lines)
	}
}

func TestManagerStatusOnlyPollSkipsStoredLogs(t *testing.T) {
	metadata := newBuildLogMetadata()
	m, store := newBuildLogManager(t, lifecycleConfig(t, FakeBuilder{}), metadata, nil, nil)
	store.liveGet = func(context.Context, string, string) ([]byte, error) {
		t.Error("status-only poll read remote logs")
		return nil, ErrNotFound
	}
	store.finalGet = store.liveGet
	for _, status := range []string{StatusBuilding, StatusReady} {
		rec := seedBuildLogRecord(t, metadata, status, "attempt", status)
		for _, offset := range []int{math.MaxInt32, math.MaxInt} {
			requireReplicaLogs(t, lifecycleStatus(t, m, rec, offset), status, 0)
		}
	}
}

func TestManagerBuildLogsAcrossReplicas(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const lastLine = "build template: failed after logs"
		appendLine, finish := make(chan struct{}), make(chan struct{})
		cfg := lifecycleConfig(t, lifecycleBuilderFunc(func(ctx context.Context, _ BuildRequest, logf func(string)) (BuildArtifact, error) {
			logf("first line")
			select {
			case <-appendLine:
				logf("second line")
			case <-ctx.Done():
				return BuildArtifact{}, ctx.Err()
			}
			select {
			case <-finish:
				return BuildArtifact{}, errors.New("failed after logs")
			case <-ctx.Done():
				return BuildArtifact{}, ctx.Err()
			}
		}))
		cfg.BuildTimeoutSeconds = 20
		var liveWrites int
		var liveBudget time.Duration
		metadata := &gatedBuildLogMetadata{memoryMetadata: newBuildLogMetadata()}
		updating, commit := make(chan struct{}), make(chan struct{})
		allowCommit := sync.OnceFunc(func() { close(commit) })
		defer allowCommit()
		metadata.update = func(ctx context.Context, rec BuildRecord) error {
			close(updating)
			<-commit
			return metadata.memoryMetadata.UpdateTemplateBuild(ctx, rec)
		}
		a, writer := newBuildLogManager(t, cfg, metadata, nil, nil)
		writer.livePut = func(ctx context.Context, id, build string, data []byte) error {
			liveWrites++
			deadline, _ := ctx.Deadline()
			liveBudget = time.Until(deadline)
			return writer.LocalArtifactStore.putLiveBuildLogs(ctx, id, build, data)
		}
		b, reader := newBuildLogManager(t, cfg, metadata, nil, nil)
		oldRead, releaseRead := make(chan struct{}), make(chan struct{})
		var blockLiveRead atomic.Bool
		reader.liveGet = func(ctx context.Context, id, build string) ([]byte, error) {
			data, err := reader.LocalArtifactStore.getLiveBuildLogs(ctx, id, build)
			if blockLiveRead.CompareAndSwap(true, false) {
				close(oldRead)
				select {
				case <-releaseRead:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return data, err
		}

		rec := startLifecycleBuild(t, t.Context(), a, "stream")
		synctest.Wait()
		requireReplicaLogs(t, lifecycleStatus(t, b, rec, 0), StatusBuilding, 0)
		time.Sleep(buildLogFlushInterval)
		synctest.Wait()
		first := lifecycleStatus(t, b, rec, 0)
		requireReplicaLogs(t, first, StatusBuilding, 0, "first line")
		time.Sleep(buildLogFlushInterval)
		synctest.Wait()
		if liveWrites != 1 || liveBudget != 5*time.Second {
			t.Fatalf("live writes with no new lines = %d, budget = %s; want 1, 5s", liveWrites, liveBudget)
		}
		close(appendLine)
		synctest.Wait()
		time.Sleep(buildLogFlushInterval)
		synctest.Wait()
		next := lifecycleStatus(t, b, rec, first.LogOffset+len(first.Logs))
		requireReplicaLogs(t, next, StatusBuilding, 1, "second line")
		if !next.LogTimes[0].After(first.LogTimes[0]) {
			t.Fatalf("second line time %s must follow first line time %s", next.LogTimes[0], first.LogTimes[0])
		}
		requireReplicaLogs(t, lifecycleStatus(t, a, rec, math.MaxInt32), StatusBuilding, 2)
		requireReplicaLogs(t, lifecycleStatus(t, b, rec, math.MaxInt32-1), StatusBuilding, 2)

		blockLiveRead.Store(true)
		oldResult := readBuildLogsAsync(t.Context(), b, rec, 0)
		<-oldRead
		close(finish)
		<-updating
		data, err := reader.LocalArtifactStore.getFinalBuildLogs(t.Context(), rec.Spec.TemplateID, rec.BuildID)
		if err != nil {
			t.Fatalf("terminal logs not visible on disk before metadata update: %v", err)
		}
		snap, err := decodeStoredBuildLogs(t.Context(), bytes.NewReader(data), rec.Spec.TemplateID, rec.BuildID)
		if err != nil || !slices.Equal(snap.Logs, []string{"first line", "second line", lastLine}) {
			t.Fatalf("pre-commit logs = %q, %v", snap.Logs, err)
		}
		allowCommit()
		synctest.Wait()
		terminal := readBuildLogsAsync(t.Context(), b, rec, 2)
		synctest.Wait()
		requireReplicaLogs(t, takeBuildLogResult(t, terminal), StatusError, 2, lastLine)
		latest, err := b.GetLatestBuild(t.Context(), rec.Spec.TemplateID)
		if err != nil {
			t.Fatal(err)
		}
		requireReplicaLogs(t, latest, StatusError, 0, "first line", "second line", lastLine)
		close(releaseRead)
		synctest.Wait()
		requireReplicaLogs(t, takeBuildLogResult(t, oldResult), StatusBuilding, 0, "first line", "second line")
	})
}

func TestManagerRedactsLiveAndStoredBuildDiagnostics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const arg = "sample-argument-long"
		prefix := strings.Repeat(".", maxBuildLogBytes-2)
		finish := make(chan struct{})
		cfg := lifecycleConfig(t, lifecycleBuilderFunc(func(ctx context.Context, req BuildRequest, logf func(string)) (BuildArtifact, error) {
			if req.Spec.BuildArgs["OPTION"] != arg {
				t.Error("execution did not receive the original argument")
			}
			logf("logs: " + arg)
			logf(prefix + arg)
			select {
			case <-finish:
				return BuildArtifact{}, errors.New("failed using " + arg)
			case <-ctx.Done():
				return BuildArtifact{}, ctx.Err()
			}
		}))
		metadata := newBuildLogMetadata()
		local, store := newBuildLogManager(t, cfg, metadata, nil, nil)
		replica, _ := newBuildLogManager(t, cfg, metadata, nil, nil)
		spec := BuildSpec{TemplateID: "redacted", BaseImage: "alpine", BuildArgs: map[string]string{"OPTION": arg}}
		rec, err := local.StartBuild(t.Context(), spec)
		if err != nil {
			t.Fatal(err)
		}
		checkSnapshot := func(data []byte, err error) {
			t.Helper()
			if err != nil || !bytes.Contains(data, []byte(`"buildArgsRedacted":true`)) || bytes.Contains(data, []byte(arg)) {
				t.Fatalf("missing or unsafe stored log snapshot: %v", err)
			}
		}
		const safeLog = "logs: [REDACTED]"
		const safeError = "build template: failed using [REDACTED]"
		safeBoundary := prefix + "[R"
		synctest.Wait()
		requireReplicaLogs(t, lifecycleStatus(t, local, rec, 0), StatusBuilding, 0, safeLog, safeBoundary)
		time.Sleep(buildLogFlushInterval)
		synctest.Wait()
		checkSnapshot(store.getLiveBuildLogs(t.Context(), spec.TemplateID, rec.BuildID))
		requireReplicaLogs(t, lifecycleStatus(t, replica, rec, 0), StatusBuilding, 0, safeLog, safeBoundary)
		close(finish)
		synctest.Wait()
		checkSnapshot(store.getFinalBuildLogs(t.Context(), spec.TemplateID, rec.BuildID))
		got := lifecycleStatus(t, replica, rec, 0)
		requireReplicaLogs(t, got, StatusError, 0, safeLog, safeBoundary, safeError)
		stored, err := metadata.LookupTemplate(t.Context(), spec.TemplateID)
		if err != nil || stored.Error != safeError || got.Error != safeError || stored.Spec.BuildArgs != nil || !stored.Spec.HasBuildArgs {
			t.Fatalf("terminal diagnostics were not sanitized: %+v, %v", stored, err)
		}
	})
}

func TestManagerRedactsSyncCallbackDiagnostics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const arg = "sample-sync-secret"
		failures := map[string]string{arg: "refused " + arg}
		ready := func(_ context.Context, rec BuildRecord) ([]string, map[string]string, error) {
			if rec.Spec.BuildArgs != nil || !rec.Spec.HasBuildArgs {
				t.Error("sync callback received execution arguments or lost recipe metadata")
			}
			return []string{arg}, failures, errors.New("sync failed for " + arg)
		}
		m := newLifecycleManager(t, lifecycleConfig(t, FakeBuilder{}), ready)
		rec, err := m.StartBuild(t.Context(), BuildSpec{
			TemplateID: "redacted-sync", BaseImage: "alpine", BuildArgs: map[string]string{"OPTION": arg},
		})
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		got := lifecycleStatus(t, m, rec, 0)
		const safeError = "sync template bundle: sync failed for [REDACTED]"
		if got.Status != StatusError || got.Error != safeError || !slices.Contains(got.Logs, safeError) ||
			got.SyncErrors[arg] != "refused [REDACTED]" || !slices.Equal(got.SyncedNodes, []string{arg}) ||
			failures[arg] != "refused "+arg {
			t.Fatalf("callback diagnostics or unrelated fields changed incorrectly: %+v, callback failures %v", got, failures)
		}
	})
}

func TestManagerFinalLogTimeoutDoesNotStopRenewalOrSpendMetadataBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := lifecycleConfig(t, lifecycleBuilderFunc(func(context.Context, BuildRequest, func(string)) (BuildArtifact, error) {
			return BuildArtifact{}, errors.New("failed")
		}))
		cfg.HeartbeatInterval = time.Second
		metadata := &gatedBuildLogMetadata{memoryMetadata: newBuildLogMetadata()}
		var metadataBudget time.Duration
		metadata.update = func(ctx context.Context, rec BuildRecord) error {
			deadline, _ := ctx.Deadline()
			metadataBudget = time.Until(deadline)
			return metadata.memoryMetadata.UpdateTemplateBuild(ctx, rec)
		}
		m, store := newBuildLogManager(t, cfg, metadata, nil, nil)
		var putStarted, putEnded time.Time
		store.finalPut = func(ctx context.Context, _, _ string, _ []byte) error {
			putStarted = time.Now()
			<-ctx.Done()
			putEnded = time.Now()
			return ctx.Err()
		}
		rec := startLifecycleBuild(t, t.Context(), m, "budget")
		synctest.Wait()
		if putStarted.IsZero() {
			t.Fatal("final write was not attempted")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if got := lifecycleStatus(t, m, rec, 0); got.Status != StatusBuilding || !got.UpdatedAt.Equal(time.Now()) {
			t.Fatalf("lease not renewed while final write waited: status %s, updated %s, now %s", got.Status, got.UpdatedAt, time.Now())
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if got := lifecycleStatus(t, m, rec, 0); got.Status != StatusError || putEnded.Sub(putStarted) != 3*time.Second || metadataBudget != 10*time.Second {
			t.Fatalf("status = %s, final write elapsed = %s, metadata budget = %s; want error, 3s, 10s", got.Status, putEnded.Sub(putStarted), metadataBudget)
		}
	})
}

func TestManagerClosePersistsFinalBuildLogsWithinBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var buildCause, liveCause error
		cfg := lifecycleConfig(t, lifecycleBuilderFunc(func(ctx context.Context, _ BuildRequest, logf func(string)) (BuildArtifact, error) {
			logf("running")
			<-ctx.Done()
			buildCause = context.Cause(ctx)
			return BuildArtifact{}, ctx.Err()
		}))
		cfg.HeartbeatInterval = time.Second
		metadata := newBuildLogMetadata()
		m, store := newBuildLogManager(t, cfg, metadata, nil, nil)
		liveStarted := make(chan struct{})
		store.livePut = func(ctx context.Context, _, _ string, _ []byte) error {
			close(liveStarted)
			<-ctx.Done()
			liveCause = context.Cause(ctx)
			return ctx.Err()
		}
		var budget time.Duration
		store.finalPut = func(ctx context.Context, id, build string, data []byte) error {
			deadline, _ := ctx.Deadline()
			budget = time.Until(deadline)
			time.Sleep(2 * time.Second)
			return store.LocalArtifactStore.putFinalBuildLogs(ctx, id, build, data)
		}
		rec := startLifecycleBuild(t, t.Context(), m, "shutdown")
		synctest.Wait()
		time.Sleep(buildLogFlushInterval)
		<-liveStarted

		closed := make(chan error, 1)
		go func() { closed <- m.Close() }()
		synctest.Wait()
		if !errors.Is(buildCause, context.Canceled) || !errors.Is(liveCause, context.Canceled) || budget != 3*time.Second {
			t.Fatalf("shutdown: build cause %v, live PUT cause %v, final PUT budget %v; want canceled, canceled, 3s", buildCause, liveCause, budget)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if got := lifecycleStatus(t, m, rec, 0); got.Status != StatusBuilding || !got.UpdatedAt.Equal(time.Now()) {
			t.Fatalf("lease not renewed during shutdown's final PUT: status %s, updated %s, now %s", got.Status, got.UpdatedAt, time.Now())
		}
		select {
		case err := <-closed:
			t.Fatalf("Close returned before the final PUT finished: %v", err)
		default:
		}
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
		peer, _ := newBuildLogManager(t, cfg, metadata, nil, nil)
		got := lifecycleStatus(t, peer, rec, 0)
		const wantError = "build template: context canceled"
		if got.Error != wantError {
			t.Fatalf("terminal error = %q, want %q", got.Error, wantError)
		}
		requireReplicaLogs(t, got, StatusError, 0, "running", wantError)
	})
}

type buildLogResult struct {
	rec BuildRecord
	err error
}

func readBuildLogsAsync(ctx context.Context, m *Manager, rec BuildRecord, offset int) <-chan buildLogResult {
	done := make(chan buildLogResult, 1)
	go func() {
		got, err := m.GetBuild(ctx, rec.Spec.TemplateID, rec.BuildID, offset)
		done <- buildLogResult{got, err}
	}()
	return done
}

func takeBuildLogResult(t *testing.T, result <-chan buildLogResult) BuildRecord {
	t.Helper()
	select {
	case got := <-result:
		if got.err != nil {
			t.Fatal(got.err)
		}
		return got.rec
	default:
		t.Fatal("status read is still blocked")
		return BuildRecord{}
	}
}

func TestManagerLogReadsCoalesceAtCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		metadata := newBuildLogMetadata()
		m, store := newBuildLogManager(t, lifecycleConfig(t, FakeBuilder{}), metadata, nil, nil)
		const readCapacity = 8
		var builds [readCapacity + 1]BuildRecord
		for i := range builds {
			builds[i] = seedBuildLogRecord(t, metadata, fmt.Sprintf("build-%d", i), "attempt", StatusBuilding)
			seedStoredBuildLogs(t, store.LocalArtifactStore, builds[i], false, "first", "second")
		}
		release := make(chan struct{})
		var calls atomic.Int32
		store.liveGet = func(ctx context.Context, id, build string) ([]byte, error) {
			calls.Add(1)
			select {
			case <-release:
				return store.LocalArtifactStore.getLiveBuildLogs(ctx, id, build)
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first := readBuildLogsAsync(ctx, m, builds[0], 0)
		var other [readCapacity - 1]<-chan buildLogResult
		for i := range other {
			other[i] = readBuildLogsAsync(t.Context(), m, builds[i+1], 0)
		}
		synctest.Wait()
		if n := calls.Load(); n != readCapacity {
			t.Fatalf("concurrent reads = %d, want %d", n, readCapacity)
		}
		var same [50]<-chan buildLogResult
		for i := range same {
			same[i] = readBuildLogsAsync(t.Context(), m, builds[0], i%2)
		}
		overflow := readBuildLogsAsync(t.Context(), m, builds[readCapacity], 0)
		cancel()
		synctest.Wait()
		requireReplicaLogs(t, takeBuildLogResult(t, first), StatusBuilding, 0)
		requireReplicaLogs(t, takeBuildLogResult(t, overflow), StatusBuilding, 0)
		if n := calls.Load(); n != readCapacity {
			t.Fatalf("joiners or the overflow request started extra reads: %d", n)
		}
		close(release)
		synctest.Wait()
		for i, done := range same {
			got := takeBuildLogResult(t, done)
			requireReplicaLogs(t, got, StatusBuilding, i%2, []string{"first", "second"}[i%2:]...)
			if got.LogTimes[0].IsZero() {
				t.Fatal("coalesced callers share timestamp backing storage")
			}
			got.Logs[0], got.LogTimes[0] = "edited", time.Time{}
		}
		for _, done := range other {
			requireReplicaLogs(t, takeBuildLogResult(t, done), StatusBuilding, 0, "first", "second")
		}
		// Once the flights finish, the previously rejected key can be loaded.
		requireReplicaLogs(t, lifecycleStatus(t, m, builds[readCapacity], 0), StatusBuilding, 0, "first", "second")
	})
}

func TestManagerCloseWaitsForLogReadCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		metadata := newBuildLogMetadata()
		m, store := newBuildLogManager(t, lifecycleConfig(t, FakeBuilder{}), metadata, nil, nil)
		rec := seedBuildLogRecord(t, metadata, "closing", "attempt", StatusBuilding)
		started, canceled, exit := make(chan time.Duration, 2), make(chan struct{}), make(chan struct{})
		allowExit := sync.OnceFunc(func() { close(exit) })
		defer allowExit()
		store.liveGet = func(ctx context.Context, _, _ string) ([]byte, error) {
			deadline, _ := ctx.Deadline()
			started <- time.Until(deadline)
			<-ctx.Done()
			close(canceled)
			<-exit
			return nil, ctx.Err()
		}
		read := readBuildLogsAsync(t.Context(), m, rec, 0)
		if budget := <-started; budget != 5*time.Second {
			t.Fatalf("fallback read budget = %s, want 5s", budget)
		}
		closed := make(chan error, 1)
		go func() { closed <- m.Close() }()
		synctest.Wait()
		select {
		case <-canceled:
		default:
			t.Fatal("Close did not cancel the loader")
		}
		select {
		case err := <-closed:
			t.Fatalf("Close returned before the loader exited: %v", err)
		default:
		}
		allowExit()
		synctest.Wait()
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
		requireReplicaLogs(t, takeBuildLogResult(t, read), StatusBuilding, 0)
		if len(m.logReads) != 0 || len(m.logReadSlots) != 0 {
			t.Fatalf("shutdown left %d flights and %d occupied read slots", len(m.logReads), len(m.logReadSlots))
		}
		requireReplicaLogs(t, lifecycleStatus(t, m, rec, 0), StatusBuilding, 0)
		select {
		case <-started:
			t.Fatal("shutdown manager started another fallback read")
		default:
		}
	})
}

func TestManagerTerminalLogFallback(t *testing.T) {
	for _, tc := range []struct {
		name         string
		finalErr     error
		invalidFinal bool
		live         bool
		want         []string
	}{
		{name: "both missing"},
		{name: "live fallback", live: true, want: []string{"last live line"}},
		{name: "transient final error", live: true, finalErr: errors.New("temporary store failure")},
		{name: "corrupt final logs", live: true, invalidFinal: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			metadata := newBuildLogMetadata()
			m, store := newBuildLogManager(t, lifecycleConfig(t, FakeBuilder{}), metadata, nil, nil)
			rec := seedBuildLogRecord(t, metadata, "finished", "attempt", StatusError)
			if tc.live {
				seedStoredBuildLogs(t, store.LocalArtifactStore, rec, false, "last live line")
			}
			if tc.finalErr != nil {
				store.finalGet = func(context.Context, string, string) ([]byte, error) { return nil, tc.finalErr }
			}
			if tc.invalidFinal {
				if err := store.putFinalBuildLogs(t.Context(), rec.Spec.TemplateID, rec.BuildID, []byte("{")); err != nil {
					t.Fatal(err)
				}
			}
			requireReplicaLogs(t, lifecycleStatus(t, m, rec, 0), StatusError, 0, tc.want...)
		})
	}
}

func TestManagerDoesNotPersistQueuedBuildLogs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started, exit := make(chan string, 2), make(chan struct{})
		allowExit := sync.OnceFunc(func() { close(exit) })
		defer allowExit()
		cfg := lifecycleConfig(t, lifecycleBuilderFunc(func(ctx context.Context, req BuildRequest, logf func(string)) (BuildArtifact, error) {
			logf("running")
			started <- req.Spec.TemplateID
			<-ctx.Done()
			<-exit
			return BuildArtifact{}, ctx.Err()
		}))
		m, store := newBuildLogManager(t, cfg, newBuildLogMetadata(), nil, nil)
		var queuedWrites atomic.Int32
		store.livePut = func(ctx context.Context, id, build string, data []byte) error {
			if id == "queued" {
				queuedWrites.Add(1)
			}
			return store.LocalArtifactStore.putLiveBuildLogs(ctx, id, build, data)
		}
		store.finalPut = func(ctx context.Context, id, build string, data []byte) error {
			if id == "queued" {
				queuedWrites.Add(1)
			}
			return store.LocalArtifactStore.putFinalBuildLogs(ctx, id, build, data)
		}
		startLifecycleBuild(t, t.Context(), m, "running")
		if got := <-started; got != "running" {
			t.Fatalf("first build running = %q", got)
		}
		queued := startLifecycleBuild(t, t.Context(), m, "queued")
		synctest.Wait()
		time.Sleep(buildLogFlushInterval)
		closed := make(chan error, 1)
		go func() { closed <- m.Close() }()
		synctest.Wait()
		if got := lifecycleStatus(t, m, queued, 0); got.Status != StatusError || got.Error != context.Canceled.Error() {
			t.Fatalf("queued build not canceled while the running builder held its slot: %s, %q", got.Status, got.Error)
		}
		allowExit()
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
		select {
		case id := <-started:
			t.Fatalf("queued build unexpectedly entered the builder: %q", id)
		default:
		}
		if got := queuedWrites.Load(); got != 0 {
			t.Fatalf("queued build attempted %d log writes, want none", got)
		}
	})
}
