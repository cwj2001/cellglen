package templatebuild

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestCompletedBuildLogRetention(t *testing.T) {
	now := time.Now()
	m := &Manager{cfg: Config{Clock: func() time.Time { return now }}, logs: make(map[string]*buildLogs)}
	start := func(id string) *buildLogs {
		b := &buildLogs{templateID: id, buildID: "build-" + id, active: true}
		m.logs[id] = b
		return b
	}
	active := start("active")
	rec := BuildRecord{Spec: BuildSpec{TemplateID: active.templateID}, BuildID: active.buildID}
	for i := range maxRetainedCompletedBuildLogs + 1 {
		b := start(fmt.Sprint(i))
		m.logBuild(b, "line")
		m.completeBuildLogs(b)
		m.logBuild(b, "late write")
		if b.finishedAt != now || b.bytes != 4 || b.seq != 1 || len(b.logs) != 1 || b.logs[0].at != now.UTC() {
			t.Fatalf("completed log changed or clock was stripped: %+v", b)
		}
	}
	if m.logs["0"] != nil || m.completedLogs.Front().Value != m.logs["1"] || m.completedLogs.Len() != maxRetainedCompletedBuildLogs || m.completedLogBytes != 4*maxRetainedCompletedBuildLogs {
		t.Fatalf("count eviction: %d logs, %d bytes", m.completedLogs.Len(), m.completedLogBytes)
	}
	now = now.Add(completedBuildLogTTL - time.Nanosecond)
	if _, hit := m.withLogs(rec, 0); !hit || m.completedLogs.Len() != maxRetainedCompletedBuildLogs {
		t.Fatal("empty active log missed or completed logs expired early")
	}
	now = now.Add(time.Nanosecond)
	if _, hit := m.withLogs(rec, 0); !hit || m.completedLogBytes != 0 || m.completedLogs.Len() != 0 || len(m.logs) != 1 {
		t.Fatal("TTL pruning failed to release only the completed logs")
	}

	// Fill the exact text budget with two full rings and one partial ring.
	line := strings.Repeat("x", maxBuildLogBytes)
	for i, remaining := 0, maxRetainedCompletedBuildLogBytes/maxBuildLogBytes; remaining > 0; i++ {
		b := start(fmt.Sprint(i))
		n := min(remaining, maxBuildLogLines)
		for range n {
			m.logBuild(b, line)
		}
		m.completeBuildLogs(b)
		remaining -= n
	}
	if m.completedLogBytes != maxRetainedCompletedBuildLogBytes || m.logs["0"] == nil {
		t.Fatal("evicted at the inclusive byte limit")
	}
	b := start("extra")
	m.logBuild(b, "x")
	m.completeBuildLogs(b)
	if m.completedLogBytes != maxRetainedCompletedBuildLogBytes+1-maxBuildLogLines*maxBuildLogBytes || m.logs["0"] != nil || m.logs["1"] == nil {
		t.Fatalf("byte eviction left %d bytes", m.completedLogBytes)
	}
	prefix := line[:maxBuildLogBytes-1]
	m.logBuild(active, strings.Repeat("old\n", maxBuildLogLines)+prefix+"é\nbad\xffbyte")
	want := []string{prefix, "bad\ufffdbyte"}
	if got, hit := m.withLogs(rec, maxBuildLogLines); !hit || !slices.Equal(got.Logs, want) || active.bytes != 3*(maxBuildLogLines-2)+len(prefix)+len(want[1]) {
		t.Fatal("active ring eviction or byte accounting changed under retention pressure")
	}
	now = now.Add(completedBuildLogTTL)
	if got, hit := m.withLogs(rec, 1<<31-1); !hit || got.LogOffset != maxBuildLogLines+2 || len(got.Logs) != 0 || m.completedLogBytes != 0 {
		t.Fatal("an end-of-log poll must prune expired logs but still hit the active ring")
	}
}

func TestBuildLogsReusedNameBeforeCompletion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		cfg := lifecycleConfig(t, FakeBuilder{})
		gate := &gatedBuildLogMetadata{memoryMetadata: newBuildLogMetadata()}
		committed, release := make(chan struct{}), make(chan struct{})
		resume := sync.OnceFunc(func() { close(release) })
		defer resume()
		var first sync.Once
		gate.update = func(ctx context.Context, rec BuildRecord) error {
			err := gate.memoryMetadata.UpdateTemplateBuild(ctx, rec)
			if err == nil && rec.Status == StatusReady {
				first.Do(func() {
					close(committed)
					<-release
				})
			}
			return err
		}
		m, _ := newBuildLogManager(t, cfg, gate, nil, nil)
		peer, _ := newBuildLogManager(t, cfg, gate, nil, nil)
		const id = "runtime"
		initial := startLifecycleBuild(t, ctx, m, id)
		<-committed
		if remote := lifecycleStatus(t, peer, initial, 0); remote.Status != StatusReady || len(remote.Logs) == 0 {
			t.Fatalf("peer missed logs at publication: %+v", remote)
		}
		old := m.logs[id]
		if err := m.DeleteTemplate(ctx, id); err != nil {
			t.Fatal(err)
		}
		next := startLifecycleBuild(t, ctx, m, id)
		resume()
		synctest.Wait()
		got := lifecycleStatus(t, m, next, 0)
		if old.active || old.completedElem != nil || m.completedLogs.Len() != 1 || m.logs[id].buildID != next.BuildID || m.completedLogBytes != m.logs[id].bytes || len(got.Logs) == 0 {
			t.Fatal("the old builder's completion retained a detached ring or displaced its replacement")
		}

		// A peer deleting the next generation cannot remove this manager's
		// completed buffer. Re-reservation must retire it exactly once.
		if err := peer.DeleteTemplate(ctx, id); err != nil {
			t.Fatal(err)
		}
		latest := startLifecycleBuild(t, ctx, m, id)
		synctest.Wait()
		if m.completedLogs.Len() != 1 || m.logs[id].buildID != latest.BuildID || m.completedLogBytes != m.logs[id].bytes {
			t.Fatal("re-reservation did not unlink the previously retained ring")
		}
		local := lifecycleStatus(t, m, latest, 0)
		time.Sleep(completedBuildLogTTL)
		loaded, err := m.GetLatestBuild(ctx, id)
		if err != nil || m.completedLogs.Len() != 0 || m.completedLogBytes != 0 || len(local.Logs) == 0 ||
			!slices.Equal(loaded.Logs, local.Logs) || !slices.Equal(loaded.LogTimes, local.LogTimes) {
			t.Fatalf("stored log did not survive TTL eviction: %+v, %v", loaded, err)
		}
	})
}
