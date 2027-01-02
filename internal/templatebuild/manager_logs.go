package templatebuild

import (
	"bytes"
	"container/list"
	"context"
	"errors"
	"log/slog"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxBuildLogLines = 2000
	maxBuildLogBytes = 4096

	maxRetainedCompletedBuildLogs     = 64
	maxRetainedCompletedBuildLogBytes = 16 << 20 // line text only
	completedBuildLogTTL              = 5 * time.Minute

	buildLogFlushInterval   = 3 * time.Second
	buildLogIOTimeout       = 5 * time.Second
	finalLogPreCommitBudget = 3 * time.Second
)

type buildLog struct {
	line string
	at   time.Time
}

type buildLogs struct {
	templateID    string
	buildID       string
	logs          []buildLog
	logFirst      int
	bytes         int
	seq           uint64
	flushedSeq    uint64
	persisted     bool
	active        bool
	redact        *buildArgRedactor // cleared on completion, before entering retention
	finishedAt    time.Time
	completedElem *list.Element
}

// Clone even a short line: the source can be a much larger builder message.
func truncateUTF8Bytes(line string, limit int) string {
	if len(line) <= limit && utf8.ValidString(line) {
		return strings.Clone(line)
	}
	var out strings.Builder
	out.Grow(min(len(line), limit))
	for _, r := range line { // range replaces each invalid byte with RuneError
		if out.Len()+utf8.RuneLen(r) > limit {
			break
		}
		out.WriteRune(r)
	}
	return out.String()
}

func (m *Manager) logBuild(b *buildLogs, msg string) {
	m.appendBuildLog(b, msg, false)
}

func (m *Manager) logRedactedBuild(b *buildLogs, msg string) {
	m.appendBuildLog(b, msg, true)
}

func (m *Manager) appendBuildLog(b *buildLogs, msg string, redacted bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !b.active {
		return
	}
	at := m.cfg.Clock().UTC()
	for {
		line, rest, _ := strings.Cut(msg, "\n")
		line = strings.TrimSuffix(line, "\r")
		if !redacted {
			line = b.redact.replacePrefix(line, maxBuildLogBytes+utf8.UTFMax-1)
		}
		line = truncateUTF8Bytes(line, maxBuildLogBytes)
		entry := buildLog{line: line, at: at}
		if len(b.logs) < maxBuildLogLines {
			b.logs = append(b.logs, entry)
		} else {
			i := b.logFirst % maxBuildLogLines
			b.bytes -= len(b.logs[i].line)
			b.logs[i] = entry
			b.logFirst++
		}
		b.bytes += len(line)
		b.seq++
		if rest == "" {
			return
		}
		msg = rest
	}
}

func (m *Manager) completeBuildLogs(b *buildLogs) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b.active = false
	b.redact = nil
	b.finishedAt = m.cfg.Clock()
	// Deletion and re-reservation can both precede the builder's last defer.
	if m.logs[b.templateID] == b {
		b.completedElem = m.completedLogs.PushBack(b)
		m.completedLogBytes += b.bytes
		m.pruneCompletedLogsLocked(b.finishedAt)
	}
}

func (m *Manager) pruneCompletedLogsLocked(now time.Time) {
	for m.completedLogs.Len() != 0 {
		b := m.completedLogs.Front().Value.(*buildLogs)
		if now.Sub(b.finishedAt) < completedBuildLogTTL && m.completedLogs.Len() <= maxRetainedCompletedBuildLogs &&
			m.completedLogBytes <= maxRetainedCompletedBuildLogBytes {
			return
		}
		m.removeCompletedLogLocked(b)
	}
}

func (m *Manager) removeCompletedLogLocked(b *buildLogs) {
	if b.completedElem != nil {
		m.completedLogs.Remove(b.completedElem)
		b.completedElem = nil
		m.completedLogBytes -= b.bytes
	}
	if m.logs[b.templateID] == b {
		delete(m.logs, b.templateID)
	}
}

func snapshotLogsLocked(b *buildLogs, from int) (offset int, lines []string, times []time.Time) {
	end := b.logFirst + len(b.logs)
	offset = min(max(from, b.logFirst), end)
	if n := end - offset; n > 0 {
		lines = make([]string, n)
		times = make([]time.Time, n)
		for i := range n {
			entry := b.logs[(offset+i)%maxBuildLogLines]
			lines[i], times[i] = entry.line, entry.at
		}
	}
	return offset, lines, times
}

func (m *Manager) withLogs(rec BuildRecord, from int) (BuildRecord, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneCompletedLogsLocked(m.cfg.Clock())
	b := m.logs[rec.Spec.TemplateID]
	if b == nil || b.buildID != rec.BuildID {
		return rec, false
	}
	rec.LogOffset, rec.Logs, rec.LogTimes = snapshotLogsLocked(b, from)
	return rec, true
}

func (m *Manager) startBuildLogFlusher(ctx context.Context, templateID, buildID string, b *buildLogs) func() {
	store, ok := m.store.(artifactLogStore)
	if !ok {
		return func() {}
	}
	ctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(buildLogFlushInterval)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			m.mu.Lock()
			if !b.active || len(b.logs) == 0 || b.seq == b.flushedSeq {
				m.mu.Unlock()
				continue
			}
			// A failed or canceled PUT can still land at the object store.
			b.persisted = true
			seq := b.seq
			snap := storedBuildLogs{Schema: buildLogsSchema, TemplateID: templateID, BuildID: buildID}
			snap.LogOffset, snap.Logs, snap.LogTimes = snapshotLogsLocked(b, 0)
			m.mu.Unlock()
			if writeBuildLogs(ctx, buildLogIOTimeout, snap, store.putLiveBuildLogs) {
				m.mu.Lock()
				b.flushedSeq = seq
				m.mu.Unlock()
			}
		}
	}()
	return func() {
		stop()
		<-done
	}
}

func (m *Manager) putFinalBuildLogs(lease context.Context, b *buildLogs) bool {
	store, ok := m.store.(artifactLogStore)
	if !ok {
		return false
	}
	snap := storedBuildLogs{Schema: buildLogsSchema, TemplateID: b.templateID, BuildID: b.buildID}
	m.mu.Lock()
	snap.LogOffset, snap.Logs, snap.LogTimes = snapshotLogsLocked(b, 0)
	m.mu.Unlock()
	if len(snap.Logs) == 0 {
		return false
	}
	writeBuildLogs(lease, finalLogPreCommitBudget, snap, store.putFinalBuildLogs)
	return true // include ambiguous writes in orphan reclamation
}

func writeBuildLogs(ctx context.Context, timeout time.Duration, snap storedBuildLogs, put func(context.Context, string, string, []byte) error) bool {
	if ctx.Err() != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// Both live and final snapshots come from the already-redacted ring.
	snap.BuildArgsRedacted = true
	data, err := encodeStoredBuildLogs(snap)
	if err == nil {
		err = put(ctx, snap.TemplateID, snap.BuildID, data)
	}
	if err != nil {
		slog.Warn("cannot store template build logs", "buildID", snap.BuildID, "error", err)
	}
	return err == nil
}

func (m *Manager) reclaimOrphanBuildLogs(templateID, buildID string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(m.ctx), buildLogIOTimeout)
	defer cancel()
	if m.buildRemoved(ctx, templateID, buildID) {
		m.deleteBuildLogs(ctx, templateID, buildID)
	}
}

func (m *Manager) deleteBuildLogs(ctx context.Context, templateID, buildID string) {
	if store, ok := m.store.(artifactLogStore); ok {
		if err := store.deleteBuildLogs(ctx, templateID, buildID); err != nil {
			slog.Warn("cannot remove template build logs", "buildID", buildID, "error", err)
		}
	}
}

type logReadFlight struct {
	done chan struct{}
	snap storedBuildLogs
	ok   bool
}

func (m *Manager) attachLogs(ctx context.Context, rec BuildRecord, from int) BuildRecord {
	rec, hit := m.withLogs(rec, from)
	// The CLI uses MaxInt32 for status-only polls. Keep the local end offset
	// on a hit, but never fetch an entire remote snapshot just to compute it.
	if hit || from >= math.MaxInt32 {
		return rec
	}
	store, ok := m.store.(artifactLogStore)
	if !ok {
		return rec
	}
	live := rec.Status == StatusBuilding
	kind := "/final"
	if live {
		kind = "/live"
	}
	key := rec.Spec.TemplateID + "/" + rec.BuildID + kind
	m.mu.Lock()
	if m.ctx.Err() != nil {
		m.mu.Unlock()
		return rec
	}
	f := m.logReads[key]
	if f == nil {
		// Limit decoders, not waiters. Register before Close can start Wait.
		select {
		case m.logReadSlots <- struct{}{}:
		default:
			m.mu.Unlock()
			return rec
		}
		f = &logReadFlight{done: make(chan struct{})}
		m.logReads[key] = f
		m.jobs.Add(1)
		m.mu.Unlock()
		go m.loadBuildLogs(store, rec.Spec.TemplateID, rec.BuildID, live, key, f)
	} else {
		m.mu.Unlock()
	}
	select {
	case <-ctx.Done():
		return rec
	case <-f.done:
		if f.ok {
			snap := &f.snap
			// Migrated records no longer have the values needed to scrub old logs.
			if rec.Spec.HasBuildArgs && !snap.BuildArgsRedacted {
				rec.Logs, rec.LogTimes, rec.LogOffset = nil, nil, 0
				return rec
			}
			end := snap.LogOffset + len(snap.Logs)
			rec.LogOffset = min(max(from, snap.LogOffset), end)
			if start := rec.LogOffset - snap.LogOffset; start < len(snap.Logs) {
				rec.Logs = slices.Clone(snap.Logs[start:])
				rec.LogTimes = slices.Clone(snap.LogTimes[start:])
			}
		}
		return rec
	}
}

func (m *Manager) loadBuildLogs(store artifactLogStore, templateID, buildID string, live bool, key string, f *logReadFlight) {
	defer func() {
		<-m.logReadSlots
		m.jobs.Done()
	}()
	ctx, cancel := context.WithTimeout(m.ctx, buildLogIOTimeout)
	defer cancel()
	var data []byte
	var err error
	if !live {
		data, err = store.getFinalBuildLogs(ctx, templateID, buildID)
	}
	if live || errors.Is(err, ErrNotFound) {
		data, err = store.getLiveBuildLogs(ctx, templateID, buildID)
	}
	if err == nil {
		f.snap, err = decodeStoredBuildLogs(ctx, bytes.NewReader(data), templateID, buildID)
	}
	f.ok = err == nil
	if err != nil && !errors.Is(err, ErrNotFound) {
		slog.Warn("cannot read template build logs", "buildID", buildID, "error", err)
	}
	m.mu.Lock()
	delete(m.logReads, key)
	close(f.done)
	m.mu.Unlock()
}
