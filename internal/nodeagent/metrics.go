package nodeagent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"time"

	"github.com/cwj2001/cellglen/internal/egressaudit"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/worker"
	"golang.org/x/sys/unix"
)

func (a *Agent) closeTelemetry() error {
	metrics := a.runtimePolicy.sandboxMetrics.Swap(nil)
	exporter := a.runtimePolicy.otlp.Swap(nil)
	if exporter == nil && metrics == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return errors.Join(metrics.Close(ctx), exporter.Close(ctx))
}

// A scraper can use a distinct, metrics-only client certificate. Otherwise
// require exactly the same mTLS identity and owner pins as a control RPC.
// A data-gateway certificate never grants access to host observations.
func (a *Agent) canScrape(r *http.Request) bool {
	if guestproxy.HasSelection(r) || guestproxy.HasUpgradeIntent(r) || r.Header.Values(HeaderPublicApp) != nil || r.URL.RawQuery != "" {
		return false
	}
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.PeerCertificates) > 0 && a.peerMatchesRole(r.TLS.PeerCertificates[0], roleMetrics) {
		return true
	}
	_, ok := a.authorized(r, false)
	return ok
}

func (a *Agent) serveMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.canScrape(r) {
		http.Error(w, "execution authorization denied", http.StatusForbidden)
		return
	}
	observability.MarkTraceAuthorized(r.Context())
	select {
	case a.diagnosticSlots <- struct{}{}:
		defer func() { <-a.diagnosticSlots }()
	default:
		http.Error(w, "diagnostics busy", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	if m := a.REDMetrics(); m != nil {
		if id := a.cfg.TLS.live; id != nil {
			m.SetCertNotAfter(id.cert.LeafNotAfter())
		}
		if m.WritePrometheus(w) != nil {
			panic(http.ErrAbortHandler)
		}
	}
	if a.runtimePolicy.otlp.Load().WritePrometheus(w) != nil {
		panic(http.ErrAbortHandler)
	}
	if a.WriteRuntimeMetrics(r.Context(), w) != nil {
		panic(http.ErrAbortHandler)
	}
}

// WriteRuntimeMetrics supplies host-only families to both the standalone
// node endpoint and the local controller. No per-sandbox lookup is needed.
func (a *Agent) WriteRuntimeMetrics(ctx context.Context, w io.Writer) error {
	if err := a.runtimePolicy.sandboxMetrics.Load().WritePrometheus(w); err != nil {
		return err
	}
	if audit := a.egressAudit; audit != nil && audit.store != nil {
		if _, err := io.WriteString(w, egressaudit.RenderMetrics(audit.store.Snapshot())); err != nil {
			return err
		}
	}
	if err := WriteSQLiteMetrics(w, a.cfg.StateDir, a.cfg.NodeResources.StateDir, a.ownsLocalVolumeCatalog); err != nil {
		return err
	}
	if err := a.writeSQLiteBatchMetrics(w); err != nil {
		return err
	}
	if p := a.standbyPool; p != nil {
		if err := p.writeMetrics(w); err != nil {
			return err
		}
	}
	return a.writeHelperMetrics(ctx, w)
}

func (a *Agent) writeSQLiteBatchMetrics(w io.Writer) error {
	var databases [2]struct {
		db    string
		stats worker.SQLiteBatchStats
	}
	count := 0
	if a.journal != nil {
		databases[count].db, databases[count].stats = "agent", a.journal.batcher.Stats()
		count++
	}
	if a.resources != nil {
		databases[count].db, databases[count].stats = "resources", a.resources.BatchStats()
		count++
	}
	if count == 0 {
		return nil
	}
	for _, family := range [...]struct {
		name, help string
		value      func(worker.SQLiteBatchStats) any
	}{
		{"cellglen_sqlite_batch_ops_total", "SQLite operations eligible for a write transaction attempt.", func(s worker.SQLiteBatchStats) any { return s.Ops }},
		{"cellglen_sqlite_batch_commit_attempts_total", "SQLite write transaction commit attempts, including failed commits.", func(s worker.SQLiteBatchStats) any { return s.CommitAttempts }},
		{"cellglen_sqlite_batch_queue_wait_seconds_total", "Cumulative per-operation wait in the SQLite write queue.", func(s worker.SQLiteBatchStats) any { return s.QueueTime.Seconds() }},
		{"cellglen_sqlite_batch_commit_duration_seconds_total", "Cumulative duration of SQLite write transaction commit attempts.", func(s worker.SQLiteBatchStats) any { return s.CommitTime.Seconds() }},
	} {
		if _, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", family.name, family.help, family.name); err != nil {
			return err
		}
		for _, db := range databases[:count] {
			if _, err := fmt.Fprintf(w, "%s{db=%q} %v\n", family.name, db.db, family.value(db.stats)); err != nil {
				return err
			}
		}
	}
	return nil
}

// WriteSQLiteMetrics reports file sizes without locking journals or opening a WAL.
// Missing files contribute zero; unavailable or non-regular files are omitted.
func WriteSQLiteMetrics(w io.Writer, stateDir, resourceDir string, localVolumes bool) error {
	const flags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	openRoot := func(path string) (int, error) {
		if !filepath.IsAbs(path) {
			return -1, unix.EINVAL
		}
		return unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: flags, Resolve: unix.RESOLVE_NO_SYMLINKS})
	}
	state, stateErr := openRoot(stateDir)
	if stateErr == nil {
		defer unix.Close(state)
	}
	resources, resourcesErr := openRoot(resourceDir)
	if resourcesErr == nil {
		defer unix.Close(resources)
	}
	volumes, volumesErr := -1, stateErr
	if localVolumes && stateErr == nil {
		volumes, volumesErr = unix.Openat(state, "volume-data", flags, 0)
		if volumesErr == nil {
			defer unix.Close(volumes)
		}
	}
	files := [...]struct {
		label, name string
		dir         int
		err         error
	}{
		{"agent", "agent.sqlite", state, stateErr},
		{"resources", "resources.sqlite", resources, resourcesErr},
		{"egress_audit", "egress-audit.sqlite", state, stateErr},
		{"volumes", "volumes.sqlite", volumes, volumesErr},
	}
	for _, family := range [...]struct{ name, suffix, help string }{
		{"sandbox_node_sqlite_db_bytes", "", "Local SQLite main database file size in bytes."},
		{"sandbox_node_sqlite_wal_bytes", "-wal", "Local SQLite write-ahead log file size in bytes."},
	} {
		if _, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n", family.name, family.help, family.name); err != nil {
			return err
		}
		for _, file := range files {
			if file.label == "volumes" && !localVolumes {
				continue
			}
			var st unix.Stat_t
			err := file.err
			if err == nil {
				err = unix.Fstatat(file.dir, file.name+family.suffix, &st, unix.AT_SYMLINK_NOFOLLOW)
			}
			if err == nil && st.Mode&unix.S_IFMT != unix.S_IFREG || err != nil && !errors.Is(err, unix.ENOENT) {
				continue
			}
			if _, err := fmt.Fprintf(w, "%s{db=%q} %d\n", family.name, file.label, st.Size); err != nil {
				return err
			}
		}
	}
	return nil
}
