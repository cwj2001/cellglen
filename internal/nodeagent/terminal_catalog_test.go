package nodeagent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/worker"
)

func TestTerminalCatalogNegotiationAndAsyncDismissal(t *testing.T) {
	h := asyncHarness(t, 41360, 41363)
	a, ctx := h.agent, t.Context()
	a.mu.Lock()
	a.engine = &startupProbe{Engine: h.engine, err: startupDisposition{clean: true, started: true, stage: "envd initialization"}}
	a.mu.Unlock()
	q := h.request()
	q.Async = true
	i, err := h.client.Create(ctx, q)
	mustOK(t, err)
	waitAutoPausePhase(t, a, i.ID, "removed")
	lookup := func(want int) {
		t.Helper()
		p, err := h.client.Instances(ctx, CatalogRequest{IncludeFailed: true})
		mustOK(t, err)
		if p.Running != 0 || len(p.Items) != want || !p.Complete {
			t.Fatalf("got %d items (%d running), want %d", len(p.Items), p.Running, want)
		}
		if want == 1 {
			got := p.Items[0]
			if got.ID != i.ID || got.State != "failed" || got.ErrorCode != "execution_failed" || got.Exit != nil || got.AccessToken != "" || got.EnvVars != nil {
				t.Fatalf("wrong async projection: id=%s state=%s code=%s", got.ID, got.State, got.ErrorCode)
			}
		}
	}
	transport := h.client.http.Transport
	// A pre-upgrade peer ignores unknown headers but rejects new JSON fields.
	// Strip the opt-in at the peer boundary and send the same body over mTLS.
	h.client.http.Transport = policyWatchTransport(func(r *http.Request) (*http.Response, error) {
		req := r.Clone(r.Context())
		body, err := r.GetBody()
		if err != nil {
			return nil, err
		}
		defer body.Close()
		raw, err := io.ReadAll(body)
		if err != nil {
			return nil, err
		}
		if req.Header.Get("X-CellGlen-Include-Failed") != "1" || bytes.Contains(bytes.ToLower(raw), []byte("includefailed")) {
			t.Error("terminal catalog opt-in must be header-only")
		}
		req.Header.Del("X-CellGlen-Include-Failed")
		return transport.RoundTrip(req)
	})
	lookup(0)
	h.client.http.Transport = transport
	lookup(1)
	mustOK(t, h.client.Remove(WithInternalRemove(ctx), i.ID))
	lookup(1)
	// No remove operation exists: this is the already-terminal, not replay, path.
	mustOK(t, h.client.Remove(ctx, i.ID))
	requireFailureDismissed(t, a, i.ID)
	checkCustodyProjection(t, a, i.ID, "cancelled", false, false)
	lookup(0)
}

func TestTerminalCatalogCountsOnSameSnapshotAsRows(t *testing.T) {
	a := seedCatalogAgent(t, 1)
	j := a.journal
	const id = "sandbox-0000"
	before := readCatalogPage(a, CatalogRequest{})
	if before.Running != 1 || len(before.Instances) != 1 {
		t.Fatal("expected one live instance")
	}
	a.custodyUnknown = map[string]bool{id: true}
	fenced := readCatalogPage(a, CatalogRequest{IncludeFailed: true})
	if fenced.Running != 0 || len(fenced.Instances) != 1 || fenced.Instances[0].State != "unknown" {
		t.Fatal("a pending custody fence counted as a running sandbox")
	}
	a.custodyUnknown = nil
	// Hold the only WAL reader while the finalizer commits outside a.mu.
	// The warm active index still described the pre-commit execution when
	// this page started; it cannot supply the new page's running count.
	reader := j.reader()
	reader.SetMaxOpenConns(1)
	conn, err := reader.Conn(t.Context())
	mustOK(t, err)
	defer conn.Close()
	waits := reader.Stats().WaitCount
	result := make(chan response, 1)
	go func() { result <- readCatalogPage(a, CatalogRequest{IncludeFailed: true}) }()
	waitExitWriter(t, reader, waits)
	tx, err := j.db.Begin()
	mustOK(t, err)
	defer tx.Rollback()
	var payload []byte
	mustOK(t, tx.QueryRow("SELECT payload FROM bindings WHERE id=?", id).Scan(&payload))
	obs, err := observedOOM(t.Context(), before.Instances[0].core())
	mustOK(t, err)
	mustOK(t, terminalBinding(tx, id, "removed"))
	catalogExec(t, tx, "DELETE FROM deadlines WHERE id=?", id)
	mustOK(t, writeTerminalFailureTx(tx, id, payload, &obs, nil))
	mustOK(t, tx.Commit())
	mustOK(t, conn.Close())
	page := <-result
	got := requireCatalogItem(t, page, "failed", false)
	if page.Running != 0 || got.ErrorCode != "oom_killed" {
		t.Fatalf("post-commit page combined %q with %d running", got.ErrorCode, page.Running)
	}
}

func TestTerminalCatalogMergesBeforeCursorAndBudget(t *testing.T) {
	h := batchHarness(t, 2, 4)
	a, ctx := h.agent, t.Context()
	seed, err := a.Create(ctx, h.request())
	mustOK(t, err)
	mustOK(t, a.Remove(ctx, seed.ID))
	// Alternate active, async and runtime failures across multiple pages.
	// Two large rows cannot share a page even when the item limit permits it.
	tx, err := a.journal.db.Begin()
	mustOK(t, err)
	defer tx.Rollback()
	var want []string
	for k, state := range []string{"oom_killed", "running", "dismissed", "async", "process_missing", "running", "expired", "deleted"} {
		i := seed
		i.ID = fmt.Sprintf("catalog-%02d", k)
		i.Metadata = map[string]string{"name": state}
		if k == 0 || k == 1 {
			i.Metadata["large"] = strings.Repeat("m", 530<<10)
		}
		phase := "removed"
		switch state {
		case "running":
			phase = "ready"
			catalogExec(t, tx, "INSERT INTO deadlines VALUES(?,?)", i.ID, i.ExpiresAt.UnixNano())
		case "expired":
			phase = "ready"
			i.ExpiresAt = i.CreatedAt
			catalogExec(t, tx, "INSERT INTO deadlines VALUES(?,?)", i.ID, i.ExpiresAt.UnixNano())
		case "dismissed":
			phase = "cancelled"
		case "async":
			i.State = "queued"
			catalogExec(t, tx, `INSERT INTO operations(key,sid,digest,result,phase) VALUES(?,?,'fixture','{"code":"template_build_failed"}','done')`, "create:"+i.ID, i.ID)
		}
		if phase == "removed" {
			i.ExpiresAt = i.CreatedAt.Add(-time.Hour)
		}
		raw, err := json.Marshal(instanceWire(i))
		mustOK(t, err)
		catalogExec(t, tx, `INSERT INTO bindings VALUES(?,'instance',?,?)`, i.ID, raw, phase)
		if state == "oom_killed" || state == "process_missing" || state == "dismissed" {
			obs := worker.UnexpectedExitObservation{Exited: true, Reason: "process_missing", ObservedAt: i.CreatedAt}
			if state == "oom_killed" {
				obs, err = observedOOM(ctx, i)
				mustOK(t, err)
			}
			mustOK(t, writeTerminalFailureTx(tx, i.ID, raw, &obs, nil))
		}
		if state != "dismissed" && state != "expired" && state != "deleted" {
			want = append(want, i.ID)
		}
	}
	mustOK(t, tx.Commit())
	for _, limit := range []int{1, 2, 1000} {
		req := CatalogRequest{IncludeFailed: true, Limit: limit}
		var got []string
		for {
			p, err := h.client.Instances(ctx, req)
			mustOK(t, err)
			if p.Running != 2 || len(p.Items) > limit || req.Cursor == "" && len(p.Items) != 1 {
				t.Fatalf("limit=%d cursor=%q: running=%d count=%d", limit, req.Cursor, p.Running, len(p.Items))
			}
			for _, i := range p.Items {
				got = append(got, i.ID)
				if i.AccessToken != "" || i.EnvVars != nil {
					t.Fatalf("private fields in catalog for %s", i.ID)
				}
				ok := false
				switch i.Metadata["name"] {
				case "oom_killed":
					ok = i.State == "failed" && i.ErrorCode == "oom_killed" && i.Exit != nil && i.Exit.OOMKilled
				case "process_missing":
					ok = i.State == "failed" && i.ErrorCode == "unexpected_exit" && i.Exit != nil && i.Exit.Reason == "stopped"
				case "async":
					ok = i.State == "failed" && i.ErrorCode == "template_build_failed" && i.Exit == nil
				case "running":
					ok = i.State == "running" && i.ErrorCode == "" && i.Exit == nil
				}
				if !ok {
					t.Fatalf("unexpected catalog projection for %s: %s/%s", i.ID, i.State, i.ErrorCode)
				}
			}
			if p.Complete {
				break
			}
			if len(p.Items) == 0 || p.NextCursor <= req.Cursor || p.NextCursor != got[len(got)-1] {
				t.Fatalf("invalid cursor %q after %q", p.NextCursor, req.Cursor)
			}
			req.Cursor = p.NextCursor
		}
		if !slices.Equal(got, want) {
			t.Fatalf("limit=%d: got %v, want %v", limit, got, want)
		}
	}
}
