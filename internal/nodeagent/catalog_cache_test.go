package nodeagent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/qos"
	"github.com/cwj2001/cellglen/internal/worker"
)

func catalogExec(t testing.TB, db interface {
	Exec(string, ...any) (sql.Result, error)
}, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

// Use real DONE evidence so warm reads still have to verify port reservations,
// accepted intent, and the private completion file for every descriptor.
func seedCatalogAgent(t testing.TB, count int) *Agent {
	t.Helper()
	dir := t.TempDir()
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(dir, "resources"), MemoryPoolBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resources.Close() })
	cfg := Config{ID: "catalog-node", StateDir: filepath.Join(dir, "journal"), MaxInstances: count, PortMin: 20000, PortMax: 29999}
	j, err := openJournal(cfg, resources.Identity())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if !j.cacheClosed {
			j.close()
		}
	})
	now := time.Now().UTC()
	a := &Agent{
		cfg: cfg, journal: j, resources: resources,
		reservedPorts: make(map[string][]core.PortMapping, count),
		egressAudit:   &egressAuditRuntime{integrity: make(map[string]bool)},
	}
	setWallTime(a, now)
	policy, err := egress.Resolve(egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny}, egress.Request{})
	if err != nil {
		t.Fatal(err)
	}
	tx, err := j.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for n := range count {
		id := fmt.Sprintf("sandbox-%04d", n)
		q := command{Operation: "create", Key: "create:" + id, AcceptedEgress: &policy, Create: &CreateRequest{
			ID: id, TemplateID: "template", TimeoutSeconds: 3600, EnvVars: map[string]string{"PRIVATE": "value"},
		}}
		i := core.Instance{
			ID: id, Owner: a.owner(1), TemplateID: q.Create.TemplateID, State: "running", Egress: policy,
			AccessToken: randomID(), EnvVars: q.Create.EnvVars, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
			Ports:    []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: cfg.PortMin + n}},
			CPUCount: 1, MemoryMB: 128, DiskSizeMB: 1024,
		}
		i.EnvdObservation = core.EnvdObservation{Version: "0.12.4-catalog", Origin: core.EnvdObservationOrigin{
			Owner: i.Owner, SandboxID: id, OperationKey: q.Key,
		}}
		a.reservedPorts[id] = i.Ports
		dto := instanceWire(i)
		if err := putBinding(tx, id, "instance", dto, i.Ports, "ready"); err != nil {
			t.Fatal(err)
		}
		out := response{Owner: i.Owner, Instance: &dto}
		if _, err := a.saveCompletion(q, id, i, core.Snapshot{}, out, true); err != nil {
			t.Fatal(err)
		}
		intent, err := json.Marshal(q)
		if err != nil {
			t.Fatal(err)
		}
		result, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		catalogExec(t, tx, "INSERT INTO deadlines(id,expires) VALUES(?,?)", id, i.ExpiresAt.UnixNano())
		catalogExec(t, tx, "INSERT INTO intents(key,payload) VALUES(?,?)", q.Key, intent)
		catalogExec(t, tx, "INSERT INTO operations(key,sid,digest,result,phase) VALUES(?,?,?,?,'done')", q.Key, id, digestPayload(intent), result)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return a
}

func readCatalogPage(a *Agent, req CatalogRequest) response {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.readLocked(context.Background(), command{Operation: "instances", Catalog: &req})
}

func requireCatalogItem(t *testing.T, page response, state string, observed bool) instanceDTO {
	t.Helper()
	if page.Code != "" || !page.Complete || page.NextCursor != "" || len(page.Instances) != 1 {
		t.Fatalf("catalog code=%q complete=%v cursor=%q items=%d, want one item", page.Code, page.Complete, page.NextCursor, len(page.Instances))
	}
	i := page.Instances[0]
	if i.State != state || i.EnvdObservation.IsZero() == observed || i.EnvVars != nil || i.AccessToken != "" {
		t.Fatalf("invalid projection: state=%q observed=%v private fields present=%v", i.State, !i.EnvdObservation.IsZero(), i.EnvVars != nil || i.AccessToken != "")
	}
	return i
}

func TestLocalInstancesOwnCatalogFields(t *testing.T) {
	j := newCacheJournal(t)
	a := &Agent{journal: j, lifeCtx: t.Context()}
	a.serviceMethods.invoke = a.invoke
	i := insertCacheBinding(t, j, "a")
	i.Metadata = map[string]string{"label": "original"}
	i.EnvVars = map[string]string{"PRIVATE": "value"}
	i.QoS = &qos.WorkloadQoS{
		DriveRateLimit:   &qos.TokenBucketLimit{OpsPerSec: 100},
		NetworkRateLimit: &qos.NetworkRateLimitConfig{RX: &qos.TokenBucketLimit{BytesPerSec: 1 << 20}},
		NetworkConnLimit: &egress.ConnLimit{NewConnsPerSecond: 5},
	}
	req, err := egress.DecodeRequest([]byte(`{"egress":{"mode":"allowlist","rules":[{"cidr":"203.0.113.0/24","protocol":"tcp","ports":[[443,443]]}]}}`))
	mustOK(t, err)
	i.Egress, err = egress.Resolve(egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Allow}, req)
	mustOK(t, err)
	catalogExec(t, j.db, "UPDATE bindings SET payload=? WHERE id='a'", fixtureJSON(t, instanceWire(i)))
	catalogExec(t, j.db, "INSERT INTO deadlines VALUES('a',?)", i.ExpiresAt.UnixNano())

	read := func() core.Instance {
		t.Helper()
		page, err := a.Instances(t.Context(), CatalogRequest{})
		mustOK(t, err)
		if len(page.Items) != 1 || page.Items[0].EnvVars != nil || page.Items[0].AccessToken != "" {
			t.Fatal("expected one redacted instance")
		}
		return page.Items[0]
	}
	first := read()
	changed := make(chan struct{})
	go func() {
		first.Metadata["label"] = "changed"
		first.Ports[0].HostPort++
		first.Egress.Effective[0].Ports[0][0]++
		first.Egress.Request.Native.Rules[0].Ports[0][1]++
		first.Egress.Request.Native.Mode = egress.Deny
		first.QoS.DriveRateLimit.OpsPerSec++
		first.QoS.NetworkRateLimit.RX.BytesPerSec++
		first.QoS.NetworkConnLimit.NewConnsPerSecond++
		first.QoS.NetworkRateLimit = nil
		close(changed)
	}()
	concurrent := read()
	<-changed
	for _, got := range []core.Instance{concurrent, read()} {
		if got.Metadata["label"] != "original" || got.Ports[0] != i.Ports[0] || egress.ValidateCaptured(got.Egress) != nil {
			t.Fatal("mutating a local result corrupted the cached instance")
		}
		if !sameQoSOverride(got.QoS, i.QoS) {
			t.Fatalf("mutating a local result corrupted the cached QoS: %+v", got.QoS)
		}
	}
}

func TestCatalogCacheOnlyRetainsBoundedSelectedPayloads(t *testing.T) {
	j := newCacheJournal(t)
	a := &Agent{journal: j}
	const size = 1 << 20
	const count = catalogCacheBytes/size + 1
	for n := range count {
		id := fmt.Sprintf("instance-%02d", n)
		i := insertCacheBinding(t, j, id)
		raw := fixtureJSON(t, instanceWire(i))
		raw = append(raw, bytes.Repeat([]byte(" "), size-len(raw))...)
		catalogExec(t, j.db, "UPDATE bindings SET payload=? WHERE id=?", raw, id)
		catalogExec(t, j.db, "INSERT INTO deadlines VALUES(?,?)", id, i.ExpiresAt.UnixNano())
	}
	var cursor string
	for n := range count {
		page := readCatalogPage(a, CatalogRequest{Cursor: cursor, Limit: 100})
		if len(page.Instances) != 1 || page.Instances[0].ID != fmt.Sprintf("instance-%02d", n) || page.Complete != (n == count-1) {
			t.Fatalf("page %d: code=%q count=%d cursor=%q", n, page.Code, len(page.Instances), page.NextCursor)
		}
		cursor = page.NextCursor
		retained := 0
		for _, row := range j.catalogBindings.entries {
			retained += len(row.raw)
		}
		if retained > catalogCacheBytes || n == 0 && retained != size {
			t.Fatalf("after page %d: cached %d binding bytes", n, retained)
		}
	}
	// Eviction must not affect traversal in either direction.
	page := readCatalogPage(a, CatalogRequest{Limit: 1})
	if len(page.Instances) != 1 || page.Instances[0].ID != "instance-00" {
		t.Fatal("first record was not available after eviction")
	}
}

func TestCatalogCacheBoundsDirectPeerBindingPorts(t *testing.T) {
	h := peerAdmissionHarness(t)
	a := openPeerAgent(t, h)
	j := a.journal
	for n := range 32 {
		i, err := a.Create(t.Context(), h.request())
		mustOK(t, err)
		got := requireCatalogItem(t, readCatalogPage(a, CatalogRequest{}), "running", true)
		if got.ID != i.ID || !core.IsDirectPortMappings(got.Ports) || allocationRows(t, a) != 0 {
			t.Fatal("expected a direct peer with no host reservations")
		}
		j.cacheMu.RLock()
		ports, cached := j.bindingPorts[i.ID]
		size := len(j.bindingPorts)
		j.cacheMu.RUnlock()
		if !cached || len(ports) != 0 || size > h.cfg.MaxInstances {
			t.Fatalf("cycle %d: cached=%v ports=%v entries=%d, limit=%d", n, cached, ports, size, h.cfg.MaxInstances)
		}
		mustOK(t, a.Remove(t.Context(), i.ID))
	}

	// Pruning terminal bindings never deletes a binding_ports row for a direct peer.
	catalogExec(t, j.db, "DELETE FROM bindings WHERE phase='removed'")
	j.cacheMu.RLock()
	defer j.cacheMu.RUnlock()
	if len(j.bindingPorts) != 0 {
		t.Fatalf("retained %d port entries after pruning", len(j.bindingPorts))
	}
}

func TestCatalogCancellationReleasesSQLiteWait(t *testing.T) {
	a := seedCatalogAgent(t, 2)
	a.lifeCtx = t.Context()
	a.serviceMethods.invoke = a.invoke
	checkCancelled := func(cursor string) {
		t.Helper()
		tx, err := a.journal.db.Begin()
		mustOK(t, err)
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		done := make(chan error, 1)
		go func() {
			_, err := a.Instances(ctx, CatalogRequest{Cursor: cursor, Limit: 1})
			done <- err
		}()
		select {
		case err = <-done:
		case <-time.After(2 * time.Second):
			cancel()
			tx.Rollback()
			<-done
			t.Fatalf("catalog with cursor %q ignored cancellation waiting for SQLite", cursor)
		}
		cancel()
		mustOK(t, tx.Rollback())
		var refusal *Error
		if !errors.As(err, &refusal) || refusal.Code != "request_cancelled" {
			t.Fatalf("catalog with cursor %q: %v", cursor, err)
		}
	}
	checkCancelled("")
	// On the second call the index and only the first payload are warm.
	first := readCatalogPage(a, CatalogRequest{Limit: 1})
	if first.NextCursor != "sandbox-0000" {
		t.Fatalf("unexpected first cursor: %q", first.NextCursor)
	}
	checkCancelled(first.NextCursor)

	// Recovery combines the warm first binding with the cancelled miss.
	page := readCatalogPage(a, CatalogRequest{})
	if !page.Complete || len(page.Instances) != 2 || page.Instances[0].ID != "sandbox-0000" || page.Instances[1].ID != "sandbox-0001" {
		t.Fatal("catalog did not recover an ordered page after cancellation")
	}

	// A refused hibernate preserves the create observation but requires a
	// fresh suspension proof even after warming every catalog cache.
	id := page.Instances[1].ID
	q := command{Operation: "hibernate", ID: id, Key: "hibernate:" + id + ":refused"}
	r := suspensionRecord{Key: q.Key, Digest: digest(q), Stage: "running", Origin: "ready", FreezeKey: q.Key}
	catalogExec(t, a.journal.db, "INSERT INTO authority(key,value) VALUES(?,?)", "suspension:"+id, fixtureJSON(t, r))
	requireCatalogItem(t, readCatalogPage(a, CatalogRequest{Cursor: first.NextCursor}), "running", true)
	checkCancelled(first.NextCursor)
}

func TestCatalogCacheWarmReadDoesNotWaitForSQLite(t *testing.T) {
	a := seedCatalogAgent(t, 1)
	first := requireCatalogItem(t, readCatalogPage(a, CatalogRequest{}), "running", true)
	tx, err := a.journal.db.Begin() // Hold the journal's only connection.
	mustOK(t, err)
	defer tx.Rollback()
	result := make(chan response, 1)
	go func() { result <- readCatalogPage(a, CatalogRequest{}) }()
	select {
	case page := <-result:
		got := requireCatalogItem(t, page, "running", true)
		if page.Running != 1 || got.ID != first.ID || got.EnvdObservation != first.EnvdObservation {
			t.Fatal("warm read lost the running instance or its accepted observation")
		}
	case <-time.After(2 * time.Second):
		tx.Rollback()
		<-result
		t.Fatal("warm catalog read waited for SQLite")
	}
}

func TestCatalogCacheBindingDeadlineAndLifetimeInvalidation(t *testing.T) {
	j := newCacheJournal(t)
	now := time.Now().UTC()
	a := &Agent{journal: j}
	setWallTime(a, now)
	check := func(state string, running int) {
		t.Helper()
		page := readCatalogPage(a, CatalogRequest{})
		if !page.Complete || page.Code != "" || page.Running != running {
			t.Fatalf("catalog code=%q complete=%v running=%d, want %d", page.Code, page.Complete, page.Running, running)
		}
		if state != "" {
			requireCatalogItem(t, page, state, false)
		} else if len(page.Instances) != 0 {
			t.Fatalf("unexpected catalog entry %q", page.Instances[0].ID)
		}
	}
	// Insert the deadline first so only the binding INSERT can invalidate the empty page.
	catalogExec(t, j.db, "INSERT INTO deadlines VALUES('a',?)", now.Add(time.Hour).UnixNano())
	check("", 0)
	insertCacheBinding(t, j, "a")
	check("running", 1)
	catalogExec(t, j.db, "UPDATE bindings SET phase='paused' WHERE id='a'")
	check("paused", 0)
	catalogExec(t, j.db, "UPDATE deadlines SET expires=? WHERE id='a'", now.UnixNano())
	check("", 0)
	catalogExec(t, j.db, "INSERT INTO operations(key,sid,digest,phase) VALUES('lifetimeSet:a:extend','a','digest','done')")
	check("paused", 0)
	catalogExec(t, j.db, "UPDATE operations SET key='other' WHERE sid='a'")
	check("", 0)
	catalogExec(t, j.db, "UPDATE operations SET key='lifetimeSet:a:extend' WHERE sid='a'")
	check("paused", 0)
	catalogExec(t, j.db, "DELETE FROM bindings WHERE id='a'")
	check("", 0)
}

func TestCatalogCacheObservationInvalidation(t *testing.T) {
	a := seedCatalogAgent(t, 1)
	j := a.journal
	check := func(observed bool) instanceDTO {
		t.Helper()
		return requireCatalogItem(t, readCatalogPage(a, CatalogRequest{}), "running", observed)
	}
	i := check(true)
	key := i.EnvdObservation.Origin.OperationKey
	catalogExec(t, j.db, "UPDATE binding_ports SET host_port=host_port+1 WHERE id=?", i.ID)
	check(false)
	catalogExec(t, j.db, "UPDATE binding_ports SET host_port=host_port-1 WHERE id=?", i.ID)
	check(true)
	catalogExec(t, j.db, "UPDATE operations SET phase='pending' WHERE key=?", key)
	check(false)
	catalogExec(t, j.db, "UPDATE operations SET phase='done' WHERE key=?", key)
	check(true)
	var intent []byte
	mustOK(t, j.db.QueryRow("SELECT payload FROM intents WHERE key=?", key).Scan(&intent))
	catalogExec(t, j.db, "UPDATE intents SET payload=? WHERE key=?", append(intent, '\n'), key)
	check(false)
	catalogExec(t, j.db, "UPDATE intents SET payload=? WHERE key=?", intent, key)
	check(true)
	// Change the existence of suspension authority with UPDATE, not INSERT.
	catalogExec(t, j.db, "INSERT INTO authority(key,value) VALUES('other',?)", []byte("{}"))
	check(true)
	catalogExec(t, j.db, "UPDATE authority SET key=? WHERE key='other'", "suspension:"+i.ID)
	check(false)
	catalogExec(t, j.db, "UPDATE authority SET key='other' WHERE key=?", "suspension:"+i.ID)
	check(true)
}

func TestCatalogCacheReconnectAndClose(t *testing.T) {
	a := seedCatalogAgent(t, 1)
	j := a.journal
	i := requireCatalogItem(t, readCatalogPage(a, CatalogRequest{}), "running", true)
	key := i.EnvdObservation.Origin.OperationKey
	// Change all three inputs without firing the old connection's update hook.
	j.db.SetMaxIdleConns(0)
	other, err := sql.Open("sqlite3", filepath.Join(a.cfg.StateDir, "agent.sqlite"))
	mustOK(t, err)
	defer other.Close()
	catalogExec(t, other, "UPDATE bindings SET phase='paused'; UPDATE binding_ports SET host_port=22000; UPDATE operations SET phase='pending'")
	j.db.SetMaxIdleConns(1)
	mustOK(t, j.db.Ping())
	requireCatalogItem(t, readCatalogPage(a, CatalogRequest{}), "paused", false)
	ports, err := j.cachedBindingPorts(t.Context(), i.ID)
	mustOK(t, err)
	if len(ports) != 1 || ports[0].HostPort != 22000 {
		t.Fatalf("stale port reservation after reconnect: %v", ports)
	}
	auth, err := j.cachedObservationAuthority(t.Context(), key)
	mustOK(t, err)
	if auth.phase != "pending" {
		t.Fatalf("stale operation phase after reconnect: %q", auth.phase)
	}
	mustOK(t, j.close())
	if _, err := j.cachedCatalogInstances(t.Context()); !errors.Is(err, ErrClosed) {
		t.Fatalf("catalog after close: %v", err)
	}
	if _, err := j.cachedBindingPorts(t.Context(), i.ID); !errors.Is(err, ErrClosed) {
		t.Fatalf("ports after close: %v", err)
	}
	if _, err := j.cachedObservationAuthority(t.Context(), key); !errors.Is(err, ErrClosed) {
		t.Fatalf("observation after close: %v", err)
	}
	if page := readCatalogPage(a, CatalogRequest{}); !page.Pending || len(page.Instances) != 0 {
		t.Fatal("closed journal served a cached catalog")
	}
}

func TestCatalogCacheProjectsLiveFenceAndExpiry(t *testing.T) {
	a := seedCatalogAgent(t, 1)
	first := readCatalogPage(a, CatalogRequest{})
	i := requireCatalogItem(t, first, "running", true)
	if first.Running != 1 {
		t.Fatalf("before expiry: running=%d", first.Running)
	}
	r := a.egressAudit
	r.mu.Lock()
	r.integrity[i.ID] = true
	r.mu.Unlock()
	requireCatalogItem(t, readCatalogPage(a, CatalogRequest{}), "unknown", false)
	r.mu.Lock()
	delete(r.integrity, i.ID)
	r.mu.Unlock()
	requireCatalogItem(t, readCatalogPage(a, CatalogRequest{}), "running", true)
	setWallTime(a, i.ExpiresAt.Add(time.Nanosecond))
	if page := readCatalogPage(a, CatalogRequest{}); !page.Complete || len(page.Instances) != 0 || page.Running != 0 {
		t.Fatalf("expired instance survived: complete=%v items=%d running=%d", page.Complete, len(page.Instances), page.Running)
	}
}

func TestCatalogCacheByteLimitAndDecodeFailure(t *testing.T) {
	j := newCacheJournal(t)
	a := &Agent{journal: j}
	first := insertCacheBinding(t, j, "a")
	second := insertCacheBinding(t, j, "b")
	catalogExec(t, j.db, "INSERT INTO deadlines VALUES('a',?),('b',?)", first.ExpiresAt.UnixNano(), second.ExpiresAt.UnixNano())
	// Whitespace counts toward the original byte budget but not the decoded DTO.
	raw := fixtureJSON(t, instanceWire(first))
	raw = append(raw, bytes.Repeat([]byte(" "), (1<<20)-len(raw))...)
	catalogExec(t, j.db, "UPDATE bindings SET payload=? WHERE id='a'", raw)
	page := readCatalogPage(a, CatalogRequest{})
	if page.Complete || page.NextCursor != "a" || len(page.Instances) != 1 || page.Instances[0].ID != "a" || page.Running != 2 {
		t.Fatalf("at byte limit: code=%q cursor=%q items=%d running=%d", page.Code, page.NextCursor, len(page.Instances), page.Running)
	}
	last := requireCatalogItem(t, readCatalogPage(a, CatalogRequest{Cursor: page.NextCursor}), "running", false)
	if last.ID != "b" {
		t.Fatalf("continuation returned %q, want b", last.ID)
	}
	catalogExec(t, j.db, "UPDATE bindings SET payload=? WHERE id='b'", []byte("{"))
	if page := readCatalogPage(a, CatalogRequest{}); page.NextCursor != "a" || page.Pending {
		t.Fatal("malformed record beyond the byte limit poisoned the preceding page")
	}
	if page := readCatalogPage(a, CatalogRequest{Cursor: "a"}); !page.Pending || page.Code != "operation_pending" || len(page.Instances) != 0 {
		t.Fatalf("selected malformed record: code=%q pending=%v", page.Code, page.Pending)
	}
	catalogExec(t, j.db, "UPDATE bindings SET payload=? WHERE id='a'", append(raw, ' '))
	if page := readCatalogPage(a, CatalogRequest{}); page.Code != "catalog_record_too_large" || page.Pending || len(page.Instances) != 0 {
		t.Fatalf("oversized first record: code=%q pending=%v", page.Code, page.Pending)
	}
}

func BenchmarkCatalogPaginated1000(b *testing.B) {
	a := seedCatalogAgent(b, 1000)
	traverse := func(b *testing.B) {
		var cursor string
		for n := range 10 {
			page := readCatalogPage(a, CatalogRequest{Cursor: cursor, Limit: 100})
			if page.Code != "" || len(page.Instances) != 100 || page.Running != 1000 || page.Complete != (n == 9) || (page.NextCursor == "") != page.Complete {
				b.Fatalf("page %d: code=%q items=%d running=%d cursor=%q", n, page.Code, len(page.Instances), page.Running, page.NextCursor)
			}
			for i := range page.Instances {
				item := &page.Instances[i]
				if item.ID <= cursor || item.EnvdObservation.IsZero() {
					b.Fatalf("page %d: out-of-order or unverified instance %q", n, item.ID)
				}
				cursor = item.ID
			}
			if !page.Complete && cursor != page.NextCursor {
				b.Fatalf("page %d: cursor %q, want %q", n, page.NextCursor, cursor)
			}
			cursor = page.NextCursor
		}
	}
	b.Run("warm", func(b *testing.B) {
		traverse(b)
		b.ReportAllocs()
		for b.Loop() {
			traverse(b)
		}
	})
	b.Run("cold", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			// Start each traversal cold, allowing reuse between its ten pages.
			b.StopTimer()
			a.mu.Lock()
			clear(a.observationProofs)
			a.journal.cacheMu.Lock()
			a.journal.resetInstanceCache()
			a.journal.cacheMu.Unlock()
			a.mu.Unlock()
			b.StartTimer()
			traverse(b)
		}
	})
}
