package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/jackc/pgx/v5/stdlib"
)

func registryTestNode(id string) RegisteredNode {
	return RegisteredNode{
		NodeID: id, Identity: id, Address: "https://" + id + ".example",
		Incarnation: "boot-1", Labels: map[string]string{"region": "north"},
	}
}

func TestNodeRegistryValidationAndSSRF(t *testing.T) {
	invalid := func(n RegisteredNode) {
		t.Helper()
		if _, err := ValidateRegisteredNode(n); !errors.Is(err, ErrInvalidNodeRegistration) {
			t.Errorf("accepted invalid registration %+v: %v", n, err)
		}
	}
	for _, id := range []string{"", " ", "a\n", "a b", "-a", "a/b", "é", strings.Repeat("a", 102)} {
		n := registryTestNode("node")
		n.NodeID = id
		invalid(n)
		n = registryTestNode("node")
		n.Identity = id
		invalid(n)
		n = registryTestNode("node")
		n.Incarnation = id
		invalid(n)
	}
	n := registryTestNode("node")
	n.NodeID = strings.Repeat("a", 65)
	invalid(n)
	n = registryTestNode("node")
	n.Identity = strings.Repeat("b", 65)
	invalid(n)
	n = registryTestNode("node")
	n.Identity = "Node"
	invalid(n)
	n = registryTestNode("node")
	n.FencedIncarnation = "boot-2"
	invalid(n)
	n.FencedIncarnation = "not valid"
	invalid(n)
	n = registryTestNode("node")
	n.Revision = math.MaxInt64 + 1
	invalid(n)
	tooMany := make(map[string]string)
	for i := range MaxNodeLabels + 1 {
		tooMany[fmt.Sprintf("key-%d", i)] = "value"
	}
	for _, labels := range []map[string]string{{"Bad Key": "x"}, {"key": "bad value"}, tooMany} {
		n := registryTestNode("node")
		n.Labels = labels
		invalid(n)
	}
	for _, address := range []string{
		"", "http://host", "file:///tmp/a", "host:8443", "//host", "HTTPS://host", "https://", "https://:80",
		"https://user:pass@host:8443", "https://host?a=1", "https://host?", "https://host#frag", "https://host#",
		"https://host:8443/v1", "https://host/%2f", "https://host//", "https://host\\evil", "https://ho st",
		"https://host\t", "https://ho\x00st", "https://host\x7f", "https://ho\u2003st", "https://bad..example",
		"https://host:0", "https://host:70000", "https://host:0443", "https://host:+443", "https://host:-1", "https://host:",
		"https://[::1]:", "https://[::1]:080", "https://[fe80::1%eth0]", "https://[::1%25eth0]", "https://::1",
		"https://0.0.0.0", "https://[::]", "https://[::ffff:0.0.0.0]", "https://169.254.169.254:443", "https://169.254.0.1",
		"https://[::ffff:169.254.169.254]", "https://[fe80::1]", "https://224.0.0.1", "https://239.1.2.3",
		"https://[ff02::1]", "https://[ff05::2]", "https://255.255.255.255", "https://[::ffff:255.255.255.255]",
		"https://metadata", "https://MeTaDaTa.GooGle.Internal", "https://metadata.google.internal./", "https://instance-data",
		"https://instance-data.ec2.internal:8443",
	} {
		n := registryTestNode("node")
		n.Address = address
		invalid(n)
	}
	for raw, want := range map[string]string{
		"https://NODE.Example/": "https://node.example", "https://Node.Example:443/": "https://node.example:443",
		"https://127.0.0.1:8443": "https://127.0.0.1:8443", "https://[::1]:8443/": "https://[::1]:8443",
		"https://[2001:DB8::1]": "https://[2001:db8::1]", "https://10.20.30.40:9443": "https://10.20.30.40:9443",
		"https://node:1": "https://node:1", "https://node:65535": "https://node:65535",
	} {
		n := registryTestNode(strings.Repeat("X", 64))
		n.Incarnation = "Z" + strings.Repeat("._-a", 25)
		n.Address, n.FencedIncarnation, n.Revision = raw, n.Incarnation, math.MaxInt64
		got, err := ValidateRegisteredNode(n)
		if err != nil || got.Address != want {
			t.Errorf("validate %q = %q, %v; want %q", raw, got.Address, err, want)
			continue
		}
		got.Labels["region"] = "east"
		if n.Labels["region"] != "north" {
			t.Error("validation retained caller's map")
		}
	}
	n = registryTestNode("node")
	n.Labels = map[string]string{}
	if got, err := ValidateRegisteredNode(n); err != nil || got.Labels != nil {
		t.Fatalf("empty labels: %+v, %v", got, err)
	}
}

func registryTestTime() time.Time {
	return time.Date(2026, 2, 3, 4, 5, 6, 123456000, time.FixedZone("local", 3*60*60))
}

func TestNodeRegistryInMemoryCRUDAndCAS(t *testing.T) {
	s := &InMemoryNodeRegistry{Now: registryTestTime, ClusterID: "cluster"}
	exerciseRegistryCRUD(t, s, s)
}

// Alternate the controller performing each write. A revision is a property of
// the directory, not of the last row returned by an individual controller.
func exerciseRegistryCRUD(t *testing.T, a, b NodeRegistryStore) {
	t.Helper()
	ctx := t.Context()
	checkErr := func(err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
	checkRow := func(n RegisteredNode, err error, rev uint64) {
		t.Helper()
		if err != nil || n.Revision != rev || n.UpdatedAt != registryTestTime().UTC() {
			t.Fatalf("row = %+v, %v; want revision %d and injected UTC time", n, err, rev)
		}
	}
	view := func(s NodeRegistryStore, rev uint64, ids ...string) []RegisteredNode {
		t.Helper()
		nodes, gotRev, err := s.ListNodes(ctx)
		if err != nil || gotRev != rev || nodes == nil || len(nodes) != len(ids) {
			t.Fatalf("list = %+v, %d, %v; want %v at %d", nodes, gotRev, err, ids, rev)
		}
		for i, id := range ids {
			if nodes[i].NodeID != id || nodes[i].UpdatedAt != registryTestTime().UTC() {
				t.Fatalf("list[%d] = %+v; want %q and UTC timestamp", i, nodes[i], id)
			}
		}
		return nodes
	}
	view(a, 0)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, _, err := b.ListNodes(canceled)
	checkErr(err, context.Canceled)
	n := registryTestNode("node")
	n.Address = "https://NODE.Example/"
	taint := NodeTaint{Key: "pool", Value: "gpu", Effect: TaintEffectNoSchedule}
	n.Taints = []NodeTaint{taint}
	wrongIdentity := n
	wrongIdentity.Identity = "other-cert"
	_, err = b.RegisterNode(ctx, wrongIdentity)
	checkErr(err, ErrInvalidNodeRegistration)
	view(a, 0)
	n.Revision = 1
	_, err = a.RegisterNode(ctx, n)
	checkErr(err, ErrNodeRegistryConflict)
	n.Revision = 0
	row, err := a.RegisterNode(ctx, n)
	checkRow(row, err, 1)
	if row.Address != "https://node.example" {
		t.Fatalf("stored address %q", row.Address)
	}
	if !slices.Equal(row.Taints, []NodeTaint{taint}) {
		t.Fatalf("registration lost taints: %+v", row)
	}
	n.Labels["region"] = "input"
	row.Labels["region"] = "result"
	n.Taints[0].Value, row.Taints[0].Value = "input", "result"
	listed := view(b, 1, "node")
	if !slices.Equal(listed[0].Taints, []NodeTaint{taint}) {
		t.Fatalf("stored taints: %+v", listed)
	}
	listed[0].Taints[0].Value = "list"
	if listed[0].Labels["region"] != "north" {
		t.Fatal("registration aliases caller labels")
	}
	listed[0].Labels["region"] = "list"
	n = registryTestNode("node")
	_, err = b.RegisterNode(ctx, n)
	checkErr(err, ErrNodeRegistryConflict)
	n.Taints = []NodeTaint{taint}
	row, err = b.RegisterNode(ctx, n)
	checkRow(row, err, 1)
	row.Labels["region"] = "replay"
	if got := view(a, 1, "node")[0].Labels["region"]; got != "north" {
		t.Fatalf("replay or list changed labels to %q", got)
	}
	n.Address = "https://new.example"
	_, err = a.RegisterNode(ctx, n)
	checkErr(err, ErrNodeRegistryConflict)
	other := registryTestNode("other")
	other.Identity = n.Identity
	_, err = b.RegisterNode(ctx, other)
	checkErr(err, ErrInvalidNodeRegistration)
	other = registryTestNode("other")
	other.Address = "https://NODE.example:443"
	_, err = a.RegisterNode(ctx, other)
	checkErr(err, ErrNodeRegistryConflict)
	other.Address = "https://169.254.169.254"
	_, err = b.RegisterNode(ctx, other)
	checkErr(err, ErrInvalidNodeRegistration)
	before := view(b, 1, "node")[0]
	wrongIdentity.Address, wrongIdentity.Incarnation = "https://new.example", "boot-2"
	for _, rev := range []uint64{1, 2} {
		wrongIdentity.Revision = rev
		_, err = b.RegisterNode(ctx, wrongIdentity)
		checkErr(err, ErrInvalidNodeRegistration)
	}
	if after := view(a, 1, "node")[0]; !reflect.DeepEqual(before, after) {
		t.Fatalf("rejected registration changed row: before=%+v, after=%+v", before, after)
	}
	n.Revision = 1
	taint.Value = "cpu"
	n.Taints[0] = taint
	row, err = b.RegisterNode(ctx, n)
	checkRow(row, err, 2)
	if row.Address != n.Address {
		t.Fatalf("CAS address = %q", row.Address)
	}
	_, err = a.RegisterNode(ctx, n)
	checkErr(err, ErrNodeRegistryConflict)
	for _, rev := range []uint64{0, math.MaxInt64 + 1} {
		_, err = a.UpdateNodeLabels(ctx, "node", rev, nil)
		checkErr(err, ErrInvalidNodeRegistration)
		checkErr(b.RemoveNode(ctx, "node", rev), ErrInvalidNodeRegistration)
	}
	_, err = a.UpdateNodeLabels(ctx, "!", 2, nil)
	checkErr(err, ErrInvalidNodeRegistration)
	_, err = a.UpdateNodeLabels(ctx, "node", 2, map[string]string{"?": "x"})
	checkErr(err, ErrInvalidNodeRegistration)
	_, err = b.UpdateNodeLabels(ctx, "missing", 2, nil)
	checkErr(err, ErrRegisteredNodeNotFound)
	_, err = b.UpdateNodeLabels(ctx, "node", 1, nil)
	checkErr(err, ErrNodeRegistryConflict)
	labels := map[string]string{"region": "south"}
	row, err = a.UpdateNodeLabels(ctx, "node", 2, labels)
	checkRow(row, err, 3)
	labels["region"], row.Labels["region"] = "input", "output"
	if got := view(b, 3, "node")[0].Labels["region"]; got != "south" {
		t.Fatalf("stored label = %q", got)
	}
	_, err = b.FenceNodeIncarnation(ctx, "!", "boot-1")
	checkErr(err, ErrInvalidNodeRegistration)
	_, err = b.FenceNodeIncarnation(ctx, "node", "")
	checkErr(err, ErrInvalidNodeRegistration)
	_, err = b.FenceNodeIncarnation(ctx, "missing", "boot-1")
	checkErr(err, ErrRegisteredNodeNotFound)
	_, err = a.FenceNodeIncarnation(ctx, "node", "boot-2")
	checkErr(err, ErrNodeRegistryConflict)
	row, err = b.FenceNodeIncarnation(ctx, "node", "boot-1")
	checkRow(row, err, 4)
	row, err = a.FenceNodeIncarnation(ctx, "node", "boot-1")
	checkRow(row, err, 4)
	if row.FencedIncarnation != "boot-1" || row.Labels["region"] != "south" || !slices.Equal(row.Taints, []NodeTaint{taint}) {
		t.Fatalf("fenced row = %+v", row)
	}
	row.FencedIncarnation, row.Revision = "", 0
	row, err = b.RegisterNode(ctx, row)
	checkRow(row, err, 4)
	if row.FencedIncarnation != "boot-1" {
		t.Fatal("blind replay lost fence")
	}
	row.FencedIncarnation = ""
	row, err = a.RegisterNode(ctx, row)
	checkRow(row, err, 5)
	if row.FencedIncarnation != "boot-1" {
		t.Fatal("same-incarnation update lost fence")
	}
	row.Incarnation, row.FencedIncarnation = "boot-2", ""
	row, err = b.RegisterNode(ctx, row)
	checkRow(row, err, 6)
	if row.FencedIncarnation != "" {
		t.Fatal("replacement inherited fence")
	}
	// The old origin is available after the CAS replacement.
	other = registryTestNode("alpha")
	other.Address = "https://node.example:443"
	other.FencedIncarnation = other.Incarnation
	second, err := a.RegisterNode(ctx, other)
	checkRow(second, err, 7)
	if got := view(b, 7, "alpha", "node"); got[0].FencedIncarnation != "boot-1" || got[1].Revision != 6 {
		t.Fatalf("unexpected directory %+v", got)
	}
	row.Address = other.Address
	_, err = b.RegisterNode(ctx, row)
	checkErr(err, ErrNodeRegistryConflict)
	checkErr(a.RemoveNode(ctx, "!", 7), ErrInvalidNodeRegistration)
	checkErr(b.RemoveNode(ctx, "missing", 7), ErrRegisteredNodeNotFound)
	checkErr(a.RemoveNode(ctx, "alpha", 6), ErrNodeRegistryConflict)
	checkErr(b.RemoveNode(ctx, "alpha", 7), nil)
	view(a, 8, "node")
	checkErr(a.RemoveNode(ctx, "node", 6), nil)
	view(b, 9)
	_, err = b.RegisterNode(ctx, registryTestNode("node"))
	checkErr(err, ErrNodeRegistryConflict)
	fresh := registryTestNode("node")
	fresh.Incarnation = "boot-3"
	row, err = b.RegisterNode(ctx, fresh)
	checkRow(row, err, 10)
	row, err = a.UpdateNodeLabels(ctx, "node", 10, map[string]string{})
	checkRow(row, err, 11)
	if row.Labels != nil || view(b, 11, "node")[0].Labels != nil {
		t.Fatal("cleared labels must be nil")
	}
}

func TestNodeRegistryInMemoryConcurrency(t *testing.T) {
	var s InMemoryNodeRegistry
	exerciseRegistryContention(t, &s, &s)
}

func openRegistryController(t *testing.T, cfg testpg.Config, now func() time.Time) *PostgresNodeRegistry {
	t.Helper()
	s, err := OpenPostgresNodeRegistry(t.Context(), cfg.DSNFile, cfg.Schema, store.PostgresTLSStrict, now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	s.ClusterID = "cluster"
	return s
}

func TestNodeRegistryPostgresReadOnly(t *testing.T) {
	cfg := testpg.New(t)
	ctx := t.Context()
	writer := openRegistryController(t, cfg, registryTestTime)
	active, err := writer.RegisterNode(ctx, registryTestNode("active"))
	if err != nil {
		t.Fatal(err)
	}
	retired, err := writer.RegisterNode(ctx, registryTestNode("retired"))
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.RemoveNode(ctx, retired.NodeID, retired.Revision); err != nil {
		t.Fatal(err)
	}

	t.Run("open without migration lock", func(t *testing.T) {
		// A reader must not wait for the controller's migration lock.
		_, unlock, tx, err := store.BeginMigrationTx(t.Context(), writer.db, "cellglen-cluster-nodes:"+cfg.Schema, false)
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		defer tx.Rollback()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		reader, err := OpenReadOnlyPostgresNodeRegistry(ctx, cfg.DSNFile, cfg.Schema, store.PostgresTLSStrict, registryTestTime)
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()

		nodes, tombstones, revision, err := reader.ListNodeDirectory(ctx)
		if err != nil || revision != retired.Revision+1 || len(nodes) != 1 || nodes[0].NodeID != active.NodeID ||
			len(tombstones) != 1 || tombstones[0].NodeID != retired.NodeID || tombstones[0].Incarnation != retired.Incarnation {
			t.Fatalf("read-only directory = %+v, %+v, revision %d, %v", nodes, tombstones, revision, err)
		}
		if _, err := reader.UpdateNodeLabels(ctx, active.NodeID, active.Revision, map[string]string{"region": "south"}); !errors.Is(err, errPostgresNodeRegistryReadOnly) {
			t.Fatalf("read-only registry did not explicitly refuse update: %v", err)
		}
	})

	t.Run("missing tombstone table", func(t *testing.T) {
		if _, err := writer.db.ExecContext(t.Context(), `DROP TABLE `+writer.tombstoneTable); err != nil {
			t.Fatal(err)
		}
		reader, err := OpenReadOnlyPostgresNodeRegistry(t.Context(), cfg.DSNFile, cfg.Schema, store.PostgresTLSStrict, registryTestTime)
		if err == nil {
			reader.Close()
			t.Fatal("opened registry with a missing tombstone table")
		}
		var state interface{ SQLState() string }
		if !errors.As(err, &state) || state.SQLState() != "42P01" {
			t.Fatalf("expected an undefined table error: %v", err)
		}
	})
}

func TestNodeRegistryPostgresCRUDAndCAS(t *testing.T) {
	cfg := testpg.New(t)
	conn, defaultStatementTimeoutInjected, err := store.ReadPostgresConfigForMigration(cfg.DSNFile, store.PostgresTLSStrict)
	if err != nil {
		t.Fatal(err)
	}
	delete(conn.RuntimeParams, "search_path")
	db := stdlib.OpenDB(*conn)
	t.Cleanup(func() { db.Close() })
	a, err := NewPostgresNodeRegistry(t.Context(), db, cfg.Schema, registryTestTime, defaultStatementTimeoutInjected)
	if err != nil {
		t.Fatal(err)
	}
	a.ClusterID = "cluster"
	exerciseRegistryCRUD(t, a, openRegistryController(t, cfg, registryTestTime))
	// Simulate a legacy directory. Preserve both its revision and cordon.
	if _, err := db.ExecContext(t.Context(), `ALTER TABLE `+a.nodesTable+` DROP COLUMN taints_json,
		DROP COLUMN policy_version, DROP COLUMN draining, DROP COLUMN tiered_demotion,
		ADD COLUMN drain_version BIGINT NOT NULL DEFAULT 7`); err != nil {
		t.Fatal(err)
	}
	c := openRegistryController(t, cfg, nil)
	nodes, rev, err := c.ListNodes(t.Context())
	if err != nil || rev != 11 || len(nodes) != 1 || nodes[0].Revision != 11 || len(nodes[0].Taints) != 0 || !nodes[0].draining || nodes[0].policyVersion != 7 || nodes[0].tieredDemotion != "" {
		t.Fatalf("reopened directory = %+v, %d, %v", nodes, rev, err)
	}
	const demotion = `{ "enabled": true }`
	nodes[0].policyVersion, nodes[0].draining, nodes[0].tieredDemotion = 8, false, demotion
	if _, err := c.RegisterNode(t.Context(), nodes[0]); err != nil {
		t.Fatal(err)
	}
	if nodes, _, err := openRegistryController(t, cfg, nil).ListNodes(t.Context()); err != nil || len(nodes) != 1 || nodes[0].draining || nodes[0].policyVersion != 8 || nodes[0].tieredDemotion != demotion {
		t.Fatalf("ready policy lost on reopen: %+v, %v", nodes, err)
	}
}

func TestNodeRegistryTaintsCAS(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		s := NewInMemoryNodeRegistry()
		exerciseRegistryTaints(t, s, s)
	})
	t.Run("postgres", func(t *testing.T) {
		cfg := testpg.New(t)
		exerciseRegistryTaints(t, openRegistryController(t, cfg, nil), openRegistryController(t, cfg, nil))
	})
}

func exerciseRegistryTaints(t *testing.T, a, b NodeRegistryStore) {
	t.Helper()
	ctx := t.Context()
	want := registryTestNode("node")
	want.FencedIncarnation = want.Incarnation
	want.policyVersion, want.draining = 8, true
	want.httpPortPolicy, want.tieredDemotion = `{"mode":"allow"}`, `{ "enabled": false }`
	row, err := a.RegisterNode(ctx, want)
	if err != nil || row.Revision != 1 {
		t.Fatalf("register: %+v, %v", row, err)
	}

	// A registration CAS with no new policy must preserve the stored policy.
	update := registryTestNode(want.NodeID)
	update.Revision = 1
	row, err = b.RegisterNode(ctx, update)
	if err != nil || row.Revision != 2 {
		t.Fatalf("register CAS: %+v, %v", row, err)
	}

	want.Taints = []NodeTaint{{Key: "pool", Value: "gpu", Effect: TaintEffectNoSchedule}}
	input := slices.Clone(want.Taints)
	row, err = a.UpdateNodeTaints(ctx, want.NodeID, 2, input)
	checkRow := func(got RegisteredNode, rev uint64) {
		t.Helper()
		expected := want
		expected.Revision, expected.UpdatedAt = rev, got.UpdatedAt
		if got.UpdatedAt.IsZero() || !reflect.DeepEqual(got, expected) {
			t.Fatalf("row = %+v, want %+v", got, expected)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	checkRow(row, 3)
	input[0].Value, row.Taints[0].Value = "input", "result"

	// Unlike blind registration replay, taints uses the exact revision each time.
	if _, err := b.UpdateNodeTaints(ctx, want.NodeID, 2, want.Taints); !errors.Is(err, ErrNodeRegistryConflict) {
		t.Fatalf("stale replay: %v", err)
	}
	bad := []NodeTaint{want.Taints[0], want.Taints[0]}
	if _, err := b.UpdateNodeTaints(ctx, want.NodeID, 3, bad); !errors.Is(err, ErrInvalidNodeRegistration) {
		t.Fatalf("invalid taints: %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := b.UpdateNodeTaints(canceled, want.NodeID, 3, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled clear: %v", err)
	}

	checkList := func(s NodeRegistryStore, rev uint64) {
		t.Helper()
		nodes, actual, err := s.ListNodes(ctx)
		if err != nil || actual != rev || len(nodes) != 1 {
			t.Fatalf("list: %+v, %d, %v; want revision %d", nodes, actual, err, rev)
		}
		checkRow(nodes[0], rev)
	}
	checkList(b, 3)
	row, err = b.UpdateNodeTaints(ctx, want.NodeID, 3, []NodeTaint{})
	if err != nil {
		t.Fatal(err)
	}
	want.Taints = nil
	checkRow(row, 4)
	checkList(a, 4)
}

func TestNodeRegistryPostgresConcurrentControllers(t *testing.T) {
	cfg := testpg.New(t)
	exerciseRegistryContention(t, openRegistryController(t, cfg, nil), openRegistryController(t, cfg, nil))
}

func exerciseRegistryContention(t *testing.T, a, b NodeRegistryStore) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	stores := []NodeRegistryStore{a, b}
	var readers, ready sync.WaitGroup
	stop := make(chan struct{})
	defer func() { close(stop); readers.Wait() }()
	for _, s := range stores {
		ready.Add(1)
		readers.Go(func() {
			var last uint64
			for first := true; ; first = false {
				nodes, recent, rev, err := s.ListNodeDirectory(ctx)
				if first {
					ready.Done()
				}
				// Each cycle inserts, replaces, relabels, fences, then removes.
				wantTombstones := int(rev/5) * 2
				if rev%5 >= 2 {
					wantTombstones++
				}
				if err != nil || rev < last || len(recent) != wantTombstones || len(nodes) > 1 || (len(nodes) == 0) != (rev%5 == 0) ||
					(len(nodes) == 1 && (nodes[0].Revision != rev || (nodes[0].FencedIncarnation != "") != (rev%5 == 4))) {
					t.Errorf("inconsistent snapshot after %d: nodes=%+v, retired=%+v at %d, %v", last, nodes, recent, rev, err)
					return
				}
				if len(nodes) == 1 && slices.ContainsFunc(recent, func(t NodeFenceTombstone) bool { return t.Incarnation == nodes[0].Incarnation }) {
					t.Errorf("active incarnation is also retired at %d: %+v, %+v", rev, nodes, recent)
					return
				}
				last = rev
				select {
				case <-stop:
					return
				default:
					runtime.Gosched()
				}
			}
		})
	}
	ready.Wait()
	for step := uint64(1); step <= 20; step++ {
		var results [2]RegisteredNode
		var errs [2]error
		start := make(chan struct{})
		var writers sync.WaitGroup
		for i, s := range stores {
			writers.Go(func() {
				<-start
				n := registryTestNode("node")
				boot := 2
				if step%5 == 1 {
					boot = 1
				}
				n.Incarnation = fmt.Sprintf("boot-%d-%d", (step-1)/5, boot)
				n.Labels["region"] = fmt.Sprintf("zone-%d", i)
				switch step % 5 {
				case 1, 2:
					if step%5 == 2 {
						n.Revision = step - 1
					}
					results[i], errs[i] = s.RegisterNode(ctx, n)
				case 3:
					results[i], errs[i] = s.UpdateNodeLabels(ctx, n.NodeID, step-1, n.Labels)
				case 4:
					results[i], errs[i] = s.FenceNodeIncarnation(ctx, n.NodeID, n.Incarnation)
				case 0:
					errs[i] = s.RemoveNode(ctx, n.NodeID, step-1)
				}
			})
		}
		close(start)
		writers.Wait()
		successes, want, loser := 0, 1, ErrNodeRegistryConflict
		switch step % 5 {
		case 4:
			want = 2 // The second fence is an idempotent read of the winner.
		case 0:
			loser = ErrRegisteredNodeNotFound
		}
		for i, err := range errs {
			if err == nil {
				successes++
				if step%5 != 0 && (results[i].Revision != step || results[i].UpdatedAt.IsZero() || results[i].UpdatedAt.Location() != time.UTC) {
					t.Fatalf("step %d returned %+v", step, results[i])
				}
			} else if !errors.Is(err, loser) {
				t.Fatalf("step %d: %v, want %v", step, err, loser)
			}
		}
		if successes != want {
			t.Fatalf("step %d: %d successes, want %d; errors %v", step, successes, want, errs)
		}
	}
	if nodes, rev, err := b.ListNodes(ctx); err != nil || rev != 20 || len(nodes) != 0 {
		t.Fatalf("final list: %+v, %d, %v", nodes, rev, err)
	}
}

const registryTestBody = `{"nodeId":"node-1","identity":"node-1","address":"https://NODE.example/","incarnation":"boot-1"}`

type registryHTTPFixture struct {
	url                      string
	public, node, controller *http.Client
}

func newRegistryHTTPFixture(t *testing.T, externalMux bool) registryHTTPFixture {
	t.Helper()
	api, err := NewNodeRegistryAPI(NodeRegistryAPIConfig{Store: NewInMemoryNodeRegistry(), ControllerIdentity: "controller-1"})
	if err != nil {
		t.Fatal(err)
	}
	var handler http.Handler = api
	if externalMux {
		mux := http.NewServeMux()
		api.RegisterRoutes(mux)
		handler = mux
	}
	ca := newControllerCA(t)
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS, err = nodeagent.ServerTLS(ca.identity(t, "registry"))
	if err != nil {
		t.Fatal(err)
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return registryHTTPFixture{
		url: srv.URL + "/internal/nodes/", public: srv.Client(),
		node:       controllerHTTPClient(t, ca.identity(t, "node-1"), "node-1"),
		controller: controllerHTTPClient(t, ca.identity(t, "controller-1"), "controller-1"),
	}
}

func (f registryHTTPFixture) request(t *testing.T, client *http.Client, method, path, body string, want int) []byte {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), method, f.url+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != want || (want == 204 && len(data) != 0) {
		t.Fatalf("%s %s = %d %s, %v; want %d", method, path, resp.StatusCode, data, err, want)
	}
	if want >= 400 {
		var failure struct {
			Code    int
			Message string
		}
		if json.Unmarshal(data, &failure) != nil || failure.Code != want || (want == 403 && failure.Message != "controller certificate required") {
			t.Fatalf("unexpected rejection: %s", data)
		}
	}
	return data
}

func TestNodeRegistryAPIMTLSZeroTrustAndStrictJSON(t *testing.T) {
	for _, cfg := range []NodeRegistryAPIConfig{{ControllerIdentity: "controller-1"}, {Store: NewInMemoryNodeRegistry()}, {Store: NewInMemoryNodeRegistry(), ControllerIdentity: "bad id"}} {
		if _, err := NewNodeRegistryAPI(cfg); err == nil {
			t.Fatalf("accepted invalid API configuration: %+v", cfg)
		}
	}
	f := newRegistryHTTPFixture(t, false)
	type request struct{ method, path, body string }
	endpoints := []request{
		{"GET", "registry", ""},
		{"POST", "register", strings.Replace(registryTestBody, "NODE.example", "169.254.169.254", 1)},
		{"PUT", "node-1/labels", `{"expectedRevision":1,"labels":{}}`},
		{"POST", "node-1/fence", `{"incarnation":"boot-1"}`},
		{"DELETE", "node-1?expectedRevision=1", ""},
		{"PUT", "node-1/taints", `{"expectedRevision":1,"taints":[]}`},
	}
	for _, client := range []*http.Client{f.public, f.node} {
		for _, r := range endpoints {
			f.request(t, client, r.method, r.path, r.body, 403)
		}
		f.request(t, client, "POST", "register", registryTestBody, 403)
	}
	for _, r := range []request{
		{"POST", "register", strings.ReplaceAll(registryTestBody, `"node-1"`, `"controller-1"`)},
		{"POST", "register", strings.Replace(registryTestBody, `"identity":"node-1"`, `"identity":"other-cert"`, 1)},
		{"POST", "register", strings.Replace(registryTestBody, `"identity":"node-1",`, "", 1)},
		{"POST", "register", strings.Replace(registryTestBody, "https:", "http:", 1)}, endpoints[1],
		{"POST", "register", registryTestBody + `{}`}, {"POST", "register", `{}{}`},
		{"POST", "register", registryTestBody + strings.Repeat(" ", 64<<10)},
		{"POST", "register", strings.TrimSuffix(registryTestBody, "}") + `,"fencedIncarnation":"boot-1"}`},
		{"POST", "register", strings.TrimSuffix(registryTestBody, "}") + `,"labels":{"Bad Key":"x"}}`},
		{"POST", "register", strings.TrimSuffix(registryTestBody, "}") + `,"taints":[{"key":"pool","effect":"unknown"}]}`},
		{"POST", "register", strings.TrimSuffix(registryTestBody, "}") + `,"taints":[{"key":"pool","effect":"NoSchedule","typo":true}]}`},
		{"POST", "register", strings.TrimSuffix(registryTestBody, "}") + `,"revision":1,"expectedRevision":2}`},
		{"GET", "registry?x=1", ""}, {"GET", "registry", " "}, {"POST", "register?x=1", registryTestBody},
		{"PUT", "node-1/labels?x=1", endpoints[2].body}, {"POST", "node-1/fence?x=1", endpoints[3].body},
		{"PUT", "node-1/labels", `{"expectedRevision":1,"labels":{},"extra":true}`},
		{"PUT", "node-1/labels", `{"expectedRevision":1,"labels":{"region":"bad value"}}`},
		{"PUT", "node-1/labels", `{"expectedRevision":1}`}, {"PUT", "node-1/labels", `{"labels":{}}`},
		{"PUT", "node-1/taints?x=1", endpoints[5].body},
		{"PUT", "node-1/taints", endpoints[5].body + `{}`},
		{"PUT", "node-1/taints", `{"expectedRevision":1,"taints":[],"labels":{}}`},
		{"PUT", "node-1/taints", `{"expectedRevision":1,"taints":[{"key":"pool","effect":"NoSchedule","typo":true}]}`},
		{"PUT", "node-1/taints", `{"expectedRevision":1,"taints":[{"key":"pool","effect":"NoExecute"}]}`},
		{"PUT", "node-1/taints", `{"expectedRevision":1,"taints":null}`},
		{"PUT", "node-1/taints", `{"expectedRevision":1}`},
		{"PUT", "node-1/taints", `{"taints":[]}`},
		{"POST", "node-1/fence", `{"incarnation":""}`}, {"POST", "node-1/fence", `{"incarnation":"boot-1","extra":true}`},
		{"DELETE", "node-1", ""}, {"DELETE", "node-1", `{"expectedRevision":0}`},
		{"DELETE", "node-1", `{"expectedRevision":1,"extra":1}`}, {"DELETE", "node-1", `{"expectedRevision":1} {}`},
		{"DELETE", "node-1?expectedRevision=1", `{"expectedRevision":1}`}, {"DELETE", "node-1?expectedRevision=1", " "},
		{"DELETE", "node-1?expectedRevision=1&other=1", ""}, {"DELETE", "node-1?expectedRevision=1&expectedRevision=2", ""},
		{"DELETE", "node-1?expectedRevision=0", ""}, {"DELETE", "node-1?expectedRevision=bad", ""},
		{"DELETE", "node-1?expectedRevision=1&force=1", ""}, {"DELETE", "node-1?force=True", `{"expectedRevision":1}`},
		{"DELETE", "node-1?expectedRevision=1&force=true&force=false", ""},
		{"DELETE", "node-1?force=false", `{"expectedRevision":1,"force":true}`},
		{"DELETE", "node-1", `{"expectedRevision":1,"force":"true"}`},
		{"DELETE", "node-1", `{"expectedRevision":1,"force":false,"force":true}`},
		{"DELETE", "node-1", `{"expectedRevision":1,"force":null}`},
	} {
		f.request(t, f.controller, r.method, r.path, r.body, 400)
	}
}

func TestNodeRegistryAPICRUDAndErrorCodes(t *testing.T) {
	f := newRegistryHTTPFixture(t, true)
	call := func(method, path, body string, status int) []byte {
		t.Helper()
		return f.request(t, f.controller, method, path, body, status)
	}
	list := func(rev uint64, count int) {
		t.Helper()
		var v struct {
			Revision uint64
			Nodes    []RegisteredNode
		}
		data := call("GET", "registry", "", 200)
		if json.Unmarshal(data, &v) != nil || v.Revision != rev || v.Nodes == nil || len(v.Nodes) != count || (count == 1 && v.Nodes[0].Revision != rev) {
			t.Fatalf("directory: %s", data)
		}
	}
	row := func(method, path, body string, status int, rev uint64) RegisteredNode {
		t.Helper()
		var n RegisteredNode
		data := call(method, path, body, status)
		if json.Unmarshal(data, &n) != nil || n.NodeID != "node-1" || n.Revision != rev || n.UpdatedAt.IsZero() || n.Address != "https://node.example" {
			t.Fatalf("unexpected response: %s", data)
		}
		return n
	}
	list(0, 0)
	row("POST", "register", registryTestBody, 201, 1)
	row("POST", "register", registryTestBody, 201, 1)
	call("POST", "register", strings.Replace(registryTestBody, "boot-1", "boot-2", 1), 409)
	base := strings.TrimSuffix(registryTestBody, "}")
	before := call("GET", "registry", "", 200)
	wrongIdentity := strings.Replace(base, `"identity":"node-1"`, `"identity":"other-cert"`, 1)
	call("POST", "register", wrongIdentity+`,"expectedRevision":1,"labels":{"region":"east"}}`, 400)
	if after := call("GET", "registry", "", 200); string(after) != string(before) {
		t.Fatalf("identity mismatch changed directory: before=%s, after=%s", before, after)
	}
	row("POST", "register", base+`,"expectedRevision":1}`, 200, 2)
	call("POST", "register", base+`,"revision":1}`, 409)
	taints := []NodeTaint{
		{Key: "pool", Value: "gpu", Effect: TaintEffectNoSchedule},
		{Key: "pool", Effect: TaintEffectPreferNoSchedule},
	}
	n := row("POST", "register", base+`,"revision":2,"taints":[{"key":"pool","value":"gpu","effect":"NoSchedule"},{"key":"pool","effect":"PreferNoSchedule"}]}`, 200, 3)
	if !slices.Equal(n.Taints, taints) {
		t.Fatalf("registration lost taints: %+v", n)
	}
	call("PUT", "node-1/labels", `{"expectedRevision":0,"labels":{}}`, 400)
	call("PUT", "missing/labels", `{"expectedRevision":3,"labels":{}}`, 404)
	call("PUT", "node-1/labels", `{"expectedRevision":2,"labels":{}}`, 409)
	n = row("PUT", "node-1/labels", `{"expectedRevision":3,"labels":{"region":"west"}}`, 200, 4)
	if n.Labels["region"] != "west" {
		t.Fatalf("labels response: %+v", n)
	}
	call("POST", "missing/fence", `{"incarnation":"boot-1"}`, 404)
	call("POST", "node-1/fence", `{"incarnation":"boot-2"}`, 409)
	n = row("POST", "node-1/fence", `{"incarnation":"boot-1"}`, 200, 5)
	if n.FencedIncarnation != "boot-1" || n.Labels["region"] != "west" {
		t.Fatalf("fence response: %+v", n)
	}
	call("PUT", "node-1/labels", `{"expectedRevision":4,"labels":{}}`, 409)
	call("PUT", "missing/taints", `{"expectedRevision":5,"taints":[]}`, 404)
	const replace = `{"expectedRevision":5,"taints":[{"key":"pool","value":"cpu","effect":"NoSchedule"}]}`
	n = row("PUT", "node-1/taints", replace, 200, 6)
	taints[0].Value = "cpu"
	taints = taints[:1]
	if n.Labels["region"] != "west" || !slices.Equal(n.Taints, taints) || n.FencedIncarnation != "boot-1" {
		t.Fatalf("taints update did not replace only taints: %+v", n)
	}
	call("PUT", "node-1/taints", replace, 409)
	n = row("PUT", "node-1/labels", `{"expectedRevision":6,"labels":{}}`, 200, 7)
	if len(n.Labels) != 0 || !slices.Equal(n.Taints, taints) || n.FencedIncarnation != "boot-1" {
		t.Fatalf("clear did not replace only labels: %+v", n)
	}
	n = row("PUT", "node-1/taints", `{"expectedRevision":7,"taints":[]}`, 200, 8)
	if len(n.Taints) != 0 || n.FencedIncarnation != "boot-1" {
		t.Fatalf("clear did not replace only taints: %+v", n)
	}
	list(8, 1)
	call("DELETE", "node-1?expectedRevision=5", "", 409)
	call("DELETE", "node-1?expectedRevision=8", "", 204)
	call("DELETE", "node-1?expectedRevision=8", "", 404)
	list(9, 0)
	call("POST", "register", registryTestBody, 409)
	fresh := strings.Replace(registryTestBody, "boot-1", "boot-2", 1)
	row("POST", "register", fresh, 201, 10)
	call("DELETE", "node-1", `{"expectedRevision":10}`, 409)
	call("DELETE", "node-1", `{"expectedRevision":10,"force":true}`, 204)
	call("POST", "register", fresh, 409)
	list(11, 0)

	api, err := NewNodeRegistryAPI(NodeRegistryAPIConfig{Store: NewInMemoryNodeRegistry(), MaxBodyBytes: 16, Authorize: func(*http.Request) bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest("POST", "/internal/nodes/register", strings.NewReader(registryTestBody)))
	if w.Code != 400 {
		t.Fatalf("configured limit: %d", w.Code)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w = httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequestWithContext(ctx, "GET", "/internal/nodes/registry", nil))
	if w.Code != 503 {
		t.Fatalf("store error: %d", w.Code)
	}
}

func checkRegistrySnapshot(t *testing.T, snap NodeDirectorySnapshot, rev uint64, region, fence string) {
	t.Helper()
	if snap.Revision != rev || snap.Nodes == nil || snap.ByID == nil || snap.NodeLabels == nil || snap.FencedIncarnations == nil || snap.GatewayNodes == nil {
		t.Fatalf("incomplete snapshot at %d: %+v", rev, snap)
	}
	if region == "" {
		if len(snap.Nodes)+len(snap.ByID)+len(snap.NodeLabels)+len(snap.GatewayNodes) != 0 {
			t.Fatalf("removed node remains in directory: %+v", snap)
		}
		if fence == "" {
			if len(snap.RecentTombstones)+len(snap.FencedIncarnations) != 0 {
				t.Fatalf("unexpected retired node: %+v", snap)
			}
		} else if snap.FencedIncarnations["node"] != fence || len(snap.RecentTombstones) != 1 ||
			snap.RecentTombstones[0].NodeID != "node" || snap.RecentTombstones[0].Incarnation != fence ||
			snap.RecentTombstones[0].FencedAt.IsZero() {
			t.Fatalf("missing retired owner: %+v", snap)
		}
		return
	}
	wantRoute := datagateway.Node{ID: "node", Identity: "node", Incarnation: "boot-1", URL: "https://node.example"}
	fences := map[string]string{}
	wantRoutes := []datagateway.Node{wantRoute}
	if fence != "" {
		fences["node"] = fence
		if fence == wantRoute.Incarnation {
			wantRoutes = nil
		}
	}
	if len(snap.Nodes) != 1 || snap.Nodes[0].NodeID != "node" || snap.Nodes[0].Revision != rev || snap.Nodes[0].Labels["region"] != region ||
		len(snap.ByID) != 1 || snap.ByID["node"].Labels["region"] != region || snap.ByID["node"].FencedIncarnation != fence ||
		len(snap.NodeLabels) != 1 || snap.NodeLabels["node"]["region"] != region || !maps.Equal(snap.FencedIncarnations, fences) ||
		!slices.Equal(snap.GatewayNodes, wantRoutes) {
		t.Fatalf("directory at %d: %+v, want region %q and fence %q", rev, snap, region, fence)
	}
}

func TestNodeDirectoryWatcherPollRevisionSkipAndStop(t *testing.T) {
	ctx := t.Context()
	s := NewInMemoryNodeRegistry()
	for _, cfg := range []NodeDirectoryWatcherConfig{{}, {Store: s, PollInterval: -1}, {Store: s, PollTimeout: -1}} {
		if _, err := NewNodeDirectoryWatcher(cfg); err == nil {
			t.Fatalf("accepted invalid watcher config %+v", cfg)
		}
	}
	if _, err := s.RegisterNode(ctx, registryTestNode("node")); err != nil {
		t.Fatal(err)
	}
	failed := errors.New("directory consumer unavailable")
	var calls int
	var reported []error
	w, err := NewNodeDirectoryWatcher(NodeDirectoryWatcherConfig{
		Store: s, OnError: func(err error) { reported = append(reported, err) },
		OnUpdate: func(_ context.Context, snap NodeDirectorySnapshot) error {
			calls++
			if calls == 2 {
				return failed
			}
			if calls == 1 {
				checkRegistrySnapshot(t, snap, 1, "north", "")
				snap.Nodes[0].Labels["region"] = "callback"
				snap.ByID["node"].Labels["region"] = "callback"
				snap.NodeLabels["node"]["region"] = "callback"
				snap.GatewayNodes[0].URL = "https://other.example"
				snap.FencedIncarnations["node"] = "callback"
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := w.Snapshot(); ok {
		t.Fatal("snapshot present before initial poll")
	}
	poll := func(rev uint64, region, fence string) {
		t.Helper()
		if changed, err := w.PollOnce(ctx); err != nil || !changed || w.AppliedRevision() != rev {
			t.Fatalf("poll at %d: changed=%v, applied=%d, err=%v", rev, changed, w.AppliedRevision(), err)
		}
		snap, ok := w.Snapshot()
		if !ok {
			t.Fatal("missing applied snapshot")
		}
		checkRegistrySnapshot(t, snap, rev, region, fence)
	}
	poll(1, "north", "")
	copy, _ := w.Snapshot()
	copy.Nodes[0].Labels["region"] = "reader"
	copy.NodeLabels["node"]["region"] = "reader"
	delete(copy.ByID, "node")
	copy.GatewayNodes[0].ID = "other"
	if changed, err := w.PollOnce(ctx); err != nil || changed || calls != 1 || w.Stats().Skipped != 1 {
		t.Fatalf("unchanged revision: changed=%v, err=%v, calls=%d, stats=%+v", changed, err, calls, w.Stats())
	}
	if _, err := s.UpdateNodeLabels(ctx, "node", 1, map[string]string{"region": "west"}); err != nil {
		t.Fatal(err)
	}
	if changed, err := w.PollOnce(ctx); changed || !errors.Is(err, failed) || w.AppliedRevision() != 1 || len(reported) != 1 || reported[0] != failed {
		t.Fatalf("failed callback: changed=%v, err=%v, reported=%v", changed, err, reported)
	}
	old, _ := w.Snapshot()
	checkRegistrySnapshot(t, old, 1, "north", "")
	poll(2, "west", "")
	if _, err := s.FenceNodeIncarnation(ctx, "node", "boot-1"); err != nil {
		t.Fatal(err)
	}
	poll(3, "west", "boot-1")
	if err := s.RemoveNode(ctx, "node", 3); err != nil {
		t.Fatal(err)
	}
	poll(4, "", "boot-1")
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if changed, err := w.PollOnce(canceled); changed || !errors.Is(err, context.Canceled) || len(reported) != 2 || !errors.Is(reported[1], context.Canceled) {
		t.Fatalf("canceled poll: %v, %v, reported=%v", changed, err, reported)
	}
	if stats := w.Stats(); stats != (NodeDirectoryWatcherStats{Polls: 7, Applied: 4, Skipped: 1, Errors: 2}) || calls != 5 {
		t.Fatalf("stats=%+v, callbacks=%d", stats, calls)
	}

	// Hold the ticker callback until cancellation. Stop must join it, even
	// while a manual poll is waiting for the same revision.
	live := NewInMemoryNodeRegistry()
	updates := make(chan uint64, 2)
	finished := make(chan struct{})
	bg, err := NewNodeDirectoryWatcher(NodeDirectoryWatcherConfig{
		Store: live, PollInterval: time.Millisecond,
		OnUpdate: func(ctx context.Context, snap NodeDirectorySnapshot) error {
			updates <- snap.Revision
			if snap.Revision == 1 {
				<-ctx.Done()
				close(finished)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	bg.Stop()
	loopCtx, stopLoop := context.WithTimeout(ctx, 5*time.Second)
	defer stopLoop()
	bg.Start(loopCtx)
	bg.Start(loopCtx)
	defer bg.Stop()
	await := func(want uint64) {
		t.Helper()
		select {
		case got := <-updates:
			if got != want {
				t.Fatalf("background revision %d, want %d", got, want)
			}
		case <-loopCtx.Done():
			t.Fatal("background update timed out")
		}
	}
	await(0)
	if _, err := live.RegisterNode(ctx, registryTestNode("node")); err != nil {
		t.Fatal(err)
	}
	await(1)
	var group sync.WaitGroup
	group.Go(func() {
		if changed, err := bg.PollOnce(loopCtx); changed || err != nil {
			t.Errorf("concurrent manual poll: %v, %v", changed, err)
		}
	})
	for range 8 {
		group.Go(func() {
			bg.Stop()
			select {
			case <-finished:
			default:
				t.Error("Stop returned during callback")
			}
		})
	}
	group.Wait()
	if bg.AppliedRevision() != 1 || bg.Stats().Applied != 2 {
		t.Fatalf("background stats: %+v", bg.Stats())
	}
}

func TestNodeDirectoryWatcherPostgresMultiControllerSync(t *testing.T) {
	cfg := testpg.New(t)
	a := openRegistryController(t, cfg, nil)
	ctx := t.Context()
	var watchers []*NodeDirectoryWatcher
	for range 2 { // independent controller and gateway pools
		w, err := NewNodeDirectoryWatcher(NodeDirectoryWatcherConfig{Store: openRegistryController(t, cfg, nil)})
		if err != nil {
			t.Fatal(err)
		}
		watchers = append(watchers, w)
	}
	propagate := func(rev uint64, region, fence string) {
		t.Helper()
		for i, w := range watchers {
			if changed, err := w.PollOnce(ctx); !changed || err != nil {
				t.Fatalf("watcher %d poll: %v, %v", i, changed, err)
			}
			snap, ok := w.Snapshot()
			if !ok {
				t.Fatalf("watcher %d has no directory", i)
			}
			checkRegistrySnapshot(t, snap, rev, region, fence)
			if changed, err := w.PollOnce(ctx); changed || err != nil {
				t.Fatalf("watcher %d repeated revision %d: %v, %v", i, rev, changed, err)
			}
		}
	}
	propagate(0, "", "")
	if _, err := a.RegisterNode(ctx, registryTestNode("node")); err != nil {
		t.Fatal(err)
	}
	propagate(1, "north", "")
	if _, err := a.UpdateNodeLabels(ctx, "node", 1, map[string]string{"region": "east"}); err != nil {
		t.Fatal(err)
	}
	propagate(2, "east", "")
	if _, err := a.FenceNodeIncarnation(ctx, "node", "boot-1"); err != nil {
		t.Fatal(err)
	}
	propagate(3, "east", "boot-1")
	if err := a.RemoveNode(ctx, "node", 3); err != nil {
		t.Fatal(err)
	}
	propagate(4, "", "boot-1")
}

func TestNodeRegistryPostgresRetirementsRollbackAndSurviveReopen(t *testing.T) {
	cfg := testpg.New(t)
	ctx := t.Context()
	now := registryTestTime()
	clock := func() time.Time { return now }
	a := openRegistryController(t, cfg, clock)
	first, err := a.RegisterNode(ctx, registryTestNode("node"))
	if err != nil {
		t.Fatal(err)
	}
	blocker, err := a.RegisterNode(ctx, registryTestNode("blocker"))
	if err != nil {
		t.Fatal(err)
	}
	next := first
	next.Incarnation, next.Address = "boot-2", blocker.Address
	if _, err := a.RegisterNode(ctx, next); !errors.Is(err, ErrNodeRegistryConflict) {
		t.Fatalf("conflicting replacement: %v", err)
	}
	if nodes, recent, rev, err := a.ListNodeDirectory(ctx); err != nil || rev != 2 || len(nodes) != 2 ||
		nodes[1].Incarnation != first.Incarnation || len(recent) != 0 {
		t.Fatalf("failed replacement made a partial transition: %+v, %+v at %d (%v)", nodes, recent, rev, err)
	}
	if retired, err := a.IsIncarnationTombstoned(ctx, first.NodeID, first.Incarnation); err != nil || retired {
		t.Fatalf("failed replacement retired the live owner: %v, %v", retired, err)
	}
	// Hold a different controller between its node and tombstone queries.
	// A replacement committed during that interval must not mix generations.
	reading, release := make(chan struct{}), make(chan struct{})
	reader := openRegistryController(t, cfg, func() time.Time {
		close(reading)
		<-release
		return now
	})
	readResult := make(chan error, 1)
	go func() {
		nodes, recent, rev, err := reader.ListNodeDirectory(ctx)
		if err == nil && (rev != 2 || len(nodes) != 2 || nodes[1].Incarnation != first.Incarnation || len(recent) != 0) {
			err = fmt.Errorf("mixed directory generations: %+v, %+v at %d", nodes, recent, rev)
		}
		readResult <- err
	}()
	select {
	case <-reading:
	case err := <-readResult:
		t.Fatalf("directory read did not reach the tombstone query: %v", err)
	}
	next.Address = first.Address
	next, err = a.RegisterNode(ctx, next)
	close(release)
	if readErr := <-readResult; readErr != nil {
		t.Fatal(readErr)
	}
	if err != nil || next.Revision != 3 {
		t.Fatalf("replacement after rollback: %+v (%v)", next, err)
	}
	if err := a.RemoveNode(ctx, first.NodeID, first.Revision); !errors.Is(err, ErrNodeRegistryConflict) {
		t.Fatalf("stale delete did not conflict: %v", err)
	}
	now = now.Add(time.Second)
	if err := a.RemoveNode(ctx, next.NodeID, next.Revision); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}

	b := openRegistryController(t, cfg, clock)
	nodes, recent, rev, err := b.ListNodeDirectory(ctx)
	if err != nil || rev != 4 || len(nodes) != 1 || nodes[0].NodeID != blocker.NodeID ||
		!slices.Equal(recent, []NodeFenceTombstone{
			{next.NodeID, next.Incarnation, now.UTC()},
			{first.NodeID, first.Incarnation, registryTestTime().UTC()},
		}) {
		t.Fatalf("retirements lost or misordered after reopen: %+v, %+v at %d (%v)", nodes, recent, rev, err)
	}
	now = now.Add(recentTombstoneWindow + time.Microsecond)
	if _, recent, rev, err := b.ListNodeDirectory(ctx); err != nil || rev != 4 || len(recent) != 0 {
		t.Fatalf("recent projection retained expired evidence: %+v at %d (%v)", recent, rev, err)
	}
	for _, n := range []RegisteredNode{first, next} {
		if retired, err := b.IsIncarnationTombstoned(ctx, n.NodeID, n.Incarnation); err != nil || !retired {
			t.Fatalf("aged incarnation %s lost exact evidence: %v, %v", n.Incarnation, retired, err)
		}
		n.Revision = 0
		if _, err := b.RegisterNode(ctx, n); !errors.Is(err, ErrNodeRegistryConflict) {
			t.Fatalf("aged incarnation %s reused: %v", n.Incarnation, err)
		}
	}
	// Populate more recent evidence than a single wire projection may carry.
	if _, err := b.db.ExecContext(ctx, `INSERT INTO `+b.tombstoneTable+` (node_id, incarnation, fenced_at)
		SELECT 'bulk', 'boot-' || n, $1::timestamptz + (n * INTERVAL '1 second') FROM generate_series(1, $2::int) AS n`,
		now.UTC(), recentTombstoneLimit+1); err != nil {
		t.Fatal(err)
	}
	assertBoundedTombstones(t, b)
}

func TestNodeRegistryMemoryBoundsRecentTombstones(t *testing.T) {
	now := registryTestTime()
	s := &InMemoryNodeRegistry{Now: func() time.Time { return now }}
	n := registryTestNode("bulk")
	for i := 1; i <= recentTombstoneLimit+1; i++ {
		n.Incarnation = fmt.Sprintf("boot-%d", i)
		row, err := s.RegisterNode(t.Context(), n)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.RemoveNode(t.Context(), row.NodeID, row.Revision); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Second)
	}
	assertBoundedTombstones(t, s)
}

func assertBoundedTombstones(t *testing.T, s NodeRegistryStore) {
	t.Helper()
	_, recent, _, err := s.ListNodeDirectory(t.Context())
	if err != nil || len(recent) != recentTombstoneLimit {
		t.Fatalf("recent projection = %d entries (%v)", len(recent), err)
	}
	for i, entry := range recent {
		if want := fmt.Sprintf("boot-%d", recentTombstoneLimit+1-i); entry.NodeID != "bulk" || entry.Incarnation != want {
			t.Fatalf("entry %d = %+v, want %s in newest-first order", i, entry, want)
		}
	}
	if retired, err := s.IsIncarnationTombstoned(t.Context(), "bulk", "boot-1"); err != nil || !retired {
		t.Fatalf("truncated entry lost exact evidence: %v, %v", retired, err)
	}
	if retired, err := s.IsIncarnationTombstoned(t.Context(), "other", "boot-1"); err != nil || retired {
		t.Fatalf("lookup was not keyed by node ID: %v, %v", retired, err)
	}
}

func TestNodeDirectoryWatcherAgesTombstonesWithoutMutationAndTracksFreshness(t *testing.T) {
	ctx := t.Context()
	now := registryTestTime()
	s := &InMemoryNodeRegistry{Now: func() time.Time { return now }}
	var calls int
	w, err := NewNodeDirectoryWatcher(NodeDirectoryWatcherConfig{Store: s, OnUpdate: func(_ context.Context, snap NodeDirectorySnapshot) error {
		calls++
		if len(snap.RecentTombstones) != 0 {
			// A callback cannot erase current projection evidence.
			snap.RecentTombstones[0].Incarnation = "modified"
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !w.stale(time.Now()) {
		t.Fatal("never-polled directory is fresh")
	}
	first, err := s.RegisterNode(ctx, registryTestNode("node"))
	if err != nil {
		t.Fatal(err)
	}
	first.Incarnation = "boot-2"
	second, err := s.RegisterNode(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	poll := func() NodeDirectorySnapshot {
		t.Helper()
		if changed, err := w.PollOnce(ctx); err != nil || !changed {
			t.Fatalf("directory did not change: %v, %v", changed, err)
		}
		snap, _ := w.Snapshot()
		return snap
	}
	snap := poll()
	if len(snap.RecentTombstones) != 1 || snap.RecentTombstones[0].Incarnation != "boot-1" || len(snap.FencedIncarnations) != 0 ||
		len(snap.GatewayNodes) != 1 || snap.GatewayNodes[0].Incarnation != second.Incarnation {
		t.Fatalf("retired owner overrode active owner: %+v", snap)
	}
	now = now.Add(time.Second)
	fenced, err := s.FenceNodeIncarnation(ctx, second.NodeID, second.Incarnation)
	if err != nil {
		t.Fatal(err)
	}
	if snap := poll(); snap.FencedIncarnations[second.NodeID] != second.Incarnation || len(snap.GatewayNodes) != 0 {
		t.Fatalf("retired owner overrode the active fence: %+v", snap)
	}
	if err := s.RemoveNode(ctx, fenced.NodeID, fenced.Revision); err != nil {
		t.Fatal(err)
	}
	snap = poll()
	if len(snap.RecentTombstones) != 2 || snap.RecentTombstones[0].Incarnation != second.Incarnation || snap.FencedIncarnations[second.NodeID] != second.Incarnation {
		t.Fatalf("latest retirement missing from projection: %+v", snap)
	}
	snap.RecentTombstones[0].Incarnation = "modified"
	if snapshot, _ := w.Snapshot(); snapshot.RecentTombstones[0].Incarnation != second.Incarnation {
		t.Fatal("snapshot reader mutated published retirement")
	}
	now = now.Add(recentTombstoneWindow)
	rev := snap.Revision
	snap = poll()
	if snap.Revision != rev || len(snap.RecentTombstones) != 1 || snap.FencedIncarnations[second.NodeID] != second.Incarnation {
		t.Fatalf("projection did not age at the existing revision: %+v", snap)
	}
	now = now.Add(time.Nanosecond)
	snap = poll()
	if snap.Revision != rev || len(snap.RecentTombstones)+len(snap.FencedIncarnations) != 0 || calls != 3 {
		t.Fatalf("expiry re-delivered the active directory or left a fence: %+v (%d deliveries)", snap, calls)
	}
	old := time.Now().Add(-time.Minute)
	w.lastSuccess.Store(&old)
	if !w.stale(time.Now()) {
		t.Fatal("outdated successful poll is still fresh")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := w.PollOnce(canceled); !errors.Is(err, context.Canceled) || !w.stale(time.Now()) {
		t.Fatalf("failed poll refreshed authority: %v", err)
	}
	if changed, err := w.PollOnce(ctx); err != nil || changed || w.stale(time.Now()) {
		t.Fatalf("successful no-op poll did not refresh authority: %v, %v", changed, err)
	}
}
