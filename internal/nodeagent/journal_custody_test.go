package nodeagent

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/sharedfs"
	"github.com/cwj2001/cellglen/internal/worker"
)

func storedCustody(t *testing.T, j *journal) journalCustody {
	t.Helper()
	var raw []byte
	mustOK(t, j.db.QueryRow("SELECT config FROM identity WHERE id=1").Scan(&raw))
	var got journalCustody
	mustOK(t, json.Unmarshal(raw, &got))
	return got
}

func TestJournalV091WorkerIdentityUpgrade(t *testing.T) {
	// Historical journalCustody wire bytes, not produced by the current
	// encoder. Substitute only the two machine-local values for the live
	// fixture's resource pool and private worker directory.
	const prefix = `{"ID":"node-a","Cluster":"cluster-a","Pool":"pool","Template":"fixed-template","Controller":"controller","Worker":{"firecracker":"","kernel":"","helper":"","home":"/worker","cpuCount":1,"memoryMB":64,"diskSizeMB":256,"operationTimeoutSeconds":3`
	const suffix = `},"PortMin":20000,"PortMax":20000}`
	for _, tc := range []struct{ name, raw string }{
		{"omitted", prefix + suffix},
		{"empty", prefix + `,"sharedMemfd":""` + suffix},
		{"off", prefix + `,"sharedMemfd":"off"` + suffix},
		{"auto", prefix + `,"sharedMemfd":"auto"` + suffix},
		{"on", prefix + `,"sharedMemfd":"on"` + suffix},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			h := peerAdmissionHarness(t)
			a := openPeerAgent(t, h)
			q := createIntentRequest(h)
			before, err := a.Create(ctx, q)
			mustOK(t, err)
			snap, err := a.Capture(ctx, before.ID, "retained")
			mustOK(t, err)
			inc := a.Incarnation()
			machine := strings.NewReplacer(`"pool"`, `"`+h.resources.Identity()+`"`, `"/worker"`, `"`+h.cfg.Worker.Home+`"`)
			legacy := machine.Replace(tc.raw)
			_, err = a.journal.db.Exec("UPDATE identity SET config=? WHERE id=1", legacy)
			mustOK(t, err)
			// An intent lookup must work even before the canonical rewrite.
			lookupCreateResult(t, a, q, true, "accepted", "ready")
			h.stop()

			if tc.name == "auto" {
				// A direct-peer upgrade defers the entire rewrite until the
				// engine and outstanding allocations have been checked.
				h.cfg.PortMax++
				j, err := openJournal(h.cfg, h.resources.Identity())
				mustOK(t, err)
				if j.pendingPortCustody != legacy {
					t.Fatal("port change lost the original custody pin")
				}
				pending := Agent{cfg: h.cfg, resources: h.resources, journal: j, routeTag: a.routeTag, directPeer: a.directPeer, reservedPorts: a.reservedPorts}
				got := pending.createResultLocked(CreateResultRequest{ID: q.ID, OperationID: q.OperationID, Expected: &q})
				if got.CreateResult == nil || got.CreateResult.State != "ready" {
					t.Fatal("pending port change hid the retained intent")
				}
				_, err = j.db.Exec("UPDATE identity SET config=? WHERE id=1", machine.Replace(prefix+suffix))
				mustOK(t, err)
				got = pending.createResultLocked(CreateResultRequest{ID: q.ID, OperationID: q.OperationID})
				if got.CreateResult == nil || got.CreateResult.Code != "journal_unavailable" {
					t.Fatal("lookup accepted a replaced pending declaration")
				}
				_, err = j.db.Exec("UPDATE identity SET config=? WHERE id=1", legacy)
				mustOK(t, err)
				mustOK(t, j.close())
			}

			a = openPeerAgent(t, h)
			var stored string
			mustOK(t, a.journal.db.QueryRow("SELECT config FROM identity WHERE id=1").Scan(&stored))
			want := machine.Replace(prefix + suffix)
			if tc.name == "auto" {
				want = strings.Replace(want, `"PortMax":20000`, `"PortMax":20001`, 1)
			}
			if stored != want || a.Incarnation() != inc {
				t.Fatalf("upgrade did not preserve ownership and rewrite canonical custody: %s", stored)
			}
			out := lookupCreateResult(t, a, q, true, "accepted", "ready")
			retained, err := a.Snapshot(ctx, snap.ID)
			mustOK(t, err)
			if out.Instance == nil || out.Instance.Owner != before.Owner || out.Instance.AccessToken != before.AccessToken ||
				retained.EngineRef != snap.EngineRef || retained.SourceID != before.ID || h.engine.starts != 1 || h.engine.captures != 1 {
				t.Fatal("upgrade lost or reran a retained instance, snapshot or intent")
			}
		})
	}
}

func TestJournalV091RejectsAmbiguousAndUnknownCustody(t *testing.T) {
	for _, raw := range []string{
		`null`, `  null `, `{"Clu\u017fter":"other","Cluster":"cluster"}`,
		`{"Worker":{"ba\u017feStoreDir":"/other","baseStoreDir":"/base"}}`,
		`{"Worker":{"di\u017fkSizeMB":128}}`,
		`{"Worker":{"sharedMemfd":null}}`, `{"Worker":{"sharedMemfd":true}}`, `{"Worker":{"sharedMemfd":1}}`,
		`{"Worker":{"sharedMemfd":"enabled"}}`, `{"Worker":{"sharedMemfd":"OFF"}}`,
		`{"Worker":{"sharedMemfd":"off","sharedMemfd":"on"}}`, `{"Worker":{"sharedMemfd":"off","shared\u004demfd":"off"}}`,
		`{"Worker":{"sharedMemfd":"off","SharedMemfd":"off"}}`, `{"Worker":{"SharedMemfd":"on"}}`,
		`{"worker":{"sharedMemfd":"on"}}`, `{"Worker":{},"Worker":{"sharedMemfd":"off"}}`, `{"worker":{},"Worker":{}}`,
		`{"Worker":{"cpuCount":1,"CPUCount":1}}`, `{"Worker":{"balloon":{"sharedMemfd":"off"}}}`,
		`{"Worker":{"sharedMemfd":"off","unknown":0}}`, `{"Worker":{},"sharedMemfd":"off"}`, `{"Worker":{},"unknown":0}`,
		`{"Worker":{}} {}`,
	} {
		if decodeJournalCustody([]byte(raw), new(journalCustody)) {
			t.Errorf("accepted ambiguous or nonhistorical identity %s", raw)
		}
	}
}

func TestJournalDayTwoRestartAndLiveTamper(t *testing.T) {
	h := peerAdmissionHarness(t)
	a := openPeerAgent(t, h)
	q := createIntentRequest(h)
	before, err := a.Create(t.Context(), q)
	mustOK(t, err)
	inc := a.Incarnation()
	h.stop()
	h.cfg.Worker.OperationTimeoutSeconds++
	h.cfg.Worker.Balloon = &worker.FCBalloonConfig{AmountMiB: 8}
	h.cfg.Worker.SharedFS = &sharedfs.Config{Enabled: true, Exports: []sharedfs.ExportConfig{sharedfs.DefaultExportConfig("docs", t.TempDir())}}
	h.cfg.Worker.MemBackend = "auto"
	h.engine.cfg = h.cfg.Worker
	h.cfg.PortMin, h.cfg.PortMax, h.cfg.HTTPPorts = 25000, 25015, []int{8080}
	a = openPeerAgent(t, h)
	if a.Incarnation() != inc || !reflect.DeepEqual(storedCustody(t, a.journal), journalCustodyFor(h.cfg, h.resources.Identity())) {
		t.Fatal("day-2 restart lost owner or failed to commit the new declaration")
	}
	out := lookupCreateResult(t, a, q, true, "accepted", "ready")
	if out.Instance == nil || out.Instance.Owner != before.Owner || out.Instance.AccessToken != before.AccessToken || !out.Instance.ExpiresAt.Equal(before.ExpiresAt) || h.engine.starts != 1 {
		t.Fatal("mutable changes replaced or replayed a live binding")
	}
	_, err = a.journal.db.Exec(`UPDATE identity SET config=json_set(config,'$.Worker.memBackend','file')`)
	mustOK(t, err)
	if got := lookupCreateResult(t, a, q, true, "accepted", "unknown"); got.Code != "journal_unavailable" {
		t.Fatalf("live custody tamper was not detected: %s", got.Code)
	}
}

func TestJournalDayTwoHostPortsStayPinned(t *testing.T) {
	h := portSetHarness(t, 6)
	q := createIntentRequest(h)
	_, err := h.agent.Create(t.Context(), q)
	mustOK(t, err)
	inc, old := h.agent.Incarnation(), storedCustody(t, h.agent.journal)
	h.stop()
	h.cfg.Worker.OperationTimeoutSeconds++
	h.engine.cfg = h.cfg.Worker
	h.cfg.PortMin++
	for _, engine := range []worker.Engine{h.engine, admissionPeerEngine{h.engine}} {
		if a, err := New(h.cfg, engine, h.resources); err == nil {
			a.Close()
			t.Fatal("abandoned a retained host port allocation")
		}
	}
	h.cfg.PortMin--
	h.cfg.PortMax++
	if a, err := New(h.cfg, h.engine, h.resources); err == nil {
		a.Close()
		t.Fatal("host pool accepted a port range change")
	}
	h.cfg.PortMax--
	h.start()
	old.Worker.OperationTimeoutSeconds++
	if h.agent.Incarnation() != inc || !reflect.DeepEqual(storedCustody(t, h.agent.journal), old) || allocationRows(t, h.agent) != 3 {
		t.Fatal("host pool failed to retain the allocation across tuning")
	}
	lookupCreateResult(t, h.agent, q, true, "accepted", "ready")
}

func TestJournalWorkloadPidsMaxCustody(t *testing.T) {
	c := Config{StateDir: filepath.Join(t.TempDir(), "journal"), Worker: worker.Config{WorkloadPidsMax: 32}}
	j, err := openJournal(c, "pool")
	mustOK(t, err)
	inc := j.incarnation
	var compatibleWire string
	mustOK(t, j.db.QueryRow("SELECT config FROM identity WHERE id=1").Scan(&compatibleWire))
	if strings.Contains(compatibleWire, `"workloadPidsMax"`) {
		t.Error("the journal emitted a field unknown to the v0.9.8 strict custody decoder")
	}

	// Even a declaration containing the tuning field cannot pin the limit.
	_, err = j.db.Exec(`UPDATE identity SET config=json_set(config,'$.Worker.workloadPidsMax',32) WHERE id=1`)
	mustOK(t, err)
	mustOK(t, j.close())
	for _, limit := range []int{64, 0} {
		c.Worker.WorkloadPidsMax = limit
		j, err := openJournal(c, "pool")
		mustOK(t, err)
		var wire string
		mustOK(t, j.db.QueryRow("SELECT config FROM identity WHERE id=1").Scan(&wire))
		if j.incarnation != inc || wire != compatibleWire {
			t.Errorf("changing workloadPidsMax to %d changed ownership or downgrade-compatible custody", limit)
		}
		mustOK(t, j.close())
	}
}

func TestJournalImmutableProfileAndLegacyConfig(t *testing.T) {
	c := Config{StateDir: filepath.Join(t.TempDir(), "journal"), ID: "node", ClusterID: "cluster", TemplateID: "base", ControllerIdentity: "ctrl", PortMin: 2000, PortMax: 2001,
		Worker: worker.Config{Home: "/home/node", Kernel: "/kernel", Firecracker: "/fc", Helper: "/helper", BaseStoreDir: "/base", TemplateDir: "/tpl", CPUCount: 1, MemoryMB: 256, DiskSizeMB: 128, OperationTimeoutSeconds: 5}}
	j, err := openJournal(c, "pool")
	mustOK(t, err)
	inc := j.incarnation
	// Literal v0.7.0 row, without memBackend or the explicit runtimeCPU root.
	const legacy = `{"ID":"node","Cluster":"cluster","Pool":"pool","Template":"base","Controller":"ctrl","Worker":{"firecracker":"/fc","kernel":"/kernel","helper":"/helper","templateDir":"/tpl","baseStoreDir":"/base","home":"/home/node","cpuCount":1,"memoryMB":256,"diskSizeMB":128,"operationTimeoutSeconds":5},"PortMin":2000,"PortMax":2001}`
	_, err = j.db.Exec("UPDATE identity SET config=?", legacy)
	mustOK(t, err)
	mustOK(t, j.close())
	c.Worker.MemBackend = "file"
	c.NodeResources.RuntimeCPU = &worker.RuntimeCPUConfig{Root: "/cgroup"}
	j, err = openJournal(c, "pool")
	mustOK(t, err)
	want := journalCustodyFor(c, "pool")
	if j.incarnation != inc || !reflect.DeepEqual(storedCustody(t, j), want) {
		t.Fatal("legacy row was not upgraded in place")
	}
	mustOK(t, j.close())
	for _, change := range []func(*Config){
		func(c *Config) { c.ID = "other" }, func(c *Config) { c.ClusterID = "other" },
		func(c *Config) { c.ControllerIdentity = "other" }, func(c *Config) { c.TemplateID = "other" },
		func(c *Config) { c.Worker.Firecracker = "/other" }, func(c *Config) { c.Worker.Kernel = "/other" },
		func(c *Config) { c.Worker.Helper = "/other" }, func(c *Config) { c.Worker.Home = "/other" },
		func(c *Config) { c.Worker.TemplateDir = "/other" }, func(c *Config) { c.Worker.BaseStoreDir = "/other" },
		func(c *Config) { c.Worker.CPUCount++ }, func(c *Config) { c.Worker.MemoryMB++ }, func(c *Config) { c.Worker.DiskSizeMB++ },
		func(c *Config) { c.NodeResources.RuntimeCPU = &worker.RuntimeCPUConfig{Root: "/other"} },
	} {
		bad := c
		change(&bad)
		bad.Worker.OperationTimeoutSeconds++
		if j, err := openJournal(bad, "pool"); err == nil {
			j.close()
			t.Fatal("mutable update hid a different execution identity")
		}
	}
	if j, err := openJournal(c, "other"); err == nil {
		j.close()
		t.Fatal("journal accepted a different physical pool")
	}
	j, err = openJournal(c, "pool")
	mustOK(t, err)
	defer j.close()
	if j.incarnation != inc || !reflect.DeepEqual(storedCustody(t, j), want) {
		t.Fatal("refusal changed journal identity")
	}
}

func TestJournalCatalogChangesRespectInstanceAndForkPins(t *testing.T) {
	c := Config{StateDir: filepath.Join(t.TempDir(), "journal"), Worker: worker.Config{Templates: []worker.TemplateConfig{
		{ID: "live", Dir: "/live"}, {ID: "snapshot", Dir: "/snapshot"}, {ID: "unused", Dir: "/unused"},
	}}}
	j, err := openJournal(c, "pool")
	mustOK(t, err)
	inc := j.incarnation
	_, err = j.db.Exec(`INSERT INTO bindings(id,kind,payload,phase) VALUES
		('a','instance','{"templateId":"live"}','queued'), ('b','snapshot','{}','ready'), ('c','instance','{"templateId":"unused"}','removed');
		INSERT INTO forks(id,payload) VALUES('b','{"source":{"templateId":"snapshot"}}')`)
	mustOK(t, err)
	mustOK(t, j.close())
	c.Worker.Templates[2].Dir = "/updated"
	c.Worker.Templates = append(c.Worker.Templates, worker.TemplateConfig{ID: "added", Dir: "/added"})
	j, err = openJournal(c, "pool")
	mustOK(t, err)
	if j.incarnation != inc || !reflect.DeepEqual(storedCustody(t, j), journalCustodyFor(c, "pool")) {
		t.Fatal("catalog addition or unused update changed ownership or was not saved")
	}
	mustOK(t, j.close())
	for _, index := range []int{0, 1} {
		bad := c
		bad.Worker.Templates = slices.Clone(c.Worker.Templates)
		bad.Worker.Templates[index].MemoryMB++
		if j, err := openJournal(bad, "pool"); err == nil {
			j.close()
			t.Fatalf("changed bound template %d", index)
		}
		bad.Worker.Templates = slices.Delete(bad.Worker.Templates, index, index+1)
		if j, err := openJournal(bad, "pool"); err == nil {
			j.close()
			t.Fatalf("removed bound template %d", index)
		}
	}
}
