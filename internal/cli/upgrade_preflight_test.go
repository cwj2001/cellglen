package cli

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/testpg"
)

func TestUpgradePreflight(t *testing.T) {
	for _, tc := range []struct {
		name, queued, node, registry, backlog, detail string
		version, exit                                 int
	}{
		{name: "clean", version: 8},
		{name: "queued on subsequent page", queued: "queued", version: 8, exit: 4, detail: "1 queued or starting sandboxes"},
		{name: "starting on subsequent page", queued: "starting", version: 8, exit: 4, detail: "1 queued or starting sandboxes"},
		{name: "stale and registry fenced", node: `{"id":"nd","leaseFresh":false}`, registry: `{"revision":9,"nodes":[{"nodeId":"nd","fencedIncarnation":"old"}]}`, version: 8, exit: 4, detail: "has a fenced incarnation"},
		{name: "pending policy", node: `{"id":"nd","leaseFresh":true,"pendingPolicy":true}`, version: 8, exit: 4, detail: "has unfinished policy actions"},
		{name: "node degraded", node: `{"id":"nd","leaseFresh":true,"conditions":[{"type":"StorageUnreachable","status":"True"}]}`, version: 8, exit: 4, detail: "reports StorageUnreachable"},
		{name: "unsettled backlog on subsequent page", backlog: `{"availability":"available","backlog":[{"source":"operations","phase":"pending"}]}`, version: 8, exit: 4, detail: "has 2 unsettled backlog entries"},
		{name: "future sqlite journal", version: 99, exit: 4, detail: "user_version 99 is unsupported"},
		{name: "version zero journal", version: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.ContentLength != 0 {
					t.Errorf("non-read-only request: %s %s", r.Method, r.URL.Path)
				}
				role := strings.HasPrefix(r.URL.Path, "/internal/")
				if role && (len(r.TLS.VerifiedChains) == 0 || r.Header.Get("X-API-KEY") != "") ||
					!role && (len(r.TLS.PeerCertificates) != 0 || r.Header.Get("X-API-KEY") != "ops-management-secret") {
					t.Errorf("did not isolate management and role credentials for %s", r.URL.Path)
				}
				switch r.URL.Path {
				case "/v2/sandboxes":
					if r.URL.Query().Get("state") != "queued,starting" || r.URL.Query().Get("limit") == "" {
						t.Error("missing async state filter or page limit")
					}
					if r.URL.Query().Get("nextToken") == "" {
						w.Header().Set("X-Next-Token", "page+2@")
						io.WriteString(w, `[]`)
						return
					}
					if r.URL.Query().Get("nextToken") != "page+2@" {
						t.Error("sandbox pagination token lost")
					}
					if tc.queued == "" {
						io.WriteString(w, `[]`)
					} else {
						fmt.Fprintf(w, `[{"sandboxID":"sb","state":%q}]`, tc.queued)
					}
				case "/internal/nodes":
					node := tc.node
					if node == "" {
						node = `{"id":"nd","leaseFresh":true}`
					}
					fmt.Fprint(w, "[", node, "]")
				case "/internal/nodes/registry":
					if tc.registry == "" {
						http.NotFound(w, r)
					} else {
						io.WriteString(w, tc.registry)
					}
				case "/v1/diagnostics/nodes/nd/backlog":
					if tc.backlog == "" {
						io.WriteString(w, `{"availability":"available","backlog":null}`)
					} else if r.URL.Query().Get("cursor") == "" {
						io.WriteString(w, `{"availability":"available","backlog":[{"source":"operations"}],"truncated":true,"nextCursor":"page+2@"}`)
					} else {
						if r.URL.Query().Get("cursor") != "page+2@" {
							t.Error("backlog cursor lost")
						}
						io.WriteString(w, tc.backlog)
					}
				default:
					t.Errorf("unexpected path: %s", r.URL.Path)
					http.NotFound(w, r)
				}
			})
			dir := filepath.Join(h.dir, "deployment")
			createUpgradeSQLiteDeployment(t, dir, tc.version, false)
			before := snapshotUpgradeFiles(t, h.dir)
			exit, env, diag := h.runJSON("upgrade", "preflight", "--dir", dir, "--url", h.server.URL)
			b, _ := json.Marshal(env)
			text := string(b)
			if exit != tc.exit || env["command"] != upgradePreflightCommand || !strings.Contains(text, fmt.Sprintf(`"ready":%t`, tc.exit == 0)) ||
				!strings.Contains(text, tc.detail) || tc.exit == 4 && !strings.Contains(text, `"code":"upgrade_blocked"`) || diag != "" {
				t.Fatalf("exit=%d, env=%s, diag=%q", exit, text, diag)
			}
			if tc.name == "stale and registry fenced" && !strings.Contains(text, "has a stale lease") {
				t.Fatalf("stale lease not detected: %s", text)
			}
			assertUpgradeFilesUnchanged(t, h.dir, before)
		})
	}
}

func TestUpgradePreflightLegacySandboxList(t *testing.T) {
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/sandboxes":
			switch r.URL.Query().Get("state") {
			case "queued,starting":
				http.Error(w, "invalid state filter", http.StatusBadRequest)
			case "":
				io.WriteString(w, `[{"state":"running"}]`)
			default:
				t.Error("unexpected sandbox state filter")
				w.WriteHeader(http.StatusBadRequest)
			}
		case "/internal/nodes":
			io.WriteString(w, `[{"id":"legacy","leaseFresh":true}]`)
		case "/internal/nodes/registry":
			http.NotFound(w, r)
		case "/v1/diagnostics/nodes/legacy/backlog":
			io.WriteString(w, `{"availability":"available","backlog":[{"source":"operations","phase":"queued"}]}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	exit, env, _ := h.runJSON("upgrade", "preflight")
	out, _ := json.Marshal(env)
	if exit != 4 || !bytes.Contains(out, []byte("has 1 unsettled backlog entries")) {
		t.Fatalf("legacy sandbox list lost queued work: exit=%d out=%s", exit, out)
	}
}

func TestUpgradePreflightInvalidConfig(t *testing.T) {
	dir := t.TempDir()
	setUpgradeNoProfile(t, dir)
	for _, tc := range []struct {
		args []string
		code string
	}{
		{nil, "invalid_arguments"},
		{[]string{"--dir", ""}, "invalid_arguments"},
		{[]string{"--url", "https://username:secret@host.example/"}, "invalid_arguments"},
		{[]string{"--dir", dir}, "invalid_init_config"},
		{[]string{"--config", filepath.Join(dir, "missing")}, "invalid_profile"},
	} {
		var out, diag bytes.Buffer
		exit := Run(t.Context(), append([]string{"upgrade", "preflight", "-o", "json"}, tc.args...), nil, &out, &diag)
		if exit != 2 || !strings.Contains(out.String(), `"`+tc.code+`"`) || strings.Contains(out.String()+diag.String(), "secret") {
			t.Fatalf("exit=%d out=%s diag=%s", exit, &out, &diag)
		}
	}
}

func TestUpgradePreflightOffline(t *testing.T) {
	root := t.TempDir()
	setUpgradeNoProfile(t, root)
	// Even an explicitly configured but unusable profile must not prevent
	// inspection of a stopped deployment.
	t.Setenv("CELLGLEN_CONFIG", filepath.Join(root, "missing-profile.json"))
	dir := filepath.Join(root, "deploy")
	createUpgradeSQLiteDeployment(t, dir, 8, false)

	var out, diag bytes.Buffer
	if exit := Run(t.Context(), []string{"upgrade", "preflight", "--offline", "--dir", dir, "-o", "json"}, nil, &out, &diag); exit != 0 {
		t.Fatalf("offline inspection: exit=%d out=%s diag=%s", exit, &out, &diag)
	}
	var result struct{ Data upgradeReport }
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || !result.Data.Ready {
		t.Fatalf("offline report did not show readiness: %s", &out)
	}
	status := make(map[string]string)
	for _, check := range result.Data.Checks {
		status[check.Name] = check.Status
	}
	if status["async_202_queue"] != "skipped" || status["node_custody_and_fences"] != "skipped" || status["persisted_schema_compatibility"] != "pass" {
		t.Fatalf("offline report did not skip remote checks and inspect persisted schema: %s", &out)
	}

	for _, tc := range []struct {
		name, hint string
		args       []string
	}{
		{"requires dir", "--offline requires --dir", nil},
		{"rejects url", "--offline cannot be used with --url", []string{"--dir", dir, "--url", "https://controller.example"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diag bytes.Buffer
			args := append([]string{"upgrade", "preflight", "--offline"}, tc.args...)
			if exit := Run(t.Context(), args, nil, &out, &diag); exit != 2 || !strings.Contains(diag.String(), tc.hint) {
				t.Fatalf("exit=%d out=%s diag=%s", exit, &out, &diag)
			}
		})
	}
}

func TestUpgradePreflightOfflinePostgres(t *testing.T) {
	for _, name := range []string{"missing DSN", "reachable PostgreSQL endpoint"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			setUpgradeNoProfile(t, dir)
			dsn := filepath.Join(dir, "postgres.dsn")
			var listener *net.TCPListener
			if name == "reachable PostgreSQL endpoint" {
				var err error
				listener, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				writeUpgradeFile(t, dsn, []byte("postgres://user@"+listener.Addr().String()+"/db?sslmode=disable&connect_timeout=1"))
			}
			writeUpgradeFile(t, filepath.Join(dir, "config", "controller.json"), []byte(fmt.Sprintf(`{"postgresDsnFile":%q}`, dsn)))

			var out, diag bytes.Buffer
			exit := Run(t.Context(), []string{"upgrade", "preflight", "--offline", "--dir", dir, "-o", "json"}, nil, &out, &diag)
			if listener != nil {
				if err := listener.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
					t.Fatal(err)
				}
				conn, err := listener.AcceptTCP()
				if err == nil {
					conn.Close()
					t.Fatal("offline preflight connected to PostgreSQL")
				}
				if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
					t.Fatalf("checking for a PostgreSQL connection: %v", err)
				}
			}

			var result struct{ Data upgradeReport }
			if err := json.Unmarshal(out.Bytes(), &result); err != nil || exit != 0 || !result.Data.Ready || result.Data.Role != "controller" {
				t.Fatalf("offline preflight: exit=%d out=%s diag=%s", exit, &out, &diag)
			}
			for _, check := range result.Data.Checks {
				if check.Name == "persisted_schema_compatibility" {
					if check.Status != "skipped" || !strings.Contains(strings.Join(check.Details, " "), "PostgreSQL inspection is unavailable in --offline mode") {
						t.Fatalf("missing PostgreSQL skip explanation: %+v", check)
					}
					return
				}
			}
			t.Fatalf("missing persisted schema check: %s", &out)
		})
	}
}

func TestUpgradePreflightExplainsAndPreservesLiveWAL(t *testing.T) {
	root := t.TempDir()
	setUpgradeNoProfile(t, root)
	var out, diag bytes.Buffer
	run := func(want int, args ...string) string {
		t.Helper()
		out.Reset()
		diag.Reset()
		if exit := Run(t.Context(), append([]string{"upgrade", "preflight"}, args...), nil, &out, &diag); exit != want {
			t.Fatalf("exit=%d, want %d: %s %s", exit, want, &out, &diag)
		}
		return out.String()
	}
	help := run(0, "--help")
	for _, phrase := range []string{"--dir", "--offline", "stop", "SQLite", "-wal", "read-only"} {
		if !strings.Contains(help, phrase) {
			t.Errorf("preflight help omits %q: %s", phrase, help)
		}
	}

	dir := filepath.Join(root, "deploy")
	agent := createUpgradeSQLiteDeployment(t, dir, 8, false)
	writer, err := sql.Open("sqlite3", agent)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.Exec("CREATE TABLE live_write(id INTEGER)"); err != nil {
		t.Fatal(err)
	}
	before := snapshotUpgradeFiles(t, dir)
	if info, err := os.Stat(agent + "-wal"); err != nil || info.Size() == 0 {
		t.Fatalf("fixture has no live WAL: %v", err)
	}
	if msg := run(4, "--dir", dir); !strings.Contains(msg, "stop its writer cleanly") {
		t.Fatalf("missing actionable blocker: %s", msg)
	}
	assertUpgradeFilesUnchanged(t, dir, before)
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	before = snapshotUpgradeFiles(t, dir)
	if msg := run(0, "--dir", dir); !strings.Contains(msg, "Ready: true") {
		t.Fatalf("clean shutdown did not resolve WAL blocker: %s", msg)
	}
	assertUpgradeFilesUnchanged(t, dir, before)
}

func TestUpgradePreflightSQLiteCustodyAndSidecars(t *testing.T) {
	for _, tc := range []struct{ name, detail string }{
		{"resident", "resources.sqlite has 1 resident custody blockers"},
		{"wal-without-shm", "agent.sqlite has recovery sidecar state"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			setUpgradeNoProfile(t, root)
			dir := filepath.Join(root, "deploy")
			agent := createUpgradeSQLiteDeployment(t, dir, 8, tc.name == "resident")
			if tc.name == "wal-without-shm" {
				// Produce a real committed WAL that carries a different version
				// from the main file, then copy only main/WAL as after a crash.
				writer, err := sql.Open("sqlite3", filepath.Join(root, "live.sqlite"))
				if err != nil {
					t.Fatal(err)
				}
				defer writer.Close()
				if _, err := writer.Exec(`PRAGMA journal_mode=WAL; PRAGMA user_version=8; PRAGMA wal_checkpoint(TRUNCATE); PRAGMA user_version=99`); err != nil {
					t.Fatal(err)
				}
				for _, suffix := range []string{"", "-wal"} {
					b, err := os.ReadFile(filepath.Join(root, "live.sqlite") + suffix)
					if err != nil {
						t.Fatal(err)
					}
					writeUpgradeFile(t, agent+suffix, b)
				}
			}
			before := snapshotUpgradeFiles(t, dir)
			var out, diag bytes.Buffer
			exit := Run(t.Context(), []string{"upgrade", "preflight", "--dir", dir, "-o", "table"}, nil, &out, &diag)
			if exit != 4 || !strings.Contains(out.String(), tc.detail) || !strings.Contains(out.String(), "Ready: false") || !strings.Contains(diag.String(), "upgrade_blocked") {
				t.Fatalf("exit=%d, out=%q, diag=%q", exit, &out, &diag)
			}
			assertUpgradeFilesUnchanged(t, dir, before)
		})
	}
}

func TestUpgradePreflightSQLiteNativeCustody(t *testing.T) {
	const metadata = `CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);`
	for _, tc := range []struct {
		name, schema, detail string
		exit                 int
	}{
		{name: "old-ledger", detail: `"ready":true`},
		{name: "unrelated-metadata", schema: metadata + `INSERT INTO metadata VALUES('identity', 'stored');`, detail: `"ready":true`},
		{name: "binding-only", schema: metadata + `INSERT INTO metadata VALUES('native_binding:sandbox', 'not decoded');`,
			detail: "resources.sqlite has retained native custody", exit: 4},
		{name: "owner-only-v2", schema: `ALTER TABLE policy ADD COLUMN version INTEGER NOT NULL DEFAULT 2;` +
			metadata + `INSERT INTO metadata VALUES('native_owner:physical', 'not decoded');`,
			detail: "resources.sqlite has retained native custody", exit: 4},
		{name: "unreadable-metadata", schema: `CREATE TABLE metadata (unexpected TEXT NOT NULL);`,
			detail: "cannot read resources.sqlite schema or custody", exit: 4},
		{name: "metadata-not-table", schema: `CREATE VIEW metadata AS SELECT 'unrelated' AS key;`,
			detail: "cannot read resources.sqlite schema or custody", exit: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			setUpgradeNoProfile(t, root)
			dir := filepath.Join(root, "deploy")
			createUpgradeSQLiteDeployment(t, dir, 8, false)
			if tc.schema != "" {
				db, err := sql.Open("sqlite3", filepath.Join(dir, "resources", "resources.sqlite"))
				if err != nil {
					t.Fatal(err)
				}
				_, err = db.Exec(tc.schema)
				closeErr := db.Close()
				if err != nil || closeErr != nil {
					t.Fatalf("prepare stopped resource ledger: exec=%v close=%v", err, closeErr)
				}
			}

			before := snapshotUpgradeFiles(t, dir)
			var out, diag bytes.Buffer
			exit := Run(t.Context(), []string{"upgrade", "preflight", "--dir", dir, "-o", "json"}, nil, &out, &diag)
			if exit != tc.exit || !strings.Contains(out.String(), tc.detail) {
				t.Fatalf("exit=%d, out=%q, diag=%q; want exit %d and %q", exit, &out, &diag, tc.exit, tc.detail)
			}
			assertUpgradeFilesUnchanged(t, dir, before)
		})
	}
}

func TestUpgradePreflightSQLitePhysicalVolumeStageCustody(t *testing.T) {
	const authority = `CREATE TABLE authority (key TEXT PRIMARY KEY, value BLOB NOT NULL);`
	const physical = "sb-325258356c47469aac8d8265ca0a210d"
	const retained = `INSERT INTO authority VALUES('volume-stage-owner:` + physical + `','{"sandboxID":"box","fences":{"work":1}}');`
	const blocker = "agent.sqlite has retained physical volume staging custody"
	for _, tc := range []struct {
		name, schema, detail string
		version, exit        int
	}{
		{name: "stopped resumed stage", schema: authority + retained, version: 8, detail: blocker, exit: 4},
		{name: "malformed claim in version zero", schema: authority + `INSERT INTO authority VALUES('volume-stage-owner:',x'ff');`, detail: blocker, exit: 4},
		{name: "unrelated keys", schema: authority + `INSERT INTO authority VALUES('volume-slots:box','{}'),('volume-stage-ownerX:box','{}');`, version: 8, detail: `"ready":true`},
		{name: "unreadable authority", schema: `CREATE TABLE authority (unexpected TEXT NOT NULL);`, version: 8, detail: "cannot read agent.sqlite schema or custody", exit: 4},
		{name: "authority is a view", schema: `CREATE VIEW authority AS SELECT 'unrelated' AS key;`, version: 8, detail: "cannot read agent.sqlite schema or custody", exit: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			setUpgradeNoProfile(t, root)
			dir := filepath.Join(root, "deploy")
			agent := createUpgradeSQLiteDeployment(t, dir, tc.version, false)
			exec := func(query string) {
				t.Helper()
				db, err := sql.Open("sqlite3", agent)
				if err != nil {
					t.Fatal(err)
				}
				_, err = db.Exec(query)
				closeErr := db.Close()
				if err != nil || closeErr != nil {
					t.Fatalf("prepare stopped agent journal: exec=%v close=%v", err, closeErr)
				}
			}
			run := func(wantExit int, wantDetail string) {
				t.Helper()
				before := snapshotUpgradeFiles(t, dir)
				var out, diag bytes.Buffer
				exit := Run(t.Context(), []string{"upgrade", "preflight", "--offline", "--dir", dir, "-o", "json"}, nil, &out, &diag)
				if exit != wantExit || !strings.Contains(out.String(), wantDetail) {
					t.Fatalf("exit=%d, out=%q, diag=%q; want exit %d and %q", exit, &out, &diag, wantExit, wantDetail)
				}
				assertUpgradeFilesUnchanged(t, dir, before)
			}
			exec(tc.schema)
			if tc.name != "stopped resumed stage" {
				run(tc.exit, tc.detail)
				return
			}

			stage := filepath.Join(filepath.Dir(agent), "staged-volumes", physical, "work-fence-1.ext4")
			writeUpgradeFile(t, stage, []byte("written after resume"))
			run(tc.exit, tc.detail)
			if err := os.Remove(stage); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Dir(stage)); err != nil {
				t.Fatal(err)
			}
			run(tc.exit, tc.detail) // The journal still holds custody even without a stage directory.
			exec(`DELETE FROM authority WHERE key='volume-stage-owner:` + physical + `'`)
			run(0, `"ready":true`)
		})
	}
}

func TestUpgradePreflightSQLitePendingRuntimeCPURetirement(t *testing.T) {
	root := t.TempDir()
	setUpgradeNoProfile(t, root)
	dir := filepath.Join(root, "deploy")
	createUpgradeSQLiteDeployment(t, dir, 8, false)
	exec := func(query string) {
		t.Helper()
		db, err := sql.Open("sqlite3", filepath.Join(dir, "resources", "resources.sqlite"))
		if err != nil {
			t.Fatal(err)
		}
		_, err = db.Exec(query)
		closeErr := db.Close()
		if err != nil || closeErr != nil {
			t.Fatalf("prepare stopped resource ledger: exec=%v close=%v", err, closeErr)
		}
	}
	run := func(wantExit int, wantDetail string) {
		t.Helper()
		before := snapshotUpgradeFiles(t, dir)
		var out, diag bytes.Buffer
		exit := Run(t.Context(), []string{"upgrade", "preflight", "--dir", dir, "-o", "json"}, nil, &out, &diag)
		if exit != wantExit || !strings.Contains(out.String(), wantDetail) {
			t.Fatalf("exit=%d, out=%q, diag=%q; want exit %d and %q", exit, &out, &diag, wantExit, wantDetail)
		}
		assertUpgradeFilesUnchanged(t, dir, before)
	}

	exec(`ALTER TABLE policy ADD COLUMN version INTEGER NOT NULL DEFAULT 2`)
	run(0, `"ready":true`) // Older v2 fixtures may omit the runtime CPU table.
	exec(`CREATE TABLE runtime_cpu_run (sid TEXT PRIMARY KEY, owner TEXT NOT NULL, operation TEXT NOT NULL UNIQUE,
		receipt TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('intent','configured','unknown','retired')));
		INSERT INTO resident VALUES ('creating','');
		INSERT INTO runtime_cpu_run VALUES
			('creating','/owned/home','a','{"Created":false,"Configured":false,"Retired":false,"Child":{"Inode":0}}','intent'),
			('healthy','/owned/home','b','{"Created":true,"Configured":true,"Retired":false,"Child":{"Inode":23}}','configured');`)
	run(0, `"ready":true`)
	exec(`UPDATE runtime_cpu_run SET state='intent' WHERE sid='healthy'`)
	run(4, "resources.sqlite has 1 pending runtime CPU retirements")
	exec(`UPDATE runtime_cpu_run SET state='retired', receipt=json_set(receipt,'$.Configured',json('false'),'$.Retired',json('true')) WHERE sid='healthy'`)
	run(0, `"ready":true`)
}

func TestUpgradePreflightPostgres(t *testing.T) {
	fixture := testpg.New(t)
	setUpgradeNoProfile(t, fixture.DataDir)
	cfg, err := store.ReadPostgresConfig(fixture.DSNFile)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.ConnectConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(t.Context())
	schema := pgx.Identifier{fixture.Schema}.Sanitize()
	exec := func(query string) {
		t.Helper()
		if _, err := conn.Exec(t.Context(), query); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE SCHEMA ` + schema + `; CREATE TABLE ` + schema + `.schema_version (singleton integer PRIMARY KEY, version integer NOT NULL); INSERT INTO ` + schema + `.schema_version VALUES (1,99)`)
	dir := filepath.Join(fixture.DataDir, "deploy")
	configPath := filepath.Join(dir, "config", "controller.json")
	b, err := json.Marshal(map[string]string{"postgresDsnFile": fixture.DSNFile, "postgresSchema": fixture.Schema})
	if err != nil {
		t.Fatal(err)
	}
	writeUpgradeFile(t, configPath, b)
	before := snapshotUpgradeFiles(t, dir)
	run := func(wantExit int, want string) {
		t.Helper()
		var out, diag bytes.Buffer
		exit := Run(t.Context(), []string{"upgrade", "preflight", "--dir", dir, "-o", "json"}, nil, &out, &diag)
		if exit != wantExit || !strings.Contains(out.String(), want) {
			t.Fatalf("exit=%d, out=%q, diag=%q; want exit %d and %q", exit, &out, &diag, wantExit, want)
		}
		assertUpgradeFilesUnchanged(t, dir, before)
	}
	run(4, "PostgreSQL schema_version 99 is unsupported")
	var version int
	if err := conn.QueryRow(t.Context(), `SELECT version FROM `+schema+`.schema_version WHERE singleton=1`).Scan(&version); err != nil || version != 99 {
		t.Fatalf("preflight changed PostgreSQL schema version: version=%d err=%v", version, err)
	}
	exec(`UPDATE ` + schema + `.schema_version SET version=2`)
	run(0, "one-way PostgreSQL migration from schema version 2 to 7")
	// The view reports an artificial busy template if preflight forgets to
	// enter a read-only transaction. A normal PG7 read should report ready.
	exec(`UPDATE ` + schema + `.schema_version SET version=7; CREATE VIEW ` + schema + `.managed_templates AS SELECT 'building'::text AS status WHERE current_setting('transaction_read_only') <> 'on'`)
	run(0, `"ready":true`)
	exec(`DROP VIEW ` + schema + `.managed_templates; CREATE TABLE ` + schema + `.managed_templates (status text); INSERT INTO ` + schema + `.managed_templates VALUES ('ready'),('building'),('deleting')`)
	run(4, "2 managed templates building or deleting")
	var count int
	if err := conn.QueryRow(t.Context(), `SELECT COUNT(*) FROM `+schema+`.managed_templates WHERE status IN ('building','deleting')`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("preflight changed managed templates: count=%d err=%v", count, err)
	}
}

func setUpgradeNoProfile(t *testing.T, root string) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "empty-config"))
	t.Setenv("CELLGLEN_CONFIG", "")
	t.Setenv("CELLGLEN_PROFILE", "")
}

func createUpgradeSQLiteDeployment(t *testing.T, dir string, version int, custody bool) string {
	t.Helper()
	state, resources := filepath.Join(dir, "state"), filepath.Join(dir, "resources")
	b, err := json.Marshal(map[string]any{"stateDir": state, "nodeResources": map[string]string{"stateDir": resources}})
	if err != nil {
		t.Fatal(err)
	}
	writeUpgradeFile(t, filepath.Join(dir, "config", "node-agent.json"), b)
	agent, ledger := filepath.Join(state, "agent.sqlite"), filepath.Join(resources, "resources.sqlite")
	setup := func(path, query string) {
		t.Helper()
		writeUpgradeFile(t, path, nil)
		db, err := sql.Open("sqlite3", path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(query); err != nil {
			db.Close()
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
	setup(agent, fmt.Sprintf(`PRAGMA journal_mode=WAL; PRAGMA user_version=%d`, version))
	ledgerSQL := `PRAGMA journal_mode=WAL; CREATE TABLE policy (id INTEGER PRIMARY KEY, mode TEXT NOT NULL, pool INTEGER NOT NULL); INSERT INTO policy VALUES(1,'guaranteed',2147483648); CREATE TABLE resident (sid TEXT PRIMARY KEY, reason TEXT NOT NULL); INSERT INTO resident VALUES('healthy','');`
	if custody {
		ledgerSQL += `INSERT INTO resident VALUES('uncertain','original custody unknown')`
	}
	setup(ledger, ledgerSQL)
	return agent
}

func writeUpgradeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

type upgradeFileSnapshot struct {
	mode   fs.FileMode
	mtime  time.Time
	digest [32]byte
}

func snapshotUpgradeFiles(t *testing.T, dir string) map[string]upgradeFileSnapshot {
	t.Helper()
	files := make(map[string]upgradeFileSnapshot)
	if err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		snap := upgradeFileSnapshot{mode: info.Mode(), mtime: info.ModTime()}
		if !entry.IsDir() {
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			snap.digest = sha256.Sum256(b)
		}
		files[path] = snap
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return files
}

func assertUpgradeFilesUnchanged(t *testing.T, dir string, before map[string]upgradeFileSnapshot) {
	t.Helper()
	after := snapshotUpgradeFiles(t, dir)
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("preflight changed files: before=%v, after=%v", before, after)
	}
}
