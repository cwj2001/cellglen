package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
)

func TestStartupPingTimeout(t *testing.T) {
	for _, tc := range []struct{ connect, ping time.Duration }{
		{0, 15 * time.Second},
		{5 * time.Second, 15 * time.Second},
		{10 * time.Second, 15 * time.Second},
		{20 * time.Second, 25 * time.Second},
	} {
		if got := startupPingTimeout(tc.connect); got != tc.ping {
			t.Errorf("ping timeout for connect_timeout %s = %s, want %s", tc.connect, got, tc.ping)
		}
	}
}

func TestConnectPostgresHonorsCallerDeadlineDuringPing(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	path := testDSNFile(t, "postgres://user@"+listener.Addr().String()+"/db?sslmode=disable&connect_timeout=0")
	stop := make(chan struct{})
	defer close(stop)
	pingSeen := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			pingSeen <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		backend := pgproto3.NewBackend(conn, conn)
		if _, err := backend.ReceiveStartupMessage(); err != nil {
			pingSeen <- err
			return
		}
		backend.Send(&pgproto3.AuthenticationOk{})
		backend.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		if err := backend.Flush(); err != nil {
			pingSeen <- err
			return
		}
		msg, err := backend.Receive()
		if err == nil {
			if _, ok := msg.(*pgproto3.Query); !ok {
				err = fmt.Errorf("expected ping query, got %T", msg)
			}
		}
		pingSeen <- err
		<-stop // Leave the ping unanswered while keeping the connection open.
	}()

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	db, _, _, err := connectPostgres(ctx, Config{DSNFile: path})
	if db != nil {
		db.Close()
	}
	if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != context.DeadlineExceeded {
		t.Fatalf("startup ping did not stop at the caller deadline: %v", err)
	}
	select {
	case err := <-pingSeen:
		if err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("startup timed out before reaching the ping")
	}
}

func TestPostgresDSNRequiresVerifiedRemoteTLS(t *testing.T) {
	for _, uri := range []string{
		"postgres://user:private-value@db.example/database?sslmode=disable",
		"postgres://user:private-value@db.example/database?sslmode=require",
		"postgres://user:private-value@db.example/database?sslmode=verify-ca",
		"postgres://user:private-value@db.example/database",
		"postgres://user:private-value@localhost/database?sslmode=disable",
		"postgres://user:private-value@127.0.0.1/database?sslmode=verify-full&sslmode=disable",
	} {
		if _, err := ReadPostgresConfig(testDSNFile(t, uri)); err == nil || strings.Contains(err.Error(), "private-value") {
			t.Fatal("insecure DSN accepted or credentials exposed")
		}
	}
	remote, err := ReadPostgresConfig(testDSNFile(t, "postgres://user:private-value@db.example/database?sslmode=verify-full"))
	if err != nil || remote.TLSConfig == nil || remote.TLSConfig.InsecureSkipVerify || remote.TLSConfig.ServerName != "db.example" || len(remote.Fallbacks) != 0 {
		t.Fatal("remote TLS does not verify CA and hostname")
	}
	for _, host := range []string{"127.0.0.1", "[::1]"} {
		local, err := ReadPostgresConfig(testDSNFile(t, "postgres://user:private-value@"+host+"/database?sslmode=disable"))
		if err != nil || local.TLSConfig != nil {
			t.Fatal("explicit loopback test exception rejected")
		}
	}
}

func TestPostgresTLSPolicyTiers(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
		ok   bool
	}{
		{"", PostgresTLSStrict, true},
		{"strict", PostgresTLSStrict, true},
		{"verify-ca", PostgresTLSVerifyCA, true},
		{"insecure", PostgresTLSInsecure, true},
		{"Strict", "", false},
		{"verify-full", "", false},
		{"disable", "", false},
		{"require", "", false},
	} {
		got, err := NormalizeTLSPolicy(tc.in)
		if (err == nil) != tc.ok || got != tc.want {
			t.Fatalf("NormalizeTLSPolicy(%q) = (%q, %v), want (%q, ok=%v)", tc.in, got, err, tc.want, tc.ok)
		}
	}

	// verify-ca accepts verify-full and verify-ca, rejects require/disable/default on remote hosts.
	for _, uri := range []string{
		"postgres://user:private-value@db.example/database?sslmode=verify-full",
		"postgres://user:private-value@db.example/database?sslmode=verify-ca",
		"postgres://user:private-value@10.0.0.5/database?sslmode=verify-ca",
	} {
		cfg, err := ReadPostgresConfigWithPolicy(testDSNFile(t, uri), PostgresTLSVerifyCA)
		if err != nil || cfg.TLSConfig == nil || len(cfg.Fallbacks) != 0 {
			t.Fatalf("verify-ca rejected valid URI %q: %v", uri, err)
		}
	}
	for _, uri := range []string{
		"postgres://user:private-value@db.example/database?sslmode=require",
		"postgres://user:private-value@db.example/database?sslmode=disable",
		"postgres://user:private-value@db.example/database",
	} {
		if _, err := ReadPostgresConfigWithPolicy(testDSNFile(t, uri), PostgresTLSVerifyCA); err == nil || strings.Contains(err.Error(), "private-value") {
			t.Fatalf("verify-ca accepted weak URI or exposed secret: %q err=%v", uri, err)
		}
	}

	// insecure accepts explicit remote disable/require/verify-ca/verify-full, and still rejects implicit/ambiguous prefer.
	for _, uri := range []string{
		"postgres://user:private-value@10.0.0.5/database?sslmode=disable",
		"postgres://user:private-value@10.0.0.5/database?sslmode=require",
		"postgres://user:private-value@db.example/database?sslmode=verify-ca",
		"postgres://user:private-value@db.example/database?sslmode=verify-full",
	} {
		if _, err := ReadPostgresConfigWithPolicy(testDSNFile(t, uri), PostgresTLSInsecure); err != nil {
			t.Fatalf("insecure rejected remote URI %q: %v", uri, err)
		}
	}
	for _, uri := range []string{
		"postgres://user:private-value@10.0.0.5/database",
		"postgres://user:private-value@10.0.0.5/database?sslmode=prefer",
	} {
		if _, err := ReadPostgresConfigWithPolicy(testDSNFile(t, uri), PostgresTLSInsecure); err == nil || strings.Contains(err.Error(), "private-value") {
			t.Fatalf("insecure accepted implicit/prefer URI or exposed secret: %q err=%v", uri, err)
		}
	}

	// File privacy, symlink and hostaddr guards still hold under relaxed TLS policies.
	for _, policy := range []string{PostgresTLSVerifyCA, PostgresTLSInsecure} {
		for _, badURI := range []string{
			"postgres://user:private-value@db.example/database?hostaddr=127.0.0.1&sslmode=verify-full",
			"postgres://user:private-value@db.example/database?sslmode=verify-full&sslmode=disable",
		} {
			if _, err := ReadPostgresConfigWithPolicy(testDSNFile(t, badURI), policy); err == nil || strings.Contains(err.Error(), "private-value") {
				t.Fatalf("policy %s accepted unsafe URI or exposed secret: %v", policy, err)
			}
		}
		path := testDSNFile(t, "postgres://user:private-value@10.0.0.5/database?sslmode=verify-ca")
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadPostgresConfigWithPolicy(path, policy); err == nil {
			t.Fatalf("policy %s accepted 0644 DSN file", policy)
		}
		_ = os.Chmod(path, 0600)
		if err := os.Chmod(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadPostgresConfigWithPolicy(path, policy); err == nil {
			t.Fatalf("policy %s accepted 0755 DSN parent dir", policy)
		}
		_ = os.Chmod(filepath.Dir(path), 0700)
		link := filepath.Join(filepath.Dir(path), "sym.dsn")
		if err := os.Symlink(path, link); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadPostgresConfigWithPolicy(link, policy); err == nil {
			t.Fatalf("policy %s accepted symlink DSN", policy)
		}
	}

	// Invalid policy fails closed without leaking credentials.
	if _, err := ReadPostgresConfigWithPolicy(testDSNFile(t, "postgres://user:private-value@db.example/database?sslmode=verify-full"), "bogus"); err == nil || strings.Contains(err.Error(), "private-value") {
		t.Fatalf("invalid policy accepted or leaked secret: %v", err)
	}
}

func TestPostgresDSNFilePrivacyAndSchemaIdentifiers(t *testing.T) {
	path := testDSNFile(t, "postgres://user:private-value@127.0.0.1/database?sslmode=disable")
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPostgresConfig(path); err == nil {
		t.Fatal("public DSN file accepted")
	}
	os.Chmod(path, 0600)
	link := filepath.Join(filepath.Dir(path), "link.dsn")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPostgresConfig(link); err == nil {
		t.Fatal("symlink DSN accepted")
	}
	if _, err := ReadPostgresConfig("postgres://user:private-value@127.0.0.1/database"); err == nil || strings.Contains(err.Error(), "private-value") {
		t.Fatal("inline DSN accepted or exposed")
	}
	for _, schema := range []string{"public;DROP SCHEMA public", "a.b", "UPPER", strings.Repeat("a", 64)} {
		if _, err := NormalizeSchemaName(schema); err == nil {
			t.Fatal("untrusted schema identifier accepted")
		}
	}
	if name, err := NormalizeSchemaName(""); err != nil || name != "cellglen" {
		t.Fatal("wrong default schema")
	}
}

func TestPostgresErrorsNeverExposePrivateInputs(t *testing.T) {
	pg := &pgconn.PgError{Code: "23505", Message: "private-row", Detail: "private-token", Hint: "private-dsn"}
	if !errors.Is(databaseError(pg), ErrConflict) {
		t.Fatal("unique violation did not map to conflict")
	}
	pg.Code = "23514"
	got := databaseError(pg).Error()
	if got != "postgres operation failed (SQLSTATE 23514)" {
		t.Fatal("server error details were exposed")
	}
	if databaseError(errors.New("postgres://private-value")).Error() != "postgres operation failed" {
		t.Fatal("connection error was exposed")
	}
}

func TestPostgresDirectoryBindingRejectsEmptyReplacement(t *testing.T) {
	s, cfg := privateStore(t)
	s.Close()
	replacement := importConfig(t)
	replacement.DataDir = cfg.DataDir
	if next, err := Open(context.Background(), replacement); err == nil {
		next.Close()
		t.Fatal("existing directory silently switched to empty target")
	}
	if _, err := os.Stat(filepath.Join(cfg.DataDir, "platform.sqlite")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("PostgreSQL serving created SQLite state")
	}
}

func TestPostgresFirstBindingWithVaultKey(t *testing.T) {
	cfg := importConfig(t) // Real PostgreSQL, with a test-owned schema from testpg.New.
	testUnboundVaultKeyEntries(t, func(_ *testing.T, dir string) (*Store, error) {
		cfg.DataDir = dir
		return Open(context.Background(), cfg)
	})
}

func TestPostgresNewClusterRequiresFreshDirectory(t *testing.T) {
	cfg := importConfig(t)
	if err := os.WriteFile(filepath.Join(cfg.DataDir, "old-controller-state"), []byte("retained"), 0600); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(context.Background(), cfg); err == nil {
		s.Close()
		t.Fatal("unbound nonempty directory initialized a new cluster")
	}
}

func TestPostgresRecoversInterruptedFirstDirectoryBinding(t *testing.T) {
	for _, prefix := range []string{".postgres-state-", ".postgres-import-"} {
		t.Run(prefix, func(t *testing.T) {
			cfg := importConfig(t)
			f, err := os.CreateTemp(cfg.DataDir, prefix+"*")
			if err != nil {
				t.Fatal(err)
			}
			path := f.Name()
			if _, err = f.WriteString(`{"schema":`); err != nil {
				t.Fatal(err)
			}
			f.Close()
			s, err := Open(context.Background(), cfg)
			if err != nil {
				t.Fatal("interrupted first binding was not recovered:", err)
			}
			defer s.Close()
			if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("owned uncommitted marker temporary was retained")
			}
		})
	}
}

func TestPostgresMarkerRecoveryPreservesUnknownFiles(t *testing.T) {
	for _, kind := range []string{"unknown-name", "out-of-range", "leading-zero", "public-mode", "symlink", "hardlink", "directory"} {
		t.Run(kind, func(t *testing.T) {
			cfg := importConfig(t)
			path := filepath.Join(cfg.DataDir, ".postgres-state-12345")
			switch kind {
			case "unknown-name", "out-of-range", "leading-zero":
				suffix := "unknown"
				if kind == "out-of-range" {
					suffix = "9999999999"
				}
				if kind == "leading-zero" {
					suffix = "00001"
				}
				path = filepath.Join(cfg.DataDir, ".postgres-state-"+suffix)
				if err := os.WriteFile(path, []byte("unknown"), 0600); err != nil {
					t.Fatal(err)
				}
			case "public-mode":
				if err := os.WriteFile(path, []byte("unknown"), 0644); err != nil {
					t.Fatal(err)
				}
				// Creation modes are filtered by the runner's private umask.
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			case "symlink", "hardlink":
				target := filepath.Join(t.TempDir(), "retained-target")
				if err := os.WriteFile(target, []byte("retained"), 0600); err != nil {
					t.Fatal(err)
				}
				var err error
				if kind == "symlink" {
					err = os.Symlink(target, path)
				} else {
					err = os.Link(target, path)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if s, err := Open(context.Background(), cfg); err == nil {
				s.Close()
				t.Fatal("unknown file bypassed fresh-directory requirement")
			}
			if _, err := os.Lstat(path); err != nil {
				t.Fatal("marker recovery deleted an unknown or unsafe file")
			}
		})
	}
}

func TestPostgresPolicySchemaRejectsUnsupportedVersions(t *testing.T) {
	for _, version := range []int{0, -1, 1, 8} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			s, cfg := privateStore(t)
			ctx := context.Background()
			if _, err := s.db.ExecContext(ctx, "UPDATE schema_version SET version=$1 WHERE singleton=1", version); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := Open(ctx, cfg)
			if err == nil {
				reopened.Close()
				t.Fatal("unsupported PostgreSQL schema was adopted")
			}
			if !strings.Contains(err.Error(), "unsupported or incomplete PostgreSQL store schema version") {
				t.Fatalf("unsupported schema failed for wrong reason: %v", err)
			}
		})
	}
}

func TestPostgresFreshSchemaTables(t *testing.T) {
	s, cfg := privateStore(t)
	ctx := context.Background()
	rows, err := s.db.QueryContext(ctx, "SELECT table_name FROM information_schema.tables WHERE table_schema=$1 ORDER BY table_name", cfg.Schema)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		got = append(got, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"cluster_nodes",
		"cluster_policy_metadata",
		"configuration_publications",
		"identity_bootstrap",
		"identity_topology_stream",
		"managed_oci_refs",
		"managed_template_names",
		"managed_template_node_work",
		"managed_templates",
		"node_policy",
		"node_policy_actions",
		"policy_governance_stream",
		"schema_version",
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("unexpected tables in fresh PostgreSQL schema: got %v want %v", got, want)
	}
}

func TestPostgresSchemaFourUpgradeRetainsPolicyAndPublications(t *testing.T) {
	s, cfg, n, request := policyActionFixture(t)
	ctx := t.Context()
	if _, err := s.db.ExecContext(ctx, "DROP TABLE managed_oci_refs, managed_template_names, managed_templates"); err != nil {
		t.Fatal(err)
	}
	var identity string
	if err := s.db.QueryRowContext(ctx, "UPDATE schema_version SET version=4 WHERE singleton=1 RETURNING identity_token").Scan(&identity); err != nil {
		t.Fatal(err)
	}

	config := publicationConfig(n)
	config.ClusterID = request.ClusterID
	first, err := s.PublishConfiguration(ctx, 0, config)
	if err != nil {
		t.Fatal(err)
	}
	config.ControllerIdentity = "next-controller"
	latest, err := s.PublishConfiguration(ctx, first.Revision, config)
	if err != nil {
		t.Fatal(err)
	}
	action, err := s.DecideNodePolicyAction(ctx, request, "")
	if err != nil || action.Decision != "committed" {
		t.Fatalf("action: %+v, %v", action, err)
	}
	before, err := s.ReadNodePolicy(ctx, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Pre-v5 directories bound the schema and database identity, but had
	// no per-directory controller identity for managed template ownership.
	const marker = "postgres-state.json"
	if err := persistPrivateJSON(cfg.DataDir, marker, map[string]string{"schema": cfg.Schema, "identity": identity}); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	var version int
	var upgradedIdentity string
	if err := reopened.db.QueryRowContext(ctx, "SELECT version,identity_token FROM schema_version WHERE singleton=1").Scan(&version, &upgradedIdentity); err != nil || version != 7 || upgradedIdentity != identity {
		t.Fatalf("upgrade changed schema identity/version: %d, %v", version, err)
	}
	data, err := os.ReadFile(filepath.Join(cfg.DataDir, marker))
	if err != nil {
		t.Fatal(err)
	}
	var binding postgresDirectory
	if err := json.Unmarshal(data, &binding); err != nil || binding.Schema != cfg.Schema || binding.Identity != identity || binding.Controller == "" || binding.Controller != reopened.controller {
		t.Fatalf("upgrade did not preserve binding and persist controller identity: %v", err)
	}
	if after, err := reopened.ReadNodePolicy(ctx, n.ID); err != nil || after != before {
		t.Fatalf("upgrade changed custody/policy: %+v, %v", after, err)
	}
	if got, err := reopened.ReadNodePolicyAction(ctx, request.ActionID); err != nil || got != action {
		t.Fatalf("upgrade changed action history: %+v, %v", got, err)
	}
	if got, err := reopened.Configuration(ctx); err != nil || !reflect.DeepEqual(got, latest) {
		t.Fatalf("upgrade changed current publication: %+v, %v", got, err)
	}
	if got, err := reopened.PublishConfiguration(ctx, first.PreviousRevision, first.Configuration); err != nil || !reflect.DeepEqual(got, first) {
		t.Fatalf("upgrade lost historical publication: %+v, %v", got, err)
	}

	testManagedTemplates(t, reopened, reopened)
}

func TestPostgresMarkerRecoveryRequiresDirectoryOwnerLock(t *testing.T) {
	s, cfg := privateStore(t)
	f, err := os.CreateTemp(cfg.DataDir, ".postgres-state-*")
	if err != nil {
		t.Fatal(err)
	}
	path := f.Name()
	f.Close()
	if other, err := Open(context.Background(), cfg); !errors.Is(err, ErrInUse) {
		if other != nil {
			other.Close()
		}
		t.Fatal("marker recovery bypassed active directory owner")
	}
	if _, err = os.Lstat(path); err != nil {
		t.Fatal("failed owner claim removed another process's marker temporary")
	}
	s.Close()
}
