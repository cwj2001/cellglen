package store

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
)

func testDSNFile(t *testing.T, uri string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "postgres.dsn")
	if err := os.WriteFile(path, []byte(uri), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPostgresDSNMultiHostPolicy(t *testing.T) {
	p := testDSNFile(t, "postgres://user:password@primary.example:6543,secondary.example,[2001:db8::7]/db?sslmode=verify-full&target_session_attrs=read-write")
	cfg, err := ReadPostgresConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Host != "primary.example" || cfg.Port != 6543 || cfg.TLSConfig == nil || cfg.TLSConfig.ServerName != cfg.Host || cfg.TLSConfig.InsecureSkipVerify || cfg.ValidateConnect == nil {
		t.Fatal("primary endpoint or session policy was not retained")
	}
	if len(cfg.Fallbacks) != 2 {
		t.Fatalf("expected two fallback endpoints, got %d", len(cfg.Fallbacks))
	}
	for i, host := range []string{"secondary.example", "2001:db8::7"} {
		fb := cfg.Fallbacks[i]
		if fb.Host != host || fb.Port != 5432 || fb.TLSConfig == nil || fb.TLSConfig.ServerName != host || fb.TLSConfig.InsecureSkipVerify {
			t.Fatalf("fallback %d did not retain its own host, default port and identity verification", i)
		}
	}
	for _, policy := range []string{PostgresTLSVerifyCA, PostgresTLSInsecure} {
		p := testDSNFile(t, "postgresql://user@/db?host=primary.example,secondary.example&port=5433,5434&sslmode=verify-ca")
		cfg, err := ReadPostgresConfigWithPolicy(p, policy)
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.Fallbacks) != 1 || cfg.Port != 5433 || cfg.Fallbacks[0].Port != 5434 || cfg.TLSConfig.VerifyPeerCertificate == nil || cfg.Fallbacks[0].TLSConfig.VerifyPeerCertificate == nil {
			t.Fatal("verify-ca or ordered ports were not preserved on every host")
		}
	}
	private := filepath.Dir(p)
	p = testDSNFile(t, "postgres://user@/db?sslmode=disable&host="+url.QueryEscape(private+",::1"))
	local, err := ReadPostgresConfig(p)
	if err != nil || local.Host != private || local.TLSConfig != nil || len(local.Fallbacks) != 1 || local.Fallbacks[0].Host != "::1" || local.Fallbacks[0].TLSConfig != nil {
		t.Fatalf("explicit local primary and fallback were not allowed: %v", err)
	}

	for _, policy := range []string{PostgresTLSStrict, PostgresTLSVerifyCA} {
		for _, remainder := range []string{
			"127.0.0.1,remote.example/db?sslmode=disable",
			"remote.example,127.0.0.1/db?sslmode=disable",
			"primary.example,,secondary.example/db?sslmode=verify-full",
			"primary.example,secondary.example:0/db?sslmode=verify-full",
			"primary.example,secondary.example/db?sslmode=verify-full&port=5432,5433,5434",
			"primary.example/db?sslmode=verify-full&host=secondary.example",
			"primary.example/db?sslmode=verify-full&%73slmode=%",
			"primary.example/db?sslmode=verify-full&hostaddr=127.0.0.1",
		} {
			p := testDSNFile(t, "postgres://user:password-canary@"+remainder)
			if _, err := ReadPostgresConfigWithPolicy(p, policy); err == nil || strings.Contains(err.Error(), "password-canary") {
				t.Fatalf("%s accepted an invalid failover DSN or leaked a password: %s", policy, remainder)
			}
		}
	}
}

func TestPostgresDSNIgnoresAmbientEnvironment(t *testing.T) {
	for key, value := range map[string]string{
		"PGHOST": "ambient.example", "PGPORT": "invalid", "PGDATABASE": "ambient", "PGUSER": "ambient", "PGPASSWORD": "ambient",
		"PGSERVICE": "ambient", "PGSERVICEFILE": "/file/that/must/not/be/opened", "PGPASSFILE": "/ambient/passfile",
		"PGSSLCERT": "/ambient/cert", "PGSSLKEY": "/ambient/key", "PGSSLROOTCERT": "/ambient/root", "PGSSLMODE": "disable",
		"PGSSLNEGOTIATION": "direct", "PGSSLSNI": "0", "PGSSLPASSWORD": "ambient", "PGCONNECT_TIMEOUT": "invalid",
		"PGTARGETSESSIONATTRS": "invalid", "PGOPTIONS": "-c search_path=ambient", "PGTZ": "ambient", "PGAPPNAME": "ambient",
	} {
		t.Setenv(key, value)
	}
	path := testDSNFile(t, "postgres://operator@db.example/explicit?sslmode=verify-full&application_name=cellglen-test")
	cfg, err := ReadPostgresConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.User != "operator" || cfg.Password != "" || cfg.Host != "db.example" || cfg.Port != 5432 || cfg.Database != "explicit" || len(cfg.Fallbacks) != 0 || cfg.ConnectTimeout != 10*time.Second || cfg.ValidateConnect != nil || cfg.SSLNegotiation != "" {
		t.Fatal("ambient environment altered PostgreSQL connection settings")
	}
	if len(cfg.RuntimeParams) != 2 || cfg.RuntimeParams["application_name"] != "cellglen-test" || cfg.RuntimeParams["statement_timeout"] != "30000" {
		t.Fatal("startup settings did not come exclusively from the URI and CellGlen defaults")
	}
	if _, err := ReadPostgresConfig(testDSNFile(t, "host=db.example user=operator password=password-canary sslmode=verify-full")); err == nil || strings.Contains(err.Error(), "password-canary") {
		t.Fatal("accepted a keyword/value DSN or exposed a password")
	}
}

func TestPostgresDSNStatementTimeout(t *testing.T) {
	for _, tc := range []struct {
		name, direct, options, want string
		injected                    bool
	}{
		{name: "default", want: "30000", injected: true},
		{name: "direct", direct: "35s", want: "35s"},
		{name: "explicit 30s", direct: "30000", want: "30000"},
		{name: "disabled", direct: "0", want: "0"},
		{name: "stricter", direct: "250ms", want: "250ms"},
		{name: "options", options: "-c statement_timeout=3s"},
		{name: "options concat", options: "-cstatement_timeout=0"},
		{name: "options long", options: "--Statement-Timeout=30000"},
		{name: "options escaped", options: `-c statement\_timeout=2s`},
		{name: "both", direct: "1s", options: "-c statement_timeout=250ms", want: "1s"},
		{name: "unrelated option", options: `-c application_name=mentions\ statement_timeout=0`, want: "30000", injected: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := url.Values{"sslmode": {"disable"}}
			if tc.direct != "" {
				q.Set("statement_timeout", tc.direct)
			}
			if tc.options != "" {
				q.Set("options", tc.options)
			}
			path := testDSNFile(t, "postgres://user@127.0.0.1/db?"+q.Encode())
			cfg, injected, err := ReadPostgresConfigForMigration(path, PostgresTLSStrict)
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.RuntimeParams["statement_timeout"]; got != tc.want || injected != tc.injected {
				t.Fatalf("startup timeout = %q (default injected: %t), want %q (%t)", got, injected, tc.want, tc.injected)
			}
			if cfg.RuntimeParams["options"] != tc.options {
				t.Fatal("operator startup options were changed")
			}
		})
	}
}

func TestPostgresDSNConnectTimeout(t *testing.T) {
	t.Setenv("PGCONNECT_TIMEOUT", "60")
	for _, tc := range []struct {
		option string
		want   time.Duration
	}{
		{"", 10 * time.Second},
		{"&connect_timeout=0", 0},
		{"&connect_timeout=5", 5 * time.Second},
	} {
		t.Run(fmt.Sprintf("timeout_%ds", tc.want/time.Second), func(t *testing.T) {
			path := testDSNFile(t, "postgres://user@127.0.0.1/db?sslmode=disable"+tc.option)
			cfg, err := ReadPostgresConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.ConnectTimeout != tc.want {
				t.Fatalf("connect timeout = %s, want %s", cfg.ConnectTimeout, tc.want)
			}
		})
	}
}

func TestOpenRotatingDBReloadsPasswordForFallback(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	destination := ln.Addr().String()
	uri := func(password string) string {
		return "postgres://user:" + password + "@127.0.0.1:1," + destination + "/db?sslmode=disable"
	}
	path := testDSNFile(t, uri("first"))
	cfg, err := ReadPostgresConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RuntimeParams["search_path"] = "chosen_schema"
	dial := cfg.DialFunc
	cfg.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != destination {
			return nil, errors.New("primary is unavailable")
		}
		return dial(ctx, network, addr)
	}
	db := OpenRotatingDB(cfg, path, PostgresTLSStrict)
	defer db.Close()
	db.SetMaxIdleConns(0)

	ping := func(wantPassword string) {
		t.Helper()
		served := make(chan error, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				served <- err
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			served <- servePostgresPasswordCheck(conn, wantPassword)
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := db.PingContext(ctx); err != nil {
			_ = ln.Close()
			t.Fatalf("could not connect to fallback: %v (server: %v)", err, <-served)
		}
		if err := <-served; err != nil {
			t.Fatal(err)
		}
	}
	ping("first")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Rename with the old mtime and size: inode changes alone must refresh.
	replacement := path + ".new"
	if err := os.WriteFile(replacement, []byte(uri("rotat")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(replacement, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	ping("rotat")
	if err := os.WriteFile(path, []byte(uri("after")+"&statement_timeout=0"), 0600); err != nil {
		t.Fatal(err)
	}
	ping("after")

	for _, changed := range []string{"127.0.0.1:2,", "remote.invalid,"} {
		if err := os.WriteFile(path, []byte(strings.Replace(uri("never-send"), "127.0.0.1:1,", changed, 1)), 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err := db.PingContext(ctx)
		cancel()
		if err == nil || errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "never-send") {
			t.Fatal("changed destination was not rejected before connecting, or leaked its password")
		}
	}
	if err := os.WriteFile(path, []byte(uri("recover")), 0600); err != nil {
		t.Fatal(err)
	}
	ping("recover")
}

func servePostgresPasswordCheck(conn net.Conn, wantPassword string) error {
	b := pgproto3.NewBackend(conn, conn)
	msg, err := b.ReceiveStartupMessage()
	if err != nil {
		return err
	}
	start, ok := msg.(*pgproto3.StartupMessage)
	if !ok || start.Parameters["search_path"] != "chosen_schema" || start.Parameters["statement_timeout"] != "30000" {
		return errors.New("startup did not retain the pool's search_path and statement timeout")
	}
	b.Send(&pgproto3.AuthenticationCleartextPassword{})
	if err := b.SetAuthType(pgproto3.AuthTypeCleartextPassword); err != nil {
		return err
	}
	if err := b.Flush(); err != nil {
		return err
	}
	msg, err = b.Receive()
	if err != nil {
		return err
	}
	p, ok := msg.(*pgproto3.PasswordMessage)
	if !ok || p.Password != wantPassword {
		return errors.New("fallback did not receive the current password")
	}
	b.Send(&pgproto3.AuthenticationOk{})
	b.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	if err := b.Flush(); err != nil {
		return err
	}
	msg, err = b.Receive()
	if err != nil {
		return err
	}
	if _, ok := msg.(*pgproto3.Query); !ok {
		return fmt.Errorf("expected ping query, got %T", msg)
	}
	b.Send(&pgproto3.EmptyQueryResponse{})
	b.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	return b.Flush()
}
