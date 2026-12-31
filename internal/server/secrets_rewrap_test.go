package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/cwj2001/cellglen/internal/testpg"
)

func TestSecretVaultRewrapKeyring(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			ctx := context.Background()
			cfg := Config{DataDir: t.TempDir()}
			if backend == "postgres" {
				pg := testpg.New(t)
				cfg.DataDir, cfg.PostgresDSNFile, cfg.PostgresSchema = pg.DataDir, pg.DSNFile, pg.Schema
			}
			keyDir := t.TempDir()
			cfg.SecretsKeyFile = filepath.Join(keyDir, "ring.json")
			legacyPath := filepath.Join(keyDir, "legacy.key")
			write := func(path string, raw []byte) {
				t.Helper()
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			k1, k2 := strings.Repeat("01", 32), strings.Repeat("02", 32)
			ring := func(active, keys string) {
				write(cfg.SecretsKeyFile, []byte(`{"activeKeyId":"`+active+`","keys":{`+keys+`}}`))
			}
			both := `"old":"` + k1 + `","next":"` + k2 + `"`
			ring("old", both)
			write(legacyPath, []byte(k1))
			open := func() *secretVault {
				t.Helper()
				v, err := openSecretVault(ctx, cfg)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = v.Close() })
				return v
			}
			create := func(v *secretVault, name string) SecretInfo {
				t.Helper()
				info, err := v.Create(ctx, name, []byte("value-for-"+name), map[string]string{"purpose": "rotation-test"})
				if err != nil {
					t.Fatal(err)
				}
				return info
			}
			ciphertext := func(v *secretVault, info SecretInfo) []byte {
				t.Helper()
				var blob []byte
				if err := v.db.QueryRowContext(ctx, v.q("SELECT ciphertext FROM cluster_secrets WHERE secret_id=?"), info.SecretID).Scan(&blob); err != nil {
					t.Fatal(err)
				}
				return blob
			}
			setCiphertext := func(v *secretVault, info SecretInfo, blob []byte) {
				t.Helper()
				if _, err := v.db.ExecContext(ctx, v.q("UPDATE cluster_secrets SET ciphertext=? WHERE secret_id=?"), blob, info.SecretID); err != nil {
					t.Fatal(err)
				}
			}
			resolve := func(v *secretVault, info SecretInfo) {
				t.Helper()
				value, err := v.Resolve(ctx, info.Name)
				defer clear(value)
				if err != nil || string(value) != "value-for-"+info.Name {
					t.Fatalf("could not resolve secret after rotation: %v", err)
				}
				meta, err := v.GetInfo(ctx, info.SecretID)
				if err != nil || !reflect.DeepEqual(meta, info) {
					t.Fatalf("rewrap changed secret identity, version, or metadata: %v", err)
				}
			}

			t.Setenv(secretsKeyEnvVar, " "+legacyPath+" ")
			legacy := open()
			legacyInfo := create(legacy, "legacy")
			legacyBlob := ciphertext(legacy, legacyInfo)
			if bytes.HasPrefix(legacyBlob, []byte("CGKR1:")) {
				t.Fatal("JSON config overrode the legacy environment key file")
			}
			if err := legacy.Close(); err != nil {
				t.Fatal(err)
			}

			t.Setenv(secretsKeyEnvVar, "")
			old := open()
			oldInfo := create(old, "old")
			oldBlob := ciphertext(old, oldInfo)
			if !bytes.HasPrefix(oldBlob, []byte("CGKR1:3:old:")) {
				t.Fatal("secret not written with configured active key")
			}
			ring("next", both)
			rotated := open()
			resolve(rotated, legacyInfo)
			resolve(rotated, oldInfo)
			newInfo := create(rotated, "new")
			resolve(old, newInfo) // A replica with the next key staged can still read new writes.

			setCiphertext(rotated, oldInfo, []byte("corrupt ciphertext"))
			if count, err := rotated.Rewrap(ctx); err == nil || count != 0 || !bytes.Equal(legacyBlob, ciphertext(rotated, legacyInfo)) {
				t.Fatal("rewrap did not roll back when a record was unreadable")
			}
			setCiphertext(rotated, oldInfo, oldBlob)
			// The original vault has not been explicitly reloaded.
			if count, err := old.Rewrap(ctx); err != nil || count != 2 {
				t.Fatalf("rewrap count=%d err=%v", count, err)
			}
			if count, err := old.Rewrap(ctx); err != nil || count != 0 {
				t.Fatalf("repeat rewrap count=%d err=%v", count, err)
			}

			ring("next", `"next":"`+k2+`"`)
			if err := old.ReloadKeyring(); err != nil {
				t.Fatal(err)
			}
			for _, info := range []SecretInfo{legacyInfo, oldInfo, newInfo} {
				if !bytes.HasPrefix(ciphertext(old, info), []byte("CGKR1:4:next:")) {
					t.Fatal("record was not rewrapped with the active key")
				}
				resolve(old, info)
			}
			setCiphertext(old, oldInfo, oldBlob)
			value, err := old.Resolve(ctx, oldInfo.Name)
			clear(value)
			if err == nil {
				t.Fatal("live vault could still decrypt with the retired key")
			}
		})
	}
}

func replaceVaultTestKeyFile(path string, raw []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "key-tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func TestSecretVaultReloadKeyringSources(t *testing.T) {
	for _, source := range []string{"default", "json", "environment"} {
		t.Run(source, func(t *testing.T) {
			ctx := t.Context()
			cfg := Config{DataDir: t.TempDir()}
			t.Setenv(secretsKeyEnvVar, "")
			path := filepath.Join(cfg.DataDir, "secrets.key")
			if source != "default" {
				cfg.SecretsKeyFile = filepath.Join(t.TempDir(), "configured.key")
				path = cfg.SecretsKeyFile
				if source == "environment" {
					path = filepath.Join(t.TempDir(), "override.key")
					t.Setenv(secretsKeyEnvVar, " "+path+" ")
				}
				if err := os.WriteFile(path, []byte(strings.Repeat("01", 32)), 0600); err != nil {
					t.Fatal(err)
				}
			}
			vault, err := openSecretVault(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = vault.Close() })
			const fixture = "synthetic value"
			create := func(name string) {
				t.Helper()
				if _, err := vault.Create(ctx, name, []byte(fixture), nil); err != nil {
					t.Fatal(err)
				}
			}
			resolve := func(v *secretVault, name string) {
				t.Helper()
				value, err := v.Resolve(ctx, name)
				defer clear(value)
				if err != nil || string(value) != fixture {
					t.Fatalf("vault lost a readable secret: %v", err)
				}
			}
			create("before")
			old, err := ReadPrivateSecretsKey(path)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(old)
			next := `"next":"` + strings.Repeat("02", 32) + `"`
			replacement := []byte(`{"activeKeyId":"next","keys":{` + next + `,"old":"` + hex.EncodeToString(old) + `"}}`)
			defer clear(replacement)
			// A running vault must not reinterpret the environment or fall back
			// to a different key file when its chosen file becomes unreadable.
			t.Setenv(secretsKeyEnvVar, filepath.Join(t.TempDir(), "different.key"))
			checkRejected := func(reason string) {
				t.Helper()
				if err := vault.ReloadKeyring(); err == nil || strings.Contains(err.Error(), path) {
					t.Fatal("expected a sanitized reload error")
				}
				if n, err := vault.Rewrap(ctx); n != 0 || !errors.Is(err, errSecretRewrap) {
					t.Fatalf("rewrap used stale keys: count=%d err=%v", n, err)
				}
				resolve(vault, "before")
				create("during-" + reason)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			checkRejected("missing")
			if err := replaceVaultTestKeyFile(path, replacement); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0644); err != nil {
				t.Fatal(err)
			}
			checkRejected("permissive")
			if err := replaceVaultTestKeyFile(path, []byte(`{"activeKeyId":"missing","keys":{}}`)); err != nil {
				t.Fatal(err)
			}
			checkRejected("malformed")
			if err := replaceVaultTestKeyFile(path, replacement); err != nil {
				t.Fatal(err)
			}
			if err := vault.ReloadKeyring(); err != nil {
				t.Fatal(err)
			}
			create("after")
			if n, err := vault.Rewrap(ctx); n != 4 || err != nil {
				t.Fatalf("writes did not move keys only after successful reload: count=%d err=%v", n, err)
			}
			if err := replaceVaultTestKeyFile(path, []byte(`{"activeKeyId":"next","keys":{`+next+`}}`)); err != nil {
				t.Fatal(err)
			}
			if err := vault.ReloadKeyring(); err != nil {
				t.Fatal(err)
			}
			resolve(vault, "before")
			resolve(vault, "after")
			t.Setenv(secretsKeyEnvVar, "")
			if source == "environment" {
				t.Setenv(secretsKeyEnvVar, path)
			}
			reopened, err := openSecretVault(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			resolve(reopened, "before")
			resolve(reopened, "after")
		})
	}
}

func TestSecretVaultConcurrentRotation(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			ctx := t.Context()
			t.Setenv(secretsKeyEnvVar, "")
			cfg := Config{DataDir: t.TempDir(), SecretsKeyFile: filepath.Join(t.TempDir(), "ring.json")}
			if backend == "postgres" {
				pg := testpg.New(t)
				cfg.DataDir, cfg.PostgresDSNFile, cfg.PostgresSchema = pg.DataDir, pg.DSNFile, pg.Schema
			}
			oldKey := `"old":"` + strings.Repeat("01", 32) + `"`
			newKey := `"new":"` + strings.Repeat("02", 32) + `"`
			install := func(active, keys string) error {
				return replaceVaultTestKeyFile(cfg.SecretsKeyFile, []byte(`{"activeKeyId":"`+active+`","keys":{`+keys+`}}`))
			}
			both := oldKey + "," + newKey
			if err := install("old", both); err != nil {
				t.Fatal(err)
			}
			vault, err := openSecretVault(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = vault.Close() })
			const value, updated = "synthetic value", "synthetic update"
			for _, name := range []string{"stable-a", "stable-b"} {
				if _, err := vault.Create(ctx, name, []byte(value), nil); err != nil {
					t.Fatal(err)
				}
			}
			sameGeneration := func() error {
				rows, err := vault.db.QueryContext(ctx, `SELECT ciphertext FROM cluster_secrets WHERE name IN ('stable-a','stable-b')`)
				if err != nil {
					return err
				}
				defer rows.Close()
				var prefix []byte
				for rows.Next() {
					var blob []byte
					if err := rows.Scan(&blob); err != nil {
						return err
					}
					if len(blob) < len("CGKR1:3:old:") {
						return errors.New("invalid fixture envelope")
					}
					header := blob[:len("CGKR1:3:old:")]
					if prefix != nil && !bytes.Equal(prefix, header) {
						return errors.New("rewrap committed records with mixed key generations")
					}
					prefix = header
				}
				return rows.Err()
			}
			resolve := func(name, want string) error {
				plain, err := vault.Resolve(ctx, name)
				defer clear(plain)
				if err != nil {
					return err
				}
				if string(plain) != want {
					return errors.New("resolved wrong fixture value")
				}
				return nil
			}
			const rounds = 16
			workers := []func(int) error{
				func(_ int) error { return vault.ReloadKeyring() },
				func(_ int) error {
					if _, err := vault.Rewrap(ctx); err != nil {
						return err
					}
					return sameGeneration()
				},
				func(i int) error {
					name := fmt.Sprintf("changing-%d", i)
					row, err := vault.Create(ctx, name, []byte(value), nil)
					if err != nil {
						return err
					}
					if _, err := vault.Update(ctx, row.SecretID, []byte(updated), nil); err != nil {
						return err
					}
					return resolve(name, updated)
				},
				func(_ int) error { return resolve("stable-a", value) },
			}
			for n := range rounds {
				// Publish the generation before starting its concurrent operations.
				// A secure read can refuse an inode unlinked during an atomic replace.
				if err := install([]string{"new", "old"}[n%2], both); err != nil {
					t.Fatal(err)
				}
				start := make(chan struct{})
				var wg sync.WaitGroup
				for i, worker := range workers {
					wg.Go(func() {
						<-start
						if err := worker(n); err != nil {
							t.Errorf("vault operation %d: %v", i, err)
						}
					})
				}
				close(start)
				wg.Wait()
				if t.Failed() {
					return
				}
			}

			if err := install("new", both); err != nil {
				t.Fatal(err)
			}
			if n, err := vault.Rewrap(ctx); n != rounds+2 || err != nil {
				t.Fatalf("previous rewrap missed concurrent writes: count=%d err=%v", n, err)
			}
			if err := install("new", newKey); err != nil {
				t.Fatal(err)
			}
			if err := vault.ReloadKeyring(); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"stable-a", "stable-b"} {
				if err := resolve(name, value); err != nil {
					t.Fatalf("stable record unreadable after retirement: %v", err)
				}
			}
			for n := range rounds {
				if err := resolve(fmt.Sprintf("changing-%d", n), updated); err != nil {
					t.Fatalf("concurrent update lost after retirement: %v", err)
				}
			}
		})
	}
}

func TestSecretVaultReloadPreservesEphemeralKey(t *testing.T) {
	t.Setenv(secretsKeyEnvVar, "")
	ctx := t.Context()
	vault, err := openSecretVault(ctx, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	const name, value = "fixture", "synthetic value"
	if _, err := vault.Create(ctx, name, []byte(value), nil); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "secrets.key")
	if err := replaceVaultTestKeyFile(path, []byte(strings.Repeat("02", 32))); err != nil {
		t.Fatal(err)
	}
	t.Setenv(secretsKeyEnvVar, path)
	if err := vault.ReloadKeyring(); err != nil {
		t.Fatal(err)
	}
	if n, err := vault.Rewrap(ctx); n != 0 || err != nil {
		t.Fatalf("ephemeral rewrap count=%d err=%v", n, err)
	}
	plain, err := vault.Resolve(ctx, name)
	defer clear(plain)
	if err != nil || string(plain) != value {
		t.Fatalf("reload changed the ephemeral key: %v", err)
	}
}

func TestSecretVaultReloadCannotReopenClosedVault(t *testing.T) {
	t.Setenv(secretsKeyEnvVar, "")
	path := filepath.Join(t.TempDir(), "secrets.key")
	if err := replaceVaultTestKeyFile(path, []byte(strings.Repeat("01", 32))); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	vault, err := openSecretVault(ctx, Config{SecretsKeyFile: path})
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	if _, err := vault.Create(ctx, "fixture", []byte("synthetic value"), nil); err != nil {
		t.Fatal(err)
	}
	if err := replaceVaultTestKeyFile(path, []byte(`{"activeKeyId":"old","keys":{"old":"`+strings.Repeat("01", 32)+`"}}`)); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		<-start
		if err := vault.ReloadKeyring(); err != nil && !errors.Is(err, errSecretVaultClosed) {
			t.Errorf("reload racing with close: %v", err)
		}
	})
	wg.Go(func() {
		<-start
		if _, err := vault.Rewrap(ctx); err != nil && !errors.Is(err, errSecretRewrap) {
			t.Errorf("rewrap racing with close: %v", err)
		}
	})
	close(start)
	err = vault.Close()
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.ReloadKeyring(); !errors.Is(err, errSecretVaultClosed) {
		t.Fatalf("closed vault accepted reload: %v", err)
	}
	if _, err := vault.Create(ctx, "fixture", []byte("synthetic value"), nil); !errors.Is(err, errSecretVaultClosed) {
		t.Fatalf("closed vault accepted write: %v", err)
	}
}

func TestSecretsRewrapEndpointRequiresAPIKeyAndWriteAdmission(t *testing.T) {
	t.Setenv(secretsKeyEnvVar, "")
	path := filepath.Join(t.TempDir(), "secrets.key")
	if err := replaceVaultTestKeyFile(path, []byte(strings.Repeat("01", 32))); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	vault, err := openSecretVault(ctx, Config{SecretsKeyFile: path})
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	if _, err := vault.Create(ctx, "fixture", []byte("synthetic value"), nil); err != nil {
		t.Fatal(err)
	}
	if err := replaceVaultTestKeyFile(path, []byte(`{"activeKeyId":"next","keys":{"old":"`+strings.Repeat("01", 32)+`","next":"`+strings.Repeat("02", 32)+`"}}`)); err != nil {
		t.Fatal(err)
	}
	write, metadata, err := guards(&WriteGuardConfig{MaxConcurrentWrites: 1}, 0)
	if err != nil {
		t.Fatal(err)
	}
	const key = "fixture-admin-key"
	s := &Server{sandboxGateway: &sandboxGateway{
		cfg:           Config{ManagementBodyTimeoutSeconds: 10},
		secrets:       vault,
		apiKeyHash:    sha256.Sum256([]byte(key)),
		writeGuard:    write,
		metadataGuard: metadata,
	}}
	handler := s.routes()
	post := func(authenticated bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/internal/admin/secrets/rewrap", nil)
		if authenticated {
			req.Header.Set("X-API-KEY", key)
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		return res
	}
	release, err := metadata.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	unauthorized, shed := post(false), post(true)
	release(0, nil)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated rewrap status=%d", unauthorized.Code)
	}
	var refusal struct{ Reason string }
	if shed.Code != http.StatusServiceUnavailable || shed.Header().Get("Retry-After") == "" ||
		json.Unmarshal(shed.Body.Bytes(), &refusal) != nil || refusal.Reason != "concurrency" {
		t.Fatalf("rewrap did not honor metadata admission: status=%d reason=%q", shed.Code, refusal.Reason)
	}
	res := post(true)
	var response map[string]int
	if res.Code != http.StatusOK || res.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(res.Body.Bytes(), &response) != nil || !reflect.DeepEqual(response, map[string]int{"rewrapped": 1}) {
		t.Fatalf("admitted rewrap status=%d response=%v", res.Code, response)
	}
}
