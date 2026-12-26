package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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
			if count, err := rotated.Rewrap(ctx); err != nil || count != 2 {
				t.Fatalf("rewrap count=%d err=%v", count, err)
			}
			if count, err := rotated.Rewrap(ctx); err != nil || count != 0 {
				t.Fatalf("repeat rewrap count=%d err=%v", count, err)
			}

			ring("next", `"next":"`+k2+`"`)
			retired := open()
			for _, info := range []SecretInfo{legacyInfo, oldInfo, newInfo} {
				if !bytes.HasPrefix(ciphertext(retired, info), []byte("CGKR1:4:next:")) {
					t.Fatal("record was not rewrapped with the active key")
				}
				resolve(retired, info)
			}
		})
	}
}

func TestSecretsRewrapEndpointRequiresAPIKey(t *testing.T) {
	t.Setenv(secretsKeyEnvVar, "")
	vault, err := openSecretVault(context.Background(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	const key = "fixture-admin-key"
	s := &Server{sandboxGateway: &sandboxGateway{
		cfg:        Config{ManagementBodyTimeoutSeconds: 10},
		secrets:    vault,
		apiKeyHash: sha256.Sum256([]byte(key)),
	}}
	handler := s.routes()
	for _, authenticated := range []bool{false, true} {
		req := httptest.NewRequest(http.MethodPost, "/internal/admin/secrets/rewrap", nil)
		want := http.StatusUnauthorized
		if authenticated {
			req.Header.Set("X-API-KEY", key)
			want = http.StatusOK
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != want {
			t.Fatalf("rewrap status %d, want %d", res.Code, want)
		}
		if authenticated {
			var response map[string]int
			if err := json.Unmarshal(res.Body.Bytes(), &response); err != nil || !reflect.DeepEqual(response, map[string]int{"rewrapped": 0}) {
				t.Fatalf("unexpected rewrap response: %v, %v", response, err)
			}
		}
	}
}
