package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
)

func localTestDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func testUnboundVaultKeyEntries(t *testing.T, open func(*testing.T, string) (*Store, error)) {
	t.Helper()
	for _, tc := range []struct {
		name string
		ok   bool
	}{
		{"private key", true},
		{"public key file", false},
		{"symlink", false},
		{"hardlink", false},
		{"oversized", false},
		{"empty", false},
		{"malformed", false},
		{"interrupted key write", true},
		{"interrupted key link", true},
		{"untrusted temporary", false},
		{"operator backup", false},
		{"override key", false},
		{"bound directory", true},
		{"directory", false},
		{"secrets.sqlite", false},
		{"stray", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := localTestDir(t)
			path := filepath.Join(dir, "secrets.key")
			write := func(path, data string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			key := strings.Repeat("a0", 32) + "\n"
			temp := filepath.Join(dir, ".cellglen-secrets-key-tmp-12345")
			var retained string
			switch tc.name {
			case "private key":
				write(path, key)
			case "public key file":
				write(path, key)
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink", "hardlink":
				other := filepath.Join(filepath.Dir(dir), "original")
				write(other, key)
				link := os.Link
				if tc.name == "symlink" {
					link = os.Symlink
				}
				if err := link(other, path); err != nil {
					t.Fatal(err)
				}
			case "oversized":
				write(path, key+strings.Repeat(" ", 256))
			case "empty":
				write(path, "")
			case "malformed":
				write(path, strings.Repeat("z", 64)+"\n")
			case "interrupted key write":
				write(temp, "partial")
			case "interrupted key link":
				write(temp, key)
				if err := os.Link(temp, path); err != nil {
					t.Fatal(err)
				}
			case "untrusted temporary":
				write(temp, "partial")
				if err := os.Chmod(temp, 0644); err != nil {
					t.Fatal(err)
				}
			case "operator backup":
				retained = filepath.Join(dir, ".secrets.key-20261212")
				write(retained, key)
			case "override key":
				retained = temp
				write(retained, key)
				t.Setenv("CELLGLEN_SECRETS_KEY_FILE", " "+retained+" \n")
			case "bound directory":
				s, err := open(t, dir)
				if err != nil {
					t.Fatal(err)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				retained = temp
				write(retained, key)
			case "directory":
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			default:
				write(filepath.Join(dir, tc.name), "not new")
			}
			s, err := open(t, dir)
			if s != nil {
				defer s.Close()
			}
			if (err == nil) != tc.ok {
				t.Fatalf("binding error=%v, want success=%t", err, tc.ok)
			}
			if strings.HasPrefix(tc.name, "interrupted") {
				if _, err := os.Lstat(temp); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("interrupted key left its temporary file: %v", err)
				}
			}
			if retained != "" {
				got, err := os.ReadFile(retained)
				defer clear(got)
				if err != nil || string(got) != key {
					t.Fatalf("key recovery did not preserve the existing file: %v", err)
				}
			}
			if !tc.ok {
				for _, marker := range []string{"postgres-state.json", "policy.sqlite"} {
					if _, err := os.Lstat(filepath.Join(dir, marker)); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("refused binding wrote %s: %v", marker, err)
					}
				}
			}
		})
	}
}

func TestOpenLocalFirstBindingWithVaultKey(t *testing.T) {
	testUnboundVaultKeyEntries(t, func(_ *testing.T, dir string) (*Store, error) {
		return OpenLocal(context.Background(), dir)
	})
}

func TestOpenLocalLifecyclePolicyAndRestart(t *testing.T) {
	ctx := context.Background()
	dir := localTestDir(t)

	s, err := OpenLocal(ctx, dir)
	if err != nil {
		t.Fatalf("OpenLocal fresh: %v", err)
	}
	// Dual owner lock must be refused while active.
	if second, err := OpenLocal(ctx, dir); !errors.Is(err, ErrInUse) {
		if second != nil {
			second.Close()
		}
		t.Fatalf("second active OpenLocal succeeded or wrong error: %v", err)
	}

	if err := s.ConfigureClusterID(ctx, "local-appliance"); err != nil {
		t.Fatalf("ConfigureClusterID: %v", err)
	}
	if id, err := s.ClusterID(ctx); err != nil || id != "local-appliance" {
		t.Fatalf("ClusterID: %q %v", id, err)
	}
	if err := s.ConfigureClusterID(ctx, "different-cluster"); !errors.Is(err, ErrOwnerMismatch) {
		t.Fatalf("ConfigureClusterID changed existing cluster: %v", err)
	}

	localNode := core.NodeConfig{
		ID:           "local",
		TemplateID:   "base",
		MaxInstances: 8,
		PortMin:      40000,
		PortMax:      40199,
		CPUCount:     1,
		MemoryMB:     512,
		DiskSizeMB:   1024,
	}
	if err := s.ConfigureNodes(ctx, []core.NodeConfig{localNode}); err != nil {
		t.Fatalf("ConfigureNodes: %v", err)
	}
	if err := s.ConfigureSnapshotLimit(ctx, 16); err != nil {
		t.Fatalf("ConfigureSnapshotLimit: %v", err)
	}

	p := NodeProof{
		Owner:              core.ExecutionOwner{NodeID: "local", Incarnation: "inc-1", Generation: 1},
		PoolIdentity:       "pool-local-1",
		NativeHomeIdentity: "home-local-1",
		Quiescent:          true,
		Heartbeat: core.NodeHeartbeat{
			ID:          "local",
			Incarnation: "inc-1",
			TemplateID:  "base",
			CPUCount:    1,
			MemoryMB:    512,
			DiskSizeMB:  1024,
		},
	}
	if _, err := s.RegisterNode(ctx, p); err != nil {
		t.Fatalf("RegisterNode: %v", err)
	}

	view, err := s.ReadNodePolicy(ctx, "local")
	if err != nil {
		t.Fatalf("ReadNodePolicy: %v", err)
	}
	if view.Incarnation != "inc-1" || view.Policy.MaxInstances != 8 || view.Policy.MaxSnapshots != 16 || view.Policy.Draining {
		t.Fatalf("unexpected policy view: %+v", view)
	}

	// Policy actions work identically in local mode.
	req := NodePolicyActionRequest{
		ActionID:         "drain-local-1",
		ClusterID:        "local-appliance",
		NodeID:           "local",
		Incarnation:      "inc-1",
		ExpectedRevision: view.Policy.Version,
		State:            core.NodeDraining,
		MaxInstances:     view.Policy.MaxInstances,
		MaxSnapshots:     view.Policy.MaxSnapshots,
	}
	action, err := s.DecideNodePolicyAction(ctx, req, "")
	if err != nil || action.Decision != "committed" || !action.Policy.Draining || !action.Current {
		t.Fatalf("DecideNodePolicyAction drain: %+v %v", action, err)
	}
	if err := s.MarkNodePolicyActionApplied(ctx, action); err != nil {
		t.Fatalf("MarkNodePolicyActionApplied: %v", err)
	}
	readBack, err := s.ReadNodePolicyAction(ctx, req.ActionID)
	if err != nil || !readBack.Applied || !readBack.Current || readBack.Decision != "committed" {
		t.Fatalf("ReadNodePolicyAction: %+v %v", readBack, err)
	}

	// Remote publication methods must fail closed in local SQLite mode.
	if _, err := s.PublishConfiguration(ctx, 0, ClusterConfiguration{}); !errors.Is(err, ErrConfigurationConflict) {
		t.Fatalf("PublishConfiguration allowed in local mode: %v", err)
	}
	if _, err := s.JoinConfiguration(ctx, ClusterConfiguration{}); !errors.Is(err, ErrConfigurationConflict) {
		t.Fatalf("JoinConfiguration allowed in local mode: %v", err)
	}
	if _, err := s.Configuration(ctx); !errors.Is(err, ErrConfigurationConflict) {
		t.Fatalf("Configuration allowed in local mode: %v", err)
	}
	if _, err := s.ReadConfigurationPolicies(ctx, ConfigurationPublication{}); !errors.Is(err, ErrConfigurationConflict) {
		t.Fatalf("ReadConfigurationPolicies allowed in local mode: %v", err)
	}

	// Reopen the existing policy as a v1 database, without the template tables.
	if _, err := s.db.ExecContext(ctx, `DROP TABLE managed_oci_refs; DROP TABLE managed_template_names; DROP TABLE managed_templates;
ALTER TABLE node_policy DROP COLUMN http_port_policy;
ALTER TABLE node_policy_actions DROP COLUMN request_http_port_policy;
ALTER TABLE node_policy_actions DROP COLUMN policy_http_port_policy;
ALTER TABLE node_policy DROP COLUMN tiered_demotion;
ALTER TABLE node_policy_actions DROP COLUMN request_tiered_demotion;
ALTER TABLE node_policy_actions DROP COLUMN policy_tiered_demotion;
UPDATE schema_version SET version=1`); err != nil {
		t.Fatal(err)
	}

	// Simulate sandboxd local execution subdirectory created after OpenLocal.
	if err := os.Mkdir(filepath.Join(dir, "execution"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Verify policy.sqlite permissions are strictly 0600.
	info, err := os.Lstat(filepath.Join(dir, localPolicyFilename))
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatalf("policy.sqlite mode/type wrong: info=%v err=%v", info, err)
	}

	// Reopen preserves state even when execution/ exists.
	reopened, err := OpenLocal(ctx, dir)
	if err != nil {
		t.Fatalf("reopen OpenLocal: %v", err)
	}
	defer reopened.Close()
	var version int
	if err := reopened.db.QueryRowContext(ctx, "SELECT version FROM schema_version WHERE singleton=1").Scan(&version); err != nil || version != 4 {
		t.Fatalf("SQLite schema upgrade: version=%d, err=%v", version, err)
	}
	got, err := reopened.NodePolicy(ctx, "local")
	if err != nil || !got.Draining || got.MaxInstances != 8 || got.MaxSnapshots != 16 {
		t.Fatalf("reopened NodePolicy mismatch: %+v %v", got, err)
	}
}

func TestOpenLocalRefusesUnsafeOrForeignDirectories(t *testing.T) {
	ctx := context.Background()

	t.Run("relative path refused", func(t *testing.T) {
		if s, err := OpenLocal(ctx, "relative/data"); err == nil {
			s.Close()
			t.Fatal("accepted relative dataDir")
		}
	})

	t.Run("postgres bound directory refused", func(t *testing.T) {
		dir := localTestDir(t)
		if err := os.WriteFile(filepath.Join(dir, "postgres-state.json"), []byte(`{"schema":"cellglen","identity":"abc"}`), 0600); err != nil {
			t.Fatal(err)
		}
		if s, err := OpenLocal(ctx, dir); err == nil {
			s.Close()
			t.Fatal("local SQLite adopted a PostgreSQL-bound directory")
		}
	})

	t.Run("non-empty unbound directory refused", func(t *testing.T) {
		dir := localTestDir(t)
		if err := os.WriteFile(filepath.Join(dir, "stray-file"), []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
		if s, err := OpenLocal(ctx, dir); err == nil {
			s.Close()
			t.Fatal("local SQLite adopted non-empty unbound directory")
		}
	})

	t.Run("permissive policy.sqlite refused", func(t *testing.T) {
		dir := localTestDir(t)
		s, err := OpenLocal(ctx, dir)
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
		dbPath := filepath.Join(dir, localPolicyFilename)
		if err := os.Chmod(dbPath, 0644); err != nil {
			t.Fatal(err)
		}
		if s2, err := OpenLocal(ctx, dir); err == nil {
			s2.Close()
			t.Fatal("accepted 0644 policy.sqlite")
		}
	})

	t.Run("symlink policy.sqlite refused", func(t *testing.T) {
		dir := localTestDir(t)
		target := filepath.Join(t.TempDir(), "other.sqlite")
		if err := os.WriteFile(target, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, localPolicyFilename)); err != nil {
			t.Fatal(err)
		}
		if s, err := OpenLocal(ctx, dir); err == nil {
			s.Close()
			t.Fatal("accepted symlink policy.sqlite")
		}
	})

	t.Run("unsupported schema version refused", func(t *testing.T) {
		dir := localTestDir(t)
		s, err := OpenLocal(ctx, dir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.ExecContext(ctx, "UPDATE schema_version SET version=99 WHERE singleton=1"); err != nil {
			t.Fatal(err)
		}
		s.Close()
		if s2, err := OpenLocal(ctx, dir); err == nil || !strings.Contains(err.Error(), "unsupported or incomplete local policy store schema version") {
			if s2 != nil {
				s2.Close()
			}
			t.Fatalf("expected schema version refusal, got %v", err)
		}
	})
}
