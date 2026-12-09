package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestOpenClusterPolicyLocalZeroPostgres(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}

	cfg := Config{
		Listen:                       "127.0.0.1:8443",
		DataDir:                      dir,
		TemplateID:                   "base",
		ManagementBodyTimeoutSeconds: 10,
		DefaultTimeoutSeconds:        300,
		MaxTimeoutSeconds:            3600,
		MaxInstances:                 4,
		MaxSnapshots:                 16,
		PortMin:                      40000,
		PortMax:                      40099,
		ClusterID:                    "local",
		APIKeySHA256:                 strings.Repeat("a", 64),
		Worker: worker.Config{
			CPUCount:                1,
			MemoryMB:                512,
			DiskSizeMB:              1024,
			OperationTimeoutSeconds: 60,
		},
	}

	normalized, err := NormalizeConfigFields(cfg)
	if err != nil {
		t.Fatalf("NormalizeConfigFields local zero-PG: %v", err)
	}
	policy, err := openClusterPolicy(context.Background(), normalized)
	if err != nil {
		t.Fatalf("openClusterPolicy local zero-PG: %v", err)
	}
	defer policy.Close()

	if err := policy.db.ConfigureClusterID(context.Background(), "local"); err != nil {
		t.Fatalf("ConfigureClusterID: %v", err)
	}

	// Setting postgresSchema without postgresDsnFile must fail closed.
	badSchema := cfg
	badSchema.PostgresSchema = "custom"
	if _, err := NormalizeConfigFields(badSchema); err == nil {
		t.Fatal("accepted postgresSchema without postgresDsnFile")
	}

	// Remote mode without postgresDsnFile must fail closed in openClusterPolicy.
	remoteCfg := cfg
	remoteCfg.Nodes = []core.NodeConfig{{
		ID:           "node-a",
		Address:      "https://127.0.0.1:9443",
		TemplateID:   "base",
		MaxInstances: 4,
		PortMin:      40000,
		PortMax:      40099,
		CPUCount:     1,
		MemoryMB:     512,
		DiskSizeMB:   1024,
	}}
	if p, err := openClusterPolicy(context.Background(), remoteCfg); err == nil {
		p.Close()
		t.Fatal("remote mode opened policy store without PostgreSQL DSN")
	}
}
