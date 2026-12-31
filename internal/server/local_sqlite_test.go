package server

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/store"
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

	var metrics strings.Builder
	if err := store.WritePostgresPoolMetrics(&metrics, policy.db.PostgresDB()); err != nil || metrics.Len() != 0 {
		t.Fatalf("SQLite produced PostgreSQL pool metrics: %q (%v)", metrics.String(), err)
	}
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

type localPressureObservations struct {
	*controllerResourceObservations
}

func (s localPressureObservations) Observe(now time.Time) (worker.ResourceObservation, error) {
	obs, err := s.controllerResourceObservations.Observe(now)
	obs.MemoryAvailableBytes = 6 << 30 // 2 GiB free out of 28 GiB allocatable.
	return obs, err
}

func TestLocalNodeConditions(t *testing.T) {
	for _, tc := range []struct {
		name, json, reason string
		fill               bool
	}{
		{name: "omitted", reason: "HighPhysicalMemoryUtilization"},
		{name: "empty", json: `{}`},
		{name: "zero", json: `{"memoryPressurePercent":0,"diskPressurePercent":0}`},
		{name: "explicit", json: `{"memoryPressurePercent":10}`, fill: true, reason: "HighMemoryUtilization"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := reloadConfig(t, nil)
			node, engine := newJournalHTTPNode(t, cfg.TemplateID, cfg.Worker.OperationTimeoutSeconds)
			cfg.DataDir, cfg.Worker = t.TempDir(), node.Worker
			cfg.DefaultStorageMode = "none"
			cfg.NodeResources = worker.NodeResourceConfig{
				StateDir: filepath.Join(cfg.DataDir, "resources"), MemoryPolicy: worker.Guaranteed, MemoryPoolBytes: 1 << 30,
			}
			data, err := json.Marshal(struct {
				Config
				Conditions json.RawMessage `json:"conditions,omitempty"`
			}{cfg, json.RawMessage(tc.json)})
			if err != nil {
				t.Fatal(err)
			}
			cfg, err = DecodeConfig(data)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err = NormalizeConfigFields(cfg)
			if err != nil {
				t.Fatal(err)
			}

			// Use the production embedded-agent configuration with numeric
			// observations and the same journal engine used by local HTTP tests.
			s := &Server{sandboxGateway: &sandboxGateway{cfg: cfg}}
			local := s.localNodeConfig(core.NodeConfig{
				ID: "local", TemplateID: cfg.TemplateID, MaxInstances: cfg.MaxInstances, PortMin: cfg.PortMin, PortMax: cfg.PortMax,
			})
			resources, err := worker.NewNodeResourcesWithObservationSource(local.NodeResources, localPressureObservations{newControllerResourceObservations()})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { resources.Close() })
			service, err := nodeagent.NewLocal(local, engine, resources)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { service.Close() })
			requireControllerResourceReady(t, resources, cfg.Worker)

			if tc.fill {
				claim, err := resources.Acquire(t.Context(), "pressure", cfg.Worker.Home, 500, int64(cfg.Worker.MemoryMB)<<20)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { claim.Finish(false, false) })
			}
			info, err := service.Info(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			got := info.Conditions
			if tc.reason == "" {
				if len(got) != 0 {
					t.Fatalf("disabled conditions were reported: %+v", got)
				}
			} else if len(got) != 1 || got[0].Type != nodeagent.NodeConditionMemoryPressure || got[0].Status != nodeagent.ConditionTrue || got[0].Reason != tc.reason {
				t.Fatalf("got conditions %+v, want memory pressure %s", got, tc.reason)
			}
		})
	}
}

func TestLocalNodeConditionsValidation(t *testing.T) {
	for _, options := range []nodeagent.NodeConditionConfig{
		{MemoryPressurePercent: -1}, {DiskPressurePercent: 101}, {KVMDevicePath: "bad\x00path"}, {MemoryPressurePercent: math.NaN()},
	} {
		cfg := Config{Conditions: &options}
		if _, err := NormalizeConfigFields(cfg); err == nil || !strings.Contains(err.Error(), "invalid node conditions") {
			t.Fatalf("unexpected validation error: %v", err)
		}
		if !math.IsNaN(options.MemoryPressurePercent) {
			data, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = DecodeConfig(data); err == nil || !strings.Contains(err.Error(), "invalid node conditions") {
				t.Fatalf("unexpected decode error: %v", err)
			}
		}
	}
}
