package nodeagent

import (
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestNormalizeVolumeCapacityAndCatalogScope(t *testing.T) {
	base := Config{
		ID: "node-a", ClusterID: "cluster-a", ControllerIdentity: "controller", Listen: "127.0.0.1:9443",
		ControlPlaneURL: "https://127.0.0.1:8443", TemplateID: "fixed-template", PortMin: 40000, PortMax: 40010,
		Worker: worker.Config{CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024},
	}
	objects := volumes.NewMemoryObjectClient()
	for _, tc := range []struct {
		name          string
		volumes       VolumeNodeConfig
		local         bool
		backend, mode string
		wantError     string
	}{
		{name: "remote object cap", volumes: VolumeNodeConfig{Backend: "object", MaxTotalBytes: 1}, wantError: "volumes.maxTotalBytes"},
		{name: "remote inferred object cap", volumes: VolumeNodeConfig{ObjectClient: objects, MaxTotalBytes: 1}, wantError: "volumes.maxTotalBytes"},
		{name: "embedded object cap", volumes: VolumeNodeConfig{Backend: "object", CatalogMode: VolumeCatalogLocalSQLite, ObjectSweep: true, MaxTotalBytes: 1}, local: true, wantError: "volumes.maxTotalBytes"},
		{name: "embedded inferred object cap", volumes: VolumeNodeConfig{ObjectClient: objects, CatalogMode: VolumeCatalogLocalSQLite, ObjectSweep: true, MaxTotalBytes: 1}, local: true, wantError: "volumes.maxTotalBytes"},
		{name: "remote object sqlite", volumes: VolumeNodeConfig{Backend: "object", CatalogMode: VolumeCatalogLocalSQLite}, wantError: `catalogMode "local-sqlite"`},
		{name: "remote inferred object sqlite", volumes: VolumeNodeConfig{ObjectClient: objects, CatalogMode: VolumeCatalogLocalSQLite}, wantError: `catalogMode "local-sqlite"`},
		{name: "remote object default catalog", volumes: VolumeNodeConfig{Backend: "object"}, backend: "object", mode: VolumeCatalogController},
		{name: "remote inferred object default catalog", volumes: VolumeNodeConfig{ObjectClient: objects}, backend: "object", mode: VolumeCatalogController},
		{name: "remote direct postgres compatibility", volumes: VolumeNodeConfig{Backend: "object", PostgresDSNFile: "volumes.dsn"}, backend: "object", mode: VolumeCatalogPostgres},
		{name: "remote local sqlite", volumes: VolumeNodeConfig{Backend: "local", CatalogMode: VolumeCatalogLocalSQLite, MaxTotalBytes: 1}, backend: "local", mode: VolumeCatalogLocalSQLite},
		{name: "remote default local sqlite", volumes: VolumeNodeConfig{MaxTotalBytes: 1}, backend: "local", mode: VolumeCatalogLocalSQLite},
		{name: "embedded local cap", volumes: VolumeNodeConfig{MaxTotalBytes: 1}, local: true, backend: "local", mode: VolumeCatalogLocalSQLite},
		{name: "embedded object sweep", volumes: VolumeNodeConfig{ObjectClient: objects, CatalogMode: VolumeCatalogLocalSQLite, ObjectSweep: true}, local: true, backend: "object", mode: VolumeCatalogLocalSQLite},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			cfg.Volumes = &tc.volumes
			got, err := NormalizeConfigFields(cfg, tc.local)
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("expected %q rejection, got %v", tc.wantError, err)
				}
				return
			}
			mustOK(t, err)
			if got.Volumes.Backend != tc.backend || got.Volumes.CatalogMode != tc.mode ||
				got.Volumes.MaxTotalBytes != tc.volumes.MaxTotalBytes || got.Volumes.ObjectSweep != tc.volumes.ObjectSweep || got.Volumes.ObjectClient != tc.volumes.ObjectClient {
				t.Fatalf("normalization lost volume settings: %+v", got.Volumes)
			}
		})
	}
}
