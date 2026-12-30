package server

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/testpg"
)

func TestReadOnlyTemplateReplicaReconcilesAbandonedBuilds(t *testing.T) {
	ctx := t.Context()
	pg := testpg.New(t)
	cfg := store.Config{DataDir: pg.DataDir, DSNFile: pg.DSNFile, Schema: pg.Schema}
	builder, err := store.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer builder.Close()
	cfg.DataDir = filepath.Join(t.TempDir(), "reader")
	reader, err := store.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	now := time.Unix(1_800_000_000, 0).UTC()
	reader.Now = func() time.Time { return now }
	reserve := func(t *testing.T, id string) templatebuild.BuildRecord {
		t.Helper()
		rec := templatebuild.BuildRecord{
			Spec: templatebuild.BuildSpec{TemplateID: id, Alias: id + "-alias"}, BuildID: "build-" + id,
			Status: templatebuild.StatusBuilding, CreatedAt: now, UpdatedAt: now,
		}
		if err := builder.ReserveTemplate(ctx, rec); err != nil {
			t.Fatal(err)
		}
		return rec
	}
	abandoned, active := reserve(t, "abandoned"), reserve(t, "active")
	s := &Server{
		sandboxGateway: &sandboxGateway{router: newExecutionRouter(time.Minute)},
		policy:         &clusterPolicy{db: reader},
	}
	if err := s.initTemplateCache(ctx); err != nil {
		t.Fatal(err)
	}
	now = now.Add(templatebuild.DefaultTemplateLeaseStaleTTL)
	if err := builder.HeartbeatTemplate(ctx, active.Spec.TemplateID, active.BuildID, active.Status, now); err != nil {
		t.Fatal(err)
	}
	// Exercise the periodic refresh's read path without a builder manager
	// and without waiting for the production poll interval.
	records, err := s.listManagedTemplates(ctx)
	if err != nil || len(records) != 2 {
		t.Fatalf("refresh = %+v, %v", records, err)
	}
	if got := records[0]; got.BuildID != abandoned.BuildID || got.Status != templatebuild.StatusError || !got.FinishedAt.Equal(now) {
		t.Fatalf("refresh kept the abandoned build in progress: %+v", got)
	}
	if got := records[1]; got.BuildID != active.BuildID || got.Status != templatebuild.StatusBuilding || !got.UpdatedAt.Equal(now) {
		t.Fatalf("refresh rejected the heartbeating build: %+v", got)
	}
	if got, err := builder.LookupTemplate(ctx, abandoned.Spec.Alias); err != nil || got.Status != templatebuild.StatusError {
		t.Fatalf("read-only controller did not persist the failure: %+v, %v", got, err)
	}
	if _, _, _, err := s.resolveTemplate(ctx, abandoned.Spec.Alias); !errors.Is(err, templatebuild.ErrNotReady) {
		t.Fatalf("failed build lost its name reservation: %v", err)
	}

	t.Run("failed bundle deletion after stale build takeover", func(t *testing.T) {
		rec := reserve(t, "blocked-delete")
		now = now.Add(templatebuild.DefaultTemplateLeaseStaleTTL)
		root := t.TempDir()
		bundles := filepath.Join(root, "bundles")
		m, err := templatebuild.NewManager(templatebuild.Config{
			Enabled: true, Builder: templatebuild.FakeBuilder{}, Store: templatebuild.StoreConfig{LocalDir: bundles},
			WorkDir: filepath.Join(root, "builds"),
		}, reader, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		if err := os.Remove(bundles); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(bundles, []byte("not a directory"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := m.DeleteTemplate(ctx, rec.Spec.TemplateID); err == nil || !strings.Contains(err.Error(), "delete template bundle") {
			t.Fatalf("delete did not reach the failed artifact store: %v", err)
		}
		if got, err := builder.LookupTemplate(ctx, rec.Spec.Alias); err != nil || got.Status != templatebuild.StatusError ||
			got.Error != "stale template build aborted during delete" || !got.FinishedAt.Equal(now) {
			t.Fatalf("failed deletion left the abandoned reservation in progress: %+v, %v", got, err)
		}
	})
}
