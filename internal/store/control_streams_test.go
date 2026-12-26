package store

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/testpg"
)

func TestPolicyHistoryCASAndReopen(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			ctx := t.Context()
			cfg := Config{DataDir: t.TempDir()}
			if err := os.Chmod(cfg.DataDir, 0700); err != nil {
				t.Fatal(err)
			}
			if backend == "postgres" {
				pg := testpg.New(t)
				cfg = Config{DataDir: pg.DataDir, DSNFile: pg.DSNFile, Schema: pg.Schema}
			}
			open := func() *Store {
				var db *Store
				var err error
				if backend == "postgres" {
					db, err = Open(ctx, cfg)
				} else {
					db, err = OpenLocal(ctx, cfg.DataDir)
				}
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { db.Close() })
				return db
			}
			db := open()
			p := controlstreams.PolicyLogEntry{PolicyBundle: controlstreams.PolicyBundle{ClusterID: "c", SchemaVersion: 1, Revision: 1, Scope: controlstreams.PolicyScope{Kind: controlstreams.ScopeCluster}, IssuedAt: time.Now().UTC(), Governance: &controlstreams.GovernancePolicy{MaxInstances: new(3)}}}
			if err := db.AppendPolicy(ctx, p); err != nil {
				t.Fatal(err)
			}
			p.Governance.MaxInstances = new(5)
			for _, r := range []uint64{1, 3} {
				p.Revision = r
				if err := db.AppendPolicy(ctx, p); !errors.Is(err, ErrConflict) {
					t.Fatalf("rev %d: %v", r, err)
				}
			}
			p.Revision = 2
			if err := db.AppendPolicy(ctx, p); err != nil {
				t.Fatal(err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			db = open()
			var first controlstreams.PolicyLogEntry
			if err := db.VisitPolicies(ctx, "c", 0, func(p controlstreams.PolicyLogEntry) error {
				if p.Revision == 1 {
					first = p
				}
				return nil
			}); err != nil || first.Governance == nil || *first.Governance.MaxInstances != 3 {
				t.Fatal("history mutated", err)
			}
			var last uint64
			if err := db.VisitPolicies(ctx, "c", 1, func(p controlstreams.PolicyLogEntry) error { last = p.Revision; return nil }); err != nil || last != 2 {
				t.Fatalf("suffix: %d %v", last, err)
			}
		})
	}
}
