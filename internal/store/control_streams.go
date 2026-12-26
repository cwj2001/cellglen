package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/cwj2001/cellglen/internal/controlstreams"
)

// Additive tables: neither the legacy node policy CAS nor configuration
// publications allocate revisions for either stream. Identity has no rollback
// API or history selector. Policy is append-only, including rollback.
const controlStreamSchema = `
CREATE TABLE IF NOT EXISTS identity_topology_stream (
 cluster_id TEXT PRIMARY KEY, revision BIGINT NOT NULL CHECK(revision>0), snapshot TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS policy_governance_stream (
 cluster_id TEXT NOT NULL, revision BIGINT NOT NULL CHECK(revision>0), bundle TEXT NOT NULL,
 PRIMARY KEY(cluster_id,revision)
);`

func (s *Store) IdentityHead(ctx context.Context, cluster string) (controlstreams.IdentityTopologySnapshot, error) {
	return s.IdentitySince(ctx, cluster, 0)
}

func (s *Store) IdentitySince(ctx context.Context, cluster string, since uint64) (controlstreams.IdentityTopologySnapshot, error) {
	var snapshot controlstreams.IdentityTopologySnapshot
	var raw string
	var revision uint64
	err := s.db.QueryRowContext(ctx, `SELECT revision,snapshot FROM identity_topology_stream WHERE cluster_id=$1 AND revision>$2`, cluster, since).Scan(&revision, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return snapshot, nil
	}
	if err != nil {
		return snapshot, databaseError(err)
	}
	if json.Unmarshal([]byte(raw), &snapshot) != nil || snapshot.ClusterID != cluster || snapshot.Revision != revision {
		return snapshot, errors.New("invalid identity stream head")
	}
	return snapshot, nil
}

func (s *Store) PutIdentity(ctx context.Context, snapshot controlstreams.IdentityTopologySnapshot) error {
	b, err := json.Marshal(snapshot)
	if err != nil || len(b) > controlstreams.MaxBytes || len(snapshot.Signature) == 0 {
		return errors.New("invalid signed snapshot")
	}
	var res sql.Result
	if snapshot.Revision == 1 {
		res, err = s.db.ExecContext(ctx, `INSERT INTO identity_topology_stream(cluster_id,revision,snapshot) VALUES($1,1,$2)`, snapshot.ClusterID, string(b))
	} else {
		res, err = s.db.ExecContext(ctx, `UPDATE identity_topology_stream SET revision=$1,snapshot=$2 WHERE cluster_id=$3 AND revision=$4`, snapshot.Revision, string(b), snapshot.ClusterID, snapshot.Revision-1)
	}
	if err != nil {
		return databaseError(err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return ErrConflict
	}
	return nil
}

func (s *Store) AppendPolicy(ctx context.Context, p controlstreams.PolicyBundle) error {
	b, err := json.Marshal(p)
	if err != nil || len(b) > controlstreams.MaxBytes || p.Revision == 0 {
		return errors.New("invalid policy revision")
	}
	// The primary key linearizes simultaneous publishers. A hole is never
	// accepted, including when retrying an interrupted rollback.
	res, err := s.db.ExecContext(ctx, `INSERT INTO policy_governance_stream(cluster_id,revision,bundle)
 SELECT $1,$2,$3 WHERE $4=(SELECT COALESCE(MAX(revision),0) FROM policy_governance_stream WHERE cluster_id=$1)`, p.ClusterID, p.Revision, string(b), p.Revision-1)
	if err != nil {
		return databaseError(err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return ErrConflict
	}
	return nil
}

// VisitPolicies streams an ordered suffix so a replica retains only the
// newest declaration per scope and never caches old CA bundles indefinitely.
func (s *Store) VisitPolicies(ctx context.Context, cluster string, since uint64, visit func(controlstreams.PolicyBundle) error) error {
	rows, err := s.db.QueryContext(ctx, `SELECT revision,bundle FROM policy_governance_stream WHERE cluster_id=$1 AND revision>$2 ORDER BY revision`, cluster, since)
	if err != nil {
		return databaseError(err)
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		var p controlstreams.PolicyBundle
		var rev uint64
		if err := rows.Scan(&rev, &raw); err != nil {
			return databaseError(err)
		}
		if json.Unmarshal([]byte(raw), &p) != nil || p.ClusterID != cluster || p.Revision != rev || rev != since+1 {
			return errors.New("invalid policy history")
		}
		if err := visit(p); err != nil {
			return err
		}
		since = rev
	}
	return databaseError(rows.Err())
}

func (s *Store) PolicyRevision(ctx context.Context, cluster string, rev uint64) (controlstreams.PolicyBundle, error) {
	var p controlstreams.PolicyBundle
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT bundle FROM policy_governance_stream WHERE cluster_id=$1 AND revision=$2`, cluster, rev).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	if err != nil {
		return p, databaseError(err)
	}
	if json.Unmarshal([]byte(raw), &p) != nil || p.Revision != rev || p.ClusterID != cluster {
		return p, errors.New("invalid policy history")
	}
	return p, nil
}
