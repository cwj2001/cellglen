package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
)

// ClusterConfiguration is the complete static remote-controller configuration.
// Runtime draining, registered identity and custody are deliberately not inputs.
type ClusterConfiguration struct {
	ClusterID          string
	ControllerIdentity string
	Nodes              []core.NodeConfig
	MaxSnapshots       int
}

// ConfigurationPublication is an immutable decision, including its original CAS.
type ConfigurationPublication struct {
	Revision         uint64
	PreviousRevision uint64
	ID               string
	Configuration    ClusterConfiguration
}

func canonicalConfiguration(cfg ClusterConfiguration) (ClusterConfiguration, []byte, string, error) {
	if strings.TrimSpace(cfg.ClusterID) == "" || strings.TrimSpace(cfg.ControllerIdentity) == "" || len(cfg.Nodes) == 0 || cfg.MaxSnapshots <= 0 || cfg.MaxSnapshots > math.MaxInt32 {
		return ClusterConfiguration{}, nil, "", ErrConfigurationConflict
	}
	cfg.Nodes = append([]core.NodeConfig(nil), cfg.Nodes...)
	sort.Slice(cfg.Nodes, func(i, j int) bool { return cfg.Nodes[i].ID < cfg.Nodes[j].ID })
	for i, n := range cfg.Nodes {
		if err := validateNode(n); err != nil {
			return ClusterConfiguration{}, nil, "", err
		}
		if n.Address == "" || (i > 0 && cfg.Nodes[i-1].ID == n.ID) {
			return ClusterConfiguration{}, nil, "", ErrConfigurationConflict
		}
	}
	body, err := json.Marshal(cfg)
	if err != nil {
		return ClusterConfiguration{}, nil, "", ErrConfigurationConflict
	}
	digest := sha256.Sum256(body)
	return cfg, body, hex.EncodeToString(digest[:]), nil
}

// Lock in node-before-metadata order, also used by unpublished configuration
// writers. Metadata's mode permits readers (including PR121 action decisions)
// while excluding other writers; no network observation happens under locks.
func lockConfiguration(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, "LOCK TABLE cluster_nodes IN EXCLUSIVE MODE"); err != nil {
		return databaseError(err)
	}
	if _, err := tx.ExecContext(ctx, "LOCK TABLE cluster_policy_metadata IN SHARE ROW EXCLUSIVE MODE"); err != nil {
		return databaseError(err)
	}
	return nil
}

func requireUnpublished(ctx context.Context, tx *sql.Tx) error {
	var exists bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM configuration_publications)").Scan(&exists); err != nil {
		return databaseError(err)
	}
	if exists {
		return ErrConfigurationConflict
	}
	return nil
}

const publicationColumns = "revision,previous_revision,id,configuration"

func scanConfigurationPublication(row scanner) (ConfigurationPublication, error) {
	var p ConfigurationPublication
	var revision, previous int64
	var body []byte
	if err := row.Scan(&revision, &previous, &p.ID, &body); errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	} else if err != nil {
		return p, databaseError(err)
	}
	if revision <= 0 || previous < 0 || previous != revision-1 || json.Unmarshal(body, &p.Configuration) != nil {
		return ConfigurationPublication{}, ErrConfigurationConflict
	}
	cfg, _, id, err := canonicalConfiguration(p.Configuration)
	if err != nil || id != p.ID {
		return ConfigurationPublication{}, ErrConfigurationConflict
	}
	p.Revision, p.PreviousRevision, p.Configuration = uint64(revision), uint64(previous), cfg
	return p, nil
}

// PublishConfiguration atomically replaces static policy and records the CAS
// decision. An exact original retry returns its historical receipt even after a
// later publication; it never restores old policy or revalidates expired proofs.
func (s *Store) PublishConfiguration(ctx context.Context, expectedRevision uint64, cfg ClusterConfiguration, proofs ...NodeProof) (ConfigurationPublication, error) {
	if s.local {
		return ConfigurationPublication{}, ErrConfigurationConflict
	}
	cfg, body, id, err := canonicalConfiguration(cfg)
	if err != nil {
		return ConfigurationPublication{}, err
	}
	if expectedRevision > math.MaxInt64 {
		return ConfigurationPublication{}, ErrConfigurationConflict
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ConfigurationPublication{}, databaseError(err)
	}
	defer tx.Rollback()
	if err = lockConfiguration(ctx, tx); err != nil {
		return ConfigurationPublication{}, err
	}
	original, err := scanConfigurationPublication(tx.QueryRowContext(ctx, "SELECT "+publicationColumns+" FROM configuration_publications WHERE previous_revision=$1 AND id=$2", int64(expectedRevision), id))
	if err == nil {
		return original, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return ConfigurationPublication{}, err
	}
	var revision int64
	if err = tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(revision),0) FROM configuration_publications").Scan(&revision); err != nil {
		return ConfigurationPublication{}, databaseError(err)
	}
	if uint64(revision) != expectedRevision || revision == math.MaxInt64 {
		return ConfigurationPublication{}, ErrConfigurationConflict
	}
	if err = configureClusterIDTx(ctx, tx, cfg.ClusterID); err != nil {
		return ConfigurationPublication{}, err
	}
	if err = s.configureNodesTx(ctx, tx, cfg.Nodes, proofs); err != nil {
		return ConfigurationPublication{}, err
	}
	if err = configureSnapshotLimitTx(ctx, tx, cfg.MaxSnapshots); err != nil {
		return ConfigurationPublication{}, err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO configuration_publications(revision,previous_revision,id,configuration) VALUES($1,$2,$3,$4)", revision+1, revision, id, string(body)); err != nil {
		return ConfigurationPublication{}, databaseError(err)
	}
	if err = tx.Commit(); err != nil {
		return ConfigurationPublication{}, databaseError(err)
	}
	return ConfigurationPublication{Revision: uint64(revision) + 1, PreviousRevision: uint64(revision), ID: id, Configuration: cfg}, nil
}

// RegisterPublishedNode binds an authenticated proof only while its publication
// is still current. The revision check and registration share the publication
// lock and transaction, so a superseding publication cannot race the write.
func (s *Store) RegisterPublishedNode(ctx context.Context, revision uint64, proof NodeProof) (core.Node, error) {
	if s.local {
		return core.Node{}, ErrConfigurationConflict
	}
	if revision == 0 || revision > math.MaxInt64 {
		return core.Node{}, ErrConfigurationConflict
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return core.Node{}, databaseError(err)
	}
	defer tx.Rollback()
	if err = lockConfiguration(ctx, tx); err != nil {
		return core.Node{}, err
	}
	var current int64
	if err = tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(revision),0) FROM configuration_publications").Scan(&current); err != nil {
		return core.Node{}, databaseError(err)
	}
	if uint64(current) != revision {
		return core.Node{}, ErrConfigurationConflict
	}
	n, err := s.registerNodeTx(ctx, tx, proof)
	if err != nil {
		return n, err
	}
	return n, databaseError(tx.Commit())
}

// Configuration reads the latest authoritative receipt, not a local cache.
func (s *Store) Configuration(ctx context.Context) (ConfigurationPublication, error) {
	if s.local {
		return ConfigurationPublication{}, ErrConfigurationConflict
	}
	return scanConfigurationPublication(s.db.QueryRowContext(ctx, "SELECT "+publicationColumns+" FROM configuration_publications ORDER BY revision DESC LIMIT 1"))
}

// JoinConfiguration is strictly read-only and compares publication and actual
// policy in one repeatable-read snapshot. Runtime state/custody remain untouched.
func (s *Store) JoinConfiguration(ctx context.Context, cfg ClusterConfiguration) (ConfigurationPublication, error) {
	if s.local {
		return ConfigurationPublication{}, ErrConfigurationConflict
	}
	_, body, _, err := canonicalConfiguration(cfg)
	if err != nil {
		return ConfigurationPublication{}, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return ConfigurationPublication{}, databaseError(err)
	}
	defer tx.Rollback()
	p, err := scanConfigurationPublication(tx.QueryRowContext(ctx, "SELECT "+publicationColumns+" FROM configuration_publications ORDER BY revision DESC LIMIT 1"))
	if errors.Is(err, ErrNotFound) {
		return ConfigurationPublication{}, ErrConfigurationConflict
	}
	if err != nil {
		return ConfigurationPublication{}, err
	}
	_, published, _, err := canonicalConfiguration(p.Configuration)
	if err != nil || !bytes.Equal(body, published) {
		return ConfigurationPublication{}, ErrConfigurationConflict
	}
	var cluster, limit sql.NullString
	if err = tx.QueryRowContext(ctx, "SELECT (SELECT value FROM cluster_policy_metadata WHERE key='cluster_id'),(SELECT value FROM cluster_policy_metadata WHERE key='max_snapshots')").Scan(&cluster, &limit); err != nil {
		return ConfigurationPublication{}, databaseError(err)
	}
	if !cluster.Valid || !limit.Valid || cluster.String != p.Configuration.ClusterID || limit.String != strconv.Itoa(p.Configuration.MaxSnapshots) {
		return ConfigurationPublication{}, ErrConfigurationConflict
	}
	rows, err := tx.QueryContext(ctx, "SELECT n.id,n.address,n.template_id,n.max_instances,n.port_min,n.port_max,n.cpu,n.memory,n.disk,p.max_snapshots,p.version FROM cluster_nodes n LEFT JOIN node_policy p ON p.node_id=n.id ORDER BY n.id COLLATE \"C\"")
	if err != nil {
		return ConfigurationPublication{}, databaseError(err)
	}
	index := 0
	for rows.Next() {
		var n core.NodeConfig
		var snapshots, version sql.NullInt64
		if err = rows.Scan(&n.ID, &n.Address, &n.TemplateID, &n.MaxInstances, &n.PortMin, &n.PortMax, &n.CPUCount, &n.MemoryMB, &n.DiskSizeMB, &snapshots, &version); err != nil {
			rows.Close()
			return ConfigurationPublication{}, databaseError(err)
		}
		if index >= len(p.Configuration.Nodes) || n != p.Configuration.Nodes[index] || !snapshots.Valid || snapshots.Int64 != int64(p.Configuration.MaxSnapshots) || !version.Valid || version.Int64 <= 0 {
			rows.Close()
			return ConfigurationPublication{}, ErrConfigurationConflict
		}
		index++
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return ConfigurationPublication{}, databaseError(err)
	}
	if index != len(p.Configuration.Nodes) {
		return ConfigurationPublication{}, ErrConfigurationConflict
	}
	if err = tx.Commit(); err != nil {
		return ConfigurationPublication{}, databaseError(err)
	}
	return p, nil
}
