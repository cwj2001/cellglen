package cli

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/store"
)

type helpKind int

const (
	helpNone helpKind = iota
	helpPrimary
	helpAdv
)

func checkSubHelp(args []string) helpKind {
	for _, tok := range args {
		if tok == "--" {
			break
		}
		if tok == "--help-advanced" {
			return helpAdv
		}
		if tok == "--help" || tok == "-h" {
			return helpPrimary
		}
	}
	return helpNone
}

type clusterPGNode struct {
	ID            string `json:"id"`
	Address       string `json:"address"`
	TemplateID    string `json:"templateId,omitempty"`
	MaxInstances  int    `json:"maxInstances"`
	PortMin       int    `json:"portMin,omitempty"`
	PortMax       int    `json:"portMax,omitempty"`
	CPUCount      int    `json:"cpuCount,omitempty"`
	MemoryMB      int    `json:"memoryMB,omitempty"`
	DiskSizeMB    int    `json:"diskSizeMB,omitempty"`
	Incarnation   string `json:"incarnation"`
	State         string `json:"state"`
	PolicyVersion uint64 `json:"policyVersion"`
	MaxSnapshots  int    `json:"maxSnapshots,omitempty"`
}

type clusterPGSnapshot struct {
	Revision      uint64
	PublicationID string
	Nodes         []clusterPGNode
}

type clusterPGDSNError struct {
	msg string
}

func (e *clusterPGDSNError) Error() string { return e.msg }

type clusterOpsEnv struct {
	readPGStatus  func(ctx context.Context, cfg server.Config) (clusterPGSnapshot, error)
	publishConfig func(ctx context.Context, cfg server.Config, expectedRevision uint64) (store.ConfigurationPublication, error)
}

func defaultClusterOpsEnv() clusterOpsEnv {
	return clusterOpsEnv{
		readPGStatus:  readClusterPGStatus,
		publishConfig: server.PublishConfiguration,
	}
}

func sanitizeClusterPGError(err error) error {
	if err == nil {
		return nil
	}
	var dsnErr *clusterPGDSNError
	if errors.As(err, &dsnErr) {
		return dsnErr
	}
	if errors.Is(err, context.Canceled) {
		return errors.New("postgres query canceled")
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("postgres connection timed out")
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return errors.New("postgres query failed (SQLSTATE " + pgErr.Code + ")")
	}
	return errors.New("postgres connection unavailable")
}

// readClusterPGStatus opens a read-only PostgreSQL connection without claiming
// controller DataDir locks or mutating schema, so cluster status and dry-runs
// succeed safely even while sandboxd is running or before initial publication.
func readClusterPGStatus(ctx context.Context, cfg server.Config) (clusterPGSnapshot, error) {
	var snap clusterPGSnapshot
	if cfg.PostgresDSNFile == "" {
		return snap, &clusterPGDSNError{msg: "controller.json is missing postgresDsnFile"}
	}
	schema, err := store.NormalizeSchemaName(cfg.PostgresSchema)
	if err != nil {
		return snap, &clusterPGDSNError{msg: err.Error()}
	}
	policy, err := store.NormalizeTLSPolicy(cfg.PostgresTLSPolicy)
	if err != nil {
		return snap, &clusterPGDSNError{msg: err.Error()}
	}
	connCfg, err := store.ReadPostgresConfigWithPolicy(cfg.PostgresDSNFile, policy)
	if err != nil {
		return snap, &clusterPGDSNError{msg: err.Error()}
	}
	if policy == store.PostgresTLSInsecure {
		slog.Warn("reading PostgreSQL cluster status with insecure TLS policy; not recommended for production", "postgresTlsPolicy", policy)
	}
	if connCfg.RuntimeParams == nil {
		connCfg.RuntimeParams = map[string]string{}
	}
	connCfg.RuntimeParams["search_path"] = schema

	qctx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		qctx, cancel = context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
	}

	db := stdlib.OpenDB(*connCfg)
	defer db.Close()
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(1)

	if err := db.PingContext(qctx); err != nil {
		return snap, sanitizeClusterPGError(err)
	}

	tx, err := db.BeginTx(qctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return snap, sanitizeClusterPGError(err)
	}
	defer tx.Rollback()

	tableRows, err := tx.QueryContext(qctx,
		`SELECT table_name FROM information_schema.tables WHERE table_schema = $1 AND table_name IN ('configuration_publications', 'cluster_nodes', 'node_policy')`,
		schema,
	)
	if err != nil {
		return snap, sanitizeClusterPGError(err)
	}
	present := map[string]bool{}
	for tableRows.Next() {
		var name string
		if err := tableRows.Scan(&name); err != nil {
			tableRows.Close()
			return snap, sanitizeClusterPGError(err)
		}
		present[name] = true
	}
	if err := tableRows.Err(); err != nil {
		tableRows.Close()
		return snap, sanitizeClusterPGError(err)
	}
	tableRows.Close()

	if present["configuration_publications"] {
		var rev int64
		if err := tx.QueryRowContext(qctx, `SELECT COALESCE(MAX(revision), 0) FROM configuration_publications`).Scan(&rev); err != nil {
			return snap, sanitizeClusterPGError(err)
		}
		if rev > 0 {
			snap.Revision = uint64(rev)
			var pubID string
			if err := tx.QueryRowContext(qctx, `SELECT id FROM configuration_publications WHERE revision = $1`, rev).Scan(&pubID); err == nil {
				snap.PublicationID = pubID
			}
		}
	}

	if present["cluster_nodes"] {
		query := `SELECT n.id, n.address, n.template_id, n.max_instances, n.port_min, n.port_max, n.cpu, n.memory, n.disk, n.incarnation, n.state, 0, 0 FROM cluster_nodes n ORDER BY n.id COLLATE "C"`
		if present["node_policy"] {
			query = `SELECT n.id, n.address, n.template_id, n.max_instances, n.port_min, n.port_max, n.cpu, n.memory, n.disk, n.incarnation, n.state, COALESCE(p.version, 0), COALESCE(p.max_snapshots, 0) FROM cluster_nodes n LEFT JOIN node_policy p ON p.node_id = n.id ORDER BY n.id COLLATE "C"`
		}
		rows, err := tx.QueryContext(qctx, query)
		if err != nil {
			return snap, sanitizeClusterPGError(err)
		}
		defer rows.Close()
		for rows.Next() {
			var node clusterPGNode
			var version, maxSnaps int64
			if err := rows.Scan(
				&node.ID, &node.Address, &node.TemplateID, &node.MaxInstances,
				&node.PortMin, &node.PortMax, &node.CPUCount, &node.MemoryMB, &node.DiskSizeMB,
				&node.Incarnation, &node.State, &version, &maxSnaps,
			); err != nil {
				return snap, sanitizeClusterPGError(err)
			}
			if version > 0 {
				node.PolicyVersion = uint64(version)
			}
			if maxSnaps > 0 {
				node.MaxSnapshots = int(maxSnaps)
			}
			snap.Nodes = append(snap.Nodes, node)
		}
		if err := rows.Err(); err != nil {
			return snap, sanitizeClusterPGError(err)
		}
	}

	return snap, nil
}

func classifyPGReadError(err error) (string, string, int) {
	var dsnErr *clusterPGDSNError
	if errors.As(err, &dsnErr) {
		return "postgres_dsn_invalid", dsnErr.msg, 2
	}
	return "postgres_unavailable", sanitizeClusterPGError(err).Error(), 8
}

func isQuiescenceError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, store.ErrOwnerMismatch) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "ownership proof unavailable") ||
		strings.Contains(msg, "quiescent") ||
		strings.Contains(msg, "owner fence mismatch")
}

func classifyPublishError(err error, dir, removedNodeID string) (string, string, int) {
	if errors.Is(err, store.ErrInUse) {
		return "controller_running",
			"controller is currently running; stop it first ('sudo cellglen service stop --name controller'), retry, then start it again",
			5
	}
	if errors.Is(err, store.ErrConfigurationConflict) {
		return "revision_conflict",
			fmt.Sprintf("published configuration revision conflicts with expected revision; inspect with 'cellglen cluster status --dir %s' and retry", dir),
			5
	}
	if isQuiescenceError(err) {
		if removedNodeID != "" {
			return "node_not_quiescent",
				fmt.Sprintf("node %s still has active sandboxes or could not be proven quiescent (controller.json left untouched); drain it with 'cellglen node drain %s' and wait for active sandboxes to finish before retrying", removedNodeID, removedNodeID),
				5
		}
		return "node_not_quiescent",
			"a node still has active sandboxes or failed quiescence proof; drain it with 'cellglen node drain <id>' and wait for active sandboxes to finish before retrying",
			5
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return "publish_failed", "postgres error (SQLSTATE " + pgErr.Code + ")", 1
	}
	// Avoid ever echoing raw DSN/password strings; only surface known safe messages.
	msg := err.Error()
	if strings.Contains(msg, "postgres://") || strings.Contains(msg, "postgresql://") {
		return "publish_failed", "configuration publication failed", 1
	}
	return "publish_failed", msg, 1
}

// --- cluster status ---

type clusterStatusOptions struct {
	dir string
}

type clusterStatusNode struct {
	ID            string `json:"id"`
	Address       string `json:"address"`
	State         string `json:"state"`
	Incarnation   string `json:"incarnation"`
	MaxInstances  int    `json:"maxInstances"`
	PolicyVersion uint64 `json:"policyVersion"`
	MaxSnapshots  int    `json:"maxSnapshots,omitempty"`
	InConfig      bool   `json:"inConfig"`
	InStore       bool   `json:"inStore"`
}

type clusterStatusResult struct {
	Dir               string              `json:"dir"`
	ClusterID         string              `json:"clusterId"`
	PublishedRevision uint64              `json:"publishedRevision"`
	PublicationID     string              `json:"publicationId,omitempty"`
	ConfigNodeCount   int                 `json:"configNodeCount"`
	StoreNodeCount    int                 `json:"storeNodeCount"`
	Drift             bool                `json:"drift"`
	Nodes             []clusterStatusNode `json:"nodes"`
}

func parseClusterStatusArgs(args []string) (clusterStatusOptions, helpKind, error) {
	var o clusterStatusOptions
	if h := checkSubHelp(args); h != helpNone {
		return o, h, nil
	}
	f := flags("cluster status")
	f.StringVar(&o.dir, "dir", "", "")
	if err := f.Parse(args); err != nil {
		return o, helpNone, flagParseHint(err)
	}
	if f.NArg() != 0 {
		return o, helpNone, hintErr("unexpected positional argument")
	}
	if !isCanonicalAbs(o.dir) {
		return o, helpNone, hintErr("--dir must be an absolute canonical path to the controller directory")
	}
	return o, helpNone, nil
}

func pgNodeDiffersFromConfig(pg clusterPGNode, cfg core.NodeConfig) bool {
	if pg.Address != cfg.Address || pg.MaxInstances != cfg.MaxInstances {
		return true
	}
	if pg.TemplateID != "" && cfg.TemplateID != "" && pg.TemplateID != cfg.TemplateID {
		return true
	}
	if pg.PortMin != 0 && (pg.PortMin != cfg.PortMin || pg.PortMax != cfg.PortMax) {
		return true
	}
	if pg.CPUCount != 0 && (pg.CPUCount != cfg.CPUCount || pg.MemoryMB != cfg.MemoryMB || pg.DiskSizeMB != cfg.DiskSizeMB) {
		return true
	}
	return false
}

func executeClusterStatus(ctx context.Context, opts clusterStatusOptions, env clusterOpsEnv) (clusterStatusResult, string, string, int) {
	var res clusterStatusResult
	cfgPath := filepath.Join(opts.dir, "config", "controller.json")
	cfg, err := server.Load(cfgPath)
	if err != nil {
		return res, "invalid_cluster_dir", fmt.Sprintf("unable to load %s", cfgPath), 2
	}
	if cfg.PostgresDSNFile == "" {
		return res, "invalid_cluster_dir", "controller.json is missing postgresDsnFile", 2
	}
	pg, err := env.readPGStatus(ctx, cfg)
	if err != nil {
		code, hint, exit := classifyPGReadError(err)
		return res, code, hint, exit
	}

	cfgByID := make(map[string]core.NodeConfig, len(cfg.Nodes))
	idSet := make(map[string]bool, len(cfg.Nodes)+len(pg.Nodes))
	for _, n := range cfg.Nodes {
		cfgByID[n.ID] = n
		idSet[n.ID] = true
	}
	pgByID := make(map[string]clusterPGNode, len(pg.Nodes))
	for _, n := range pg.Nodes {
		pgByID[n.ID] = n
		idSet[n.ID] = true
	}
	ids := make([]string, 0, len(idSet))
	for id := range idSet {
		ids = append(ids, id)
	}
	slices.Sort(ids)

	drift := pg.Revision == 0 && len(cfg.Nodes) > 0
	nodes := make([]clusterStatusNode, 0, len(ids))
	for _, id := range ids {
		cfgNode, inCfg := cfgByID[id]
		pgNode, inPG := pgByID[id]
		switch {
		case inPG && inCfg:
			if pgNodeDiffersFromConfig(pgNode, cfgNode) {
				drift = true
			}
			nodes = append(nodes, clusterStatusNode{
				ID:            id,
				Address:       pgNode.Address,
				State:         pgNode.State,
				Incarnation:   pgNode.Incarnation,
				MaxInstances:  pgNode.MaxInstances,
				PolicyVersion: pgNode.PolicyVersion,
				MaxSnapshots:  pgNode.MaxSnapshots,
				InConfig:      true,
				InStore:       true,
			})
		case inCfg && !inPG:
			drift = true
			nodes = append(nodes, clusterStatusNode{
				ID:           id,
				Address:      cfgNode.Address,
				State:        "unpublished",
				MaxInstances: cfgNode.MaxInstances,
				InConfig:     true,
				InStore:      false,
			})
		case !inCfg && inPG:
			drift = true
			nodes = append(nodes, clusterStatusNode{
				ID:            id,
				Address:       pgNode.Address,
				State:         pgNode.State + " (removed locally)",
				Incarnation:   pgNode.Incarnation,
				MaxInstances:  pgNode.MaxInstances,
				PolicyVersion: pgNode.PolicyVersion,
				MaxSnapshots:  pgNode.MaxSnapshots,
				InConfig:      false,
				InStore:       true,
			})
		}
	}

	res = clusterStatusResult{
		Dir:               opts.dir,
		ClusterID:         cfg.ClusterID,
		PublishedRevision: pg.Revision,
		PublicationID:     pg.PublicationID,
		ConfigNodeCount:   len(cfg.Nodes),
		StoreNodeCount:    len(pg.Nodes),
		Drift:             drift,
		Nodes:             nodes,
	}
	return res, "", "", 0
}

func writeClusterStatusTable(out io.Writer, res clusterStatusResult) error {
	var b strings.Builder
	revLabel := fmt.Sprintf("%d (published)", res.PublishedRevision)
	if res.PublishedRevision == 0 {
		revLabel = "0 (unpublished)"
	}
	syncLabel := "in-sync"
	if res.Drift {
		syncLabel = fmt.Sprintf("drift detected — run 'cellglen cluster publish --dir %s'", res.Dir)
	}
	fmt.Fprintf(&b, "Cluster:   %s (%s)\n", res.ClusterID, res.Dir)
	fmt.Fprintf(&b, "Revision:  %s\n", revLabel)
	fmt.Fprintf(&b, "Sync:      %s\n", syncLabel)
	if len(res.Nodes) == 0 {
		fmt.Fprintln(&b, "\nNo worker nodes configured.")
		_, err := io.WriteString(out, b.String())
		return err
	}
	fmt.Fprintln(&b)
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tADDRESS\tSTATE\tMAX_INSTANCES\tPOLICY_REV\tINCARNATION")
	for _, n := range res.Nodes {
		inc := n.Incarnation
		if inc == "" {
			inc = "-"
		}
		state := n.State
		if state == "" {
			state = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%s\n", n.ID, n.Address, state, n.MaxInstances, n.PolicyVersion, inc)
	}
	_ = tw.Flush()
	_, err := io.WriteString(out, b.String())
	return err
}

// --- cluster publish ---

type clusterPublishOptions struct {
	dir                 string
	expectedRevision    uint64
	expectedRevisionSet bool
	dryRun              bool
}

type clusterPublishResult struct {
	Dir               string   `json:"dir"`
	ClusterID         string   `json:"clusterId"`
	DryRun            bool     `json:"dryRun"`
	CurrentRevision   uint64   `json:"currentRevision"`
	ExpectedRevision  uint64   `json:"expectedRevision"`
	PublishedRevision uint64   `json:"publishedRevision,omitempty"`
	PublicationID     string   `json:"publicationId,omitempty"`
	TargetNodes       []string `json:"targetNodes"`
	AddedNodes        []string `json:"addedNodes,omitempty"`
	RemovedNodes      []string `json:"removedNodes,omitempty"`
	UpdatedNodes      []string `json:"updatedNodes,omitempty"`
	NextSteps         []string `json:"nextSteps,omitempty"`
}

func parseClusterPublishArgs(args []string) (clusterPublishOptions, helpKind, error) {
	var o clusterPublishOptions
	if h := checkSubHelp(args); h != helpNone {
		return o, h, nil
	}
	f := flags("cluster publish")
	f.StringVar(&o.dir, "dir", "", "")
	f.Uint64Var(&o.expectedRevision, "expected-revision", 0, "")
	f.BoolVar(&o.dryRun, "dry-run", false, "")
	if err := f.Parse(args); err != nil {
		return o, helpNone, flagParseHint(err)
	}
	if f.NArg() != 0 {
		return o, helpNone, hintErr("unexpected positional argument")
	}
	f.Visit(func(fl *flag.Flag) {
		if fl.Name == "expected-revision" {
			o.expectedRevisionSet = true
		}
	})
	if !isCanonicalAbs(o.dir) {
		return o, helpNone, hintErr("--dir must be an absolute canonical path to the controller directory")
	}
	return o, helpNone, nil
}

func diffClusterNodes(pgNodes []clusterPGNode, cfgNodes []core.NodeConfig) (target, added, removed, updated []string) {
	pgByID := make(map[string]clusterPGNode, len(pgNodes))
	for _, n := range pgNodes {
		pgByID[n.ID] = n
	}
	cfgByID := make(map[string]core.NodeConfig, len(cfgNodes))
	for _, n := range cfgNodes {
		cfgByID[n.ID] = n
		target = append(target, n.ID)
		if old, ok := pgByID[n.ID]; !ok {
			added = append(added, n.ID)
		} else if pgNodeDiffersFromConfig(old, n) {
			updated = append(updated, n.ID)
		}
	}
	for _, old := range pgNodes {
		if _, ok := cfgByID[old.ID]; !ok {
			removed = append(removed, old.ID)
		}
	}
	slices.Sort(target)
	slices.Sort(added)
	slices.Sort(removed)
	slices.Sort(updated)
	return target, added, removed, updated
}

func executeClusterPublish(ctx context.Context, opts clusterPublishOptions, env clusterOpsEnv) (clusterPublishResult, string, string, int) {
	var res clusterPublishResult
	cfgPath := filepath.Join(opts.dir, "config", "controller.json")
	cfg, err := server.Load(cfgPath)
	if err != nil {
		return res, "invalid_cluster_dir", fmt.Sprintf("unable to load %s", cfgPath), 2
	}
	if cfg.PostgresDSNFile == "" {
		return res, "invalid_cluster_dir", "controller.json is missing postgresDsnFile", 2
	}
	if len(cfg.Nodes) == 0 {
		return res, "no_nodes_configured", "add at least one worker node with 'cellglen cluster node-bundle' before publishing", 2
	}

	pg, err := env.readPGStatus(ctx, cfg)
	if err != nil {
		code, hint, exit := classifyPGReadError(err)
		return res, code, hint, exit
	}
	expectedRev := pg.Revision
	if opts.expectedRevisionSet {
		expectedRev = opts.expectedRevision
	}

	target, added, removed, updated := diffClusterNodes(pg.Nodes, cfg.Nodes)
	res = clusterPublishResult{
		Dir:              opts.dir,
		ClusterID:        cfg.ClusterID,
		DryRun:           opts.dryRun,
		CurrentRevision:  pg.Revision,
		ExpectedRevision: expectedRev,
		TargetNodes:      target,
		AddedNodes:       added,
		RemovedNodes:     removed,
		UpdatedNodes:     updated,
	}
	if opts.dryRun {
		return res, "", "", 0
	}

	receipt, pubErr := env.publishConfig(ctx, cfg, expectedRev)
	if receipt.Revision != 0 {
		res.PublishedRevision = receipt.Revision
		res.PublicationID = receipt.ID
	}
	if pubErr != nil {
		code, hint, exit := classifyPublishError(pubErr, opts.dir, "")
		if receipt.Revision != 0 {
			if receipt.ID != "" {
				hint = fmt.Sprintf("PostgreSQL revision %d (publication %s) was already committed before post-commit error (%s); inspect with 'cellglen cluster status --dir %s' rather than re-publishing", receipt.Revision, receipt.ID, hint, opts.dir)
			} else {
				hint = fmt.Sprintf("PostgreSQL revision %d was already committed before post-commit error (%s); inspect with 'cellglen cluster status --dir %s' rather than re-publishing", receipt.Revision, hint, opts.dir)
			}
		}
		return res, code, hint, exit
	}
	res.NextSteps = []string{
		"Start or restart controller: sudo cellglen service restart --name controller",
		fmt.Sprintf("Inspect cluster status: cellglen cluster status --dir %s", opts.dir),
		"Verify live nodes: cellglen node list",
	}
	return res, "", "", 0
}

func writeClusterPublishTable(out io.Writer, res clusterPublishResult) error {
	var b strings.Builder
	if res.DryRun {
		fmt.Fprintf(&b, "Dry-run cluster publish plan for %s (%s) — no changes applied\n", res.ClusterID, res.Dir)
		fmt.Fprintf(&b, "  current PG revision:  %d\n", res.CurrentRevision)
		fmt.Fprintf(&b, "  expected revision:    %d\n", res.ExpectedRevision)
	} else {
		fmt.Fprintf(&b, "Published cluster %s configuration to PostgreSQL\n", res.ClusterID)
		fmt.Fprintf(&b, "  previous revision:    %d\n", res.ExpectedRevision)
		fmt.Fprintf(&b, "  published revision:   %d\n", res.PublishedRevision)
		if res.PublicationID != "" {
			fmt.Fprintf(&b, "  publication ID:       %s\n", res.PublicationID)
		}
	}
	fmt.Fprintf(&b, "  target nodes (%d):     %s\n", len(res.TargetNodes), strings.Join(res.TargetNodes, ", "))
	if len(res.AddedNodes) > 0 {
		fmt.Fprintf(&b, "  + added:              %s\n", strings.Join(res.AddedNodes, ", "))
	}
	if len(res.RemovedNodes) > 0 {
		fmt.Fprintf(&b, "  - removed:            %s\n", strings.Join(res.RemovedNodes, ", "))
	}
	if len(res.UpdatedNodes) > 0 {
		fmt.Fprintf(&b, "  ~ updated:            %s\n", strings.Join(res.UpdatedNodes, ", "))
	}
	if len(res.AddedNodes) == 0 && len(res.RemovedNodes) == 0 && len(res.UpdatedNodes) == 0 {
		fmt.Fprintln(&b, "  diff:                 no node topology changes")
	}
	if len(res.NextSteps) > 0 {
		fmt.Fprintln(&b, "\nNext steps:")
		for i, step := range res.NextSteps {
			fmt.Fprintf(&b, "  %d. %s\n", i+1, step)
		}
	}
	_, err := io.WriteString(out, b.String())
	return err
}

// --- cluster node-remove ---

type clusterNodeRemoveOptions struct {
	clusterDir          string
	nodeID              string
	publish             bool
	expectedRevision    uint64
	expectedRevisionSet bool
	dryRun              bool
}

type clusterNodeRemoveResult struct {
	ClusterDir        string   `json:"clusterDir"`
	ClusterID         string   `json:"clusterId"`
	NodeID            string   `json:"nodeId"`
	ControllerConfig  string   `json:"controllerConfig"`
	RemainingNodes    []string `json:"remainingNodes"`
	DryRun            bool     `json:"dryRun"`
	Publish           bool     `json:"publish"`
	Published         bool     `json:"published"`
	CurrentRevision   uint64   `json:"currentRevision,omitempty"`
	ExpectedRevision  uint64   `json:"expectedRevision,omitempty"`
	PublishedRevision uint64   `json:"publishedRevision,omitempty"`
	PublicationID     string   `json:"publicationId,omitempty"`
	NextSteps         []string `json:"nextSteps,omitempty"`
}

func parseClusterNodeRemoveArgs(args []string) (clusterNodeRemoveOptions, helpKind, error) {
	var o clusterNodeRemoveOptions
	if h := checkSubHelp(args); h != helpNone {
		return o, h, nil
	}
	f := flags("cluster node-remove")
	f.StringVar(&o.clusterDir, "cluster-dir", "", "")
	f.StringVar(&o.nodeID, "node-id", "", "")
	f.BoolVar(&o.publish, "publish", false, "")
	f.Uint64Var(&o.expectedRevision, "expected-revision", 0, "")
	f.BoolVar(&o.dryRun, "dry-run", false, "")
	if err := f.Parse(args); err != nil {
		return o, helpNone, flagParseHint(err)
	}
	if f.NArg() != 0 {
		return o, helpNone, hintErr("unexpected positional argument")
	}
	f.Visit(func(fl *flag.Flag) {
		if fl.Name == "expected-revision" {
			o.expectedRevisionSet = true
		}
	})
	if !isCanonicalAbs(o.clusterDir) {
		return o, helpNone, hintErr("--cluster-dir must be an absolute canonical path to the controller directory")
	}
	if !clusterSlug(o.nodeID) {
		return o, helpNone, hintErr("--node-id must be a valid node identifier")
	}
	if o.expectedRevisionSet && !o.publish {
		return o, helpNone, hintErr("--expected-revision requires --publish")
	}
	return o, helpNone, nil
}

func executeClusterNodeRemove(ctx context.Context, opts clusterNodeRemoveOptions, env clusterOpsEnv) (clusterNodeRemoveResult, string, string, int) {
	var res clusterNodeRemoveResult
	cfgPath := filepath.Join(opts.clusterDir, "config", "controller.json")
	cfg, err := server.Load(cfgPath)
	if err != nil {
		return res, "invalid_cluster_dir", fmt.Sprintf("unable to load %s", cfgPath), 2
	}

	foundIdx := -1
	for i, n := range cfg.Nodes {
		if n.ID == opts.nodeID {
			foundIdx = i
			break
		}
	}
	if foundIdx < 0 {
		return res, "node_not_found", fmt.Sprintf("node %q is not present in %s", opts.nodeID, cfgPath), 4
	}
	if len(cfg.Nodes) <= 1 {
		return res, "cannot_remove_last_node", "cannot remove the last remaining worker node; add a replacement node before removing " + opts.nodeID, 2
	}

	remaining := make([]core.NodeConfig, 0, len(cfg.Nodes)-1)
	remainingIDs := make([]string, 0, len(cfg.Nodes)-1)
	totalInstances := 0
	for i, n := range cfg.Nodes {
		if i == foundIdx {
			continue
		}
		remaining = append(remaining, n)
		remainingIDs = append(remainingIDs, n.ID)
		totalInstances += n.MaxInstances
	}
	slices.Sort(remainingIDs)

	updatedCfg := cfg
	updatedCfg.Nodes = remaining
	updatedCfg.MaxInstances = max(1, totalInstances)
	if _, err := server.NormalizeConfigFields(updatedCfg); err != nil {
		return res, "self_check_failed", "updated controller.json failed validation", 1
	}
	updatedBytes, err := json.MarshalIndent(updatedCfg, "", "  ")
	if err != nil {
		return res, "encode_failed", "failed to encode updated controller.json", 1
	}
	updatedBytes = append(updatedBytes, '\n')

	res = clusterNodeRemoveResult{
		ClusterDir:       opts.clusterDir,
		ClusterID:        cfg.ClusterID,
		NodeID:           opts.nodeID,
		ControllerConfig: cfgPath,
		RemainingNodes:   remainingIDs,
		DryRun:           opts.dryRun,
		Publish:          opts.publish,
	}

	var expectedRev uint64
	if opts.publish {
		if opts.expectedRevisionSet {
			expectedRev = opts.expectedRevision
		} else {
			pg, pgErr := env.readPGStatus(ctx, cfg)
			if pgErr != nil {
				code, hint, exit := classifyPGReadError(pgErr)
				return res, code, hint, exit
			}
			res.CurrentRevision = pg.Revision
			expectedRev = pg.Revision
		}
		res.ExpectedRevision = expectedRev
	}

	if opts.dryRun {
		return res, "", "", 0
	}

	// Publish BEFORE overwriting controller.json so quiescence/CAS failures leave local config untouched.
	if opts.publish {
		receipt, pubErr := env.publishConfig(ctx, updatedCfg, expectedRev)
		if receipt.Revision != 0 {
			res.PublishedRevision = receipt.Revision
			res.PublicationID = receipt.ID
		}
		if pubErr != nil {
			code, hint, exit := classifyPublishError(pubErr, opts.clusterDir, opts.nodeID)
			return res, code, hint, exit
		}
		res.Published = true
	}

	if err := writeAtomicFile(cfgPath, updatedBytes, 0600); err != nil {
		hint := "failed to write updated controller.json"
		if res.Published {
			hint = fmt.Sprintf("PostgreSQL revision %d was already published, but writing %s failed; inspect with 'cellglen cluster status --dir %s'", res.PublishedRevision, cfgPath, opts.clusterDir)
		}
		return res, "write_failed", hint, 1
	}
	if _, err := server.Load(cfgPath); err != nil {
		hint := "reloading updated controller.json failed"
		if res.Published {
			hint = fmt.Sprintf("PostgreSQL revision %d was already published, but reloading %s failed", res.PublishedRevision, cfgPath)
		}
		return res, "self_check_failed", hint, 1
	}

	var nextSteps []string
	if !opts.publish {
		nextSteps = append(nextSteps, fmt.Sprintf("Publish updated cluster configuration: cellglen cluster publish --dir %s", opts.clusterDir))
	}
	nextSteps = append(nextSteps,
		"Restart controller to load the updated node roster: sudo cellglen service restart --name controller",
		fmt.Sprintf("Stop node-agent on removed host %s: sudo cellglen service stop --name node-agent", opts.nodeID),
		fmt.Sprintf("If using a standalone data-gateway, regenerate and re-join its bundle: cellglen cluster gateway-bundle --cluster-dir %s --advertise <GW_HOST:PORT> --out /tmp/gateway.tar.gz", opts.clusterDir),
	)
	res.NextSteps = nextSteps
	return res, "", "", 0
}

func writeClusterNodeRemoveTable(out io.Writer, res clusterNodeRemoveResult) error {
	var b strings.Builder
	if res.DryRun {
		fmt.Fprintf(&b, "Dry-run node removal plan for %s in cluster %s — no changes applied\n", res.NodeID, res.ClusterID)
	} else {
		fmt.Fprintf(&b, "Removed node %s from cluster %s\n", res.NodeID, res.ClusterID)
	}
	fmt.Fprintf(&b, "  controller config:    %s\n", res.ControllerConfig)
	fmt.Fprintf(&b, "  remaining nodes (%d):  %s\n", len(res.RemainingNodes), strings.Join(res.RemainingNodes, ", "))
	if res.Publish {
		if res.DryRun {
			fmt.Fprintf(&b, "  publish to PG:        planned (expected revision %d)\n", res.ExpectedRevision)
		} else if res.Published {
			fmt.Fprintf(&b, "  published revision:   %d\n", res.PublishedRevision)
			if res.PublicationID != "" {
				fmt.Fprintf(&b, "  publication ID:       %s\n", res.PublicationID)
			}
		}
	}
	if len(res.NextSteps) > 0 {
		fmt.Fprintln(&b, "\nNext steps:")
		for i, step := range res.NextSteps {
			fmt.Fprintf(&b, "  %d. %s\n", i+1, step)
		}
	}
	_, err := io.WriteString(out, b.String())
	return err
}

// lookupAutoIncarnations opportunistically reads live node incarnations from PG
// for gateway-bundle generation, returning nil silently if PG is unreadable or unreachable.
func lookupAutoIncarnations(ctx context.Context, cfg server.Config, env clusterOpsEnv) map[string]string {
	if cfg.PostgresDSNFile == "" || env.readPGStatus == nil {
		return nil
	}
	pgCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	pg, err := env.readPGStatus(pgCtx, cfg)
	if err != nil {
		return nil
	}
	out := make(map[string]string, len(pg.Nodes))
	for _, n := range pg.Nodes {
		if n.Incarnation != "" && gatewayIncarnationRe.MatchString(n.Incarnation) {
			out[n.ID] = n.Incarnation
		}
	}
	return out
}
