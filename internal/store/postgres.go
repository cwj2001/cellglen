package store

import (
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	DefaultPostgresMaxOpenConns    = 16
	DefaultPostgresMaxIdleConns    = 4
	DefaultPostgresConnMaxLifetime = 30 * time.Minute
	DefaultPostgresConnMaxIdleTime = 5 * time.Minute
	DefaultStartupPingTimeout      = 15 * time.Second
	DefaultStartupQueryTimeout     = 30 * time.Second
)

// ConfigurePostgresPool bounds both connection count and the lifetime of
// sessions authenticated with potentially rotating credentials.
func ConfigurePostgresPool(db *sql.DB, maxOpen, maxIdle int) {
	db.SetMaxOpenConns(maxOpen)
	db.SetMaxIdleConns(maxIdle)
	db.SetConnMaxLifetime(DefaultPostgresConnMaxLifetime)
	db.SetConnMaxIdleTime(DefaultPostgresConnMaxIdleTime)
}

// WritePostgresPoolMetrics samples the controller's shared pool once per scrape.
func WritePostgresPoolMetrics(w io.Writer, db *sql.DB) error {
	if db == nil {
		return nil
	}
	s := db.Stats()
	_, err := fmt.Fprintf(w, `# HELP cellglen_postgres_pool_open_connections Open PostgreSQL connections.
# TYPE cellglen_postgres_pool_open_connections gauge
cellglen_postgres_pool_open_connections %d
# HELP cellglen_postgres_pool_in_use_connections PostgreSQL connections in use.
# TYPE cellglen_postgres_pool_in_use_connections gauge
cellglen_postgres_pool_in_use_connections %d
# HELP cellglen_postgres_pool_idle_connections Idle PostgreSQL connections.
# TYPE cellglen_postgres_pool_idle_connections gauge
cellglen_postgres_pool_idle_connections %d
# HELP cellglen_postgres_pool_wait_count_total Waits for a PostgreSQL connection.
# TYPE cellglen_postgres_pool_wait_count_total counter
cellglen_postgres_pool_wait_count_total %d
# HELP cellglen_postgres_pool_wait_duration_seconds_total Seconds spent waiting for PostgreSQL connections.
# TYPE cellglen_postgres_pool_wait_duration_seconds_total counter
cellglen_postgres_pool_wait_duration_seconds_total %g
`, s.OpenConnections, s.InUse, s.Idle, s.WaitCount, s.WaitDuration.Seconds())
	return err
}

// Config keeps credentials out of command lines and controller JSON. Schema is
// an operator-owned namespace, not a tenant or storage-binding identity.
type Config struct {
	DataDir      string
	DSNFile      string
	Schema       string
	TLSPolicy    string
	MaxOpenConns int
	MaxIdleConns int
}

var schemaIdentifier = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// NormalizeSchemaName applies the policy namespace default and validates only
// its identifier, without opening configuration files or contacting PostgreSQL.
func NormalizeSchemaName(name string) (string, error) {
	if name == "" {
		name = "cellglen"
	}
	if !schemaIdentifier.MatchString(name) {
		return "", errors.New("invalid PostgreSQL schema identifier")
	}
	return name, nil
}

func privateDirectory(dir string, create bool) error {
	if !filepath.IsAbs(dir) {
		return errors.New("dataDir must be absolute")
	}
	if create {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return errors.New("cannot create private dataDir")
		}
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return errors.New("cannot inspect private dataDir")
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return errors.New("dataDir must be a caller-owned private directory (0700)")
	}
	return nil
}

func startupPingTimeout(connectTimeout time.Duration) time.Duration {
	if connectTimeout > 0 {
		return max(DefaultStartupPingTimeout, connectTimeout+5*time.Second)
	}
	return DefaultStartupPingTimeout
}

func connectPostgres(ctx context.Context, cfg Config) (*sql.DB, string, bool, error) {
	schema, err := NormalizeSchemaName(cfg.Schema)
	if err != nil {
		return nil, "", false, err
	}
	policy, err := NormalizeTLSPolicy(cfg.TLSPolicy)
	if err != nil {
		return nil, "", false, err
	}
	conn, defaultStatementTimeoutInjected, err := ReadPostgresConfigForMigration(cfg.DSNFile, policy)
	if err != nil {
		return nil, "", false, err
	}
	if policy == PostgresTLSInsecure {
		slog.Warn("connecting to PostgreSQL with insecure TLS policy; not recommended for production", "postgresTlsPolicy", policy)
	}
	conn.RuntimeParams["search_path"] = `"` + schema + `"`
	db := OpenRotatingDB(conn, cfg.DSNFile, policy)
	ConfigurePostgresPool(db, cmp.Or(cfg.MaxOpenConns, DefaultPostgresMaxOpenConns), cmp.Or(cfg.MaxIdleConns, DefaultPostgresMaxIdleConns))
	pingCtx, cancel := context.WithTimeout(ctx, startupPingTimeout(conn.ConnectTimeout))
	defer cancel()
	if err = db.PingContext(pingCtx); err != nil {
		db.Close()
		if pingCtx.Err() != nil {
			err = pingCtx.Err()
		}
		return nil, "", false, databaseError(err)
	}
	return db, schema, defaultStatementTimeoutInjected, nil
}

func Open(ctx context.Context, cfg Config) (*Store, error) {
	if err := privateDirectory(cfg.DataDir, true); err != nil {
		return nil, err
	}
	owner, err := claimOwner(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			owner.Close()
		}
	}()
	db, schema, defaultStatementTimeoutInjected, err := connectPostgres(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !keep {
			db.Close()
		}
	}()
	s := &Store{db: db, owner: owner, defaultStatementTimeoutInjected: defaultStatementTimeoutInjected}
	if err = s.initializePostgres(ctx, cfg.DataDir, schema); err != nil {
		return nil, err
	}
	keep = true
	return s, nil
}

func (s *Store) initializePostgres(ctx context.Context, dir, schema string) error {
	if err := migrate(ctx, s.db, schema, s.defaultStatementTimeoutInjected); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, DefaultStartupQueryTimeout)
	defer cancel()
	// Recovery runs under the DataDir owner lock and only recognizes this
	// writer's private uncommitted marker temporaries.
	if err := s.bindPostgresDirectory(ctx, dir, schema); err != nil {
		return err
	}
	return s.recoverInterruptedTemplates(ctx)
}

type postgresDirectory struct {
	Schema     string `json:"schema"`
	Identity   string `json:"identity"`
	Controller string `json:"controller"`
}

// An unbound directory may contain only the startup lock and a provisioned
// vault key. A persisted binding prevents switching to an unrelated database.
func (s *Store) bindPostgresDirectory(ctx context.Context, dir, schema string) error {
	if err := recoverMarkerTemps(dir); err != nil {
		return err
	}
	var identity string
	if err := s.db.QueryRowContext(ctx, "SELECT identity_token FROM schema_version WHERE singleton=1").Scan(&identity); err != nil {
		return databaseError(err)
	}
	// Each replica binds its own private directory. The cluster identity and
	// controller TLS name are shared, so neither can identify a dead builder.
	s.controller = rand.Text()
	expected := postgresDirectory{Schema: schema, Identity: identity, Controller: s.controller}
	const filename = "postgres-state.json"
	f, err := os.OpenFile(filepath.Join(dir, filename), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err == nil {
		defer f.Close()
		info, e := f.Stat()
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) || info.Size() > 4096 {
			return errors.New("invalid PostgreSQL dataDir binding")
		}
		var actual postgresDirectory
		if json.NewDecoder(f).Decode(&actual) != nil || actual.Schema != schema || actual.Identity != identity {
			return errors.New("dataDir belongs to a different PostgreSQL database or schema")
		}
		if actual.Controller == "" {
			// Upgrade an existing pre-v5 directory without changing its binding.
			return persistPrivateJSON(dir, filename, expected)
		}
		s.controller = actual.Controller
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return errors.New("cannot read PostgreSQL dataDir binding")
	}
	entries, err := readVaultDataEntries(dir)
	if err != nil {
		return errors.New("cannot inspect PostgreSQL dataDir")
	}
	for _, entry := range entries {
		if isAllowedUnboundDataEntry(dir, entry) {
			continue
		}
		return errors.New("unbound dataDir is not new; a new empty dataDir is required")
	}
	return persistPrivateJSON(dir, filename, expected)
}

func persistPrivateJSON(dir, filename string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return errors.New("cannot encode private PostgreSQL state")
	}
	f, err := os.CreateTemp(dir, ".postgres-state-*")
	if err != nil {
		return errors.New("cannot create private PostgreSQL state")
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err == nil {
		err = os.Rename(name, filepath.Join(dir, filename))
	}
	if err == nil {
		var d *os.File
		d, err = os.Open(dir)
		if err == nil {
			err = errors.Join(d.Sync(), d.Close())
		}
	}
	if err != nil {
		return errors.New("cannot persist private PostgreSQL state")
	}
	return nil
}

var markerTemporaryName = regexp.MustCompile(`^\.postgres-(state|import)-[0-9]{1,10}$`)

// Called only while holding the DataDir/source owner lock. CreateTemp uses a
// decimal uint32 suffix. Anything outside that exact writer pattern, mode,
// ownership and single-link regular-file shape is retained and cannot make an
// unbound nonempty directory appear fresh.
func recoverMarkerTemps(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return errors.New("cannot inspect private PostgreSQL marker temporaries")
	}
	for _, entry := range entries {
		if !markerTemporaryName.MatchString(entry.Name()) {
			continue
		}
		suffix := entry.Name()[strings.LastIndexByte(entry.Name(), '-')+1:]
		value, parseErr := strconv.ParseUint(suffix, 10, 32)
		if parseErr != nil || strconv.FormatUint(value, 10) != suffix {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return errors.New("cannot inspect private PostgreSQL marker temporary")
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || stat.Uid != uint32(os.Getuid()) || stat.Nlink != 1 || info.Size() > 4096 {
			continue
		}
		if err = os.Remove(filepath.Join(dir, entry.Name())); err != nil {
			return errors.New("cannot recover private PostgreSQL marker temporary")
		}
	}
	return nil
}
