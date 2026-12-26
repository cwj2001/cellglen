package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

const (
	PostgresTLSStrict   = "strict"
	PostgresTLSVerifyCA = "verify-ca"
	PostgresTLSInsecure = "insecure"

	DefaultPostgresMaxOpenConns    = 16
	DefaultPostgresMaxIdleConns    = 4
	DefaultPostgresConnMaxLifetime = 30 * time.Minute
	DefaultPostgresConnMaxIdleTime = 5 * time.Minute
)

// ConfigurePostgresPool bounds both connection count and the lifetime of
// sessions authenticated with potentially rotating credentials.
func ConfigurePostgresPool(db *sql.DB, maxOpen, maxIdle int) {
	db.SetMaxOpenConns(maxOpen)
	db.SetMaxIdleConns(maxIdle)
	db.SetConnMaxLifetime(DefaultPostgresConnMaxLifetime)
	db.SetConnMaxIdleTime(DefaultPostgresConnMaxIdleTime)
}

// Config keeps credentials out of command lines and controller JSON. Schema is
// an operator-owned namespace, not a tenant or storage-binding identity.
type Config struct {
	DataDir   string
	DSNFile   string
	Schema    string
	TLSPolicy string
}

var schemaIdentifier = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// NormalizeTLSPolicy validates the external PostgreSQL TLS policy and defaults
// empty values to "strict".
func NormalizeTLSPolicy(policy string) (string, error) {
	switch policy {
	case "", PostgresTLSStrict:
		return PostgresTLSStrict, nil
	case PostgresTLSVerifyCA, PostgresTLSInsecure:
		return policy, nil
	default:
		return "", errors.New("postgresTlsPolicy must be strict, verify-ca, or insecure")
	}
}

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

// ReadPostgresConfig reads only a private regular non-symlink file using the
// default strict TLS policy. Remote connections must verify CA and hostname;
// explicit sslmode=disable is a local loopback/private Unix test exception.
func ReadPostgresConfig(path string) (*pgx.ConnConfig, error) {
	return ReadPostgresConfigWithPolicy(path, PostgresTLSStrict)
}

// ReadPostgresConfigWithPolicy reads a private regular non-symlink PostgreSQL
// DSN file and enforces file privacy plus the configured TLS policy:
//   - strict (default): remote requires sslmode=verify-full; disable is local-only.
//   - verify-ca: remote accepts sslmode=verify-full or verify-ca; disable is local-only.
//   - insecure: explicit opt-in for temporary LAN testing; accepts verify-full,
//     verify-ca, require, or disable while preserving all file/URI privacy guards.
func ReadPostgresConfigWithPolicy(path, policy string) (*pgx.ConnConfig, error) {
	normPolicy, err := NormalizeTLSPolicy(policy)
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(path) {
		return nil, errors.New("PostgreSQL DSN file must be absolute")
	}
	parent, err := os.Lstat(filepath.Dir(path))
	if err != nil || !parent.IsDir() || parent.Mode().Perm()&0077 != 0 || parent.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return nil, errors.New("PostgreSQL DSN file must be in a caller-owned private directory")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errors.New("cannot open PostgreSQL DSN file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) || info.Size() > 65536 {
		return nil, errors.New("PostgreSQL DSN file must be caller-owned regular file (0600)")
	}
	data := make([]byte, info.Size())
	if _, err = f.ReadAt(data, 0); err != nil {
		return nil, errors.New("cannot read PostgreSQL DSN file")
	}
	text := strings.TrimSpace(string(data))
	u, err := url.Parse(text)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.User == nil || u.User.Username() == "" || u.Path == "" || u.Path == "/" || u.Fragment != "" {
		return nil, errors.New("PostgreSQL DSN file must contain an explicit PostgreSQL URI with user, database, host and sslmode")
	}
	q := u.Query()
	for _, values := range q {
		if len(values) != 1 {
			return nil, errors.New("ambiguous PostgreSQL DSN option")
		}
	}
	for _, key := range []string{"service", "servicefile", "passfile", "sslpassword", "hostaddr", "user", "password", "dbname"} {
		if q.Has(key) {
			return nil, errors.New("unsupported PostgreSQL DSN option")
		}
	}
	host := u.Hostname()
	if q.Has("host") {
		if host != "" {
			return nil, errors.New("ambiguous PostgreSQL host")
		}
		host = q.Get("host")
	}
	local := host == "127.0.0.1" || host == "::1"
	if filepath.IsAbs(host) {
		st, e := os.Stat(host)
		local = e == nil && st.IsDir() && st.Mode().Perm()&0077 == 0 && st.Sys().(*syscall.Stat_t).Uid == uint32(os.Getuid())
	}
	mode := q.Get("sslmode")
	if host == "" || strings.Contains(host, ",") {
		return nil, errors.New("PostgreSQL DSN must specify a single valid host")
	}
	switch normPolicy {
	case PostgresTLSStrict:
		if mode != "verify-full" && !(local && mode == "disable") {
			return nil, errors.New("PostgreSQL remote TLS requires sslmode=verify-full; disable is local-only")
		}
	case PostgresTLSVerifyCA:
		if mode != "verify-full" && mode != "verify-ca" && !(local && mode == "disable") {
			return nil, errors.New("PostgreSQL verify-ca TLS policy requires sslmode=verify-full or sslmode=verify-ca; disable is local-only")
		}
	case PostgresTLSInsecure:
		if mode != "verify-full" && mode != "verify-ca" && mode != "require" && mode != "disable" {
			return nil, errors.New("PostgreSQL insecure TLS policy requires explicit sslmode (verify-full, verify-ca, require, or disable)")
		}
	}
	cfg, err := pgx.ParseConfig(text)
	if err != nil {
		return nil, errors.New("invalid PostgreSQL connection configuration")
	}
	// Do not inherit a password or fallback endpoint from ambient PG variables.
	cfg.Password, _ = u.User.Password()
	cfg.Fallbacks = nil
	if mode == "verify-full" && (cfg.TLSConfig == nil || cfg.TLSConfig.InsecureSkipVerify || cfg.TLSConfig.ServerName == "") {
		return nil, errors.New("PostgreSQL TLS must verify CA and hostname")
	}
	if mode == "verify-ca" && (cfg.TLSConfig == nil || cfg.TLSConfig.VerifyPeerCertificate == nil) {
		return nil, errors.New("PostgreSQL TLS must verify CA certificate")
	}
	if mode == "require" && cfg.TLSConfig == nil {
		return nil, errors.New("PostgreSQL TLS required")
	}
	if mode == "disable" {
		cfg.TLSConfig = nil
	}
	return cfg, nil
}

func connectPostgres(ctx context.Context, cfg Config) (*sql.DB, string, error) {
	schema, err := NormalizeSchemaName(cfg.Schema)
	if err != nil {
		return nil, "", err
	}
	policy, err := NormalizeTLSPolicy(cfg.TLSPolicy)
	if err != nil {
		return nil, "", err
	}
	conn, err := ReadPostgresConfigWithPolicy(cfg.DSNFile, policy)
	if err != nil {
		return nil, "", err
	}
	if policy == PostgresTLSInsecure {
		slog.Warn("connecting to PostgreSQL with insecure TLS policy; not recommended for production", "postgresTlsPolicy", policy)
	}
	conn.RuntimeParams["search_path"] = `"` + schema + `"`
	db := stdlib.OpenDB(*conn)
	ConfigurePostgresPool(db, DefaultPostgresMaxOpenConns, DefaultPostgresMaxIdleConns)
	if err = db.PingContext(ctx); err != nil {
		db.Close()
		return nil, "", databaseError(err)
	}
	return db, schema, nil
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
	db, schema, err := connectPostgres(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !keep {
			db.Close()
		}
	}()
	if err = migrate(ctx, db, schema); err != nil {
		return nil, err
	}
	// Recovery runs under the DataDir owner lock and only recognizes this
	// writer's private uncommitted marker temporaries.
	s := &Store{db: db, owner: owner}
	if err = s.bindPostgresDirectory(ctx, cfg.DataDir, schema); err != nil {
		return nil, err
	}
	if err = s.recoverInterruptedTemplates(ctx); err != nil {
		return nil, err
	}
	keep = true
	return s, nil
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
