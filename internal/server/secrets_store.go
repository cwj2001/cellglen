package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/keyring"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/mattn/go-sqlite3"
	"golang.org/x/sys/unix"
)

const (
	maxLiveSecrets           = 1000
	maxSecretNameBytes       = 128
	maxSecretMetadataEntries = 32
	maxSecretMetadataKeyLen  = 128
	maxSecretMetadataValLen  = 1024
	maxSecretMetadataTotal   = 8192
	secretsKeyEnvVar         = "CELLGLEN_SECRETS_KEY_FILE"
	secretTimestampLayout    = "2006-01-02T15:04:05.000000000Z"
)

var (
	errSecretInvalid      = errors.New("invalid secret request")
	errSecretNotFound     = errors.New("secret not found")
	errSecretConflict     = errors.New("secret name already exists")
	errSecretLimitReached = errors.New("secret limit reached")
	errSecretVaultClosed  = errors.New("secret vault closed")
)

// SecretInfo is the strictly write-only public metadata view of a secret.
// It NEVER includes the secret value.
type SecretInfo struct {
	SecretID       string            `json:"secretID"`
	Name           string            `json:"name"`
	CurrentVersion int64             `json:"currentVersion"`
	Metadata       map[string]string `json:"metadata"`
	CreatedAt      string            `json:"createdAt"`
	UpdatedAt      string            `json:"updatedAt"`
}

type secretRecord struct {
	info       SecretInfo
	ciphertext []byte
}

type secretVault struct {
	// Hold mu before keyMu. Rotation, rewrap and Close take mu exclusively
	// so reads and writes cannot cross key generations before they finish.
	mu       sync.RWMutex
	keyMu    sync.RWMutex
	keyring  *keyring.Ring
	keyFile  string // startup-resolved path; empty for an ephemeral vault
	db       *sql.DB
	ownsDB   bool
	postgres bool
	schema   string
	mem      map[string]*secretRecord // keyed by secretID when db == nil
	memName  map[string]string        // canonical name -> secretID
	closed   bool
}

func openSecretVault(ctx context.Context, cfg Config) (*secretVault, error) {
	return openSecretVaultWithDB(ctx, cfg, nil)
}

func openSecretVaultWithDB(ctx context.Context, cfg Config, clusterStore *store.Store) (*secretVault, error) {
	v := &secretVault{}
	keep := false
	defer func() {
		if !keep {
			_ = v.Close()
		}
	}()

	var err error
	var missingKey bool
	v.keyFile = ConfiguredSecretsKeyFile(cfg.SecretsKeyFile)
	switch {
	case v.keyFile != "":
		v.keyring, err = readVaultKeyring(v.keyFile)
	case cfg.DataDir != "":
		v.keyFile = filepath.Join(cfg.DataDir, "secrets.key")
		v.keyring, err = readVaultKeyring(v.keyFile)
		if errors.Is(err, os.ErrNotExist) {
			missingKey, err = true, nil
		}
	case cfg.PostgresDSNFile != "":
		return nil, errors.New("PostgreSQL secret vault requires secretsKeyFile, CELLGLEN_SECRETS_KEY_FILE or dataDir")
	default:
		var key [keyring.KeySize]byte
		defer clear(key[:])
		if _, err := rand.Read(key[:]); err != nil {
			return nil, errors.New("cannot generate ephemeral secret vault key")
		}
		v.keyring, err = keyring.Legacy(key[:])
	}
	if err != nil {
		return nil, err
	}

	switch {
	case cfg.PostgresDSNFile != "":
		v.schema, err = store.NormalizeSchemaName(cfg.PostgresSchema)
		if err != nil {
			return nil, err
		}
		var defaultStatementTimeoutInjected bool
		if clusterStore != nil {
			v.db = clusterStore.PostgresDB()
			defaultStatementTimeoutInjected = clusterStore.DefaultStatementTimeoutInjected()
		}
		if v.db == nil {
			pgCfg, injected, err := store.ReadPostgresConfigForMigration(cfg.PostgresDSNFile, cfg.PostgresTLSPolicy)
			if err != nil {
				return nil, err
			}
			defaultStatementTimeoutInjected = injected
			pgCfg.RuntimeParams["search_path"] = `"` + v.schema + `"`
			v.db = store.OpenRotatingDB(pgCfg, cfg.PostgresDSNFile, cfg.PostgresTLSPolicy)
			v.ownsDB = true
			store.ConfigurePostgresPool(v.db, 8, 2)
		}
		v.postgres = true
		if err := initPostgresSecretsTable(ctx, v.db, v.schema, defaultStatementTimeoutInjected); err != nil {
			return nil, err
		}
	case cfg.DataDir != "":
		v.db, err = openLocalSecretDB(ctx, cfg.DataDir)
		if err != nil {
			return nil, err
		}
		v.ownsDB = true
	default:
		v.mem = make(map[string]*secretRecord)
		v.memName = make(map[string]string)
	}

	if missingKey {
		var populated bool
		if err := v.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM cluster_secrets)").Scan(&populated); err != nil {
			return nil, errors.New("cannot determine whether the secret vault is populated")
		}
		if populated {
			return nil, errors.New("secret vault key missing for populated vault; restore original data/secrets.key or configure secretsKeyFile or CELLGLEN_SECRETS_KEY_FILE")
		}
		if cfg.PostgresDSNFile != "" {
			if err := os.MkdirAll(cfg.DataDir, 0700); err != nil {
				return nil, errors.New("cannot prepare dataDir for secret vault key")
			}
		}
		key, err := loadOrCreateSecretsKeyFile(cfg.DataDir)
		clear(key)
		if err != nil {
			return nil, err
		}
		v.keyring, err = readVaultKeyring(v.keyFile)
		if err != nil {
			return nil, err
		}
	}
	keep = true
	return v, nil
}

func openLocalSecretDB(ctx context.Context, dataDir string) (*sql.DB, error) {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, errors.New("cannot create dataDir for secret vault")
	}
	dbPath := filepath.Join(dataDir, "secrets.sqlite")
	f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, errors.New("cannot open local secret vault file")
	}
	_ = f.Chmod(0600)
	_ = f.Close()

	db, err := sql.Open("sqlite3", dbPath+"?_busy_timeout=5000&_journal_mode=WAL&_synchronous=FULL")
	if err != nil {
		return nil, errors.New("cannot open local secret vault")
	}
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS cluster_secrets (
		secret_id TEXT PRIMARY KEY,
		name TEXT UNIQUE NOT NULL,
		current_version INTEGER NOT NULL,
		ciphertext BLOB NOT NULL,
		metadata TEXT NOT NULL,
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	)`); err != nil {
		_ = db.Close()
		return nil, errors.New("cannot initialize local secret vault schema")
	}
	return db, nil
}

func initPostgresSecretsTable(ctx context.Context, db *sql.DB, schema string, defaultStatementTimeoutInjected bool) error {
	ctx, cancel, tx, err := store.BeginMigrationTx(ctx, db, "cellglen-secrets:"+schema, defaultStatementTimeoutInjected)
	if err != nil {
		return errors.New("cannot begin PostgreSQL secret vault migration")
	}
	defer cancel()
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `CREATE SCHEMA IF NOT EXISTS "`+schema+`"`); err != nil {
		return errors.New("cannot ensure PostgreSQL secret vault schema")
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS cluster_secrets (
		secret_id TEXT PRIMARY KEY,
		name TEXT UNIQUE NOT NULL,
		current_version BIGINT NOT NULL CHECK(current_version > 0),
		ciphertext BYTEA NOT NULL,
		metadata TEXT NOT NULL,
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	)`); err != nil {
		return errors.New("cannot initialize PostgreSQL secret vault table")
	}
	return tx.Commit()
}

// ConfiguredSecretsKeyFile resolves the environment override before the JSON setting.
func ConfiguredSecretsKeyFile(configured string) string {
	if env := strings.TrimSpace(os.Getenv(secretsKeyEnvVar)); env != "" {
		return env
	}
	return configured
}

func readVaultKeyring(path string) (*keyring.Ring, error) {
	raw, err := store.ReadPrivateSecretsKeyBytes(path)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	return store.ParseSecretsKeyring(raw)
}

// ReloadKeyring rereads the startup-selected key file without changing the
// live keyring on failure. An ephemeral vault has no key file to reload.
func (v *secretVault) ReloadKeyring() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.reloadKeyringLocked()
}

// The caller holds mu exclusively through the swap and any subsequent rewrap.
func (v *secretVault) reloadKeyringLocked() error {
	if v.closed {
		return errSecretVaultClosed
	}
	if v.keyFile == "" {
		return nil
	}
	next, err := readVaultKeyring(v.keyFile)
	if err != nil {
		return err
	}
	v.keyMu.Lock()
	defer v.keyMu.Unlock()
	if v.keyring.Equal(next) {
		next.Clear()
		return nil
	}
	old := v.keyring
	v.keyring = next
	old.Clear()
	return nil
}

// ReadPrivateSecretsKeyFileInDir reads the validated default key file or
// keyring, preserving its on-disk format for a replica bundle.
func ReadPrivateSecretsKeyFileInDir(dataDir string) ([]byte, error) {
	if err := checkSecretsKeyDir(dataDir, false); err != nil {
		return nil, err
	}
	raw, err := store.ReadPrivateSecretsKeyBytes(filepath.Join(dataDir, "secrets.key"))
	if err != nil {
		return nil, err
	}
	if err := ValidateSecretsKeyBytes(raw); err != nil {
		clear(raw)
		return nil, err
	}
	return raw, nil
}

// ReadPrivateSecretsKeyInDir reads the default key only after validating the
// data directory and every ancestor. The caller must clear the returned key.
func ReadPrivateSecretsKeyInDir(dataDir string) ([]byte, error) {
	if err := checkSecretsKeyDir(dataDir, false); err != nil {
		return nil, err
	}
	return ReadPrivateSecretsKey(filepath.Join(dataDir, "secrets.key"))
}

// EnsureSecretsKeyInDir provisions the on-disk vault key in a private data directory.
// It ignores CELLGLEN_SECRETS_KEY_FILE. The caller must clear the returned key.
func EnsureSecretsKeyInDir(dataDir string) ([]byte, error) {
	if err := checkSecretsKeyDir(dataDir, true); err != nil {
		return nil, err
	}
	return loadOrCreateSecretsKeyFile(dataDir)
}

func checkSecretsKeyDir(dataDir string, create bool) error {
	if !filepath.IsAbs(dataDir) || filepath.Clean(dataDir) != dataDir {
		return errors.New("secret vault data directory must be a canonical absolute path")
	}
	return prepareSecretsKeyDir(dataDir, true, create)
}

// Check parents before descending so creation cannot traverse an existing symlink.
func prepareSecretsKeyDir(dir string, leaf, create bool) error {
	if parent := filepath.Dir(dir); parent != dir {
		if err := prepareSecretsKeyDir(parent, false, create); err != nil {
			return err
		}
	}
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		if !create {
			return os.ErrNotExist
		}
		if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return errors.New("cannot create secret vault directory")
		}
		info, err = os.Lstat(dir)
	}
	if err != nil {
		return errors.New("cannot stat secret vault directory")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	euid := uint32(os.Geteuid())
	if !info.IsDir() || !ok || (st.Uid != 0 && st.Uid != euid) ||
		(info.Mode().Perm()&0022 != 0 && info.Mode()&os.ModeSticky == 0) {
		return errors.New("untrusted secret vault directory or ancestor")
	}
	if leaf && (st.Uid != euid || info.Mode().Perm() != 0700) {
		return errors.New("secret vault data directory must be a 0700 directory owned by the current user")
	}
	return nil
}

func loadOrCreateSecretsKeyFile(dataDir string) ([]byte, error) {
	keyPath := filepath.Join(dataDir, "secrets.key")
	key, err := ReadPrivateSecretsKey(keyPath)
	if !errors.Is(err, os.ErrNotExist) {
		return key, err
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		clear(raw)
		return nil, errors.New("cannot generate secret vault key")
	}
	var encoded [65]byte
	hex.Encode(encoded[:64], raw)
	encoded[64] = '\n'
	defer clear(encoded[:])

	if _, err := store.PublishSecretsKeyFile(dataDir, encoded[:]); err != nil {
		clear(raw)
		if errors.Is(err, os.ErrExist) {
			return ReadPrivateSecretsKey(keyPath)
		}
		return nil, err
	}
	return raw, nil
}

// ReadPrivateSecretsKey loads a vault key from an absolute, private 0600 file.
// The caller must clear the returned key.
func ReadPrivateSecretsKey(path string) ([]byte, error) {
	data, err := store.ReadPrivateSecretsKeyBytes(path)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	return ParseSecretsKeyBytes(data)
}

// ValidateSecretsKeyBytes checks the vault key file format without retaining the decoded key.
func ValidateSecretsKeyBytes(data []byte) error {
	if !store.ValidSecretsKeyBytes(data) {
		return errors.New("secret vault key file must contain 32 raw bytes, 64 hex characters or a valid JSON keyring")
	}
	return nil
}

// ParseSecretsKeyBytes decodes the key file format. The caller must clear the result.
func ParseSecretsKeyBytes(data []byte) ([]byte, error) {
	var key [32]byte
	if !store.DecodeSecretsKeyBytes(data, &key) {
		return nil, errors.New("secret vault key file must contain 32 raw bytes or 64 hex characters within 256 bytes")
	}
	return key[:], nil
}

func (v *secretVault) Close() error {
	if v == nil {
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return nil
	}
	v.closed = true
	v.keyMu.Lock()
	v.keyring.Clear()
	v.keyring = nil
	v.keyMu.Unlock()
	if v.mem != nil {
		for k, rec := range v.mem {
			clear(rec.ciphertext)
			delete(v.mem, k)
		}
		clear(v.memName)
	}
	if v.ownsDB {
		return v.db.Close()
	}
	return nil
}

func canonicalSecretName(raw string) (string, error) {
	name := strings.ToLower(raw)
	if len(name) == 0 || len(name) > maxSecretNameBytes || !utf8.ValidString(name) {
		return "", errSecretInvalid
	}
	if strings.HasPrefix(name, "sec_") {
		return "", errSecretInvalid
	}
	for i := range len(name) {
		c := name[i]
		if c <= 0x20 || c == 0x7f || c == '{' || c == '}' || c == '/' || c == '\\' {
			return "", errSecretInvalid
		}
	}
	return name, nil
}

func validateSecretValue(val []byte) error {
	if len(val) == 0 || len(val) > egressbroker.MaxSecretBytes || !utf8.Valid(val) {
		return errSecretInvalid
	}
	for _, b := range val {
		if b == 0 {
			return errSecretInvalid
		}
	}
	return nil
}

func normalizeSecretMetadata(in map[string]string) (map[string]string, error) {
	if len(in) == 0 {
		return map[string]string{}, nil
	}
	if len(in) > maxSecretMetadataEntries {
		return nil, errSecretInvalid
	}
	out := make(map[string]string, len(in))
	total := 0
	for k, val := range in {
		if len(k) == 0 || len(k) > maxSecretMetadataKeyLen || len(val) > maxSecretMetadataValLen || !utf8.ValidString(k) || !utf8.ValidString(val) || strings.ContainsRune(k, 0) || strings.ContainsRune(val, 0) {
			return nil, errSecretInvalid
		}
		total += len(k) + len(val)
		if total > maxSecretMetadataTotal {
			return nil, errSecretInvalid
		}
		out[k] = val
	}
	return out, nil
}

func secretAAD(secretID, name string, version int64) []byte {
	return []byte(secretID + "\x00" + name + "\x00" + strconv.FormatInt(version, 10))
}

func (v *secretVault) encrypt(secretID, name string, version int64, plaintext []byte) ([]byte, error) {
	v.keyMu.RLock()
	defer v.keyMu.RUnlock()
	return v.keyring.Seal(plaintext, secretAAD(secretID, name, version))
}

func (v *secretVault) decrypt(secretID, name string, version int64, blob []byte) ([]byte, error) {
	v.keyMu.RLock()
	defer v.keyMu.RUnlock()
	plain, _, err := v.keyring.Open(blob, secretAAD(secretID, name, version))
	return plain, err
}

func (v *secretVault) q(sqlStr string) string {
	if !v.postgres {
		return sqlStr
	}
	var b strings.Builder
	b.Grow(len(sqlStr) + 16)
	arg := 1
	for i := range len(sqlStr) {
		if sqlStr[i] == '?' {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(arg))
			arg++
		} else {
			b.WriteByte(sqlStr[i])
		}
	}
	return b.String()
}

func isUniqueConstraintErr(err error) bool {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		return true
	}
	var sq sqlite3.Error
	if errors.As(err, &sq) && (sq.ExtendedCode == sqlite3.ErrConstraintUnique || sq.ExtendedCode == sqlite3.ErrConstraintPrimaryKey) {
		return true
	}
	return false
}

func cloneMetadata(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, val := range m {
		out[k] = val
	}
	return out
}

func (v *secretVault) Create(ctx context.Context, rawName string, value []byte, rawMeta map[string]string) (SecretInfo, error) {
	name, err := canonicalSecretName(rawName)
	if err != nil {
		return SecretInfo{}, err
	}
	if err := validateSecretValue(value); err != nil {
		return SecretInfo{}, err
	}
	meta, err := normalizeSecretMetadata(rawMeta)
	if err != nil {
		return SecretInfo{}, err
	}
	idBytes := make([]byte, 12)
	if _, err := rand.Read(idBytes); err != nil {
		return SecretInfo{}, errors.New("secret identity entropy unavailable")
	}
	secretID := "sec_" + hex.EncodeToString(idBytes)
	now := time.Now().UTC().Format(secretTimestampLayout)
	if v.postgres {
		v.mu.RLock()
		defer v.mu.RUnlock()
	} else {
		v.mu.Lock()
		defer v.mu.Unlock()
	}
	if v.closed {
		return SecretInfo{}, errSecretVaultClosed
	}
	ct, err := v.encrypt(secretID, name, 1, value)
	if err != nil {
		return SecretInfo{}, err
	}
	info := SecretInfo{
		SecretID:       secretID,
		Name:           name,
		CurrentVersion: 1,
		Metadata:       meta,
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	if v.db == nil {
		if _, dup := v.memName[name]; dup {
			return SecretInfo{}, errSecretConflict
		}
		if len(v.mem) >= maxLiveSecrets {
			return SecretInfo{}, errSecretLimitReached
		}
		v.mem[secretID] = &secretRecord{info: info, ciphertext: ct}
		v.memName[name] = secretID
		info.Metadata = cloneMetadata(meta)
		return info, nil
	}

	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return SecretInfo{}, errSecretInvalid
	}
	if v.postgres {
		tx, err := v.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
		if err != nil {
			return SecretInfo{}, errors.New("secret vault unavailable")
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "cellglen-secrets-write:"+v.schema); err != nil {
			return SecretInfo{}, errors.New("secret vault unavailable")
		}
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM cluster_secrets").Scan(&count); err != nil {
			return SecretInfo{}, errors.New("secret vault unavailable")
		}
		if count >= maxLiveSecrets {
			return SecretInfo{}, errSecretLimitReached
		}
		_, err = tx.ExecContext(ctx,
			v.q("INSERT INTO cluster_secrets(secret_id,name,current_version,ciphertext,metadata,created_at,updated_at) VALUES(?,?,?,?,?,?,?)"),
			secretID, name, int64(1), ct, string(metaJSON), now, now,
		)
		if err != nil {
			if isUniqueConstraintErr(err) {
				return SecretInfo{}, errSecretConflict
			}
			return SecretInfo{}, errors.New("secret vault write failed")
		}
		if err := tx.Commit(); err != nil {
			return SecretInfo{}, errors.New("secret vault write failed")
		}
		return info, nil
	}
	var count int
	if err := v.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM cluster_secrets").Scan(&count); err != nil {
		return SecretInfo{}, errors.New("secret vault unavailable")
	}
	if count >= maxLiveSecrets {
		return SecretInfo{}, errSecretLimitReached
	}
	_, err = v.db.ExecContext(ctx,
		v.q("INSERT INTO cluster_secrets(secret_id,name,current_version,ciphertext,metadata,created_at,updated_at) VALUES(?,?,?,?,?,?,?)"),
		secretID, name, int64(1), ct, string(metaJSON), now, now,
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return SecretInfo{}, errSecretConflict
		}
		return SecretInfo{}, errors.New("secret vault write failed")
	}
	return info, nil
}

func (v *secretVault) lookupSelector(selector string) (col string, val string, ok bool) {
	if selector == "" || len(selector) > maxSecretNameBytes {
		return "", "", false
	}
	if strings.HasPrefix(selector, "sec_") {
		return "secret_id", selector, true
	}
	name, err := canonicalSecretName(selector)
	if err != nil {
		return "", "", false
	}
	return "name", name, true
}

func (v *secretVault) GetInfo(ctx context.Context, selector string) (SecretInfo, error) {
	col, val, ok := v.lookupSelector(selector)
	if !ok {
		return SecretInfo{}, errSecretNotFound
	}
	if v.db == nil {
		v.mu.Lock()
		defer v.mu.Unlock()
		var rec *secretRecord
		if col == "secret_id" {
			rec = v.mem[val]
		} else if id, exists := v.memName[val]; exists {
			rec = v.mem[id]
		}
		if rec == nil {
			return SecretInfo{}, errSecretNotFound
		}
		out := rec.info
		out.Metadata = cloneMetadata(rec.info.Metadata)
		return out, nil
	}
	var info SecretInfo
	var metaRaw string
	err := v.db.QueryRowContext(ctx,
		v.q("SELECT secret_id,name,current_version,metadata,created_at,updated_at FROM cluster_secrets WHERE "+col+"=?"),
		val,
	).Scan(&info.SecretID, &info.Name, &info.CurrentVersion, &metaRaw, &info.CreatedAt, &info.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SecretInfo{}, errSecretNotFound
	}
	if err != nil {
		return SecretInfo{}, errors.New("secret vault read failed")
	}
	info.Metadata = map[string]string{}
	_ = json.Unmarshal([]byte(metaRaw), &info.Metadata)
	return info, nil
}

func (v *secretVault) Update(ctx context.Context, selector string, value []byte, rawMeta *map[string]string) (SecretInfo, error) {
	col, val, ok := v.lookupSelector(selector)
	if !ok {
		return SecretInfo{}, errSecretNotFound
	}
	if err := validateSecretValue(value); err != nil {
		return SecretInfo{}, err
	}
	var nextMeta map[string]string
	if rawMeta != nil {
		var err error
		nextMeta, err = normalizeSecretMetadata(*rawMeta)
		if err != nil {
			return SecretInfo{}, err
		}
	}
	now := time.Now().UTC().Format(secretTimestampLayout)

	if v.postgres {
		v.mu.RLock()
		defer v.mu.RUnlock()
	} else {
		v.mu.Lock()
		defer v.mu.Unlock()
	}
	if v.db == nil {
		var rec *secretRecord
		if col == "secret_id" {
			rec = v.mem[val]
		} else if id, exists := v.memName[val]; exists {
			rec = v.mem[id]
		}
		if rec == nil {
			return SecretInfo{}, errSecretNotFound
		}
		nextVer := rec.info.CurrentVersion + 1
		ct, err := v.encrypt(rec.info.SecretID, rec.info.Name, nextVer, value)
		if err != nil {
			return SecretInfo{}, err
		}
		clear(rec.ciphertext)
		rec.ciphertext = ct
		rec.info.CurrentVersion = nextVer
		rec.info.UpdatedAt = now
		if rawMeta != nil {
			rec.info.Metadata = nextMeta
		}
		out := rec.info
		out.Metadata = cloneMetadata(rec.info.Metadata)
		return out, nil
	}

	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return SecretInfo{}, errors.New("secret vault unavailable")
	}
	defer tx.Rollback()
	var info SecretInfo
	var metaRaw string
	forUpd := ""
	if v.postgres {
		forUpd = " FOR UPDATE"
	}
	err = tx.QueryRowContext(ctx,
		v.q("SELECT secret_id,name,current_version,metadata,created_at,updated_at FROM cluster_secrets WHERE "+col+"=?"+forUpd),
		val,
	).Scan(&info.SecretID, &info.Name, &info.CurrentVersion, &metaRaw, &info.CreatedAt, &info.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SecretInfo{}, errSecretNotFound
	}
	if err != nil {
		return SecretInfo{}, errors.New("secret vault read failed")
	}
	info.Metadata = map[string]string{}
	_ = json.Unmarshal([]byte(metaRaw), &info.Metadata)
	if rawMeta != nil {
		info.Metadata = nextMeta
	}
	info.CurrentVersion++
	info.UpdatedAt = now
	ct, err := v.encrypt(info.SecretID, info.Name, info.CurrentVersion, value)
	if err != nil {
		return SecretInfo{}, err
	}
	metaBytes, err := json.Marshal(info.Metadata)
	if err != nil {
		return SecretInfo{}, errSecretInvalid
	}
	if _, err := tx.ExecContext(ctx,
		v.q("UPDATE cluster_secrets SET current_version=?,ciphertext=?,metadata=?,updated_at=? WHERE secret_id=?"),
		info.CurrentVersion, ct, string(metaBytes), info.UpdatedAt, info.SecretID,
	); err != nil {
		return SecretInfo{}, errors.New("secret vault update failed")
	}
	if err := tx.Commit(); err != nil {
		return SecretInfo{}, errors.New("secret vault commit failed")
	}
	return info, nil
}

func (v *secretVault) Delete(ctx context.Context, selector string) error {
	col, val, ok := v.lookupSelector(selector)
	if !ok {
		return errSecretNotFound
	}
	if v.db == nil {
		v.mu.Lock()
		defer v.mu.Unlock()
		var id string
		if col == "secret_id" {
			id = val
		} else {
			id = v.memName[val]
		}
		rec := v.mem[id]
		if rec == nil {
			return errSecretNotFound
		}
		clear(rec.ciphertext)
		delete(v.memName, rec.info.Name)
		delete(v.mem, id)
		return nil
	}
	if !v.postgres {
		v.mu.Lock()
		defer v.mu.Unlock()
	}
	res, err := v.db.ExecContext(ctx, v.q("DELETE FROM cluster_secrets WHERE "+col+"=?"), val)
	if err != nil {
		return errors.New("secret vault delete failed")
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return errSecretNotFound
	}
	return nil
}

type secretCursor struct {
	CreatedAt string `json:"createdAt"`
	SecretID  string `json:"secretID"`
}

func (v *secretVault) List(ctx context.Context, limit int, nextToken string) ([]SecretInfo, string, error) {
	if limit < 1 || limit > 1000 {
		return nil, "", errSecretInvalid
	}
	var cursor *secretCursor
	if nextToken != "" {
		raw, err := base64.RawURLEncoding.DecodeString(nextToken)
		if err != nil || len(raw) > 512 {
			return nil, "", errSecretInvalid
		}
		cursor = &secretCursor{}
		if json.Unmarshal(raw, cursor) != nil || cursor.SecretID == "" || cursor.CreatedAt == "" {
			return nil, "", errSecretInvalid
		}
	}

	var all []SecretInfo
	if v.db == nil {
		v.mu.Lock()
		all = make([]SecretInfo, 0, len(v.mem))
		for _, rec := range v.mem {
			cp := rec.info
			cp.Metadata = cloneMetadata(rec.info.Metadata)
			all = append(all, cp)
		}
		v.mu.Unlock()
	} else {
		rows, err := v.db.QueryContext(ctx, "SELECT secret_id,name,current_version,metadata,created_at,updated_at FROM cluster_secrets ORDER BY created_at DESC, secret_id ASC")
		if err != nil {
			return nil, "", errors.New("secret vault list failed")
		}
		defer rows.Close()
		for rows.Next() {
			var info SecretInfo
			var metaRaw string
			if err := rows.Scan(&info.SecretID, &info.Name, &info.CurrentVersion, &metaRaw, &info.CreatedAt, &info.UpdatedAt); err != nil {
				return nil, "", errors.New("secret vault scan failed")
			}
			info.Metadata = map[string]string{}
			_ = json.Unmarshal([]byte(metaRaw), &info.Metadata)
			all = append(all, info)
		}
		if err := rows.Err(); err != nil {
			return nil, "", errors.New("secret vault list failed")
		}
	}

	sort.Slice(all, func(i, j int) bool {
		if all[i].CreatedAt == all[j].CreatedAt {
			return all[i].SecretID < all[j].SecretID
		}
		return all[i].CreatedAt > all[j].CreatedAt
	})

	page := make([]SecretInfo, 0, min(limit, len(all)))
	var next string
	for _, item := range all {
		if cursor != nil {
			if item.CreatedAt > cursor.CreatedAt || (item.CreatedAt == cursor.CreatedAt && item.SecretID <= cursor.SecretID) {
				continue
			}
		}
		if len(page) == limit {
			last := page[len(page)-1]
			encoded, _ := json.Marshal(secretCursor{CreatedAt: last.CreatedAt, SecretID: last.SecretID})
			next = base64.RawURLEncoding.EncodeToString(encoded)
			break
		}
		page = append(page, item)
	}
	return page, next, nil
}

// Resolve decrypts the current version of a named secret for runtime injection.
// Callers MUST clear() the returned byte slice immediately after use.
func (v *secretVault) Resolve(ctx context.Context, rawName string) ([]byte, error) {
	name, err := canonicalSecretName(rawName)
	if err != nil {
		return nil, errSecretNotFound
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.db == nil {
		rec := v.mem[v.memName[name]]
		if rec == nil {
			return nil, errSecretNotFound
		}
		return v.decrypt(rec.info.SecretID, name, rec.info.CurrentVersion, rec.ciphertext)
	}
	var secretID string
	var version int64
	var ct []byte
	err = v.db.QueryRowContext(ctx,
		v.q("SELECT secret_id,current_version,ciphertext FROM cluster_secrets WHERE name=?"),
		name,
	).Scan(&secretID, &version, &ct)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errSecretNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("secret vault resolve failed")
	}
	return v.decrypt(secretID, name, version, ct)
}
