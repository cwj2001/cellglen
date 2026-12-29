package store

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"golang.org/x/sys/unix"
)

const (
	PostgresTLSStrict   = "strict"
	PostgresTLSVerifyCA = "verify-ca"
	PostgresTLSInsecure = "insecure"
)

var (
	errPostgresURI     = errors.New("PostgreSQL DSN file must contain an explicit PostgreSQL URI with user, database, host and sslmode")
	errPostgresDSNHost = errors.New("PostgreSQL DSN must specify valid hosts and ports")
	errPostgresDSNRead = errors.New("cannot read PostgreSQL DSN file")
	errPostgresDSNFile = errors.New("PostgreSQL DSN file must be caller-owned regular file (0600)")
	errPostgresParse   = errors.New("invalid PostgreSQL connection configuration")
)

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

// ReadPostgresConfig uses the default strict TLS policy.
func ReadPostgresConfig(path string) (*pgx.ConnConfig, error) {
	return ReadPostgresConfigWithPolicy(path, PostgresTLSStrict)
}

// ReadPostgresConfigWithPolicy reads an explicit URI from a private, regular
// non-symlink file. The TLS policy applies to every host in the URI.
func ReadPostgresConfigWithPolicy(path, policy string) (*pgx.ConnConfig, error) {
	cfg, _, err := ReadPostgresConfigForMigration(path, policy)
	return cfg, err
}

// ReadPostgresConfigForMigration also returns whether the runtime statement
// timeout was supplied by CellGlen rather than explicitly set by the operator.
func ReadPostgresConfigForMigration(path, policy string) (cfg *pgx.ConnConfig, defaultStatementTimeoutInjected bool, err error) {
	policy, err = NormalizeTLSPolicy(policy)
	if err != nil {
		return nil, false, err
	}
	f, stamp, err := openPostgresDSN(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	return readPostgresDSN(f, stamp, policy)
}

type postgresDSNStamp struct {
	dev, ino     uint64
	mtime, ctime syscall.Timespec
	size         int64
}

func postgresDSNFileStamp(f *os.File) (postgresDSNStamp, error) {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 65536 {
		return postgresDSNStamp{}, errPostgresDSNFile
	}
	st := info.Sys().(*syscall.Stat_t)
	if st.Uid != uint32(os.Getuid()) {
		return postgresDSNStamp{}, errPostgresDSNFile
	}
	return postgresDSNStamp{st.Dev, st.Ino, st.Mtim, st.Ctim, st.Size}, nil
}

func openPostgresDSN(path string) (*os.File, postgresDSNStamp, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, postgresDSNStamp{}, errors.New("PostgreSQL DSN file must be an absolute file path")
	}
	dir, err := unix.Open(filepath.Dir(path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, postgresDSNStamp{}, errors.New("PostgreSQL DSN file must be in a caller-owned private directory")
	}
	defer unix.Close(dir)
	var parent unix.Stat_t
	if unix.Fstat(dir, &parent) != nil || parent.Mode&0077 != 0 || parent.Uid != uint32(os.Getuid()) {
		return nil, postgresDSNStamp{}, errors.New("PostgreSQL DSN file must be in a caller-owned private directory")
	}
	fd, err := unix.Openat(dir, filepath.Base(path), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, postgresDSNStamp{}, errors.New("cannot open PostgreSQL DSN file")
	}
	f := os.NewFile(uintptr(fd), "postgres-dsn")
	stamp, err := postgresDSNFileStamp(f)
	if err != nil {
		f.Close()
		return nil, postgresDSNStamp{}, err
	}
	return f, stamp, nil
}

func readPostgresDSN(f *os.File, stamp postgresDSNStamp, policy string) (*pgx.ConnConfig, bool, error) {
	data := make([]byte, stamp.size)
	if _, err := f.ReadAt(data, 0); err != nil {
		return nil, false, errPostgresDSNRead
	}
	if after, err := postgresDSNFileStamp(f); err != nil || after != stamp {
		return nil, false, errPostgresDSNRead
	}
	return parsePostgresURI(strings.TrimSpace(string(data)), policy)
}

func parsePostgresURI(text, policy string) (*pgx.ConnConfig, bool, error) {
	scheme, rest, ok := strings.Cut(text, "://")
	if !ok || (scheme != "postgres" && scheme != "postgresql") {
		return nil, false, errPostgresURI
	}
	// net/url handles a single authority, not a list ending in a bare
	// bracketed IPv6 literal. Parse each host separately and parse the rest
	// with a placeholder authority.
	i := strings.IndexAny(rest, "/?#")
	if i < 0 {
		return nil, false, errPostgresURI
	}
	authority := rest[:i]
	at := strings.LastIndexByte(authority, '@')
	if at < 0 {
		return nil, false, errPostgresURI
	}
	u, err := url.Parse(scheme + "://" + authority[:at+1] + "unused" + rest[i:])
	if err != nil || u.User == nil || u.User.Username() == "" || strings.Trim(u.Path, "/") == "" || strings.Contains(text, "#") {
		return nil, false, errPostgresURI
	}
	password, _ := u.User.Password()
	if strings.ContainsRune(u.User.Username(), 0) || strings.ContainsRune(password, 0) || strings.ContainsRune(u.Path, 0) {
		return nil, false, errPostgresURI
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, false, errPostgresURI
	}
	hasStatementTimeout := q.Has("statement_timeout")
	for key, values := range q {
		if len(values) != 1 {
			return nil, false, errors.New("ambiguous PostgreSQL DSN option")
		}
		if key == "" || strings.ContainsRune(key, 0) || strings.ContainsRune(values[0], 0) {
			return nil, false, errPostgresURI
		}
		hasStatementTimeout = hasStatementTimeout || strings.EqualFold(key, "statement_timeout")
	}
	for _, key := range [...]string{"service", "servicefile", "passfile", "sslpassword", "hostaddr", "user", "password", "dbname", "database", "ssl"} {
		if q.Has(key) {
			return nil, false, errors.New("unsupported PostgreSQL DSN option")
		}
	}
	hosts, ports, err := postgresHostList(authority[at+1:], q)
	if err != nil {
		return nil, false, err
	}
	mode := q.Get("sslmode")
	if err := validatePostgresTLSMode(hosts, mode, policy); err != nil {
		return nil, false, err
	}

	u.Host = ""
	u.User = url.User(u.User.Username())
	q.Set("host", strings.Join(hosts, ","))
	q.Set("port", strings.Join(ports, ","))
	q.Set("password", password)
	defaultStatementTimeoutInjected := !hasStatementTimeout && !optionsSetStatementTimeout(q.Get("options"))
	if defaultStatementTimeoutInjected {
		q.Set("statement_timeout", "30000")
	}
	cfg, err := parsePostgresWithoutEnv(u, q)
	if err != nil {
		return nil, false, err
	}
	if len(cfg.Fallbacks) != len(hosts)-1 || cfg.Host != hosts[0] || !postgresTLSMatches(cfg.TLSConfig, cfg.Host, mode) {
		return nil, false, errPostgresParse
	}
	for i, fallback := range cfg.Fallbacks {
		if fallback.Host != hosts[i+1] || !postgresTLSMatches(fallback.TLSConfig, fallback.Host, mode) {
			return nil, false, errPostgresParse
		}
	}
	return cfg, defaultStatementTimeoutInjected, nil
}

func postgresHostList(authority string, q url.Values) ([]string, []string, error) {
	if (authority != "") == q.Has("host") {
		return nil, nil, errPostgresDSNHost
	}
	rawHosts := authority
	if authority == "" {
		rawHosts = q.Get("host")
	}
	hosts := strings.Split(rawHosts, ",")
	ports := make([]string, len(hosts))
	for i, host := range hosts {
		port := "5432"
		if authority != "" {
			u, err := url.Parse("postgres://" + host)
			if err != nil || u.User != nil || u.Path != "" || u.Host == "" || strings.HasSuffix(u.Host, ":") {
				return nil, nil, errPostgresDSNHost
			}
			if p := u.Port(); p != "" {
				port = p
			}
			host = u.Hostname()
		}
		if ip, err := netip.ParseAddr(host); err != nil || !ip.Is6() {
			if host == "" || strings.ContainsAny(host, " \t\r\n\x00@\\?#%[]:") || (!filepath.IsAbs(host) && strings.ContainsRune(host, '/')) {
				return nil, nil, errPostgresDSNHost
			}
		}
		hosts[i], ports[i] = host, port
	}
	if q.Has("port") {
		overrides := strings.Split(q.Get("port"), ",")
		switch len(overrides) {
		case 1:
			for i := range ports {
				ports[i] = overrides[0]
			}
		case len(ports):
			ports = overrides
		default:
			return nil, nil, errPostgresDSNHost
		}
	}
	for _, port := range ports {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return nil, nil, errPostgresDSNHost
		}
	}
	return hosts, ports, nil
}

func validatePostgresTLSMode(hosts []string, mode, policy string) error {
	switch mode {
	case "verify-full":
		return nil
	case "verify-ca":
		if policy != PostgresTLSStrict {
			return nil
		}
	case "require":
		if policy == PostgresTLSInsecure {
			return nil
		}
	case "disable":
		if policy == PostgresTLSInsecure {
			return nil
		}
		for _, host := range hosts {
			if host != "127.0.0.1" && host != "::1" && !privatePostgresSocketDir(host) {
				return errors.New("PostgreSQL disable TLS is local-only")
			}
		}
		return nil
	}
	return errors.New("PostgreSQL sslmode must be explicit and match postgresTlsPolicy; use sslmode=verify-full for a remote server")
}

func privatePostgresSocketDir(host string) bool {
	if !filepath.IsAbs(host) {
		return false
	}
	st, err := os.Stat(host)
	return err == nil && st.IsDir() && st.Mode().Perm()&0077 == 0 && st.Sys().(*syscall.Stat_t).Uid == uint32(os.Getuid())
}

func postgresTLSMatches(cfg *tls.Config, host, mode string) bool {
	switch mode {
	case "verify-full":
		return cfg != nil && !cfg.InsecureSkipVerify && cfg.ServerName == host
	case "verify-ca":
		return cfg != nil && cfg.VerifyPeerCertificate != nil
	case "require":
		return cfg != nil
	case "disable":
		return cfg == nil
	default:
		return false
	}
}

// The server splits startup options on ASCII whitespace, with backslash
// escaping the next byte. Unlike a shell, quotes do not group arguments.
func optionsSetStatementTimeout(options string) bool {
	const space = " \t\n\r\v\f"
	var settingNext bool
	for rest := strings.TrimLeft(options, space); rest != ""; rest = strings.TrimLeft(rest, space) {
		var token strings.Builder
		start := 0
		i := 0
		for ; i < len(rest) && !strings.ContainsRune(space, rune(rest[i])); i++ {
			if rest[i] == '\\' && i+1 < len(rest) {
				token.WriteString(rest[start:i])
				i++
				start = i
			}
		}
		arg := rest[:i]
		if start > 0 {
			token.WriteString(rest[start:i])
			arg = token.String()
		}
		rest = rest[i:]
		switch {
		case settingNext:
			settingNext = false
		case arg == "-c":
			settingNext = true
			continue
		case strings.HasPrefix(arg, "-c"), strings.HasPrefix(arg, "--"):
			arg = arg[2:]
		default:
			continue
		}
		// PostgreSQL accepts hyphens in long option names and folds case.
		if name, _, ok := strings.Cut(arg, "="); ok &&
			(strings.EqualFold(name, "statement_timeout") || strings.EqualFold(name, "statement-timeout")) {
			return true
		}
	}
	return false
}

func parsePostgresWithoutEnv(u *url.URL, q url.Values) (*pgx.ConnConfig, error) {
	// pgx merges ambient PG settings before URI settings. Pin the entire
	// inherited surface, including trust and passfile paths, before parsing.
	q.Set("passfile", "")
	q.Set("servicefile", "")
	q.Set("sslpassword", "")
	for _, option := range [...][2]string{
		{"sslkey", ""}, {"sslcert", ""}, {"sslrootcert", ""}, {"sslsni", "1"}, {"sslnegotiation", ""},
		{"connect_timeout", "10"}, {"target_session_attrs", "any"},
	} {
		if !q.Has(option[0]) {
			q.Set(option[0], option[1])
		}
	}
	defaultedRuntime := [...]string{"application_name", "options", "timezone"}
	for i, key := range defaultedRuntime {
		if q.Has(key) {
			defaultedRuntime[i] = ""
		} else {
			q.Set(key, "")
		}
	}
	if os.Getenv("PGSERVICE") != "" {
		// pgx tries to load even an explicitly empty service name. Override
		// the ambient name with an empty service in an anonymous local file.
		r, w, err := os.Pipe()
		if err != nil {
			return nil, errPostgresParse
		}
		defer r.Close()
		_, err = w.WriteString("[cellglen]\n")
		if closeErr := w.Close(); err != nil || closeErr != nil {
			return nil, errPostgresParse
		}
		q.Set("service", "cellglen")
		q.Set("servicefile", "/proc/self/fd/"+strconv.FormatUint(uint64(r.Fd()), 10))
	}
	u.RawQuery = q.Encode()
	cfg, err := pgx.ParseConfig(u.String())
	if err != nil {
		return nil, errPostgresParse
	}
	for _, key := range defaultedRuntime {
		if key != "" {
			delete(cfg.RuntimeParams, key)
		}
	}
	return cfg, nil
}

// OpenRotatingDB checks for a new DSN password before creating a physical
// connection. pgx uses the reloaded password for every host it tries. The
// original identity, endpoints, TLS and runtime settings remain pinned.
func OpenRotatingDB(pgCfg *pgx.ConnConfig, dsnFile, tlsPolicy string) *sql.DB {
	var mu sync.Mutex
	var cachedStamp postgresDSNStamp
	var password string
	return stdlib.OpenDB(*pgCfg, stdlib.OptionBeforeConnect(func(ctx context.Context, cfg *pgx.ConnConfig) error {
		mu.Lock()
		defer mu.Unlock()
		if err := ctx.Err(); err != nil {
			return err
		}
		f, stamp, err := openPostgresDSN(dsnFile)
		if err != nil {
			return err
		}
		defer f.Close()
		if cachedStamp != stamp {
			policy, err := NormalizeTLSPolicy(tlsPolicy)
			if err != nil {
				return err
			}
			updated, _, err := readPostgresDSN(f, stamp, policy)
			if err != nil {
				return err
			}
			if !samePostgresDestination(cfg, updated) {
				return errors.New("rotated PostgreSQL DSN must use the original user, database and endpoints")
			}
			cachedStamp, password = stamp, updated.Password
		}
		cfg.Password = password
		return nil
	}))
}

func samePostgresDestination(a, b *pgx.ConnConfig) bool {
	if a.User != b.User || a.Database != b.Database || a.Host != b.Host || a.Port != b.Port || len(a.Fallbacks) != len(b.Fallbacks) {
		return false
	}
	for i, endpoint := range a.Fallbacks {
		other := b.Fallbacks[i]
		if endpoint.Host != other.Host || endpoint.Port != other.Port {
			return false
		}
	}
	return true
}
