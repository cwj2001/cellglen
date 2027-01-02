package cli

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"

	"github.com/cwj2001/cellglen/internal/guestproxy"
)

var errInput = errors.New("invalid private input or configuration")

type hintedError struct {
	base error
	hint string
}

func (e *hintedError) Error() string { return e.hint }
func (e *hintedError) Unwrap() error { return e.base }

func hintErr(hint string) error {
	return &hintedError{base: errInput, hint: hint}
}

func errorHint(err error) string {
	var h *hintedError
	if errors.As(err, &h) {
		return h.hint
	}
	return ""
}

func flagParseHint(err error) error {
	if err == nil {
		return nil
	}
	msg := strings.TrimSpace(err.Error())
	// Never echo flag values in case a secret was supplied to an invalid flag.
	if idx := strings.Index(msg, " for flag -"); idx >= 0 {
		rest := msg[idx+len(" for flag "):]
		if colon := strings.IndexByte(rest, ':'); colon >= 0 {
			rest = rest[:colon]
		}
		return hintErr("invalid value for flag " + strings.TrimSpace(rest))
	}
	if strings.HasPrefix(msg, "flag provided but not defined: ") ||
		strings.HasPrefix(msg, "flag needs an argument: ") ||
		strings.HasPrefix(msg, "bad flag syntax: ") {
		if len(msg) > 120 {
			msg = msg[:120]
		}
		return hintErr(msg)
	}
	return hintErr("invalid command flags")
}

func safePathForDiag(p string) string {
	if p == "" || len(p) > 256 || strings.ContainsAny(p, "\x00\r\n") {
		return "<path>"
	}
	return p
}

const maxInput = 1 << 20

type profileFile struct {
	Version  int                `json:"version"`
	Current  string             `json:"currentProfile"`
	Profiles map[string]profile `json:"profiles"`
}
type profile struct {
	ClusterID         string `json:"clusterId"`
	ManagementOrigin  string `json:"managementOrigin"`
	DataOrigin        string `json:"dataOrigin"`
	SandboxDomain     string `json:"sandboxDomain,omitempty"`
	CAFile            string `json:"caFile"`
	ManagementKeyFile string `json:"managementKeyFile"`
	OperatorTLS       struct {
		CertFile string `json:"certFile"`
		KeyFile  string `json:"keyFile"`
	} `json:"operatorTLS"`
	Timeout  int `json:"requestTimeoutSeconds"`
	Defaults struct {
		TemplateID string `json:"templateID"`
		Timeout    int    `json:"timeoutSeconds"`
	} `json:"defaults"`
}

// privateRead holds the checked descriptor and rejects links, special files,
// foreign ownership and permissive directories before reading bounded bytes.
func privateRead(path string) ([]byte, error) { return checkedRead(path, true) }

func trustRead(path string) ([]byte, error) { return checkedRead(path, false) }

func checkedRead(path string, private bool) ([]byte, error) {
	return checkedReadLimit(path, private, maxInput)
}

func checkedReadLimit(path string, private bool, limit int) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, hintErr("path must be absolute and canonical (no '.' or '..'): " + safePathForDiag(path))
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		st, e := os.Lstat(dir)
		if e != nil {
			if errors.Is(e, os.ErrNotExist) {
				return nil, hintErr("directory not found: " + safePathForDiag(dir))
			}
			return nil, hintErr("cannot inspect directory: " + safePathForDiag(dir))
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return nil, hintErr("refusing symlink directory: " + safePathForDiag(dir))
		}
		if !st.IsDir() {
			return nil, hintErr("not a directory: " + safePathForDiag(dir))
		}
		s, ok := st.Sys().(*syscall.Stat_t)
		if !ok {
			return nil, hintErr("cannot verify ownership of directory: " + safePathForDiag(dir))
		}
		if s.Uid != 0 && s.Uid != uint32(os.Geteuid()) {
			return nil, hintErr("directory must be owned by current user or root: " + safePathForDiag(dir))
		}
		if private && dir == filepath.Dir(path) {
			if s.Uid != uint32(os.Geteuid()) {
				return nil, hintErr("private directory must be owned by current user: " + safePathForDiag(dir))
			}
			if st.Mode().Perm() != 0700 {
				sd := safePathForDiag(dir)
				return nil, hintErr(fmt.Sprintf("private directory %s has mode %04o; must be 0700 (fix: chmod 0700 %s)", sd, st.Mode().Perm(), sd))
			}
		}
		if st.Mode().Perm()&0022 != 0 && st.Mode()&os.ModeSticky == 0 {
			sd := safePathForDiag(dir)
			return nil, hintErr(fmt.Sprintf("directory %s is group/world writable (fix: chmod go-w %s)", sd, sd))
		}
		if dir == "/" {
			break
		}
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		sp := safePathForDiag(path)
		switch {
		case errors.Is(e, syscall.ELOOP):
			return nil, hintErr("refusing symlink file: " + sp)
		case errors.Is(e, syscall.ENOENT):
			return nil, hintErr("file not found: " + sp)
		case errors.Is(e, syscall.EACCES):
			return nil, hintErr("permission denied reading file: " + sp)
		default:
			return nil, hintErr("cannot open file: " + sp)
		}
	}
	f := os.NewFile(uintptr(fd), "private input")
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return nil, hintErr("cannot stat file: " + safePathForDiag(path))
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() {
		return nil, hintErr("not a regular file: " + safePathForDiag(path))
	}
	if s.Uid != uint32(os.Geteuid()) && (private || s.Uid != 0) {
		return nil, hintErr("file must be owned by current user: " + safePathForDiag(path))
	}
	if s.Nlink != 1 {
		return nil, hintErr("refusing hardlinked file: " + safePathForDiag(path))
	}
	if private && st.Mode().Perm() != 0600 && st.Mode().Perm() != 0400 {
		sp := safePathForDiag(path)
		return nil, hintErr(fmt.Sprintf("private file %s has mode %04o; must be 0600 or 0400 (fix: chmod 0600 %s)", sp, st.Mode().Perm(), sp))
	}
	if st.Mode().Perm()&0022 != 0 {
		sp := safePathForDiag(path)
		return nil, hintErr(fmt.Sprintf("file %s is group/world writable (fix: chmod go-w %s)", sp, sp))
	}
	if st.Size() > int64(limit) {
		return nil, hintErr("file exceeds maximum size limit: " + safePathForDiag(path))
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if e != nil || len(b) > limit {
		return nil, hintErr("cannot read file within size limit: " + safePathForDiag(path))
	}
	return b, nil
}

func uniqueJSON(d *json.Decoder) error {
	t, e := d.Token()
	if e != nil {
		return e
	}
	if delim, ok := t.(json.Delim); ok {
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				k, e := d.Token()
				if e != nil {
					return e
				}
				s, ok := k.(string)
				if !ok || seen[s] {
					return errInput
				}
				seen[s] = true
				if e = uniqueJSON(d); e != nil {
					return e
				}
			}
		case '[':
			for d.More() {
				if e := uniqueJSON(d); e != nil {
					return e
				}
			}
		default:
			return errInput
		}
		_, e = d.Token()
		return e
	}
	return nil
}
func strictJSON(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	if uniqueJSON(d) != nil {
		return errInput
	}
	if _, e := d.Token(); e != io.EOF {
		return errInput
	}
	if !exactNames(b, reflect.TypeOf(v).Elem()) {
		return errInput
	}
	d = json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return errInput
	}
	return nil
}
func exactNames(b json.RawMessage, typ reflect.Type) bool {
	return exactNamesIn(b, typ, false)
}

// Wire types can contain typed arrays and fields with their own JSON grammar.
func exactNamesIn(b json.RawMessage, typ reflect.Type, wireTypes bool) bool {
	for typ.Kind() == reflect.Pointer {
		if wireTypes && bytes.Equal(b, []byte("null")) {
			return true
		}
		typ = typ.Elem()
	}
	kind := typ.Kind()
	if wireTypes && (kind == reflect.Struct || kind == reflect.Slice || kind == reflect.Array || kind == reflect.Map) {
		ptr := reflect.PointerTo(typ)
		if ptr.Implements(reflect.TypeFor[json.Unmarshaler]()) || ptr.Implements(reflect.TypeFor[encoding.TextUnmarshaler]()) {
			return true
		}
	}
	switch kind {
	case reflect.Struct:
		var fields map[string]json.RawMessage
		return json.Unmarshal(b, &fields) == nil && exactObjectNames(fields, typ, wireTypes)
	case reflect.Slice, reflect.Array:
		if wireTypes {
			elem := typ.Elem()
			switch elem.Kind() {
			case reflect.Struct, reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
				var fields []json.RawMessage
				if json.Unmarshal(b, &fields) != nil {
					return false
				}
				for _, value := range fields {
					if !exactNamesIn(value, elem, wireTypes) {
						return false
					}
				}
			}
		}
	case reflect.Map:
		var fields map[string]json.RawMessage
		if json.Unmarshal(b, &fields) != nil {
			return false
		}
		for _, value := range fields {
			if !exactNamesIn(value, typ.Elem(), wireTypes) {
				return false
			}
		}
	}
	return true
}
func exactObjectNames(fields map[string]json.RawMessage, typ reflect.Type, wireTypes bool) bool {
	if fields == nil {
		return false
	}
	known := make(map[string]reflect.Type, typ.NumField())
	for i := range typ.NumField() {
		f := typ.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" {
			name = f.Name
		}
		known[name] = f.Type
	}
	for name, value := range fields {
		fieldType, ok := known[name]
		if !ok || !exactNamesIn(value, fieldType, wireTypes) {
			return false
		}
	}
	return true
}

func validOrigin(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" ||
		strings.Contains(s, "#") || (u.EscapedPath() != "" && u.EscapedPath() != "/") {
		return false
	}
	if strings.HasSuffix(u.Host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return false
		}
	}
	host := u.Hostname()
	ip, err := netip.ParseAddr(host)
	if strings.HasPrefix(u.Host, "[") {
		return err == nil && ip.Is6() && ip.Zone() == ""
	}
	if err == nil {
		return ip.Is4()
	}
	host = strings.TrimSuffix(host, ".")
	_, err = guestproxy.NormalizeSandboxDomain(host)
	return host != "" && err == nil
}
func defaultConfigPath() (string, error) {
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		h, e := os.UserHomeDir()
		if e != nil {
			return "", hintErr("cannot determine home directory for default client config")
		}
		base = filepath.Join(h, ".config")
	}
	p := filepath.Join(base, "cellglen", "config.json")
	if !isCanonicalAbs(p) {
		return "", hintErr("default client config path must be absolute")
	}
	return p, nil
}

// installDefaultProfile creates/updates $XDG_CONFIG_HOME/cellglen/config.json
// (or ~/.config/cellglen/config.json) with 0700 dir / 0600 file permissions,
// refusing symlinks and preserving other existing profiles.
func installDefaultProfile(profileName string, prof profile) (string, error) {
	if strings.TrimSpace(profileName) == "" {
		return "", hintErr("profile name is required")
	}
	target, err := defaultConfigPath()
	if err != nil {
		return "", err
	}
	cfgDir := filepath.Dir(target)
	baseDir := filepath.Dir(cfgDir)

	// Ensure baseDir (~/.config or $XDG_CONFIG_HOME) exists without following symlinks.
	if st, err := os.Lstat(baseDir); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return "", hintErr("refusing symlink or non-directory config base: " + safePathForDiag(baseDir))
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := verifyAncestorChain(filepath.Dir(baseDir)); err != nil {
			return "", err
		}
		if err := os.Mkdir(baseDir, 0700); err != nil {
			return "", hintErr("cannot create config base directory: " + safePathForDiag(baseDir))
		}
	} else {
		return "", hintErr("cannot inspect config base directory: " + safePathForDiag(baseDir))
	}

	// Ensure <base>/cellglen exists as a caller-owned 0700 non-symlink directory.
	if st, err := os.Lstat(cfgDir); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return "", hintErr("refusing symlink or non-directory config dir: " + safePathForDiag(cfgDir))
		}
		s, ok := st.Sys().(*syscall.Stat_t)
		if !ok || s.Uid != uint32(os.Geteuid()) {
			return "", hintErr("config directory must be owned by current user: " + safePathForDiag(cfgDir))
		}
		if st.Mode().Perm() != 0700 {
			if err := os.Chmod(cfgDir, 0700); err != nil {
				return "", hintErr("cannot set mode 0700 on config directory: " + safePathForDiag(cfgDir))
			}
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := createExactDir(cfgDir, 0700); err != nil {
			return "", hintErr("cannot create config directory: " + safePathForDiag(cfgDir))
		}
	} else {
		return "", hintErr("cannot inspect config directory: " + safePathForDiag(cfgDir))
	}

	if err := verifyPrivateDirAncestors(cfgDir); err != nil {
		return "", err
	}

	pf := profileFile{
		Version:  1,
		Profiles: map[string]profile{},
	}
	if st, err := os.Lstat(target); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return "", hintErr("refusing symlink or non-regular default config file: " + safePathForDiag(target))
		}
		s, ok := st.Sys().(*syscall.Stat_t)
		if !ok || s.Uid != uint32(os.Geteuid()) {
			return "", hintErr("default config file must be owned by current user: " + safePathForDiag(target))
		}
		existingBytes, err := trustRead(target)
		if err != nil {
			return "", err
		}
		if err := strictJSON(existingBytes, &pf); err != nil || pf.Version != 1 || pf.Profiles == nil {
			return "", hintErr("existing default config is invalid JSON: " + safePathForDiag(target))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", hintErr("cannot inspect default config file: " + safePathForDiag(target))
	}

	pf.Profiles[profileName] = prof
	pf.Current = profileName

	data, err := json.MarshalIndent(pf, "", "  ")
	if err != nil {
		return "", err
	}
	data = append(data, '\n')
	if err := writeAtomicFile(target, data, 0600); err != nil {
		return "", hintErr("failed to write default config: " + safePathForDiag(target))
	}
	if _, err := loadProfile(target, profileName); err != nil {
		return "", err
	}
	return target, nil
}

func verifyAncestorChain(dir string) error {
	if !filepath.IsAbs(dir) {
		return hintErr("directory path must be absolute")
	}
	for cur := filepath.Clean(dir); ; cur = filepath.Dir(cur) {
		st, err := os.Lstat(cur)
		if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return hintErr("untrusted or missing parent directory: " + safePathForDiag(cur))
		}
		s, ok := st.Sys().(*syscall.Stat_t)
		if !ok || (s.Uid != 0 && s.Uid != uint32(os.Geteuid())) {
			return hintErr("parent directory must be owned by current user or root: " + safePathForDiag(cur))
		}
		if st.Mode().Perm()&0022 != 0 && st.Mode()&os.ModeSticky == 0 {
			return hintErr("parent directory is group/world writable: " + safePathForDiag(cur))
		}
		if cur == "/" {
			break
		}
	}
	return nil
}

func loadProfile(path, name string) (profile, error) {
	var p profile
	if path == "" {
		if envPath := os.Getenv("CELLGLEN_CONFIG"); envPath != "" {
			path = envPath
		}
	}
	if path == "" {
		var e error
		path, e = defaultConfigPath()
		if e != nil {
			return p, e
		}
	}
	// config.json contains only URLs and file paths (zero secrets), so accept
	// non-writable caller/root-owned files (e.g. 0644 in a 0755 dir) while
	// keeping strict privateRead on all referenced keys and credentials.
	b, e := trustRead(path)
	if e != nil {
		return p, e
	}
	var f profileFile
	if strictJSON(b, &f) != nil || f.Version != 1 || len(f.Profiles) == 0 {
		return p, hintErr("invalid profile JSON structure in " + safePathForDiag(path))
	}
	for n, q := range f.Profiles {
		if strings.TrimSpace(n) == "" || q.ClusterID == "" || !validOrigin(q.ManagementOrigin) || (q.DataOrigin != "" && !validOrigin(q.DataOrigin)) || q.Timeout < 0 || q.Timeout > 300 {
			return p, hintErr("invalid profile fields in " + safePathForDiag(path))
		}
		domain, err := guestproxy.NormalizeSandboxDomain(q.SandboxDomain)
		if err != nil {
			return p, hintErr("invalid profile sandboxDomain in " + safePathForDiag(path))
		}
		if domain != q.SandboxDomain {
			q.SandboxDomain = domain
			f.Profiles[n] = q
		}
		if !filepath.IsAbs(q.CAFile) || (q.ManagementKeyFile != "" && !filepath.IsAbs(q.ManagementKeyFile)) || (q.OperatorTLS.CertFile == "") != (q.OperatorTLS.KeyFile == "") || (q.OperatorTLS.CertFile != "" && (!filepath.IsAbs(q.OperatorTLS.CertFile) || !filepath.IsAbs(q.OperatorTLS.KeyFile))) {
			return p, hintErr("profile certificate/key paths must be absolute in " + safePathForDiag(path))
		}
	}
	if name == "" {
		name = os.Getenv("CELLGLEN_PROFILE")
	}
	if name == "" {
		name = f.Current
	}
	p, ok := f.Profiles[name]
	if !ok {
		return p, hintErr("profile not found in " + safePathForDiag(path))
	}
	if p.Timeout == 0 {
		p.Timeout = 30
	}
	return p, nil
}
