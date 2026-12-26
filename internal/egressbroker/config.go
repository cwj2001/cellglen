// Package egressbroker implements CellGlen's host-side Transparent Selective-SNI
// Egress Credential Broker ("Secretless Agent Execution"): a per-slot TLS/HTTP
// broker that authenticates live sandbox custody, mints leaf certs from an
// in-RAM per-sandbox ephemeral CA strictly for granted SNI hostnames, validates
// anti-exfiltration invariants (SNI==Host, cross-route placeholder isolation,
// target placeholder verification), injects credentials from private 0600 files,
// providers or RAM-only rules, redacts echoed secrets, enforces upstream TLS and
// SSRF/redirect defense, and emits bounded non-secret audit events.
package egressbroker

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/cwj2001/cellglen/internal/egress"
)

const (
	DefaultMaxInFlightPerSlot       = 16
	MaxAllowedInFlightPerSlot       = 64
	DefaultMaxRequestBodyBytes      = 10 << 20 // 10 MiB
	MaxAllowedRequestBodyBytes      = 64 << 20 // 64 MiB
	DefaultUpstreamTimeoutSeconds   = 30
	DefaultMaxDecompressedBodyBytes = 32 << 20
	MaxAllowedDecompressedBodyBytes = 128 << 20
	DefaultMaxDecompressionRatio    = 64
	MaxUpstreamTimeoutSeconds       = 300
	MaxSecretBytes                  = 16 << 10 // 16 KiB
	MaxCABundleBytes                = 1 << 20  // 1 MiB
	MaxAllowedPathPrefixes          = 64
	MaxPathPrefixLength             = 512
	MaxAllowedPrivateCIDRs          = 16
	MaxProtectedPrefixes            = 256
	MaxHeaderNameLength             = 128
	MaxHeaderPrefixLength           = 128
	MaxPlaceholderLength            = 256
	PlaceholderPrefix               = "cg_ph_"
)

// Config declares the node's operator-owned credential broker routes and bounds.
// Route definitions and secret paths remain strictly host-side configuration and
// are never serialized into public API responses, journals, or snapshot specs.
type Config struct {
	Routes                     []CredentialRouteConfig         `json:"routes,omitempty"`
	CredentialProvider         *RemoteCredentialProviderConfig `json:"credentialProvider,omitempty"`
	MaxInFlightPerSlot         int                             `json:"maxInFlightPerSlot,omitempty"`
	MaxRequestBodyBytes        int64                           `json:"maxRequestBodyBytes,omitempty"`
	UpstreamTimeoutSeconds     int                             `json:"upstreamTimeoutSeconds,omitempty"`
	ProtectedPrefixes          []netip.Prefix                  `json:"protectedPrefixes,omitempty"`
	DynamicCAFile              string                          `json:"dynamicCAFile,omitempty"`
	DynamicAllowedPrivateCIDRs []netip.Prefix                  `json:"dynamicAllowedPrivateCIDRs,omitempty"`
	EnableDynamicHTTP2         bool                            `json:"enableDynamicHTTP2,omitempty"`
	AllowDynamicWebSockets     bool                            `json:"allowDynamicWebSockets,omitempty"`
	AllowCompressedUpstream    bool                            `json:"allowCompressedUpstream,omitempty"`
	MaxDecompressedBodyBytes   int64                           `json:"maxDecompressedBodyBytes,omitempty"`
	MaxDecompressionRatio      int                             `json:"maxDecompressionRatio,omitempty"`
}

// CredentialRouteConfig declares one named transparent HTTPS upstream
// credential route.
type CredentialRouteConfig struct {
	Name                 string         `json:"name"`
	Origin               string         `json:"origin"`
	HeaderName           string         `json:"headerName,omitempty"`
	HeaderPrefix         string         `json:"headerPrefix,omitempty"`
	SecretFile           string         `json:"secretFile,omitempty"`
	Secretless           bool           `json:"secretless,omitempty"`
	SecretRef            string         `json:"secretRef,omitempty"`
	EnvVar               string         `json:"envVar,omitempty"`
	RequirePlaceholder   string         `json:"requirePlaceholder,omitempty"`
	AllowedMethods       []string       `json:"allowedMethods,omitempty"`
	AllowedPathPrefixes  []string       `json:"allowedPathPrefixes,omitempty"`
	AllowWebSockets      bool           `json:"allowWebSockets,omitempty"`
	CAFile               string         `json:"caFile,omitempty"`
	CAPEM                string         `json:"caPem,omitempty"`
	AllowPrivateUpstream bool           `json:"allowPrivateUpstream,omitempty"`
	AllowedPrivateCIDRs  []netip.Prefix `json:"allowedPrivateCIDRs,omitempty"`
}

var (
	validEnvVarPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

	reservedEnvVars = map[string]struct{}{
		"E2B_SANDBOX":         {},
		"PATH":                {},
		"HOME":                {},
		"USER":                {},
		"LOGNAME":             {},
		"PWD":                 {},
		"SHLVL":               {},
		"_":                   {},
		"SSL_CERT_FILE":       {},
		"REQUESTS_CA_BUNDLE":  {},
		"CURL_CA_BUNDLE":      {},
		"NODE_EXTRA_CA_CERTS": {},
		"GIT_SSL_CAINFO":      {},
	}

	forbiddenInjectHeaders = map[string]struct{}{
		"host":                {},
		"connection":          {},
		"keep-alive":          {},
		"proxy-authenticate":  {},
		"proxy-authorization": {},
		"proxy-connection":    {},
		"te":                  {},
		"trailer":             {},
		"transfer-encoding":   {},
		"upgrade":             {},
		"content-length":      {},
	}

	supportedMethods = map[string]struct{}{
		"GET":     {},
		"HEAD":    {},
		"POST":    {},
		"PUT":     {},
		"PATCH":   {},
		"DELETE":  {},
		"OPTIONS": {},
	}
)

func isCanonicalAbsPath(p string) bool {
	return p != "" && filepath.IsAbs(p) && filepath.Clean(p) == p && p != "/"
}

func hasASCIIControl(s string) bool {
	for i := range len(s) {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func validHeaderToken(name string) bool {
	if len(name) == 0 || len(name) > MaxHeaderNameLength {
		return false
	}
	for i := range len(name) {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
		if !ok {
			return false
		}
	}
	_, forbidden := forbiddenInjectHeaders[strings.ToLower(name)]
	return !forbidden
}

func validRouteEnvVar(name string) bool {
	if !validEnvVarPattern.MatchString(name) {
		return false
	}
	_, reserved := reservedEnvVars[name]
	return !reserved
}

// GeneratePlaceholder creates a fresh cryptographically random per-sandbox
// placeholder token formatted as cg_ph_<24-hex>.
func GeneratePlaceholder() (string, error) {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", errors.New("egress broker placeholder entropy unavailable")
	}
	return PlaceholderPrefix + hex.EncodeToString(buf[:]), nil
}

type parsedOrigin struct {
	canonical   string
	host        string
	port        string
	portNum     uint16
	hostPort    string
	requestHost string
}

type hostPortKey struct {
	host string
	port uint16
}

func parseHTTPSOrigin(raw string) (parsedOrigin, error) {
	if raw == "" || len(raw) > 512 || hasASCIIControl(raw) || strings.TrimSpace(raw) != raw {
		return parsedOrigin{}, errors.New("invalid credential route origin")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" ||
		u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return parsedOrigin{}, errors.New("credential route origin must be an exact https:// origin with no path, query, fragment, or userinfo")
	}
	host := u.Hostname()
	if host == "" || strings.ContainsAny(host, "%/\\") {
		return parsedOrigin{}, errors.New("invalid credential route origin host")
	}
	port := u.Port()
	if strings.HasSuffix(u.Host, ":") {
		return parsedOrigin{}, errors.New("invalid credential route origin port")
	}
	explicitPort := port != ""
	portNum := uint16(443)
	if port == "" {
		port = "443"
	} else {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return parsedOrigin{}, errors.New("invalid credential route origin port")
		}
		if n == 53 {
			return parsedOrigin{}, errors.New("credential route origin port 53 conflicts with slot DNS proxy")
		}
		portNum = uint16(n)
	}
	if _, err := netip.ParseAddr(strings.ToLower(host)); err == nil {
		return parsedOrigin{}, errors.New("credential route origin host must be a DNS hostname, not a raw IP literal")
	}
	lowerHost, err := egress.CanonicalDomainName(host)
	if err != nil {
		return parsedOrigin{}, errors.New("credential route origin host must be a canonical DNS hostname")
	}
	hostPort := net.JoinHostPort(lowerHost, port)
	requestHost := lowerHost
	if explicitPort && port != "443" {
		requestHost = hostPort
	}
	canonical := "https://" + requestHost
	return parsedOrigin{
		canonical:   canonical,
		host:        lowerHost,
		port:        port,
		portNum:     portNum,
		hostPort:    hostPort,
		requestHost: requestHost,
	}, nil
}

func normalizeAllowedMethods(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > len(supportedMethods) {
		return nil, errors.New("too many allowed methods")
	}
	out := make([]string, 0, len(in))
	for _, m := range in {
		if m == "" || m != strings.ToUpper(m) {
			return nil, errors.New("allowedMethods must use uppercase HTTP methods")
		}
		if _, ok := supportedMethods[m]; !ok {
			return nil, errors.New("unsupported or forbidden HTTP method in allowedMethods")
		}
		out = append(out, m)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func normalizeAllowedPathPrefixes(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > MaxAllowedPathPrefixes {
		return nil, errors.New("too many allowed path prefixes")
	}
	out := make([]string, 0, len(in))
	for _, p := range in {
		if len(p) == 0 || len(p) > MaxPathPrefixLength || p[0] != '/' {
			return nil, errors.New("allowedPathPrefixes entries must start with /")
		}
		if hasASCIIControl(p) || strings.ContainsAny(p, "?#%\\") || strings.Contains(p, "//") {
			return nil, errors.New("invalid character in allowedPathPrefixes")
		}
		for _, seg := range strings.Split(p[1:], "/") {
			if seg == "." || seg == ".." {
				return nil, errors.New("path traversal segment forbidden in allowedPathPrefixes")
			}
		}
		out = append(out, p)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func normalizePrefixes(in []netip.Prefix, maxCount int, allowZeroBits bool) ([]netip.Prefix, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > maxCount {
		return nil, errors.New("prefix list exceeds maximum size")
	}
	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if !p.IsValid() || p.Addr().Zone() != "" || p.Addr().Is4In6() {
			return nil, errors.New("invalid IP prefix")
		}
		if !allowZeroBits && p.Bits() == 0 {
			return nil, errors.New("catch-all /0 prefix is forbidden")
		}
		out = append(out, p.Masked())
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if n := a.Addr().Compare(b.Addr()); n != 0 {
			return n
		}
		return a.Bits() - b.Bits()
	})
	return slices.Compact(out), nil
}

// ValidateConfigFields validates all static configuration fields without
// opening any secretFile, caFile, or network endpoint. Safe for offline checks.
func ValidateConfigFields(cfg Config) error {
	_, err := NormalizeConfig(cfg)
	return err
}

// NormalizeConfig validates static fields and returns a canonical copy with
// defaults applied. It performs no filesystem or network I/O.
func NormalizeConfig(cfg Config) (Config, error) {
	norm, err := normalizeConfig(cfg, Options{})
	if err != nil {
		return Config{}, err
	}
	if err := validateInlineCAs(norm.Routes); err != nil {
		return Config{}, err
	}
	return norm, nil
}

func normalizeConfig(cfg Config, opts Options) (Config, error) {
	hasProvider := cfg.CredentialProvider != nil || opts.CredentialProvider != nil
	hasDynamicOpts := cfg.DynamicCAFile != "" || len(cfg.DynamicAllowedPrivateCIDRs) > 0 || hasProvider ||
		cfg.EnableDynamicHTTP2 || cfg.AllowDynamicWebSockets || cfg.AllowCompressedUpstream ||
		cfg.MaxDecompressedBodyBytes != 0 || cfg.MaxDecompressionRatio != 0
	if !opts.AllowEmptyRoutes && !hasDynamicOpts && len(cfg.Routes) == 0 {
		return Config{}, errors.New("egressBroker requires at least one credential route")
	}
	if cfg.MaxInFlightPerSlot == 0 {
		cfg.MaxInFlightPerSlot = DefaultMaxInFlightPerSlot
	}
	if cfg.MaxInFlightPerSlot < 1 || cfg.MaxInFlightPerSlot > MaxAllowedInFlightPerSlot {
		return Config{}, fmt.Errorf("maxInFlightPerSlot must be within 1..%d", MaxAllowedInFlightPerSlot)
	}
	if cfg.MaxRequestBodyBytes == 0 {
		cfg.MaxRequestBodyBytes = DefaultMaxRequestBodyBytes
	}
	if cfg.MaxRequestBodyBytes < 1 || cfg.MaxRequestBodyBytes > MaxAllowedRequestBodyBytes {
		return Config{}, fmt.Errorf("maxRequestBodyBytes must be within 1..%d", MaxAllowedRequestBodyBytes)
	}
	if cfg.MaxDecompressedBodyBytes == 0 {
		cfg.MaxDecompressedBodyBytes = DefaultMaxDecompressedBodyBytes
	}
	if cfg.MaxDecompressedBodyBytes < 1 || cfg.MaxDecompressedBodyBytes > MaxAllowedDecompressedBodyBytes {
		return Config{}, fmt.Errorf("maxDecompressedBodyBytes must be within 1..%d", MaxAllowedDecompressedBodyBytes)
	}
	if cfg.MaxDecompressionRatio == 0 {
		cfg.MaxDecompressionRatio = DefaultMaxDecompressionRatio
	}
	if cfg.MaxDecompressionRatio < 1 {
		return Config{}, errors.New("maxDecompressionRatio must be positive")
	}
	if cfg.UpstreamTimeoutSeconds == 0 {
		cfg.UpstreamTimeoutSeconds = DefaultUpstreamTimeoutSeconds
	}
	if cfg.UpstreamTimeoutSeconds < 1 || cfg.UpstreamTimeoutSeconds > MaxUpstreamTimeoutSeconds {
		return Config{}, fmt.Errorf("upstreamTimeoutSeconds must be within 1..%d", MaxUpstreamTimeoutSeconds)
	}
	prot, err := normalizePrefixes(cfg.ProtectedPrefixes, MaxProtectedPrefixes, false)
	if err != nil {
		return Config{}, fmt.Errorf("protectedPrefixes: %w", err)
	}
	cfg.ProtectedPrefixes = prot
	if cfg.CredentialProvider != nil {
		pCfg := *cfg.CredentialProvider
		if _, err := pCfg.validate(); err != nil {
			return Config{}, err
		}
		cfg.CredentialProvider = &pCfg
	}
	if cfg.DynamicCAFile != "" && !isCanonicalAbsPath(cfg.DynamicCAFile) {
		return Config{}, errors.New("dynamicCAFile must be a canonical absolute host path")
	}
	if len(cfg.DynamicAllowedPrivateCIDRs) > 0 {
		dynPriv, err := normalizePrefixes(cfg.DynamicAllowedPrivateCIDRs, MaxAllowedPrivateCIDRs, false)
		if err != nil {
			return Config{}, fmt.Errorf("dynamicAllowedPrivateCIDRs: %w", err)
		}
		for _, p := range dynPriv {
			if overlapsNeverAllow(p) {
				return Config{}, errors.New("dynamicAllowedPrivateCIDRs cannot overlap metadata, slot, or invalid ranges")
			}
		}
		cfg.DynamicAllowedPrivateCIDRs = dynPriv
	}

	cfg.Routes, err = normalizeCredentialRoutes(cfg.Routes, hasProvider)
	if err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func normalizeCredentialRoutes(input []CredentialRouteConfig, hasProvider bool) ([]CredentialRouteConfig, error) {
	if len(input) > egress.MaxCredentialRoutes {
		return nil, fmt.Errorf("egressBroker routes exceed limit (%d)", egress.MaxCredentialRoutes)
	}
	seenNames := make(map[string]struct{}, len(input))
	shareable := make(map[hostPortKey]bool, len(input))
	seenStaticPlaceholder := make(map[string]struct{}, len(input))
	routes := make([]CredentialRouteConfig, 0, len(input))
	for _, r := range input {
		name, err := egress.CanonicalCredentialRouteName(r.Name)
		if err != nil {
			return nil, err
		}
		if _, dup := seenNames[name]; dup {
			return nil, errors.New("duplicate credential route name")
		}
		seenNames[name] = struct{}{}

		origin, err := parseHTTPSOrigin(r.Origin)
		if err != nil {
			return nil, err
		}
		key := hostPortKey{host: origin.host, port: origin.portNum}
		hasPlaceholder := r.RequirePlaceholder != "" || r.EnvVar != ""
		if prev, dup := shareable[key]; dup && (!prev || !hasPlaceholder) {
			return nil, errors.New("shared credential route origin requires a placeholder on every route")
		}
		// Static placeholders are globally unique (even across header names);
		// env-only routes receive fresh, independent per-sandbox values.
		shareable[key] = hasPlaceholder

		switch {
		case r.Secretless:
			if r.SecretFile != "" || r.SecretRef != "" || r.EnvVar != "" || r.RequirePlaceholder != "" || r.HeaderName != "" || r.HeaderPrefix != "" {
				return nil, errors.New("secretless credential route cannot declare injection fields")
			}
		case r.SecretRef != "":
			if !hasProvider || r.SecretFile != "" || !validSecretRef(r.SecretRef) {
				return nil, errors.New("credential route secretRef requires a provider and a valid secret name")
			}
			r.SecretRef = strings.ToLower(r.SecretRef)
		case (r.SecretFile != "" || !hasProvider) && !isCanonicalAbsPath(r.SecretFile):
			return nil, errors.New("credential route secretFile must be a canonical absolute host path")
		}
		// Legacy provider-only routes may let the provider select the header.
		needsHeader := r.SecretFile != "" || r.SecretRef != "" || r.RequirePlaceholder != "" || r.EnvVar != ""
		if (needsHeader || r.HeaderName != "") && !validHeaderToken(r.HeaderName) {
			return nil, errors.New("invalid or forbidden credential route headerName")
		}
		if len(r.HeaderPrefix) > MaxHeaderPrefixLength || hasASCIIControl(r.HeaderPrefix) {
			return nil, errors.New("invalid credential route headerPrefix")
		}
		if r.CAFile != "" && (!isCanonicalAbsPath(r.CAFile) || r.CAPEM != "") {
			return nil, errors.New("credential route caFile must be a canonical absolute host path and cannot be combined with caPem")
		}
		if r.EnvVar != "" && !validRouteEnvVar(r.EnvVar) {
			return nil, errors.New("invalid or reserved credential route envVar")
		}
		if len(r.RequirePlaceholder) > MaxPlaceholderLength || hasASCIIControl(r.RequirePlaceholder) {
			return nil, errors.New("invalid credential route requirePlaceholder")
		}
		if r.RequirePlaceholder != "" {
			if _, dup := seenStaticPlaceholder[r.RequirePlaceholder]; dup {
				return nil, errors.New("duplicate credential route requirePlaceholder")
			}
			seenStaticPlaceholder[r.RequirePlaceholder] = struct{}{}
		}
		methods, err := normalizeAllowedMethods(r.AllowedMethods)
		if err != nil {
			return nil, err
		}
		prefixes, err := normalizeAllowedPathPrefixes(r.AllowedPathPrefixes)
		if err != nil {
			return nil, err
		}
		if r.AllowPrivateUpstream != (len(r.AllowedPrivateCIDRs) > 0) {
			return nil, errors.New("allowPrivateUpstream and explicit allowedPrivateCIDRs must be set together")
		}
		privCIDRs, err := normalizePrefixes(r.AllowedPrivateCIDRs, MaxAllowedPrivateCIDRs, false)
		if err != nil {
			return nil, fmt.Errorf("allowedPrivateCIDRs: %w", err)
		}
		for _, p := range privCIDRs {
			if overlapsNeverAllow(p) {
				return nil, errors.New("allowedPrivateCIDRs cannot overlap immutable broker protections")
			}
		}

		r.Name = name
		r.Origin = origin.canonical
		r.AllowedMethods = methods
		r.AllowedPathPrefixes = prefixes
		r.AllowedPrivateCIDRs = privCIDRs
		routes = append(routes, r)
	}
	slices.SortFunc(routes, func(a, b CredentialRouteConfig) int {
		return strings.Compare(a.Name, b.Name)
	})
	return routes, nil
}

func validSecretRef(ref string) bool {
	return len(ref) <= 128 && utf8.ValidString(ref) && !hasASCIIControl(ref) &&
		!strings.ContainsAny(ref, " {}/\\") && !strings.HasPrefix(strings.ToLower(ref), "sec_")
}

func normalizePolicyRoutes(routes []CredentialRouteConfig, hasProvider bool) ([]CredentialRouteConfig, error) {
	for _, r := range routes {
		if r.SecretFile != "" || r.CAFile != "" {
			return nil, errors.New("dynamic credential routes cannot declare secretFile or caFile")
		}
		if !r.Secretless && r.SecretRef == "" {
			return nil, errors.New("dynamic credential route requires secretless or secretRef")
		}
	}
	return normalizeCredentialRoutes(routes, hasProvider)
}

// ValidateStreamRoutes checks publishable route fields without files, DNS, or a credential provider.
func ValidateStreamRoutes(routes []CredentialRouteConfig) error {
	norm, err := normalizePolicyRoutes(routes, true)
	if err != nil {
		return err
	}
	return validateInlineCAs(norm)
}

func validateInlineCAs(routes []CredentialRouteConfig) error {
	for _, route := range routes {
		if route.CAPEM != "" {
			if _, err := loadCABundlePEM(route.CAPEM); err != nil {
				return err
			}
		}
	}
	return nil
}

// ValidateConfigFiles verifies static config fields, provider mTLS files, every
// secretFile (mode 0600, owned, regular, single-link, nonsymlink, valid value)
// and optional caFile (regular, nonsymlink, non-group/world-writable PEM).
// Errors never include secret values or file paths.
func ValidateConfigFiles(cfg Config) error {
	norm, err := NormalizeConfig(cfg)
	if err != nil {
		return err
	}
	if p := norm.CredentialProvider; p != nil && p.CertFile != "" {
		if _, err := p.loadTLSConfig(); err != nil {
			return err
		}
	}
	return validateRouteFiles(norm)
}

func validateRouteFiles(norm Config) error {
	if norm.DynamicCAFile != "" {
		if _, err := loadCABundle(norm.DynamicCAFile); err != nil {
			return err
		}
	}
	for _, r := range norm.Routes {
		if r.SecretFile != "" {
			secret, err := readSecretFile(r.SecretFile)
			if err != nil {
				return err
			}
			clear(secret)
		}
		if r.CAFile != "" {
			if _, err := loadCABundle(r.CAFile); err != nil {
				return err
			}
		}
	}
	return nil
}
