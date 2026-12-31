package egressbroker

import (
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cwj2001/cellglen/internal/oci"
)

const (
	MaxDynamicSubstitutionsPerHost = 32
	MaxDynamicSubstitutions        = 64

	minDynamicPlaceholderLength = 12
	maxDynamicPlaceholderLength = 128
	generatedPlaceholderLength  = len(PlaceholderPrefix) + 24
	maxSubstitutionSelectors    = 32
)

type PlaceholderSurface string

const (
	SurfaceHeader PlaceholderSurface = "header"
	SurfaceQuery  PlaceholderSurface = "query"
	SurfacePath   PlaceholderSurface = "path"
	SurfaceBody   PlaceholderSurface = "body"
)

type PlaceholderSubstitution struct {
	Placeholder  string               `json:"placeholder"`
	Secret       []byte               `json:"secret"`
	EnvVar       string               `json:"envVar,omitempty"`
	Methods      []string             `json:"methods,omitempty"`
	PathPrefixes []string             `json:"pathPrefixes,omitempty"`
	Surfaces     []PlaceholderSurface `json:"surfaces"`
	HeaderNames  []string             `json:"headerNames,omitempty"`
	QueryParams  []string             `json:"queryParams,omitempty"`
}

// HasSubstitutions reports whether the routes require Tier-2 substitution support.
func HasSubstitutions(routes []DynamicRoute) bool {
	for _, route := range routes {
		if len(route.Substitutions) != 0 {
			return true
		}
	}
	return false
}

// ValidBrokerEnvVar applies both broker and guest environment restrictions.
func ValidBrokerEnvVar(name string) bool {
	return validRouteEnvVar(name) && !oci.IsProtectedEnv(name)
}

func validSubstitutionHeader(name string) bool {
	if !validHeaderToken(name) {
		return false
	}
	lower := strings.ToLower(name)
	if _, hop := hopByHopHeaders[lower]; hop || strings.HasPrefix(lower, "proxy-") {
		return false
	}
	switch lower {
	case "content-type", "content-encoding", "accept-encoding":
		return false
	}
	return true
}

type substitutionNames struct {
	placeholders []string
	envVars      map[string]struct{}
}

func (seen *substitutionNames) add(sub PlaceholderSubstitution) error {
	if !validDynamicPlaceholder(sub.Placeholder) {
		return errors.New("invalid dynamic substitution placeholder")
	}
	folded := strings.ToLower(sub.Placeholder)
	for _, other := range seen.placeholders {
		if strings.Contains(folded, other) || strings.Contains(other, folded) {
			return errors.New("overlapping dynamic substitution placeholders")
		}
	}
	seen.placeholders = append(seen.placeholders, folded)
	if sub.EnvVar != "" {
		if !ValidBrokerEnvVar(sub.EnvVar) {
			return errors.New("invalid or protected dynamic substitution environment variable")
		}
		if _, dup := seen.envVars[sub.EnvVar]; dup {
			return errors.New("duplicate dynamic substitution environment variable")
		}
		if seen.envVars == nil {
			seen.envVars = make(map[string]struct{})
		}
		seen.envVars[sub.EnvVar] = struct{}{}
	}
	return nil
}

func urlUnreserved(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		c == '.' || c == '_' || c == '~' || c == '-'
}

func validDynamicPlaceholder(s string) bool {
	if len(s) < minDynamicPlaceholderLength || len(s) > maxDynamicPlaceholderLength ||
		(len(s) < generatedPlaceholderLength && strings.EqualFold(s[:len(PlaceholderPrefix)], PlaceholderPrefix)) {
		return false
	}
	for i := range len(s) {
		if !urlUnreserved(s[i]) {
			return false
		}
	}
	return true
}

// normalizeSubstitution keeps the Secret borrowed until the complete route set passes validation.
func normalizeSubstitution(sub PlaceholderSubstitution, fixedHeaders map[string]struct{}, remaining *int) (PlaceholderSubstitution, error) {
	if len(sub.Secret) < MinStaticRedactSecretBytes || len(sub.Secret) > MaxSecretBytes || !utf8.Valid(sub.Secret) {
		return PlaceholderSubstitution{}, errors.New("invalid dynamic substitution secret length or encoding")
	}
	if len(sub.Surfaces) == 0 {
		sub.Surfaces = []PlaceholderSurface{SurfaceHeader}
	} else {
		for i, surface := range sub.Surfaces {
			switch surface {
			case SurfaceHeader, SurfaceQuery, SurfacePath, SurfaceBody:
			default:
				return PlaceholderSubstitution{}, errors.New("unknown dynamic substitution surface")
			}
			if slices.Contains(sub.Surfaces[:i], surface) {
				return PlaceholderSubstitution{}, errors.New("duplicate dynamic substitution surface")
			}
		}
		sub.Surfaces = slices.Clone(sub.Surfaces)
	}
	// HTTP trims outer spaces on the wire. A trimmed echo could escape
	// redaction of the original value. Tabs are forbidden on every surface.
	if slices.Contains(sub.Surfaces, SurfaceHeader) && (sub.Secret[0] == ' ' || sub.Secret[len(sub.Secret)-1] == ' ') {
		return PlaceholderSubstitution{}, errors.New("outer spaces forbidden in dynamic header substitution secret")
	}
	path := slices.Contains(sub.Surfaces, SurfacePath)
	for _, c := range sub.Secret {
		if c < 0x20 || c == 0x7f {
			return PlaceholderSubstitution{}, errors.New("control character forbidden in dynamic substitution secret")
		}
		if path && (c == '/' || c == '\\') {
			return PlaceholderSubstitution{}, errors.New("path separator forbidden in dynamic path substitution secret")
		}
	}
	if len(sub.HeaderNames) > maxSubstitutionSelectors || (len(sub.HeaderNames) != 0 && !slices.Contains(sub.Surfaces, SurfaceHeader)) {
		return PlaceholderSubstitution{}, errors.New("invalid dynamic substitution header selectors")
	}
	if len(sub.QueryParams) > maxSubstitutionSelectors || (len(sub.QueryParams) != 0 && !slices.Contains(sub.Surfaces, SurfaceQuery)) {
		return PlaceholderSubstitution{}, errors.New("invalid dynamic substitution query selectors")
	}
	if len(sub.HeaderNames) != 0 {
		sub.HeaderNames = slices.Clone(sub.HeaderNames)
		for i, name := range sub.HeaderNames {
			if !validSubstitutionHeader(name) {
				return PlaceholderSubstitution{}, errors.New("invalid or forbidden dynamic substitution header selector")
			}
			name = strings.ToLower(name)
			if _, owned := fixedHeaders[name]; owned {
				return PlaceholderSubstitution{}, errors.New("dynamic substitution conflicts with a fixed header")
			}
			sub.HeaderNames[i] = name
		}
		slices.Sort(sub.HeaderNames)
		sub.HeaderNames = slices.Compact(sub.HeaderNames)
	} else {
		sub.HeaderNames = nil
	}
	if len(sub.QueryParams) != 0 {
		for _, name := range sub.QueryParams {
			if len(name) > maxRulesPlaintextBytes {
				return PlaceholderSubstitution{}, errRulesTooLarge
			}
			if name == "" || !utf8.ValidString(name) || strings.ContainsFunc(name, unicode.IsControl) {
				return PlaceholderSubstitution{}, errors.New("invalid dynamic substitution query selector")
			}
		}
		sub.QueryParams = slices.Clone(sub.QueryParams)
		slices.Sort(sub.QueryParams)
		sub.QueryParams = slices.Compact(sub.QueryParams)
	} else {
		sub.QueryParams = nil
	}
	if slices.Contains(sub.Surfaces, SurfaceBody) {
		for _, name := range []string{"content-type", "content-encoding"} {
			if _, owned := fixedHeaders[name]; owned {
				return PlaceholderSubstitution{}, errors.New("dynamic body substitution conflicts with a fixed media header")
			}
		}
	}
	var err error
	sub.Methods, err = normalizeAllowedMethods(sub.Methods)
	if err != nil {
		return PlaceholderSubstitution{}, err
	}
	sub.PathPrefixes, err = normalizeAllowedPathPrefixes(sub.PathPrefixes)
	if err != nil {
		return PlaceholderSubstitution{}, err
	}
	for _, prefix := range sub.PathPrefixes {
		if !utf8.ValidString(prefix) {
			return PlaceholderSubstitution{}, errors.New("invalid UTF-8 in dynamic substitution path prefix")
		}
	}

	// Bound marshaling by a cheap lower bound; prepareDynamicRoutes checks exact
	// escaped JSON and base64 overhead after normalization.
	*remaining -= len(sub.Secret) + len(sub.Placeholder) + len(sub.EnvVar)
	for _, selectors := range [][]string{sub.HeaderNames, sub.QueryParams, sub.Methods, sub.PathPrefixes} {
		for _, selector := range selectors {
			*remaining -= len(selector)
		}
	}
	if *remaining < 0 {
		return PlaceholderSubstitution{}, errRulesTooLarge
	}
	return sub, nil
}
