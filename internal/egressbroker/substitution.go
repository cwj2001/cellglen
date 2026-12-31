package egressbroker

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// Rejections are deliberately independent of the input, including errors from
// parsers that would otherwise quote parts of a URL, header or document.
type substitutionDenial struct {
	status          int
	reason, message string
}

var (
	foreignPlaceholder        = &substitutionDenial{403, "cross_route_placeholder_exfiltration", "egress broker cross-route placeholder exfiltration blocked"}
	invalidSubstitutionHeader = &substitutionDenial{400, "invalid_header", "egress broker invalid substitution header"}
	invalidSubstitutionPath   = &substitutionDenial{400, "invalid_path", "egress broker invalid request path"}
	invalidSubstitutionQuery  = &substitutionDenial{400, "invalid_path", "egress broker invalid request query"}
	queryTooLarge             = &substitutionDenial{414, "invalid_path", "egress broker request query too large"}
	invalidSubstitutionBody   = &substitutionDenial{400, "invalid_body", "egress broker invalid request body"}
	substitutionBodyTooLarge  = &substitutionDenial{413, "body_too_large", "egress broker request body too large"}
)

// A request can inspect more placeholders than it may replace. In particular,
// selecting a wildcard or filtering by method/path never removes a tripwire.
type substitutionPlan struct {
	foreign []string
	active  []activeSubstitution
	headers []string
	body    bool
}

type activeSubstitution struct {
	*PlaceholderSubstitution
	used, query, path bool
}

func (table *routeTable) planSubstitutions(grant AuthGrant, selected DynamicRoute, method, path string) *substitutionPlan {
	p := &substitutionPlan{foreign: table.staticPlaceholders(grant, "")}
	for _, route := range grant.DynamicRoutes {
		for i := range route.Substitutions {
			s := &route.Substitutions[i]
			if route.Host != selected.Host || route.Port != selected.Port ||
				len(s.Methods) != 0 && !slices.Contains(s.Methods, method) || !matchAllowedPathPrefix(path, s.PathPrefixes) {
				p.foreign = append(p.foreign, s.Placeholder)
				continue
			}
			p.active = append(p.active, activeSubstitution{PlaceholderSubstitution: s})
			p.body = p.body || slices.Contains(s.Surfaces, SurfaceBody)
		}
	}
	return p
}

func (s *activeSubstitution) permits(surface PlaceholderSurface, name string) bool {
	if !slices.Contains(s.Surfaces, surface) {
		return false
	}
	switch surface {
	case SurfaceHeader:
		return len(s.HeaderNames) == 0 || slices.ContainsFunc(s.HeaderNames, func(k string) bool { return strings.EqualFold(k, name) })
	case SurfaceQuery:
		return len(s.QueryParams) == 0 || slices.Contains(s.QueryParams, name)
	}
	return true
}

// An empty surface denotes an unconditionally forbidden component (e.g. a
// JSON key). Inspect every match, even if two occurrences partially overlap.
func (p *substitutionPlan) inspect(v string, surface PlaceholderSurface, name string) (hit bool, denied *substitutionDenial) {
	if v == "" {
		return false, nil
	}
	for _, token := range p.foreign {
		if strings.Contains(v, token) {
			return false, foreignPlaceholder
		}
	}
	for i := range p.active {
		s := &p.active[i]
		if strings.Contains(v, s.Placeholder) {
			if !s.permits(surface, name) {
				return false, foreignPlaceholder
			}
			hit = true
		}
	}
	return hit, nil
}

// replace operates only on an inspected value. Admission forbids equal and
// substring tokens, so at most one rule can start at any position. Advance
// over the original token, never over the secret. Bound expansion *before*
// writing each match, including repeated occurrences in a single JSON string.
// Form values use the query encoding, but were authorized as SurfaceBody.
func (p *substitutionPlan) replace(v string, encoding PlaceholderSurface, limit int) (string, bool) {
	var out strings.Builder
	start := 0
	for pos := 0; pos < len(v); pos++ {
		for i := range p.active {
			s := &p.active[i]
			if !strings.HasPrefix(v[pos:], s.Placeholder) {
				continue
			}
			if out.Len()+pos-start+len(s.Secret) > limit {
				return "", false
			}
			out.WriteString(v[start:pos])
			out.Write(s.Secret)
			s.used = true
			switch encoding {
			case SurfaceQuery:
				s.query = true
			case SurfacePath:
				s.path = true
			}
			start = pos + len(s.Placeholder)
			pos = start - 1
			break
		}
	}
	if out.Len()+len(v)-start > limit {
		return "", false
	}
	out.WriteString(v[start:])
	return out.String(), true
}

// An upstream can echo any credential inside a JSON string, regardless of
// where it appeared in the request. Match the contents, not the outer quotes.
func appendSecretRedactions(patterns []string, secret string) []string {
	patterns = append(patterns, secret)
	addJSON := func(quoted []byte) {
		if len(quoted) > len(secret)+2 { // escaping expanded the raw value
			patterns = append(patterns, string(quoted[1:len(quoted)-1]))
		}
		clear(quoted)
	}
	quoted, _ := json.Marshal(secret) // marshaling a string cannot fail
	addJSON(quoted)
	if strings.ContainsAny(secret, "<>&") {
		addJSON(quoteJSONString(secret))
	}
	return patterns
}

func (p *substitutionPlan) redactions(patterns []string) []string {
	for i := range p.active {
		s := &p.active[i]
		if !s.used {
			continue
		}
		secret := string(s.Secret)
		patterns = appendSecretRedactions(patterns, secret)
		if s.query {
			patterns = append(patterns, url.QueryEscape(secret))
		}
		if s.path {
			patterns = append(patterns, url.PathEscape(secret))
		}
	}
	return patterns
}

func (p *substitutionPlan) checkHeaders(h http.Header, owned map[string][]byte) *substitutionDenial {
	// Reject ambiguous media before selecting a codec, but always scan for
	// foreign placeholders first, independent of header and value order.
	ambiguous := p.body && len(h.Values("Content-Type")) > 1
	listed := connectionListedHeaders(h)
	for k, values := range h {
		lower := strings.ToLower(k)
		for _, token := range p.foreign {
			if strings.Contains(lower, strings.ToLower(token)) {
				return foreignPlaceholder
			}
		}
		for _, s := range p.active {
			if strings.Contains(lower, strings.ToLower(s.Placeholder)) {
				return foreignPlaceholder
			}
		}
		surface := SurfaceHeader
		if _, skip := listed[lower]; skip || !validSubstitutionHeader(k) {
			surface = ""
		}
		for key := range owned {
			if strings.EqualFold(k, key) {
				surface = ""
				break
			}
		}
		for _, v := range values {
			hit, denial := p.inspect(v, surface, k)
			if denial != nil {
				return denial
			}
			if hit && len(values) != 1 {
				ambiguous = true
			} else if hit && !ambiguous {
				p.headers = append(p.headers, http.CanonicalHeaderKey(k))
			}
		}
	}
	if ambiguous {
		return invalidSubstitutionHeader
	}
	return nil
}

// Only operate on the outbound, hop-by-hop and owner-filtered copy. Header.Add
// may have coalesced different case spellings into a single multi-value field.
func (p *substitutionPlan) rewriteHeaders(h http.Header) *substitutionDenial {
	for _, k := range p.headers {
		values := h[k]
		if len(values) != 1 {
			return invalidSubstitutionHeader
		}
		newValue, ok := p.replace(values[0], SurfaceHeader, MaxDynamicHeaderValBytes)
		if !ok {
			return invalidSubstitutionHeader
		}
		values[0] = newValue
	}
	return nil
}

// net/url allocates the full escaped string. Charge the two extra bytes
// per %XX first, unless even the worst case fits. Query spaces become '+';
// path segments leave a small set of reserved bytes unescaped.
func fitsURLEscape(v string, surface PlaceholderSurface, remaining int) bool {
	if 3*len(v) <= remaining {
		return true
	}
	remaining -= len(v)
	for i := range len(v) {
		c := v[i]
		if urlUnreserved(c) || surface == SurfaceQuery && c == ' ' ||
			surface == SurfacePath && strings.IndexByte("$&+:=@", c) >= 0 {
			continue
		}
		remaining -= 2
		if remaining < 0 {
			return false
		}
	}
	return remaining >= 0
}

func (p *substitutionPlan) rewritePath(u *url.URL) *substitutionDenial {
	const limit = 16 << 10
	hit, denial := p.inspect(u.Path, SurfacePath, "")
	if denial != nil {
		return denial
	}
	if !hit {
		return nil
	}
	var decoded, escaped strings.Builder
	raw := u.RawPath[1:]
	for segment := range strings.SplitSeq(u.Path[1:], "/") {
		piece, rest, _ := strings.Cut(raw, "/")
		raw = rest
		if match, _ := p.inspect(segment, SurfacePath, ""); match {
			var ok bool
			remaining := limit - escaped.Len() - 1
			segment, ok = p.replace(segment, SurfacePath, remaining)
			if !ok || segment == "." || segment == ".." || !fitsURLEscape(segment, SurfacePath, remaining) {
				return invalidSubstitutionPath
			}
			piece = url.PathEscape(segment)
		}
		if escaped.Len()+len(piece)+1 > limit {
			return invalidSubstitutionPath
		}
		decoded.WriteByte('/')
		decoded.WriteString(segment)
		escaped.WriteByte('/')
		escaped.WriteString(piece)
	}
	u.Path, u.RawPath = decoded.String(), escaped.String()
	if u.EscapedPath() != u.RawPath {
		return invalidSubstitutionPath
	}
	return nil
}

// Query and Form share their wire codec, not their authorization surface.
// Keep original keys, duplicate order, bare fields and untouched value bytes.
// A malformed pair never hides a forbidden token in a later pair.
func (p *substitutionPlan) rewritePairs(raw string, surface PlaceholderSurface, limit int) ([]byte, *substitutionDenial) {
	invalid, tooLarge := invalidSubstitutionQuery, queryTooLarge
	if surface == SurfaceBody {
		invalid, tooLarge = invalidSubstitutionBody, substitutionBodyTooLarge
	}
	var failure *substitutionDenial
	if len(raw) > limit {
		failure = tooLarge
	}
	var out []byte
	start, pos := 0, 0
	for pair := range strings.SplitSeq(raw, "&") {
		end := pos + len(pair)
		pos = end + 1
		rawKey, rawVal, _ := strings.Cut(pair, "=")
		key, keyErr := url.QueryUnescape(rawKey)
		val, valErr := url.QueryUnescape(rawVal)
		if _, deny := p.inspect(rawKey, "", ""); deny != nil {
			clear(out)
			return nil, deny
		}
		if key != rawKey {
			if _, deny := p.inspect(key, "", ""); deny != nil {
				clear(out)
				return nil, deny
			}
		}
		hit, deny := p.inspect(rawVal, surface, key)
		if deny == nil && val != rawVal {
			hit, deny = p.inspect(val, surface, key)
		}
		if deny != nil {
			clear(out)
			return nil, deny
		}
		if keyErr != nil || valErr != nil || surface == SurfaceQuery && strings.Contains(pair, ";") {
			failure = invalid
		}
		if !hit || failure != nil {
			continue
		}
		prefix := raw[start : end-len(rawVal)]
		remaining := limit - len(out) - len(prefix)
		newVal, ok := p.replace(val, SurfaceQuery, remaining)
		if !ok || !fitsURLEscape(newVal, SurfaceQuery, remaining) {
			failure = tooLarge
			continue
		}
		out = append(out, prefix...)
		out = append(out, url.QueryEscape(newVal)...)
		start = end
	}
	if failure != nil {
		clear(out)
		return nil, failure
	}
	if out == nil {
		return nil, nil
	}
	if len(out)+len(raw)-start > limit {
		clear(out)
		return nil, tooLarge
	}
	return append(out, raw[start:]...), nil
}
