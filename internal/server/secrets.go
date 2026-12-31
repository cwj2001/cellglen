package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

const maxNetworkRulesPerHost = 48

var errExpandedNetworkRuleValueTooLong = errors.New("resolved value in network.rules exceeds maximum length")

type e2bNetworkRule struct {
	methods, pathPrefixes []string
	headers               map[string]string
	substitutions         []e2bNetworkSubstitution
}

type e2bNetworkSubstitution struct {
	placeholder *string // nil requests generation; an explicit empty string is invalid
	value       string
	envVar      string
	surfaces    []egressbroker.PlaceholderSurface
	headerNames []string
	queryParams []string
}

// decodeStrictJSONObject parses a JSON object enforcing unique keys and no
// trailing tokens.
func decodeStrictJSONObject(data []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("JSON object required")
	}
	fields := make(map[string]json.RawMessage)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("JSON object key must be string")
		}
		if _, dup := fields[key]; dup {
			return nil, errors.New("duplicate JSON object key")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		fields[key] = raw
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return nil, errors.New("invalid JSON object terminator")
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return nil, errors.New("trailing JSON content")
	}
	return fields, nil
}

// parseNetworkRulesObject validates the public request shape. ValidateDynamicRoutes
// owns policy validation and normalization of the compiled routes.
func parseNetworkRulesObject(raw json.RawMessage) (map[string][]e2bNetworkRule, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("network.rules must be valid UTF-8")
	}
	hostFields, err := decodeStrictJSONObject(raw)
	if err != nil {
		return nil, errors.New("network.rules must be a JSON object")
	}
	if len(hostFields) > egressbroker.MaxDynamicRoutes {
		return nil, errors.New("too many hosts in network.rules")
	}
	out := make(map[string][]e2bNetworkRule, len(hostFields))
	totalSubstitutions := 0
	for rawHost, ruleListRaw := range hostFields {
		canonHost, err := egress.CanonicalDomainPattern(rawHost)
		if err != nil {
			return nil, errors.New("invalid host pattern in network.rules")
		}
		if _, dup := out[canonHost]; dup {
			return nil, errors.New("duplicate host pattern in network.rules")
		}

		var elements []json.RawMessage
		if err := json.Unmarshal(ruleListRaw, &elements); err != nil || len(elements) == 0 {
			return nil, errors.New("network.rules host entry must be a non-empty rule list")
		}
		if len(elements) > maxNetworkRulesPerHost {
			return nil, errors.New("too many rules for one network.rules host")
		}
		rules := make([]e2bNetworkRule, len(elements))
		hostSubstitutions := 0
		for i, rawRule := range elements {
			rule, err := parseNetworkRule(rawRule)
			if err != nil {
				return nil, err
			}
			hostSubstitutions += len(rule.substitutions)
			totalSubstitutions += len(rule.substitutions)
			if hostSubstitutions > egressbroker.MaxDynamicSubstitutionsPerHost || totalSubstitutions > egressbroker.MaxDynamicSubstitutions {
				return nil, errors.New("too many substitutions in network.rules")
			}
			rules[i] = rule
		}
		out[canonHost] = rules
	}
	return out, nil
}

func parseNetworkRule(raw json.RawMessage) (e2bNetworkRule, error) {
	var rule e2bNetworkRule
	fields, err := createIntentObject(raw, "match", "transform")
	if err != nil {
		return rule, errors.New("invalid entry in network.rules")
	}
	transform, err := createIntentObject(fields["transform"], "headers", "substitutions")
	if err != nil {
		return rule, errors.New("network.rules entry requires a valid transform")
	}
	if rawHeaders, ok := transform["headers"]; ok {
		headers, err := decodeStrictJSONObject(rawHeaders)
		if err != nil {
			return rule, errors.New("invalid headers in network.rules")
		}
		rule.headers = make(map[string]string, len(headers))
		seen := make(map[string]struct{}, len(headers))
		for name := range headers {
			lower := strings.ToLower(name)
			if _, duplicate := seen[lower]; duplicate {
				return rule, errors.New("duplicate header name in a network.rules entry")
			}
			seen[lower] = struct{}{}
			var value string
			if !createIntentRequired(headers, name, &value) {
				return rule, errors.New("invalid header value in network.rules")
			}
			rule.headers[name] = value
		}
	}
	if rawMatch, ok := fields["match"]; ok {
		if len(rule.headers) != 0 {
			return rule, errors.New("match and transform.headers cannot be combined in a network.rules entry")
		}
		if !decodeNetworkRuleFields(rawMatch, map[string]any{"methods": &rule.methods, "pathPrefixes": &rule.pathPrefixes}) {
			return rule, errors.New("invalid match in network.rules")
		}
	}
	if _, ok := transform["substitutions"]; ok {
		var rawSubs []json.RawMessage
		if !createIntentRequired(transform, "substitutions", &rawSubs) {
			return rule, errors.New("invalid substitutions in network.rules")
		}
		if len(rawSubs) > egressbroker.MaxDynamicSubstitutionsPerHost {
			return rule, errors.New("too many substitutions in network.rules")
		}
		rule.substitutions = make([]e2bNetworkSubstitution, len(rawSubs))
		for i := range rawSubs {
			sub := &rule.substitutions[i]
			if !decodeNetworkRuleFields(rawSubs[i], map[string]any{
				"placeholder": &sub.placeholder, "value": &sub.value, "envVar": &sub.envVar, "surfaces": &sub.surfaces,
				"headerNames": &sub.headerNames, "queryParams": &sub.queryParams,
			}) {
				return rule, errors.New("invalid substitution in network.rules")
			}
			if sub.value == "" {
				return rule, errors.New("network.rules substitution requires a value")
			}
		}
	}
	if len(rule.headers) == 0 && len(rule.substitutions) == 0 {
		return rule, errors.New("network.rules entry requires headers or substitutions")
	}
	return rule, nil
}

func decodeNetworkRuleFields(raw json.RawMessage, targets map[string]any) bool {
	fields, err := decodeStrictJSONObject(raw)
	if err != nil {
		return false
	}
	for name := range fields {
		target, ok := targets[name]
		if !ok || !createIntentRequired(fields, name, target) {
			return false
		}
	}
	return true
}

// extractNetworkRules separates E2B's network.rules (which may contain secret
// placeholders or literal credentials) from the non-secret egress selector
// object passed to egress.DecodeRequest.
func extractNetworkRules(networkRaw json.RawMessage) (stripped json.RawMessage, rules map[string][]e2bNetworkRule, hasRules bool, err error) {
	trimmed := bytes.TrimSpace(networkRaw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return networkRaw, nil, false, nil
	}
	fields, err := decodeStrictJSONObject(trimmed)
	if err != nil {
		// Let egress.DecodeRequest produce its standard error for non-objects.
		return networkRaw, nil, false, nil
	}
	rawRules, found := fields["rules"]
	if !found {
		return networkRaw, nil, false, nil
	}
	rules, err = parseNetworkRulesObject(rawRules)
	if err != nil {
		return nil, nil, true, err
	}
	delete(fields, "rules")
	reencoded, err := json.Marshal(fields)
	if err != nil {
		return nil, nil, true, err
	}
	return reencoded, rules, true, nil
}

// expandSecretPlaceholders expands every ${e2b.secrets.<name>} reference inside
// rawVal using vault, returning a freshly allocated byte slice that the caller
// MUST clear() on retirement. Unknown secrets or unsupported ${e2b.<other>...}
// placeholders fail closed without leaking values.
func expandSecretPlaceholders(ctx context.Context, vault *secretVault, rawVal string) ([]byte, bool, error) {
	const secretPrefix = "${e2b.secrets."
	const genericPrefix = "${e2b."
	const maxValueBytes = egressbroker.MaxSecretBytes
	prefix, rest, found := strings.Cut(rawVal, genericPrefix)
	if len(prefix) > maxValueBytes {
		return nil, false, errExpandedNetworkRuleValueTooLong
	}
	if !found {
		return []byte(rawVal), false, nil
	}
	if vault == nil {
		return nil, false, errors.New("secret store unavailable")
	}

	expanded := []byte(prefix)
	defer func() { clear(expanded) }()
	// Grow explicitly so expanding a second secret can never leave an
	// unscrubbed copy in an abandoned backing array.
	grow := func(extra int) bool {
		need := len(expanded) + extra
		if need > maxValueBytes {
			return false
		}
		if need > cap(expanded) {
			next := make([]byte, len(expanded), min(maxValueBytes, max(need, 2*cap(expanded))))
			copy(next, expanded)
			clear(expanded)
			expanded = next
		}
		return true
	}
	for {
		ref, tail, terminated := strings.Cut(rest, "}")
		if !terminated {
			return nil, false, errors.New("malformed placeholder in network.rules")
		}
		name, ok := strings.CutPrefix(ref, secretPrefix[len(genericPrefix):])
		if !ok {
			return nil, false, errors.New("unsupported placeholder in network.rules")
		}
		if name == "" {
			return nil, false, errors.New("empty secret name in network.rules")
		}
		secret, err := vault.Resolve(ctx, name)
		if err != nil {
			clear(secret)
			if errors.Is(err, errSecretNotFound) {
				return nil, false, errors.New("unknown secret referenced in network.rules")
			}
			return nil, false, errors.New("secret resolution failed")
		}
		if !grow(len(secret)) {
			clear(secret)
			return nil, false, errExpandedNetworkRuleValueTooLong
		}
		expanded = append(expanded, secret...)
		clear(secret)
		prefix, rest, found = strings.Cut(tail, genericPrefix)
		if !grow(len(prefix)) {
			return nil, false, errExpandedNetworkRuleValueTooLong
		}
		expanded = append(expanded, prefix...)
		if !found {
			out := expanded
			expanded = nil
			return out, true, nil
		}
	}
}

func credentialHeader(name string) bool {
	switch name {
	case "authorization", "proxy-authorization", "x-api-key", "x-auth-token", "api-key", "cookie":
		return true
	}
	return false
}

// resolveNetworkRules resolves all secret placeholders in rules into validated
// RAM-only DynamicRoute entries. Callers MUST clear the returned slice via
// egressbroker.ClearDynamicRoutes once dispatched.
func (s *sandboxGateway) resolveNetworkRules(ctx context.Context, rules map[string][]e2bNetworkRule) ([]egressbroker.DynamicRoute, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	routes := make([]egressbroker.DynamicRoute, len(rules))
	defer egressbroker.ClearDynamicRoutes(routes)

	i := 0
	for host, ruleList := range rules {
		route := &routes[i]
		i++
		route.Host, route.Port = host, 443
		var lowerKey map[string]string
		for _, rule := range ruleList {
			if len(rule.headers) != 0 && route.Headers == nil {
				route.Headers = make(map[string][]byte, len(rule.headers))
				route.SecretHeaders = []string{}
				lowerKey = make(map[string]string, len(rule.headers))
			}
			for rawName, rawVal := range rule.headers {
				ln := strings.ToLower(rawName)
				prevName, exists := lowerKey[ln]
				if !exists && len(lowerKey) == egressbroker.MaxDynamicHeadersPerHost {
					return nil, errors.New("too many headers in dynamic network rule")
				}
				expanded, hasSecret, err := expandSecretPlaceholders(ctx, s.secrets, rawVal)
				if err != nil {
					return nil, err
				}
				if exists {
					clear(route.Headers[prevName])
					delete(route.Headers, prevName)
					if i := slices.Index(route.SecretHeaders, ln); i >= 0 {
						route.SecretHeaders = slices.Delete(route.SecretHeaders, i, i+1)
					}
				}
				if hasSecret || credentialHeader(ln) {
					route.SecretHeaders = append(route.SecretHeaders, ln)
				}
				lowerKey[ln] = rawName
				route.Headers[rawName] = expanded
			}
			for _, input := range rule.substitutions {
				var placeholder string
				if input.placeholder == nil {
					if input.envVar == "" {
						return nil, errors.New("an automatic network.rules placeholder requires envVar")
					}
					var err error
					placeholder, err = egressbroker.GeneratePlaceholder()
					if err != nil {
						return nil, err
					}
				} else {
					placeholder = *input.placeholder
				}
				expanded, _, err := expandSecretPlaceholders(ctx, s.secrets, input.value)
				if err != nil {
					return nil, err
				}
				route.Substitutions = append(route.Substitutions, egressbroker.PlaceholderSubstitution{
					Placeholder: placeholder, Secret: expanded, EnvVar: input.envVar,
					Methods: rule.methods, PathPrefixes: rule.pathPrefixes, Surfaces: input.surfaces,
					HeaderNames: input.headerNames, QueryParams: input.queryParams,
				})
			}
		}
	}
	return egressbroker.ValidateDynamicRoutes(routes)
}

func hasNetworkRuleSubstitutions(rules map[string][]e2bNetworkRule) bool {
	for _, ruleList := range rules {
		for _, rule := range ruleList {
			if len(rule.substitutions) != 0 {
				return true
			}
		}
	}
	return false
}

// e2bUpdateNetwork replaces the running sandbox's egress policy and dynamic
// credential rules; omitted fields clear the corresponding overrides.
func (s *sandboxGateway) e2bUpdateNetwork(w http.ResponseWriter, r *http.Request) {
	var rawBody json.RawMessage
	if r.ContentLength != 0 {
		if err := decode(w, r, &rawBody); err != nil {
			reject(w, http.StatusBadRequest, "invalid network update request")
			return
		}
	} else {
		rawBody = json.RawMessage("{}")
	}

	fields, err := decodeStrictJSONObject(bytes.TrimSpace(rawBody))
	if err != nil {
		reject(w, http.StatusBadRequest, "invalid network update request")
		return
	}
	for k := range fields {
		switch k {
		case "allow_internet_access", "allowOut", "denyOut", "rules", "egress":
		default:
			reject(w, http.StatusBadRequest, "unsupported field in network update request")
			return
		}
	}

	var parsedRules map[string][]e2bNetworkRule
	if rawRules, ok := fields["rules"]; ok {
		parsedRules, err = parseNetworkRulesObject(rawRules)
		if err != nil {
			reject(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	// Build the egress selector projection expected by egress.DecodeRequest.
	projection := make(map[string]json.RawMessage, 3)
	if v, ok := fields["allow_internet_access"]; ok {
		projection["allow_internet_access"] = v
	}
	if v, ok := fields["egress"]; ok {
		projection["egress"] = v
	}
	netObj := make(map[string]json.RawMessage, 2)
	if v, ok := fields["allowOut"]; ok {
		netObj["allowOut"] = v
	}
	if v, ok := fields["denyOut"]; ok {
		netObj["denyOut"] = v
	}
	if len(netObj) > 0 {
		netRaw, mErr := json.Marshal(netObj)
		if mErr != nil {
			reject(w, http.StatusBadRequest, "invalid network update request")
			return
		}
		projection["network"] = netRaw
	}
	projRaw, err := json.Marshal(projection)
	if err != nil {
		reject(w, http.StatusBadRequest, "invalid network update request")
		return
	}
	policy, err := egress.DecodeRequest(projRaw)
	if err != nil {
		reject(w, http.StatusBadRequest, "invalid network update selectors")
		return
	}

	id := r.PathValue("id")
	node, err := s.router.resolve(id)
	if err != nil {
		s.instanceError(w, err)
		return
	}
	if hasNetworkRuleSubstitutions(parsedRules) {
		s.router.mu.RLock()
		observed, supported := node.capabilityObserved, node.info.DynamicPlaceholderSubstitutions
		active := s.router.byID[node.config.ID] == node && !s.isNodeFencedLocked(node)
		s.router.mu.RUnlock()
		if !observed || !active {
			reject(w, http.StatusServiceUnavailable, "execution node unavailable")
			return
		}
		if !supported {
			reject(w, http.StatusNotImplemented, "execution node does not support dynamic placeholder substitutions")
			return
		}
	}

	updater, ok := node.service.(nodeagent.NetworkUpdateService)
	if !ok {
		reject(w, http.StatusNotImplemented, "runtime network updates are not supported")
		return
	}

	dynCreds, err := s.resolveNetworkRules(r.Context(), parsedRules)
	if err != nil {
		reject(w, http.StatusBadRequest, err.Error())
		return
	}
	defer egressbroker.ClearDynamicRoutes(dynCreds)

	opID, ok := lifetimeOperation(w, r, node)
	if !ok {
		return
	}
	_, err = updater.UpdateNetwork(r.Context(), nodeagent.UpdateNetworkRequest{
		ID:                 id,
		OperationID:        opID,
		Egress:             policy,
		DynamicCredentials: dynCreds,
	})
	if err != nil {
		var execErr *nodeagent.Error
		if errors.As(err, &execErr) {
			switch execErr.Code {
			case "invalid_state":
				reject(w, http.StatusConflict, "sandbox must be running to update network")
				return
			case "immutable_network_mode":
				if nodeagent.NotAccepted(err) && (node.config.Address == "" || execErr.AuthenticatedDisposition()) {
					reject(w, http.StatusConflict, "immutable_network_mode")
					return
				}
			case "network_update_unsupported":
				reject(w, http.StatusNotImplemented, "runtime network updates are not supported")
				return
			case "invalid_request":
				reject(w, http.StatusBadRequest, "invalid network update request")
				return
			}
		}
		s.operationError(w, err, "network update failed")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (s *sandboxGateway) secretError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errSecretInvalid):
		reject(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, errSecretNotFound):
		reject(w, http.StatusNotFound, "secret not found")
	case errors.Is(err, errSecretLimitReached):
		writeJSON(w, http.StatusConflict, map[string]any{
			"code":       http.StatusConflict,
			"error_code": "secret_limit_reached",
			"message":    "maximum live secret limit reached (" + strconv.Itoa(maxLiveSecrets) + ")",
		})
	case errors.Is(err, errSecretConflict):
		reject(w, http.StatusConflict, "secret name already exists")
	default:
		reject(w, http.StatusInternalServerError, "secret operation failed")
	}
}

// e2bCreateSecret implements E2B v2.55.0 POST /secrets -> 201 Secret.
func (s *sandboxGateway) e2bCreateSecret(w http.ResponseWriter, r *http.Request) {
	if s.secrets == nil {
		reject(w, http.StatusServiceUnavailable, "secret store unavailable")
		return
	}
	var req struct {
		Name     string            `json:"name"`
		Value    string            `json:"value"`
		Metadata map[string]string `json:"metadata"`
	}
	if err := decode(w, r, &req); err != nil {
		reject(w, http.StatusBadRequest, "invalid secret creation request")
		return
	}
	valBytes := []byte(req.Value)
	defer clear(valBytes)
	info, err := s.secrets.Create(r.Context(), req.Name, valBytes, req.Metadata)
	if err != nil {
		s.secretError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, info)
}

// e2bListSecrets implements E2B v2.55.0 GET /secrets -> 200 Secret[] + X-Next-Token.
func (s *sandboxGateway) e2bListSecrets(w http.ResponseWriter, r *http.Request) {
	if s.secrets == nil {
		reject(w, http.StatusServiceUnavailable, "secret store unavailable")
		return
	}
	query := r.URL.Query()
	limit := 100
	if rawLimit := query.Get("limit"); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n < 1 || n > 1000 {
			reject(w, http.StatusBadRequest, "invalid secret list limit")
			return
		}
		limit = n
	}
	items, nextToken, err := s.secrets.List(r.Context(), limit, query.Get("nextToken"))
	if err != nil {
		s.secretError(w, err)
		return
	}
	if nextToken != "" {
		w.Header().Set("X-Next-Token", nextToken)
	}
	writeJSON(w, http.StatusOK, items)
}

// e2bGetSecret implements E2B v2.55.0 GET /secrets/{secretID} -> 200 Secret.
func (s *sandboxGateway) e2bGetSecret(w http.ResponseWriter, r *http.Request) {
	if s.secrets == nil {
		reject(w, http.StatusServiceUnavailable, "secret store unavailable")
		return
	}
	info, err := s.secrets.GetInfo(r.Context(), r.PathValue("secretID"))
	if err != nil {
		s.secretError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

// e2bUpdateSecret implements E2B v2.55.0 POST /secrets/{secretID} -> 200 Secret.
func (s *sandboxGateway) e2bUpdateSecret(w http.ResponseWriter, r *http.Request) {
	if s.secrets == nil {
		reject(w, http.StatusServiceUnavailable, "secret store unavailable")
		return
	}
	var req struct {
		Value    string             `json:"value"`
		Metadata *map[string]string `json:"metadata"`
	}
	if err := decode(w, r, &req); err != nil {
		reject(w, http.StatusBadRequest, "invalid secret update request")
		return
	}
	valBytes := []byte(req.Value)
	defer clear(valBytes)
	info, err := s.secrets.Update(r.Context(), r.PathValue("secretID"), valBytes, req.Metadata)
	if err != nil {
		s.secretError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

// e2bDeleteSecret implements E2B v2.55.0 DELETE /secrets/{secretID} -> 204 No Content.
func (s *sandboxGateway) e2bDeleteSecret(w http.ResponseWriter, r *http.Request) {
	if s.secrets == nil {
		reject(w, http.StatusServiceUnavailable, "secret store unavailable")
		return
	}
	if err := s.secrets.Delete(r.Context(), r.PathValue("secretID")); err != nil {
		s.secretError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}
