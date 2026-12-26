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

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

type e2bNetworkRule struct {
	Transform *e2bNetworkTransform `json:"transform"`
}

type e2bNetworkTransform struct {
	Headers map[string]string `json:"headers"`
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

// parseNetworkRulesObject strictly decodes E2B's network.rules map:
// { "<host-pattern>": [ { "transform": { "headers": { "Name": "Value" } } } ] }.
func parseNetworkRulesObject(raw json.RawMessage) (map[string][]e2bNetworkRule, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, errors.New("network.rules must be a JSON object")
	}
	hostFields, err := decodeStrictJSONObject(trimmed)
	if err != nil {
		return nil, errors.New("network.rules must be a JSON object")
	}
	if len(hostFields) > egressbroker.MaxDynamicRoutes {
		return nil, errors.New("too many hosts in network.rules")
	}
	out := make(map[string][]e2bNetworkRule, len(hostFields))
	seenCanon := make(map[string]struct{}, len(hostFields))
	for rawHost, ruleListRaw := range hostFields {
		canonHost, err := egress.CanonicalDomainPattern(rawHost)
		if err != nil {
			return nil, errors.New("invalid host pattern in network.rules")
		}
		if _, dup := seenCanon[canonHost]; dup {
			return nil, errors.New("duplicate host pattern in network.rules")
		}
		seenCanon[canonHost] = struct{}{}

		dec := json.NewDecoder(bytes.NewReader(ruleListRaw))
		dec.DisallowUnknownFields()
		var ruleList []e2bNetworkRule
		var extra any
		if err := dec.Decode(&ruleList); err != nil || dec.Decode(&extra) != io.EOF {
			return nil, errors.New("invalid rule list in network.rules")
		}
		if len(ruleList) == 0 || len(ruleList) > egressbroker.MaxDynamicHeadersPerHost {
			return nil, errors.New("network.rules host entry must have at least one rule")
		}
		for _, rule := range ruleList {
			if rule.Transform == nil || len(rule.Transform.Headers) == 0 {
				return nil, errors.New("network.rules entry requires transform.headers")
			}
		}
		out[canonHost] = ruleList
	}
	return out, nil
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
	if !strings.Contains(rawVal, genericPrefix) {
		return []byte(rawVal), false, nil
	}
	var buf bytes.Buffer
	rest := rawVal
	for len(rest) > 0 {
		idx := strings.Index(rest, genericPrefix)
		if idx < 0 {
			buf.WriteString(rest)
			break
		}
		buf.WriteString(rest[:idx])
		rest = rest[idx:]
		end := strings.IndexByte(rest, '}')
		if end < 0 {
			clear(buf.Bytes())
			return nil, false, errors.New("malformed placeholder in network.rules")
		}
		expr := rest[:end+1]
		rest = rest[end+1:]
		if !strings.HasPrefix(expr, secretPrefix) {
			clear(buf.Bytes())
			return nil, false, errors.New("unsupported placeholder in network.rules")
		}
		secretName := expr[len(secretPrefix) : len(expr)-1]
		if secretName == "" {
			clear(buf.Bytes())
			return nil, false, errors.New("empty secret name in network.rules")
		}
		if vault == nil {
			clear(buf.Bytes())
			return nil, false, errors.New("secret store unavailable")
		}
		secretVal, err := vault.Resolve(ctx, secretName)
		if err != nil {
			clear(buf.Bytes())
			if errors.Is(err, errSecretNotFound) {
				return nil, false, errors.New("unknown secret referenced in network.rules")
			}
			return nil, false, errors.New("secret resolution failed")
		}
		buf.Write(secretVal)
		clear(secretVal)
		if buf.Len() > egressbroker.MaxDynamicHeaderValBytes {
			clear(buf.Bytes())
			return nil, false, errors.New("resolved header value exceeds maximum length")
		}
	}
	out := make([]byte, buf.Len())
	copy(out, buf.Bytes())
	clear(buf.Bytes())
	return out, true, nil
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
	routes := make([]egressbroker.DynamicRoute, 0, len(rules))
	cleanup := func() { egressbroker.ClearDynamicRoutes(routes) }

	for host, ruleList := range rules {
		headers := make(map[string][]byte)
		lowerKey := make(map[string]string)
		secretHeaders := []string{}
		for _, rule := range ruleList {
			if rule.Transform == nil {
				continue
			}
			for rawName, rawVal := range rule.Transform.Headers {
				expanded, hasSecret, err := expandSecretPlaceholders(ctx, s.secrets, rawVal)
				if err != nil {
					for _, v := range headers {
						clear(v)
					}
					cleanup()
					return nil, err
				}
				ln := strings.ToLower(rawName)
				if prevName, exists := lowerKey[ln]; exists {
					clear(headers[prevName])
					delete(headers, prevName)
					if i := slices.Index(secretHeaders, ln); i >= 0 {
						secretHeaders = slices.Delete(secretHeaders, i, i+1)
					}
				}
				if hasSecret || credentialHeader(ln) {
					secretHeaders = append(secretHeaders, ln)
				}
				lowerKey[ln] = rawName
				headers[rawName] = expanded
			}
		}
		routes = append(routes, egressbroker.DynamicRoute{
			Host:          host,
			Port:          443,
			Headers:       headers,
			SecretHeaders: secretHeaders,
		})
	}
	validated, err := egressbroker.ValidateDynamicRoutes(routes)
	cleanup()
	if err != nil {
		return nil, err
	}
	return validated, nil
}

// e2bUpdateNetwork implements E2B v2.55.0 PUT /sandboxes/{id}/network -> 204 No Content.
// Atomically replaces the running sandbox's egress allow/deny policy and dynamic
// header-injection rules; omitted fields are cleared per the E2B specification.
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
