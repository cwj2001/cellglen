package cli

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

const versionRefusalPrefix = "runtime_version_unavailable: SDK descriptor unavailable; this does not prove execution failed or never started; "

var versionCorrelation = regexp.MustCompile(`^` + regexp.QuoteMeta(versionRefusalPrefix) + `sandboxID="([A-Za-z0-9_.-]{1,128})" owner\.nodeID="([A-Za-z0-9_.-]{1,128})" owner\.incarnation="([A-Za-z0-9_.-]{1,128})" owner\.generation=([0-9]{1,20})(?: operationID="([A-Za-z0-9_.:-]{1,256})" operationKey="([A-Za-z0-9_.:-]{1,256})")?$`)

// Only the server's exact bounded correlation grammar is projected. Arbitrary
// error text, escaped/control characters and unrelated fields stay private.
func descriptorCorrelation(data any) (map[string]any, bool) {
	m, ok := data.(map[string]any)
	if !ok {
		return nil, false
	}
	switch c := m["code"].(type) {
	case json.Number:
		if c.String() != "409" {
			return nil, false
		}
	case float64:
		if c != 409 {
			return nil, false
		}
	default:
		return nil, false
	}
	text, ok := m["message"].(string)
	if !ok || len(text) > 2048 {
		return nil, false
	}
	parts := versionCorrelation.FindStringSubmatch(text)
	if parts == nil || !identifier(parts[1]) || !identifier(parts[2]) || !identifier(parts[3]) {
		return nil, false
	}
	generation, e := strconv.ParseUint(parts[4], 10, 64)
	if e != nil || generation == 0 {
		return nil, false
	}
	result := map[string]any{"sandboxID": parts[1], "owner": map[string]any{"nodeId": parts[2], "incarnation": parts[3], "generation": generation}}
	if parts[5] != "" {
		kind, id, ok := strings.Cut(parts[6], ":")
		if !ok || kind == "" || id != parts[5] {
			return nil, false
		}
		result["operationId"] = parts[5]
		result["operationKey"] = parts[6]
	}
	return result, true
}
