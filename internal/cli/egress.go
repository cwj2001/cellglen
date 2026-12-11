package cli

import (
	"encoding/json"
	"net/url"
	"strconv"

	"github.com/cwj2001/cellglen/internal/egress"
)

func egressAuditPath(args []string) (string, error) {
	if len(args) == 0 || !identifier(args[0]) {
		return "", hintErr("usage: cellglen egress audit SID [--limit N] [--cursor C]")
	}
	f := flags("egress audit")
	limit := f.Int("limit", 25, "")
	cursor := f.String("cursor", "", "")
	if err := f.Parse(args[1:]); err != nil {
		return "", flagParseHint(err)
	}
	if f.NArg() != 0 {
		return "", hintErr("usage: cellglen egress audit SID [--limit N] [--cursor C]")
	}
	if *limit < 1 || *limit > 100 || len(*cursor) > 2048 {
		return "", hintErr("--limit must be 1..100 and --cursor at most 2048 bytes")
	}
	q := url.Values{"limit": {strconv.Itoa(*limit)}}
	if *cursor != "" {
		q.Set("cursor", *cursor)
	}
	return "/v1/diagnostics/sandboxes/" + url.PathEscape(args[0]) + "/egress?" + q.Encode(), nil
}

// Validate the public selector projection with the server's policy codec.
// Discard its normalized value: request/receipt bytes remain the caller's input,
// and only the node's accepting ceiling can resolve the effective permission.
func validateCreateEgress(internet, network, native json.RawMessage) error {
	projection := struct {
		Internet json.RawMessage `json:"allow_internet_access,omitempty"`
		Network  json.RawMessage `json:"network,omitempty"`
		Native   json.RawMessage `json:"egress,omitempty"`
	}{Internet: internet, Network: network, Native: native}
	raw, err := json.Marshal(projection)
	if err != nil {
		return errInput
	}
	if _, err := egress.DecodeRequest(raw); err != nil {
		return errInput
	}
	return nil
}
