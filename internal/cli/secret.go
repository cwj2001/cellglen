package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"text/tabwriter"
	"unicode/utf8"
)

const maxCLISecretBytes = 16 << 10

const secretPrimaryHelp = `Usage: cellglen secret <subcommand> [flags]

Manage write-only encrypted secrets for E2B network.rules header injection.
Secret values are accepted via --value-file (0600) or --value-stdin and are never returned by the API.

Subcommands:
  create NAME         Create a new secret (--value-file FILE | --value-stdin) [--metadata K=V]...
  list                List secret metadata [--limit 1..1000] [--next-token TOKEN]
  get ID_OR_NAME      Inspect one secret's metadata
  update ID_OR_NAME   Rotate a secret's value (--value-file FILE | --value-stdin) [--metadata K=V]...
  delete ID_OR_NAME   Permanently destroy a secret

Examples:
  printf '%s' "$OPENAI_API_KEY" | cellglen secret create openai --value-stdin --metadata env=prod
  cellglen secret create github --value-file ~/.secrets/github.key
  cellglen secret list --limit 50
  cellglen secret update openai --value-stdin < ~/.secrets/openai-v2.key
  cellglen secret delete openai
`

func readSecretInput(valueFile string, valueStdin bool, input io.Reader) ([]byte, error) {
	if (valueFile == "" && !valueStdin) || (valueFile != "" && valueStdin) {
		return nil, hintErr("specify exactly one of --value-file or --value-stdin")
	}
	var raw []byte
	var err error
	if valueFile != "" {
		raw, err = privateRead(valueFile)
		if err != nil {
			return nil, err
		}
	} else {
		if input == nil {
			return nil, hintErr("stdin is unavailable")
		}
		raw, err = io.ReadAll(io.LimitReader(input, maxCLISecretBytes+1))
		if err != nil {
			clear(raw)
			return nil, hintErr("failed to read secret value from stdin")
		}
	}
	if len(raw) > maxCLISecretBytes {
		clear(raw)
		return nil, hintErr("secret value exceeds 16 KiB limit")
	}
	trimmed := raw
	if bytes.HasSuffix(trimmed, []byte("\r\n")) {
		trimmed = trimmed[:len(trimmed)-2]
	} else if bytes.HasSuffix(trimmed, []byte("\n")) {
		trimmed = trimmed[:len(trimmed)-1]
	}
	if len(trimmed) == 0 {
		clear(raw)
		return nil, hintErr("secret value must not be empty")
	}
	if !utf8.Valid(trimmed) || bytes.IndexByte(trimmed, 0) >= 0 {
		clear(raw)
		return nil, hintErr("secret value must be valid UTF-8 without NUL bytes")
	}
	out := make([]byte, len(trimmed))
	copy(out, trimmed)
	clear(raw)
	return out, nil
}

func parseKVList(items []string) (map[string]string, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(items))
	for _, item := range items {
		k, v, ok := strings.Cut(item, "=")
		if !ok || k == "" {
			return nil, hintErr("metadata entries must use KEY=VALUE format")
		}
		out[k] = v
	}
	return out, nil
}

func doManagementJSON(ctx context.Context, p profile, method, path string, body []byte) (data any, headers http.Header, status int, code, hint string, exit int) {
	client, key, e := newClient(p, "management")
	if e != nil {
		return nil, nil, 0, "invalid_credentials_or_trust", errorHint(e), 2
	}
	defer closeClient(client)
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, e := http.NewRequestWithContext(ctx, method, strings.TrimRight(p.ManagementOrigin, "/")+path, r)
	if e != nil {
		return nil, nil, 0, "invalid_request", "", 2
	}
	req.Header.Set("X-API-KEY", key)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, e := client.Do(req)
	if e != nil {
		return nil, nil, 0, "request_failed", "", 8
	}
	defer resp.Body.Close()
	status = resp.StatusCode
	if status < 200 || status >= 300 {
		return nil, resp.Header, status, "remote_refusal", "", refusal(status)
	}
	if status == http.StatusNoContent {
		return map[string]any{"status": "ok"}, resp.Header, status, "", "", 0
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if e != nil || len(b) > maxResponse {
		return nil, resp.Header, status, "invalid_response", "", 8
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return map[string]any{"status": "ok"}, resp.Header, status, "", "", 0
	}
	decoded, e := decodeResponse(b)
	if e != nil {
		return nil, resp.Header, status, "invalid_response", "", 8
	}
	return decoded, resp.Header, status, "", "", 0
}

func runSecret(ctx context.Context, a []string, input io.Reader, getProfile func() (profile, error), mode string, out, diag io.Writer) int {
	emit := func(cmd string, data any, status int, code, hint string, exit int) int {
		r := envelope{SchemaVersion: 1, Command: cmd, Status: "succeeded", HTTPStatus: status, Data: data}
		if code != "" {
			r.Status = "failed"
			r.Error = &safeError{code}
		}
		return renderEnvelopeHint(out, diag, mode, r, hint, exit)
	}
	if mode != "table" && mode != "json" {
		return emit("secret", nil, 0, "unsupported_output", "secret commands support -o table or -o json", 2)
	}
	if len(a) < 1 {
		return emit("secret", nil, 0, "invalid_arguments", "usage: cellglen secret create|list|get|update|delete", 2)
	}
	sub := a[0]
	cmd := "secret " + sub
	switch sub {
	case "create":
		if len(a) < 2 || strings.HasPrefix(a[1], "-") {
			return emit(cmd, nil, 0, "invalid_arguments", "usage: cellglen secret create NAME (--value-file FILE | --value-stdin)", 2)
		}
		name := a[1]
		fs := flags(cmd)
		valueFile := fs.String("value-file", "", "")
		valueStdin := fs.Bool("value-stdin", false, "")
		var metas stringListFlag
		fs.Var(&metas, "metadata", "")
		if err := fs.Parse(a[2:]); err != nil {
			return emit(cmd, nil, 0, "invalid_arguments", errorHint(flagParseHint(err)), 2)
		}
		if fs.NArg() != 0 {
			return emit(cmd, nil, 0, "invalid_arguments", "unexpected positional argument; usage: cellglen secret create NAME (--value-file FILE | --value-stdin)", 2)
		}
		val, err := readSecretInput(*valueFile, *valueStdin, input)
		if err != nil {
			return emit(cmd, nil, 0, "invalid_arguments", errorHint(err), 2)
		}
		defer clear(val)
		metaMap, err := parseKVList(metas)
		if err != nil {
			return emit(cmd, nil, 0, "invalid_arguments", errorHint(err), 2)
		}
		p, e := getProfile()
		if e != nil {
			return emit(cmd, nil, 0, "invalid_profile", errorHint(e), 2)
		}
		payload := map[string]any{"name": name, "value": string(val)}
		if len(metaMap) > 0 {
			payload["metadata"] = metaMap
		}
		body, _ := json.Marshal(payload)
		defer clear(body)
		data, _, status, code, hint, exit := doManagementJSON(ctx, p, http.MethodPost, "/secrets", body)
		return emit(cmd, data, status, code, hint, exit)

	case "update":
		if len(a) < 2 || strings.HasPrefix(a[1], "-") {
			return emit(cmd, nil, 0, "invalid_arguments", "usage: cellglen secret update ID_OR_NAME (--value-file FILE | --value-stdin)", 2)
		}
		selector := a[1]
		fs := flags(cmd)
		valueFile := fs.String("value-file", "", "")
		valueStdin := fs.Bool("value-stdin", false, "")
		var metas stringListFlag
		fs.Var(&metas, "metadata", "")
		if err := fs.Parse(a[2:]); err != nil {
			return emit(cmd, nil, 0, "invalid_arguments", errorHint(flagParseHint(err)), 2)
		}
		if fs.NArg() != 0 {
			return emit(cmd, nil, 0, "invalid_arguments", "unexpected positional argument; usage: cellglen secret update ID_OR_NAME (--value-file FILE | --value-stdin)", 2)
		}
		val, err := readSecretInput(*valueFile, *valueStdin, input)
		if err != nil {
			return emit(cmd, nil, 0, "invalid_arguments", errorHint(err), 2)
		}
		defer clear(val)
		metaMap, err := parseKVList(metas)
		if err != nil {
			return emit(cmd, nil, 0, "invalid_arguments", errorHint(err), 2)
		}
		p, e := getProfile()
		if e != nil {
			return emit(cmd, nil, 0, "invalid_profile", errorHint(e), 2)
		}
		payload := map[string]any{"value": string(val)}
		if len(metaMap) > 0 {
			payload["metadata"] = metaMap
		}
		body, _ := json.Marshal(payload)
		defer clear(body)
		data, _, status, code, hint, exit := doManagementJSON(ctx, p, http.MethodPost, "/secrets/"+url.PathEscape(selector), body)
		return emit(cmd, data, status, code, hint, exit)

	case "list":
		fs := flags(cmd)
		limit := fs.Int("limit", 100, "")
		nextToken := fs.String("next-token", "", "")
		if err := fs.Parse(a[1:]); err != nil {
			return emit(cmd, nil, 0, "invalid_arguments", errorHint(flagParseHint(err)), 2)
		}
		if fs.NArg() != 0 || *limit < 1 || *limit > 1000 {
			return emit(cmd, nil, 0, "invalid_arguments", "usage: cellglen secret list [--limit 1..1000] [--next-token TOKEN]", 2)
		}
		p, e := getProfile()
		if e != nil {
			return emit(cmd, nil, 0, "invalid_profile", errorHint(e), 2)
		}
		q := url.Values{}
		q.Set("limit", strconv.Itoa(*limit))
		if *nextToken != "" {
			q.Set("nextToken", *nextToken)
		}
		data, hdrs, status, code, hint, exit := doManagementJSON(ctx, p, http.MethodGet, "/secrets?"+q.Encode(), nil)
		if code == "" && mode == "table" {
			if rows, ok := data.([]any); ok {
				var b strings.Builder
				tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
				fmt.Fprintln(tw, "SECRET_ID\tNAME\tVERSION\tUPDATED_AT")
				for _, item := range rows {
					if m, ok := item.(map[string]any); ok {
						fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n",
							orDash(mapStr(m, "secretID")),
							orDash(mapStr(m, "name")),
							orDash(mapStr(m, "currentVersion")),
							orDash(mapStr(m, "updatedAt")),
						)
					}
				}
				_ = tw.Flush()
				if tok := hdrs.Get("X-Next-Token"); tok != "" {
					fmt.Fprintf(&b, "\nNext token: %s\n", tok)
				}
				if _, err := io.WriteString(out, b.String()); err != nil {
					return 1
				}
				return 0
			}
		}
		if code == "" {
			data = map[string]any{"items": data, "nextToken": hdrs.Get("X-Next-Token")}
		}
		return emit(cmd, data, status, code, hint, exit)

	case "get":
		if len(a) != 2 || strings.HasPrefix(a[1], "-") {
			return emit(cmd, nil, 0, "invalid_arguments", "usage: cellglen secret get ID_OR_NAME", 2)
		}
		p, e := getProfile()
		if e != nil {
			return emit(cmd, nil, 0, "invalid_profile", errorHint(e), 2)
		}
		data, _, status, code, hint, exit := doManagementJSON(ctx, p, http.MethodGet, "/secrets/"+url.PathEscape(a[1]), nil)
		return emit(cmd, data, status, code, hint, exit)

	case "delete":
		if len(a) != 2 || strings.HasPrefix(a[1], "-") {
			return emit(cmd, nil, 0, "invalid_arguments", "usage: cellglen secret delete ID_OR_NAME", 2)
		}
		p, e := getProfile()
		if e != nil {
			return emit(cmd, nil, 0, "invalid_profile", errorHint(e), 2)
		}
		data, _, status, code, hint, exit := doManagementJSON(ctx, p, http.MethodDelete, "/secrets/"+url.PathEscape(a[1]), nil)
		return emit(cmd, data, status, code, hint, exit)

	default:
		return emit(cmd, nil, 0, "unsupported_command", "", 7)
	}
}

func runSandboxNetwork(ctx context.Context, a []string, getProfile func() (profile, error), mode string, out, diag io.Writer) int {
	cmd := "sandbox network set"
	emit := func(data any, status int, code, hint string, exit int) int {
		r := envelope{SchemaVersion: 1, Command: cmd, Status: "succeeded", HTTPStatus: status, Data: data}
		if code != "" {
			r.Status = "failed"
			r.Error = &safeError{code}
		}
		return renderEnvelopeHint(out, diag, mode, r, hint, exit)
	}
	if mode != "table" && mode != "json" {
		return emit(nil, 0, "unsupported_output", "sandbox network supports -o table or -o json", 2)
	}
	if len(a) < 2 || a[0] != "set" || !identifier(a[1]) {
		return emit(nil, 0, "invalid_arguments", "usage: cellglen sandbox network set SID [--allow-internet] [--allow-out DEST]... [--deny-out CIDR]... [--rule HOST:HEADER=VALUE]... [--clear]", 2)
	}
	sid := a[1]
	fs := flags(cmd)
	allowInternet := fs.Bool("allow-internet", false, "")
	clearNet := fs.Bool("clear", false, "")
	var allowOut, denyOut, rules stringListFlag
	fs.Var(&allowOut, "allow-out", "")
	fs.Var(&denyOut, "deny-out", "")
	fs.Var(&rules, "rule", "")
	if err := fs.Parse(a[2:]); err != nil {
		return emit(nil, 0, "invalid_arguments", errorHint(flagParseHint(err)), 2)
	}
	if fs.NArg() != 0 {
		return emit(nil, 0, "invalid_arguments", "unexpected positional argument; usage: cellglen sandbox network set SID [--allow-internet] [--allow-out DEST]... [--deny-out CIDR]... [--rule HOST:HEADER=VALUE]... [--clear]", 2)
	}
	if *clearNet && (*allowInternet || len(allowOut) > 0 || len(denyOut) > 0 || len(rules) > 0) {
		return emit(nil, 0, "invalid_arguments", "--clear cannot be combined with --allow-internet, --allow-out, --deny-out, or --rule", 2)
	}
	payload := map[string]any{}
	if !*clearNet {
		if *allowInternet {
			payload["allow_internet_access"] = true
		}
		if len(allowOut) > 0 {
			payload["allowOut"] = []string(allowOut)
		}
		if len(denyOut) > 0 {
			payload["denyOut"] = []string(denyOut)
		}
		if len(rules) > 0 {
			ruleMap := make(map[string][]map[string]any)
			for _, spec := range rules {
				host, kv, ok := strings.Cut(spec, ":")
				if !ok || host == "" {
					return emit(nil, 0, "invalid_arguments", "--rule must use HOST:HEADER=VALUE format (e.g. api.openai.com:Authorization=Bearer ${e2b.secrets.openai})", 2)
				}
				hName, hVal, ok := strings.Cut(kv, "=")
				if !ok || hName == "" || hVal == "" {
					return emit(nil, 0, "invalid_arguments", "--rule must use HOST:HEADER=VALUE format", 2)
				}
				ruleMap[host] = append(ruleMap[host], map[string]any{
					"transform": map[string]any{
						"headers": map[string]string{hName: hVal},
					},
				})
			}
			payload["rules"] = ruleMap
		}
	}
	p, e := getProfile()
	if e != nil {
		return emit(nil, 0, "invalid_profile", errorHint(e), 2)
	}
	body, _ := json.Marshal(payload)
	defer clear(body)
	data, _, status, code, hint, exit := doManagementJSON(ctx, p, http.MethodPut, "/sandboxes/"+url.PathEscape(sid)+"/network", body)
	if code == "" {
		data = map[string]any{"sandboxID": sid, "updated": true}
	}
	return emit(data, status, code, hint, exit)
}
