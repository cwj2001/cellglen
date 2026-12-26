package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/cwj2001/cellglen/internal/server"
)

const nodeRegisterUsage = "node register ID --address HTTPS_ORIGIN --identity CN --incarnation INC [--revision N] [--label KEY=VALUE]... [--taint KEY[=VALUE]:EFFECT]..."

const nodeRegistryHelp = `  node registry
  ` + nodeRegisterUsage + `
  node label ID --revision N (--label KEY=VALUE ... | --clear)
  node taints ID --revision N (--taint KEY[=VALUE]:EFFECT ... | --clear)
  node fence ID --incarnation INC
  node remove ID --revision N [--force]

Register requires the certificate common name to match ID. Use --revision
with the node's current revision to update its registration. Taint effects are
NoSchedule and PreferNoSchedule. Label and taint updates replace only their own
fields; use --clear to remove all labels or taints, respectively.
Fence the current incarnation before removal, even if its lease expired.
--force skips that check; it does not prove the host has stopped.
Removed or replaced incarnations cannot be registered again.`

func registryName(s string, limit int) bool {
	return len(s) <= limit && identifier(s) && s[0] != '.' && s[0] != '_'
}

func nodeRegistryRequest(args []string) (method, path string, body []byte, err error) {
	const base = "/internal/nodes/"
	verb := args[0]
	if verb == "registry" {
		if len(args) != 1 {
			return "", "", nil, hintErr("usage: cellglen node registry")
		}
		return http.MethodGet, base + "registry", nil, nil
	}
	if len(args) < 2 || !registryName(args[1], 64) {
		return "", "", nil, hintErr("usage: cellglen node " + verb + " NODE_ID [OPTIONS]")
	}
	var req struct {
		NodeID           string              `json:"nodeId,omitempty"`
		Identity         string              `json:"identity,omitempty"`
		Address          string              `json:"address,omitempty"`
		Incarnation      string              `json:"incarnation,omitempty"`
		Labels           *map[string]string  `json:"labels,omitempty"`
		Taints           *[]server.NodeTaint `json:"taints,omitempty"`
		ExpectedRevision uint64              `json:"expectedRevision,omitempty"`
	}
	fs := flags("node " + verb)
	var labels, taints stringListFlag
	var clear, force bool
	if verb == "register" || verb == "label" {
		fs.Var(&labels, "label", "")
	}
	if verb == "register" || verb == "taints" {
		fs.Var(&taints, "taint", "")
	}
	if verb == "label" || verb == "taints" {
		fs.BoolVar(&clear, "clear", false, "")
	}
	if verb == "register" || verb == "fence" {
		fs.StringVar(&req.Incarnation, "incarnation", "", "")
	}
	if verb != "fence" {
		fs.Uint64Var(&req.ExpectedRevision, "revision", 0, "")
	}
	path = base + url.PathEscape(args[1])
	switch verb {
	case "register":
		method, path = http.MethodPost, base+"register"
		req.NodeID = args[1]
		fs.StringVar(&req.Address, "address", "", "")
		fs.StringVar(&req.Identity, "identity", "", "")
	case "label":
		method, path = http.MethodPut, path+"/labels"
	case "taints":
		method, path = http.MethodPut, path+"/taints"
	case "fence":
		method, path = http.MethodPost, path+"/fence"
	case "remove":
		method = http.MethodDelete
		fs.BoolVar(&force, "force", false, "")
	}
	if err := fs.Parse(args[2:]); err != nil {
		return "", "", nil, flagParseHint(err)
	}
	if fs.NArg() != 0 {
		return "", "", nil, hintErr("unexpected positional argument for node " + verb)
	}
	revisionRequired := verb == "label" || verb == "taints" || verb == "remove"
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "revision" {
			revisionRequired = true
		}
	})
	if req.ExpectedRevision > math.MaxInt64 || (revisionRequired && req.ExpectedRevision == 0) {
		return "", "", nil, hintErr("--revision must be a positive node revision from 'cellglen node registry'")
	}
	if verb == "label" && (clear == (len(labels) != 0)) {
		return "", "", nil, hintErr("use either --clear or --label KEY=VALUE, not both")
	}
	if verb == "taints" && (clear == (len(taints) != 0)) {
		return "", "", nil, hintErr("use either --clear or --taint KEY[=VALUE]:EFFECT, not both")
	}
	parsedLabels, err := parseKVList(labels)
	if err != nil || len(parsedLabels) != len(labels) {
		return "", "", nil, hintErr("use --label KEY=VALUE with a distinct key for each label")
	}
	if clear && verb == "label" {
		parsedLabels = map[string]string{}
	}
	if parsedLabels != nil {
		req.Labels = &parsedLabels
	}
	var parsedTaints []server.NodeTaint
	if len(taints) != 0 || clear && verb == "taints" {
		parsedTaints = make([]server.NodeTaint, 0, len(taints))
		for _, raw := range taints {
			pair, effect, ok := strings.Cut(raw, ":")
			if !ok {
				return "", "", nil, hintErr("use --taint KEY[=VALUE]:EFFECT")
			}
			key, value, _ := strings.Cut(pair, "=")
			parsedTaints = append(parsedTaints, server.NodeTaint{Key: key, Value: value, Effect: server.TaintEffect(effect)})
		}
		req.Taints = &parsedTaints
	}
	switch verb {
	case "register":
		_, err = server.ValidateRegisteredNode(server.RegisteredNode{
			NodeID: req.NodeID, Identity: req.Identity, Address: req.Address, Incarnation: req.Incarnation,
			Labels: parsedLabels, Taints: parsedTaints,
		})
		if err != nil {
			return "", "", nil, hintErr("usage: cellglen " + nodeRegisterUsage + ": " + err.Error())
		}
	case "label":
		if err := server.ValidateNodeLabels(parsedLabels); err != nil {
			return "", "", nil, hintErr("invalid --label: " + err.Error())
		}
	case "taints":
		if err := server.ValidateNodeTaints(parsedTaints); err != nil {
			return "", "", nil, hintErr("invalid --taint: " + err.Error())
		}
	case "fence":
		if !registryName(req.Incarnation, 101) {
			return "", "", nil, hintErr("usage: cellglen node fence NODE_ID --incarnation INC")
		}
	}
	if force {
		path += "?force=true"
	}
	body, err = json.Marshal(req)
	return method, path, body, err
}

func registryResult(args []string, status int, data any) any {
	page, _ := data.(map[string]any)
	switch args[0] {
	case "remove":
		if status == http.StatusNoContent {
			return map[string]any{"nodeId": args[1], "status": "removed"}
		}
	case "registry":
		if _, ok := page["nodes"].([]any); ok {
			return page
		}
	default:
		if page["nodeId"] == args[1] {
			return page
		}
	}
	return nil
}

func renderRegistryTable(out io.Writer, data any) (bool, error) {
	page, ok := data.(map[string]any)
	if !ok {
		return false, nil
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	nodes, ok := page["nodes"].([]any)
	if ok {
		fmt.Fprintf(tw, "Registry revision: %s\n", mapStr(page, "revision"))
	} else {
		nodes = []any{page}
	}
	fmt.Fprintln(tw, "NODE\tREVISION\tADDRESS\tIDENTITY\tINCARNATION\tFENCED\tLABELS\tTAINTS")
	for _, item := range nodes {
		if row, ok := item.(map[string]any); ok {
			labels, _ := row["labels"].(map[string]any)
			pairs := make([]string, 0, len(labels))
			for k := range labels {
				pairs = append(pairs, k+"="+mapStr(labels, k))
			}
			slices.Sort(pairs)
			taints, _ := row["taints"].([]any)
			entries := make([]string, 0, len(taints))
			for _, item := range taints {
				taint, _ := item.(map[string]any)
				key, effect := mapStr(taint, "key"), mapStr(taint, "effect")
				if key == "" || effect == "" {
					continue
				}
				if value := mapStr(taint, "value"); value != "" {
					key += "=" + value
				}
				entries = append(entries, key+":"+effect)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", mapStr(row, "nodeId"), mapStr(row, "revision"),
				mapStr(row, "address"), mapStr(row, "identity"), mapStr(row, "incarnation"),
				orDash(mapStr(row, "fencedIncarnation")), orDash(strings.Join(pairs, ",")), orDash(strings.Join(entries, ",")))
		}
	}
	return true, tw.Flush()
}
