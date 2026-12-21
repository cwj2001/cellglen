package cli

import (
	"encoding/json"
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

const nodeRegistryHelp = `  node registry
  node register ID --address HTTPS_ORIGIN --identity CN --incarnation INC [--label KEY=VALUE]...
  node label ID --revision N --label KEY=VALUE [--label KEY=VALUE]...
  node fence ID --incarnation INC
  node remove ID --revision N`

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
		NodeID           string            `json:"nodeId,omitempty"`
		Identity         string            `json:"identity,omitempty"`
		Address          string            `json:"address,omitempty"`
		Incarnation      string            `json:"incarnation,omitempty"`
		Labels           map[string]string `json:"labels,omitempty"`
		ExpectedRevision uint64            `json:"expectedRevision,omitempty"`
	}
	fs := flags("node " + verb)
	var labels stringListFlag
	if verb == "register" || verb == "label" {
		fs.Var(&labels, "label", "")
	}
	if verb == "register" || verb == "fence" {
		fs.StringVar(&req.Incarnation, "incarnation", "", "")
	} else {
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
	case "fence":
		method, path = http.MethodPost, path+"/fence"
	case "remove":
		method = http.MethodDelete
	}
	if err := fs.Parse(args[2:]); err != nil {
		return "", "", nil, flagParseHint(err)
	}
	if fs.NArg() != 0 {
		return "", "", nil, hintErr("unexpected positional argument for node " + verb)
	}
	if (verb == "label" || verb == "remove") && (req.ExpectedRevision == 0 || req.ExpectedRevision > math.MaxInt64) {
		return "", "", nil, hintErr("--revision must be a positive node revision from 'cellglen node registry'")
	}
	req.Labels, err = parseKVList(labels)
	if err != nil || len(req.Labels) != len(labels) || verb == "label" && len(labels) == 0 {
		return "", "", nil, hintErr("use --label KEY=VALUE with a distinct key for each label")
	}
	switch verb {
	case "register":
		_, err = server.ValidateRegisteredNode(server.RegisteredNode{
			NodeID: req.NodeID, Identity: req.Identity, Address: req.Address, Incarnation: req.Incarnation, Labels: req.Labels,
		})
		if err != nil {
			return "", "", nil, hintErr("usage: cellglen node register NODE_ID --address HTTPS_ORIGIN --identity CN --incarnation INC [--label KEY=VALUE]...: " + err.Error())
		}
	case "label":
		if err := server.ValidateNodeLabels(req.Labels); err != nil {
			return "", "", nil, hintErr("invalid --label: " + err.Error())
		}
	case "fence":
		if !registryName(req.Incarnation, 101) {
			return "", "", nil, hintErr("usage: cellglen node fence NODE_ID --incarnation INC")
		}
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
	fmt.Fprintln(tw, "NODE\tREVISION\tADDRESS\tIDENTITY\tINCARNATION\tFENCED\tLABELS")
	for _, item := range nodes {
		if row, ok := item.(map[string]any); ok {
			labels, _ := row["labels"].(map[string]any)
			pairs := make([]string, 0, len(labels))
			for k := range labels {
				pairs = append(pairs, k+"="+mapStr(labels, k))
			}
			slices.Sort(pairs)
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", mapStr(row, "nodeId"), mapStr(row, "revision"),
				mapStr(row, "address"), mapStr(row, "identity"), mapStr(row, "incarnation"),
				orDash(mapStr(row, "fencedIncarnation")), orDash(strings.Join(pairs, ",")))
		}
	}
	return true, tw.Flush()
}
