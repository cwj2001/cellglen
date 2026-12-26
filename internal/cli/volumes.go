package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"text/tabwriter"

	"github.com/cwj2001/cellglen/internal/volumes"
)

const volumesHelp = `Usage: cellglen volumes <subcommand> [flags]

Manage writable ext4 volumes on a controller with volumes.enabled set to true.

  create NAME --size-mib N [--id ID] [--mount-path PATH] [--label KEY=VALUE]...
  list [--limit 1..500] [--cursor CURSOR] [--state STATE] [--label KEY=VALUE]...
  get ID
  delete ID [--expected-revision N]
  force-detach ID [--node NODE_ID] [--sandbox SANDBOX_ID]

The default mount path is /workspace. List returns up to 50 volumes by default.
Use --expected-revision to delete only the revision returned by get or list.
Force-detach requires the owning node to be fenced or removed from the cluster.

Examples:
  cellglen volumes create cache --size-mib 128 --mount-path /mnt/cache --label team=dev
  cellglen volumes list --state available -o json
`

func volumeRequest(args []string) (method, path string, body []byte, err error) {
	if len(args) == 0 {
		return "", "", nil, hintErr("usage: cellglen volumes create|list|get|delete|force-detach")
	}
	const base = "/v2/volumes"
	fs := flags("volumes " + args[0])
	var labels stringListFlag
	switch args[0] {
	case "create":
		if len(args) < 2 || volumes.ValidateVolumeName(args[1]) != nil {
			return "", "", nil, hintErr("usage: cellglen volumes create NAME --size-mib N")
		}
		id := fs.String("id", "", "")
		size := fs.Int64("size-mib", 0, "")
		mount := fs.String("mount-path", volumes.DefaultMountPath, "")
		fs.Var(&labels, "label", "")
		if err := fs.Parse(args[2:]); err != nil {
			return "", "", nil, flagParseHint(err)
		}
		kv, err := parseKVList(labels)
		if fs.NArg() != 0 || err != nil || volumes.ValidateVolumeSpec(volumes.VolumeSpec{ID: *id, Name: args[1], SizeMiB: *size, MountPath: *mount, Labels: kv}) != nil {
			return "", "", nil, hintErr("invalid volume specification; see 'cellglen volumes --help'")
		}
		payload := map[string]any{"name": args[1], "sizeMiB": *size, "mountPath": *mount}
		if *id != "" {
			payload["id"] = *id
		}
		if len(kv) != 0 {
			payload["labels"] = kv
		}
		body, err := json.Marshal(payload)
		return http.MethodPost, base, body, err
	case "list":
		limit := fs.Int("limit", 50, "")
		cursor := fs.String("cursor", "", "")
		state := fs.String("state", "", "")
		fs.Var(&labels, "label", "")
		if err := fs.Parse(args[1:]); err != nil {
			return "", "", nil, flagParseHint(err)
		}
		kv, err := parseKVList(labels)
		if fs.NArg() != 0 || *limit < 1 || *limit > 500 || err != nil || len(kv) != len(labels) || volumes.ValidateLabels(kv) != nil {
			return "", "", nil, hintErr("usage: cellglen volumes list [--limit 1..500] [--cursor CURSOR] [--state STATE] [--label KEY=VALUE]...")
		}
		q := url.Values{"limit": {strconv.Itoa(*limit)}}
		if *cursor != "" {
			q.Set("cursor", *cursor)
		}
		if *state != "" {
			q.Set("state", *state)
		}
		for _, label := range labels {
			q.Add("label", label)
		}
		return http.MethodGet, base + "?" + q.Encode(), nil, nil
	case "force-detach":
		usage := hintErr("usage: cellglen volumes force-detach ID [--node NODE_ID] [--sandbox SANDBOX_ID]")
		if len(args) < 2 || volumes.ValidateVolumeID(args[1]) != nil {
			return "", "", nil, usage
		}
		var req struct {
			NodeID    string `json:"nodeID,omitempty"`
			SandboxID string `json:"sandboxID,omitempty"`
		}
		fs.Func("node", "", func(value string) error {
			req.NodeID = value
			return volumes.ValidateNodeID(value)
		})
		fs.Func("sandbox", "", func(value string) error {
			req.SandboxID = value
			return volumes.ValidateSandboxID(value)
		})
		if err := fs.Parse(args[2:]); err != nil {
			return "", "", nil, flagParseHint(err)
		}
		if fs.NArg() != 0 {
			return "", "", nil, usage
		}
		body, err := json.Marshal(req)
		return http.MethodPost, "/v1/volumes/" + url.PathEscape(args[1]) + "/force-detach", body, err
	case "get", "delete":
		if len(args) < 2 || volumes.ValidateVolumeID(args[1]) != nil {
			return "", "", nil, hintErr("usage: cellglen volumes " + args[0] + " ID")
		}
		path := base + "/" + url.PathEscape(args[1])
		if args[0] == "get" {
			if len(args) != 2 {
				return "", "", nil, hintErr("usage: cellglen volumes get ID")
			}
			return http.MethodGet, path, nil, nil
		}
		revision := fs.Uint64("expected-revision", 0, "")
		if err := fs.Parse(args[2:]); err != nil {
			return "", "", nil, flagParseHint(err)
		}
		if fs.NArg() != 0 || fs.NFlag() != 0 && *revision == 0 {
			return "", "", nil, hintErr("usage: cellglen volumes delete ID [--expected-revision N]")
		}
		if *revision != 0 {
			path += "?expectedRevision=" + strconv.FormatUint(*revision, 10)
		}
		return http.MethodDelete, path, nil, nil
	default:
		return "", "", nil, errUnsupported
	}
}

func renderVolumesTable(out io.Writer, data any) (bool, error) {
	page, ok := data.(map[string]any)
	if !ok {
		return false, nil
	}
	items, ok := page["volumes"].([]any)
	if !ok {
		if page["id"] == nil {
			return false, nil
		}
		items = []any{page}
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tSTATE\tSIZE MiB\tMOUNT PATH\tREVISION")
	for _, item := range items {
		if row, ok := item.(map[string]any); ok {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", mapStr(row, "id"), mapStr(row, "name"), mapStr(row, "state"), mapStr(row, "size_mib"), mapStr(row, "mount_path"), mapStr(row, "revision"))
		}
	}
	if err := tw.Flush(); err != nil {
		return true, err
	}
	if cursor := mapStr(page, "next_cursor"); cursor != "" {
		_, err := fmt.Fprintf(out, "\nNext cursor: %s\n", cursor)
		return true, err
	}
	return true, nil
}
