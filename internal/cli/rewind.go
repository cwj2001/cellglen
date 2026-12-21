package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"text/tabwriter"

	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func runSandboxRewind(ctx context.Context, a []string, getProfile func() (profile, error), mode string, out, diag io.Writer) int {
	verb := a[0]
	cmd := "sandbox " + verb
	emit := func(data any, status int, code, hint string, exit int) int {
		r := envelope{SchemaVersion: 1, Command: cmd, Status: "succeeded", HTTPStatus: status, Data: data}
		if code != "" {
			r.Status = "failed"
			r.Error = &safeError{code}
		}
		return renderEnvelopeHint(out, diag, mode, r, hint, exit)
	}
	if mode != "table" && mode != "json" {
		return emit(nil, 0, "unsupported_output", cmd+" supports -o table or -o json", 2)
	}
	usage := "usage: cellglen " + cmd + " SID"
	n := 2
	if verb != "steps" {
		usage += " STEP"
		n++
	}
	fs := flags(cmd)
	var overwrite bool
	if verb == "step" {
		usage += " [--overwrite]"
		fs.BoolVar(&overwrite, "overwrite", false, "")
	}
	if len(a) < n || !identifier(a[1]) || verb != "steps" && !nodeagent.ValidRewindStepName(a[2]) {
		return emit(nil, 0, "invalid_arguments", usage, 2)
	}
	if err := fs.Parse(a[n:]); err != nil {
		return emit(nil, 0, "invalid_arguments", errorHint(flagParseHint(err)), 2)
	}
	if fs.NArg() != 0 {
		return emit(nil, 0, "invalid_arguments", usage, 2)
	}
	p, err := getProfile()
	if err != nil {
		return emit(nil, 0, "invalid_profile", errorHint(err), 2)
	}
	method := http.MethodPost
	path := "/v2/sandboxes/" + url.PathEscape(a[1])
	var body []byte
	switch verb {
	case "step":
		path += "/checkpoints/step"
		body, _ = json.Marshal(struct {
			Step      string `json:"step"`
			Overwrite bool   `json:"overwrite"`
		}{a[2], overwrite})
	case "steps":
		method = http.MethodGet
		path += "/checkpoints/steps"
	case "rewind":
		path += "/rewind"
		body, _ = json.Marshal(map[string]string{"step": a[2]})
	}
	data, _, status, code, hint, exit := doProfileJSON(ctx, p, "management", method, path, body)
	if status == http.StatusConflict {
		switch verb {
		case "step":
			hint = "step refused (409): step exists (pass --overwrite), sandbox busy, or writable volumes attached"
		case "rewind":
			hint = "rewind refused (409): sandbox busy or writable volumes attached"
		}
	}
	if code != "" || mode == "json" {
		return emit(data, status, code, hint, exit)
	}
	page, ok := data.(map[string]any)
	if !ok {
		return emit(nil, status, "invalid_response", "", 8)
	}
	if err := renderRewindTable(out, verb, page); err != nil {
		return 1
	}
	return 0
}

func renderRewindTable(out io.Writer, verb string, page map[string]any) error {
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	if verb == "rewind" {
		fmt.Fprintln(tw, "SANDBOX\tSTEP\tGENERATION\tPREVIOUS\tRESTORED")
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", mapStr(page, "sandboxID"), mapStr(page, "step"),
			mapStr(page, "generation"), mapStr(page, "previousGeneration"), mapStr(page, "restoredAt"))
		return tw.Flush()
	}
	steps := []any{page}
	if verb == "steps" {
		fmt.Fprintf(tw, "Generation: %s\n", mapStr(page, "generation"))
		steps, _ = page["steps"].([]any)
	}
	fmt.Fprintln(tw, "NAME\tSEQUENCE\tACTIVE\tCREATED\tARTIFACT")
	for _, item := range steps {
		if row, ok := item.(map[string]any); ok {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", mapStr(row, "name"), mapStr(row, "sequence"),
				mapStr(row, "active"), mapStr(row, "createdAt"), orDash(mapStr(row, "artifactRef")))
		}
	}
	return tw.Flush()
}
