package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"unicode"
	"unicode/utf8"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/fctemplate"
)

const templateInspectSynopsis = "cellglen template inspect ID [--show-dockerfile]"

// Only catalog and provenance fields may reach the output, never BuildArgs.
type templateInspectResult struct {
	TemplateID       string   `json:"templateID"`
	BuildID          string   `json:"buildID,omitempty"`
	Managed          bool     `json:"managed"`
	Status           string   `json:"status"`
	ManifestSHA256   string   `json:"manifestSHA256,omitempty"`
	BundleSHA256     string   `json:"bundleSHA256,omitempty"`
	BaseImage        string   `json:"baseImage,omitempty"`
	Preset           string   `json:"preset,omitempty"`
	Dockerfile       string   `json:"dockerfile,omitempty"`
	DockerfileSHA256 string   `json:"dockerfileSHA256,omitempty"`
	HasDockerfile    bool     `json:"hasDockerfile"`
	HasBuildArgs     bool     `json:"hasBuildArgs"`
	WithS3FS         bool     `json:"withS3FS"`
	StartCmd         string   `json:"startCmd,omitempty"`
	ReadyCmd         string   `json:"readyCmd,omitempty"`
	ShmMiB           int      `json:"shmMiB,omitempty"`
	ChromiumFlags    []string `json:"chromiumFlags,omitempty"`
	Tags             []string `json:"tags,omitempty"`
	Aliases          []string `json:"aliases,omitempty"`
	ReadyNodes       int      `json:"readyNodes"`
	CPUCount         int      `json:"cpuCount"`
	MemoryMB         int      `json:"memoryMB"`
	DiskSizeMB       int      `json:"diskSizeMB"`
}

func runTemplateInspect(ctx context.Context, args []string, getProfile func() (profile, error), mode string, out, diag io.Writer) int {
	const command = "template inspect"
	if mode != "table" && mode != "json" {
		_ = writeDiagError(diag, "unsupported_output", "use table or json")
		return 2
	}
	fail := func(code, hint string, exit int) int {
		return renderProfileResult(out, diag, mode, command, nil, 0, &safeError{Code: code}, hint, exit)
	}
	f := flags(command)
	showDockerfile := f.Bool("show-dockerfile", false, "")
	if len(args) == 0 || !core.ValidStaticTemplateID(args[0]) || f.Parse(args[1:]) != nil || f.NArg() != 0 {
		return fail("invalid_arguments", "usage: "+templateInspectSynopsis, 2)
	}
	if ctx.Err() != nil {
		return fail("interrupted_before_dispatch", "", 130)
	}
	p, err := getProfile()
	if err != nil {
		return fail("invalid_profile", errorHint(err), 2)
	}
	id := args[0]
	decode := func(status int, raw []byte) (any, error) {
		var detail templateInspectResult
		if status != http.StatusOK || json.Unmarshal(raw, &detail) != nil || !core.ValidStaticTemplateID(detail.TemplateID) ||
			(detail.TemplateID != id && !slices.Contains(detail.Aliases, id)) {
			return nil, errInput
		}
		if mode == "table" && !*showDockerfile {
			detail.Dockerfile = ""
		}
		return detail, nil
	}
	data, _, status, failure, hint, exit := requestProfileJSON(ctx, p, "management", http.MethodGet, "/v3/templates/"+id, nil, decode, nil)
	return renderProfileResult(out, diag, mode, command, data, status, failure, hint, exit)
}

func renderTemplateInspect(out io.Writer, detail templateInspectResult) error {
	validText := func(value string) bool { return safeRemoteText(value, nil, "", nil) }
	text := func(value string) string {
		if validText(value) {
			return value
		}
		return "-"
	}
	digest := func(value string) string {
		if validSHA256Hex(value) {
			return value
		}
		return "-"
	}
	// Commands are displayed, not evaluated. Keep shell syntax intact while
	// excluding credentials, control sequences and extra terminal rows.
	command := func(value string) string {
		if len(value) > 2048 || strings.TrimSpace(value) == "" || remoteCredentialText.MatchString(value) ||
			strings.ContainsFunc(value, func(r rune) bool { return !unicode.IsPrint(r) || r == unicode.ReplacementChar }) {
			return "-"
		}
		return value
	}
	list := func(values []string, valid func(string) bool) string {
		var b strings.Builder
		for _, value := range values {
			if !valid(value) {
				continue
			}
			if b.Len() != 0 {
				b.WriteString(", ")
			}
			b.WriteString(value)
		}
		return orDash(b.String())
	}
	var buildID string
	if !detail.Managed && detail.BuildID == detail.ManifestSHA256 {
		buildID = digest(detail.BuildID)
	} else {
		buildID = text(detail.BuildID)
	}
	// The reference grammar excludes control characters and permits SHA-256 pins.
	image := "-"
	if fctemplate.ValidBaseImageRef(detail.BaseImage) {
		image = orDash(detail.BaseImage)
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "Template ID:\t%s\nBuild ID:\t%s\nManaged:\t%t\nStatus:\t%s\n", detail.TemplateID, buildID, detail.Managed, text(detail.Status))
	fmt.Fprintf(tw, "Manifest SHA-256:\t%s\nBundle SHA-256:\t%s\n", digest(detail.ManifestSHA256), digest(detail.BundleSHA256))
	fmt.Fprintf(tw, "Base image:\t%s\nPreset:\t%s\n", image, text(detail.Preset))
	fmt.Fprintf(tw, "Has Dockerfile:\t%t\nDockerfile SHA-256:\t%s\nHas build args:\t%t\n", detail.HasDockerfile, digest(detail.DockerfileSHA256), detail.HasBuildArgs)
	fmt.Fprintf(tw, "With S3FS:\t%t\nStart command:\t%s\nReady command:\t%s\n", detail.WithS3FS, command(detail.StartCmd), command(detail.ReadyCmd))
	fmt.Fprintf(tw, "Shared memory (MiB):\t%d\nChromium flags:\t%s\n", detail.ShmMiB, list(detail.ChromiumFlags, validText))
	fmt.Fprintf(tw, "vCPUs:\t%d\nMemory (MiB):\t%d\nDisk (MiB):\t%d\nReady nodes:\t%d\n", detail.CPUCount, detail.MemoryMB, detail.DiskSizeMB, detail.ReadyNodes)
	fmt.Fprintf(tw, "Tags:\t%s\nAliases:\t%s\n", list(detail.Tags, validText), list(detail.Aliases, core.ValidStaticTemplateID))
	if err := tw.Flush(); err != nil || detail.Dockerfile == "" {
		return err
	}
	_, err := fmt.Fprintf(out, "Dockerfile:\n%s", formatDockerfilePreview(detail.Dockerfile))
	return err
}

// Preserve recipe layout, but indent real line breaks and escape nonprinting
// runes. Bound both the number of lines and the bytes after escaping.
func formatDockerfilePreview(source string) string {
	const maxBytes, maxLines = 8 << 10, 80
	var b strings.Builder
	var scratch [12]byte
	lines, lineStart, truncated := 0, true, false
	for _, r := range source {
		var escaped []byte
		size := utf8.RuneLen(r)
		if r != '\n' && (!unicode.IsPrint(r) || r == unicode.ReplacementChar) {
			quoted := strconv.AppendQuoteRuneToASCII(scratch[:0], r)
			escaped = quoted[1 : len(quoted)-1]
			size = len(escaped)
		}
		if lineStart {
			size += 2
		}
		if b.Len()+size > maxBytes || lineStart && lines == maxLines {
			truncated = true
			break
		}
		if lineStart {
			b.WriteString("  ")
			lines++
		}
		if escaped != nil {
			b.Write(escaped)
		} else {
			b.WriteRune(r)
		}
		lineStart = r == '\n'
	}
	if !lineStart {
		b.WriteByte('\n')
	}
	if truncated {
		b.WriteString("  [truncated]\n")
	}
	return b.String()
}
