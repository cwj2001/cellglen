package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/qos"
)

type stringListFlag []string

func (s *stringListFlag) String() string { return strings.Join(*s, ",") }
func (s *stringListFlag) Set(v string) error {
	if strings.TrimSpace(v) == "" {
		return errors.New("value must not be empty")
	}
	*s = append(*s, v)
	return nil
}

var errUnsupported = errors.New("unsupported command")

type lifecycleRequest struct {
	command, method, path, receipt, operationID, sandboxID string
	body                                                   []byte
	effect, descriptor, intent                             bool
	recover                                                *operation
}
type createRequest struct {
	TemplateID       string            `json:"templateID"`
	StorageMode      string            `json:"storageMode,omitempty"`
	StorageBindingID string            `json:"storageBindingID,omitempty"`
	Timeout          int               `json:"timeout,omitempty"`
	AutoPause        *bool             `json:"autoPause,omitempty"`
	AutoResume       json.RawMessage   `json:"autoResume,omitempty"`
	TCPPorts         []uint16          `json:"tcpPorts,omitempty"`
	HTTPPorts        json.RawMessage   `json:"httpPorts,omitempty"`
	SharedDirs       json.RawMessage   `json:"sharedDirs,omitempty"`
	Metadata         map[string]string `json:"metadata,omitempty"`
	EnvVars          map[string]string `json:"envVars,omitempty"`
	Internet         json.RawMessage   `json:"allow_internet_access,omitempty"`
	Network          json.RawMessage   `json:"network,omitempty"`
	Egress           json.RawMessage   `json:"egress,omitempty"`
	QoS              *qos.WorkloadQoS  `json:"qos,omitempty"`
}
type intentRequest struct {
	Version   int    `json:"version"`
	ClusterID string `json:"clusterId"`
	Owner     struct {
		NodeID      string `json:"nodeId"`
		Incarnation string `json:"incarnation"`
		Generation  uint64 `json:"generation"`
	} `json:"owner"`
	Key  string `json:"key"`
	Spec struct {
		TemplateID       string            `json:"templateID"`
		StorageMode      json.RawMessage   `json:"storageMode,omitempty"`
		StorageBindingID json.RawMessage   `json:"storageBindingID,omitempty"`
		Timeout          int               `json:"timeout"`
		Metadata         map[string]string `json:"metadata,omitempty"`
		EnvVars          map[string]string `json:"envVars,omitempty"`
		Internet         json.RawMessage   `json:"allow_internet_access,omitempty"`
		Network          json.RawMessage   `json:"network,omitempty"`
		Egress           json.RawMessage   `json:"egress,omitempty"`
		QoS              *qos.WorkloadQoS  `json:"qos,omitempty"`
	} `json:"spec"`
}

func intentDescriptor(b []byte) (string, error) {
	var r intentRequest
	if strictJSON(b, &r) != nil || r.Version != 1 || r.ClusterID == "" || len(r.ClusterID) > 256 || !identifier(r.Owner.NodeID) || !identifier(r.Owner.Incarnation) || r.Owner.Generation != 1 || len(r.Key) == 0 || len(r.Key) > 128 || r.Spec.TemplateID == "" || r.Spec.Timeout < 1 || r.Spec.Timeout > 86400 {
		return "", errInput
	}
	var bindingID string
	if raw := r.Spec.StorageBindingID; raw != nil && (bytes.Equal(raw, []byte("null")) || json.Unmarshal(raw, &bindingID) != nil) {
		return "", errInput
	}
	if raw := r.Spec.StorageMode; raw != nil {
		var mode string
		if json.Unmarshal(raw, &mode) != nil || mode != "none" || bindingID != "" {
			return "", errInput
		}
	} else if !identifier(bindingID) {
		return "", errInput
	}
	if validateCreateEgress(r.Spec.Internet, r.Spec.Network, r.Spec.Egress) != nil {
		return "", errInput
	}
	for _, c := range r.Key {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._~-", c)) {
			return "", errInput
		}
	}
	scope, _ := json.Marshal([]string{"cellglen-create-intent-v1", r.ClusterID, r.Owner.NodeID, r.Owner.Incarnation, "1", r.Key})
	digest := sha256.Sum256(scope)
	op := "ci1-" + hex.EncodeToString(digest[:])
	tag := core.ExecutionRouteTag(r.Owner.NodeID, r.Owner.Incarnation, r.ClusterID)
	sid, e := core.ExecutionIDForOperation(tag, false, op)
	if e != nil {
		return "", errInput
	}
	raw, _ := json.Marshal([]string{"1", r.ClusterID, r.Owner.NodeID, r.Owner.Incarnation, "1", op, sid})
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
func parseLifecyclePrecheck(a []string) (lifecycleRequest, error) {
	return parseLifecycleInternal(a, "", true)
}

func parseLifecycleInternal(a []string, defaultTemplate string, allowDeferredTemplate bool) (lifecycleRequest, error) {
	var r lifecycleRequest
	if len(a) < 2 {
		return r, hintErr("missing subcommand")
	}
	group, verb := a[0], a[1]
	r.command = group + " " + verb
	switch r.command {
	case "sandbox create", "sandbox create-intent", "sandbox intent-get", "sandbox get", "sandbox inspect", "sandbox list", "sandbox connect", "sandbox timeout", "sandbox delete", "sandbox suspend", "sandbox pause", "sandbox hibernate", "sandbox resume", "snapshot list", "snapshot create", "snapshot get", "snapshot restore", "snapshot delete", "checkpoint publish", "checkpoint get", "checkpoint restore", "checkpoint list", "checkpoint delete", "operation get", "operation recover":
	default:
		return r, errUnsupported
	}
	r.method = "GET"
	rest := a[2:]
	id := ""
	if (group == "sandbox" && verb != "create" && verb != "create-intent" && verb != "intent-get" && verb != "list") || ((group == "snapshot" || group == "checkpoint") && verb != "list") {
		if len(rest) == 0 || !identifier(rest[0]) {
			return r, hintErr("usage: cellglen " + r.command + " ID [OPTIONS]")
		}
		id = rest[0]
		r.sandboxID = id
		rest = rest[1:]
	}
	f := flags(r.command)
	receipt := f.String("receipt", "", "")
	request := f.String("request-file", "", "")
	template := f.String("template", "", "")
	autoPause := f.Bool("auto-pause", false, "")
	storageMode := f.String("storage-mode", "", "")
	storageBinding := f.String("storage-binding", "", "")
	seconds := f.Int("seconds", 0, "")
	level := f.String("level", "", "")
	limit := f.Int("limit", 0, "")
	since := f.String("since", "", "")
	next := f.String("next-token", "", "")
	cursor := f.String("cursor", "", "")
	order := f.String("order", "", "")
	state := f.String("state", "", "")
	includeTerminal := f.Bool("include-terminal", false, "")
	filterTemplate := f.String("filter-template", "", "")
	sandboxFilter := f.String("sandbox", "", "")
	descriptor := f.String("descriptor", "", "")
	manifestSHA256 := f.String("manifest-sha256", "", "")
	node := f.String("node", "", "")
	timeoutFlag := f.Int("timeout", 0, "")
	operationIDFlag := f.String("operation-id", "", "")
	var credentials stringListFlag
	f.Var(&credentials, "credential", "")
	if err := f.Parse(rest); err != nil {
		return r, flagParseHint(err)
	}
	if f.NArg() != 0 {
		return r, hintErr("unexpected positional argument")
	}
	supplied := map[string]bool{}
	f.Visit(func(v *flag.Flag) { supplied[v.Name] = true })
	allowed := map[string]bool{"receipt": true}
	allow := func(names ...string) {
		for _, n := range names {
			allowed[n] = true
		}
	}
	body := any(nil)
	switch group + " " + verb {
	case "sandbox create":
		allow("request-file", "template", "storage-mode", "storage-binding", "credential", "auto-pause")
		r.path = "/v2/sandboxes"
		r.method = "POST"
		r.effect = true
		r.descriptor = true
		var c createRequest
		var original []byte
		if *request != "" {
			b, e := privateRead(*request)
			if e != nil {
				return r, e
			}
			if len(b) > 64<<10 || strictJSON(b, &c) != nil {
				return r, hintErr("invalid --request-file JSON")
			}
			original = b
		}
		fileAutoPause := c.AutoPause
		if supplied["auto-pause"] {
			if c.AutoPause != nil && *c.AutoPause != *autoPause {
				return r, hintErr("--auto-pause conflicts with autoPause in --request-file")
			}
			if c.AutoPause == nil {
				c.AutoPause = autoPause
			}
		}
		fileTemplate, fileStorageMode, fileStorageBinding := c.TemplateID, c.StorageMode, c.StorageBindingID
		fileEgress := append([]byte(nil), c.Egress...)
		if supplied["template"] {
			if *template == "" {
				return r, hintErr("--template must not be empty")
			}
			if c.TemplateID != "" && c.TemplateID != *template {
				return r, hintErr("--template conflicts with templateID in --request-file")
			}
			c.TemplateID = *template
		} else if *request == "" && c.TemplateID == "" {
			if defaultTemplate != "" {
				c.TemplateID = defaultTemplate
			} else if allowDeferredTemplate {
				// Defer validation until profile.Defaults.TemplateID is loaded.
				c.TemplateID = "deferred"
			}
		}
		if *storageMode != "" {
			if c.StorageMode != "" && c.StorageMode != *storageMode {
				return r, hintErr("--storage-mode conflicts with --request-file")
			}
			c.StorageMode = *storageMode
		}
		if *storageBinding != "" {
			if c.StorageBindingID != "" && c.StorageBindingID != *storageBinding {
				return r, hintErr("--storage-binding conflicts with --request-file")
			}
			c.StorageBindingID = *storageBinding
		}
		if len(credentials) > 0 {
			credRoutes, err := egress.NormalizeCredentialRoutes(credentials)
			if err != nil {
				return r, hintErr("invalid --credential route name")
			}
			if len(c.Internet) != 0 || len(c.Network) != 0 {
				return r, hintErr("--credential cannot be combined with allow_internet_access or network; use egress object")
			}
			if len(c.Egress) == 0 {
				encoded, err := json.Marshal(egress.Selection{Mode: egress.Deny, CredentialRoutes: credRoutes})
				if err != nil {
					return r, hintErr("invalid --credential selection")
				}
				c.Egress = encoded
			} else {
				var sel egress.Selection
				if strictJSON(c.Egress, &sel) != nil {
					return r, hintErr("invalid egress object in --request-file")
				}
				if len(sel.CredentialRoutes) > 0 {
					fileCreds, err := egress.NormalizeCredentialRoutes(sel.CredentialRoutes)
					if err != nil {
						return r, hintErr("invalid egress.credentialRoutes in --request-file")
					}
					if !slices.Equal(fileCreds, credRoutes) {
						return r, hintErr("--credential conflicts with egress.credentialRoutes in --request-file")
					}
				} else {
					sel.CredentialRoutes = credRoutes
					encoded, err := json.Marshal(sel)
					if err != nil {
						return r, hintErr("invalid --credential selection")
					}
					c.Egress = encoded
				}
			}
		}
		if !identifier(c.TemplateID) {
			return r, hintErr("--template is required (or configure defaults.templateID in your profile)")
		}
		if c.Timeout < 0 || c.Timeout > 86400 ||
			(c.StorageMode != "" && c.StorageMode != "binding" && c.StorageMode != "none") ||
			(c.StorageMode == "none" && c.StorageBindingID != "") ||
			(c.StorageMode == "binding" && c.StorageBindingID == "") ||
			(c.StorageBindingID != "" && !identifier(c.StorageBindingID)) ||
			validateCreateEgress(c.Internet, c.Network, c.Egress) != nil {
			return r, hintErr("invalid sandbox create parameters")
		}
		if len(original) != 0 && fileAutoPause == c.AutoPause && fileTemplate == c.TemplateID && fileStorageMode == c.StorageMode && fileStorageBinding == c.StorageBindingID && bytes.Equal(fileEgress, c.Egress) {
			r.body = original
		} else if c.QoS != nil {
			// Preserve the validated declaration, including explicit zeros, when
			// flags require rebuilding the enclosing request.
			var originalQoS struct {
				QoS json.RawMessage `json:"qos"`
			}
			_ = json.Unmarshal(original, &originalQoS)
			body = struct {
				*createRequest
				QoS json.RawMessage `json:"qos"`
			}{&c, originalQoS.QoS}
		} else {
			body = c
		}
	case "sandbox create-intent":
		allow("request-file")
		b, e := privateRead(*request)
		if e != nil || len(b) > 64<<10 {
			return r, errInput
		}
		if _, e = intentDescriptor(b); e != nil {
			return r, e
		}
		r.path = "/v1/create-intents"
		r.method = "POST"
		r.effect = true
		r.intent = true
		r.body = b
	case "sandbox intent-get":
		allow("descriptor", "request-file")
		d := *descriptor
		if *request != "" {
			if d != "" {
				return r, errInput
			}
			b, e := privateRead(*request)
			if e != nil {
				return r, e
			}
			d, e = intentDescriptor(b)
			if e != nil {
				return r, e
			}
		}
		if d == "" || len(d) > 4096 || strings.ContainsAny(d, "/%?#\r\n") {
			return r, errInput
		}
		r.path = "/v1/create-intents/" + url.PathEscape(d)
		r.intent = true
	case "sandbox inspect":
		allow("limit", "since")
		q := url.Values{}
		if supplied["limit"] {
			if *limit < 1 || *limit > diagnostics.MaxLimit {
				return r, hintErr("--limit must be 1..100")
			}
			q.Set("limit", strconv.Itoa(*limit))
		}
		if supplied["since"] {
			if _, ok := diagnostics.ParseLogSince(*since); !ok {
				return r, hintErr("--since must be an RFC3339 time or Unix seconds")
			}
			q.Set("since", *since)
		}
		r.path = "/v2/sandboxes/" + id + "/logs"
		if len(q) != 0 {
			r.path += "?" + q.Encode()
		}
	case "sandbox get":
		r.path = "/v2/sandboxes/" + id
	case "sandbox delete":
		r.path = "/sandboxes/" + id
		r.method = "DELETE"
		r.effect = true
	case "sandbox list":
		allow("limit", "next-token", "order", "state", "filter-template", "include-terminal")
		q := url.Values{}
		if *limit < 0 || *limit > 1000 || len(*next) > 4096 || (*order != "" && *order != "asc" && *order != "desc") {
			return r, hintErr("--limit must be 1..1000, --order asc|desc, and --next-token at most 4096 bytes")
		}
		for k, v := range map[string]string{"nextToken": *next, "order": *order, "state": *state, "template": *filterTemplate} {
			if v != "" {
				q.Set(k, v)
			}
		}
		if *limit > 0 {
			q.Set("limit", strconv.Itoa(*limit))
		}
		if *includeTerminal {
			q.Set("includeTerminal", "true")
		}
		r.path = "/v2/sandboxes"
		if len(q) > 0 {
			r.path += "?" + q.Encode()
		}
	case "snapshot list":
		allow("sandbox", "limit", "next-token")
		if *limit < 0 || *limit > 1000 || len(*next) > 4096 || (*sandboxFilter != "" && !identifier(*sandboxFilter)) {
			return r, hintErr("--limit must be 1..1000, --sandbox must be a valid sandbox ID, and --next-token at most 4096 bytes")
		}
		q := url.Values{}
		if *sandboxFilter != "" {
			q.Set("sandboxID", *sandboxFilter)
		}
		if *next != "" {
			q.Set("nextToken", *next)
		}
		if *limit > 0 {
			q.Set("limit", strconv.Itoa(*limit))
		}
		r.path = "/snapshots"
		if len(q) > 0 {
			r.path += "?" + q.Encode()
		}
	case "sandbox connect", "sandbox timeout":
		allow("seconds")
		if verb == "timeout" && (*seconds < 1 || *seconds > 86400) {
			return r, hintErr("--seconds is required and must be 1..86400")
		}
		if *seconds < 0 || *seconds > 86400 {
			return r, hintErr("--seconds must be 0..86400")
		}
		r.method = "POST"
		r.path = "/v2/sandboxes/" + id + "/connect"
		r.descriptor = true
		r.effect = true
		body = map[string]int{}
		if *seconds > 0 {
			body = map[string]int{"timeout": *seconds}
		}
		if verb == "timeout" {
			r.path = "/sandboxes/" + id + "/timeout"
			r.descriptor = false
		}
	case "sandbox suspend", "sandbox pause", "sandbox hibernate", "sandbox resume":
		allow("level")
		if verb == "hibernate" && *level == "resident" {
			return r, hintErr("sandbox hibernate requires --level hibernate or remote")
		}
		if verb == "resume" && supplied["level"] {
			return r, hintErr("--level is not supported by sandbox resume")
		}
		r.method = "POST"
		r.effect = true
		r.path = "/v1/sandboxes/" + id + "/suspend"
		r.operationID = "generate"
		if verb == "resume" {
			if *level != "" {
				return r, hintErr("--level is not supported by sandbox resume")
			}
			r.path = "/v1/sandboxes/" + id + "/resume"
			r.descriptor = true
		} else {
			if verb == "pause" {
				if *level != "" {
					return r, hintErr("--level is not supported by sandbox pause")
				}
				*level = "resident"
			}
			if verb == "hibernate" && *level == "" {
				*level = "hibernate"
			}
			if *level != "resident" && *level != "hibernate" && *level != "remote" {
				return r, hintErr("--level must be resident, hibernate, or remote")
			}
			body = map[string]string{"level": *level}
		}
	case "snapshot create":
		r.path = "/v1/sandboxes/" + id + "/snapshots"
		r.method = "POST"
		r.effect = true
		body = map[string]any{}
	case "snapshot get", "snapshot delete":
		r.path = "/v1/snapshots/" + id
		if verb == "delete" {
			r.method = "DELETE"
			r.effect = true
		}
	case "snapshot restore":
		allow("request-file", "credential")
		r.path = "/v1/snapshots/" + id + "/restore"
		r.method = "POST"
		r.effect = true
		r.descriptor = true
		var c struct {
			Timeout          int      `json:"timeout,omitempty"`
			StorageMode      string   `json:"storageMode,omitempty"`
			StorageBindingID string   `json:"storageBindingID,omitempty"`
			CredentialRoutes []string `json:"credentialRoutes,omitempty"`
		}
		if *request != "" {
			b, e := privateRead(*request)
			if e != nil || strictJSON(b, &c) != nil || c.Timeout < 0 || c.Timeout > 86400 {
				return r, errInput
			}
		}
		if len(c.CredentialRoutes) > 0 {
			norm, err := egress.NormalizeCredentialRoutes(c.CredentialRoutes)
			if err != nil {
				return r, errInput
			}
			c.CredentialRoutes = norm
		}
		if len(credentials) > 0 {
			credRoutes, err := egress.NormalizeCredentialRoutes(credentials)
			if err != nil {
				return r, hintErr("invalid --credential route name")
			}
			if len(c.CredentialRoutes) > 0 && !slices.Equal(c.CredentialRoutes, credRoutes) {
				return r, hintErr("--credential conflicts with credentialRoutes in --request-file")
			}
			c.CredentialRoutes = credRoutes
		}
		body = c
	case "checkpoint list":
		allow("limit", "cursor", "next-token")
		q := url.Values{}
		if supplied["limit"] {
			if *limit < 1 || *limit > 200 {
				return r, hintErr("--limit must be between 1 and 200")
			}
			q.Set("limit", strconv.Itoa(*limit))
		}
		if supplied["cursor"] {
			if !checkpointCLIIdentifier(*cursor) {
				return r, hintErr("--cursor must be a checkpoint ID")
			}
			q.Set("cursor", *cursor)
		}
		if supplied["next-token"] {
			if !checkpointCLIIdentifier(*next) {
				return r, hintErr("--next-token must be a checkpoint ID")
			}
			if supplied["cursor"] && *cursor != *next {
				return r, hintErr("--next-token conflicts with --cursor")
			}
			q.Set("cursor", *next)
		}
		r.path = "/v1/checkpoints"
		if len(q) > 0 {
			r.path += "?" + q.Encode()
		}
	case "checkpoint delete":
		if !checkpointCLIIdentifier(id) {
			return r, hintErr("CHECKPOINT_ID must start with a letter or digit and contain only letters, digits, underscores, or hyphens")
		}
		r.path = "/v1/checkpoints/" + id
		r.method = http.MethodDelete
		r.effect = true
	case "checkpoint publish":
		allow("operation-id", "request-file")
		if supplied["operation-id"] && *operationIDFlag == "" {
			return r, errInput
		}
		r.path = "/v1/snapshots/" + url.PathEscape(id) + "/publish"
		r.method = "POST"
		r.effect = true
		var c struct {
			Version         int    `json:"version,omitempty"`
			SnapshotID      string `json:"snapshotID,omitempty"`
			OperationID     string `json:"operationID,omitempty"`
			NodeID          string `json:"nodeID,omitempty"`
			NodeIncarnation string `json:"nodeIncarnation,omitempty"`
			Generation      uint64 `json:"generation,omitempty"`
			State           string `json:"state,omitempty"`
		}
		var original []byte
		if *request != "" {
			b, e := privateRead(*request)
			if e != nil || len(b) > 64<<10 || strictJSON(b, &c) != nil {
				return r, errInput
			}
			original = b
		}
		fileOpID := c.OperationID
		if *operationIDFlag != "" {
			if c.OperationID != "" && c.OperationID != *operationIDFlag {
				return r, errInput
			}
			c.OperationID = *operationIDFlag
		}
		if (c.Version != 0 && c.Version != 1) || (c.SnapshotID != "" && c.SnapshotID != id) || len(c.OperationID) > 200 || strings.ContainsAny(c.OperationID, "\x00\r\n") {
			return r, errInput
		}
		if len(original) != 0 && fileOpID == c.OperationID {
			r.body = original
		} else {
			body = c
		}
	case "checkpoint get":
		allow("manifest-sha256", "node")
		if !validSHA256Hex(*manifestSHA256) || (*node != "" && !identifier(*node)) {
			return r, errInput
		}
		q := url.Values{"manifestSHA256": {*manifestSHA256}}
		if *node != "" {
			q.Set("nodeID", *node)
		}
		r.path = "/v1/checkpoints/" + url.PathEscape(id) + "?" + q.Encode()
	case "checkpoint restore":
		allow("request-file", "manifest-sha256", "template", "node", "timeout", "storage-mode", "storage-binding", "operation-id", "credential")
		if supplied["operation-id"] && *operationIDFlag == "" {
			return r, errInput
		}
		r.path = "/v1/checkpoints/" + url.PathEscape(id) + "/restore"
		r.method = "POST"
		r.effect = true
		r.descriptor = true
		var c struct {
			Version                int      `json:"version,omitempty"`
			State                  string   `json:"state,omitempty"`
			CheckpointID           string   `json:"checkpointID,omitempty"`
			NodeIncarnation        string   `json:"nodeIncarnation,omitempty"`
			Generation             uint64   `json:"generation,omitempty"`
			TemplateID             string   `json:"templateID,omitempty"`
			TemplateManifestSHA256 string   `json:"templateManifestSHA256,omitempty"`
			CPUCount               int      `json:"cpuCount,omitempty"`
			MemoryMB               int      `json:"memoryMB,omitempty"`
			DiskSizeMB             int      `json:"diskSizeMB,omitempty"`
			ManifestSHA256         string   `json:"manifestSHA256"`
			ManifestVersion        int      `json:"manifestVersion,omitempty"`
			Timeout                *int     `json:"timeout,omitempty"`
			NodeID                 string   `json:"nodeID,omitempty"`
			OperationID            string   `json:"operationID,omitempty"`
			SandboxID              string   `json:"sandboxID,omitempty"`
			StorageBindingID       string   `json:"storageBindingID,omitempty"`
			StorageMode            string   `json:"storageMode,omitempty"`
			CredentialRoutes       []string `json:"credentialRoutes,omitempty"`
		}
		var original []byte
		if *request != "" {
			b, e := privateRead(*request)
			if e != nil || len(b) > 64<<10 || strictJSON(b, &c) != nil {
				return r, errInput
			}
			original = b
		}
		changed := false
		mergeString := func(dst *string, flagVal string) bool {
			if flagVal == "" {
				return true
			}
			if *dst != "" && *dst != flagVal {
				return false
			}
			if *dst != flagVal {
				*dst = flagVal
				changed = true
			}
			return true
		}
		if !mergeString(&c.ManifestSHA256, *manifestSHA256) ||
			!mergeString(&c.TemplateID, *template) ||
			!mergeString(&c.NodeID, *node) ||
			!mergeString(&c.StorageMode, *storageMode) ||
			!mergeString(&c.StorageBindingID, *storageBinding) ||
			!mergeString(&c.OperationID, *operationIDFlag) {
			return r, errInput
		}
		if supplied["timeout"] {
			if *timeoutFlag < 1 || *timeoutFlag > 86400 {
				return r, errInput
			}
			if c.Timeout != nil && *c.Timeout != *timeoutFlag {
				return r, errInput
			}
			if c.Timeout == nil {
				v := *timeoutFlag
				c.Timeout = &v
				changed = true
			}
		}
		if len(c.CredentialRoutes) > 0 {
			norm, err := egress.NormalizeCredentialRoutes(c.CredentialRoutes)
			if err != nil {
				return r, errInput
			}
			c.CredentialRoutes = norm
		}
		if len(credentials) > 0 {
			credRoutes, err := egress.NormalizeCredentialRoutes(credentials)
			if err != nil {
				return r, hintErr("invalid --credential route name")
			}
			if len(c.CredentialRoutes) > 0 && !slices.Equal(c.CredentialRoutes, credRoutes) {
				return r, hintErr("--credential conflicts with credentialRoutes in --request-file")
			}
			if !slices.Equal(c.CredentialRoutes, credRoutes) {
				c.CredentialRoutes = credRoutes
				changed = true
			}
		}
		if !validSHA256Hex(c.ManifestSHA256) ||
			(c.TemplateManifestSHA256 != "" && !validSHA256Hex(c.TemplateManifestSHA256)) ||
			(c.Version != 0 && c.Version != 1) ||
			(c.ManifestVersion < 0 || c.ManifestVersion > 2) ||
			(c.CheckpointID != "" && c.CheckpointID != id) ||
			(c.TemplateID != "" && !identifier(c.TemplateID)) ||
			(c.NodeID != "" && !identifier(c.NodeID)) ||
			(c.SandboxID != "" && !identifier(c.SandboxID)) ||
			(c.Timeout != nil && (*c.Timeout < 1 || *c.Timeout > 86400)) ||
			(c.StorageMode != "" && c.StorageMode != "binding" && c.StorageMode != "none") ||
			(c.StorageMode == "none" && c.StorageBindingID != "") ||
			(c.StorageMode == "binding" && c.StorageBindingID == "") ||
			(c.StorageBindingID != "" && !identifier(c.StorageBindingID)) ||
			len(c.OperationID) > 180 || strings.ContainsAny(c.OperationID, "\x00\r\n") ||
			(c.OperationID != "" && c.NodeID == "" && c.SandboxID == "") {
			return r, errInput
		}
		if len(original) != 0 && !changed {
			r.body = original
		} else {
			body = c
		}
	case "operation get", "operation recover":
		if *receipt == "" {
			return r, errInput
		}
		op, e := loadOperation(*receipt)
		if e != nil {
			return r, e
		}
		r.recover = &op
		if verb == "recover" {
			switch op.Command {
			case "sandbox timeout", "sandbox connect", "sandbox suspend", "sandbox pause", "sandbox hibernate", "sandbox resume":
			default:
				return r, errInput
			}
			r.method = op.Method
			r.path = op.Path
			r.body = op.Body
			r.operationID = op.ProtocolOperationID
			r.effect = true
			r.descriptor = op.Command == "sandbox connect" || op.Command == "sandbox resume"
		} else {
			r.path = ""
		}
	default:
		return r, errInput
	}
	if supplied["receipt"] && !r.effect && r.recover == nil {
		return r, hintErr("--receipt is only supported by mutating commands and operation get/recover")
	}
	for n := range supplied {
		if !allowed[n] {
			return r, hintErr("flag --" + n + " is not supported by " + r.command)
		}
	}
	if supplied["seconds"] && *seconds == 0 || supplied["limit"] && *limit == 0 {
		return r, errInput
	}
	r.receipt = *receipt
	if body != nil {
		r.body, _ = json.Marshal(body)
	}
	return r, nil
}

func failed(command, code string, exit int) (envelope, int) {
	return envelope{SchemaVersion: 1, Command: command, Status: "failed", Error: &safeError{Code: code}}, exit
}
func redact(value any) any {
	switch v := value.(type) {
	case map[string]any:
		m := make(map[string]any, len(v))
		for k, x := range v {
			if !strings.EqualFold(k, "envdAccessToken") && !strings.EqualFold(k, "trafficAccessToken") {
				m[k] = redact(x)
			}
		}
		return m
	case []any:
		a := make([]any, len(v))
		for i, x := range v {
			a[i] = redact(x)
		}
		return a
	default:
		return v
	}
}
func runLifecycle(ctx context.Context, a []string, p profile, diag io.Writer) (envelope, string, int) {
	r, e := parseLifecycleInternal(a, p.Defaults.TemplateID, false)
	if e != nil {
		env, exit := failed(strings.Join(a[:min(2, len(a))], " "), "invalid_arguments_or_receipt", 2)
		return env, errorHint(e), exit
	}
	if ctx.Err() != nil {
		env, exit := failed(r.command, "interrupted_before_dispatch", 130)
		return env, "", exit
	}
	if r.intent && r.method == "POST" {
		var intent intentRequest
		if strictJSON(r.body, &intent) != nil || intent.ClusterID != p.ClusterID {
			env, exit := failed(r.command, "intent_profile_mismatch", 2)
			return env, "", exit
		}
	}
	result := envelope{SchemaVersion: 1, Command: r.command, Status: "succeeded"}
	if r.recover != nil {
		op := r.recover
		if op.ClusterID != p.ClusterID || op.ManagementOrigin != p.ManagementOrigin || op.DataOrigin != p.DataOrigin {
			env, exit := failed(r.command, "receipt_profile_mismatch", 2)
			return env, "", exit
		}
		if r.path == "" {
			observations, err := receiptObservations(r.receipt)
			if err != nil {
				env, exit := failed(r.command, "invalid_receipt_observations", 2)
				return env, errorHint(err), exit
			}
			result.Data = map[string]any{"cliOperationId": op.CLIOperationID, "command": op.Command, "observations": observations, "guidance": "Local evidence is not current authority; inspect exact known identities, never create a replacement to resolve uncertainty."}
			result.CLIOperationID = op.CLIOperationID
			return result, "", 0
		}
	}
	client, key, e := newClient(p, "management")
	if e != nil {
		env, exit := failed(r.command, "invalid_credentials_or_trust", 2)
		return env, errorHint(e), exit
	}
	defer closeClient(client)
	id := ""
	var receipt *os.File
	if r.effect {
		id, e = randomID()
		if e != nil {
			env, exit := failed(r.command, "local_identity_failed", 1)
			return env, "", exit
		}
		if r.recover != nil {
			id = r.recover.CLIOperationID
		}
		result.CLIOperationID = id
		if r.operationID == "generate" {
			r.operationID = id
			var b map[string]any
			if len(r.body) > 0 {
				_ = json.Unmarshal(r.body, &b)
			}
			if b == nil {
				b = map[string]any{}
			}
			b["operationID"] = id
			r.body, _ = json.Marshal(b)
		}
		if (r.command == "sandbox connect" || r.command == "sandbox timeout") && r.operationID == "" {
			r.operationID = id
		}
		sum := sha256.Sum256(r.body)
		op := operation{Version: 1, CLIOperationID: id, Command: r.command, ClusterID: p.ClusterID, ManagementOrigin: p.ManagementOrigin, DataOrigin: p.DataOrigin, Method: r.method, Path: r.path, Body: r.body, BodySHA256: hex.EncodeToString(sum[:]), ProtocolOperationID: r.operationID, State: "dispatch_recorded"}
		receiptPath := r.receipt
		if r.recover != nil {
			attempt, err := randomID()
			if err != nil {
				env, exit := failed(r.command, "local_identity_failed", 1)
				return env, "", exit
			}
			receiptPath, err = statePath("operations", id+"-recovery-"+attempt+".jsonl")
			if err != nil {
				env, exit := failed(r.command, "receipt_persistence_failed", 2)
				return env, errorHint(err), exit
			}
			op.Command = r.recover.Command
		}
		receipt, result.Receipt, e = newReceipt(op, receiptPath)
		if e != nil {
			env, exit := failed(r.command, "receipt_persistence_failed", 2)
			return env, errorHint(e), exit
		}
		defer receipt.Close()
		if _, e = fmt.Fprintf(diag, "CLI operation %s; receipt %s\n", id, result.Receipt); e != nil {
			env, exit := failed(r.command, "output_failed_before_dispatch", 1)
			return env, "", exit
		}
	}
	var body io.Reader
	if len(r.body) > 0 {
		body = io.NopCloser(bytes.NewReader(r.body))
	}
	req, e := http.NewRequestWithContext(ctx, r.method, strings.TrimRight(p.ManagementOrigin, "/")+r.path, body)
	if e != nil {
		env, exit := failed(r.command, "invalid_request", 2)
		return env, "", exit
	}
	req.GetBody = nil
	req.Header.Set("X-API-KEY", key)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if r.operationID != "" {
		req.Header.Set("X-CellGlen-Operation-ID", r.operationID)
		result.ProtocolOperationID = r.operationID
	}
	unknown := func(code string) (envelope, string, int) {
		result.Status = "unknown"
		result.Error = &safeError{Code: code}
		result.Data = map[string]any{"observation": result.Data, "guidance": "Do not repeat the operation. Retain the receipt and inspect the original identity; only documented exact operation recovery may reenter."}
		if receipt != nil {
			_ = record(receipt, map[string]any{"state": "unknown", "httpStatus": result.HTTPStatus})
		}
		return result, "", 6
	}
	if ctx.Err() != nil {
		result.Status = "failed"
		result.Error = &safeError{Code: "interrupted_before_dispatch"}
		if receipt != nil {
			_ = record(receipt, result)
		}
		return result, "", 130
	}
	resp, e := client.Do(req)
	if e != nil {
		if r.effect {
			return unknown("outcome_unknown")
		}
		env, exit := failed(r.command, "observation_unavailable", 8)
		return env, "", exit
	}
	defer resp.Body.Close()
	result.HTTPStatus = resp.StatusCode
	if resp.Header.Get("X-CellGlen-Lifetime-Outcome") == "succeeded" {
		result.LifetimeOutcome = "succeeded"
	}
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		result.Status = "failed"
		result.Error = &safeError{Code: "authorization_denied"}
		if receipt != nil {
			_ = record(receipt, result)
		}
		return result, "", 3
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		result.Status = "failed"
		result.Error = &safeError{Code: "redirect_refused"}
		if receipt != nil {
			_ = record(receipt, result)
		}
		return result, "", 5
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if e != nil || len(b) > maxResponse {
		if r.effect {
			return unknown("response_lost")
		}
		env, exit := failed(r.command, "invalid_response", 8)
		return env, "", exit
	}
	var data any
	if len(b) > 0 {
		data, e = decodeResponse(b)
		if e != nil {
			if r.effect {
				return unknown("invalid_response")
			}
			env, exit := failed(r.command, "invalid_response", 8)
			return env, "", exit
		}
	} else if resp.StatusCode != 204 {
		if r.effect {
			return unknown("empty_response")
		}
		env, exit := failed(r.command, "invalid_response", 8)
		return env, "", exit
	}
	redacted := redact(data)
	if receipt != nil {
		if e = record(receipt, map[string]any{"state": "observed", "httpStatus": resp.StatusCode, "result": redacted}); e != nil {
			result.Error = &safeError{Code: "local_evidence_failed"}
		}
	}
	result.Data = redacted
	if resp.StatusCode >= 200 && resp.StatusCode < 300 && !expectedSuccess(r, resp.StatusCode, data) {
		if r.effect {
			return unknown("invalid_protocol_response")
		}
		result.Status = "failed"
		result.Data = nil
		result.Error = &safeError{Code: "invalid_protocol_response"}
		return result, "", 8
	}
	if resp.StatusCode >= 400 {
		result.Data = nil
		if r.intent {
			if m, ok := data.(map[string]any); ok && m["acceptance"] != nil {
				result.Data = redact(m)
			}
		}
	}
	if resp.StatusCode == 501 {
		command := r.command
		if r.recover != nil {
			command = r.recover.Command
		}
		switch command {
		case "sandbox suspend", "sandbox pause", "sandbox hibernate", "sandbox resume":
			if m, ok := data.(map[string]any); ok && m["code"] == json.Number("501") && m["message"] == "remote suspension is not supported" {
				result.Status = "failed"
				result.Error = &safeError{Code: "remote_suspension_unsupported"}
				if receipt != nil && record(receipt, result) != nil {
					result.Error = &safeError{Code: "local_evidence_failed"}
					return result, "", 1
				}
				return result, "", 7
			}
		case "checkpoint publish", "checkpoint get", "checkpoint restore", "checkpoint list", "checkpoint delete":
			message := "shared checkpoints are not configured on this node"
			if command == "checkpoint list" || command == "checkpoint delete" {
				message = "shared checkpoints are not configured"
			}
			if m, ok := data.(map[string]any); ok && m["code"] == json.Number("501") && m["message"] == message {
				result.Status = "failed"
				result.Error = &safeError{Code: "checkpoint_unsupported"}
				if receipt != nil && record(receipt, result) != nil {
					result.Error = &safeError{Code: "local_evidence_failed"}
					return result, "", 1
				}
				return result, "", 7
			}
		}
	}
	if resp.StatusCode >= 500 && r.effect {
		return unknown("outcome_unknown")
	}
	exit, hint := 0, ""
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		result.Status = "failed"
		result.Error = &safeError{Code: "remote_refusal"}
		exit = refusal(resp.StatusCode)
	}
	if exit != 0 && !r.intent {
		result.Data = nil
		if r.effect && resp.StatusCode == 409 {
			if m, ok := data.(map[string]any); ok {
				if message, ok := m["message"].(string); ok && strings.Contains(message, "runtime_version_unavailable") {
					if correlation, valid := descriptorCorrelation(m); valid {
						result.Data = correlation
					}
					return unknown("descriptor_unavailable")
				}
				if r.command == "checkpoint delete" && m["message"] == "checkpoint is pinned by active remote-hibernated sandbox" {
					hint = "checkpoint is pinned by an active remote-hibernated sandbox; resume or remove the sandbox before deleting the checkpoint"
				}
			}
		}
	}
	if r.intent {
		if m, ok := data.(map[string]any); ok && m["acceptance"] != nil {
			switch m["state"] {
			case "pending", "unknown":
				result.Status = "unknown"
				result.Error = &safeError{Code: "intent_unresolved"}
				exit = 6
				if m["acceptance"] == "accepted" {
					result.Status = "accepted"
					result.Error = nil
					exit = 0
				}
			case "failed":
				result.Status = "failed"
				result.Error = &safeError{Code: "intent_failed"}
				exit = 5
			case "ready":
				result.Status = "succeeded"
				exit = 0
				if m["sandbox"] == nil {
					result.Status = "accepted"
					result.Error = &safeError{Code: "descriptor_unavailable"}
					exit = 6
				}
			}
		}
	}
	if resp.StatusCode == 202 && exit == 0 {
		result.Status = "accepted"
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 && resp.StatusCode != 202 && r.descriptor {
		m, ok := data.(map[string]any)
		if !ok {
			return unknown("invalid_descriptor")
		}
		path, e := saveHandle(p, m)
		if e == errInput {
			return unknown("invalid_descriptor")
		}
		if e != nil {
			result.Status = "succeeded"
			result.Error = &safeError{Code: "handle_persistence_failed"}
			result.Data = redact(data)
			return result, errorHint(e), 1
		}
		result.Handle = path
	}
	if r.intent {
		if m, ok := data.(map[string]any); ok {
			if sandbox, ok := m["sandbox"].(map[string]any); ok {
				path, e := saveHandle(p, sandbox)
				if e != nil {
					result.Error = &safeError{Code: "handle_persistence_failed"}
					exit = 1
				} else {
					result.Handle = path
				}
			}
		}
	}
	if r.command == "sandbox delete" && exit == 0 && r.sandboxID != "" {
		removeCachedHandle(r.sandboxID)
	}
	if r.command == "sandbox list" {
		result.Data = map[string]any{"items": result.Data, "nextToken": resp.Header.Get("X-Next-Token"), "totalRunning": resp.Header.Get("X-Total-Running")}
	}
	if r.command == "snapshot list" {
		result.Data = map[string]any{"items": result.Data, "nextToken": resp.Header.Get("X-Next-Token")}
	}
	if receipt != nil && record(receipt, result) != nil {
		result.Error = &safeError{Code: "local_evidence_failed"}
		return result, "", 1
	}
	if result.Error != nil && result.Error.Code == "local_evidence_failed" {
		return result, "", 1
	}
	return result, hint, exit
}
