package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/cwj2001/cellglen/internal/envd"
)

// These JSON messages and five-byte Connect envelopes implement the E2B envd
// process and filesystem wire contracts (see internal/envd).
// No protobuf definitions or third-party generated implementation are copied.
type dataCommand struct {
	command, sid, handle, user, path, method, contentType, input, out, receipt string
	body                                                                       []byte
	inputBytes                                                                 []byte
	requestBody                                                                io.Reader
	contentLength                                                              int64
	effect, stream                                                             bool
	pid                                                                        uint32
}

func parseData(a []string, mode string) (dataCommand, error) {
	var d dataCommand
	if len(a) >= 2 {
		switch a[0] + " " + a[1] {
		case "exec run", "exec attach", "exec stdin", "exec kill", "file get", "file put", "file push", "file pull", "file info", "file list", "file mkdir", "file remove":
		default:
			return d, errUnsupported
		}
	}
	if len(a) < 3 || !identifier(a[2]) {
		return d, errInput
	}
	group, verb := a[0], a[1]
	d.command = group + " " + verb
	d.sid = a[2]
	d.method = "POST"
	rest := a[3:]
	var remote, local string
	if group == "file" {
		count := 1
		if verb == "push" || verb == "pull" {
			count = 2
		}
		if len(rest) < count {
			return d, errInput
		}
		for _, path := range rest[:count] {
			if path == "" || strings.ContainsAny(path, "\x00\r\n") {
				return d, errInput
			}
		}
		remote = rest[0]
		if verb == "push" {
			local, remote = rest[0], rest[1]
		} else if verb == "pull" {
			local = rest[1]
		}
		rest = rest[count:]
	}
	f := flags(d.command)
	h := f.String("handle", "", "")
	user := f.String("user", "user", "")
	input := f.String("input", "", "")
	out := f.String("out", "", "")
	receipt := f.String("receipt", "", "")
	pid := f.Uint("pid", 0, "")
	keepStdin := f.Bool("stdin", false, "")
	if err := f.Parse(rest); err != nil {
		return d, flagParseHint(err)
	}
	supplied := map[string]bool{}
	f.Visit(func(v *flag.Flag) { supplied[v.Name] = true })
	d.handle = *h
	d.user = *user
	d.input = *input
	d.out = *out
	d.receipt = *receipt
	d.pid = uint32(*pid)
	if (supplied["handle"] && *h == "") || *user == "" || len(*user) > 128 || strings.ContainsAny(*user, "\x00\r\n") || *pid > 1<<32-1 {
		return d, hintErr("invalid --handle, --user, or --pid value")
	}
	allowed := map[string]bool{"handle": true, "user": true, "receipt": true}
	allow := func(names ...string) {
		for _, n := range names {
			allowed[n] = true
		}
	}
	var body any
	switch group + " " + verb {
	case "exec run":
		allow("input", "stdin")
		if *input != "" && *keepStdin {
			return d, errInput
		}
		if mode != "raw" && mode != "jsonl" {
			return d, errInput
		}
		argv := f.Args()
		payloadStart := -1
		for i, value := range rest {
			if value == "--" {
				payloadStart = i + 1
				break
			}
		}
		if payloadStart < 0 || len(rest)-payloadStart != len(argv) {
			return d, errInput
		}
		if len(argv) == 0 || argv[0] == "" {
			return d, errInput
		}
		for _, v := range argv {
			if strings.ContainsRune(v, 0) {
				return d, errInput
			}
		}
		d.path = "/process.Process/Start"
		d.effect = true
		d.stream = true
		body = map[string]any{"process": map[string]any{"cmd": argv[0], "args": argv[1:], "envs": map[string]string{}}, "stdin": *keepStdin || *input != ""}
	case "exec attach":
		allow("pid")
		if (mode != "raw" && mode != "jsonl") || d.pid == 0 || f.NArg() != 0 {
			return d, errInput
		}
		d.path = "/process.Process/Connect"
		d.stream = true
		body = map[string]any{"process": map[string]any{"pid": d.pid}}
	case "exec stdin":
		allow("pid", "input")
		if d.pid == 0 || *input == "" || f.NArg() != 0 || mode == "raw" {
			return d, errInput
		}
		d.effect = true
		d.path = "/process.Process/SendInput"
	case "exec kill":
		allow("pid")
		if d.pid == 0 || f.NArg() != 0 || mode == "raw" {
			return d, errInput
		}
		d.effect = true
		d.path = "/process.Process/SendSignal"
		body = map[string]any{"process": map[string]any{"pid": d.pid}, "signal": "SIGNAL_SIGTERM"}
	case "file get":
		allow("out")
		if *out == "" || f.NArg() != 0 || mode == "raw" {
			return d, errInput
		}
		d.method = "GET"
		d.path = "/files?" + url.Values{"path": {remote}, "username": {d.user}}.Encode()
	case "file put":
		allow("input")
		if *input == "" || f.NArg() != 0 || mode == "raw" {
			return d, errInput
		}
		d.effect = true
		d.path = "/files?" + url.Values{"path": {remote}, "username": {d.user}}.Encode()
		d.contentType = "application/octet-stream"
	case "file push":
		if f.NArg() != 0 || mode == "raw" {
			return d, errInput
		}
		d.effect, d.input, d.contentType = true, local, "application/x-tar"
		d.path = "/files?" + url.Values{"path": {remote}, "username": {d.user}, "extract": {"tar"}}.Encode()
	case "file pull":
		if f.NArg() != 0 || mode == "raw" {
			return d, errInput
		}
		d.method, d.out = "GET", local
		d.path = "/files?" + url.Values{"path": {remote}, "username": {d.user}, "format": {"tar"}}.Encode()
	case "file info", "file list", "file mkdir", "file remove":
		if f.NArg() != 0 || mode == "raw" {
			return d, errInput
		}
		method := map[string]string{"info": "Stat", "list": "ListDir", "mkdir": "MakeDir", "remove": "Remove"}[verb]
		d.path = "/filesystem.Filesystem/" + method
		body = map[string]any{"path": remote}
		if verb == "list" {
			body.(map[string]any)["depth"] = 1
		}
		d.effect = verb == "mkdir" || verb == "remove"
	default:
		return d, errInput
	}
	if supplied["receipt"] && !d.effect {
		return d, errInput
	}
	if !d.stream && mode == "jsonl" {
		return d, errInput
	}
	for n := range supplied {
		if !allowed[n] {
			return d, hintErr("flag --" + n + " is not supported by " + d.command)
		}
	}
	if body != nil {
		d.body, _ = json.Marshal(body)
	}
	if d.input != "" && group == "exec" {
		b, e := privateRead(d.input)
		if e != nil {
			return d, e
		}
		d.inputBytes = b
	}
	if len(d.body) > maxInput {
		return d, errInput
	}
	if d.contentType == "" {
		d.contentType = "application/json"
	}
	if d.stream {
		d.contentType = "application/connect+json"
		d.body = connectFrame(d.body)
	}
	return d, nil
}
func connectFrame(b []byte) []byte {
	framed := make([]byte, len(b)+5)
	binary.BigEndian.PutUint32(framed[1:5], uint32(len(b)))
	copy(framed[5:], b)
	return framed
}
func dataRequest(ctx context.Context, c *http.Client, p profile, h handle, d dataCommand) (*http.Response, error) {
	body := d.requestBody
	if d.method != "GET" && body == nil {
		body = io.NopCloser(bytes.NewReader(d.body))
	}
	origin := p.DataOrigin
	if origin == "" {
		origin = p.ManagementOrigin
	}
	req, e := http.NewRequestWithContext(ctx, d.method, strings.TrimRight(origin, "/")+d.path, body)
	if e != nil {
		return nil, e
	}
	req.GetBody = nil
	req.ContentLength = d.contentLength
	if d.command == "file pull" {
		req.Header.Set("Accept-Encoding", "identity")
	}
	req.Header.Set("E2b-Sandbox-Id", h.SandboxID)
	req.Header.Set("E2b-Sandbox-Port", "49983")
	req.Header.Set("X-Access-Token", h.Token)
	req.SetBasicAuth(d.user, "")
	req.Header.Set("Content-Type", d.contentType)
	req.Header.Set("Connect-Protocol-Version", "1")
	return c.Do(req)
}
func runData(ctx context.Context, a []string, p profile, mode string, out, diag io.Writer) int {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	d, e := parseData(a, mode)
	if e != nil {
		r, exit := failed(strings.Join(a[:min(2, len(a))], " "), "invalid_arguments_or_output_mode", 2)
		return renderEnvelopeHint(out, diag, mode, r, errorHint(e), exit)
	}
	if ctx.Err() != nil {
		r, exit := failed(d.command, "interrupted_before_dispatch", 130)
		return renderEnvelope(out, diag, mode, r, exit)
	}
	finishHint := func(r envelope, hint string, exit int) int {
		if mode == "raw" {
			if hint != "" && r.Data == nil {
				r.Data = map[string]any{"hint": hint}
			}
			return renderEnvelope(diag, diag, "json", r, exit)
		}
		return renderEnvelopeHint(out, diag, mode, r, hint, exit)
	}
	finish := func(r envelope, exit int) int {
		return finishHint(r, "", exit)
	}
	handlePath, fromCache, e := resolveDataHandlePath(d.handle, d.sid)
	if e != nil {
		r, exit := failed(d.command, "invalid_or_foreign_handle", 2)
		return finishHint(r, errorHint(e), exit)
	}
	h, e := loadHandle(handlePath, p, d.sid)
	if e != nil {
		r, exit := failed(d.command, "invalid_or_foreign_handle", 2)
		hint := errorHint(e)
		if fromCache {
			hint = fmt.Sprintf("no valid cached handle for sandbox %s; run 'cellglen sandbox connect %s' or pass --handle <file>", d.sid, d.sid)
		}
		return finishHint(r, hint, exit)
	}
	client, _, e := newClient(p, "data")
	if e != nil {
		r, exit := failed(d.command, "invalid_trust", 2)
		return finishHint(r, errorHint(e), exit)
	}
	defer closeClient(client)

	var checkArchiveUpload func() error
	switch d.command {
	case "file put":
		file, err := openRegularUploadFile(d.input)
		if err != nil {
			r, exit := failed(d.command, "invalid_upload_source", 2)
			return finishHint(r, errorHint(err), exit)
		}
		defer file.Close()
		if err := setFileUpload(&d, file); err != nil {
			r, exit := failed(d.command, "invalid_upload_source", 2)
			return finish(r, exit)
		}
	case "file push":
		dir, err := openUploadDirectory(d.input)
		if err != nil {
			r, exit := failed(d.command, "invalid_upload_source", 2)
			return finishHint(r, errorHint(err), exit)
		}
		pr, done := streamTarUpload(ctx, dir)
		defer pr.Close()
		d.requestBody = pr
		checkArchiveUpload = func() error {
			_ = pr.Close()
			return <-done
		}
	}

	result := envelope{SchemaVersion: 1, Command: d.command, Status: "succeeded"}
	var receipt *os.File
	if d.effect {
		id, e := randomID()
		if e != nil {
			r, exit := failed(d.command, "local_identity_failed", 1)
			return finish(r, exit)
		}
		result.CLIOperationID = id
		sum := sha256.Sum256(d.body)
		op := operation{Version: 1, CLIOperationID: id, Command: d.command, ClusterID: p.ClusterID, ManagementOrigin: p.ManagementOrigin, DataOrigin: p.DataOrigin, Method: d.method, Path: d.path, Body: d.body, BodySHA256: hex.EncodeToString(sum[:]), State: "dispatch_recorded"}
		op.SandboxID = d.sid
		op.Username = d.user
		op.Input = d.inputBytes
		op.ProcessPID = d.pid
		receipt, result.Receipt, e = newReceipt(op, d.receipt)
		if e != nil {
			r, exit := failed(d.command, "receipt_persistence_failed", 2)
			return finish(r, exit)
		}
		defer receipt.Close()
		if _, e = fmt.Fprintf(diag, "CLI operation %s; receipt %s\n", id, result.Receipt); e != nil {
			r, exit := failed(d.command, "output_failed_before_dispatch", 1)
			return finish(r, exit)
		}
	}
	acknowledgedInputBytes := 0
	unknown := func(code string) int {
		result.Status = "unknown"
		result.Error = &safeError{Code: code}
		result.Data = map[string]any{"sandboxID": d.sid, "pid": d.pid, "guidance": "Inspect or attach the original process; never restart or retransmit after uncertainty."}
		if d.command == "file put" || d.command == "file push" {
			result.Data = map[string]any{"sandboxID": d.sid, "guidance": "Inspect the destination before retrying; the upload may have partially or fully completed."}
		}
		if acknowledgedInputBytes > 0 {
			result.Data.(map[string]any)["acknowledgedInputBytes"] = acknowledgedInputBytes
		}
		if receipt != nil {
			_ = record(receipt, result)
		}
		return finish(result, 6)
	}
	if d.command == "exec stdin" {
		if e = sendInput(ctx, client, p, h, d, d.inputBytes); e != nil {
			if failure, ok := e.(*inputFailure); ok {
				result.HTTPStatus = failure.status
				acknowledgedInputBytes = failure.acknowledged
				if failure.definite && failure.acknowledged == 0 {
					result.Status = "failed"
					result.Error = &safeError{Code: "stdin_refused"}
					result.Data = map[string]any{"sandboxID": d.sid, "pid": d.pid, "acknowledgedInputBytes": 0}
					if receipt != nil && record(receipt, result) != nil {
						result.Error = &safeError{Code: "local_evidence_failed"}
						return finish(result, 1)
					}
					return finish(result, refusal(failure.status))
				}
			}
			return unknown("stdin_outcome_unknown")
		}
		if receipt != nil && record(receipt, result) != nil {
			result.Error = &safeError{Code: "local_evidence_failed"}
			return finish(result, 1)
		}
		return finish(result, 0)
	}
	if d.command == "file get" {
		if e = validatePrivateNewPath(d.out); e != nil {
			r, exit := failed(d.command, "invalid_or_existing_output", 2)
			return finish(r, exit)
		}
	}
	resp, e := dataRequest(ctx, client, p, h, d)
	if e != nil {
		if d.effect {
			return unknown("data_outcome_unknown")
		}
		result.Status = "failed"
		result.Error = &safeError{Code: "data_unavailable"}
		return finish(result, 8)
	}
	defer resp.Body.Close()
	result.HTTPStatus = resp.StatusCode
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if d.effect && resp.StatusCode >= 500 {
			return unknown("data_outcome_unknown")
		}
		result.Status = "failed"
		result.Error = &safeError{Code: "data_refused"}
		if receipt != nil && record(receipt, result) != nil {
			result.Error = &safeError{Code: "local_evidence_failed"}
			return finish(result, 1)
		}
		return finish(result, refusal(resp.StatusCode))
	}
	if checkArchiveUpload != nil && checkArchiveUpload() != nil {
		return unknown("archive_upload_incomplete")
	}
	if d.stream {
		if !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/connect+json") {
			return unknown("invalid_process_content_type")
		}
		return processStream(ctx, client, p, h, d, resp.Body, receipt, result, mode, out, diag)
	}
	if d.command == "file get" {
		output, e := newPrivate(d.out)
		if e != nil {
			r, exit := failed(d.command, "invalid_or_existing_output", 2)
			return finish(r, exit)
		}
		defer output.Close()
		sum := sha256.New()
		n, e := io.Copy(io.MultiWriter(output, sum), io.LimitReader(resp.Body, 64<<20+1))
		if e != nil || n > 64<<20 {
			result.Status = "failed"
			result.Error = &safeError{Code: "download_incomplete"}
			result.Data = map[string]any{"partialOutput": d.out}
			return finish(result, 8)
		}
		if output.Sync() != nil {
			result.Status = "failed"
			result.Error = &safeError{Code: "local_output_failed"}
			result.Data = map[string]any{"partialOutput": d.out}
			return finish(result, 1)
		}
		result.Data = map[string]any{"output": d.out, "bytes": n, "sha256": hex.EncodeToString(sum.Sum(nil))}
		return finish(result, 0)
	}
	if d.command == "file pull" {
		mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/x-tar" {
			result.Status = "failed"
			result.Error = &safeError{Code: "invalid_archive_response"}
			return finish(result, 8)
		}
		if err := envd.ExtractTarArchive(resp.Body, d.out, envd.TarExtractLimits{}); err != nil || resp.Trailer.Get("X-Cellglen-Tar-Error") != "" {
			result.Status = "failed"
			result.Error = &safeError{Code: "archive_download_incomplete"}
			result.Data = map[string]any{"partialOutput": d.out}
			return finish(result, 8)
		}
		result.Data = map[string]any{"output": d.out}
		return finish(result, 0)
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if e != nil || len(b) > maxResponse {
		if d.effect {
			return unknown("data_response_lost")
		}
		result.Status = "failed"
		result.Error = &safeError{Code: "invalid_response"}
		return finish(result, 8)
	}
	if len(b) > 0 {
		data, e := decodeResponse(b)
		if e != nil {
			if d.effect {
				return unknown("invalid_data_response")
			}
			result.Status = "failed"
			result.Error = &safeError{Code: "invalid_response"}
			return finish(result, 8)
		}
		result.Data = data
	}
	if receipt != nil && record(receipt, result) != nil {
		result.Error = &safeError{Code: "local_evidence_failed"}
		return finish(result, 1)
	}
	return finish(result, 0)
}

type inputFailure struct {
	status, acknowledged int
	definite             bool
}

func (*inputFailure) Error() string { return "stdin delivery failed" }

func inputRoundtrip(ctx context.Context, c *http.Client, p profile, h handle, d dataCommand, acknowledged int) error {
	resp, e := dataRequest(ctx, c, p, h, d)
	if e != nil {
		return &inputFailure{acknowledged: acknowledged}
	}
	defer resp.Body.Close()
	failure := &inputFailure{status: resp.StatusCode, acknowledged: acknowledged, definite: resp.StatusCode >= 300 && resp.StatusCode < 500}
	if resp.StatusCode != 200 {
		return failure
	}
	n, e := io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10+1))
	if e != nil || n > 64<<10 {
		return failure
	}
	return nil
}

func sendInput(ctx context.Context, c *http.Client, p profile, h handle, d dataCommand, input []byte) error {
	acknowledged := 0
	for len(input) > 0 {
		n := min(len(input), 32<<10)
		body, _ := json.Marshal(map[string]any{"process": map[string]any{"pid": d.pid}, "input": map[string]any{"stdin": base64.StdEncoding.EncodeToString(input[:n])}})
		d.path = "/process.Process/SendInput"
		d.body = body
		d.contentType = "application/json"
		if e := inputRoundtrip(ctx, c, p, h, d, acknowledged); e != nil {
			return e
		}
		acknowledged += n
		input = input[n:]
	}
	body, _ := json.Marshal(map[string]any{"process": map[string]any{"pid": d.pid}})
	d.path = "/process.Process/CloseStdin"
	d.body = body
	d.contentType = "application/json"
	return inputRoundtrip(ctx, c, p, h, d, acknowledged)
}

type processMessage struct {
	Event struct {
		Start *struct {
			PID uint32 `json:"pid"`
		} `json:"start"`
		Data *struct {
			Stdout []byte `json:"stdout"`
			Stderr []byte `json:"stderr"`
			PTY    []byte `json:"pty"`
		} `json:"data"`
		End *struct {
			ExitCode int    `json:"exitCode"`
			Exited   bool   `json:"exited"`
			Status   string `json:"status"`
			Error    string `json:"error"`
		} `json:"end"`
		Keepalive *struct{} `json:"keepalive"`
	} `json:"event"`
}

func processStream(ctx context.Context, c *http.Client, p profile, h handle, d dataCommand, body io.Reader, receipt *os.File, result envelope, mode string, out, diag io.Writer) int {
	var ended bool
	var exitCode int
	var remoteExited bool
	var exitStatus string
	var processFailed bool
	var started bool
	var evidenceFailed bool
	var inputDone chan error
	emit := func(kind string, value any) error {
		if mode == "raw" {
			if kind == "stdout" {
				_, e := out.Write(value.([]byte))
				return e
			}
			if kind == "stderr" {
				_, e := diag.Write(value.([]byte))
				return e
			}
			return nil
		}
		record := map[string]any{"type": kind, "cliOperationId": result.CLIOperationID, "sandboxID": d.sid}
		if kind == "stdout" || kind == "stderr" {
			record["encoding"] = "base64"
			record["data"] = value
		} else {
			record["data"] = value
		}
		return json.NewEncoder(out).Encode(record)
	}
	finish := func(code string, exit int) int {
		result.Data = map[string]any{"sandboxID": d.sid, "pid": d.pid}
		if ended {
			result.RemoteExitCode = &exitCode
			result.RemoteExited = &remoteExited
			result.RemoteExitStatus = exitStatus
			result.Status = "succeeded"
			exit = 0
			if exitCode != 0 || !remoteExited {
				exit = 10
				result.Status = "failed"
			}
			if processFailed && exitCode == 0 {
				result.Status = "failed"
				result.Error = &safeError{Code: "guest_process_error"}
				exit = 5
			}
			if code != "" {
				result.Status = "failed"
				result.StreamError = &safeError{Code: code}
				result.Error = &safeError{Code: code}
				exit = 8
			}
			if evidenceFailed {
				result.Error = &safeError{Code: "local_evidence_failed"}
				exit = 1
			}
		} else {
			if code == "" {
				code = "process_completion_unknown"
			}
			result.Status = "unknown"
			result.Error = &safeError{Code: code}
			result.Data.(map[string]any)["guidance"] = "Attach or inspect the original process; never restart it to resolve uncertainty."
			exit = 6
		}
		if receipt != nil {
			if record(receipt, result) != nil && ended {
				result.Error = &safeError{Code: "local_evidence_failed"}
				exit = 1
			}
		}
		if mode == "raw" {
			return renderEnvelope(diag, diag, "json", result, exit)
		}
		if e := json.NewEncoder(out).Encode(map[string]any{"type": "final", "result": result}); e != nil {
			if !ended {
				return 6
			}
			return 1
		}
		return exit
	}
	finishDefinite := func(code string, exit int) int {
		result.Status = "failed"
		result.Error = &safeError{Code: code}
		result.Data = map[string]any{"sandboxID": d.sid, "pid": d.pid}
		if receipt != nil && record(receipt, result) != nil {
			result.Error = &safeError{Code: "local_evidence_failed"}
			exit = 1
		}
		if mode == "raw" {
			return renderEnvelope(diag, diag, "json", result, exit)
		}
		if e := json.NewEncoder(out).Encode(map[string]any{"type": "final", "result": result}); e != nil {
			return 1
		}
		return exit
	}
	for {
		var header [5]byte
		if _, e := io.ReadFull(body, header[:]); e != nil {
			return finish("process_stream_interrupted", 6)
		}
		n := binary.BigEndian.Uint32(header[1:])
		if n > 1<<20 || header[0] != 0 && header[0] != 2 {
			return finish("invalid_process_frame", 6)
		}
		b := make([]byte, int(n))
		if _, e := io.ReadFull(body, b); e != nil {
			return finish("process_stream_interrupted", 6)
		}
		if header[0] == 2 {
			var trailer struct {
				Error *struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if json.Unmarshal(b, &trailer) != nil {
				return finish("process_stream_error", 6)
			}
			if trailer.Error != nil {
				if !started && d.pid == 0 {
					switch trailer.Error.Code {
					case "not_found":
						return finishDefinite("process_not_found", 4)
					case "invalid_argument", "failed_precondition":
						return finishDefinite("process_refused", 5)
					case "permission_denied", "unauthenticated":
						return finishDefinite("authorization_denied", 3)
					}
				}
				return finish("process_stream_error", 6)
			}
			if inputDone != nil {
				select {
				case e := <-inputDone:
					if e != nil {
						evidenceFailed = true
					}
				case <-ctx.Done():
					evidenceFailed = true
				}
			}
			return finish("", 0)
		}
		var m processMessage
		if json.Unmarshal(b, &m) != nil {
			return finish("invalid_process_event", 6)
		}
		events := 0
		if m.Event.Start != nil {
			events++
		}
		if m.Event.Data != nil {
			events++
		}
		if m.Event.End != nil {
			events++
		}
		if m.Event.Keepalive != nil {
			events++
		}
		if events != 1 {
			return finish("invalid_process_event", 6)
		}
		if s := m.Event.Start; s != nil {
			if started || s.PID == 0 || d.pid != 0 && d.pid != s.PID {
				return finish("invalid_process_identity", 6)
			}
			started = true
			d.pid = s.PID
			if receipt != nil && record(receipt, map[string]any{"pid": d.pid, "state": "process_started"}) != nil {
				evidenceFailed = true
			}
			if emit("start", map[string]any{"pid": d.pid}) != nil {
				return finish("output_delivery_failed", 6)
			}
			if d.input != "" {
				inputDone = make(chan error, 1)
				go func() { inputDone <- sendInput(ctx, c, p, h, d, d.inputBytes) }()
			}
		}
		if data := m.Event.Data; data != nil {
			if !started || ended {
				return finish("invalid_process_order", 6)
			}
			if len(data.PTY) > 0 {
				return finish("unsupported_pty_output", 6)
			}
			if len(data.Stdout) > 0 && emit("stdout", data.Stdout) != nil {
				return finish("output_delivery_failed", 6)
			}
			if len(data.Stderr) > 0 && emit("stderr", data.Stderr) != nil {
				return finish("output_delivery_failed", 6)
			}
		}
		if end := m.Event.End; end != nil {
			if !started || ended {
				return finish("process_completion_unknown", 6)
			}
			ended = true
			exitCode = end.ExitCode
			remoteExited = end.Exited
			exitStatus = end.Status
			processFailed = end.Error != ""
			if receipt != nil && record(receipt, map[string]any{"state": "process_exited", "remoteExitCode": exitCode, "pid": d.pid}) != nil {
				evidenceFailed = true
			}
		}
	}
}
