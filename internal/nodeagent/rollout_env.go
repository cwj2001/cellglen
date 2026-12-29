package nodeagent

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/cwj2001/cellglen/internal/envd"
	"google.golang.org/protobuf/encoding/protowire"
)

const rolloutBranchEnv = "CELLGLEN_ROLLOUT_BRANCH"

// Legacy Bash startup exports overwrite inherited variables unconditionally.
// For explicit rollout overrides, bypass the inherited startup file but leave
// a caller-selected BASH_ENV alone. Without the file's unset, mask a captured
// branch with an empty value if neither the caller nor this rollout has one.
func rolloutStartupOverrides(env map[string]string, hasExplicit func(string) bool) (skipStartup, maskBranch bool) {
	explicitBranch := hasExplicit(rolloutBranchEnv)
	if !explicitBranch && !hasExplicit("CELLGLEN_ROLLOUT_SEED") &&
		!hasExplicit("CELLGLEN_FIXED_CLOCK_UNIX") && !hasExplicit("CELLGLEN_ROLLOUT_CLOCK_UNIX") {
		return false, false
	}
	_, hasDefaultBranch := env[rolloutBranchEnv]
	return !hasExplicit("BASH_ENV"), !explicitBranch && !hasDefaultBranch
}

// A restored envd retains its original /init defaults. Supply the branch's
// defaults to both process entrypoints, including direct non-shell commands.
func mergeRolloutDefaults(process *envd.ProcessConfig, env map[string]string) bool {
	if process.ClearEnv {
		return false
	}
	skipStartup, maskBranch := rolloutStartupOverrides(env, func(key string) bool {
		_, ok := process.Envs[key]
		return ok
	})
	if process.Envs == nil {
		process.Envs = make(map[string]string, len(env))
	}
	changed := false
	for k, v := range env {
		if _, set := process.Envs[k]; !set {
			process.Envs[k] = v
			changed = true
		}
	}
	if skipStartup {
		process.Envs["BASH_ENV"] = ""
	}
	if maskBranch {
		process.Envs[rolloutBranchEnv] = ""
	}
	return changed || skipStartup || maskBranch
}

// The admitted outbound request owns the old upload. The guest transport
// owns the replacement, which has fresh framing and cannot replay old bytes.
func applyRolloutExecDefaults(r *http.Request, env map[string]string) bool {
	if r.Body == nil {
		return false
	}
	defer r.Body.Close()
	if r.ContentLength > envd.MaxExecRequestBytes {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, envd.MaxExecRequestBytes+1))
	if err != nil || len(data) > envd.MaxExecRequestBytes {
		return false
	}
	var req envd.ExecRequest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil {
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		return false
	}
	if req.Process != nil && mergeRolloutDefaults(req.Process, env) {
		data, err = json.Marshal(req)
		if err != nil || len(data) > envd.MaxExecRequestBytes {
			return false
		}
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	r.ContentLength, r.GetBody = int64(len(data)), nil
	r.TransferEncoding, r.Trailer = nil, nil
	return true
}

// Start has one input frame. Never consume the upload before budget admission.
func applyRolloutDefaults(r *http.Request, env map[string]string) error {
	const limit = 16 << 20 // envd's Connect message limit
	invalid := errors.New("invalid guest process start")
	if r.Body == nil {
		return invalid
	}
	defer r.Body.Close()
	var header [5]byte
	if _, err := io.ReadFull(r.Body, header[:]); err != nil || header[0] > 1 {
		return invalid
	}
	n := binary.BigEndian.Uint32(header[1:])
	if n > limit {
		return invalid
	}
	frame := &io.LimitedReader{R: r.Body, N: int64(n)}
	var src io.Reader = frame
	if header[0] == 1 {
		if !strings.EqualFold(r.Header.Get("Connect-Content-Encoding"), "gzip") {
			return invalid
		}
		gz, err := gzip.NewReader(frame)
		if err != nil {
			return invalid
		}
		defer gz.Close()
		src = io.LimitReader(gz, limit+1)
	}
	data, err := io.ReadAll(src)
	if err != nil || frame.N != 0 || len(data) > limit {
		return invalid
	}
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch media {
	case "application/connect+json":
		var req envd.StartRequest
		if json.Unmarshal(data, &req) != nil || req.Process == nil {
			return invalid
		}
		if mergeRolloutDefaults(req.Process, env) {
			data, err = json.Marshal(req)
		}
	case "application/connect+proto":
		data, err = prependRolloutDefaults(data, env)
	default:
		return invalid
	}
	if err != nil || len(data) > limit {
		return invalid
	}
	header[0] = 0
	binary.BigEndian.PutUint32(header[1:], uint32(len(data)))
	r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(header[:]), bytes.NewReader(data)))
	r.ContentLength, r.GetBody = int64(len(data)+5), nil
	return nil
}

// StartRequest.process (1) is a merged message. Prepending ProcessConfig.envs
// (3) leaves explicit values in the original request last, so they win. Scan
// the merged process for explicit keys before deciding how to handle startup.
func prependRolloutDefaults(data []byte, env map[string]string) ([]byte, error) {
	var clearEnv bool
	explicit := make(map[string]struct{}, 5)
	for b := data; len(b) > 0; {
		num, typ, n := protowire.ConsumeField(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		if num == 1 && typ == protowire.BytesType {
			_, _, tag := protowire.ConsumeTag(b)
			process, _ := protowire.ConsumeBytes(b[tag:])
			for len(process) > 0 {
				field, kind, size := protowire.ConsumeField(process)
				if size < 0 {
					return nil, protowire.ParseError(size)
				}
				switch {
				case field == 3 && kind == protowire.BytesType:
					_, _, tag := protowire.ConsumeTag(process)
					entry, _ := protowire.ConsumeBytes(process[tag:])
					switch key := string(rolloutProtoMapKey(entry)); key {
					case "BASH_ENV", "CELLGLEN_ROLLOUT_SEED", "CELLGLEN_FIXED_CLOCK_UNIX", "CELLGLEN_ROLLOUT_CLOCK_UNIX", rolloutBranchEnv:
						explicit[key] = struct{}{}
					}
				case field == 5 && kind == protowire.VarintType:
					_, _, tag := protowire.ConsumeTag(process)
					v, _ := protowire.ConsumeVarint(process[tag:])
					clearEnv = v != 0
				}
				process = process[size:]
			}
		}
		b = b[n:]
	}
	if clearEnv {
		return data, nil
	}
	var defaults []byte
	add := func(key, value string) {
		entry := protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), key)
		entry = protowire.AppendString(protowire.AppendTag(entry, 2, protowire.BytesType), value)
		defaults = protowire.AppendBytes(protowire.AppendTag(defaults, 3, protowire.BytesType), entry)
	}
	for k, v := range env {
		add(k, v)
	}
	skipStartup, maskBranch := rolloutStartupOverrides(env, func(key string) bool {
		_, ok := explicit[key]
		return ok
	})
	if skipStartup {
		add("BASH_ENV", "")
	}
	if maskBranch {
		add(rolloutBranchEnv, "")
	}
	out := make([]byte, 0, len(data)+len(defaults)+6)
	out = protowire.AppendBytes(protowire.AppendTag(out, 1, protowire.BytesType), defaults)
	return append(out, data...), nil
}

// Read only the key, using the last key field just as envd does. Keep the
// original entry bytes for envd to decode and validate.
func rolloutProtoMapKey(entry []byte) (key []byte) {
	for len(entry) != 0 {
		num, typ, n := protowire.ConsumeField(entry)
		if n < 0 {
			return nil
		}
		if num == 1 && typ == protowire.BytesType {
			_, _, tag := protowire.ConsumeTag(entry)
			key, _ = protowire.ConsumeBytes(entry[tag:])
		}
		entry = entry[n:]
	}
	return key
}
