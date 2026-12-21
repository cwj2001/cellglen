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

// A restored envd retains its original /init defaults. Supply the branch's
// defaults to subsequent Start calls too, including direct non-shell commands.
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
		if !req.Process.ClearEnv {
			if req.Process.Envs == nil {
				req.Process.Envs = make(map[string]string, len(env))
			}
			for k, v := range env {
				if _, set := req.Process.Envs[k]; !set {
					req.Process.Envs[k] = v
				}
			}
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
// (3) leaves explicit values in the original request last, so they win.
func prependRolloutDefaults(data []byte, env map[string]string) ([]byte, error) {
	var clearEnv bool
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
				if field == 5 && kind == protowire.VarintType {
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
	for k, v := range env {
		entry := protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), k)
		entry = protowire.AppendString(protowire.AppendTag(entry, 2, protowire.BytesType), v)
		defaults = protowire.AppendBytes(protowire.AppendTag(defaults, 3, protowire.BytesType), entry)
	}
	out := make([]byte, 0, len(data)+len(defaults)+6)
	out = protowire.AppendBytes(protowire.AppendTag(out, 1, protowire.BytesType), defaults)
	return append(out, data...), nil
}
