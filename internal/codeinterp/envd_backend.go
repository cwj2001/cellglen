package codeinterp

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

const uploadedKernel = "/tmp/.cellglen-codeinterp/kernel.py"

type TargetResolver func(ctx context.Context, sandboxID, token string) (url.URL, http.RoundTripper, error)

type EnvdBackend struct {
	Resolve TargetResolver
	User    string
}

// Retain the owner-pinned transport for this process, including teardown. Never
// resolve a PID against a replacement sandbox, or follow an HTTP redirect.
type envdTarget struct {
	base            url.URL
	transport       http.RoundTripper
	id, token, user string
}

func (t *envdTarget) post(ctx context.Context, path, contentType string, body io.Reader) (*http.Response, error) {
	u := t.base
	u.Path = strings.TrimRight(u.Path, "/") + path
	if path == "/files" {
		u.RawQuery = url.Values{"path": {uploadedKernel}, "username": {t.user}}.Encode()
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), body)
	if err != nil {
		return nil, err
	}
	r.Header.Set("E2b-Sandbox-Id", t.id)
	r.Header.Set("E2b-Sandbox-Port", strconv.Itoa(core.EnvdPort))
	r.Header.Set("X-Access-Token", t.token)
	r.SetBasicAuth(t.user, "")
	r.Header.Set("Connect-Protocol-Version", "1")
	r.Header.Set("Content-Type", contentType)
	return t.transport.RoundTrip(r)
}

func (t *envdTarget) unary(ctx context.Context, path, contentType string, body io.Reader) error {
	resp, err := t.post(ctx, path, contentType, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return errEnvdNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("envd %s: HTTP %d", path, resp.StatusCode)
	}
	_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return err
}

var errEnvdNotFound = errors.New("envd resource not found")

func (b EnvdBackend) Start(ctx context.Context, spec StartSpec) (KernelProcess, error) {
	if b.Resolve == nil {
		return nil, ErrKernelUnavailable
	}
	s := spec.Sandbox
	base, rt, err := b.Resolve(ctx, s.ID, s.AccessToken)
	if err != nil {
		return nil, err
	}
	if b.User == "" {
		b.User = "user"
	}
	target := envdTarget{base: base, transport: rt, id: s.ID, token: s.AccessToken, user: b.User}
	cmd, args := PreinstalledEntrypoint, []string{}
	stat := strings.NewReader(`{"path":"` + PreinstalledEntrypoint + `"}`)
	err = target.unary(ctx, "/filesystem.Filesystem/Stat", "application/json", stat)
	if errors.Is(err, errEnvdNotFound) {
		err = target.unary(ctx, "/files", "application/octet-stream", strings.NewReader(KernelScript))
		cmd, args = "python3", []string{"-u", uploadedKernel}
	}
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]any{
		"process": map[string]any{"cmd": cmd, "args": args, "cwd": spec.Cwd,
			"envs": map[string]string{"PYTHONUNBUFFERED": "1", "PYTHONDONTWRITEBYTECODE": "1"}},
		"stdin": true,
	})
	if err != nil {
		return nil, err
	}
	var header [5]byte
	binary.BigEndian.PutUint32(header[1:], uint32(len(body)))
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// envd deliberately keeps a started process alive on HTTP disconnect.
	// Finish collecting its PID even if the initiating request goes away, then
	// explicitly kill it. The stream itself outlives the startup deadline.
	life, cancel := context.WithCancel(context.Background())
	timer := time.AfterFunc(startTimeout, cancel)
	defer timer.Stop()
	// A stalled peer must not make cancellation wait the full startup timeout.
	stopAbort := context.AfterFunc(ctx, func() { time.AfterFunc(500*time.Millisecond, cancel) })
	defer stopAbort()
	resp, err := target.post(life, "/process.Process/Start", "application/connect+json", io.MultiReader(bytes.NewReader(header[:]), bytes.NewReader(body)))
	if err != nil {
		cancel()
		return nil, err
	}
	stream := &connectStdout{body: resp.Body}
	var event processEvent
	if resp.StatusCode != http.StatusOK || stream.next(&event) != nil || event.Start == nil || event.Start.PID == 0 {
		cancel()
		resp.Body.Close()
		return nil, ErrKernelUnavailable
	}
	timer.Stop()
	stopAbort()
	p := &envdProcess{lineStream: newLineStream(), target: target, cancel: cancel, stream: stream, pid: event.Start.PID}
	go func() {
		defer close(p.done)
		defer cancel()
		defer resp.Body.Close()
		p.scan(life, stream)
	}()
	if err := ctx.Err(); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

type processEvent struct {
	Start *struct {
		PID uint32 `json:"pid"`
	} `json:"start"`
	Data *struct {
		Stdout []byte `json:"stdout"`
	} `json:"data"`
	End *struct{} `json:"end"`
}

// connectStdout presents arbitrarily fragmented Connect data events as a pipe.
type connectStdout struct {
	body    io.Reader
	pending []byte
	ended   atomic.Bool
}

func (s *connectStdout) next(event *processEvent) error {
	var header [5]byte
	if _, err := io.ReadFull(s.body, header[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(header[1:])
	if header[0] != 0 || n > 1<<20 { // end-stream trailer, unsupported flags or oversized envelope
		return io.EOF
	}
	frame := make([]byte, n)
	if _, err := io.ReadFull(s.body, frame); err != nil {
		return err
	}
	return json.Unmarshal(frame, &struct {
		Event *processEvent `json:"event"`
	}{event})
}

func (s *connectStdout) Read(dst []byte) (int, error) {
	for len(s.pending) == 0 {
		var event processEvent
		if err := s.next(&event); err != nil {
			return 0, err
		}
		if event.End != nil {
			s.ended.Store(true)
			return 0, io.EOF
		}
		if event.Data != nil {
			s.pending = event.Data.Stdout
		}
	}
	n := copy(dst, s.pending)
	s.pending = s.pending[n:]
	return n, nil
}

type envdProcess struct {
	lineStream
	target  envdTarget
	stream  *connectStdout
	pid     uint32
	cancel  context.CancelFunc
	stop    sync.Once
	killErr error
}

func (p *envdProcess) rpc(ctx context.Context, method string, fields map[string]any) error {
	fields["process"] = map[string]uint32{"pid": p.pid}
	body, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	return p.target.unary(ctx, "/process.Process/"+method, "application/json", bytes.NewReader(body))
}

func (p *envdProcess) SendLine(ctx context.Context, line []byte) error {
	line = append(line, '\n')
	for len(line) > 0 {
		n := min(len(line), 32<<10)
		// encoding/json encodes []byte as the base64 Connect bytes field.
		if err := p.rpc(ctx, "SendInput", map[string]any{"input": map[string][]byte{"stdin": line[:n]}}); err != nil {
			return err
		}
		line = line[n:]
	}
	return nil
}

func (p *envdProcess) Kill(ctx context.Context) error {
	p.stop.Do(func() {
		if !p.stream.ended.Load() {
			ctx, cancel := context.WithTimeout(ctx, killTimeout)
			defer cancel()
			err := p.rpc(ctx, "SendSignal", map[string]any{"signal": "SIGNAL_SIGKILL"})
			if !errors.Is(err, errEnvdNotFound) {
				p.killErr = err
			}
			_ = p.rpc(ctx, "CloseStdin", map[string]any{})
		}
		p.cancel()
		<-p.done
	})
	return p.killErr
}

func (p *envdProcess) Close() error { return p.Kill(context.Background()) }
