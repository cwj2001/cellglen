package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/envd"
	"golang.org/x/sys/unix"
)

const shellIOChunk = 32 << 10 // envd accepts at most 64 KiB per input POST.

type shellConnection struct {
	client *http.Client
	p      profile
	h      handle
	user   string
	query  string
}

type shellHTTPStatus int

func (s shellHTTPStatus) Error() string { return fmt.Sprintf("HTTP %d", s) }

func shellFailure(diag io.Writer, code string, err error, exit int) int {
	var status shellHTTPStatus
	var hint string
	if errors.As(err, &status) {
		hint, exit = status.Error(), refusal(int(status))
	}
	_ = writeDiagError(diag, code, hint)
	return exit
}

func (s *shellConnection) request(ctx context.Context, method, path, contentType string, body []byte) (*http.Response, error) {
	d := dataCommand{method: method, path: path, user: s.user, contentType: contentType, body: body, contentLength: int64(len(body))}
	if method == http.MethodDelete {
		d.requestBody = http.NoBody
	}
	return dataRequest(ctx, s.client, s.p, s.h, d)
}

func (s *shellConnection) timeout() time.Duration {
	if s.p.Timeout > 0 {
		return time.Duration(s.p.Timeout) * time.Second
	}
	return 30 * time.Second
}

func (s *shellConnection) create(ctx context.Context, size envd.PTYSize) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout())
	defer cancel()
	body, err := json.Marshal(size)
	if err != nil {
		return "", err
	}
	resp, err := s.request(ctx, http.MethodPost, "/pty", "application/json", body)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return "", shellHTTPStatus(resp.StatusCode)
	}
	var created struct {
		ID string `json:"shell_id"`
	}
	const maxShellResponse = 1024
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxShellResponse+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxShellResponse || json.Unmarshal(b, &created) != nil || !identifier(created.ID) {
		return "", errInput
	}
	return created.ID, nil
}

func (s *shellConnection) post(ctx context.Context, path, contentType string, body []byte) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout())
	defer cancel()
	resp, err := s.request(ctx, http.MethodPost, path+s.query, contentType, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return shellHTTPStatus(resp.StatusCode)
	}
	return nil
}

func (s *shellConnection) remove(ctx context.Context) error {
	// Even an interrupted caller must give DELETE a short opportunity to
	// reclaim the guest process. The attachment has already been closed.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), min(s.timeout(), 5*time.Second))
	defer cancel()
	resp, err := s.request(ctx, http.MethodDelete, "/pty"+s.query, "", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotFound {
		return shellHTTPStatus(resp.StatusCode)
	}
	return nil
}

func runShell(ctx context.Context, a []string, p profile, input io.Reader, out, diag io.Writer) (exit int) {
	invalid := func(hint string) int {
		_ = writeDiagError(diag, "invalid_arguments", hint)
		return 2
	}
	if len(a) < 3 || !identifier(a[2]) {
		return invalid("usage: cellglen sandbox shell ID [--handle FILE] [--user USER] [--detach]")
	}
	sid := a[2]
	f := flags("sandbox shell")
	handleFile := f.String("handle", "", "")
	user := f.String("user", "user", "")
	detach := f.Bool("detach", false, "")
	if err := f.Parse(a[3:]); err != nil {
		return invalid(errorHint(flagParseHint(err)))
	}
	if f.NArg() != 0 || *user == "" || len(*user) > 128 || strings.ContainsAny(*user, ":\x00\r\n") {
		return invalid("invalid --user or unexpected positional arguments")
	}
	if *handleFile == "" {
		explicit := false
		f.Visit(func(fl *flag.Flag) { explicit = explicit || fl.Name == "handle" })
		if explicit {
			return invalid("--handle must not be empty")
		}
	}
	if ctx.Err() != nil {
		return shellFailure(diag, "interrupted_before_dispatch", nil, 130)
	}
	handlePath, cached, err := resolveDataHandlePath(*handleFile, sid)
	var h handle
	if err == nil {
		h, err = loadHandle(handlePath, p, sid)
	}
	if err != nil {
		hint := errorHint(err)
		if cached {
			hint = fmt.Sprintf("no valid cached handle for sandbox %s; run 'cellglen sandbox connect %s' or pass --handle FILE", sid, sid)
		}
		_ = writeDiagError(diag, "invalid_or_foreign_handle", hint)
		return 2
	}
	client, _, err := newClient(p, "data")
	if err != nil {
		_ = writeDiagError(diag, "invalid_trust", errorHint(err))
		return 2
	}
	defer closeClient(client)

	size := envd.PTYSize{Cols: 80, Rows: 24}
	var tty *shellTerminal
	var resized chan os.Signal
	if file, ok := input.(*os.File); ok {
		tty, err = inspectShellTerminal(file)
		if err != nil {
			return shellFailure(diag, "terminal_unavailable", err, 1)
		}
		if tty != nil {
			if !*detach {
				resized = make(chan os.Signal, 1)
				signal.Notify(resized, unix.SIGWINCH)
				defer signal.Stop(resized)
			}
			if current := tty.size(); current.Cols != 0 && current.Rows != 0 {
				size = current
			}
		}
	} else if !*detach && !supportsShellInput(input) {
		return invalid("stdin must be a file or a cancellable or in-memory reader")
	}

	s := shellConnection{client: client, p: p, h: h, user: *user}
	id, err := s.create(ctx, size)
	if err != nil {
		if ctx.Err() != nil {
			return shellFailure(diag, "shell_create_interrupted", nil, 130)
		}
		return shellFailure(diag, "shell_create_failed", err, 8)
	}
	s.query = "?shell_id=" + url.QueryEscape(id)
	keep := false
	defer func() {
		if !keep {
			if err := s.remove(ctx); err != nil {
				_ = writeDiagError(diag, "shell_cleanup_failed", "shell ID: "+id)
				if exit == 0 {
					exit = 8
				}
			}
		}
	}()
	if *detach {
		if _, err := fmt.Fprintln(out, id); err != nil {
			return shellFailure(diag, "output_failed", err, 1)
		}
		keep = true
		return 0
	}
	return s.attach(ctx, input, out, diag, tty, resized, size)
}

type shellPumpError struct {
	code string
	err  error
}

func (e *shellPumpError) Error() string { return e.code }

func (s *shellConnection) attach(parent context.Context, input io.Reader, out, diag io.Writer, tty *shellTerminal, resized <-chan os.Signal, size envd.PTYSize) (exit int) {
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	resp, err := s.request(ctx, http.MethodGet, "/pty/attach"+s.query+"&replay=true", "", nil)
	if err != nil {
		if parent.Err() != nil {
			return shellFailure(diag, "shell_interrupted", nil, 130)
		}
		return shellFailure(diag, "shell_attach_failed", err, 8)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return shellFailure(diag, "shell_attach_failed", shellHTTPStatus(resp.StatusCode), 8)
	}
	if tty != nil {
		if err := tty.makeRaw(); err != nil {
			return shellFailure(diag, "terminal_setup_failed", err, 1)
		}
		defer func() {
			if err := tty.restore(); err != nil {
				_ = writeDiagError(diag, "terminal_restore_failed", "run 'stty sane' to reset the terminal")
				if exit == 0 {
					exit = 1
				}
			}
		}()
	}

	var wg sync.WaitGroup
	if input != nil {
		wg.Go(func() {
			err := pumpShellInput(ctx, input, func(data []byte) error {
				return s.post(ctx, "/pty/input", "application/octet-stream", data)
			})
			if err != nil {
				cancel(&shellPumpError{"shell_input_failed", err})
			}
		})
	}
	if resized != nil {
		wg.Go(func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-resized:
					next := tty.size()
					if next.Cols == 0 || next.Rows == 0 || next == size {
						continue
					}
					body, err := json.Marshal(next)
					if err == nil {
						err = s.post(ctx, "/pty/resize", "application/json", body)
					}
					if err != nil {
						cancel(&shellPumpError{"shell_resize_failed", err})
						return
					}
					size = next
				}
			}
		})
	}
	_, streamErr := io.Copy(out, resp.Body)
	cancel(nil) // Stop stdin reads and in-flight POSTs before tearing down the shell.
	wg.Wait()
	if cause, ok := context.Cause(ctx).(*shellPumpError); ok {
		return shellFailure(diag, cause.code, cause.err, 8)
	}
	if parent.Err() != nil {
		return shellFailure(diag, "shell_interrupted", nil, 130)
	}
	if streamErr != nil {
		return shellFailure(diag, "shell_stream_failed", streamErr, 8)
	}
	return 0
}

type shellContextReader interface {
	ReadContext(context.Context, []byte) (int, error)
}

func supportsShellInput(input io.Reader) bool {
	switch input.(type) {
	case nil, *bytes.Reader, *bytes.Buffer, *strings.Reader, *io.PipeReader, shellContextReader:
		return true
	}
	return false
}

func pumpShellInput(ctx context.Context, input io.Reader, send func([]byte) error) error {
	if file, ok := input.(*os.File); ok {
		return pumpShellFileInput(ctx, file, send)
	}
	if pipe, ok := input.(*io.PipeReader); ok {
		stop := context.AfterFunc(ctx, func() { _ = pipe.CloseWithError(ctx.Err()) })
		defer stop()
	}
	read := input.Read
	if r, ok := input.(shellContextReader); ok {
		read = func(p []byte) (int, error) { return r.ReadContext(ctx, p) }
	}
	return forwardShellInput(ctx, read, send)
}

func forwardShellInput(ctx context.Context, read func([]byte) (int, error), send func([]byte) error) error {
	var buf [shellIOChunk]byte
	for ctx.Err() == nil {
		n, err := read(buf[:])
		if ctx.Err() != nil {
			return nil
		}
		if n > 0 {
			if err := send(buf[:n]); err != nil {
				return err
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
	return nil
}
