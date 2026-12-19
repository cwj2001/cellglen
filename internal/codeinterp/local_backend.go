package codeinterp

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
)

// LocalBackend is for trusted local use and tests. It provides no VM isolation.
type LocalBackend struct {
	WorkDir string
}

type localProcess struct {
	lineStream
	stdin io.WriteCloser
	stop  func() error
}

func (b LocalBackend) Start(ctx context.Context, spec StartSpec) (KernelProcess, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(b.WorkDir, "cellglen-kernel-*")
	if err != nil {
		return nil, err
	}
	started := false
	defer func() {
		if !started {
			os.RemoveAll(dir)
		}
	}()
	path, err := filepath.Abs(filepath.Join(dir, "kernel.py"))
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(KernelScript), 0600); err != nil {
		return nil, err
	}
	cmd := exec.Command("python3", "-u", path)
	cmd.Dir = spec.Cwd
	if cmd.Dir == "" {
		cmd.Dir = b.WorkDir
		if cmd.Dir == "" {
			cmd.Dir = dir
		}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		stdin.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	started = true
	life, cancel := context.WithCancel(context.Background())
	p := &localProcess{lineStream: newLineStream(), stdin: stdin}
	p.stop = sync.OnceValue(func() error {
		cancel()
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		stdin.Close()
		stdout.Close()
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return err
	})
	go func() {
		defer close(p.done)
		p.scan(life, stdout)
		// Also stop descendants on unexpected EOF, before Wait releases the PID.
		p.stop()
		_ = cmd.Wait()
		os.RemoveAll(dir)
	}()
	return p, nil
}

func (p *localProcess) SendLine(ctx context.Context, line []byte) error {
	stop := context.AfterFunc(ctx, func() { p.stdin.Close() })
	defer stop()
	_, err := p.stdin.Write(append(line, '\n'))
	return err
}

func (p *localProcess) Kill(context.Context) error { return p.Close() }

func (p *localProcess) Close() error {
	err := p.stop()
	<-p.done
	return err
}
