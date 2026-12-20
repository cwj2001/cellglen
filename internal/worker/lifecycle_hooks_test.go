package worker

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"
)

func TestLifecycleHookTimeout(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  time.Duration
		want time.Duration
	}{
		{"default", 0, 10 * time.Second},
		{"custom", 50 * time.Millisecond, 50 * time.Millisecond},
		{"maximum", 60 * time.Second, 60 * time.Second},
		{"negative", -1, 0},
		{"over maximum", 60*time.Second + 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := TemplateLifecycleHooks{Timeout: tc.set}
			if err := h.Validate(); (err != nil) != (tc.want == 0) {
				t.Fatalf("Validate() = %v for timeout %s", err, tc.set)
			}
			if tc.want != 0 && h.EffectiveTimeout() != tc.want {
				t.Fatalf("effective timeout = %s, want %s", h.EffectiveTimeout(), tc.want)
			}
		})
	}
}

func TestLifecycleHookArgv(t *testing.T) {
	maxArgs := slices.Repeat([]string{"/hook"}, MaxLifecycleHookArgs)
	maxArg := "/" + strings.Repeat("x", MaxLifecycleHookArgBytes-1)
	maxBytes := slices.Repeat([]string{maxArg}, MaxLifecycleHookArgvBytes/MaxLifecycleHookArgBytes)
	for _, tc := range []struct {
		name string
		argv []string
		ok   bool
	}{
		{"empty", nil, true},
		{"literal args", []string{"/bin/hook", "-c", "", "π\n$(cmd)"}, true},
		{"shell script", []string{"/bin/sh", "/opt/hook"}, true},
		{"max args", maxArgs, true},
		{"max bytes", maxBytes, true},
		{"empty path", []string{""}, false},
		{"relative", []string{"bin/hook"}, false},
		{"unclean", []string{"/opt/../bin/hook"}, false},
		{"newline", []string{"/bin/hook\n"}, false},
		{"carriage return", []string{"/bin/\rhook"}, false},
		{"nul path", []string{"/bin/hook\x00"}, false},
		{"nul argument", []string{"/hook", "a\x00b"}, false},
		{"invalid UTF-8", []string{"/hook", "\xff"}, false},
		{"too many args", append(maxArgs, "x"), false},
		{"long argument", []string{"/hook", strings.Repeat("é", MaxLifecycleHookArgBytes/2) + "x"}, false},
		{"total bytes", append(maxBytes, "x"), false},
		{"sh", []string{"/bin/sh", "-c", "true"}, false},
		{"bash", []string{"/usr/bin/bash", "-lc", "true"}, false},
		{"dash", []string{"/bin/dash", "-e", "-c", "true"}, false},
		{"zsh", []string{"/bin/zsh", "-c", "true"}, false},
		{"ash", []string{"/bin/ash", "-c", "true"}, false},
		{"busybox", []string{"/bin/busybox", "sh", "-c", "true"}, false},
		{"env", []string{"/usr/bin/env", "hook"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, h := range []TemplateLifecycleHooks{{BeforeSnapshot: tc.argv}, {AfterRestore: tc.argv}} {
				if err := h.Validate(); (err == nil) != tc.ok {
					t.Fatalf("Validate() = %v, want valid=%t (before snapshot=%t)", err, tc.ok, h.BeforeSnapshot != nil)
				}
			}
		})
	}
}

func TestLifecycleHookNoExecution(t *testing.T) {
	before := TemplateLifecycleHooks{BeforeSnapshot: []string{"/save"}}
	after := TemplateLifecycleHooks{AfterRestore: []string{"/restore"}}
	invalid := TemplateLifecycleHooks{BeforeSnapshot: []string{"/save"}, AfterRestore: []string{"relative"}}
	for _, tc := range []struct {
		name    string
		stage   LifecycleStage
		hooks   TemplateLifecycleHooks
		nilExec bool
		skip    bool
	}{
		{"no snapshot hook", LifecycleStageBeforeSnapshot, after, false, true},
		{"no restore hook", LifecycleStageAfterRestore, before, false, true},
		{"unknown stage", "unknown", before, false, false},
		{"nil executor", LifecycleStageBeforeSnapshot, before, true, false},
		{"invalid other stage", LifecycleStageBeforeSnapshot, invalid, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec := func(context.Context, []string, io.Writer, io.Writer) (int, error) {
				t.Fatal("unexpected hook execution")
				return 0, nil
			}
			if tc.nilExec {
				exec = nil
			}
			got, err := RunLifecycleHook(t.Context(), exec, tc.stage, tc.hooks)
			if (err == nil) != tc.skip || got.Skipped != tc.skip || got.Stage != tc.stage {
				t.Fatalf("result = %+v, err = %v, want skipped=%t", got, err, tc.skip)
			}
		})
	}
}

func TestLifecycleHookRun(t *testing.T) {
	execErr := errors.New("guest unavailable")
	for _, tc := range []struct {
		name    string
		stage   LifecycleStage
		path    string
		code    int
		execErr error
		wantErr error
	}{
		{"snapshot", LifecycleStageBeforeSnapshot, "/save", 0, nil, nil},
		{"restore", LifecycleStageAfterRestore, "/restore", 0, nil, nil},
		{"non-zero exit", LifecycleStageBeforeSnapshot, "/save", 23, nil, ErrLifecycleHookFailed},
		{"exec failure", LifecycleStageAfterRestore, "/restore", -1, execErr, execErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := TemplateLifecycleHooks{BeforeSnapshot: []string{"/save", "a b"}, AfterRestore: []string{"/restore", "a b"}}
			want := []string{tc.path, "a b"}
			exec := func(_ context.Context, argv []string, stdout, stderr io.Writer) (int, error) {
				if !slices.Equal(argv, want) {
					t.Fatalf("exec argv = %q, want %q", argv, want)
				}
				argv[0] = "changed by executor"
				io.WriteString(stdout, "out")
				io.WriteString(stderr, "err")
				return tc.code, tc.execErr
			}
			got, err := RunLifecycleHook(t.Context(), exec, tc.stage, h)
			if !errors.Is(err, tc.wantErr) || got.ExitCode != tc.code || got.Skipped || got.Stage != tc.stage {
				t.Fatalf("result = %+v, err = %v, want code %d and error %v", got, err, tc.code, tc.wantErr)
			}
			if got.TruncatedOutput != "outerr" || got.Truncated || !slices.Equal(got.Argv, want) {
				t.Fatalf("unexpected diagnostics: %+v", got)
			}
			got.Argv[0] = "changed by caller"
			if h.BeforeSnapshot[0] != "/save" || h.AfterRestore[0] != "/restore" {
				t.Fatal("executor or result aliases the configured argv")
			}
		})
	}
}

func TestLifecycleHookOutput(t *testing.T) {
	full := strings.Repeat("x", MaxLifecycleHookOutput)
	prefix := full[:len(full)-1]
	for _, tc := range []struct {
		name      string
		out, err  string
		want      string
		truncated bool
	}{
		{"exact fit", full, "", full, false},
		{"overflow", full + "tail", "more", full, true},
		{"split rune", "\xe2", "\x82\xac", "€", false},
		{"cut rune", prefix, "€", prefix, true},
		{"invalid bytes", "one\xff", "two", "onetwo", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec := func(_ context.Context, _ []string, stdout, stderr io.Writer) (int, error) {
				for _, part := range []struct {
					w io.Writer
					s string
				}{{stdout, tc.out}, {stderr, tc.err}} {
					if n, err := io.WriteString(part.w, part.s); err != nil || n != len(part.s) {
						t.Fatalf("wrote %d of %d bytes: %v", n, len(part.s), err)
					}
				}
				return 0, nil
			}
			h := TemplateLifecycleHooks{BeforeSnapshot: []string{"/save"}}
			got, err := RunLifecycleHook(t.Context(), exec, LifecycleStageBeforeSnapshot, h)
			if err != nil || got.Truncated != tc.truncated || got.TruncatedOutput != tc.want || !utf8.ValidString(got.TruncatedOutput) {
				t.Fatalf("output length = %d, truncated = %t, err = %v", len(got.TruncatedOutput), got.Truncated, err)
			}
		})
	}
}

func TestLifecycleHookConcurrentOutput(t *testing.T) {
	a := strings.Repeat("a", MaxLifecycleHookOutput/2+1)
	b := strings.Repeat("b", MaxLifecycleHookOutput/2+1)
	exec := func(_ context.Context, _ []string, stdout, stderr io.Writer) (int, error) {
		var wg sync.WaitGroup
		write := func(w io.Writer, s string) {
			if n, err := io.WriteString(w, s); err != nil || n != len(s) {
				t.Errorf("wrote %d of %d bytes: %v", n, len(s), err)
			}
		}
		wg.Go(func() { write(stdout, a) })
		wg.Go(func() { write(stderr, b) })
		wg.Wait()
		return 0, nil
	}
	h := TemplateLifecycleHooks{AfterRestore: []string{"/restore"}}
	got, err := RunLifecycleHook(t.Context(), exec, LifecycleStageAfterRestore, h)
	out := got.TruncatedOutput
	if err != nil || !got.Truncated || (out != (a + b)[:MaxLifecycleHookOutput] && out != (b + a)[:MaxLifecycleHookOutput]) {
		t.Fatalf("concurrent output length = %d, truncated = %t, err = %v", len(out), got.Truncated, err)
	}
}

func TestLifecycleHookCancellation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		timeout time.Duration
		elapsed time.Duration
		wantErr error
	}{
		{"default timeout", 0, 10 * time.Second, context.DeadlineExceeded},
		{"hook timeout", 50 * time.Millisecond, 50 * time.Millisecond, context.DeadlineExceeded},
		{"parent canceled", time.Second, 5 * time.Millisecond, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				parent, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tc.wantErr == context.Canceled {
					time.AfterFunc(tc.elapsed, cancel)
				}
				exec := func(ctx context.Context, _ []string, stdout, _ io.Writer) (int, error) {
					io.WriteString(stdout, "started")
					<-ctx.Done()
					return -1, errors.New("executor stopped")
				}
				h := TemplateLifecycleHooks{BeforeSnapshot: []string{"/save"}, Timeout: tc.timeout}
				got, err := RunLifecycleHook(parent, exec, LifecycleStageBeforeSnapshot, h)
				if !errors.Is(err, tc.wantErr) || got.Duration != tc.elapsed || got.TruncatedOutput != "started" {
					t.Fatalf("result = %+v, err = %v, want %v after %s", got, err, tc.wantErr, tc.elapsed)
				}
				if tc.wantErr == context.DeadlineExceeded && !strings.Contains(err.Error(), "timeout") {
					t.Fatalf("missing timeout description: %v", err)
				}
			})
		})
	}
}
