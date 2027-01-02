// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

// cellglen-envd is CellGlen's native pure-Go guest daemon implementing the open
// E2B guest wire protocol (HTTP REST + ConnectRPC) and CellGlen lifecycle contracts.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/cwj2001/cellglen/internal/envd"
	"github.com/cwj2001/cellglen/internal/guestinit"
)

// version is overridable at build time with -ldflags "-X main.version=...".
var version = envd.DefaultVersion

type cliOptions struct {
	port            int
	vsockPort       uint
	vsockOnly       bool
	isNotFC         bool
	cgroupRoot      string
	workloadPidsMax int
	showVersion     bool
	debug           bool
}

func parseArgs(args []string) (cliOptions, error) {
	var opts cliOptions
	fs := flag.NewFlagSet("cellglen-envd", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.IntVar(&opts.port, "port", 49983, "TCP port to listen on")
	fs.Func("vsock-port", "AF_VSOCK port to listen on (disabled by default)", func(value string) error {
		port, err := strconv.ParseUint(value, 0, 32)
		if err != nil || port == 0 || port == uint64(envd.VsockPortAny) {
			return envd.ErrInvalidVsockPort
		}
		opts.vsockPort = uint(port)
		return nil
	})
	fs.BoolVar(&opts.vsockOnly, "vsock-only", false, "Listen only on AF_VSOCK, without TCP")
	fs.BoolVar(&opts.isNotFC, "isnotfc", false, "Run in standalone/native mode without cloud MMDS")
	fs.StringVar(&opts.cgroupRoot, "cgroup-root", "/sys/fs/cgroup", "Cgroup v2 mount root")
	fs.IntVar(&opts.workloadPidsMax, "workload-pids-max", 0, "Cap guest workload PIDs (0 uses the automatic budget)")
	fs.BoolVar(&opts.showVersion, "version", false, "Print version and exit")
	fs.BoolVar(&opts.debug, "debug", false, "Enable debug logging")
	if err := fs.Parse(args); err != nil {
		return opts, err
	}
	if fs.NArg() != 0 {
		return opts, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if opts.port < 0 || opts.port > 65535 {
		return opts, fmt.Errorf("invalid port: %d", opts.port)
	}
	if opts.vsockOnly && opts.vsockPort == 0 {
		return opts, errors.New("-vsock-only requires -vsock-port")
	}
	if err := envd.ValidateWorkloadPidsMax(opts.workloadPidsMax); err != nil {
		return opts, fmt.Errorf("-workload-pids-max: %w", err)
	}
	return opts, nil
}

func run(ctx context.Context, argv []string, stdout, stderr io.Writer) error {
	if len(argv) == 0 {
		return errors.New("missing program name in argv")
	}
	opts, err := parseArgs(argv[1:])
	if err != nil {
		return err
	}
	if opts.showVersion {
		_, err := fmt.Fprintln(stdout, version)
		return err
	}

	cfg := envd.Config{
		Version:         version,
		VsockPort:       uint32(opts.vsockPort),
		VsockOnly:       opts.vsockOnly,
		IsNotFC:         opts.isNotFC,
		CgroupRoot:      opts.cgroupRoot,
		WorkloadPidsMax: opts.workloadPidsMax,
		Debug:           opts.debug,
		NetworkIPRunner: guestinit.RunGuestIP,
	}
	initMode := guestinit.IsInit(os.Getpid(), argv[0])
	if initMode {
		if err := guestinit.Boot(); err != nil {
			return err
		}
		root, err := os.OpenRoot("/")
		if err != nil {
			return err
		}
		spec, err := guestinit.Defaults(root, os.Environ())
		root.Close()
		if err != nil {
			return fmt.Errorf("guest image defaults: %w", err)
		}
		cfg.DefaultUser, cfg.DefaultWorkdir, cfg.DefaultEnvs = spec.User, spec.WorkingDir, spec.Env
		cfg.IsNotFC = true // Match init.sh: no dependency on cloud MMDS.
	}

	// Bind every requested socket before starting any background work.
	listeners, err := envd.OpenListeners(fmt.Sprintf(":%d", opts.port), cfg.VsockPort, cfg.VsockOnly)
	if err != nil {
		return err
	}
	if initMode && cfg.VsockPort == 0 {
		// The device can be present without a usable AF_VSOCK transport.
		if _, err := os.Stat("/dev/vsock"); err == nil {
			ln, available, err := envd.TryListenVsock(envd.DefaultVsockPort)
			if err != nil {
				for _, bound := range listeners {
					bound.Close()
				}
				return err
			}
			if available {
				listeners = append(listeners, ln)
				cfg.VsockPort = envd.DefaultVsockPort
			}
		}
	}

	// Hand off in-process. envd remains PID 1 and its spawn-aware reaper
	// never races a second wait loop for managed child exit statuses.
	srv := envd.NewServer(cfg)
	defer srv.Close()
	if os.Getpid() == 1 {
		if err := srv.ConfigureWorkloadCgroupProtection(); err != nil {
			for _, ln := range listeners {
				ln.Close()
			}
			return fmt.Errorf("configure guest workload cgroups: %w", err)
		}
	}

	if opts.debug {
		logger := log.New(stderr, "cellglen-envd: ", log.LstdFlags)
		for _, ln := range listeners {
			logger.Printf("listening on %s (version=%s, isnotfc=%t)", ln.Addr().String(), version, cfg.IsNotFC)
		}
	}
	return srv.Serve(ctx, listeners...)
}

func daemonContext(pid int) (context.Context, context.CancelFunc) {
	ctx := context.Background()
	if pid == 1 {
		// Catch and discard rather than using SIG_IGN, which would be
		// inherited by workloads across exec. Notify never blocks on sends.
		discard := make(chan os.Signal, 1)
		signal.Notify(discard, syscall.SIGTERM, syscall.SIGINT)
		return ctx, func() { signal.Stop(discard) }
	}
	return signal.NotifyContext(ctx, syscall.SIGTERM, syscall.SIGINT)
}

func runMain(argv []string, stdout, stderr io.Writer) int {
	ctx, stop := daemonContext(os.Getpid())
	defer stop()

	err := run(ctx, argv, stdout, stderr)
	guestinit.PowerOff(err)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(runMain(os.Args, os.Stdout, os.Stderr))
}
