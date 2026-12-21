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
)

// version is overridable at build time with -ldflags "-X main.version=...".
var version = envd.DefaultVersion

type cliOptions struct {
	port        int
	vsockPort   uint
	vsockOnly   bool
	isNotFC     bool
	cgroupRoot  string
	showVersion bool
	debug       bool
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
	return opts, nil
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	opts, err := parseArgs(args)
	if err != nil {
		return err
	}
	if opts.showVersion {
		_, err := fmt.Fprintln(stdout, version)
		return err
	}

	// Bind every requested socket before starting any background work.
	listeners, err := envd.OpenListeners(fmt.Sprintf(":%d", opts.port), uint32(opts.vsockPort), opts.vsockOnly)
	if err != nil {
		return err
	}

	srv := envd.NewServer(envd.Config{
		Version:    version,
		VsockPort:  uint32(opts.vsockPort),
		VsockOnly:  opts.vsockOnly,
		IsNotFC:    opts.isNotFC,
		CgroupRoot: opts.cgroupRoot,
		Debug:      opts.debug,
	})
	defer srv.Close()

	if opts.debug {
		logger := log.New(stderr, "cellglen-envd: ", log.LstdFlags)
		for _, ln := range listeners {
			logger.Printf("listening on %s (version=%s, isnotfc=%t)", ln.Addr().String(), version, opts.isNotFC)
		}
	}
	return srv.Serve(ctx, listeners...)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
