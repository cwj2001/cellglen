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
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/cwj2001/cellglen/internal/envd"
)

// version is overridable at build time with -ldflags "-X main.version=...".
var version = envd.DefaultVersion

type cliOptions struct {
	port        int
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

	// Listen-first: bind the TCP socket before starting any background work so
	// /health answers immediately on microVM boot with zero startup race.
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", opts.port))
	if err != nil {
		return fmt.Errorf("listen on :%d: %w", opts.port, err)
	}
	defer ln.Close()

	srv := envd.NewServer(envd.Config{
		Version:    version,
		IsNotFC:    opts.isNotFC,
		CgroupRoot: opts.cgroupRoot,
		Debug:      opts.debug,
	})
	defer srv.Close()

	h2s := &http2.Server{}
	httpServer := &http.Server{
		Handler:           h2c.NewHandler(srv.Handler(), h2s),
		ReadHeaderTimeout: 30 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if err := httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	if opts.debug {
		log.New(stderr, "cellglen-envd: ", log.LstdFlags).Printf("listening on %s (version=%s, isnotfc=%t)", ln.Addr().String(), version, opts.isNotFC)
	}

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutCtx)
		srv.Close()
		return <-errCh
	case err := <-errCh:
		return err
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
