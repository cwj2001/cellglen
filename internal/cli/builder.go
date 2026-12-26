package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net"
	"os"

	"github.com/cwj2001/cellglen/internal/templatebuild"
)

const builderHelp = `Usage: cellglen builder serve --config PATH

Run a Firecracker template builder for mTLS-authenticated controllers.
`

func runBuilder(ctx context.Context, args []string, out, diag io.Writer) int {
	if len(args) == 0 || isHelpToken(args[0]) {
		return writeHelp(out, builderHelp)
	}
	if args[0] != "serve" {
		_ = writeDiagError(diag, "unsupported_command", "unknown builder command (supported: serve)")
		return 7
	}
	fs := flags("builder serve")
	path := fs.String("config", "", "builder daemon configuration file")
	if err := fs.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		return writeHelp(out, builderHelp)
	} else if err != nil || fs.NArg() != 0 || *path == "" {
		_ = writeDiagError(diag, "invalid_arguments", "run 'cellglen builder serve --help'")
		return 2
	}
	log := slog.New(slog.NewJSONHandler(diag, nil))
	if err := serveBuilder(ctx, *path); err != nil {
		log.Error("template builder stopped", "error", err)
		return 1
	}
	return 0
}

func serveBuilder(ctx context.Context, path string) error {
	config, err := readBuilderDaemonConfig(path)
	if err != nil {
		return err
	}
	builder, err := templatebuild.NewBuilderServer(config)
	if err != nil {
		return err
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", config.Listen)
	if err != nil {
		return errors.Join(err, builder.Close())
	}
	return builder.Serve(ctx, listener)
}

func readBuilderDaemonConfig(path string) (templatebuild.BuilderDaemonConfig, error) {
	var config templatebuild.BuilderDaemonConfig
	f, err := os.Open(path)
	if err != nil {
		return config, errors.New("cannot open builder configuration")
	}
	defer f.Close()
	limited := &io.LimitedReader{R: f, N: 1<<20 + 1}
	d := json.NewDecoder(limited)
	d.DisallowUnknownFields()
	if err := d.Decode(&config); err != nil {
		return config, errors.New("invalid builder configuration")
	}
	if err := d.Decode(new(any)); err != io.EOF || limited.N <= 0 {
		return config, errors.New("trailing data or size limit exceeded in builder configuration")
	}
	return config, nil
}
