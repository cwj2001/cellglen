package cli

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cwj2001/cellglen/internal/buildinfo"
	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Each serving role has one signal subscription and one reload loop. Stop
// both on every exit path, including startup or listener failures.
func watchCredentials(ctx context.Context, log *slog.Logger, watch func(context.Context, time.Duration, <-chan os.Signal, func(error))) func() {
	ctx, cancel := context.WithCancel(ctx)
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	done := make(chan struct{})
	go func() {
		defer close(done)
		watch(ctx, time.Minute, hup, func(err error) { logHostConfigReloadError(log, err) })
	}()
	return func() {
		signal.Stop(hup)
		cancel()
		<-done
	}
}

func logHostConfigReloadError(log *slog.Logger, err error) {
	const message = "local credential or configuration reload failed"
	switch {
	case errors.Is(err, errNodeStandbyPoolRestart):
		log.Warn(message, "reason", errNodeStandbyPoolRestart.Error())
	case errors.Is(err, server.ErrStandbyPoolRestart):
		log.Warn(message, "reason", server.ErrStandbyPoolRestart.Error())
	default:
		log.Warn(message)
	}
}

// The timer rotates credentials only. A SIGHUP also applies host-local
// exports, serially with rotation and before the serving role shuts down.
func watchHostConfig(ctx context.Context, log *slog.Logger, rotate, onSignal func() error) func() {
	return watchCredentials(ctx, log, func(ctx context.Context, interval time.Duration, hup <-chan os.Signal, report func(error)) {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			var err error
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				err = rotate()
			case <-hup:
				err = onSignal()
			}
			if err != nil {
				report(err)
			}
		}
	})
}

func runServe(ctx context.Context, args []string, out, diag io.Writer) int {
	if len(args) == 0 || isHelpToken(args[0]) {
		return writeHelp(out, servePrimaryHelp)
	}
	role := args[0]
	rest := args[1:]
	if len(rest) == 1 && isHelpToken(rest[0]) {
		return writeHelp(out, servePrimaryHelp)
	}
	logger := slog.New(slog.NewJSONHandler(diag, nil))
	switch role {
	case "controller":
		if err := serveController(ctx, rest, out, logger); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return writeHelp(out, servePrimaryHelp)
			}
			logger.Error("platform stopped", "error", err)
			return 1
		}
		return 0
	case "node-agent":
		if err := serveNodeAgent(ctx, rest, out, logger); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return writeHelp(out, servePrimaryHelp)
			}
			logger.Error("node agent stopped", "error", err)
			return 1
		}
		return 0
	case "gateway":
		if err := serveGateway(ctx, rest, out, logger); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return writeHelp(out, servePrimaryHelp)
			}
			logger.Error("data gateway stopped", "reason", sanitizeGatewayError(err))
			return 1
		}
		return 0
	default:
		_ = writeDiagError(diag, "unsupported_command", "unknown serve role (supported: controller, node-agent, gateway)")
		return 7
	}
}

func runDrainWait(ctx context.Context, args []string, out, diag io.Writer) int {
	if len(args) == 1 && isHelpToken(args[0]) {
		return writeHelp(out, drainWaitHelp)
	}
	fs := flags("drain-wait")
	duration := fs.Duration("duration", 5*time.Second, "wait duration")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return writeHelp(out, drainWaitHelp)
	} else if err != nil || fs.NArg() != 0 {
		_ = writeDiagError(diag, "invalid_arguments", "run 'cellglen drain-wait --help'")
		return 2
	}
	delay := min(max(*duration, 0), time.Minute)
	if delay > 0 && ctx.Err() == nil {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
	}
	return 0
}

func checkShutdownDrainDelay(delay time.Duration) error {
	if delay < 0 || delay > 30*time.Second {
		return errors.New("--shutdown-drain-delay must be between 0 and 30s")
	}
	return nil
}

func controllerHTTPServer(app http.Handler, tlsConfig *tls.Config) *http.Server {
	return &http.Server{
		Handler:           app,
		TLSConfig:         tlsConfig,
		HTTP2:             &http.HTTP2Config{MaxConcurrentStreams: 2048},
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
}

func serveController(ctx context.Context, args []string, out io.Writer, logger *slog.Logger) (resultErr error) {
	fs := flag.NewFlagSet("serve controller", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", "", "private operator configuration JSON")
	version := fs.Bool("version", false, "print compiled build identity and exit")
	publish := fs.Bool("publish-config", false, "publish remote cluster configuration and exit without serving")
	controllerURL := fs.String("controller-url", "", "publish against a running HTTPS controller")
	expected := fs.Uint64("expected-revision", 0, "observed configuration revision; required with --publish-config")
	drainDelay := fs.Duration("shutdown-drain-delay", 0, "time to keep serving after readiness fails (0–30s)")
	if err := buildinfo.CheckVersionArgs(fs, args); err != nil {
		return err
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *version {
		return buildinfo.WriteVersion(out, fs, "cellglen")
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if *configPath == "" {
		return errors.New("--config is required")
	}
	if err := checkShutdownDrainDelay(*drainDelay); err != nil {
		return err
	}
	expectedSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "expected-revision" {
			expectedSet = true
		}
	})
	if *controllerURL != "" && !*publish {
		return errors.New("--controller-url requires --publish-config")
	}
	if *publish != expectedSet {
		return errors.New("--publish-config and --expected-revision must be supplied together")
	}
	cfg, err := server.Load(*configPath)
	if err != nil {
		return err
	}
	slog.SetDefault(logger)
	if *publish {
		var receipt store.ConfigurationPublication
		var publishErr error
		if *controllerURL != "" {
			receipt, publishErr = publishControllerConfig(ctx, cfg, *controllerURL, *expected)
		} else {
			receipt, publishErr = server.PublishConfiguration(ctx, cfg, *expected)
		}
		// A committed publication remains accepted if later registration fails.
		if receipt.Revision != 0 {
			if err := json.NewEncoder(out).Encode(receipt); err != nil {
				return errors.Join(publishErr, err)
			}
		}
		return publishErr
	}
	if _, err := server.NewServerHotReloader(*configPath, &cfg); err != nil {
		return err
	}
	lifetime := ctx
	var stopStartup func() bool
	if *drainDelay > 0 {
		// Keep owner routing, wake and TCP serving alive through HTTP drain.
		// During startup the caller's cancellation must still reach Server.New.
		var cancel context.CancelFunc
		lifetime, cancel = context.WithCancel(context.WithoutCancel(ctx))
		defer cancel()
		stopStartup = context.AfterFunc(ctx, cancel)
	}
	app, err := server.New(lifetime, cfg)
	if stopStartup != nil {
		stopStartup()
	}
	if err != nil {
		return err
	}
	defer closeController(app, &resultErr)
	defer watchHostConfig(lifetime, logger, app.ReloadCredentials, app.ReloadLocalConfig)()
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	tlsConfig, err := app.TLSConfig()
	if err != nil {
		listener.Close()
		return err
	}
	httpServer := controllerHTTPServer(app, tlsConfig)
	done := make(chan error, 1)
	go func() {
		if tlsConfig != nil {
			done <- httpServer.ServeTLS(listener, "", "")
		} else {
			done <- httpServer.Serve(listener)
		}
	}()
	logger.Info("platform listening", "address", listener.Addr().String())
	return waitForController(ctx, httpServer, done, app.FatalErr(), app.BeginShutdown, *drainDelay)
}

var errControllerShutdown = errors.New("controller shutdown did not complete cleanly")

func closeController(app io.Closer, result *error) {
	if err := app.Close(); err != nil {
		// The node can return native or storage details that must not be logged.
		*result = errors.Join(*result, errControllerShutdown)
	}
}

func waitForController(ctx context.Context, httpServer *http.Server, done, fatal <-chan error, beginShutdown func(), drainDelay time.Duration) error {
	var fatalErr error
	select {
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case fatalErr = <-fatal:
		beginShutdown()
	case <-ctx.Done():
		beginShutdown()
		if drainDelay > 0 {
			timer := time.NewTimer(drainDelay)
			defer timer.Stop()
			select {
			case <-timer.C:
			case fatalErr = <-fatal:
			case err := <-done:
				if errors.Is(err, http.ErrServerClosed) {
					return nil
				}
				return err
			}
		}
	}

	shutdownCtx, stop := context.WithTimeout(context.Background(), 30*time.Second)
	defer stop()
	shutdownErr := httpServer.Shutdown(shutdownCtx)
	if shutdownErr != nil {
		httpServer.Close()
	}
	<-done
	if fatalErr == nil {
		// A failure can race the end of the drain delay or HTTP shutdown.
		select {
		case fatalErr = <-fatal:
		default:
		}
	}
	return errors.Join(fatalErr, shutdownErr)
}

func serveNodeAgent(ctx context.Context, args []string, out io.Writer, logger *slog.Logger) error {
	fs := flag.NewFlagSet("serve node-agent", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("config", "", "private operator configuration JSON")
	version := fs.Bool("version", false, "print compiled build identity and exit")
	if err := buildinfo.CheckVersionArgs(fs, args); err != nil {
		return err
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *version {
		return buildinfo.WriteVersion(out, fs, "cellglen")
	}
	if *path == "" || fs.NArg() != 0 {
		return errors.New("-config is required; positional arguments are not accepted")
	}
	slog.SetDefault(logger)
	return serveNodeAgentConfig(ctx, *path)
}

func serveNodeAgentConfig(ctx context.Context, path string) error {
	c, err := nodeagent.Load(path)
	if err != nil {
		return err
	}
	c.NodeResources.AllowCrashRebootRebind = true
	resources, err := worker.NewNodeResources(c.NodeResources)
	if err != nil {
		return fmt.Errorf("cannot initialize node resource authority: %w", err)
	}
	defer resources.Close()
	engine, err := nodeagent.OpenEngine(c, resources)
	if err != nil {
		return fmt.Errorf("cannot initialize native execution engine: %w", err)
	}
	cert, err := nodeagent.NewReloaderTLS(&c.TLS, c.ID)
	if err != nil {
		if fc, ok := engine.(*worker.Firecracker); ok {
			_ = fc.CloseSharedFS()
		}
		return err
	}
	agent, err := nodeagent.New(c, engine, resources)
	if err != nil {
		return err
	}
	defer agent.Close()
	agent.InitHardware()
	rotate := func() error {
		return errors.Join(cert.Reload(), agent.ReloadDynamicRulesKey())
	}
	defer watchHostConfig(ctx, slog.Default(), func() error {
		return errors.Join(rotate(), reloadNodeStreamVerifyKeys(path, c, agent))
	}, func() error {
		return errors.Join(rotate(), reloadNodeSharedFS(path, c, agent))
	})()
	return agent.Run(ctx)
}

var errNodeStandbyPoolRestart = errors.New("standbyPool changes require restarting the node agent")

func loadNodeReloadConfig(path string, startup nodeagent.Config, reloadHostPolicy bool) (nodeagent.Config, error) {
	cfg, err := nodeagent.Load(path)
	if err != nil || cfg.ID != startup.ID || cfg.ClusterID != startup.ClusterID ||
		cfg.ControllerIdentity != startup.ControllerIdentity && !controlstreams.AllowsName(startup.ControllerIdentities, cfg.ControllerIdentity) {
		return nodeagent.Config{}, errors.New("invalid node reload configuration")
	}
	if reloadHostPolicy && startup.StandbyPool.RequiresRestart(cfg.StandbyPool) {
		return nodeagent.Config{}, errNodeStandbyPoolRestart
	}
	return cfg, nil
}

func reloadNodeStreamVerifyKeys(path string, startup nodeagent.Config, agent *nodeagent.Agent) error {
	if len(startup.StreamVerifyKeys) == 0 {
		return nil
	}
	cfg, err := loadNodeReloadConfig(path, startup, false)
	if err != nil {
		return err
	}
	return agent.ReloadStreamVerifyKeys(cfg)
}

func reloadNodeSharedFS(path string, startup nodeagent.Config, agent *nodeagent.Agent) error {
	cfg, err := loadNodeReloadConfig(path, startup, true)
	if err != nil {
		return err
	}
	if err := agent.ReloadLocalPolicy(cfg); err != nil {
		return err
	}
	return agent.ReloadSharedFS(cfg.Worker.SharedFS)
}

const gatewayRegistryUnavailable = "postgres_registry_unavailable"

type gatewayError struct {
	reason string
	error
}

func (e *gatewayError) Unwrap() error { return e.error }

// Gateway failures may include paths, certificates or connection details.
// Log only a reason selected here, never the underlying message.
func sanitizeGatewayError(err error) string {
	var gatewayErr *gatewayError
	if errors.As(err, &gatewayErr) {
		return gatewayErr.reason
	}
	switch err.Error() {
	case "cannot bind gateway listener", "cannot bind gateway TCP TLS listener":
		// datagateway returns these fixed messages without the bind errors.
		return "listener_bind_failed"
	default:
		return "gateway_runtime_failed"
	}
}

func serveGateway(ctx context.Context, args []string, out io.Writer, logger *slog.Logger) error {
	fs := flag.NewFlagSet("serve gateway", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", "", "private data gateway configuration JSON")
	version := fs.Bool("version", false, "print compiled build identity and exit")
	drainDelay := fs.Duration("shutdown-drain-delay", 0, "time to keep serving after readiness fails (0–30s)")
	const invalidConfig = "config_invalid"
	if err := buildinfo.CheckVersionArgs(fs, args); err != nil {
		return &gatewayError{invalidConfig, err}
	}
	if err := fs.Parse(args); err != nil {
		return &gatewayError{invalidConfig, err}
	}
	if *version {
		return buildinfo.WriteVersion(out, fs, "cellglen")
	}
	if *configPath == "" || fs.NArg() != 0 {
		return &gatewayError{invalidConfig, errors.New("--config is required")}
	}
	if err := checkShutdownDrainDelay(*drainDelay); err != nil {
		return &gatewayError{invalidConfig, err}
	}
	cfg, err := datagateway.Load(*configPath)
	if err != nil {
		return &gatewayError{invalidConfig, err}
	}
	app, err := datagateway.New(cfg)
	if err != nil {
		return &gatewayError{invalidConfig, err}
	}
	defer app.Close()
	app.SetShutdownDrainDelay(*drainDelay)
	lifetime := ctx
	if *drainDelay > 0 {
		// Keep registry and TLS refresh active until the serving listeners drain.
		lifetime = context.WithoutCancel(ctx)
	}
	defer watchCredentials(lifetime, logger, func(ctx context.Context, interval time.Duration, hup <-chan os.Signal, report func(error)) {
		app.WatchCredentials(ctx, *configPath, interval, hup, report)
	})()

	registry := cfg.NodeRegistry
	if cfg.DirectoryMode == "controller" || cfg.DirectoryMode != "postgres" && (registry == nil || !registry.Enabled) {
		return app.Serve(ctx)
	}
	var pollInterval time.Duration
	if registry != nil {
		pollInterval = time.Duration(registry.PollIntervalSeconds) * time.Second
	}

	if cfg.PostgresTLSPolicy == store.PostgresTLSInsecure {
		logger.Warn("connecting to PostgreSQL with insecure TLS policy; not recommended for production", "postgresTlsPolicy", cfg.PostgresTLSPolicy)
	}
	registryStore, err := server.OpenReadOnlyPostgresNodeRegistry(ctx, cfg.PostgresDSNFile, cfg.PostgresSchema, cfg.PostgresTLSPolicy, nil)
	if err != nil {
		return &gatewayError{gatewayRegistryUnavailable, fmt.Errorf("gateway nodeRegistry: %w", err)}
	}
	defer registryStore.Close()
	registryStore.ClusterID = cfg.ClusterID
	watcher, err := server.NewNodeDirectoryWatcher(server.NodeDirectoryWatcherConfig{
		Store:        registryStore,
		PollInterval: pollInterval,
		OnUpdate:     server.GatewayDirectoryUpdater(app),
		OnError: func(err error) {
			if !errors.Is(err, context.Canceled) {
				logger.Warn("gateway node directory refresh failed", "reason", gatewayRegistryUnavailable)
			}
		},
	})
	if err != nil {
		return &gatewayError{invalidConfig, err}
	}
	if _, err := watcher.PollOnce(ctx); err != nil {
		return &gatewayError{gatewayRegistryUnavailable, fmt.Errorf("gateway initial node directory: %w", err)}
	}

	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return &gatewayError{"listener_bind_failed", err}
	}
	watcher.Start(lifetime)
	defer watcher.Stop()
	logger.Info("gateway listening", "address", listener.Addr().String())
	return app.ServeListener(ctx, listener)
}
