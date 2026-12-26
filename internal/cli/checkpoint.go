package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
)

var checkpointCLIIdentifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`).MatchString

const defaultCheckpointArchiveBytes = 1 << 30

func runCheckpointGC(ctx context.Context, args []string, configPath, mode string, modeExplicit bool, out, diag io.Writer) int {
	const command = "checkpoint gc"
	fail := func(code, hint string, exit int) int {
		r, exit := failed(command, code, exit)
		if mode == "json" && writeDiagError(diag, code, hint) != nil {
			return 1
		}
		return renderEnvelopeHint(out, diag, mode, r, hint, exit)
	}

	f := flags(command)
	dryRun := f.Bool("dry-run", false, "")
	grace := f.Duration("grace", checkpointstore.DefaultGCGracePeriod, "")
	output := f.String("output", "", "")
	values := checkpointStoreFlags(f)
	if err := f.Parse(args); err != nil {
		return fail("invalid_arguments", errorHint(flagParseHint(err)), 2)
	}
	if f.NArg() != 0 {
		return fail("invalid_arguments", "checkpoint gc takes no positional arguments", 2)
	}
	supplied := make(map[string]bool)
	f.Visit(func(v *flag.Flag) { supplied[v.Name] = true })
	if supplied["output"] {
		if *output != "table" && *output != "json" {
			return fail("unsupported_output", "--output must be table or json", 2)
		}
		if modeExplicit && *output != mode {
			return fail("invalid_arguments", "--output conflicts with -o", 2)
		}
		mode = *output
	}
	if mode != "table" && mode != "json" {
		return fail("unsupported_output", "checkpoint gc supports only table or json output", 2)
	}
	if *grace <= 0 {
		return fail("invalid_arguments", "--grace must be a positive duration, such as 24h", 2)
	}
	if !*dryRun && *grace < checkpointstore.MinGCGracePeriod {
		return fail("invalid_arguments", "--grace must be at least "+checkpointstore.MinGCGracePeriod.String()+" unless --dry-run is set", 2)
	}
	if configPath == "" && (!supplied["endpoint"] || !supplied["bucket"]) {
		return fail("invalid_arguments", "supply --config FILE or set --endpoint and --bucket with the required S3 flags; see 'cellglen checkpoint gc --help'", 2)
	}
	if values.MaxArchiveBytes < 1 {
		return fail("invalid_arguments", "--max-archive-bytes must be positive", 2)
	}
	cfg := *values
	if configPath != "" {
		// Validate explicit overrides against neutral values for omitted fields;
		// validate the actual configuration again after merging it below.
		probe := checkpointstore.Config{
			Endpoint: "https://example.invalid", Bucket: "checkpoint-bucket", Region: "us-east-1",
			CredentialsFile: "/credentials.json", MaxArchiveBytes: defaultCheckpointArchiveBytes,
			AllowInsecureHTTP: true,
		}
		applyCheckpointStoreFlags(f, &probe, values)
		if strings.TrimSpace(probe.Region) == "" || checkpointstore.ValidateConfigFields(probe) != nil {
			return fail("invalid_arguments", "invalid S3 flags; check endpoint, bucket, region, prefix, file paths, and archive size against 'cellglen checkpoint gc --help'", 2)
		}
		var err error
		cfg, err = readCheckpointGCConfig(configPath)
		if err != nil {
			return fail("invalid_checkpoint_config", errorHint(err), 2)
		}
		applyCheckpointStoreFlags(f, &cfg, values)
	}
	if ctx.Err() != nil {
		return fail("interrupted_before_dispatch", "GC was interrupted before contacting the store", 130)
	}
	if strings.TrimSpace(cfg.Region) == "" || checkpointstore.ValidateConfigFields(cfg) != nil {
		return fail("invalid_checkpoint_config", "check S3 endpoint, bucket, region, prefix, file paths, and archive size; see 'cellglen checkpoint gc --help'", 2)
	}
	store, err := checkpointstore.Open(cfg)
	if err != nil {
		return fail("invalid_checkpoint_config", "verify the S3 credentials JSON and TLS CA file paths, ownership, and permissions", 2)
	}
	report, err := store.RunGC(ctx, checkpointstore.GCOptions{DryRun: *dryRun, GracePeriod: *grace})
	switch {
	case err == nil:
		return renderEnvelope(out, diag, mode, envelope{SchemaVersion: 1, Command: command, Status: "succeeded", Data: report}, 0)
	case errors.Is(err, checkpointstore.ErrGCLeaseHeld):
		return fail("gc_lease_held", "another GC run holds the lease or this run lost it; wait for the lease to expire before retrying", 4)
	case errors.Is(err, context.Canceled):
		return fail("interrupted", "GC was interrupted; use --dry-run to inspect remaining work", 130)
	case errors.Is(err, checkpointstore.ErrInvalid):
		return fail("invalid_arguments", "verify the checkpoint store settings and GC options", 2)
	case errors.Is(err, checkpointstore.ErrConflict), errors.Is(err, checkpointstore.ErrCorrupt):
		return fail("checkpoint_store_conflict", "inspect the checkpoint store for conflicting or invalid objects before retrying GC", 5)
	case errors.Is(err, checkpointstore.ErrNotFound):
		return fail("checkpoint_not_found", "verify the checkpoint bucket and prefix before retrying GC", 4)
	default:
		return fail("checkpoint_store_unavailable", "check S3 connectivity and permissions; use --dry-run to inspect remaining work", 8)
	}
}

func checkpointStoreFlags(f *flag.FlagSet) *checkpointstore.Config {
	values := new(checkpointstore.Config)
	f.StringVar(&values.Endpoint, "endpoint", "", "")
	f.StringVar(&values.Bucket, "bucket", "", "")
	f.StringVar(&values.Region, "region", "", "")
	f.StringVar(&values.Prefix, "prefix", "", "")
	f.StringVar(&values.CredentialsFile, "credentials-file", "", "")
	f.StringVar(&values.CAFile, "ca-file", "", "")
	f.BoolVar(&values.AllowInsecureHTTP, "allow-insecure-http", false, "")
	f.Int64Var(&values.MaxArchiveBytes, "max-archive-bytes", defaultCheckpointArchiveBytes, "")
	return values
}

func applyCheckpointStoreFlags(f *flag.FlagSet, cfg, values *checkpointstore.Config) {
	f.Visit(func(v *flag.Flag) {
		switch v.Name {
		case "endpoint":
			cfg.Endpoint = values.Endpoint
		case "bucket":
			cfg.Bucket = values.Bucket
		case "region":
			cfg.Region = values.Region
		case "prefix":
			cfg.Prefix = values.Prefix
		case "credentials-file":
			cfg.CredentialsFile = values.CredentialsFile
		case "ca-file":
			cfg.CAFile = values.CAFile
		case "allow-insecure-http":
			cfg.AllowInsecureHTTP = values.AllowInsecureHTTP
		case "max-archive-bytes":
			cfg.MaxArchiveBytes = values.MaxArchiveBytes
		}
	})
}

func readCheckpointGCConfig(path string) (checkpointstore.Config, error) {
	b, err := readCheckpointConfigBytes(path)
	if err != nil {
		return checkpointstore.Config{}, err
	}
	return parseCheckpointStoreConfig(b)
}

func readCheckpointConfigBytes(path string) ([]byte, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, hintErr("cannot resolve the --config path")
	}
	return checkedReadLimit(abs, false, 1<<20)
}

func parseCheckpointStoreConfig(b []byte) (checkpointstore.Config, error) {
	cfg := checkpointstore.Config{MaxArchiveBytes: defaultCheckpointArchiveBytes}
	invalid := hintErr("--config must contain a checkpointStore object or a direct checkpoint store configuration in JSON")
	var fields map[string]json.RawMessage
	if uniqueJSON(json.NewDecoder(bytes.NewReader(b))) != nil || json.Unmarshal(b, &fields) != nil || len(fields) == 0 {
		return cfg, invalid
	}
	if wrapped, ok := fields["checkpointStore"]; ok {
		trimmed := bytes.TrimSpace(wrapped)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return cfg, invalid
		}
		b = trimmed
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&cfg) != nil || d.Decode(new(any)) != io.EOF {
		return cfg, invalid
	}
	return cfg, nil
}

var checkpointUnpinSandboxID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`).MatchString

func runCheckpointUnpin(ctx context.Context, args []string, gf globalFlags, out, diag io.Writer) int {
	const command = "checkpoint unpin"
	const usage = "usage: cellglen checkpoint unpin CHECKPOINT_ID --sandbox SANDBOX_ID [--node NODE_ID] [--force]"
	fail := func(code, hint string, exit int) int {
		r, exit := failed(command, code, exit)
		if gf.mode == "json" && writeDiagError(diag, code, hint) != nil {
			return 1
		}
		return renderEnvelopeHint(out, diag, gf.mode, r, hint, exit)
	}
	if gf.mode != "table" && gf.mode != "json" {
		return fail("unsupported_output", "checkpoint unpin supports only table or json output", 2)
	}
	if len(args) == 0 || !checkpointCLIIdentifier(args[0]) {
		return fail("invalid_arguments", usage, 2)
	}
	id := args[0]
	var req struct {
		SandboxID string `json:"sandboxID"`
		NodeID    string `json:"nodeID,omitempty"`
		Force     bool   `json:"force"`
	}
	f := flags(command)
	f.StringVar(&req.SandboxID, "sandbox", "", "")
	f.Func("node", "", func(value string) error {
		if !registryName(value, 64) {
			return hintErr("invalid node ID")
		}
		req.NodeID = value
		return nil
	})
	f.BoolVar(&req.Force, "force", false, "")
	direct := f.Bool("direct-s3", false, "")
	values := checkpointStoreFlags(f)
	if err := f.Parse(args[1:]); err != nil {
		return fail("invalid_arguments", errorHint(flagParseHint(err)), 2)
	}
	if f.NArg() != 0 || !checkpointUnpinSandboxID(req.SandboxID) {
		return fail("invalid_arguments", usage, 2)
	}
	directS3 := *direct
	f.Visit(func(v *flag.Flag) {
		switch v.Name {
		case "sandbox", "node", "force", "direct-s3":
		default:
			directS3 = true
		}
	})
	var config []byte
	if gf.config != "" {
		var err error
		config, err = readCheckpointConfigBytes(gf.config)
		if err != nil {
			return fail("invalid_config", errorHint(err), 2)
		}
		if !directS3 {
			var fields map[string]json.RawMessage
			if json.Unmarshal(config, &fields) != nil {
				return fail("invalid_config", "expected a JSON profile or checkpoint store configuration", 2)
			}
			directS3 = fields["checkpointStore"] != nil || fields["endpoint"] != nil || fields["bucket"] != nil
		}
	}
	if !directS3 {
		p, err := loadProfile(gf.config, gf.profile)
		if err != nil {
			return fail("invalid_profile", errorHint(err), 2)
		}
		body, _ := json.Marshal(req)
		data, _, status, failure, hint, exit := doProfileJSON(ctx, p, "management", http.MethodPost, "/v1/checkpoints/"+url.PathEscape(id)+"/unpin", body)
		if gf.mode == "json" && failure != nil && writeDiagError(diag, failure.Code, failure.diagnostic(hint)) != nil {
			return 1
		}
		return renderProfileResult(out, diag, gf.mode, command, data, status, failure, hint, exit)
	}

	if !req.Force {
		return fail("invalid_arguments", "direct S3 unpin requires --force because node fencing cannot be verified", 2)
	}
	cfg := *values
	if config != nil {
		var err error
		cfg, err = parseCheckpointStoreConfig(config)
		if err != nil {
			return fail("invalid_checkpoint_config", errorHint(err), 2)
		}
		applyCheckpointStoreFlags(f, &cfg, values)
	}
	if strings.TrimSpace(cfg.Region) == "" || checkpointstore.ValidateConfigFields(cfg) != nil {
		return fail("invalid_checkpoint_config", "supply a checkpointStore --config or the required S3 endpoint, bucket, region, and credential flags", 2)
	}
	if ctx.Err() != nil {
		return fail("interrupted_before_dispatch", "unpin was interrupted before contacting the store", 130)
	}
	store, err := checkpointstore.Open(cfg)
	if err != nil {
		return fail("invalid_checkpoint_config", "verify the S3 credentials JSON and TLS CA file paths, ownership, and permissions", 2)
	}
	pins, err := store.ListPins(ctx, id)
	if err != nil {
		return fail("checkpoint_store_unavailable", "check S3 connectivity and permissions before retrying unpin", 8)
	}
	for _, pin := range pins {
		if pin.SandboxID != req.SandboxID {
			continue
		}
		if req.NodeID != "" && pin.NodeID != req.NodeID {
			return fail("pin_owner_mismatch", "checkpoint pin belongs to a different node", 5)
		}
		if err := store.DeletePin(ctx, id, pin.SandboxID); err != nil {
			return fail("checkpoint_store_unavailable", "check S3 connectivity and permissions before retrying unpin", 8)
		}
		return renderProfileResult(out, diag, gf.mode, command, map[string]any{
			"checkpointID": id, "sandboxID": pin.SandboxID, "nodeID": pin.NodeID, "unpinned": true,
		}, 0, nil, "", 0)
	}
	return fail("checkpoint_pin_not_found", "checkpoint has no pin for that sandbox", 4)
}
