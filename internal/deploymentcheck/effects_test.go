package deploymentcheck_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/deploymentcheck"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"golang.org/x/sys/unix"
)

// Run Check in a bounded child process: an accidental FIFO read or endpoint
// contact must not leave a blocked goroutine in the test process.
func TestDeploymentCheckProcess(t *testing.T) {
	if os.Getenv("CELLGLEN_DEPLOYMENT_CHECK_PROCESS") != "1" {
		return
	}
	var opts deploymentcheck.Options
	if err := json.NewDecoder(os.Stdin).Decode(&opts); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	result := deploymentcheck.Check(opts)
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if !result.OK {
		os.Exit(1)
	}
	os.Exit(0)
}

func checkProcess(t *testing.T, opts deploymentcheck.Options) ([]byte, error) {
	t.Helper()
	payload, err := json.Marshal(opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDeploymentCheckProcess$")
	command.Env = append(os.Environ(), "CELLGLEN_DEPLOYMENT_CHECK_PROCESS=1")
	command.Stdin = bytes.NewReader(payload)
	output, err := command.Output()
	if ctx.Err() != nil {
		t.Fatalf("checker blocked on an input/reference: %v", ctx.Err())
	}
	return output, err
}

func TestConfiguredReferencesAreNeverConsumed(t *testing.T) {
	root, err := os.MkdirTemp("", "dc-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	fifo := filepath.Join(root, "private-fifo")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(root, "executed")
	executable := filepath.Join(root, "native-canary")
	if err := os.WriteFile(executable, []byte("#!/bin/sh\nprintf executed > '"+marker+"'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	nodeListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer nodeListener.Close()

	f := fixture(t)
	f.controller.Listen = listener.Addr().String()
	f.nodes[0].ControlPlaneURL = "https://" + listener.Addr().String()
	f.nodes[0].Listen = nodeListener.Addr().String()
	f.controller.Nodes[0].Address = "https://" + nodeListener.Addr().String()
	f.gateway.Nodes[0].URL = f.controller.Nodes[0].Address
	f.controller.DataDir = filepath.Join(root, "controller-not-created")
	f.controller.PostgresDSNFile = fifo
	f.controller.TLS.CertFile, f.controller.TLS.KeyFile, f.controller.TLS.CAFile = fifo, fifo, fifo
	f.controller.Worker.Firecracker, f.controller.Worker.Kernel, f.controller.Worker.Helper = executable, fifo, executable
	f.controller.Worker.Home = filepath.Join(root, "native-not-created")
	f.controller.Worker.TemplateDir = filepath.Join(root, "template-not-created")
	f.nodes[0].Worker = f.controller.Worker
	f.nodes[0].StateDir = filepath.Join(root, "journal-not-created")
	f.nodes[0].NodeResources.StateDir = filepath.Join(root, "resources-not-created")
	f.nodes[0].TLS = *f.controller.TLS
	f.gateway.TLS = f.nodes[0].TLS
	f.gateway.PublicTLS.CertFile, f.gateway.PublicTLS.KeyFile = fifo, fifo
	store := &checkpointstore.Config{Endpoint: "https://" + listener.Addr().String(), Bucket: "owned-checkpoints", Region: "test-region", Prefix: "receipts", CredentialsFile: fifo, CAFile: fifo, Addresses: []string{"127.0.0.1"}, MaxArchiveBytes: 1 << 30}
	f.controller.CheckpointStore, f.nodes[0].CheckpointStore = store, store
	f.controller.TemplateBuild = &templatebuild.Config{
		Enabled: true, Backend: "firecracker", WorkDir: filepath.Join(root, "build-work-not-created"),
		Store: templatebuild.StoreConfig{LocalDir: filepath.Join(root, "build-store-not-created")},
		Firecracker: &templatebuild.FirecrackerBuildConfig{
			Helper: executable, Envd: executable, ContainerRuntime: "oci",
		},
		OCI: &templatebuild.OCIRegistryConfig{CAFile: fifo, CredentialsFile: fifo, CAHosts: []string{listener.Addr().String()}},
	}
	for _, role := range []string{"controller", "node", "gateway"} {
		switch role {
		case "controller":
			f.controller.ManagementBodyTimeoutSeconds = -1
		case "node":
			f.nodes[0].ManagementBodyTimeoutSeconds = -1
		case "gateway":
			f.gateway.ManagementBodyTimeoutSeconds = -1
		}
		output, err := checkProcess(t, fixtureOptions(t, f))
		var result deploymentcheck.Result
		if json.Unmarshal(output, &result) != nil || err == nil || result.OK ||
			len(result.Problems) != 1 || result.Problems[0] != (deploymentcheck.Problem{Role: role, Index: 0, Code: "invalid_fields"}) {
			t.Fatalf("invalid allowance did not refuse before configured references: %v: %s", err, output)
		}
		f.controller.ManagementBodyTimeoutSeconds, f.nodes[0].ManagementBodyTimeoutSeconds, f.gateway.ManagementBodyTimeoutSeconds = 0, 0, 0
	}
	output, err := checkProcess(t, fixtureOptions(t, f))
	if err != nil {
		t.Fatalf("offline check consumed or rejected valid references: %v: %s", err, output)
	}
	var result deploymentcheck.Result
	if json.Unmarshal(output, &result) != nil || !result.OK || !contains(result.NotChecked, "persisted_authority_obligations") {
		t.Fatalf("runtime exclusions missing: %s", output)
	}
	for _, path := range []string{marker, f.controller.DataDir, f.controller.Worker.Home, f.controller.Worker.TemplateDir,
		f.nodes[0].StateDir, f.nodes[0].NodeResources.StateDir, f.controller.TemplateBuild.WorkDir, f.controller.TemplateBuild.Store.LocalDir} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("checker touched configured effect path: %q (%v)", path, err)
		}
	}
	for _, endpoint := range []net.Listener{listener, nodeListener} {
		tcp := endpoint.(*net.TCPListener)
		if err := tcp.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		connection, err := tcp.Accept()
		if connection != nil {
			connection.Close()
			t.Fatal("checker contacted a configured endpoint")
		}
		var networkError net.Error
		if !errors.As(err, &networkError) || !networkError.Timeout() {
			t.Fatalf("endpoint observation failed: %v", err)
		}
	}
}

func TestExplicitFIFOAndSymlinkInputsRefuseWithoutBlocking(t *testing.T) {
	opts := fixtureOptions(t, fixture(t))
	root := t.TempDir()
	fifo := filepath.Join(root, "input-fifo")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "private-alias")
	if err := os.Symlink(opts.Controller, alias); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{fifo, alias} {
		opts.Controller = input
		output, err := checkProcess(t, opts)
		if err == nil || !bytes.Contains(output, []byte(`"invalid_input"`)) || bytes.Contains(output, []byte(input)) {
			t.Fatalf("unsafe explicit input was accepted or disclosed: %v: %s", err, output)
		}
		var exitError *exec.ExitError
		if errors.As(err, &exitError) && bytes.Contains(exitError.Stderr, []byte(input)) {
			t.Fatal("unsafe explicit input path was disclosed on stderr")
		}
	}
}
