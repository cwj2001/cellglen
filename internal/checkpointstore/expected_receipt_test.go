package checkpointstore

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
)

// The standard SHA-256 test vector for "abc" is independent of the store's
// manifest/spec encoding. Only Publish supplies the expected manifest identity.
const expectedReceiptArchiveSHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

type expectedReceiptWire struct {
	requests atomic.Int64
	writes   atomic.Int64
}

// Reuse the stateful S3 protocol backend, counting even rejected writes and
// reads of missing objects. Object/commit counts alone cannot prove no I/O.
func newExpectedReceiptFixture(t *testing.T) (*s3Fixture, *expectedReceiptWire) {
	t.Helper()
	f := &s3Fixture{objects: map[string][]byte{}, puts: map[string]int{}}
	wire := &expectedReceiptWire{}
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire.requests.Add(1)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			wire.writes.Add(1)
		}
		f.serve(w, r)
	}))
	f.server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	root := t.TempDir()
	credentials := filepath.Join(root, "operator.json")
	if err := os.WriteFile(credentials, []byte(`{"accessKey":"operator-test","secretKey":"operator-test-secret"}`), 0600); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(root, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	f.config = Config{Endpoint: f.server.URL, Bucket: "private-checkpoints", Region: "us-east-1", Prefix: "operator", CredentialsFile: credentials, CAFile: ca, MaxArchiveBytes: 1024 * 1024}
	return f, wire
}

func TestExpectedReceiptMatchesPublicationAndRecoversWithoutLocalArchive(t *testing.T) {
	for _, schema := range []string{"legacy", "binding", "none", "ordered-ports"} {
		t.Run(schema, func(t *testing.T) {
			for _, lostACK := range []bool{false, true} {
				name := "acknowledged"
				if lostACK {
					name = "committed-lost-ack"
				}
				t.Run(name, func(t *testing.T) {
					ctx := context.Background()
					f, wire := newExpectedReceiptFixture(t)
					spec := forkSpec()
					switch schema {
					case "binding":
						spec.StorageMode = "binding"
					case "none":
						spec.StorageMode = "none"
						spec.StorageBindingID, spec.Endpoint, spec.Bucket = "", "", ""
					case "ordered-ports":
						spec.Version = 2
						spec.GuestPorts = []int{22, 8080, core.EnvdPort}
					}
					archive := privateArchive(t, []byte("abc"))
					// At the configured limit is valid, not just strictly below it.
					f.config.MaxArchiveBytes = 3
					store := f.open(t)
					expected, err := store.ExpectedReceipt("accepted-publication", expectedReceiptArchiveSHA256, 3, spec)
					if err != nil {
						t.Fatal(err)
					}
					if wire.requests.Load() != 0 {
						t.Fatal("computing an expected receipt contacted the backend")
					}
					if r, err := store.Resolve(ctx, expected.ID, expected.ManifestSHA256); !errors.Is(err, ErrNotFound) || r != (Receipt{}) {
						t.Fatalf("expected receipt itself published content: receipt=%+v err=%v", r, err)
					}
					f.dropManifestACK = lostACK
					f.failResolveAfterACK = lostACK
					published, err := store.Publish(ctx, "accepted-publication", archive, spec)
					if lostACK {
						if !errors.Is(err, ErrUnavailable) || published != (Receipt{}) {
							t.Fatalf("lost commit response was not unknown: receipt=%+v err=%v", published, err)
						}
					} else if err != nil || published != expected {
						t.Fatalf("expected identity differs from actual publication: expected=%+v published=%+v err=%v", expected, published, err)
					}
					if writes := wire.writes.Load(); writes != 3 {
						t.Fatalf("publication did not make exactly three immutable writes: %d", writes)
					}
					if err := os.Remove(archive); err != nil {
						t.Fatal(err)
					}

					// A fresh consumer has only the accepted summary/spec and remote
					// bytes, including when Publish could not return a receipt.
					recoveredStore := f.open(t)
					beforeLookup := wire.requests.Load()
					recoveredExpected, err := recoveredStore.ExpectedReceipt("accepted-publication", expectedReceiptArchiveSHA256, 3, spec)
					if err != nil || recoveredExpected != expected || wire.requests.Load() != beforeLookup {
						t.Fatalf("expected identity requires delivery bytes or backend I/O: receipt=%+v err=%v", recoveredExpected, err)
					}
					resolved, err := recoveredStore.Resolve(ctx, recoveredExpected.ID, recoveredExpected.ManifestSHA256)
					if err != nil || resolved != expected {
						t.Fatalf("committed identity not recoverable after archive removal: receipt=%+v err=%v", resolved, err)
					}
					descriptor, err := recoveredStore.Inspect(ctx, resolved)
					if err != nil || descriptor.ArchiveBytes != 3 || descriptor.ArchiveSHA256 != expectedReceiptArchiveSHA256 {
						t.Fatalf("resolved publication does not describe the known archive: descriptor=%+v err=%v", descriptor, err)
					}
					bundle, err := recoveredStore.Materialize(ctx, resolved, privateDestination(t))
					if err != nil {
						t.Fatal(err)
					}
					defer bundle.Close()
					if !reflect.DeepEqual(bundle.Spec, spec) {
						t.Fatal("resolved bytes belong to a different private specification")
					}
					reader, err := bundle.OpenReader(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer reader.Close()
					data, err := io.ReadAll(io.NewSectionReader(reader, 0, reader.Size()))
					if err != nil || !bytes.Equal(data, []byte("abc")) {
						t.Fatalf("recovery did not return committed archive bytes: %q %v", data, err)
					}
					if err := reader.Close(); err != nil {
						t.Fatal(err)
					}
					if err := bundle.Close(); err != nil {
						t.Fatal(err)
					}
					if wire.writes.Load() != 3 {
						t.Fatal("receipt recovery/materialization republished or deleted remote content")
					}
					f.mu.Lock()
					objects := len(f.objects)
					f.mu.Unlock()
					if objects != 3 {
						t.Fatalf("immutable publication was not retained: objects=%d", objects)
					}
				})
			}
		})
	}
}

func TestExpectedReceiptRejectsForeignCommittedIdentity(t *testing.T) {
	ctx := context.Background()
	f, wire := newExpectedReceiptFixture(t)
	store := f.open(t)
	spec := forkSpec()
	spec.Version = 2
	spec.GuestPorts = []int{22, 8080, core.EnvdPort}
	published, err := store.Publish(ctx, "original-source", privateArchive(t, []byte("abc")), spec)
	if err != nil {
		t.Fatal(err)
	}
	writes := wire.writes.Load()
	tests := []struct {
		name   string
		change func(*ForkSpec)
		hash   string
		length int64
	}{
		{name: "archive-hash", hash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", length: 3},
		{name: "archive-length", hash: expectedReceiptArchiveSHA256, length: 4},
		{name: "source-sid", change: func(s *ForkSpec) { s.SourceID = "foreign-source" }},
		{name: "owner-node", change: func(s *ForkSpec) { s.Origin.NodeID = "foreign-node" }},
		{name: "owner-incarnation", change: func(s *ForkSpec) { s.Origin.Incarnation = "foreign-incarnation" }},
		{name: "owner-generation", change: func(s *ForkSpec) { s.Origin.Generation++ }},
		{name: "access-token", change: func(s *ForkSpec) { s.AccessToken = "foreign-token" }},
		{name: "storage-binding", change: func(s *ForkSpec) { s.StorageBindingID = "foreign-binding" }},
		{name: "storage-mode", change: func(s *ForkSpec) { s.StorageMode = "binding" }},
		{name: "business-endpoint", change: func(s *ForkSpec) { s.Endpoint = "https://foreign.invalid" }},
		{name: "business-bucket", change: func(s *ForkSpec) { s.Bucket = "foreign-bucket" }},
		{name: "template", change: func(s *ForkSpec) { s.TemplateID = "foreign-template" }},
		{name: "metadata", change: func(s *ForkSpec) { s.Metadata = map[string]string{"note": "foreign-private-value"} }},
		{name: "environment", change: func(s *ForkSpec) { s.EnvVars = map[string]string{"PRIVATE_ENV": "foreign-secret"} }},
		{name: "ports", change: func(s *ForkSpec) { s.GuestPorts = []int{22, 8443, core.EnvdPort} }},
		{name: "private-schema", change: func(s *ForkSpec) { s.Version = 0; s.GuestPorts = nil }},
		{name: "architecture", change: func(s *ForkSpec) { s.Runtime.Architecture = "arm64" }},
		{name: "archive-format", change: func(s *ForkSpec) { s.Runtime.Format = "foreign-full-format" }},
		{name: "engine", change: func(s *ForkSpec) { s.Runtime.EngineSHA256 = strings.Repeat("d", 64) }},
		{name: "firmware", change: func(s *ForkSpec) { s.Runtime.FirmwareSHA256 = strings.Repeat("d", 64) }},
		{name: "frozen-envd", change: func(s *ForkSpec) { s.Runtime.EnvdSHA256 = strings.Repeat("d", 64) }},
		{name: "cpu-count", change: func(s *ForkSpec) { s.Runtime.CPUCount++ }},
		{name: "memory", change: func(s *ForkSpec) { s.Runtime.MemoryMB++ }},
		{name: "disk", change: func(s *ForkSpec) { s.Runtime.DiskSizeMB++ }},
		{name: "ram-length", change: func(s *ForkSpec) { s.Runtime.RAMBytes++ }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			candidate := spec
			hash, length := tc.hash, tc.length
			if tc.change != nil {
				tc.change(&candidate)
				hash, length = expectedReceiptArchiveSHA256, 3
			}
			requests := wire.requests.Load()
			expected, err := store.ExpectedReceipt("original-source", hash, length, candidate)
			if err != nil {
				t.Fatalf("valid foreign identity was not representable: %v", err)
			}
			if wire.requests.Load() != requests {
				t.Fatal("expected receipt lookup contacted a source endpoint")
			}
			if expected == published {
				t.Fatal("foreign identity collided with actual committed publication")
			}
			if r, err := store.Resolve(ctx, expected.ID, expected.ManifestSHA256); !errors.Is(err, ErrConflict) || r != (Receipt{}) {
				t.Fatalf("foreign expected identity accepted by Resolve: receipt=%+v err=%v", r, err)
			}
			if _, err := store.Inspect(ctx, expected); !errors.Is(err, ErrConflict) {
				t.Fatalf("foreign expected identity accepted by consumer: %v", err)
			}
			if wire.writes.Load() != writes {
				t.Fatal("foreign receipt lookup changed immutable remote objects")
			}
		})
	}
	if r, err := store.Resolve(ctx, published.ID, published.ManifestSHA256); err != nil || r != published {
		t.Fatalf("conflicting expectations damaged the original publication: receipt=%+v err=%v", r, err)
	}
}

func TestExpectedReceiptInvalidInputHasNoExternalEffects(t *testing.T) {
	f, wire := newExpectedReceiptFixture(t)
	store := f.open(t)
	tests := []struct {
		name   string
		id     string
		hash   string
		length int64
		change func(*ForkSpec)
	}{
		{name: "empty-id", hash: expectedReceiptArchiveSHA256, length: 3},
		{name: "path-id", id: "../source", hash: expectedReceiptArchiveSHA256, length: 3},
		{name: "long-id", id: strings.Repeat("s", 129), hash: expectedReceiptArchiveSHA256, length: 3},
		{name: "zero-length", id: "source", hash: expectedReceiptArchiveSHA256},
		{name: "negative-length", id: "source", hash: expectedReceiptArchiveSHA256, length: -1},
		{name: "over-limit", id: "source", hash: expectedReceiptArchiveSHA256, length: f.config.MaxArchiveBytes + 1},
		{name: "max-int64-length", id: "source", hash: expectedReceiptArchiveSHA256, length: 1<<63 - 1},
		{name: "empty-hash", id: "source", length: 3},
		{name: "short-hash", id: "source", hash: expectedReceiptArchiveSHA256[:63], length: 3},
		{name: "long-hash", id: "source", hash: expectedReceiptArchiveSHA256 + "0", length: 3},
		{name: "uppercase-hash", id: "source", hash: strings.ToUpper(expectedReceiptArchiveSHA256), length: 3},
		{name: "nonhex-hash", id: "source", hash: strings.Repeat("g", 64), length: 3},
		{name: "empty-spec", change: func(s *ForkSpec) { *s = ForkSpec{} }},
		{name: "invalid-source", change: func(s *ForkSpec) { s.SourceID = "../foreign" }},
		{name: "missing-owner-node", change: func(s *ForkSpec) { s.Origin.NodeID = "" }},
		{name: "missing-owner-incarnation", change: func(s *ForkSpec) { s.Origin.Incarnation = "" }},
		{name: "zero-owner-generation", change: func(s *ForkSpec) { s.Origin.Generation = 0 }},
		{name: "missing-token", change: func(s *ForkSpec) { s.AccessToken = "" }},
		{name: "missing-template", change: func(s *ForkSpec) { s.TemplateID = "" }},
		{name: "unknown-storage-mode", change: func(s *ForkSpec) { s.StorageMode = "remote" }},
		{name: "none-with-binding", change: func(s *ForkSpec) { s.StorageMode = "none" }},
		{name: "binding-without-binding", change: func(s *ForkSpec) { s.StorageMode = "binding"; s.StorageBindingID = "" }},
		{name: "unsafe-business-endpoint", change: func(s *ForkSpec) { s.Endpoint = "http://business.invalid" }},
		{name: "missing-business-bucket", change: func(s *ForkSpec) { s.Bucket = "" }},
		{name: "unknown-spec-version", change: func(s *ForkSpec) { s.Version = 1 }},
		{name: "legacy-with-ports", change: func(s *ForkSpec) { s.GuestPorts = []int{8080} }},
		{name: "duplicate-ports", change: func(s *ForkSpec) { s.Version = 2; s.GuestPorts = []int{8080, 8080, core.EnvdPort} }},
		{name: "out-of-order-ports", change: func(s *ForkSpec) { s.Version = 2; s.GuestPorts = []int{8080, 22, core.EnvdPort} }},
		{name: "missing-envd-port", change: func(s *ForkSpec) { s.Version = 2; s.GuestPorts = []int{8080} }},
		{name: "out-of-range-port", change: func(s *ForkSpec) { s.Version = 2; s.GuestPorts = []int{core.EnvdPort, 65536} }},
		{name: "unknown-architecture", change: func(s *ForkSpec) { s.Runtime.Architecture = "foreign" }},
		{name: "empty-format", change: func(s *ForkSpec) { s.Runtime.Format = "" }},
		{name: "long-format", change: func(s *ForkSpec) { s.Runtime.Format = strings.Repeat("x", 129) }},
		{name: "invalid-engine-digest", change: func(s *ForkSpec) { s.Runtime.EngineSHA256 = "not-a-digest" }},
		{name: "invalid-firmware-digest", change: func(s *ForkSpec) { s.Runtime.FirmwareSHA256 = strings.Repeat("B", 64) }},
		{name: "invalid-envd-digest", change: func(s *ForkSpec) { s.Runtime.EnvdSHA256 = "" }},
		{name: "zero-cpus", change: func(s *ForkSpec) { s.Runtime.CPUCount = 0 }},
		{name: "zero-memory", change: func(s *ForkSpec) { s.Runtime.MemoryMB = 0 }},
		{name: "zero-disk", change: func(s *ForkSpec) { s.Runtime.DiskSizeMB = 0 }},
		{name: "zero-ram", change: func(s *ForkSpec) { s.Runtime.RAMBytes = 0 }},
		{name: "oversized-private-string", change: func(s *ForkSpec) { s.AccessToken = strings.Repeat("x", 1024*1024) }},
		{name: "oversized-metadata", change: func(s *ForkSpec) { s.Metadata = map[string]string{"private": strings.Repeat("x", 1024*1024)} }},
		{name: "oversized-environment", change: func(s *ForkSpec) { s.EnvVars = map[string]string{strings.Repeat("x", 1024*1024): "private"} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spec := forkSpec()
			id, hash, length := tc.id, tc.hash, tc.length
			if tc.change != nil {
				tc.change(&spec)
				id, hash, length = "source", expectedReceiptArchiveSHA256, 3
			}
			r, err := store.ExpectedReceipt(id, hash, length, spec)
			if !errors.Is(err, ErrInvalid) || r != (Receipt{}) {
				t.Fatalf("invalid input produced a usable expectation: receipt=%+v err=%v", r, err)
			}
			if wire.requests.Load() != 0 {
				t.Fatal("invalid input reached the external backend")
			}
		})
	}
	for name, unavailable := range map[string]*Store{"nil-store": nil, "unconfigured-store": {}} {
		t.Run(name, func(t *testing.T) {
			r, err := unavailable.ExpectedReceipt("source", expectedReceiptArchiveSHA256, 3, forkSpec())
			if !errors.Is(err, ErrInvalid) || r != (Receipt{}) {
				t.Fatalf("unconfigured store produced a usable receipt: receipt=%+v err=%v", r, err)
			}
		})
	}
	if wire.requests.Load() != 0 {
		t.Fatal("invalid expectations performed backend I/O")
	}
}

func TestExpectedReceiptStoreRefusesInvalidConfigurationBeforeBackendIO(t *testing.T) {
	f, wire := newExpectedReceiptFixture(t)
	for _, tc := range []struct {
		name   string
		change func(*Config)
	}{
		{name: "insecure-endpoint", change: func(c *Config) { c.Endpoint = "http://127.0.0.1" }},
		{name: "endpoint-userinfo", change: func(c *Config) { c.Endpoint = "https://operator:secret@127.0.0.1" }},
		{name: "endpoint-path", change: func(c *Config) { c.Endpoint += "/foreign" }},
		{name: "invalid-bucket", change: func(c *Config) { c.Bucket = "Not_A_Bucket" }},
		{name: "missing-region", change: func(c *Config) { c.Region = "" }},
		{name: "zero-limit", change: func(c *Config) { c.MaxArchiveBytes = 0 }},
		{name: "negative-limit", change: func(c *Config) { c.MaxArchiveBytes = -1 }},
		{name: "over-provider-limit", change: func(c *Config) { c.MaxArchiveBytes = 5*1024*1024*1024*1024 + 1 }},
		{name: "unsafe-prefix", change: func(c *Config) { c.Prefix = "../foreign" }},
		{name: "nonnumeric-address", change: func(c *Config) { c.Addresses = []string{"foreign.invalid"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := f.config
			tc.change(&config)
			store, err := Open(config)
			if !errors.Is(err, ErrInvalid) || store != nil {
				t.Fatalf("invalid configuration exposed a store: store=%v err=%v", store, err)
			}
			if wire.requests.Load() != 0 {
				t.Fatal("invalid configuration reached the backend")
			}
		})
	}
}
