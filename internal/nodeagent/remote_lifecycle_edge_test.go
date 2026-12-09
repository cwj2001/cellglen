package nodeagent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Existing serialized archive/native ancestry models, with two opt-in native
// boundaries: a known clean restore failure and an unavailable absence proof.
// This is SQLite/Service consumer evidence, not native or Guest RAM evidence.
type remoteLifecycleEdgeEngine struct {
	*remoteSuspensionAncestryEngine
	cleanRestoreOnce bool
	absenceUnknown   bool
	capturedMembers  map[string]worker.CheckpointMember
}

func newRemoteLifecycleEdgeEngine(base *remoteSuspensionEngine) *remoteLifecycleEdgeEngine {
	return &remoteLifecycleEdgeEngine{
		remoteSuspensionAncestryEngine: &remoteSuspensionAncestryEngine{remoteSuspensionEngine: base, catalog: make(map[string]worker.CheckpointMember), pristine: make(map[string]bool), restoredHeads: make(map[string]string)},
		capturedMembers:                make(map[string]worker.CheckpointMember),
	}
}

func (e *remoteLifecycleEdgeEngine) CaptureSuspended(ctx context.Context, i core.Instance, id string, intent worker.SuspensionIntent) (string, error) {
	ref, err := e.remoteSuspensionAncestryEngine.CaptureSuspended(ctx, i, id, intent)
	if err != nil {
		return ref, err
	}
	e.model.graphMu.Lock()
	archive, exists := e.model.archives[ref]
	e.model.graphMu.Unlock()
	head, valid := archive.Graph.Head()
	if !exists || !valid {
		return ref, errors.New("captured native model Full identity unavailable")
	}
	head.ParentID = ""
	e.mu.Lock()
	e.capturedMembers[id] = head
	e.mu.Unlock()
	return ref, nil
}

func (e *remoteLifecycleEdgeEngine) RestoreSuspendedCheckpoint(ctx context.Context, i core.Instance, storage core.Storage, snapshot core.Snapshot, runtime checkpointstore.RuntimeIdentity, intent worker.SuspensionIntent) error {
	e.mu.Lock()
	clean := e.cleanRestoreOnce
	e.mu.Unlock()
	if !clean {
		return e.remoteSuspensionAncestryEngine.RestoreSuspendedCheckpoint(ctx, i, storage, snapshot, runtime, intent)
	}
	if err := e.ProvePortableSuspension(ctx, i, intent); err != nil {
		return err
	}
	e.model.graphMu.Lock()
	archive, exists := e.model.archives[snapshot.EngineRef]
	e.model.graphMu.Unlock()
	if !exists || archive.Evidence.Runtime != runtime || e.model.ProveCheckpointGraph(ctx, snapshot.ID, archive.Graph) != nil || e.ProveInstanceAbsent(ctx, i.ID) != nil {
		return errors.New("clean restore fault lacks its original complete imported source and native absence")
	}
	// An actual attempted model restore terminates before creating a run. Its
	// confirmed cleanup releases this attempt, not an unknown command's intent.
	e.mu.Lock()
	e.cleanRestoreOnce = false
	e.restoreCalls++
	e.mu.Unlock()
	return suspensionCleanFailure{}
}

func (e *remoteLifecycleEdgeEngine) ProveInstanceAbsent(ctx context.Context, id string) error {
	e.mu.Lock()
	unknown := e.absenceUnknown
	e.mu.Unlock()
	if unknown {
		return errors.New("original native run absence unavailable")
	}
	return e.suspensionStateEngine.ProveInstanceAbsent(ctx, id)
}

func (e *remoteLifecycleEdgeEngine) Remove(ctx context.Context, i core.Instance) error {
	e.mu.Lock()
	unknown := e.absenceUnknown
	e.mu.Unlock()
	if unknown {
		return disposition{}
	}
	return e.stateEngine.Remove(ctx, i)
}

func (e *remoteLifecycleEdgeEngine) RemoveSnapshot(ctx context.Context, snapshot core.Snapshot) error {
	e.mu.Lock()
	member, captured := e.capturedMembers[snapshot.ID]
	e.mu.Unlock()
	if captured {
		// Native cleanup independently authenticates its original exact member;
		// a foreign/changed Full is not a removable subset of this command.
		if err := e.remoteSuspensionEngine.ProveSuspensionBackingSubset(ctx, snapshot, member); err != nil {
			return err
		}
	}
	return e.remoteSuspensionAncestryEngine.RemoveSnapshot(ctx, snapshot)
}

func TestRemoteLifecycleCleanRestoreResuspendRematerializesOriginalArchive(t *testing.T) {
	remoteSuspensionServices(t, func(t *testing.T, h *harness, base *remoteSuspensionEngine, store *remoteSuspensionStore, service Service, local bool) {
		ctx := context.Background()
		h.stop()
		e := newRemoteLifecycleEdgeEngine(base)
		service = startRemoteSuspensionHarness(t, h, e, local)
		original, err := service.Create(ctx, h.request())
		mustOK(t, err)
		_, err = service.(SuspensionService).Suspend(ctx, original.ID, "remote", "clean-source-freeze")
		mustOK(t, err)
		published, err := h.agent.suspension(original.ID)
		mustOK(t, err)
		objects, writes := remoteSuspensionObjects(store), store.writes()
		e.mu.Lock()
		e.cleanRestoreOnce = true
		e.mu.Unlock()
		_, err = service.(SuspensionService).Resume(ctx, original.ID, "known-clean-restore")
		var failed *Error
		if !errors.As(err, &failed) || failed.Code != "execution_failed" || !failed.Cleaned {
			t.Fatalf("restore did not preserve its independently confirmed clean failure: %v", err)
		}
		retained, err := h.agent.suspension(original.ID)
		mustOK(t, err)
		if retained.Remote == nil || retained.Remote.Import == nil || retained.Remote.Import.Phase != "verified" || retained.Remote.Receipt != published.Remote.Receipt || h.agent.snapshotCount != 1 || h.agent.instanceCount != 1 || !slices.Equal(h.agent.reservedPorts[original.ID], original.Ports) {
			t.Fatal("clean failure lost exact imported-source charge, manifest receipt or original allocation")
		}
		firstImport := *retained.Remote.Import
		mustOK(t, e.ProveCheckpointImportSettled(ctx, firstImport.Fence, firstImport.Graph))
		mustOK(t, e.ProveCheckpointGraph(ctx, retained.SnapshotID, firstImport.Graph))
		mustOK(t, e.ProveInstanceAbsent(ctx, original.ID))
		resuspended, err := service.(SuspensionService).Suspend(ctx, original.ID, "remote", "resuspend-known-clean-source")
		mustOK(t, err)
		sameSuspensionIdentity(t, original, resuspended, "remote-hibernated")
		mustOK(t, e.ProveCheckpointGraphAbsent(ctx, retained.SnapshotID))
		if h.agent.snapshotCount != 0 || e.model.importAttempts != 1 || e.restoreCalls != 1 || e.captures != 1 || e.model.exports != 1 {
			t.Fatal("explicit resuspend failed to retire exactly the settled imported source")
		}
		requireRemoteArchivesRetained(t, store, objects, writes)
		running, err := service.(SuspensionService).Resume(ctx, original.ID, "fresh-resume-after-source-retirement")
		mustOK(t, err)
		sameSuspensionIdentity(t, original, running, "running")
		backed, err := h.agent.suspension(original.ID)
		mustOK(t, err)
		if len(backed.Backings) != 1 || backed.Backings[0].Kind != "imported" || backed.Backings[0].Graph == nil || backed.Backings[0].Fence == nil || !reflect.DeepEqual(*backed.Backings[0].Graph, firstImport.Graph) || *backed.Backings[0].Fence != firstImport.Fence || e.model.importAttempts != 2 || e.restoreCalls != 2 || e.captures != 1 || e.model.exports != 1 || h.agent.snapshotCount != 1 || !slices.Equal(h.agent.reservedPorts[original.ID], original.Ports) {
			t.Fatal("fresh resume did not rematerialize the exact immutable archive once with full original custody")
		}
		requireRemoteArchivesRetained(t, store, objects, writes)
		mustOK(t, service.Remove(ctx, original.ID))
		mustOK(t, e.ProveInstanceAbsent(ctx, original.ID))
		mustOK(t, h.resources.ConfirmAbsent(original.ID, h.cfg.Worker.Home))
		if h.agent.instanceCount != 0 || h.agent.snapshotCount != 0 || len(h.agent.reservedPorts[original.ID]) != 0 {
			t.Fatal("terminal cleanup did not release the exact imported backing and original ports")
		}
		requireRemoteArchivesRetained(t, store, objects, writes)
	})
}

func TestRemoteLifecycleUnknownOrUnsettledImportCannotBeRetiredAndReplayed(t *testing.T) {
	for _, fault := range []string{"unknown-restore", "unsettled-publisher"} {
		t.Run(fault, func(t *testing.T) {
			remoteSuspensionServices(t, func(t *testing.T, h *harness, base *remoteSuspensionEngine, store *remoteSuspensionStore, service Service, local bool) {
				ctx := context.Background()
				h.stop()
				e := newRemoteLifecycleEdgeEngine(base)
				service = startRemoteSuspensionHarness(t, h, e, local)
				original, err := service.Create(ctx, h.request())
				mustOK(t, err)
				_, err = service.(SuspensionService).Suspend(ctx, original.ID, "remote", "unknown-import-source")
				mustOK(t, err)
				objects, writes := remoteSuspensionObjects(store), store.writes()
				e.mu.Lock()
				e.unknownRestore = fault == "unknown-restore"
				e.cleanRestoreOnce = fault == "unsettled-publisher"
				e.mu.Unlock()
				_, err = service.(SuspensionService).Resume(ctx, original.ID, "original-owned-import")
				if fault == "unknown-restore" {
					requirePending(t, err)
				} else {
					var clean *Error
					if !errors.As(err, &clean) || !clean.Cleaned {
						t.Fatalf("fixture did not reach the known clean restore boundary: %v", err)
					}
					e.model.graphMu.Lock()
					e.model.publisherRunning = true
					e.model.graphMu.Unlock()
				}
				before, err := h.agent.suspension(original.ID)
				mustOK(t, err)
				if before.Remote == nil || before.Remote.Import == nil {
					t.Fatal("original import responsibility disappeared before the negative boundary")
				}
				imported := *before.Remote.Import
				imports, restores, removals := e.model.importAttempts, e.restoreCalls, e.model.graphRemoves
				_, err = service.(SuspensionService).Suspend(ctx, original.ID, "remote", "must-not-abandon-original-import")
				requirePending(t, err)
				_, err = service.(SuspensionService).Resume(ctx, original.ID, "must-not-replay-original-import")
				requirePending(t, err)
				after, err := h.agent.suspension(original.ID)
				mustOK(t, err)
				if after.Remote == nil || after.Remote.Import == nil || !reflect.DeepEqual(*after.Remote.Import, imported) || h.agent.snapshotCount != 1 || h.agent.instanceCount != 1 || !slices.Equal(h.agent.reservedPorts[original.ID], original.Ports) || e.model.importAttempts != imports || e.restoreCalls != restores || e.model.graphRemoves != removals {
					t.Fatal("unknown or unsettled import lost charge/custody or replayed an accepted effect")
				}
				requireRemoteArchivesRetained(t, store, objects, writes)
			})
		})
	}
}

type remoteEdgePublicationCustody struct {
	key, digest, phase, path                                   string
	payload, transport                                         []byte
	objects                                                    map[string][]byte
	writes, captures, exports, imports, restores, publications int
}

func retainRemoteEdgePublication(t *testing.T, h *harness, e *remoteLifecycleEdgeEngine, store *remoteSuspensionStore, source suspensionRecord) remoteEdgePublicationCustody {
	t.Helper()
	if source.Remote == nil || source.Remote.Receipt.Version != 0 {
		t.Fatal("fixture does not own the original unknown delivery")
	}
	retained := remoteEdgePublicationCustody{key: source.Remote.PublicationKey}
	mustOK(t, h.agent.journal.db.QueryRow("SELECT digest,phase,payload FROM checkpoint_publications WHERE key=?", retained.key).Scan(&retained.digest, &retained.phase, &retained.payload))
	mustOK(t, h.agent.journal.db.QueryRow("SELECT COUNT(*) FROM checkpoint_publications").Scan(&retained.publications))
	publication := remoteSuspensionPublication(t, h, retained.key)
	retained.path = publication.ArchivePath
	var err error
	retained.transport, err = os.ReadFile(retained.path)
	mustOK(t, err)
	retained.objects, retained.writes = remoteSuspensionObjects(store), store.writes()
	retained.captures, retained.exports, retained.imports, retained.restores = e.captures, e.model.exports, e.model.importAttempts, e.restoreCalls
	if retained.phase != "delivery" || len(retained.transport) == 0 || publication.Archive.Bytes == 0 || publication.Archive.SHA256 != digestPayload(retained.transport) {
		t.Fatal("fixture did not reach the actual retained delivery transport boundary")
	}
	return retained
}

func (retained remoteEdgePublicationCustody) requireUnchanged(t *testing.T, h *harness, e *remoteLifecycleEdgeEngine, store *remoteSuspensionStore) {
	t.Helper()
	var digest, phase string
	var payload []byte
	var publications int
	mustOK(t, h.agent.journal.db.QueryRow("SELECT digest,phase,payload FROM checkpoint_publications WHERE key=?", retained.key).Scan(&digest, &phase, &payload))
	mustOK(t, h.agent.journal.db.QueryRow("SELECT COUNT(*) FROM checkpoint_publications").Scan(&publications))
	transport, err := os.ReadFile(retained.path)
	mustOK(t, err)
	if digest != retained.digest || phase != retained.phase || !bytes.Equal(payload, retained.payload) || !bytes.Equal(transport, retained.transport) || publications != retained.publications || e.captures != retained.captures || e.model.exports != retained.exports || e.model.importAttempts != retained.imports || e.restoreCalls != retained.restores {
		t.Fatal("native disposal rewrote, settled, deleted or replayed independent unknown publication custody")
	}
	requireRemoteArchivesRetained(t, store, retained.objects, retained.writes)
}

// Hold the response to an actual manifest PUT after the upstream commit. This
// keeps the real publication worker active in delivery; no authority-map repair
// or fabricated busy marker is used.
func blockRemoteEdgeDelivery(t *testing.T, store *remoteSuspensionStore) (<-chan struct{}, func()) {
	t.Helper()
	upstream, err := url.Parse(store.config.Endpoint)
	mustOK(t, err)
	ca, err := os.ReadFile(store.config.CAFile)
	mustOK(t, err)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("original checkpoint fixture CA unavailable")
	}
	entered, release := make(chan struct{}), make(chan struct{})
	releaseOnce := sync.OnceFunc(func() { close(release) })
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}
	t.Cleanup(transport.CloseIdleConnections)
	proxy.Transport = transport
	var observed sync.Once
	proxy.ModifyResponse = func(response *http.Response) error {
		if response.Request.Method == http.MethodPut && strings.Contains(response.Request.URL.Path, "/manifests/") {
			observed.Do(func() { close(entered) })
			select {
			case <-release:
			case <-response.Request.Context().Done():
			}
		}
		return nil
	}
	server := httptest.NewTLSServer(proxy)
	t.Cleanup(server.Close)
	t.Cleanup(releaseOnce)
	path := filepath.Join(t.TempDir(), "delivery-proxy-ca.pem")
	mustOK(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
	store.config.Endpoint, store.config.CAFile = server.URL, path
	return entered, releaseOnce
}

func remoteEdgeDeliverySetup(t *testing.T, h *harness, e *remoteLifecycleEdgeEngine, service Service, expiry bool) (core.Instance, suspensionRecord) {
	t.Helper()
	request := h.request()
	if expiry {
		request.TimeoutSeconds = 6
	}
	original, err := service.Create(context.Background(), request)
	mustOK(t, err)
	_, err = service.(SuspensionService).Suspend(context.Background(), original.ID, "hibernate", "delivery-original-parent")
	mustOK(t, err)
	_, err = service.(SuspensionService).Resume(context.Background(), original.ID, "delivery-parent-resume")
	mustOK(t, err)
	backed, err := h.agent.suspension(original.ID)
	mustOK(t, err)
	if len(backed.Backings) != 1 || backed.Backings[0].Kind != "captured" || h.agent.snapshotCount != 1 {
		t.Fatal("fixture lacks the actual restored run's charged captured ancestry")
	}
	return original, backed
}

func TestRemoteLifecycleUnknownDeliveryTerminalRetiresNativeChildAndBackings(t *testing.T) {
	for _, terminal := range []string{"delete", "expiry"} {
		t.Run(terminal, func(t *testing.T) {
			remoteSuspensionServices(t, func(t *testing.T, h *harness, base *remoteSuspensionEngine, store *remoteSuspensionStore, service Service, local bool) {
				ctx := context.Background()
				h.stop()
				e := newRemoteLifecycleEdgeEngine(base)
				service = startRemoteSuspensionHarness(t, h, e, local)
				original, parent := remoteEdgeDeliverySetup(t, h, e, service, terminal == "expiry")
				store.mu.Lock()
				store.loseCommitACK = true
				store.mu.Unlock()
				_, err := service.(SuspensionService).Suspend(ctx, original.ID, "remote", "delivery-unknown-child")
				requirePending(t, err)
				source, err := h.agent.suspension(original.ID)
				mustOK(t, err)
				retained := retainRemoteEdgePublication(t, h, e, store, source)
				mustOK(t, e.ProveInstanceAbsent(ctx, original.ID))
				if h.agent.snapshotCount != 2 || len(source.Backings) != 1 || source.Backings[0].SnapshotID != parent.Backings[0].SnapshotID {
					t.Fatal("unknown delivery released its current child or ancestor charge before native retirement")
				}
				e.nativeMu.Lock()
				cleanupBefore := len(e.cleanup)
				e.nativeMu.Unlock()
				if terminal == "delete" {
					mustOK(t, service.Remove(ctx, original.ID))
				} else {
					time.Sleep(time.Until(original.ExpiresAt) + 10*time.Millisecond)
					deadline := time.Now().Add(4 * time.Second)
					for {
						h.agent.mu.Lock()
						_, phase, readErr := h.agent.journal.instance(original.ID)
						h.agent.mu.Unlock()
						mustOK(t, readErr)
						if phase == "removed" {
							break
						}
						if time.Now().After(deadline) {
							t.Fatal("original expiry retained disposable native child/backings behind independent unknown S3 delivery")
						}
						time.Sleep(10 * time.Millisecond)
					}
				}
				mustOK(t, e.ProveCheckpointGraphAbsent(ctx, source.SnapshotID))
				mustOK(t, e.ProveCheckpointGraphAbsent(ctx, parent.Backings[0].SnapshotID))
				mustOK(t, e.ProveInstanceAbsent(ctx, original.ID))
				mustOK(t, h.resources.ConfirmAbsent(original.ID, h.cfg.Worker.Home))
				e.nativeMu.Lock()
				retired := slices.Clone(e.cleanup[cleanupBefore:])
				e.nativeMu.Unlock()
				if !slices.Equal(retired, []string{source.SnapshotID, parent.Backings[0].SnapshotID}) || h.agent.snapshotCount != 0 || h.agent.instanceCount != 0 || len(h.agent.reservedPorts[original.ID]) != 0 {
					t.Fatal("terminal delivery disposal did not release exact child-before-ancestor/instance/port custody")
				}
				retained.requireUnchanged(t, h, e, store)
			})
		})
	}
}

func TestRemoteLifecycleUnknownDeliveryRetainsUnprovenNativeCustody(t *testing.T) {
	for _, fault := range []string{"busy-writer", "native-absence", "unproven-subset"} {
		t.Run(fault, func(t *testing.T) {
			remoteSuspensionServices(t, func(t *testing.T, h *harness, base *remoteSuspensionEngine, store *remoteSuspensionStore, service Service, local bool) {
				ctx := context.Background()
				h.stop()
				e := newRemoteLifecycleEdgeEngine(base)
				var entered <-chan struct{}
				var release func()
				if fault == "busy-writer" {
					entered, release = blockRemoteEdgeDelivery(t, store)
				}
				service = startRemoteSuspensionHarness(t, h, e, local)
				original, _ := remoteEdgeDeliverySetup(t, h, e, service, false)
				store.mu.Lock()
				store.loseCommitACK = true
				store.mu.Unlock()
				done := make(chan error, 1)
				if fault == "busy-writer" {
					go func() {
						_, err := service.(SuspensionService).Suspend(ctx, original.ID, "remote", "busy-original-delivery")
						done <- err
					}()
					select {
					case <-entered:
					case <-time.After(5 * time.Second):
						t.Fatal("original publication did not reach active manifest delivery")
					}
				} else {
					_, err := service.(SuspensionService).Suspend(ctx, original.ID, "remote", "unknown-guarded-delivery")
					requirePending(t, err)
				}
				source, err := h.agent.suspension(original.ID)
				mustOK(t, err)
				retained := retainRemoteEdgePublication(t, h, e, store, source)
				switch fault {
				case "native-absence":
					e.mu.Lock()
					e.absenceUnknown = true
					e.mu.Unlock()
				case "unproven-subset":
					// Change the real retained native Full, not the accepted Node
					// witness or the immutable publication/transport specification.
					e.model.graphMu.Lock()
					ref := "platform-" + source.SnapshotID + ":capture"
					archive := e.model.archives[ref]
					archive.Graph.Members = slices.Clone(archive.Graph.Members)
					for index := range archive.Graph.Members {
						if archive.Graph.Members[index].ID == archive.Graph.HeadID {
							archive.Graph.Members[index].Digest = "sha256:" + strings.Repeat("f", 64)
							if archive.Graph.Members[index].Digest == archive.Evidence.NativeDigest {
								archive.Graph.Members[index].Digest = "sha256:" + strings.Repeat("e", 64)
							}
						}
					}
					e.model.archives[ref] = archive
					e.model.graphMu.Unlock()
				}
				requirePending(t, service.Remove(ctx, original.ID))
				if h.agent.snapshotCount != 2 || h.agent.instanceCount != 1 || !slices.Equal(h.agent.reservedPorts[original.ID], original.Ports) || len(e.artifacts) != 2 {
					t.Fatal("busy or unproven native custody released child/backing/instance/port charges")
				}
				retained.requireUnchanged(t, h, e, store)
				if release != nil {
					release()
					requirePending(t, <-done)
					retained.requireUnchanged(t, h, e, store)
				}
			})
		})
	}
}
