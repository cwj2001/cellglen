package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

func dnsDaemonFixture(t *testing.T, q *queryTestHarness) (*daemonServer, firecracker.DomainDNSRequest) {
	t.Helper()
	policy := filepath.Join(t.TempDir(), "policy.json")
	atomicWriteFile(t, policy, []byte(`{"generation":1}`))
	d := newDaemonServer(filepath.Join(shortSocketDir(t), "dns.sock"), policy, nil)
	d.lockPolicy = func(path string) (io.Closer, error) {
		f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			return nil, err
		}
		if err := unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
			f.Close()
			return nil, err
		}
		return f, nil
	}
	q.cfg.NodeUID = testDaemonNodeUID()
	slots := t.TempDir()
	d.openAuth = func(*pidfdReaper) (*authority, error) {
		f, err := os.Open(slots)
		if err != nil {
			return nil, err
		}
		return &authority{config: q.cfg, slots: f, slotFileCheck: allowSlotFile}, nil
	}
	d.dnsDeps = func(*authority) domainQueryDeps { return q.deps() }
	return d, firecracker.DomainDNSRequest{
		Version: 1, Receipt: q.slotState.Receipt, ExecutionCutoff: q.now.Add(time.Minute),
		Query: makeGuestQuery(t, 42, "api.example.com", dnsmessage.TypeA),
	}
}

func TestDaemonDNSIsolatedAdmission(t *testing.T) {
	q := newQueryTestHarness(t)
	d, req := dnsDaemonFixture(t, q)
	d.readSem = make(chan struct{}, 1)
	fillDaemonPermits(d.sem)
	fillDaemonPermits(d.waitSem)
	// Park a real exchange in the last DNS permit with both lifecycle
	// budgets exhausted. It must no longer occupy the only read permit.
	if cap(d.dnsSem) != 64 {
		t.Fatalf("DNS admission capacity = %d, want 64", cap(d.dnsSem))
	}
	for range 63 {
		d.dnsSem <- struct{}{}
	}
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	q.onUpstream = func(query []byte) ([]byte, error) {
		close(entered)
		<-release
		return makeUpstreamAReply(query, [4]byte{198, 51, 100, 77}, 60), nil
	}
	sock := startTestDaemonServer(t, d)
	wire, err := json.Marshal(req)
	uffdMust(t, err)
	args := []string{"--id", q.slotState.ID, "--slot", "1"}
	conn := dialDaemonAdmissionTest(t, sock)
	writeDaemonAdmissionTest(t, conn, "net-dns", args, wire)
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("net-dns queued behind lifecycle")
	}
	awaitDaemonPermits(t, d.readSem, 0)
	busy := dialDaemonAdmissionTest(t, sock)
	writeDaemonAdmissionTest(t, busy, "net-dns", args, wire)
	readDaemonAdmissionTest(t, busy, errDaemonBusy.Error(), "")
	<-d.sem
	<-d.waitSem
	list := dialDaemonAdmissionTest(t, sock)
	writeDaemonAdmissionTest(t, list, "list", nil, nil)
	readDaemonAdmissionTest(t, list, "", "[]\n")
	expectDaemonPing(t, sock, "")
	unblock()
	resp, out, fd, err := firecracker.ReadHelperRPCResponse(conn)
	uffdMust(t, err)
	if !resp.OK || fd != nil {
		t.Fatalf("admitted DNS failed: %+v", resp)
	}
	answer, err := firecracker.DecodeDomainDNSResponse(out)
	uffdMust(t, err)
	if answer.LeaseExpiresAt.IsZero() || q.upstreamHit.Load() != 1 {
		t.Fatalf("expected one installed lease, got %+v, hits=%d", answer, q.upstreamHit.Load())
	}
	awaitDaemonPermits(t, d.dnsSem, 63)
}

func TestDaemonDNSReacquiresAuthorityAfterPolicyApply(t *testing.T) {
	for _, scenario := range []string{"policy-replaced", "peer-revoked", "slot-retired", "fresh-install", "native-mismatch"} {
		t.Run(scenario, func(t *testing.T) {
			q := newQueryTestHarness(t)
			d, req := dnsDaemonFixture(t, q)
			var opened, verified atomic.Int32
			open := d.openAuth
			d.openAuth = func(r *pidfdReaper) (*authority, error) {
				h, err := open(r)
				if err == nil && opened.Add(1) == 2 && scenario == "peer-revoked" {
					h.config.NodeUID++
				}
				return h, err
			}
			d.verifyPeer = func(cred unix.Ucred, cfg firecracker.JailConfig) error {
				verified.Add(1)
				return defaultDaemonVerifyPeer(cred, cfg)
			}
			d.dnsDeps = func(h *authority) domainQueryDeps {
				deps := q.deps()
				deps.jailConfig = func() firecracker.JailConfig { return h.config }
				if opened.Load() == 1 {
					deps.leaseDeps.saveState = func(state) error {
						t.Error("attempted to commit via retired phase-one authority")
						return os.ErrClosed
					}
				} else if scenario == "native-mismatch" {
					deps.inspectNet = func(state) (uint32, error) { return 0, errors.New("installed network policy mismatch") }
				}
				return deps
			}
			upstream, release := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			q.onUpstream = func(query []byte) ([]byte, error) {
				close(upstream)
				<-release
				return makeUpstreamAReply(query, [4]byte{198, 51, 100, 77}, 60), nil
			}
			contention := make(chan struct{}, 1)
			lock := d.lockPolicy
			d.lockPolicy = func(path string) (io.Closer, error) {
				f, err := lock(path)
				if errors.Is(err, unix.EWOULDBLOCK) {
					select {
					case contention <- struct{}{}:
					default:
					}
				}
				return f, err
			}
			sock := startTestDaemonServer(t, d)
			oldUID := daemonTestServerUID
			daemonTestServerUID = uint32(os.Geteuid())
			t.Cleanup(func() { daemonTestServerUID = oldUID })
			t.Setenv(firecracker.HelperDaemonSocketEnv, sock)
			result := make(chan error, 1)
			go func() {
				resp, err := firecracker.QueryDomainDNS(t.Context(), "/usr/bin/vmm-helper", "sbx-1", 1, req)
				if err == nil && (resp.RCode != 0 || resp.LeaseExpiresAt.IsZero()) {
					t.Errorf("unconfirmed DNS reply: %+v", resp)
				}
				result <- err
			}()
			select {
			case <-upstream:
			case err := <-result:
				t.Fatalf("DNS failed before exchange: %v", err)
			case <-time.After(2 * time.Second):
				t.Fatal("upstream not reached")
			}
			d.mu.Lock()
			refs := d.cached.refs
			d.mu.Unlock()
			if refs != 0 || q.locksHeld.Load() != 0 {
				t.Fatalf("upstream held authority refs=%d slot locks=%d", refs, q.locksHeld.Load())
			}
			// A policy writer can take LOCK_EX while the upstream call is
			// parked. Keep it across the first phase-two acquisition attempt.
			writer, err := unprivLockPolicy(d.policyPath, true)
			uffdMust(t, err)
			defer writer.Close()
			if scenario == "policy-replaced" || scenario == "peer-revoked" {
				atomicWriteFile(t, d.policyPath, []byte(`{"generation":2}`))
			} else {
				// Eviction without a policy change must still use fresh handles.
				d.evictIdleAuthority()
			}
			if scenario == "slot-retired" {
				q.slotState.Receipt.Birth = "replacement-birth"
			}
			unblock()
			select {
			case <-contention:
			case <-time.After(time.Second):
				t.Fatal("installer did not retake the policy lock")
			}
			uffdMust(t, writer.Close())
			select {
			case err = <-result:
			case <-time.After(2 * time.Second):
				t.Fatal("installer did not finish after policy writer released lock")
			}
			if opened.Load() != 2 || verified.Load() != 2 || q.locksHeld.Load() != 0 {
				t.Fatalf("authority opens=%d peer checks=%d locks held=%d", opened.Load(), verified.Load(), q.locksHeld.Load())
			}
			if scenario == "fresh-install" {
				if err != nil || q.saveCount.Load() == 0 {
					t.Fatalf("fresh authority failed to commit: %v", err)
				}
				return
			}
			if err == nil || errors.Is(err, firecracker.ErrNetworkIntegrity) != (scenario == "native-mismatch") || q.saveCount.Load() != 0 {
				t.Fatalf("wrong DNS failure classification or stale commit: err=%v writes=%d", err, q.saveCount.Load())
			}
			if scenario == "peer-revoked" && q.locksTaken.Load() != 1 {
				t.Fatal("revoked peer reached the new authority's slot")
			}
		})
	}
}

func TestDNSPolicyLockBoundedOnlyForContendedInstaller(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, tc := range []struct {
			install bool
			err     error
			want    time.Duration
		}{{false, unix.EWOULDBLOCK, 0}, {true, unix.EPERM, 0}, {true, unix.EWOULDBLOCK, 150 * time.Millisecond}} {
			start := time.Now()
			_, err := dnsPolicyLock(t.Context(), "", func(string) (io.Closer, error) { return nil, tc.err }, tc.install)
			if !errors.Is(err, tc.err) || time.Since(start) != tc.want {
				t.Fatalf("install=%t %v waited %s: %v", tc.install, tc.err, time.Since(start), err)
			}
		}
	})
}
