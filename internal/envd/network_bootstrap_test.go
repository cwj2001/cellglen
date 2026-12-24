// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	networkTestToken   = "guest-network-test-token"
	networkEndpoint    = "/bootstrap/network-v1"
	networkEth0        = "proc/sys/net/ipv6/conf/eth0/"
	networkWitness     = "run/platform-network/ipv6"
	networkDNS         = "etc/resolv.conf"
	networkKeep        = `{"resolvMode":"keep"}`
	networkFallbackDNS = "options timeout:1 attempts:1 ndots:1\nnameserver 127.0.0.1\n"
)

func requireNetworkOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type networkTestGuest struct {
	t      *testing.T
	root   string
	server *Server
	calls  [][]string
}

func newNetworkTestGuest(t *testing.T) *networkTestGuest {
	t.Helper()
	g := &networkTestGuest{t: t, root: t.TempDir()}
	for _, dir := range []string{"etc", "run", networkEth0} {
		g.mkdir(dir, 0o755)
	}
	g.server = NewServer(Config{
		Version:              "0.10.1",
		NetworkRootDir:       g.root,
		NetworkExpectedOwner: func() (uint32, uint32) { return uint32(os.Geteuid()), uint32(os.Getegid()) },
		NetworkIPRunner: func(_ context.Context, args ...string) error {
			g.calls = append(g.calls, args)
			return nil
		},
	})
	t.Cleanup(g.server.Close)
	return g
}

func (g *networkTestGuest) path(rel string) string { return filepath.Join(g.root, rel) }

func (g *networkTestGuest) mkdir(rel string, mode fs.FileMode) {
	g.t.Helper()
	requireNetworkOK(g.t, os.MkdirAll(g.path(rel), mode))
	requireNetworkOK(g.t, os.Chmod(g.path(rel), mode))
}

func (g *networkTestGuest) file(rel, content string, mode fs.FileMode) {
	g.t.Helper()
	requireNetworkOK(g.t, os.WriteFile(g.path(rel), []byte(content), mode))
	requireNetworkOK(g.t, os.Chmod(g.path(rel), mode))
}

func (g *networkTestGuest) checkFile(rel, content string, mode fs.FileMode) {
	g.t.Helper()
	info, err := os.Lstat(g.path(rel))
	requireNetworkOK(g.t, err)
	if info.Mode() != mode {
		g.t.Errorf("%s mode = %v, want %v", rel, info.Mode(), mode)
	}
	data, err := os.ReadFile(g.path(rel))
	requireNetworkOK(g.t, err)
	if string(data) != content {
		g.t.Errorf("%s = %q, want %q", rel, data, content)
	}
}

func (g *networkTestGuest) request(method, path, body, token, user, pass string, status int) *httptest.ResponseRecorder {
	g.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set(accessTokenHeader, token)
	if user != "" {
		r.SetBasicAuth(user, pass)
	}
	w := httptest.NewRecorder()
	g.server.Handler().ServeHTTP(w, r)
	if w.Code != status {
		g.t.Fatalf("%s %s = %d %s, want %d", method, path, w.Code, w.Body.String(), status)
	}
	return w
}

func (g *networkTestGuest) init(network string, status int) *httptest.ResponseRecorder {
	g.t.Helper()
	body := `{"accessToken":"` + networkTestToken + `","defaultUser":"custom","defaultWorkdir":"/custom","envVars":{"A2_NETWORK_TEST":"set"}`
	if network != "" {
		body += `,"guestNetwork":` + network
	}
	return g.request(http.MethodPost, "/init", body+"}", "", "", "", status)
}

func (g *networkTestGuest) bootstrap(body string, status int) *httptest.ResponseRecorder {
	g.t.Helper()
	return g.request(http.MethodPost, networkEndpoint, body, networkTestToken, "root", "", status)
}

func checkNetworkHeaders(t *testing.T, w *httptest.ResponseRecorder, want map[string]string) {
	t.Helper()
	for name, value := range want {
		if got := w.Header().Values(name); len(got) != 1 || got[0] != value {
			t.Errorf("%s = %q, want exactly [%q]", name, got, value)
		}
	}
	if w.Body.Len() != 0 {
		t.Errorf("expected empty body, got %q", w.Body.String())
	}
}

func TestGuestNetworkInitIPv4(t *testing.T) {
	g := newNetworkTestGuest(t)
	g.file(networkEth0+"disable_ipv6", "0\n", 0o644)
	g.file("etc/user-dns", "old DNS\n", 0o600)
	requireNetworkOK(t, os.Symlink("user-dns", g.path(networkDNS)))
	w := g.init(`{"resolvMode":"replace","resolvers":["172.30.0.1","2001:db8::53"]}`, http.StatusNoContent)
	checkNetworkHeaders(t, w, map[string]string{
		"Cache-Control": "no-store", "X-Envd-Version": "0.10.1", "X-Envd-Guest-Network": "applied-v1", "X-Envd-Init-Ready": "ready-v1",
		"X-Envd-Process-Env-Mode": "explicit-v1", "X-Envd-Storage-Bootstrap": "transaction-v1",
	})
	g.checkFile(networkDNS, "options timeout:1 attempts:1 ndots:1\nnameserver 172.30.0.1\nnameserver 2001:db8::53\n", 0o644)
	g.checkFile("etc/user-dns", "old DNS\n", 0o600)
	g.checkFile(networkEth0+"disable_ipv6", "1\n", 0o644)
	if len(g.calls) != 0 {
		t.Fatalf("IPv4 invoked ip: %v", g.calls)
	}
}

func TestGuestNetworkHealthAndLegacyInit(t *testing.T) {
	g := newNetworkTestGuest(t)
	w := g.request(http.MethodGet, "/health", "", "", "", "", http.StatusNoContent)
	checkNetworkHeaders(t, w, map[string]string{
		"Cache-Control": "no-store", "Content-Type": "", "X-Envd-Version": "0.10.1", "X-Envd-Guest-Network": "native-v1",
		"X-Envd-Process-Env-Mode": "explicit-v1", "X-Envd-Init-Ready": "init-ready-v1",
	})
	w = g.request(http.MethodPost, "/init", `{}`, "", "", "", http.StatusNoContent)
	for _, name := range []string{"X-Envd-Guest-Network", "X-Envd-Init-Ready"} {
		if got := w.Header().Values(name); len(got) != 0 {
			t.Errorf("tokenless legacy init emitted %s = %v", name, got)
		}
	}
	w = g.request(http.MethodGet, "/health", "", "", "", "", http.StatusNoContent)
	if got := w.Header().Values("X-Envd-Init-Ready"); len(got) != 0 {
		t.Errorf("health advertised consumed tokenless init: %v", got)
	}
}

func TestGuestNetworkInitKeepsPristineIPv4(t *testing.T) {
	g := newNetworkTestGuest(t)
	g.file(networkDNS, networkFallbackDNS, 0o644)
	disable := networkEth0 + "disable_ipv6"
	g.file(disable, "1\n", 0o644)
	old := time.Unix(1700000000, 0)
	requireNetworkOK(t, os.Chtimes(g.path(disable), old, old))
	before, err := os.Lstat(g.path(networkDNS))
	requireNetworkOK(t, err)

	g.init(`{"resolvMode":"replace"}`, http.StatusNoContent)
	after, err := os.Lstat(g.path(networkDNS))
	requireNetworkOK(t, err)
	if !os.SameFile(before, after) {
		t.Fatal("replaced the already-correct resolver inode")
	}
	g.checkFile(networkDNS, networkFallbackDNS, 0o644)
	sysctl, err := os.Stat(g.path(disable))
	requireNetworkOK(t, err)
	if !sysctl.ModTime().Equal(old) {
		t.Fatal("rewrote already-disabled IPv6 sysctl")
	}
	g.checkFile(disable, "1\n", 0o644)

	// Recheck both files on each call; nothing observed at init excuses later drift.
	g.file(networkDNS, strings.Replace(networkFallbackDNS, "127.0.0.1", "127.0.0.2", 1), 0o644)
	g.file(disable, "0\n", 0o644)
	g.bootstrap(`{"resolvMode":"replace"}`, http.StatusNoContent)
	after, err = os.Lstat(g.path(networkDNS))
	requireNetworkOK(t, err)
	if os.SameFile(before, after) {
		t.Fatal("did not atomically replace the modified resolver")
	}
	g.checkFile(networkDNS, networkFallbackDNS, 0o644)
	g.checkFile(disable, "1\n", 0o644)
}

func TestGuestNetworkInitReplacesUnsafeOrDifferentResolver(t *testing.T) {
	for _, name := range []string{"symlink", "hardlink", "FIFO", "wrong permissions", "special bits", "oversized", "slot DNS", "custom DNS"} {
		t.Run(name, func(t *testing.T) {
			g := newNetworkTestGuest(t)
			payload := `{"resolvMode":"replace"}`
			want := networkFallbackDNS
			switch name {
			case "symlink", "hardlink":
				g.file("etc/other", networkFallbackDNS, 0o644)
				if name == "symlink" {
					requireNetworkOK(t, os.Symlink("other", g.path(networkDNS)))
				} else {
					requireNetworkOK(t, os.Link(g.path("etc/other"), g.path(networkDNS)))
				}
			case "FIFO":
				requireNetworkOK(t, unix.Mkfifo(g.path(networkDNS), 0o644))
			case "wrong permissions":
				g.file(networkDNS, networkFallbackDNS, 0o664)
			case "special bits":
				g.file(networkDNS, networkFallbackDNS, os.ModeSetuid|0o644)
			case "oversized":
				g.file(networkDNS, networkFallbackDNS+strings.Repeat("x", 2048), 0o644)
			case "slot DNS":
				g.file(networkDNS, networkFallbackDNS, 0o644)
				payload = `{"resolvMode":"replace","resolvers":["172.30.0.1"]}`
				want = "options timeout:1 attempts:1 ndots:1\nnameserver 172.30.0.1\n"
			case "custom DNS":
				g.file(networkDNS, networkFallbackDNS, 0o644)
				payload = `{"resolvMode":"replace","resolvers":["192.0.2.53","2001:db8::53"]}`
				want = "options timeout:1 attempts:1 ndots:1\nnameserver 192.0.2.53\nnameserver 2001:db8::53\n"
			}
			before, err := os.Lstat(g.path(networkDNS))
			requireNetworkOK(t, err)
			g.init(payload, http.StatusNoContent)
			after, err := os.Lstat(g.path(networkDNS))
			requireNetworkOK(t, err)
			if os.SameFile(before, after) {
				t.Fatal("unsafe or different resolver was not atomically replaced")
			}
			g.checkFile(networkDNS, want, 0o644)
			if name == "symlink" || name == "hardlink" {
				g.checkFile("etc/other", networkFallbackDNS, 0o644)
			}
		})
	}
}

func (g *networkTestGuest) checkUninitialized(envs map[string]string) {
	g.t.Helper()
	if g.server.initialized.Load() || g.server.tokens.IsSet() || g.server.defUser != "user" || g.server.defWorkdir != "" || !maps.Equal(g.server.copyDefaultEnvs(), envs) {
		g.t.Fatal("failed network init mutated server identity or defaults")
	}
	if _, err := os.Lstat(g.path(networkDNS)); !os.IsNotExist(err) && !errors.Is(err, syscall.ENOTDIR) {
		g.t.Fatalf("unexpected DNS path after failed init: %v", err)
	}
	if len(g.calls) != 0 {
		g.t.Fatalf("failed init invoked ip: %v", g.calls)
	}
}

func TestGuestNetworkInitRejectsInvalidConfigBeforeMutation(t *testing.T) {
	for name, config := range map[string]string{
		"mode":                   `{"resolvMode":"merge"}`,
		"invalid resolver":       `{"resolvMode":"replace","resolvers":["300.0.0.1"]}`,
		"injected newline":       `{"resolvMode":"replace","resolvers":["1.1.1.1\noptions rotate"]}`,
		"noncanonical resolver":  `{"resolvMode":"replace","resolvers":["2001:0db8::1"]}`,
		"scoped resolver":        `{"resolvMode":"replace","resolvers":["fe80::1%eth0"]}`,
		"too many resolvers":     `{"resolvMode":"replace","resolvers":[` + strings.Repeat(`"1.1.1.1",`, 16) + `"1.1.1.1"]}`,
		"non-/64 address":        `{"resolvMode":"replace","ipv6":{"address":"2001:db8::2/63","gateway":"2001:db8::1"}}`,
		"mapped address":         `{"resolvMode":"replace","ipv6":{"address":"::ffff:192.0.2.2/64","gateway":"2001:db8::1"}}`,
		"mapped gateway":         `{"resolvMode":"replace","ipv6":{"address":"2001:db8::2/64","gateway":"::ffff:192.0.2.1"}}`,
		"scoped gateway":         `{"resolvMode":"replace","ipv6":{"address":"2001:db8::2/64","gateway":"fe80::1%eth0"}}`,
		"missing stale DNS":      `{"resolvMode":"replace-if-stale-slot-dns"}`,
		"noncanonical stale DNS": `{"resolvMode":"replace-if-stale-slot-dns","staleSlotDns":"2001:0db8::1"}`,
		"unexpected stale DNS":   `{"resolvMode":"keep","staleSlotDns":"172.30.0.1"}`,
	} {
		t.Run(name, func(t *testing.T) {
			g := newNetworkTestGuest(t)
			g.file(networkEth0+"disable_ipv6", "0\n", 0o644)
			envs := g.server.copyDefaultEnvs()
			g.init(config, http.StatusBadRequest)
			g.checkUninitialized(envs)
			g.checkFile(networkEth0+"disable_ipv6", "0\n", 0o644)
		})
	}
}

func TestGuestNetworkInitRejectsUnsafeParents(t *testing.T) {
	for _, dir := range []string{"etc", "run"} {
		for _, problem := range []string{"symlink", "world-writable", "sticky", "wrong-owner", "not-directory", "missing"} {
			t.Run(dir+"/"+problem, func(t *testing.T) {
				g := newNetworkTestGuest(t)
				g.file(networkEth0+"disable_ipv6", "0\n", 0o644)
				switch problem {
				case "world-writable":
					requireNetworkOK(t, os.Chmod(g.path(dir), 0o777))
				case "sticky":
					requireNetworkOK(t, os.Chmod(g.path(dir), os.ModeSticky|0o755))
				case "wrong-owner":
					g.server.networkExpectedOwner = func() (uint32, uint32) { return uint32(os.Geteuid()) ^ 1, uint32(os.Getegid()) }
				case "symlink", "not-directory", "missing":
					requireNetworkOK(t, os.Remove(g.path(dir)))
					if problem == "symlink" {
						g.mkdir("alternate", 0o755)
						requireNetworkOK(t, os.Symlink("alternate", g.path(dir)))
					} else if problem == "not-directory" {
						g.file(dir, "not a directory", 0o755)
					}
				}
				envs := g.server.copyDefaultEnvs()
				g.init(`{"resolvMode":"replace"}`, http.StatusInternalServerError)
				g.checkUninitialized(envs)
				g.checkFile(networkEth0+"disable_ipv6", "0\n", 0o644)
			})
		}
	}
}

func ipv6NetworkJSON(restored bool, address, gateway string) string {
	return fmt.Sprintf(`{"resolvMode":"keep","restored":%t,"ipv6":{"address":%q,"gateway":%q}}`, restored, address, gateway)
}

func (g *networkTestGuest) ipv6Sysctls() {
	for _, name := range []string{"accept_ra", "autoconf", "accept_dad", "disable_ipv6"} {
		g.file(networkEth0+name, "1\n", 0o644)
	}
}

func TestGuestNetworkIPv6FreshAndRestored(t *testing.T) {
	g := newNetworkTestGuest(t)
	g.ipv6Sysctls()
	old, next := "2001:db8:100:1::2/64", "2001:db8:100:2::2/64"
	oldGW, nextGW := "2001:db8:100:1::1", "2001:db8:100:2::1"
	g.init(ipv6NetworkJSON(false, old, oldGW), http.StatusNoContent)
	for _, name := range []string{"accept_ra", "autoconf", "accept_dad", "disable_ipv6"} {
		g.checkFile(networkEth0+name, "0\n", 0o644)
	}
	info, err := os.Lstat(g.path("run/platform-network"))
	requireNetworkOK(t, err)
	if info.Mode() != (os.ModeDir | 0o700) {
		t.Fatalf("platform network mode: %v", info.Mode())
	}
	g.checkFile(networkWitness, old+"\n", 0o600)
	for range 2 {
		w := g.bootstrap(ipv6NetworkJSON(true, next, nextGW), http.StatusNoContent)
		checkNetworkHeaders(t, w, map[string]string{"Cache-Control": "no-store"})
		g.checkFile(networkWitness, next+"\n", 0o600)
	}
	want := [][]string{
		{"-6", "addr", "replace", old, "dev", "eth0", "nodad"},
		{"-6", "route", "replace", "default", "via", oldGW, "dev", "eth0"},
		{"-6", "addr", "del", old, "dev", "eth0"},
		{"-6", "addr", "replace", next, "dev", "eth0", "nodad"},
		{"-6", "route", "replace", "default", "via", nextGW, "dev", "eth0"},
		{"-6", "addr", "replace", next, "dev", "eth0", "nodad"},
		{"-6", "route", "replace", "default", "via", nextGW, "dev", "eth0"},
	}
	if !reflect.DeepEqual(g.calls, want) {
		t.Fatalf("ip commands = %v, want %v", g.calls, want)
	}
}

func TestGuestNetworkIPv6ReaperWaitsForIP(t *testing.T) {
	g := newNetworkTestGuest(t)
	g.ipv6Sysctls()
	pm := g.server.procs
	reaped := make(chan error, 1)
	g.server.networkIPRunner = func(ctx context.Context, args ...string) error {
		cmd := exec.CommandContext(ctx, "/bin/true", args...)
		if args[1] != "addr" {
			return cmd.Run()
		}
		requireNetworkOK(t, cmd.Start())
		defer func() { requireNetworkOK(t, cmd.Wait()) }()

		// Leave a real zombie for cmd.Wait, but simulate envd being PID 1.
		pid := cmd.Process.Pid
		requireNetworkOK(t, unix.Waitid(unix.P_PID, pid, &unix.Siginfo{}, unix.WEXITED|unix.WNOWAIT, nil))
		dir := fmt.Sprintf("proc/%d", pid)
		g.mkdir(dir, 0o755)
		g.file(dir+"/stat", fmt.Sprintf("%d (ip) Z 1\n", pid), 0o644)
		if len(pm.list()) != 0 {
			t.Fatal("internal ip command visible in process list")
		}

		// Before the reaper starts, runGuestIP must hold a read lock:
		// writers are excluded, but another reader can still enter.
		if pm.spawnMu.TryLock() {
			pm.spawnMu.Unlock()
			t.Fatal("runGuestIP left spawnMu unlocked before cmd.Wait")
		}
		if !pm.spawnMu.TryRLock() {
			t.Fatal("spawnMu already blocks readers before the reaper starts")
		}
		pm.spawnMu.RUnlock()

		go func() {
			pm.reapOrphanedZombiesIn(g.path("proc"), func(pid int) {
				var ws unix.WaitStatus
				_, err := unix.Wait4(pid, &ws, unix.WNOHANG, nil)
				reaped <- err
			})
		}()

		// The reaper locks spawnMu before scanning /proc. While runGuestIP
		// still holds its read lock, only a queued writer can stop new readers.
		deadline := time.Now().Add(2 * time.Second)
		for pm.spawnMu.TryRLock() {
			pm.spawnMu.RUnlock()
			if time.Now().After(deadline) {
				t.Fatal("reaper did not queue on spawnMu")
			}
			runtime.Gosched()
		}
		select {
		case err := <-reaped:
			t.Fatalf("reaper reached ip before cmd.Wait: %v", err)
		default:
		}
		var info unix.Siginfo
		requireNetworkOK(t, unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT|unix.WNOHANG, nil))
		if info.Signo != int32(unix.SIGCHLD) {
			t.Fatal("ip is not waitable while the reaper is blocked")
		}
		return nil
	}

	g.init(ipv6NetworkJSON(false, "2001:db8::2/64", "2001:db8::1"), http.StatusNoContent)
	select {
	case err := <-reaped:
		// Only the stale simulated /proc entry remains after cmd.Wait.
		if !errors.Is(err, unix.ECHILD) {
			t.Fatalf("reaper Wait4 after ip exited: %v, want ECHILD", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reaper did not resume after ip exited")
	}
}

func TestGuestIPCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, pm := range []*processManager{nil, newProcessManager(nil)} {
		s := &Server{procs: pm, networkIPRunner: func(ctx context.Context, args ...string) error {
			return exec.CommandContext(ctx, "/bin/true", args...).Run()
		}}
		if err := s.runGuestIP(ctx, "-6", "addr", "show"); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled ip: %v, want context.Canceled", err)
		}
		if pm != nil {
			if !pm.spawnMu.TryLock() {
				t.Fatal("canceled ip still blocks the reaper")
			}
			pm.spawnMu.Unlock()
		}
	}
}

func TestGuestNetworkRestoreRejectsUnsafeWitness(t *testing.T) {
	const good = "2001:db8::2/64\n"
	for name, test := range map[string]func(*networkTestGuest){
		"missing directory": func(g *networkTestGuest) { requireNetworkOK(g.t, os.Remove(g.path("run/platform-network"))) },
		"symlink directory": func(g *networkTestGuest) {
			requireNetworkOK(g.t, os.Rename(g.path("run/platform-network"), g.path("run/other")))
			g.file("run/other/ipv6", good, 0o600)
			requireNetworkOK(g.t, os.Symlink("other", g.path("run/platform-network")))
		},
		"unsafe directory mode": func(g *networkTestGuest) { g.mkdir("run/platform-network", 0o755); g.file(networkWitness, good, 0o600) },
		"missing witness":       func(*networkTestGuest) {},
		"symlink witness": func(g *networkTestGuest) {
			g.file("run/other", good, 0o600)
			requireNetworkOK(g.t, os.Symlink("../other", g.path(networkWitness)))
		},
		"nonregular witness":  func(g *networkTestGuest) { g.mkdir(networkWitness, 0o600) },
		"unsafe witness mode": func(g *networkTestGuest) { g.file(networkWitness, good, 0o644) },
		"empty witness":       func(g *networkTestGuest) { g.file(networkWitness, "\n", 0o600) },
		"multiline witness":   func(g *networkTestGuest) { g.file(networkWitness, good+good, 0o600) },
		"oversized witness":   func(g *networkTestGuest) { g.file(networkWitness, strings.Repeat("1", 65), 0o600) },
		"invalid prefix":      func(g *networkTestGuest) { g.file(networkWitness, "2001::::2/64\n", 0o600) },
		"wrong prefix width":  func(g *networkTestGuest) { g.file(networkWitness, "2001:db8::2/63\n", 0o600) },
		"uppercase prefix":    func(g *networkTestGuest) { g.file(networkWitness, "2001:DB8::2/64\n", 0o600) },
		"injection":           func(g *networkTestGuest) { g.file(networkWitness, "2001:db8::2;exit/64\n", 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			g := newNetworkTestGuest(t)
			g.ipv6Sysctls()
			g.mkdir("run/platform-network", 0o700)
			test(g)
			g.init("", http.StatusNoContent)
			g.bootstrap(ipv6NetworkJSON(true, "2001:db8:1::2/64", "2001:db8:1::1"), http.StatusInternalServerError)
			if len(g.calls) != 0 {
				t.Fatalf("unsafe witness invoked ip: %v", g.calls)
			}
		})
	}
}

func TestGuestNetworkBootstrapAuthAndJSON(t *testing.T) {
	g := newNetworkTestGuest(t)
	g.bootstrap(networkKeep, http.StatusUnauthorized)
	g.init("", http.StatusNoContent)
	for _, credentials := range []struct{ token, user, pass string }{
		{"", "root", ""}, {"wrong", "root", ""}, {networkTestToken, "", ""}, {networkTestToken, "user", ""}, {networkTestToken, "root", "not-empty"},
	} {
		g.request(http.MethodPost, networkEndpoint, `{"resolvMode":"replace"}`, credentials.token, credentials.user, credentials.pass, http.StatusUnauthorized)
	}
	g.request(http.MethodGet, networkEndpoint, networkKeep, networkTestToken, "root", "", http.StatusMethodNotAllowed)
	for _, body := range []string{
		`{"resolvMode":"replace","extra":true}`, `{"resolvMode":"replace","ipv6":{"extra":true}}`, networkKeep + ` {}`, networkKeep + ` rubbish`,
		`{"resolvMode":`, `null`, "", `{"resolvMode":"bad"}`,
	} {
		g.bootstrap(body, http.StatusBadRequest)
	}
	const body = `{"resolvMode":"replace"}`
	exact := body + strings.Repeat(" ", (16<<10)-len(body))
	g.bootstrap(exact+" ", http.StatusRequestEntityTooLarge)
	if _, err := os.Lstat(g.path(networkDNS)); !os.IsNotExist(err) {
		t.Fatalf("rejected requests touched resolv.conf: %v", err)
	}
	g.bootstrap(exact, http.StatusNoContent)
	g.checkFile(networkDNS, networkFallbackDNS, 0o644)
}

func TestGuestNetworkBootstrapRespectsUserManagedDNS(t *testing.T) {
	const staleMode = `{"resolvMode":"replace-if-stale-slot-dns","staleSlotDns":"172.30.0.1","restored":true}`
	for _, test := range []struct {
		name, config, original string
		replace                bool
	}{
		{"exact", staleMode, "nameserver 172.30.0.1", true},
		{"comment", staleMode, "# user config\nnameserver 172.30.0.1 # stale\n", true},
		{"prefix collision", staleMode, "nameserver 172.30.0.11\n", false},
		{"user DNS", staleMode, "nameserver 192.0.2.7\n", false},
		{"keep", networkKeep, "nameserver 172.30.0.1\n", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			g := newNetworkTestGuest(t)
			g.init("", http.StatusNoContent)
			g.file(networkDNS, test.original, 0o600)
			before, err := os.Lstat(g.path(networkDNS))
			requireNetworkOK(t, err)
			g.bootstrap(test.config, http.StatusNoContent)
			after, err := os.Lstat(g.path(networkDNS))
			requireNetworkOK(t, err)
			if os.SameFile(before, after) == test.replace {
				t.Fatalf("resolver replaced = %t, want %t", !os.SameFile(before, after), test.replace)
			}
			if test.replace {
				g.checkFile(networkDNS, networkFallbackDNS, 0o644)
			} else {
				g.checkFile(networkDNS, test.original, 0o600)
			}
			if _, err := os.Stat(g.path(networkEth0 + "disable_ipv6")); !os.IsNotExist(err) {
				t.Fatalf("IPv4 created missing sysctl: %v", err)
			}
		})
	}
	t.Run("already correct slot DNS", func(t *testing.T) {
		g := newNetworkTestGuest(t)
		g.init("", http.StatusNoContent)
		const content = "options timeout:1 attempts:1 ndots:1\nnameserver 172.30.0.1\n"
		g.file(networkDNS, content, 0o644)
		before, err := os.Lstat(g.path(networkDNS))
		requireNetworkOK(t, err)
		g.bootstrap(`{"resolvMode":"replace-if-stale-slot-dns","staleSlotDns":"172.30.0.1","resolvers":["172.30.0.1"],"restored":true}`, http.StatusNoContent)
		after, err := os.Lstat(g.path(networkDNS))
		requireNetworkOK(t, err)
		if !os.SameFile(before, after) {
			t.Fatal("restore replaced already-correct slot DNS")
		}
		g.checkFile(networkDNS, content, 0o644)
	})
	t.Run("bounded read", func(t *testing.T) {
		g := newNetworkTestGuest(t)
		g.init("", http.StatusNoContent)
		g.file(networkDNS, "nameserver 172.30.0.1\n", 0o600)
		const oversized = (1 << 20) + 1
		requireNetworkOK(t, os.Truncate(g.path(networkDNS), oversized))
		g.bootstrap(staleMode, http.StatusInternalServerError)
		info, err := os.Stat(g.path(networkDNS))
		requireNetworkOK(t, err)
		if info.Size() != oversized || info.Mode() != 0o600 {
			t.Fatalf("oversized resolv.conf was replaced: size=%d mode=%v", info.Size(), info.Mode())
		}
	})
	t.Run("symlink and missing", func(t *testing.T) {
		g := newNetworkTestGuest(t)
		g.init("", http.StatusNoContent)
		g.bootstrap(staleMode, http.StatusNoContent)
		if _, err := os.Lstat(g.path(networkDNS)); !os.IsNotExist(err) {
			t.Fatalf("stale mode created missing DNS: %v", err)
		}
		g.file("etc/user-dns", "nameserver 172.30.0.1\n", 0o600)
		requireNetworkOK(t, os.Symlink("user-dns", g.path(networkDNS)))
		g.bootstrap(staleMode, http.StatusNoContent)
		link, err := os.Readlink(g.path(networkDNS))
		requireNetworkOK(t, err)
		if link != "user-dns" {
			t.Fatalf("DNS link changed to %q", link)
		}
		g.checkFile("etc/user-dns", "nameserver 172.30.0.1\n", 0o600)
	})
}
