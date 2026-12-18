package worker

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func guestProcessResponse(code int) *http.Response {
	var body bytes.Buffer
	for _, event := range []string{`{"event":{"start":{"pid":123}}}`, fmt.Sprintf(`{"event":{"end":{"exitCode":%d,"exited":true}}}`, code)} {
		var header [5]byte
		binary.BigEndian.PutUint32(header[1:], uint32(len(event)))
		body.Write(header[:])
		body.WriteString(event)
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/connect+json"}}, Body: io.NopCloser(&body)}
}

// This fixture executes the actual authenticated process payload, with its fixed
// cwd rooted in a temporary guest filesystem. Only ip is simulated: it logs
// commands rather than changing any host network. stat maps this unprivileged
// fixture owner's UID/GID to guest root; modes and file types are real.
type guestNetworkFixture struct {
	root                   string
	initialized, processes int
	token                  string
}

func newGuestNetworkFixture(t *testing.T) *guestNetworkFixture {
	t.Helper()
	g := &guestNetworkFixture{root: t.TempDir()}
	for _, dir := range []string{"etc", "run", "usr/bin", "usr/sbin", "proc/sys/net/ipv6/conf/eth0"} {
		if err := os.MkdirAll(filepath.Join(g.root, dir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	for _, command := range []string{"mktemp", "chmod", "mv", "rm", "mkdir"} {
		path, err := exec.LookPath(command)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path, filepath.Join(g.root, "usr/bin", command)); err != nil {
			t.Fatal(err)
		}
	}
	stat, err := exec.LookPath("stat")
	if err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf("#!/bin/sh\nif [ \"$1:$2\" = '-c:%%u:%%g:%%a' ]; then\n owner=$(%s -c '%%u:%%g' \"$3\")\n if [ \"$owner\" = '%d:%d' ]; then\n  printf '0:0:'; exec %s -c '%%a' \"$3\"\n fi\nfi\nexec %s \"$@\"\n", stat, os.Getuid(), os.Getgid(), stat, stat)
	if err := os.WriteFile(filepath.Join(g.root, "usr/bin/stat"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(g.root, "usr/sbin/ip"), []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >> run/ip.commands\n"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, setting := range []string{"disable_ipv6", "accept_ra", "autoconf", "accept_dad"} {
		if err := os.WriteFile(filepath.Join(g.root, "proc/sys/net/ipv6/conf/eth0", setting), []byte("1\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	return g
}

const guestNetworkTestID = "guest-network"

func (g *guestNetworkFixture) engine(t *testing.T) *Firecracker {
	t.Helper()
	client := &http.Client{Transport: suspensionTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != testSlotOneEnvd {
			t.Errorf("guest network envd request targeted %s", r.URL.Host)
		}
		switch r.URL.Path {
		case "/init":
			g.initialized++
			var body struct {
				AccessToken string `json:"accessToken"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			g.token = body.AccessToken
			return &http.Response{StatusCode: 204, Header: http.Header{"X-Envd-Process-Env-Mode": []string{"explicit-v1"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
		case "/process.Process/Start":
			g.processes++
			user, password, ok := r.BasicAuth()
			if !ok || user != "root" || password != "" || r.Header.Get("X-Access-Token") != g.token {
				t.Error("bootstrap lacks authenticated root identity")
			}
			var header [5]byte
			if _, err := io.ReadFull(r.Body, header[:]); err != nil {
				t.Fatal(err)
			}
			size := binary.BigEndian.Uint32(header[1:])
			if size > 32<<10 {
				t.Fatal("unbounded guest process")
			}
			data := make([]byte, size)
			if _, err := io.ReadFull(r.Body, data); err != nil {
				t.Fatal(err)
			}
			var payload struct {
				Process struct {
					Cmd      string
					Args     []string
					Cwd      string
					ClearEnv bool
					Envs     map[string]string
				}
				Tag string
			}
			if err := json.Unmarshal(data, &payload); err != nil {
				t.Fatal(err)
			}
			if payload.Process.Cmd != "/bin/sh" || payload.Process.Cwd != "/" || !payload.Process.ClearEnv || len(payload.Process.Envs) != 0 || payload.Tag != "_system" {
				t.Fatal("bootstrap inherited user process authority/state")
			}
			cmd := exec.Command(payload.Process.Cmd, payload.Process.Args...)
			cmd.Dir, cmd.Env = g.root, []string{}
			code := 0
			if output, err := cmd.CombinedOutput(); err != nil {
				code = 1
				t.Logf("guest process refused: %s", output)
			}
			return guestProcessResponse(code), nil
		default:
			t.Fatalf("unexpected guest operation %s", r.URL.Path)
			return nil, nil
		}
	})}
	return newTestPeerEngine(&Worker{client: client}, guestNetworkTestID)
}

func guestCapture(t *testing.T, enabled, deny bool, count int) egress.Captured {
	t.Helper()
	ceiling := egress.Ceiling{Version: 1, Mode: egress.Allow, IPv6: egress.IPv6{Enabled: enabled}}
	for index := 1; index <= count; index++ {
		ceiling.DNSServers = append(ceiling.DNSServers, netip.MustParseAddr("192.0.2."+strconv.Itoa(index)))
	}
	var request egress.Request
	if !deny {
		yes := true
		request.Internet = &yes
	}
	captured, err := egress.Resolve(ceiling, request)
	if err != nil {
		t.Fatal(err)
	}
	return captured
}

func guestSlot(policy egress.Captured, slot int) fcNetwork {
	g := firecracker.GuestNetwork{Slot: slot, PolicyDigest: policy.Digest}
	if policy.IPv6 {
		g.IPv6 = &firecracker.GuestIPv6{Address: netip.MustParsePrefix(fmt.Sprintf("2001:db8:100:%x::2/64", slot)), Gateway: netip.MustParseAddr(fmt.Sprintf("2001:db8:100:%x::1", slot))}
	}
	return fcNetwork{Index: slot, Guest: g, Receipt: firecracker.NetworkReceipt{PolicyDigest: policy.Digest}}
}

func (g *guestNetworkFixture) read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(g.root, path))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestGuestNetworkFreshCapturedResolverAndRestoreRebind(t *testing.T) {
	g := newGuestNetworkFixture(t)
	policy := guestCapture(t, true, false, 2)
	before, _ := json.Marshal(policy)
	i := core.Instance{ID: guestNetworkTestID, StorageMode: "none", AccessToken: strings.Repeat("a", 64), Egress: policy, Ports: []core.PortMapping{{GuestPort: core.EnvdPort}}, EnvVars: map[string]string{"PATH": "/untrusted", "RES_OPTIONS": "attempts:9"}}
	f := g.engine(t)
	if err := f.w.initializeFresh(context.Background(), i); err != nil {
		t.Fatal(err)
	}
	if err := f.bootstrapGuestNetwork(context.Background(), i, guestSlot(policy, 1), false); err != nil {
		t.Fatal(err)
	}
	want := "options timeout:1 attempts:1 ndots:1\nnameserver 192.0.2.1\nnameserver 192.0.2.2\n"
	if got := g.read(t, "etc/resolv.conf"); got != want {
		t.Fatalf("ordinary resolver configuration: %q", got)
	}
	if got := g.read(t, "run/ip.commands"); got != "-6 addr replace 2001:db8:100:1::2/64 dev eth0 nodad\n-6 route replace default via 2001:db8:100:1::1 dev eth0\n" {
		t.Fatalf("fresh static IPv6: %q", got)
	}
	// A captured guest's user-managed resolver file and credentials survive restore.
	want = "options timeout:1 attempts:1\nnameserver 192.0.2.2\n# retained guest state\n"
	if err := os.WriteFile(filepath.Join(g.root, "etc/resolv.conf"), []byte(want), 0644); err != nil {
		t.Fatal(err)
	}
	if err := f.bootstrapGuestNetwork(context.Background(), i, guestSlot(policy, 2), true); err != nil {
		t.Fatal(err)
	}
	if got := g.read(t, "etc/resolv.conf"); got != want {
		t.Fatalf("restore replaced captured resolver/user state: %q", got)
	}
	commands := g.read(t, "run/ip.commands")
	if !strings.HasSuffix(commands, "-6 addr del 2001:db8:100:1::2/64 dev eth0\n-6 addr replace 2001:db8:100:2::2/64 dev eth0 nodad\n-6 route replace default via 2001:db8:100:2::1 dev eth0\n") {
		t.Fatalf("destination slot not rebound: %q", commands)
	}
	if g.read(t, "run/platform-network/ipv6") != "2001:db8:100:2::2/64\n" || g.initialized != 1 || g.processes != 2 || g.token != i.AccessToken {
		t.Fatal("restore reinitialized identity or lost managed address witness")
	}
	after, _ := json.Marshal(i.Egress)
	if !bytes.Equal(before, after) {
		t.Fatal("runtime rebinding changed capture/digest")
	}
	for _, setting := range []string{"disable_ipv6", "accept_ra", "autoconf", "accept_dad"} {
		if g.read(t, "proc/sys/net/ipv6/conf/eth0/"+setting) != "0\n" {
			t.Fatal("static IPv6 relies on autonomous configuration")
		}
	}
}

func TestGuestNetworkDenyNoDNSAndResolverBounds(t *testing.T) {
	for _, tc := range []struct {
		name  string
		deny  bool
		count int
	}{{"deny", true, 16}, {"no-dns", false, 0}, {"sixteen", false, 16}} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGuestNetworkFixture(t)
			p := guestCapture(t, false, tc.deny, tc.count)
			i := core.Instance{ID: guestNetworkTestID, Egress: p, AccessToken: "captured", Ports: []core.PortMapping{{GuestPort: core.EnvdPort}}}
			g.token = i.AccessToken
			f := g.engine(t)
			if err := f.bootstrapGuestNetwork(context.Background(), i, guestSlot(p, 1), false); err != nil {
				t.Fatal(err)
			}
			dns := g.read(t, "etc/resolv.conf")
			if tc.deny || tc.count == 0 {
				if dns != "options timeout:1 attempts:1 ndots:1\nnameserver 127.0.0.1\n" {
					t.Fatalf("implicit resolver fallback: %q", dns)
				}
			} else if strings.Count(dns, "nameserver ") != 16 || !strings.Contains(dns, "nameserver 192.0.2.16\n") {
				t.Fatalf("resolver set truncated or TCP/UDP duplicated: %q", dns)
			}
			if g.read(t, "proc/sys/net/ipv6/conf/eth0/disable_ipv6") != "1\n" {
				t.Fatal("disabled capture enabled guest IPv6")
			}
			if _, err := os.Stat(filepath.Join(g.root, "run/ip.commands")); !os.IsNotExist(err) {
				t.Fatal("disabled IPv6 configured a route")
			}
		})
	}
}

func TestGuestNetworkRejectsUnsafePathsAndUnsupportedIPv6(t *testing.T) {
	for _, kind := range []string{"etc-symlink", "etc-writable", "state-symlink", "witness-symlink", "missing-witness", "missing-ip", "missing-ipv6"} {
		t.Run(kind, func(t *testing.T) {
			g := newGuestNetworkFixture(t)
			p := guestCapture(t, true, false, 1)
			i := core.Instance{ID: guestNetworkTestID, Egress: p, AccessToken: "captured", Ports: []core.PortMapping{{GuestPort: core.EnvdPort}}}
			g.token = i.AccessToken
			f := g.engine(t)
			restored := false
			outside := filepath.Join(t.TempDir(), "sentinel")
			if err := os.WriteFile(outside, []byte("unchanged"), 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "etc-symlink":
				if err := os.Remove(filepath.Join(g.root, "etc")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Dir(outside), filepath.Join(g.root, "etc")); err != nil {
					t.Fatal(err)
				}
			case "etc-writable":
				if err := os.Chmod(filepath.Join(g.root, "etc"), 0777); err != nil {
					t.Fatal(err)
				}
			case "state-symlink":
				if err := os.Symlink(filepath.Dir(outside), filepath.Join(g.root, "run/platform-network")); err != nil {
					t.Fatal(err)
				}
			case "witness-symlink", "missing-witness":
				restored = true
				if err := os.Mkdir(filepath.Join(g.root, "run/platform-network"), 0700); err != nil {
					t.Fatal(err)
				}
				if kind == "witness-symlink" {
					if err := os.Symlink(outside, filepath.Join(g.root, "run/platform-network/ipv6")); err != nil {
						t.Fatal(err)
					}
				}
			case "missing-ip":
				if err := os.Remove(filepath.Join(g.root, "usr/sbin/ip")); err != nil {
					t.Fatal(err)
				}
			case "missing-ipv6":
				if err := os.RemoveAll(filepath.Join(g.root, "proc/sys/net/ipv6")); err != nil {
					t.Fatal(err)
				}
			}
			if err := f.bootstrapGuestNetwork(context.Background(), i, guestSlot(p, 2), restored); err == nil {
				t.Fatal("unsafe or unsupported guest bootstrap accepted")
			}
			data, err := os.ReadFile(outside)
			if err != nil || string(data) != "unchanged" {
				t.Fatal("bootstrap modified foreign path")
			}
		})
	}
}

func TestGuestNetworkRejectsUnboundCaptureBeforePrivilegedProcess(t *testing.T) {
	p := guestCapture(t, true, false, 1)
	for _, kind := range []string{"slot", "digest", "ipv6", "shell-address", "capture"} {
		t.Run(kind, func(t *testing.T) {
			g := newGuestNetworkFixture(t)
			n := guestSlot(p, 1)
			i := core.Instance{ID: guestNetworkTestID, Egress: p, Ports: []core.PortMapping{{GuestPort: core.EnvdPort}}}
			switch kind {
			case "slot":
				n.Guest.Slot = 2
			case "digest":
				n.Guest.PolicyDigest = strings.Repeat("0", 64)
			case "ipv6":
				n.Guest.IPv6 = nil
			case "shell-address":
				n.Guest.IPv6.Address = netip.Prefix{}
			case "capture":
				i.Egress.Digest = "'; false; '"
			}
			f := g.engine(t)
			if err := f.bootstrapGuestNetwork(context.Background(), i, n, false); err == nil || g.processes != 0 {
				t.Fatal("unbound or unvalidated network reached root process")
			}
		})
	}
}

func TestGuestResolverReplacementDoesNotFollowSymlink(t *testing.T) {
	g := newGuestNetworkFixture(t)
	outside := filepath.Join(t.TempDir(), "foreign-resolver")
	if err := os.WriteFile(outside, []byte("foreign state\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(g.root, "etc/resolv.conf")); err != nil {
		t.Fatal(err)
	}
	p := guestCapture(t, false, false, 1)
	i := core.Instance{ID: guestNetworkTestID, Egress: p, AccessToken: "captured", Ports: []core.PortMapping{{GuestPort: core.EnvdPort}}}
	g.token = i.AccessToken
	f := g.engine(t)
	if err := f.bootstrapGuestNetwork(context.Background(), i, guestSlot(p, 1), false); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(outside)
	if err != nil || string(data) != "foreign state\n" {
		t.Fatal("resolver replacement followed a symlink")
	}
	info, err := os.Lstat(filepath.Join(g.root, "etc/resolv.conf"))
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0644 {
		t.Fatal("resolver replacement did not publish a regular readable file")
	}
}

func TestGuestNetworkDomainPolicyRoutesDNSThroughSlotGateway(t *testing.T) {
	g := newGuestNetworkFixture(t)
	ceiling := egress.Ceiling{
		Version:    egress.SchemaVersion,
		Mode:       egress.Allowlist,
		DNSServers: []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("192.0.2.54")},
		Domains: []egress.DomainRule{
			{Domain: "api.example.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}},
		},
		IPv6: egress.IPv6{Enabled: true},
	}
	yes := true
	policy, err := egress.Resolve(ceiling, egress.Request{Internet: &yes})
	if err != nil {
		t.Fatal(err)
	}
	i := core.Instance{
		ID:          guestNetworkTestID,
		StorageMode: "none",
		AccessToken: strings.Repeat("d", 64),
		Egress:      policy,
		Ports:       []core.PortMapping{{GuestPort: core.EnvdPort}},
	}
	f := g.engine(t)
	if err := f.w.initializeFresh(context.Background(), i); err != nil {
		t.Fatal(err)
	}
	if err := f.bootstrapGuestNetwork(context.Background(), i, guestSlot(policy, 1), false); err != nil {
		t.Fatal(err)
	}
	want := "options timeout:1 attempts:1 ndots:1\nnameserver " + firecracker.GuestHostAlias + "\n"
	if got := g.read(t, "etc/resolv.conf"); got != want {
		t.Fatalf("domain policy must point /etc/resolv.conf strictly to slot gateway %s, got: %q", firecracker.GuestHostAlias, got)
	}
	if strings.Contains(g.read(t, "etc/resolv.conf"), "192.0.2.") {
		t.Fatal("domain policy leaked direct upstream resolver into guest /etc/resolv.conf")
	}
	// Restoring onto destination slot 2 preserves /etc/resolv.conf (172.30.0.1 is slot-independent)
	// and rebinds the managed IPv6 address cleanly.
	if err := f.bootstrapGuestNetwork(context.Background(), i, guestSlot(policy, 2), true); err != nil {
		t.Fatal(err)
	}
	if got := g.read(t, "etc/resolv.conf"); got != want {
		t.Fatalf("domain restore unexpectedly changed /etc/resolv.conf: %q", got)
	}
}
