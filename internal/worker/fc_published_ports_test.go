package worker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/qos"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestPublishedTCPRangesForPolicy(t *testing.T) {
	f := new(Firecracker)
	mappings := []core.PortMapping{{GuestPort: 8080}, {GuestPort: core.EnvdPort}}
	ports, ranges := f.publishedTCPRangesForPolicy(mappings, nil)
	if !slices.Equal(ports, []uint16{8080, core.EnvdPort}) || ranges != nil {
		t.Fatal("static start lost guest mappings")
	}
	for _, policy := range [][]egress.PortRange{{}, {{1, 65535}}, {{9000, 9000}, {3000, 3010}}} {
		ctx := WithPublishedTCPRanges(t.Context(), policy)
		ports, ranges := f.publishedTCPRangesForPolicy(mappings, PublishedTCPRangesFromContext(ctx))
		if !slices.Equal(ports, []uint16{core.EnvdPort}) || ranges == nil || !slices.Equal(ranges, policy) {
			t.Fatalf("inherited mapping widened %v: %v %v", policy, ports, ranges)
		}
	}
}

func TestFirecrackerPublishedPortLifecycle(t *testing.T) {
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "networks"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, script := range map[string]string{
		"sudo": "#!/bin/sh\nshift\nexec \"$@\"\n",
		"helper": `#!/bin/sh
set -eu
cat > "$PUB_HOME/$1"
printf '%s' "$PUB_RESULT"
`,
	} {
		if err := os.WriteFile(filepath.Join(home, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", home+":"+os.Getenv("PATH"))
	t.Setenv("PUB_HOME", home)
	f := &Firecracker{w: &Worker{config: Config{Home: home, Helper: filepath.Join(home, "helper"), OperationTimeoutSeconds: 5}}, maxSlots: 4}
	policy, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
	if err != nil {
		t.Fatal(err)
	}
	i := core.Instance{ID: "vm", StorageMode: "none", Egress: policy, Ports: []core.PortMapping{{GuestPort: core.EnvdPort}}}
	if err := f.writeNetwork("air", fcNetwork{Index: 2, Vsock: true}); err != nil {
		t.Fatal(err)
	}
	if err := f.UpdatePublishedPorts(t.Context(), core.Instance{ID: "air"}, nil, []egress.PortRange{{1, 65535}}); err != nil {
		t.Fatalf("no-NIC publication: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, "net-update")); !os.IsNotExist(err) {
		t.Fatal("no-NIC VM attempted a namespace update")
	}
	receipt := firecracker.NetworkReceipt{Version: 1, Birth: "fixture-birth", BootID: "00000000-0000-0000-0000-000000000001", NamespaceDevice: 4, NamespaceInode: 1, PolicyDigest: policy.Digest, CompilerVersion: 1, PlanDigest: strings.Repeat("a", 64), EnforcementDigest: strings.Repeat("b", 64), Generation: 1}
	respond := func() {
		data, err := json.Marshal(firecracker.NetworkResult{Namespace: "cgvm-1", Tap: "tap0", GuestMAC: "06:00:ac:1e:00:02", Receipt: receipt, Guest: firecracker.GuestNetwork{Slot: 1, PolicyDigest: policy.Digest}})
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("PUB_RESULT", string(data))
	}
	readPlan := func(verb string) firecracker.NetworkPlan {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(home, verb))
		if err != nil {
			t.Fatal(err)
		}
		plan, err := firecracker.DecodeNetworkPlan(data)
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	respond()
	ranges := []egress.PortRange{{1, 65535}}
	ctx := WithPublishedTCPRanges(t.Context(), ranges)
	conn := &egress.ConnLimit{NewConnsPerSecond: 16, NewConnsBurst: 3}
	ctx = WithEffectiveQoS(ctx, qos.WorkloadQoS{NetworkConnLimit: conn})
	ranges[0][1] = 10
	if _, err := f.network(ctx, i, core.Storage{}, false, fcNetwork{Index: 1}); err != nil {
		t.Fatal(err)
	}
	if plan := readPlan("net-up"); !slices.Equal(plan.PublishedTCPRanges, []egress.PortRange{{1, 65535}}) || !egress.EqualConnLimit(plan.RequestedConnLimit, conn) {
		t.Fatalf("lost publication or workload connection ceiling on boot: %+v", plan)
	}
	receipt.EgressGeneration = receipt.Generation
	receipt.Generation++
	respond()
	var observed firecracker.NetworkReceipt
	ctx = WithPublishedReceiptObserver(ctx, func(_ context.Context, _, id string, slot int, r firecracker.NetworkReceipt) error {
		if id == i.ID && slot == 1 {
			observed = r
		}
		return nil
	})
	ports := []uint16{8080, 9000, core.EnvdPort}
	if err := f.UpdatePublishedPorts(ctx, i, ports, nil); err != nil {
		t.Fatal(err)
	}
	if plan := readPlan("net-update"); plan.RequestedConnLimit != nil || !slices.Equal(plan.PublishedTCP, ports) || len(plan.PublishedTCPRanges) != 0 || plan.Policy.Digest != policy.Digest {
		t.Fatal("publication update inherited boot policy or changed egress")
	}
	n, err := f.readNetwork(i.ID)
	if err != nil || n.Receipt != receipt || observed != receipt || n.Guest.Slot != 1 {
		t.Fatalf("receipt not refreshed: %v %+v", err, n.Receipt)
	}
	receipt.Generation++
	receipt.EgressGeneration = 0
	respond()
	if err := f.UpdatePublishedPorts(ctx, i, ports, nil); !errors.Is(err, firecracker.ErrNetworkIntegrity) {
		t.Fatalf("accepted unexpected filter rotation during publication: %v", err)
	}
}

func TestFirecrackerAliasedPublishedPorts(t *testing.T) {
	f, _, i, _ := fcSuspensionFixture(t)
	const nativeID = "sb-66666666666666666666666666666666"
	home := f.Config().Home
	policy, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
	fcMust(t, err)
	i.Egress = policy
	old := firecracker.NetworkReceipt{Version: 1, Birth: "fixture-birth", BootID: "00000000-0000-0000-0000-000000000001", NamespaceDevice: 4, NamespaceInode: 1, PolicyDigest: policy.Digest, CompilerVersion: 1, PlanDigest: strings.Repeat("a", 64), EnforcementDigest: strings.Repeat("b", 64), Generation: 1}
	fcMust(t, os.MkdirAll(filepath.Dir(f.netPath(i.ID)), 0700))
	fcMust(t, f.writeNetwork(i.ID, fcNetwork{Index: 1, Receipt: old}))
	bindTestAlias(t, f, i.ID, nativeID)
	receipt := old
	receipt.Generation++
	receipt.EgressGeneration = old.Generation
	data, err := json.Marshal(firecracker.NetworkResult{Namespace: "cgvm-1", Tap: "tap0", GuestMAC: "06:00:ac:1e:00:02", Receipt: receipt, Guest: firecracker.GuestNetwork{Slot: 1, PolicyDigest: policy.Digest}})
	fcMust(t, err)
	t.Setenv("PATH", home+":"+os.Getenv("PATH"))
	t.Setenv("PUB_RESULT", string(data))
	t.Setenv("PUB_NATIVE_ID", nativeID)
	f.w.config.Helper = filepath.Join(home, "helper")
	fcMust(t, os.WriteFile(filepath.Join(home, "sudo"), []byte("#!/bin/sh\nshift\nexec \"$@\"\n"), 0700))
	fcMust(t, os.WriteFile(f.w.config.Helper, []byte(`#!/bin/sh
set -eu
[ "$*" = "net-update --id $PUB_NATIVE_ID --slot 1" ]
cat >/dev/null
printf '%s' "$PUB_RESULT"
`), 0700))

	var observed firecracker.NetworkReceipt
	ctx := WithPublishedReceiptObserver(t.Context(), func(_ context.Context, _, sid string, slot int, r firecracker.NetworkReceipt) error {
		if sid == i.ID && slot == 1 {
			observed = r
		}
		return nil
	})
	fcMust(t, f.UpdatePublishedPorts(ctx, i, []uint16{8080, core.EnvdPort}, nil))
	var physical fcNetwork
	fcMust(t, readFCJSON(f.netPathByNativeID(nativeID), &physical))
	if physical.Receipt != receipt || observed != receipt {
		t.Fatalf("receipt not written to native custody and attributed to logical sandbox: %+v, %+v", physical.Receipt, observed)
	}
	if _, err := os.Stat(f.netPathByNativeID(i.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("publication recreated a logical network record: %v", err)
	}
}
