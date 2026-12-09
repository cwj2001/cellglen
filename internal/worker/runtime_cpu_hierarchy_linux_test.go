//go:build linux

package worker

import (
	"strings"
	"testing"
)

func TestRuntimeCPUModuleManagementHierarchyExclusion(t *testing.T) {
	mounts := "36 25 0:32 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup rw\n"
	for _, test := range []struct {
		name, root, membership, mounts string
		allowed                        bool
	}{
		{name: "outside", root: "/sys/fs/cgroup/workloads", membership: "0::/management\n", mounts: mounts, allowed: true},
		{name: "root-member", root: "/sys/fs/cgroup/workloads", membership: "0::/workloads\n", mounts: mounts},
		{name: "nested-member", root: "/sys/fs/cgroup/workloads", membership: "0::/workloads/native/child\n", mounts: mounts},
		{name: "prefix-is-not-ownership", root: "/sys/fs/cgroup/workloads", membership: "0::/workloads-other\n", mounts: mounts, allowed: true},
		{name: "whole-hierarchy", root: "/sys/fs/cgroup", membership: "0::/management\n", mounts: mounts},
		{name: "missing-v2", root: "/sys/fs/cgroup/workloads", membership: "1:cpu:/management\n", mounts: mounts},
		{name: "duplicate-v2", root: "/sys/fs/cgroup/workloads", membership: "0::/management\n0::/other\n", mounts: mounts},
		{name: "namespace-unresolvable", root: "/sys/fs/cgroup/workloads", membership: "0::/../../management\n", mounts: mounts},
		{name: "missing-mount", root: "/other/workloads", membership: "0::/management\n", mounts: mounts},
		{name: "truncated-mount", root: "/sys/fs/cgroup/workloads", membership: "0::/management\n", mounts: "36 25 0:32 / /sys/fs/cgroup rw"},
		{name: "subtree-mount-outside", root: "/delegated/workloads", membership: "0::/tenant/management\n", mounts: "36 25 0:32 /tenant /delegated rw - cgroup2 cgroup rw\n"},
		{name: "subtree-mount-inside", root: "/delegated/workloads", membership: "0::/tenant/workloads/native\n", mounts: "36 25 0:32 /tenant /delegated rw - cgroup2 cgroup rw\n"},
		{name: "unresolvable-subtree-membership", root: "/delegated/workloads", membership: "0::/\n", mounts: "36 25 0:32 /tenant /delegated rw - cgroup2 cgroup rw\n"},
		{name: "escaped-mount-space", root: "/delegated root/workloads", membership: "0::/management\n", mounts: "36 25 0:32 / /delegated\\040root rw - cgroup2 cgroup rw\n"},
		{name: "ambiguous-mount", root: "/sys/fs/cgroup/workloads", membership: "0::/management\n", mounts: mounts + mounts},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := runtimeCPUManagementOutside(test.root, test.membership, test.mounts)
			if (err == nil) != test.allowed {
				t.Fatalf("allowed=%v err=%v", test.allowed, err)
			}
		})
	}
}

func TestRuntimeCPUModuleAccountingMountTopology(t *testing.T) {
	const canonical = "36 25 0:32 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup rw\n"
	// Pure mountinfo text supplied by the security review, not a mounted fixture:
	// /tenant/{management,workloads} are physical siblings on the same superblock.
	// Lexically walking alias/workloads would incorrectly visit management.
	const alias = "37 36 0:32 /tenant /sys/fs/cgroup/tenant/management/alias rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup rw\n"
	for _, test := range []struct {
		name, root, membership, mounts string
		allowed                        bool
	}{
		{
			name:       "reviewer-bind-alias-is-not-physical-ancestry",
			root:       "/sys/fs/cgroup/tenant/management/alias/workloads",
			membership: "0::/tenant/management\n",
			mounts:     canonical + alias,
		},
		{
			name:       "independent-management-chain-bind",
			root:       "/sys/fs/cgroup/service/workloads",
			membership: "0::/service/management/agent\n",
			mounts:     canonical + "37 36 0:32 /other /sys/fs/cgroup/service/management rw - cgroup2 cgroup rw\n",
		},
		{
			name:       "management-root-itself-is-bind-mounted",
			root:       "/sys/fs/cgroup/service/workloads",
			membership: "0::/service/management\n",
			mounts:     canonical + "37 36 0:32 /other /sys/fs/cgroup/service/management rw - cgroup2 cgroup rw\n",
		},
		{
			name:       "workload-root-itself-is-bind-mounted",
			root:       "/sys/fs/cgroup/service/workloads",
			membership: "0::/service/management\n",
			mounts:     canonical + "37 36 0:32 /other /sys/fs/cgroup/service/workloads rw - cgroup2 cgroup rw\n",
		},
		{
			name:       "non-cgroup-mount-on-workload-chain",
			root:       "/sys/fs/cgroup/service/workloads",
			membership: "0::/service/management\n",
			mounts:     canonical + "37 36 0:45 / /sys/fs/cgroup/service rw - tmpfs tmpfs rw\n",
		},
		{
			name:       "non-cgroup-mount-on-management-chain",
			root:       "/sys/fs/cgroup/workloads",
			membership: "0::/service/management\n",
			mounts:     canonical + "37 36 0:45 / /sys/fs/cgroup/service rw - tmpfs tmpfs rw\n",
		},
		{
			name:       "ambiguous-canonical-root",
			root:       "/sys/fs/cgroup/service/workloads",
			membership: "0::/service/management\n",
			mounts:     canonical + "37 25 0:32 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n",
		},
		{
			name:       "canonical-root-hidden-by-other-filesystem",
			root:       "/sys/fs/cgroup/service/workloads",
			membership: "0::/service/management\n",
			mounts:     canonical + "37 25 0:45 / /sys/fs/cgroup rw - tmpfs tmpfs rw\n",
		},
		{
			name:       "hidden-nonroot-physical-hierarchy",
			root:       "/sys/fs/cgroup/service/workloads",
			membership: "0::/tenant/management\n",
			mounts:     "36 25 0:32 /tenant /sys/fs/cgroup rw - cgroup2 cgroup rw\n",
		},
		{
			name:       "escaped-nested-path",
			root:       "/sys/fs/cgroup/service space/workloads",
			membership: "0::/service space/management\n",
			mounts:     canonical + "37 36 0:32 /other /sys/fs/cgroup/service\\040space rw - cgroup2 cgroup rw\n",
		},
		{
			name:       "malformed-non-cgroup-mount-escape",
			root:       "/sys/fs/cgroup/service/workloads",
			membership: "0::/service/management\n",
			mounts:     canonical + "37 36 0:45 / /sys/fs/cgroup/service\\057workloads rw - tmpfs tmpfs rw\n",
		},
		{
			name:       "missing-canonical-mount",
			root:       "/sys/fs/cgroup/service/workloads",
			membership: "0::/service/management\n",
			mounts:     "37 25 0:32 / /alias rw - cgroup2 cgroup rw\n",
		},
		{
			name:       "overlong-mount-evidence",
			root:       "/sys/fs/cgroup/service/workloads",
			membership: "0::/service/management\n",
			mounts:     canonical + strings.Repeat("37 25 0:45 / /unrelated rw - tmpfs tmpfs rw\n", (1<<20)/40+1),
		},
		{
			name:       "ordinary-service-siblings",
			root:       "/sys/fs/cgroup/service/workloads",
			membership: "0::/service/management\n",
			mounts:     canonical,
			allowed:    true,
		},
		{
			name:       "ordinary-escaped-siblings",
			root:       "/sys/fs/cgroup/service space/workloads",
			membership: "0::/service space/management\n",
			mounts:     canonical,
			allowed:    true,
		},
		{
			name:       "unrelated-mount-is-not-an-ancestor",
			root:       "/sys/fs/cgroup/service/workloads",
			membership: "0::/service/management\n",
			mounts:     canonical + "37 36 0:32 /other /sys/fs/cgroup/service/workloads-other rw - cgroup2 cgroup rw\n",
			allowed:    true,
		},
		{
			name:       "unrelated-kernel-nsfs-opaque-root",
			root:       "/sys/fs/cgroup/service/workloads",
			membership: "0::/service/management\n",
			mounts:     canonical + "366 27 0:4 net:[4026532257] /run/docker/netns/896d8260705f rw shared:96 - nsfs nsfs rw\n",
			allowed:    true,
		},
		{
			name:       "unrelated-other-filesystem-opaque-root",
			root:       "/sys/fs/cgroup/service/workloads",
			membership: "0::/service/management\n",
			mounts:     canonical + "367 27 0:45 volume:object\\040name /unrelated rw - opaque-testfs source rw\n",
			allowed:    true,
		},
		{
			name:       "unrelated-opaque-root-malformed-escape",
			root:       "/sys/fs/cgroup/service/workloads",
			membership: "0::/service/management\n",
			mounts:     canonical + "367 27 0:45 volume:object\\057name /unrelated rw - opaque-testfs source rw\n",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := runtimeCPUManagementOutside(test.root, test.membership, test.mounts)
			if (err == nil) != test.allowed {
				t.Fatalf("allowed=%v err=%v", test.allowed, err)
			}
		})
	}
}

func TestRuntimeCPUModuleMountEscapingIsNotPathRewriting(t *testing.T) {
	got, err := runtimeCPUUnescapeMount("/one\\040two/three\\134four\\011five\\012six")
	if err != nil || got != "/one two/three\\four\tfive\nsix" {
		t.Fatalf("mount path escape lost: %q %v", got, err)
	}
	for _, value := range []string{"/truncated\\", "/truncated\\04", "/slash\\057component", "/nul\\000component"} {
		if _, err := runtimeCPUUnescapeMount(value); err == nil {
			t.Errorf("unsafe mount escape accepted: %q", value)
		}
	}
}
