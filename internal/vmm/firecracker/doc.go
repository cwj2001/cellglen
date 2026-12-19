/*
Package firecracker drives jailed Firecracker VMMs through the root-owned
vmm-helper. /etc/cellglen/vmm-helper.json is the only authority for node UID,
slot UIDs, home, executable, kernel, delegated cgroup root and helper state.
Install the helper, binary, kernel and config root-owned, not writable by others;
provision stateDir root-owned mode 0711 on a nosuid,noexec mount, home node-owned
mode 0700, and fs.protected_hardlinks=1. Hide any bind backing path behind a
root-only parent; the helper refuses unsafe state mount flags or hardlink policy.

The helper accepts identifiers, never executable/kernel/directory paths or PIDs.
It opens node disks and snapshots beneath a pinned home using openat2 with no
symlinks, checks single-link regular files and ownership, and binds pinned FDs.
Jails are created fresh under stateDir/vms/<id>, with traverse-only root-owned
parents. The node reads serial.log and dials root/run/api.sock there. Slot
records under stateDir/slots bind ids to VMM pid/start identities. All
slot verbs take the slot flock; kill uses the recorded identity through pidfds,
and clean/net-down refuse live VMMs. Status/list replace node-writable PID files.

A slot in 1..32767 names a private network namespace and /31 veth pair.
net-plan resolves bounded typed JSON using the root egress ceiling and current
host/slot topology; net-up accepts that exact captured NetworkPlan on stdin plus
repeatable --guest-port G. Legacy --host-port H:G publishes only G. The node
dials the slot peer directly; namespace DNAT forwards each published TCP port
to the same guest port. Trusted storage must fit explicit root infrastructure
grants. No raw --egress endpoint grant path remains.
Workload egress defaults to deny. Scoped nft receipts prove namespace birth and
policy/native identity before spawn or resident resume. net-audit attaches one
bounded NFLOG reader to that exact namespace, then the reader drops to node UID
and streams sanitized numeric observations. The node owns retention/availability,
not firewall permission. Global host forwarding and IPv6 return routing remain
operator prerequisites.
net-down follows Driver.Kill, including failed starts with retained custody.

Each VMM is clone3-placed beneath the configured cgroup root before executing,
then enters its slot namespace, pivots into its private mount root, clears
supplementary groups and drops to its slot UID with no new privileges. Host
source descriptors are closed on exec. The fixed jail-relative drive path
/rootfs.ext4 makes snapshots independent of host home layout. Snapshot adoption
moves both outputs to root-only staging, validates their combined logical size
against required maxCaptureMiB, and retains their slot ownership until unlink.
Delivery uses node-owned files and a capability-free node-UID helper child,
bounded reflink ranges or SEEK_DATA extents, and source size/mtime checks.
Holes remain sparse; no bytes beyond the checked sizes are copied. The completed
inode/size is recorded before atomic no-replace publication beneath Home.

CELLGLEN_FC_MEM_BACKEND selects file (default), uffd or auto for worker
restores. UFFD requires kernel-mode userfaultfd for the unprivileged VMM
and a worker that stays alive to serve page faults. Auto falls back to file
when the syscall is unavailable or denied, never after dispatch. With
spawn --snapshot ID --uffd the helper binds only snapshot.state and the
VM's node-owned uffd.sock for restore. Local diffs need no expanded RAM file.

Build cmd/fc-template with -out, -helper, -envd and an unused -slot; runtime
paths come from the helper config. scripts/fc-template supplies the Alpine,
bash, s3fs and envd recipe and artifact pins. Template metadata records geometry
and hashes. The node materializes pristine restore inputs beneath home.
Snapshot identifiers retain the ordinary 1..64-character capture grammar, with
one snapshot-only exception: template- followed by exactly 64 lowercase hex
characters carries the full canonical pristine-template digest. Both driver
and privileged helper share this rule; VM/sandbox identifiers remain unchanged.

Pure and root attack suites:

	go test ./cmd/vmm-helper ./internal/vmm/firecracker ./internal/worker
	sudo -n env PATH=$PATH GOCACHE=/tmp/hh-gocache GOFLAGS=-buildvcs=false go test ./cmd/vmm-helper ./internal/vmm/firecracker ./internal/worker

The opt-in smoke supervisor creates a temporary root-owned config, copied
runtime assets, private cgroup and test-only helper binary. Its node-UID child
runs net-up, driver cold boot, status, health, pause, snapshot/adopt, kill/clean,
restore/health and final kill/clean/net-down. It never edits the installed
config or existing services/runtime directories:

	sudo -n env PATH=$PATH GOCACHE=/tmp/hh-gocache GOFLAGS=-buildvcs=false FCLIVE_WORK=/absolute/checkout/.fcwork go test -tags=fclive -run '^TestLiveHelperColdBootSnapshotRestore$' -v ./internal/vmm/firecracker
*/
package firecracker
