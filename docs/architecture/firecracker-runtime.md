# Firecracker runtime internals

This page explains the mechanisms behind the sandbox lifecycle. See [architecture](../concepts/architecture.md) for service topology and state ownership, and [benchmarks](../operations/benchmarks.md) for measured trade-offs.

## Restore and branching

- **Memory paging:** File-backed restore maps the template's memory image privately, sharing clean page-cache pages across VMs. The `uffd` backend faults pages in through a worker-managed `userfaultfd` pager; sealed per-template hot sets serve startup pages. See [memory backend selection](../reference/configuration.md#firecracker-memory-backend-selection).
- **Local and remote diffs:** `FCSDC1` indexes changed memory in 64 KiB chunks so UFFD can restore a local diff without expanding a full RAM file. For S3 checkpoints, `parZstd` compresses archive frames in parallel, and the `CGUFFD1` companion lets UFFD fetch needed chunks with Range GETs. Step forks share an `S3-FIFO` chunk cache rather than reading common pages separately for each branch. See [checkpoints](../guides/checkpoints.md).
- **Shared RAM handoff:** On a supported UFFD restore, Firecracker `SharedMemfd` passes the fault descriptor and a per-VM RAM memfd via `SCM_RIGHTS`. CellGlen validates the region layout and streams dirty pages from that memfd into `FCSDC1` without first dumping guest RAM to a raw file. The handoff is test-verified; live KVM verification on Firecracker `v1.17.0` covered the legacy UFFD fallback, not the `v1.19+` path.

## Networking and storage boundaries

- **Networked sandboxes:** The privileged helper programs `nf_tables` via Netlink for per-slot default-deny egress. Live `HTTPPortPolicy` updates reconcile application forwarding on direct-peer nodes; they do not grant public access or change guest egress permissions. See [application routing](../guides/application-http.md) and [egress policy](../guides/egress.md).
- **Air-gapped sandboxes:** A sandbox with no network requirements can run without a guest NIC or a per-sandbox host network namespace. Its guest agent uses Firecracker's jailed `virtio-vsock` transport. An explicit shared-directory grant uses vsock too and does not require adding a NIC.
- **Shared directory exports:** A pure-Go guest FUSE client proxies file operations to named host exports. The host resolves paths beneath the export with `openat2` and `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS`. The guest uses CID `3` in its private jail and connects to host CID `2` on port `49984`; host slot numbers are not part of that guest address. Grants and export quotas are separate from workspace block volumes. See [`sharedDirs`](../reference/api.md#create-request) and [worker `sharedFS`](../reference/configuration.md#worker-profile-worker-config).
- **Live workspace volumes:** The helper swaps the backing image of a drive slot prepared in the template. The guest sets block-device access with `BLKROSET` and mounts read-only when requested; Firecracker can still open the staged backing image as required. Detach unmounts the volume and preserves it for a later attach. See the [live volume API](../reference/api.md#live-workspace-volumes).
