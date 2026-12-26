# Mount shared directories in a sandbox

Use `sharedDirs` to give a sandbox access to selected directories on an execution node. The guest uses FUSE over vsock, so it doesn't need a network interface.

Ask the operator to enable [worker `sharedFS`](../reference/configuration.md#worker-profile-worker-config) and prepare the directories below in a writable export named `projects`. Exports default to read-only. For multiple mounts of one export, use a guest template with `mountID` support.

## Mount disjoint directories

Send this [create request](../reference/api.md#create-request) to `POST /v2/sandboxes` with the management API key. Substitute your template ID if needed.

```json
{
  "templateID": "base-vsock",
  "storageMode": "none",
  "sharedDirs": [
    {"name": "projects", "subPath": "team/source",       "guestPath": "/workspace",    "readOnly": false},
    {"name": "projects", "subPath": "team/dependencies", "guestPath": "/dependencies", "readOnly": true},
    {"name": "projects", "subPath": "team/reports",      "guestPath": "/reports",      "readOnly": false},
    {"name": "projects", "subPath": "team/documents",    "guestPath": "/documents",    "readOnly": true}
  ]
}
```

The sandbox can edit source and write reports, but writes to `/dependencies` and `/documents` fail with `EROFS`. A file created in `/workspace` does not appear in `/reports`. All four mounts share the export's quota.

## Make one subtree writable

To let the sandbox read the whole `demo` directory but edit only `demo/modules/search`, use these `sharedDirs` instead:

```json
[
  {"name": "projects", "subPath": "demo",                "guestPath": "/repo", "readOnly": true},
  {"name": "projects", "subPath": "demo/modules/search", "guestPath": "/work", "readOnly": false}
]
```

`/work/index.ts` and `/repo/modules/search/index.ts` are the same file. Save changes through `/work` and reopen the file through `/repo` to see them. Writes through `/repo` still fail with `EROFS`, even inside `modules/search`. For a read-only review, set `readOnly` to `true` on `/work` too. The file counts only once against the export's quota.

## Choose mount points and IDs

- You can mount several disjoint children of a read-only parent. A writable directory cannot contain another mount of the same export, even a read-only one. The export root (omitted or empty `subPath`) is a parent of every subdirectory. Never mount the same `subPath` twice from one export.
- Keep guest paths separate. For example, use `/repo` and `/work`, not `/repo` and `/repo/work`. Equal or nested guest paths are invalid even across different exports.
- Leave `mountID` out for automatic IDs, or add a unique ID such as `"mountID": "source"` to an entry. Keep the same entries in the same order when requesting matching grants for a snapshot restore. A new sandbox does not inherit grants.
- After suspension or rewind, reopen shared files. Deleting the sandbox releases its mounts, not the files in the export.
