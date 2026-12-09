<!-- PR Title: <type>(<scope>): <concise imperative summary> (e.g., feat(nodeagent): ..., fix(egress): ..., docs: ...) -->

## Summary

<!-- 2-4 concise sentences: what changed, why it is needed, and linked issue(s) (Closes #<id> / Refs #<id>). -->

## Changes

<!-- Concise bullet list grouped by subsystem/component (e.g., internal/server, internal/nodeagent, docs). -->

- **Component:** <!-- concise summary of change -->

## Verification

**Classification:** <!-- Feature | Bug fix | Documentation | Tooling/CI (see CONTRIBUTING.md) -->

| Check | Environment | Result |
| --- | --- | --- |
| <!-- e.g., `go test -race ./...` / `scripts/merge-gate.sh` --> | <!-- e.g., Linux, Go 1.26, disposable PG --> | <!-- PASS / N/A (rationale) --> |
| <!-- e.g., Real Firecracker + SDK E2E cohort --> | <!-- e.g., KVM host / Exempt (pure docs) --> | <!-- PASS / Exempt --> |
| <!-- e.g., `node docs/scripts/check-links.mjs` --> | <!-- e.g., Node.js 20+ --> | <!-- PASS --> |

<details>
<summary>Detailed evidence (SHAs, commands, raw receipts, exclusions, cleanup)</summary>

- **Base / Head / Tested merge tree:** `<base-sha>` / `<head-sha>` / `<tested-sha>`
- **Runtime / SDK / artifact pins:** <!-- Go/Node/Firecracker/kernel/envd/SDK versions where applicable -->
- **Commands and raw results:**
  - `<command>` -> `<counts / exit status / artifact receipt>`
- **Failing-before / passing-after & exclusions:** <!-- Note original bug proof, documented exclusions, or unexecuted paths -->
- **Owned cleanup:** <!-- Independent resource-zero verification where applicable, or N/A -->

</details>

## Operational & Rollback Notes

<!-- Config, schema, migration, or upgrade impact (or "None"), plus practical revert notes. Remember reverting source does not undo persisted state. -->

## Checklist

- [ ] PR title and description follow [CONTRIBUTING.md](https://github.com/cwj2001/cellglen/blob/main/CONTRIBUTING.md)
- [ ] All applicable verification checks in [CONTRIBUTING.md](https://github.com/cwj2001/cellglen/blob/main/CONTRIBUTING.md) are satisfied
- [ ] Relevant guides, references, and prerequisites are updated (or not applicable)
- [ ] Diff and PR body contain no secrets, private paths, credentials, or sensitive diagnostics per [SECURITY.md](https://github.com/cwj2001/cellglen/blob/main/SECURITY.md)
- [ ] Owned test/runtime resources are independently cleaned up (or not applicable)
