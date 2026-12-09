<script setup>
import { withBase } from 'vitepress'

const path = (value) => withBase(value)
</script>

<template>
  <div class="cg-home">
    <div class="cg-status">
      <span class="cg-status-dot" aria-hidden="true"></span>
      <p>v0.1.0 documentation · Firecracker microVM sandboxes on plain Linux <code>/dev/kvm</code>. <a :href="path('/reference/limits')">Project status</a></p>
    </div>

    <section class="cg-hero" aria-labelledby="cg-title">
      <div class="cg-intro">
        <h1 id="cg-title">Firecracker sandboxes,<br>on your Linux hosts.</h1>
        <p class="cg-lead">Self-hosted E2B-compatible Firecracker sandboxes on Linux — no Kubernetes, no Nomad, no Terraform.</p>
        <p class="cg-description">Built for small teams running 1–N Linux <code>/dev/kvm</code> servers: 3 clean binaries, 60-second single-host bootstrap (<code>sudo cellglen up</code>), zero-sidecar secretless credential brokering, default-deny egress with per-slot DNS proxy, hard ext4 disk/inode quotas, millisecond pause/resume, and unmodified official JS &amp; Python E2B SDKs.</p>
        <div class="cg-actions">
          <a class="cg-primary" :href="path('/getting-started/installation')">60-Second Install</a>
          <a class="cg-secondary" :href="path('/guides/credentials')">Secretless Credentials</a>
        </div>
      </div>
      <aside class="cg-authority" aria-label="How sandboxes run">
        <div class="cg-diagram-heading"><span>Sandbox execution</span><span class="cg-diagram-tag">3 binaries · 1–N hosts</span></div>
        <div class="cg-control-row"><span>Your application (E2B SDK / cellglen CLI)</span><span aria-hidden="true">↓</span><span>Controller (cellglen serve)</span></div>
        <div class="cg-node">
          <div class="cg-node-title">Execution node (embedded or remote node-agent)</div>
          <div class="cg-journal">Journal, ledger, DNS proxy &amp; credential broker <span>Per-slot nftables + audit</span></div>
          <div class="cg-cells"><div>Firecracker VM<span>Guest kernel + envd</span></div><div>Firecracker VM<span>Private ext4 + RAM</span></div></div>
        </div>
        <p>Start on one server in 60 seconds with zero PostgreSQL or MinIO. Scale out to multi-node clusters with the same 3 binaries.</p>
      </aside>
    </section>

    <section class="cg-paths" aria-labelledby="cg-paths-title">
      <div class="cg-section-title"><h2 id="cg-paths-title">A guide for every stage</h2><p>Go from a clean Linux host to production operations.</p></div>
      <div class="cg-path-grid">
        <a class="cg-path" :href="path('/getting-started/installation')"><span class="cg-step">1</span><h3>Install in 60 seconds</h3><p>Bootstrap a single-host appliance with <code>sudo cellglen up --preset python</code> or scale to a multi-machine cluster with <code>cellglen cluster</code>.</p><span class="cg-path-link">Single-host install</span></a>
        <a class="cg-path" :href="path('/getting-started/quickstart')"><span class="cg-step">2</span><h3>Run your first sandbox</h3><p>Create a sandbox, run commands, call secretless APIs, exchange files, and inspect egress audit logs using <code>cellglen</code> or official JS &amp; Python E2B SDKs.</p><span class="cg-path-link">Your first sandbox</span></a>
        <a class="cg-path" :href="path('/operations/day-two')"><span class="cg-step">3</span><h3>Operate with confidence</h3><p>Check service health, drain and ready nodes, publish checkpoints, and recover safely from uncertain requests.</p><span class="cg-path-link">Day-two operations</span></a>
      </div>
    </section>

    <section class="cg-field-guide" aria-labelledby="cg-field-title">
      <div><h2 id="cg-field-title">Safe-by-default operations.</h2><p>Every blast-radius guardrail and recovery workflow is first-class in the CLI and API—no cluster control plane required.</p></div>
      <ul>
        <li><a :href="path('/guides/credentials')">Broker API credentials transparently without sidecars or real keys in the VM</a></li>
        <li><a :href="path('/guides/egress')">Configure default-deny egress, domain allowlists, and forensic audit</a></li>
        <li><a :href="path('/reference/cli')">Look up all cellglen CLI commands and exit codes</a></li>
        <li><a :href="path('/reference/compatibility')">Check JS and Python E2B SDK compatibility</a></li>
        <li><a :href="path('/operations/troubleshooting')">Troubleshoot timeouts, host forwarding, and uncertain cleanup</a></li>
      </ul>
    </section>

    <section class="cg-scope" aria-labelledby="cg-scope-title">
      <h2 id="cg-scope-title">Focused sandbox infrastructure</h2>
      <p>CellGlen owns Firecracker execution, egress/resource guardrails, checkpoints, and node custody. User accounts, billing, tenant IAM, and agent workflow orchestration belong in the application layer above.</p>
      <a :href="path('/reference/limits')">Review v0.1.0 scope and limits</a>
    </section>
  </div>
</template>
