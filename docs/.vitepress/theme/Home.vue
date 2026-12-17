<script setup>
import { withBase } from 'vitepress'

const path = (value) => withBase(value)
</script>

<template>
  <div class="cg-home">
    <div class="cg-status">
      <span class="cg-status-dot" aria-hidden="true"></span>
      <p>v0.1.0 documentation · <a :href="path('/reference/limits')">Project status</a></p>
    </div>

    <section class="cg-hero" aria-labelledby="cg-title">
      <div class="cg-intro">
        <h1 id="cg-title">Firecracker sandboxes,<br>on your Linux hosts.</h1>
        <p class="cg-lead">Create and manage isolated microVMs with the CellGlen CLI or official E2B SDKs. Start on one <code>/dev/kvm</code> host or deploy a PostgreSQL-backed cluster.</p>
        <div class="cg-actions">
          <a class="cg-primary" :href="path('/getting-started/installation')">Single-host install</a>
          <a class="cg-secondary" :href="path('/getting-started/cluster')">Multi-machine cluster</a>
        </div>
      </div>
      <aside class="cg-authority" aria-label="How sandboxes run">
        <div class="cg-diagram-heading"><span>Sandbox execution</span><span class="cg-diagram-tag">Single-host or cluster</span></div>
        <div class="cg-control-row"><span>Your application (E2B SDK / cellglen CLI)</span><span aria-hidden="true">↓</span><span>Controller (<code>cellglen serve controller</code>)</span></div>
        <div class="cg-node">
          <div class="cg-node-title">Execution node (embedded or remote node-agent)</div>
          <div class="cg-journal">Journal, ledger, DNS proxy &amp; credential broker <span>Per-slot nftables + audit</span></div>
          <div class="cg-cells"><div>Firecracker VM<span>Guest kernel + envd</span></div><div>Firecracker VM<span>Private ext4 + RAM</span></div></div>
        </div>
      </aside>
    </section>

    <section class="cg-paths" aria-labelledby="cg-paths-title">
      <div class="cg-section-title"><h2 id="cg-paths-title">Set up and run CellGlen</h2></div>
      <div class="cg-path-grid">
        <a class="cg-path" :href="path('/getting-started/installation')"><span class="cg-step">1</span><h3>Install on a single host</h3><p>Install CellGlen and bootstrap the controller, execution node, and Python template with <code>cellglen up</code>.</p><span class="cg-path-link">Single-host install</span></a>
        <a class="cg-path" :href="path('/getting-started/quickstart')"><span class="cg-step">2</span><h3>Run your first sandbox</h3><p>Create a sandbox, run commands, exchange files, and inspect egress audit logs using <code>cellglen</code> or the pinned JS and Python E2B SDKs.</p><span class="cg-path-link">Your first sandbox</span></a>
        <a class="cg-path" :href="path('/operations/day-two')"><span class="cg-step">3</span><h3>Operate a deployment</h3><p>Check service health and readiness, drain and ready nodes, rotate credentials, publish checkpoints, and recover from uncertain requests.</p><span class="cg-path-link">Day-two operations</span></a>
      </div>
    </section>

    <section class="cg-field-guide" aria-labelledby="cg-field-title">
      <div><h2 id="cg-field-title">Configure and troubleshoot sandboxes</h2></div>
      <ul>
        <li><a :href="path('/guides/credentials')">Broker upstream HTTPS credentials on the host via the vault or static routes</a></li>
        <li><a :href="path('/guides/egress')">Configure default-deny egress, domain allowlists, and egress audit</a></li>
        <li><a :href="path('/operations/benchmarks')">Review bare-metal (4,989 active VMs), nested-KVM soak, and multi-node HA chaos benchmarks</a></li>
        <li><a :href="path('/reference/cli')">Look up cellglen CLI commands and options</a></li>
        <li><a :href="path('/reference/compatibility')">Check JS and Python E2B SDK compatibility</a></li>
        <li><a :href="path('/operations/troubleshooting')">Troubleshoot timeouts, host forwarding, and uncertain cleanup</a></li>
      </ul>
    </section>

    <section class="cg-scope" aria-labelledby="cg-scope-title">
      <h2 id="cg-scope-title">Check what CellGlen supports</h2>
      <p>CellGlen manages Firecracker execution, egress and resource limits, checkpoints, and node ownership. User accounts, billing, tenant IAM, and agent workflow orchestration belong in the application layer above.</p>
      <a :href="path('/reference/limits')">Review v0.1.0 scope and limits</a>
    </section>
  </div>
</template>
