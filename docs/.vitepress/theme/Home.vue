<script setup>
import { withBase } from 'vitepress'
import { version } from '../version'

const path = (value) => withBase(value)
</script>

<template>
  <div class="cg-home">
    <div class="cg-status">
      <span class="cg-status-dot" aria-hidden="true"></span>
      <p>v{{ version }} documentation · <a :href="path('/reference/limits')">Project status</a></p>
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
          <div class="cg-journal">Local execution state &amp; egress enforcement <span>Policy, DNS &amp; credential broker</span></div>
          <div class="cg-cells"><div>Firecracker VM<span>Guest kernel + envd</span></div><div>Firecracker VM<span>Private ext4 + RAM</span></div></div>
        </div>
      </aside>
    </section>

    <section class="cg-scenarios" aria-labelledby="cg-scenarios-title">
      <div class="cg-section-title">
        <h2 id="cg-scenarios-title">Where does your agent run?</h2>
        <div class="cg-related">
          <a :href="path('/concepts/comparisons')">Compare runtimes</a>
          <a href="https://github.com/cwj2001/cellglen/tree/main/examples">Browse examples</a>
        </div>
      </div>
      <div class="cg-path-grid">
        <a class="cg-path" :href="path('/scenarios/agent-in-sandbox')">
          <svg viewBox="0 0 80 36" aria-hidden="true">
            <rect x="1" y="2" width="52" height="32" rx="4"/>
            <circle cx="27" cy="18" r="6" fill="currentColor"/>
            <path d="M35 18h38m-4-4 4 4-4 4"/>
          </svg>
          <h3>Agent in a sandbox</h3>
          <p>Keep a coding agent and its workspace together. Broker API keys on the host and wake the VM when review starts.</p>
        </a>
        <a class="cg-path" :href="path('/scenarios/agent-use-sandbox')">
          <svg viewBox="0 0 80 36" aria-hidden="true">
            <circle cx="8" cy="18" r="6" fill="currentColor"/>
            <path d="M17 18h19m-4-4 4 4-4 4"/>
            <rect x="41" y="2" width="36" height="32" rx="4"/>
            <path d="m50 13 5 5-5 5m9 0h8"/>
          </svg>
          <h3>Agent uses a sandbox</h3>
          <p>Keep the planner in your application. Run generated code in a disposable guest and verify the result outside it.</p>
        </a>
        <a class="cg-path" :href="path('/scenarios/agentic-rl')">
          <svg viewBox="0 0 80 36" aria-hidden="true">
            <circle cx="8" cy="18" r="6" fill="currentColor"/>
            <path d="M17 18h14m24-10H31v20h24"/>
            <rect x="56" y="1" width="20" height="14" rx="2"/>
            <rect x="56" y="21" width="20" height="14" rx="2"/>
          </svg>
          <h3>Agentic RL</h3>
          <p>Compare actions from the same starting state. Rewind one sandbox or fork a checkpoint for parallel rollouts.</p>
        </a>
      </div>
    </section>

    <section class="cg-field-guide cg-defense" aria-labelledby="cg-defense-title">
      <div>
        <h2 id="cg-defense-title">Eight layers of defense</h2>
        <p>Choose a NIC-less guest or enforce network policy on the host. Layer resource limits around both paths.</p>
        <div class="cg-related"><a :href="path('/operations/security')">Security boundaries</a></div>
      </div>
      <ol>
        <li>Separate guest kernels</li>
        <li>Firecracker process jail</li>
        <li>Host memory cgroups</li>
        <li>Guest PID 1 isolation</li>
        <li>NIC-less vsock option</li>
        <li>Default-deny nftables</li>
        <li>DNS grant read-back</li>
        <li>Host credential broker</li>
      </ol>
    </section>

    <section class="cg-paths" aria-labelledby="cg-paths-title">
      <div class="cg-section-title"><h2 id="cg-paths-title">Set up and run CellGlen</h2></div>
      <div class="cg-path-grid">
        <a class="cg-path" :href="path('/getting-started/installation')"><span class="cg-step">1</span><h3>Install on a single host</h3><p>Install CellGlen and bootstrap the controller, execution node, and Python template with <code>sudo cellglen up --user "$SERVICE_USER" --preset python</code>.</p><span class="cg-path-link">Single-host install</span></a>
        <a class="cg-path" :href="path('/getting-started/quickstart')"><span class="cg-step">2</span><h3>Run your first sandbox</h3><p>Create a sandbox, run commands, exchange files, and inspect egress audit logs using <code>cellglen</code> or the pinned JS and Python E2B SDKs.</p><span class="cg-path-link">Your first sandbox</span></a>
        <a class="cg-path" :href="path('/operations/day-two')"><span class="cg-step">3</span><h3>Operate a deployment</h3><p>Check service health and readiness, drain and ready nodes, rotate credentials, publish checkpoints, and recover from uncertain requests.</p><span class="cg-path-link">Day-two operations</span></a>
      </div>
    </section>

    <section class="cg-field-guide" aria-labelledby="cg-field-title">
      <div><h2 id="cg-field-title">Configure and troubleshoot sandboxes</h2></div>
      <ul>
        <li><a :href="path('/guides/credentials')">Broker upstream HTTPS credentials on the host via the vault or static routes</a></li>
        <li><a :href="path('/guides/egress')">Configure default-deny egress, domain allowlists, and egress audit</a></li>
        <li><a :href="path('/operations/benchmarks')">Review benchmark results and size your deployment</a></li>
        <li><a :href="path('/reference/cli')">Look up cellglen CLI commands and options</a></li>
        <li><a :href="path('/reference/compatibility')">Check JS and Python E2B SDK compatibility</a></li>
        <li><a :href="path('/operations/troubleshooting')">Troubleshoot timeouts, host forwarding, and uncertain cleanup</a></li>
      </ul>
    </section>

    <section class="cg-scope" aria-labelledby="cg-scope-title">
      <h2 id="cg-scope-title">Check what CellGlen supports</h2>
      <p>Review shipped capabilities, current constraints, and what remains outside the sandbox runtime before deploying.</p>
      <a :href="path('/reference/limits')">Review scope and limits</a>
    </section>
  </div>
</template>
