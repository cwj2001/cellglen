---
name: Bug report
about: Report a reproducible bug in CellGlen
title: "[bug]: "
labels: ["bug"]
---

## Summary

A concise description of what failed and what you expected instead.

## Environment

- **CellGlen version** (`cellglen version`):
- **OS & Kernel** (`uname -a`, `/etc/os-release`):
- **Host virtualization** (bare metal / cloud nested KVM):
- **Deployment mode** (single-host `cellglen up` / multi-node cluster):
- **SDK (if applicable)** (`e2b` JS or Python version / `cellglen` CLI):

## Steps to reproduce

1. ...
2. ...

## Observed output / diagnostics

Paste redacted output from `cellglen doctor`, `cellglen service logs`, or the failing HTTP status / CLI JSON envelope. **Never include API keys, private TLS keys, or secret values.**
