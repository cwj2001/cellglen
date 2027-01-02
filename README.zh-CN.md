# CellGlen

[English](README.md) · [文档站](https://cwj2001.github.io/cellglen/) · [安装](docs/getting-started/installation.md) · [快速上手](docs/getting-started/quickstart.md)

CellGlen 是自托管的 Firecracker 微虚拟机沙箱运行时，采用 [Apache-2.0](LICENSE) 许可证。执行节点需要 Linux x86_64 和可用的 `/dev/kvm`。单机使用 SQLite，多节点使用 PostgreSQL 管理共享元数据，不强制依赖 Kubernetes。

## 从场景开始

- **[智能体驻留沙箱](docs/scenarios/agent-in-sandbox.md)**：让智能体在项目目录中持续工作。宿主机代填上游凭据，等待人工审核时可休眠，收到授权请求后唤醒。
- **[智能体调用沙箱](docs/scenarios/agent-use-sandbox.md)**：编排器和模型密钥留在外部，只把待执行的代码和数据交给沙箱。离线任务可选无网卡的 `virtio-vsock` 模板。
- **[强化学习与评测](docs/scenarios/agentic-rl.md)**：保存任务起点，原地回退或在同一节点并行分叉。回退不会撤销外部 API 调用；挂载可写卷时无法保存或回退步骤。

联网沙箱默认拒绝出网。按需配置 [DNS 与出网策略](docs/guides/egress.md)和[凭据代填](docs/guides/credentials.md)。宿主机内存控制和来宾进程配额分别限制内存耗尽与进程激增的影响。部署前请阅读[安全边界](docs/operations/security.md)和[选型对比](docs/concepts/comparisons.md)。

## 接入与运维

- 先按[英文快速上手](README.md#quick-start)验证文件回退。`cellglen env` 会输出管理密钥，请关闭命令跟踪，不要记录或分享输出。
- [原生 Python SDK](sdk/python/README.md) 提供回退、分叉和策略管理；使用官方 E2B SDK 前请核对[兼容范围](docs/reference/compatibility.md)。
- 示例：[LangGraph](examples/langgraph-sandbox-agent/README.md) · [smolagents](examples/smolagents-code-agent/README.md) · [E2B Code Interpreter](examples/e2b-code-interpreter/README.md) · [隔离与凭据代填](examples/zero-trust-demo/README.md)
- 部署：[多节点集群](docs/getting-started/cluster.md) · [Helm](deploy/helm/cellglen/) · [Grafana 与 Prometheus](deploy/observability/) · [基准测试与容量规划](docs/operations/benchmarks.md)
