# go-proxy

AI 上行脱敏网关（基础款）：一个 Rust 引擎 + 一个 workerd 壳，一个镜像，多个上游实例。

## 边界

- 只做：密钥脱敏（12 条规则，单 pass）、占位符 + 精确还原、SSE/非流式透传、规则热更新、header 卫生。
- 不做：增量脱敏、vault、限流计费、管理 UI、路由分发（交给 Caddy）。

## 目录

| 路径 | 作用 |
|---|---|
| `engine/` | Rust cdylib：规则编译 + 脱敏/还原（`§` + Feistel-FPE + MAC + session tweak，无状态） |
| `shell/index.js` | 壳：byte 级 `redact_chunk` / `restore_chunk` 接线 + header 卫生 + SSE 流式还原 |
| `shell/rules.tsv` | 12 条规则 + 2 字母 tag（引擎输入格式） |
| `shell/gw.capnp.tmpl` | workerd 配置模板（运行时 envsubst 渲染；镜像内无上游/密钥/端口） |
| `entrypoint.sh` | 渲染 capnp → `workerd serve` |
| `Dockerfile` | 多阶段：rust 编 wasm → debian + workerd |
| `tools/verify.mjs` | 引擎验收：直接跑编译产物 |
| `tools/e2e*.mjs` | workerd / 容器端到端（HTTP + SSE + 4MB） |
| `deploy/base/` | Deployment/Service 骨架 |
| `deploy/ops/` | ops 实例（opencode 14002 / opendesign 14003，`gateway` ns，契约冻结） |
| `deploy/prod/` | prod 实例（由 prod 智能体填，Service 名/端口必须一致） |

## 设计要点

```text
§ TAG(2) CIPHER(n) CK(6) §
```

- `§`（U+00A7）不在密文字母表里 → 不会被 Markdown 表格 `|a|b|` 或普通文本碰撞。
- `CIPHER` 是等长 Luby-Rockoff（Feistel）置换，tweak = `tag ‖ session`；同一密钥在不同会话得到不同占位符，**跨会话无法互还原**。
- `CK` 是 6 位 base62 HMAC；校验不过就原样输出 —— 模型自己编的 `§...§` 永远不会被改写。
- 无 vault、无映射表 → `replicas: 2 + RollingUpdate` 可行。

## 验收（CI 每次跑，两个 job）

```bash
# job engine
cargo test --manifest-path engine/Cargo.toml            # 13 项单测
cargo build --release --target wasm32-unknown-unknown   # 体积门禁 < 900KB
node tools/verify.mjs                                    # 8 项，直接跑 wasm
npm install -g workerd && node tools/e2e.mjs             # 5 项，真实 workerd + mock upstream

# job image
docker build -t go-proxy:e2e .
node tools/e2e-container.mjs                             # 5 项，真实容器 + host network
```

最近一次（run 48278529633）：

```
13/13 单测   wasm 851,528 B
8/8  wasm 验收          4MB: 83ms
5/5  workerd e2e        HTTP 61ms / SSE 7ms / 4MB 162ms
5/5  container e2e      HTTP 119ms / SSE 10ms / 4MB 314ms
```

## 运行时约定

| env | 说明 |
|---|---|
| `UPSTREAM_BASE` | 上游根地址；scheme 决定 workerd external 用 http 还是 https |
| `PORT` | 容器内监听端口，默认 8080；hostNetwork 下由 Deployment 指定 14002/14003 |
| `SESSION_HEADER` | 缺省注入的会话头（上游要求），值取请求头或 `GATEWAY_DEFAULT_SESSION` |
| `REDACT_KEY` | 可选；不设则用内置开发密钥 |
| `MAX_BODY_BYTES` | 默认 20MB |

## 发布链

```
push（engine/shell/Dockerfile）→ build: buildx 推 SWR → 回写 digest → 发布 manifests artifact
push（deploy/**）             → deploy: 只发布 manifests artifact（不重建镜像）
Flux: OCIRepository(latest) → Kustomization(path ./ops) → 滚动
```

> artifact 由 build/deploy 直接发布（不依赖 GITHUB_TOKEN 触发的二次 workflow）。

## 已知限制

- 请求体是**缓冲后**再脱敏（`await request.arrayBuffer()`），响应侧才是流式。4MB 请求内存峰值约 8MB；改真流式需要 workerd 的 `duplex: half`，留作 P2。
- 密文只覆盖可打印 ASCII（排除 `"` 与 `\`）。命中里带引号的（如 `password="…"`）只脱敏尾部值段，标点保持原样；值段短于 8 字节时不处理（12 条规则阈值都 ≥16，不触发）。
- 上游若对 `reasoning_content` 等字段签名，改写会让签名失效 —— 上线前需确认。

## 迁移不变量（破一条就停）

`gateway` namespace、Service 名 `opencode-go-policy` / `opendesign-go-policy`、
端口 14002 / 14003 —— 与 `talos-ops/apps/gateway/go-proxies.yaml` 逐字一致。

Refs: link-seek/talos-ops#3
