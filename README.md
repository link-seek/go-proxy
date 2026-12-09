# go-proxy

AI 上行脱敏网关（基础款）：一个 Rust 引擎 + 一个 TS 壳，一个镜像，多个上游实例。

## 边界

- 只做：密钥脱敏（12 条规则，单 pass）、占位符 + 精确还原、SSE/非流式透传、规则热更新、header 卫生。
- 不做：增量脱敏、vault、限流计费、管理 UI、路由分发（交给 Caddy）。

## 目录

| 路径 | 作用 |
|---|---|
| `engine/` | Rust cdylib：规则编译 + 脱敏/还原（`§` + Feistel-FPE + MAC + session tweak，无状态） |
| `shell/` | TS 壳 + `rules.tsv`：同一份产物跑 workerd（Pod）与 Workers（CF） |
| `tools/verify.mjs` | 验收矩阵：直接跑编译出的 `.wasm` |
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

## 验收（CI 每次跑）

```bash
cargo test --manifest-path engine/Cargo.toml          # 13 项单测
cargo build --release --target wasm32-unknown-unknown # 体积门禁 < 900KB
node tools/verify.mjs                                  # 8 项，直接跑 wasm 产物
```

最近一次：13/13 单测、8/8 验收、wasm 851,528 B、4MB 脱敏 31.95ms（GH runner）。

## 已知限制

- 密文只覆盖可打印 ASCII（排除 `"` 与 `\`）。命中里带引号的（如 `password="…"`）只脱敏尾部值段，标点保持原样；值段短于 8 字节时不处理（12 条规则的阈值都 ≥16，不触发）。
- 上游若对 `reasoning_content` 等字段签名，改写会让签名失效 —— 上线前需确认，必要时 shell 用 `RESTORE_MODE=structured`。

## 迁移不变量（破一条就停）

`gateway` namespace、Service 名 `opencode-go-policy` / `opendesign-go-policy`、
端口 14002 / 14003 —— 与 `talos-ops/apps/gateway/go-proxies.yaml` 逐字一致。

Refs: link-seek/talos-ops#3
