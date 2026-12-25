# go-proxy

AI 上行脱敏网关：原生 Rust 网关（hyper/tokio），一个镜像、多个上游实例。
请求侧脱敏、响应侧精确还原，SSE 与非流式均透传。

## 边界

- 只做：密钥脱敏（规则见 `rules.tsv`，单 pass）、确定性占位符 + 精确还原、SSE/非流式透传、规则热更新、会话头注入。
- 不做：限流计费、管理 UI、路由分发（交给 Caddy/上游）、语义压缩（历史摘要类归客户端）。

## 目录

| 路径 | 作用 |
|---|---|
| `src/main.rs` / `src/server.rs` | 启动与监听、健康检查 |
| `src/proxy.rs` | 请求转发、响应收集/SSE 分流、session 解析接线 |
| `src/redact.rs` | 规则编译、JSON/文本脱敏、确定性占位符、Vault 还原 |
| `src/sse.rs` | SSE 流式还原（content/tool_calls.arguments 跨片缓冲） |
| `src/auth.rs` | `resolve_session` 与上游会话头注入 |
| `src/config.rs` | env 配置（`REDACT_KEY` 必填，见下） |
| `rules.tsv` | 脱敏规则（构建时 COPY 进镜像，唯一真源） |
| `deploy/ops/` | ops 实例（opencode 14002 / opendesign 14003，gateway ns） |
| `deploy/prod/` | prod 实例（-next 双跑 Deployment，Service selector 切流） |
| `tools/e2e-native.mjs` | mock 上游端到端（HTTP/SSE/PEM/确定性/P0 门槛） |
| `engine/`、`shell/` | 历史 wasm/workerd 版（已退役，不再构建，仅归档参考） |

## 脱敏设计

```text
§ TAG(2) hex(16) §        （固定 22 字节）
hex = HMAC-SHA256(REDACT_KEY, "gp-det-v1" ‖ 0 ‖ tag ‖ 0 ‖ session ‖ 0 ‖ orig) 前 8 字节
```

- **确定性**：同密钥 + 同 session + 同原文 → 同占位符，跨请求、跨副本一致。前缀字节稳定，prompt cache 不受影响（这是刻意的，随机占位符会让每轮上行字节变化、缓存命中归零）。
- **session tweak**：占位符混入本请求解析出的 session id；跨 session 得到不同占位符且不可还原。解析链：配置的 `SESSION_HEADER` > `x-session-id` > `GATEWAY_DEFAULT_SESSION`（默认 `gateway-default-v1`，无头请求共用该 tweak，代码打 warn 日志）。
- **精确还原**：每请求 Vault 保存 `orig ↔ token` 映射，响应（HTTP JSON / SSE delta / tool_calls 参数）按映射还原；未知令牌（模型自创）原样输出。
- **碰撞**：64 位截断碰撞时按 ctr 循环换候选（`orig`、`orig#tag`、`orig#tag#ctr`…），绝不覆盖既有映射。
- **data URI**：base64 payload 区间跳过脱敏（替换会破坏 URI 并被上游拒绝），区间外照常脱敏。
- `§`（U+00A7）不在密文字母表内，不与普通文本/Markdown 表格碰撞。

## 运行时约定

| env | 说明 |
|---|---|
| `REDACT_KEY` | **必填**：缺失/空/等于内置 dev 密钥时拒绝启动（fail-closed）。见 `docs/redact-key-rotation.md` |
| `UPSTREAM_BASE` | 上游根地址，如 `https://opencode.ai/zen/go/v1` |
| `PORT` / `LISTEN` | 监听端口，默认 `14002`；hostNetwork 下由 Deployment 指定 |
| `SESSION_HEADER` | 上游会话头名（如 `x-opencode-session`）；未设时不注入头，但 tweak 仍按 `x-session-id`/默认解析 |
| `GATEWAY_DEFAULT_SESSION` | 无 session 头时的默认 tweak，缺省 `gateway-default-v1` |
| `RULES_FILE` | 规则文件路径，默认 `/app/rules.tsv`（可热更新） |
| `MAX_BODY_BYTES` | 请求体上限，默认 20MB |
| `RETRY_MAX_WAIT_SEC` | 上游 429 时单请求最多等待/重试的总时长，默认 60 秒；0 表示不等待 |
| `RETRY_MAX_RETRIES` | 上游 429 时最多重试次数，默认 20；0 表示关闭重试 |

## 验收（CI，test workflow）

```bash
cargo test                    # 单元测试（脱敏往返/确定性/跨session/密钥门槛/session 链）
cargo build --release
node tools/e2e-native.mjs     # mock 上游：HTTP/SSE/PEM/未知令牌/确定性字节一致/P0 拒绝启动
```

## 发布链

```text
push（src/**、Cargo.toml、rules.tsv、Dockerfile）→ build: 多架构构建推 SWR → 回写 digest pin → 发布 manifests artifact
push（deploy/**）                                  → deploy: 仅手动 dispatch 时发布 manifests artifact（不重建镜像）
Flux: OCIRepository(latest) → Kustomization（ops: ./ops，prod: ./prod）→ 滚动
```

## 已知限制

- JSON 请求体走 parse → 脱敏 → 紧凑重序列化（键字典序、无空格）：确定性变换，字节稳定；数字格式会被规范化。
- 同 session 内同密钥 → 同占位符，存在等价泄露（同一明文跨请求可关联）：靠强密钥 + session 隔离兜底，密钥必须按 `docs/redact-key-rotation.md` 轮换，不得使用内置 dev 密钥。
- 请求体全量缓冲后脱敏（响应侧流式）；SSE 的 `reasoning_content` 按片还原，跨片切断的占位符可能漏还原（content 与 tool_calls 有跨片缓冲）。
- 规则命中面较宽（`password="…"`、`postgres://…`、JWT 等），误伤代码文本时靠确定性占位符保证缓存不被破坏。

## 迁移不变量（破一条就停）

`gateway` namespace、Service 名 `opencode-go-policy` / `opendesign-go-policy`、
端口 14002 / 14003。
