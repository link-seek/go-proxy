# engine

无状态脱敏引擎（`cdylib`），同时被 workerd 壳与 Workers 产物复用。

## 接口

| 导出 | 用途 |
|---|---|
| `engine_init(rules, len) -> window` | 编译规则，返回滑窗大小 |
| `engine_set_key` / `engine_set_session` | 密钥 / 会话 tweak |
| `redact_chunk(in, len, isLast) -> out` | 请求侧流式脱敏 |
| `restore_chunk(in, len, isLast) -> out` | 响应侧流式还原（含 MAC 校验） |
| `redact_all` / `restore_all` | 整包版本（测试与批处理） |

## 构建约束

- `resolver = "2"`；wasm 产物**单独构建**：`cargo build -p ... --target wasm32-unknown-unknown`
- `cdylib` 与 `rlib` 分 crate（本仓只有 cdylib，单测用 `cargo test`）
- `regex` 固定 `default-features = false, features = ["std","perf"]`（否则 `\b` 退 PikeVM）
- CI 断言体积 ≤ 900KB（当前 851,528 B）

## 测试

13 项单测：Feistel 往返（1..80 长度）、占位符往返、Markdown 管道不改写、
伪造 `§` 不改写、跨会话不复原、跨 chunk、引号值、导出 ABI 端到端。
