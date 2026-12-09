# shell

同一份壳跑 workerd（Pod）与 Workers（CF）。

| 文件 | 作用 |
|---|---|
| `index.js` | `redact_chunk` / `restore_chunk` 字节接线；SSE 用 `TransformStream` 流式还原；header 卫生 |
| `rules.tsv` | 规则源（`maxLen<TAB>tag<TAB>pattern`） |
| `gw.capnp.tmpl` | workerd 配置模板，运行时由 `entrypoint.sh` 用 envsubst 渲染 |

## 镜像不含真值

服务名、端口、上游地址、密钥全部来自环境变量 / Secret；模板里只有 `${VAR}`。
端口在容器内固定 8080，由 k8s Service 映射到 14002 / 14003，**契约不变**。

## 本地跑

```bash
cargo build --release --manifest-path engine/Cargo.toml --target wasm32-unknown-unknown
npm install -g workerd
node tools/e2e.mjs          # 真实 workerd + mock upstream
```
