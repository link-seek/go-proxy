# shell —— P1 改造目标（占位，不含代码）

- 同一份 TS 壳跑 workerd（Pod）与 Workers（CF）。
- Pod 侧：`gw.capnp.tmpl` + entrypoint `envsubst`，镜像不含服务名/端口/上游/密钥。
- CF 侧：仅保留 `opencode` 一份（被 10ms 卡死的才需要）。
