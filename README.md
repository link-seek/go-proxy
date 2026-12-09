# go-proxy

AI 上行脱敏网关（基础款）：一个 Rust 引擎 + 一个 TS 壳，一个镜像，多个上游实例。

## 边界

- 只做：密钥脱敏（12 条规则，单 pass）、占位符 + 精确还原、SSE/非流式透传、规则热更新、header 卫生。
- 不做：增量脱敏、vault、限流计费、管理 UI、路由分发（交给 Caddy）。

## 目录

| 路径 | 作用 |
|---|---|
| `engine/` | Rust cdylib：规则编译 + 脱敏/还原（P1 改造：`§` + FF1 + MAC + session tweak） |
| `shell/` | TS 壳：同一份产物跑 workerd（Pod）与 Workers（CF） |
| `deploy/base/` | Deployment/Service 骨架 |
| `deploy/ops/` | ops 实例（opencode 14002 / opendesign 14003，`gateway` ns，契约冻结） |
| `deploy/prod/` | prod 实例（由 prod 智能体填，Service 名/端口必须一致） |

## 迁移不变量（破一条就停）

`gateway` namespace、Service 名 `opencode-go-policy` / `opendesign-go-policy`、
端口 14002 / 14003 —— 与 `talos-ops/apps/gateway/go-proxies.yaml` 逐字一致。

Refs: link-seek/talos-ops#3
