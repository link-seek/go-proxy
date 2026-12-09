# deploy/base —— 骨架（P1 引擎改造完成后补全）

`deploy/ops/` 当前的 `from-talos-ops.yaml` 是从
`talos-ops/apps/gateway/go-proxies.yaml` 原样搬过来的**过渡文件**，
保证 Service 名 / namespace / 端口与线上逐字一致。

P1 完成后拆成：

```
deploy/base/{deployment-skeleton.yaml,service.yaml,kustomization.yaml}
deploy/ops/{opencode-patch.yaml,opendesign-patch.yaml}   # nodeSelector/hostNetwork/env
deploy/prod/{...}                                         # prod 智能体填
```
