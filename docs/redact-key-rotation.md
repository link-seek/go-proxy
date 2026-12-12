# REDACT_KEY 轮换手册

`REDACT_KEY` 是确定性脱敏的根密钥：未设置/为空/等于内置 dev 密钥时网关拒绝启动。
占位符 = `HMAC-SHA256(REDACT_KEY, "gp-det-v1"‖tag‖session‖原文)` 前 8 字节。
换密钥 = 全部占位符变化一次（首轮缓存冷启动 + 历史重发时重新脱敏），无数据丢失。

## 真值存放（两处）

1. 两集群 `gateway` 命名空间 Secret `go-proxy-redact`（键 `REDACT_KEY`），清单以 secretKeyRef 注入。
2. 加密备份：`xieyucheng123/opencode-secrets` 仓 `envs/go-proxy-redact.sops.env`
   （sops+age，收件人见该仓 `.sops.yaml`）。集群重建时由此恢复。

## 轮换步骤（30 天一次，怀疑泄露立即轮换）

```bash
# 1) 生成新密钥（不要打印到日志/工单）
NEW_KEY=$(openssl rand -hex 32)

# 2) 两集群更新 Secret（经 stdin 写入 stringData，避免进命令历史）
printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: go-proxy-redact\n  namespace: gateway\ntype: Opaque\nstringData:\n  REDACT_KEY: "%s"\n' "$NEW_KEY" \
  | kubectl apply -f -
printf '...' "$NEW_KEY" | kubectl --kubeconfig "$PEER_KUBECONFIG" apply -f -

# 3) 重新加密备份并提交 opencode-secrets（有 age 私钥的机器上）
#    printf 'REDACT_KEY=%s\n' "$NEW_KEY" > /tmp/redact.plain.env
#    sops --encrypt --age <收件人公钥> --input-type dotenv --output-type dotenv \
#      /tmp/redact.plain.env > envs/go-proxy-redact.sops.env
#    shred -u /tmp/redact.plain.env; git add/commit/push

# 4) 滚动网关（Secret 变更不会自动重启 Pod）
kubectl -n gateway rollout restart deploy/opencode-go-policy deploy/opendesign-go-policy
kubectl --kubeconfig "$PEER_KUBECONFIG" -n gateway rollout restart \
  deploy/opencode-go-policy-next deploy/opendesign-go-policy-next

# 5) 验证：rollout status 全成功 + 健康检查 + 一次带密钥文本的正常调用（复述还原正确）
```

## 回滚

把 Secret 改回旧值（从 opencode-secrets 的 git 历史或 sops 解密取旧版）并重复第 4 步。

## 注意

- 不要把真值写进 git、清单字面 env、日志或工单；清单里只允许 secretKeyRef。
- 不要使用内置 dev 密钥 `go-proxy-dev-key-do-not-use`（代码已拒绝该字面值启动）。
- 进行中的长会话：轮换后历史里的明文会被新密钥重新脱敏，模型上下文保持语义一致；仅首轮缓存冷启动。
