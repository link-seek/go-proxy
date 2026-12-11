# prod 实例（A 集群）

约束（talos-ops#3 §8）：

- Service 名 `opencode-go-policy` / `opendesign-go-policy`、namespace `gateway`、端口 14002/14003 不变。
- 先双跑（`-next` Deployment）再切 Service selector；禁止同名原地替换。

## 当前状态：双跑清单（未切流）

| 对象 | 说明 |
|---|---|
| `opencode-go-policy-next` | 镜像 `go-proxy@sha256:dba8221…`，2 副本，独占出口节点 `talos-nh6-3nd` |
| `opendesign-go-policy-next` | 同上，端口 14003 |
| `service.yaml` | 契约占位，selector 仍指旧 label（**切流前不改**） |

旧 Deployment（`opencode-go-policy` / `opendesign-go-policy`，镜像 `opencode-go-policy@sha256:60d9d19…`）
仍由 talos-prod 旧根管理；新清单只新增对象，不碰旧对象。

## 切流步骤（单独 PR）

1. 确认 `-next` 两副本 Available，`/health/liveliness` 正常（verify-breakglass 已覆盖 14002/14003）
2. 改 `service.yaml` 两个 selector：`app: opencode-go-policy` → `app: opencode-go-policy-next`
3. 观察 3 个消费者（xieyucheng / yingxin / cognee-trial）模型请求 + 网关错误率 ≥2 个 interval
4. 旧 Deployment 置零/删除（旧根侧同步停管），保留 24h 回滚窗口（切回 selector 即可）

## 注意

- `RULES_FILE` 必须指 `/app/rules.tsv`（镜像内自带）；go-proxy 启动读不到规则文件会 panic。
- `RULES_URL` 保留为参考信息，运行时以文件为准。
- 节点绑定沿用现网 `talos-nh6-3nd`；换节点需同时改两个 Deployment 的 nodeSelector。
