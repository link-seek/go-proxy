# prod 实例（A 集群）

约束（talos-ops#3 §8）：

- Service 名 `opencode-go-policy` / `opendesign-go-policy`、namespace `gateway`、端口 14002/14003 不变。
- 禁止同名原地替换；切流通过改 `service.yaml` selector 完成。

## 当前状态：已切流

| 对象 | 说明 |
|---|---|
| `opencode-go-policy-next` | 2 副本跨架构调度（arm64+amd64，topologySpread），镜像 digest 由 build 流水线回写（以清单 image 行为准，本文不写死） |
| `opendesign-go-policy-next` | 同上，端口 14003 |
| `service.yaml` | selector 已指向 `-next` Deployment（旧 Deployment 由 talos-prod 旧根停管） |

双跑期的两个 Deployment 已由 `-next` 取代服务流量；旧根（talos-prod）不再是本目录的发布路径，
本目录经 go-proxy 仓的 manifests artifact 由 Flux 对账（见根 README 发布链）。

## 运维要点

- 镜像 digest 统一由 build workflow 的 pin 步骤回写（`deploy/*/*.yaml`），不要在本文件里维护副本。
- 调度无 nodeSelector：靠 tolerations + arch topologySpread；换节点/换架构时看各 `-next.yaml` 的 affinity 与 spread 约束。
- `RULES_FILE` 读不到会 panic 拒启；规则热更新只重读该文件，不拉远端 URL。
- 回滚 = revert pin 提交 / 换回旧 digest 后由 Flux 对账。
