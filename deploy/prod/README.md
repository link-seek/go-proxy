# prod 实例（由 prod 智能体按 ops 同结构填充）

约束（talos-ops#3 §8）：

- Service 名 `opencode-go-policy` / `opendesign-go-policy`、namespace `gateway`、端口 14002/14003 不变。
- 先双跑（临时 Deployment 名）再切 Service selector。
