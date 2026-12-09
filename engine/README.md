# engine —— P1 改造目标（占位，不含代码）

- 现状代码在 `docker-images/docker/opencode-go-policy/`（native）与
  `opencode-go-policy-worker/engine/`（wasm），P1 时搬入本目录并统一。
- 改造：联合单 pass + FF1 + `§` 占位符 + 6 位 MAC + session tweak + `restore_chunk`。
- 约束：`resolver = "2"`；wasm 产物单独 `-p policy-wasm --target wasm32-unknown-unknown` 构建；
  `cdylib` 与 `rlib` 分 crate；CI 断言体积 ≤ 900KB。
