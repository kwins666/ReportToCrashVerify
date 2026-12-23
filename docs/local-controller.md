# 本地开发 controller：真实执行链验收

状态：**开发者侧、同用户、手动启动的本地执行链；不是生产 controller，
也不是完整发布验收。** `rtc execute` / `rtc cancel` 通过项目工作区外的
Unix socket 与独立进程通信；controller 本身是可信 checkout 中的 Python
入口。它不自动启动，不接受来自请求的命令、路径、审批或 Docker 设置。

## 启动与使用

在可信 checkout 中准备专用 Python 环境和名称独立的 Colima profile：

```bash
colima start --profile rtc-controller-dev --cpu 4 --memory 8 --disk 30
```

在该 profile 的 `colima.yaml` 中配置 `docker.userns-remap: default`；如果
Colima 默认启用了 `containerd-snapshotter`，同时设置
`docker.features.containerd-snapshotter: false`。确认适配器真实探测成功：

```bash
DOCKER_CONTEXT=colima-rtc-controller-dev docker info \
  --format '{{json .SecurityOptions}} cgroup={{.CgroupVersion}}'
```

专用 Docker 的 security options 必须显示用户命名空间隔离；当前默认
Colima profile 的 rootful Docker 不会被接受。用于验收的镜像必须有固定
摘要及受信 recipe，不应在计划文件中接受项目自带的 Dockerfile、命令或
setup 脚本。

1. 按现有离线流程创建 run、冻结源码快照并用 `rtc plan` 生成不可变计划。
2. 在 controller 状态目录（位于项目工作区和 run 目录之外）运行开发审批：

   ```bash
   PYTHONPATH="$CHECKOUT:$CHECKOUT/skills/report-to-crash-verify/scripts" \
   python -m tools.controller.local_operator grant \
     --config PATH/TO/local-controller.json \
     --plan PATH/TO/execution/plans/PLAN.json \
     --actions build,test --expires-in-seconds 600
   ```

   该命令是显式开发替身，不是独立人类身份或生产审批服务。它不通过
   socket，不打印签名记录或密钥；同一用户的 Agent 仍可能直接调用它，
   所以不能据此声称防护了恶意同用户调用者。

3. 手动、前台启动：

   ```bash
   PYTHONPATH="$CHECKOUT:$CHECKOUT/skills/report-to-crash-verify/scripts" \
   python -m tools.controller.local_server serve \
     --config PATH/TO/local-controller.json --development-only
   ```

   不带 `--development-only` 会拒绝。进程先进行真实 Docker 能力探测及
   遗留 journal 对账，成功后才绑定模式 `0600` 的 Unix socket 并输出一条
   `READY` JSON 行。Ctrl-C/SIGTERM 关闭监听并仅删除自己创建的 socket。

4. 另一个进程使用既有客户端：

   ```bash
   rtc execute --project DIR --output DIR --run RUN_ID \
     --plan-id PLAN_ID --finding-id FIND-### --endpoint PATH/controller.sock \
     --timeout 300
   rtc cancel --project DIR --output DIR --run RUN_ID \
     --plan-id PLAN_ID --endpoint PATH/controller.sock
   ```

   `--timeout` 仅设置等待 controller 响应的客户端上限（最多 300 秒）；
   它不延长已批准的任务预算。超时或断连返回 `UNKNOWN` 而非“未执行”，
   不自动重试。执行成功表示真实 recipe 状态，不自动写入 Finding 裁决。

## 配置文件

`local-controller.json` 是可信 controller 操作者提供的关闭字段 JSON，而非
项目数据。字段：`schema_version=1`、`development_only=true`、`run_id`、
`run_dir`、`workspace_root`、`socket_path`、`state_dir`、`principal`、
`expires_in_seconds`、`admin_max`、`host_capacity`、
`image_catalog_path`、`workspace_capacity_bytes`、`docker_executable`、`docker_host`。
状态目录必须位于工作区/run 之外；socket 必须在工作区外。Docker endpoint
仅接受本地 `unix:///`，不加 TCP endpoint。配置只完成显式开发模式的下限
校验，不是生产部署的安全认证。

## 真实结果与边界（2026-12-21）

- 在独立 `rtc-controller-dev` Colima profile 上，真实 Docker 探测接受
  `userns`、cgroup 2、AppArmor、seccomp builtin 与 runc。
- 用固定镜像摘要、真实 CMake 3.25.1/Ninja 1.11.1/GCC 12.2.0 安全夹具，
  `rtc execute` 经 socket 完成构建和 `synthetic_example_test`；两者真实
  容器退出码均为 0，`enforcement=DOCKER_DAEMON_AND_CONTAINER_CONFIG`，
  `executed_real=true`、`cleanup=CLEAN`。修复了 recipe 中 CTest 使用
  `--test-dir=/work/build` 而返回“0 tests / status 0”的缺陷，现为
  `--test-dir /work/build`，并有回归测试防止假阳性。
- 一份慢夹具在构建容器实测运行后可经第二个 `rtc cancel` 取消；最终
  job 为 `CANCELLED`，`cleanup=CLEAN`、无残留容器、`executed_real=true`。
  取消的即时响应可能仍是 `BUILDING`/`TESTING`，最终清理须以终止状态为准。
- 修复后复验：在真实 CTest 容器（`ctest --test-dir /work/build ...`）
  运行期间强杀 controller；客户端返回 `UNKNOWN` 且容器仍存活。用同一
  配置重启后，启动阶段先清理该确切归属的容器，再写入持久终态 job：
  `CANCELLED` / `CONTROLLER_INTERRUPTED`、`ok=false`、`executed_real=true`，
  不伪造测试退出码。
  ledger 为 `CANCELED`、无活动 attempt，`test` 的 `last_outcome` 为
  `ABNORMAL`、尝试计数保留；lease 为 `CANCELED`、project slot 为
  `RELEASED`、journal 最后删除、Docker 无残留容器。恢复路径只结算既有
  作业，不创建或启动替代容器；`executed_real=true` 来自成功 `docker
  start` 后立即持久化的 `started=true` 证据。
- 执行器目前只持久化命令退出状态/清理摘要，不保存完整 stdout/stderr 或
  工程产物；`log_bytes`/`artifact_bytes` 仍只是预算上限。日志与产物
  采集未完成。

以上结果只覆盖这台主机、一个专用开发 profile、一个无害夹具及指定
fixture 镜像。不是生产账号/审批边界、安装器、浏览器或 v0.3 发布证据。
