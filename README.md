# ReportToCrashVerify 便携包临时下载分支

此分支仅用于下载 `0.5.0-rc.1` 候选便携包，不包含源码历史，也不是正式 Release。
构建源码提交：`56d5a74e5ca353c37b310d447dfb1ec7e95b9ce9`。

## 文件

| 服务器架构 | 文件 | 大小 |
|---|---|---:|
| x86_64 | `rtc-0.5.0-rc.1-linux-x64.tar.gz` | 约 66 MB |
| ARM64 | `rtc-0.5.0-rc.1-linux-arm64.tar.gz` | 约 51 MB |
| 校验清单 | `SHA256SUMS` | 198 字节 |

## 校验并安装

```bash
sha256sum -c SHA256SUMS

# x86_64 服务器
tar -xzf rtc-0.5.0-rc.1-linux-x64.tar.gz
# ARM64 服务器改用：
# tar -xzf rtc-0.5.0-rc.1-linux-arm64.tar.gz

mkdir -p ~/.dsh/skills
cp -R report-to-crash-verify ~/.dsh/skills/
~/.dsh/skills/report-to-crash-verify/bin/rtc attribution --help
```

便携包已内置 Python 3.14.11 和全部 Python 依赖，不需要安装 Python、pip 或虚拟环境。
要求 Linux glibc ≥ 2.28；支持 x86_64 与 ARM64，不支持 macOS、Windows 或 musl/Alpine。

## 本地动态执行（不使用 Docker）

```bash
SKILL="$HOME/.dsh/skills/report-to-crash-verify"

"$SKILL/runtime/python/bin/python3.14" -I -B \
  "$SKILL/scripts/run_fuzz_driver.py" \
  --authorized --backend local \
  --driver /abs/path/to/fuzz-driver \
  --corpus /abs/path/to/benign-corpus \
  --output /abs/path/to/new-run-dir \
  --max-total-time 60 --max-len 512
```

本地后端没有容器、网络或文件系统隔离，`run.json` 会记录
`isolation.verified: false` 与明确限制，动态证据中必须如实披露。

## 说明

- 这是临时下载分支，下载完成后可删除。
- 构建记录：https://github.com/kwins666/ReportToCrashVerify/actions/runs/51923997274
- 尚未创建 GitHub Release 或标签。
