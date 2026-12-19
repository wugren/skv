# SSH Agent Harness 使用说明

从项目根目录运行以下命令。核心工具使用 Python 3.10+ 标准库；两个测试快捷入口另需 `uv`。当前任务版本为 `unreleased`，项目级模块为 `ssh-agent`。

```text
python harness/setup-local.py
python harness/scripts/harness-check.py --profile scaffold
python harness/scripts/test-run.py all all --list
```

初始化命令可重复运行，不覆盖已有任务、索引或本地模板。新版本可传 `--version <version>`，版本模板来自 `harness/templates/`。任务文件、基线与测试证据都在 Git 忽略的 `.harness/` 下。初始化和脚手架审计不要求 Git 仓库；正式任务若需捕获工作区基线，必须在项目自己的 Git 工作区中运行。

## 任务路由

先按 [AGENTS.md](../AGENTS.md) 处理规则维护豁免或显式全规则跳过。普通项目工作先识别模块与风险、分配并登记提案包，再用对应的暂定档位路由，确认后按最终档位重新路由。下面的例子查看管理台提案规则，真实任务另传 `--packet <任务包目录>`。

```text
python harness/scripts/context.py --workflow-tier standard --stage proposal --module ssh-agent --changed-path docs/ssh-agent-console.html
python harness/scripts/task-index.py list --version unreleased --module ssh-agent
```

通用规则和索引由技能维护。项目专属规则位于 `harness/custom-rules/`，必须在其 `index.yaml` 登记。路径命中只提示应读哪些规则，不自动升级任务。

## 当前验证范围

| 命令 | 用途 |
|---|---|
| `python tests/test_console_smoke.py` | 检查原型标题、必要挂载点和内联脚本是否存在 |
| `test-run.bat ssh-agent dv` 或 `sh test-run.sh ssh-agent dv` | 通过统一入口执行同一组原型检查 |
| `python harness/scripts/test-run.py <模块>/<任务名> all --task <任务包>/task.yaml` | 高风险任务仅执行用户确认并已注册的用例 |

当前未注册服务端单元或集成套件。静态 smoke 不执行管理台脚本、不打开浏览器、不连接 SSH，也不验证签名或部署能力。模块级命令仅用于显式回归维护，不替代单任务证据。
