# SSH Agent Harness 使用说明

从项目根目录运行以下命令。核心工具使用 Python 3.10+ 标准库；两个测试快捷入口另需 `uv`。当前任务版本为 `unreleased`，项目级模块为 `ssh-agent`。

```text
python harness/setup-local.py
python harness/scripts/harness-check.py --profile scaffold
python harness/scripts/test-run.py all all --list
```

初始化命令可重复运行，不覆盖已有任务、索引或本地模板。新版本可传 `--version <version>`，版本模板来自 `harness/templates/`。任务文件、基线与测试证据都在 Git 忽略的 `.harness/` 下。初始化和脚手架审计不要求 Git 仓库；正式任务若需捕获工作区基线，必须在项目自己的 Git 工作区中运行。

## 任务路由

先按 [AGENTS.md](../AGENTS.md) 判断维护豁免和显式全规则跳过。独立的文档修改、调查、执行已有测试或构建等无需修改代码的请求可直接处理。仅审查时按[独立审查规则](rules/acceptance-review-rules.md#standalone-review)执行。审查并修复、进行中任务的验证仍遵循对应交付流程。

需要修改代码时，先识别模块与风险、分配并登记提案包，再用暂定档位路由，确认后按最终档位重新路由。若全部代码改动都属于测试，按[纯测试交付规则](rules/test-design-rules.md#test-only-delivery)在 `task.yaml` 设置 `test_only: true`，只提议和执行用户要求的用例。下面的例子查看管理台提案规则，真实任务另传 `--packet <任务包目录>`。

```text
python harness/scripts/context.py --workflow-tier standard --stage proposal --module ssh-agent --changed-path docs/ssh-agent-console.html
python harness/scripts/task-index.py list --version unreleased --module ssh-agent
```

通用规则和索引由技能维护。项目专属规则位于 `harness/custom-rules/`，必须在其 `index.yaml` 登记。路径命中只提示应读哪些规则，不自动升级任务。

## 已确认任务的检查

- 标准任务在编辑前运行 `python harness/scripts/harness-check.py --task <任务包>/task.yaml --profile pre-edit`。完成针对性验证并更新变更记录后，用同一命令的 `--profile review` 生成交付指纹，再独立审查并将指纹写入 `completion-report.md`。交付内容变化后须重新验证和审查。
- 高风险任务在每个阶段编辑前运行 `--profile pre-edit`，由工具生成阶段基线。阶段完成时通过 `task-transition.py` 生成变更清单和回执。
- 两类报告都需逐项记录反例检查（`Counterexample`）和移除检查（`Removal Check`）。旧任务继续执行时，按[执行规则](rules/task-execution-rules.md)核对已有改动和证据，保留已关闭的历史报告。

## 当前验证范围

| 命令 | 用途 |
|---|---|
| `python tests/test_console_smoke.py` | 检查原型标题、必要挂载点和内联脚本是否存在 |
| `test-run.bat ssh-agent dv` 或 `sh test-run.sh ssh-agent dv` | 通过统一入口执行同一组原型检查 |
| `python harness/scripts/test-run.py <模块>/<任务名> all --task <任务包>/task.yaml` | 高风险任务仅执行用户确认并已注册的用例 |

当前未注册服务端单元或集成套件。静态 smoke 不执行管理台脚本、不打开浏览器、不连接 SSH，也不验证签名或部署能力。模块级命令仅用于显式回归维护，不替代单任务证据。
