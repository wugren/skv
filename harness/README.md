# SSH Agent Harness 使用说明

从项目根目录运行以下命令。核心工具使用 Python 3.10+ 标准库；两个测试快捷入口另需 `uv`。当前任务版本为 `unreleased`，项目级模块为 `ssh-agent`。

```text
python harness/scripts/harness-check.py --profile scaffold
python harness/scripts/task-index.py init --version unreleased
python harness/scripts/test-run.py all all --list
```

新工作副本可以直接运行脚手架审计。首次为某个版本建任务前，运行 `task-index.py init` 初始化本地目录和索引。原有快捷命令 `python harness/setup-local.py` 默认初始化 `unreleased`，也支持 `--version <version>`。重复运行会验证已有索引，保留任务和历史证据。

新任务按需从 [harness/templates/task/](templates/task/) 复制模板，填写实际版本、模块、任务名和范围。旧工作副本的本地模板不再参与初始化。任务文件、基线与测试证据都在 Git 忽略的 `.harness/` 下。捕获工作区基线需在项目自己的 Git 工作区中运行。

## 任务路由

先按 [AGENTS.md](../AGENTS.md) 判断维护豁免和显式全规则跳过。独立的文档修改、调查、执行已有测试或构建等无需修改代码的请求可直接处理。仅审查时按[独立审查规则](rules/acceptance-review-rules.md#standalone-review)执行。审查并修复、进行中任务的验证仍遵循对应交付流程。

需要修改代码时，先识别模块与风险、分配并登记提案包，再用暂定档位路由，确认后按最终档位重新路由。若全部代码改动都属于测试，按[纯测试交付规则](rules/test-design-rules.md#test-only-delivery)在 `task.yaml` 设置 `test_only: true`，只提议和执行用户要求的用例。下面的例子查看管理台提案规则，真实任务另传 `--packet <任务包目录>`。

```text
python harness/scripts/context.py --workflow-tier standard --stage proposal --module ssh-agent --changed-path docs/ssh-agent-console.html
python harness/scripts/task-index.py list --version unreleased --module ssh-agent
```

通用规则和索引由技能维护。项目专属规则位于 `harness/custom-rules/`，必须在其 `index.yaml` 登记。路径命中只提示应读哪些规则，不自动升级任务。

## 提案和交付检查

- 新标准任务的验证和审查都写入任务包内的 [completion-report.md](templates/task/completion-report.md)。命令顺序和旧版变更记录的兼容方式见[分档流程](rules/task-entry-gate-rules.md#tier-default-flows)。
- 高风险提案在确认前按[提案交接规则](rules/proposal-doc-rules.md#high-risk-handoff)核对风险和用例。确认后的阶段检查、回执和验收见[执行规则](rules/task-execution-rules.md)。

## 当前验证范围

| 命令 | 用途 |
|---|---|
| `python tests/test_console_smoke.py` | 检查原型标题、必要挂载点和内联脚本是否存在 |
| `test-run.bat ssh-agent dv` 或 `sh test-run.sh ssh-agent dv` | 通过统一入口执行同一组原型检查 |
| `python harness/scripts/test-run.py <模块>/<任务名> all --task <任务包>/task.yaml` | 高风险任务仅执行用户确认并已注册的用例 |

当前未注册服务端单元或集成套件。静态 smoke 不执行管理台脚本、不打开浏览器、不连接 SSH，也不验证签名或部署能力。模块级命令仅用于显式回归维护，不替代单任务证据。
