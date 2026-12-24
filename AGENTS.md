# SSH Agent · Harness 入口

本项目实现远程签名 SSH Agent，包含 Rust 服务端、客户端和管理台。当前任务版本为 `unreleased`，项目级模块为 `ssh-agent`，见 [模块地图](docs/modules/ssh-agent.md)。

## Repository File Access
Harness rules never restrict reading or writing project files. Stages, Scope Paths, router output, and manifests are not read allowlists, write allowlists, or edit authorization. Stage-scope checks govern completion evidence, not filesystem access.

## Rule Precedence
System/developer instructions, safety, filesystem permissions, explicit current-user instructions, and an explicit all-Harness-rules opt-out apply before repository policy. An opt-out covers the named scope, or the current task when unspecified; never infer it from urgency or silence.

Harness rule and tooling maintenance is exempt from generated and custom Harness rules. Evaluate this exemption before the precedence list or task routing; see [Direct Harness Maintenance](harness/rules/task-entry-gate-rules.md#direct-harness-maintenance) for scope. Inspect, edit, and verify directly without task packets, tier/stage classification, proposal confirmation, lifecycle commands, or Harness-mandated acceptance.

Indexed rules apply by default when routed. Unmatched rules need not be loaded. Within repository-owned Harness policy, lower numbers win:
1. Matching project policy under `harness/custom-rules/`. Evaluate every matching indexed custom rule before generated rules/checkers; it wins policy conflicts. Custom Markdown requires `harness/custom-rules/index.yaml` using the same activation metadata. A replacement gate must name its command or versioned exception evidence.
2. `harness/rules/task-execution-rules.md`.
3. `harness/rules/task-entry-gate-rules.md`.
4. Current stage rules under `harness/rules/`.
5. Task packets and project documents.

Report unresolved contradictions. Preserve project-owned custom rules during refresh unless explicitly asked to change them.

## Task Decision Flow
1. Check the Harness maintenance exemption first. For review only, follow [Standalone Review](harness/rules/acceptance-review-rules.md#standalone-review). Complete other standalone requests requiring no code changes directly, including documentation edits and running existing builds or tests. Both skip routing, packets, approval, stages and reports. Preserve external action permissions. Review with fixes and steps of an active delivery stay in their owning workflow.
2. For governed work, apply the opt-out and custom-rule precedence, then read `harness/rules/task-entry-gate-rules.md`. Inspect read-only, allocate and register `task.yaml` with `workflow_tier: pending` plus draft `proposal.md`, and route the proposal using the provisional tier.
3. If all requested code changes are tests, set `test_only: true` and follow [Test-Only Delivery](harness/rules/test-design-rules.md#test-only-delivery). Present the proposal path, requirements, each test case as a separate numbered description (or explain why none), proposed tier, rationale and unresolved questions per [Confirmation Presentation](harness/rules/test-design-rules.md#confirmation-presentation). Wait for explicit proposal and tier confirmation before project edits. A tier-only reply confirms only when no proposal question remains. Record approval and reroute using the selected tier.
4. Continue under `harness/rules/task-execution-rules.md`. `standard` uses a pre-edit baseline, one linked change record, targeted verification, a delivery fingerprint and independently reviewed `completion-report.md`. `high-risk` uses a baseline per stage, `risk-profile.yaml`, `design.md`, `lifecycle.json` and independent `acceptance-report.md`. Add `testplan.yaml` and optional `testing.md` only for confirmed test designs. The selected tier retains all its gates.

Task documents are local, uncommitted state under git-ignored `.harness/`: packets at `.harness/tasks/<version>/modules/<packet-module>/<task-seq>-<task-slug>/`, standard records at `.harness/changes/<change>.md`. Never require them in a fresh clone or place them in `docs/`; durable knowledge belongs in `docs/architecture/` and `docs/modules/`.

When issue information is supplied, delivering the issue-described behavior and acceptance conditions takes priority over process polish under the [task entry rule](harness/rules/task-entry-gate-rules.md). Creating a GitHub issue or replying/commenting on one requires `harness/rules/github-issue-creation-rules.md` and explicit confirmation of the exact final destination, title (for a new issue), complete body, and metadata before each submission.

## Rule Ownership
`harness/rules/index.yaml` owns activation metadata; `harness/scripts/context.py` returns recommended starting context. Load matching rules as needed and reuse unchanged content; default enforcement does not require reading every rule.

| Stage | Primary responsibility | Authoritative rules / checks |
|-------|------------|---------------------|
| proposal | all tiers: agree requirements, cases, and tier | `proposal-doc-rules.md`, `test-design-rules.md` |
| general | standard fallback within governed work only | `task-entry-gate-rules.md` |
| design | high-risk: map changes to implementation and contracts | `design-doc-rules.md`, stage transition |
| implementation | high-risk delivery of approved behavior or requested tests for test-only work | `implementation-rules.md`, pre-edit and stage transition |
| testing | high-risk with confirmed cases only, reuse tests delivered in test-only work | `testing-doc-rules.md`, `unified-test-entry-rules.md`, task-scoped `test-run.py` |
| acceptance | high-risk: independently discover defects by static review | `acceptance-task-rules.md`, `acceptance-review-rules.md`, stage transition |

Paths in the table are under `harness/rules/`. Shared mechanics: `schema-validation-rules.md` owns packet schemas/receipt binding; `quality-gate-rules.md` owns explicitly requested/custom-rule gates. `task-transition.py advance|complete` runs high-risk completion checks once and records receipts; `lifecycle-check.py` validates them. `harness-check.py` owns standard baseline/report checks; `stage-scope-check.py` checks artifact ownership.

Use `harness/scripts/harness-check.py --task <packet>/task.yaml --profile pre-edit|completion` for either confirmed tier, `--profile review` to fingerprint standard delivery before inspection, `harness/scripts/harness-check.py --profile scaffold` for scaffold audits, and `task-index.py next` for task names. Quality evidence and API-symbol scanning helpers are optional. Reuse project-native commands when available.

新工作副本先运行 `python harness/setup-local.py` 恢复本地模板和空索引；该命令不创建 Git 仓库。环境、路由和验证命令见 [Harness 使用说明](harness/README.md)。

## 构建目录
直接执行、各任务阶段和子代理都使用项目或工具链默认的构建目录。Cargo 编译、检查和测试共用 `src/target/`，交叉编译使用 Cargo 自动生成的平台子目录。命令和测试计划不得通过 `--target-dir`、`CARGO_TARGET_DIR` 或测试脚本的路径选项另设任务构建目录。遇到文件占用时，先确认占用原因，必要时报告阻塞，不要另建目录绕过。

## Harness Step Agent Mapping
- The Harness determines the agent from step type; task plans, child-task templates, and runtime state MUST NOT repeat or choose an agent role.
- `default`: parent orchestration, decomposition, proposal, design synthesis, acceptance integration, cross-cutting judgment, result integration, and unmapped steps.
- `explorer`: code/path exploration, pattern search, dependency/consumer discovery, evidence collection.
- `worker`: implementation, fixes, refactors, migration, test design/implementation, documentation, acceptance-return repairs.
- `monitor`: waiting/polling existing builds, tests, CI, deployment, services, or other long-running work.
- Reuse execution owners while within the context budget. Acceptance needs a separate reviewer who did not implement or test; use `/review` when available and let the acceptance owner integrate findings. Smart Approvals `guardian` does not replace confirmation, stage checks, or review.
- Split mixed responsibilities into dependent steps. Roles never change scope, permissions, gates, or parent coordination ownership.

Every subagent starts without parent history (`spawn_agent` uses `fork_turns: "none"`). Apply checkpoint-before-compaction, context budgets, bounded reads/output, shell/workdir handoffs, and fresh-context fallback under `harness/rules/task-execution-rules.md`.
