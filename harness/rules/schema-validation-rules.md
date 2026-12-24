# Schema Validation Rules

High-risk schema/receipt mechanics apply only to their routed stages. Standard uses the common proposal/manifest plus `harness-check.py`, without high-risk schema/risk/design gates. Read only applicable sections and reuse unchanged content under [bounded loading](task-execution-rules.md#bounded-context-loading-and-output); executing a checker needs no source read.

## Required Front Matter
Stage documents use `task_manifest: task.yaml` and `status: draft | approved | rejected | superseded`. Identity is manifest-owned, never repeated in stage docs/testplan. Reports use `Task manifest: task.yaml`.

## Canonical Task Manifest
`task.yaml` owns `schema_version: 1`, `version`, `packet_module`, `task_name`, active `stage`, artifact paths, `workflow_tier` (`pending` before confirmation), and change entries. The optional boolean `test_only` defaults to false. Set it to true for [Test-Only Delivery](test-design-rules.md#test-only-delivery) and include test files in `scope_paths`. Standard binds `completion_report`, `change_record`, `baseline_manifest`, and `changed_paths_file`. Confirmed high-risk adds evidence paths and `risk_profile`; each change binds stable `id`, concrete `target_module`, and `scope_paths`.

Single-project targets equal packet module. Cross-project uses `packet_module: globals`, never `globals` as a production target. The unified checker derives legacy arguments; do not repeat them manually. Packet selection and ambiguity follow [Task Entry Gate Rules](task-entry-gate-rules.md#task-packet-selection).

## Task Risk Profile Schema
One `risk-profile.yaml` per confirmed high-risk packet, referenced by manifest and `Risk profile: ./risk-profile.yaml` in proposal/design/testing. Standard retains the proposal placeholder.

Exactly seven categories: `contract`, `data`, `security`, `runtime`, `build`, `ui`, `harness`. Proposal owns `applies`/`evidence`; design owns applicable `required_checks`; testing implements them. `risk-profile-check.py --prepare --task <packet>/task.yaml` writes change IDs and proposal/active-design paths; drift fails validation. The profile alone supplies context trigger IDs; no per-stage matrices or per-change triggers.

## Receipt Binding
- Proposal receipts bind requirement identity/content, not Scope Paths. Design refines/freezes paths; design/later receipts bind them. Later revisions return to design while preserving unchanged proposal receipts. Paths are traceability, never permissions.
- Testing receipts require latest successful task-scoped `all` evidence with matching inputs under [Execution Contract](unified-test-entry-rules.md#execution-contract), including at final validation.
- `refresh-documentation` under [Corrections and Stops](task-execution-rules.md#corrections-and-stops) retains unaffected receipts/stage, reruns document checks, and binds impact, independent consistency evidence, and old/new hashes. Reviewed design hash amendments may bridge governing-document fingerprints without rewriting runs; all other inputs/latest-run checks remain exact.
- Referenced split sources are included; changing their collection requires normal return. Every refreshed file gets a content-bound review ID in owner-receipt `documentation_reviews`. Acceptance must cover all IDs/paths with passing concrete evidence in `Documentation Refresh Review` before renewing its conclusion.

## Approval State
Schema checks status only (`--require-approved` requires `approved`), never approver identity, chat provenance, timestamps, or approval records. User confirmation remains governed by the entry rule.

## Task Name Sequence Schema
Packet directory and `task_name` match `<task-seq>-<task-slug>`: version-local decimal sequence, default width 3 from `001`; lowercase ASCII hyphenated slug unless custom policy is stricter. Use `task-index.py next --version <version> --slug <task-slug>`; it allocates above the version's largest existing sequence across modules/`globals`. No separate continuity check. Sequence never selects an active task. Index identity/mutation follow the entry rule.

## Change Traceability Schema
Each specific stable `change_id` appears directly in proposal `## Proposal Items` (`proposal_id`, `requirement`, `success_evidence`) and design `## Directly Mapped Change Items` (`target_module`, `proposal_id`, `Design Coverage`, `Scope Paths`). Broad IDs like `misc`/`all`/`bugfix`, prose/comments, historical notes, and overviews do not establish coverage. Testing binds the same IDs downstream; test artifacts are not implementation prerequisites.

## Testplan Schema
Start from `.harness/tasks/<version>/modules/_template/testplan.yaml`; do not reproduce its schema in Markdown. Completed testing needs a plan unless [Missing-Plan Exception](testing-doc-rules.md#missing-plan-exception) applies.

- `schema_version: 1`, `task_manifest: task.yaml`, structured `api_impact`, non-empty repository-relative `evidence_inputs`, reasoned `contract_checks`, and `levels` are required.
- `api_impact.public_api`: `none`, `backward-compatible`, `migration-required`, `breaking`; export/build/docs-impact flags are booleans.
- Levels: `unit`, `dv`, `integration`; modes: `enabled`, `manual`, `disabled`. Enabled levels need steps; manual/disabled need change bindings/reasons. Optional context: summary, targets, preconditions (tools/env/services/notes).
- Steps: unique `id`, `name`, `change_ids`, `run`; contract steps also need `kind` and its fixed matching `assertion`. Unknown levels and mismatched assertions fail.
- The single coverage list and confirmed-case bindings are owned by [Execution Recording](test-design-rules.md#execution-recording); optional testing Markdown does not duplicate it.

## Checker Contract
- `harness-check.py --task <packet>/task.yaml --profile pre-edit|completion` is the per-stage entry. Parent `task-transition.py advance|complete` wraps completion once, records content-bound receipts in `lifecycle.json`, and makes legal stage changes. Direct stage edits do not qualify; `lifecycle-check.py` verifies prior/final chains before removal.
- Proposal schema reads proposal only; design onward requires design. Completion checks user-approved proposal, or validates then approves design/optional testing docs. Schema reuse requires unchanged schema-bearing inputs.
- Standard `harness-check.py` pre-edit captures its canonical working-tree baseline; completion derives exact changed paths and checks record/report, direct change coverage, all three defect categories, passing targeted verification, findings, and accepted conclusion. Removal fails closed without this evidence. High-risk stages require separate automatic pre-edit baselines under [Execution](task-execution-rules.md#execution).
- Standard review binds the task, proposal, completed change record, path manifest, Git revision and current worktree changes including documentation. The report records `Delivery fingerprint`. The completion check independently recomputes it. Both tiers require exact proposal case bindings and coverage except for explicit no-test decisions.
- Baseline capture copies already-dirty tracked/existing non-ignored untracked files; exclude `harness/`, `.harness/`, `docs/`, and ignored paths from capture/diffing. Harness/docs edits alone never trigger broad runtime suites; declared run-input freshness remains governed by the unified rule.
- `doc-structure-check.py` checks proposal sections and design dependencies/cycles/interfaces/ownership/mappings/sequence, without presentation/length gates. `testing-coverage-check.py` checks coverage/gaps, confirmed plan bindings, and runner reachability. Acceptance/report checkers enforce review completeness/consistency, never correctness itself.
- Fail non-zero for missing mandatory files, invalid status/traceability/module/metadata, or out-of-stage artifact paths. Aggregate independent diagnostics; malformed prerequisites may block dependent checks. Repair the reported set before retry. Out-of-stage results require return/split/correction before completion, not denial of access.
