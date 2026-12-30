# Task Execution Rules

## Authority
Explicit proposal/tier confirmation under [Task Entry Gate Rules](task-entry-gate-rules.md) authorizes the whole unchanged task: artifacts, implementation, verification, review, repairs, and closeout. Record confirmation; honor later pause/stop/scope changes. No separate mode, launch, or stage approval is needed.

## Execution
- Apply [Build Directories](../../AGENTS.md#build-directories) to all builds, including delegated checks. For `test_only: true`, follow [Test-Only Delivery](test-design-rules.md#test-only-delivery) for stage ownership and repairs.
- Standard uses the [lighter flow](task-entry-gate-rules.md#tier-default-flows). High-risk runs proposal → design → implementation → testing → independent acceptance. Skip testing only under [Mandatory Risk Checks](schema-validation-rules.md#mandatory-risk-checks). Otherwise use `testplan.yaml` and optional `testing.md`. Keep `design.md`, `acceptance-report.md`, and `lifecycle.json`.
- Run `harness-check.py --task <packet>/task.yaml --profile pre-edit` for proposal after confirmation and for each later high-risk stage before stage edits. Draft the proposal before confirmation. Repeated pre-edit verifies the existing baseline. Completion derives the stage delta automatically, including an empty delta for packet-only work. Never hand-fill the path list. Returning from a later stage retires dependent baselines. Capture new ones before resumed work.
- Verify the artifacts and evidence under [High-Risk Stage Responsibilities](#high-risk-stage-responsibilities). Run `task-transition.py --task <packet>/task.yaml advance` (or `complete` after acceptance). This runs completion checks once, approves completed design/testing documents, binds receipts and advances. Do not separately run completion profiles. Start dependent stages only after success.
- Proposal approval remains the user's decision. High-risk confirmation includes the validated proposal risk mapping. Changes to requirements, applicable risks, required checks or test design require reconfirmation.
- Both tiers actively investigate likely defects under [Temporary Diagnostics](test-design-rules.md#temporary-diagnostics). Testing follows [Generation, Execution, and Repair](testing-doc-rules.md#generation-execution-and-repair). Acceptance follows [Static Analysis Only](acceptance-review-rules.md#static-analysis-only); runtime verification returns to testing.
- Complete high-risk only after accepted independent review, `task-transition.py complete`, and `task-index.py remove`. Process closure does not prove delivery correctness.

## Minimum Sufficient Change
Both tiers, new work and fixes. Start with the direct change in the existing owner. When a detail is unspecified, preserve existing behavior and choose the simplest local implementation consistent with the confirmed outcome. If the choice materially changes behavior, data, security, compatibility or acceptance, resolve it in proposal. Do not implement multiple guesses. For example, a request for a fixed display order needs no sort selector or configurable sorting framework.

Before adding a layer, dependency, option, fallback, retry, cache, or extension point, name a current requirement, actual consumer, or invariant the simpler version fails. Without one, omit it. Keep required safeguards, failure handling and tests. Before handoff, review the actual diff and remove speculative behavior and unrelated edits introduced by this task. Leave other work intact.

## Independent Review
For the combined standard report, make one focused review pass after verification. The implementer may do this unless independent review is requested or required by project policy. Check each change against the proposal, challenge a likely failure or regression, and remove unnecessary work. Record delivery evidence and the strongest counterexample with its outcome. No separate category table or second pass is required for the combined report.

For high-risk acceptance, follow [Acceptance Task Rules](acceptance-task-rules.md#execution) for review scope and inputs. Legacy standard reports require an independent reviewer who did not implement or test the delivery. In both cases, start from the request, confirmed scope and current sources. Inspect the full task change, including new files and affected callers. Reconcile actual edits with the planned scope.

1. Trace each requirement from a real entry to the observable result. Try to break it at a boundary or failure point. Check whether a plausible wrong implementation could still pass the assertions. Continue searching after the first finding and report all independent defects together.
2. Trace the changes back to the request. For each material addition or changed default, apply [Minimum Sufficient Change](#minimum-sufficient-change). Identify what could be deleted or simplified without losing required behavior. Distinguish concrete excess from stylistic preferences.
3. Challenge the strongest remaining assumption using an affected caller, failure sequence or preserved behavior. Include this in the same high-risk review. Only legacy standard reports require a separate pass from scratch. After repairs, repeat review on the current delivery. The parent reconciles the returned evidence against each reported defect and checks that the review addresses related failures and regressions.

For high-risk and legacy standard reports, record the strongest attempted failure and the evidence that confirms or refutes it in `Counterexample` for each change. In `Removal Check`, identify the simpler alternative and what breaks, removable work, or why no edit was needed. Use the existing report row, including for documentation. Cite concrete sources or observations. Unresolved in-scope defects, unnecessary complexity and material gaps in proof block acceptance regardless of severity. Record open defects in Findings. Once fixed, keep the resolution in the review evidence. Keep optional suggestions and unrelated pre-existing issues outside defect findings. Never invent a defect to satisfy the review.

## Stage Handoffs
- When delegating or resuming work, pass concise task-specific facts and source links. Keep handoffs focused on the current decision.
- For stage work, pass the original request, relevant user decisions, scope/non-goals, packet and available `version`/module/targets/`change_id` bindings, tier/stage, applicable rule sections and done criteria. Reuse the same packet/index identity for stage subtasks. Distinguish pending decisions from confirmed ones.
- Use the starting inputs below. Leave out discarded alternatives, private deliberations and confidence claims. For a repair, give the responsible owner the concrete failure and evidence. For acceptance, the restricted handoff in [Acceptance Task Rules](acceptance-task-rules.md#execution) overrides all general handoff and checkpoint instructions.
- Include absolute workdir, platform, actual shell executable/dialect, and required tool/environment entrypoints. Set shell/workdir explicitly when supported; check unknown environments once with a small read-only command. Fix a mismatch before retrying commands.

| Receiving stage | Starting inputs and independent checks |
|-----------------|----------------------------------------|
| Proposal | Compare user scenarios with current behavior, callers and constraints. Identify ambiguity, feasibility risks and decisions the user must make. |
| Design | Check the confirmed proposal and risk profile against actual contracts and dependencies. Identify missing or incompatible requirements. |
| Implementation | Check the approved proposal and design against current code and callers. Challenge infeasible steps and unnecessary complexity. |
| Testing | Compare confirmed cases and risks with the design and delivered code. Identify incorrect outcomes the planned assertions could miss. |
| Acceptance | Use the [independent reviewer scope](acceptance-task-rules.md#independent-reviewer) and [restricted inputs](acceptance-task-rules.md#reviewer-context). |

## Context Continuity
- Use the development tool's context management features as needed. Before a handoff or context change that could lose material information, save a concise checkpoint at `.harness/context/<version>/<task-name>/<role>.md` or an equivalent task-local location.
- Preserve the task, approvals, scope, tier, stage, next steps, work in progress and links to valid evidence. Recheck changed inputs against current sources. Resume an unfinished acceptance review under [Acceptance Task Rules](acceptance-task-rules.md#execution).

## Bounded Context Loading and Output
- Load routed, relevant sources once per working context; on stage changes read newly applicable rules/sections. After a context change, recover current constraints from the checkpoint and sources. Routing is a map, not an exhaustive read or access boundary.
- Search first; normally read ≤200 lines or 6,000 characters, expanding deliberately for correctness. Avoid recursive history/log/source-tree dumps. Run/copy unchanged checkers/templates without reading their full implementation.
- Aim for ≤2,000 returned tokens per ordinary command. Save necessary full logs under `.harness/`; return status, short results/failures, and log path. Preserve producer exit status before filtering; truncation or summarizer success never proves verification passed.
- Batch independent inspections. Repair the full applicable diagnostic set before retrying its owning entrypoint once. Reuse unchanged successful checks; avoid separate completion checks before transitions and tests repeated solely to restate evidence.

## High-Risk Stage Responsibilities
- Apply the [stage responsibilities](task-entry-gate-rules.md#stage-ownership) from a provisional high-risk proposal through closeout, including repairs. The same agent may handle multiple stages. No particular agent count, thread identity or context isolation mechanism is required.
- At each stage, check upstream inputs against the requested outcome. For a material gap, identify the source, failing scenario and impact. Follow [Return Routing](task-entry-gate-rules.md#return-routing) before dependent work. Never silently revise upstream decisions.
- Check the stage output and evidence before advancing. Keep [independent acceptance](acceptance-task-rules.md#execution) separate from producing the delivery. The reviewer must reach an independent conclusion from current sources, including after repairs.

## Corrections and Stops
- In-scope repairs need no new approval. For material impact to behavior, interfaces, state/ownership, validation semantics, or requirements, use `task-transition.py --task <packet>/task.yaml return --to <proposal|design|implementation|testing>` at the earliest affected current/prior stage; forward jumps fail. Clear dependent receipts/approvals, preserve unrelated valid evidence/history, then rerun invalidated checks and independent review.
- Requirement/test-design changes return to proposal, setting `workflow_tier: pending`; record the reason, display/reconfirm proposal/tier, approve it, then `advance`. Never automatically approve or reuse old downstream receipts. Acceptance findings first follow [Decision And Routing](acceptance-review-rules.md#decision-and-routing), including its user-stop for any proposal-document problem.
- Pure explanatory corrections to completed design/optional testing docs may use `task-transition.py refresh-documentation --stage <design|testing> --reason <impact assessment> --review-evidence <consistency review>`. Retain stage/unaffected receipts; rerun document checks and independent consistency review, renew content bindings, and invalidate acceptance. This cannot change requirements, interfaces, behavior, risk decisions, plans/assertions, test code, or runtime inputs. Uncertain impact uses normal return; testing-document problems found in acceptance always return to testing.
- Record returned findings/iterations. Stop and report after more than 5 unsuccessful iterations of the same issue, a required user decision, or a concrete external blocker. Preserve unfinished state and required evidence/gates.
