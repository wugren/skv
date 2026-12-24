# Task Execution Rules

## Authority
Explicit proposal/tier confirmation under [Task Entry Gate Rules](task-entry-gate-rules.md) authorizes the whole unchanged task: artifacts, implementation, verification, review, repairs, and closeout. Record confirmation; honor later pause/stop/scope changes. No separate mode, launch, or stage approval is needed.

## Execution
- Apply [Build Directories](../../AGENTS.md#build-directories) to all builds, including delegated checks. For `test_only: true`, follow [Test-Only Delivery](test-design-rules.md#test-only-delivery) for stage ownership and repairs.
- Standard uses the [lighter flow](task-entry-gate-rules.md#tier-default-flows). High-risk runs proposal → design → implementation → testing → independent acceptance. No proposal test design skips testing and its artifacts/receipt; otherwise use `testplan.yaml` and optional `testing.md`. Keep `design.md`, `acceptance-report.md`, and `lifecycle.json`.
- At every high-risk stage entry, run `harness-check.py --task <packet>/task.yaml --profile pre-edit` before stage edits (proposal starts after confirmation). Repeated pre-edit verifies the existing baseline. Completion derives the stage delta automatically, including an empty delta for packet-only work. Never hand-fill the path list. Returning from a later stage retires dependent baselines. Capture new ones before resumed work.
- Stage owners produce artifacts and verification evidence. The parent validates their result and runs `task-transition.py --task <packet>/task.yaml advance` (or accepted `complete`). This runs completion checks once, approves completed design/testing documents, binds receipts, and advances. Do not separately run completion profiles or let delegated owners run transitions. Dispatch dependent stages only after success.
- Proposal approval remains the user's decision. After high-risk confirmation, complete its risk profile/metadata without changing confirmed intent; changed requirements or test design require reconfirmation.
- Testing follows [Generation, Execution, and Repair](testing-doc-rules.md#generation-execution-and-repair). Acceptance follows [Static Analysis Only](acceptance-review-rules.md#static-analysis-only); runtime verification returns to testing.
- Complete high-risk only after accepted independent review, `task-transition.py complete`, and `task-index.py remove`. Process closure does not prove delivery correctness.

## Minimum Sufficient Change
Both tiers, new work and fixes. Start with the direct change in the existing owner. When a detail is unspecified, preserve existing behavior and choose the simplest local implementation consistent with the confirmed outcome. If the choice materially changes behavior, data, security, compatibility or acceptance, resolve it in proposal. Do not implement multiple guesses. For example, a request for a fixed display order needs no sort selector or configurable sorting framework.

Before adding a layer, dependency, option, fallback, retry, cache, or extension point, name a current requirement, actual consumer, or invariant the simpler version fails. Without one, omit it. Keep required safeguards, failure handling and tests. Before handoff, review the actual diff and remove speculative behavior and unrelated edits introduced by this task. Leave other work intact.

## Independent Review
In both tiers use an independent reviewer who did not implement or test the delivery. Work from the request, confirmed scope and current sources before consulting earlier conclusions. Inspect the full task change, including new files and affected callers. Reconcile actual edits with the planned scope instead of trusting a supplied file list.

1. Trace each requirement from a real entry to the observable result. Try to break it at a boundary or failure point. Check whether a plausible wrong implementation could still pass the assertions. Continue searching after the first finding and report all independent defects together.
2. Trace the changes back to the request. For each material addition or changed default, apply [Minimum Sufficient Change](#minimum-sufficient-change). Identify what could be deleted or simplified without losing required behavior. Distinguish concrete excess from stylistic preferences.
3. Before accepting, make a separate pass as if asked to review the finished work from scratch. Start from a different angle (another caller, failure sequence, or preserved behavior) and challenge the strongest remaining assumption. After repairs, verify each fix, search for the same defect elsewhere and regressions introduced by the fix, then repeat the review on the current delivery. Retain the narrow exception for reviewed explanatory documentation refreshes.

Record the strongest attempted failure and the evidence that confirms or refutes it in `Counterexample` for each change. In `Removal Check`, identify the simpler alternative and what breaks, removable work, or why no edit was needed. Use the existing report row, including for documentation. Cite concrete sources or observations. Unresolved in-scope defects, unnecessary complexity and material gaps in proof block acceptance regardless of severity. Record open defects in Findings. Once fixed, keep the resolution in the review evidence. Keep optional suggestions and unrelated pre-existing issues outside defect findings. Never invent a defect to satisfy the review.

## Subagent Context
- Every subagent, at any tier/stage/depth, starts without parent history: explicitly use `fork_turns: "none"` for `spawn_agent`, or the equivalent elsewhere. Pass concise task-specific facts and source links, never full chat/tool history.
- Handoffs include confirmed intent/scope/non-goals, packet and `version`/module/targets/`change_id` bindings, tier/stage, applicable rules/sources, completed/pending work, findings/evidence, and done criteria. Reuse the same packet/index identity for stage subtasks.
- Include absolute workdir, platform, actual shell executable/dialect, and required tool/environment entrypoints. Set shell/workdir explicitly when supported; check unknown environments once with a small read-only command. Fix a mismatch before retrying commands.

## Context Budget and Compression
- Assess current-request input size at execution start, stage entry/return, and after large output. Renew at the smaller of 100,000 input tokens or 50% of the advertised window; custom rules may tune this default. Cumulative session usage and uncached-token counts are not input size.
- Without telemetry, renew after 30 model continuations or about 120,000 tool-output characters since renewal, whichever comes first; earlier if history/context pressure warrants. Do not add a counting tool call each step.
- First save one recoverable checkpoint at `.harness/context/<version>/<task-name>/<role>.md` or equivalent task-local handoff. Aim for ~2,000 tokens plus links, preserving material facts: handoff fields above, user decisions, next steps, evidence paths/fingerprints, dirty-work ownership, and reviewer identity. Exclude raw logs/obsolete attempts. This runtime state adds no lifecycle artifact or receipt input.
- Prefer supported native compaction; resume from checkpoint/current sources. Never invent `/compact` or claim writing a summary, changing stages, or receiving a user turn removes history.
- If unavailable/insufficient, hand remaining execution to a fresh subagent under [Subagent Context](#subagent-context). If neither required renewal mechanism is available, report the concrete blocker and preserve unfinished state.
- Renewal preserves approval, scope, tier/stage, valid evidence/receipts, independence, and stop policy. Recheck changed inputs; do not replay completed work or reconfirm unchanged decisions.

## Bounded Context Loading and Output
- Load routed, relevant sources once per working context; on stage changes read newly applicable rules/sections. After renewal recover current constraints from checkpoint/source. Routing is a map, not an exhaustive read or access boundary.
- Search first; normally read ≤200 lines or 6,000 characters, expanding deliberately for correctness. Avoid recursive history/log/source-tree dumps. Run/copy unchanged checkers/templates without reading their full implementation.
- Aim for ≤2,000 returned tokens per ordinary command. Save necessary full logs under `.harness/`; return status, short results/failures, and log path. Preserve producer exit status before filtering; truncation or summarizer success never proves verification passed.
- Batch independent inspections. Repair the full applicable diagnostic set before retrying its owning entrypoint once. Reuse unchanged successful checks; avoid separate completion checks before transitions and tests repeated solely to restate evidence.

## Standard Task Session Context
Apply the common context budget even for small standard tasks. Renewal retains the same packet, linked change record, tier, gates, and independent completion review. Parent coordinates communication/shared records/handoffs/closeout; delegated execution returns artifacts, evidence, findings, and unresolved questions. A summary/checklist alone is not renewal.

## High-Risk Stage Subtasks
- Proposal/design/implementation/testing may run in the parent or reuse an execution agent within budget; stage changes alone need no new agent. Use the AGENTS step mapping. Dependent stages are sequential; only independent work within the active stage may run in parallel, with integration owned by that stage owner.
- Parent owns user communication/confirmation, registration, approval records, transitions, and closeout. Use [Subagent Context](#subagent-context) for delegated work; do not create per-stage packets/index entries.
- Corrections default to the original owner within budget. Acceptance MUST use a separate subagent that did not implement or test. Reuse that reviewer for follow-up while independent/within budget, supplying current primary sources rather than adopting earlier conclusions.
- If required renewal or independent acceptance is unavailable, report a blocker and preserve unfinished state. Optional execution delegation is not a prerequisite.

## Corrections and Stops
- In-scope repairs need no new approval. For material impact to behavior, interfaces, state/ownership, validation semantics, or requirements, use `task-transition.py --task <packet>/task.yaml return --to <proposal|design|implementation|testing>` at the earliest affected current/prior stage; forward jumps fail. Clear dependent receipts/approvals, preserve unrelated valid evidence/history, then rerun invalidated checks and independent review.
- Requirement/test-design changes return to proposal, setting `workflow_tier: pending`; record the reason, display/reconfirm proposal/tier, approve it, then `advance`. Never automatically approve or reuse old downstream receipts. Acceptance findings first follow [Decision And Routing](acceptance-review-rules.md#decision-and-routing), including its user-stop for any proposal-document problem.
- Pure explanatory corrections to completed design/optional testing docs may use `task-transition.py refresh-documentation --stage <design|testing> --reason <impact assessment> --review-evidence <consistency review>`. Retain stage/unaffected receipts; rerun document checks and independent consistency review, renew content bindings, and invalidate acceptance. This cannot change requirements, interfaces, behavior, risk decisions, plans/assertions, test code, or runtime inputs. Uncertain impact uses normal return; testing-document problems found in acceptance always return to testing.
- Record returned findings/iterations. Stop and report after more than 5 unsuccessful iterations of the same issue, a required user decision, or a concrete external blocker. Preserve unfinished state and required evidence/gates.
