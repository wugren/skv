# Acceptance Defect-Discovery Gate

High-risk acceptance independently tries to falsify delivery correctness. Search for counterexamples to requested behavior; process closure, document agreement, and passing tests are supporting evidence, never proof. Standard uses [proportional review](task-entry-gate-rules.md#tier-default-flows).

## Standalone Review
For a review-only request, apply the static inspection method and relevant defect categories below directly to the requested scope. Trace behavior against requirements and callers, look for counterexamples, regressions and unnecessary additions, and check existing tests for blind spots. Report concrete findings by severity with file/line, triggering condition and impact. If none, say so and note coverage limits. Do not edit the reviewed code. Skip workflow activation, packets, governed acceptance requirements, lifecycle checks, verdicts and report templates. Stop after reporting. The stage obligations below apply only to governed acceptance.

## Static Analysis Only
Inspect current requirements, design, production/test code, callers/dependencies, and existing artifacts. Do not execute tests/builds/application code, start services, or make runtime probes. Read-only source, fingerprint, lifecycle, and report checks are allowed only if they do not invoke runtime verification. Missing/invalid evidence returns to testing; proposal/test-design corrections follow [Decision And Routing](#decision-and-routing).

## Independence And Review Order
Apply [Independent Review](task-execution-rules.md#independent-review) to the full delivery in the single review defined by [Acceptance Task Rules](acceptance-task-rules.md#execution). The parent records the counterexample and removal check per change in Requirement Coverage and completes the categories before result selection. Check document consistency/lifecycle secondarily.

For reviewed `refresh-documentation` follow-up, inspect the explanatory diff, checks, retained hashes/run validity, and consistency with unchanged requirements/code/tests. Retain unaffected category evidence; update findings/consistency/conclusion without replaying implementation review. Material/uncertain impact uses normal owning-stage return.

Every documentation amendment remains pending until `## Documentation Refresh Review` covers its exact `review_id` and repository-relative `document` from owner-receipt `documentation_reviews` in `lifecycle.json`, with concrete `evidence` and `status: pass`. Retain prior rows; generic review statements or an unchanged accepted report cannot renew acceptance.

## Required Defect-Discovery Categories
Exactly one row per category. `requirement-and-behavior` and `test-adequacy` always apply. Others need concrete task-specific reasons for `not-applicable`; “no change”, “not relevant”, and “tests pass” are insufficient.

| Category | Inspect for |
|----------|-------------|
| `requirement-and-behavior` | ambiguity, contradiction, missing/unintended behavior, invalid acceptance/non-goal boundaries, unnecessary behavior or complexity in new and existing code |
| `logic-and-control-flow` | wrong conditions/algorithms/branches, off-by-one, invalid assumptions, progress/termination failures |
| `boundary-and-input` | empty/extreme/malformed inputs, numeric/encoding limits, validation order, trust boundaries |
| `state-and-data-integrity` | illegal/partial transitions, ownership, stale/corrupt data, transaction boundaries, duplicate effects, idempotency |
| `error-handling-and-recovery` | swallowed/misclassified errors, fallback/rollback, timeout/cancellation/backpressure, partial failure/recovery |
| `resource-lifetime-and-cleanup` | memory/files/sockets/tasks/threads/locks/timers/handles across success, failure, timeout/cancellation |
| `concurrency-and-ordering` | races/deadlocks, lock order, lost wakeups, atomicity/visibility, starvation, reentrancy |
| `interface-and-compatibility` | exported behavior, consumer assumptions, API/wire/runtime contracts, migration/caller compatibility |
| `security-and-capacity` | auth, injection, secrets, deserialization, traversal, amplification, unbounded resource use |
| `test-adequacy` | ability to expose relevant normal/boundary/negative/error/lifecycle/concurrency/compatibility/cross-module failures |

Documentation/non-runtime tasks use the same categories: inspect accuracy, downstream interpretation, examples, compatibility, and validation; explain truly inapplicable runtime categories specifically.

## Evidence Standard
Name concrete source paths, symbols/call paths, test assertions, existing observations, or requirement sections. “Reviewed code”, “looks correct”, and checker status are not defect evidence. Tests support a category only after inspecting what they exercise.

Reuse valid task-scoped runs under [Unified Test Entry Rules](unified-test-entry-rules.md#execution-contract), citing artifact paths/input-validity checks. Stale, overly broad, assertion-weak, or missing evidence is a testing finding. Runtime investigation stays in testing; new case design requires proposal confirmation. Report checkers enforce coverage/shape, not exhaustive defect discovery or functional correctness.

## Requirement And Document Review
Every task `change_id` needs requirement coverage tied to concrete implementation evidence. Read supplied issue behavior/acceptance conditions directly; internally consistent documents/code/tests that narrow that outcome cannot pass. Inspect whether design is sound as well as followed, and whether testing sources agree with delivery and can detect defects. Shared invalid assumptions cannot be accepted merely because sources agree. For every applicable risk, trace each required ID through the actual assertion, selected command and passing run. Reject unrelated or ineffective checks even when IDs match. Only an eligible skip under [Mandatory Risk Checks](schema-validation-rules.md#mandatory-risk-checks) permits review without testing evidence.

For new code and changes to existing code, report excess behavior, abstractions, refactoring or unrelated edits under `requirement-and-behavior`. Cite the specific change and a simpler approach preserving the contract. Even if tests pass, return these findings to design or implementation under [Decision And Routing](#decision-and-routing).

## Decision And Routing
- Any `proposal.md` problem, including confirmed test design, first records a blocking requirement finding and `rejected`. Explain the problem/proposed correction and wait for explicit user confirmation; do not edit proposal, complete, or automatically return.
- In-scope defects yield `needs changes`. Return design defects to design, implementation defects to implementation, and execution, metadata or evidence defects to testing. For [Test-Only Delivery](test-design-rules.md#test-only-delivery), implementation owns delivered tests, assertions, fixtures and registration. Report product defects without expanding scope. For ordinary deliveries testing owns test repairs. These repairs need no new approval. Changing confirmed expectations is a proposal finding.
- Pure explanatory design corrections may use `refresh-documentation` under [Corrections and Stops](task-execution-rules.md#corrections-and-stops); testing-document findings always return to testing. Acceptance itself does not repair stage artifacts.
- `accepted` requires every category passing or concretely not-applicable, every change covered, no blocking findings, and consistency passing for present sources and documentation amendments.
- Also use `rejected` for abandonment/re-scope or an invalid baseline requiring a user decision. Keep unfinished state until resolved.

## Report
Write severity-ordered findings with owning stage (`requirement`, `design`, `implementation`, `testing`), then change coverage and the complete category table, applicable document consistency, and one conclusion (result/reason/next action). Cite finding IDs instead of duplicating them. A review-mode declaration is not independence evidence. `acceptance-report-check.py` validates structure/consistency only.
