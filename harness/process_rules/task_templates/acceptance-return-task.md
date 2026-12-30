# Acceptance Return Task

> Use this handoff for the repair owner in the existing packet after [Decision And Routing](../../rules/acceptance-review-rules.md#decision-and-routing) permits a return. Follow [Corrections and Stops](../../rules/task-execution-rules.md#corrections-and-stops) for transitions and [Reviewer Context](../../rules/acceptance-task-rules.md#reviewer-context) for the next review.

## Task Identity
- Existing task packet:
- Triggered By Acceptance Report:
- Return Stage:
- Return Stage Responsibility:

## Reason For Return
- Blocking issue id:
- Why acceptance failed:
- If returning because project-rule-governed architecture docs are inconsistent, list the code path and `docs/architecture/` path that disagree:
- Why this stage owns the fix:
- Correctness category: logic/control flow / termination/progress / concurrency/synchronization / resource lifetime/cleanup / state/data integrity / error handling/recovery / interface boundary/compatibility / security/capacity safety / test evidence
- If returning to testing, identify the confirmed cases and failed assertions, wiring or evidence:

## Required Fix Output
- Output 1:
- Output 2:
- For test-only work, follow [Test-Only Delivery](../../rules/test-design-rules.md#test-only-delivery).

## Evidence To Re-Attach
- Updated docs or code:
- Updated tests or results:
- Iteration count for this issue:
- Related paths with the same failure pattern and new regression risks to challenge on re-review:

## Done Condition
- [ ] The owner addressed the blocking issue and routed any upstream defect to the parent
- [ ] Evidence is attached for the next acceptance run
- [ ] No unrelated stage work was bundled into this return task
- [ ] The parent checked the stop conditions before dispatching further work
