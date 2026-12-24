# Acceptance Return Task

> Do not instantiate this task for any proposal-document problem, including incorrect requirements, acceptance boundaries, or confirmed test design. Record a blocking requirement finding and `rejected`, explain the proposed correction, and wait for explicit user confirmation instead.
> Acceptance performs static analysis only. Return implementation defects directly to implementation, including tests delivered under `test_only: true`. Execution defects and ordinary test defects return directly to testing without another confirmation. Execute needed tests only after returning to testing.
> Pure explanatory design corrections may use `task-transition.py refresh-documentation` under Task Execution Rules: document checks and independent consistency review only, preserving unaffected receipts and test runs. Testing-document problems found during acceptance return to testing, including explanatory corrections.

## Task Identity
- Task ID:
- Triggered By Acceptance Report:
- Return Stage:
- Return Stage Responsibility:
- Return Target Task:
- Owner:

## Reason For Return
- Blocking issue id:
- Why acceptance failed:
- If returning because project-rule-governed architecture docs are inconsistent, list the code path and `docs/architecture/` path that disagree:
- Why this stage owns the fix:
- Correctness category: logic/control flow / termination/progress / concurrency/synchronization / resource lifetime/cleanup / state/data integrity / error handling/recovery / interface boundary/compatibility / security/capacity safety / test evidence
- If returning to testing, list the missing or unreasonable case types: normal / boundary / negative / error / compatibility / lifecycle / cross-module

## Required Fix Output
- Output 1:
- Output 2:
- For testing returns: corrected implementation of confirmed proposal cases, metadata, and unified-entrypoint evidence. Missing/incorrect test design returns to proposal for explicit user confirmation

## Evidence To Re-Attach
- Updated docs or code:
- Updated tests or results:
- Iteration count for this issue:
- Related paths with the same failure pattern and new regression risks to challenge on re-review:

## Done Condition
- [ ] The acceptance-blocking issue is addressed and any cross-stage edits are recorded
- [ ] Evidence is attached for the next acceptance run
- [ ] No unrelated stage work was bundled into this return task
- [ ] If this issue has already survived more than 5 unsuccessful iterations, stop and report it to the user instead of opening another return task
