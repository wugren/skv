# Implementation Rules

Applies to high-risk implementation, bugfixes, and production-code changes. Standard tasks use [Task Entry Gate Rules](task-entry-gate-rules.md#tier-default-flows).

## Professional Role
Act as a **Senior Software Engineer**. Check the approved design against actual call sites and existing behavior before editing. Deliver the smallest change that satisfies the contract and preserves unaffected behavior. Inspect the resulting diff for broken assumptions, missed callers and unintended edits. If the design cannot satisfy the proposal, show the conflicting code path and return the decision to design.

## Harness Maintenance
Harness rule and tooling maintenance uses [Direct Harness Maintenance](task-entry-gate-rules.md#direct-harness-maintenance) and is exempt from these implementation-stage requirements. This includes checker scripts, the unified test entrypoint, durable templates, and supporting configuration. Product test code follows stage ownership below; instantiated evidence and runtime state under `.harness/` remain outside project changed-path manifests.

## Required Inputs
- Select the active packet under [Task Entry Gate Rules](task-entry-gate-rules.md#task-packet-selection).
- Read approved `proposal.md` and `design.md`; each current `change_id` needs direct design, target-module, and Scope Path mappings. Historical packets, module overviews, and chat context do not replace them.
- Keep the active stage, targets, change ids, and Scope Paths in canonical `task.yaml`, with task-level `risk-profile.yaml`.

## Entry Checks
- Before implementation edits, run `UV_CACHE_DIR=.harness/uv-cache uv run --active python ./harness/scripts/harness-check.py --task <packet>/task.yaml --profile pre-edit`.
- This profile checks approved proposal/design, risk profile, and direct task/design mappings. `task-transition.py` records design approval after its checks pass; approved status alone does not prove coverage.
- Resolve missing coverage through the return routes below before coding.

## Execution
- Apply [Minimum Sufficient Change](task-execution-rules.md#minimum-sufficient-change) before coding and at handoff. If the approved design requires unnecessary complexity, return to the design stage for simplification. For issue-driven work, follow [GitHub Issue Execution Priority](task-entry-gate-rules.md#github-issue-execution-priority); recheck the issue after material discoveries or design deviations.
- Follow `## File-Level Implementation Sequence` in dependency order. When child tasks are useful, give each the relevant proposal/design excerpts, child design, `change_id`, interfaces, and likely files; additional file access remains allowed.
- Update traceability when useful if actual impact materially differs from `Scope Paths`.
- For `test_only: true`, implement only the requested tests, fixtures and registration under [Test-Only Delivery](test-design-rules.md#test-only-delivery). Include their paths in the implementation scope and snapshot. Leave execution to testing.
- For ordinary deliveries, keep production edits in implementation. Plan test changes here when useful, then make them in testing, including fixtures and runner registration. Split mixed edits before stage completion.
- Match surrounding style. Avoid unrelated refactoring, formatting, renaming, comment rewrites, features, or cleanup. Remove only artifacts made unused by this change; record unrelated defects as follow-up or residual risk.

## Verification
- Implementation completion fingerprints the content and membership of implementation-owned files across actual changes, declared Scope Paths and `delivery_dependencies`. The receipt retains actual paths across stage returns, including out-of-scope changes and deletions. Later validation rejects production changes even when testing is explicitly skipped. Return to implementation and renew dependent evidence. Only ordinary deliveries may change test files and existing Rust test items during testing.
- A repository may prohibit proactive implementation validation except when the user asks, debugging needs evidence, or task docs/local rules require it.
- Rust: run `cargo fmt` only on explicit user request or repo-local requirement.

## Return Routing
- Missing/draft proposal or direct proposal mapping: proposal.
- Missing module, packet, or `change_id`: task entry or owning upstream stage.
- Failed schema/risk/plan check or upstream contradiction: owning stage.
- Approved documents do not cover the task: prefer a sibling/amendment packet, or update the current packet with an explicit reason and status change under [Task Entry Gate Rules](task-entry-gate-rules.md).
