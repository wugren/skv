# Testing Document Rules

High-risk testing implements/executes confirmed proposal cases after implementation. Apply [Mandatory Risk Checks](schema-validation-rules.md#mandatory-risk-checks) before skipping this stage or using any exception. Standard uses proportionate native verification without Harness testing documents by default.

## Professional Role
Act as a **Senior Software Development Engineer in Test (SDET)**. Derive expected results from confirmed cases. For each material risk, identify a plausible incorrect outcome and check whether the selected tests would detect it. Trace failures to the product, test logic, execution setup or environment. Report reproducible evidence and coverage limits, then route repairs under the ownership rules below.

## Artifacts
- Packet `testplan.yaml` is required unless the versioned exception below applies. It owns commands, layer modes/reasons, and the single execution coverage list; case depth/fields/placement are owned by `harness/rules/test-design-rules.md`. Follow [Proposal Test Handoff](test-design-rules.md#proposal-test-handoff).
- Optional `testing.md`/`testing/` records material rationale, corrections, or environment limits absent from metadata/evidence. No fixed sections, split index, or length gate. Metadata: `task_manifest: task.yaml`, `status`; no duplicated identity.
- Reference `Risk profile: ./risk-profile.yaml` and implement applicable `required_checks`. Link design-owned consumer closure and machine run artifacts; do not copy Trigger Matrices, consumer inventories, coverage, commands, or results into Markdown.

## Generation, Execution, and Repair
For `test_only: true`, [Test-Only Delivery](test-design-rules.md#test-only-delivery) overrides generation, ownership and repairs here. Bind the implemented cases to the plan, execute step 2 and record evidence. Do not write or modify tests in this stage.

For ordinary deliveries:
1. Inspect confirmed proposal cases, active design, and delivered code. Generate every confirmed automated case, fixture, binding, and unified-entrypoint registration before the formal run. [Temporary Diagnostics](test-design-rules.md#temporary-diagnostics) may run separately during investigation.
2. Execute the complete confirmed selection together through `<module>/<task-name> all --task <packet>/task.yaml` under [Unified Test Entry Rules](unified-test-entry-rules.md#execution-contract). Filter unrelated cases from existing suites. Contract checks must implement confirmed obligations; preserve manual/disabled/gap decisions.
3. Repair defective tests/fixtures/wiring/metadata without weakening assertions, disabling cases, or changing confirmed outcomes/levels/coverage. Finish repairs, then rerun the same complete task selection.
4. Production defects return to implementation under [Task Execution Rules](task-execution-rules.md#corrections-and-stops). After repair/advancement, reconcile affected wiring and rerun the complete selection. In-scope repairs need no new approval and retain the stop policy.
5. Missing/incorrect case design returns to proposal for explicit reconfirmation; contradictory/missing production design returns to design. Neither permits unconfirmed permanent tests.

## Completion
- For ordinary deliveries the testing owner continuously owns case implementation, metadata/registration, execution, and integration. Do not split these sequential steps into subtasks absent a concrete independent-work/scale benefit; use the AGENTS mapping for delegated work.
- Every implemented `change_id` needs direct validation or an explicit gap; apply [Test Design Rules](test-design-rules.md) and link the unified evidence instead of duplicating their schemas here. Issue-driven verification stays focused on issue behavior under the entry rule.
- Bugfixes need red-green evidence bound to the bugfix change or a concrete infeasibility reason. Reproduce against a pre-fix snapshot only after all confirmed tests are generated; the final complete `all` run must pass on the repaired delivery.
- Baselines are project-local generated state; never commit `.harness/` or create synthetic Git baselines with `GIT_INDEX_FILE`, `git read-tree`, `git write-tree`, or `git commit-tree`.
- Reuse qualifying complete-run evidence under the unified rule. Module/project runtime suites require explicit user-directed maintenance outside task flow.
- Return artifacts/run evidence to the parent for [stage advancement](task-execution-rules.md#execution). No separate completion profile or intermediate user approval.

## Missing-Plan Exception
Set `task.yaml.testplan_exception` to a versioned repository-relative Markdown rule under `harness/custom-rules/` or `harness/rules/`, indexed as usual. It needs top-level scalars `testplan_exception_module`, `testplan_exception_reason`, `testplan_exception_owner`, `testplan_exception_risk`, `testplan_exception_acceptance_impact`; module must match every target.

Only confirmed manual/disabled/gap paths without mandatory risk checks qualify; automated coverage still requires a runnable plan. Required `testing.md` uses the same fields once in `## Coverage` under [Execution Recording](test-design-rules.md#execution-recording). Completion automatically passes `--allow-missing-testplan`; the receipt binds rule and coverage, whose changes invalidate it. No automated run artifact is required for this exception.
