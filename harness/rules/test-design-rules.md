# Test Design Rules

Proposal owns case design and explicit user confirmation. High-risk keeps the coverage contracts below; standard applies them proportionately without downstream testing documents.

## Test-Only Delivery
When the entire code request is to add or change tests, set `test_only: true` in `task.yaml` before confirmation. Use the usual tier criteria. Running existing tests alone is a [direct task](task-entry-gate-rules.md#direct-tasks). Mixed product and test changes use ordinary ownership.

- List the requested tests once in `## Test Design` as the deliverables. Bind at least one `planned` case to each change. Confirm their scenarios and expected behavior once. Never add tests to test the tests or use `None` to skip execution.
- Implement the confirmed tests, necessary fixtures and test registration during implementation. For standard work, run those tests directly as targeted verification.
- For high-risk work, design describes the test files and dependencies. Testing only maps the same case IDs to the delivered tests in `testplan.yaml`, runs that selection through the unified entrypoint and records results. Skip test generation in testing.
- These ownership rules override the ordinary handoff and repair rules below. Return faulty test code, fixtures or registration to implementation, and execution metadata or evidence to testing. Rerun the delivered selection after repair. Report product bugs without changing production code or weakening expectations. Changes to agreed cases require proposal reconfirmation.

## Proposal Applicability
Derive cases from requirements, user/business scenarios, supported inputs, observable outcomes, acceptance, and material risks. Existing sources clarify current behavior/feasibility; private methods, branches, and tentative implementation do not determine requirement coverage. Concrete fixtures, targets, consumer files, mocks, injection, commands, and branch/coverage analysis belong downstream.

Always keep `## Test Design` with requirement scenarios/assertions/levels/gaps. No designed tests uses `None: <concrete reason>`, never a placeholder table; high-risk then skips testing/artifacts/receipt for independent acceptance. No execution evidence or testing-stage artifact is required before confirmation.

## Proposal Test Handoff
For ordinary deliveries, testing implements only confirmed cases/assertions/levels/coverage decisions. It may refine fixtures, input samples within confirmed domains, mocks, injection, functions, commands, and wiring; multiple checks may implement one case without reconfirmation. New/changed scenarios, assertions, levels, or coverage decisions return to proposal for explicit confirmation, never silent invention. Production-design problems return to design; production defects to implementation. Execution/repair order belongs to [Testing Document Rules](testing-doc-rules.md#generation-execution-and-repair).

## Level Contracts
Proposal selects behavior boundaries/outcomes; downstream testing inspects code and supplies runnable evidence. Cover affected behavior/material risks, reuse valid existing tests/current revision-bound coverage reports, and record specific gaps rather than inventories of unchanged logic.

### Unit
Changed logic with external dependencies mocked/stubbed: relevant success, failure, boundary, and invariant outcomes. Critical security/data/concurrency/recovery/cleanup paths need explicit coverage or specific gap reasons. Branch inspection/tools may supply evidence; no blanket unaffected-branch inventory.

Every new unit test belongs in a dedicated test file/directory/test-only package. Existing Rust `#[cfg(test)]` items count as test code, but never add new inline test bodies in production files. Production-path edits by the stage owning test code require mechanical proof they stay inside an existing such item, with selected-file baseline evidence. This is stage evidence, not filesystem permission.

### DV (single-module runnable verification)
Real internal wiring across submodules. Cover affected main/failure workflows and relevant lifecycle/configuration/persisted-state recovery; no branch-level or neighboring-contract duplication.

### Integration
Affected neighbor-module interfaces/flows: success/failure semantics, data flow, side-effect ordering, and critical security/data/concurrency boundaries. Reuse unchanged-interface evidence; do not re-prove unit/DV logic.

### API and Repository Consumer Contracts
Required contract kinds are:

| Impact | Checks |
|--------|--------|
| breaking API | `external-positive`, `external-negative`, `removed-symbol-scan`, `repository-compile-closure` |
| migration-required API | same except `external-negative` |
| crate-root export | `external-positive`, `repository-compile-closure` |
| build surface only | `repository-compile-closure` |
| documentation examples | `documentation-examples` |

Negative wrappers succeed only for expected removed-symbol compilation failure; raw compiler failure is invalid evidence. Consumers include production/tests/examples/benches/doctests/docs fixtures/downstream workspace packages. Declare `evidence_inputs` covering production, consumers, fixtures, tests, affected docs. Scans cannot replace compiler closure for aliases/re-exports/macros/features/generated targets. Register a repeatable removed-symbol scan with meaningful exit codes in the task testplan; reuse a project scanner or install optional `consumer-closure-check.py` when API migration needs it.

## Lowest-Level Placement
Use the lowest level exposing failure: pure logic → unit, single-module runtime → DV, cross-module contracts → integration. Higher levels cannot compensate for missing lower coverage; justify cross-level duplicates.

## Case Derivation
Each case cites governing proposal items and states expected behavior before confirmation; downstream code/design references supplement traceability only. Discover relevant risks with these tags; omit irrelevant-category filler rows:

| `element_type` | Requirement risk |
|----------------|------------------|
| `parameter-domain` | equivalence classes, limits, empty/invalid inputs |
| `state-transition` | legal transitions and observable illegal-transition rejection |
| `failure-path` | failed-operation result, recovery, side-effect boundaries |
| `error-handling` | external error contract and handling |
| `invariant` | business/security/data constraints |
| `concurrency` | simultaneous-operation consistency/ordering, or concrete gap/manual reason |

Never change expectations to bless a production defect. Missing/contradictory behavior/interface/ownership/recovery/security decisions return to their design owner; requirement/acceptance decisions return to proposal.

## Proposal Recording
One `## Test Design` table: `id`, `change_ids`, `design_source`, `target`, `case_types`, `element_types`, `level`, `status`, `assertion`, `reason`. Plural fields use quoted inline lists; stable IDs bind directly to proposal change IDs. `design_source` names a requirement (e.g. `proposal.md P-001`), not necessarily design/code. `target` and assertions describe observable behavior.

Statuses: `planned`, `manual`, `disabled`, `gap`, `not-applicable`. Planned needs an assertion; others need concrete reasons/unverified outcomes. Leave unused cells empty. Every change needs direct cases or explicit gaps; all-not-applicable is insufficient. Keep critical failures/boundaries/invariants and applicable API obligations explicit; reference reusable tests/reports instead of duplicating inventories.

## Confirmation Presentation
Every initial/revised confirmation message includes requirements and a numbered description of every current case: stable case ID, requirement/change IDs, scenario (preconditions/input/action), observable expected outcome, level, and status. Manual/disabled/gap/not-applicable entries state reasons and unverified outcomes. Links, packet tables, counts, or coverage summaries alone are insufficient; reused tests still need descriptions.

Render this view from canonical proposal records in plain requirement language, preserving IDs/assertions/levels/decisions; it is not a second design artifact. If no tests are designed, explicitly explain why and that high-risk skips testing for independent acceptance.

## Execution Recording
`testplan.yaml` owns one `coverage` list, preserving confirmed case IDs/change bindings/targets/tags/levels/assertions. Each record has `id`, `change_ids`, `design_source`, `target`, `case_types`, `element_types`, `level`, `status`; use single-line scalars and quoted inline lists for plural fields.

Covered records add `test` (file/case), observable `assertion`, and `step_id` in an enabled matching level; the step binds every listed change. One case may carry multiple tags/change IDs. Planned becomes `covered`; changing it to gap/manual/disabled requires reconfirmation. Other statuses: `gap`, `manual`, `disabled`, `not-applicable`, with specific reasons (manual/disabled may inherit level reason). All-not-applicable never satisfies direct change coverage.

Every level step binds a confirmed case; extra contract steps must implement necessary design API/build checks with known change IDs. Validate bindings before execution. Keep critical risk evidence/gaps explicit even when tools supply inventory. No full per-change category matrix or rows for every absent category.

Commands/layer reasons live in `levels`, actual results in machine run artifacts. Do not copy coverage into testing Markdown/checklists/per-level tables or redesign cases in the plan; design owns consumer discovery. Under the versioned missing-plan exception, required `testing.md` records the same fields once in `## Coverage` with inline-list cells; only confirmed manual/disabled/gap paths qualify. Automated evidence always needs a plan.

Acceptance audits actual per-level adequacy, not tag presence; execution evidence follows [Unified Test Entry Rules](unified-test-entry-rules.md).
