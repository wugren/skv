---
task_manifest: task.yaml
status: draft
---

# [Module Name] Proposal

Risk profile: not-created (replace with ./risk-profile.yaml only after high-risk confirmation)

## Workflow Tier Judgment
- Proposed tier: <standard | high-risk>
- Final tier: pending
- Tier rationale / triggered boundaries:
- Proposal and tier confirmation:

## Background and Goal
<!-- What problem is being solved and why now -->

## Scope
### In scope
### Out of scope
### Boundary with neighboring modules

## Requirement Review
<!-- Evaluate whether the requested outcome is reasonable, identify material tradeoffs, and record the chosen direction. -->
<!-- List unresolved questions and record the user's explicit resolution of each. Follow harness/rules/task-entry-gate-rules.md#mandatory-proposal-responsibility: keep proposal draft and tier pending until every question is resolved and proposal/tier is confirmed; do not enter downstream stages. One explicit reply may resolve the questions and confirm the resulting proposal/tier together. -->
<!-- Adding/modifying persistent data (including files/databases) or exported interfaces requires explicit user confirmation of the proposed plan before any downstream stage. Record the affected data/interfaces, intended behavior, material compatibility/consumer impacts, and plan confirmation here under harness/rules/proposal-doc-rules.md#persistent-data-and-exported-interface-plan-confirmation. -->
<!-- If the task changes existing persistent data, explicitly ask the user whether migration is required under harness/rules/proposal-doc-rules.md#existing-persistent-data-migration-confirmation. Record the affected data, material implications, and the user's decision here, including treatment of existing data if no migration is required. Keep unanswered decisions unresolved before approval/downstream work; reuse an explicit decision for the same scope. -->
<!-- Derive the approach from requirements, business scenarios, observable behavior, and acceptance boundaries. Follow harness/rules/proposal-doc-rules.md#design-and-testing-discussion. Separate tentative approaches from agreed constraints; record technical constraints only when they affect feasibility, compatibility, scope, or acceptance. Leave file/function decomposition, algorithms, and internal wiring to downstream work. -->

## Proposal Items
| proposal_id | change_id | requirement | boundary | tradeoff | success_evidence | non_goal |
|-------------|-----------|-------------|----------|----------|------------------|----------|
| P-001 | CHG-example | | | | | |

## Success Criteria
- Concrete user-visible or system-visible result:
- Required evidence:
<!-- Reference the confirmed Test Design below for cases, assertions, levels, and gaps. Planned evidence is not an executed result. -->
- Explicit non-goals:

## Test Design
<!-- For test_only: true list only the requested tests here. Run those same cases without designing tests for them. -->
<!-- Apply harness/rules/test-design-rules.md here before user confirmation. Derive scenarios and observable outcomes from proposal requirements, including relevant success/failure/boundary/invariant and compatibility expectations. design_source cites the proposal item; target names behavior. Fixtures, mocks, injection locations, test functions, and commands are downstream details. -->
<!-- Keep this section. Complete the table, or remove the table and write None: <concrete reason> when no tests are designed. Only an explicit no-test decision lets implementation skip testing and enter independent acceptance. -->
| id | change_ids | design_source | target | case_types | element_types | level | status | assertion | reason |
|----|------------|---------------|--------|------------|---------------|-------|--------|-----------|--------|
| T-001 | ["CHG-example"] | proposal.md P-001 | <required input validation behavior> | ["negative", "boundary"] | ["parameter-domain"] | unit | planned | <out-of-range input is rejected without changing saved data> | |
<!-- In the user-facing confirmation message, include the requirement description and a numbered description of every case: ID, linked requirement/change IDs, scenario (preconditions/input/action), observable expected outcome, level, and status; explain manual/disabled/gap/not-applicable reasons. Follow harness/rules/test-design-rules.md#confirmation-presentation. A document link or coverage summary alone is insufficient. If no tests are designed, explicitly state the reason and the high-risk testing skip. New or changed cases return to proposal for user confirmation with the same case-by-case presentation. -->

## Risks
<!-- High-risk changes, shared contracts, security or migration impact -->
