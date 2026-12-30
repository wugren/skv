---
task_manifest: task.yaml
status: draft
---

# [Module Name] Proposal

Risk profile: not-created (replace with ./risk-profile.yaml before high-risk confirmation)

<!-- For standard tasks use the compact structure in harness/rules/proposal-doc-rules.md#required-content. -->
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
<!-- Evaluate reasonableness, record tradeoffs/direction, and list unresolved questions with their resolutions per harness/rules/proposal-doc-rules.md#required-content. Unresolved questions block confirmation under harness/rules/task-entry-gate-rules.md#mandatory-proposal-responsibility. -->
<!-- Persistent-data/exported-interface and existing-data migration confirmations follow harness/rules/proposal-doc-rules.md#persistent-data-and-exported-interface-plan-confirmation and #existing-persistent-data-migration-confirmation. -->
<!-- Candidate approaches follow harness/rules/proposal-doc-rules.md#design-and-testing-discussion. -->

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
<!-- For `test_only: true`, follow harness/rules/test-design-rules.md#test-only-delivery. -->
<!-- Record cases per harness/rules/test-design-rules.md#proposal-recording and present them per #confirmation-presentation. Keep this section with the table or None: <concrete reason>. -->
| id | change_ids | design_source | target | case_types | element_types | level | status | assertion | reason |
|----|------------|---------------|--------|------------|---------------|-------|--------|-----------|--------|
| T-001 | ["CHG-example"] | proposal.md P-001 | <required input validation behavior> | ["negative", "boundary"] | ["parameter-domain"] | unit | planned | <out-of-range input is rejected without changing saved data> | |
<!-- Follow harness/rules/test-design-rules.md#confirmation-presentation when presenting this section to the user. -->

## Risks
<!-- High-risk changes, shared contracts, security or migration impact -->
