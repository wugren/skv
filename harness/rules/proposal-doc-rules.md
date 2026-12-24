# Proposal Document Rules

Every tier uses packet-local `proposal.md` as the requirement baseline before confirmation. [Task Entry Gate Rules](task-entry-gate-rules.md) owns packet selection/registration, tier judgment, confirmation, and revisions; this rule owns content.

## Required Metadata
Use `task_manifest: task.yaml` and `status`. Identity comes only from the manifest, never duplicated `module`, `version`, `task_name`, or `submodule` fields.

## Required Content
- `## Workflow Tier Judgment`: proposed tier, final tier (`pending` before confirmation), concrete rationale/boundaries, and confirmation statement.
- `## Background and Goal`: problem and intended outcome.
- `## Scope`: in/out-of-scope behavior and neighboring boundaries.
- `## Requirement Review`: reasonableness, material tradeoffs, chosen direction, unresolved questions, and user-confirmed resolutions. Unresolved questions block approval/downstream work under [Mandatory Proposal Responsibility](task-entry-gate-rules.md#mandatory-proposal-responsibility).
- `## Proposal Items`: stable `proposal_id`/`change_id`, requirement, and success evidence.
- `## Success Criteria`: visible result, required evidence, non-goals.
- `## Risks`: material requirement/boundary/security/migration/shared-contract risks.
- `## Test Design`: cases/gaps or `None: <concrete reason>` under [Test Design Rules](test-design-rules.md#proposal-recording).

## Design and Testing Discussion
Leave unspecified implementation details to [Minimum Sufficient Change](task-execution-rules.md#minimum-sufficient-change). Do not turn hypothetical future uses into requirements or test cases. Surface material ambiguity before confirmation.

Discuss intended behavior, scenarios, boundaries, feasible approaches, and material alternatives with the user. Surface ambiguities and propose better approaches when they improve the outcome. Keep requirements independent of tentative implementation; file decomposition, signatures, algorithms, wiring, fixtures, and commands belong downstream. Include technical constraints only when they affect feasibility, compatibility, scope, or acceptance.

Proposal owns requirement-level test scenarios, observable assertions, levels, and gaps. Display every case under [Confirmation Presentation](test-design-rules.md#confirmation-presentation); later changes require reconfirmation. For test-only requests, follow [Test-Only Delivery](test-design-rules.md#test-only-delivery). Otherwise testing implements that baseline under [Proposal Test Handoff](test-design-rules.md#proposal-test-handoff); no designed tests skips high-risk testing and its artifacts/receipt.

## Persistent Data And Exported Interface Plan Confirmation
In every tier, tasks that add or modify persistent data (including files and databases), or add or modify exported interfaces, MUST present the proposed plan and obtain explicit user confirmation before entering any downstream stage. Describe the affected data/interfaces, intended behavior, and material compatibility/consumer impacts at proposal level; detailed schemas, signatures, and implementation remain downstream. Record the plan and its confirmation in `## Requirement Review`. An unconfirmed plan is an unresolved question under [Mandatory Proposal Responsibility](task-entry-gate-rules.md#mandatory-proposal-responsibility); do not assume approval from silence or a general request to continue. Reuse explicit confirmation already provided for the same plan and scope; changed plans require reconfirmation.

## Existing Persistent Data Migration Confirmation
In every tier, when proposal work identifies changes to existing persistent data, agents MUST identify the affected data and material compatibility/data-loss implications, then explicitly ask the user whether migration is required. Include this question in proposal discussion/confirmation and record the user's decision in `## Requirement Review`, including the intended treatment of existing data when migration is not required. Keep an unanswered decision as an unresolved proposal question and do not approve the proposal or proceed downstream until it is answered. Do not infer migration, reset, or permission to discard existing data from silence or general proposal approval; reuse an explicit decision already provided for the same scope. Detailed migration implementation remains downstream.

## High-Risk Handoff
After confirmation, create `risk-profile.yaml`, replace the proposal placeholder with `Risk profile: ./risk-profile.yaml`, and finish stable change metadata without changing approved intent. Return artifacts/evidence to the parent for `task-transition.py advance` under [Task Execution Rules](task-execution-rules.md); no separate completion-profile run. Standard proceeds to its lightweight flow.
