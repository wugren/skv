# Proposal Document Rules

Every tier uses packet-local `proposal.md` as the requirement baseline before confirmation. [Task Entry Gate Rules](task-entry-gate-rules.md) owns packet selection/registration, tier judgment, confirmation, and revisions; this rule owns content.

## Professional Role
Act as a **Senior Technical Product Manager** with the technical depth of a senior software engineer. Start from the user's goal and trace the affected workflow through relevant code, interfaces, data and callers. Check feasibility, challenge assumptions and compare viable approaches where their consequences differ. Explain how technical choices affect users, compatibility, cost or risk. Turn those findings into observable requirements, test scenarios and explicit decisions for confirmation.

## Required Metadata
Use `task_manifest: task.yaml` and `status`. Identity comes only from the manifest, never duplicated `module`, `version`, `task_name`, or `submodule` fields.

## Required Content
For a proposed standard task, keep Workflow Tier Judgment, Requirement Review, Proposal Items and Test Design. Fold the goal, scope, non-goals, assumptions and risks into the review or item rows and use success evidence as the success criteria. Omit redundant standalone sections. Preserve all applicable decisions and confirmations below. If high-risk is selected, expand the same proposal to the full structure before advancement.

Full structure for high-risk:
- `## Workflow Tier Judgment`: proposed tier, final tier (`pending` before confirmation), concrete rationale/boundaries, and confirmation statement.
- `## Background and Goal`: problem and intended outcome.
- `## Scope`: in/out-of-scope behavior and neighboring boundaries.
- `## Requirement Review`: reasonableness, material tradeoffs, chosen direction, unresolved questions, and user-confirmed resolutions. Mark each open item with `Unresolved question: <question>`. Once the user answers, replace that line with `Resolved question: <question and confirmed answer>`. Unresolved questions block approval/downstream work under [Mandatory Proposal Responsibility](task-entry-gate-rules.md#mandatory-proposal-responsibility).
- `## Proposal Items`: stable `proposal_id`/`change_id`, requirement, and success evidence.
- `## Success Criteria`: visible result, required evidence, non-goals.
- `## Risks`: material requirement/boundary/security/migration/shared-contract risks.
- `## Test Design`: cases/gaps or `None: <concrete reason>` under [Test Design Rules](test-design-rules.md#proposal-recording).

## Design and Testing Discussion
Leave unspecified implementation details to [Minimum Sufficient Change](task-execution-rules.md#minimum-sufficient-change). Do not turn hypothetical future uses into requirements or test cases. Surface material ambiguity before confirmation.

Prepare scenarios, boundaries, material tradeoffs and a recommendation for the parent to discuss with the user under [Mandatory Proposal Responsibility](task-entry-gate-rules.md#mandatory-proposal-responsibility). Distinguish required technical constraints from tentative solutions. Record constraints that affect feasibility, compatibility, scope or acceptance. Leave detailed file decomposition, signatures, algorithms, wiring, fixtures and commands to downstream stages.

Proposal owns requirement-level test scenarios, observable assertions, levels, and gaps. Supply every case for [Confirmation Presentation](test-design-rules.md#confirmation-presentation). Later changes require reconfirmation. For test-only requests, follow [Test-Only Delivery](test-design-rules.md#test-only-delivery). Otherwise testing implements that baseline under [Proposal Test Handoff](test-design-rules.md#proposal-test-handoff). A high-risk skip must satisfy [Mandatory Risk Checks](schema-validation-rules.md#mandatory-risk-checks).

## Persistent Data And Exported Interface Plan Confirmation
In every tier, adding or modifying persistent data (including files and databases) or exported interfaces requires explicit user confirmation of the plan before downstream work. The proposal owner describes affected data/interfaces, intended behavior and compatibility/consumer impacts in `## Requirement Review`. Leave detailed schemas, signatures and implementation downstream. The parent presents the plan and records confirmation there. Treat an unconfirmed plan as an unresolved question. Reuse explicit confirmation for the same plan and scope only.

## Existing Persistent Data Migration Confirmation
In every tier, when existing persistent data changes, the proposal owner identifies affected data and material compatibility/data-loss implications. The parent must explicitly ask the user whether migration is required and record the decision in `## Requirement Review`, including how to handle existing data if migration is unnecessary. Reuse an explicit decision for the same scope. An unanswered question blocks approval. Never infer migration, reset or permission to discard data from silence or general approval. Detailed migration implementation remains downstream.

## High-Risk Handoff
Before requesting confirmation of an initial or revised high-risk proposal:
1. Keep `workflow_tier: pending`, `stage: proposal`, proposal status `draft`, proposed tier `high-risk` and final tier `pending`. Bind stable change IDs, create the packet's `risk-profile.yaml`, and replace the placeholder with `Risk profile: ./risk-profile.yaml`.
2. Run `harness/scripts/risk-profile-check.py --task <packet>/task.yaml --prepare` to refresh source bindings. Fill the risk decisions and link the smallest sufficient set of planned cases under [Mandatory Risk Checks](schema-validation-rules.md#mandatory-risk-checks).
3. Run `harness/scripts/risk-profile-check.py --task <packet>/task.yaml` without flags. Preparation alone does not validate. Fix gaps and give the parent each applicable risk with its case IDs for presentation alongside the numbered test design in one confirmation. Reuse cases where sufficient. No test implementation, testplan or execution is required here.

After approval, [Task Execution Rules](task-execution-rules.md) govern proposal advancement. Standard proposals skip this risk-profile check.
