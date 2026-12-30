# Task Entry Gate Rules

Evaluate the Harness maintenance exemption in `AGENTS.md` first. For governed work, apply after the explicit opt-out and custom-rule precedence in `AGENTS.md`. Select the lightest flow supported by evidence; classification governs workflow, never repository permissions. Read or write any project file needed for the request; never ask the user to skip Harness for file access.

## GitHub Issue Execution Priority
Read available issue descriptions, acceptance criteria, and requirement-defining comments. Delivering that behavior is the primary objective throughout implementation, testing, and acceptance; process artifacts must not narrow or replace it. Issue information adds no special field, artifact, checker, stage, or tier upgrade. Surface unavailable content or material conflicts instead of guessing.

## Direct Harness Maintenance
Adding, updating, removing, or refreshing Harness policies, indexes, scripts/checkers, templates, supporting configuration, and command references is exempt from all generated and custom Harness rules. This includes `harness/rules/`, `harness/custom-rules/`, `harness/scripts/` (including `test-run.py`), `harness/templates/`, and `harness/process_rules/task_templates/`.

Evaluate this exemption before rule routing or task-packet creation. Inspect, edit, and verify the requested changes directly. No packet selection/creation, unfinished-task index mutation, tier/stage classification, proposal confirmation, lifecycle commands, or Harness-mandated acceptance apply to that scope. System/developer instructions and non-Harness repository constraints still apply. Scope outside Harness maintenance follows the normal workflow below.

## Direct Tasks
Decide from the requested outcome before routing or creating a packet.
- Review only: load [Standalone Review](acceptance-review-rules.md#standalone-review), inspect and report directly.
- No code changes: directly answer, investigate, edit documentation or non-code configuration, run existing tests/builds, or produce the requested output. Ordinary build outputs do not count as code edits.
- Neither path uses `context.py`, `general`, task registration, proposal/tier confirmation, stage gates or closeout. Preserve external permissions and explicit submission confirmations.
- If code changes become necessary, enter the governed flow before editing. Review with requested code fixes and mixed product/test work follow normal delivery. A verification or acceptance step within an active delivery keeps its existing gates.
- Writing or modifying only test code uses [Test-Only Delivery](test-design-rules.md#test-only-delivery) in either tier.

## Mandatory Proposal Responsibility
- Before governed execution, allocate/register the common packet below with `task.yaml` (`workflow_tier: pending`) and draft `proposal.md`. Only read-only project inspection and packet/index maintenance are allowed before confirmation.
- Proposal records outcome, scope/non-goals, success criteria, assumptions/tradeoffs, proposed tier, and rationale. Its content follows [Proposal Document Rules](proposal-doc-rules.md).
- As soon as high-risk is proposed or requested, apply [High-Risk Stage Responsibilities](task-execution-rules.md#high-risk-stage-responsibilities) while the tier is still pending. Draft the proposal or, on upgrade from standard, reassess and expand the existing draft in the same packet. Complete [High-Risk Handoff](proposal-doc-rules.md#high-risk-handoff) before asking for confirmation. A tier-only reply cannot approve a risk mapping that has not been presented.
- Prepare the draft, recommendations, questions and confirmation material. Incorporate user decisions and record approval only for the resulting confirmed version.
- Display the proposal path, requirements, test design under [Confirmation Presentation](test-design-rules.md#confirmation-presentation), proposed tier/rationale, and all unresolved questions together. Confirmation authorizes the entire task; the user may revise the proposal or replace the tier.
- In every tier, any unresolved proposal question blocks approval and all downstream stages. Explicitly present each question to the user and record the user's confirmed resolution in the proposal. Until every question is resolved and the proposal/tier is explicitly confirmed, keep proposal status `draft` and `workflow_tier: pending`; do not advance or begin downstream work. Silence, a tier-only reply, general approval, or a request to continue does not resolve unanswered questions. A single explicit reply may both resolve all questions and confirm the resulting proposal/tier.
- On explicit confirmation, record it, set the selected tier in `task.yaml` and proposal, and approve the matching proposal. Standard sets `baseline_manifest: .harness/baselines/<version>/<task-name>-delivery/manifest.json`; high-risk leaves it blank unless the active flow needs selected-file evidence.
- A tier-only reply also confirms the displayed proposal only when no unresolved proposal question was listed. Silence, unrelated approval, and inferred intent do not count.

## Workflow Tier Classification
- Default `standard`: bounded single-project work without a material high-risk consequence.
- Recommend `high-risk` for material contract/protocol, data/migration, security/privacy, runtime/concurrency, build/supply-chain, rollout/rollback, UI/accessibility, Harness-process, cross-project, architectural impact, materially ambiguous scope/acceptance, or an explicit full-stage request.
- Classify consequences, not file type, path match, or diff size. Standalone non-code work follows Direct Tasks. Before confirmation, revise the recommendation as evidence changes; the common confirmation settles it without a separate upgrade prompt.
- The explicit user-selected tier wins over generated defaults subject to external constraints in `AGENTS.md`. Report known downgrade risks; preserve that tier's gates.

## Tier Default Flows
All governed tasks use the common proposal entry above and `<task-seq>-<task-slug>` naming; proposed high-risk tasks add a risk profile before confirmation. Only confirmed high-risk tasks add downstream stage artifacts.

Standard:
1. Before project edits, run `harness-check.py --task <packet>/task.yaml --profile pre-edit` to validate approval and capture the task-start working-tree baseline.
2. Implement under [Minimum Sufficient Change](task-execution-rules.md#minimum-sufficient-change) and verify the confirmed cases with the narrowest useful native check. Record the check and result in `## Verification` of packet-local `completion-report.md`. Include new risks or follow-up there when applicable.
3. Run `harness-check.py --task <packet>/task.yaml --profile review` after passing verification. For `test_only`, follow [Standard Test Execution](test-design-rules.md#standard-test-execution) for the verification fields and review command. Record the returned fingerprint. Apply the standard pass under [Independent Review](task-execution-rules.md#independent-review) to the current diff and callers. Fill one Proposal Consistency row per change and the conclusion. Repair in-scope defects, verify and review again before closing.
4. Run `task-index.py remove --task <packet>/task.yaml` once. It runs completion and checks the current fingerprint. A mismatch requires renewed verification and review. Never replace just the fingerprint.

The report is the only additional standard document. Omit `change_record` for new tasks. Existing packets with a bound change record retain their original record, independent review and report format. Results are `accepted` when all changes pass with no open defects, `needs changes` for in-scope repairs, or `rejected` for a user decision/re-scope/abandonment.

High-risk follows [Task Execution Rules](task-execution-rules.md): proposal → design → implementation → testing → independent acceptance, with skips governed by [Mandatory Risk Checks](schema-validation-rules.md#mandatory-risk-checks).

## Automatic Upgrade
After confirmation, newly requested scope or changed requirements return the current task to draft proposal for reconfirmation. New risk within unchanged scope is recorded and surfaced without silently replacing the selected tier. A confirmed upgrade expands the existing packet and resumes at the earliest responsible high-risk stage; never allocate a second identity for the same revision. Reclassify standard `general` to a valid high-risk stage before further edits.

## Task Classification
- `general` is only a standard fallback within governed work. Never route direct tasks through it.
- High-risk requirement/scope/acceptance changes belong to proposal; implementation-shaped production/runtime/UI/build changes use [Implementation Rules](implementation-rules.md).
- Resolve ambiguity about behavior, scope, risk, module, packet, or `change_id` in the owning upstream stage rather than guessing.

## Task Packet Selection
- Packets live at `.harness/tasks/<version>/modules/<packet-module>/<task-seq>-<task-slug>/`; standard reports stay in the packet. All instantiated task documents/runtime state are git-ignored `.harness/` content, never `docs/` or required clone contents.
- Single-project `packet-module` is the project. Cross-project uses `globals`, a packet keyword never an implementation target; bind each affected project independently as `target_module`.
- Before the first packet for a version in this working copy, run `python harness/scripts/task-index.py init --version <version>`. It creates missing local directories and the index, preserving existing work. Copy only the required files from `harness/templates/task/` into each packet.
- Allocate with `task-index.py next --version <version> --slug <slug>`. Sequence is version-local, starts at `001`, and increments across modules/`globals`; it never selects the active task.
- Maintain `.harness/tasks/<version>/tasks.json` exclusively through `task-index.py`: `init --version`, `add --task`, `list --version --module`, `validate --version`, and successful closeout `remove --task`. Never hand-edit/parse it; other scripts reuse its helpers.
- When resuming an unfinished task, select its packet only from an explicit user reference or module Current/Active Task field. Within active work, stage handoffs, agent replacements and returns keep the current packet and index entry. If module-filtered unfinished entries leave multiple plausible choices, ask. Clearly new work or another-module work gets a sibling packet. Sequence, historical code, chat history and overviews cannot select it.
- Revisions to an unfinished task reset its proposal to draft with a reason and require reconfirmation; clearly new requirements get siblings. Approved content is not an access lock: record reasons and refresh/invalidate status when updating it.
- High-risk stage changes use `task-transition.py`, never direct `task.yaml.stage` edits; see [execution](task-execution-rules.md) for advance/return/complete and receipts.

## Stage Ownership
Proposal owns requirements and test design. Design owns implementation shape and mappings. Implementation owns production delivery. Testing owns confirmed-case implementation and execution. Acceptance reviewers own independent findings and verdicts. The parent handles registration, user confirmation, lifecycle transitions, report integration and closeout. For `test_only: true`, [Test-Only Delivery](test-design-rules.md#test-only-delivery) overrides ordinary ownership and return routing below.

Route with `harness/scripts/context.py`, provisional/final tier, stage, and packet. Matching rules provide starting context. Use the matching risk prompts during proposal in either tier and during standard `general` work. A match alone never changes the tier. Apply full risk coverage only in the downstream stages of confirmed high-risk work. Loading quality-gate rules does not run gates.

Changed-path manifests and `stage-scope-check.py` enforce stage artifact ownership at completion, never design Scope Path access. Return/split cross-stage work and record synchronization. Schema checks validate status only, not approval provenance.

## Return Routing
Missing requirements/packet/confirmed test design → proposal; missing production design → design; production defects against adequate sources → implementation; defective tests/wiring/evidence implementing confirmed cases → testing. [Corrections and Stops](task-execution-rules.md#corrections-and-stops) owns transitions and reconfirmation. During acceptance, [Decision And Routing](acceptance-review-rules.md#decision-and-routing) takes precedence for findings: any proposal-document problem yields `rejected` and waits for the user, without automatic return.
