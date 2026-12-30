# Design Document Rules

High-risk design lives in packet `design.md` with optional linked `design/` sources. Standard resolves implementation details in its lightweight flow. Optimize for implementation correctness; diagrams, prose polish, length, and per-level splitting are not completion requirements.

## Professional Role
Act as a **Senior System Architect**. Translate confirmed behavior into the simplest design another engineer can implement. Trace a normal path and relevant failures across component boundaries to check who owns state, which callers must adapt and what must remain true. Resolve technical tradeoffs in the design. Flag any choice that would change the agreed outcome or test expectations for proposal review.

## Proposal Applicability
In every tier, discuss requirement-derived outcomes, business/system boundaries, approaches, and material tradeoffs. Inspect existing sources for feasibility/compatibility when useful, recording consequences rather than internal inventories. Label candidate approaches tentative unless explicitly required. Detailed decomposition, signatures, consumers, migration closure, and execution evidence remain downstream. Proposal owns cases/confirmation under [Test Design Rules](test-design-rules.md).

## Proposal Design Handoff
Review and complete any proposal solution against requirements, current code, consumers, dependencies, interfaces, ownership, and failure behavior. Retain sound decisions, correct defects, and fill missing detail; do not recreate valid work for presentation. Record material findings/corrections and reasons in the governing design. With no solution, develop one from approved intent. Technical refinements within that intent do not alone require reconfirmation; changed requirements/test design do.

## Required Metadata
Use `task_manifest: task.yaml` and `status`; do not duplicate identity. Reference `Risk profile: ./risk-profile.yaml` and bind design evidence paths there. Preserve the proposal [Mandatory Risk Checks](schema-validation-rules.md#mandatory-risk-checks).

## Required Content
- Smallest sufficient scope/approach and top-down decomposition through affected modules, submodules, and file-level modules.
- `## Module Dependencies`: rows with `level`, `parent`, `node`, comma-separated `depends_on` (`none` if empty).
- File-level interfaces in the project's implementation language, in fenced code blocks; name a consumer or mapped `change_id` and compatibility decision (`new`, `backward-compatible`, `migration-required`, `breaking`).
- Key cross-boundary call order/failure outcomes; state/data ownership where persistent or shared state changes.
- `## Directly Mapped Change Items`: `change_id`, `target_module`, `proposal_id`, `Design Coverage`, and `Scope Paths`. Single-project targets equal the project; `globals` uses a row per affected project, never a `globals` target.
- `## File-Level Implementation Sequence`: every file-level module to create/modify, in dependency order.
- Material risks/rollback, preserved observable invariants, and justified decisions in `## Design Notes`; omit irrelevant filler.

Split only for complexity/context benefit. Link governing fragments via Markdown/backtick paths under task-local `design/`; fragments need not repeat root sections. Referenced sources are checked recursively for design contracts, cycles, and forbidden testing content; links in comments/code blocks do not activate sources. Receipts/run snapshots bind source contents and membership; missing sources invalidate evidence, unreferenced drafts do not govern. Collection changes use the normal return flow.

## Dependency and Ownership Contracts
- Establish parent responsibilities before child decisions. Split by business responsibility first; shared logic needs ≥2 visible consumers and one named responsibility. Avoid grab-bag `common`/`utils` modules. Technical submodules need clear boundaries; otherwise retain them in the business owner and explain why.
- Record same-level dependencies; represent cross-parent collaboration at the nearest common parent. Graphs must be acyclic, direction business → shared/technical; shared/technical never depend on business, and nothing depends on assembly.
- Different executable modules calling each other through RPC interfaces also count as dependencies: record those RPC call edges in `## Module Dependencies` and keep them acyclic; mutually calling executable modules must not form an RPC call cycle.
- Every affected persistent datum/shared state has exactly one owning submodule; consumers use its interface.
- A file-level module is one source file. Name concrete consumers and compatibility consequences; breaking/migration interfaces list callers and migration paths. Primary unowned global functions require a custom-rule/language exception in Design Notes.
- For a new feature in a large module (≥3 distinct visible responsibilities), consider whether it needs its own owner. Keep it local unless a real boundary justifies a split. Describe existing levels without creating layers to fill a template.
- Record failure/timeout/retry/idempotency/partial-completion behavior and preserved invariants only where relevant. Add abstractions only for local patterns or real duplicated complexity, with a reason; no speculative features/hooks. A necessary test hook names its consumer, isolation, compatibility, and why existing interfaces cannot supply evidence.

## API and Build Surface Impact
Exported-interface changes require `## API and Build Surface Impact` with concrete `Public API impact`, `Crate-root export change`, `Build-surface change`, and `Documentation examples affected` values.

Breaking/migration-required APIs, crate-root export changes, or build-surface changes require `## Consumer Migration Closure`: old symbol → new path → `change_id` → repository-relative consumer file → consumer kind → migration status. Directories, globs, and “all callers” do not establish discovery. Statuses: `migrated`, `allowed-negative-fixture`, `allowed-compatibility-shim` (migration-required only), `verified-none` (requires machine removed-symbol scan). Required testing contracts follow [Test Design Rules](test-design-rules.md#api-and-repository-consumer-contracts).

## Guardrails and Completion
- Apply [Minimum Sufficient Change](task-execution-rules.md#minimum-sufficient-change) to new designs and adjustments. For added complexity explain in Design Notes which current constraint defeats the direct approach.
- Keep only facts affecting implementation, traceability, verification feasibility, or acceptance; avoid repeated proposal text, filler tables, speculative architecture, and fake alternatives. Record rejected alternatives only when seriously considered.
- Design may record verification strategy/environment/testability interfaces. Concrete cases/IDs/assertions/coverage decisions remain proposal-owned; testing owns execution plans and results. For [Test-Only Delivery](test-design-rules.md#test-only-delivery), describe test files and dependencies here, then implement tests and fixtures in implementation. Otherwise testing owns tests and fixtures. New obligations that change confirmed design require proposal reconfirmation.
- Scope Paths are planned-impact metadata, may be broad/refined, and never restrict access. Design and later receipts bind them under [Receipt Binding](schema-validation-rules.md#receipt-binding).
- Sync `docs/modules/<module>.md` when durable boundaries change; update `docs/architecture/` only when project rules require it. Task-local decomposition never substitutes for a sibling packet for new work.
- Return artifacts/evidence to the parent for [stage advancement](task-execution-rules.md#execution). Record downstream follow-up rather than silently editing another stage. Proposal ambiguity returns to proposal; stage checks approve design without another user approval.
