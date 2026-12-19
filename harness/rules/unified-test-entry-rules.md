# Unified Test Entry Rules

High-risk task evidence uses `harness/scripts/test-run.py`. Standard may use narrow native checks without plan registration. Case semantics/levels are owned by [Test Design Rules](test-design-rules.md), generation/repair order by [Testing Document Rules](testing-doc-rules.md#generation-execution-and-repair).

## Canonical Commands
Set the environment variable `UV_CACHE_DIR=.harness/uv-cache` using the active shell, then invoke `uv run --active python ./harness/scripts/test-run.py` with:
- Task: `<module>/<task-name> all --task <packet>/task.yaml` (or a diagnostic `unit|dv|integration` level).
- Explicit maintenance outside task flow: `<module> <unit|dv|integration|all>` or `all all`.
- Root shortcuts: Windows `test-run.bat`, Unix `./test-run.sh`, accepting module/level arguments.

## Registration Contract
- Generate both root shortcuts. Check `uv` with an installation hint; create missing `.venv`, sync/install dependencies when metadata exists, activate it, and call the unified runner. No bypass commands; scripts are non-interactive with meaningful exit codes.
- Bootstrap/refresh replaces empty `MODULE_SUITES` with explicit module registrations and non-empty canonical `all` suites; self-check rejects empty registration. Module `all` composes unit/DV/integration/explicit-all argv with exact deduplication.
- Every changed/generated test must be reachable through this interface. Task plans reference `task_manifest: task.yaml`; derive `<module>/<task-name>` from canonical packet, never attach it to bare module scope. Pass `--task` for exact version/packet selection; scope must match. Legacy scope-only calls require unambiguous identity. Maintenance never discovers task plans; task execution never selects maintenance suites.
- Task-local `repository-compile-closure` MAY run compile-only package/workspace checks such as `cargo test -p <package> --no-run --all-targets`, never broad runtime suites. Rust all-targets excludes doctests; affected docs need `documentation-examples` via `cargo test -p <package> --doc` or a README/example wrapper.
- Plan schema/steps are owned by [Testplan Schema](schema-validation-rules.md#testplan-schema); commands and layer reasons stay in the plan, results in artifacts, optional testing Markdown only adds analysis.

## Execution Contract
- Generate/wire every confirmed automated case before running any. Select only confirmed cases/checks, filtering existing suites. After test/production repairs, completion requires the whole task-scoped `all` selection; subsets are diagnostic only. Uncovered scenarios requiring new design return to proposal, never authorize unrelated tests or broad runtime suites.
- Run enabled task-local contract checks first, then unit/DV/integration steps in declared order. Exact argv executes once, retaining all registration sources; never infer containment between differing argv. Mixed manual/automated runs record skipped levels/reasons. Zero-command success requires every selected level manual/disabled with concrete reasons.
- Apply finite positive `defaults.timeout_sec` to every command, default 600 seconds including module suites. Exact duplicates take the shortest contributing timeout. Timeout kills the process tree, records `timed_out`, effective timeout, exit 124, and stops further steps.
- Before execution, fingerprint plans, runner/registration, governing proposal/design/risk, and expanded `evidence_inputs` (production/tests/fixtures/dependencies/build/consumers/docs as applicable). Directory fingerprints include membership; keep runtime outputs outside input trees. Compare afterward: changed/missing input fails even with zero command exits.
- Every real run (excluding list/dry-run) writes a unique machine-readable artifact under git-ignored `.harness/test-results/test-runs/`: requested scope/level, full plan paths, covered change IDs, commands/sources, contract kinds/fixed assertions, expanded inputs/starting fingerprints/stability, exit codes, durations, skipped reasons, and optional Git info. Same-second runs cannot overwrite.
- Partition by full task scope/plan paths including version/module, shared across levels. Read legacy flat records only until a partition exists. Select latest recorded start before judging success/freshness; never fall back to older success after newer failure. A newer failed level run requires a fresh passing `all`; legacy missing fingerprints also require rerun. Revalidate when making/checking testing receipts.
- Reuse an existing successful complete run when task/change bindings, inputs, and latest-run checks remain valid. Missing/failed/stale evidence requires a new complete run in testing. Acceptance only inspects artifacts/fingerprints under [Static Analysis Only](acceptance-review-rules.md#static-analysis-only); it never executes runtime checks, even for insufficient evidence.
- Reviewed explanatory hash amendments via `refresh-documentation` may retain old runs under [Receipt Binding](schema-validation-rules.md#receipt-binding); never rewrite artifacts or bypass other input/latest-run validity.
- Unknown scopes/levels and invalid plan bindings fail non-zero. Enabled steps need unique IDs/change bindings; manual/disabled levels need reasons. API/build contract kinds and fixed assertions are validated before execution.
