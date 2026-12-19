# Quality Gate Rules

Applies when the user or matching project policy requests build, lint, typecheck, or format checks. No quality runner/configuration is required by the default scaffold.

## Configuration
- Reuse existing project/CI commands and their recorded outcomes. Install the optional `quality-check.py` runner and `harness/quality-gates.yaml` only when Harness-formatted quality evidence is useful or explicitly required.
- With the optional runner, each gate needs a stable `id` and deterministic, non-interactive `run` command list with meaningful exit codes. Missing configuration fails closed; empty `gates: []` requires a concrete, non-placeholder `empty_reason`.
- Record gate additions/removals as Harness/process decisions; other stages may edit the configuration when needed.

## Execution
- Run gates only on explicit current-user request or a matching highest-priority custom-rule requirement. Task execution, testing, acceptance, `harness-check.py --profile scaffold`, and changes under `harness/**` or `docs/**` do not trigger them automatically.
- Record the requested native command, scope, exit code, and result in the task evidence. Do not add a parallel quality runner merely to wrap an existing reliable entrypoint.
- When installed, use `UV_CACHE_DIR=.harness/uv-cache uv run --active python ./harness/scripts/quality-check.py`; it writes commands, exit codes, and durations to git-ignored `.harness/test-results/quality-runs/<timestamp>-quality.json`.
- Reports may cite requested gate artifacts as optional context; `acceptance-report-check.py` neither requires nor validates them.
- Report failing requested gates without weakening or bypassing them. Passing gates supplements tests and does not establish acceptance.
- Keep gates suitable for maintenance runs; long-running behavioral validation belongs in `test-run.py` task levels.
