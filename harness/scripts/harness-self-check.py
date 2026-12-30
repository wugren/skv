#!/usr/bin/env python3
"""Validate that a generated Harness Engineering scaffold is complete.

This checker is intentionally dependency-free. It verifies the default files
that the bootstrap kit expects every generated repository to contain.
"""

from __future__ import annotations

import argparse
import ast
import re
import subprocess
import sys
from pathlib import Path


REQUIRED_RULES = (
    "task-entry-gate-rules.md",
    "github-issue-creation-rules.md",
    "proposal-doc-rules.md",
    "design-doc-rules.md",
    "testing-doc-rules.md",
    "test-design-rules.md",
    "implementation-rules.md",
    "schema-validation-rules.md",
    "unified-test-entry-rules.md",
    "acceptance-task-rules.md",
    "acceptance-review-rules.md",
    "quality-gate-rules.md",
    "task-execution-rules.md",
    "triggers/contract-protocol-screening.md",
    "triggers/data-schema-screening.md",
    "triggers/security-screening.md",
    "triggers/runtime-integration-screening.md",
    "triggers/build-config-deployment-screening.md",
    "triggers/ui-workflow-screening.md",
    "triggers/harness-process-screening.md",
    "triggers/contract-protocol.md",
    "triggers/data-schema.md",
    "triggers/security.md",
    "triggers/runtime-integration.md",
    "triggers/build-config-deployment.md",
    "triggers/ui-workflow.md",
    "triggers/harness-process.md",
)

REQUIRED_SCRIPTS = (
    "test-run.py",
    "context.py",
    "harness-check.py",
    "lifecycle-check.py",
    "task-transition.py",
    "task_manifest.py",
    "schema-check.py",
    "task-index.py",
    "risk-profile-check.py",
    "baseline-snapshot.py",
    "stage-scope-check.py",
    "harness-self-check.py",
    "doc-structure-check.py",
    "testing-coverage-check.py",
    "acceptance-report-check.py",
    "completion-report-check.py",
)

# Git does not preserve these directories when they are empty.
OPTIONAL_DIRECTORIES = {"docs/modules", "harness/custom-rules"}

OPTIONAL_PATHS = {
    "harness/scripts/quality-check.py",
    "harness/quality-gates.yaml",
    "harness/scripts/consumer-closure-check.py",
}

REQUIRED_TASK_TEMPLATES = (
    "acceptance-return-task.md",
)

PACKET_TEMPLATES = (
    "task.yaml",
    "proposal.md",
    "risk-profile.yaml",
    "design.md",
    "testing.md",
    "testplan.yaml",
    "acceptance-report.md",
    "completion-report.md",
)


def fail(message: str) -> None:
    print(f"harness-self-check: {message}", file=sys.stderr)
    raise SystemExit(1)


def warn(message: str) -> None:
    print(f"harness-self-check: warning: {message}", file=sys.stderr)


def require_path(path: Path, *, directory: bool | None = None) -> None:
    if not path.exists():
        fail(f"missing required path: {path}")
    if directory is True and not path.is_dir():
        fail(f"expected directory: {path}")
    if directory is False and not path.is_file():
        fail(f"expected file: {path}")


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as error:
        fail(f"{path} is not valid utf-8: {error}")


def require_contains(path: Path, patterns: tuple[str, ...]) -> None:
    text = read_text(path)
    missing = [pattern for pattern in patterns if pattern not in text]
    if missing:
        fail(f"{path} missing required references: {', '.join(missing)}")


def require_any(path: Path, patterns: tuple[str, ...], description: str) -> None:
    text = read_text(path)
    if not any(pattern in text for pattern in patterns):
        fail(f"{path} missing required reference: {description}")


def configured_module_suites(path: Path) -> dict[object, object]:
    """Read the literal MODULE_SUITES registration without executing the runner."""
    try:
        tree = ast.parse(read_text(path), filename=str(path))
    except SyntaxError as error:
        fail(f"{path} is not valid Python: {error}")
    for node in tree.body:
        target = node.target if isinstance(node, ast.AnnAssign) else None
        if isinstance(target, ast.Name) and target.id == "MODULE_SUITES":
            try:
                suites = ast.literal_eval(node.value)
            except (ValueError, TypeError) as error:
                fail(f"{path} MODULE_SUITES must be a literal mapping: {error}")
            if not isinstance(suites, dict):
                fail(f"{path} MODULE_SUITES must be a mapping")
            return suites
    fail(f"{path} does not define MODULE_SUITES")


def require_configured_module_suites(path: Path) -> None:
    suites = configured_module_suites(path)
    if not suites:
        fail(
            f"{path} has no canonical MODULE_SUITES; adapt the template to "
            "register each project module's explicit all suite"
        )
    for module, suite in suites.items():
        if not isinstance(module, str) or not module:
            fail(f"{path} has an invalid canonical module name: {module!r}")
        if not isinstance(suite, dict):
            fail(f"{path} module {module} suite must be a mapping")
        all_commands = suite.get("all")
        if not isinstance(all_commands, list) or not all_commands:
            fail(f"{path} module {module} must define a non-empty canonical all suite")


def check_root(root: Path) -> None:
    require_path(root / "AGENTS.md", directory=False)
    require_path(root / "test-run.bat", directory=False)
    require_path(root / "test-run.sh", directory=False)
    require_path(root / "docs", directory=True)
    require_path(root / "docs" / "architecture", directory=True)
    for relative in OPTIONAL_DIRECTORIES:
        if (root / relative).exists():
            require_path(root / relative, directory=True)
    require_path(root / "harness", directory=True)
    require_path(root / "harness" / "rules", directory=True)
    require_path(root / "harness" / "scripts", directory=True)
    require_path(root / "harness" / "process_rules", directory=True)
    require_path(root / "harness" / "templates" / "evidence", directory=True)
    require_path(
        root / "harness" / "templates" / "evidence" / "stage-scope-manifest-meta.json",
        directory=False,
    )
    # Quality evidence is an opt-in extension. Installing either half requires
    # the other, but a project using native build/lint commands needs neither.
    quality_script = root / "harness" / "scripts" / "quality-check.py"
    quality_config = root / "harness" / "quality-gates.yaml"
    if quality_script.exists() or quality_config.exists():
        require_path(quality_script, directory=False)
        require_path(quality_config, directory=False)
    check_packet_templates(root)
    check_local_indexes(root)
    check_generated_output_ignored(root)
    check_no_legacy_runtime_locations(root)


def check_packet_templates(root: Path) -> None:
    templates = root / "harness" / "templates" / "task"
    for name in PACKET_TEMPLATES:
        require_path(templates / name, directory=False)
    task_template = templates / "task.yaml"
    profile_template = templates / "risk-profile.yaml"
    require_contains(task_template, ("workflow_tier: pending", "risk_profile: risk-profile.yaml"))
    if re.search(r"(?m)^\s+triggers:\s*", read_text(task_template)):
        fail(f"{task_template} duplicates task risk triggers; use only risk-profile.yaml")
    profile = read_text(profile_template)
    for category in ("contract", "data", "security", "runtime", "build", "ui", "harness"):
        if len(re.findall(rf"(?m)^  {category}:\s*$", profile)) != 1:
            fail(f"{profile_template} must contain exactly one {category} risk category")


def check_local_indexes(root: Path) -> None:
    """A clone has no local state. Validate every version once present."""
    local = root / ".harness"
    if not local.exists():
        return
    require_path(local, directory=True)
    versions_dir = local / "tasks"
    if not versions_dir.exists():
        return
    require_path(versions_dir, directory=True)
    task_index = root / "harness" / "scripts" / "task-index.py"
    for version_dir in versions_dir.iterdir():
        if not version_dir.is_dir():
            continue
        require_path(version_dir / "tasks.json", directory=False)
        completed = subprocess.run(
            [sys.executable, str(task_index), "--root", str(root), "validate", "--version", version_dir.name],
            text=True,
            capture_output=True,
        )
        if completed.returncode != 0:
            detail = completed.stderr.strip() or completed.stdout.strip() or "unknown error"
            fail(f"unfinished-task index validation failed: {detail}")


def check_generated_output_ignored(root: Path) -> None:
    """Every `.harness` path is local Harness state and must stay untracked."""
    gitignore = root / ".gitignore"
    if not gitignore.is_file():
        fail("missing .gitignore: .harness/ must be git-ignored")
    entries = [
        line.strip()
        for line in read_text(gitignore).splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    patterns = {entry.lstrip("/").rstrip("/") for entry in entries}
    if not patterns & {".harness", ".harness/*", ".harness/**"}:
        fail(
            ".gitignore must ignore the local Harness tree: .harness/"
        )
    re_included = [
        entry
        for entry in entries
        if entry.startswith("!")
        and entry.lstrip("!").lstrip("/").rstrip("/").startswith(".harness")
    ]
    if re_included:
        fail(
            ".harness/ holds local-only task documents and runtime state; "
            "remove re-include patterns: "
            + ", ".join(re_included)
        )


def check_no_legacy_runtime_locations(root: Path) -> None:
    """Reject task documents and runtime state outside the project-local `.harness/` tree."""
    legacy: list[Path] = []
    if (root / "test-results").exists():
        legacy.append(root / "test-results")
    for retired in ("versions", "changes"):
        path = root / "docs" / retired
        if path.exists():
            legacy.append(path)
    versions = root / ".harness" / "tasks"
    if versions.is_dir():
        for version_dir in versions.iterdir():
            if not version_dir.is_dir():
                continue
            if (version_dir / "evidence").exists():
                legacy.append(version_dir / "evidence")
            modules = version_dir / "modules"
            if modules.is_dir():
                legacy.extend(modules.glob("**/pipeline/state.json"))
    if legacy:
        fail(
            "Harness task documents and runtime state must live under .harness/: "
            + ", ".join(str(path) for path in sorted(legacy))
        )


def check_rules(root: Path) -> None:
    rules_dir = root / "harness" / "rules"
    require_path(rules_dir / "index.yaml", directory=False)
    for name in REQUIRED_RULES:
        require_path(rules_dir / name, directory=False)

    custom_dir = root / "harness" / "custom-rules"
    reserved_names = {Path(name).name for name in REQUIRED_RULES}
    for path in custom_dir.rglob("*.md"):
        if path.name in reserved_names:
            fail(f"skill-managed rule appears under harness/custom-rules: {path}")


def check_rule_index(root: Path) -> None:
    context = root / "harness" / "scripts" / "context.py"
    completed = subprocess.run(
        [sys.executable, str(context), "--root", str(root), "--validate-index"],
        text=True,
        capture_output=True,
    )
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip() or "unknown error"
        fail(f"rule index validation failed: {detail}")


def check_scripts(root: Path) -> None:
    scripts_dir = root / "harness" / "scripts"
    for name in REQUIRED_SCRIPTS:
        path = scripts_dir / name
        require_path(path, directory=False)
        text = read_text(path)
        if name != "task_manifest.py" and "raise SystemExit(main())" not in text:
            warn(f"{path} does not expose the standard main() exit pattern")

    require_contains(
        root / "test-run.bat",
        ("uv", ".venv", "uv run", "--active", "python", "UV_CACHE_DIR", ".harness\\uv-cache"),
    )
    require_any(
        root / "test-run.bat",
        ("harness/scripts/test-run.py", "harness\\scripts\\test-run.py"),
        "harness/scripts/test-run.py",
    )
    require_contains(
        root / "test-run.sh",
        (
            "uv",
            ".venv",
            "uv run",
            "--active",
            "python",
            "harness/scripts/test-run.py",
            "UV_CACHE_DIR",
            ".harness/uv-cache",
            "mkdir -p",
        ),
    )
    require_configured_module_suites(scripts_dir / "test-run.py")
    require_contains(
        scripts_dir / "test-run.py",
        ("contract_steps_from_testplan", "contract_kind", "evidence_inputs"),
    )
    require_contains(
        scripts_dir / "baseline-snapshot.py",
        (
            "working-tree-content-baseline",
            "modified_tracked_paths",
            "untracked_paths",
            "EXCLUDED_ROOTS",
            "capture_hybrid",
            "diff_hybrid",
        ),
    )
    require_contains(
        scripts_dir / "harness-check.py",
        ("baseline_pre_edit_command", "baseline_completion_command"),
    )


def check_process_templates(root: Path) -> None:
    require_path(root / "harness" / "process_rules" / "task-template.md", directory=False)
    template_dir = root / "harness" / "process_rules" / "task_templates"
    require_path(template_dir, directory=True)
    for name in REQUIRED_TASK_TEMPLATES:
        require_path(template_dir / name, directory=False)


def check_agents_references(root: Path) -> None:
    agents = root / "AGENTS.md"
    require_contains(
        agents,
        (
            "harness/rules/task-entry-gate-rules.md",
            "harness/rules/index.yaml",
            "harness/scripts/context.py",
            "Harness rules never restrict reading or writing project files",
            "recommended starting context",
            "## Rule Ownership",
            "harness/scripts/harness-check.py",
            "standard",
            "high-risk",
            "completion-report.md",
        ),
    )


def check_markdown_path_references(root: Path) -> None:
    """Catch obvious stale generated path references in default harness files."""

    checked_roots = [root / "AGENTS.md", root / "harness" / "rules", root / "harness" / "process_rules"]
    durable_prefixes = ("harness/", "docs/", ".harness/tasks/", ".harness/changes/")
    pattern = re.compile(
        r"`((?:harness|docs|test-run|\.harness/(?:tasks|changes))[^`]+?)`"
    )
    missing: list[tuple[Path, str]] = []
    custom_rules_exist = any((root / "harness" / "custom-rules").rglob("*.md"))
    for base in checked_roots:
        paths = [base] if base.is_file() else sorted(base.rglob("*.md"))
        for path in paths:
            text = read_text(path)
            for match in pattern.finditer(text):
                raw = match.group(1).strip()
                if any(token in raw for token in ("<", ">", "|", "*", " ", "\n")):
                    continue
                relative = raw.replace("\\", "/").partition("#")[0]
                candidate = root / relative
                if relative in OPTIONAL_PATHS or relative.rstrip("/") in OPTIONAL_DIRECTORIES:
                    continue
                if relative == "harness/custom-rules/index.yaml" and not custom_rules_exist:
                    continue
                if not candidate.exists() and raw.startswith(durable_prefixes):
                    missing.append((path, raw))
    if missing:
        for path, raw in missing[:20]:
            print(f"  - {path}: {raw}", file=sys.stderr)
        fail("generated docs reference missing concrete paths")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    parser.add_argument(
        "--skip-reference-check",
        action="store_true",
        help="skip best-effort markdown path reference validation",
    )
    args = parser.parse_args()

    root = Path(args.root).resolve()
    check_root(root)
    check_rules(root)
    check_scripts(root)
    check_rule_index(root)
    check_process_templates(root)
    check_agents_references(root)
    if not args.skip_reference_check:
        check_markdown_path_references(root)

    print("harness-self-check: passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
