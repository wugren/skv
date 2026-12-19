#!/usr/bin/env python3
"""Validate Harness Engineering module packet document structure."""

from __future__ import annotations

import argparse
import contextlib
import io
import re
import sys
from collections.abc import Callable
from pathlib import Path

from task_manifest import PUBLIC_API_IMPACTS, MIGRATION_STATUSES
from task_manifest import markdown_section, markdown_table
from task_manifest import (
    TaskManifestError,
    design_input_paths,
    parse_task_manifest,
    read_only_validation,
    read_text as shared_read_text,
    proposal_test_design,
)


MAX_PROPOSAL_LINES = 1000
EMPTY_VALUES = {"", "-", "n/a", "na", "none", "tbd", "todo"}

REQUIRED_SECTIONS = {
    "proposal.md": (
        "Background and Goal",
        "Scope",
        "Requirement Review",
        "Proposal Items",
        "Success Criteria",
        "Test Design",
        "Risks",
    ),
    "design.md": (
        "Module Dependencies",
        "File-Level Interfaces",
        "Key Flows",
        "State and Ownership",
        "Directly Mapped Change Items",
        "File-Level Implementation Sequence",
    ),
    "testing.md": (),
}

REQUIRED_TABLE_COLUMNS = {
    ("proposal.md", "Proposal Items"): (
        "proposal_id",
        "change_id",
        "requirement",
        "boundary",
        "tradeoff",
        "success_evidence",
        "non_goal",
    ),
    ("design.md", "Directly Mapped Change Items"): (
        "change_id",
        "target_module",
        "proposal_id",
        "design_coverage",
        "scope_paths",
    ),
    ("design.md", "Module Dependencies"): ("level", "parent", "node", "depends_on"),
    ("design.md", "File-Level Implementation Sequence"): (
        "sequence", "file_level_module", "action", "depends_on", "change_id",
    ),
}

COMPATIBILITY_VALUES = {"new", "backward-compatible", "migration-required", "breaking"}
NOT_APPLICABLE_RE = re.compile(r"(?i)^not-applicable\s*:\s*\S.*$")
CODE_BLOCK_RE = re.compile(r"```([A-Za-z0-9_+-]+)\s+([\s\S]*?)```", re.IGNORECASE)
HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")

def fail(message: str) -> None:
    print(f"doc-structure-check: {message}", file=sys.stderr)
    raise SystemExit(1)


def check_all(checks: list[Callable[[], None]]) -> None:
    """Report independent validation failures together without using failed results."""
    messages: list[str] = []
    for check in checks:
        diagnostic = io.StringIO()
        try:
            with contextlib.redirect_stderr(diagnostic):
                check()
        except SystemExit as error:
            if error.code in (None, 0):
                raise
            messages.extend(diagnostic.getvalue().splitlines() or [
                f"doc-structure-check: validation failed (exit {error.code})",
            ])
        else:
            sys.stderr.write(diagnostic.getvalue())
    if messages:
        print("\n".join(dict.fromkeys(messages)), file=sys.stderr)
        raise SystemExit(1)


def fail_many(messages: list[str]) -> None:
    if messages:
        fail("\n".join(dict.fromkeys(messages)))


def read_text(path: Path) -> str:
    if not path.exists():
        fail(f"missing required file: {path}")
    return shared_read_text(path)


def section_body(text: str, heading: str, path: Path) -> str:
    try:
        return markdown_section(text, heading, path)
    except TaskManifestError as error:
        fail(str(error))


def visible_section_body(text: str, heading: str, path: Path) -> str:
    return HTML_COMMENT_RE.sub("", section_body(text, heading, path))


def section_declares_not_applicable(body: str) -> bool:
    return re.search(r"(?im)^\s*(?:[-*]\s*)?not-applicable\s*:\s*\S", body) is not None


def table_after_heading(text: str, heading: str, path: Path) -> list[dict[str, str]]:
    try:
        return markdown_table(text, heading, path)
    except TaskManifestError as error:
        fail(str(error))


def non_empty(value: str) -> bool:
    return value.strip().lower() not in EMPTY_VALUES


def check_line_count(path: Path, max_lines: int) -> None:
    line_count = len(read_text(path).splitlines())
    if line_count > max_lines:
        fail(f"{path} has {line_count} lines; split docs above {max_lines} lines")


def check_sections(path: Path, text: str) -> None:
    check_all([
        lambda heading=heading: section_body(text, heading, path)
        for heading in REQUIRED_SECTIONS[path.name]
    ])


def has_section(text: str, heading: str) -> bool:
    return re.search(rf"(?m)^##\s+{re.escape(heading)}\s*$", text) is not None


def check_tables(path: Path, text: str, *, document_name: str | None = None,
                 present_only: bool = False) -> None:
    checks = []
    for (name, heading), columns in REQUIRED_TABLE_COLUMNS.items():
        if name != (document_name or path.name):
            continue
        if present_only and not has_section(text, heading):
            continue
        checks.append(lambda heading=heading, columns=columns: check_table(path, text, heading, columns))
    check_all(checks)


def check_table(path: Path, text: str, heading: str, columns: tuple[str, ...]) -> None:
    rows = table_after_heading(text, heading, path)
    missing = [column for column in columns if column not in rows[0]]
    if missing:
        fail(f"{path} ## {heading} missing columns: {', '.join(missing)}")
    problems = []
    for index, row in enumerate(rows, start=1):
        if all(not non_empty(value) for value in row.values()):
            problems.append(f"{path} ## {heading} row {index} is empty placeholder content")
            continue
        first_value = row.get(columns[0], "").strip()
        if is_not_applicable(first_value):
            if not NOT_APPLICABLE_RE.match(first_value):
                problems.append(f"{path} ## {heading} row {index}: not-applicable entries need a concrete reason: `not-applicable: <reason>`")
            continue
        for column in columns:
            if column in {
                "depends_on", "gap_manual_reason", "deferred_checks_and_reason",
                "required_checks", "testplan_step_id", "type", "test_file",
                "test_file_or_script", "derived_cases", "design_source", "level",
            }:
                continue
            if not non_empty(row.get(column, "")):
                problems.append(f"{path} ## {heading} row {index} column {column} is empty placeholder content")
    fail_many(problems)


FORBIDDEN_DESIGN_TEST_HEADINGS = {
    "test cases",
    "test plan",
    "unit tests",
    "dv tests",
    "integration tests",
    "test implementation",
}
FORBIDDEN_DESIGN_TEST_TERMS_RE = re.compile(r"(?i)\b(validation ids?|test fixtures?|expected test results?)\b")


def check_design_has_no_test_design(path: Path, text: str) -> None:
    for heading in re.findall(r"(?m)^##+\s+(.+?)\s*$", HTML_COMMENT_RE.sub("", text)):
        normalized = heading.strip().lower()
        if normalized in FORBIDDEN_DESIGN_TEST_HEADINGS:
            fail(f"{path} design-stage documents must not define testing section: {heading}")
    match = FORBIDDEN_DESIGN_TEST_TERMS_RE.search(HTML_COMMENT_RE.sub("", text))
    if match:
        fail(f"{path} design-stage documents must not define testing details: {match.group(1)}")


def check_module_dependencies(path: Path, text: str, *,
                              sources: list[tuple[Path, str]] | None = None) -> None:
    graph: dict[tuple[str, str, str], set[str]] = {}
    origins: dict[tuple[str, str, str], Path] = {}
    for source, content in [(path, text), *(sources or [])]:
        if source != path and not has_section(content, "Module Dependencies"):
            continue
        local_nodes: set[tuple[str, str, str]] = set()
        for row in table_after_heading(content, "Module Dependencies", source):
            key = tuple(row.get(field, "").strip().strip("`") for field in ("level", "parent", "node"))
            if not all(non_empty(value) for value in key):
                fail(f"{source} module dependency rows require level, parent, and node")
            if key in local_nodes:
                fail(f"{source} duplicate dependency node: {key}")
            local_nodes.add(key)
            raw = row.get("depends_on", "").strip().strip("`")
            if not raw:
                fail(f"{source} node {key} requires depends_on; use none for no dependencies")
            dependencies = set() if raw.lower() == "none" else {item.strip().strip("`") for item in raw.split(",")}
            if key in graph and graph[key] != dependencies:
                fail(f"{source} conflicting dependency node: {key}; first defined in {origins[key]}")
            graph[key] = dependencies
            origins.setdefault(key, source)
    visiting: set[tuple[str, str, str]] = set()
    visited: set[tuple[str, str, str]] = set()

    def visit(node: tuple[str, str, str]) -> None:
        if node in visiting:
            fail(f"{origins[node]} module dependency cycle at {node}")
        if node in visited:
            return
        visiting.add(node)
        for target in sorted(graph[node]):
            dependency = (node[0], node[1], target)
            if dependency not in graph:
                fail(f"{origins[node]} unknown or cross-parent dependency {node} -> {target}")
            visit(dependency)
        visiting.remove(node)
        visited.add(node)

    for node in graph:
        visit(node)


def check_key_flows(path: Path, text: str) -> None:
    body = visible_section_body(text, "Key Flows", path).strip()
    if not non_empty(body):
        fail(f"{path} Key Flows requires relevant call/failure behavior or not-applicable reason")
    if is_not_applicable(body):
        require_not_applicable_reason(path, "Key Flows", body)


def check_state_ownership(path: Path, text: str) -> None:
    body = visible_section_body(text, "State and Ownership", path)
    if section_declares_not_applicable(body):
        return
    if not re.search(r"(?im)^\s*-\s*Owner\s*:\s*\S", body):
        fail(f"{path} State and Ownership must name the single owner or record not-applicable")


def check_file_level_interfaces(path: Path, text: str, *, partial: bool = False) -> None:
    problems: list[str] = []
    body = (
        visible_section_body(text, "File-Level Interfaces", path)
        if not partial or has_section(text, "File-Level Interfaces") else ""
    )
    values: set[str] = set()
    if (not partial or has_section(text, "File-Level Interfaces")) and not section_declares_not_applicable(body):
        blocks = CODE_BLOCK_RE.findall(body)
        source_blocks = [lang.lower() for lang, code in blocks if lang.lower() not in {"mermaid", "text", "txt", "plain", "markdown", "md"} and non_empty(code)]
        if not source_blocks:
            problems.append(f"{path} ## File-Level Interfaces must use fenced code blocks with the project language, or record not-applicable")
        if not re.search(r"(?im)^\s*-\s*Consumer\s*:\s*\S", body):
            problems.append(f"{path} ## File-Level Interfaces must name the consumer module or change_id")
        compatibility = re.search(r"(?im)^\s*-\s*Compatibility\s*:\s*([^\n]+)", body)
        if not compatibility:
            problems.append(f"{path} ## File-Level Interfaces must record compatibility")
        else:
            values = {part.strip().lower() for part in re.split(r"[/,]", compatibility.group(1))}
            if not values & COMPATIBILITY_VALUES:
                problems.append(f"{path} ## File-Level Interfaces compatibility must include one of: {', '.join(sorted(COMPATIBILITY_VALUES))}")
    if partial and not has_section(text, "API and Build Surface Impact"):
        fail_many(problems)
        return
    try:
        impact_body = visible_section_body(text, "API and Build Surface Impact", path)
    except SystemExit:
        fail_many(problems)
        raise
    impact_match = re.search(r"(?im)^\s*-\s*Public API impact\s*:\s*([^\n]+)", impact_body)
    public_api = impact_match.group(1).strip().lower() if impact_match else ""
    if public_api not in PUBLIC_API_IMPACTS:
        problems.append(f"{path} ## API and Build Surface Impact has invalid Public API impact: {public_api or '<missing>'}")
    flags: list[bool] = []
    for label in ("Crate-root export change", "Build-surface change", "Documentation examples affected"):
        match = re.search(rf"(?im)^\s*-\s*{re.escape(label)}\s*:\s*(yes|no)\s*$", impact_body)
        if not match:
            problems.append(f"{path} ## API and Build Surface Impact missing yes/no value for {label}")
        flags.append(bool(match and match.group(1).lower() == "yes"))
    risky = (
        public_api in {"breaking", "migration-required"}
        or bool(values & {"breaking", "migration-required"})
        or any(flags)
    )
    if not risky:
        fail_many(problems)
        return
    try:
        rows = table_after_heading(text, "Consumer Migration Closure", path)
    except SystemExit:
        fail_many(problems)
        raise
    for index, row in enumerate(rows, start=1):
        for column in ("old_symbol", "new_path", "change_id", "consumer_kind", "migration_status"):
            if not non_empty(row.get(column, "")):
                problems.append(f"{path} ## Consumer Migration Closure row {index} missing concrete {column}")
        status = row.get("migration_status", "").strip().lower()
        if status not in MIGRATION_STATUSES:
            problems.append(f"{path} ## Consumer Migration Closure row {index} has invalid migration_status: {status}")
        if (public_api == "breaking" or "breaking" in values) and status == "allowed-compatibility-shim":
            problems.append(f"{path} breaking interfaces cannot retain an allowed-compatibility-shim")
        consumer = row.get("consumer_path", "").strip().strip("`")
        if status == "verified-none":
            if consumer.lower() not in {"none-found", "verified-none"}:
                problems.append(f"{path} verified-none consumer rows must use consumer_path none-found")
        elif (
            not non_empty(consumer)
            or consumer.endswith("/")
            or any(token in consumer for token in ("*", "?", "["))
            or consumer.lower() in {"all callers", "all consumers"}
        ):
            problems.append(f"{path} ## Consumer Migration Closure row {index} must name one concrete consumer file")
    fail_many(problems)


def is_not_applicable(value: str) -> bool:
    return value.strip().lower().startswith("not-applicable")


def require_not_applicable_reason(path: Path, context: str, value: str) -> None:
    if not NOT_APPLICABLE_RE.match(value.strip()):
        fail(f"{path} {context}: not-applicable entries need a concrete reason: `not-applicable: <reason>`")


def check_file_level_implementation_sequence(path: Path, text: str) -> None:
    rows = table_after_heading(text, "File-Level Implementation Sequence", path)
    for index, row in enumerate(rows, start=1):
        module = row.get("file_level_module", "").strip()
        sequence = row.get("sequence", "").strip()
        if is_not_applicable(sequence):
            require_not_applicable_reason(path, f"## File-Level Implementation Sequence row {index}", sequence)
            continue
        if is_not_applicable(module):
            require_not_applicable_reason(path, f"## File-Level Implementation Sequence row {index}", module)
            continue
        for column in ("sequence", "file_level_module", "action", "change_id"):
            if not non_empty(row.get(column, "")):
                fail(f"{path} ## File-Level Implementation Sequence row {index} column {column} is empty placeholder content")


def check_submodule_doc_placement(packet: Path, stage: str | None) -> None:
    if stage == "proposal":
        return
    folders = ("design", "testing") if stage in {"testing", "acceptance"} else ("design",)
    for folder_name in folders:
        folder = packet / folder_name
        if not folder.exists():
            continue
        for name in ("proposal.md", "design.md", "testing.md", "testplan.yaml"):
            matches = sorted(folder.rglob(name))
            if matches:
                rendered = ", ".join(str(path) for path in matches[:5])
                fail(f"submodule packet docs belong directly under the submodule packet, not {folder_name}/: {rendered}")


@read_only_validation
def check_doc(path: Path, max_lines: int, *,
              dependency_sources: list[tuple[Path, str]] | None = None) -> None:
    text = read_text(path)
    checks = [lambda: check_sections(path, text), lambda: check_tables(path, text)]
    if path.name == "proposal.md":
        checks += [lambda: check_line_count(path, max_lines), lambda: check_proposal_cases(path, text)]
    if path.name == "design.md":
        checks += [
            lambda: check_module_dependencies(path, text, sources=dependency_sources),
            lambda: check_file_level_interfaces(path, text),
            lambda: check_key_flows(path, text),
            lambda: check_state_ownership(path, text),
            lambda: check_design_has_no_test_design(path, text),
            lambda: check_file_level_implementation_sequence(path, text),
        ]
    check_all(checks)


def check_proposal_cases(path: Path, text: str) -> None:
    try:
        cases = proposal_test_design(path)
    except TaskManifestError as error:
        fail(str(error))
    if cases:
        rows = table_after_heading(text, "Proposal Items", path)
        if any("change_id" not in row for row in rows):
            fail(f"{path} ## Proposal Items missing columns: change_id")
        changes = {row["change_id"] for row in rows}
        covered = set()
        problems = []
        for case in cases:
            if not set(case["change_ids"]) <= changes:
                problems.append(f"{path} test design {case['id']} binds unknown change_ids")
            if case["status"] != "not-applicable":
                covered.update(case["change_ids"])
        if changes - covered:
            problems.append(f"{path} test design needs direct cases or explicit gaps for {sorted(changes - covered)}")
        fail_many(problems)


@read_only_validation
def check_design_sources(root: Path, design: Path, max_lines: int) -> None:
    """Check the root template and only the contracts present in each fragment."""
    try:
        sources = design_input_paths(root, design)
    except TaskManifestError as error:
        fail(str(error))
    fragments = [
        (path, HTML_COMMENT_RE.sub("", read_text(path)))
        for path in sources if path != design.resolve()
    ]
    check_all([
        lambda: check_doc(design, max_lines, dependency_sources=fragments),
        *[lambda path=path, text=text: check_design_fragment(path, text) for path, text in fragments],
    ])


def check_design_fragment(path: Path, text: str) -> None:
    checks = [
        lambda: check_design_has_no_test_design(path, text),
        lambda: check_tables(path, text, document_name="design.md", present_only=True),
    ]
    for heading, check in (
        ("Key Flows", check_key_flows),
        ("State and Ownership", check_state_ownership),
        ("File-Level Implementation Sequence", check_file_level_implementation_sequence),
    ):
        if has_section(text, heading):
            checks.append(lambda check=check: check(path, text))
    if has_section(text, "File-Level Interfaces") or has_section(text, "API and Build Surface Impact"):
        checks.append(lambda: check_file_level_interfaces(path, text, partial=True))
    check_all(checks)


def packet_path(root: Path, version: str, module: str, submodule: str | None) -> Path:
    packet = root / ".harness" / "tasks" / version / "modules" / module
    if submodule:
        packet = packet / submodule
    return packet


@read_only_validation
def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    parser.add_argument("--version", required=True)
    parser.add_argument("--module", required=True)
    parser.add_argument("--submodule")
    parser.add_argument("--max-lines", type=int, default=MAX_PROPOSAL_LINES, help="proposal-only line limit")
    parser.add_argument(
        "--docs",
        choices=("all", "mandatory", "proposal", "design", "testing"),
        default="all",
    )
    args = parser.parse_args()

    packet = packet_path(Path(args.root), args.version, args.module, args.submodule)
    manifest = packet / "task.yaml"
    try:
        stage = parse_task_manifest(manifest).get("stage") if manifest.is_file() else None
    except TaskManifestError as error:
        fail(str(error))
    checks = []
    if args.docs in {"all", "mandatory", "proposal"}:
        checks.append(lambda: check_doc(packet / "proposal.md", args.max_lines))
    if (
        args.docs in {"all", "mandatory", "design"}
        and stage != "proposal"
    ):
        checks.append(lambda: check_design_sources(Path(args.root), packet / "design.md", args.max_lines))
    if args.docs in {"all", "testing"}:
        testing = packet / "testing.md"
        if testing.exists():
            checks.append(lambda: check_doc(testing, args.max_lines))

    checks.append(lambda: check_submodule_doc_placement(packet, stage))
    check_all(checks)
    print("doc-structure-check: passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
