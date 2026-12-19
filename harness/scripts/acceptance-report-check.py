#!/usr/bin/env python3
"""Validate coverage and consistency of the Harness defect-discovery report.

This checker proves that required review surfaces were recorded with concrete
evidence and that the conclusion agrees with the recorded findings. It cannot
prove that the reviewer found every real defect.
"""

from __future__ import annotations

import argparse
import importlib.util
import re
import sys
from pathlib import Path

from task_manifest import markdown_section, markdown_table
from task_manifest import (
    TaskManifestError,
    parse_task_manifest,
    read_only_validation,
    read_text as shared_read_text,
)


EMPTY_VALUES = {"", "-", "n/a", "na", "tbd", "todo", "pending"}
ALLOWED_RESULTS = {"accepted", "rejected", "needs changes"}
ALLOWED_SEVERITIES = {"none", "low", "medium", "high", "critical"}
ALLOWED_OWNING_STAGES = {
    "requirement",
    "design",
    "implementation",
    "testing",
    "none",
}
REVIEW_STATUSES = {"pass", "fail"}
DISCOVERY_STATUSES = {"pass", "fail", "not-applicable"}
DOCUMENT_STATUSES = {"pass", "fail", "not-present"}
REQUIRED_DISCOVERY_CATEGORIES = {
    "requirement-and-behavior",
    "logic-and-control-flow",
    "boundary-and-input",
    "state-and-data-integrity",
    "error-handling-and-recovery",
    "resource-lifetime-and-cleanup",
    "concurrency-and-ordering",
    "interface-and-compatibility",
    "security-and-capacity",
    "test-adequacy",
}
ALWAYS_APPLICABLE_CATEGORIES = {"requirement-and-behavior", "test-adequacy"}
GENERIC_EVIDENCE = {
    "reviewed code",
    "reviewed implementation",
    "looks correct",
    "tests pass",
    "test passed",
    "no issue",
    "no issues",
    "no defect",
    "no defects",
}


def fail(message: str) -> None:
    print(f"acceptance-report-check: {message}", file=sys.stderr)
    raise SystemExit(1)


def read_text(path: Path) -> str:
    if not path.is_file():
        fail(f"missing required file: {path}")
    return shared_read_text(path)


def non_empty(value: str) -> bool:
    return value.strip().lower() not in EMPTY_VALUES


def concrete(value: str) -> bool:
    normalized = re.sub(r"\s+", " ", value.strip().lower())
    return (
        non_empty(value)
        and len(normalized) >= 12
        and normalized not in GENERIC_EVIDENCE
        and not re.search(r"<[^>]+>", normalized)
    )


def section_body(text: str, heading: str, path: Path) -> str:
    try:
        return markdown_section(text, heading, path)
    except TaskManifestError as error:
        fail(str(error))


def table_rows(text: str, heading: str, path: Path) -> list[dict[str, str]]:
    try:
        return markdown_table(text, heading, path)
    except TaskManifestError as error:
        fail(str(error))


def require_columns(
    path: Path, heading: str, rows: list[dict[str, str]], columns: tuple[str, ...]
) -> None:
    missing = [column for column in columns if column not in rows[0]]
    if missing:
        fail(f"{path} ## {heading} missing columns: {', '.join(missing)}")
    for index, row in enumerate(rows, start=1):
        empty = [column for column in columns if not non_empty(row.get(column, ""))]
        if empty:
            fail(
                f"{path} ## {heading} row {index} has empty fields: "
                + ", ".join(empty)
            )


def conclusion(text: str, path: Path) -> str:
    body = section_body(text, "Conclusion", path)
    match = re.search(
        r"(?im)^\s*-\s*Accepted / rejected / needs changes:\s*(.+)$", body
    )
    if not match:
        fail(f"{path} Conclusion missing result")
    result = match.group(1).strip().lower()
    if result not in ALLOWED_RESULTS:
        fail(f"{path} has unsupported conclusion: {result}")
    reason = re.search(r"(?im)^\s*-\s*Reason:\s*(.+)$", body)
    if not reason or not non_empty(reason.group(1)):
        fail(f"{path} Conclusion missing concrete reason")
    return result


def object_scope(text: str, path: Path, root: Path) -> dict[str, object]:
    body = section_body(text, "Object and Scope", path)
    match = re.search(r"(?im)^\s*-\s*Task manifest:\s*(.+)$", body)
    if not match or not non_empty(match.group(1)):
        fail(f"{path} Object and Scope missing Task manifest")
    value = match.group(1).strip().strip("`")
    manifest = path.parent / value
    try:
        manifest.resolve().relative_to(root.resolve())
    except ValueError:
        fail(f"{path} Task manifest resolves outside repository: {value}")
    try:
        task = parse_task_manifest(manifest)
    except TaskManifestError as error:
        fail(str(error))
    bindings: dict[str, str] = {}
    for field in ("version", "packet_module", "task_name"):
        if task.get(field) is None:
            fail(f"{manifest} missing {field}")
        bindings[field] = str(task[field])
    change_ids = {
        str(change.get("id"))
        for change in task.get("changes", [])
        if isinstance(change, dict) and change.get("id") is not None
    }
    if not change_ids:
        fail(f"{manifest} has no change ids")
    return {
        "module": bindings["packet_module"],
        "version": bindings["version"],
        "task_name": bindings["task_name"],
        "change_ids": change_ids,
        "task_scope": f"{bindings['packet_module']}/{bindings['task_name']}",
    }


def expected_document_sources(packet: Path) -> dict[str, list[str]]:
    manifest = packet / "task.yaml"
    if manifest.is_file():
        try:
            task = parse_task_manifest(manifest)
        except TaskManifestError as error:
            fail(str(error))
    else:
        task = {}
    design_candidates = ("design.md",)
    testing_candidates = ("testing.md", "testplan.yaml")
    design_sources = [
        relative for relative in design_candidates if (packet / relative).is_file()
    ]
    testing_sources = [
        relative for relative in testing_candidates if (packet / relative).is_file()
    ]
    return {"design": design_sources, "testing": testing_sources}


@read_only_validation
def check_report(path: Path, text: str, root: Path) -> None:
    ordered_headings = (
        "Findings",
        "Requirement Coverage",
        "Independent Defect Discovery",
        "Document Consistency",
        "Conclusion",
    )
    positions = []
    for heading in ordered_headings:
        match = re.search(rf"(?m)^##\s+{re.escape(heading)}\s*$", text)
        if not match:
            fail(f"{path} missing required section: ## {heading}")
        positions.append(match.start())
    if positions != sorted(positions):
        fail(
            f"{path} must record findings, requirement coverage, and independent "
            "defect discovery before document consistency and conclusion"
        )

    result = conclusion(text, path)
    scope = object_scope(text, path, root)
    expected = (
        root
        / ".harness"
        / "tasks"
        / str(scope["version"])
        / "modules"
        / str(scope["module"])
        / str(scope["task_name"])
        / "acceptance-report.md"
    )
    if path.resolve() != expected.resolve():
        fail(f"{path} Object and Scope does not match report task packet path: {expected}")
    if result == "accepted" and (path.parent / "lifecycle.json").is_file():
        script = Path(__file__).with_name("lifecycle-check.py")
        if not script.is_file():
            script = Path(__file__).with_name("lifecycle-check.template.py")
        spec = importlib.util.spec_from_file_location("acceptance_lifecycle", script)
        if spec is None or spec.loader is None:
            fail(f"cannot load lifecycle checker: {script}")
        lifecycle = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(lifecycle)
        task_path = path.parent / "task.yaml"
        lifecycle.verify_documentation_acceptance(task_path, parse_task_manifest(task_path), text)
    proposal = path.parent / "proposal.md"
    if result == "accepted" and not proposal.is_file():
        fail(f"{path} cannot be accepted because required proposal is missing: {proposal}")

    findings = table_rows(text, "Findings", path)
    require_columns(
        path,
        "Findings",
        findings,
        (
            "id",
            "severity",
            "owning_stage",
            "correctness_category",
            "evidence",
            "problem",
            "blocking",
        ),
    )
    for index, row in enumerate(findings, start=1):
        severity = row["severity"].lower()
        owning_stage = row["owning_stage"].lower()
        blocking = row["blocking"].lower()
        if severity not in ALLOWED_SEVERITIES:
            fail(f"{path} Findings row {index} has invalid severity: {severity}")
        if owning_stage not in ALLOWED_OWNING_STAGES:
            fail(
                f"{path} Findings row {index} has invalid owning stage: "
                f"{owning_stage}"
            )
        if blocking not in {"yes", "no"}:
            fail(f"{path} Findings row {index} blocking must be yes or no")
        if not concrete(row["evidence"]):
            fail(f"{path} Findings row {index} needs concrete evidence")
        if severity in {"high", "critical"} and blocking != "yes":
            fail(
                f"{path} Findings row {index} severity {severity} must be blocking"
            )
        if severity == "none" and owning_stage != "none":
            fail(
                f"{path} Findings row {index} with severity none must use owning stage none"
            )
        if severity != "none" and owning_stage == "none":
            fail(
                f"{path} Findings row {index} with a defect must name an owning stage"
            )
        if severity == "none" and blocking != "no":
            fail(
                f"{path} Findings row {index} with severity none cannot be blocking"
            )
        if severity != "none" and row["correctness_category"].lower() not in (
            REQUIRED_DISCOVERY_CATEGORIES
        ):
            fail(
                f"{path} Findings row {index} with a defect must name a required "
                "correctness category"
            )
        if result == "accepted" and blocking == "yes":
            fail(f"{path} accepted conclusion contains a blocking finding: {row['id']}")

    blocking_findings = [
        row for row in findings if row["blocking"].lower() == "yes"
    ]
    if result in {"needs changes", "rejected"} and not blocking_findings:
        fail(f"{path} {result} conclusion requires a blocking finding")
    if result == "needs changes" and not any(
        row["owning_stage"].lower() in {"design", "implementation", "testing"}
        for row in blocking_findings
    ):
        fail(
            f"{path} needs changes must route a blocking finding to design, "
            "implementation, or testing"
        )
    if result == "rejected" and not any(
        row["owning_stage"].lower() == "requirement"
        for row in blocking_findings
    ):
        fail(f"{path} rejected conclusion requires a blocking requirement finding")

    requirements = table_rows(text, "Requirement Coverage", path)
    require_columns(
        path,
        "Requirement Coverage",
        requirements,
        (
            "change_id",
            "requirement_or_boundary",
            "source",
            "implementation_evidence",
            "finding",
            "status",
        ),
    )
    actual_change_ids = {row["change_id"] for row in requirements}
    if actual_change_ids != scope["change_ids"]:
        fail(
            f"{path} Requirement Coverage change_ids must exactly match task.yaml: "
            f"{sorted(scope['change_ids'])}"
        )
    for index, row in enumerate(requirements, start=1):
        status = row["status"].lower()
        if status not in REVIEW_STATUSES:
            fail(
                f"{path} ## Requirement Coverage row {index} has invalid status: {status}"
            )
        if not concrete(row["implementation_evidence"]):
            fail(
                f"{path} ## Requirement Coverage row {index} needs concrete "
                "implementation evidence"
            )
        if result == "accepted" and status != "pass":
            fail(
                f"{path} accepted conclusion has failing Requirement Coverage row {index}"
            )

    discovery = table_rows(text, "Independent Defect Discovery", path)
    require_columns(
        path,
        "Independent Defect Discovery",
        discovery,
        (
            "category",
            "applicable_scope",
            "evidence_inspected",
            "adversarial_check",
            "finding_or_not_applicable_reason",
            "status",
        ),
    )
    rows_by_category: dict[str, dict[str, str]] = {}
    for index, row in enumerate(discovery, start=1):
        category = row["category"].lower()
        if category in rows_by_category:
            fail(
                f"{path} Independent Defect Discovery repeats category: {category}"
            )
        rows_by_category[category] = row
        if category not in REQUIRED_DISCOVERY_CATEGORIES:
            fail(
                f"{path} Independent Defect Discovery row {index} has unknown "
                f"category: {category}"
            )
        status = row["status"].lower()
        if status not in DISCOVERY_STATUSES:
            fail(
                f"{path} Independent Defect Discovery row {index} has invalid "
                f"status: {status}"
            )
        for column in ("applicable_scope", "evidence_inspected", "adversarial_check"):
            if not concrete(row[column]):
                fail(
                    f"{path} Independent Defect Discovery row {index} needs "
                    f"concrete {column.replace('_', ' ')}"
                )
        reason = row["finding_or_not_applicable_reason"]
        if not concrete(reason):
            fail(
                f"{path} Independent Defect Discovery row {index} needs a concrete "
                "finding or not-applicable reason"
            )
        if status == "not-applicable":
            if category in ALWAYS_APPLICABLE_CATEGORIES:
                fail(f"{path} category {category} cannot be not-applicable")
            if len(re.sub(r"\s+", " ", reason.strip())) < 24:
                fail(
                    f"{path} category {category} needs a task-specific "
                    "not-applicable reason"
                )
        if result == "accepted" and status == "fail":
            fail(
                f"{path} accepted conclusion has failing defect-discovery "
                f"category: {category}"
            )
    missing_categories = sorted(
        REQUIRED_DISCOVERY_CATEGORIES - set(rows_by_category)
    )
    if missing_categories:
        fail(
            f"{path} Independent Defect Discovery missing categories: "
            + ", ".join(missing_categories)
        )
    for index, finding in enumerate(findings, start=1):
        if finding["severity"].lower() == "none":
            continue
        category = finding["correctness_category"].lower()
        if rows_by_category[category]["status"].lower() != "fail":
            fail(
                f"{path} Findings row {index} category {category} must have a "
                "failing Independent Defect Discovery row"
            )

    consistency = table_rows(text, "Document Consistency", path)
    require_columns(
        path,
        "Document Consistency",
        consistency,
        ("document", "source", "implementation_consistency", "finding", "status"),
    )
    rows_by_document = {row["document"].lower(): row for row in consistency}
    expected_sources = expected_document_sources(path.parent)
    for document, sources in expected_sources.items():
        row = rows_by_document.get(document)
        if not row:
            fail(f"{path} Document Consistency missing {document} row")
        status = row["status"].lower()
        if status not in DOCUMENT_STATUSES:
            fail(f"{path} Document Consistency {document} has invalid status: {status}")
        if sources:
            if status == "not-present":
                fail(f"{path} {document} source exists but report says not-present")
            missing_sources = [source for source in sources if source not in row["source"]]
            if missing_sources:
                fail(
                    f"{path} Document Consistency {document} does not name: "
                    + ", ".join(missing_sources)
                )
            if result == "accepted" and status != "pass":
                fail(f"{path} accepted conclusion has failing {document} consistency")
        elif status != "not-present":
            fail(f"{path} {document} source is absent and must use status not-present")

    body = section_body(text, "Conclusion", path)
    action = re.search(r"(?im)^\s*-\s*Next action:\s*(.+)$", body)
    if not action or not non_empty(action.group(1)):
        fail(f"{path} Conclusion missing Next action")


@read_only_validation
def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("report")
    parser.add_argument("--root", default=".")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    path = Path(args.report)
    if not path.is_absolute():
        path = root / path
    check_report(path, read_text(path), root)
    print("acceptance-report-check: passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
