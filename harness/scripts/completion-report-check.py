#!/usr/bin/env python3
"""Validate lightweight standard acceptance against an approved proposal."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

from task_manifest import concrete_review_evidence as concrete, validate_change_review
from task_manifest import markdown_section, markdown_table
from task_manifest import TaskManifestError, content_digest, parse_task_manifest


EMPTY_VALUES = {"", "-", "none", "null", "pending", "tbd", "todo"}
RESULTS = {"accepted", "needs changes", "rejected"}
REVIEW_STATUSES = {"pass", "fail"}
DISCOVERY_STATUSES = {"pass", "fail", "not-applicable"}
REQUIRED_DISCOVERY_CATEGORIES = {
    "behavior-and-logic",
    "boundaries-and-failure-paths",
    "regression-and-side-effects",
}
ALWAYS_APPLICABLE_CATEGORIES = {
    "behavior-and-logic",
    "regression-and-side-effects",
}


def fail(message: str) -> None:
    print(f"completion-report-check: {message}", file=sys.stderr)
    raise SystemExit(1)


def non_empty(value: str, *, allow_not_applicable: bool = False) -> bool:
    normalized = value.strip().strip('"').strip("'")
    if re.search(r"<[^>]+>", normalized):
        return False
    if allow_not_applicable and normalized.lower() in {"none", "n/a", "na", "not-applicable"}:
        return True
    return normalized.lower() not in EMPTY_VALUES | {"n/a", "na", "not-applicable"}


def read_text(path: Path) -> str:
    if not path.is_file():
        fail(f"missing required file: {path}")
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as error:
        fail(f"{path} is not valid utf-8: {error}")


def section_body(text: str, heading: str, path: Path) -> str:
    try:
        return markdown_section(text, heading, path)
    except TaskManifestError as error:
        fail(str(error))


def bullet(body: str, label: str, path: Path, *, allow_not_applicable: bool = False) -> str:
    match = re.search(rf"(?im)^\s*-\s*{re.escape(label)}:\s*(.+)$", body)
    if not match or not non_empty(match.group(1), allow_not_applicable=allow_not_applicable):
        fail(f"{path} missing concrete {label}")
    return match.group(1).strip()


def table_rows(text: str, heading: str, path: Path) -> list[dict[str, str]]:
    try:
        return markdown_table(text, heading, path)
    except TaskManifestError as error:
        fail(str(error))


def require_columns(
    path: Path,
    heading: str,
    rows: list[dict[str, str]],
    columns: tuple[str, ...],
    *,
    allow_none: tuple[str, ...] = (),
) -> None:
    missing = sorted(set(columns) - set(rows[0]))
    if missing:
        fail(f"{path} ## {heading} missing columns: {', '.join(missing)}")
    for index, row in enumerate(rows, start=1):
        empty = [
            column for column in columns
            if not non_empty(row.get(column, ""))
            and not (column in allow_none and row.get(column, "").strip().lower() == "none")
        ]
        if empty:
            fail(f"{path} ## {heading} row {index} has empty fields: {', '.join(empty)}")


def safe_root_relative(root: Path, value: str, label: str) -> tuple[str, Path]:
    normalized = value.strip().strip("`").replace("\\", "/")
    relative = PurePosixPath(normalized)
    if relative.is_absolute() or ".." in relative.parts:
        fail(f"unsafe {label}: {value}")
    path = (root / Path(*relative.parts)).resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError:
        fail(f"{label} resolves outside repository: {value}")
    return relative.as_posix(), path


def validate_change_record(root: Path, task_path: Path, task: dict[str, object]) -> str:
    value = task.get("change_record")
    if not isinstance(value, str) or not value:
        fail(f"{task_path} standard task requires change_record")
    relative, path = safe_root_relative(root, value, "change_record")
    parts = PurePosixPath(relative).parts
    if len(parts) != 3 or parts[:2] != (".harness", "changes") or not relative.endswith(".md"):
        fail("standard change_record must use .harness/changes/<change>.md")
    text = read_text(path)
    status = re.search(r"(?mi)^\s*-\s*Status:\s*(.+)$", text)
    if not status or status.group(1).strip().lower() != "complete":
        fail(f"{path} Status must be complete")
    expected_task = task_path.relative_to(root).as_posix()
    expected_proposal = (task_path.parent / "proposal.md").relative_to(root).as_posix()
    for label, expected in (("Task manifest", expected_task), ("Approved proposal", expected_proposal)):
        match = re.search(rf"(?mi)^\s*-\s*{re.escape(label)}:\s*(.+)$", text)
        actual = match.group(1).strip().strip("`") if match else ""
        if actual != expected:
            fail(f"{path} {label} must bind {expected}")
    affected = re.search(r"(?mi)^\s*-\s*Affected paths:\s*(.+)$", text)
    if not affected or not non_empty(affected.group(1)):
        fail(f"{path} requires concrete Affected paths")
    verification = section_body(text, "Verification", path)
    check = bullet(verification, "Targeted check", path)
    result = bullet(verification, "Result", path)
    residual = bullet(verification, "Residual risk or follow-up", path, allow_not_applicable=True)
    if check.lower() == "not-run" or result.lower() not in {
        "pass", "passed", "success", "succeeded"
    }:
        fail(f"{path} complete change record requires passing targeted verification")
    return relative


def delivery_fingerprint(root: Path, task_path: Path, task: dict[str, object], record: str) -> str:
    """Bind the reviewed proposal, verification record and live delivery, including docs."""
    _, manifest = safe_root_relative(root, str(task["changed_paths_file"]), "changed paths")
    paths = set(read_text(manifest).splitlines())
    # The stage manifest excludes docs. Include dirty docs and check live membership
    # independently so even a direct report check detects additions after review.
    status = subprocess.run(
        ["git", "status", "--porcelain=v1", "--no-renames", "-z", "--untracked-files=all",
         "--", ".", ":!harness", ":!.harness"], cwd=root, capture_output=True,
    )
    head = subprocess.run(["git", "rev-parse", "--verify", "--quiet", "HEAD"], cwd=root, capture_output=True)
    if status.returncode or head.returncode not in {0, 1}:
        fail("cannot determine delivery fingerprint from Git working tree")
    paths.update(os.fsdecode(item[3:]) for item in status.stdout.split(b"\0") if item)
    paths.update((record, task_path.relative_to(root).as_posix(),
                  task_path.with_name("proposal.md").relative_to(root).as_posix()))
    entries = []
    for name in sorted(paths):
        safe_root_relative(root, name, "review input")
        source = root / name
        if source.is_symlink():
            entries.append((name, "link", os.readlink(source)))
        elif source.is_file():
            entries.append((name, source.stat().st_mode, content_digest(source)))
        elif source.is_dir():
            fail(f"review input requires a file-level fingerprint: {name}")
        else:
            entries.append((name, "missing"))
    binding = [head.stdout.decode().strip(), content_digest(manifest), entries]
    return hashlib.sha256(json.dumps(binding).encode()).hexdigest()


def check_report(path: Path, root: Path) -> None:
    try:
        path.relative_to(root)
    except ValueError:
        fail(f"completion report resolves outside repository: {path}")
    text = read_text(path)
    discovery_heading = re.search(
        r"(?m)^##\s+Independent Defect Discovery\s*$", text
    )
    conclusion_heading = re.search(r"(?m)^##\s+Conclusion\s*$", text)
    if not discovery_heading or not conclusion_heading:
        fail(
            f"{path} requires Independent Defect Discovery and Conclusion sections"
        )
    if discovery_heading.start() > conclusion_heading.start():
        fail(f"{path} must complete independent defect discovery before conclusion")
    scope = section_body(text, "Object and Scope", path)
    manifest_value = bullet(scope, "Task manifest", path)
    if manifest_value != "task.yaml":
        fail(f"{path} Task manifest must be task.yaml")
    task_path = path.parent / manifest_value
    try:
        task = parse_task_manifest(task_path)
    except TaskManifestError as error:
        fail(str(error))
    tier = str(task.get("workflow_tier") or "")
    if tier != "standard":
        fail(f"{path} applies only to confirmed standard tasks")
    if bullet(scope, "Workflow tier", path).lower() != tier:
        fail(f"{path} Workflow tier does not match task.yaml: {tier}")
    report_value = task.get("completion_report") or "completion-report.md"
    if report_value != "completion-report.md":
        fail(f"{task_path} completion_report must be completion-report.md")
    expected = task_path.parent / str(report_value)
    if path.resolve() != expected.resolve() or path.name != "completion-report.md":
        fail(f"completion report must use canonical task-packet path: {expected}")
    proposal = task_path.parent / "proposal.md"
    if not proposal.is_file():
        fail(f"completion report requires proposal: {proposal}")
    proposal_text = read_text(proposal)
    if not re.search(r"(?m)^status:\s*approved\s*$", proposal_text):
        fail(f"completion report requires approved proposal: {proposal}")
    if not re.search(
        rf"(?mi)^\s*-\s*Final tier:\s*{re.escape(tier)}\s*$",
        proposal_text,
    ):
        fail(f"proposal final tier does not match task.yaml: {proposal}")
    expected_ids = {
        str(change.get("id"))
        for change in task.get("changes", [])
        if isinstance(change, dict) and change.get("id")
    }
    if not expected_ids:
        fail(f"{task_path} requires at least one change_id for lightweight acceptance")
    proposal_items = table_rows(proposal_text, "Proposal Items", proposal)
    require_columns(
        proposal,
        "Proposal Items",
        proposal_items,
        ("proposal_id", "change_id", "requirement", "success_evidence"),
    )
    proposal_ids = {row["change_id"] for row in proposal_items}
    if proposal_ids != expected_ids:
        fail(f"{proposal} Proposal Items change_id coverage must exactly match task.yaml")

    change_record = bullet(scope, "Change record", path, allow_not_applicable=True)
    expected_record = validate_change_record(root, task_path, task)
    if change_record != expected_record:
        fail(f"{path} Change record must bind {expected_record}")

    delivery = section_body(text, "Delivery Summary", path)
    bullet(delivery, "Outcome", path)
    bullet(delivery, "Handoff", path)

    consistency = table_rows(text, "Proposal Consistency", path)
    columns = ("change_id", "requirement_or_boundary", "proposal_source", "delivery_evidence", "finding", "status")
    require_columns(path, "Proposal Consistency", consistency, columns)
    actual_ids = {row["change_id"] for row in consistency}
    if actual_ids != expected_ids:
        fail(f"{path} Proposal Consistency change_id coverage must exactly match task.yaml")
    if any("proposal.md" not in row["proposal_source"] for row in consistency):
        fail(f"{path} every Proposal Consistency row must cite proposal.md")
    for index, row in enumerate(consistency, start=1):
        if row["status"].lower() not in REVIEW_STATUSES:
            fail(f"{path} ## Proposal Consistency row {index} has invalid status: {row['status']}")

    discovery = table_rows(text, "Independent Defect Discovery", path)
    require_columns(
        path,
        "Independent Defect Discovery",
        discovery,
        (
            "category",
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
            fail(f"{path} Independent Defect Discovery repeats category: {category}")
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
        for column in (
            "evidence_inspected",
            "adversarial_check",
            "finding_or_not_applicable_reason",
        ):
            if not concrete(row[column]):
                fail(
                    f"{path} Independent Defect Discovery row {index} needs "
                    f"concrete {column.replace('_', ' ')}"
                )
        if status == "not-applicable" and len(
            re.sub(r"\s+", " ", row["finding_or_not_applicable_reason"].strip())
        ) < 24:
            fail(
                f"{path} Independent Defect Discovery row {index} needs a "
                "task-specific not-applicable reason"
            )
        if status == "not-applicable" and category in ALWAYS_APPLICABLE_CATEGORIES:
            fail(f"{path} category {category} cannot be not-applicable")
    missing_categories = sorted(
        REQUIRED_DISCOVERY_CATEGORIES - set(rows_by_category)
    )
    if missing_categories:
        fail(
            f"{path} Independent Defect Discovery missing categories: "
            + ", ".join(missing_categories)
        )

    verification = section_body(text, "Verification", path)
    # validate_change_record already requires passing verification. Legacy reports
    # with inline results must still agree with that evidence.
    verified = verification.strip() == "- Source: change record"
    if not verified:
        check = bullet(verification, "Targeted check", path)
        result = bullet(verification, "Result", path)
        exception = bullet(verification, "Exception reason", path, allow_not_applicable=True)
        verified = check.lower() != "not-run" and result.lower() in {"pass", "passed", "success", "succeeded"}
        if (check.lower() == "not-run" or result.lower() == "not-run") and not non_empty(exception):
            fail(f"{path} not-run verification requires a concrete Exception reason")

    findings = table_rows(text, "Findings", path)
    require_columns(
        path,
        "Findings",
        findings,
        ("id", "severity", "evidence", "problem", "blocking"),
        allow_none=("severity",),
    )
    if any(row["blocking"].lower() not in {"yes", "no"} for row in findings):
        fail(f"{path} Findings blocking values must be yes or no")

    conclusion = section_body(text, "Conclusion", path)
    result_value = bullet(conclusion, "Accepted / rejected / needs changes", path).lower()
    if result_value not in RESULTS:
        fail(f"{path} has unsupported conclusion: {result_value}")
    bullet(conclusion, "Reason", path)
    if result_value == "accepted":
        if not verified:
            fail(f"{path} accepted conclusion requires completed passing targeted verification")
        if any(row["status"].lower() != "pass" for row in consistency):
            fail(f"{path} accepted conclusion has failing proposal consistency")
        if any(row["status"].lower() == "fail" for row in discovery):
            fail(f"{path} accepted conclusion has failing defect-discovery category")
        if any(row["blocking"].lower() == "yes" for row in findings):
            fail(f"{path} accepted conclusion contains blocking findings")
        if any(row["severity"].lower() != "none" for row in findings):
            fail(f"{path} accepted conclusion contains an unresolved defect")
        fingerprint = bullet(scope, "Delivery fingerprint", path)
        if fingerprint != delivery_fingerprint(root, task_path, task, change_record):
            fail("delivery fingerprint changed since review; verify and independently review the current delivery again")
        try:
            validate_change_review(consistency, path)
        except TaskManifestError as error:
            fail(str(error))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("report")
    parser.add_argument("--root", default=".")
    parser.add_argument("--review", action="store_true", help="print the delivery fingerprint before review")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    report = Path(args.report)
    if not report.is_absolute():
        report = root / report
    if args.review:
        task_path = report.resolve().parent / "task.yaml"
        try:
            task = parse_task_manifest(task_path)
            record = validate_change_record(root, task_path, task)
            fingerprint = delivery_fingerprint(root, task_path, task, record)
        except (TaskManifestError, OSError, KeyError) as error:
            fail(str(error))
        print(f"Delivery fingerprint: {fingerprint}")
        return 0
    check_report(report.resolve(), root)
    print("completion-report-check: passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
