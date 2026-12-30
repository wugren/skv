#!/usr/bin/env python3
"""Validate durable high-risk stage-completion receipts.

`acceptance-report-check.py` owns only the acceptance document.  This checker
owns the separate invariant that every required high-risk stage completed in
order. Stage receipts are written by `task-transition.py` after checks pass.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import uuid
from pathlib import Path

from task_manifest import (
    TaskManifestError,
    concrete_review_evidence,
    content_digest,
    read_json,
    read_only_validation,
    read_text as shared_read_text,
    design_input_paths,
    parse_task_manifest,
    test_run_directory,
    proposal_test_design,
    sibling_checker,
    missing_testplan_exception,
)


STAGES = ("proposal", "design", "implementation", "testing", "acceptance")
STATE_FIELDS = {"schema_version", "task_manifest", "stages"}
TASK_BINDING_SCHEMA = 6


def fail(message: str) -> None:
    print(f"lifecycle-check: {message}", file=sys.stderr)
    raise SystemExit(1)


def safe_repo_path(root: Path, value: str, label: str) -> Path:
    relative = Path(value)
    if relative.is_absolute() or ".." in relative.parts:
        fail(f"unsafe {label}: {value}")
    resolved = (root / relative).resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError:
        fail(f"{label} resolves outside repository: {value}")
    return resolved


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    try:
        return content_digest(path)
    except OSError as error:
        fail(f"cannot read receipt input {path}: {error}")


def task_binding_payload(
    task: dict[str, object], stage: str = "design"
) -> dict[str, object]:
    """Return receipt-bound identity and policy, excluding runtime evidence paths."""
    fields = (
        "schema_version", "workflow_tier", "version", "packet_module", "task_name",
        "proposal", "design", "testing",
        "testplan", "acceptance_report", "risk_profile",
        "completion_report", "change_record", "lifecycle_state",
        "testplan_exception",
        "delivery_dependencies",
    )
    payload = {field: task.get(field) for field in fields}
    if task.get("test_only"):
        payload["test_only"] = True
    changes = task.get("changes")
    if not isinstance(changes, list):
        fail("task binding requires canonical changes")
    payload["changes"] = [
        {
            "id": change.get("id"),
            "target_module": change.get("target_module"),
            **({"scope_paths": change.get("scope_paths")} if stage != "proposal" else {}),
        }
        for change in changes
        if isinstance(change, dict)
    ]
    return payload


def task_binding(task: dict[str, object], stage: str = "design") -> str:
    """Hash stable identity and frozen policy while excluding stage/evidence paths."""
    encoded = json.dumps(
        task_binding_payload(task, stage),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return sha256_bytes(encoded)


def validate_task(task_path: Path) -> dict[str, object]:
    try:
        task = parse_task_manifest(task_path)
    except TaskManifestError as error:
        fail(str(error))
    if task.get("workflow_tier") != "high-risk":
        fail(f"{task_path} lifecycle receipts apply only to workflow_tier: high-risk")
    if task.get("stage") not in STAGES:
        fail(f"{task_path} has invalid or missing stage")
    return task


def risk_obligations(task_path: Path) -> dict[str, list[str]]:
    return sibling_checker("risk-profile-check").required_cases(
        task_path.with_name("risk-profile.yaml"),
    )


def testing_required(task_path: Path, task: dict[str, object]) -> bool:
    if risk_obligations(task_path):
        return True
    try:
        return bool(proposal_test_design(task_path.parent / str(task.get("proposal") or "proposal.md")))
    except (TaskManifestError, OSError) as error:
        fail(str(error))


def required_stages(task_path: Path, task: dict[str, object], stages=STAGES) -> tuple[str, ...]:
    if "testing" not in stages or testing_required(task_path, task):
        return tuple(stages)
    return tuple(stage for stage in stages if stage != "testing")


def state_path(task_path: Path, task: dict[str, object]) -> Path:
    value = task.get("lifecycle_state") or "lifecycle.json"
    if value != "lifecycle.json":
        fail("lifecycle_state must use canonical task-packet path lifecycle.json")
    return task_path.parent / str(value)


def checked_implementation_paths(value: object) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(path, str) and path for path in value):
        fail("implementation receipt lacks valid implementation paths; return to implementation")
    return value


def load_state(task_path: Path, task: dict[str, object], *, required: bool) -> dict[str, object]:
    path = state_path(task_path, task)
    if not path.is_file():
        if required:
            fail(f"missing lifecycle state: {path}")
        return {"schema_version": 1, "task_manifest": "task.yaml", "stages": {}}
    try:
        state = read_json(path)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        fail(f"invalid lifecycle state {path}: {error}")
    optional = {"review", "stage_owners", "prior_implementation_paths"}
    if not isinstance(state, dict) or set(state) - optional != STATE_FIELDS:
        fail(f"{path} requires schema_version, task_manifest, stages and supported optional fields")
    if "prior_implementation_paths" in state:
        checked_implementation_paths(state["prior_implementation_paths"])
    if state.get("schema_version") != 1 or state.get("task_manifest") != "task.yaml":
        fail(f"{path} has invalid schema_version or task_manifest binding")
    stages = state.get("stages")
    if not isinstance(stages, dict) or any(stage not in STAGES for stage in stages):
        fail(f"{path} stages must be an object containing only canonical stage names")
    if "review" in state:
        review = state["review"]
        if (not isinstance(review, dict) or not isinstance(review.get("passes"), list)
                or not all(isinstance(row, dict) for row in review["passes"])):
            fail(f"{path} has invalid independent review state")
    return state


def review_digest(data: object) -> str:
    return sha256_bytes(json.dumps(data, sort_keys=True, ensure_ascii=False).encode("utf-8"))


def retire_review(state: dict) -> None:
    state.pop("review", None)
    state.pop("stage_owners", None)  # Legacy assignment metadata.


def review_submitted(passes: list[dict]) -> bool:
    # A legacy primary alone still needs an independent review on resumption.
    return bool(passes) and passes[-1].get("round") != "primary"


def review_challenge(state: dict, task: dict, *, final: bool = False, submitting: bool = False) -> str:
    """Bind the review to the current delivery and attempt."""
    review = state.get("review", {})
    prior = {name: row for name, row in state["stages"].items() if name != "acceptance"}
    nonce = review.get("nonce")
    if not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{32}", nonce):
        fail("missing independent review session; run task-transition.py begin-review")
    inputs = [task_binding(task), prior]
    # Existing review bindings include the old exclusion list in their digest.
    if "excluded" in review:
        inputs.append(review["excluded"])
    if review.get("inputs") != review_digest([*inputs, nonce]):
        fail("independent review is stale for these stage receipts")
    passes = review["passes"]
    # Preserve existing two-round bindings and resume unfinished legacy sessions.
    rounds = [row.get("round") for row in passes]
    if rounds not in ([], [None], ["primary"], ["primary", "fresh"], ["primary", None]):
        fail("unexpected extra or out-of-order independent review")
    token = review["inputs"]
    evidence = set()
    for row in passes:
        if row.get("challenge") != token:
            fail("stale independent review challenge")
        value = row.get("evidence")
        normalized = concrete_review_evidence(value) if isinstance(value, str) else ""
        if not normalized or (row.get("round") == "fresh" and normalized in evidence):
            fail("independent review requires concrete evidence")
        evidence.add(normalized)
        if submitting and row is passes[-1] and row.get("result") == "block":
            return "blocked"
        if row.get("result") != "pass":
            fail("blocking independent review; return to the owning stage")
        token = review_digest(row)
    if final and not review_submitted(passes):
        fail("accepted delivery requires a passing independent review")
    return token


def begin_review(root: Path, task_path: Path, task: dict) -> tuple[str, str]:
    if task["stage"] != "acceptance":
        fail("begin-review requires the acceptance stage")
    verify_receipts(root, task_path, task, STAGES[:-1])
    state = load_state(task_path, task, required=True)
    previous = state.get("review", {})
    if previous.get("nonce"):
        # Recovery after a lost handoff must never reset a block or discard a pass.
        token = review_challenge(state, task)
        label = "Review binding" if review_submitted(previous["passes"]) else "Review challenge"
        return label, token
    state.pop("stage_owners", None)
    nonce = uuid.uuid4().hex
    stages = state["stages"]
    stages.pop("acceptance", None)
    state["review"] = {
        "nonce": nonce, "passes": [],
        "inputs": review_digest([task_binding(task), stages, nonce]),
    }
    write_state(state_path(task_path, task), state)
    return "Review challenge", state["review"]["inputs"]


def submit_review(task_path: Path, task: dict, challenge: str,
                  result: str, evidence: str) -> str:
    if task["stage"] != "acceptance":
        fail("review requires the acceptance stage")
    state = load_state(task_path, task, required=True)
    if review_challenge(state, task) != challenge:
        fail("stale independent review challenge")
    passes = state["review"]["passes"]
    if review_submitted(passes):
        fail("independent review already submitted")
    passes.append({"challenge": challenge, "evidence": evidence, "result": result})
    token = review_challenge(state, task, submitting=True)
    write_state(state_path(task_path, task), state)
    return token


def verify_review(task_path: Path, task: dict, text: str) -> str:
    state = load_state(task_path, task, required=True)
    token = review_challenge(state, task, final=True)
    if re.findall(r"(?m)^- Review binding:[ \t]*(.*)$", text) != [token]:
        fail("accepted report needs the current independent Review binding")
    return token


def artifact_inputs(
    root: Path, task_path: Path, task: dict[str, object], stage: str, *,
    design_sources: dict[tuple[Path, Path], list[Path]] | None = None,
) -> list[Path]:
    fields: dict[str, tuple[str, ...]] = {
        "proposal": ("proposal",),
        "design": ("design", "risk_profile"),
        "implementation": (),
        "testing": ("testing", "testplan"),
        "acceptance": ("acceptance_report",),
    }
    result: list[Path] = []
    exception = testing_exception(root, task_path, task) if stage == "testing" else None
    if exception is not None:
        result.append(exception)
    for field in fields[stage]:
        value = task.get(field)
        if field == "testing" and value in {None, ""}:
            value = "testing.md"
        if field == "testplan" and exception is not None:
            continue
        if value in {None, ""}:
            fail(f"stage {stage} requires task field {field}")
        relative = Path(str(value))
        if relative.is_absolute() or ".." in relative.parts or str(value).startswith(".harness/"):
            fail(f"stage artifact {field} must be a safe task-packet path")
        path = (task_path.parent / relative).resolve()
        try:
            path.relative_to(root.resolve())
        except ValueError:
            fail(f"stage artifact {field} resolves outside repository: {path}")
        if not path.is_file():
            if field == "testing" and not path.exists() and exception is None:
                continue
            fail(f"stage {stage} completion input is missing: {path}")
        if field == "design":
            try:
                result.extend(design_input_paths(root, path, cache=design_sources))
            except TaskManifestError as error:
                fail(str(error))
        else:
            result.append(path)
    return result


def testing_exception(root: Path, task_path: Path, task: dict[str, object]) -> Path | None:
    plan = task_path.parent / str(task.get("testplan") or "testplan.yaml")
    if plan.exists():
        return None
    if risk_obligations(task_path):
        fail("required_checks cannot use a missing-plan exception; provide a runnable testplan.yaml")
    try:
        return missing_testplan_exception(root, task)
    except (TaskManifestError, OSError) as error:
        fail(str(error))


def implementation_paths(root: Path, task: dict[str, object], prior: list[str] | None = None) -> list[str]:
    """Capture literal baseline output before later stages reuse the manifests."""
    full = task.get("changed_paths_file")
    if not full:
        fail("implementation receipt requires changed_paths_file")
    manifests = {full}
    # In multi-target packets the top-level file can itself be a partition.
    manifests.update(change["changed_paths_file"] for change in task["changes"]
                     if change.get("changed_paths_file"))
    changed = set(prior or [])
    for value in manifests:
        manifest = safe_repo_path(root, value, "changed_paths_file")
        if not manifest.is_relative_to(root / ".harness/evidence") or manifest.suffix != ".paths":
            fail(f"invalid implementation changed_paths_file: {value}")
        try:
            changed.update(path for path in shared_read_text(manifest).splitlines() if path)
        except (OSError, UnicodeError) as error:
            fail(f"cannot read implementation changed_paths_file {value}: {error}")
    return sorted(changed)


def delivery_snapshot(root: Path, task: dict[str, object], changed_paths: list[str] | None = None) -> dict[str, str]:
    """Bind task delivery/dependencies, including dirty and nested submodules."""
    scope = sibling_checker("stage-scope-check")
    actual = set(implementation_paths(root, task) if changed_paths is None else changed_paths)
    # Git reports a changed submodule as a single directory entry.
    changed_dirs = tuple(name + "/" for name in actual
                         if safe_repo_path(root, name, "implementation path").is_dir())
    paths = [path for change in task.get("changes", []) for path in change.get("scope_paths", [])]
    dependencies = task.get("delivery_dependencies", [])
    if not isinstance(dependencies, list) or not all(isinstance(path, str) and path for path in dependencies):
        fail("delivery_dependencies must be a list of repository-relative paths or patterns")
    paths += dependencies
    for path in paths:
        safe_repo_path(root, path, "delivery snapshot path")
    names: set[str] = set()
    snapshot: dict[str, str] = {}

    def relevant_submodule(name: str) -> bool:
        if name in actual or name.startswith(changed_dirs) or any(path.startswith(name + "/") for path in actual):
            return True
        if scope.in_scope_paths(name, paths):
            return True
        for path in paths:
            # A glob may select descendants without matching the gitlink itself.
            # Its literal directory prefix is sufficient to prune unrelated trees.
            prefix = re.split(r"[*?\[]", path, maxsplit=1)[0]
            if prefix.startswith(name + "/"):
                return True
            if prefix != path:
                parent = prefix.rpartition("/")[0]
                if not parent or name == parent or name.startswith(parent + "/"):
                    return True
        return False

    def collect(repository: Path) -> bool:
        result = subprocess.run(["git", "ls-files", "--stage", "-z"], cwd=repository, capture_output=True)
        if result.returncode != 0:
            return False
        untracked = subprocess.run(["git", "ls-files", "-z", "--others", "--exclude-standard"],
                                   cwd=repository, capture_output=True)
        if untracked.returncode != 0:
            fail(f"cannot enumerate delivery inputs in {repository}")
        prefix = repository.relative_to(root)
        for entry in result.stdout.split(b"\0"):
            if not entry:
                continue
            metadata, raw_name = entry.split(b"\t", 1)
            mode, revision, _ = metadata.split()
            relative = prefix / os.fsdecode(raw_name)
            name = relative.as_posix()
            if mode == b"160000":
                if not relevant_submodule(name):
                    continue
                child = root / relative
                initialized = (child / ".git").exists()
                head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=child, capture_output=True) if initialized else None
                snapshot[name] = sha256_bytes(revision + b":" + (head.stdout.strip() if head and head.returncode == 0 else b"uninitialized"))
                if initialized and not collect(child):
                    fail(f"cannot enumerate delivery submodule: {name}")
            else:
                names.add(name)
        names.update((prefix / os.fsdecode(name)).as_posix() for name in untracked.stdout.split(b"\0") if name)
        return True

    result = collect(root)
    if not result:
        # Non-Git bootstrap fixtures still need content and membership binding.
        names = set()
        for directory, dirs, files in os.walk(root):
            dirs[:] = [name for name in dirs if name not in {".git", ".harness", ".venv", "__pycache__", "target"}]
            names.update((Path(directory) / name).relative_to(root).as_posix() for name in files)
    # Keep exact paths separate from globs, including deletions and filenames
    # containing pattern characters. A restored file must invalidate the receipt.
    names.update(actual)
    for name in sorted(names):
        if name not in actual:
            if set(Path(name).parts) & {".git", ".harness", ".venv", "__pycache__", "target"}:
                continue
            if not name.startswith(changed_dirs) and not scope.in_scope_paths(name, paths):
                continue
        # A test-only delivery binds its tests as well as scoped production inputs.
        delivered_test = task.get("test_only") and (scope.is_test_artifact(name) or scope.is_unified_test_entrypoint(name))
        if not delivered_test and not scope.allowed_for_stage(
            name, "implementation", str(task.get("version")), str(task.get("packet_module")), str(task.get("task_name"))
        ):
            continue
        path = root / name
        if path.is_symlink():
            snapshot[name] = sha256_bytes(os.fsencode(os.readlink(path)))
        elif path.is_file():
            if path.suffix == ".rs" and not task.get("test_only"):
                projection, _ = scope.rust_production_projection(shared_read_text(path))
                snapshot[name] = sha256_bytes(projection.encode("utf-8"))
            else:
                snapshot[name] = sha256_file(path)
    return snapshot


def successful_test_run(
    artifact: object, task_scope: str, expected_testplan: str, change_ids: set[str]
) -> bool:
    if not isinstance(artifact, dict) or artifact.get("schema") != 1:
        return False
    if artifact.get("requested_module") != task_scope or artifact.get("requested_level") != "all":
        return False
    if artifact.get("exit_code") != 0:
        return False
    testplans = artifact.get("testplans")
    artifact_changes = artifact.get("change_ids")
    steps = artifact.get("steps")
    if not isinstance(testplans, list) or expected_testplan not in testplans:
        return False
    if (
        not isinstance(artifact_changes, list)
        or not all(isinstance(item, str) for item in artifact_changes)
        or not change_ids <= set(artifact_changes)
    ):
        return False
    if not isinstance(steps, list):
        return False
    if steps:
        return all(
            isinstance(step, dict)
            and step.get("exit_code") == 0
            and isinstance(step.get("command"), list)
            and bool(step.get("command"))
            and isinstance(step.get("sources"), list)
            and bool(step.get("sources"))
            for step in steps
        )
    non_executed = artifact.get("non_executed_levels")
    return (
        isinstance(non_executed, list)
        and len(non_executed) == 3
        and {item.get("level") for item in non_executed if isinstance(item, dict)}
        == {"unit", "dv", "integration"}
        and all(
            isinstance(item, dict)
            and item.get("mode") in {"manual", "disabled"}
            and bool(str(item.get("reason") or "").strip())
            for item in non_executed
        )
    )


@read_only_validation
def latest_test_artifact(
    root: Path, task_path: Path, task: dict[str, object], *,
    documentation_updates: list[dict[str, str]] | None = None,
    design_sources: dict[tuple[Path, Path], list[Path]] | None = None,
) -> Path:
    if design_sources is None:
        design_sources = {}
    testplan = task_path.parent / str(task.get("testplan") or "testplan.yaml")
    expected = testplan.relative_to(root).as_posix()
    scope = f"{task['packet_module']}/{task['task_name']}"
    change_ids = {
        str(change["id"])
        for change in task.get("changes", [])
        if isinstance(change, dict) and change.get("id")
    }
    matches: list[tuple[datetime.datetime, Path, dict[str, object]]] = []
    artifact_root = test_run_directory(root, scope, [expected])
    if not artifact_root.is_dir():
        # Preserve old receipts until the first run in the new partition.
        # Once it exists, only this task's records need to be examined.
        artifact_root = root / ".harness" / "test-results" / "test-runs"
    for path in artifact_root.glob("*.json") if artifact_root.is_dir() else ():
        try:
            artifact = read_json(path)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if not isinstance(artifact, dict):
            continue
        if artifact.get("requested_module") != scope or artifact.get("requested_level") not in {"all", "unit", "dv", "integration"}:
            continue
        if expected not in (artifact.get("testplans") or []):
            continue
        try:
            started = datetime.datetime.fromisoformat(str(artifact.get("started_at")))
            if started.tzinfo is None:
                raise ValueError("missing timezone")
        except ValueError:
            # Old artifacts remain historical evidence. Let a fresh run supersede
            # them, but never accept one as current evidence without fingerprints.
            started = datetime.datetime.fromtimestamp(path.stat().st_mtime, datetime.timezone.utc)
        matches.append((started, path, artifact))
    complete_runs = [match for match in matches if match[2].get("requested_level") == "all"]
    if not complete_runs:
        fail(f"testing completion requires a successful task test-run artifact for {scope} all")
    latest = max(complete_runs, key=lambda match: (match[0], match[1].name))
    started, path, artifact = latest
    for later_start, later_path, later in matches:
        if (later_start, later_path.name) > (started, path.name) and (
            later.get("exit_code") != 0 or later.get("inputs_unchanged") is not True
        ):
            fail(f"newer task test-run failed or had unstable inputs; rerun all: {later_path}")
    if not successful_test_run(artifact, scope, expected, change_ids):
        fail(f"latest task test-run did not succeed: {path}")
    required = risk_obligations(task_path)
    if required:
        verify_risk_run(root, testplan, scope, change_ids, required, artifact["steps"])
    if documentation_updates is None:
        state = load_state(task_path, task, required=False)
        receipt = state["stages"].get("testing", {})
        documentation_updates = (
            receipt.get("documentation_updates", [])
            if receipt.get("test_run") == path.relative_to(root).as_posix() else []
        )
    design_path = task_path.parent / str(task.get("design") or "design.md")
    try:
        allowed = {
            source.relative_to(root).as_posix()
            for source in design_input_paths(root, design_path, cache=design_sources)
        }
    except TaskManifestError as error:
        fail(str(error))
    if not isinstance(documentation_updates, list) or any(
        not isinstance(update, dict) or update.get("path") not in allowed
        or not str(update.get("reason") or "").strip()
        or not str(update.get("review_evidence") or "").strip()
        for update in documentation_updates
    ):
        fail("invalid documentation-only test-input updates")
    validate_test_inputs(
        root, artifact, documentation_updates=documentation_updates, design_sources=design_sources,
    )
    return path


def verify_risk_run(
    root: Path, plan: Path, scope: str, changes: set[str],
    required: dict[str, list[str]], steps: list[dict[str, object]],
) -> None:
    """Trace required cases through enabled coverage to actual successful registrations."""
    coverage = sibling_checker("testing-coverage-check")
    coverage.check_proposal_test_bindings(plan.parent)
    coverage.check_coverage(plan.parent, changes)
    _, rows = coverage.coverage_rows(plan.parent)
    cases = {row["id"]: row for row in rows}
    runner = sibling_checker("test-run")
    expected = runner.deduplicated_execution_plan(root, [scope], "all", {scope: plan})
    # A single argv may implement several cases. Preserve every source in that command.
    actual = [{"command": step["command"], "sources": step["sources"]} for step in steps]
    if not expected or actual != expected or any(
        step.get("timed_out") or step.get("cancelled") for step in steps
    ):
        fail("required_checks need the complete successful all run with matching commands and step sources")
    executed = {(source["level"], source["step_id"]) for step in actual for source in step["sources"]
                if source["kind"] == "task-testplan"}
    for risk, ids in required.items():
        for case_id in ids:
            row = cases[case_id]
            if row["status"] != "covered" or (row["level"], row.get("step_id")) not in executed:
                fail(f"required_checks missing executed case {case_id} for {risk}")


@read_only_validation
def validate_test_inputs(
    root: Path, artifact: dict[str, object], *,
    documentation_updates: list[dict[str, str]] | None = None,
    design_sources: dict[tuple[Path, Path], list[Path]] | None = None,
) -> None:
    snapshot = artifact.get("input_snapshot")
    if not isinstance(snapshot, dict) or snapshot.get("schema") != 1 or artifact.get("inputs_unchanged") is not True:
        fail("task test-run lacks stable input fingerprints; rerun tests")
    runner = sibling_checker("test-run")
    testplans = artifact.get("testplans")
    if not isinstance(testplans, list) or not all(isinstance(path, str) for path in testplans):
        fail("task test-run has invalid testplan bindings")
    for path in testplans:
        safe_repo_path(root, path, "test-run testplan")
    try:
        current = runner.run_input_snapshot(root, testplans, design_sources=design_sources)
    except (OSError, SystemExit, TaskManifestError):
        fail("task test-run inputs are missing or stale; rerun tests")
    # Keep the original run immutable. Only reviewed explanatory design edits
    # can bridge governing-document hashes; runtime/test/build inputs stay exact.
    adjusted = json.loads(json.dumps(snapshot))
    for update in documentation_updates or []:
        path = update["path"]
        for field in ("governing_inputs", "files"):
            values = adjusted.get(field, {})
            if path in values:
                if values[path] != update.get("before"):
                    fail("documentation update does not match original test-input chain")
                values[path] = update.get("after")
    if adjusted != current:
        fail("task test-run inputs changed since execution; rerun tests")


@read_only_validation
def receipt_payload(
    root: Path, task_path: Path, task: dict[str, object], stage: str, *,
    prior_implementation_paths: list[str] | None = None,
) -> dict[str, object]:
    inputs = {
        path.relative_to(root).as_posix(): sha256_file(path)
        for path in artifact_inputs(root, task_path, task, stage)
    }
    payload: dict[str, object] = {
        "status": "complete",
        "task_binding_schema": TASK_BINDING_SCHEMA,
        "task_binding_sha256": task_binding(task, stage),
        "inputs": inputs,
    }
    if stage == "acceptance":
        report = task_path.parent / str(task.get("acceptance_report") or "acceptance-report.md")
        text = shared_read_text(report)
        verify_documentation_acceptance(task_path, task, text)
        payload["review_binding"] = verify_review(task_path, task, text)
    if stage == "proposal":
        payload["risk_obligations"] = risk_obligations(task_path)
    if stage == "design":
        risk_obligations(task_path)
    if stage == "testing":
        if testing_exception(root, task_path, task) is None:
            artifact = latest_test_artifact(root, task_path, task)
            payload["test_run"] = artifact.relative_to(root).as_posix()
            payload["test_run_sha256"] = sha256_file(artifact)
    if stage == "implementation":
        changed = implementation_paths(root, task, prior_implementation_paths)
        payload["implementation_paths"] = changed
        payload["delivery_snapshot"] = delivery_snapshot(root, task, changed)
    return payload


def write_state(path: Path, state: dict[str, object]) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(state, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


def record_stage(
    root: Path, task_path: Path, task: dict[str, object], stage: str, *,
    payload: dict[str, object] | None = None,
) -> None:
    """Record fresh evidence, or reuse a payload validated in this transition."""
    if task.get("stage") != stage:
        fail(f"cannot record {stage} while task.yaml stage is {task.get('stage')}")
    state = load_state(task_path, task, required=False)
    stages = state["stages"]
    assert isinstance(stages, dict)
    index = STAGES.index(stage)
    missing = [name for name in required_stages(task_path, task, STAGES[:index]) if name not in stages]
    if missing:
        fail(f"cannot record {stage} before prior stages: {', '.join(missing)}")
    if payload is None:
        prior = state.pop("prior_implementation_paths", None) if stage == "implementation" else None
        payload = receipt_payload(root, task_path, task, stage, prior_implementation_paths=prior)
    stages[stage] = payload
    for later in STAGES[index + 1 :]:
        stages.pop(later, None)
    write_state(state_path(task_path, task), state)


def clear_from(task_path: Path, task: dict[str, object], stage: str) -> None:
    state = load_state(task_path, task, required=False)
    stages = state["stages"]
    assert isinstance(stages, dict)
    for name in STAGES[STAGES.index(stage) :]:
        removed = stages.pop(name, None)
        # A return resets the baseline. Carry paths forward, never old hashes.
        if name == "implementation" and isinstance(removed, dict) and removed.get("implementation_paths"):
            state["prior_implementation_paths"] = checked_implementation_paths(removed["implementation_paths"])
    retire_review(state)
    write_state(state_path(task_path, task), state)


@read_only_validation
def verify_receipts(root: Path, task_path: Path, task: dict[str, object], required: tuple[str, ...]) -> None:
    if not required:
        return
    state = load_state(task_path, task, required=True)
    stages = state["stages"]
    assert isinstance(stages, dict)
    design_sources: dict[tuple[Path, Path], list[Path]] = {}
    for stage in required_stages(task_path, task, required):
        receipt = stages.get(stage)
        if not isinstance(receipt, dict) or receipt.get("status") != "complete":
            fail(f"high-risk stage has no completion receipt: {stage}")
        receipt_schema = receipt.get("task_binding_schema")
        receipt_binding = receipt.get("task_binding_sha256")
        if receipt_schema != TASK_BINDING_SCHEMA:
            fail(
                f"high-risk stage receipt uses a legacy task binding: {stage}; "
                "rerun the owning stage to record current completion evidence"
            )
        if receipt_binding != task_binding(task, stage):
            fail(f"high-risk stage receipt has stale task binding: {stage}")
        verify_receipt_evidence(root, task_path, task, stage, receipt, design_sources=design_sources)


@read_only_validation
def expected_receipt_inputs(
    root: Path, task_path: Path, task: dict[str, object], stage: str, *,
    design_sources: dict[tuple[Path, Path], list[Path]] | None = None,
) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): sha256_file(path)
        for path in artifact_inputs(root, task_path, task, stage, design_sources=design_sources)
    }


@read_only_validation
def verify_receipt_evidence(
    root: Path,
    task_path: Path,
    task: dict[str, object],
    stage: str,
    receipt: dict[str, object],
    *, design_sources: dict[tuple[Path, Path], list[Path]] | None = None,
) -> None:
    if receipt.get("inputs") != expected_receipt_inputs(root, task_path, task, stage, design_sources=design_sources):
        fail(f"high-risk stage receipt inputs are missing or stale: {stage}")
    if stage == "proposal":
        current = risk_obligations(task_path)
        bound = receipt.get("risk_obligations", {})
        if not isinstance(bound, dict) or current.keys() != bound.keys() or any(
            not isinstance(bound[key], list) or sorted(checks) != sorted(bound[key])
            for key, checks in current.items()
        ):
            fail("applicable risks or required_checks changed; return to proposal for confirmation")
    if stage == "acceptance":
        report = task_path.parent / str(task.get("acceptance_report") or "acceptance-report.md")
        verify_documentation_acceptance(task_path, task, shared_read_text(report))
        if receipt.get("review_binding") != verify_review(task_path, task, shared_read_text(report)):
            fail("acceptance receipt has a stale independent review binding")
    if stage == "implementation":
        changed = checked_implementation_paths(receipt.get("implementation_paths"))
        if receipt.get("delivery_snapshot") != delivery_snapshot(root, task, changed):
            fail("implementation delivery content changed since completion; return to implementation")
    if stage == "testing":
        if testing_exception(root, task_path, task) is not None:
            return
        value = receipt.get("test_run")
        digest = receipt.get("test_run_sha256")
        if not isinstance(value, str) or not isinstance(digest, str):
            fail("testing receipt is missing its task test-run binding")
        artifact = safe_repo_path(root, value, "testing receipt test_run")
        if not artifact.is_file() or sha256_file(artifact) != digest:
            fail("testing receipt task test-run artifact is missing or stale")
        latest = latest_test_artifact(root, task_path, task, design_sources=design_sources)
        if latest != artifact:
            fail("testing receipt is superseded by a newer task test-run; renew testing completion")


def verify_documentation_acceptance(task_path: Path, task: dict[str, object], text: str) -> None:
    """Require report evidence covering every recorded documentation amendment."""
    state = load_state(task_path, task, required=False)
    reviews = [review for name in ("design", "testing")
               for review in state["stages"].get(name, {}).get("documentation_reviews", [])]
    if not reviews:
        return
    section = re.search(r"(?m)^## Documentation Refresh Review\s*$", text)
    if section is None:
        fail("acceptance must cover pending documentation changes in ## Documentation Refresh Review")
    body = re.split(r"(?m)^##\s+", text[section.end():], maxsplit=1)[0]
    rows = [line.strip().strip("|").split("|") for line in body.splitlines()
            if line.lstrip().startswith("|")]
    if len(rows) < 3:
        fail("documentation refresh review requires review_id, document, evidence, status table")
    headers = [cell.strip().lower() for cell in rows[0]]
    if not {"review_id", "document", "evidence", "status"} <= set(headers):
        fail("documentation refresh review table has missing columns")
    entries = [dict(zip(headers, (cell.strip().strip("`") for cell in row))) for row in rows[2:]]
    for review in reviews:
        matches = [entry for entry in entries if entry.get("review_id") == review.get("id")]
        if len(matches) != 1:
            fail(f"acceptance has not reviewed documentation change: {review.get('id')} ({review['path']})")
        entry = matches[0]
        evidence = entry.get("evidence", "")
        if (entry.get("document") != review["path"] or entry.get("status") != "pass"
                or len(evidence) < 24 or re.search(r"<[^>]+>|\b(?:TODO|TBD|pending)\b", evidence, re.I)):
            fail(f"documentation change needs concrete passing acceptance evidence: {review['path']}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    parser.add_argument("--task", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--require-prior", choices=STAGES)
    mode.add_argument("--require-complete", action="store_true")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    task_path = Path(args.task)
    if not task_path.is_absolute():
        task_path = root / task_path
    task_path = task_path.resolve()
    try:
        task_path.relative_to(root)
    except ValueError:
        fail(f"task manifest resolves outside repository: {task_path}")
    task = validate_task(task_path)
    if args.require_prior:
        verify_receipts(root, task_path, task, STAGES[:STAGES.index(args.require_prior)])
    else:
        verify_receipts(root, task_path, task, STAGES)
    print("lifecycle-check: passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
