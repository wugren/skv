#!/usr/bin/env python3
"""Dependency-free parser for the canonical Harness task manifest subset.

All generated lifecycle checkers import this module so quoted scalars, null
values, inline lists, and change bindings have one interpretation.
"""

from __future__ import annotations

import ast
import contextlib
import contextvars
import copy
import functools
import hashlib
import importlib.util
import json
import re
import subprocess
from pathlib import Path
from urllib.parse import unquote, urlsplit


@functools.cache
def sibling_checker(name: str):
    """Load a bundled checker in either the source kit or a generated project."""
    path = Path(__file__).with_name(f"{name}.py")
    if not path.is_file():
        path = path.with_name(f"{name}.template.py")
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), path)
    if not path.is_file() or spec is None or spec.loader is None:
        raise TaskManifestError(f"missing required checker: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TaskManifestError(ValueError):
    pass


def uses_temporary_diagnostics(value: str) -> bool:
    """Recognize the reserved scratch directory in formal verification inputs."""
    normalized = re.sub(r"[\\/]+", "/", value).casefold()
    return bool(re.search(r"\.harness/diagnostics(?:/|$|[\s'\"])", normalized))


TEST_CASE_TYPES = {"normal", "boundary", "negative", "error", "compatibility", "lifecycle", "cross-module"}
TEST_ELEMENT_TYPES = {"parameter-domain", "state-transition", "failure-path", "error-handling", "invariant", "concurrency"}
PUBLIC_API_IMPACTS = {"none", "backward-compatible", "migration-required", "breaking"}
CONTRACT_ASSERTIONS = {
    "external-positive": "new-path-compiles",
    "external-negative": "old-path-rejected-for-removed-symbol",
    "removed-symbol-scan": "no-unallowlisted-old-symbol-references",
    "repository-compile-closure": "repository-consumers-compile",
    "documentation-examples": "documentation-examples-compile",
}
CONTRACT_KINDS = set(CONTRACT_ASSERTIONS)
MIGRATION_STATUSES = {"migrated", "allowed-negative-fixture", "allowed-compatibility-shim", "verified-none"}


def confirmed_proposal(task_path: Path, task: dict[str, object]) -> Path:
    """Require a settled tier and approved proposal before downstream execution."""
    tier = task.get("workflow_tier")
    if tier not in {"standard", "high-risk"}:
        raise TaskManifestError("task requires a confirmed workflow_tier: standard or high-risk")
    proposal = task_path.parent / "proposal.md"
    text = read_text(proposal)
    frontmatter = re.match(r"\A---\s*\n(.*?)\n---(?:\n|$)", text, re.S)
    statuses = re.findall(r"(?m)^status:[ \t]*(\S+)[ \t]*$", frontmatter[1]) if frontmatter else []
    if statuses != ["approved"]:
        raise TaskManifestError(f"proposal must be approved before task execution: {proposal}")
    prose = markdown_prose(text)
    tiers = re.findall(r"(?mi)^[ \t]*(?:-[ \t]*)?Final tier:[ \t]*(\S+)[ \t]*$", prose)
    if tiers != [tier]:
        raise TaskManifestError(f"proposal final tier does not match task.yaml: {proposal}")
    for value in re.findall(r"(?mi)^[ \t]*Unresolved questions?[ \t]*:(.*)$", prose):
        if value.strip().casefold().rstrip(".") not in {"none", "n/a", "0"}:
            raise TaskManifestError(
                f"proposal has an unresolved question in {proposal}. "
                "Record the user's answer under 'Resolved question' before approval."
            )
    return proposal


def proposal_test_design(path: Path) -> list[dict[str, object]]:
    """Read the case contract. A test-only delivery must actually run its cases."""
    cases = _read_proposal_cases(path)
    manifest = path.with_name("task.yaml")
    if manifest.is_file():
        task = parse_task_manifest(manifest)
        if task.get("test_only"):
            planned = {cid for case in cases if case["status"] == "planned" for cid in case["change_ids"]}
            if not planned or any(change["id"] not in planned for change in task["changes"]):
                raise TaskManifestError(f"{path} test_only requires planned tests for every requested change")
    return cases


def _read_proposal_cases(path: Path) -> list[dict[str, object]]:
    text = markdown_prose(read_text(path))
    sections = re.findall(r"(?m)^## Test Design[ \t]*$", text)
    if len(sections) != 1:
        raise TaskManifestError(f"{path} must have exactly one ## Test Design section; use None: <concrete reason> for no tests")
    body = re.split(r"(?m)^## Test Design[ \t]*$", text, maxsplit=1)[1]
    body = re.split(r"(?m)^## ", body, maxsplit=1)[0].strip()
    if re.fullmatch(r"None:[ \t]*\S[^\n]*", body):
        reason = body.partition(":")[2].strip()
        if reason.lower() in {"-", "todo", "tbd", "none"} or re.search(r"<[^>]+>", reason):
            raise TaskManifestError(f"{path} no-test design requires a concrete reason")
        return []
    # Keep narrative rationale around the one case table out of its row parser.
    lines = [line.strip() for line in body.splitlines() if line.lstrip().startswith("|")]
    required = {"id", "change_ids", "design_source", "target", "case_types",
                "element_types", "level", "status", "assertion", "reason"}
    if len(lines) < 3 or not all(line.startswith("|") and line.endswith("|") for line in lines):
        raise TaskManifestError(f"{path} ## Test Design requires a case table or None: <reason>")
    headers = [cell.strip() for cell in lines[0][1:-1].split("|")]
    if len(headers) != len(set(headers)) or set(headers) != required:
        raise TaskManifestError(f"{path} test design columns must be {sorted(required)}")
    if not re.fullmatch(r"\|[\s:|\-]+\|", lines[1]):
        raise TaskManifestError(f"{path} test design table requires a separator")
    rows = []
    seen = set()
    for line in lines[2:]:
        cells = [cell.strip().strip("`") for cell in line[1:-1].split("|")]
        if len(cells) != len(headers):
            raise TaskManifestError(f"{path} malformed test design row")
        row = dict(zip(headers, cells))
        for field in ("id", "design_source", "target", "level", "status"):
            if not row[field] or row[field].lower() in {"-", "todo", "tbd"} or re.search(r"<[^>]+>", row[field]):
                raise TaskManifestError(f"{path} test design missing concrete {field}")
        if row["id"] in seen or row["level"] not in {"unit", "dv", "integration"}:
            raise TaskManifestError(f"{path} duplicate test id or invalid level: {row['id']}")
        seen.add(row["id"])
        if row["status"] not in {"planned", "manual", "disabled", "gap", "not-applicable"}:
            raise TaskManifestError(f"{path} invalid planned test status: {row['status']}")
        for field in ("change_ids", "case_types", "element_types"):
            try:
                values = ast.literal_eval(row[field])
            except (ValueError, SyntaxError) as error:
                raise TaskManifestError(f"{path} test design {field} must be a quoted-string list") from error
            if not isinstance(values, list) or not all(isinstance(value, str) and value for value in values):
                raise TaskManifestError(f"{path} test design {field} must be a quoted-string list")
            row[field] = values
        if not row["change_ids"] or not (row["case_types"] or row["element_types"]):
            raise TaskManifestError(f"{path} test design requires change bindings and derivation tags")
        if not set(row["case_types"]) <= TEST_CASE_TYPES or not set(row["element_types"]) <= TEST_ELEMENT_TYPES:
            raise TaskManifestError(f"{path} test design uses unknown derivation tags")
        field = "assertion" if row["status"] == "planned" else "reason"
        if row[field].lower() in {"", "-", "none", "todo", "tbd"} or re.search(r"<[^>]+>", row[field]):
            raise TaskManifestError(f"{path} test design requires concrete {field}")
        rows.append(row)
    return rows


def validate_proposal_cases(path: Path, expected_ids: set[str] | None = None) -> None:
    """Validate the same proposal bindings before either tier starts work."""
    cases = proposal_test_design(path)
    rows = markdown_table(markdown_prose(read_text(path)), "Proposal Items", path)
    changes = {row.get("change_id", "") for row in rows}
    if "" in changes or (expected_ids is not None and changes != expected_ids):
        raise TaskManifestError(f"{path} Proposal Items change_id coverage must exactly match task.yaml")
    covered = set()
    for case in cases:
        unknown = set(case["change_ids"]) - changes
        if unknown:
            raise TaskManifestError(f"{path} test design {case['id']} binds unknown change_ids: {sorted(unknown)}")
        if case["status"] != "not-applicable":
            covered.update(case["change_ids"])
    if cases and changes - covered:
        raise TaskManifestError(f"{path} test design needs direct cases or explicit gaps for {sorted(changes - covered)}")


class ValidationContent:
    """One read-only validation's bytes, decoded text, digests and parse results.

    Never retain this snapshot across commands or artifact writes. Paths are
    resolved at each access so a redirected symlink does not alias old content.
    """

    def __init__(self) -> None:
        self.bytes: dict[Path, bytes] = {}
        self.text: dict[Path, str] = {}
        self.digests: dict[Path, str] = {}
        self.parsed: dict[object, object] = {}


_validation_content = contextvars.ContextVar("validation_content", default=None)


@contextlib.contextmanager
def validation_content():
    """Share nested read-only helpers; release all content on exit, even on error."""
    current = _validation_content.get()
    if current is not None:
        yield current
        return
    snapshot = ValidationContent()
    token = _validation_content.set(snapshot)
    try:
        yield snapshot
    finally:
        _validation_content.reset(token)


def read_only_validation(function):
    @functools.wraps(function)
    def wrapped(*args, **kwargs):
        with validation_content():
            return function(*args, **kwargs)
    return wrapped


def invalidate_validation_content() -> None:
    """Drop a shared snapshot at a command/write boundary before reading again."""
    snapshot = _validation_content.get()
    if snapshot is not None:
        snapshot.bytes.clear()
        snapshot.text.clear()
        snapshot.digests.clear()
        snapshot.parsed.clear()


def cached_parse(function):
    """Memoize pure parsers within a validation; callers receive independent values."""
    @functools.wraps(function)
    def wrapped(*args, **kwargs):
        snapshot = _validation_content.get()
        if snapshot is None:
            return function(*args, **kwargs)

        def normalized(value):
            return value.resolve() if isinstance(value, Path) else value

        key = (function, tuple(normalized(arg) for arg in args),
               tuple((name, normalized(value)) for name, value in sorted(kwargs.items())))
        if key not in snapshot.parsed:
            snapshot.parsed[key] = function(*args, **kwargs)
        return copy.deepcopy(snapshot.parsed[key])
    return wrapped


def normalize_column(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.strip().lower()).strip("_")


def split_table_row(line: str) -> list[str]:
    cells = [cell.strip() for cell in line.strip().split("|")]
    if cells and not cells[0]:
        cells.pop(0)
    if cells and not cells[-1]:
        cells.pop()
    return cells


def markdown_section(text: str, heading: str, path: Path) -> str:
    match = re.search(rf"(?m)^##\s+{re.escape(heading)}\s*$", text)
    if not match:
        raise TaskManifestError(f"{path} missing required section: ## {heading}")
    following = re.search(r"(?m)^##\s+", text[match.end():])
    end = match.end() + following.start() if following else len(text)
    return text[match.end():end]


@cached_parse
def markdown_table(text: str, heading: str, path: Path) -> list[dict[str, str]]:
    """Parse one section's first table consistently across document checkers."""
    lines = markdown_section(text, heading, path).splitlines()
    separator = re.compile(r"^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)+\|?\s*$")
    start = next((index for index, line in enumerate(lines[:-1])
                  if "|" in line and separator.match(lines[index + 1])), None)
    if start is None:
        raise TaskManifestError(f"{path} ## {heading} missing required table")
    headers = [normalize_column(cell) for cell in split_table_row(lines[start])]
    rows = []
    for line in lines[start + 2:]:
        if not line.strip() or not line.lstrip().startswith("|"):
            break
        values = split_table_row(line)
        rows.append({header: values[index] if index < len(values) else ""
                     for index, header in enumerate(headers)})
    if not rows:
        raise TaskManifestError(f"{path} ## {heading} has no data rows")
    return rows


GENERIC_EVIDENCE = {
    "reviewed code",
    "reviewed implementation",
    "see source code",
    "not-applicable",
    "not applicable",
    "all tests passed",
    "looks correct",
    "tests pass",
    "test passed",
    "no issue",
    "no issues",
    "no defect",
    "no defects",
}


def concrete_review_evidence(value: str) -> str:
    """Return comparable evidence text, or an empty string for boilerplate."""
    normalized = " ".join(value.casefold().split()).strip("` .")
    if len(normalized) < 12 or normalized in GENERIC_EVIDENCE or re.search(r"<[^>]+>", normalized):
        return ""
    return normalized


def validate_change_review(rows: list[dict[str, str]], path: Path) -> None:
    """Check the recorded evidence. Only a reviewer can judge the reasoning."""
    for row in rows:
        seen = set()
        for field in ("counterexample", "removal_check"):
            value = concrete_review_evidence(row.get(field, ""))
            if not value or value in seen:
                raise TaskManifestError(
                    f"{path} accepted change {row['change_id']} needs distinct concrete "
                    f"{field.replace('_', ' ')} evidence"
                )
            seen.add(value)


def read_bytes(path: Path) -> bytes:
    snapshot = _validation_content.get()
    if snapshot is None:
        return path.read_bytes()
    key = path.resolve()
    if key not in snapshot.bytes:
        snapshot.bytes[key] = path.read_bytes()
    return snapshot.bytes[key]


def read_text(path: Path) -> str:
    snapshot = _validation_content.get()
    if snapshot is None:
        return path.read_text(encoding="utf-8")
    key = path.resolve()
    if key not in snapshot.text:
        # Preserve Path.read_text's universal-newline behavior while retaining
        # the original bytes for receipt and input fingerprints.
        snapshot.text[key] = read_bytes(path).decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    return snapshot.text[key]


def content_digest(path: Path) -> str:
    """Reuse parsed document bytes; stream hash-only inputs without retaining them."""
    snapshot = _validation_content.get()
    key = path.resolve()
    if snapshot is not None and key in snapshot.digests:
        return snapshot.digests[key]
    if snapshot is not None and key in snapshot.bytes:
        digest = hashlib.sha256(snapshot.bytes[key]).hexdigest()
    else:
        hasher = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                hasher.update(chunk)
        digest = hasher.hexdigest()
    if snapshot is not None:
        snapshot.digests[key] = digest
    return digest


def missing_testplan_exception(root: Path, task: dict[str, object]) -> Path | None:
    """Resolve an explicit module-scoped repository rule, never a packet-local waiver."""
    value = task.get("testplan_exception")
    if value in {None, ""}:
        return None
    relative = Path(str(value))
    root = root.resolve()
    path = (root / relative).resolve()
    if (relative.is_absolute() or ".." in relative.parts
            or not path.is_relative_to(root)
            or not str(value).startswith(("harness/rules/", "harness/custom-rules/"))
            or path.suffix != ".md" or not path.is_file()):
        raise TaskManifestError("testplan_exception must reference an existing versioned Harness rule")
    try:
        tracked = subprocess.run(
            ["git", "--literal-pathspecs", "ls-files", "--error-unmatch", "--", path.relative_to(root).as_posix()],
            cwd=root, capture_output=True,
        )
    except OSError as error:
        raise TaskManifestError(f"cannot verify versioned testplan_exception: {error}") from error
    if tracked.returncode != 0:
        raise TaskManifestError(f"testplan_exception must be tracked by Git: {path}")
    text = read_text(path)
    metadata = {}
    for field in ("module", "reason", "owner", "risk", "acceptance_impact"):
        matches = re.findall(rf"(?m)^testplan_exception_{field}:[ \t]*(.+)$", text)
        if len(matches) != 1:
            raise TaskManifestError(f"{path} requires testplan_exception_{field}")
        entry = scalar(matches[0])
        if not entry or entry.lower() in {"-", "none", "todo", "tbd"} or re.search(r"<[^>]+>", entry):
            raise TaskManifestError(f"{path} requires concrete testplan_exception_{field}")
        metadata[field] = entry
    targets = {change["target_module"] for change in task.get("changes", [])}
    if targets != {metadata["module"]}:
        raise TaskManifestError(f"{path} testplan exception does not cover this task's target modules")
    return path


@cached_parse
def read_json(path: Path):
    return json.loads(read_text(path))


def test_run_directory(root: Path, scope: str, testplans: list[str]) -> Path:
    """Partition levels together by scope and full, version-bound packet paths."""
    binding = json.dumps([scope, sorted(set(testplans))], ensure_ascii=False)
    identity = hashlib.sha256(binding.encode("utf-8")).hexdigest()
    return root / ".harness" / "test-results" / "test-runs" / identity


@cached_parse
def markdown_prose(text: str) -> str:
    """Exclude HTML comments and fenced/indented examples, preserving lines.

    Fence state is handled before comments so literal <!-- inside code cannot
    hide subsequent prose. Inline backtick paths remain supported references.
    List content is unwrapped so nested reference definitions are visible too.
    """
    visible: list[str] = []
    fence: str | None = None
    fence_indent = 0
    list_indents: list[int] = []
    in_comment = False
    for line in text.splitlines(keepends=True):
        expanded = line.expandtabs(4)
        if fence is not None:
            indent = len(expanded) - len(expanded.lstrip(" "))
            if expanded.strip() and indent < fence_indent:
                # Leaving a list ends even an unclosed fence in that item.
                fence = None
            else:
                if re.fullmatch(rf" {{0,3}}{re.escape(fence[0])}{{{len(fence)},}}[ \t]*\r?\n?", expanded[fence_indent:]):
                    fence = None
                visible.append("\n")
                continue
        if not in_comment:
            if not expanded.strip():
                visible.append("\n")
                continue
            indent = len(expanded) - len(expanded.lstrip(" "))
            while list_indents and indent < list_indents[-1]:
                list_indents.pop()
            base = list_indents[-1] if list_indents else 0
            # Code indentation is relative to the active list's content, not
            # the document margin. A nested marker is prose only below that
            # four-column threshold; indented example lists remain excluded.
            if indent >= base + 4:
                visible.append("\n")
                continue
            item = re.match(r" {0,3}(?:[-+*]|[0-9]{1,9}[.)])( +|$)", expanded[base:].rstrip("\r\n"))
            if item:
                gap = len(item.group(1))
                base += item.end() - (gap - 1 if gap > 4 else 0)
                list_indents.append(base)
            body = expanded[base:]
            if body.startswith("    "):
                visible.append("\n")
                continue
            opening = re.match(r"^ {0,3}(`{3,}|~{3,})", body)
            if opening:
                fence = opening.group(1)
                fence_indent = base
                visible.append("\n")
                continue
            line = body
        parts: list[str] = []
        while line:
            marker = "-->" if in_comment else "<!--"
            before, found, after = line.partition(marker)
            if not in_comment:
                parts.append(before)
            if not found:
                break
            in_comment = not in_comment
            line = after
        visible.append("".join(parts).rstrip("\r\n") + "\n")
    return "".join(visible)


@cached_parse
def markdown_destinations(text: str) -> list[str]:
    """Read local-link destinations without truncating spaces or parentheses."""
    destinations: list[str] = []
    starts = re.finditer(r"\]\(\s*|(?m:^ {0,3}\[[^\]\n]+\]:[ \t]*)", text)
    for start in starts:
        tail = text[start.end():]
        if tail.startswith("<"):
            bracketed = re.match(r"<((?:\\.|[^>\\\n])*)>", tail)
            if bracketed:
                destinations.append(bracketed.group(1))
            continue
        destination: list[str] = []
        depth = 0
        escaped = False
        for char in tail:
            if escaped:
                destination.extend(("\\", char))
                escaped = False
                continue
            if char == "\\":
                escaped = True
                continue
            if char.isspace() or (char == ")" and depth == 0):
                break
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
            destination.append(char)
        if destination and depth == 0 and not escaped:
            destinations.append("".join(destination))
    return [re.sub(r"\\([^\w\s])", r"\1", value) for value in destinations]


def design_input_paths(
    root: Path, design: Path, *, cache: dict[tuple[Path, Path], list[Path]] | None = None,
) -> list[Path]:
    """Resolve the root design and its recursively referenced task-local sources.

    Split sources live in design/. Markdown links (including reference-style
    destinations), backtick paths and bare design/*.md paths are supported.
    Unreferenced drafts are not governing inputs; missing references fail closed.
    A caller-owned cache is valid only within one read-only validation; discard
    it across command execution or artifact edits so reference changes are read.
    """
    root = root.resolve()
    design = design.resolve()
    key = (root, design)
    if cache is not None and key in cache:
        return list(cache[key])
    folder = design.parent / "design"
    pending = [design]
    seen: set[Path] = set()
    while pending:
        path = pending.pop()
        if path in seen:
            continue
        if not path.is_file():
            raise TaskManifestError(f"missing referenced design source: {path}")
        seen.add(path)
        text = markdown_prose(read_text(path))
        references = markdown_destinations(text)
        references += re.findall(r"`([^`\n]+\.md(?:#[^`\n]*)?)`", text)
        references += re.findall(r"(?<![\w/])((?:\./)?design/[^\s`<>\])]+\.md)", text)
        for value in references:
            url = urlsplit(value)
            if url.scheme or url.netloc or not url.path:
                continue
            relative = Path(unquote(url.path))
            if relative.suffix.lower() != ".md":
                continue
            lexical = path.parent / relative
            candidate = lexical.resolve()
            # Only split design sources are traversed, never proposal/testing
            # documents or unrelated repository documentation.
            if not lexical.is_relative_to(folder) and not candidate.is_relative_to(folder):
                continue
            if not candidate.is_relative_to(folder) or not candidate.is_relative_to(root):
                raise TaskManifestError(f"design source resolves outside task design/: {value}")
            pending.append(candidate)
    result = sorted(seen, key=lambda path: path.relative_to(root).as_posix())
    if cache is not None:
        cache[key] = result
    return list(result)


def scalar(value: str) -> str | None:
    value = value.strip()
    if not value or value.lower() in {"null", "none", "~"}:
        return None
    if value[:1] in {"\"", "'"}:
        if value[-1:] != value[:1]:
            raise TaskManifestError(f"unterminated quoted scalar {value!r}")
        try:
            parsed = ast.literal_eval(value)
        except (SyntaxError, ValueError) as error:
            raise TaskManifestError(f"invalid quoted scalar {value!r}: {error}") from error
        if not isinstance(parsed, str):
            raise TaskManifestError(f"expected string scalar, got {value!r}")
        return parsed
    return value


def inline_list(value: str, path: Path, line_number: int) -> list[str]:
    try:
        parsed = ast.literal_eval(value)
    except (SyntaxError, ValueError):
        if not (value.startswith("[") and value.endswith("]")):
            raise TaskManifestError(f"{path}:{line_number}: expected an inline list")
        body = value[1:-1].strip()
        parsed = [] if not body else [
            item.strip().strip("\"").strip("'") for item in body.split(",")
        ]
    if not isinstance(parsed, list) or not all(
        isinstance(item, str) and item for item in parsed
    ):
        raise TaskManifestError(
            f"{path}:{line_number}: expected a list of non-empty strings"
        )
    return parsed


@cached_parse
def parse_task_manifest(path: Path) -> dict[str, object]:
    """Parse top-level scalars plus the canonical changes list."""
    if not path.is_file():
        raise TaskManifestError(f"missing task manifest: {path}")
    task: dict[str, object] = {}
    changes: list[dict[str, object]] = []
    current: dict[str, object] | None = None
    in_changes = False
    for line_number, raw_line in enumerate(
        read_text(path).splitlines(), start=1
    ):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped == "changes:":
            if in_changes:
                raise TaskManifestError(f"{path}:{line_number}: duplicate changes section")
            in_changes = True
            current = None
            continue
        if not in_changes:
            match = re.fullmatch(r"([a-z_]+):\s*(.*?)\s*", stripped)
            if not match:
                raise TaskManifestError(
                    f"{path}:{line_number}: unsupported task manifest entry {stripped!r}"
                )
            key, value = match.groups()
            if key in task:
                raise TaskManifestError(f"{path}:{line_number}: duplicate field {key}")
            if key == "test_only":
                if value not in {"true", "false"}:
                    raise TaskManifestError(f"{path}:{line_number}: test_only must be true or false")
                task[key] = value == "true"
                continue
            task[key] = (inline_list(value, path, line_number) if key == "delivery_dependencies"
                         else 1 if key == "schema_version" and value == "1" else scalar(value))
            continue

        item = re.fullmatch(r"-\s+id:\s*(.*?)\s*", stripped)
        if item:
            current = {"id": scalar(item.group(1))}
            changes.append(current)
            continue
        field = re.fullmatch(r"([a-z_]+):\s*(.*?)\s*", stripped)
        if not field or current is None:
            raise TaskManifestError(
                f"{path}:{line_number}: malformed changes entry {stripped!r}"
            )
        key, value = field.groups()
        if key in current:
            raise TaskManifestError(
                f"{path}:{line_number}: duplicate change field {key}"
            )
        current[key] = (
            inline_list(value, path, line_number)
            if value.strip().startswith("[")
            else scalar(value)
        )
    removed = {"mode", "auto_pipeline_start_stage", "pipeline_plan"} & task.keys()
    if removed:
        raise TaskManifestError(f"{path}: execution-mode fields are no longer supported: {sorted(removed)}")
    task["changes"] = changes
    return task
