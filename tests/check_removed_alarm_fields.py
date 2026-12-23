#!/usr/bin/env python3
"""Reject removed alarm channel environment-reference and legacy identifier symbols."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
REMOVED_SYMBOLS = (
    "SecretRef",
    "MissingCredential",
    "missing_credential",
    "SKV_ALARM_",
)
PRODUCTION_FILES = [
    ROOT / "src/skv-server/src/alarm",
    ROOT / "src/skv-server/src/admin_api/alarms.rs",
    ROOT / "src/skv-server/src/audit/event.rs",
    ROOT / "src/skv-server/console/alarms.js",
    ROOT / "src/skv-server/console/ui.js",
]
PRODUCTION_FILES.extend(sorted((ROOT / "src/skv-server/console/locales").glob("*.js")))
OBSOLETE_LOCALE_KEYS = (
    '"通道 ID"',
    '"例如，on-call"',
    '"服务端环境变量名"',
    '"请使用可作为路径的通道 ID。"',
    '"只填写保存机器人 Webhook 地址的环境变量名，请勿粘贴网址。"',
    '"环境变量保存 SMTP 用户名和密码。端口 465 使用隐式 TLS，其余端口要求 STARTTLS。"',
    '"浏览器无法访问此通道 ID。"',
    '"凭据缺失"',
)


def files_for(entry: Path) -> list[Path]:
    if entry.is_dir():
        files = []
        for path in entry.rglob("*"):
            if not path.is_file() or path.suffix not in {".rs", ".js"}:
                continue
            parts = {part.lower() for part in path.parts}
            if parts & {"tests", "test"} or path.name.lower() in {"tests.rs", "test.rs"}:
                continue
            files.append(path)
        return files
    return [entry] if entry.is_file() else []


def main() -> int:
    failures: list[str] = []
    for entry in PRODUCTION_FILES:
        for path in files_for(entry):
            text = path.read_text(encoding="utf-8")
            relative = path.relative_to(ROOT).as_posix()
            for symbol in REMOVED_SYMBOLS:
                if symbol in text:
                    failures.append(f"{relative}: removed symbol {symbol!r}")
    for path in sorted((ROOT / "src/skv-server/console/locales").glob("*.js")):
        text = path.read_text(encoding="utf-8")
        relative = path.relative_to(ROOT).as_posix()
        for key in OBSOLETE_LOCALE_KEYS:
            if key in text:
                failures.append(f"{relative}: obsolete locale key {key}")
    if failures:
        for failure in failures:
            print(f"check_removed_alarm_fields: {failure}", file=sys.stderr)
        return 1
    print("check_removed_alarm_fields: passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
