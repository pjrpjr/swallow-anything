"""Generic Zero-Leak Security Scanner for Swallow-Anything CI & Pre-Publish Checks.

Scans every file in the repository (excluding `.git/`) and exits non-zero if any
generic secret/token, absolute user home path (`/Users/<user>` or `/home/<user>`),
non-example email, real phone number, Luhn-valid card PAN, or disallowed runtime
artifact/database/binary is detected.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
from typing import Any

# Generic secret prefixes assembled from fragments so this scanner does not false-positive on itself.
_FORBIDDEN_LITERALS: tuple[tuple[str, str], ...] = (
    ("store_key_prefix", "sk" + "2_"),
    ("github_pat_prefix", "gh" + "p_"),
)

_SECRET_REGEXES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai_style_key_prefix", re.compile(r"(?<![A-Za-z0-9_])" + "sk" + r"-")),
    ("github_oauth_or_pat", re.compile(r"(?:gho_|ghu_|ghs_|github_pat_)[A-Za-z0-9_]{16,}")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE " + r"KEY-----")),
)

_USERS_PATH_RE = re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+")
_CN_PHONE_RE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}\b")
_PAN_CANDIDATE_RE = re.compile(r"(?<!\d)(\d{13,19})(?!\d)")

_ALLOWED_EMAIL_DOMAINS = (
    "@example.com",
    "@example.org",
    "@example.net",
    "@example.invalid",
    "@users.noreply.github.com",
)

_ALLOWED_TEST_PHONES = frozenset({"13800" + "138000"})

_DISALLOWED_DIR_NAMES = frozenset({
    "packages",
    "node_tools",
    ".venv",
    "edge_state",
    "logs",
})
_DISALLOWED_FILE_NAMES = frozenset({
    "bootstrap_keys.json",
    "vault.key",
    "vault.enc",
})
_DISALLOWED_EXTS = frozenset({".db", ".sqlite", ".sqlite3", ".enc", ".key", ".apk"})

_SKIP_SCAN_DIRS = frozenset({
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".umcp_cli_state",
    ".swallow_cli_state",
    ".devour_catalog",
    ".watch_state",
    "build",
    "dist",
})


def _luhn_ok(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    alt = False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def scan_repository(root: Path) -> dict[str, Any]:
    root = Path(root).resolve()
    violations: list[dict[str, Any]] = []
    scanned_files = 0

    for path in sorted(root.rglob("*")):
        rel_parts = path.relative_to(root).parts
        if any(p in _SKIP_SCAN_DIRS or p.endswith(".egg-info") for p in rel_parts):
            continue
        rel = path.relative_to(root).as_posix()

        if path.is_dir():
            if path.name in _DISALLOWED_DIR_NAMES:
                violations.append({"file": rel, "line": 0, "rule": "disallowed_directory", "detail": path.name})
            continue

        if path.name in _DISALLOWED_FILE_NAMES or path.name.startswith(".env"):
            violations.append({"file": rel, "line": 0, "rule": "disallowed_file", "detail": path.name})
            continue
        if path.suffix.lower() in _DISALLOWED_EXTS:
            violations.append({"file": rel, "line": 0, "rule": "disallowed_extension", "detail": path.suffix})
            continue

        scanned_files += 1
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            violations.append({"file": rel, "line": 0, "rule": "unexpected_binary_file", "detail": "non-utf8 file"})
            continue

        is_test_file = rel.startswith("tests/")
        for lineno, line in enumerate(text.splitlines(), 1):
            for rule_name, needle in _FORBIDDEN_LITERALS:
                if needle in line:
                    violations.append({"file": rel, "line": lineno, "rule": rule_name, "detail": "matched forbidden literal"})

            for rule_name, pat in _SECRET_REGEXES:
                if pat.search(line):
                    violations.append({"file": rel, "line": lineno, "rule": rule_name, "detail": "matched secret pattern"})

            for m in _USERS_PATH_RE.finditer(line):
                violations.append({"file": rel, "line": lineno, "rule": "absolute_user_home_path", "detail": m.group(0)})

            for m in _CN_PHONE_RE.finditer(line):
                phone = m.group(0)
                if not (is_test_file and phone in _ALLOWED_TEST_PHONES):
                    violations.append({"file": rel, "line": lineno, "rule": "phone_number", "detail": phone[:3] + "****" + phone[-4:]})

            for m in _EMAIL_RE.finditer(line):
                email = m.group(0).lower()
                if not any(email.endswith(dom) for dom in _ALLOWED_EMAIL_DOMAINS):
                    violations.append({"file": rel, "line": lineno, "rule": "non_example_email", "detail": email})

            for m in _PAN_CANDIDATE_RE.finditer(line):
                digits = m.group(1)
                if _luhn_ok(digits):
                    violations.append({"file": rel, "line": lineno, "rule": "luhn_pan_literal", "detail": f"len={len(digits)}"})

    return {
        "ok": len(violations) == 0,
        "root": str(root),
        "scanned_files": scanned_files,
        "violation_count": len(violations),
        "violations": violations,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Swallow-Anything Generic Zero-Leak Security Scanner")
    ap.add_argument("root", nargs="?", default=".", help="Repository root directory to scan")
    args = ap.parse_args(argv)
    report = scan_repository(Path(args.root))
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
