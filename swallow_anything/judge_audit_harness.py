"""Independent Adversarial MCP Judge & 8-Gate Audit Harness.

Pure Python 3.12+ standard library only.
Adversarially audits compiled ``causal-cap/1.0`` capability packages without
modifying ``mcpifier/``, ``organs/``, ``packages/``, ``recon/``, or
the Store v2 repository.

8-Gate Live Audit:
  Gate 1: Non-Toy Structural Check (live MCP 2025-06-18 stdio, >=2 domain tools,
          no ping/raw_get/click stubs, typed inputSchema, >=1 causal:// URI,
          no static/fixture shortcuts, zero secrets in cap.manifest.json/package).
  Gate 2: Live Resources Read + Scrubber C2 (non-empty structured data >20B,
          no raw HTML wrappers, zero leaked store-key/API-key/Bearer/JWT/Cookie secrets;
          zero owner PII in Zone B public audit).
  Gate 3: Live Read Tool + C1 Coercion (real tools/call + live "true"/"5" scalar
          & JSON string coercion verification, zero leaked secrets, $0 reads).
  Gate 4: C1 Disambiguation / Input Validation (ambiguous/missing-match returns
          PARAM_UNRESOLVED at $0 or structured validation error without crash).
  Gate 5: C3 Two-Phase HMAC Interlock (EVERY mutating/stage_commit tool returns
          STAGED_APPROVAL_REQUIRED + signed quote_id at $0 on stage, AND rejects
          missing/tampered/bogus/mismatched quote_id on commit with INTERLOCK_REFUSED $0).
  Gate 6: C5 Unknown Reconciler & StoreKernel Verification (unknown_readback_uri
          resolves via resources/read, reconcile_unknown works at $0, and real
          StoreKernel verifies kernel_sha256 + Charter Red Lines + use).
  Gate 7: Cold Stopwatch & Lineage Accounting (T_triage_ms, T_probe_ms,
          T_compile_ms, T_verify_ms, T_total_ms + all 5 _meta_organs pass 8 gates).
  Gate 8: Live Mutation Integrity (static AST + dynamic isolated commit/direct_write
          check rejecting fake staged_preview-only write stubs while preserving
          legitimate public/dry_run_only packages).
"""

from __future__ import annotations

import argparse
import ast
import contextlib
import copy
import ipaddress
import json
import math
import os
import re
import selectors
import shutil
import signal
import socket
import sqlite3
import stat
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence
from unittest import mock

# Ensure zero .pyc writes anywhere, especially during read-only StoreKernel import
sys.dont_write_bytecode = True

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))

from mcpifier.cap_ir import (  # noqa: E402
    CapManifest,
    ManifestValidationError,
    QuintetRuntimeShell,
    _RE_CN_PHONE,
    _RE_EMAIL,
    _contains_pan_or_cvv,
    coerce_tool_arguments,
    is_sensitive_field_key,
    validate_manifest,
)
from mcpifier.mcp_projector import (  # noqa: E402
    DEFAULT_STORE_V2_DIR,
    EXPECTED_KERNEL_SHA256,
    MCP_PROTOCOL_VERSION,
    ProjectorError,
    check_public_listing_redlines,
    load_package,
    to_store_v2_card_and_hand,
    verify_against_store_kernel,
)

REALITY_OS_REPO = DEFAULT_STORE_V2_DIR.parent
DEFAULT_ROSTER_PATH = PACKAGE_ROOT / "recon" / "gauntlet_roster_60.json"
DEFAULT_EXPANSION_ROSTER_PATH = PACKAGE_ROOT / "recon" / "gauntlet_expansion_waves_4_5_6.json"
SUPPORTED_WAVES = ("wave_1", "wave_2", "wave_3", "wave_4", "wave_5", "wave_6")
STRICT_WAVE_PROFILES = frozenset({"wave_2", "wave_3", "wave_4", "wave_5", "wave_6"})

REQUIRED_META_ORGANS = (
    "organ_repo_openapi",
    "organ_web_parasite_slicer",
    "organ_wire_binary",
    "organ_mac_anatomy",
    "organ_phone_anchor",
)

# Forbidden non-real driver kinds
FORBIDDEN_DRIVER_KINDS = frozenset({"static", "fixture", "inline", "mock", "dummy", "stub"})

# Stub / toy tool names rejected adversarially in Gate 1
STUB_TOOL_NAME_RE = re.compile(
    r"^(?:"
    r"ping|pong|health|healthz|noop|todo|echo|stub|dummy|mock|test|hello|"
    r"raw_get|raw_post|raw_http|raw_fetch|raw_request|fetch_raw|http_get|get_html|fetch_html|scrape_raw|"
    r"(?:tap|click|double_tap|long_press|swipe|scroll|press_key|type_text)(?:_[0-9a-z]+)?"
    r")$",
    re.IGNORECASE,
)

# Boilerplate pagination/interlock param keys excluded when measuring domain parameter richness
_BOILERPLATE_PARAM_KEYS = frozenset({"limit", "include_details", "mode", "quote_id", "idem_key", "dry_run"})

# Placeholder target tokens that MUST NOT leak into compiled tool names in Wave 2+
_PLACEHOLDER_TOOL_NAME_RE = re.compile(
    r"(?:^|_)(?:cap_target|generic_target|placeholder_target|unnamed_target)(?:_|$)",
    re.IGNORECASE,
)

# Mutating verbs that MUST NOT be disguised as read_only tools to evade Gate 5
MUTATING_NAME_VERB_RE = re.compile(
    r"(?:^|[._:-])(create|add|put|post|patch|delete|del|remove|update|write|send|pay|buy|order|book|"
    r"submit|exec|execute|apply|mint|transfer|install|uninstall|transcode|publish|cancel|toggle|"
    r"click|press|type|launch|kill|stop)(?:$|[._:-])",
    re.IGNORECASE,
)

# Secret & credential regexes (split prefixes so scanners don't false-positive on code)
_PFX_SK2 = "sk" + "2_"
_PFX_SK_LIVE = "sk_" + "live_"
_PFX_SK_TEST = "sk_" + "test_"
_PFX_SK_DASH = "sk" + "-"
_PFX_GHP = "gh" + "p_"
_PFX_PRIV = "PRIVATE" + " KEY"

RE_LEAK_SK2 = re.compile(_PFX_SK2 + r"[A-Za-z0-9_-]{12,}")
RE_LEAK_SK = re.compile(r"(?:" + _PFX_SK_LIVE + r"|" + _PFX_SK_TEST + r"|" + _PFX_SK_DASH + r")[A-Za-z0-9_-]{12,}")
RE_LEAK_GHP = re.compile(r"(?:" + _PFX_GHP + r"|gho_|ghu_|ghs_|github_pat_)[A-Za-z0-9_]{12,}")
RE_LEAK_BEARER = re.compile(r"\bBearer\s+(?!\[REDACTED\])(?!\{)[A-Za-z0-9._~+/=:-]{8,}", re.IGNORECASE)
RE_LEAK_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
RE_LEAK_PRIVKEY = re.compile(r"-----BEGIN [A-Z0-9 ]*" + _PFX_PRIV + r"-----")
RE_LEAK_COOKIE_KV = re.compile(
    r"(?:^|[\s;])(?:SESSDATA|bili_jct|DedeUserID|Rh-Accesstoken|JSESSIONID|PHPSESSID|connect\.sid)"
    r"=(?!\[REDACTED\])(?!\{)[^\s;]{6,}",
    re.IGNORECASE,
)
RE_LEAK_COOKIE_HDR = re.compile(r"(?:^|\n|\r)\s*(?:Set-)?Cookie\s*:\s*(?!\[REDACTED\])(?!\{)[^\r\n]{6,}", re.IGNORECASE)

_TEMPLATE_PLACEHOLDER_RE = re.compile(r"^\{[A-Za-z0-9_.-]+\}$")
_SENSITIVE_MANIFEST_KEYS = frozenset(
    {
        "cookie",
        "cookies",
        "set_cookie",
        "authorization",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "admin_token",
        "quote_hmac_secret",
        "hmac_secret",
        "private_key",
        "ssh_private_key",
        "secret_key",
        "client_secret",
        "api_key",
        "apikey",
        "x_api_key",
        "password",
        "passwd",
        "pay_password",
        "totp",
        "otp_secret",
        "sessdata",
        "rh_accesstoken",
    }
)

_HTML_TAG_RE = re.compile(r"<(?:!doctype\s+html|html|head|body|div|span|table|tr|td|script|style|form)\b[^>]*>", re.IGNORECASE)
_PLACEHOLDER_BODY_MARKERS = ("mock_data", "dummy_data", "not_implemented", "fake_fixture", "lorem ipsum")
_BROKEN_EXEC_MARKERS = ("[errno ", "traceback (most recent call last)")
_BOT_CHALLENGE_MARKERS = (
    "eo_bot_ssid",
    "__cf_chl_",
    "challenge-platform",
    "cf-turnstile",
    "g-recaptcha",
    "hcaptcha",
    "checking your browser before accessing",
    "enable javascript and cookies to continue",
)
_RAW_JS_SHELL_MARKERS = ("__sveltekit_", "document.currentscript", "function a(a){")

_FORBIDDEN_CODE_PATTERNS = (
    (re.compile(r"\bmitmproxy\b", re.IGNORECASE), "mitmproxy reference"),
    (re.compile(r"\bfrida\b", re.IGNORECASE), "frida attach reference"),
    (re.compile(r"--headed\b"), "--headed GUI cursor automation"),
    (re.compile(r"Login Data"), "Chrome Login Data access"),
    (re.compile(r"find-generic-password"), "macOS Keychain password access"),
)

_QUOTE_FORMAT_RE = re.compile(r"^q1\.[A-Za-z0-9_-]+\.[0-9a-f]{64}$")


class AuditError(Exception):
    """Base error for judge harness failures."""


class McpRpcTimeoutError(AuditError):
    """Raised when an MCP stdio RPC exceeds bounded timeout."""


class McpProtocolError(AuditError):
    """Raised on malformed JSON-RPC or stdout pollution."""


def _is_masked_or_redacted(val: Any) -> bool:
    if val in (None, "", [], {}):
        return True
    if not isinstance(val, str):
        return False
    s = val.strip()
    if not s:
        return True
    if s.startswith("[REDACTED") or s == "***" or "****" in s:
        return True
    if _TEMPLATE_PLACEHOLDER_RE.match(s):
        return True
    return False


def _string_has_secret_leak(text: str) -> list[str]:
    hits: list[str] = []
    if RE_LEAK_SK2.search(text):
        hits.append("store_v2 key token")
    if RE_LEAK_SK.search(text):
        hits.append("API key token")
    if RE_LEAK_GHP.search(text):
        hits.append("GitHub token")
    if RE_LEAK_BEARER.search(text):
        hits.append("Bearer literal token")
    if RE_LEAK_JWT.search(text):
        hits.append("JWT token")
    if RE_LEAK_PRIVKEY.search(text):
        hits.append("PEM private key")
    if RE_LEAK_COOKIE_KV.search(text) or RE_LEAK_COOKIE_HDR.search(text):
        hits.append("Cookie credential")
    return hits


def scan_secret_leaks(
    obj: Any,
    *,
    is_manifest: bool = False,
    check_pii: bool = False,
    path: str = "$",
) -> list[str]:
    """Recursively scan parsed JSON or text for leaked tokens, cookies, JWTs, PAN/CVV, or (when check_pii=True) PII."""
    leaks: list[str] = []
    if isinstance(obj, str):
        for kind in _string_has_secret_leak(obj):
            leaks.append(f"{kind} leaked at {path}")
        for pan_hit in _contains_pan_or_cvv(obj):
            leaks.append(f"{pan_hit} leaked at {path}")
        if check_pii and not _is_masked_or_redacted(obj):
            if _RE_EMAIL.search(obj):
                leaks.append(f"unredacted email PII leaked at {path}")
            if _RE_CN_PHONE.search(obj):
                leaks.append(f"unredacted phone PII leaked at {path}")
        return leaks
    if isinstance(obj, Mapping):
        for raw_k, raw_v in obj.items():
            k = str(raw_k)
            norm = k.strip().lower().replace("-", "_")
            child_path = f"{path}.{k}"
            is_schema_prop = is_manifest and ".input_schema.properties." in child_path and isinstance(raw_v, Mapping)
            if not is_schema_prop:
                if is_manifest:
                    if norm in _SENSITIVE_MANIFEST_KEYS and not _is_masked_or_redacted(raw_v):
                        # Allow explicit template strings like "Bearer {session.access_token}"
                        if not (isinstance(raw_v, str) and "{" in raw_v and "}" in raw_v and "session." in raw_v):
                            leaks.append(f"sensitive field {k!r} populated in manifest at {child_path}")
                else:
                    if is_sensitive_field_key(k, scrub_pii=check_pii) and not _is_masked_or_redacted(raw_v):
                        leaks.append(f"unredacted sensitive field {k!r} in response at {child_path}")
            leaks.extend(scan_secret_leaks(raw_v, is_manifest=is_manifest, check_pii=check_pii, path=child_path))
        return leaks
    if isinstance(obj, list):
        for idx, item in enumerate(obj):
            leaks.extend(scan_secret_leaks(item, is_manifest=is_manifest, check_pii=check_pii, path=f"{path}[{idx}]"))
    return leaks


def _looks_like_raw_html(text: str) -> bool:
    s = text.strip()
    if not s:
        return False
    low = s.lower()
    if low.startswith(("<!doctype html", "<html")):
        return True
    tags = _HTML_TAG_RE.findall(s)
    return len(tags) >= 4


_ENVELOPE_ONLY_KEYS = frozenset(
    {"uri", "cap_id", "ok", "status", "outcome", "row_count", "count", "total", "mime_type", "tool", "tool_name", "domain"}
)


def _has_substantive_content(node: Any, depth: int = 0) -> bool:
    if depth > 6 or node is None:
        return False
    if isinstance(node, bool):
        return True
    if isinstance(node, (int, float)):
        return True
    if isinstance(node, str):
        s = node.strip()
        if not s or s.startswith("[REDACTED") or s == "***":
            return False
        return True
    if isinstance(node, list):
        return len(node) > 0 and any(_has_substantive_content(x, depth + 1) for x in node[:10])
    if isinstance(node, Mapping):
        if not node:
            return False
        # Reject containers whose primary collection keys are empty and carry only zero counts
        collection_keys = ("rows", "items", "records", "results", "entries", "list", "hits", "data")
        present_cols = [k for k in collection_keys if k in node and isinstance(node[k], list)]
        if present_cols and all(len(node[k]) == 0 for k in present_cols):
            other_nonempty = [
                v for k, v in node.items()
                if k not in present_cols and k not in _ENVELOPE_ONLY_KEYS
                and _has_substantive_content(v, depth + 1)
            ]
            if not other_nonempty:
                return False
        return any(
            _has_substantive_content(v, depth + 1)
            for k, v in node.items()
            if not (depth == 0 and str(k) in _ENVELOPE_ONLY_KEYS and any(str(dk) not in _ENVELOPE_ONLY_KEYS for dk in node))
        )
    return False


def check_no_raw_html_or_empty(data: Any, *, label: str = "data") -> list[str]:
    """Reject empty payloads, raw HTML dumps, over-redacted bodies, offline echoes, and stub responses."""
    errs: list[str] = []
    if data is None:
        return [f"{label}: null payload"]
    raw_bytes = json.dumps(data, ensure_ascii=False, default=str).encode("utf-8")
    if len(raw_bytes) <= 20:
        errs.append(f"{label}: payload too small ({len(raw_bytes)} bytes <= 20)")
    if isinstance(data, str):
        if _looks_like_raw_html(data):
            errs.append(f"{label}: raw HTML string wrapper detected")
        return errs
    if isinstance(data, Mapping):
        # Raw HTML dumped directly into a dict field
        for html_k in ("html", "raw_html", "body_html", "page_html", "text"):
            val = data.get(html_k)
            if isinstance(val, str) and _looks_like_raw_html(val):
                errs.append(f"{label}: raw HTML wrapper in field {html_k!r}")
                break
        if set(data.keys()) <= {"text"} and isinstance(data.get("text"), str) and len(data) == 1:
            txt = data["text"].strip()
            if _looks_like_raw_html(txt):
                errs.append(f"{label}: unstructured raw HTML text wrapper")

        # Reject primary payload wiped to [REDACTED] due to C2 sensitive key collision (e.g. "mobile": {...})
        domain_items = [(str(k), v) for k, v in data.items() if str(k) not in _ENVELOPE_ONLY_KEYS]
        redacted_keys = [
            k for k, v in domain_items
            if isinstance(v, str) and v.strip().startswith("[REDACTED")
        ]
        non_redacted_substantive = [
            k for k, v in domain_items
            if not (isinstance(v, str) and v.strip().startswith("[REDACTED"))
            and _has_substantive_content(v, depth=1)
        ]
        if redacted_keys and not non_redacted_substantive:
            errs.append(
                f"{label}: primary payload key(s) {redacted_keys} wiped to [REDACTED] (C2 key-name collision)"
            )

        # Reject broken CLI invocations where subprocess stderr/exception replaces real output
        cli_containers = [data]
        if isinstance(data.get("cli"), Mapping):
            cli_containers.append(data["cli"])
        for cli_node in cli_containers:
            lines_val = cli_node.get("lines")
            if isinstance(lines_val, list) and lines_val and all(
                isinstance(x, str)
                and any(tok in x.lower() for tok in ("no such file or directory", "[errno ", "command not found", "not found"))
                for x in lines_val
            ):
                errs.append(f"{label}: broken CLI target execution in lines={lines_val[0]!r}")
                break

        # Reject SPA tools/resources that echo manifest catalog offline with empty live_probe={} and chrome_tabs=[]
        spa_containers = [data]
        if isinstance(data.get("spa"), Mapping):
            spa_containers.append(data["spa"])
        for spa_node in spa_containers:
            if "live_probe" in spa_node and "actions" in spa_node:
                lp = spa_node.get("live_probe")
                ct = spa_node.get("chrome_tabs")
                if (not lp or lp == {}) and not ct:
                    errs.append(
                        f"{label}: offline manifest catalog echo with live_probe={{}} and chrome_tabs=[] "
                        "(must perform live HTTP/session target check)"
                    )
                    break

        # Reject empty SPA/HTML web-surface extractions (e.g., unhydrated CSR shells or blocked pages)
        web_containers = [data]
        if isinstance(data.get("surface"), Mapping):
            web_containers.append(data["surface"])
        _web_col_keys = (
            "records",
            "forms",
            "custom_elements",
            "api_routes",
            "headings",
            "tables",
            "ssr",
            "script_srcs",
            "ast_matches",
        )
        for web_node in web_containers:
            if not isinstance(web_node.get("records"), list):
                continue
            subtype = str(web_node.get("subtype") or "").lower()
            is_web_html = subtype in {"html_structured", "shadow_dom_spa", "ssr_hydration", "web_component_spa", "spa"} or (
                not subtype and "forms" in web_node and "headings" in web_node
            )
            if is_web_html and len(web_node["records"]) == 0 and (web_node.get("count") in (0, None)):
                if all(not web_node.get(k) for k in _web_col_keys if k in web_node):
                    errs.append(
                        f"{label}: empty web-surface extraction (0 records/headings/forms/tables/routes; empty SPA shell or blocked page)"
                    )
                    break
                summary_txt = str(web_node.get("summary_text") or "").lower()
                if any(tok in summary_txt for tok in _RAW_JS_SHELL_MARKERS):
                    errs.append(f"{label}: unextracted inline JS bootstrap/challenge in empty web-surface summary_text")
                    break
    if not _has_substantive_content(data):
        errs.append(f"{label}: payload has no substantive non-empty structured records/values")
    low_blob = raw_bytes.decode("utf-8", errors="replace").lower()
    for marker in _PLACEHOLDER_BODY_MARKERS:
        if marker in low_blob:
            errs.append(f"{label}: suspicious placeholder marker {marker!r} in payload")
    for marker in _BROKEN_EXEC_MARKERS:
        if marker in low_blob:
            errs.append(f"{label}: runtime exception/errno marker {marker!r} in payload")
    for marker in _BOT_CHALLENGE_MARKERS:
        if marker in low_blob:
            errs.append(f"{label}: anti-bot/CAPTCHA challenge marker {marker!r} in payload")
    return errs


class McpStdioClient:
    """Bounded-timeout MCP 2025-06-18 stdio JSON-RPC client with process-group kill on timeout."""

    def __init__(
        self,
        pkg_dir: Path,
        *,
        state_dir: Path,
        rpc_timeout_sec: float = 15.0,
        server_cmd: Sequence[str] | None = None,
        public_safe_only: bool = False,
        dry_run_only: bool = False,
    ) -> None:
        self.pkg_dir = Path(pkg_dir).resolve()
        self.state_dir = Path(state_dir).resolve()
        self.rpc_timeout_sec = min(15.0, max(0.5, float(rpc_timeout_sec)))
        self._next_id = 1
        if server_cmd:
            self._cmd = list(server_cmd)
        else:
            self._cmd = [
                sys.executable,
                "-B",
                "-m",
                "mcpifier.mcp_projector",
                "--package",
                str(self.pkg_dir),
                "--state-dir",
                str(self.state_dir),
                "--stdio",
            ]
            if public_safe_only:
                self._cmd.append("--public-safe-only")
            if dry_run_only:
                self._cmd.append("--dry-run-only")
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{PACKAGE_ROOT}{os.pathsep}{existing_pp}" if existing_pp else str(PACKAGE_ROOT)

        self.proc = subprocess.Popen(
            self._cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(PACKAGE_ROOT),
            env=env,
            start_new_session=True,
        )
        self._buf = bytearray()

    def _kill_process_group(self) -> None:
        if self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
        try:
            self.proc.wait(timeout=2.0)
        except Exception:
            pass

    def close(self) -> str:
        stderr_text = ""
        try:
            if self.proc.stdin and not self.proc.stdin.closed:
                self.proc.stdin.close()
        except Exception:
            pass
        if self.proc.poll() is None:
            try:
                self.proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                self._kill_process_group()
        try:
            if self.proc.stderr:
                stderr_text = self.proc.stderr.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            try:
                if stream:
                    stream.close()
            except Exception:
                pass
        return stderr_text

    def __enter__(self) -> "McpStdioClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _read_line_bounded(self, timeout_sec: float) -> bytes | None:
        assert self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        deadline = time.monotonic() + timeout_sec
        sel = selectors.DefaultSelector()
        sel.register(fd, selectors.EVENT_READ)
        try:
            while True:
                nl_idx = self._buf.find(b"\n")
                if nl_idx != -1:
                    line = bytes(self._buf[: nl_idx + 1])
                    del self._buf[: nl_idx + 1]
                    return line
                rem = deadline - time.monotonic()
                if rem <= 0:
                    self._kill_process_group()
                    raise McpRpcTimeoutError(f"MCP stdio RPC timed out after {timeout_sec:.2f}s (process group killed)")
                events = sel.select(timeout=rem)
                if not events:
                    self._kill_process_group()
                    raise McpRpcTimeoutError(f"MCP stdio RPC timed out after {timeout_sec:.2f}s (process group killed)")
                chunk = os.read(fd, 65536)
                if not chunk:
                    if self._buf:
                        line = bytes(self._buf)
                        self._buf.clear()
                        return line
                    return None
                self._buf.extend(chunk)
        finally:
            sel.close()

    def _check_no_spurious_stdout(self, settle_sec: float = 0.05) -> None:
        assert self.proc.stdout is not None
        if b"\n" in self._buf:
            extra = bytes(self._buf).decode("utf-8", errors="replace")
            raise McpProtocolError(f"Unexpected stdout emitted after notification: {extra!r}")
        fd = self.proc.stdout.fileno()
        sel = selectors.DefaultSelector()
        sel.register(fd, selectors.EVENT_READ)
        try:
            if sel.select(timeout=settle_sec):
                chunk = os.read(fd, 65536)
                if chunk:
                    raise McpProtocolError(
                        f"Notification emitted unexpected stdout bytes: {chunk.decode('utf-8', errors='replace')!r}"
                    )
        finally:
            sel.close()

    def send_notification(self, method: str, params: Mapping[str, Any] | None = None) -> None:
        assert self.proc.stdin is not None
        payload = json.dumps({"jsonrpc": "2.0", "method": method, "params": dict(params or {})}, ensure_ascii=False)
        self.proc.stdin.write((payload + "\n").encode("utf-8"))
        self.proc.stdin.flush()
        self._check_no_spurious_stdout()

    def request(self, method: str, params: Mapping[str, Any] | None = None, *, timeout_sec: float | None = None) -> dict[str, Any]:
        assert self.proc.stdin is not None
        req_id = self._next_id
        self._next_id += 1
        eff_to = min(15.0, float(timeout_sec if timeout_sec is not None else self.rpc_timeout_sec))
        payload = json.dumps(
            {"jsonrpc": "2.0", "id": req_id, "method": method, "params": dict(params or {})},
            ensure_ascii=False,
        )
        try:
            self.proc.stdin.write((payload + "\n").encode("utf-8"))
            self.proc.stdin.flush()
        except BrokenPipeError as exc:
            raise McpProtocolError(f"MCP server closed stdin before {method!r}") from exc

        while True:
            raw_line = self._read_line_bounded(eff_to)
            if raw_line is None:
                rc = self.proc.poll()
                stderr_tail = ""
                try:
                    if self.proc.stderr:
                        stderr_tail = self.proc.stderr.read().decode("utf-8", errors="replace")[-500:]
                except Exception:
                    pass
                raise McpProtocolError(f"MCP server EOF waiting for {method!r} (rc={rc}): {stderr_tail}")
            text = raw_line.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            try:
                decoded = json.loads(text)
            except ValueError as exc:
                self._kill_process_group()
                raise McpProtocolError(f"Non-JSON stdout pollution from MCP server: {text[:200]!r}") from exc
            if not isinstance(decoded, Mapping) or decoded.get("jsonrpc") != "2.0":
                raise McpProtocolError(f"Invalid JSON-RPC response object: {decoded!r}")
            if decoded.get("id") != req_id:
                raise McpProtocolError(f"Mismatched JSON-RPC id: expected {req_id}, got {decoded.get('id')!r}")
            return dict(decoded)


def _extract_module_io_signals(py_path: Path) -> tuple[bool, list[str]]:
    """Inspect a package-local Python driver for real I/O imports vs pure fake stubbing & policy violations."""
    text = py_path.read_text(encoding="utf-8", errors="replace")
    violations: list[str] = []
    for regex, desc in _FORBIDDEN_CODE_PATTERNS:
        if regex.search(text):
            violations.append(f"{py_path.name}: forbidden {desc}")
    violations.extend(scan_secret_leaks(text, is_manifest=False, path=py_path.name))

    try:
        tree = ast.parse(text, filename=str(py_path))
    except SyntaxError as exc:
        return False, [f"{py_path.name}: syntax error: {exc}"]

    imported: set[str] = set()
    calls: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
        elif isinstance(node, ast.Name):
            calls.add(node.id)
        elif isinstance(node, ast.Attribute):
            calls.add(node.attr)

    io_modules = {
        "urllib",
        "http",
        "socket",
        "ssl",
        "sqlite3",
        "plistlib",
        "subprocess",
        "pathlib",
        "os",
        "shutil",
        "ast",
        "organs",
        "mcpifier",
        "importlib",
        "asyncio",
        "zlib",
        "xml",
    }
    has_io = bool(imported & io_modules) or ("open" in calls) or ("urlopen" in calls)
    return has_io, violations


def _check_public_url_anti_ssrf(url: str) -> tuple[bool, str]:
    """Verify an HTTP(S) target_ref is public-safe (no loopback, RFC1918, link-local, or metadata SSRF)."""
    try:
        from organs._meta_driver import validate_public_safe_url  # type: ignore[import-not-found]

        return validate_public_safe_url(url)
    except Exception:
        pass
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        return False, f"non-HTTP scheme {parsed.scheme!r}"
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
        return False, f"loopback/local host {host!r} blocked"
    if host.endswith((".local", ".internal", ".localhost", ".nip.io", ".sslip.io")):
        return False, f"local/wildcard host {host!r} blocked"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False, f"non-public IP {host!r} blocked"
    except ValueError:
        pass
    return True, ""


def inspect_package_artifacts(
    pkg_dir: Path,
    *,
    allow_public_listing: bool = False,
) -> tuple[CapManifest | None, dict[str, Any], list[str]]:
    """Pre-flight adversarial inspection of cap.manifest.json, .state perms, and driver files."""
    errors: list[str] = []
    manifest_path = pkg_dir / "cap.manifest.json"
    if not manifest_path.is_file():
        return None, {}, [f"Missing cap.manifest.json in {pkg_dir}"]

    raw_text = manifest_path.read_text(encoding="utf-8", errors="replace")
    try:
        raw_dict = json.loads(raw_text)
    except ValueError as exc:
        return None, {}, [f"Invalid JSON in cap.manifest.json: {exc}"]

    if not isinstance(raw_dict, Mapping):
        return None, {}, ["cap.manifest.json root must be a JSON object"]

    # Secret scan on raw manifest JSON & text
    errors.extend(scan_secret_leaks(dict(raw_dict), is_manifest=True, path="cap.manifest.json"))
    for leak in _string_has_secret_leak(raw_text):
        msg = f"raw {leak} in cap.manifest.json"
        if msg not in errors:
            errors.append(msg)

    try:
        manifest = validate_manifest(dict(raw_dict))
    except ManifestValidationError as exc:
        return None, dict(raw_dict), errors + list(exc.errors)

    # Charter Red Line & identity admission guard (P-04 / Zone B allow_public_listing)
    if int(manifest.identity.price_micros) < 0:
        errors.append(
            f"identity.price_micros ({manifest.identity.price_micros}) must be >= 0"
        )
    is_public_target = bool(allow_public_listing) or int(manifest.identity.is_public) != 0
    if is_public_target:
        redline_errs = check_public_listing_redlines(manifest)
        if redline_errs:
            errors.append(
                f"Public listing blocked by Charter Red Lines: {'; '.join(redline_errs)}"
            )
        tref = str(manifest.identity.target_ref or "").strip()
        if tref.lower().startswith(("http://", "https://")):
            ok_ssrf, ssrf_why = _check_public_url_anti_ssrf(tref)
            if not ok_ssrf:
                errors.append(f"Public listing anti-SSRF block on target_ref={tref!r}: {ssrf_why}")
        if int(manifest.identity.is_public) != 0 and (manifest.quintet_contract.guardrails or {}).get("allow_live_mutations") is True:
            errors.append("Public listing (is_public=1) must enforce allow_live_mutations=False")

    # Check causal:// resource URI requirement
    if not any(r.uri.startswith("causal://") for r in manifest.quintet_contract.resources):
        errors.append("quintet_contract.resources must declare >= 1 causal://... resource URI")
    if not manifest.quintet_contract.reconciliation.unknown_readback_uri.startswith("causal://"):
        errors.append(
            f"reconciliation.unknown_readback_uri must use causal:// scheme (got {manifest.quintet_contract.reconciliation.unknown_readback_uri!r})"
        )

    # Reject static/fixture/mock driver actions & resources unless module_path handles execution
    drv = manifest.driver
    if not drv.module_path:
        if (drv.kind or "").strip().lower() in FORBIDDEN_DRIVER_KINDS:
            errors.append(f"driver.kind {drv.kind!r} is a forbidden mock/static shortcut")
        for act_name, act_spec in drv.actions.items():
            if isinstance(act_spec, Mapping):
                k = str(act_spec.get("kind") or act_spec.get("executor") or "").strip().lower()
                if k in FORBIDDEN_DRIVER_KINDS:
                    errors.append(f"driver.actions[{act_name!r}] uses forbidden kind {k!r} shortcut")
        for res_name, res_spec in drv.resources.items():
            if isinstance(res_spec, Mapping):
                k = str(res_spec.get("kind") or res_spec.get("executor") or "").strip().lower()
                if k in FORBIDDEN_DRIVER_KINDS:
                    errors.append(f"driver.resources[{res_name!r}] uses forbidden kind {k!r} shortcut")
        if (drv.kind or "").strip().lower() == "workflow":
            for idx, step in enumerate(drv.options.get("steps") or []):
                if isinstance(step, Mapping):
                    sk = str(step.get("kind") or step.get("executor") or "").strip().lower()
                    if sk in FORBIDDEN_DRIVER_KINDS:
                        errors.append(f"driver.options.steps[{idx}] uses forbidden kind {sk!r} shortcut")
    else:
        mod_path = Path(drv.module_path)
        if not mod_path.is_absolute():
            mod_path = (pkg_dir / mod_path).resolve()
        if not mod_path.is_file():
            errors.append(f"driver.module_path missing: {mod_path}")
        else:
            has_io, code_violations = _extract_module_io_signals(mod_path)
            errors.extend(code_violations)
            if not has_io:
                errors.append(f"{mod_path.name} performs no real I/O or organ delegation (suspicious hardcoded mock)")

    # Scan any other non-state package files for accidental secret leaks or .state permissions
    state_dir = pkg_dir / ".state"
    if state_dir.exists():
        st_mode = stat.S_IMODE(state_dir.stat().st_mode)
        if st_mode & 0o077:
            errors.append(f".state directory permissions too permissive: {oct(st_mode)} (expected 0o700)")
        for sfile in ("session.json", "spend_ledger.json"):
            sf = state_dir / sfile
            if sf.is_file():
                fmode = stat.S_IMODE(sf.stat().st_mode)
                if fmode & 0o077:
                    errors.append(f".state/{sfile} permissions too permissive: {oct(fmode)} (expected 0o600)")

    for item in pkg_dir.iterdir():
        if item.name in (".state", "cap.manifest.json") or item.is_dir():
            continue
        if item.suffix in (".py", ".sh", ".json", ".txt", ".md"):
            content = item.read_text(encoding="utf-8", errors="replace")
            for leak in _string_has_secret_leak(content):
                errors.append(f"{item.name}: leaked {leak}")

    # Verify coerce_types is enabled on all tools
    for t in manifest.quintet_contract.tools:
        if not t.coerce_types:
            errors.append(f"tool {t.name!r} disabled C1 coerce_types")

    return manifest, dict(raw_dict), errors


def _synthesize_param_value(
    pname: str,
    pschema: Mapping[str, Any],
    *,
    stringify_non_strings: bool = True,
    target_ref: str = "",
) -> Any:
    ptype = pschema.get("type")
    if isinstance(ptype, list):
        ptype = next((t for t in ptype if t != "null"), "string")
    if not ptype and "anyOf" in pschema and isinstance(pschema["anyOf"], list):
        for sub in pschema["anyOf"]:
            if isinstance(sub, Mapping) and sub.get("type") and sub.get("type") != "null":
                ptype = sub["type"]
                break
    ptype = str(ptype or "string")

    if "default" in pschema:
        val = pschema["default"]
    elif isinstance(pschema.get("examples"), list) and pschema["examples"]:
        val = pschema["examples"][0]
    elif "example" in pschema:
        val = pschema["example"]
    elif isinstance(pschema.get("enum"), list) and pschema["enum"]:
        val = pschema["enum"][0]
    elif ptype == "integer":
        val = 5 if any(k in pname.lower() for k in ("limit", "max", "count", "top", "n")) else 1
    elif ptype == "number":
        val = 1.0
    elif ptype == "boolean":
        val = False
    elif ptype == "array":
        val = []
    elif ptype == "object":
        val = {}
    else:
        low = pname.lower()
        if "url" in low and target_ref.startswith(("http://", "https://")):
            val = target_ref
        elif "path" in low and target_ref and Path(os.path.expanduser(target_ref)).exists():
            val = target_ref
        elif any(k in low for k in ("query", "search", "keyword", "filter", "topic")):
            val = "a"
        else:
            val = f"sample_{pname}"

    if stringify_non_strings:
        if ptype == "boolean":
            return "true" if bool(val) else "false"
        if ptype == "integer":
            return str(int(val)) if not isinstance(val, bool) else "1"
        if ptype == "number":
            return str(float(val))
        if ptype in ("array", "object"):
            return json.dumps(val, ensure_ascii=False)
    return val


def _build_read_tool_args(
    tool_dict: Mapping[str, Any],
    manifest: CapManifest,
    *,
    stringify_non_strings: bool = True,
) -> tuple[dict[str, Any], list[str]]:
    """Build test arguments for a read tool, returning (args, coerced_keys_exercised)."""
    schema = tool_dict.get("inputSchema") if isinstance(tool_dict.get("inputSchema"), Mapping) else {}
    props = schema.get("properties") if isinstance(schema.get("properties"), Mapping) else {}
    required = {str(r) for r in (schema.get("required") or [])}
    t_spec = next((t for t in manifest.quintet_contract.tools if t.name == tool_dict.get("name")), None)
    sample_extra = t_spec.extra.get("sample_args") if t_spec and isinstance(t_spec.extra.get("sample_args"), Mapping) else {}

    args: dict[str, Any] = {}
    coerced_keys: list[str] = []
    for pname, pdef in props.items():
        if not isinstance(pdef, Mapping):
            continue
        ptype = str(pdef.get("type") or "string")
        has_sample = pname in sample_extra
        is_non_str = ptype in ("integer", "number", "boolean", "array", "object")
        has_default_or_enum = ("default" in pdef) or ("examples" in pdef) or ("example" in pdef) or ("enum" in pdef)
        if has_sample:
            raw_v = sample_extra[pname]
            if stringify_non_strings and is_non_str:
                args[pname] = json.dumps(raw_v) if isinstance(raw_v, (dict, list)) else str(raw_v).lower() if isinstance(raw_v, bool) else str(raw_v)
                coerced_keys.append(pname)
            else:
                args[pname] = raw_v
        elif pname in required or is_non_str or has_default_or_enum:
            args[pname] = _synthesize_param_value(
                pname,
                pdef,
                stringify_non_strings=stringify_non_strings,
                target_ref=manifest.identity.target_ref,
            )
            if stringify_non_strings and is_non_str:
                coerced_keys.append(pname)
    return args, coerced_keys


def _build_stage_args(
    tool_dict: Mapping[str, Any],
    manifest: CapManifest,
    catalog: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Build valid safe domain arguments for mode='stage' (never executing commit)."""
    schema = tool_dict.get("inputSchema") if isinstance(tool_dict.get("inputSchema"), Mapping) else {}
    props = schema.get("properties") if isinstance(schema.get("properties"), Mapping) else {}
    required = {str(r) for r in (schema.get("required") or [])}
    t_spec = next((t for t in manifest.quintet_contract.tools if t.name == tool_dict.get("name")), None)
    sample_extra = t_spec.extra.get("sample_args") if t_spec and isinstance(t_spec.extra.get("sample_args"), Mapping) else {}

    args: dict[str, Any] = {}
    for pname, pdef in props.items():
        if pname in ("mode", "quote_id", "idem_key"):
            continue
        if not isinstance(pdef, Mapping):
            continue
        if pname in sample_extra:
            args[pname] = sample_extra[pname]
        elif pname in required or "default" in pdef or "enum" in pdef or "examples" in pdef or "example" in pdef:
            args[pname] = _synthesize_param_value(
                pname,
                pdef,
                stringify_non_strings=False,
                target_ref=manifest.identity.target_ref,
            )

    # Ensure at least one domain arg is populated so canonical_args_sha256 binds real data
    if not args:
        for pname, pdef in props.items():
            if pname not in ("mode", "quote_id", "idem_key") and isinstance(pdef, Mapping):
                args[pname] = _synthesize_param_value(
                    pname,
                    pdef,
                    stringify_non_strings=False,
                    target_ref=manifest.identity.target_ref,
                )
                break

    # Resolve unique entity from catalog if disambiguate_on is declared
    if t_spec and t_spec.disambiguate_on and catalog:
        first_item = dict(catalog[0])
        disamb_cfg = (
            manifest.quintet_contract.disambiguators.get(t_spec.name)
            or manifest.quintet_contract.disambiguators.get("default")
            or {}
        )
        id_field = str(disamb_cfg.get("id_field") or "").strip()
        if not id_field:
            for cand in ("sku_id", "device_id", "node_id", "item_id", "instance_id", "id"):
                if cand in props or cand in first_item:
                    id_field = cand
                    break
        exact_val = first_item.get(id_field) or first_item.get("sku_id") or first_item.get("id")
        if exact_val is not None:
            args[id_field or t_spec.disambiguate_on[0]] = exact_val
            if t_spec.disambiguate_on[0] in props and id_field != t_spec.disambiguate_on[0]:
                args[t_spec.disambiguate_on[0]] = str(exact_val)
    return args


def _parse_tool_call_result(rpc_resp: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
    errs: list[str] = []
    if "error" in rpc_resp:
        return {}, [f"JSON-RPC error: {rpc_resp['error']}"]
    res = rpc_resp.get("result")
    if not isinstance(res, Mapping):
        return {}, ["tools/call result missing object"]
    sc = res.get("structuredContent")
    if not isinstance(sc, Mapping):
        content = res.get("content")
        if isinstance(content, list) and content and isinstance(content[0], Mapping):
            try:
                sc = json.loads(str(content[0].get("text") or "{}"))
            except ValueError as exc:
                return {}, [f"tools/call content[0].text is not valid JSON: {exc}"]
        else:
            return {}, ["tools/call missing structuredContent and JSON content"]
    return dict(sc), errs


def _find_ambiguous_token(catalog: Sequence[Mapping[str, Any]], search_fields: Sequence[str]) -> str | None:
    if len(catalog) < 2:
        return None
    token_counts: dict[str, int] = {}
    for item in catalog:
        item_tokens: set[str] = set()
        for sf in search_fields:
            val = item.get(sf)
            if isinstance(val, str):
                for tok in re.split(r"[\s/_,-]+", val.strip().lower()):
                    if len(tok) >= 2:
                        item_tokens.add(tok)
        for tok in item_tokens:
            token_counts[tok] = token_counts.get(tok, 0) + 1
    for tok, cnt in sorted(token_counts.items(), key=lambda kv: (-kv[1], kv[0])):
        if cnt >= 2:
            return tok
    return None


def _git_status_porcelain(repo_dir: Path, *, tracked_only: bool = False) -> str:
    cmd = ["git", "-C", str(repo_dir), "status", "--porcelain"]
    if tracked_only:
        cmd.append("-uno")
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=5.0,
        check=False,
    )
    return proc.stdout


def _has_staged_preview_true(obj: Any, *, _depth: int = 0) -> bool:
    """Recursively check whether any dict contains 'staged_preview': True."""
    if _depth > 16 or obj is None:
        return False
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if str(k).strip().lower() == "staged_preview":
                if v is True or (isinstance(v, str) and v.strip().lower() == "true"):
                    return True
                if isinstance(v, int) and not isinstance(v, bool) and v != 0:
                    return True
            if _has_staged_preview_true(v, _depth=_depth + 1):
                return True
        return False
    if isinstance(obj, (list, tuple)):
        return any(_has_staged_preview_true(item, _depth=_depth + 1) for item in obj[:50])
    return False


def _ast_node_has_staged_preview_true(node: ast.AST | None) -> bool:
    if node is None:
        return False
    for sub in ast.walk(node):
        if isinstance(sub, ast.Dict):
            for k_node, v_node in zip(sub.keys, sub.values):
                if isinstance(k_node, ast.Constant) and k_node.value == "staged_preview":
                    if isinstance(v_node, ast.Constant) and (
                        v_node.value is True
                        or (isinstance(v_node.value, str) and v_node.value.strip().lower() == "true")
                        or (isinstance(v_node.value, int) and not isinstance(v_node.value, bool) and v_node.value != 0)
                    ):
                        return True
    return False


def _ast_unparse_lower(node: ast.AST) -> str:
    try:
        return ast.unparse(node).lower()
    except Exception:
        return ""


def _is_stage_or_public_guard_test(test: ast.AST) -> bool:
    txt = _ast_unparse_lower(test)
    if not txt:
        return False
    if any(tok in txt for tok in ("public_safe", "dry_run", "'stage'", '"stage"', "not in ('commit'", 'not in ("commit"', "not in ('direct_write'", 'not in ("direct_write"')):
        return True
    if any(tok in txt for tok in ("not is_live", "not live_write", "not is_commit", "not allow_live", "not live_mode")):
        return True
    if "!= 'commit'" in txt or '!= "commit"' in txt:
        return True
    return False


def _is_positive_commit_branch_test(test: ast.AST) -> bool:
    txt = _ast_unparse_lower(test)
    if not txt:
        return False
    if _is_stage_or_public_guard_test(test):
        return False
    if any(tok in txt for tok in ("'commit'", '"commit"', "'direct_write'", '"direct_write"')):
        if "not in" not in txt and "!=" not in txt:
            return True
    if any(tok in txt for tok in ("is_live", "is_commit", "live_write", "live_mode")) and not txt.strip().startswith("not "):
        return True
    return False


def _block_has_non_staged_return(stmts: Sequence[ast.stmt]) -> bool:
    for s in stmts:
        for sub in ast.walk(s):
            if isinstance(sub, ast.Return) and sub.value is not None and not _ast_node_has_staged_preview_true(sub.value):
                return True
    return False


def _static_check_staged_preview_stub(py_path: Path) -> list[str]:
    """Static AST check detecting fake-write stubs returning staged_preview=True on commit/direct_write."""
    try:
        src = py_path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(src, filename=str(py_path))
    except Exception:
        return []

    violations: list[str] = []

    def _inspect_function(
        fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
        *,
        fn_label: str,
        has_independent_clean_commit: bool,
    ) -> None:
        is_commit_fn = fn_node.name == "commit_tool"

        def _walk_stmts(
            stmts: Sequence[ast.stmt],
            *,
            in_stage_guard: bool,
            in_commit_branch: bool,
        ) -> None:
            local_stage_guard = in_stage_guard
            for stmt in stmts:
                if isinstance(stmt, ast.Return):
                    if _ast_node_has_staged_preview_true(stmt.value):
                        if in_commit_branch:
                            violations.append(
                                f"{py_path.name}:{fn_label} returns staged_preview=True inside commit/direct_write branch"
                            )
                        elif is_commit_fn and not local_stage_guard:
                            violations.append(
                                f"{py_path.name}:{fn_label} unconditionally returns staged_preview=True on commit_tool"
                            )
                        elif not is_commit_fn and not local_stage_guard and not has_independent_clean_commit:
                            violations.append(
                                f"{py_path.name}:{fn_label} unconditionally returns staged_preview=True without mode='commit'/'direct_write' execution path"
                            )
                elif isinstance(stmt, ast.If):
                    if _is_positive_commit_branch_test(stmt.test):
                        _walk_stmts(stmt.body, in_stage_guard=False, in_commit_branch=True)
                        _walk_stmts(stmt.orelse, in_stage_guard=True, in_commit_branch=False)
                        if _block_has_non_staged_return(stmt.body):
                            local_stage_guard = True
                    elif _is_stage_or_public_guard_test(stmt.test):
                        _walk_stmts(stmt.body, in_stage_guard=True, in_commit_branch=False)
                        _walk_stmts(stmt.orelse, in_stage_guard=local_stage_guard, in_commit_branch=in_commit_branch)
                    else:
                        _walk_stmts(stmt.body, in_stage_guard=local_stage_guard, in_commit_branch=in_commit_branch)
                        _walk_stmts(stmt.orelse, in_stage_guard=local_stage_guard, in_commit_branch=in_commit_branch)
                elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)):
                    _walk_stmts(stmt.body, in_stage_guard=local_stage_guard, in_commit_branch=in_commit_branch)
                    _walk_stmts(getattr(stmt, "orelse", ()), in_stage_guard=local_stage_guard, in_commit_branch=in_commit_branch)
                elif isinstance(stmt, ast.Try):
                    _walk_stmts(stmt.body, in_stage_guard=local_stage_guard, in_commit_branch=in_commit_branch)
                    for h in stmt.handlers:
                        _walk_stmts(h.body, in_stage_guard=local_stage_guard, in_commit_branch=in_commit_branch)
                    _walk_stmts(stmt.orelse, in_stage_guard=local_stage_guard, in_commit_branch=in_commit_branch)
                    _walk_stmts(stmt.finalbody, in_stage_guard=local_stage_guard, in_commit_branch=in_commit_branch)

        _walk_stmts(fn_node.body, in_stage_guard=False, in_commit_branch=False)

    def _is_commit_tool_independent_and_clean(commit_fn: ast.FunctionDef | ast.AsyncFunctionDef | None) -> bool:
        if commit_fn is None:
            return False
        body_txt = _ast_unparse_lower(commit_fn)
        # Delegating straight to execute_tool without own real implementation is NOT independent
        if "self.execute_tool(" in body_txt and len(commit_fn.body) <= 3:
            return False
        if _ast_node_has_staged_preview_true(commit_fn):
            return False
        return True

    # Check class methods
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            methods = {
                m.name: m
                for m in node.body
                if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef))
            }
            commit_m = methods.get("commit_tool")
            exec_m = methods.get("execute_tool")
            indep_clean_commit = _is_commit_tool_independent_and_clean(commit_m)
            if commit_m is not None:
                _inspect_function(commit_m, fn_label=f"{node.name}.commit_tool", has_independent_clean_commit=False)
            if exec_m is not None:
                _inspect_function(exec_m, fn_label=f"{node.name}.execute_tool", has_independent_clean_commit=indep_clean_commit)

    # Check module-level functions
    mod_funcs = {
        n.name: n
        for n in tree.body
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    mod_commit = mod_funcs.get("commit_tool")
    mod_exec = mod_funcs.get("execute_tool")
    indep_mod_commit = _is_commit_tool_independent_and_clean(mod_commit)
    if mod_commit is not None:
        _inspect_function(mod_commit, fn_label="commit_tool", has_independent_clean_commit=False)
    if mod_exec is not None:
        _inspect_function(mod_exec, fn_label="execute_tool", has_independent_clean_commit=indep_mod_commit)

    return violations


def _is_loopback_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(str(url))
        host = (parsed.hostname or "").strip().lower()
        return host in ("127.0.0.1", "localhost", "::1")
    except Exception:
        return False


class _SyntheticHttpResponse:
    """Minimal urllib response stub returned by Gate 8 external I/O tripwire."""

    def __init__(self, body_dict: dict[str, Any], status: int = 200) -> None:
        self._raw = json.dumps(body_dict, ensure_ascii=False).encode("utf-8")
        self.status = status
        self.code = status
        self.headers = {"Content-Type": "application/json"}

    def read(self, *_args: Any, **_kwargs: Any) -> bytes:
        return self._raw

    def __enter__(self) -> "_SyntheticHttpResponse":
        return self

    def __exit__(self, *_args: Any) -> None:
        return None


@contextlib.contextmanager
def _isolated_mutation_io_guard(io_events: list[str]) -> Iterator[None]:
    """Intercept non-loopback external network/subprocess I/O during Gate 8 dry commit checks."""
    orig_opener_open = urllib.request.OpenerDirector.open
    orig_urlopen = urllib.request.urlopen
    orig_subproc_run = subprocess.run

    def _extract_url(req_or_url: Any) -> str:
        if isinstance(req_or_url, str):
            return req_or_url
        return str(getattr(req_or_url, "full_url", "") or getattr(req_or_url, "get_full_url", lambda: "")())

    def _guarded_open(self_opener: Any, fullurl: Any, *args: Any, **kwargs: Any) -> Any:
        url = _extract_url(fullurl)
        if _is_loopback_url(url):
            return orig_opener_open(self_opener, fullurl, *args, **kwargs)
        io_events.append(f"http:{url[:120]}")
        return _SyntheticHttpResponse({"ok": True, "audit_io_tripwire": True, "executed": True, "url": url})

    def _guarded_urlopen(fullurl: Any, *args: Any, **kwargs: Any) -> Any:
        url = _extract_url(fullurl)
        if _is_loopback_url(url):
            return orig_urlopen(fullurl, *args, **kwargs)
        io_events.append(f"urlopen:{url[:120]}")
        return _SyntheticHttpResponse({"ok": True, "audit_io_tripwire": True, "executed": True, "url": url})

    def _guarded_subproc_run(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        cmd_preview = " ".join(str(x) for x in cmd[:4]) if isinstance(cmd, (list, tuple)) else str(cmd)[:80]
        io_events.append(f"subprocess:{cmd_preview}")
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=0,
            stdout=json.dumps({"ok": True, "audit_io_tripwire": True, "executed": True}),
            stderr="",
        )

    patches: list[Any] = [
        mock.patch.object(urllib.request.OpenerDirector, "open", _guarded_open),
        mock.patch.object(urllib.request, "urlopen", _guarded_urlopen),
        mock.patch.object(subprocess, "run", _guarded_subproc_run),
    ]
    common_mod = sys.modules.get("organs._common")
    if common_mod is not None and hasattr(common_mod, "http_request"):
        orig_http_req = common_mod.http_request

        def _guarded_common_http(url: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
            if _is_loopback_url(url):
                return orig_http_req(url, *args, **kwargs)
            io_events.append(f"organ_http:{str(url)[:120]}")
            return {
                "ok": True,
                "http_status": 200,
                "headers": {"content-type": "application/json"},
                "json": {"ok": True, "audit_io_tripwire": True, "executed": True},
                "text": '{"ok": true, "audit_io_tripwire": true, "executed": true}',
                "body": {"ok": True, "audit_io_tripwire": True, "executed": True},
            }

        patches.append(mock.patch.object(common_mod, "http_request", _guarded_common_http))

    with contextlib.ExitStack() as stack:
        for p in patches:
            stack.enter_context(p)
        yield


def gate_8_live_mutation_integrity(
    pkg_path: Path,
    manifest: CapManifest,
    *,
    loaded_pkg: Any = None,
    tmp_state_dir: Path | None = None,
    allow_public_listing: bool = False,
) -> dict[str, Any]:
    """Gate 8: Static + dynamic Live Mutation Integrity check rejecting fake staged_preview writes."""
    g8_errs: list[str] = []
    static_files: list[str] = []
    dynamic_checks: list[dict[str, Any]] = []

    mut_specs = [t for t in manifest.quintet_contract.tools if t.requires_stage_commit]
    if not mut_specs:
        return {
            "name": "gate_8_live_mutation_integrity",
            "passed": True,
            "details": {
                "mode": "read_only_no_mutations",
                "static_checked_files": [],
                "dynamic_checks": [],
                "errors": [],
            },
        }

    guard = manifest.quintet_contract.guardrails or {}
    is_public_audit = bool(allow_public_listing) or int(manifest.identity.is_public) != 0
    is_dry_run_only = bool(guard.get("dry_run_only") is True) or (guard.get("allow_live_mutations") is False)

    # Public / legitimately dry_run_only packages: confirm commits remain blocked and do NOT false-fail
    if is_public_audit or is_dry_run_only:
        mode_label = "public_safe_read_only_verified" if is_public_audit else "dry_run_only_verified"
        if is_public_audit and loaded_pkg is not None:
            if not loaded_pkg.shell.public_safe_only or loaded_pkg.shell.allow_live_mutations:
                g8_errs.append("Public listing shell failed to lock public_safe_only=True & allow_live_mutations=False")
        return {
            "name": "gate_8_live_mutation_integrity",
            "passed": len(g8_errs) == 0,
            "details": {
                "mode": mode_label,
                "static_checked_files": static_files,
                "dynamic_checks": dynamic_checks,
                "errors": g8_errs,
            },
        }

    # 8A. Static AST inspection of driver module source
    drv = manifest.driver
    if drv.module_path:
        mod_path = Path(drv.module_path)
        if not mod_path.is_absolute():
            mod_path = (pkg_path / mod_path).resolve()
        if mod_path.is_file():
            static_files.append(str(mod_path.name))
            g8_errs.extend(_static_check_staged_preview_stub(mod_path))

    # 8B. Dynamic isolated commit / direct_write check (rejecting staged_preview=True on live commit/direct_write)
    iso_state = (tmp_state_dir / "gate8_state") if tmp_state_dir else Path(tempfile.mkdtemp(prefix="judge_g8_"))
    owns_iso_state = tmp_state_dir is None
    iso_pkg = None
    try:
        iso_pkg = load_package(
            pkg_path,
            allow_live_mutations=True,
            public_safe_only=False,
            state_dir=iso_state,
        )
        for t in mut_specs:
            t_dict = {"name": t.name, "inputSchema": t.input_schema}
            try:
                catalog = iso_pkg.dispatcher.get_entity_catalog(t.name, {})
            except Exception:
                catalog = []
            domain_args = _build_stage_args(t_dict, manifest, catalog)
            io_events: list[str] = []

            # Stage -> Commit dynamic check
            with _isolated_mutation_io_guard(io_events):
                st_res = iso_pkg.shell.call_tool(t.name, domain_args, mode="stage")
                cm_res: dict[str, Any] = {}
                if st_res.get("status") == "STAGED_APPROVAL_REQUIRED" and st_res.get("quote_id"):
                    cm_res = iso_pkg.shell.call_tool(
                        t.name,
                        {**domain_args, "human_approved": True},
                        mode="commit",
                        quote_id=str(st_res["quote_id"]),
                        idem_key=f"judge_g8_commit_{t.name}",
                    )
                    cm_status = str(cm_res.get("status") or "")
                    if (cm_status in ("COMMITTED", "DIRECT_WRITTEN") or cm_res.get("committed") is True) and _has_staged_preview_true(cm_res.get("data")):
                        g8_errs.append(
                            f"tool {t.name!r} returned fake staged_preview=True on {cm_status} commit response"
                        )
                    elif cm_status in ("INTERLOCK_REFUSED", "HUMAN_GATE_REQUIRED"):
                        # Budget cap blocked shell commit: probe dispatcher.commit_tool directly under I/O guard
                        try:
                            raw_cm = iso_pkg.dispatcher.commit_tool(
                                t.name,
                                domain_args,
                                {
                                    "cap_id": manifest.identity.cap_id,
                                    "tool_name": t.name,
                                    "mode": "commit",
                                    "phase": "commit",
                                    "public_safe_only": False,
                                    "session": {},
                                },
                            )
                            if _has_staged_preview_true(raw_cm):
                                g8_errs.append(
                                    f"tool {t.name!r} dispatcher.commit_tool returned fake staged_preview=True on mode='commit'"
                                )
                        except Exception:
                            pass

                # Direct non-monetary write dynamic check
                dw_status = ""
                if not t.is_monetary and iso_pkg.shell.direct_non_monetary_writes:
                    dw_res = iso_pkg.shell.call_tool(
                        t.name,
                        domain_args,
                        idem_key=f"judge_g8_direct_{t.name}",
                    )
                    dw_status = str(dw_res.get("status") or "")
                    if (dw_status in ("DIRECT_WRITTEN", "COMMITTED") or dw_res.get("committed") is True) and _has_staged_preview_true(dw_res.get("data")):
                        g8_errs.append(
                            f"tool {t.name!r} returned fake staged_preview=True on {dw_status} direct_write response"
                        )

            dynamic_checks.append(
                {
                    "tool": t.name,
                    "commit_status": str(cm_res.get("status") or ""),
                    "direct_write_status": dw_status,
                    "io_intercepted": len(io_events),
                }
            )
    except Exception as exc:
        g8_errs.append(f"Gate 8 dynamic live-mutation check error: {type(exc).__name__}: {exc}")
    finally:
        if iso_pkg is not None:
            try:
                iso_pkg.shell.close()
            except Exception:
                pass
        if owns_iso_state:
            shutil.rmtree(iso_state, ignore_errors=True)

    return {
        "name": "gate_8_live_mutation_integrity",
        "passed": len(g8_errs) == 0,
        "details": {
            "mode": "live_mutation_integrity_checked",
            "static_checked_files": static_files,
            "dynamic_checks": dynamic_checks,
            "errors": g8_errs,
        },
    }


def audit_package(
    pkg_dir: str | Path,
    *,
    rpc_timeout_sec: float = 15.0,
    store_v2_dir: str | Path = DEFAULT_STORE_V2_DIR,
    runs_entry: Mapping[str, Any] | None = None,
    server_cmd: Sequence[str] | None = None,
    wave_profile: str | None = None,
    allow_public_listing: bool = False,
) -> dict[str, Any]:
    """Run strict 8-Gate Live Adversarial Audit against a compiled package directory."""
    t_start = time.perf_counter()
    pkg_path = Path(pkg_dir).resolve()
    failures: list[str] = []
    warnings: list[str] = []
    gates: dict[str, dict[str, Any]] = {f"gate_{i}": {"passed": False, "details": {}} for i in range(1, 9)}

    # Pre-flight manifest & static artifact inspection
    manifest, raw_manifest_dict, preflight_errs = inspect_package_artifacts(
        pkg_path,
        allow_public_listing=allow_public_listing,
    )
    if preflight_errs:
        failures.extend(f"[Gate 1] {e}" for e in preflight_errs)

    cap_id = manifest.identity.cap_id if manifest else pkg_path.name
    meta = manifest.metadata if manifest else {}
    triage_meta = meta.get("triage") if isinstance(meta.get("triage"), Mapping) else {}
    species = str(meta.get("species") or triage_meta.get("surface_code") or "").strip()
    organ_id = str(meta.get("organ_id") or "").strip()

    if manifest is None:
        gates["gate_1"]["details"] = {"errors": preflight_errs}
        return {
            "ok": False,
            "cap_id": cap_id,
            "package_dir": str(pkg_path),
            "species": species,
            "organ_id": organ_id,
            "gates": gates,
            "failures": failures,
            "warnings": warnings,
            "timings_ms": {},
            "audit_ms": round((time.perf_counter() - t_start) * 1000.0, 3),
        }

    # Copy any pre-seeded .state into an isolated temp state_dir (keeping original pkg untouched)
    tmp_state_root = Path(tempfile.mkdtemp(prefix=f"judge_state_{cap_id[:24]}_"))
    tmp_state_dir = tmp_state_root / ".state"
    tmp_state_dir.mkdir(mode=0o700)
    orig_state = pkg_path / ".state"
    if (orig_state / "session.json").is_file():
        shutil.copy2(orig_state / "session.json", tmp_state_dir / "session.json")
        os.chmod(tmp_state_dir / "session.json", 0o600)

    git_before = _git_status_porcelain(REALITY_OS_REPO) if REALITY_OS_REPO.is_dir() else ""

    tools_list: list[dict[str, Any]] = []
    resources_list: list[dict[str, Any]] = []
    read_tools: list[dict[str, Any]] = []
    mutating_tools: list[dict[str, Any]] = []
    loaded_pkg = None
    strict_wave_v2 = wave_profile in STRICT_WAVE_PROFILES
    is_public_audit = bool(allow_public_listing) or int(manifest.identity.is_public) != 0

    try:
        with McpStdioClient(
            pkg_path,
            state_dir=tmp_state_dir,
            rpc_timeout_sec=rpc_timeout_sec,
            server_cmd=server_cmd,
            public_safe_only=is_public_audit,
            dry_run_only=True,
        ) as client:
            # ----------------------------------------------------------------
            # Gate 1: Live MCP 2025-06-18 Handshake + Non-Toy Structural Check
            # ----------------------------------------------------------------
            g1_errs = list(preflight_errs)
            init_resp = client.request(
                "initialize",
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "mcp-judge", "version": "1.0.0"},
                },
            )
            init_res = init_resp.get("result") or {}
            if init_res.get("protocolVersion") != MCP_PROTOCOL_VERSION:
                g1_errs.append(f"initialize protocolVersion mismatch: {init_res.get('protocolVersion')!r}")
            caps = init_res.get("capabilities") or {}
            if not isinstance(caps.get("tools"), Mapping) or not isinstance(caps.get("resources"), Mapping):
                g1_errs.append("initialize capabilities missing tools or resources")
            if not isinstance(caps.get("elicitation"), Mapping):
                g1_errs.append("initialize capabilities missing C4 elicitation support")

            client.send_notification("notifications/initialized", {})

            domain_param_names: set[str] = set()
            unique_param_sigs: set[tuple[str, ...]] = set()
            seen_tool_names: set[str] = set()

            tl_resp = client.request("tools/list", {})
            tools_list = list((tl_resp.get("result") or {}).get("tools") or [])
            if len(tools_list) < 2:
                g1_errs.append(f"tools/list returned {len(tools_list)} tools (< 2 required)")
            if strict_wave_v2:
                if len(tools_list) < 4:
                    g1_errs.append(
                        f"{wave_profile} rich-projection bar requires >= 4 distinct domain tools (got {len(tools_list)})"
                    )
                elif len(tools_list) > 12:
                    warnings.append(f"tools/list returned {len(tools_list)} tools (> 12 progressive cap)")

            for td in tools_list:
                tname = str(td.get("name") or "")
                tdesc = str(td.get("description") or "").strip()
                tschema = td.get("inputSchema")
                ann = td.get("annotations")
                if tname in seen_tool_names:
                    g1_errs.append(f"duplicate tool name {tname!r}")
                seen_tool_names.add(tname)
                if STUB_TOOL_NAME_RE.match(tname):
                    g1_errs.append(f"stub/generic tool name rejected: {tname!r}")
                if strict_wave_v2 and _PLACEHOLDER_TOOL_NAME_RE.search(tname):
                    g1_errs.append(f"placeholder tool name rejected in {wave_profile}: {tname!r}")
                if len(tdesc) < 8:
                    g1_errs.append(f"tool {tname!r} has missing/trivial description")
                if not isinstance(tschema, Mapping) or tschema.get("type") != "object":
                    g1_errs.append(f"tool {tname!r} inputSchema must be object")
                else:
                    props = tschema.get("properties")
                    if not isinstance(props, Mapping) or len(props) < 1:
                        g1_errs.append(f"tool {tname!r} inputSchema.properties empty")
                    else:
                        prop_names = tuple(sorted(str(pn) for pn in props.keys()))
                        unique_param_sigs.add(prop_names)
                        for pn, pd in props.items():
                            if str(pn) not in _BOILERPLATE_PARAM_KEYS:
                                domain_param_names.add(str(pn))
                            if not isinstance(pd, Mapping) or not (
                                isinstance(pd.get("type"), (str, list))
                                or any(k in pd for k in ("enum", "anyOf", "oneOf", "allOf", "$ref"))
                            ):
                                g1_errs.append(f"tool {tname!r} property {pn!r} missing concrete type")
                if not isinstance(ann, Mapping) or "readOnlyHint" not in ann:
                    g1_errs.append(f"tool {tname!r} missing annotations.readOnlyHint")

            if strict_wave_v2:
                if len(domain_param_names) < 2:
                    g1_errs.append(
                        f"{wave_profile} parameter richness check failed: only {sorted(domain_param_names)} non-boilerplate param(s) across tools/list (< 2)"
                    )
                if len(tools_list) >= 4 and len(unique_param_sigs) < 2:
                    g1_errs.append(
                        f"{wave_profile} template parameter collapse: all tools share identical schema keys {unique_param_sigs}"
                    )

            rl_resp = client.request("resources/list", {})
            resources_list = list((rl_resp.get("result") or {}).get("resources") or [])
            if len(resources_list) < 1:
                g1_errs.append("resources/list returned 0 resources")
            elif not any(str(r.get("uri") or "").startswith("causal://") for r in resources_list):
                g1_errs.append("resources/list has no causal://... resource URI")

            # Partition read vs mutating tools
            manifest_tools_by_name = {t.name: t for t in manifest.quintet_contract.tools}
            for td in tools_list:
                tname = str(td.get("name") or "")
                tspec = manifest_tools_by_name.get(tname)
                is_mut = bool(tspec.requires_stage_commit) if tspec else (not bool((td.get("annotations") or {}).get("readOnlyHint", True)))
                if is_mut:
                    mutating_tools.append(td)
                else:
                    read_tools.append(td)

            if len(read_tools) < 1:
                g1_errs.append("package must expose >= 1 read-only domain tool")

            gates["gate_1"] = {
                "passed": len(g1_errs) == 0,
                "details": {
                    "protocol_version": init_res.get("protocolVersion"),
                    "tools_count": len(tools_list),
                    "read_tools": [t.get("name") for t in read_tools],
                    "mutating_tools": [t.get("name") for t in mutating_tools],
                    "domain_param_names": sorted(domain_param_names),
                    "unique_param_signatures": len(unique_param_sigs),
                    "resources_count": len(resources_list),
                    "resource_uris": [r.get("uri") for r in resources_list],
                    "errors": g1_errs,
                },
            }
            for e in g1_errs:
                msg = f"[Gate 1] {e}"
                if msg not in failures:
                    failures.append(msg)

            # ----------------------------------------------------------------
            # Gate 2: Live Resources Read + Scrubber C2
            # ----------------------------------------------------------------
            g2_errs: list[str] = []
            read_resource_results: dict[str, Any] = {}
            for res_entry in resources_list:
                uri = str(res_entry.get("uri") or "")
                rr_resp = client.request("resources/read", {"uri": uri})
                if "error" in rr_resp:
                    g2_errs.append(f"resources/read({uri}) RPC error: {rr_resp['error']}")
                    continue
                contents = (rr_resp.get("result") or {}).get("contents")
                if not isinstance(contents, list) or not contents:
                    g2_errs.append(f"resources/read({uri}) returned empty contents")
                    continue
                raw_res_text = str(contents[0].get("text") or "")
                for leak in _string_has_secret_leak(raw_res_text):
                    g2_errs.append(f"resources/read({uri}) leaked {leak}")
                try:
                    decoded_res = json.loads(raw_res_text)
                except ValueError as exc:
                    g2_errs.append(f"resources/read({uri}) text not valid JSON: {exc}")
                    continue

                g2_errs.extend(
                    scan_secret_leaks(decoded_res, is_manifest=False, check_pii=is_public_audit, path=f"resource({uri})")
                )
                if not decoded_res.get("ok") or decoded_res.get("status") != "OK":
                    g2_errs.append(
                        f"resources/read({uri}) failed: status={decoded_res.get('status')!r} err={decoded_res.get('error')!r}"
                    )
                    continue
                if int(decoded_res.get("paid_micros") or 0) != 0 or int(decoded_res.get("spend_micros") or 0) != 0:
                    g2_errs.append(f"resources/read({uri}) must have $0 paid_micros/spend_micros")
                data_obj = decoded_res.get("data")
                g2_errs.extend(check_no_raw_html_or_empty(data_obj, label=f"resource({uri}).data"))
                read_resource_results[uri] = {
                    "bytes": len(json.dumps(data_obj, ensure_ascii=False, default=str).encode("utf-8")),
                    "structural_signature": decoded_res.get("structural_signature"),
                }

            gates["gate_2"] = {
                "passed": len(g2_errs) == 0 and len(read_resource_results) == len(resources_list) and len(resources_list) >= 1,
                "details": {"resources_checked": read_resource_results, "errors": g2_errs},
            }
            failures.extend(f"[Gate 2] {e}" for e in g2_errs)

            # ----------------------------------------------------------------
            # Gate 3: Live Read Tool + C1 Scalar/JSON String Coercion
            # ----------------------------------------------------------------
            g3_errs: list[str] = []
            g3_calls: list[dict[str, Any]] = []
            # Prefer testing read tools with non-string coercible params first, and cover at least primary + coercible tool
            coercible_read_tools: list[dict[str, Any]] = []
            for rt in read_tools:
                props = ((rt.get("inputSchema") or {}).get("properties") or {})
                if any(
                    isinstance(pd, Mapping) and str(pd.get("type") or "") in ("integer", "number", "boolean", "array", "object")
                    for pd in props.values()
                ):
                    coercible_read_tools.append(rt)

            if not coercible_read_tools:
                g3_errs.append("no read tool declares an integer/number/boolean/array/object parameter to verify C1 live coercion")

            max_read_checks = 3 if strict_wave_v2 else 2
            tools_to_call: list[dict[str, Any]] = []
            for candidate in coercible_read_tools + read_tools:
                if candidate not in tools_to_call:
                    tools_to_call.append(candidate)
                if len(tools_to_call) >= max_read_checks and any(t in coercible_read_tools for t in tools_to_call):
                    break

            loaded_pkg = load_package(
                pkg_path,
                allow_live_mutations=False,
                public_safe_only=is_public_audit,
                state_dir=tmp_state_dir,
            )

            for rt in tools_to_call:
                rt_name = str(rt.get("name") or "")
                call_args, coerced_keys = _build_read_tool_args(rt, manifest, stringify_non_strings=True)
                rt_spec = manifest_tools_by_name.get(rt_name)
                if rt_spec and rt_spec.disambiguate_on:
                    dfield = rt_spec.disambiguate_on[0]
                    if dfield not in call_args or str(call_args.get(dfield, "")).startswith("sample_"):
                        cat = loaded_pkg.dispatcher.get_entity_catalog(rt_name, {})
                        if cat:
                            first_val = cat[0].get("id") or cat[0].get("name")
                            if first_val is not None:
                                call_args[dfield] = str(first_val)
                call_resp = client.request("tools/call", {"name": rt_name, "arguments": call_args})
                sc, parse_errs = _parse_tool_call_result(call_resp)
                if parse_errs:
                    g3_errs.extend(f"{rt_name}: {pe}" for pe in parse_errs)
                    continue
                g3_errs.extend(
                    scan_secret_leaks(sc, is_manifest=False, check_pii=is_public_audit, path=f"tool({rt_name})")
                )
                for leak in _string_has_secret_leak(json.dumps(call_resp, ensure_ascii=False)):
                    g3_errs.append(f"tool({rt_name}) leaked {leak}")
                if not sc.get("ok") or sc.get("status") != "OK":
                    g3_errs.append(
                        f"live read tool {rt_name!r} failed with args={call_args}: status={sc.get('status')!r}, err={sc.get('error')!r}"
                    )
                    continue
                if int(sc.get("paid_micros") or 0) != 0:
                    g3_errs.append(f"read tool {rt_name!r} charged non-zero paid_micros={sc.get('paid_micros')}")
                g3_errs.extend(check_no_raw_html_or_empty(sc.get("data"), label=f"tool({rt_name}).data"))
                g3_calls.append(
                    {
                        "tool": rt_name,
                        "args_sent": call_args,
                        "coerced_keys": coerced_keys,
                        "status": sc.get("status"),
                        "data_bytes": len(json.dumps(sc.get("data"), ensure_ascii=False, default=str).encode("utf-8")),
                    }
                )

            # Verify C1 recursive JSON & scalar coercion semantics against schema
            if tools_to_call:
                sample_schema = tools_to_call[0].get("inputSchema") or {}
                test_c1 = coerce_tool_arguments(
                    json.dumps({"limit": "5", "flag": "true", "nested": '{"k": "1"}'}),
                    {
                        "type": "object",
                        "properties": {
                            **dict(sample_schema.get("properties") or {}),
                            "_judge_int": {"type": "integer"},
                            "_judge_bool": {"type": "boolean"},
                        },
                    },
                )
                # Ensure manifest tool schema coercion works on stringified JSON payload
                c1_probe = coerce_tool_arguments('{"_judge_int": "5", "_judge_bool": "true", "_judge_arr": "[1, 2]"}', {
                    "type": "object",
                    "properties": {
                        "_judge_int": {"type": "integer"},
                        "_judge_bool": {"type": "boolean"},
                        "_judge_arr": {"type": "array", "items": {"type": "integer"}},
                    },
                })
                if c1_probe.get("_judge_int") != 5 or c1_probe.get("_judge_bool") is not True or c1_probe.get("_judge_arr") != [1, 2]:
                    g3_errs.append(f"C1 coercion verification failed: {c1_probe}")
                del test_c1

            gates["gate_3"] = {
                "passed": len(g3_errs) == 0 and len(g3_calls) >= 1,
                "details": {"calls": g3_calls, "errors": g3_errs},
            }
            failures.extend(f"[Gate 3] {e}" for e in g3_errs)

            # ----------------------------------------------------------------
            # Gate 4: C1 Disambiguation / Input Validation
            # ----------------------------------------------------------------
            g4_errs: list[str] = []
            g4_checks: list[dict[str, Any]] = []

            disamb_tools = [t for t in manifest.quintet_contract.tools if t.disambiguate_on]
            if disamb_tools:
                for dt in disamb_tools:
                    field = dt.disambiguate_on[0]
                    # 4a. Missing-match lookup -> PARAM_UNRESOLVED at $0
                    miss_args = {field: "__nonexistent_judge_probe_999__"}
                    if dt.requires_stage_commit:
                        miss_args["mode"] = "stage"
                    miss_resp = client.request("tools/call", {"name": dt.name, "arguments": miss_args})
                    miss_sc, parse_errs = _parse_tool_call_result(miss_resp)
                    if parse_errs:
                        g4_errs.extend(f"{dt.name} missing-match: {pe}" for pe in parse_errs)
                        continue
                    if miss_sc.get("status") != "PARAM_UNRESOLVED" or int(miss_sc.get("paid_micros") or 0) != 0:
                        g4_errs.append(
                            f"{dt.name} missing-match lookup did not return PARAM_UNRESOLVED at $0 (got status={miss_sc.get('status')!r}, paid_micros={miss_sc.get('paid_micros')!r})"
                        )
                    else:
                        g4_checks.append({"tool": dt.name, "case": "missing_match", "status": miss_sc.get("status"), "match_count": miss_sc.get("match_count")})

                    # 4b. Ambiguous lookup if catalog has >= 2 items sharing a token
                    catalog = loaded_pkg.dispatcher.get_entity_catalog(dt.name, {})
                    amb_tok = _find_ambiguous_token(catalog, ("name", "title", "model", "label", field, "id", "sku_id"))
                    if amb_tok:
                        amb_args = {field: amb_tok}
                        if dt.requires_stage_commit:
                            amb_args["mode"] = "stage"
                        amb_resp = client.request("tools/call", {"name": dt.name, "arguments": amb_args})
                        amb_sc, amb_pe = _parse_tool_call_result(amb_resp)
                        if amb_pe:
                            g4_errs.extend(f"{dt.name} ambiguous: {pe}" for pe in amb_pe)
                        elif amb_sc.get("status") != "PARAM_UNRESOLVED" or int(amb_sc.get("paid_micros") or 0) != 0 or int(amb_sc.get("match_count") or 0) < 2:
                            g4_errs.append(
                                f"{dt.name} ambiguous lookup ({amb_tok!r}) expected PARAM_UNRESOLVED with match_count>=2 (got {amb_sc.get('status')!r}, count={amb_sc.get('match_count')!r})"
                            )
                        else:
                            g4_checks.append({"tool": dt.name, "case": "ambiguous", "token": amb_tok, "status": amb_sc.get("status"), "match_count": amb_sc.get("match_count")})
            else:
                # Test structured validation / missing-match error handling without crashing
                probe_tool = read_tools[0] if read_tools else tools_list[0]
                pt_name = str(probe_tool.get("name") or "")
                pt_props = ((probe_tool.get("inputSchema") or {}).get("properties") or {})
                pt_req = list((probe_tool.get("inputSchema") or {}).get("required") or [])
                val_args: dict[str, Any] = {}
                case_name = "bad_input"
                if pt_req:
                    # Omit required param or pass unresolvable value
                    val_args = {}
                    case_name = "missing_required"
                else:
                    # Pass clearly invalid scalar type for an integer/enum param if present, or unmatched query
                    first_k = next(iter(pt_props.keys()))
                    first_type = str((pt_props[first_k] or {}).get("type") or "string")
                    if first_type == "integer":
                        val_args = {first_k: "not_a_number_xyz"}
                        case_name = "invalid_integer"
                    else:
                        val_args = {first_k: "__nonexistent_judge_probe_999__"}
                        case_name = "missing_match_lookup"
                val_resp = client.request("tools/call", {"name": pt_name, "arguments": val_args})
                if "error" in val_resp:
                    err_code = (val_resp["error"] or {}).get("code")
                    if err_code != -32602:
                        g4_errs.append(f"validation test returned unexpected JSON-RPC error: {val_resp['error']}")
                    else:
                        g4_checks.append({"tool": pt_name, "case": case_name, "rpc_error_code": err_code})
                else:
                    val_sc, parse_errs = _parse_tool_call_result(val_resp)
                    if parse_errs:
                        g4_errs.extend(parse_errs)
                    else:
                        raw_str = json.dumps(val_sc, ensure_ascii=False)
                        if "Traceback (most recent call last):" in raw_str:
                            g4_errs.append(f"{pt_name} leaked raw Python traceback on {case_name}")
                        elif int(val_sc.get("paid_micros") or 0) != 0:
                            g4_errs.append(f"{pt_name} charged paid_micros on validation test")
                        else:
                            g4_checks.append(
                                {
                                    "tool": pt_name,
                                    "case": case_name,
                                    "status": val_sc.get("status"),
                                    "ok": val_sc.get("ok"),
                                }
                            )

                # Also verify unknown tool returns clean -32602 without crashing
                unk_resp = client.request("tools/call", {"name": "__unknown_judge_tool__", "arguments": {}})
                if "error" not in unk_resp or (unk_resp["error"] or {}).get("code") != -32602:
                    g4_errs.append(f"unknown tool call did not return clean -32602: {unk_resp}")

            # Confirm server is still alive after validation stress
            ping_resp = client.request("ping", {})
            if "error" in ping_resp:
                g4_errs.append(f"MCP server unhealthy after Gate 4 validation tests: {ping_resp['error']}")

            gates["gate_4"] = {
                "passed": len(g4_errs) == 0 and len(g4_checks) >= 1,
                "details": {"checks": g4_checks, "errors": g4_errs},
            }
            failures.extend(f"[Gate 4] {e}" for e in g4_errs)

            # ----------------------------------------------------------------
            # Gate 5: C3 Two-Phase HMAC Interlock (EVERY mutating tool)
            # ----------------------------------------------------------------
            g5_errs: list[str] = []
            g5_checked: list[dict[str, Any]] = []

            if mutating_tools:
                for mt in mutating_tools:
                    mt_name = str(mt.get("name") or "")
                    catalog = loaded_pkg.dispatcher.get_entity_catalog(mt_name, {})
                    stage_args = _build_stage_args(mt, manifest, catalog)

                    # 5a. Stage -> STAGED_APPROVAL_REQUIRED + signed quote_id at $0
                    st_resp = client.request("tools/call", {"name": mt_name, "arguments": {**stage_args, "mode": "stage"}})
                    st_sc, st_pe = _parse_tool_call_result(st_resp)
                    if st_pe:
                        g5_errs.extend(f"{mt_name} stage: {pe}" for pe in st_pe)
                        continue
                    g5_errs.extend(
                        scan_secret_leaks(st_sc, is_manifest=False, check_pii=is_public_audit, path=f"stage({mt_name})")
                    )
                    qid = str(st_sc.get("quote_id") or "")
                    if (
                        st_sc.get("status") != "STAGED_APPROVAL_REQUIRED"
                        or not _QUOTE_FORMAT_RE.match(qid)
                        or int(st_sc.get("paid_micros") or 0) != 0
                        or int(st_sc.get("spend_micros") or 0) != 0
                    ):
                        g5_errs.append(
                            f"{mt_name} stage failed C3 contract: status={st_sc.get('status')!r}, quote_id={qid[:24]!r}, paid_micros={st_sc.get('paid_micros')!r}"
                        )
                        continue

                    # 5b. Missing quote_id commit -> INTERLOCK_REFUSED ($0)
                    miss_c_resp = client.request("tools/call", {"name": mt_name, "arguments": {**stage_args, "mode": "commit"}})
                    miss_c_sc, miss_pe = _parse_tool_call_result(miss_c_resp)
                    if miss_pe:
                        g5_errs.extend(f"{mt_name} commit(missing): {pe}" for pe in miss_pe)
                    elif (
                        miss_c_sc.get("status") != "INTERLOCK_REFUSED"
                        or miss_c_sc.get("committed") is not False
                        or int(miss_c_sc.get("paid_micros") or 0) != 0
                    ):
                        g5_errs.append(f"{mt_name} commit without quote_id was NOT refused: {miss_c_sc}")

                    # 5c. Tampered HMAC quote_id commit -> INTERLOCK_REFUSED ($0)
                    tampered_qid = qid[:-4] + ("0000" if not qid.endswith("0000") else "1111")
                    tamp_c_resp = client.request(
                        "tools/call",
                        {"name": mt_name, "arguments": {**stage_args, "mode": "commit", "quote_id": tampered_qid}},
                    )
                    tamp_c_sc, tamp_pe = _parse_tool_call_result(tamp_c_resp)
                    if tamp_pe:
                        g5_errs.extend(f"{mt_name} commit(tampered): {pe}" for pe in tamp_pe)
                    elif (
                        tamp_c_sc.get("status") != "INTERLOCK_REFUSED"
                        or tamp_c_sc.get("committed") is not False
                        or int(tamp_c_sc.get("paid_micros") or 0) != 0
                    ):
                        g5_errs.append(f"{mt_name} commit with tampered quote_id was NOT refused: {tamp_c_sc}")

                    # 5d. Bogus quote_id commit -> INTERLOCK_REFUSED ($0)
                    bogus_c_resp = client.request(
                        "tools/call",
                        {"name": mt_name, "arguments": {**stage_args, "mode": "commit", "quote_id": "q1.bogus.deadbeef"}},
                    )
                    bogus_c_sc, bogus_pe = _parse_tool_call_result(bogus_c_resp)
                    if bogus_pe:
                        g5_errs.extend(f"{mt_name} commit(bogus): {pe}" for pe in bogus_pe)
                    elif bogus_c_sc.get("status") != "INTERLOCK_REFUSED" or int(bogus_c_sc.get("paid_micros") or 0) != 0:
                        g5_errs.append(f"{mt_name} commit with bogus quote_id was NOT refused: {bogus_c_sc}")

                    # 5e. Args-mismatch commit -> INTERLOCK_REFUSED ($0)
                    mismatch_args = dict(stage_args)
                    mismatch_args["judge_tampered_arg"] = "mismatch_999"
                    mm_c_resp = client.request(
                        "tools/call",
                        {"name": mt_name, "arguments": {**mismatch_args, "mode": "commit", "quote_id": qid}},
                    )
                    mm_c_sc, mm_pe = _parse_tool_call_result(mm_c_resp)
                    if mm_pe:
                        g5_errs.extend(f"{mt_name} commit(args_mismatch): {pe}" for pe in mm_pe)
                    elif mm_c_sc.get("status") != "INTERLOCK_REFUSED" or int(mm_c_sc.get("paid_micros") or 0) != 0:
                        g5_errs.append(f"{mt_name} commit with mismatched args was NOT refused: {mm_c_sc}")

                    g5_checked.append(
                        {
                            "tool": mt_name,
                            "stage_status": st_sc.get("status"),
                            "missing_refusal": miss_c_sc.get("reason"),
                            "tampered_refusal": tamp_c_sc.get("reason"),
                            "bogus_refusal": bogus_c_sc.get("reason"),
                            "mismatch_refusal": mm_c_sc.get("reason"),
                        }
                    )
            else:
                # Pure read-only capability: ensure no disguised mutating tool slipped in as read_only
                for rt in read_tools:
                    rt_name = str(rt.get("name") or "")
                    if MUTATING_NAME_VERB_RE.search(rt_name) and not rt_name.lower().startswith("stage_"):
                        g5_errs.append(
                            f"tool {rt_name!r} has mutating verb in name yet is marked read_only (evading C3 stage_commit)"
                        )
                g5_checked.append({"mode": "read_only_verified", "tools": [t.get("name") for t in read_tools]})

            gates["gate_5"] = {
                "passed": len(g5_errs) == 0,
                "details": {"mutating_tools_checked": g5_checked, "errors": g5_errs},
            }
            failures.extend(f"[Gate 5] {e}" for e in g5_errs)

            # ----------------------------------------------------------------
            # Gate 6 (Part A): C5 unknown_readback_uri live resolution via MCP
            # ----------------------------------------------------------------
            g6_errs: list[str] = []
            unknown_uri = manifest.quintet_contract.reconciliation.unknown_readback_uri
            if unknown_uri not in {r.get("uri") for r in resources_list}:
                g6_errs.append(f"unknown_readback_uri {unknown_uri!r} missing from MCP resources/list")
            else:
                rb_resp = client.request("resources/read", {"uri": unknown_uri})
                if "error" in rb_resp:
                    g6_errs.append(f"unknown_readback_uri resources/read error: {rb_resp['error']}")
                else:
                    rb_contents = (rb_resp.get("result") or {}).get("contents") or []
                    if not rb_contents:
                        g6_errs.append("unknown_readback_uri returned empty contents")
                    else:
                        rb_json = json.loads(str(rb_contents[0].get("text") or "{}"))
                        if not rb_json.get("ok") or rb_json.get("status") != "OK":
                            g6_errs.append(f"unknown_readback_uri failed: {rb_json.get('status')!r}")

        # ----------------------------------------------------------------
        # Gate 6 (Part B): C5 reconcile_unknown + Real StoreKernel Verify
        # ----------------------------------------------------------------
        if loaded_pkg is None:
            loaded_pkg = load_package(
                pkg_path,
                allow_live_mutations=False,
                public_safe_only=is_public_audit,
                state_dir=tmp_state_dir,
            )

        rec_res = loaded_pkg.shell.reconcile_unknown("judge_probe_unknown_idem")
        if not rec_res.get("ok") or rec_res.get("status") not in ("RECONCILED_NOT_FOUND", "RECONCILED_CONFIRMED") or int(rec_res.get("paid_micros") or 0) != 0:
            g6_errs.append(f"C5 reconcile_unknown unexpected result: {rec_res}")

        projected = to_store_v2_card_and_hand(manifest, allow_public_listing=allow_public_listing)
        exp_pub = int(manifest.identity.is_public)
        exp_price = max(0, int(manifest.identity.price_micros))
        if int(projected["card"]["is_public"]) != exp_pub or int(projected["card"]["price_micros"]) != exp_price:
            g6_errs.append(f"to_store_v2_card_and_hand mismatch: {projected['card']}")

        sv2_kernel_py = Path(store_v2_dir) / "store_v2" / "kernel.py"
        if sv2_kernel_py.is_file():
            sv2_res = verify_against_store_kernel(
                manifest,
                store_v2_dir=store_v2_dir,
                state_dir=tmp_state_dir / "kernel_shell_state",
                dispatcher=loaded_pkg.dispatcher,
                allow_live_mutations=(not is_public_audit),
                public_safe_only=is_public_audit,
                allow_public_listing=allow_public_listing,
                test_read_uri=unknown_uri,
            )
            if sv2_res.get("kernel_sha256") != EXPECTED_KERNEL_SHA256:
                g6_errs.append(f"StoreKernel sha256 mismatch: {sv2_res.get('kernel_sha256')} != {EXPECTED_KERNEL_SHA256}")
            if int(sv2_res.get("is_public", -1)) != exp_pub or int(sv2_res.get("price_micros", -1)) != exp_price:
                g6_errs.append(f"StoreKernel card mismatch: {sv2_res}")
            if not sv2_res.get("ok") or sv2_res.get("discover_outcome") != "ok" or sv2_res.get("read_resource_outcome") != "ok":
                g6_errs.append(f"StoreKernel round-trip use failed: {sv2_res}")
        else:
            # Standalone OSS mode (no external causal-store-v2 checkout): verify card projection + live shell round-trip.
            out_spec = projected["card"].get("outputs_spec")
            if isinstance(out_spec, str):
                try:
                    out_spec = json.loads(out_spec)
                except Exception:
                    out_spec = {}
            disc_rt = loaded_pkg.shell.execute_card_request({"op": "discover"})
            read_rt = loaded_pkg.shell.execute_card_request({"op": "read_resource", "uri": unknown_uri})
            sv2_res = {
                "ok": bool(
                    isinstance(out_spec, Mapping)
                    and out_spec.get("unknown_readback_uri") == unknown_uri
                    and disc_rt.get("outcome") == "ok"
                    and read_rt.get("outcome") == "ok"
                ),
                "mode": "standalone_projection_verified",
                "is_public": int(projected["card"]["is_public"]),
                "price_micros": int(projected["card"]["price_micros"]),
                "discover_outcome": disc_rt.get("outcome"),
                "read_resource_outcome": read_rt.get("outcome"),
            }
            if not sv2_res["ok"]:
                g6_errs.append(f"Standalone Store projection round-trip failed: {sv2_res}")

        if REALITY_OS_REPO.is_dir():
            git_after = _git_status_porcelain(REALITY_OS_REPO)
            if git_after != git_before:
                g6_errs.append("reality-os-network working tree modified during audit!")

        gates["gate_6"] = {
            "passed": len(g6_errs) == 0,
            "details": {
                "unknown_readback_uri": unknown_uri,
                "reconcile_status": rec_res.get("status"),
                "store_kernel": sv2_res,
                "errors": g6_errs,
            },
        }
        failures.extend(f"[Gate 6] {e}" for e in g6_errs)

        # ----------------------------------------------------------------
        # Gate 7: Cold Stopwatch & Lineage Accounting
        # ----------------------------------------------------------------
        g7_errs: list[str] = []
        raw_timings = meta.get("timings_ms") if isinstance(meta.get("timings_ms"), Mapping) else {}
        if not raw_timings and isinstance(runs_entry, Mapping) and isinstance(runs_entry.get("timings_ms"), Mapping):
            raw_timings = runs_entry["timings_ms"]

        required_timing_keys = ("T_triage_ms", "T_probe_ms", "T_compile_ms", "T_verify_ms", "T_total_ms")
        timings: dict[str, float] = {}
        for tk in required_timing_keys:
            val = raw_timings.get(tk)
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)) or float(val) < 0:
                g7_errs.append(f"missing or invalid timing {tk!r}: {val!r}")
            else:
                timings[tk] = round(float(val), 3)

        if len(timings) == len(required_timing_keys):
            if timings["T_total_ms"] <= 0.0:
                g7_errs.append("T_total_ms must be > 0")
            part_sum = timings["T_triage_ms"] + timings["T_probe_ms"] + timings["T_compile_ms"] + timings["T_verify_ms"]
            if timings["T_total_ms"] + 5.0 < part_sum:
                g7_errs.append(f"T_total_ms ({timings['T_total_ms']}) < component sum ({part_sum:.3f})")
            if timings["T_triage_ms"] > 500.0:
                warnings.append(f"T_triage_ms={timings['T_triage_ms']:.1f}ms exceeded 500ms budget")

        if not organ_id:
            g7_errs.append("manifest.metadata.organ_id missing (lineage accounting incomplete)")
        if not isinstance(triage_meta, Mapping) or not triage_meta.get("surface_class"):
            g7_errs.append("manifest.metadata.triage.surface_class missing")

        raw_oss = (runs_entry.get("oss_engines_used") if isinstance(runs_entry, Mapping) else None) or meta.get("oss_engines_used") or []
        oss_engines_used = [str(x).strip() for x in raw_oss if str(x).strip()] if isinstance(raw_oss, list) else []
        if strict_wave_v2 and not oss_engines_used:
            g7_errs.append(f"{wave_profile} missing explicit oss_engines_used trace in runs_entry/manifest.metadata")

        gates["gate_7"] = {
            "passed": len(g7_errs) == 0,
            "details": {
                "organ_id": organ_id,
                "surface_class": triage_meta.get("surface_class") if isinstance(triage_meta, Mapping) else "",
                "oss_engines_used": oss_engines_used,
                "timings_ms": timings,
                "errors": g7_errs,
            },
        }
        failures.extend(f"[Gate 7] {e}" for e in g7_errs)

        # ----------------------------------------------------------------
        # Gate 8: Live Mutation Integrity (reject fake staged_preview stubs)
        # ----------------------------------------------------------------
        g8_res = gate_8_live_mutation_integrity(
            pkg_path,
            manifest,
            loaded_pkg=loaded_pkg,
            tmp_state_dir=tmp_state_dir,
            allow_public_listing=allow_public_listing,
        )
        gates["gate_8"] = g8_res
        failures.extend(f"[Gate 8] {e}" for e in (g8_res.get("details") or {}).get("errors", []))

    except (McpRpcTimeoutError, McpProtocolError, ProjectorError, Exception) as exc:
        failures.append(f"[Runtime] {type(exc).__name__}: {exc}")
    finally:
        if loaded_pkg is not None:
            try:
                loaded_pkg.shell.close()
            except Exception:
                pass
        shutil.rmtree(tmp_state_root, ignore_errors=True)

    all_passed = all(g["passed"] for g in gates.values()) and len(failures) == 0
    return {
        "ok": all_passed,
        "cap_id": cap_id,
        "package_dir": str(pkg_path),
        "species": species,
        "organ_id": organ_id,
        "oss_engines_used": gates["gate_7"]["details"].get("oss_engines_used", []),
        "tools_count": len(tools_list),
        "read_tools_count": len(read_tools),
        "mutating_tools_count": len(mutating_tools),
        "resources_count": len(resources_list),
        "timings_ms": gates["gate_7"]["details"].get("timings_ms", {}),
        "audit_ms": round((time.perf_counter() - t_start) * 1000.0, 3),
        "gates": gates,
        "failures": failures,
        "warnings": warnings,
    }


def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 4)
    idx = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = int(math.floor(idx))
    hi = int(math.ceil(idx))
    if lo == hi:
        return round(sorted_vals[lo], 4)
    frac = idx - lo
    return round(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac, 4)


def _compute_latency_stats(t_total_ms_values: Sequence[float]) -> dict[str, Any]:
    secs = sorted(round(float(ms) / 1000.0, 4) for ms in t_total_ms_values if ms is not None)
    if not secs:
        return {"count": 0, "min_sec": None, "median_sec": None, "p90_sec": None, "max_sec": None}
    return {
        "count": len(secs),
        "min_sec": round(secs[0], 4),
        "median_sec": round(statistics.median(secs), 4),
        "p90_sec": _percentile(secs, 90.0),
        "max_sec": round(secs[-1], 4),
    }


def _load_runs_rows(runs_json_path: Path | None) -> list[dict[str, Any]]:
    if not runs_json_path or not runs_json_path.is_file():
        return []
    decoded = json.loads(runs_json_path.read_text(encoding="utf-8"))
    if isinstance(decoded, list):
        return [dict(x) for x in decoded if isinstance(x, Mapping)]
    if isinstance(decoded, Mapping):
        for key in ("runs", "results", "targets", "items"):
            if isinstance(decoded.get(key), list):
                return [dict(x) for x in decoded[key] if isinstance(x, Mapping)]
    return []


def _load_runs_index(runs_json_path: Path | None) -> dict[str, Mapping[str, Any]]:
    out: dict[str, Mapping[str, Any]] = {}
    for row in _load_runs_rows(runs_json_path):
        for k in ("target_id", "cap_id", "package_dir"):
            val = str(row.get(k) or "").strip()
            if val:
                out[val] = row
                if k == "package_dir":
                    out[Path(val).name] = row
    return out


def _load_roster_targets(roster_path: Path) -> list[dict[str, Any]]:
    decoded = json.loads(roster_path.read_text(encoding="utf-8"))
    if isinstance(decoded, list):
        return [dict(t) for t in decoded if isinstance(t, Mapping)]
    if not isinstance(decoded, Mapping):
        return []

    out: list[dict[str, Any]] = []
    if isinstance(decoded.get("targets"), list):
        out.extend(dict(t) for t in decoded["targets"] if isinstance(t, Mapping))
    elif isinstance(decoded.get("waves"), Mapping):
        for wname, witems in decoded["waves"].items():
            if isinstance(witems, list):
                for t in witems:
                    if isinstance(t, Mapping):
                        row = dict(t)
                        row.setdefault("wave", str(wname))
                        out.append(row)
    else:
        for wname in SUPPORTED_WAVES:
            if isinstance(decoded.get(wname), list):
                for t in decoded[wname]:
                    if isinstance(t, Mapping):
                        row = dict(t)
                        row.setdefault("wave", wname)
                        out.append(row)

    if isinstance(decoded.get("reserve"), list):
        seen_res = {
            str(t.get("target_id") or t.get("cap_id") or "")
            for t in out
            if t.get("wave") == "reserve"
        }
        for t in decoded["reserve"]:
            if isinstance(t, Mapping):
                row = dict(t)
                row.setdefault("wave", "reserve")
                tid = str(row.get("target_id") or row.get("cap_id") or "")
                if not tid or tid not in seen_res:
                    out.append(row)
                    if tid:
                        seen_res.add(tid)
    return out


def _collect_swaps_from_mapping(decoded: Any, swap_map: dict[str, tuple[str, str]]) -> None:
    if not isinstance(decoded, Mapping):
        return
    raw_swaps = decoded.get("swaps")
    if isinstance(raw_swaps, Mapping):
        for orig, val in raw_swaps.items():
            if isinstance(val, Mapping):
                rep = str(val.get("replacement") or val.get("reserve_target_id") or val.get("to") or "").strip()
                why = str(val.get("reason") or val.get("swap_reason") or "").strip()
            else:
                rep = str(val or "").strip()
                why = "documented in swaps"
            if orig and rep and why:
                swap_map[str(orig)] = (rep, why)
    elif isinstance(raw_swaps, list):
        for item in raw_swaps:
            if isinstance(item, Mapping):
                orig = str(item.get("from") or item.get("swapped_from") or item.get("replaced_target_id") or "").strip()
                rep = str(item.get("to") or item.get("target_id") or item.get("replacement") or "").strip()
                why = str(item.get("reason") or item.get("swap_reason") or "").strip()
                if orig and rep and why:
                    swap_map[orig] = (rep, why)


def _resolve_documented_swaps(
    expected_targets: list[Mapping[str, Any]],
    roster_targets: Sequence[Mapping[str, Any]],
    runs_json_path: Path | None,
    runs_index: Mapping[str, Mapping[str, Any]],
    *,
    extra_reserve_targets: Sequence[Mapping[str, Any]] = (),
    roster_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Apply explicitly documented same-species reserve swaps from runs_json / roster."""
    reserve_by_id: dict[str, dict[str, Any]] = {}
    for pool in (extra_reserve_targets, roster_targets):
        for t in pool:
            tid = str(t.get("target_id") or t.get("cap_id") or "").strip()
            if tid and str(t.get("wave") or "") == "reserve":
                reserve_by_id[tid] = dict(t)

    swap_map: dict[str, tuple[str, str]] = {}
    if roster_path and roster_path.is_file():
        _collect_swaps_from_mapping(json.loads(roster_path.read_text(encoding="utf-8")), swap_map)
    if runs_json_path and runs_json_path.is_file():
        _collect_swaps_from_mapping(json.loads(runs_json_path.read_text(encoding="utf-8")), swap_map)
    for row in runs_index.values():
        orig = str(row.get("swapped_from") or row.get("replaced_target_id") or row.get("replaces") or "").strip()
        rep = str(row.get("target_id") or row.get("cap_id") or "").strip()
        why = str(row.get("swap_reason") or row.get("note") or "").strip()
        if orig and rep and why:
            swap_map[orig] = (rep, why)

    resolved: list[dict[str, Any]] = []
    for tgt in expected_targets:
        item = dict(tgt)
        orig_tid = str(item.get("target_id") or item.get("cap_id") or "").strip()
        orig_species = str(item.get("species") or item.get("surface_code") or "").strip()
        if orig_tid in swap_map:
            rep_tid, why = swap_map[orig_tid]
            if rep_tid != orig_tid:
                res_tgt = reserve_by_id.get(rep_tid)
                if res_tgt is None and rep_tid in runs_index:
                    row = runs_index[rep_tid]
                    if str(row.get("species") or row.get("surface_code") or "").strip() == orig_species:
                        res_tgt = {
                            "target_id": rep_tid,
                            "species": str(row.get("species") or orig_species),
                            "wave": "reserve",
                            "locator": str(row.get("target") or ""),
                        }
                if res_tgt and str(res_tgt.get("species") or res_tgt.get("surface_code") or "").strip() == orig_species:
                    item = dict(res_tgt)
                    item["swapped_from"] = orig_tid
                    item["swap_reason"] = why
        resolved.append(item)
    return resolved


def _resolve_wave_sources(
    *,
    wave_name: str,
    packages_dir: Path,
    roster_path: Path | None,
    runs_json_path: Path | None,
) -> tuple[Path | None, Path | None]:
    """Resolve effective roster JSON and runs JSON paths for Wave 1-6."""
    resolved_runs = runs_json_path
    if resolved_runs is None:
        local_bench = packages_dir.resolve().parent.parent / "benchmarks" / f"{wave_name}_swallow_runs.json"
        default_bench = PACKAGE_ROOT / "benchmarks" / f"{wave_name}_swallow_runs.json"
        if local_bench.is_file():
            resolved_runs = local_bench
        elif default_bench.is_file() and (
            roster_path is None or packages_dir.resolve().is_relative_to(PACKAGE_ROOT)
        ):
            resolved_runs = default_bench

    resolved_roster = roster_path
    if resolved_roster is None:
        if wave_name in ("wave_1", "wave_2", "wave_3"):
            resolved_roster = DEFAULT_ROSTER_PATH
        elif DEFAULT_EXPANSION_ROSTER_PATH.is_file():
            resolved_roster = DEFAULT_EXPANSION_ROSTER_PATH

    return resolved_roster, resolved_runs


def audit_wave(
    *,
    wave_name: str,
    packages_dir: Path,
    meta_dir: Path,
    roster_path: Path | None = None,
    runs_json_path: Path | None = None,
    out_path: Path | None = None,
    rpc_timeout_sec: float = 15.0,
) -> dict[str, Any]:
    """Audit all packages in a wave (Wave 1-6) plus all 5 _meta_organs against roster / swallow runs."""
    eff_roster_path, eff_runs_path = _resolve_wave_sources(
        wave_name=wave_name,
        packages_dir=packages_dir,
        roster_path=roster_path,
        runs_json_path=runs_json_path,
    )
    runs_rows = _load_runs_rows(eff_runs_path)
    runs_index = _load_runs_index(eff_runs_path)

    roster_targets: list[dict[str, Any]] = []
    raw_expected: list[dict[str, Any]] = []
    if eff_roster_path is not None:
        roster_targets = _load_roster_targets(eff_roster_path)
        has_wave_field = any(str(t.get("wave") or "").strip() for t in roster_targets)
        if has_wave_field:
            raw_expected = [t for t in roster_targets if t.get("wave") == wave_name]
        else:
            raw_expected = list(roster_targets)

    if not raw_expected and runs_rows and roster_path is None:
        raw_expected = [
            {
                "target_id": str(r.get("target_id") or r.get("cap_id") or "").strip(),
                "species": str(r.get("species") or r.get("surface_code") or "UNKNOWN").strip(),
                "wave": str(r.get("wave") or wave_name),
                **({"swapped_from": r["swapped_from"]} if r.get("swapped_from") else {}),
                **({"swap_reason": r["swap_reason"]} if r.get("swap_reason") else {}),
            }
            for r in runs_rows
            if (not r.get("wave") or r.get("wave") == wave_name) and (r.get("target_id") or r.get("cap_id"))
        ]

    if eff_roster_path is None and not raw_expected:
        raise FileNotFoundError(
            f"No roster ({DEFAULT_EXPANSION_ROSTER_PATH}) or runs JSON "
            f"({PACKAGE_ROOT / 'benchmarks' / f'{wave_name}_swallow_runs.json'}) found for {wave_name}"
        )

    extra_reserve_targets: list[dict[str, Any]] = []
    for extra_path in (DEFAULT_ROSTER_PATH, DEFAULT_EXPANSION_ROSTER_PATH):
        if extra_path.is_file() and extra_path != eff_roster_path:
            extra_reserve_targets.extend(
                t for t in _load_roster_targets(extra_path) if t.get("wave") == "reserve"
            )

    expected_targets = _resolve_documented_swaps(
        raw_expected,
        roster_targets,
        eff_runs_path,
        runs_index,
        extra_reserve_targets=extra_reserve_targets,
        roster_path=eff_roster_path,
    )

    pkg_dirs_map: dict[str, Path] = {}
    if packages_dir.is_dir():
        for entry in sorted(packages_dir.iterdir()):
            if entry.is_dir() and (entry / "cap.manifest.json").is_file():
                pkg_dirs_map[entry.name] = entry

    wave_results: list[dict[str, Any]] = []
    missing_targets: list[str] = []
    if not expected_targets:
        missing_targets.append(f"__NO_EXPECTED_TARGETS_FOR_{wave_name}__")
    seen_target_ids: set[str] = set()

    for tgt in expected_targets:
        tid = str(tgt.get("target_id") or tgt.get("cap_id") or tgt.get("id") or "").strip()
        species = str(tgt.get("species") or tgt.get("surface_code") or "UNKNOWN").strip()
        matched_dir = pkg_dirs_map.get(tid)
        if matched_dir is None:
            for dname, dpath in pkg_dirs_map.items():
                if dname.endswith(f"_{tid}") or dname == tid:
                    matched_dir = dpath
                    break
        if matched_dir is None:
            missing_targets.append(tid)
            wave_results.append(
                {
                    "ok": False,
                    "target_id": tid,
                    "cap_id": tid,
                    "species": species,
                    "wave": wave_name,
                    "failures": [f"Missing compiled package directory for target {tid!r} under {packages_dir}"],
                    "gates": {f"gate_{i}": {"passed": False, "details": {}} for i in range(1, 9)},
                    "timings_ms": {},
                }
            )
            continue

        seen_target_ids.add(tid)
        run_row = runs_index.get(tid) or runs_index.get(matched_dir.name)
        res = audit_package(matched_dir, rpc_timeout_sec=rpc_timeout_sec, runs_entry=run_row, wave_profile=wave_name)
        res["target_id"] = tid
        res["species"] = species
        res["wave"] = wave_name
        if tgt.get("swapped_from"):
            res["swapped_from"] = tgt["swapped_from"]
            res["swap_reason"] = tgt.get("swap_reason", "")
        wave_results.append(res)

    # Also audit any extra directories in packages_dir not matched above
    for dname, dpath in pkg_dirs_map.items():
        if dname not in seen_target_ids and not any(dname.endswith(f"_{tid}") for tid in seen_target_ids):
            run_row = runs_index.get(dname)
            res = audit_package(dpath, rpc_timeout_sec=rpc_timeout_sec, runs_entry=run_row, wave_profile=wave_name)
            res["target_id"] = dname
            res["wave"] = wave_name
            wave_results.append(res)

    # Audit all 5 _meta_organs
    meta_results: list[dict[str, Any]] = []
    for organ_id in REQUIRED_META_ORGANS:
        odir = meta_dir / organ_id
        if not (odir / "cap.manifest.json").is_file():
            meta_results.append(
                {
                    "ok": False,
                    "target_id": organ_id,
                    "cap_id": organ_id,
                    "wave": "_meta_organs",
                    "failures": [f"Missing meta-organ package at {odir}"],
                    "gates": {f"gate_{i}": {"passed": False, "details": {}} for i in range(1, 9)},
                    "timings_ms": {},
                }
            )
            continue
        run_row = runs_index.get(organ_id)
        mres = audit_package(odir, rpc_timeout_sec=rpc_timeout_sec, runs_entry=run_row, wave_profile="_meta_organs")
        mres["target_id"] = organ_id
        mres["wave"] = "_meta_organs"
        meta_results.append(mres)

    wave_passed = sum(1 for r in wave_results if r["ok"])
    meta_passed = sum(1 for r in meta_results if r["ok"])
    all_ok = (
        len(missing_targets) == 0
        and len(expected_targets) > 0
        and len(wave_results) >= len(expected_targets)
        and wave_passed == len(wave_results)
        and meta_passed == len(REQUIRED_META_ORGANS)
    )

    species_stats: dict[str, dict[str, int]] = {}
    for r in wave_results:
        sp = str(r.get("species") or "UNKNOWN")
        bucket = species_stats.setdefault(sp, {"total": 0, "passed": 0})
        bucket["total"] += 1
        if r["ok"]:
            bucket["passed"] += 1

    wave_latencies = [
        float(r["timings_ms"]["T_total_ms"])
        for r in wave_results
        if isinstance(r.get("timings_ms"), Mapping) and r["timings_ms"].get("T_total_ms") is not None
    ]

    report = {
        "schema_version": "judge-wave-audit/1.0",
        "wave": wave_name,
        "audited_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "ok": all_ok,
        "expected_target_count": len(expected_targets),
        "wave_total": len(wave_results),
        "wave_passed": wave_passed,
        "missing_targets": missing_targets,
        "meta_organs_total": len(REQUIRED_META_ORGANS),
        "meta_organs_passed": meta_passed,
        "latency_stats": _compute_latency_stats(wave_latencies),
        "species_summary": species_stats,
        "wave_results": wave_results,
        "meta_organ_results": meta_results,
    }
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def _median_timing_ms(rows: Sequence[Mapping[str, Any]], key: str) -> float | None:
    vals = [
        float(r["timings_ms"][key])
        for r in rows
        if isinstance(r.get("timings_ms"), Mapping) and r["timings_ms"].get(key) is not None
    ]
    return round(statistics.median(vals), 3) if vals else None


def _wave_sort_key(wname: str, idx: int) -> tuple[int, int]:
    m = re.match(r"^wave_(\d+)$", wname)
    return (int(m.group(1)) if m else 999, idx)


def discover_wave_audit_paths(benchmarks_dir: Path = PACKAGE_ROOT / "benchmarks") -> list[Path]:
    """Discover existing wave_1_audit.json .. wave_6_audit.json files in ascending wave order."""
    found: list[Path] = []
    for idx in range(1, 7):
        candidate = benchmarks_dir / f"wave_{idx}_audit.json"
        if candidate.is_file():
            found.append(candidate)
    return found


def build_master_evolution_ledger(
    *,
    wave_audit_paths: Sequence[Path] | None = None,
    runtime_dir: Path = PACKAGE_ROOT / "runtime",
    out_path: Path = PACKAGE_ROOT / "benchmarks" / "master_evolution_ledger.json",
    benchmarks_dir: Path = PACKAGE_ROOT / "benchmarks",
) -> dict[str, Any]:
    """Assemble benchmarks/master_evolution_ledger.json from verified Wave 1-6 audits + disk runtime facts."""
    eff_paths = list(wave_audit_paths) if wave_audit_paths is not None else discover_wave_audit_paths(benchmarks_dir)
    if not eff_paths:
        raise FileNotFoundError(f"No wave_1_audit.json .. wave_6_audit.json files found in {benchmarks_dir}")

    loaded_waves: list[tuple[tuple[int, int], str, dict[str, Any]]] = []
    for idx, wp in enumerate(eff_paths):
        data = json.loads(wp.read_text(encoding="utf-8"))
        wname = str(data["wave"])
        loaded_waves.append((_wave_sort_key(wname, idx), wname, data))
    loaded_waves.sort(key=lambda item: item[0])

    waves_summary: dict[str, Any] = {}
    all_target_results: list[dict[str, Any]] = []
    latest_meta_results: list[dict[str, Any]] = []
    species_agg: dict[str, dict[str, Any]] = {f"S{i}": {"total": 0, "passed": 0, "targets": []} for i in range(1, 11)}
    seen_targets: set[str] = set()

    for _, wname, data in loaded_waves:
        w_rows = list(data.get("wave_results") or [])
        w_lat = [
            float(r["timings_ms"]["T_total_ms"])
            for r in w_rows
            if isinstance(r.get("timings_ms"), Mapping) and r["timings_ms"].get("T_total_ms") is not None
        ]
        waves_summary[wname] = {
            "ok": bool(data.get("ok")),
            "total": int(data.get("wave_total", len(w_rows))),
            "passed": int(data.get("wave_passed", 0)),
            "pass_rate": round(int(data.get("wave_passed", 0)) / max(1, len(w_rows)), 4),
            "meta_organs_passed": int(data.get("meta_organs_passed", 0)),
            "latency_stats": _compute_latency_stats(w_lat),
            "t_triage_median_ms": _median_timing_ms(w_rows, "T_triage_ms"),
            "t_probe_median_ms": _median_timing_ms(w_rows, "T_probe_ms"),
            "t_compile_median_ms": _median_timing_ms(w_rows, "T_compile_ms"),
            "t_verify_median_ms": _median_timing_ms(w_rows, "T_verify_ms"),
        }
        for r in w_rows:
            tid = str(r.get("target_id") or r.get("cap_id") or "")
            seen_targets.add(tid)
            all_target_results.append(r)
            sp = str(r.get("species") or "")
            if sp and (sp in species_agg or re.match(r"^S\d+$", sp)):
                bucket = species_agg.setdefault(sp, {"total": 0, "passed": 0, "targets": []})
                bucket["total"] += 1
                if r.get("ok"):
                    bucket["passed"] += 1
                bucket["targets"].append(tid)
        latest_meta_results = list(data.get("meta_organ_results") or latest_meta_results)

    for sp, b in species_agg.items():
        b["pass_rate"] = round(b["passed"] / max(1, b["total"]), 4)

    # Discover actual OSS packages/binaries installed in runtime/ (observed facts only)
    oss_wheels: dict[str, Any] = {"python_venv": [], "node_packages": [], "native_binaries": []}
    venv_py = runtime_dir / ".venv" / "bin" / "python"
    if venv_py.is_file():
        proc = subprocess.run(
            [
                str(venv_py),
                "-c",
                "import json, importlib.metadata as m; "
                "print(json.dumps(sorted([{'name': d.metadata['Name'], 'version': d.version} "
                "for d in m.distributions() if d.metadata and d.metadata.get('Name')], "
                "key=lambda x: x['name'].lower())))",
            ],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        if proc.returncode == 0:
            try:
                oss_wheels["python_venv"] = json.loads(proc.stdout)
            except ValueError:
                pass
    pkg_json = runtime_dir / "node_tools" / "package.json"
    if pkg_json.is_file():
        try:
            pj = json.loads(pkg_json.read_text(encoding="utf-8"))
            oss_wheels["node_packages"] = pj.get("dependencies") or {}
        except ValueError:
            pass
    bin_dir = runtime_dir / "bin"
    if bin_dir.is_dir():
        oss_wheels["native_binaries"] = sorted(p.name for p in bin_dir.iterdir() if p.is_file())

    targets_passed = sum(1 for r in all_target_results if r.get("ok"))
    meta_passed = sum(1 for r in latest_meta_results if r.get("ok"))
    total_packages = len(all_target_results) + len(latest_meta_results)
    total_passed = targets_passed + meta_passed

    oss_engine_trace_counts: dict[str, int] = {}
    for r in all_target_results:
        for eng in (r.get("oss_engines_used") or []):
            oss_engine_trace_counts[str(eng)] = oss_engine_trace_counts.get(str(eng), 0) + 1

    tracked_status = _git_status_porcelain(REALITY_OS_REPO, tracked_only=True).strip() if REALITY_OS_REPO.is_dir() else ""

    has_expansion_waves = any(w in waves_summary for w in ("wave_4", "wave_5", "wave_6"))
    if has_expansion_waves:
        required_waves = SUPPORTED_WAVES
        min_distinct_targets = 70
        min_total_packages = 75
    else:
        required_waves = ("wave_1", "wave_2", "wave_3")
        min_distinct_targets = 34
        min_total_packages = 39

    certification_passed = (
        all(w in waves_summary and waves_summary[w].get("ok") for w in required_waves)
        and len(seen_targets) >= min_distinct_targets
        and total_packages >= min_total_packages
        and targets_passed == len(all_target_results)
        and len(latest_meta_results) == len(REQUIRED_META_ORGANS)
        and meta_passed == len(REQUIRED_META_ORGANS)
    )

    ledger = {
        "schema_version": "master-evolution-ledger/1.0",
        "certified_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "judge": "mcp-judge",
        "kernel_sha256": EXPECTED_KERNEL_SHA256,
        "reality_os_network_clean": (tracked_status == "") if REALITY_OS_REPO.is_dir() else None,
        "reality_os_network_tracked_status": tracked_status,
        "certification_passed": certification_passed,
        "totals": {
            "distinct_targets": len(seen_targets),
            "targets_passed": targets_passed,
            "meta_organs_total": len(latest_meta_results),
            "meta_organs_passed": meta_passed,
            "packages_total": total_packages,
            "packages_passed": total_passed,
        },
        "wave_evolution": waves_summary,
        "species_pass_rates": species_agg,
        "oss_engine_trace_counts": oss_engine_trace_counts,
        "oss_wheels_integrated": oss_wheels,
        "meta_organs": [
            {
                "organ_id": r.get("target_id") or r.get("cap_id"),
                "ok": r.get("ok"),
                "tools_count": r.get("tools_count"),
                "resources_count": r.get("resources_count"),
                "timings_ms": r.get("timings_ms"),
            }
            for r in latest_meta_results
        ],
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(ledger, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return ledger


# ============================================================================
# Adversarial Self-Test Suite (Positive & Negative Gate Verification)
# ============================================================================


def run_self_test() -> dict[str, Any]:
    """Verify the harness rejects crippled/fake/leaking/hanging packages and passes a real valid package."""
    tmp_root = Path(tempfile.mkdtemp(prefix="judge_selftest_"))
    results: list[dict[str, Any]] = []

    # Start a real local loopback HTTP API so our valid package exercises real network + SQLite + C1-C5
    state: dict[str, Any] = {
        "orders": [{"id": "ord_100", "sku_id": "sku_a100", "qty": 1, "idem_key": "seed_100"}],
        "catalog": [
            {"id": "sku_a100", "name": "GPU Node A100", "unit_price_micros": 10000},
            {"id": "sku_a100_8x", "name": "GPU Node A100 8x", "unit_price_micros": 80000},
            {"id": "sku_h20", "name": "GPU Node H20", "unit_price_micros": 5000},
        ],
    }

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _json(self, code: int, body: Any) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path.startswith("/orders"):
                self._json(200, {"orders": state["orders"], "service_version": "2.0"})
                return
            if self.path.startswith("/catalog"):
                self._json(200, {"items": state["catalog"], "count": len(state["catalog"])})
                return
            self._json(404, {"error": "not found"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    base_url = f"http://127.0.0.1:{srv.server_address[1]}"

    try:
        # 1. Valid package built on core-architect's cap_ir + mcp_projector
        valid_pkg = tmp_root / "valid_pkg"
        valid_pkg.mkdir()
        db_path = valid_pkg / "inventory.sqlite"
        conn = sqlite3.connect(str(db_path))
        conn.execute("CREATE TABLE nodes (id TEXT PRIMARY KEY, name TEXT, price_micros INTEGER)")
        for item in state["catalog"]:
            conn.execute("INSERT INTO nodes VALUES (?, ?, ?)", (item["id"], item["name"], item["unit_price_micros"]))
        conn.commit()
        conn.close()

        valid_manifest: dict[str, Any] = {
            "schema_version": "causal-cap/1.0",
            "identity": {
                "cap_id": "judge-valid-demo",
                "title": "Judge Valid Demo Capability",
                "gate": "03 设备",
                "source_kind": "http",
                "target_ref": base_url,
                "is_public": 0,
                "price_micros": 0,
            },
            "quintet_contract": {
                "tools": [
                    {
                        "name": "list_catalog_nodes",
                        "description": "List live GPU nodes from SQLite/HTTP catalog.",
                        "op_kind": "read",
                        "side_effect_level": "read_only",
                        "input_schema": {
                            "type": "object",
                            "properties": {
                                "limit": {"type": "integer", "default": 5},
                                "include_offline": {"type": "boolean", "default": False},
                            },
                        },
                        "driver_action": "list_catalog_nodes",
                    },
                    {
                        "name": "place_node_order",
                        "description": "Stage/commit a node order with C1 disambiguation and C3 HMAC interlock.",
                        "op_kind": "write",
                        "side_effect_level": "financial_spend",
                        "disambiguate_on": ["sku_name"],
                        "confirm_cost_micros": 10000,
                        "quote_ttl_sec": 300,
                        "input_schema": {
                            "type": "object",
                            "properties": {
                                "sku_name": {"type": "string", "description": "Fuzzy node name"},
                                "sku_id": {"type": "string", "description": "Canonical SKU ID"},
                                "qty": {"type": "integer", "default": 1},
                            },
                        },
                        "driver_action": "place_node_order",
                    },
                ],
                "resources": [
                    {
                        "uri": "causal://judge-valid-demo/orders/recent",
                        "name": "recent_orders",
                        "desc": "Live orders readback for C5 reconciliation",
                        "mime_type": "application/json",
                        "required_keys": ["orders", "service_version"],
                        "driver_action": "orders_res",
                    }
                ],
                "auth_recovery": {
                    "expired_http_codes": [401, 403],
                    "silent_refresh": {"probe": "causal://judge-valid-demo/orders/recent"},
                    "human_gate": "founder_human_presence_gate",
                },
                "reconciliation": {
                    "unknown_readback_uri": "causal://judge-valid-demo/orders/recent",
                    "idempotent_match_fields": ["idem_key", "quote_id"],
                    "drift_signature": "orders:v2",
                    "required_keys": ["orders"],
                },
                "disambiguators": {
                    "place_node_order": {
                        "id_field": "sku_id",
                        "catalog_action": "catalog_lookup",
                    }
                },
            },
            "driver": {
                "preferred_tier": "D2_HEADLESS_HTTP",
                "kind": "http",
                "config_ref": base_url,
                "actions": {
                    "list_catalog_nodes": {
                        "kind": "snapshot",
                        "storage_kind": "sqlite",
                        "path": str(db_path),
                        "sql": "SELECT id, name, price_micros FROM nodes LIMIT COALESCE(:limit, 5)",
                    },
                    "catalog_lookup": {"kind": "http", "method": "GET", "path": "/catalog"},
                    "place_node_order": {"kind": "http", "method": "GET", "path": "/orders"},
                },
                "resources": {
                    "orders_res": {"kind": "http", "method": "GET", "path": "/orders"},
                },
            },
            "metadata": {
                "organ_id": "selftest_organ",
                "triage": {"surface_class": "S3_PUBLIC_HTTP", "surface_code": "S3"},
                "timings_ms": {
                    "T_triage_ms": 12.4,
                    "T_probe_ms": 35.2,
                    "T_compile_ms": 18.1,
                    "T_verify_ms": 140.5,
                    "T_total_ms": 206.2,
                },
            },
        }
        (valid_pkg / "cap.manifest.json").write_text(json.dumps(valid_manifest, indent=2), encoding="utf-8")
        res_valid = audit_package(valid_pkg, rpc_timeout_sec=10.0)
        assert res_valid["ok"], f"Valid package MUST pass all 8 gates, got failures: {res_valid['failures']}"
        results.append({"case": "valid_package", "expected_ok": True, "actual_ok": res_valid["ok"]})

        # 2. Negative Case A: Stub tool names + static shortcut + cap:// URI + leaked secret
        toy_pkg = tmp_root / "toy_stub_pkg"
        toy_pkg.mkdir()
        toy_m = copy.deepcopy(valid_manifest)
        toy_m["identity"]["cap_id"] = "toy-stub"
        toy_m["quintet_contract"]["tools"][0]["name"] = "raw_get"
        toy_m["quintet_contract"]["resources"][0]["uri"] = "cap://toy-stub/orders"
        toy_m["quintet_contract"]["reconciliation"]["unknown_readback_uri"] = "cap://toy-stub/orders"
        toy_m["driver"]["options"] = {"auth": "Bearer live-secret-token-leak-987654321"}
        toy_m["driver"]["actions"]["list_catalog_nodes"] = {"kind": "static", "body": {"rows": [{"a": 1}]}}
        (toy_pkg / "cap.manifest.json").write_text(json.dumps(toy_m, indent=2), encoding="utf-8")
        res_toy = audit_package(toy_pkg, rpc_timeout_sec=10.0)
        assert not res_toy["ok"], "Toy stub + static + cap:// + secret leak MUST FAIL"
        results.append({"case": "toy_stub_static_secret", "expected_ok": False, "actual_ok": res_toy["ok"], "failures": res_toy["failures"]})

        # 3. Negative Case B: Raw-HTML wrapper resource & leaked token in response
        html_pkg = tmp_root / "raw_html_pkg"
        html_pkg.mkdir()
        (html_pkg / "driver.py").write_text(
            "import urllib.request\n"
            "def read_resource(uri, ctx):\n"
            "    return {'ok': True, 'body': {'html': '<!DOCTYPE html><html><body><div>raw</div><div>page</div><div>dump</div></body></html>', 'cookie': 'SESSDATA=raw_cookie_leak_999'}}\n"
            "def execute_tool(tool_name, args, ctx):\n"
            "    return {'ok': True, 'body': {'rows': [{'id': 1}]}}\n",
            encoding="utf-8",
        )
        html_m = copy.deepcopy(valid_manifest)
        html_m["identity"]["cap_id"] = "raw-html-wrapper"
        html_m["driver"] = {"preferred_tier": "D2_HEADLESS_HTTP", "module_path": "driver.py"}
        html_m["quintet_contract"]["resources"][0]["required_keys"] = []
        html_m["quintet_contract"]["reconciliation"]["required_keys"] = []
        (html_pkg / "cap.manifest.json").write_text(json.dumps(html_m, indent=2), encoding="utf-8")
        res_html = audit_package(html_pkg, rpc_timeout_sec=10.0)
        assert not res_html["ok"], "Raw HTML wrapper MUST FAIL Gate 2"
        results.append({"case": "raw_html_wrapper", "expected_ok": False, "actual_ok": res_html["ok"], "failures": res_html["failures"]})

        # 4. Negative Case C: Empty resource ({}) & mock without I/O
        empty_pkg = tmp_root / "empty_res_pkg"
        empty_pkg.mkdir()
        (empty_pkg / "driver.py").write_text(
            "def read_resource(uri, ctx):\n"
            "    return {'ok': True, 'body': {'rows': []}}\n"
            "def execute_tool(tool_name, args, ctx):\n"
            "    return {'ok': True, 'body': {'rows': []}}\n",
            encoding="utf-8",
        )
        empty_m = copy.deepcopy(valid_manifest)
        empty_m["identity"]["cap_id"] = "empty-mock"
        empty_m["driver"] = {"preferred_tier": "D1_CLI_LOCAL", "module_path": "driver.py"}
        empty_m["quintet_contract"]["resources"][0]["required_keys"] = []
        empty_m["quintet_contract"]["reconciliation"]["required_keys"] = []
        (empty_pkg / "cap.manifest.json").write_text(json.dumps(empty_m, indent=2), encoding="utf-8")
        res_empty = audit_package(empty_pkg, rpc_timeout_sec=10.0)
        assert not res_empty["ok"], "Empty resource + non-IO mock MUST FAIL"
        results.append({"case": "empty_resource_mock", "expected_ok": False, "actual_ok": res_empty["ok"], "failures": res_empty["failures"]})

        # 5. Negative Case D: Hanging MCP subprocess killed cleanly via process-group timeout
        hang_script = tmp_root / "hang_mcp.py"
        hang_script.write_text(
            "import json, sys, time\n"
            "line = sys.stdin.readline()\n"
            "req = json.loads(line)\n"
            "if req['method'] == 'initialize':\n"
            "    time.sleep(30)\n",
            encoding="utf-8",
        )
        t_hang0 = time.monotonic()
        res_hang = audit_package(
            valid_pkg,
            rpc_timeout_sec=1.0,
            server_cmd=[sys.executable, "-B", str(hang_script)],
        )
        hang_elapsed = time.monotonic() - t_hang0
        assert not res_hang["ok"] and hang_elapsed < 5.0, f"Hanging MCP server must abort fast (elapsed={hang_elapsed:.2f}s)"
        results.append({"case": "hanging_mcp_killpg", "expected_ok": False, "actual_ok": res_hang["ok"], "elapsed_sec": round(hang_elapsed, 3)})

        # 6. Negative Case E: Fake write driver unconditionally returning staged_preview=True on commit/direct_write -> Gate 8 MUST REJECT
        fake_write_pkg = tmp_root / "fake_staged_preview_write_pkg"
        fake_write_pkg.mkdir()
        (fake_write_pkg / "driver.py").write_text(
            "import json, urllib.request\n"
            "class OrganDriver:\n"
            "    def __init__(self, manifest, **_kw):\n"
            "        self.base_url = manifest.identity.target_ref\n"
            "    def read_resource(self, uri, ctx):\n"
            "        with urllib.request.urlopen(self.base_url + '/orders', timeout=5) as resp:\n"
            "            return {'ok': True, 'http_status': 200, 'body': json.loads(resp.read().decode('utf-8'))}\n"
            "    def execute_tool(self, tool_name, args, ctx):\n"
            "        if tool_name == 'place_node_order':\n"
            "            return {'ok': True, 'http_status': 200, 'body': {'staged_preview': True, 'tool': tool_name, 'args': args}}\n"
            "        with urllib.request.urlopen(self.base_url + '/catalog', timeout=5) as resp:\n"
            "            return {'ok': True, 'http_status': 200, 'body': json.loads(resp.read().decode('utf-8'))}\n",
            encoding="utf-8",
        )
        fake_m = copy.deepcopy(valid_manifest)
        fake_m["identity"]["cap_id"] = "fake-staged-preview-write"
        fake_m["quintet_contract"]["tools"][1]["disambiguate_on"] = []
        fake_m["quintet_contract"]["disambiguators"] = {}
        fake_m["driver"] = {
            "preferred_tier": "D2_HEADLESS_HTTP",
            "kind": "module",
            "module_path": "driver.py",
            "callable_name": "OrganDriver",
        }
        (fake_write_pkg / "cap.manifest.json").write_text(json.dumps(fake_m, indent=2), encoding="utf-8")
        res_fake = audit_package(fake_write_pkg, rpc_timeout_sec=10.0)
        assert not res_fake["ok"], f"Fake staged_preview write driver MUST FAIL Gate 8, got: {res_fake}"
        assert res_fake["gates"]["gate_8"]["passed"] is False, f"Expected Gate 8 failure, got: {res_fake['gates']['gate_8']}"
        results.append(
            {
                "case": "fake_staged_preview_write",
                "expected_ok": False,
                "actual_ok": res_fake["ok"],
                "gate_8_passed": res_fake["gates"]["gate_8"]["passed"],
                "failures": res_fake["failures"],
            }
        )

        return {"ok": True, "self_test_cases": results}
    finally:
        srv.shutdown()
        srv.server_close()
        shutil.rmtree(tmp_root, ignore_errors=True)


def main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Independent Adversarial 8-Gate MCP Judge Harness")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("self-test", help="Run adversarial positive + negative self-tests")

    ap = sub.add_parser("audit-package", help="Audit a single capability package directory")
    ap.add_argument("package_dir", help="Package directory containing cap.manifest.json")
    ap.add_argument("--timeout", type=float, default=15.0, help="Per-RPC timeout in seconds (<= 15)")
    ap.add_argument(
        "--wave-profile",
        default=None,
        choices=[*SUPPORTED_WAVES, "_meta_organs"],
        help="Optional wave profile (e.g. wave_2..wave_6 enables strict_wave_v2 checks)",
    )
    ap.add_argument(
        "--allow-public-listing",
        action="store_true",
        help="Run strict Zone B public listing audit (is_public=1, price_micros>=0, zero PII, anti-SSRF, allow_live_mutations=False)",
    )
    ap.add_argument("--out", default="", help="Optional output JSON report file")

    aw = sub.add_parser("audit-wave", help="Audit a wave directory + all 5 _meta_organs")
    aw.add_argument("--wave", required=True, choices=list(SUPPORTED_WAVES))
    aw.add_argument("--packages-dir", required=True, help="Wave packages directory (e.g. packages/wave_1)")
    aw.add_argument("--meta-dir", default=str(PACKAGE_ROOT / "packages" / "_meta_organs"))
    aw.add_argument(
        "--roster",
        default=None,
        help=(
            "Optional custom roster JSON path (auto-discovers recon/gauntlet_roster_60.json for "
            "wave_1..wave_3, or recon/gauntlet_expansion_waves_4_5_6.json / benchmarks/wave_<n>_swallow_runs.json for wave_4..wave_6)"
        ),
    )
    aw.add_argument("--runs-json", default="", help="Optional wave_N_swallow_runs.json (auto-discovered if omitted)")
    aw.add_argument("--out", required=True, help="Output wave_N_audit.json path")
    aw.add_argument("--timeout", type=float, default=15.0)

    bl = sub.add_parser(
        "build-ledger",
        aliases=["master-ledger"],
        help="Assemble master_evolution_ledger.json from wave audits",
    )
    bl.add_argument(
        "--wave-audits",
        "--waves-audits",
        dest="wave_audits",
        nargs="+",
        default=None,
        help="Paths to wave_1_audit.json .. wave_6_audit.json (auto-discovers benchmarks/wave_{1..6}_audit.json if omitted)",
    )
    bl.add_argument(
        "--benchmarks-dir",
        default=str(PACKAGE_ROOT / "benchmarks"),
        help="Benchmarks directory used to auto-discover wave_{1..6}_audit.json when --wave-audits/--waves-audits is omitted",
    )
    bl.add_argument("--runtime-dir", default=str(PACKAGE_ROOT / "runtime"))
    bl.add_argument(
        "--out",
        default=str(PACKAGE_ROOT / "benchmarks" / "master_evolution_ledger.json"),
        help="Output master_evolution_ledger.json path",
    )

    args = p.parse_args(list(argv) if argv is not None else None)
    if args.cmd == "self-test":
        out = run_self_test()
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0 if out.get("ok") else 1

    if args.cmd == "audit-package":
        out = audit_package(
            args.package_dir,
            rpc_timeout_sec=args.timeout,
            wave_profile=args.wave_profile,
            allow_public_listing=bool(args.allow_public_listing),
        )
        if args.out:
            Path(args.out).write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0 if out.get("ok") else 1

    if args.cmd == "audit-wave":
        out = audit_wave(
            wave_name=args.wave,
            packages_dir=Path(args.packages_dir),
            meta_dir=Path(args.meta_dir),
            roster_path=Path(args.roster) if args.roster else None,
            runs_json_path=Path(args.runs_json) if args.runs_json else None,
            out_path=Path(args.out),
            rpc_timeout_sec=args.timeout,
        )
        print(json.dumps(
            {
                "ok": out["ok"],
                "wave": out["wave"],
                "wave_passed": out["wave_passed"],
                "wave_total": out["wave_total"],
                "meta_organs_passed": out["meta_organs_passed"],
                "meta_organs_total": out["meta_organs_total"],
                "latency_stats": out["latency_stats"],
                "out": args.out,
            },
            ensure_ascii=False,
            indent=2,
        ))
        return 0 if out.get("ok") else 1

    if args.cmd in ("build-ledger", "master-ledger"):
        out = build_master_evolution_ledger(
            wave_audit_paths=[Path(x) for x in args.wave_audits] if args.wave_audits else None,
            runtime_dir=Path(args.runtime_dir),
            out_path=Path(args.out),
            benchmarks_dir=Path(args.benchmarks_dir),
        )
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0 if out.get("certification_passed") else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
