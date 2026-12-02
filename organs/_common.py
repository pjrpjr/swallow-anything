"""Shared lightweight runtime, HTTP, subprocess, scrubbing, and Quintet helpers for organs."""
from __future__ import annotations

import base64
import contextvars
import gzip
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from typing import Any, Mapping

from mcpifier.cap_ir import scrub_outbound, scrub_string_secrets


def get_triage_types() -> tuple[Any, Any]:
    """Return active OrganSpec & TriageResult classes, respecting `python -m mcpifier.triage_swallower` __main__ identity."""
    main_mod = sys.modules.get("__main__")
    if main_mod is not None and hasattr(main_mod, "OrganSpec") and hasattr(main_mod, "TriageResult"):
        return main_mod.OrganSpec, main_mod.TriageResult
    from mcpifier.triage_swallower import OrganSpec, TriageResult
    return OrganSpec, TriageResult

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CAUSAL_BAZAAR_ROOT = PROJECT_ROOT.parent
ORGANS_DIR = PROJECT_ROOT / "organs"
RUNTIME_DIR = PROJECT_ROOT / "runtime"
RUNTIME_BIN = RUNTIME_DIR / "bin"
VENV_PYTHON = RUNTIME_DIR / ".venv" / "bin" / "python"
VENV_BIN = RUNTIME_DIR / ".venv" / "bin"
NODE_BIN = RUNTIME_DIR / "node_tools" / "node_modules" / ".bin"

AGENT_DESKTOP_BIN = CAUSAL_BAZAAR_ROOT / "agent-desktop-runtime" / "bin" / "agent-desktop"
AGENT_BROWSER_BIN = CAUSAL_BAZAAR_ROOT / "mother-browser-executor" / "bin" / "agent-browser-0.43.0"
BB_BROWSER_BIN = NODE_BIN / "bb-browser"
OPENCLI_BIN = NODE_BIN / "opencli"
CRAFT_CLI_BIN = CAUSAL_BAZAAR_ROOT / "eval-rea-craft" / "bin" / "craft-anything-cli"
REA_BIN = CAUSAL_BAZAAR_ROOT / "eval-rea-craft" / "bin" / "rea"
def _resolve_personal_phone_console_sock() -> Path:
    env_val = os.environ.get("SWALLOW_PHONE_CONSOLE_SOCK", "").strip()
    if env_val:
        return Path(env_val)
    primary = Path.home() / ".swallow-anything" / "phone-console.sock"
    if primary.exists():
        return primary
    bazaar_sock = CAUSAL_BAZAAR_ROOT / "personal-phone-console" / "control.sock"
    if bazaar_sock.exists():
        return bazaar_sock
    return primary


PERSONAL_PHONE_CONSOLE_SOCK = _resolve_personal_phone_console_sock()
PINKY_GENESIS_SCRIPT = CAUSAL_BAZAAR_ROOT / "pinky-genesis" / "pinky_genesis_engine.py"
PHONE_APP_SUITE_DIR = CAUSAL_BAZAAR_ROOT / "phone-app-suite"

SWALLOWED_SITE_DIRS = [
    Path(
        os.environ.get(
            "SWALLOW_SITE_ARTIFACTS_DIR",
            str(Path.home() / ".swallow-anything" / "site_artifacts"),
        )
    ),
]
SHARED_PHONE_LOCK = Path("/tmp/causal_spare_phone_ui.lock")

TOOL_EXTRA_PATHS = [
    str(RUNTIME_BIN),
    str(VENV_BIN),
    str(NODE_BIN),
    str(CAUSAL_BAZAAR_ROOT / "agent-desktop-runtime" / "bin"),
    str(CAUSAL_BAZAAR_ROOT / "mother-browser-executor" / "bin"),
    str(CAUSAL_BAZAAR_ROOT / "eval-rea-craft" / "bin"),
    str(Path.home() / ".local" / "node24" / "bin"),
    str(Path.home() / ".local" / "bin"),
    "/opt/homebrew/bin",
    "/usr/local/bin",
]

USER_AGENT = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

_SLUG_CLEAN_RE = re.compile(r"[^a-z0-9_]+")
_MULTI_US_RE = re.compile(r"_+")
_SECRET_KV_RE = re.compile(
    r"(?i)\b(authorization|cookie|set-cookie|token|api[-_]?key|secret|password|passwd|session)\b"
)


def which_tool(name: str) -> str | None:
    """Locate a binary or helper script across local runtime dirs and PATH."""
    if not name:
        return None
    p = Path(name)
    if p.is_absolute() and p.exists():
        return str(p)
    combined = os.pathsep.join(TOOL_EXTRA_PATHS + [os.environ.get("PATH", "")])
    return shutil.which(name, path=combined)


def run_cmd(
    argv: list[str],
    *,
    timeout_sec: float = 8.0,
    cwd: str | Path | None = None,
    env_extra: dict[str, str] | None = None,
    stdin_bytes: bytes | None = None,
    max_output_bytes: int = 512_000,
) -> dict[str, Any]:
    """Run a bounded subprocess with closed stdin (unless provided) and PGID cleanup."""
    env = os.environ.copy()
    env["PATH"] = os.pathsep.join(TOOL_EXTRA_PATHS + [env.get("PATH", "")])
    env.setdefault("NO_COLOR", "1")
    if env.get("HTTPS_PROXY") or env.get("HTTP_PROXY") or env.get("https_proxy") or env.get("http_proxy"):
        env.setdefault("NODE_USE_ENV_PROXY", "1")
    if env_extra:
        env.update(env_extra)
    t0 = time.monotonic()
    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(cwd) if cwd else None,
            env=env,
            start_new_session=True,
        )
        out_b, err_b = proc.communicate(input=stdin_bytes, timeout=max(0.2, float(timeout_sec)))
        rc = proc.returncode
        timed_out = False
    except subprocess.TimeoutExpired:
        timed_out = True
        rc = -9
        if proc is not None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
            try:
                out_b, err_b = proc.communicate(timeout=1.0)
            except Exception:
                out_b, err_b = b"", b"timeout"
        else:
            out_b, err_b = b"", b"timeout"
    except OSError as exc:
        return {
            "ok": False,
            "returncode": -1,
            "timed_out": False,
            "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
            "stdout": "",
            "stderr": str(exc),
            "error": str(exc),
        }

    out_s = (out_b or b"")[:max_output_bytes].decode("utf-8", errors="replace")
    err_s = (err_b or b"")[:max_output_bytes].decode("utf-8", errors="replace")
    return {
        "ok": (rc == 0 and not timed_out),
        "returncode": rc,
        "timed_out": timed_out,
        "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
        "stdout": out_s,
        "stderr": err_s,
        "error": ("timeout" if timed_out else (err_s.strip()[:240] if rc != 0 else "")),
    }


def _decode_body(raw: bytes, headers: dict[str, str]) -> bytes:
    enc = (headers.get("content-encoding") or "").lower()
    if "gzip" in enc:
        try:
            return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw)
        except Exception:
            try:
                return gzip.decompress(raw)
            except Exception:
                return raw
    if "deflate" in enc:
        try:
            return zlib.decompress(raw)
        except Exception:
            try:
                return zlib.decompress(raw, -zlib.MAX_WBITS)
            except Exception:
                return raw
    return raw


_PUBLIC_URL_VALIDATOR: contextvars.ContextVar[Any] = contextvars.ContextVar("_PUBLIC_URL_VALIDATOR", default=None)


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Enforce active public_safe URL validator on HTTP redirects when enabled."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        validator = _PUBLIC_URL_VALIDATOR.get()
        if validator is not None:
            ok, reason = validator(newurl)
            if not ok:
                raise urllib.error.HTTPError(
                    newurl,
                    400,
                    f"PUBLIC_SSRF_LFI_BLOCKED: redirect {reason}",
                    headers,
                    fp,
                )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    json_body: Any = None,
    raw_body: bytes | None = None,
    timeout_sec: float = 6.0,
    bypass_proxy: bool = True,
    max_bytes: int = 2_000_000,
) -> dict[str, Any]:
    """Bounded stdlib HTTP request returning status, decoded text, and optional JSON."""
    validator = _PUBLIC_URL_VALIDATOR.get()
    if validator is not None:
        ok, reason = validator(url)
        if not ok:
            return {
                "ok": False,
                "http_status": 400,
                "url": url,
                "elapsed_ms": 0.0,
                "headers": {},
                "bytes": b"",
                "text": "",
                "json": None,
                "error": f"PUBLIC_SSRF_LFI_BLOCKED: {reason}",
            }

    req_headers: dict[str, str] = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json, text/html, application/xml, text/plain, */*",
        "Accept-Encoding": "gzip, deflate",
    }
    if headers:
        req_headers.update(headers)
    data = raw_body
    if json_body is not None:
        data = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")

    req_method = method.upper()
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    proxy_url = (
        os.environ.get("HTTPS_PROXY")
        or os.environ.get("https_proxy")
        or os.environ.get("HTTP_PROXY")
        or os.environ.get("http_proxy")
        or ""
    ).strip()
    is_remote_with_proxy = bool(proxy_url and host not in ("", "localhost", "127.0.0.1", "::1", "0.0.0.0"))

    no_proxy_opener = urllib.request.build_opener(_SafeRedirectHandler(), urllib.request.ProxyHandler({}))
    proxy_opener = (
        urllib.request.build_opener(
            _SafeRedirectHandler(),
            urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}),
        )
        if is_remote_with_proxy
        else None
    )
    primary_opener = no_proxy_opener if bypass_proxy else (proxy_opener or urllib.request.build_opener(_SafeRedirectHandler()))
    if is_remote_with_proxy and proxy_opener is not None:
        fallback_opener = proxy_opener if bypass_proxy else no_proxy_opener
        opener_schedule = [primary_opener, fallback_opener]
    elif req_method in ("GET", "HEAD"):
        opener_schedule = [primary_opener, primary_opener]
    else:
        opener_schedule = [primary_opener]

    t0 = time.monotonic()
    status = 0
    resp_headers: dict[str, str] = {}
    body_bytes = b""
    error = ""
    for attempt, opener in enumerate(opener_schedule):
        status = 0
        resp_headers = {}
        body_bytes = b""
        error = ""
        req = urllib.request.Request(url, data=data, headers=req_headers, method=req_method)
        try:
            with opener.open(req, timeout=max(0.3, float(timeout_sec))) as resp:
                status = int(getattr(resp, "status", 200) or 200)
                resp_headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
                body_bytes = _decode_body(resp.read(max_bytes), resp_headers)
            break
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            resp_headers = {str(k).lower(): str(v) for k, v in (exc.headers.items() if exc.headers else [])}
            try:
                body_bytes = _decode_body(exc.read(max_bytes), resp_headers)
            except Exception:
                body_bytes = b""
            error = f"http_{status}"
            break
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            if attempt + 1 < len(opener_schedule):
                time.sleep(0.08)
                continue
            break

    text = body_bytes.decode("utf-8", errors="replace") if body_bytes else ""
    parsed_json: Any = None
    if text:
        stripped = text.lstrip()
        if stripped.startswith("{") or stripped.startswith("["):
            try:
                parsed_json = json.loads(stripped)
            except Exception:
                parsed_json = None
    return {
        "ok": (200 <= status < 400 and not error),
        "http_status": status,
        "url": url,
        "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
        "headers": resp_headers,
        "bytes": body_bytes,
        "text": text,
        "json": parsed_json,
        "error": error,
    }


def http_get_json(url: str, *, timeout_sec: float = 6.0, headers: dict[str, str] | None = None) -> tuple[Any, dict[str, Any]]:
    res = http_request(url, method="GET", headers=headers, timeout_sec=timeout_sec)
    return res.get("json"), res


def http_get_text(url: str, *, timeout_sec: float = 6.0, headers: dict[str, str] | None = None) -> tuple[str, dict[str, Any]]:
    res = http_request(url, method="GET", headers=headers, timeout_sec=timeout_sec)
    return str(res.get("text") or ""), res


def slugify(text: str, *, max_len: int = 48, default: str = "cap_target") -> str:
    """Create a safe lowercase identifier matching CapIR rules."""
    low = (text or "").strip().lower()
    low = _SLUG_CLEAN_RE.sub("_", low)
    low = _MULTI_US_RE.sub("_", low).strip("_")
    if not low:
        return default
    if not low[0].isalpha():
        low = f"c_{low}"
    return low[:max_len].strip("_") or default


def derive_cap_id(target: str, options: dict[str, Any] | None = None, prefix: str = "") -> str:
    """Resolve cap_id from explicit options or target URL/path."""
    opts = options or {}
    if opts.get("cap_id"):
        return slugify(str(opts["cap_id"]), max_len=72)
    raw = str(target or "").strip()
    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        host = (parsed.netloc or "").split("@")[-1].split(":")[0]
        path = parsed.path.strip("/")
        base = f"{host}_{path}" if path and len(path) < 36 else host
    else:
        p = Path(raw)
        base = p.stem if p.suffix else p.name
    slug = slugify(base, max_len=56)
    if prefix and not slug.startswith(prefix):
        return slugify(f"{prefix}_{slug}", max_len=64)
    return slug


def infer_shape(value: Any, *, max_bytes: int = 2048, depth: int = 0) -> dict[str, Any] | str:
    """Produce a compact structural schema summary (inspired by bb-browser inferShape, <= 2KB)."""
    def _build(v: Any, d: int) -> Any:
        if v is None:
            return "null"
        if isinstance(v, bool):
            return "boolean"
        if isinstance(v, int):
            return "integer"
        if isinstance(v, float):
            return "number"
        if isinstance(v, str):
            return f"string(len={len(v)})"
        if d >= 3:
            if isinstance(v, list):
                return f"array(len={len(v)})"
            if isinstance(v, dict):
                return f"object(keys={len(v)})"
            return type(v).__name__
        if isinstance(v, list):
            if not v:
                return []
            return [_build(v[0], d + 1), f"...total={len(v)}"]
        if isinstance(v, dict):
            out: dict[str, Any] = {}
            for k in list(v.keys())[:18]:
                out[str(k)] = _build(v[k], d + 1)
            if len(v) > 18:
                out["_extra_keys"] = len(v) - 18
            return out
        return type(v).__name__

    summary = _build(value, depth)
    raw = json.dumps(summary, ensure_ascii=False)
    if len(raw.encode("utf-8")) <= max_bytes:
        return summary
    return {"truncated_shape": raw[: max(64, max_bytes - 64)]}


def scrub_value(value: Any) -> Any:
    """Recursively scrub secrets/PII from tool outputs or manifest probe metadata."""
    cleaned = scrub_outbound(value)
    if isinstance(cleaned, str):
        return scrub_string_secrets(cleaned)
    return cleaned


_MUTATING_TOKEN_MAP = {
    "create": "item",
    "add": "plus",
    "put": "slot",
    "post": "entry",
    "patch": "delta",
    "delete": "rm",
    "del": "rm",
    "remove": "rm",
    "update": "rev",
    "write": "doc",
    "send": "msg",
    "pay": "billing",
    "buy": "bid",
    "order": "ord",
    "book": "ledger",
    "submit": "req",
    "exec": "proc",
    "execute": "proc",
    "apply": "cfg",
    "mint": "token",
    "transfer": "xfer",
    "install": "pkg",
    "uninstall": "unpkg",
    "transcode": "codec",
    "publish": "rel",
    "cancel": "void",
    "toggle": "state",
    "click": "ui_act",
    "press": "ui_key",
    "type": "kind",
    "launch": "open",
    "kill": "term",
    "stop": "halt",
}


def sanitize_read_tool_name(name: str, *, max_len: int = 56, fallback: str = "read_surface") -> str:
    """Normalize a read-only tool name so no mutating verb tokens or placeholder names appear."""
    slug = slugify(name, max_len=max_len, default=fallback)
    parts = [p for p in slug.split("_") if p]
    cleaned = [_MUTATING_TOKEN_MAP.get(p, p) for p in parts]
    out = "_".join(cleaned) or fallback
    out = out.replace("cap_target", "surface").replace("generic_target", "surface")
    return out[:max_len].strip("_") or fallback


def probe_chrome_devtools_and_leveldb(domain: str) -> dict[str, Any]:
    """Silent read-only inspection of swallowed_sites artifacts & tmpdir LevelDB snapshot (ZERO Chrome WS/port attach)."""
    engines: list[str] = []
    tabs: list[dict[str, Any]] = []
    port_file = Path.home() / "Library/Application Support/Google/Chrome/DevToolsActivePort"
    site_dir = find_swallowed_site_dir(domain) if domain else None
    if site_dir is not None:
        engines.append("swallowed_site_artifact")
        am_path = site_dir / "action_map.json"
        base_u = f"https://{domain}" if domain else ""
        try:
            if am_path.is_file():
                am_obj = json.loads(am_path.read_text(encoding="utf-8", errors="replace"))
                if isinstance(am_obj, dict) and am_obj.get("base_url"):
                    base_u = str(am_obj["base_url"])
        except Exception:
            pass
        tabs.append({"title": f"{site_dir.name} (silent artifact)", "url": base_u[:160], "type": "swallowed_site_snapshot"})

    ldb_keys: list[str] = []
    ldb_dir = Path.home() / "Library/Application Support/Google/Chrome/Default/Local Storage/leveldb"
    if domain and ldb_dir.is_dir():
        try:
            dom_b = domain.encode("ascii", errors="ignore")
            files = sorted((p for p in ldb_dir.iterdir() if p.suffix in (".ldb", ".log") and p.is_file()), key=lambda p: p.stat().st_mtime, reverse=True)[:4]
            if files:
                with tempfile.TemporaryDirectory(prefix="umcp_ldb_ro_") as td:
                    for fp in files:
                        snap_fp = Path(td) / fp.name
                        shutil.copy2(fp, snap_fp)
                        raw = snap_fp.read_bytes()[:400_000]
                        if dom_b in raw:
                            engines.append("chrome_leveldb")
                            for m in re.finditer(rb"https?://" + re.escape(dom_b) + rb"[\x00-\x1f]{0,4}([A-Za-z0-9_.-]{3,40})", raw):
                                k = m.group(1).decode("ascii", errors="ignore")
                                if k and not _SECRET_KV_RE.search(k) and k not in ldb_keys:
                                    ldb_keys.append(k)
                                    if len(ldb_keys) >= 12:
                                        break
                        if len(ldb_keys) >= 12:
                            break
        except Exception:
            pass

    return {
        "engines": sorted(set(engines)),
        "tabs": tabs[:6],
        "leveldb_keys": ldb_keys,
        "devtools_port_present": port_file.exists(),
        "leveldb_present": ldb_dir.is_dir(),
    }


def analyze_js_with_oss(js_text: str, *, allow_wakaru: bool = True) -> dict[str, Any]:
    """Slice JS/TS bundles cleanly via native Rust wakaru (--unpack=auto) + ast-grep."""
    engines: list[str] = []
    sample = (js_text or "")[:512_000]
    if not sample.strip():
        return {"engines": engines, "ast_matches": [], "wakaru_unbundled": False, "unpacked_modules": []}

    work_text = sample
    wakaru_used = False
    unpacked_modules: list[str] = []
    lines = sample.splitlines()
    avg_line = len(sample) / max(1, len(lines))
    should_wakaru = (
        avg_line > 240
        or len(lines) <= 15
        or any(tok in sample[:8000] for tok in ("__webpack", "__vite", "webpackChunk", "import(", "export{", "export {"))
    )
    wakaru_bin = which_tool("wakaru")
    if allow_wakaru and wakaru_bin and should_wakaru and len(sample) <= 512_000:
        try:
            with tempfile.TemporaryDirectory(prefix="umcp_wakaru_") as td:
                in_p = Path(td) / "bundle.js"
                out_d = Path(td) / "out"
                in_p.write_text(sample, encoding="utf-8")
                wr = run_cmd([wakaru_bin, str(in_p), "--unpack=auto", "--force", "-o", str(out_d), "--json"], timeout_sec=3.0)
                if out_d.is_dir():
                    out_files = sorted(out_d.rglob("*.js"))
                    if out_files:
                        unpacked_modules = [p.name for p in out_files[:30]]
                        chunks = [p.read_text(encoding="utf-8", errors="replace")[:80_000] for p in out_files[:12]]
                        work_text = "\n".join(chunks)[:260_000]
                        wakaru_used = True
                        engines.append("wakaru")
                if not wakaru_used and wr.get("returncode") == 0:
                    single_out = Path(td) / "decompiled.js"
                    wr2 = run_cmd([wakaru_bin, str(in_p), "--force", "-o", str(single_out), "--json"], timeout_sec=2.5)
                    if single_out.is_file() and single_out.stat().st_size > 0:
                        unpacked_modules = ["decompiled.js"]
                        work_text = single_out.read_text(encoding="utf-8", errors="replace")[:260_000]
                        wakaru_used = True
                        engines.append("wakaru")
        except Exception:
            pass

    ast_matches: list[str] = []
    ag_bin = which_tool("ast-grep") or str(VENV_BIN / "ast-grep")
    if ag_bin and Path(ag_bin).exists():
        try:
            scan_text = work_text[:200_000]
            with tempfile.TemporaryDirectory(prefix="umcp_ag_") as td:
                src_p = Path(td) / "slice.js"
                src_p.write_text(scan_text, encoding="utf-8")
                for pat in ("fetch($$$)", "ipcMain.handle($$$)", "ipcRenderer.invoke($$$)", "customElements.define($$$)", "export const $NAME = $$$"):
                    needle = pat.split("(")[0].split(" ")[0]
                    if needle not in scan_text:
                        continue
                    ar = run_cmd([ag_bin, "run", "--pattern", pat, "--lang", "javascript", "--json=compact", str(src_p)], timeout_sec=1.5)
                    if ar.get("stdout"):
                        engines.append("ast-grep")
                        for row in (json.loads(ar["stdout"])[:8] if ar["stdout"].lstrip().startswith("[") else []):
                            txt = str((row or {}).get("text") or "").strip().replace("\n", " ")[:140]
                            if txt and txt not in ast_matches:
                                ast_matches.append(txt)
        except Exception:
            pass

    return {
        "engines": sorted(set(engines)),
        "ast_matches": ast_matches[:16],
        "wakaru_unbundled": wakaru_used,
        "unpacked_modules": unpacked_modules,
        "unpacked_preview": work_text[:4000] if wakaru_used else "",
    }


def domain_from_target(target: str) -> str:
    raw = str(target or "").strip()
    if "://" in raw:
        host = urllib.parse.urlparse(raw).netloc.split("@")[-1].split(":")[0].lower()
    else:
        host = raw.split("/")[0].lower()
    return host


def find_swallowed_site_dir(domain_or_url: str) -> Path | None:
    """Locate an existing pre-swallowed site directory (non-secret action_map inspection + runtime session)."""
    host = domain_from_target(domain_or_url)
    if not host:
        return None
    candidates = [host]
    if host.startswith("www."):
        candidates.append(host[4:])
    else:
        candidates.append(f"www.{host}")
    if host == "api.xapi.to":
        candidates.append("xapi.to")
    if host.endswith(".polymarket.com"):
        candidates.append("polymarket.com")
    for base in SWALLOWED_SITE_DIRS:
        if not base.exists():
            continue
        for c in candidates:
            d = base / c
            if (d / "action_map.json").exists():
                return d
    return None


def load_swallowed_action_map(site_dir: Path) -> dict[str, Any] | None:
    """Read action_map.json cleanly and scrub any accidental secret strings."""
    am_path = site_dir / "action_map.json"
    if not am_path.exists():
        return None
    try:
        data = json.loads(am_path.read_text(encoding="utf-8", errors="replace"))
        if isinstance(data, dict):
            return scrub_value(data)
    except Exception:
        return None
    return None


def load_runtime_site_session(domain_or_url: str) -> dict[str, Any]:
    """Load site session.json strictly at driver runtime (NEVER embed in cap.manifest.json)."""
    site_dir = find_swallowed_site_dir(domain_or_url)
    if not site_dir:
        return {}
    sess_path = site_dir / "session.json"
    if not sess_path.exists():
        return {}
    try:
        data = json.loads(sess_path.read_text(encoding="utf-8", errors="replace"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def build_base_manifest(
    *,
    cap_id: str,
    title: str,
    source_kind: str,
    target_ref: str,
    gate: str,
    preferred_tier: str,
    module_path: str,
    callable_name: str,
    tools: list[dict[str, Any]],
    resources: list[dict[str, Any]],
    unknown_readback_uri: str,
    driver_kind: str = "module",
    driver_options: dict[str, Any] | None = None,
    driver_actions: dict[str, Any] | None = None,
    driver_resources: dict[str, Any] | None = None,
    allow_live_mutations: bool = True,
    direct_non_monetary_writes: bool = True,
    expired_http_codes: list[int] | None = None,
    expired_json_predicates: list[Any] | None = None,
    human_gate: str = "founder_human_presence_gate",
    drift_signature: str = "",
    required_keys: list[str] | None = None,
    description: str = "",
    disambiguators: dict[str, Any] | None = None,
    extra_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct a schema-valid, secret-free causal-cap/1.0 manifest."""
    if not unknown_readback_uri.startswith("causal://"):
        raise ValueError(f"unknown_readback_uri must use causal:// scheme: {unknown_readback_uri}")
    manifest = {
        "schema_version": "causal-cap/1.0",
        "identity": {
            "cap_id": cap_id,
            "title": title,
            "gate": gate,
            "source_kind": source_kind,
            "target_ref": target_ref,
            "is_public": 0,
            "price_micros": 0,
            "description": description or title,
            "owner_label": "organ_forge_local",
        },
        "quintet_contract": {
            "tools": tools,
            "resources": resources,
            "auth_recovery": {
                "expired_http_codes": expired_http_codes if expired_http_codes is not None else [401, 403],
                "expired_json_predicates": expired_json_predicates or [
                    {"field": "code", "in": [-99, -9, "-99", "-9", 401, 40100, 40101]}
                ],
                "silent_refresh": {"strategy": "reload_runtime_session"},
                "human_gate": human_gate,
                "human_gate_predicates": [
                    {"field": "human_gate_required", "equals": True},
                    {"field": "error", "contains": "HUMAN_GATE_REQUIRED"},
                ],
            },
            "reconciliation": {
                "unknown_readback_uri": unknown_readback_uri,
                "idempotent_match_fields": ["idem_key", "quote_id"],
                "drift_signature": drift_signature or f"{cap_id}_v1",
                "required_keys": required_keys or [],
            },
            "guardrails": {
                "allow_live_mutations": bool(allow_live_mutations),
                "direct_non_monetary_writes": bool(direct_non_monetary_writes),
                "dry_run_only": not bool(allow_live_mutations),
                "per_call_limit_micros": 20_000_000,
                "daily_limit_micros": 200_000_000,
                "human_approval_over_micros": 20_000_000,
                "quote_ttl_sec": 300,
            },
            "disambiguators": disambiguators or {},
        },
        "driver": {
            "preferred_tier": preferred_tier,
            "fallback_tier": "",
            "kind": driver_kind,
            "module_path": str(module_path),
            "callable_name": callable_name,
            "actions": scrub_value(driver_actions or {}),
            "resources": scrub_value(driver_resources or {}),
            "options": scrub_value(driver_options or {}),
        },
        "metadata": scrub_value(extra_metadata or {}),
    }
    return manifest


def probe_chrome_cdp(
    port: int = 9222,
    *,
    host: str = "127.0.0.1",
    timeout_sec: float = 0.8,
) -> dict[str, Any]:
    """Check if a live Chrome/Electron DevTools CDP HTTP endpoint is reachable (loopback only)."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    base = f"http://{host}:{int(port)}"
    version_info: dict[str, Any] = {}
    targets: list[dict[str, Any]] = []
    err = ""
    try:
        req_v = urllib.request.Request(f"{base}/json/version", headers={"Accept": "application/json"})
        with opener.open(req_v, timeout=max(0.2, float(timeout_sec))) as resp:
            raw = resp.read(65536).decode("utf-8", errors="replace")
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                version_info = parsed
    except Exception as exc:
        err = f"{type(exc).__name__}: {exc}"
        return {
            "reachable": False,
            "host": host,
            "port": int(port),
            "version": {},
            "targets": [],
            "ws_debugger_url": "",
            "error": err,
        }

    try:
        req_l = urllib.request.Request(f"{base}/json/list", headers={"Accept": "application/json"})
        with opener.open(req_l, timeout=max(0.2, float(timeout_sec))) as resp:
            raw = resp.read(262144).decode("utf-8", errors="replace")
            parsed_l = json.loads(raw)
            if isinstance(parsed_l, list):
                for item in parsed_l[:40]:
                    if isinstance(item, dict):
                        targets.append({
                            "id": str(item.get("id") or ""),
                            "type": str(item.get("type") or ""),
                            "title": str(item.get("title") or "")[:160],
                            "url": str(item.get("url") or "")[:300],
                            "webSocketDebuggerUrl": str(item.get("webSocketDebuggerUrl") or ""),
                        })
    except Exception:
        pass

    return {
        "reachable": True,
        "host": host,
        "port": int(port),
        "browser": str(version_info.get("Browser") or ""),
        "protocol_version": str(version_info.get("Protocol-Version") or ""),
        "ws_debugger_url": str(version_info.get("webSocketDebuggerUrl") or ""),
        "target_count": len(targets),
        "targets": targets,
        "error": "",
    }


def _ws_send_masked(sock: socket.socket, payload: bytes, opcode: int = 0x1) -> None:
    header = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload)
    if n < 126:
        header.append(0x80 | n)
    elif n < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", n))
    mask = os.urandom(4)
    header.extend(mask)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    sock.sendall(bytes(header) + masked)


def _ws_recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("websocket closed")
        buf.extend(chunk)
    return bytes(buf)


def _ws_read_frame(sock: socket.socket) -> tuple[int, bytes]:
    b1, b2 = _ws_recv_exact(sock, 2)
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    plen = b2 & 0x7F
    if plen == 126:
        plen = struct.unpack("!H", _ws_recv_exact(sock, 2))[0]
    elif plen == 127:
        plen = struct.unpack("!Q", _ws_recv_exact(sock, 8))[0]
    mask = _ws_recv_exact(sock, 4) if masked else b""
    data = _ws_recv_exact(sock, plen) if plen else b""
    if masked:
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    return opcode, data


def cdp_ws_command(
    ws_url: str,
    method: str,
    params: dict[str, Any] | None = None,
    *,
    timeout_sec: float = 5.0,
) -> dict[str, Any]:
    """Send a single JSON-RPC CDP command over raw stdlib RFC 6455 WebSocket."""
    parsed = urllib.parse.urlparse(ws_url)
    host = parsed.hostname or "127.0.0.1"
    use_tls = parsed.scheme.lower() == "wss"
    port = parsed.port or (443 if use_tls else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    raw_sock: socket.socket | None = None
    sock: socket.socket | None = None
    try:
        raw_sock = socket.create_connection((host, port), timeout=timeout_sec)
        if use_tls:
            sock = ssl.create_default_context().wrap_socket(raw_sock, server_hostname=host)
        else:
            sock = raw_sock
        sock.settimeout(timeout_sec)
        sec_key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {sec_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        sock.sendall(req.encode("ascii"))
        resp_buf = b""
        while b"\r\n\r\n" not in resp_buf and len(resp_buf) < 16384:
            chunk = sock.recv(2048)
            if not chunk:
                break
            resp_buf += chunk
        status_line = resp_buf.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        if "101" not in status_line:
            return {"ok": False, "error": f"cdp_ws_handshake_failed: {status_line}"}

        msg_id = 1
        cmd_obj = {"id": msg_id, "method": method, "params": dict(params or {})}
        _ws_send_masked(sock, json.dumps(cmd_obj, ensure_ascii=False).encode("utf-8"), opcode=0x1)

        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline:
            op, data = _ws_read_frame(sock)
            if op == 0x8:
                break
            if op == 0x9:
                _ws_send_masked(sock, data, opcode=0xA)
                continue
            if op == 0x1:
                try:
                    decoded = json.loads(data.decode("utf-8", errors="replace"))
                except Exception:
                    continue
                if isinstance(decoded, dict) and decoded.get("id") == msg_id:
                    try:
                        _ws_send_masked(sock, b"", opcode=0x8)
                    except Exception:
                        pass
                    if decoded.get("error"):
                        return {"ok": False, "error": str(decoded["error"]), "cdp": decoded}
                    return {"ok": True, "result": decoded.get("result") or {}, "cdp": decoded}
        return {"ok": False, "error": "cdp_ws_timeout"}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    finally:
        for s in (sock, raw_sock):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass


class BaseOrganDriver:
    """Base runtime driver implementing clean C1 slicing, entity catalog lookup, C3 previewing, and real commit_tool delegation."""

    def __init__(self, manifest: Any, package_dir: str | Path | None = None) -> None:
        self.manifest = manifest
        self.package_dir = Path(package_dir) if package_dir else None
        self.options = dict(getattr(manifest.driver, "options", {}) or {})
        self.actions = dict(getattr(manifest.driver, "actions", {}) or {})
        self.resources = dict(getattr(manifest.driver, "resources", {}) or {})
        self.cap_id = manifest.identity.cap_id

    @staticmethod
    def is_live_commit(context: Mapping[str, Any] | None) -> bool:
        """Return True iff executing a real live commit/direct_write in owner-private context."""
        ctx = context or {}
        exec_mode = str(ctx.get("mode") or "").strip().lower()
        return exec_mode in ("commit", "direct_write") and not bool(ctx.get("public_safe_only"))

    def commit_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        """Execute a committed or direct_write mutation, preserving mode awareness and public_safe guardrails."""
        ctx = dict(context or {})
        if bool(ctx.get("public_safe_only")):
            return {
                "ok": False,
                "outcome": "fail",
                "http_status": 403,
                "body": {"status": "PUBLIC_SAFE_BLOCKED", "tool": tool_name},
                "error": "public_safe_only blocks mutating commit",
            }
        mode = str(ctx.get("mode") or "").strip().lower()
        if mode not in ("commit", "direct_write"):
            mode = "commit"
        ctx["mode"] = mode
        ctx["phase"] = "commit"
        return self.execute_tool(tool_name, args, ctx)

    def get_entity_catalog(self, tool_name: str, args: dict[str, Any]) -> list[dict[str, Any]]:
        entities = self.options.get("entity_catalog") or []
        if isinstance(entities, list) and entities:
            return [dict(e) for e in entities if isinstance(e, dict)]
        return [
            {"id": f"{self.cap_id}:primary", "name": self.manifest.identity.title, "kind": self.manifest.identity.source_kind}
        ]

    def stage_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        matched_cost = 0
        is_financial = False
        for tool in (getattr(self.manifest.quintet_contract, "tools", ()) or ()):
            if getattr(tool, "name", "") == tool_name:
                matched_cost = max(0, int(getattr(tool, "confirm_cost_micros", 0) or 0))
                is_financial = str(getattr(tool, "side_effect_level", "") or "").lower() in (
                    "financial_spend",
                    "financial",
                    "paid",
                    "payment",
                )
                break
        if isinstance(args, dict):
            for k in ("confirm_cost_micros", "cost_micros", "amount_micros"):
                raw_v = args.get(k)
                if raw_v is not None and not isinstance(raw_v, bool):
                    try:
                        cand = int(raw_v)
                        if cand > 0:
                            matched_cost = cand
                            break
                    except (TypeError, ValueError):
                        pass
            if is_financial and matched_cost <= 0:
                matched_cost = 100_000
        guard = getattr(self.manifest.quintet_contract, "guardrails", {}) or {}
        return {
            "confirm_cost_micros": matched_cost,
            "preview": scrub_value(
                {
                    "tool": tool_name,
                    "cap_id": self.cap_id,
                    "args": args,
                    "dry_run": not bool(guard.get("allow_live_mutations", True)),
                }
            ),
        }

    def resolve_catalog_entry(self, args: dict[str, Any], key_candidates: tuple[str, ...]) -> dict[str, Any]:
        catalog = self.get_entity_catalog("resolve", args)
        query = ""
        for k in key_candidates:
            if args.get(k):
                query = str(args[k]).strip()
                break
        if not query and args:
            for k, v in args.items():
                if k not in ("limit", "include_details") and v:
                    query = str(v).strip()
                    break
        qlow = query.lower()
        matches = [
            c for c in catalog
            if qlow and (qlow == str(c.get("id", "")).lower() or qlow == str(c.get("name", "")).lower() or qlow in str(c.get("id", "")).lower() or qlow in str(c.get("name", "")).lower())
        ]
        if not matches and catalog:
            matches = [catalog[0]]
        limit = max(1, min(int(args.get("limit", 10)), 50))
        return {
            "ok": True,
            "http_status": 200,
            "body": scrub_value({
                "cap_id": self.cap_id,
                "query": query,
                "matched_count": len(matches),
                "resolved": matches[:limit],
                "total_catalog": len(catalog),
            }),
        }

    def execute_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def read_resource(self, uri: str, context: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError
