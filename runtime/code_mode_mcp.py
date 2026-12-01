"""Code Mode MCP 2025-06-18 Gateway & Bounded Python Workflow Sandbox (`runtime/code_mode_mcp.py`).

Pure Python 3 stdlib (zero third-party dependencies).
Exposes ONLY 4 compact meta-tools (`tools/list` JSON strictly < 4 KB) over ALL static,
dynamic, and OpenCLI capabilities — achieving 90%-99% context-window savings:
  1. `search_capabilities(query="", surface="", include_schema=False, limit=15)`
  2. `execute_workflow(code, allow_writes=True, timeout_sec=30)`
  3. `workbench(op, params={})`
  4. `crystallize(mode, cap_id, spec={}, verify_call=None, hot_mount=True)`

Supports BOTH `--stdio` (NDJSON & Content-Length framing) and `--http <port>`
(Streamable HTTP `/mcp` + `GET /health`), emitting `notifications/tools/list_changed`
whenever a new capability is crystallized & hot-mounted.
"""

from __future__ import annotations

import argparse
import ast
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import math
import os
from pathlib import Path
import queue
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Mapping, Sequence
import urllib.parse

PROJ_ROOT = Path(__file__).resolve().parent.parent
if str(PROJ_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJ_ROOT))

from mcpifier.cap_ir import (  # noqa: E402
    CapIRError,
    ensure_dir_0700,
    now_utc_iso,
    scrub_outbound,
    scrub_string_secrets,
)
from mcpifier.mcp_projector import (  # noqa: E402
    LoadedCapPackage,
    MCP_PROTOCOL_VERSION,
    ProjectorError,
    SUPPORTED_MCP_VERSIONS,
    _read_stdio_message,
    _write_stdio_message,
    load_package,
)

STATIC_WAVES: tuple[str, ...] = (
    "_meta_organs",
    "wave_1",
    "wave_2",
    "wave_3",
    "wave_4",
    "wave_5",
    "wave_6",
)
OPENCLI_BIN = PROJ_ROOT / "runtime" / "node_tools" / "node_modules" / ".bin" / "opencli"
OPENCLI_MANIFEST_PATH = (
    PROJ_ROOT / "runtime" / "node_tools" / "node_modules" / "@jackwener" / "opencli" / "cli-manifest.json"
)

_MAX_STDOUT_CHARS = 65_536
_MAX_WORKFLOW_CALLS = 64
_OPENCLI_INDEX_TTL_SEC = 120.0

_SAFE_IMPORT_MODULES = frozenset({
    "json",
    "re",
    "math",
    "time",
    "datetime",
    "collections",
    "itertools",
    "functools",
    "statistics",
    "string",
    "decimal",
    "base64",
    "hashlib",
    "urllib.parse",
})

_BLOCKED_ATTRS = frozenset({
    "__subclasses__",
    "__builtins__",
    "__globals__",
    "__code__",
    "__class__",
    "__bases__",
    "__mro__",
    "__import__",
    "__loader__",
    "__spec__",
    "__dict__",
    "__closure__",
    "__func__",
    "__self__",
    "__reduce__",
    "__reduce_ex__",
    "__getattribute__",
    "__setattr__",
    "__delattr__",
    "gi_frame",
    "cr_frame",
    "f_globals",
    "f_locals",
    "f_builtins",
    "f_back",
})

_BLOCKED_CALL_NAMES = frozenset({
    "open",
    "exec",
    "eval",
    "compile",
    "breakpoint",
    "input",
    "__import__",
    "globals",
    "locals",
    "vars",
    "dir",
    "getattr",
    "setattr",
    "delattr",
    "memoryview",
})

_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9_.-]+")


def _json_safe(obj: Any, *, depth: int = 0) -> Any:
    """Convert arbitrary sandbox return objects into JSON-serializable values."""
    if depth > 14:
        return repr(obj)[:200]
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, (bytes, bytearray)):
        return obj.decode("utf-8", errors="replace")[:4096]
    if isinstance(obj, (list, tuple)):
        return [_json_safe(v, depth=depth + 1) for v in obj]
    if isinstance(obj, (set, frozenset)):
        return [_json_safe(v, depth=depth + 1) for v in sorted(obj, key=lambda x: str(x))]
    if isinstance(obj, Mapping):
        return {str(k): _json_safe(v, depth=depth + 1) for k, v in obj.items()}
    return str(obj)[:1000]


def _infer_surface(origin: str, source_kind: str, cap_id: str, target_ref: str) -> str:
    sk = source_kind.lower()
    cid = cap_id.lower()
    tref = target_ref.lower()
    if origin == "opencli":
        return "opencli"
    if origin == "arsenal" or sk == "tech_arsenal_hub" or cid.startswith("arsenal_"):
        return "arsenal"
    if sk in ("deep_protocol", "grpc", "docker", "postgres", "mysql", "redis", "ssh", "unix", "localproc") or tref.startswith(("grpc://", "grpcs://", "docker://", "postgres://", "postgresql://", "mysql://", "redis://", "ssh://", "unix://", "localproc://")):
        return "deep_protocol"
    if sk in ("reality_iot", "iot", "hass", "mqtt", "ble", "onvif", "serial") or tref.startswith(("iot://", "hass://", "mqtt://", "ble://", "onvif://", "serial://")):
        return "reality_iot"
    if sk in ("workflow", "composed_workflow") or "workflow" in sk:
        return "workflow"
    if sk in ("android_pinky", "phone_control", "apk", "mobile_h5") or cid.startswith("s10_") or tref.startswith(("adb://", "pinky://", "phone://")):
        return "phone"
    if sk in ("mac_app", "mac_ax_surface", "agent_desktop_ax", "mac_jxa", "semantic_macro_local", "asar_electron") or cid.startswith(("s7_", "s8_", "s9_")) or tref.startswith(("desktop://", "app://", "jxa://", "shortcut://")):
        return "mac"
    if sk in ("main_world_rpc", "agent_browser_live", "swallowed_spa", "web_html", "web_spa", "opencli_adapter", "mitm_traffic", "app_static_extract") or cid.startswith(("s3_", "s4_", "s5_")) or tref.startswith(("browser://", "cdp://", "bb://", "opencli://")):
        return "web"
    if sk in ("sqlite", "plist", "protobuf", "doh", "websocket", "sse", "parquet", "wire_binary") or cid.startswith("s6_"):
        return "wire"
    if sk in ("openapi", "graphql", "har_openapi", "http_traffic") or cid.startswith("s2_"):
        return "openapi"
    if sk in ("cli", "cli_local", "github_repo") or cid.startswith("s1_"):
        return "cli"
    if origin == "static:_meta_organs":
        return "meta"
    return "web" if tref.startswith(("http://", "https://")) else "general"


def _guarded_import(name: str, globals_: Any = None, locals_: Any = None, fromlist: Any = (), level: int = 0) -> Any:
    if level != 0:
        raise ImportError("Relative imports are disallowed in Code Mode sandbox")
    clean = str(name or "").strip()
    if clean not in _SAFE_IMPORT_MODULES:
        raise ImportError(f"Module {clean!r} is not allowed in Code Mode sandbox")
    return __import__(clean, globals_, locals_, fromlist, 0)


def _validate_and_compile_sandbox_code(code: str) -> Any:
    """AST-validate snippet and optionally capture trailing expression into `__umcp_last_expr__`."""
    src = str(code or "").strip()
    if not src:
        raise ValueError("code must be a non-empty Python snippet")
    if len(src) > 65_536:
        raise ValueError("code exceeds 64 KB limit")

    tree = ast.parse(src, filename="<umcp_workflow>", mode="exec")
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in _SAFE_IMPORT_MODULES:
                    raise ValueError(f"Blocked import {alias.name!r} in Code Mode sandbox")
        elif isinstance(node, ast.ImportFrom):
            mod = str(node.module or "")
            if node.level != 0 or mod not in _SAFE_IMPORT_MODULES:
                raise ValueError(f"Blocked import from {mod!r} in Code Mode sandbox")
        elif isinstance(node, ast.Attribute):
            if node.attr in _BLOCKED_ATTRS or (node.attr.startswith("__") and node.attr.endswith("__")):
                raise ValueError(f"Blocked attribute access {node.attr!r} in Code Mode sandbox")
        elif isinstance(node, ast.Name):
            if node.id in _BLOCKED_ATTRS:
                raise ValueError(f"Blocked identifier {node.id!r} in Code Mode sandbox")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in _BLOCKED_CALL_NAMES:
                raise ValueError(f"Blocked builtin call {node.func.id!r} in Code Mode sandbox")

    if tree.body and isinstance(tree.body[-1], ast.Expr):
        last_expr = tree.body[-1]
        assign = ast.Assign(
            targets=[ast.Name(id="__umcp_last_expr__", ctx=ast.Store())],
            value=last_expr.value,
        )
        ast.copy_location(assign, last_expr)
        tree.body[-1] = assign
        ast.fix_missing_locations(tree)

    return compile(tree, "<umcp_workflow>", "exec")


def _make_safe_builtins(stdout_buf: io.StringIO, stdout_lock: threading.Lock) -> dict[str, Any]:
    def _safe_print(*args: Any, sep: str = " ", end: str = "\n", **_kwargs: Any) -> None:
        chunk = sep.join(str(a) for a in args) + end
        with stdout_lock:
            if stdout_buf.tell() < _MAX_STDOUT_CHARS:
                rem = _MAX_STDOUT_CHARS - stdout_buf.tell()
                stdout_buf.write(chunk[:rem])

    return {
        "__import__": _guarded_import,
        "abs": abs,
        "all": all,
        "any": any,
        "ascii": ascii,
        "bin": bin,
        "bool": bool,
        "bytes": bytes,
        "bytearray": bytearray,
        "callable": callable,
        "chr": chr,
        "complex": complex,
        "dict": dict,
        "divmod": divmod,
        "enumerate": enumerate,
        "filter": filter,
        "float": float,
        "format": format,
        "frozenset": frozenset,
        "hash": hash,
        "hex": hex,
        "int": int,
        "isinstance": isinstance,
        "issubclass": issubclass,
        "iter": iter,
        "len": len,
        "list": list,
        "map": map,
        "max": max,
        "min": min,
        "next": next,
        "oct": oct,
        "ord": ord,
        "pow": pow,
        "print": _safe_print,
        "range": range,
        "repr": repr,
        "reversed": reversed,
        "round": round,
        "set": set,
        "slice": slice,
        "sorted": sorted,
        "str": str,
        "sum": sum,
        "tuple": tuple,
        "type": type,
        "zip": zip,
        "True": True,
        "False": False,
        "None": None,
        "Exception": Exception,
        "ValueError": ValueError,
        "TypeError": TypeError,
        "KeyError": KeyError,
        "IndexError": IndexError,
        "RuntimeError": RuntimeError,
        "TimeoutError": TimeoutError,
        "StopIteration": StopIteration,
        "AssertionError": AssertionError,
        "ZeroDivisionError": ZeroDivisionError,
    }


class _UmcpSandboxProxy:
    """Bounded `umcp` helper object injected into `execute_workflow` Python snippets."""

    def __init__(
        self,
        engine: "CodeModeEngine",
        *,
        allow_writes: bool,
        deadline_monotonic: float,
        max_calls: int = _MAX_WORKFLOW_CALLS,
    ) -> None:
        self._engine = engine
        self._allow_writes = bool(allow_writes)
        self._deadline = float(deadline_monotonic)
        self._max_calls = max(1, int(max_calls))
        self._lock = threading.Lock()
        self.calls_count = 0

    def _begin_call(self) -> None:
        if time.monotonic() > self._deadline:
            raise TimeoutError("Code Mode workflow exceeded timeout_sec")
        with self._lock:
            if self.calls_count >= self._max_calls:
                raise RuntimeError(f"Code Mode workflow exceeded max calls limit ({self._max_calls})")
            self.calls_count += 1

    def call(
        self,
        cap_id: str,
        tool: str,
        args: Mapping[str, Any] | None = None,
        *,
        mode: str = "",
        quote_id: str = "",
        idem_key: str = "",
    ) -> dict[str, Any]:
        self._begin_call()
        return self._engine.call_capability(
            str(cap_id),
            str(tool),
            dict(args or {}),
            allow_writes=self._allow_writes,
            mode=str(mode or ""),
            quote_id=str(quote_id or ""),
            idem_key=str(idem_key or ""),
        )

    def read(self, cap_id: str, uri: str = "") -> dict[str, Any]:
        self._begin_call()
        return self._engine.read_capability(str(cap_id), str(uri or ""))

    def search(
        self,
        q: str = "",
        *,
        surface: str = "",
        include_schema: bool = False,
        limit: int = 15,
    ) -> dict[str, Any]:
        self._begin_call()
        return self._engine.search_capabilities(
            query=str(q or ""),
            surface=str(surface or ""),
            include_schema=bool(include_schema),
            limit=int(limit),
        )

    def workbench(self, op: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        self._begin_call()
        if not self._allow_writes and str(op or "").strip() not in ("inventory", "web_cdp_probe", "binary_protocol_probe"):
            return {
                "ok": False,
                "status": "WRITES_DISABLED",
                "error": f"workbench op {op!r} requires allow_writes=True",
            }
        return self._engine.workbench(str(op), dict(params or {}))

    def discover(self, cap_id: str) -> dict[str, Any]:
        self._begin_call()
        return self._engine.discover_capability(str(cap_id))

    def arsenal(
        self,
        cap_id_or_slug: str,
        tool: str = "",
        args: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        self._begin_call()
        return self._engine.invoke_arsenal(
            str(cap_id_or_slug),
            tool=str(tool or ""),
            args=dict(args or {}),
            allow_writes=self._allow_writes,
        )

    def parallel(self, calls: Sequence[Any], *, max_workers: int = 6) -> list[dict[str, Any]]:
        """Execute a list of `(cap_id, tool, args)` tuples or dicts concurrently, preserving order."""
        items = list(calls or [])
        if not items:
            return []
        workers = max(1, min(int(max_workers), len(items), 8))

        def _run_one(item: Any) -> dict[str, Any]:
            if isinstance(item, Mapping):
                op_kind = str(item.get("op") or "call").strip().lower()
                if op_kind == "read":
                    return self.read(str(item.get("cap_id") or ""), str(item.get("uri") or ""))
                if op_kind == "workbench":
                    return self.workbench(str(item.get("workbench_op") or item.get("action") or ""), item.get("params"))
                if op_kind == "arsenal":
                    return self.arsenal(
                        str(item.get("cap_id") or item.get("slug") or ""),
                        str(item.get("tool") or ""),
                        item.get("args") if isinstance(item.get("args"), Mapping) else {},
                    )
                return self.call(
                    str(item.get("cap_id") or ""),
                    str(item.get("tool") or ""),
                    item.get("args") if isinstance(item.get("args"), Mapping) else {},
                    mode=str(item.get("mode") or ""),
                    quote_id=str(item.get("quote_id") or ""),
                    idem_key=str(item.get("idem_key") or ""),
                )
            if isinstance(item, (tuple, list)) and len(item) >= 2:
                cid = str(item[0])
                tool = str(item[1])
                raw_args = item[2] if len(item) >= 3 and isinstance(item[2], Mapping) else {}
                return self.call(cid, tool, raw_args)
            raise ValueError(f"Invalid parallel call spec: {item!r}")

        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="umcp-par") as pool:
            futs = [pool.submit(_run_one, it) for it in items]
            results: list[dict[str, Any]] = []
            for fut in futs:
                rem = max(0.05, self._deadline - time.monotonic())
                results.append(fut.result(timeout=rem))
            return results


class CodeModeEngine:
    """Reusable engine powering Code Mode MCP Server, `umcp` / `swallow` CLI, and `HotSwallowFactory`."""

    def __init__(
        self,
        *,
        dynamic_dir: Path | str | None = None,
        factory: Any = None,
        workbench: Any = None,
        arsenal: Any = None,
        public_safe_only: bool = False,
        state_root: Path | str | None = None,
        max_cached_shells: int = 16,
    ) -> None:
        env_dyn = os.environ.get("UMCP_DYNAMIC_DIR")
        self.dynamic_dir = Path(dynamic_dir) if dynamic_dir else (Path(env_dyn) if env_dyn else (PROJ_ROOT / "packages" / "dynamic"))
        self.public_safe_only = bool(public_safe_only)
        if state_root:
            self.state_root = ensure_dir_0700(Path(state_root))
        else:
            env_state = os.environ.get("SWALLOW_STATE_DIR", "").strip()
            if env_state:
                self.state_root = ensure_dir_0700(Path(env_state).expanduser())
            else:
                try:
                    self.state_root = ensure_dir_0700(PROJ_ROOT / "runtime" / ".umcp_cli_state")
                except OSError:
                    self.state_root = ensure_dir_0700(Path.home() / ".swallow-anything" / "cli_state")
        self._factory = factory
        self._workbench = workbench
        self._arsenal = arsenal
        self._max_cached_shells = max(4, int(max_cached_shells))
        self._shell_cache: OrderedDict[tuple[str, bool, bool], tuple[LoadedCapPackage, threading.RLock, int]] = OrderedDict()
        self._manifest_cache: dict[str, tuple[int, dict[str, Any]]] = {}
        self._opencli_cache: tuple[float, list[dict[str, Any]], int] = (0.0, [], 0)
        self._lock = threading.RLock()

    def _get_workbench(self) -> Any:
        if self._workbench is None:
            from runtime.swallow_workbench import SwallowWorkbench

            self._workbench = SwallowWorkbench()
        return self._workbench

    def _get_factory(self) -> Any:
        if self._factory is None:
            from runtime.hot_swallow_factory import HotSwallowFactory

            self._factory = HotSwallowFactory(dynamic_dir=self.dynamic_dir)
        return self._factory

    def _get_arsenal(self) -> Any:
        if self._arsenal is None:
            try:
                from runtime.arsenal_bridge import ArsenalBridge

                self._arsenal = ArsenalBridge()
            except Exception:
                return None
        return self._arsenal

    def list_arsenal_organs(self, query: str = "", *, limit: int = 200) -> list[dict[str, Any]]:
        bridge = self._get_arsenal()
        if bridge is None:
            return []
        try:
            items = bridge.list_organs(query=query, limit=limit)
            return list(items) if isinstance(items, list) else []
        except Exception:
            return []

    def invoke_arsenal(
        self,
        cap_id_or_slug: str,
        *,
        tool: str = "",
        args: Mapping[str, Any] | None = None,
        allow_writes: bool = True,
    ) -> dict[str, Any]:
        if self.public_safe_only:
            return {
                "ok": False,
                "status": "OWNER_PRIVATE_ONLY",
                "error": "ArsenalBridge invocation is Zone A owner-private only",
            }
        bridge = self._get_arsenal()
        if bridge is None:
            return {
                "ok": False,
                "status": "ARSENAL_UNAVAILABLE",
                "error": "ArsenalBridge is not available on this host",
            }
        try:
            res = bridge.invoke(str(cap_id_or_slug), tool=str(tool or ""), args=dict(args or {}))
        except Exception as exc:
            res = {
                "ok": False,
                "status": "ARSENAL_ERROR",
                "cap_id": str(cap_id_or_slug),
                "error": f"{type(exc).__name__}: {exc}",
            }
        return scrub_outbound(res, scrub_pii=False)

    def discover_packages(self) -> dict[str, tuple[Path, str]]:
        """Discover all dynamic + static packages keyed by `cap_id -> (pkg_dir, origin)`."""
        found: dict[str, tuple[Path, str]] = {}
        if self.dynamic_dir.is_dir():
            for entry in sorted(self.dynamic_dir.iterdir()):
                mpath = entry / "cap.manifest.json"
                if entry.is_dir() and not entry.name.startswith(".") and mpath.is_file():
                    meta = self._read_manifest_cached(mpath)
                    cid = str(((meta or {}).get("identity") or {}).get("cap_id") or entry.name).strip()
                    if cid:
                        found[cid] = (entry, "dynamic")
        for wave in STATIC_WAVES:
            wdir = PROJ_ROOT / "packages" / wave
            if not wdir.is_dir():
                continue
            for entry in sorted(wdir.iterdir()):
                mpath = entry / "cap.manifest.json"
                if entry.is_dir() and mpath.is_file():
                    meta = self._read_manifest_cached(mpath)
                    cid = str(((meta or {}).get("identity") or {}).get("cap_id") or entry.name).strip()
                    if cid and cid not in found:
                        found[cid] = (entry, f"static:{wave}")
        return found

    def _read_manifest_cached(self, mpath: Path) -> dict[str, Any] | None:
        key = str(mpath)
        try:
            mtime_ns = mpath.stat().st_mtime_ns
        except OSError:
            return None
        with self._lock:
            hit = self._manifest_cache.get(key)
            if hit is not None and hit[0] == mtime_ns:
                return hit[1]
        try:
            data = json.loads(mpath.read_text(encoding="utf-8"))
        except Exception:
            return None
        if not isinstance(data, dict):
            return None
        with self._lock:
            self._manifest_cache[key] = (mtime_ns, data)
        return data

    def _load_opencli_sites(self) -> tuple[list[dict[str, Any]], int]:
        """Return grouped live OpenCLI sites with 120s TTL cache (fast direct manifest read + CLI fallback)."""
        now = time.monotonic()
        with self._lock:
            ts, sites, total_cmds = self._opencli_cache
            if sites and (now - ts) < _OPENCLI_INDEX_TTL_SEC:
                return list(sites), total_cmds

        grouped: dict[str, dict[str, Any]] = {}
        total_loaded = 0

        # Fast path: read bundled @jackwener/opencli/cli-manifest.json directly (~15ms for all 170+ sites).
        manifest_candidates: list[Path] = [OPENCLI_MANIFEST_PATH]
        which_opencli = shutil.which("opencli")
        if which_opencli:
            try:
                resolved_bin = Path(which_opencli).resolve()
                for anc in resolved_bin.parents[:4]:
                    cand = anc / "cli-manifest.json"
                    if cand.is_file():
                        manifest_candidates.append(cand)
                        break
            except Exception:
                pass

        for mpath in manifest_candidates:
            if not mpath.is_file():
                continue
            try:
                entries = json.loads(mpath.read_text(encoding="utf-8"))
            except Exception:
                continue
            if not isinstance(entries, list):
                continue
            for item in entries:
                if not isinstance(item, Mapping):
                    continue
                site = str(item.get("site") or "").strip().lower()
                sub = str(item.get("name") or "").strip()
                if not site:
                    continue
                total_loaded += 1
                desc = str(item.get("description") or "").strip()
                access = str(item.get("access") or "read").strip().lower()
                domain = str(item.get("domain") or "").strip().lower()
                bucket = grouped.setdefault(
                    site,
                    {
                        "site": site,
                        "commands": [],
                        "descriptions": [],
                        "domains": [],
                        "has_write": False,
                        "uses_browser": False,
                    },
                )
                if sub and sub not in bucket["commands"]:
                    bucket["commands"].append(sub)
                if desc and len(bucket["descriptions"]) < 8:
                    bucket["descriptions"].append(desc[:100])
                if domain and domain not in bucket["domains"]:
                    bucket["domains"].append(domain)
                if access == "write":
                    bucket["has_write"] = True
                if bool(item.get("browser")):
                    bucket["uses_browser"] = True
            if grouped:
                break

        # Fallback path if manifest file isn't present: invoke `opencli list --limit 100 -f json`.
        if not grouped:
            bin_path = str(OPENCLI_BIN) if OPENCLI_BIN.is_file() else (which_opencli or "")
            if not bin_path:
                return [], 0
            try:
                proc = subprocess.run(
                    [bin_path, "list", "--limit", "100", "-f", "json"],
                    capture_output=True,
                    text=True,
                    timeout=6.0,
                    check=False,
                )
            except Exception:
                return [], 0

            raw = (proc.stdout or "").strip()
            parsed: Any = None
            if raw:
                for idx, line in enumerate(raw.splitlines()):
                    s = line.lstrip()
                    if s.startswith("{") or s.startswith("["):
                        try:
                            parsed = json.loads("\n".join(raw.splitlines()[idx:]))
                            break
                        except Exception:
                            pass
            cmds: list[Mapping[str, Any]] = []
            if isinstance(parsed, Mapping):
                data = parsed.get("data")
                if isinstance(data, Mapping) and isinstance(data.get("commands"), list):
                    cmds = [c for c in data["commands"] if isinstance(c, Mapping)]
                elif isinstance(parsed.get("commands"), list):
                    cmds = [c for c in parsed["commands"] if isinstance(c, Mapping)]

            for cmd in cmds:
                full_cmd = str(cmd.get("command") or "").strip()
                if not full_cmd:
                    continue
                total_loaded += 1
                parts = full_cmd.split(" ", 1)
                site = parts[0].lower()
                sub = parts[1].strip() if len(parts) > 1 else ""
                desc = str(cmd.get("description") or "").strip()
                access = str(cmd.get("access") or "read").strip().lower()
                bucket = grouped.setdefault(
                    site,
                    {
                        "site": site,
                        "commands": [],
                        "descriptions": [],
                        "domains": [],
                        "has_write": False,
                        "uses_browser": False,
                    },
                )
                bucket["commands"].append(sub or full_cmd)
                if desc and len(bucket["descriptions"]) < 6:
                    bucket["descriptions"].append(desc[:100])
                if access == "write":
                    bucket["has_write"] = True

        site_entries = [grouped[k] for k in sorted(grouped)]
        with self._lock:
            self._opencli_cache = (now, site_entries, total_loaded)
        return site_entries, total_loaded

    def search_capabilities(
        self,
        query: str = "",
        surface: str = "",
        include_schema: bool = False,
        limit: int = 15,
    ) -> dict[str, Any]:
        """Fast keyword search over all static + dynamic packages AND live OpenCLI site index."""
        q_raw = str(query or "").strip()
        q_low = q_raw.lower()
        q_tokens = [t for t in _TOKEN_SPLIT_RE.split(q_low) if t]
        surf_filter = str(surface or "").strip().lower()
        eff_limit = max(1, min(int(limit or 15), 100))

        pkgs = self.discover_packages()
        static_count = 0
        dynamic_count = 0
        scored: list[tuple[float, dict[str, Any]]] = []

        for cid, (pdir, origin) in pkgs.items():
            if origin == "dynamic":
                dynamic_count += 1
            else:
                static_count += 1
            mdata = self._read_manifest_cached(pdir / "cap.manifest.json")
            if not mdata:
                continue
            ident = mdata.get("identity") or {}
            title = str(ident.get("title") or cid)
            desc = str(ident.get("description") or "")
            source_kind = str(ident.get("source_kind") or "")
            target_ref = str(ident.get("target_ref") or "")
            qc = mdata.get("quintet_contract") or {}
            raw_tools = [t for t in (qc.get("tools") or []) if isinstance(t, Mapping)]
            raw_res = [r for r in (qc.get("resources") or []) if isinstance(r, Mapping)]
            tool_names = [str(t.get("name") or "") for t in raw_tools if t.get("name")]
            res_uris = [str(r.get("uri") or "") for r in raw_res if r.get("uri")]
            inferred_surface = _infer_surface(origin, source_kind, cid, target_ref)

            if surf_filter:
                surf_hay = f"{origin} {inferred_surface} {source_kind}".lower()
                if surf_filter not in surf_hay:
                    continue

            score = 0.0
            if not q_tokens:
                score = 20.0 if origin == "dynamic" else (12.0 if origin == "static:_meta_organs" else 5.0)
            else:
                cid_l = cid.lower()
                title_l = title.lower()
                tools_l = " ".join(tool_names).lower()
                hay = f"{cid_l} {title_l} {desc.lower()} {source_kind.lower()} {target_ref.lower()} {tools_l} {inferred_surface}"
                matched_tokens = 0
                for tok in q_tokens:
                    if tok == cid_l:
                        score += 100.0
                        matched_tokens += 1
                    elif tok in cid_l:
                        score += 45.0
                        matched_tokens += 1
                    elif tok in tools_l:
                        score += 30.0
                        matched_tokens += 1
                    elif tok in title_l:
                        score += 22.0
                        matched_tokens += 1
                    elif tok in hay:
                        score += 10.0
                        matched_tokens += 1
                if matched_tokens == 0:
                    continue
                if matched_tokens == len(q_tokens):
                    score += 15.0
                if origin == "dynamic":
                    score += 4.0

            item: dict[str, Any] = {
                "cap_id": cid,
                "title": title[:140],
                "origin": origin,
                "surface": inferred_surface,
                "source_kind": source_kind,
                "is_public": int(ident.get("is_public") or 0),
                "price_micros": int(ident.get("price_micros") or 0),
                "tools": (
                    [
                        {
                            "name": str(t.get("name") or ""),
                            "description": str(t.get("description") or "")[:120],
                            "requires_stage_commit": bool(t.get("requires_stage_commit", False)),
                            "input_schema": t.get("input_schema") or {},
                        }
                        for t in raw_tools[:20]
                    ]
                    if include_schema
                    else tool_names[:20]
                ),
                "resources": res_uris[:8],
            }
            scored.append((score, item))

        # Include live OpenCLI site index when surface is empty or compatible with opencli/web/browser
        include_opencli = (not surf_filter) or any(k in surf_filter for k in ("opencli", "web", "browser", "site"))
        opencli_sites_list: list[dict[str, Any]] = []
        opencli_cmd_count = 0
        if include_opencli:
            opencli_sites_list, opencli_cmd_count = self._load_opencli_sites()
            for entry in opencli_sites_list:
                site = entry["site"]
                cmds = entry["commands"]
                descs = entry["descriptions"]
                domains = entry.get("domains") or []
                if not q_tokens:
                    if surf_filter == "opencli":
                        score = 8.0
                    else:
                        continue
                else:
                    cmds_l = " ".join(cmds).lower()
                    descs_l = " ".join(descs).lower()
                    domains_l = " ".join(domains).lower()
                    matched_tokens = 0
                    score = 0.0
                    for tok in q_tokens:
                        if tok == site:
                            score += 90.0
                            matched_tokens += 1
                        elif tok in site or tok in domains_l:
                            score += 38.0
                            matched_tokens += 1
                        elif tok in cmds_l:
                            score += 20.0
                            matched_tokens += 1
                        elif tok in descs_l:
                            score += 10.0
                            matched_tokens += 1
                    if matched_tokens == 0:
                        continue
                    if matched_tokens == len(q_tokens):
                        score += 10.0

                scored.append((
                    score,
                    {
                        "cap_id": f"opencli://{site}",
                        "title": f"OpenCLI Adapter: {site} ({len(cmds)} commands)",
                        "origin": "opencli",
                        "surface": "opencli",
                        "source_kind": "opencli_adapter",
                        "site": site,
                        "domains": domains[:4],
                        "commands": cmds[:15],
                        "has_write": bool(entry.get("has_write")),
                        "swallow_hint": f"crystallize(mode='auto_swallow', spec={{'target': 'opencli://{site}'}})",
                    },
                ))

        # Include ArsenalBridge organs (zero-copy tech-arsenal-hub) when surface is empty or matches arsenal
        include_arsenal = (not surf_filter) or any(k in surf_filter for k in ("arsenal", "organ", "hub"))
        arsenal_total = 0
        if include_arsenal and not self.public_safe_only:
            arsenal_all = self.list_arsenal_organs(limit=500)
            arsenal_total = len(arsenal_all)
            for aitem in arsenal_all:
                if not isinstance(aitem, Mapping):
                    continue
                acid = str(aitem.get("cap_id") or "").strip()
                if not acid:
                    continue
                atitle = str(aitem.get("title") or acid)
                adesc = str(aitem.get("description") or "")
                acat = str(aitem.get("category") or "")
                atools_raw = aitem.get("tools") or []
                atool_names = [
                    str(t.get("name") or "") if isinstance(t, Mapping) else str(t)
                    for t in atools_raw
                ]
                atool_names = [t for t in atool_names if t]
                if not q_tokens:
                    if surf_filter in ("arsenal", "organ", "tech_arsenal_hub"):
                        ascore = 9.0
                    else:
                        continue
                else:
                    acid_l = acid.lower()
                    atitle_l = atitle.lower()
                    atools_l = " ".join(atool_names).lower()
                    ahay = f"{acid_l} {atitle_l} {adesc.lower()} {acat.lower()} {atools_l} arsenal"
                    matched_tokens = 0
                    ascore = 0.0
                    for tok in q_tokens:
                        if tok == acid_l or tok == acid_l.removeprefix("arsenal_"):
                            ascore += 92.0
                            matched_tokens += 1
                        elif tok in acid_l:
                            ascore += 40.0
                            matched_tokens += 1
                        elif tok in atools_l:
                            ascore += 24.0
                            matched_tokens += 1
                        elif tok in atitle_l:
                            ascore += 20.0
                            matched_tokens += 1
                        elif tok in ahay:
                            ascore += 10.0
                            matched_tokens += 1
                    if matched_tokens == 0:
                        continue
                    if matched_tokens == len(q_tokens):
                        ascore += 10.0
                scored.append((
                    ascore,
                    {
                        "cap_id": acid,
                        "title": atitle[:140],
                        "origin": "arsenal",
                        "surface": "arsenal",
                        "source_kind": "tech_arsenal_hub",
                        "category": acat,
                        "tools": atool_names[:15],
                        "description": adesc[:160],
                    },
                ))

        scored.sort(key=lambda pair: (-pair[0], str(pair[1].get("cap_id") or "")))
        top_items = [it for _, it in scored[:eff_limit]]
        return scrub_outbound(
            {
                "ok": True,
                "query": q_raw,
                "surface": surf_filter,
                "count": len(top_items),
                "totals": {
                    "static": static_count,
                    "dynamic": dynamic_count,
                    "arsenal_organs": arsenal_total,
                    "opencli_sites": len(opencli_sites_list),
                    "opencli_commands": opencli_cmd_count,
                },
                "results": top_items,
            },
            scrub_pii=self.public_safe_only,
        )

    def discover_capability(self, cap_id: str) -> dict[str, Any]:
        pkgs = self.discover_packages()
        hit = pkgs.get(cap_id)
        if hit is None:
            if not self.public_safe_only and str(cap_id).startswith("arsenal_"):
                bridge = self._get_arsenal()
                if bridge is not None:
                    organ = bridge.get_organ(cap_id)
                    if organ:
                        return scrub_outbound(
                            {"ok": True, "origin": "arsenal", **organ},
                            scrub_pii=False,
                        )
            return {"ok": False, "error": f"Unknown cap_id {cap_id!r}"}
        pdir, origin = hit
        m = self._read_manifest_cached(pdir / "cap.manifest.json") or {}
        qc = m.get("quintet_contract") or {}
        return scrub_outbound(
            {
                "ok": True,
                "cap_id": cap_id,
                "origin": origin,
                "title": (m.get("identity") or {}).get("title"),
                "source_kind": (m.get("identity") or {}).get("source_kind"),
                "tools": qc.get("tools") or [],
                "resources": qc.get("resources") or [],
                "guardrails": qc.get("guardrails") or {},
            },
            scrub_pii=self.public_safe_only,
        )

    def invalidate_package(self, cap_id: str) -> None:
        evict: list[LoadedCapPackage] = []
        with self._lock:
            for k in [k for k in self._shell_cache if k[0] == cap_id]:
                pkg, _, _ = self._shell_cache.pop(k)
                evict.append(pkg)
            for mk in [mk for mk in self._manifest_cache if f"/{cap_id}/" in mk]:
                self._manifest_cache.pop(mk, None)
        for pkg in evict:
            try:
                pkg.shell.close()
            except Exception:
                pass

    def _get_package(self, cap_id: str, *, allow_writes: bool) -> tuple[LoadedCapPackage, threading.RLock]:
        pkgs = self.discover_packages()
        hit = pkgs.get(cap_id)
        if hit is None:
            raise KeyError(f"Unknown cap_id: {cap_id!r}")
        pdir, _ = hit
        mpath = pdir / "cap.manifest.json"
        mtime_ns = mpath.stat().st_mtime_ns
        eff_writes = bool(allow_writes) and not self.public_safe_only
        key = (cap_id, eff_writes, self.public_safe_only)
        evict_pkgs: list[LoadedCapPackage] = []

        with self._lock:
            existing = self._shell_cache.get(key)
            if existing is not None:
                pkg, item_lock, cached_mtime = existing
                if cached_mtime == mtime_ns:
                    self._shell_cache.move_to_end(key)
                    return pkg, item_lock
                self._shell_cache.pop(key, None)
                evict_pkgs.append(pkg)

            state_dir = self.state_root / ("pub_" + cap_id if self.public_safe_only else cap_id)
            pkg = load_package(
                pdir,
                allow_live_mutations=eff_writes,
                public_safe_only=self.public_safe_only,
                state_dir=state_dir,
            )
            item_lock = threading.RLock()
            self._shell_cache[key] = (pkg, item_lock, mtime_ns)
            if len(self._shell_cache) > self._max_cached_shells:
                _, (old_pkg, _, _) = self._shell_cache.popitem(last=False)
                evict_pkgs.append(old_pkg)

        for old_pkg in evict_pkgs:
            try:
                old_pkg.shell.close()
            except Exception:
                pass
        return pkg, item_lock

    def _ensure_shell_ready(self, pkg: LoadedCapPackage) -> dict[str, Any] | None:
        if pkg.shell.presence_state == "in":
            return None
        if hasattr(pkg.shell, "attempt_l1_heal"):
            heal_res = pkg.shell.attempt_l1_heal()
            if isinstance(heal_res, Mapping) and heal_res.get("healed"):
                return None
            drift_diff = (
                heal_res.get("drift_diff")
                if isinstance(heal_res, Mapping)
                else getattr(pkg.shell, "last_drift_diff", {})
            )
            return {
                "ok": False,
                "status": "DRIFT_QUARANTINED",
                "presence_state": pkg.shell.presence_state,
                "drift_diff": drift_diff or {},
                "hint": "L1 drift self-healing did not clear quarantine; re-probe or re-crystallize target.",
            }
        return {
            "ok": False,
            "status": "DRIFT_QUARANTINED",
            "presence_state": pkg.shell.presence_state,
            "drift_diff": getattr(pkg.shell, "last_drift_diff", {}) or {},
            "hint": "Capability is quarantined; re-probe or re-crystallize target.",
        }

    def call_capability(
        self,
        cap_id: str,
        tool: str,
        args: Mapping[str, Any] | None = None,
        *,
        allow_writes: bool = True,
        mode: str = "",
        quote_id: str = "",
        idem_key: str = "",
    ) -> dict[str, Any]:
        clean_tool = str(tool or "").strip()
        if clean_tool == "discover":
            return self.discover_capability(cap_id)
        if clean_tool == "read_resource":
            return self.read_capability(cap_id, str((args or {}).get("uri") or ""))
        pkgs = self.discover_packages()
        if cap_id not in pkgs and str(cap_id).startswith("arsenal_"):
            return self.invoke_arsenal(cap_id, tool=clean_tool, args=args, allow_writes=allow_writes)
        pkg, item_lock = self._get_package(cap_id, allow_writes=allow_writes)
        with item_lock:
            blocked = self._ensure_shell_ready(pkg)
            if blocked is not None:
                return scrub_outbound(blocked, scrub_pii=self.public_safe_only)
            res = pkg.shell.call_tool(
                clean_tool,
                dict(args or {}),
                mode=mode,
                quote_id=quote_id,
                idem_key=idem_key,
            )
        return scrub_outbound(res, scrub_pii=self.public_safe_only)

    def read_capability(self, cap_id: str, uri: str = "") -> dict[str, Any]:
        pkg, item_lock = self._get_package(cap_id, allow_writes=False)
        with item_lock:
            eff_uri = uri or (
                pkg.manifest.quintet_contract.resources[0].uri
                if pkg.manifest.quintet_contract.resources
                else ""
            )
            res = pkg.shell.read_resource(eff_uri)
        return scrub_outbound(res, scrub_pii=self.public_safe_only)

    def workbench(self, op: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        if self.public_safe_only:
            return {
                "ok": False,
                "status": "OWNER_PRIVATE_ONLY",
                "error": "SwallowWorkbench is Zone A owner-private only",
            }
        wb = self._get_workbench()
        res = wb.dispatch(str(op or "").strip(), dict(params or {}))
        return scrub_outbound(res, scrub_pii=False)

    def crystallize(
        self,
        mode: str,
        cap_id: str = "",
        spec: Mapping[str, Any] | None = None,
        *,
        verify_call: Mapping[str, Any] | None = None,
        hot_mount: bool = True,
    ) -> dict[str, Any]:
        if self.public_safe_only:
            return {
                "ok": False,
                "status": "OWNER_PRIVATE_ONLY",
                "error": "crystallize is Zone A owner-private only",
            }
        eff_mode = str(mode or "").strip().lower()
        eff_spec = dict(spec or {})
        eff_cap_id = str(cap_id or eff_spec.get("cap_id") or "").strip()
        factory = self._get_factory()

        if eff_mode in ("auto_swallow", "swallow"):
            res = factory.swallow(
                target=str(eff_spec.get("target") or ""),
                cap_id=eff_cap_id,
                title=str(eff_spec.get("title") or ""),
                hints=eff_spec.get("hints") if isinstance(eff_spec.get("hints"), Mapping) else None,
                strict_audit=bool(eff_spec.get("strict_audit", False)),
                budget_overrides=(
                    eff_spec.get("budget_overrides")
                    if isinstance(eff_spec.get("budget_overrides"), Mapping)
                    else None
                ),
                verify_call=verify_call or eff_spec.get("verify_call"),
            )
        elif eff_mode == "custom_driver":
            res = factory.submit_custom_driver(
                cap_id=eff_cap_id,
                manifest=eff_spec.get("manifest") or {},
                driver_py=str(eff_spec.get("driver_py") or ""),
                extra_files=(
                    eff_spec.get("extra_files")
                    if isinstance(eff_spec.get("extra_files"), Mapping)
                    else None
                ),
                strict_audit=bool(eff_spec.get("strict_audit", False)),
                budget_overrides=(
                    eff_spec.get("budget_overrides")
                    if isinstance(eff_spec.get("budget_overrides"), Mapping)
                    else None
                ),
                verify_call=verify_call or eff_spec.get("verify_call"),
            )
        else:
            res = factory.crystallize(
                mode=eff_mode,
                cap_id=eff_cap_id,
                spec=eff_spec,
                verify_call=verify_call or eff_spec.get("verify_call"),
                hot_mount=bool(hot_mount),
                strict_audit=bool(eff_spec.get("strict_audit", False)),
                budget_overrides=(
                    eff_spec.get("budget_overrides")
                    if isinstance(eff_spec.get("budget_overrides"), Mapping)
                    else None
                ),
            )

        mounted_id = str(res.get("card_id") or res.get("cap_id") or eff_cap_id).strip()
        if mounted_id:
            self.invalidate_package(mounted_id)
        return scrub_outbound(res, scrub_pii=False)

    def execute_workflow(
        self,
        code: str,
        *,
        allow_writes: bool = True,
        timeout_sec: float = 30.0,
    ) -> dict[str, Any]:
        """Execute a Python snippet inside a clean, bounded sandbox with `umcp` + safe stdlib."""
        t0 = time.monotonic()
        eff_timeout = max(1.0, min(float(timeout_sec or 30.0), 120.0))
        try:
            compiled = _validate_and_compile_sandbox_code(code)
        except Exception as exc:
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
            return {
                "ok": False,
                "result": None,
                "stdout": "",
                "calls_count": 0,
                "elapsed_ms": elapsed_ms,
                "error": scrub_string_secrets(f"Sandbox validation failed: {exc}"),
            }

        stdout_buf = io.StringIO()
        stdout_lock = threading.Lock()
        proxy = _UmcpSandboxProxy(
            self,
            allow_writes=bool(allow_writes) and not self.public_safe_only,
            deadline_monotonic=t0 + eff_timeout,
        )
        ns: dict[str, Any] = {
            "__builtins__": _make_safe_builtins(stdout_buf, stdout_lock),
            "umcp": proxy,
            "json": json,
            "re": re,
            "math": math,
            "time": time,
        }

        outcome: dict[str, Any] = {"ok": False, "result": None, "error": ""}

        def _runner() -> None:
            try:
                exec(compiled, ns, ns)  # noqa: S102 - AST-validated restricted sandbox
                if "result" in ns:
                    outcome["result"] = ns["result"]
                elif "__umcp_last_expr__" in ns:
                    outcome["result"] = ns["__umcp_last_expr__"]
                else:
                    outcome["result"] = None
                outcome["ok"] = True
            except BaseException as exc:
                outcome["ok"] = False
                outcome["error"] = f"{type(exc).__name__}: {exc}"

        worker = threading.Thread(target=_runner, name="umcp-code-exec", daemon=True)
        worker.start()
        worker.join(timeout=eff_timeout)
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)

        with stdout_lock:
            raw_stdout = stdout_buf.getvalue()

        if worker.is_alive():
            return scrub_outbound(
                {
                    "ok": False,
                    "result": None,
                    "stdout": scrub_string_secrets(raw_stdout),
                    "calls_count": proxy.calls_count,
                    "elapsed_ms": elapsed_ms,
                    "error": f"Workflow timed out after {eff_timeout:.1f}s",
                },
                scrub_pii=self.public_safe_only,
            )

        payload: dict[str, Any] = {
            "ok": bool(outcome["ok"]),
            "result": _json_safe(outcome["result"]),
            "stdout": scrub_string_secrets(raw_stdout),
            "calls_count": proxy.calls_count,
            "elapsed_ms": elapsed_ms,
        }
        if not outcome["ok"]:
            payload["error"] = scrub_string_secrets(str(outcome["error"] or "Workflow execution error"))
        return scrub_outbound(payload, scrub_pii=self.public_safe_only)

    def close(self) -> None:
        with self._lock:
            items = list(self._shell_cache.values())
            self._shell_cache.clear()
        for pkg, _, _ in items:
            try:
                pkg.shell.close()
            except Exception:
                pass


def _build_meta_tools_list() -> list[dict[str, Any]]:
    """Compact 4-tool MCP schema (< 4 KB total JSON over 100+ capabilities)."""
    return [
        {
            "name": "search_capabilities",
            "description": "Search static, dynamic, Arsenal, and OpenCLI capabilities by keyword/surface.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "default": "", "description": "Keyword filter"},
                    "surface": {"type": "string", "default": "", "description": "web|mac|phone|wire|cli|openapi|opencli|arsenal|deep_protocol|reality_iot|dynamic|workflow"},
                    "include_schema": {"type": "boolean", "default": False, "description": "Include tool input schemas"},
                    "limit": {"type": "integer", "default": 15, "description": "Max results (1-100)"},
                },
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
        },
        {
            "name": "execute_workflow",
            "description": "Run Python workflow using umcp.call/read/parallel/search/workbench/arsenal + json/re/math/time.",
            "inputSchema": {
                "type": "object",
                "required": ["code"],
                "properties": {
                    "code": {"type": "string", "description": "Python snippet; assign `result = ...` or end with expr"},
                    "allow_writes": {"type": "boolean", "default": True, "description": "Enable live writes in Zone A"},
                    "timeout_sec": {"type": "number", "default": 30, "description": "Execution timeout (1-120s)"},
                },
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False},
        },
        {
            "name": "workbench",
            "description": "Zone A owner-private SwallowWorkbench (inventory, web_cdp_probe, web_traffic_capture, web_main_world_rpc, mac_control, phone_control, binary_protocol_probe).",
            "inputSchema": {
                "type": "object",
                "required": ["op"],
                "properties": {
                    "op": {"type": "string", "description": "Workbench operation name"},
                    "params": {"type": "object", "default": {}, "description": "Operation parameters"},
                },
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False},
        },
        {
            "name": "crystallize",
            "description": "Compile & hot-mount a 0-token 4-way capability from traffic/RPC/macro/workflow/driver/target.",
            "inputSchema": {
                "type": "object",
                "required": ["mode"],
                "properties": {
                    "mode": {
                        "type": "string",
                        "enum": [
                            "from_traffic",
                            "from_main_world_rpc",
                            "from_semantic_macro",
                            "from_workflow",
                            "custom_driver",
                            "auto_swallow",
                        ],
                    },
                    "cap_id": {"type": "string", "default": "", "description": "Target capability slug"},
                    "spec": {"type": "object", "default": {}, "description": "Mode-specific specification"},
                    "verify_call": {"type": "object", "description": "Optional {tool, args} live smoke check"},
                    "hot_mount": {"type": "boolean", "default": True, "description": "Hot-mount into dynamic registry"},
                },
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False},
        },
    ]


class AsyncTaskManager:
    """Bounded thread-pool manager for MCP Async Tasks (`pending` -> `running` -> `completed`|`failed`)."""

    def __init__(self, *, max_workers: int = 4, max_tasks: int = 200, scrub_pii: bool = False) -> None:
        self._pool = ThreadPoolExecutor(max_workers=max(1, int(max_workers)), thread_name_prefix="umcp-task")
        self._max_tasks = max(16, int(max_tasks))
        self._scrub_pii = bool(scrub_pii)
        self._tasks: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._lock = threading.RLock()

    def _prune_locked(self) -> None:
        while len(self._tasks) > self._max_tasks:
            evict_id: str | None = None
            for tid, rec in self._tasks.items():
                if rec.get("status") in ("completed", "failed"):
                    evict_id = tid
                    break
            if evict_id is None:
                evict_id = next(iter(self._tasks))
            self._tasks.pop(evict_id, None)

    def create(
        self,
        kind: str,
        runner: Callable[[], dict[str, Any]],
        *,
        meta: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        task_id = f"task_{secrets.token_hex(8)}"
        created = now_utc_iso()
        rec: dict[str, Any] = {
            "task_id": task_id,
            "kind": str(kind or "execute_workflow"),
            "status": "pending",
            "created_at": created,
            "started_at": None,
            "finished_at": None,
            "elapsed_ms": None,
            "result": None,
            "error": None,
            "meta": dict(meta or {}),
        }
        with self._lock:
            self._tasks[task_id] = rec
            self._prune_locked()
            snapshot = dict(rec)

        def _exec() -> None:
            t0 = time.monotonic()
            with self._lock:
                cur = self._tasks.get(task_id)
                if cur is not None:
                    cur["status"] = "running"
                    cur["started_at"] = now_utc_iso()
            try:
                res = runner()
                elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
                clean_res = scrub_outbound(res, scrub_pii=self._scrub_pii)
                ok_flag = bool(clean_res.get("ok", True)) if isinstance(clean_res, Mapping) else True
                with self._lock:
                    cur = self._tasks.get(task_id)
                    if cur is not None:
                        cur["status"] = "completed" if ok_flag else "failed"
                        cur["finished_at"] = now_utc_iso()
                        cur["elapsed_ms"] = elapsed_ms
                        cur["result"] = clean_res
                        if not ok_flag and isinstance(clean_res, Mapping):
                            cur["error"] = scrub_string_secrets(
                                str(clean_res.get("error") or clean_res.get("status") or "Task failed")
                            )
            except Exception as exc:
                elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
                err_msg = scrub_string_secrets(f"{type(exc).__name__}: {exc}")
                with self._lock:
                    cur = self._tasks.get(task_id)
                    if cur is not None:
                        cur["status"] = "failed"
                        cur["finished_at"] = now_utc_iso()
                        cur["elapsed_ms"] = elapsed_ms
                        cur["error"] = err_msg

        self._pool.submit(_exec)
        return snapshot

    def get(self, task_id: str) -> dict[str, Any] | None:
        with self._lock:
            rec = self._tasks.get(str(task_id or "").strip())
            return dict(rec) if rec is not None else None

    def list(self, *, status: str = "", limit: int = 50) -> list[dict[str, Any]]:
        filt = str(status or "").strip().lower()
        eff_limit = max(1, min(int(limit or 50), 200))
        with self._lock:
            rows = list(reversed(self._tasks.values()))
            if filt:
                rows = [r for r in rows if str(r.get("status") or "").lower() == filt]
            return [dict(r) for r in rows[:eff_limit]]

    def shutdown(self) -> None:
        try:
            self._pool.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass


class CodeModeMcpCore:
    """MCP 2025-06-18 JSON-RPC 2.0 server exposing ONLY the 4 tiny Code Mode meta-tools + Async Tasks + OpenAI Tools."""

    def __init__(
        self,
        engine: CodeModeEngine | None = None,
        *,
        server_name: str = "universal-mcpifier/code-mode",
        server_version: str = "3.0.0",
        max_async_workers: int = 4,
    ) -> None:
        self.engine = engine or CodeModeEngine()
        self.server_name = server_name
        self.server_version = server_version
        self._tools = _build_meta_tools_list()
        self._initialized_clients: set[str] = set()
        self._sse_subscribers: list[queue.Queue[dict[str, Any]]] = []
        self.notifications_emitted: int = 0
        self.tasks = AsyncTaskManager(
            max_workers=max_async_workers,
            scrub_pii=self.engine.public_safe_only,
        )
        self._lock = threading.RLock()

    def tools_list_payload(self) -> list[dict[str, Any]]:
        return self._tools

    def tools_schema_bytes(self) -> int:
        return len(json.dumps({"tools": self._tools}, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))

    def export_openai_tools(self) -> list[dict[str, Any]]:
        """Export the 4 Code Mode tools in OpenAI function-calling format."""
        out: list[dict[str, Any]] = []
        for t in self._tools:
            out.append(
                {
                    "type": "function",
                    "function": {
                        "name": str(t["name"]),
                        "description": str(t.get("description") or ""),
                        "parameters": dict(t.get("inputSchema") or {"type": "object", "properties": {}}),
                    },
                }
            )
        return out

    def _run_devour_task(self, params: Mapping[str, Any]) -> dict[str, Any]:
        if self.engine.public_safe_only:
            return {"ok": False, "status": "OWNER_PRIVATE_ONLY", "error": "devour is Zone A owner-private only"}
        from runtime.mass_devourer import MassDevourer

        md = MassDevourer()
        mode = str(params.get("mode") or params.get("subcommand") or "targets").strip().lower().replace("-", "_")
        if mode == "mac_apps":
            return md.devour_mac_apps(
                limit=int(params.get("limit") or 10),
                app_dirs=params.get("app_dirs"),
                budget_sec=float(params.get("budget_sec") or 45.0),
                swallow_top=int(params.get("swallow_top") or 5),
                out_dir=params.get("out_dir"),
            )
        if mode == "phone_apps":
            return md.devour_phone_apps(
                limit=int(params.get("limit") or 15),
                budget_sec=float(params.get("budget_sec") or 30.0),
            )
        if mode in ("docs", "docs_site"):
            return md.devour_docs_site(
                str(params.get("root_url") or params.get("url") or ""),
                limit=int(params.get("limit") or 15),
                budget_sec=float(params.get("budget_sec") or 45.0),
                out_dir=params.get("out_dir"),
            )
        if mode == "github_org":
            return md.devour_github_org(
                str(params.get("org") or ""),
                limit=int(params.get("limit") or 10),
                budget_sec=float(params.get("budget_sec") or 45.0),
                out_dir=params.get("out_dir"),
            )
        if mode == "arsenal":
            return md.devour_arsenal(
                query=str(params.get("query") or ""),
                limit=int(params.get("limit") or 150),
            )
        raw_targets = params.get("targets") or []
        if isinstance(raw_targets, str):
            raw_targets = [t.strip() for t in raw_targets.split(",") if t.strip()]
        return md.devour_targets(
            list(raw_targets),
            max_workers=int(params.get("max_workers") or 6),
            budget_sec=float(params.get("budget_sec") or 50.0),
            out_dir=params.get("out_dir"),
        )

    def create_async_task(self, params: Mapping[str, Any]) -> dict[str, Any]:
        """Dispatch a long-running workflow/crystallize/devour/bench job onto the async task pool."""
        raw = dict(params or {})
        kind = str(
            raw.get("kind")
            or raw.get("tool")
            or raw.get("name")
            or ("execute_workflow" if "code" in raw else "")
        ).strip().lower()
        if not kind:
            raise ValueError("tasks/create requires 'kind' (or 'tool'/'name') such as execute_workflow, crystallize, devour, workbench, or bench")

        if isinstance(raw.get("arguments"), Mapping):
            t_args = dict(raw["arguments"])
        elif isinstance(raw.get("params"), Mapping):
            t_args = dict(raw["params"])
        else:
            t_args = {k: v for k, v in raw.items() if k not in ("kind", "tool", "name", "arguments", "params")}

        if kind in ("execute_workflow", "code", "code_exec"):
            runner = lambda: self.engine.execute_workflow(
                code=str(t_args.get("code") or ""),
                allow_writes=bool(t_args.get("allow_writes", True)),
                timeout_sec=float(t_args.get("timeout_sec") or 30.0),
            )
        elif kind == "crystallize":
            hot_mount = bool(t_args.get("hot_mount", True))

            def _cryst_runner() -> dict[str, Any]:
                res = self.engine.crystallize(
                    mode=str(t_args.get("mode") or ""),
                    cap_id=str(t_args.get("cap_id") or ""),
                    spec=t_args.get("spec") if isinstance(t_args.get("spec"), Mapping) else {},
                    verify_call=t_args.get("verify_call") if isinstance(t_args.get("verify_call"), Mapping) else None,
                    hot_mount=hot_mount,
                )
                if res.get("ok") and hot_mount:
                    self._broadcast_notification({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
                return res

            runner = _cryst_runner
        elif kind == "devour":
            runner = lambda: self._run_devour_task(t_args)
        elif kind == "workbench":
            runner = lambda: self.engine.workbench(
                op=str(t_args.get("op") or t_args.get("workbench_op") or "inventory"),
                params=t_args.get("params") if isinstance(t_args.get("params"), Mapping) else t_args,
            )
        elif kind in ("search_capabilities", "search"):
            runner = lambda: self.engine.search_capabilities(
                query=str(t_args.get("query") or ""),
                surface=str(t_args.get("surface") or ""),
                include_schema=bool(t_args.get("include_schema", False)),
                limit=int(t_args.get("limit") or 15),
            )
        elif kind in ("call_capability", "call"):
            runner = lambda: self.engine.call_capability(
                cap_id=str(t_args.get("cap_id") or ""),
                tool=str(t_args.get("tool") or ""),
                args=t_args.get("args") if isinstance(t_args.get("args"), Mapping) else {},
                allow_writes=bool(t_args.get("allow_writes", True)),
                mode=str(t_args.get("mode") or ""),
            )
        elif kind == "bench":
            def _bench_runner() -> dict[str, Any]:
                from runtime.benchmark_suite import BenchmarkSuite

                return BenchmarkSuite(dynamic_dir=self.engine.dynamic_dir).run(
                    batch_size=int(t_args.get("batch_size") or 6),
                    predicate_evals=int(t_args.get("predicate_evals") or 1000),
                )

            runner = _bench_runner
        else:
            raise ValueError(f"Unsupported async task kind: {kind!r}")

        return self.tasks.create(kind, runner, meta={"arg_keys": sorted(str(k) for k in t_args)})

    def close(self) -> None:
        self.tasks.shutdown()
        self.engine.close()

    def register_sse_subscriber(self) -> queue.Queue[dict[str, Any]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=32)
        with self._lock:
            self._sse_subscribers.append(q)
        return q

    def unregister_sse_subscriber(self, q: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            try:
                self._sse_subscribers.remove(q)
            except ValueError:
                pass

    def _broadcast_notification(self, notif: dict[str, Any]) -> None:
        with self._lock:
            self.notifications_emitted += 1
            subs = list(self._sse_subscribers)
        for q in subs:
            try:
                q.put_nowait(notif)
            except queue.Full:
                pass

    @staticmethod
    def _rpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
        err: dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return {"jsonrpc": "2.0", "id": req_id, "error": err}

    def handle_message(
        self,
        msg: Any,
        *,
        session_id: str = "",
    ) -> tuple[dict[str, Any] | None, dict[str, str], list[dict[str, Any]]]:
        extra_hdrs: dict[str, str] = {}
        notifications: list[dict[str, Any]] = []
        if not isinstance(msg, Mapping) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            req_id = msg.get("id") if isinstance(msg, Mapping) else None
            return self._rpc_error(req_id, -32600, "Invalid Request"), extra_hdrs, notifications

        method = msg["method"]
        has_id = "id" in msg and msg.get("id") is not None
        req_id = msg.get("id")
        params = msg.get("params") if msg.get("params") is not None else {}
        if not isinstance(params, Mapping):
            if not has_id:
                return None, extra_hdrs, notifications
            return self._rpc_error(req_id, -32602, "params must be an object"), extra_hdrs, notifications

        if not has_id or method.startswith("notifications/"):
            if method == "notifications/initialized" and session_id:
                with self._lock:
                    self._initialized_clients.add(session_id)
            return None, extra_hdrs, notifications

        if method == "initialize":
            client_ver = str(params.get("protocolVersion") or "").strip()
            neg_ver = client_ver if client_ver in SUPPORTED_MCP_VERSIONS else MCP_PROTOCOL_VERSION
            eff_sess = session_id or f"cm_{secrets.token_hex(8)}"
            extra_hdrs["Mcp-Session-Id"] = eff_sess
            return (
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": neg_ver,
                        "capabilities": {
                            "tools": {"listChanged": True},
                            "tasks": {"create": True, "get": True, "list": True},
                            "resources": {"subscribe": False, "listChanged": False},
                            "prompts": {"listChanged": False},
                        },
                        "serverInfo": {
                            "name": self.server_name,
                            "title": "Universal MCP-ifier Code Mode Gateway",
                            "version": self.server_version,
                        },
                        "instructions": (
                            "Swallow-Anything V3 Code Mode Gateway (4 meta-tools + Async Tasks + OpenAI Tools). "
                            "Use search_capabilities to find static/dynamic/Arsenal/OpenCLI tools, execute_workflow to compose calls in Python "
                            "(umcp.call/read/parallel/search/workbench/arsenal), workbench for live probing, and crystallize "
                            "to compile permanent 0-token 4-way capabilities."
                        ),
                    },
                },
                extra_hdrs,
                notifications,
            )

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}, extra_hdrs, notifications

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self._tools}}, extra_hdrs, notifications

        if method == "tools/openai":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self.export_openai_tools()}}, extra_hdrs, notifications

        if method == "tasks/create":
            try:
                task_rec = self.create_async_task(params)
            except ValueError as exc:
                return self._rpc_error(req_id, -32602, str(exc)), extra_hdrs, notifications
            except Exception as exc:
                return self._rpc_error(req_id, -32603, scrub_string_secrets(f"Task error: {exc}")), extra_hdrs, notifications
            return {"jsonrpc": "2.0", "id": req_id, "result": task_rec}, extra_hdrs, notifications

        if method == "tasks/get":
            tid = str(params.get("task_id") or params.get("id") or "").strip()
            if not tid:
                return self._rpc_error(req_id, -32602, "tasks/get requires 'task_id'"), extra_hdrs, notifications
            rec = self.tasks.get(tid)
            if rec is None:
                return self._rpc_error(req_id, -32602, f"Unknown task_id: {tid!r}"), extra_hdrs, notifications
            return {"jsonrpc": "2.0", "id": req_id, "result": rec}, extra_hdrs, notifications

        if method == "tasks/list":
            rows = self.tasks.list(
                status=str(params.get("status") or ""),
                limit=int(params.get("limit") or 50),
            )
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tasks": rows, "total": len(rows)}}, extra_hdrs, notifications

        if method == "resources/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": []}}, extra_hdrs, notifications

        if method == "prompts/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": []}}, extra_hdrs, notifications

        if method == "tools/call":
            t_name = str(params.get("name") or "").strip()
            t_args = params.get("arguments") if params.get("arguments") is not None else {}
            if not t_name:
                return self._rpc_error(req_id, -32602, "tools/call requires non-empty string 'name'"), extra_hdrs, notifications
            if not isinstance(t_args, Mapping):
                return self._rpc_error(req_id, -32602, "tools/call 'arguments' must be an object"), extra_hdrs, notifications

            try:
                if t_name == "search_capabilities":
                    res = self.engine.search_capabilities(
                        query=str(t_args.get("query") or ""),
                        surface=str(t_args.get("surface") or ""),
                        include_schema=bool(t_args.get("include_schema", False)),
                        limit=int(t_args.get("limit") or 15),
                    )
                elif t_name == "execute_workflow":
                    res = self.engine.execute_workflow(
                        code=str(t_args.get("code") or ""),
                        allow_writes=bool(t_args.get("allow_writes", True)),
                        timeout_sec=float(t_args.get("timeout_sec") or 30.0),
                    )
                elif t_name == "workbench":
                    res = self.engine.workbench(
                        op=str(t_args.get("op") or ""),
                        params=t_args.get("params") if isinstance(t_args.get("params"), Mapping) else {},
                    )
                elif t_name == "crystallize":
                    hot_mount = bool(t_args.get("hot_mount", True))
                    res = self.engine.crystallize(
                        mode=str(t_args.get("mode") or ""),
                        cap_id=str(t_args.get("cap_id") or ""),
                        spec=t_args.get("spec") if isinstance(t_args.get("spec"), Mapping) else {},
                        verify_call=t_args.get("verify_call") if isinstance(t_args.get("verify_call"), Mapping) else None,
                        hot_mount=hot_mount,
                    )
                    if res.get("ok") and hot_mount:
                        notif = {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
                        notifications.append(notif)
                        self._broadcast_notification(notif)
                        extra_hdrs["X-MCP-Tools-Changed"] = "1"
                else:
                    return self._rpc_error(req_id, -32602, f"Unknown tool: {t_name!r}"), extra_hdrs, notifications
            except CapIRError as exc:
                return self._rpc_error(req_id, -32602, str(exc)), extra_hdrs, notifications
            except Exception as exc:
                return self._rpc_error(req_id, -32603, scrub_string_secrets(f"Tool error: {exc}")), extra_hdrs, notifications

            tool_res: dict[str, Any] = {
                "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}],
                "structuredContent": res,
                "isError": not bool(res.get("ok")),
            }
            return {"jsonrpc": "2.0", "id": req_id, "result": tool_res}, extra_hdrs, notifications

        return self._rpc_error(req_id, -32601, f"Method not found: {method}"), extra_hdrs, notifications

    def handle_raw(
        self,
        raw_text: str,
        *,
        session_id: str = "",
    ) -> tuple[str | None, dict[str, str], list[dict[str, Any]]]:
        try:
            decoded = json.loads(raw_text)
        except Exception as exc:
            err_obj = self._rpc_error(None, -32700, f"Parse error: {exc}")
            return json.dumps(err_obj, ensure_ascii=False), {}, []

        if isinstance(decoded, list):
            if not decoded:
                return json.dumps(self._rpc_error(None, -32600, "Invalid Request: empty batch"), ensure_ascii=False), {}, []
            responses: list[dict[str, Any]] = []
            merged_hdrs: dict[str, str] = {}
            all_notifs: list[dict[str, Any]] = []
            for item in decoded:
                resp, hdrs, notifs = self.handle_message(item, session_id=session_id)
                merged_hdrs.update(hdrs)
                all_notifs.extend(notifs)
                if resp is not None:
                    responses.append(resp)
            if not responses:
                return None, merged_hdrs, all_notifs
            return json.dumps(responses, ensure_ascii=False), merged_hdrs, all_notifs

        resp, hdrs, notifs = self.handle_message(decoded, session_id=session_id)
        if resp is None:
            return None, hdrs, notifs
        return json.dumps(resp, ensure_ascii=False), hdrs, notifs


def serve_stdio(
    server_core: CodeModeMcpCore,
    *,
    stdin: Any = None,
    stdout: Any = None,
) -> int:
    """Serve Code Mode MCP 2025-06-18 JSON-RPC over stdio (NDJSON & Content-Length framing)."""
    in_stream = stdin if stdin is not None else sys.stdin.buffer
    out_stream = stdout if stdout is not None else sys.stdout.buffer
    session_id = f"cm_stdio_{secrets.token_hex(6)}"
    while True:
        try:
            raw_msg, framing = _read_stdio_message(in_stream)
        except ProjectorError as exc:
            err_str = json.dumps(CodeModeMcpCore._rpc_error(None, -32700, str(exc)), ensure_ascii=False)
            _write_stdio_message(out_stream, err_str, "ndjson")
            continue
        if raw_msg is None:
            return 0
        resp_text, _, notifications = server_core.handle_raw(raw_msg, session_id=session_id)
        if resp_text is not None:
            _write_stdio_message(out_stream, resp_text, framing)
        for notif in notifications:
            _write_stdio_message(out_stream, json.dumps(notif, ensure_ascii=False), framing)


class CodeModeHttpHandler(BaseHTTPRequestHandler):
    """Streamable HTTP MCP 2025-06-18 handler (`/mcp`, `GET /v1/tools`, `/tasks`, `GET /health`)."""

    server_version = "UniversalMCPifierCodeMode/3.0"

    @property
    def mcp_core(self) -> CodeModeMcpCore:
        return self.server.mcp_core  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send_json(self, code: int, payload: Any, extra_headers: Mapping[str, str] | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        if parsed.path in ("/health", "/healthz"):
            pkgs = self.mcp_core.engine.discover_packages()
            self._send_json(
                200,
                {
                    "ok": True,
                    "server": self.mcp_core.server_name,
                    "version": self.mcp_core.server_version,
                    "protocol_version": MCP_PROTOCOL_VERSION,
                    "tools_count": len(self.mcp_core.tools_list_payload()),
                    "tools_schema_bytes": self.mcp_core.tools_schema_bytes(),
                    "capabilities_indexed": len(pkgs),
                    "tasks_count": len(self.mcp_core.tasks.list(limit=200)),
                    "notifications_emitted": self.mcp_core.notifications_emitted,
                },
            )
            return
        if parsed.path == "/v1/tools":
            oa_tools = self.mcp_core.export_openai_tools()
            self._send_json(
                200,
                {
                    "ok": True,
                    "format": "openai_tools",
                    "server": self.mcp_core.server_name,
                    "version": self.mcp_core.server_version,
                    "count": len(oa_tools),
                    "tools": oa_tools,
                },
            )
            return
        if parsed.path == "/tasks":
            status_f = (qs.get("status") or [""])[0]
            try:
                limit_f = int((qs.get("limit") or ["50"])[0])
            except ValueError:
                limit_f = 50
            rows = self.mcp_core.tasks.list(status=status_f, limit=limit_f)
            self._send_json(200, {"ok": True, "tasks": rows, "total": len(rows)})
            return
        if parsed.path.startswith("/tasks/"):
            tid = parsed.path[len("/tasks/"):].strip("/")
            rec = self.mcp_core.tasks.get(tid)
            if rec is None:
                self._send_json(404, {"ok": False, "error": f"Unknown task_id: {tid!r}"})
                return
            self._send_json(200, {"ok": True, **rec, "task": rec})
            return
        if parsed.path == "/mcp" and "text/event-stream" in (self.headers.get("Accept") or ""):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)
            self.end_headers()
            sub_q = self.mcp_core.register_sse_subscriber()
            try:
                self.wfile.write(b": connected\n\n")
                self.wfile.flush()
                while True:
                    try:
                        notif = sub_q.get(timeout=15.0)
                        data = json.dumps(notif, ensure_ascii=False).encode("utf-8")
                        self.wfile.write(b"event: message\ndata: " + data + b"\n\n")
                        self.wfile.flush()
                    except queue.Empty:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                self.mcp_core.unregister_sse_subscriber(sub_q)
            return
        self._send_json(404, {"ok": False, "error": f"Unknown path: {parsed.path}"})

    def do_DELETE(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in ("/mcp", "/"):
            self._send_json(200, {"ok": True, "closed": True})
            return
        self._send_json(404, {"ok": False, "error": f"Unknown path: {parsed.path}"})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            self._send_json(400, CodeModeMcpCore._rpc_error(None, -32600, "Invalid Content-Length"))
            return
        if length < 0 or length > 8 * 1024 * 1024:
            self._send_json(413, CodeModeMcpCore._rpc_error(None, -32600, "Payload too large"))
            return
        raw_text = self.rfile.read(length).decode("utf-8", errors="replace")

        if parsed.path == "/tasks":
            try:
                body_obj = json.loads(raw_text) if raw_text.strip() else {}
                if not isinstance(body_obj, Mapping):
                    raise ValueError("Request body must be a JSON object")
                rec = self.mcp_core.create_async_task(body_obj)
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": scrub_string_secrets(str(exc))})
                return
            self._send_json(200, {"ok": True, **rec, "task": rec})
            return

        if parsed.path not in ("/mcp", "/"):
            self._send_json(404, {"ok": False, "error": f"Unknown MCP endpoint: {parsed.path}"})
            return

        sess_id = (self.headers.get("Mcp-Session-Id") or "").strip()
        resp_text, extra_hdrs, notifications = self.mcp_core.handle_raw(raw_text, session_id=sess_id)
        if resp_text is None:
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.send_header("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)
            for k, v in extra_hdrs.items():
                self.send_header(k, v)
            self.end_headers()
            return

        wants_sse = "text/event-stream" in (self.headers.get("Accept") or "") and bool(notifications)
        if wants_sse:
            chunks = [f"event: message\ndata: {resp_text}\n\n"]
            for notif in notifications:
                chunks.append(f"event: message\ndata: {json.dumps(notif, ensure_ascii=False)}\n\n")
            body = "".join(chunks).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)
            for k, v in extra_hdrs.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)
            return

        body = resp_text.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)
        for k, v in extra_hdrs.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)


class ThreadingCodeModeHttpServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], mcp_core: CodeModeMcpCore) -> None:
        self.mcp_core = mcp_core
        super().__init__(server_address, CodeModeHttpHandler)


def serve_http(
    server_core: CodeModeMcpCore,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
) -> ThreadingCodeModeHttpServer:
    return ThreadingCodeModeHttpServer((host, int(port)), server_core)


def _build_cli_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Universal MCP-ifier Code Mode MCP 2025-06-18 Server (4 meta-tools, <4KB)")
    p.add_argument("--stdio", action="store_true", help="Serve JSON-RPC over stdio (default)")
    p.add_argument("--http", nargs="?", const=8765, default=None, type=int, metavar="PORT", help="Serve Streamable HTTP on PORT (default 8765)")
    p.add_argument("--host", default="127.0.0.1", help="HTTP bind host (default: 127.0.0.1)")
    p.add_argument("--port", type=int, default=None, help="Optional HTTP port override when using --http")
    p.add_argument("--dynamic-dir", default="", help="Override dynamic packages directory")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_cli_parser().parse_args(list(argv) if argv is not None else None)
    engine = CodeModeEngine(dynamic_dir=args.dynamic_dir or None)
    core = CodeModeMcpCore(engine)
    try:
        if args.http is not None:
            bind_port = int(args.port) if args.port is not None else int(args.http)
            srv = serve_http(core, host=args.host, port=bind_port)
            h, p = srv.server_address[:2]
            print(
                json.dumps(
                    {
                        "ok": True,
                        "transport": "http",
                        "url": f"http://{h}:{p}/mcp",
                        "openai_tools_url": f"http://{h}:{p}/v1/tools",
                        "tasks_url": f"http://{h}:{p}/tasks",
                        "health_url": f"http://{h}:{p}/health",
                        "tools_count": len(core.tools_list_payload()),
                        "tools_schema_bytes": core.tools_schema_bytes(),
                    },
                    ensure_ascii=False,
                ),
                file=sys.stderr,
                flush=True,
            )
            try:
                srv.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                srv.server_close()
            return 0
        return serve_stdio(core)
    finally:
        core.close()


if __name__ == "__main__":
    raise SystemExit(main())
