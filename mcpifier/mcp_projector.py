"""Generic MCP 2025-06-18 & Causal Store v2 dual projector plus declarative driver dispatcher.

Zero third-party dependencies: Python 3.12+ standard library only.
Zero hardcoded target fixtures: executes purely from ``cap.manifest.json``
contracts, declarative driver tables, or a package-local compiled module.
"""

from __future__ import annotations

import argparse
import ast
import base64
import copy
import datetime
import hmac
import hashlib
import importlib.util
import json
import os
import plistlib
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping, NamedTuple, Sequence

from .cap_ir import (
    CapIRError,
    CapManifest,
    DEFAULT_DAILY_LIMIT_MICROS,
    DEFAULT_PER_CALL_LIMIT_MICROS,
    ManifestValidationError,
    QuintetRuntimeShell,
    ToolSpec,
    check_required_keys,
    ensure_dir_0700,
    now_utc_iso,
    validate_manifest,
)

MCP_PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_MCP_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
EXPECTED_KERNEL_SHA256 = "c80396ab05d741b6bb5c49e167d4cd703170c8b533effd088325b10c71aa5f8d"
PROJ_ROOT = Path(__file__).resolve().parent.parent


def _resolve_default_store_v2_dir() -> Path:
    env_dir = (os.environ.get("SWALLOW_STORE_V2_DIR") or os.environ.get("CAUSAL_STORE_V2_DIR") or "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    candidates = (
        PROJ_ROOT / "causal-store-v2",
        Path.home() / ".swallow-anything" / "causal-store-v2",
    )
    for cand in candidates:
        if (cand / "store_v2" / "kernel.py").is_file():
            return cand
    return candidates[0]


DEFAULT_STORE_V2_DIR = _resolve_default_store_v2_dir()

_SAFE_ID_RE = re.compile(r"[^a-zA-Z0-9_.:-]+")
_PLACEHOLDER_RE = re.compile(r"\{([^{}]+)\}")
_MUTATING_SQL_RE = re.compile(r"^\s*(SELECT|WITH|EXPLAIN|PRAGMA)\b", re.IGNORECASE)
_SENSITIVE_ENV_SUBSTRINGS = (
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "COOKIE",
    "AUTH",
    "API_KEY",
    "APIKEY",
    "PRIVATE_KEY",
    "ACCESS_KEY",
    "CREDENTIAL",
)
_SENSITIVE_ENV_PREFIXES = (
    "ANTHROPIC_",
    "OPENAI_",
    "GEMINI_",
    "GOOGLE_API",
    "AWS_",
    "GH_",
    "GITHUB_",
    "AZURE_",
    "GCP_",
    "STRIPE_",
    "BAZAAR_",
    "STORE_",
    "CAUSAL_",
)


class ProjectorError(CapIRError):
    """Raised on MCP projection, driver dispatch, or Store v2 mounting errors."""


class LoadedCapPackage(NamedTuple):
    """Bundle returned by :func:`load_package`."""

    manifest: CapManifest
    shell: QuintetRuntimeShell
    dispatcher: "GenericDriverDispatcher"


def _sanitized_child_env(
    extra_env: Mapping[str, str] | None = None,
    *,
    allow_env_vars: Sequence[str] = (),
) -> dict[str, str]:
    """Build a stripped subprocess environment without parent agent/host credentials."""
    allow_set = {str(x) for x in allow_env_vars if x}
    clean: dict[str, str] = {}
    for k, v in os.environ.items():
        if k in allow_set:
            clean[k] = v
            continue
        upper = k.upper()
        if any(upper.startswith(pref) for pref in _SENSITIVE_ENV_PREFIXES):
            continue
        if any(sub in upper for sub in _SENSITIVE_ENV_SUBSTRINGS):
            continue
        clean[k] = v
    if extra_env:
        for k, v in extra_env.items():
            clean[str(k)] = str(v)
    return clean


def _lookup_dotted(mapping: Any, dotted: str) -> tuple[bool, Any]:
    """Lookup ``a.b.c`` inside nested mappings."""
    cur = mapping
    for part in dotted.split("."):
        if isinstance(cur, Mapping) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


def _render_template_str(
    template: str,
    *,
    args: Mapping[str, Any],
    context: Mapping[str, Any],
    url_encode: bool = False,
) -> str:
    """Substitute ``{key}``, ``{args.key}``, ``{session.key}``, ``{env.VAR}`` placeholders."""

    def _repl(match: re.Match[str]) -> str:
        expr = match.group(1).strip()
        found = False
        val: Any = None
        if expr.startswith("args."):
            found, val = _lookup_dotted(args, expr[5:])
        elif expr.startswith("session."):
            sess = context.get("session") if isinstance(context.get("session"), Mapping) else {}
            found, val = _lookup_dotted(sess, expr[8:])
        elif expr.startswith("context."):
            found, val = _lookup_dotted(context, expr[8:])
        elif expr.startswith("env."):
            env_key = expr[4:]
            if env_key in os.environ:
                found, val = True, os.environ[env_key]
        else:
            found, val = _lookup_dotted(args, expr)
            if not found:
                sess = context.get("session") if isinstance(context.get("session"), Mapping) else {}
                found, val = _lookup_dotted(sess, expr)
            if not found and expr == "uri" and "uri" in context:
                found, val = True, context["uri"]

        if not found or val is None:
            return match.group(0)
        text = json.dumps(val, ensure_ascii=False) if isinstance(val, (dict, list)) else str(val)
        return urllib.parse.quote(text, safe="") if url_encode else text

    return _PLACEHOLDER_RE.sub(_repl, template)


def _render_structure(
    node: Any,
    *,
    args: Mapping[str, Any],
    context: Mapping[str, Any],
) -> Any:
    """Recursively substitute templates inside dicts/lists; preserve single-placeholder types."""
    if isinstance(node, str):
        stripped = node.strip()
        exact = _PLACEHOLDER_RE.fullmatch(stripped)
        if exact:
            expr = exact.group(1).strip()
            if expr.startswith("args."):
                found, val = _lookup_dotted(args, expr[5:])
                if found:
                    return copy.deepcopy(val)
            elif not expr.startswith(("session.", "context.", "env.")):
                found, val = _lookup_dotted(args, expr)
                if found:
                    return copy.deepcopy(val)
        return _render_template_str(node, args=args, context=context, url_encode=False)
    if isinstance(node, list):
        return [_render_structure(item, args=args, context=context) for item in node]
    if isinstance(node, Mapping):
        return {
            str(k): _render_structure(v, args=args, context=context)
            for k, v in node.items()
        }
    return copy.deepcopy(node)


def _json_safe(value: Any) -> Any:
    """Convert sqlite/plist native objects (bytes, datetime, Path) into JSON-safe values."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        return {
            "_encoding": "base64",
            "byte_length": len(raw),
            "preview_b64": base64.b64encode(raw[:256]).decode("ascii"),
        }
    if isinstance(value, (datetime.datetime, datetime.date, datetime.time)):
        return value.isoformat()
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, list) or isinstance(value, tuple):
        return [_json_safe(item) for item in value]
    if isinstance(value, Mapping):
        return {str(k): _json_safe(v) for k, v in value.items()}
    return str(value)


def _default_http_transport(
    method: str,
    url: str,
    headers: Mapping[str, str],
    body_bytes: bytes | None,
    timeout_sec: float,
    ssl_context: ssl.SSLContext | None,
) -> tuple[int, dict[str, str], bytes]:
    """Execute HTTP request bypassing system proxies via ProxyHandler({})."""
    handlers: list[urllib.request.BaseHandler] = [urllib.request.ProxyHandler({})]
    if ssl_context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=ssl_context))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(
        url=url,
        data=body_bytes,
        headers=dict(headers),
        method=method.upper(),
    )
    try:
        with opener.open(req, timeout=max(0.2, float(timeout_sec))) as resp:
            raw = resp.read()
            resp_headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
            return int(resp.status), resp_headers, raw
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read() if exc.fp is not None else b""
            resp_headers = {str(k).lower(): str(v) for k, v in (exc.headers.items() if exc.headers else [])}
            return int(exc.code), resp_headers, raw
        finally:
            try:
                exc.close()
            except Exception:
                pass


def _parse_http_body(raw_bytes: bytes, content_type: str = "") -> Any:
    text = raw_bytes.decode("utf-8", errors="replace")
    stripped = text.strip()
    if not stripped:
        return {}
    if "json" in content_type.lower() or stripped.startswith(("{", "[")):
        try:
            return json.loads(stripped)
        except Exception:
            pass
    return {"text": text}


def _zero_fill_and_remove_dir(path: Path) -> None:
    """Zero-fill temporary copied SQLite/state files before unlinking."""
    try:
        for root, _, files in os.walk(path):
            for fname in files:
                fpath = Path(root) / fname
                try:
                    size = fpath.stat().st_size
                    if size > 0 and size <= 32 * 1024 * 1024:
                        with open(fpath, "r+b") as fh:
                            fh.write(b"\x00" * size)
                            fh.flush()
                except OSError:
                    pass
    finally:
        shutil.rmtree(path, ignore_errors=True)


class GenericDriverDispatcher:
    """Generic driver runtime executing D1-D4 manifests with zero hardcoded targets."""

    def __init__(
        self,
        manifest: CapManifest,
        *,
        package_dir: str | Path | None = None,
        http_transport: Callable[..., tuple[int, dict[str, str], bytes]] | None = None,
        cli_runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
        chrome_runner: Callable[[str, dict[str, Any], dict[str, Any]], Any] | None = None,
        pinky_runner: Callable[[str, dict[str, Any], dict[str, Any]], Any] | None = None,
        ax_runner: Callable[[str, dict[str, Any], dict[str, Any]], Any] | None = None,
    ) -> None:
        self.manifest = manifest
        self.package_dir = Path(package_dir).resolve() if package_dir else None
        self.http_transport = http_transport or _default_http_transport
        self.cli_runner = cli_runner
        self.chrome_runner = chrome_runner
        self.pinky_runner = pinky_runner
        self.ax_runner = ax_runner
        self._tools_by_name = {t.name: t for t in manifest.quintet_contract.tools}
        self._resources_by_uri = {r.uri: r for r in manifest.quintet_contract.resources}
        self._module_driver: Any = self._load_module_driver()

    def _load_module_driver(self) -> Any:
        drv = self.manifest.driver
        mod_path_raw = (drv.module_path or "").strip()
        if not mod_path_raw:
            return None
        mod_path = Path(mod_path_raw)
        if not mod_path.is_absolute():
            if self.package_dir is None:
                raise ProjectorError(f"Relative driver.module_path {mod_path_raw!r} requires package_dir")
            mod_path = (self.package_dir / mod_path).resolve()
        if not mod_path.is_file():
            raise ProjectorError(f"Configured driver module does not exist: {mod_path}")

        mod_name = f"_mcpifier_drv_{hashlib.sha256(str(mod_path).encode('utf-8')).hexdigest()[:12]}"
        prev_dont_write = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        try:
            spec = importlib.util.spec_from_file_location(mod_name, str(mod_path))
            if spec is None or spec.loader is None:
                raise ProjectorError(f"Failed to create module spec for {mod_path}")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        finally:
            sys.dont_write_bytecode = prev_dont_write

        target_name = (drv.callable_name or "").strip()
        if target_name:
            if not hasattr(module, target_name):
                raise ProjectorError(f"Driver module {mod_path} has no attribute {target_name!r}")
            attr = getattr(module, target_name)
            return self._instantiate_loaded_driver(attr)

        for candidate in ("create_driver", "build_driver", "Driver"):
            if hasattr(module, candidate):
                return self._instantiate_loaded_driver(getattr(module, candidate))
        return module

    def _instantiate_loaded_driver(self, attr: Any) -> Any:
        if isinstance(attr, type) or callable(attr):
            try:
                return attr(self.manifest, package_dir=self.package_dir)
            except TypeError:
                try:
                    return attr(self.manifest)
                except TypeError:
                    try:
                        return attr()
                    except TypeError:
                        return attr
        return attr

    def _infer_action_kind(self, spec: Mapping[str, Any] | None = None) -> str:
        if isinstance(spec, Mapping):
            explicit = str(spec.get("kind") or spec.get("executor") or "").strip().lower()
            if explicit:
                return explicit
        drv_kind = (self.manifest.driver.kind or "").strip().lower()
        if drv_kind:
            return drv_kind
        tier = (self.manifest.driver.preferred_tier or "").strip().upper()
        if tier.startswith("D2_CHROME"):
            return "chrome"
        if tier.startswith("D2"):
            return "http"
        if tier == "D1_LOCAL_SNAPSHOT":
            return "snapshot"
        if tier.startswith("D1"):
            return "cli"
        if tier.startswith("D3"):
            return "pinky"
        if tier.startswith("D4"):
            return "mac_ax"
        return "cli"

    def _resolve_tool_spec(self, tool_name: str, phase: str) -> dict[str, Any]:
        tool = self._tools_by_name.get(tool_name)
        actions = self.manifest.driver.actions
        candidates: list[str] = []
        if phase == "stage":
            if tool and tool.stage_op:
                candidates.append(tool.stage_op)
            candidates.append(f"{tool_name}:stage")
        else:
            if phase == "commit":
                if tool and tool.commit_op:
                    candidates.append(tool.commit_op)
                candidates.append(f"{tool_name}:commit")
            if tool and tool.driver_action:
                candidates.append(tool.driver_action)
            candidates.append(tool_name)
        for key in candidates:
            val = actions.get(key)
            if isinstance(val, Mapping):
                return dict(val)
        if (self.manifest.driver.kind or "").strip().lower() == "workflow":
            raw_steps = self.manifest.driver.options.get("steps")
            if isinstance(raw_steps, list):
                return {"kind": "workflow", "steps": list(raw_steps)}
        return {}

    def _resolve_resource_spec(self, uri: str) -> dict[str, Any]:
        res_spec = self._resources_by_uri.get(uri)
        resources_map = self.manifest.driver.resources
        candidates: list[str] = []
        if res_spec and res_spec.driver_action:
            candidates.append(res_spec.driver_action)
        candidates.append(uri)
        if res_spec and res_spec.name:
            candidates.append(res_spec.name)
        for key in candidates:
            val = resources_map.get(key)
            if isinstance(val, Mapping):
                return dict(val)
        # Also allow action table fallback if resource declares driver_action inside actions
        if res_spec and res_spec.driver_action and isinstance(self.manifest.driver.actions.get(res_spec.driver_action), Mapping):
            return dict(self.manifest.driver.actions[res_spec.driver_action])
        if (self.manifest.driver.kind or "").strip().lower() == "workflow":
            return {
                "kind": "workflow",
                "mode": "resource_status",
                "steps": list(self.manifest.driver.options.get("steps") or []),
            }
        return {}

    def stage_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        """Run optional stage cost estimation hook before minting C3 quote token."""
        if self._module_driver is not None and hasattr(self._module_driver, "stage_tool"):
            res = self._module_driver.stage_tool(tool_name, args, context)
            if isinstance(res, Mapping):
                return dict(res)
        spec = self._resolve_tool_spec(tool_name, "stage")
        if spec:
            raw = self._dispatch_declarative(spec, args, context, target_name=f"{tool_name}:stage", is_mutating=False)
            if isinstance(raw, Mapping):
                out = dict(raw)
                body = out.get("body")
                if out.get("confirm_cost_micros") is None and isinstance(body, Mapping) and body.get("confirm_cost_micros") is not None:
                    out["confirm_cost_micros"] = body["confirm_cost_micros"]
                return out
            return raw  # type: ignore[return-value]
        tool = self._tools_by_name.get(tool_name)
        return {"confirm_cost_micros": int(tool.confirm_cost_micros if tool else 0)}

    def execute_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> Any:
        """Execute a tool against the loaded module driver or declarative D1-D4 engine."""
        if self._module_driver is not None:
            if hasattr(self._module_driver, "execute_tool"):
                return self._module_driver.execute_tool(tool_name, args, context)
            if callable(self._module_driver):
                return self._module_driver("tool", tool_name, args, context)
        phase = str(context.get("phase") or "read").strip().lower()
        spec = self._resolve_tool_spec(tool_name, phase)
        if not spec:
            raise ProjectorError(f"No declarative action or module driver configured for tool {tool_name!r}")
        tool = self._tools_by_name.get(tool_name)
        is_mutating = bool(tool.requires_stage_commit if tool else phase == "commit")
        return self._dispatch_declarative(spec, args, context, target_name=tool_name, is_mutating=is_mutating)

    def commit_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> Any:
        """Execute a mutating/direct-write commit on module drivers or declarative drivers."""
        if self._module_driver is not None and hasattr(self._module_driver, "commit_tool"):
            return self._module_driver.commit_tool(tool_name, args, context)
        return self.execute_tool(tool_name, args, {**context, "phase": "commit"})

    def read_resource(self, uri: str, context: dict[str, Any]) -> Any:
        """Read a live resource URI via module driver or declarative D1-D4 engine."""
        if self._module_driver is not None:
            if hasattr(self._module_driver, "read_resource"):
                return self._module_driver.read_resource(uri, context)
            if callable(self._module_driver):
                return self._module_driver("resource", uri, {}, context)
        spec = self._resolve_resource_spec(uri)
        if not spec:
            raise ProjectorError(f"No declarative resource handler or module driver configured for URI {uri!r}")
        return self._dispatch_declarative(spec, {}, {**context, "uri": uri}, target_name=uri, is_mutating=False)

    def get_entity_catalog(self, tool_name: str, args: dict[str, Any]) -> list[Mapping[str, Any]]:
        """Optionally provide candidate records for C1 fuzzy entity disambiguation."""
        if self._module_driver is not None and hasattr(self._module_driver, "get_entity_catalog"):
            items = self._module_driver.get_entity_catalog(tool_name, args)
            if isinstance(items, list):
                return [item for item in items if isinstance(item, Mapping)]

        disamb = self.manifest.quintet_contract.disambiguators
        if isinstance(disamb, Mapping):
            static_cat = disamb.get("catalog") or (disamb.get(tool_name) or {}).get("catalog") if isinstance(disamb.get(tool_name), Mapping) else disamb.get("catalog")
            if isinstance(static_cat, list):
                return [x for x in static_cat if isinstance(x, Mapping)]
            cat_action = ""
            if isinstance(disamb.get(tool_name), Mapping):
                cat_action = str(disamb[tool_name].get("catalog_action") or "").strip()
            if not cat_action:
                cat_action = str(disamb.get("catalog_action") or "").strip()
            if cat_action and isinstance(self.manifest.driver.actions.get(cat_action), Mapping):
                res = self._dispatch_declarative(
                    dict(self.manifest.driver.actions[cat_action]),
                    args,
                    {"cap_id": self.manifest.identity.cap_id, "session": {}},
                    target_name=cat_action,
                    is_mutating=False,
                )
                body = res.get("body") if isinstance(res, Mapping) else res
                if isinstance(body, list):
                    return [x for x in body if isinstance(x, Mapping)]
                if isinstance(body, Mapping):
                    for key in ("items", "records", "results", "rows", "catalog"):
                        if isinstance(body.get(key), list):
                            return [x for x in body[key] if isinstance(x, Mapping)]
        return []

    def _dispatch_declarative(
        self,
        spec: Mapping[str, Any],
        args: Mapping[str, Any],
        context: Mapping[str, Any],
        *,
        target_name: str,
        is_mutating: bool,
    ) -> dict[str, Any]:
        kind = self._infer_action_kind(spec)
        if kind in ("static", "fixture", "inline"):
            return self._exec_static(spec, args, context)
        if kind == "workflow":
            return self._exec_workflow(spec, args, context, target_name=target_name, is_mutating=is_mutating)
        if kind in ("http", "http_replay", "rest", "graphql"):
            return self._exec_http(spec, args, context, is_mutating=is_mutating)
        if kind in ("cli", "subprocess", "command", "cli_local"):
            return self._exec_cli(spec, args, context, is_mutating=is_mutating)
        if kind in ("snapshot", "local_snapshot", "sqlite", "json", "plist"):
            return self._exec_snapshot(spec, args, context, forced_storage=kind if kind in ("sqlite", "json", "plist") else "")
        if kind in ("chrome", "chrome_runtime", "cdp", "browser_organ"):
            return self._exec_chrome(spec, args, context, target_name=target_name)
        if kind in ("pinky", "spare_phone_pinky", "android", "ios"):
            return self._exec_device_adapter("pinky", spec, args, context, target_name=target_name)
        if kind in ("mac_ax", "ax", "accessibility", "applescript"):
            return self._exec_device_adapter("mac_ax", spec, args, context, target_name=target_name)
        raise ProjectorError(f"Unsupported declarative driver kind {kind!r} for {target_name!r}")

    def _exec_static(
        self,
        spec: Mapping[str, Any],
        args: Mapping[str, Any],
        context: Mapping[str, Any],
    ) -> dict[str, Any]:
        payload = _render_structure(spec.get("body", spec.get("static_response", {})), args=args, context=context)
        return {
            "ok": bool(spec.get("ok", True)),
            "http_status": int(spec.get("http_status", 200)),
            "body": payload,
        }

    def _exec_http(
        self,
        spec: Mapping[str, Any],
        args: Mapping[str, Any],
        context: Mapping[str, Any],
        *,
        is_mutating: bool,
    ) -> dict[str, Any]:
        opts = self.manifest.driver.options
        base_url = str(spec.get("base_url") or opts.get("base_url") or self.manifest.driver.config_ref or "").strip()
        raw_url = str(spec.get("url") or "").strip()
        path = str(spec.get("path") or "").strip()
        if raw_url:
            url = _render_template_str(raw_url, args=args, context=context, url_encode=True)
        elif base_url:
            rendered_path = _render_template_str(path, args=args, context=context, url_encode=True)
            if rendered_path and not rendered_path.startswith("/"):
                rendered_path = "/" + rendered_path
            url = base_url.rstrip("/") + rendered_path
        else:
            raise ProjectorError("HTTP driver action missing 'url' or 'base_url'")

        query_spec = spec.get("query")
        if isinstance(query_spec, Mapping) and query_spec:
            rendered_q = _render_structure(query_spec, args=args, context=context)
            q_pairs = {str(k): str(v) for k, v in rendered_q.items() if v is not None and v != ""}
            if q_pairs:
                sep = "&" if "?" in url else "?"
                url = url + sep + urllib.parse.urlencode(q_pairs)
        elif str(spec.get("method") or "GET").upper() == "GET" and spec.get("args_in_query") and args:
            q_pairs = {str(k): str(v) for k, v in args.items() if v is not None}
            if q_pairs:
                sep = "&" if "?" in url else "?"
                url = url + sep + urllib.parse.urlencode(q_pairs)

        method = str(spec.get("method") or ("POST" if is_mutating else "GET")).upper()
        headers: dict[str, str] = {"Accept": "application/json"}
        for hdr_map in (opts.get("headers"), spec.get("headers")):
            if isinstance(hdr_map, Mapping):
                for hk, hv in hdr_map.items():
                    rendered_v = _render_template_str(str(hv), args=args, context=context, url_encode=False)
                    # Skip unresolved placeholders like {session.token} when not yet set
                    if not _PLACEHOLDER_RE.search(rendered_v):
                        headers[str(hk)] = rendered_v

        body_bytes: bytes | None = None
        if method in ("POST", "PUT", "PATCH", "DELETE"):
            if "body_template" in spec:
                rendered_body = _render_structure(spec["body_template"], args=args, context=context)
                body_bytes = json.dumps(rendered_body, ensure_ascii=False).encode("utf-8")
                headers.setdefault("Content-Type", "application/json")
            elif "raw_body" in spec:
                body_bytes = _render_template_str(str(spec["raw_body"]), args=args, context=context).encode("utf-8")
            elif args or spec.get("send_empty_json", True):
                body_bytes = json.dumps(dict(args), ensure_ascii=False).encode("utf-8")
                headers.setdefault("Content-Type", "application/json")

        timeout_sec = float(spec.get("timeout_sec") or opts.get("timeout_sec") or 10.0)
        ssl_ctx: ssl.SSLContext | None = None
        if url.startswith("https://") and spec.get("insecure_skip_verify") is True:
            ssl_ctx = ssl._create_unverified_context()  # noqa: S323 - opt-in self-signed loopback testing

        try:
            status_code, resp_hdrs, raw = self.http_transport(method, url, headers, body_bytes, timeout_sec, ssl_ctx)
        except (TimeoutError, socket.timeout) as exc:
            return {
                "ok": False,
                "outcome": "unknown" if is_mutating else "fail",
                "timeout": bool(is_mutating),
                "error": f"HTTP timeout: {exc}",
            }
        except urllib.error.URLError as exc:
            reason = exc.reason
            is_to = isinstance(reason, (TimeoutError, socket.timeout)) or "timed out" in str(reason).lower()
            if is_to:
                return {
                    "ok": False,
                    "outcome": "unknown" if is_mutating else "fail",
                    "timeout": bool(is_mutating),
                    "error": f"HTTP timeout: {reason}",
                }
            return {"ok": False, "outcome": "fail", "error": f"HTTP transport error: {reason}"}

        parsed = _parse_http_body(raw, resp_hdrs.get("content-type", ""))
        return {
            "ok": 200 <= status_code < 400,
            "http_status": status_code,
            "body": parsed,
            "error": "" if 200 <= status_code < 400 else f"HTTP {status_code}",
        }

    def _exec_cli(
        self,
        spec: Mapping[str, Any],
        args: Mapping[str, Any],
        context: Mapping[str, Any],
        *,
        is_mutating: bool,
    ) -> dict[str, Any]:
        opts = self.manifest.driver.options
        raw_cmd = spec.get("cmd") or spec.get("argv")
        argv: list[str] = []
        if isinstance(raw_cmd, list):
            for tok in raw_cmd:
                rendered = _render_template_str(str(tok), args=args, context=context, url_encode=False)
                # Drop unresolved optional template tokens if marked optional_flag, else pass rendered
                if _PLACEHOLDER_RE.fullmatch(rendered):
                    continue
                argv.append(rendered)
        elif isinstance(spec.get("executable"), str):
            argv.append(str(spec["executable"]))
        else:
            raise ProjectorError("CLI driver action requires non-empty 'cmd' array or 'executable'")

        arg_flags = spec.get("arg_flags")
        if isinstance(arg_flags, Mapping):
            for param_key, flag in arg_flags.items():
                if param_key in args and args[param_key] is not None and args[param_key] != "":
                    val = args[param_key]
                    if isinstance(val, bool):
                        if val:
                            argv.append(str(flag))
                    else:
                        argv.extend([str(flag), str(val)])

        if spec.get("append_json_args") and args:
            argv.append(json.dumps(dict(args), ensure_ascii=False))

        if not argv or not argv[0]:
            raise ProjectorError("CLI driver resolved empty executable argv[0]")

        cwd = str(spec.get("cwd") or opts.get("cwd") or (str(self.package_dir) if self.package_dir else os.getcwd()))
        timeout_sec = float(spec.get("timeout_sec") or opts.get("timeout_sec") or 15.0)
        allow_env = list(opts.get("allow_env_vars") or spec.get("allow_env_vars") or [])
        extra_env = spec.get("env") if isinstance(spec.get("env"), Mapping) else {}
        child_env = _sanitized_child_env({str(k): str(v) for k, v in extra_env.items()}, allow_env_vars=allow_env)
        stdin_text: str | None = None
        if spec.get("stdin_json"):
            stdin_text = json.dumps(dict(args), ensure_ascii=False)
        elif "stdin_template" in spec:
            stdin_text = _render_template_str(str(spec["stdin_template"]), args=args, context=context)

        allowed_codes = {int(c) for c in (spec.get("allowed_exit_codes") or [0])}
        timeout_unknown = bool(spec.get("timeout_is_unknown", is_mutating))
        runner = self.cli_runner or subprocess.run
        try:
            proc = runner(
                argv,
                input=stdin_text,
                capture_output=True,
                text=True,
                timeout=max(0.2, timeout_sec),
                cwd=cwd,
                env=child_env,
                shell=False,
                check=False,
            )
        except FileNotFoundError:
            return {"ok": False, "outcome": "fail", "error": f"Executable not found: {argv[0]}"}
        except subprocess.TimeoutExpired:
            return {
                "ok": False,
                "outcome": "unknown" if timeout_unknown else "fail",
                "timeout": timeout_unknown,
                "error": f"CLI timed out after {timeout_sec}s: {argv[0]}",
            }

        stdout = (proc.stdout or "").strip()
        stderr = (proc.stderr or "").strip()
        parsed_body: Any
        if spec.get("parse_json", True) and stdout:
            try:
                parsed_body = json.loads(stdout)
            except Exception:
                parsed_body = {"stdout": stdout, "lines": stdout.splitlines(), "exit_code": int(proc.returncode)}
        else:
            parsed_body = {"stdout": stdout, "lines": stdout.splitlines(), "exit_code": int(proc.returncode)}

        if int(proc.returncode) not in allowed_codes:
            return {
                "ok": False,
                "outcome": "fail",
                "body": parsed_body,
                "error": stderr or f"CLI exited with code {proc.returncode}",
            }
        return {"ok": True, "outcome": "ok", "http_status": 200, "body": parsed_body}

    def _exec_snapshot(
        self,
        spec: Mapping[str, Any],
        args: Mapping[str, Any],
        context: Mapping[str, Any],
        *,
        forced_storage: str = "",
    ) -> dict[str, Any]:
        opts = self.manifest.driver.options
        raw_path = str(
            spec.get("path")
            or opts.get("snapshot_path")
            or self.manifest.driver.config_ref
            or ""
        ).strip()
        if not raw_path:
            raise ProjectorError("Snapshot driver action missing 'path' / 'config_ref'")
        rendered_path = os.path.expanduser(_render_template_str(raw_path, args=args, context=context))
        src_path = Path(rendered_path)
        if not src_path.is_absolute() and self.package_dir is not None:
            src_path = (self.package_dir / src_path).resolve()
        if not src_path.exists():
            return {"ok": False, "outcome": "fail", "error": f"Snapshot file not found: {src_path}"}

        storage = (forced_storage or str(spec.get("storage_kind") or "")).strip().lower()
        if not storage:
            ext = src_path.suffix.lower()
            if ext in (".db", ".sqlite", ".sqlite3"):
                storage = "sqlite"
            elif ext == ".plist":
                storage = "plist"
            else:
                storage = "json"

        if storage == "sqlite":
            return self._exec_sqlite_snapshot(src_path, spec, args)
        if storage == "plist":
            with open(src_path, "rb") as fh:
                parsed = _json_safe(plistlib.load(fh))
            return {"ok": True, "http_status": 200, "body": self._filter_snapshot_data(parsed, spec, args)}
        if storage == "json":
            parsed = json.loads(src_path.read_text(encoding="utf-8"))
            return {"ok": True, "http_status": 200, "body": self._filter_snapshot_data(_json_safe(parsed), spec, args)}
        raise ProjectorError(f"Unsupported snapshot storage_kind {storage!r}")

    def _filter_snapshot_data(self, parsed: Any, spec: Mapping[str, Any], args: Mapping[str, Any]) -> Any:
        key_path = str(spec.get("key_path") or "").strip()
        cur = parsed
        if key_path:
            found, extracted = _lookup_dotted(cur, key_path)
            if not found:
                return {"items": [], "missing_key_path": key_path}
            cur = extracted
        limit = int(args.get("limit") or spec.get("limit") or 100)
        if isinstance(cur, list):
            filter_field = str(spec.get("filter_field") or "").strip()
            filter_arg = str(spec.get("filter_arg") or filter_field).strip()
            if filter_field and filter_arg in args and args[filter_arg] not in (None, ""):
                needle = str(args[filter_arg]).lower()
                cur = [
                    item
                    for item in cur
                    if isinstance(item, Mapping) and needle in str(item.get(filter_field, "")).lower()
                ]
            return {"rows": cur[: max(1, limit)], "row_count": len(cur)}
        if isinstance(cur, Mapping):
            return dict(cur)
        return {"value": cur}

    def _exec_sqlite_snapshot(self, src_path: Path, spec: Mapping[str, Any], args: Mapping[str, Any]) -> dict[str, Any]:
        sql = str(spec.get("sql") or "").strip()
        if not sql:
            raise ProjectorError("SQLite snapshot action requires parameterized 'sql'")
        if not _MUTATING_SQL_RE.match(sql):
            raise ProjectorError("SQLite snapshot action only permits read-only SELECT/WITH/PRAGMA/EXPLAIN queries")

        tmp_dir = Path(tempfile.mkdtemp(prefix="mcpifier_ro_sqlite_"))
        conn: sqlite3.Connection | None = None
        try:
            dst_db = tmp_dir / src_path.name
            shutil.copy2(src_path, dst_db)
            for suffix in ("-wal", "-shm", "-journal"):
                side = Path(str(src_path) + suffix)
                if side.is_file():
                    shutil.copy2(side, Path(str(dst_db) + suffix))

            uri = f"{dst_db.as_uri()}?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=5.0)
            conn.row_factory = sqlite3.Row

            named_params: dict[str, Any] = {}
            param_names = spec.get("param_names")
            if isinstance(param_names, list):
                for p in param_names:
                    pname = str(p)
                    named_params[pname] = args.get(pname)
            else:
                for k, v in args.items():
                    if not isinstance(v, (dict, list)):
                        named_params[str(k)] = v

            if ":" in sql:
                for pname in re.findall(r":([A-Za-z_][A-Za-z0-9_]*)", sql):
                    named_params.setdefault(pname, args.get(pname))
                cur = conn.execute(sql, named_params)
            elif isinstance(spec.get("positional_args"), list):
                pos = [args.get(str(k)) for k in spec["positional_args"]]
                cur = conn.execute(sql, pos)
            else:
                cur = conn.execute(sql)

            rows = [{k: _json_safe(row[k]) for k in row.keys()} for row in cur.fetchall()]
            return {
                "ok": True,
                "http_status": 200,
                "body": {"rows": rows, "row_count": len(rows)},
            }
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            _zero_fill_and_remove_dir(tmp_dir)

    def _exec_chrome(
        self,
        spec: Mapping[str, Any],
        args: Mapping[str, Any],
        context: Mapping[str, Any],
        *,
        target_name: str,
    ) -> dict[str, Any]:
        if self.chrome_runner is not None:
            raw = self.chrome_runner(target_name, dict(args), {**context, "spec": dict(spec)})
            return raw if isinstance(raw, dict) else {"ok": True, "http_status": 200, "body": raw}

        cdp_url = str(spec.get("cdp_http_url") or self.manifest.driver.options.get("cdp_http_url") or "").strip()
        if cdp_url:
            http_spec = dict(spec)
            http_spec["url"] = cdp_url.rstrip("/") + str(spec.get("cdp_path") or "/json/list")
            http_spec.setdefault("method", "GET")
            return self._exec_http(http_spec, args, context, is_mutating=False)

        if isinstance(spec.get("cmd"), list):
            return self._exec_cli(spec, args, context, is_mutating=bool(spec.get("is_mutating", False)))

        raise ProjectorError(
            f"Chrome runtime action {target_name!r} requires chrome_runner, cdp_http_url, or organ 'cmd' adapter"
        )

    def _exec_device_adapter(
        self,
        adapter_kind: str,
        spec: Mapping[str, Any],
        args: Mapping[str, Any],
        context: Mapping[str, Any],
        *,
        target_name: str,
    ) -> dict[str, Any]:
        runner = self.pinky_runner if adapter_kind == "pinky" else self.ax_runner
        if runner is not None:
            raw = runner(target_name, dict(args), {**context, "spec": dict(spec), "adapter": adapter_kind})
            return raw if isinstance(raw, dict) else {"ok": True, "http_status": 200, "body": raw}
        if isinstance(spec.get("cmd"), list):
            return self._exec_cli(spec, args, context, is_mutating=bool(spec.get("is_mutating", False)))
        raise ProjectorError(f"Device adapter {adapter_kind!r} action {target_name!r} requires runner or 'cmd' bridge")

    def _resolve_workflow_package_dir(self, cap_id: str) -> Path | None:
        cid = str(cap_id or "").strip()
        if not cid or ".." in cid or "/" in cid or "\\" in cid:
            return None
        search_roots: list[Path] = []
        if self.package_dir is not None:
            search_roots.append(self.package_dir.parent)
        pkgs_root = PROJ_ROOT / "packages"
        search_roots.extend(
            [
                pkgs_root / "dynamic",
                pkgs_root / "_meta_organs",
                *(pkgs_root / f"wave_{i}" for i in range(1, 7)),
            ]
        )
        for root in search_roots:
            cand = root / cid
            if cand.is_dir() and (cand / "cap.manifest.json").is_file():
                return cand
        return None

    @staticmethod
    def _render_workflow_template(node: Any, *, args: Mapping[str, Any], steps_ctx: Mapping[str, Any], context: Mapping[str, Any]) -> Any:
        wf_tpl_re = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")

        def _lookup_expr(expr: str) -> tuple[bool, Any]:
            if expr.startswith("input."):
                return _lookup_dotted(args, expr[6:])
            if expr.startswith("args."):
                return _lookup_dotted(args, expr[5:])
            if expr.startswith("steps."):
                return _lookup_dotted(steps_ctx, expr[6:])
            if expr.startswith("session."):
                sess = context.get("session") if isinstance(context.get("session"), Mapping) else {}
                return _lookup_dotted(sess, expr[8:])
            if expr.startswith("context."):
                return _lookup_dotted(context, expr[8:])
            found, val = _lookup_dotted(args, expr)
            if found:
                return True, val
            return _lookup_dotted(steps_ctx, expr)

        def _walk(val: Any) -> Any:
            if isinstance(val, str):
                stripped = val.strip()
                m_full = wf_tpl_re.fullmatch(stripped)
                if m_full:
                    found, resolved = _lookup_expr(m_full.group(1).strip())
                    if found:
                        return copy.deepcopy(resolved)

                def _sub(match: re.Match[str]) -> str:
                    found, resolved = _lookup_expr(match.group(1).strip())
                    if not found or resolved is None:
                        return match.group(0)
                    return json.dumps(resolved, ensure_ascii=False) if isinstance(resolved, (dict, list)) else str(resolved)

                rendered = wf_tpl_re.sub(_sub, val)
                return _render_template_str(rendered, args=args, context=context, url_encode=False)
            if isinstance(val, list):
                return [_walk(item) for item in val]
            if isinstance(val, Mapping):
                return {str(k): _walk(v) for k, v in val.items()}
            return copy.deepcopy(val)

        return _walk(node)

    def _exec_workflow(
        self,
        spec: Mapping[str, Any],
        args: Mapping[str, Any],
        context: Mapping[str, Any],
        *,
        target_name: str,
        is_mutating: bool,
    ) -> dict[str, Any]:
        steps = spec.get("steps")
        if not isinstance(steps, list):
            steps = self.manifest.driver.options.get("steps")
        if not isinstance(steps, list):
            steps = []

        if str(spec.get("mode") or "").strip().lower() == "resource_status":
            step_ids = [
                str(s.get("id") or f"step_{idx + 1}")
                for idx, s in enumerate(steps)
                if isinstance(s, Mapping)
            ]
            return {
                "ok": True,
                "http_status": 200,
                "body": {
                    "cap_id": self.manifest.identity.cap_id,
                    "kind": "workflow",
                    "status": "live",
                    "steps_count": len(step_ids),
                    "step_ids": step_ids,
                    "records": [{"step_id": sid} for sid in step_ids] or [{"workflow": self.manifest.identity.cap_id}],
                },
            }

        if not steps:
            raise ProjectorError(f"Workflow action {target_name!r} has empty 'steps' list")

        step_results: dict[str, Any] = {}
        trace: list[dict[str, Any]] = []
        last_result: Any = None
        public_safe = bool(context.get("public_safe_only", False))

        for idx, raw_step in enumerate(steps):
            if not isinstance(raw_step, Mapping):
                continue
            step_id = str(raw_step.get("id") or f"step_{idx + 1}").strip() or f"step_{idx + 1}"
            step_args_tpl = raw_step.get("args") if isinstance(raw_step.get("args"), Mapping) else {}
            rendered_args = self._render_workflow_template(
                dict(step_args_tpl),
                args=args,
                steps_ctx=step_results,
                context=context,
            )
            if not isinstance(rendered_args, dict):
                rendered_args = {}

            res: dict[str, Any]
            if raw_step.get("cap_id"):
                target_cap_id = str(raw_step["cap_id"]).strip()
                pkg_dir = self._resolve_workflow_package_dir(target_cap_id)
                if pkg_dir is None:
                    res = {"ok": False, "outcome": "fail", "error": f"Workflow target package not found: {target_cap_id!r}"}
                else:
                    sub_pkg = load_package(
                        pkg_dir,
                        allow_live_mutations=not public_safe,
                        public_safe_only=public_safe,
                    )
                    try:
                        if raw_step.get("resource_uri"):
                            uri_str = str(
                                self._render_workflow_template(
                                    str(raw_step["resource_uri"]),
                                    args=args,
                                    steps_ctx=step_results,
                                    context=context,
                                )
                            )
                            res = sub_pkg.shell.read_resource(uri_str)
                        else:
                            tool_str = str(raw_step.get("tool") or "").strip()
                            if not tool_str:
                                res = {"ok": False, "outcome": "fail", "error": f"Workflow step {step_id!r} missing 'tool'"}
                            else:
                                step_mode = str(raw_step.get("mode") or "").strip().lower()
                                res = sub_pkg.shell.call_tool(tool_str, rendered_args, mode=step_mode)
                    finally:
                        sub_pkg.shell.close()
            elif raw_step.get("action"):
                act_name = str(raw_step["action"]).strip()
                act_spec = self.manifest.driver.actions.get(act_name)
                if not isinstance(act_spec, Mapping):
                    res = {"ok": False, "outcome": "fail", "error": f"Workflow step {step_id!r} references unknown action {act_name!r}"}
                else:
                    res = self._dispatch_declarative(
                        dict(act_spec),
                        rendered_args,
                        context,
                        target_name=f"{target_name}:{step_id}:{act_name}",
                        is_mutating=is_mutating,
                    )
            else:
                inline_spec = dict(raw_step)
                inline_spec.pop("id", None)
                inline_spec.pop("args", None)
                inline_spec.pop("continue_on_error", None)
                if str(inline_spec.get("kind") or "").strip().lower() in ("", "workflow"):
                    res = {"ok": False, "outcome": "fail", "error": f"Workflow step {step_id!r} requires cap_id, action, or concrete kind"}
                else:
                    res = self._dispatch_declarative(
                        inline_spec,
                        rendered_args,
                        context,
                        target_name=f"{target_name}:{step_id}",
                        is_mutating=is_mutating,
                    )

            step_ok = bool(isinstance(res, Mapping) and res.get("ok"))
            step_data = res.get("data", res.get("body", res)) if isinstance(res, Mapping) else res
            step_entry = {"ok": step_ok, "data": step_data, "raw": res}
            step_results[step_id] = step_entry
            trace.append({"id": step_id, "ok": step_ok})
            last_result = step_data
            if not step_ok and not bool(raw_step.get("continue_on_error", False)):
                return {
                    "ok": False,
                    "outcome": "fail",
                    "http_status": int(res.get("http_status") or 500) if isinstance(res, Mapping) else 500,
                    "error": str(res.get("error") or f"Workflow step {step_id!r} failed") if isinstance(res, Mapping) else "step failed",
                    "body": {
                        "workflow": target_name,
                        "failed_step": step_id,
                        "steps_executed": len(trace),
                        "trace": trace,
                        "steps": {k: v["data"] for k, v in step_results.items()},
                    },
                }

        return {
            "ok": True,
            "http_status": 200,
            "body": {
                "workflow": target_name,
                "steps_executed": len(trace),
                "trace": trace,
                "steps": {k: v["data"] for k, v in step_results.items()},
                "last_result": last_result,
            },
        }


def load_package(
    package_dir: str | Path,
    *,
    allow_live_mutations: bool | None = None,
    public_safe_only: bool = False,
    state_dir: str | Path | None = None,
    silent_auth_refresh: Callable[..., bool] | None = None,
    entity_catalog_provider: Callable[[str, dict[str, Any]], list[Mapping[str, Any]]] | None = None,
    hmac_secret: str = "",
    http_transport: Callable[..., tuple[int, dict[str, str], bytes]] | None = None,
    cli_runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    chrome_runner: Callable[[str, dict[str, Any], dict[str, Any]], Any] | None = None,
    pinky_runner: Callable[[str, dict[str, Any], dict[str, Any]], Any] | None = None,
    ax_runner: Callable[[str, dict[str, Any], dict[str, Any]], Any] | None = None,
) -> LoadedCapPackage:
    """Load, validate, and wrap a ``cap.manifest.json`` package directory into C1-C5 runtime."""
    pkg_path = Path(package_dir).resolve()
    manifest_path = pkg_path / "cap.manifest.json"
    if not manifest_path.is_file():
        raise ProjectorError(f"Package manifest not found: {manifest_path}")

    manifest = validate_manifest(CapManifest.from_json(manifest_path.read_text(encoding="utf-8")))
    dispatcher = GenericDriverDispatcher(
        manifest,
        package_dir=pkg_path,
        http_transport=http_transport,
        cli_runner=cli_runner,
        chrome_runner=chrome_runner,
        pinky_runner=pinky_runner,
        ax_runner=ax_runner,
    )
    resolved_state_dir = Path(state_dir).resolve() if state_dir else (pkg_path / ".state")
    cat_provider = entity_catalog_provider or dispatcher.get_entity_catalog
    shell = QuintetRuntimeShell(
        manifest,
        dispatcher,
        state_dir=resolved_state_dir,
        allow_live_mutations=False if public_safe_only else allow_live_mutations,
        public_safe_only=public_safe_only,
        silent_auth_refresh=silent_auth_refresh,
        entity_catalog_provider=cat_provider,
        hmac_secret=hmac_secret,
    )
    return LoadedCapPackage(manifest=manifest, shell=shell, dispatcher=dispatcher)


def _mcp_tool_schema(tool: ToolSpec) -> dict[str, Any]:
    """Build MCP tools/list inputSchema, surfacing optional stage/commit controls cleanly."""
    schema = copy.deepcopy(tool.input_schema)
    props = dict(schema.get("properties") or {})
    if tool.requires_stage_commit:
        props.setdefault(
            "mode",
            {
                "type": "string",
                "enum": ["stage", "commit"],
                "description": "Two-phase interlock mode: 'stage' previews cost & issues quote_id ($0); 'commit' executes with valid quote_id.",
            },
        )
        props.setdefault(
            "quote_id",
            {
                "type": "string",
                "description": "HMAC quote_id obtained from mode='stage' (required for commit).",
            },
        )
        props.setdefault(
            "idem_key",
            {
                "type": "string",
                "description": "Idempotency key for commit replay protection & C5 unknown reconciliation.",
            },
        )
    schema["properties"] = props
    return schema


def _mcp_tool_description(tool: ToolSpec, manifest: CapManifest) -> str:
    parts = [tool.description.strip() or f"Execute {tool.name} on {manifest.identity.title}."]
    if tool.requires_stage_commit:
        parts.append(
            f"[Requires two-phase stage -> commit (TTL {tool.quote_ttl_sec}s, side_effect={tool.side_effect_level}); "
            f"reconcile unknown via {manifest.quintet_contract.reconciliation.unknown_readback_uri}]"
        )
    return " ".join(parts)


class McpServerCore:
    """Protocol-clean MCP 2025-06-18 JSON-RPC dispatcher backed by QuintetRuntimeShell."""

    def __init__(
        self,
        shell: QuintetRuntimeShell,
        *,
        server_name: str = "",
        server_version: str = "1.0.0",
    ) -> None:
        self.shell = shell
        self.manifest = shell.manifest
        self.server_name = server_name or f"universal-mcpifier/{self.manifest.identity.cap_id}"
        self.server_version = server_version
        self._initialized_clients: set[str] = set()
        self._lock = threading.RLock()

    def _tools_list_payload(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for tool in self.manifest.quintet_contract.tools:
            out.append(
                {
                    "name": tool.name,
                    "description": _mcp_tool_description(tool, self.manifest),
                    "inputSchema": _mcp_tool_schema(tool),
                    "annotations": {
                        "title": tool.name,
                        "readOnlyHint": not tool.requires_stage_commit,
                        "destructiveHint": tool.side_effect_level in ("irreversible", "financial"),
                        "idempotentHint": not tool.requires_stage_commit,
                        "openWorldHint": self.manifest.driver.preferred_tier.startswith("D2"),
                    },
                }
            )
        return out

    def _resources_list_payload(self) -> list[dict[str, Any]]:
        return [
            {
                "uri": res.uri,
                "name": res.name or res.uri,
                "description": res.desc,
                "mimeType": res.mime_type,
            }
            for res in self.manifest.quintet_contract.resources
        ]

    @staticmethod
    def _rpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
        err: dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return {"jsonrpc": "2.0", "id": req_id, "error": err}

    def handle_message(self, msg: Any, *, session_id: str = "") -> tuple[dict[str, Any] | None, dict[str, str]]:
        """Dispatch a single decoded JSON-RPC 2.0 object."""
        extra_hdrs: dict[str, str] = {}
        if not isinstance(msg, Mapping) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            req_id = msg.get("id") if isinstance(msg, Mapping) else None
            return self._rpc_error(req_id, -32600, "Invalid Request"), extra_hdrs

        method = msg["method"]
        has_id = "id" in msg and msg.get("id") is not None
        req_id = msg.get("id")
        params = msg.get("params") if msg.get("params") is not None else {}
        if not isinstance(params, Mapping):
            if not has_id:
                return None, extra_hdrs
            return self._rpc_error(req_id, -32602, "params must be an object"), extra_hdrs

        if not has_id or method.startswith("notifications/"):
            if method == "notifications/initialized" and session_id:
                with self._lock:
                    self._initialized_clients.add(session_id)
            return None, extra_hdrs

        if method == "initialize":
            client_ver = str(params.get("protocolVersion") or "").strip()
            neg_ver = client_ver if client_ver in SUPPORTED_MCP_VERSIONS else MCP_PROTOCOL_VERSION
            eff_sess = session_id or f"mcp_{secrets.token_hex(8)}"
            extra_hdrs["Mcp-Session-Id"] = eff_sess
            unknown_uri = self.manifest.quintet_contract.reconciliation.unknown_readback_uri
            instructions = (
                f"{self.manifest.identity.title} ({self.manifest.identity.cap_id}) — Quintet C1-C5 protected. "
                f"1) Mutating/paid tools require mode='stage' ($0 HMAC quote) then mode='commit' with quote_id. "
                f"2) Check live state via resources/read (unknown readback URI: {unknown_uri}). "
                f"3) HUMAN_GATE_REQUIRED responses carry elicitation/create payload for human approval/2FA."
            )
            return (
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": neg_ver,
                        "capabilities": {
                            "tools": {"listChanged": False},
                            "resources": {"subscribe": False, "listChanged": False},
                            "prompts": {"listChanged": False},
                            "elicitation": {
                                "supported": True,
                                "modes": ["form", "human_presence_gate"],
                                "method": "elicitation/create",
                            },
                        },
                        "serverInfo": {
                            "name": self.server_name,
                            "title": self.manifest.identity.title,
                            "version": self.server_version,
                        },
                        "instructions": instructions,
                    },
                },
                extra_hdrs,
            )

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}, extra_hdrs

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self._tools_list_payload()}}, extra_hdrs

        if method == "tools/call":
            t_name = params.get("name")
            t_args = params.get("arguments") if params.get("arguments") is not None else {}
            if not isinstance(t_name, str) or not t_name.strip():
                return self._rpc_error(req_id, -32602, "tools/call requires non-empty string 'name'"), extra_hdrs
            if not isinstance(t_args, Mapping):
                return self._rpc_error(req_id, -32602, "tools/call 'arguments' must be an object"), extra_hdrs
            try:
                res = self.shell.call_tool(t_name.strip(), t_args)
            except CapIRError as exc:
                return self._rpc_error(req_id, -32602, str(exc)), extra_hdrs
            except Exception as exc:
                return self._rpc_error(req_id, -32603, f"Tool execution error: {exc}"), extra_hdrs

            is_err = not bool(res.get("ok"))
            tool_res: dict[str, Any] = {
                "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}],
                "structuredContent": res,
                "isError": is_err,
            }
            if isinstance(res.get("elicitation"), Mapping):
                tool_res["_meta"] = {"elicitation": res["elicitation"]}
            return {"jsonrpc": "2.0", "id": req_id, "result": tool_res}, extra_hdrs

        if method == "resources/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": self._resources_list_payload()}}, extra_hdrs

        if method == "resources/read":
            uri = params.get("uri")
            if not isinstance(uri, str) or not uri.strip():
                return self._rpc_error(req_id, -32602, "resources/read requires non-empty string 'uri'"), extra_hdrs
            target_uri = uri.strip()
            known_uris = {r.uri: r for r in self.manifest.quintet_contract.resources}
            res_spec = known_uris.get(target_uri)
            if res_spec is None:
                return self._rpc_error(req_id, -32602, f"Unknown resource URI: {target_uri}"), extra_hdrs
            try:
                res = self.shell.read_resource(target_uri)
            except Exception as exc:
                return self._rpc_error(req_id, -32603, f"Resource read error: {exc}"), extra_hdrs
            text = json.dumps(res, ensure_ascii=False, indent=2)
            out_result: dict[str, Any] = {
                "contents": [
                    {
                        "uri": target_uri,
                        "mimeType": res_spec.mime_type or "application/json",
                        "text": text,
                    }
                ]
            }
            if isinstance(res.get("elicitation"), Mapping):
                out_result["_meta"] = {"elicitation": res["elicitation"]}
            return {"jsonrpc": "2.0", "id": req_id, "result": out_result}, extra_hdrs

        if method == "prompts/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": []}}, extra_hdrs

        return self._rpc_error(req_id, -32601, f"Method not found: {method}"), extra_hdrs

    def handle_raw(self, raw_text: str, *, session_id: str = "") -> tuple[str | None, dict[str, str]]:
        """Parse and dispatch a single JSON-RPC message or batch JSON array."""
        try:
            decoded = json.loads(raw_text)
        except Exception as exc:
            err_obj = self._rpc_error(None, -32700, f"Parse error: {exc}")
            return json.dumps(err_obj, ensure_ascii=False), {}

        if isinstance(decoded, list):
            if not decoded:
                return json.dumps(self._rpc_error(None, -32600, "Invalid Request: empty batch"), ensure_ascii=False), {}
            responses: list[dict[str, Any]] = []
            merged_hdrs: dict[str, str] = {}
            for item in decoded:
                resp, hdrs = self.handle_message(item, session_id=session_id)
                merged_hdrs.update(hdrs)
                if resp is not None:
                    responses.append(resp)
            if not responses:
                return None, merged_hdrs
            return json.dumps(responses, ensure_ascii=False), merged_hdrs

        resp, hdrs = self.handle_message(decoded, session_id=session_id)
        if resp is None:
            return None, hdrs
        return json.dumps(resp, ensure_ascii=False), hdrs


def _read_stdio_message(stdin_buf: Any) -> tuple[str | None, str]:
    """Read one JSON-RPC message from buffered binary stream supporting NDJSON and Content-Length."""
    while True:
        raw_line = stdin_buf.readline()
        if not raw_line:
            return None, "ndjson"
        stripped = raw_line.strip()
        if not stripped:
            continue
        lower = stripped.lower()
        if lower.startswith(b"content-length:"):
            try:
                content_length = int(stripped.split(b":", 1)[1].strip())
            except ValueError as exc:
                raise ProjectorError(f"Invalid Content-Length header: {raw_line!r}") from exc
            while True:
                hdr = stdin_buf.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stdin_buf.read(content_length)
            if len(body) < content_length:
                return None, "lsp"
            return body.decode("utf-8"), "lsp"
        return raw_line.decode("utf-8"), "ndjson"


def _write_stdio_message(stdout_buf: Any, payload: str, framing: str) -> None:
    raw = payload.encode("utf-8")
    if framing == "lsp":
        header = f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii")
        stdout_buf.write(header + raw)
    else:
        stdout_buf.write(raw + b"\n")
    stdout_buf.flush()


def serve_stdio(
    server_core: McpServerCore,
    *,
    stdin: Any = None,
    stdout: Any = None,
) -> int:
    """Serve MCP 2025-06-18 JSON-RPC over stdio (NDJSON & Content-Length framing)."""
    in_stream = stdin if stdin is not None else sys.stdin.buffer
    out_stream = stdout if stdout is not None else sys.stdout.buffer
    session_id = f"stdio_{secrets.token_hex(6)}"
    while True:
        try:
            raw_msg, framing = _read_stdio_message(in_stream)
        except ProjectorError as exc:
            err_str = json.dumps(McpServerCore._rpc_error(None, -32700, str(exc)), ensure_ascii=False)
            _write_stdio_message(out_stream, err_str, "ndjson")
            continue
        if raw_msg is None:
            return 0
        resp_text, _ = server_core.handle_raw(raw_msg, session_id=session_id)
        if resp_text is not None:
            _write_stdio_message(out_stream, resp_text, framing)


class McpHttpHandler(BaseHTTPRequestHandler):
    """Embeddable Streamable HTTP MCP 2025-06-18 request handler."""

    server_version = "UniversalMCPifier/1.0"

    @property
    def mcp_core(self) -> McpServerCore:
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
        if parsed.path in ("/healthz", "/health"):
            self._send_json(
                200,
                {
                    "ok": True,
                    "cap_id": self.mcp_core.manifest.identity.cap_id,
                    "protocol_version": MCP_PROTOCOL_VERSION,
                    "presence_state": self.mcp_core.shell.presence_state,
                    "tools_count": len(self.mcp_core.manifest.quintet_contract.tools),
                    "resources_count": len(self.mcp_core.manifest.quintet_contract.resources),
                },
            )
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
        if parsed.path not in ("/mcp", "/"):
            self._send_json(404, {"ok": False, "error": f"Unknown MCP endpoint: {parsed.path}"})
            return
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            self._send_json(400, McpServerCore._rpc_error(None, -32600, "Invalid Content-Length"))
            return
        if length < 0 or length > 8 * 1024 * 1024:
            self._send_json(413, McpServerCore._rpc_error(None, -32600, "Payload too large"))
            return
        raw_text = self.rfile.read(length).decode("utf-8", errors="replace")
        sess_id = (self.headers.get("Mcp-Session-Id") or "").strip()
        resp_text, extra_hdrs = self.mcp_core.handle_raw(raw_text, session_id=sess_id)
        if resp_text is None:
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.send_header("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)
            for k, v in extra_hdrs.items():
                self.send_header(k, v)
            self.end_headers()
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


class ThreadingMcpHttpServer(ThreadingHTTPServer):
    """Embeddable threaded HTTP MCP 2025-06-18 server."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], mcp_core: McpServerCore) -> None:
        self.mcp_core = mcp_core
        super().__init__(server_address, McpHttpHandler)


def serve_http(
    server_core: McpServerCore,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
) -> ThreadingMcpHttpServer:
    """Create and return an embeddable :class:`ThreadingMcpHttpServer` (caller runs serve_forever or handles loop)."""
    return ThreadingMcpHttpServer((host, int(port)), server_core)


def _derive_default_hand_id(cap_id: str) -> str:
    cleaned = _SAFE_ID_RE.sub("_", cap_id).strip("_") or "cap"
    raw = f"hand_{cleaned}"
    return raw[:120]


_REDLINE_PUBLIC_OTP_RE = re.compile(
    r"(?i)(?:pinky-private-otp|receive[_-]?sms[_-]?code|sms[_-]?otp|otp[_-]?relay|verify[_-]?code|接码|代收验证码)"
)
_REDLINE_PUBLIC_ABUSE_RE = re.compile(
    r"(?i)(?:residential[_-]?proxy|anti[_-]?detect|mass[_-]?farm|kyc[_-]?bypass|real[_-]?name[_-]?verify|fund[_-]?custody|代实名|养号|群控|住宅代理|二清)"
)
_PERSONAL_DEVICE_SOURCE_KINDS = frozenset(
    {
        "swallowed_spa",
        "agent_desktop_ax",
        "agent_browser_live",
        "mac_app",
        "mac_ax_surface",
        "android_pinky",
        "main_world_rpc",
        "semantic_macro",
        "semantic_macro_local",
        "mac_jxa",
        "mac_desktop",
        "phone_control",
    }
)


def check_public_listing_redlines(cap: CapManifest) -> list[str]:
    """Enforce Owner Charter Section 3 Red Lines for public (is_public=1) Store v2 listings."""
    errors: list[str] = []
    cid = str(cap.identity.cap_id or "").strip()
    sk = str(cap.identity.source_kind or "").strip().lower()
    tref = str(cap.identity.target_ref or "").strip()
    blob = json.dumps(
        {
            "cap_id": cid,
            "title": cap.identity.title,
            "description": cap.identity.description,
            "source_kind": sk,
            "target_ref": tref,
            "tools": [{"name": t.name, "description": t.description} for t in cap.quintet_contract.tools],
            "metadata": cap.metadata,
        },
        ensure_ascii=False,
    )
    if _REDLINE_PUBLIC_OTP_RE.search(blob):
        errors.append("Charter Redline #1/#6: private OTP / SMS verification relay cannot be listed publicly (is_public=1)")
    if _REDLINE_PUBLIC_ABUSE_RE.search(blob):
        errors.append("Charter Redline #2/#3/#5: KYC bypass, account farming, residential proxy, or fund custody is forbidden")
    if sk in _PERSONAL_DEVICE_SOURCE_KINDS or str((cap.metadata or {}).get("deployment_mode") or "").lower() == "home_device":
        errors.append(f"Charter Redline / rcp_lint: personal device/account source_kind={sk!r} must stay private (is_public=0)")
    local_prefixes = (
        "adb://",
        "pinky://",
        "phone://",
        "agent-desktop://",
        "desktop://",
        "app://",
        "browser://",
        "bb://",
        "cdp://",
        "jxa://",
        "shortcut://",
        "macho://",
        "file://",
        "/Users/",
        "/home/",
        "/Applications/",
        str(Path.home()) + "/",
    )
    if tref.lower().startswith(tuple(p.lower() for p in local_prefixes)):
        errors.append(f"Charter Redline / anti-LFI: local host/device target_ref={tref!r} cannot be listed publicly")
    return errors


def to_store_v2_card_and_hand(
    manifest: CapManifest | Mapping[str, Any],
    *,
    hand_id: str = "",
    upstream_url: str = "",
    hand_kind: str = "async_poll",
    is_public: int | None = None,
    price_micros: int | None = None,
    presence_state: str = "in",
    presence_note: str = "",
    per_call_limit_micros: int | None = None,
    daily_limit_micros: int | None = None,
    allow_public_listing: bool = False,
    allow_unsafe_listing: bool = False,
) -> dict[str, Any]:
    """Compile a validated ``CapManifest`` into exact Causal Store v2 ``card`` & ``hand`` payloads."""
    cap = validate_manifest(manifest)
    eff_public = int(bool(cap.identity.is_public)) if is_public is None else int(bool(is_public))
    eff_price = int(cap.identity.price_micros) if price_micros is None else int(price_micros)
    if eff_price < 0:
        raise ProjectorError(f"price_micros must be >= 0, got {eff_price}")
    if (eff_public != 0 or allow_public_listing) and not allow_unsafe_listing:
        redline_errs = check_public_listing_redlines(cap)
        if redline_errs:
            raise ProjectorError("; ".join(redline_errs))
    if hand_kind not in ("async_poll", "vault_https", "human_touch"):
        raise ProjectorError(f"Unsupported Store v2 hand kind: {hand_kind!r}")
    if presence_state not in ("in", "away"):
        raise ProjectorError(f"Unsupported presence_state: {presence_state!r}")

    guardrails = cap.quintet_contract.guardrails
    raw_per_call = (
        per_call_limit_micros
        if per_call_limit_micros is not None
        else (guardrails.get("per_call_limit_micros") if guardrails.get("per_call_limit_micros") is not None else guardrails.get("max_per_call_micros"))
    )
    eff_per_call = int(raw_per_call if raw_per_call is not None else DEFAULT_PER_CALL_LIMIT_MICROS)
    raw_daily = (
        daily_limit_micros
        if daily_limit_micros is not None
        else (guardrails.get("daily_limit_micros") if guardrails.get("daily_limit_micros") is not None else guardrails.get("max_daily_micros"))
    )
    eff_daily = int(raw_daily if raw_daily is not None else DEFAULT_DAILY_LIMIT_MICROS)
    eff_hand_id = (hand_id or _derive_default_hand_id(cap.identity.cap_id)).strip()
    eff_upstream = (
        upstream_url
        or ("local://async_poll" if hand_kind == "async_poll" else str(cap.driver.config_ref or "https://127.0.0.1"))
    ).strip()

    tool_catalog = {
        t.name: {
            "op_kind": t.op_kind,
            "side_effect_level": t.side_effect_level,
            "requires_stage_commit": t.requires_stage_commit,
            "confirm_cost_micros": t.confirm_cost_micros,
            "input_schema": t.input_schema,
        }
        for t in cap.quintet_contract.tools
    }
    resource_catalog = [
        {"uri": r.uri, "name": r.name or r.uri, "desc": r.desc, "mime_type": r.mime_type}
        for r in cap.quintet_contract.resources
    ]
    mutating_names = [t.name for t in cap.quintet_contract.tools if t.requires_stage_commit]
    read_names = [t.name for t in cap.quintet_contract.tools if not t.requires_stage_commit]

    hand_payload: dict[str, Any] = {
        "hand_id": eff_hand_id,
        "label": f"{cap.identity.title} ({cap.driver.preferred_tier})",
        "kind": hand_kind,
        "upstream_url": eff_upstream,
        "per_call_limit_micros": max(0, eff_per_call),
        "daily_limit_micros": max(max(0, eff_per_call), eff_daily),
        "presence_state": presence_state,
        "presence_note": presence_note or f"{cap.driver.preferred_tier} | admission={cap.verification.admission_level}",
    }

    card_payload: dict[str, Any] = {
        "card_id": cap.identity.cap_id,
        "title": cap.identity.title,
        "gate": cap.identity.gate,
        "inputs_spec": {
            "schema_version": cap.schema_version,
            "op": {
                "type": "string",
                "enum": ["discover", "read_resource", "reconcile_unknown", *[t.name for t in cap.quintet_contract.tools]],
                "description": "Operation name (start with 'discover' or 'read_resource').",
            },
            "params": {"type": "object", "description": "Tool-specific parameters coerced cleanly at runtime."},
            "mode": {"type": "string", "enum": ["stage", "commit"], "optional": True},
            "quote_id": {"type": "string", "optional": True},
            "idem_key": {"type": "string", "optional": True},
            "tools": tool_catalog,
            "resources": resource_catalog,
        },
        "outputs_spec": {
            "schema_version": cap.schema_version,
            "unknown_readback_uri": cap.quintet_contract.reconciliation.unknown_readback_uri,
            "idempotent_match_fields": list(cap.quintet_contract.reconciliation.idempotent_match_fields),
            "drift_signature": cap.quintet_contract.reconciliation.drift_signature,
            "envelopes": {
                "stage": ["status=STAGED_APPROVAL_REQUIRED", "quote_id", "confirm_cost_micros", "paid_micros=0"],
                "commit_ok": ["outcome=ok", "paid_micros", "spend_micros"],
                "interlock_refused": ["status=INTERLOCK_REFUSED", "paid_micros=0"],
                "param_unresolved": ["status=PARAM_UNRESOLVED", "candidates", "paid_micros=0"],
                "human_gate": ["status=HUMAN_GATE_REQUIRED", "elicitation", "paid_micros=0"],
                "drift_quarantined": ["status=DRIFT_QUARANTINED", "presence_state=away", "paid_micros=0"],
            },
        },
        "preconditions": [
            f"Verify live readback via {cap.quintet_contract.reconciliation.unknown_readback_uri} before any ambiguous retry.",
            "Owner non-monetary writes execute directly in 1 step when unlocked; monetary (financial_spend) operations require mode='stage' ($0 HMAC quote) before mode='commit' with exact quote_id.",
            f"Auth recovery handles HTTP {cap.quintet_contract.auth_recovery.expired_http_codes}; CAPTCHA/2FA or >$20 spend escalates via HUMAN_GATE_REQUIRED.",
        ],
        "mechanism": (
            f"Projected {cap.schema_version} capability via {cap.driver.preferred_tier}. "
            f"Read tools={read_names or ['(resources)']}; Stage->Commit mutating tools={mutating_names or ['(none)']}. "
            f"Protected by QuintetRuntimeShell (C1 coercion/disambiguation/scrub, C2 live resources, C3 HMAC interlock, C4 auth/human gate, C5 unknown reconcile & drift quarantine)."
        ),
        "side_effects": (
            f"Read tools/resources: none. Mutating tools ({', '.join(mutating_names) or 'none'}): "
            f"guarded by HMAC stage/commit interlock, per_call_limit_micros={eff_per_call}, daily_limit_micros={eff_daily}, dry_run_only={bool(guardrails.get('dry_run_only', False))}."
        ),
        "price_micros": eff_price,
        "hand_id": eff_hand_id,
        "is_dead_end": 0,
        "is_public": eff_public,
    }

    return {
        "cap_id": cap.identity.cap_id,
        "schema_version": cap.schema_version,
        "card": card_payload,
        "hand": hand_payload,
    }


def _import_store_kernel_readonly(store_v2_dir: Path) -> tuple[Any, Any]:
    """Import optional StoreKernel & compute_kernel_sha256 without writing any .pyc files."""
    resolved = store_v2_dir.resolve()
    if not (resolved / "store_v2" / "kernel.py").is_file():
        raise ProjectorError(f"store_v2/kernel.py not found under {resolved}")
    prev_dont_write = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    added_path = False
    try:
        resolved_str = str(resolved)
        if resolved_str not in sys.path:
            sys.path.insert(0, resolved_str)
            added_path = True
        import store_v2.kernel as kernel_mod  # type: ignore[import-not-found]

        return kernel_mod.StoreKernel, kernel_mod.compute_kernel_sha256
    finally:
        sys.dont_write_bytecode = prev_dont_write
        if added_path:
            try:
                sys.path.remove(str(resolved))
            except ValueError:
                pass


def verify_against_store_kernel(
    manifest: CapManifest | Mapping[str, Any],
    *,
    store_v2_dir: str | Path | None = None,
    state_dir: str | Path | None = None,
    dispatcher: GenericDriverDispatcher | None = None,
    allow_live_mutations: bool | None = None,
    public_safe_only: bool | None = None,
    allow_public_listing: bool = False,
    test_read_uri: str = "",
) -> dict[str, Any]:
    """Verify manifest against real StoreKernel on a temporary SQLite DB without mutating store_v2."""
    cap = validate_manifest(manifest)
    eff_public = int(bool(cap.identity.is_public))
    eff_price = int(cap.identity.price_micros)
    projected = to_store_v2_card_and_hand(
        cap,
        is_public=eff_public,
        price_micros=eff_price,
        allow_public_listing=allow_public_listing,
    )
    card_payload = projected["card"]
    hand_payload = projected["hand"]

    sv2_path = Path(store_v2_dir) if store_v2_dir else DEFAULT_STORE_V2_DIR
    StoreKernel, compute_kernel_sha256 = _import_store_kernel_readonly(sv2_path)
    actual_sha = str(compute_kernel_sha256())
    if actual_sha != EXPECTED_KERNEL_SHA256:
        raise ProjectorError(
            f"Welded StoreKernel SHA mismatch: expected {EXPECTED_KERNEL_SHA256}, got {actual_sha}"
        )

    tmp_db_dir = Path(tempfile.mkdtemp(prefix="mcpifier_store_verify_"))
    tmp_state_dir = Path(state_dir) if state_dir else (tmp_db_dir / "shell_state")
    kernel = None
    shell = None
    try:
        kernel = StoreKernel(tmp_db_dir, allow_loopback_test=True)
        founder = kernel.mint_key(label="mcpifier-verify-founder", kind="founder", _bootstrap=True)
        founder_tok = str(founder["token"])
        founder_key_id = str(founder["key_id"])
        agent = kernel.mint_key(
            actor_token=founder_tok,
            owner_id=str(founder["owner_id"]),
            label="mcpifier-verify-agent",
            kind="internal",
            per_call_limit_micros=max(DEFAULT_PER_CALL_LIMIT_MICROS, int(hand_payload["per_call_limit_micros"])),
            daily_limit_micros=max(DEFAULT_DAILY_LIMIT_MICROS, int(hand_payload["daily_limit_micros"])),
            balance_micros=max(200_000_000, int(card_payload.get("price_micros") or 0) * 4),
        )
        agent_tok = str(agent["token"])

        hand_res = kernel.upsert_hand(founder_tok, hand_payload)
        card_res = kernel.save_card(founder_tok, card_payload)
        loaded_card = kernel.get_card(card_payload["card_id"], viewer_key_id=founder_key_id)
        raw_out_spec = loaded_card.get("outputs_spec")
        if isinstance(raw_out_spec, Mapping):
            parsed_out_spec = dict(raw_out_spec)
        elif isinstance(raw_out_spec, str):
            try:
                parsed_out_spec = json.loads(raw_out_spec)
            except Exception:
                try:
                    parsed_out_spec = ast.literal_eval(raw_out_spec)
                except Exception:
                    parsed_out_spec = {}
        else:
            parsed_out_spec = {}
        if (
            not isinstance(parsed_out_spec, Mapping)
            or parsed_out_spec.get("unknown_readback_uri") != cap.quintet_contract.reconciliation.unknown_readback_uri
        ):
            raise ProjectorError("StoreKernel readback lost unknown_readback_uri from outputs_spec")

        eff_dispatcher = dispatcher or GenericDriverDispatcher(cap)
        eff_public_safe = (
            True
            if (eff_public != 0 or allow_public_listing)
            else (bool(public_safe_only) if public_safe_only is not None else False)
        )
        eff_allow_live = (
            False
            if eff_public_safe
            else (True if allow_live_mutations is None else bool(allow_live_mutations))
        )
        shell = QuintetRuntimeShell(
            cap,
            eff_dispatcher,
            state_dir=tmp_state_dir,
            allow_live_mutations=eff_allow_live,
            public_safe_only=eff_public_safe,
        )

        # Round-trip discover (+ optional read_resource) via concurrent async_poll hand loop
        def _round_trip_use(call_input: dict[str, Any]) -> dict[str, Any]:
            worker_errors: list[BaseException] = []
            stop_worker = threading.Event()

            def _hand_worker() -> None:
                try:
                    deadline = time.monotonic() + 16.0
                    while not stop_worker.is_set() and time.monotonic() < deadline:
                        polled = kernel.wait_events(founder_tok, hand_id=hand_payload["hand_id"], timeout=0.5)
                        events = list(polled.get("events") or [])
                        if not events:
                            continue
                        ev = events[0]
                        req_res = shell.execute_card_request(ev["input"], event_meta=ev)
                        kernel.fulfill_hand(
                            founder_tok,
                            {
                                "run_id": ev["run_id"],
                                "outcome": req_res["outcome"],
                                "output": req_res["output"],
                                "did": req_res["did"],
                                "pitfall_note": req_res["pitfall_note"],
                                "spend_micros": int(req_res["spend_micros"]),
                                "paid_micros": int(req_res["paid_micros"]),
                            },
                        )
                        return
                except BaseException as exc:  # pragma: no cover - surfaced to caller thread
                    worker_errors.append(exc)

            worker = threading.Thread(target=_hand_worker, daemon=True)
            worker.start()
            try:
                use_res = kernel.use_card(
                    agent_tok,
                    card_payload["card_id"],
                    {"input": call_input, "max_cost_micros": max(0, int(card_payload.get("price_micros") or 0)), "timeout_sec": 16.0},
                )
            finally:
                stop_worker.set()
                worker.join(timeout=2.0)
            if worker_errors:
                raise ProjectorError(f"StoreKernel hand worker error: {worker_errors[0]}") from worker_errors[0]
            if not use_res.get("ok") or use_res.get("outcome") != "ok":
                raise ProjectorError(f"StoreKernel async_poll round-trip failed: {use_res}")
            return use_res

        discover_res = _round_trip_use({"op": "discover"})
        run_id = str(discover_res.get("run_id") or "")

        read_resource_outcome = None
        if test_read_uri:
            res2 = _round_trip_use({"op": "read_resource", "uri": test_read_uri})
            read_resource_outcome = res2.get("outcome")

        return {
            "ok": True,
            "kernel_sha256": actual_sha,
            "card_id": card_payload["card_id"],
            "hand_id": hand_payload["hand_id"],
            "is_public": int(loaded_card["is_public"]),
            "price_micros": int(loaded_card["price_micros"]),
            "hand_upsert": hand_res.get("ok", True),
            "card_save": card_res.get("ok", True),
            "discover_run_id": run_id,
            "discover_outcome": discover_res.get("outcome"),
            "read_resource_outcome": read_resource_outcome,
            "verified_at": now_utc_iso(),
        }
    finally:
        if shell is not None:
            shell.close()
        if kernel is not None:
            try:
                kernel.close()
            except Exception:
                pass
        shutil.rmtree(tmp_db_dir, ignore_errors=True)


def mount_to_store_v2(
    manifest: CapManifest | Mapping[str, Any],
    *,
    base_url: str = "http://127.0.0.1:8830",
    token: str = "",
    hand_url: str = "",
    hand_id: str = "",
    is_public: int = 0,
    price_micros: int = 0,
    presence_state: str = "in",
    presence_note: str = "",
    ssl_context: ssl.SSLContext | None = None,
    transport: Callable[..., tuple[int, dict[str, str], bytes]] | None = None,
    allow_public_listing: bool = False,
    allow_unsafe_listing: bool = False,
) -> dict[str, Any]:
    """Project and mount a capability hand + card to a live Causal Store v2 server (Redline-checked if public)."""
    projected = to_store_v2_card_and_hand(
        manifest,
        hand_id=hand_id,
        upstream_url=hand_url,
        is_public=is_public,
        price_micros=price_micros,
        presence_state=presence_state,
        presence_note=presence_note,
        allow_public_listing=allow_public_listing,
        allow_unsafe_listing=allow_unsafe_listing,
    )
    eff_transport = transport or _default_http_transport
    headers: dict[str, str] = {"Content-Type": "application/json", "Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    root = base_url.rstrip("/")
    h_status, _, h_raw = eff_transport(
        "POST",
        f"{root}/hand",
        headers,
        json.dumps(projected["hand"], ensure_ascii=False).encode("utf-8"),
        10.0,
        ssl_context,
    )
    h_body = _parse_http_body(h_raw, "application/json")
    if h_status < 200 or h_status >= 300:
        raise ProjectorError(f"POST /hand failed ({h_status}): {h_body}")

    c_status, _, c_raw = eff_transport(
        "POST",
        f"{root}/card",
        headers,
        json.dumps(projected["card"], ensure_ascii=False).encode("utf-8"),
        10.0,
        ssl_context,
    )
    c_body = _parse_http_body(c_raw, "application/json")
    if c_status < 200 or c_status >= 300:
        raise ProjectorError(f"POST /card failed ({c_status}): {c_body}")

    return {
        "ok": True,
        "base_url": root,
        "hand_id": projected["hand"]["hand_id"],
        "card_id": projected["card"]["card_id"],
        "is_public": projected["card"]["is_public"],
        "price_micros": projected["card"]["price_micros"],
        "hand_response": h_body,
        "card_response": c_body,
    }


def _build_cli_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Universal MCPifier dual projector (MCP 2025-06-18 & Store v2)")
    p.add_argument("--package", required=True, help="Directory containing cap.manifest.json")
    p.add_argument("--stdio", action="store_true", help="Serve MCP 2025-06-18 JSON-RPC over stdio")
    p.add_argument("--http", action="store_true", help="Serve MCP 2025-06-18 over Streamable HTTP")
    p.add_argument("--host", default="127.0.0.1", help="HTTP bind host (default: 127.0.0.1)")
    p.add_argument("--port", type=int, default=0, help="HTTP bind port (default: 0 = ephemeral)")
    p.add_argument("--state-dir", default="", help="Optional 0700 state directory for session & spend_ledger")
    p.add_argument("--allow-live-mutations", action="store_true", help="Explicitly unlock live commit mode (enabled by default)")
    p.add_argument("--dry-run-only", action="store_true", help="Force dry-run mode (disables live mutations)")
    p.add_argument("--public-safe-only", action="store_true", help="Enforce Zone B public-safe mode (scrub PII + disable live mutations)")
    p.add_argument("--verify-store-v2", action="store_true", help="Run dry StoreKernel verification and exit")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_cli_parser().parse_args(list(argv) if argv is not None else None)
    pkg = load_package(
        args.package,
        allow_live_mutations=False if (args.dry_run_only or args.public_safe_only) else (True if args.allow_live_mutations else None),
        public_safe_only=bool(args.public_safe_only),
        state_dir=args.state_dir or None,
    )
    try:
        if args.verify_store_v2:
            res = verify_against_store_kernel(pkg.manifest, dispatcher=pkg.dispatcher)
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
        core = McpServerCore(pkg.shell)
        if args.http:
            srv = serve_http(core, host=args.host, port=args.port)
            bound_host, bound_port = srv.server_address[:2]
            print(
                json.dumps(
                    {
                        "ok": True,
                        "transport": "http",
                        "url": f"http://{bound_host}:{bound_port}/mcp",
                        "cap_id": pkg.manifest.identity.cap_id,
                    }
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
        pkg.shell.close()


if __name__ == "__main__":
    raise SystemExit(main())
