"""Target triage classifier (<500ms S1-S10), pluggable OrganRegistry, compiler, and CLI.

Zero third-party dependencies: Python 3.12+ standard library only.
Zero hardcoded target fixtures: compiles capabilities dynamically from live target
metadata, schemas, ASTs, HAR traces, SQLite schemas, or discovered plugins in ``../organs/``.
"""

from __future__ import annotations

import argparse
import ast
import copy
import hashlib
import importlib.util
import json
import os
import plistlib
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .cap_ir import (
    AuthRecoverySpec,
    CapIRError,
    CapManifest,
    DriverSpec,
    IdentitySpec,
    ManifestValidationError,
    QuintetContract,
    ReconciliationSpec,
    ResourceSpec,
    ToolSpec,
    VerificationSpec,
    now_utc_iso,
    validate_manifest,
)
from .mcp_projector import (
    McpServerCore,
    ProjectorError,
    _sanitized_child_env,
    load_package,
    serve_http,
    serve_stdio,
    verify_against_store_kernel,
)

DEFAULT_ORGANS_DIR = Path(__file__).resolve().parent.parent / "organs"
_SAFE_SLUG_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_HELP_FLAG_RE = re.compile(r"(?:^|\s)(--[a-zA-Z][a-zA-Z0-9_-]{1,40})(?:[=\s]+<([^>\s]+)>|[=\s]+([A-Z][A-Z0-9_-]{1,24}))?")
_HELP_SUBCMD_RE = re.compile(r"^\s{2,6}([a-zA-Z][a-zA-Z0-9:_-]{1,32})\s{2,}(.+)$")
_MUTATING_VERB_RE = re.compile(
    r"(?:^|[._:-])(create|add|new|put|post|patch|delete|del|rm|remove|update|set|write|send|pay|buy|order|book|submit|exec|apply|mint|transfer|launch|start|stop|kill)(?:$|[._:-])",
    re.IGNORECASE,
)
_MACHO_MAGIC_BYTES: frozenset[bytes] = frozenset(
    {
        b"\xfe\xed\xfa\xcf",  # 0xFEEDFACF (Mach-O 64-bit BE)
        b"\xcf\xfa\xed\xfe",  # 0xFEEDFACF (Mach-O 64-bit LE on disk)
        b"\xfe\xed\xfa\xce",  # 0xFEEDFACE (Mach-O 32-bit BE)
        b"\xce\xfa\xed\xfe",  # 0xCEFAEDFE (Mach-O 32-bit LE)
        b"\xca\xfe\xba\xbe",  # 0xCAFEBABE (Universal/Fat Mach-O BE)
        b"\xbe\xba\xfe\xca",  # 0xBEBAFECA (Universal/Fat Mach-O LE)
    }
)
_NON_MACHO_EXTS: frozenset[str] = frozenset(
    {
        ".sh", ".zsh", ".bash", ".fish", ".py", ".rb", ".pl", ".php",
        ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".txt", ".md", ".markdown",
        ".json", ".yaml", ".yml", ".html", ".htm", ".har", ".db", ".sqlite",
        ".sqlite3", ".plist", ".asar", ".parquet", ".pb", ".binpb", ".protobin",
        ".apk", ".ipa", ".wxapkg", ".class",
    }
)

SURFACE_CLASSES: dict[str, tuple[str, str, str]] = {
    "S1_CLI": ("S1", "D1_CLI_LOCAL", "Local CLI binary / script / shell tool"),
    "S2_OPENAPI_SCHEMA": ("S2", "D2_HEADLESS_HTTP", "OpenAPI / Swagger / GraphQL typed API schema"),
    "S3_PUBLIC_HTTP": ("S3", "D2_HEADLESS_HTTP", "Public HTTP / REST / JSON endpoint"),
    "S4_PUBLIC_SCRAPE": ("S4", "D2_HEADLESS_HTTP", "Public HTML page / DOM extraction target"),
    "S5_WEB_LOGGED_IN": ("S5", "D2_CHROME_RUNTIME", "Authenticated web app / HAR session"),
    "S6_LOCAL_DB_PLIST": ("S6", "D1_LOCAL_SNAPSHOT", "Local SQLite / plist / JSON data store"),
    "S7_MAC_APP": ("S7", "D4_MAC_AX", "macOS .app GUI bundle / Accessibility surface"),
    "S8_ELECTRON_ASAR": ("S8", "D1_CLI_LOCAL", "Electron app.asar / Node IPC bundle"),
    "S9_ANDROID_IOS": ("S9", "D3_SPARE_PHONE_PINKY", "Android / iOS spare-phone UI via Pinky"),
    "S10_SDK_LIBRARY": ("S10", "D1_CLI_LOCAL", "Python / JS / TS SDK library or local source repo"),
}


class TriageError(CapIRError):
    """Raised when triage, organ loading, or target compilation fails."""


@dataclass
class TriageResult:
    """Fast (<500ms) deterministic/probe classification outcome."""

    target: str
    surface_class: str
    surface_code: str
    preferred_tier: str
    fallback_tier: str = ""
    confidence: float = 0.85
    reasons: list[str] = field(default_factory=list)
    detected_hints: dict[str, Any] = field(default_factory=dict)
    triage_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "surface_class": self.surface_class,
            "surface_code": self.surface_code,
            "preferred_tier": self.preferred_tier,
            "fallback_tier": self.fallback_tier,
            "confidence": round(float(self.confidence), 3),
            "reasons": list(self.reasons),
            "detected_hints": dict(self.detected_hints),
            "triage_ms": round(float(self.triage_ms), 3),
        }


@dataclass
class OrganSpec:
    """Pluggable surface organ registered statically or discovered in ``../organs/``."""

    organ_id: str
    name: str
    surface_classes: tuple[str, ...]
    preferred_tier: str
    priority: int = 50
    can_handle: Callable[[TriageResult], bool] | None = None
    probe_fn: Callable[[str, TriageResult, dict[str, Any]], dict[str, Any]] | None = None
    compile_fn: Callable[[str, TriageResult, dict[str, Any], dict[str, Any]], CapManifest | Mapping[str, Any]] | None = None
    source_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "organ_id": self.organ_id,
            "name": self.name,
            "surface_classes": list(self.surface_classes),
            "preferred_tier": self.preferred_tier,
            "priority": int(self.priority),
            "source_path": self.source_path,
        }


class OrganRegistry:
    """Registry managing built-in and dynamically discovered organ plugins."""

    def __init__(self, *, load_builtins: bool = True) -> None:
        self._organs: dict[str, OrganSpec] = {}
        if load_builtins:
            for spec in _builtin_organs():
                self._organs[spec.organ_id] = spec

    def register_organ(self, organ: OrganSpec | Mapping[str, Any], *, replace: bool = True) -> OrganSpec:
        if isinstance(organ, Mapping):
            raw_sc = organ.get("surface_classes") or ()
            if isinstance(raw_sc, str):
                raw_sc = (raw_sc,)
            spec = OrganSpec(
                organ_id=str(organ.get("organ_id") or organ.get("id") or "").strip(),
                name=str(organ.get("name") or organ.get("organ_id") or "").strip(),
                surface_classes=tuple(str(x).strip() for x in raw_sc if str(x).strip()),
                preferred_tier=str(organ.get("preferred_tier") or "D1_CLI_LOCAL").strip(),
                priority=int(organ.get("priority", 50)),
                can_handle=organ.get("can_handle"),
                probe_fn=organ.get("probe_fn"),
                compile_fn=organ.get("compile_fn"),
                source_path=str(organ.get("source_path") or ""),
            )
        else:
            spec = organ

        if not spec.organ_id:
            raise TriageError("OrganSpec.organ_id must be non-empty")
        if spec.organ_id in self._organs and not replace:
            raise TriageError(f"Organ {spec.organ_id!r} already registered")
        self._organs[spec.organ_id] = spec
        return spec

    def unregister_organ(self, organ_id: str) -> bool:
        return self._organs.pop(organ_id, None) is not None

    def get_organ(self, organ_id: str) -> OrganSpec | None:
        return self._organs.get(organ_id)

    def list_organs(self, surface_class: str = "") -> list[OrganSpec]:
        items = list(self._organs.values())
        if surface_class:
            items = [
                o for o in items if not o.surface_classes or surface_class in o.surface_classes
            ]
        items.sort(key=lambda o: (-int(o.priority), o.organ_id))
        return items

    def select_organ(self, triage: TriageResult) -> OrganSpec | None:
        for organ in self.list_organs(triage.surface_class):
            if organ.can_handle is not None:
                try:
                    if not organ.can_handle(triage):
                        continue
                except Exception:
                    continue
            return organ
        # Also allow wildcard organs whose can_handle accepts this triage
        for organ in sorted(self._organs.values(), key=lambda o: (-int(o.priority), o.organ_id)):
            if organ.can_handle is not None:
                try:
                    if organ.can_handle(triage):
                        return organ
                except Exception:
                    continue
        return None

    def discover_organs(self, organs_dir: str | Path | None = None, *, replace: bool = True) -> list[OrganSpec]:
        """Dynamically scan ``../organs/`` (or custom dir) for organ plugins without writing .pyc files."""
        root = Path(organs_dir).resolve() if organs_dir else DEFAULT_ORGANS_DIR
        if not root.is_dir():
            return []

        candidates: list[Path] = []
        for entry in sorted(root.iterdir()):
            if entry.name.startswith("_") or entry.name.startswith("."):
                continue
            if entry.is_file() and entry.suffix == ".py":
                candidates.append(entry)
            elif entry.is_dir():
                for sub in ("organ.py", "__init__.py"):
                    sub_path = entry / sub
                    if sub_path.is_file():
                        candidates.append(sub_path)
                        break

        discovered: list[OrganSpec] = []
        prev_dont_write = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        try:
            for path in candidates:
                mod = _load_python_module_safe(path)
                before_ids = set(self._organs.keys())
                if hasattr(mod, "register_organs") and callable(mod.register_organs):
                    mod.register_organs(self)
                    for oid in sorted(self._organs.keys()):
                        if oid not in before_ids or replace:
                            spec = self._organs[oid]
                            if not spec.source_path:
                                spec.source_path = str(path)
                            if oid not in before_ids:
                                discovered.append(spec)
                    continue

                raw_specs: list[Any] = []
                if hasattr(mod, "ORGAN_SPECS") and isinstance(mod.ORGAN_SPECS, Sequence):
                    raw_specs.extend(mod.ORGAN_SPECS)
                elif hasattr(mod, "ORGAN_SPEC"):
                    raw_specs.append(mod.ORGAN_SPEC)
                elif hasattr(mod, "SURFACE_CLASSES"):
                    raw_specs.append(
                        OrganSpec(
                            organ_id=str(getattr(mod, "ORGAN_ID", path.stem)),
                            name=str(getattr(mod, "ORGAN_NAME", path.stem)),
                            surface_classes=tuple(getattr(mod, "SURFACE_CLASSES")),
                            preferred_tier=str(getattr(mod, "PREFERRED_TIER", "D1_CLI_LOCAL")),
                            priority=int(getattr(mod, "PRIORITY", 80)),
                            can_handle=getattr(mod, "can_handle", None),
                            probe_fn=getattr(mod, "probe", getattr(mod, "probe_target", None)),
                            compile_fn=getattr(mod, "compile_target", getattr(mod, "swallow", None)),
                            source_path=str(path),
                        )
                    )

                for raw in raw_specs:
                    if isinstance(raw, OrganSpec):
                        spec = raw
                        if not spec.source_path:
                            spec.source_path = str(path)
                    elif isinstance(raw, Mapping):
                        payload = dict(raw)
                        payload.setdefault("source_path", str(path))
                        spec = self.register_organ(payload, replace=replace)
                        discovered.append(spec)
                        continue
                    else:
                        continue
                    discovered.append(self.register_organ(spec, replace=replace))
        finally:
            sys.dont_write_bytecode = prev_dont_write

        return discovered


def _load_python_module_safe(path: Path) -> Any:
    mod_name = f"_mcpifier_organ_{hashlib.sha256(str(path).encode('utf-8')).hexdigest()[:12]}"
    spec = importlib.util.spec_from_file_location(mod_name, str(path))
    if spec is None or spec.loader is None:
        raise TriageError(f"Failed to load organ module spec: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_DEEP_PROTOCOL_SCHEMES: tuple[str, ...] = (
    "grpc://",
    "grpcs://",
    "docker://",
    "postgres://",
    "postgresql://",
    "mysql://",
    "redis://",
    "ssh://",
    "unix://",
    "localproc://",
)
_REALITY_IOT_SCHEMES: tuple[str, ...] = (
    "iot://",
    "hass://",
    "mqtt://",
    "ble://",
    "onvif://",
    "serial://",
)
_SENSITIVE_QUERY_KEYS: frozenset[str] = frozenset(
    {"password", "passwd", "pwd", "token", "access_token", "auth_token", "api_key", "apikey", "secret"}
)


def _sanitize_uri_credentials(raw: str) -> str:
    """Strip inline URI passwords and sensitive query parameters before logging or persisting manifests."""
    text = str(raw or "")
    if "://" not in text:
        return text
    try:
        parsed = urllib.parse.urlsplit(text)
    except Exception:
        return text
    netloc = parsed.netloc or ""
    changed = False
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        if ":" in userinfo:
            user = userinfo.split(":", 1)[0]
            netloc = f"{user}@{hostport}" if user else hostport
            changed = True
    query = parsed.query or ""
    if query:
        pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
        clean_pairs: list[tuple[str, str]] = []
        for k, v in pairs:
            if k.strip().lower() in _SENSITIVE_QUERY_KEYS and v:
                changed = True
                continue
            clean_pairs.append((k, v))
        if changed:
            query = urllib.parse.urlencode(clean_pairs)
    if not changed:
        return text
    return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, query, parsed.fragment))


def _derive_cap_id(target: str, explicit_cap_id: str = "") -> str:
    if explicit_cap_id.strip():
        return _SAFE_SLUG_RE.sub("-", explicit_cap_id.strip().lower()).strip("-") or "cap-target"
    safe_target = _sanitize_uri_credentials(target)
    parsed = urllib.parse.urlparse(safe_target)
    if parsed.scheme in ("http", "https") and parsed.netloc:
        raw = f"{parsed.netloc}{parsed.path}".strip("/")
    elif ":" in safe_target and not Path(safe_target).exists():
        raw = safe_target.split(":", 1)[1]
    else:
        p = Path(os.path.expanduser(safe_target))
        raw = p.stem or p.name or safe_target
    slug = _SAFE_SLUG_RE.sub("-", raw.lower()).strip("-._")
    if not slug:
        slug = "cap-" + hashlib.sha256(safe_target.encode("utf-8")).hexdigest()[:10]
    return slug[:96]


def _make_triage(
    target: str,
    surface_class: str,
    *,
    confidence: float,
    reasons: Sequence[str],
    hints: Mapping[str, Any] | None = None,
    t0: float,
    preferred_tier: str = "",
    fallback_tier: str = "",
) -> TriageResult:
    code, default_tier, _ = SURFACE_CLASSES[surface_class]
    return TriageResult(
        target=target,
        surface_class=surface_class,
        surface_code=code,
        preferred_tier=preferred_tier or default_tier,
        fallback_tier=fallback_tier,
        confidence=confidence,
        reasons=list(reasons),
        detected_hints=dict(hints or {}),
        triage_ms=round((time.perf_counter() - t0) * 1000.0, 3),
    )


def _is_openapi_json_file(path: Path) -> bool:
    try:
        snippet = path.read_text(encoding="utf-8", errors="replace")[:8192]
        if '"openapi"' in snippet or '"swagger"' in snippet or '"paths"' in snippet:
            parsed = json.loads(path.read_text(encoding="utf-8"))
            return isinstance(parsed, Mapping) and bool(parsed.get("openapi") or parsed.get("swagger")) and isinstance(parsed.get("paths"), Mapping)
    except Exception:
        return False
    return False


def _probe_http_quick(url: str, *, timeout_sec: float = 0.35) -> dict[str, Any]:
    """Quick (<350ms) HTTP probe respecting ProxyHandler({}) to detect OpenAPI vs JSON vs HTML vs auth."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url=url, method="GET", headers={"Accept": "application/json, text/html;q=0.9"})
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            ctype = str(resp.headers.get("Content-Type") or "").lower()
            sample = resp.read(8192).decode("utf-8", errors="replace")
            return {"status": int(resp.status), "content_type": ctype, "sample": sample}
    except urllib.error.HTTPError as exc:
        ctype = str((exc.headers.get("Content-Type") if exc.headers else "") or "").lower()
        sample = (exc.read(4096) if exc.fp else b"").decode("utf-8", errors="replace")
        return {"status": int(exc.code), "content_type": ctype, "sample": sample}
    except Exception as exc:
        return {"error": str(exc)}


def _has_macho_magic(path: str | Path) -> bool:
    """Return True if local file starts with a 4-byte Mach-O or Universal/Fat magic."""
    try:
        with open(path, "rb") as fh:
            magic = fh.read(4)
        return len(magic) == 4 and magic in _MACHO_MAGIC_BYTES
    except Exception:
        return False


def _is_macho_hint_flagged(hints: Mapping[str, Any]) -> bool:
    return bool(
        hints.get("macho")
        or hints.get("is_macho")
        or hints.get("inspect_macho")
        or hints.get("macho_inspect")
        or hints.get("macho_path")
        or str(hints.get("binary_kind") or hints.get("kind") or "").lower() == "macho"
    )


def classify_target(
    target: str,
    *,
    hints: Mapping[str, Any] | None = None,
    probe_io: bool = False,
    probe_timeout_sec: float = 0.35,
) -> TriageResult:
    """Classify any URL/path/binary/scheme into S1-S10 & D1-D4 cleanly in <500ms."""
    t0 = time.perf_counter()
    raw = str(target or "").strip()
    if not raw:
        raise TriageError("Target must be non-empty")
    h = dict(hints or {})
    lower = raw.lower()

    # Explicit surface hint override
    forced_surface = str(h.get("surface_class") or "").strip()
    if forced_surface in SURFACE_CLASSES:
        return _make_triage(
            raw,
            forced_surface,
            confidence=0.99,
            reasons=[f"explicit surface hint: {forced_surface}"],
            hints=h,
            t0=t0,
        )

    # 1. Explicit device / protocol / package schemes (checked before filesystem/PATH)
    engine_hint = str(h.get("engine") or "").strip().lower()
    if lower.startswith(_DEEP_PROTOCOL_SCHEMES) or engine_hint == "deep_protocols":
        proto_scheme = lower.split("://", 1)[0] if "://" in lower else "deep_protocols"
        is_local_proto = proto_scheme in ("localproc", "docker", "unix")
        proto_surface = (
            "S6_LOCAL_DB_PLIST"
            if proto_scheme in ("postgres", "postgresql", "mysql", "redis", "unix", "localproc")
            else ("S2_OPENAPI_SCHEMA" if proto_scheme in ("grpc", "grpcs") else "S1_CLI")
        )
        return _make_triage(
            raw,
            proto_surface,
            confidence=0.97,
            reasons=[f"deep protocol scheme ({proto_scheme})"],
            hints={**h, "engine": engine_hint or "deep_protocols", "protocol_scheme": proto_scheme},
            t0=t0,
            preferred_tier="D1_CLI_LOCAL" if is_local_proto else "D2_HEADLESS_HTTP",
            fallback_tier="D1_LOCAL_SNAPSHOT" if is_local_proto else "D1_CLI_LOCAL",
        )

    if lower.startswith(_REALITY_IOT_SCHEMES) or engine_hint == "reality_iot":
        iot_scheme = lower.split("://", 1)[0] if "://" in lower else "reality_iot"
        is_net_iot = iot_scheme in ("hass", "mqtt", "onvif")
        return _make_triage(
            raw,
            "S3_PUBLIC_HTTP" if is_net_iot else "S6_LOCAL_DB_PLIST",
            confidence=0.97,
            reasons=[f"reality IoT hardware/LAN scheme ({iot_scheme})"],
            hints={**h, "engine": engine_hint or "reality_iot", "iot_scheme": iot_scheme},
            t0=t0,
            preferred_tier="D2_HEADLESS_HTTP" if is_net_iot else "D1_LOCAL_SNAPSHOT",
            fallback_tier="D1_CLI_LOCAL",
        )

    if lower.startswith(("opencli://", "browser://", "bb://", "cdp://")):
        return _make_triage(
            raw,
            "S5_WEB_LOGGED_IN",
            confidence=0.97,
            reasons=["heavy-weapon live browser/OpenCLI/bb-browser/CDP scheme"],
            hints=h,
            t0=t0,
            preferred_tier="D2_CHROME_RUNTIME",
            fallback_tier="D2_HEADLESS_HTTP",
        )

    if lower.startswith(("cli-anything://", "rea://", "craft://")):
        return _make_triage(
            raw,
            "S1_CLI",
            confidence=0.97,
            reasons=["heavy-weapon CLI/RE scheme"],
            hints=h,
            t0=t0,
            preferred_tier="D1_CLI_LOCAL",
        )

    if lower.startswith(("cli://", "cli:", "cmd://", "cmd:")):
        cmd_target = raw.split(":", 1)[1].lstrip("/")
        return _make_triage(
            raw,
            "S1_CLI",
            confidence=0.96,
            reasons=["explicit CLI scheme prefix"],
            hints={"executable": cmd_target, **h},
            t0=t0,
        )

    if lower.startswith(("ws://", "wss://")):
        return _make_triage(
            raw,
            "S6_LOCAL_DB_PLIST",
            confidence=0.96,
            reasons=["WebSocket wire stream URI"],
            hints={"url": raw, "wire_mode": "websocket", **h},
            t0=t0,
            preferred_tier="D2_HEADLESS_HTTP",
            fallback_tier="D1_LOCAL_SNAPSHOT",
        )

    if lower.startswith(("agent-desktop://", "agent-desktop:", "desktop://", "desktop:", "ax://", "ax:", "macos-app://", "app://", "jxa://", "shortcut://")):
        is_script_scheme = lower.startswith(("jxa://", "shortcut://"))
        return _make_triage(
            raw,
            "S7_MAC_APP",
            confidence=0.96 if is_script_scheme else 0.95,
            reasons=["macOS JXA/Shortcut automation scheme" if is_script_scheme else "macOS accessibility/app URI scheme"],
            hints=h,
            t0=t0,
            preferred_tier="D4_MAC_AX",
            fallback_tier="D1_CLI_LOCAL" if is_script_scheme else "D1_LOCAL_SNAPSHOT",
        )

    if lower.startswith(("macho://", "macho:")):
        macho_target = (raw[8:] if lower.startswith("macho://") else raw.split(":", 1)[1]) or raw
        return _make_triage(
            raw,
            "S7_MAC_APP",
            confidence=0.96,
            reasons=["explicit Mach-O URI scheme"],
            hints={"macho_path": macho_target, **h},
            t0=t0,
            fallback_tier="D1_LOCAL_SNAPSHOT",
        )

    if lower.startswith(("adb://", "adb:", "pinky://", "pinky:", "phone://", "phone:", "android://", "ios://", "apk://", "apk:", "anyphone://", "anyphone:", "cloudphone://", "cloudphone:")):
        is_apk_scheme = lower.startswith(("apk://", "apk:"))
        apk_target = (raw[6:] if lower.startswith("apk://") else raw.split(":", 1)[1]) if is_apk_scheme else ""
        scheme_hints = (
            {"scheme": "apk", "apk_path": apk_target or raw, **h}
            if is_apk_scheme
            else {"scheme": raw.split(":", 1)[0], **h}
        )
        return _make_triage(
            raw,
            "S9_ANDROID_IOS",
            confidence=0.96,
            reasons=["device scheme or mobile package URI"],
            hints=scheme_hints,
            t0=t0,
            preferred_tier="D3_SPARE_PHONE_PINKY",
            fallback_tier="D1_LOCAL_SNAPSHOT" if is_apk_scheme else "D1_CLI_LOCAL",
        )

    if lower.endswith((".apk", ".ipa", ".wxapkg")):
        return _make_triage(
            raw,
            "S9_ANDROID_IOS",
            confidence=0.96,
            reasons=["mobile package extension"],
            hints={"path": raw, **h},
            t0=t0,
            preferred_tier="D3_SPARE_PHONE_PINKY",
            fallback_tier="D1_LOCAL_SNAPSHOT",
        )

    # 2. HTTP / HTTPS / OpenAPI / Markdown / Parquet URLs
    if lower.startswith(("http://", "https://")):
        parsed_url = urllib.parse.urlparse(raw)
        url_path = parsed_url.path.lower()
        url_query = parsed_url.query.lower()
        if url_path.endswith((".apk", ".ipa", ".wxapkg")):
            return _make_triage(
                raw,
                "S9_ANDROID_IOS",
                confidence=0.95,
                reasons=["HTTP mobile package extension"],
                hints={"url": raw, **h},
                t0=t0,
                preferred_tier="D3_SPARE_PHONE_PINKY",
                fallback_tier="D1_LOCAL_SNAPSHOT",
            )
        if "/parquet?dataset=" in lower or url_path.endswith(".parquet") or (
            url_path.rstrip("/").endswith("/parquet") and "dataset=" in url_query
        ):
            return _make_triage(
                raw,
                "S6_LOCAL_DB_PLIST",
                confidence=0.95,
                reasons=["HTTP Parquet dataset endpoint"],
                hints={"url": raw, "storage_kind": "parquet", **h},
                t0=t0,
                fallback_tier="D2_HEADLESS_HTTP",
            )
        if url_path.endswith(("/llms.txt", "/llms-full.txt", ".md")) or url_path in ("llms.txt", "llms-full.txt"):
            return _make_triage(
                raw,
                "S4_PUBLIC_SCRAPE",
                confidence=0.95,
                reasons=["Markdown / llms.txt documentation URL"],
                hints={"url": raw, "markdown_portal": True, **h},
                t0=t0,
                fallback_tier="D2_CHROME_RUNTIME",
            )
        if any(tok in url_path for tok in ("openapi", "swagger", "api-docs")) or url_path.endswith((".yaml", ".yml", "openapi.json", "swagger.json")):
            return _make_triage(
                raw,
                "S2_OPENAPI_SCHEMA",
                confidence=0.94,
                reasons=["OpenAPI/Swagger schema URL pattern"],
                hints={"url": raw, **h},
                t0=t0,
            )
        if h.get("logged_in") or h.get("requires_auth") or h.get("har_path") or h.get("cookies"):
            return _make_triage(
                raw,
                "S5_WEB_LOGGED_IN",
                confidence=0.92,
                reasons=["authenticated web session hint"],
                hints={"url": raw, **h},
                t0=t0,
                preferred_tier="D2_HEADLESS_HTTP",
                fallback_tier="D2_CHROME_RUNTIME",
            )
        if probe_io:
            probe_res = _probe_http_quick(raw, timeout_sec=min(0.35, float(probe_timeout_sec)))
            status = probe_res.get("status")
            ctype = str(probe_res.get("content_type") or "")
            sample = str(probe_res.get("sample") or "")
            if status in (401, 403):
                return _make_triage(
                    raw,
                    "S5_WEB_LOGGED_IN",
                    confidence=0.90,
                    reasons=[f"live HTTP {status} auth required"],
                    hints={"url": raw, "probe": probe_res, **h},
                    t0=t0,
                    preferred_tier="D2_HEADLESS_HTTP",
                    fallback_tier="D2_CHROME_RUNTIME",
                )
            if "json" in ctype and ('"openapi"' in sample or '"swagger"' in sample):
                return _make_triage(
                    raw,
                    "S2_OPENAPI_SCHEMA",
                    confidence=0.96,
                    reasons=["HTTP probe returned OpenAPI document"],
                    hints={"url": raw, "probe": probe_res, **h},
                    t0=t0,
                )
            if "html" in ctype or sample.lstrip().lower().startswith(("<!doctype html", "<html")):
                return _make_triage(
                    raw,
                    "S4_PUBLIC_SCRAPE",
                    confidence=0.90,
                    reasons=["HTTP probe returned HTML document"],
                    hints={"url": raw, "probe": probe_res, **h},
                    t0=t0,
                    fallback_tier="D2_CHROME_RUNTIME",
                )
        if any(seg in url_path for seg in ("/api/", "/v1/", "/v2/", "/v3/", "/graphql")) or url_path.endswith(".json"):
            return _make_triage(
                raw,
                "S3_PUBLIC_HTTP",
                confidence=0.90,
                reasons=["JSON/REST/GraphQL URL path heuristic"],
                hints={"url": raw, **h},
                t0=t0,
            )
        if url_path.endswith((".html", ".htm")) or h.get("scrape"):
            return _make_triage(
                raw,
                "S4_PUBLIC_SCRAPE",
                confidence=0.88,
                reasons=["HTML page suffix or scrape hint"],
                hints={"url": raw, **h},
                t0=t0,
                fallback_tier="D2_CHROME_RUNTIME",
            )
        return _make_triage(
            raw,
            "S3_PUBLIC_HTTP",
            confidence=0.80,
            reasons=["default HTTP URL classification"],
            hints={"url": raw, **h},
            t0=t0,
            fallback_tier="D2_CHROME_RUNTIME",
        )

    # 3. Local filesystem inspection (single stat + O(1) header peek)
    exp_str = os.path.expanduser(raw)
    try:
        st = os.stat(exp_str)
    except OSError:
        st = None

    if st is not None:
        is_dir = stat.S_ISDIR(st.st_mode)
        is_file = stat.S_ISREG(st.st_mode)
        resolved_str = os.path.realpath(exp_str)
        resolved = Path(resolved_str)
        if is_dir:
            if resolved.suffix.lower() == ".app":
                asar = resolved / "Contents" / "Resources" / "app.asar"
                if asar.is_file():
                    return _make_triage(
                        raw,
                        "S8_ELECTRON_ASAR",
                        confidence=0.97,
                        reasons=[f"Electron app bundle containing {asar.name}"],
                        hints={"path": resolved_str, "asar_path": str(asar), **h},
                        t0=t0,
                        fallback_tier="D4_MAC_AX",
                    )
                return _make_triage(
                    raw,
                    "S7_MAC_APP",
                    confidence=0.95,
                    reasons=[".app macOS bundle directory"],
                    hints={"path": resolved_str, "info_plist": str(resolved / "Contents" / "Info.plist"), **h},
                    t0=t0,
                    fallback_tier="D1_LOCAL_SNAPSHOT",
                )
            if (resolved / "pyproject.toml").is_file() or (resolved / "package.json").is_file() or (resolved / "__init__.py").is_file():
                return _make_triage(
                    raw,
                    "S10_SDK_LIBRARY",
                    confidence=0.92,
                    reasons=["local Python/JS SDK repository directory"],
                    hints={"path": resolved_str, **h},
                    t0=t0,
                )

        if is_file:
            ext = resolved.suffix.lower()
            if ext == ".asar":
                return _make_triage(
                    raw,
                    "S8_ELECTRON_ASAR",
                    confidence=0.98,
                    reasons=[".asar Electron archive"],
                    hints={"path": resolved_str, "asar_path": resolved_str, **h},
                    t0=t0,
                )
            if ext == ".har":
                return _make_triage(
                    raw,
                    "S5_WEB_LOGGED_IN",
                    confidence=0.96,
                    reasons=[".har HTTP archive session capture"],
                    hints={"path": resolved_str, "har_path": resolved_str, **h},
                    t0=t0,
                    preferred_tier="D2_HEADLESS_HTTP",
                    fallback_tier="D2_CHROME_RUNTIME",
                )
            if ext == ".json":
                if _is_openapi_json_file(resolved):
                    return _make_triage(
                        raw,
                        "S2_OPENAPI_SCHEMA",
                        confidence=0.98,
                        reasons=["local JSON OpenAPI/Swagger specification"],
                        hints={"path": resolved_str, **h},
                        t0=t0,
                    )
                return _make_triage(
                    raw,
                    "S6_LOCAL_DB_PLIST",
                    confidence=0.92,
                    reasons=["local JSON data store"],
                    hints={"path": resolved_str, "storage_kind": "json", **h},
                    t0=t0,
                )
            if ext in (".yaml", ".yml") and any(k in resolved.name.lower() for k in ("openapi", "swagger")):
                return _make_triage(
                    raw,
                    "S2_OPENAPI_SCHEMA",
                    confidence=0.90,
                    reasons=["OpenAPI YAML filename"],
                    hints={"path": resolved_str, **h},
                    t0=t0,
                )
            if ext in (".db", ".sqlite", ".sqlite3", ".plist"):
                storage = "plist" if ext == ".plist" else "sqlite"
                return _make_triage(
                    raw,
                    "S6_LOCAL_DB_PLIST",
                    confidence=0.98,
                    reasons=[f"local {storage} snapshot file"],
                    hints={"path": resolved_str, "storage_kind": storage, **h},
                    t0=t0,
                )
            if ext == ".parquet":
                return _make_triage(
                    raw,
                    "S6_LOCAL_DB_PLIST",
                    confidence=0.97,
                    reasons=["local parquet snapshot file"],
                    hints={"path": resolved_str, "storage_kind": "parquet", **h},
                    t0=t0,
                )
            if ext in (".pb", ".binpb", ".protobin"):
                return _make_triage(
                    raw,
                    "S6_LOCAL_DB_PLIST",
                    confidence=0.96,
                    reasons=["local protobuf binary file"],
                    hints={"path": resolved_str, "storage_kind": "protobuf", **h},
                    t0=t0,
                )
            if ext in (".md", ".markdown"):
                return _make_triage(
                    raw,
                    "S4_PUBLIC_SCRAPE",
                    confidence=0.94,
                    reasons=["local Markdown document"],
                    hints={"path": resolved_str, "markdown_portal": True, **h},
                    t0=t0,
                    fallback_tier="D2_CHROME_RUNTIME",
                )
            if ext in (".html", ".htm"):
                return _make_triage(
                    raw,
                    "S4_PUBLIC_SCRAPE",
                    confidence=0.94,
                    reasons=["local HTML document"],
                    hints={"path": resolved_str, **h},
                    t0=t0,
                )
            if ext in (".ts", ".mts", ".cts", ".js", ".mjs", ".cjs") or (
                ext == ".py" and not os.access(resolved_str, os.X_OK)
            ):
                return _make_triage(
                    raw,
                    "S10_SDK_LIBRARY",
                    confidence=0.90,
                    reasons=[f"local {ext} SDK/library source file"],
                    hints={"path": resolved_str, **h},
                    t0=t0,
                )
            inside_app = ".app/" in exp_str.lower() or ".app/" in resolved_str.lower()
            if (inside_app or _is_macho_hint_flagged(h)) and ext not in _NON_MACHO_EXTS:
                if _has_macho_magic(resolved_str):
                    return _make_triage(
                        raw,
                        "S7_MAC_APP",
                        confidence=0.96,
                        reasons=["local Mach-O binary"],
                        hints={"macho_path": resolved_str, **h},
                        t0=t0,
                        fallback_tier="D1_LOCAL_SNAPSHOT",
                    )
            if os.access(resolved_str, os.X_OK) or ext in (".sh", ".zsh", ".py"):
                return _make_triage(
                    raw,
                    "S1_CLI",
                    confidence=0.95,
                    reasons=["executable local file / CLI script"],
                    hints={"executable": resolved_str, **h},
                    t0=t0,
                )

    # 4. Bare command on PATH or `.app` / `.db` / `.parquet` / `.pb` / `.har` / `.md` suffix heuristic
    if lower.endswith(".app"):
        return _make_triage(
            raw,
            "S7_MAC_APP",
            confidence=0.88,
            reasons=[".app bundle path pattern"],
            hints={"path": raw, **h},
            t0=t0,
        )
    if lower.endswith(".asar"):
        return _make_triage(
            raw,
            "S8_ELECTRON_ASAR",
            confidence=0.88,
            reasons=[".asar archive path pattern"],
            hints={"path": raw, "asar_path": raw, **h},
            t0=t0,
        )
    if lower.endswith(".har"):
        return _make_triage(
            raw,
            "S5_WEB_LOGGED_IN",
            confidence=0.90,
            reasons=[".har archive path pattern"],
            hints={"path": raw, "har_path": raw, **h},
            t0=t0,
            preferred_tier="D2_HEADLESS_HTTP",
            fallback_tier="D2_CHROME_RUNTIME",
        )
    if lower.endswith(".parquet"):
        return _make_triage(
            raw,
            "S6_LOCAL_DB_PLIST",
            confidence=0.88,
            reasons=["local parquet path pattern"],
            hints={"path": raw, "storage_kind": "parquet", **h},
            t0=t0,
        )
    if lower.endswith((".pb", ".binpb", ".protobin")):
        return _make_triage(
            raw,
            "S6_LOCAL_DB_PLIST",
            confidence=0.88,
            reasons=["local protobuf path pattern"],
            hints={"path": raw, "storage_kind": "protobuf", **h},
            t0=t0,
        )
    if lower.endswith((".db", ".sqlite", ".sqlite3", ".plist")):
        return _make_triage(
            raw,
            "S6_LOCAL_DB_PLIST",
            confidence=0.88,
            reasons=["local DB/plist path pattern"],
            hints={"path": raw, **h},
            t0=t0,
        )
    if lower.endswith((".md", ".markdown")):
        return _make_triage(
            raw,
            "S4_PUBLIC_SCRAPE",
            confidence=0.88,
            reasons=["local Markdown path pattern"],
            hints={"path": raw, "markdown_portal": True, **h},
            t0=t0,
            fallback_tier="D2_CHROME_RUNTIME",
        )

    cmd_head = raw.split()[0]
    which_hit = shutil.which(cmd_head)
    if which_hit:
        return _make_triage(
            raw,
            "S1_CLI",
            confidence=0.94,
            reasons=[f"executable found on PATH: {which_hit}"],
            hints={"executable": which_hit, **h},
            t0=t0,
        )

    return _make_triage(
        raw,
        "S1_CLI",
        confidence=0.60,
        reasons=["fallback target classification -> S1_CLI"],
        hints={"executable": cmd_head, **h},
        t0=t0,
    )


def _guess_is_mutating(name: str, desc: str = "") -> bool:
    if _MUTATING_VERB_RE.search(name):
        return True
    lower = desc.lower()
    return any(w in lower for w in ("mutat", "purchase", "delete ", "create ", "update ", "write "))


def _probe_cli_help(target: str, triage: TriageResult, hints: Mapping[str, Any]) -> dict[str, Any]:
    exe = str(triage.detected_hints.get("executable") or target.split()[0])
    argv = [sys.executable, exe, "--help"] if exe.endswith(".py") and not os.access(exe, os.X_OK) else [exe, "--help"]
    help_text = str(hints.get("help_text") or "")
    if not help_text:
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=1.5,
                env=_sanitized_child_env(),
                shell=False,
                check=False,
            )
            help_text = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        except Exception:
            help_text = ""

    subcommands: list[tuple[str, str]] = []
    flags: list[tuple[str, str, str]] = []
    for line in help_text.splitlines():
        m_sub = _HELP_SUBCMD_RE.match(line)
        if m_sub:
            sub_name, sub_desc = m_sub.group(1).strip(), m_sub.group(2).strip()
            if not sub_name.startswith("-") and sub_name.lower() not in ("usage", "options", "arguments", "commands"):
                subcommands.append((sub_name, sub_desc))
        m_flag = _HELP_FLAG_RE.search(line)
        if m_flag:
            flag_name = m_flag.group(1)
            val_hint = m_flag.group(2) or m_flag.group(3) or ""
            if flag_name not in ("--help", "--version"):
                flags.append((flag_name, val_hint, line.strip()))
    return {"executable": exe, "help_text": help_text, "subcommands": subcommands, "flags": flags}


def _compile_cli_target(
    target: str,
    triage: TriageResult,
    probe: dict[str, Any],
    opts: dict[str, Any],
) -> CapManifest:
    cap_id = _derive_cap_id(target, str(opts.get("cap_id") or ""))
    exe = str(probe.get("executable") or triage.detected_hints.get("executable") or target)
    base_argv = [sys.executable, exe] if exe.endswith(".py") and not os.access(exe, os.X_OK) else [exe]
    subcommands = list(probe.get("subcommands") or [])
    flags = list(probe.get("flags") or [])
    flag_props: dict[str, Any] = {}
    arg_flags: dict[str, str] = {}
    for flag_name, val_hint, desc in flags[:12]:
        prop_name = flag_name.lstrip("-").replace("-", "_")
        is_bool = not bool(val_hint)
        flag_props[prop_name] = {
            "type": "boolean" if is_bool else ("integer" if val_hint.lower() in ("int", "num", "limit", "n", "count") else "string"),
            "description": desc[:160],
        }
        arg_flags[prop_name] = flag_name

    tools: list[ToolSpec] = []
    actions: dict[str, Any] = {}

    if len(subcommands) >= 2:
        for sub_name, sub_desc in subcommands[:12]:
            tool_name = re.sub(r"[^a-zA-Z0-9._-]", "_", sub_name)
            mutating = _guess_is_mutating(sub_name, sub_desc)
            props = copy.deepcopy(flag_props) or {
                "args": {"type": "array", "items": {"type": "string"}, "description": "Optional positional CLI arguments"},
                "limit": {"type": "integer", "default": 50, "description": "Result bound"},
            }
            tools.append(
                ToolSpec(
                    name=tool_name,
                    description=sub_desc or f"Run {exe} {sub_name}",
                    op_kind="write" if mutating else "read",
                    side_effect_level="mutating" if mutating else "read_only",
                    input_schema={"type": "object", "properties": props},
                    confirm_cost_micros=0,
                    driver_action=tool_name,
                )
            )
            actions[tool_name] = {
                "kind": "cli",
                "cmd": [*base_argv, sub_name],
                "arg_flags": arg_flags,
                "timeout_sec": 15.0,
            }
    else:
        # Generic inspect + run tools built from extracted flags
        inspect_props = {
            "topic": {"type": "string", "default": "summary", "description": "Help or version topic to inspect"},
            "json_output": {"type": "boolean", "default": True, "description": "Prefer structured output if supported"},
        }
        run_props = dict(flag_props)
        if not run_props:
            run_props["query"] = {"type": "string", "description": "Query / filter input"}
            run_props["limit"] = {"type": "integer", "default": 20, "description": "Result limit"}
        tools.append(
            ToolSpec(
                name="inspect_cli",
                description=f"Inspect capabilities and runtime status of {Path(exe).name}.",
                op_kind="read",
                side_effect_level="read_only",
                input_schema={"type": "object", "properties": inspect_props},
                driver_action="inspect_cli",
            )
        )
        actions["inspect_cli"] = {"kind": "cli", "cmd": [*base_argv, "--help"], "timeout_sec": 5.0}

        apply_mutating = bool(opts.get("cli_mutating", False)) or _guess_is_mutating(Path(exe).name)
        tools.append(
            ToolSpec(
                name="invoke_command",
                description=f"Execute {Path(exe).name} with typed parameters.",
                op_kind="write" if apply_mutating else "read",
                side_effect_level="mutating" if apply_mutating else "read_only",
                input_schema={"type": "object", "properties": run_props},
                confirm_cost_micros=0,
                driver_action="invoke_command",
            )
        )
        actions["invoke_command"] = {
            "kind": "cli",
            "cmd": list(base_argv),
            "arg_flags": arg_flags,
            "timeout_sec": 15.0,
        }

    status_uri = f"cap://{cap_id}/cli/help"
    resources = [
        ResourceSpec(
            uri=status_uri,
            name="cli_help",
            desc=f"Live --help output and signature surface for {Path(exe).name}",
            mime_type="application/json",
            required_keys=[],
            driver_action="cli_help_res",
        )
    ]
    res_map = {"cli_help_res": {"kind": "cli", "cmd": [*base_argv, "--help"], "timeout_sec": 5.0, "parse_json": False}}

    return CapManifest(
        identity=IdentitySpec(
            cap_id=cap_id,
            title=str(opts.get("title") or f"{Path(exe).name} CLI"),
            source_kind="cli",
            target_ref=target,
            is_public=0,
            price_micros=0,
        ),
        quintet_contract=QuintetContract(
            tools=tools,
            resources=resources,
            auth_recovery=AuthRecoverySpec(silent_refresh={"probe": "env_check"}),
            reconciliation=ReconciliationSpec(
                unknown_readback_uri=status_uri,
                idempotent_match_fields=["idem_key", "quote_id"],
                drift_signature=f"cli:{hashlib.sha256(exe.encode('utf-8')).hexdigest()[:12]}",
            ),
        ),
        driver=DriverSpec(
            preferred_tier="D1_CLI_LOCAL",
            fallback_tier=triage.fallback_tier,
            kind="cli",
            config_ref=exe,
            actions=actions,
            resources=res_map,
        ),
    )


def _probe_openapi(target: str, triage: TriageResult, hints: Mapping[str, Any]) -> dict[str, Any]:
    raw_doc = hints.get("openapi_spec")
    if isinstance(raw_doc, Mapping):
        return {"spec": dict(raw_doc), "source_url": str(hints.get("base_url") or "")}
    path = Path(os.path.expanduser(target))
    if path.is_file():
        return {"spec": json.loads(path.read_text(encoding="utf-8")), "source_url": ""}
    parsed = urllib.parse.urlparse(target)
    if parsed.scheme in ("http", "https"):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(urllib.request.Request(target, headers={"Accept": "application/json"}), timeout=3.0) as resp:
            doc = json.loads(resp.read().decode("utf-8"))
            return {"spec": doc, "source_url": f"{parsed.scheme}://{parsed.netloc}"}
    raise TriageError(f"Unable to load OpenAPI spec from {target!r}")


def _openapi_base_url(spec: Mapping[str, Any], source_url: str, hints: Mapping[str, Any]) -> str:
    if hints.get("base_url"):
        return str(hints["base_url"]).rstrip("/")
    servers = spec.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], Mapping):
        srv_url = str(servers[0].get("url") or "").strip()
        if srv_url.startswith(("http://", "https://")):
            return srv_url.rstrip("/")
        if srv_url.startswith("/") and source_url:
            return source_url.rstrip("/") + srv_url.rstrip("/")
    host = str(spec.get("host") or "").strip()
    if host:
        schemes = spec.get("schemes") or ["https"]
        base_path = str(spec.get("basePath") or "")
        return f"{schemes[0]}://{host}{base_path}".rstrip("/")
    return source_url.rstrip("/") or "https://127.0.0.1"


def _compile_openapi_target(
    target: str,
    triage: TriageResult,
    probe: dict[str, Any],
    opts: dict[str, Any],
) -> CapManifest:
    spec = probe.get("spec")
    if not isinstance(spec, Mapping):
        raise TriageError("OpenAPI probe produced non-object spec")
    cap_id = _derive_cap_id(target, str(opts.get("cap_id") or ""))
    base_url = _openapi_base_url(spec, str(probe.get("source_url") or ""), opts)
    info = spec.get("info") if isinstance(spec.get("info"), Mapping) else {}
    title = str(opts.get("title") or info.get("title") or cap_id)
    paths = spec.get("paths") if isinstance(spec.get("paths"), Mapping) else {}

    tools: list[ToolSpec] = []
    actions: dict[str, Any] = {}
    resources: list[ResourceSpec] = []
    res_map: dict[str, Any] = {}
    first_get_uri = ""

    for api_path, path_item in paths.items():
        if not isinstance(path_item, Mapping):
            continue
        path_params = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []
        for method_raw, op_obj in path_item.items():
            method = str(method_raw).upper()
            if method not in ("GET", "POST", "PUT", "PATCH", "DELETE") or not isinstance(op_obj, Mapping):
                continue
            op_id = str(op_obj.get("operationId") or "").strip()
            if not op_id:
                cleaned_p = re.sub(r"[^a-zA-Z0-9]+", "_", f"{method.lower()}_{api_path}").strip("_")
                op_id = cleaned_p or f"op_{len(tools) + 1}"
            props: dict[str, Any] = {}
            required: list[str] = []
            query_tmpl: dict[str, str] = {}
            combined_params = list(path_params) + list(op_obj.get("parameters") or [])
            for p in combined_params:
                if not isinstance(p, Mapping):
                    continue
                pname = str(p.get("name") or "").strip()
                if not pname:
                    continue
                pschema = p.get("schema") if isinstance(p.get("schema"), Mapping) else p
                ptype = str(pschema.get("type") or "string")
                props[pname] = {
                    "type": ptype if ptype in ("string", "integer", "number", "boolean", "array", "object") else "string",
                    "description": str(p.get("description") or f"{p.get('in', 'query')} parameter {pname}"),
                }
                if p.get("required"):
                    required.append(pname)
                if p.get("in") == "query":
                    query_tmpl[pname] = "{" + pname + "}"

            req_body = op_obj.get("requestBody")
            if isinstance(req_body, Mapping):
                content = req_body.get("content") if isinstance(req_body.get("content"), Mapping) else {}
                app_json = content.get("application/json") if isinstance(content.get("application/json"), Mapping) else {}
                bschema = app_json.get("schema") if isinstance(app_json.get("schema"), Mapping) else {}
                if isinstance(bschema.get("properties"), Mapping):
                    for bk, bv in bschema["properties"].items():
                        props[str(bk)] = dict(bv) if isinstance(bv, Mapping) else {"type": "string"}
                    for rk in bschema.get("required") or []:
                        if str(rk) not in required:
                            required.append(str(rk))

            if not props:
                props = {"limit": {"type": "integer", "default": 20, "description": "Optional fetch bound"}}

            is_mutating = method != "GET"
            tools.append(
                ToolSpec(
                    name=op_id,
                    description=str(op_obj.get("summary") or op_obj.get("description") or f"{method} {api_path}"),
                    op_kind="write" if is_mutating else "read",
                    side_effect_level="mutating" if is_mutating else "read_only",
                    input_schema={
                        "type": "object",
                        "properties": props,
                        **({"required": required} if required else {}),
                    },
                    confirm_cost_micros=0,
                    driver_action=op_id,
                )
            )
            act: dict[str, Any] = {
                "kind": "http",
                "base_url": base_url,
                "path": str(api_path),
                "method": method,
            }
            if query_tmpl:
                act["query"] = query_tmpl
            actions[op_id] = act

            if method == "GET" and "{" not in str(api_path):
                uri = f"cap://{cap_id}{api_path if str(api_path).startswith('/') else '/' + str(api_path)}"
                if not any(r.uri == uri for r in resources):
                    res_key = f"res_{op_id}"
                    resources.append(
                        ResourceSpec(
                            uri=uri,
                            name=op_id,
                            desc=str(op_obj.get("summary") or f"Live GET {api_path}"),
                            mime_type="application/json",
                            driver_action=res_key,
                        )
                    )
                    res_map[res_key] = {"kind": "http", "base_url": base_url, "path": str(api_path), "method": "GET"}
                    if not first_get_uri:
                        first_get_uri = uri

    if not resources:
        spec_uri = f"cap://{cap_id}/openapi/spec"
        resources.append(
            ResourceSpec(
                uri=spec_uri,
                name="openapi_spec",
                desc="OpenAPI surface summary",
                mime_type="application/json",
                driver_action="openapi_summary",
            )
        )
        res_map["openapi_summary"] = {
            "kind": "static",
            "body": {"title": title, "base_url": base_url, "tool_count": len(tools), "paths": list(paths.keys())[:20]},
        }
        first_get_uri = spec_uri

    return CapManifest(
        identity=IdentitySpec(
            cap_id=cap_id,
            title=title,
            source_kind="openapi",
            target_ref=target,
            is_public=0,
            price_micros=0,
        ),
        quintet_contract=QuintetContract(
            tools=tools,
            resources=resources,
            auth_recovery=AuthRecoverySpec(
                expired_http_codes=[401, 403],
                silent_refresh={"probe": first_get_uri},
            ),
            reconciliation=ReconciliationSpec(
                unknown_readback_uri=first_get_uri,
                idempotent_match_fields=["idem_key", "quote_id", "id"],
                drift_signature=f"openapi:{len(tools)}:{len(resources)}",
            ),
        ),
        driver=DriverSpec(
            preferred_tier="D2_HEADLESS_HTTP",
            fallback_tier="D2_CHROME_RUNTIME",
            kind="http",
            config_ref=base_url,
            actions=actions,
            resources=res_map,
            options={"base_url": base_url},
        ),
    )


def _probe_snapshot(target: str, triage: TriageResult, hints: Mapping[str, Any]) -> dict[str, Any]:
    path = Path(os.path.expanduser(str(triage.detected_hints.get("path") or target))).resolve()
    if not path.exists():
        raise TriageError(f"Snapshot file does not exist: {path}")
    ext = path.suffix.lower()
    storage = str(triage.detected_hints.get("storage_kind") or "")
    if not storage:
        storage = "sqlite" if ext in (".db", ".sqlite", ".sqlite3") else ("plist" if ext == ".plist" else "json")

    if storage == "sqlite":
        tmp_dir = Path(tempfile.mkdtemp(prefix="mcpifier_probe_sq_"))
        conn: sqlite3.Connection | None = None
        try:
            dst = tmp_dir / path.name
            shutil.copy2(path, dst)
            for sfx in ("-wal", "-shm", "-journal"):
                side = Path(str(path) + sfx)
                if side.is_file():
                    shutil.copy2(side, Path(str(dst) + sfx))
            conn = sqlite3.connect(f"{dst.as_uri()}?mode=ro", uri=True, timeout=2.0)
            tables_raw = conn.execute(
                "SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
            tables: list[dict[str, Any]] = []
            for tbl_name, tbl_type in tables_raw[:12]:
                cols = [str(r[1]) for r in conn.execute(f'PRAGMA table_info("{tbl_name.replace(chr(34), "")}")').fetchall()]
                tables.append({"name": str(tbl_name), "type": str(tbl_type), "columns": cols})
            return {"path": str(path), "storage_kind": "sqlite", "tables": tables}
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            shutil.rmtree(tmp_dir, ignore_errors=True)

    if storage == "plist":
        with open(path, "rb") as fh:
            data = plistlib.load(fh)
        keys = list(data.keys()) if isinstance(data, Mapping) else []
        return {"path": str(path), "storage_kind": "plist", "top_keys": [str(k) for k in keys[:30]]}

    data = json.loads(path.read_text(encoding="utf-8"))
    keys = list(data.keys()) if isinstance(data, Mapping) else []
    return {
        "path": str(path),
        "storage_kind": "json",
        "top_keys": [str(k) for k in keys[:30]],
        "is_list": isinstance(data, list),
    }


def _compile_snapshot_target(
    target: str,
    triage: TriageResult,
    probe: dict[str, Any],
    opts: dict[str, Any],
) -> CapManifest:
    cap_id = _derive_cap_id(target, str(opts.get("cap_id") or ""))
    src_path = str(probe["path"])
    storage = str(probe["storage_kind"])
    tools: list[ToolSpec] = []
    actions: dict[str, Any] = {}
    resources: list[ResourceSpec] = []
    res_map: dict[str, Any] = {}

    if storage == "sqlite":
        tables = list(probe.get("tables") or [])
        if not tables:
            raise TriageError(f"SQLite snapshot has no inspectable user tables: {src_path}")
        for tbl in tables[:8]:
            tname = str(tbl["name"])
            cols = [str(c) for c in tbl.get("columns") or []]
            safe_tbl = re.sub(r"[^a-zA-Z0-9_]", "_", tname)
            q_cols = f'"{tname.replace(chr(34), "")}"'
            tool_name = f"query_{safe_tbl}"
            props: dict[str, Any] = {
                "limit": {"type": "integer", "default": 50, "description": f"Max rows to read from {tname}"},
            }
            where_clause = ""
            if cols:
                first_col = cols[0]
                props["filter_value"] = {
                    "type": "string",
                    "description": f"Optional exact match on column {first_col}",
                }
                where_clause = f' WHERE (:filter_value IS NULL OR CAST("{first_col.replace(chr(34), "")}" AS TEXT) = :filter_value)'
            sql = f"SELECT * FROM {q_cols}{where_clause} LIMIT COALESCE(:limit, 50)"
            tools.append(
                ToolSpec(
                    name=tool_name,
                    description=f"Read rows from SQLite table {tname} (columns: {', '.join(cols[:8])})",
                    op_kind="read",
                    side_effect_level="read_only",
                    input_schema={"type": "object", "properties": props},
                    driver_action=tool_name,
                )
            )
            actions[tool_name] = {
                "kind": "snapshot",
                "storage_kind": "sqlite",
                "path": src_path,
                "sql": sql,
                "param_names": ["limit", "filter_value"] if cols else ["limit"],
            }
        # Ensure at least 2 domain tools even when DB has 1 table
        if len(tools) == 1:
            tname = str(tables[0]["name"])
            q_cols = f'"{tname.replace(chr(34), "")}"'
            tools.append(
                ToolSpec(
                    name="inspect_sqlite_schema",
                    description="List tables, row counts, and columns from local SQLite snapshot.",
                    op_kind="read",
                    side_effect_level="read_only",
                    input_schema={
                        "type": "object",
                        "properties": {
                            "include_indexes": {"type": "boolean", "default": False, "description": "Include index metadata"}
                        },
                    },
                    driver_action="inspect_sqlite_schema",
                )
            )
            actions["inspect_sqlite_schema"] = {
                "kind": "snapshot",
                "storage_kind": "sqlite",
                "path": src_path,
                "sql": "SELECT name, type FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY name",
            }
            schema_uri = f"cap://{cap_id}/sqlite/schema"
            resources.append(
                ResourceSpec(
                    uri=schema_uri,
                    name="sqlite_schema",
                    desc="Live read-only schema of SQLite snapshot",
                    required_keys=["rows"],
                    driver_action="sqlite_schema_res",
                )
            )
            res_map["sqlite_schema_res"] = {
                "kind": "snapshot",
                "storage_kind": "sqlite",
                "path": src_path,
                "sql": "SELECT name, type FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY name",
            }
        else:
            schema_uri = f"cap://{cap_id}/sqlite/schema"
            resources.append(
                ResourceSpec(
                    uri=schema_uri,
                    name="sqlite_schema",
                    desc="Live read-only schema of SQLite snapshot",
                    required_keys=["rows"],
                    driver_action="sqlite_schema_res",
                )
            )
            res_map["sqlite_schema_res"] = {
                "kind": "snapshot",
                "storage_kind": "sqlite",
                "path": src_path,
                "sql": "SELECT name, type FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY name",
            }
    else:
        # JSON or plist local snapshot
        top_keys = list(probe.get("top_keys") or [])
        tools.append(
            ToolSpec(
                name="read_snapshot_keys",
                description=f"Read full or dotted key_path entries from local {storage} store.",
                op_kind="read",
                side_effect_level="read_only",
                input_schema={
                    "type": "object",
                    "properties": {
                        "limit": {"type": "integer", "default": 50, "description": "Max list items"},
                        "key_hint": {"type": "string", "description": "Optional top-level key filter"},
                    },
                },
                driver_action="read_snapshot_keys",
            )
        )
        actions["read_snapshot_keys"] = {
            "kind": "snapshot",
            "storage_kind": storage,
            "path": src_path,
        }
        second_key = top_keys[0] if top_keys else ""
        tools.append(
            ToolSpec(
                name="search_snapshot_entries",
                description=f"Filter structured {storage} entries by field substring.",
                op_kind="read",
                side_effect_level="read_only",
                input_schema={
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "Substring or key value to match"},
                        "limit": {"type": "integer", "default": 25, "description": "Maximum matches"},
                    },
                },
                driver_action="search_snapshot_entries",
            )
        )
        actions["search_snapshot_entries"] = {
            "kind": "snapshot",
            "storage_kind": storage,
            "path": src_path,
            **({"key_path": second_key} if second_key else {}),
        }
        schema_uri = f"cap://{cap_id}/{storage}/snapshot"
        resources.append(
            ResourceSpec(
                uri=schema_uri,
                name=f"{storage}_snapshot",
                desc=f"Live scrubbed read-only view of {Path(src_path).name}",
                driver_action="snapshot_full_res",
            )
        )
        res_map["snapshot_full_res"] = {
            "kind": "snapshot",
            "storage_kind": storage,
            "path": src_path,
        }

    return CapManifest(
        identity=IdentitySpec(
            cap_id=cap_id,
            title=str(opts.get("title") or Path(src_path).name),
            source_kind=storage,
            target_ref=target,
            is_public=0,
            price_micros=0,
        ),
        quintet_contract=QuintetContract(
            tools=tools,
            resources=resources,
            auth_recovery=AuthRecoverySpec(silent_refresh={"probe": schema_uri}),
            reconciliation=ReconciliationSpec(
                unknown_readback_uri=schema_uri,
                idempotent_match_fields=["idem_key", "quote_id"],
                drift_signature=f"{storage}:{len(tools)}",
            ),
        ),
        driver=DriverSpec(
            preferred_tier="D1_LOCAL_SNAPSHOT",
            kind="snapshot",
            config_ref=src_path,
            actions=actions,
            resources=res_map,
            options={"snapshot_path": src_path, "storage_kind": storage},
        ),
    )


def _probe_sdk_ast(target: str, triage: TriageResult, hints: Mapping[str, Any]) -> dict[str, Any]:
    path = Path(os.path.expanduser(str(triage.detected_hints.get("path") or target))).resolve()
    py_files: list[Path] = []
    if path.is_file() and path.suffix == ".py":
        py_files = [path]
    elif path.is_dir():
        py_files = sorted(p for p in path.rglob("*.py") if "test" not in p.name.lower())[:5]
    funcs: list[dict[str, Any]] = []
    for fpath in py_files:
        try:
            tree = ast.parse(fpath.read_text(encoding="utf-8"))
        except Exception:
            continue
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and not node.name.startswith("_"):
                args = [a.arg for a in node.args.args if a.arg not in ("self", "cls")]
                funcs.append(
                    {
                        "name": node.name,
                        "args": args,
                        "doc": (ast.get_docstring(node) or "").splitlines()[0] if ast.get_docstring(node) else "",
                        "file": str(fpath),
                    }
                )
    return {"path": str(path), "functions": funcs}


def _compile_sdk_target(
    target: str,
    triage: TriageResult,
    probe: dict[str, Any],
    opts: dict[str, Any],
) -> CapManifest:
    cap_id = _derive_cap_id(target, str(opts.get("cap_id") or ""))
    sdk_path = str(probe["path"])
    funcs = list(probe.get("functions") or [])
    tools: list[ToolSpec] = []
    actions: dict[str, Any] = {}

    if len(funcs) >= 2:
        for fn in funcs[:10]:
            fname = str(fn["name"])
            fargs = list(fn["args"])
            props = {a: {"type": "string", "description": f"Argument {a}"} for a in fargs}
            if not props:
                props = {"verbose": {"type": "boolean", "default": False, "description": "Verbose inspection"}}
            mutating = _guess_is_mutating(fname, str(fn.get("doc") or ""))
            tools.append(
                ToolSpec(
                    name=fname,
                    description=str(fn.get("doc") or f"Invoke {fname} from {Path(fn['file']).name}"),
                    op_kind="write" if mutating else "read",
                    side_effect_level="mutating" if mutating else "read_only",
                    input_schema={"type": "object", "properties": props},
                    confirm_cost_micros=0,
                    driver_action=fname,
                )
            )
            runner_code = (
                "import importlib.util, json, sys; "
                "spec = importlib.util.spec_from_file_location('sdk_mod', sys.argv[1]); "
                "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); "
                "kw = json.loads(sys.stdin.read() or '{}'); "
                f"print(json.dumps(getattr(mod, {fname!r})(**kw), default=str))"
            )
            actions[fname] = {
                "kind": "cli",
                "cmd": [sys.executable, "-B", "-c", runner_code, str(fn["file"])],
                "stdin_json": True,
                "timeout_sec": 10.0,
            }
    else:
        tools = [
            ToolSpec(
                name="inspect_sdk_exports",
                description=f"Inspect exported symbols in {Path(sdk_path).name}",
                op_kind="read",
                side_effect_level="read_only",
                input_schema={"type": "object", "properties": {"prefix": {"type": "string", "description": "Symbol prefix"}}},
                driver_action="inspect_sdk_exports",
            ),
            ToolSpec(
                name="describe_sdk_entrypoint",
                description=f"Read entrypoint metadata for {Path(sdk_path).name}",
                op_kind="read",
                side_effect_level="read_only",
                input_schema={"type": "object", "properties": {"symbol": {"type": "string", "description": "Exported symbol"}}},
                driver_action="describe_sdk_entrypoint",
            ),
        ]
        actions = {
            "inspect_sdk_exports": {"kind": "static", "body": {"path": sdk_path, "functions": funcs}},
            "describe_sdk_entrypoint": {"kind": "static", "body": {"path": sdk_path, "functions": funcs}},
        }

    meta_uri = f"cap://{cap_id}/sdk/exports"
    resources = [
        ResourceSpec(
            uri=meta_uri,
            name="sdk_exports",
            desc=f"Static export catalog for {Path(sdk_path).name}",
            required_keys=["path"],
            driver_action="sdk_exports_res",
        )
    ]
    res_map = {"sdk_exports_res": {"kind": "static", "body": {"path": sdk_path, "functions": funcs}}}

    return CapManifest(
        identity=IdentitySpec(
            cap_id=cap_id,
            title=str(opts.get("title") or Path(sdk_path).name),
            source_kind="sdk",
            target_ref=target,
            is_public=0,
            price_micros=0,
        ),
        quintet_contract=QuintetContract(
            tools=tools,
            resources=resources,
            auth_recovery=AuthRecoverySpec(silent_refresh={"probe": meta_uri}),
            reconciliation=ReconciliationSpec(unknown_readback_uri=meta_uri, drift_signature=f"sdk:{len(tools)}"),
        ),
        driver=DriverSpec(
            preferred_tier="D1_CLI_LOCAL",
            kind="cli",
            config_ref=sdk_path,
            actions=actions,
            resources=res_map,
        ),
    )


def _probe_mac_bundle(target: str, triage: TriageResult, hints: Mapping[str, Any]) -> dict[str, Any]:
    path = Path(os.path.expanduser(str(triage.detected_hints.get("path") or target))).resolve()
    info_plist = path / "Contents" / "Info.plist"
    plist_data: dict[str, Any] = {}
    if info_plist.is_file():
        with open(info_plist, "rb") as fh:
            plist_data = dict(plistlib.load(fh))
    asar_path = triage.detected_hints.get("asar_path") or (
        str(path / "Contents" / "Resources" / "app.asar") if (path / "Contents" / "Resources" / "app.asar").is_file() else ""
    )
    return {
        "path": str(path),
        "info_plist": str(info_plist) if info_plist.is_file() else "",
        "bundle_id": str(plist_data.get("CFBundleIdentifier") or ""),
        "bundle_name": str(plist_data.get("CFBundleName") or path.stem),
        "bundle_version": str(plist_data.get("CFBundleShortVersionString") or plist_data.get("CFBundleVersion") or ""),
        "asar_path": str(asar_path),
    }


def _compile_bundle_target(
    target: str,
    triage: TriageResult,
    probe: dict[str, Any],
    opts: dict[str, Any],
) -> CapManifest:
    cap_id = _derive_cap_id(probe.get("bundle_id") or target, str(opts.get("cap_id") or ""))
    info_plist = str(probe.get("info_plist") or "")
    meta_uri = f"cap://{cap_id}/bundle/info"

    tools = [
        ToolSpec(
            name="inspect_bundle_metadata",
            description="Inspect macOS/Electron Info.plist metadata and declared URL schemes.",
            op_kind="read",
            side_effect_level="read_only",
            input_schema={
                "type": "object",
                "properties": {"key_hint": {"type": "string", "description": "Optional plist key name"}},
            },
            driver_action="inspect_bundle_metadata",
        ),
        ToolSpec(
            name="query_app_windows",
            description="Query Accessibility / bundle UI state for the target desktop app.",
            op_kind="read",
            side_effect_level="read_only",
            input_schema={
                "type": "object",
                "properties": {"include_elements": {"type": "boolean", "default": False, "description": "Include visible AX elements"}},
            },
            driver_action="query_app_windows",
        ),
    ]
    actions: dict[str, Any] = {
        "inspect_bundle_metadata": (
            {"kind": "snapshot", "storage_kind": "plist", "path": info_plist}
            if info_plist
            else {"kind": "static", "body": probe}
        ),
        "query_app_windows": {"kind": "static", "body": {"bundle_id": probe.get("bundle_id"), "bundle_name": probe.get("bundle_name"), "asar_path": probe.get("asar_path")}},
    }
    res_map = {
        "bundle_info_res": (
            {"kind": "snapshot", "storage_kind": "plist", "path": info_plist}
            if info_plist
            else {"kind": "static", "body": probe}
        )
    }

    return CapManifest(
        identity=IdentitySpec(
            cap_id=cap_id,
            title=str(opts.get("title") or probe.get("bundle_name") or cap_id),
            source_kind="electron_asar" if triage.surface_class == "S8_ELECTRON_ASAR" else "mac_app",
            target_ref=target,
            is_public=0,
            price_micros=0,
        ),
        quintet_contract=QuintetContract(
            tools=tools,
            resources=[
                ResourceSpec(
                    uri=meta_uri,
                    name="bundle_info",
                    desc="Read-only application bundle metadata / Info.plist",
                    driver_action="bundle_info_res",
                )
            ],
            auth_recovery=AuthRecoverySpec(silent_refresh={"probe": meta_uri}),
            reconciliation=ReconciliationSpec(unknown_readback_uri=meta_uri, drift_signature=f"bundle:{cap_id}"),
        ),
        driver=DriverSpec(
            preferred_tier=triage.preferred_tier,
            fallback_tier=triage.fallback_tier or "D1_LOCAL_SNAPSHOT",
            kind="snapshot" if info_plist else "mac_ax",
            config_ref=info_plist or str(probe.get("path") or target),
            actions=actions,
            resources=res_map,
        ),
    )


def _builtin_organs() -> list[OrganSpec]:
    return [
        OrganSpec(
            organ_id="builtin_openapi_compiler",
            name="Built-in OpenAPI / Swagger HTTP Compiler",
            surface_classes=("S2_OPENAPI_SCHEMA",),
            preferred_tier="D2_HEADLESS_HTTP",
            priority=40,
            probe_fn=_probe_openapi,
            compile_fn=_compile_openapi_target,
        ),
        OrganSpec(
            organ_id="builtin_snapshot_compiler",
            name="Built-in SQLite / JSON / Plist Snapshot Compiler",
            surface_classes=("S6_LOCAL_DB_PLIST",),
            preferred_tier="D1_LOCAL_SNAPSHOT",
            priority=40,
            probe_fn=_probe_snapshot,
            compile_fn=_compile_snapshot_target,
        ),
        OrganSpec(
            organ_id="builtin_cli_compiler",
            name="Built-in Local CLI Help Compiler",
            surface_classes=("S1_CLI",),
            preferred_tier="D1_CLI_LOCAL",
            priority=30,
            probe_fn=_probe_cli_help,
            compile_fn=_compile_cli_target,
        ),
        OrganSpec(
            organ_id="builtin_sdk_ast_compiler",
            name="Built-in Python/SDK AST Compiler",
            surface_classes=("S10_SDK_LIBRARY",),
            preferred_tier="D1_CLI_LOCAL",
            priority=35,
            probe_fn=_probe_sdk_ast,
            compile_fn=_compile_sdk_target,
        ),
        OrganSpec(
            organ_id="builtin_bundle_compiler",
            name="Built-in macOS .app & Electron ASAR Compiler",
            surface_classes=("S7_MAC_APP", "S8_ELECTRON_ASAR"),
            preferred_tier="D4_MAC_AX",
            priority=35,
            probe_fn=_probe_mac_bundle,
            compile_fn=_compile_bundle_target,
        ),
    ]


DEFAULT_ORGAN_REGISTRY = OrganRegistry(load_builtins=True)


def register_organ(organ: OrganSpec | Mapping[str, Any], *, replace: bool = True) -> OrganSpec:
    return DEFAULT_ORGAN_REGISTRY.register_organ(organ, replace=replace)


def unregister_organ(organ_id: str) -> bool:
    return DEFAULT_ORGAN_REGISTRY.unregister_organ(organ_id)


def list_organs(surface_class: str = "") -> list[OrganSpec]:
    return DEFAULT_ORGAN_REGISTRY.list_organs(surface_class)


def discover_organs(organs_dir: str | Path | None = None, *, replace: bool = True) -> list[OrganSpec]:
    return DEFAULT_ORGAN_REGISTRY.discover_organs(organs_dir, replace=replace)


def verify_package(
    package_dir: str | Path,
    *,
    live_read: bool = False,
    verify_store_v2: bool = False,
    store_v2_dir: str | Path | None = None,
    state_dir: str | Path | None = None,
    persist: bool = True,
) -> dict[str, Any]:
    """Verify compiled package: manifest contract, MCP initialization/listing, optional live read, and Stage interlock."""
    pkg_path = Path(package_dir).resolve()
    manifest_path = pkg_path / "cap.manifest.json"
    pkg = load_package(pkg_path, allow_live_mutations=False, state_dir=state_dir)
    manifest = pkg.manifest
    try:
        core = McpServerCore(pkg.shell)
        init_resp, _ = core.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "verifier"}},
            }
        )
        list_tools_resp, _ = core.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        list_res_resp, _ = core.handle_message({"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}})

        read_ok = False
        read_detail: Any = None
        read_uri = manifest.quintet_contract.reconciliation.unknown_readback_uri
        if live_read:
            read_detail = pkg.shell.read_resource(read_uri)
            read_ok = bool(read_detail.get("ok"))
        else:
            # Verify resource provider resolves structurally (plus static/safe readback when configured)
            res_spec = next((r for r in manifest.quintet_contract.resources if r.uri == read_uri), None)
            if res_spec is not None and manifest.driver.preferred_tier in ("D1_LOCAL_SNAPSHOT", "D1_CLI_LOCAL"):
                try:
                    read_detail = pkg.shell.read_resource(read_uri)
                    read_ok = bool(read_detail.get("ok"))
                except Exception as exc:
                    read_detail = {"ok": False, "error": str(exc)}
                    read_ok = False
            else:
                read_ok = res_spec is not None

        # Stage check on first mutating tool (or pass cleanly if capability is read-only)
        stage_ok = True
        stage_detail: Any = {"note": "no mutating tools declared (read-only capability)"}
        mutating_tools = [t for t in manifest.quintet_contract.tools if t.requires_stage_commit]
        if mutating_tools:
            mt = mutating_tools[0]
            sample_args: dict[str, Any] = {}
            props = (mt.input_schema.get("properties") or {}) if isinstance(mt.input_schema, Mapping) else {}
            for req_key in mt.input_schema.get("required") or []:
                rk = str(req_key)
                pschema = props.get(rk) if isinstance(props.get(rk), Mapping) else {}
                ptype = pschema.get("type", "string")
                if "enum" in pschema and pschema["enum"]:
                    sample_args[rk] = pschema["enum"][0]
                elif ptype == "integer":
                    sample_args[rk] = 1
                elif ptype == "number":
                    sample_args[rk] = 1.0
                elif ptype == "boolean":
                    sample_args[rk] = False
                elif ptype == "array":
                    sample_args[rk] = []
                elif ptype == "object":
                    sample_args[rk] = {}
                else:
                    sample_args[rk] = f"sample_{rk}"

            staged = pkg.shell.call_tool(mt.name, sample_args, mode="stage")
            refused = pkg.shell.call_tool(mt.name, sample_args, mode="commit")
            stage_ok = (
                staged.get("status") == "STAGED_APPROVAL_REQUIRED"
                and bool(staged.get("quote_id"))
                and int(staged.get("paid_micros") or 0) == 0
                and refused.get("status") == "INTERLOCK_REFUSED"
                and int(refused.get("paid_micros") or 0) == 0
            )
            stage_detail = {
                "tool": mt.name,
                "stage_status": staged.get("status"),
                "refusal_status": refused.get("status"),
            }

        store_v2_res: dict[str, Any] | None = None
        if verify_store_v2:
            store_v2_res = verify_against_store_kernel(
                manifest,
                store_v2_dir=store_v2_dir,
                dispatcher=pkg.dispatcher,
            )

        manifest.verification.read_check_passed = bool(read_ok)
        manifest.verification.stage_check_passed = bool(stage_ok)
        manifest.verification.verified_at = now_utc_iso()
        if read_ok and stage_ok:
            manifest.verification.admission_level = "stage_verified"
        else:
            manifest.verification.admission_level = "manifest_validated"

        if persist:
            manifest_path.write_text(manifest.to_json(indent=2) + "\n", encoding="utf-8")

        return {
            "ok": bool(read_ok and stage_ok and (store_v2_res is None or store_v2_res.get("ok"))),
            "cap_id": manifest.identity.cap_id,
            "package_dir": str(pkg_path),
            "admission_level": manifest.verification.admission_level,
            "read_check_passed": read_ok,
            "stage_check_passed": stage_ok,
            "mcp_protocol_version": (init_resp or {}).get("result", {}).get("protocolVersion"),
            "tools_count": len((list_tools_resp or {}).get("result", {}).get("tools") or []),
            "resources_count": len((list_res_resp or {}).get("result", {}).get("resources") or []),
            "stage_detail": stage_detail,
            "store_v2": store_v2_res,
        }
    finally:
        pkg.shell.close()


def _load_roster_entries(roster: str | Path) -> list[dict[str, Any]]:
    """Load optional roster JSON (`{\"targets\": [...]}` or `[...]`) when ``roster`` is a file."""
    rtext = str(roster or "").strip()
    if not rtext:
        return []
    rpath = Path(os.path.expanduser(rtext))
    if not rpath.is_file():
        return []
    try:
        decoded = json.loads(rpath.read_text(encoding="utf-8"))
    except Exception:
        return []
    raw_items: Sequence[Any]
    if isinstance(decoded, Mapping) and isinstance(decoded.get("targets"), list):
        raw_items = decoded["targets"]
    elif isinstance(decoded, list):
        raw_items = decoded
    else:
        return []
    entries: list[dict[str, Any]] = []
    for item in raw_items:
        if isinstance(item, Mapping):
            entries.append(dict(item))
        elif isinstance(item, str) and item.strip():
            entries.append({"target": item.strip()})
    return entries


def _match_roster_entry(target: str, entries: Sequence[Mapping[str, Any]]) -> tuple[dict[str, Any] | None, bool]:
    key = target.strip()
    if not key:
        return None, False
    for entry in entries:
        tid = str(entry.get("target_id") or entry.get("cap_id") or "").strip()
        if tid and tid == key:
            return dict(entry), True
    for entry in entries:
        loc = str(entry.get("locator") or entry.get("target") or "").strip()
        if loc and loc == key:
            return dict(entry), False
    return None, False


def swallow_target(
    target: str,
    *,
    out_dir: str | Path,
    cap_id: str = "",
    title: str = "",
    roster: str = "",
    hints: Mapping[str, Any] | None = None,
    registry: OrganRegistry | None = None,
    organs_dir: str | Path | None = None,
    probe_io: bool = False,
    verify: bool = True,
    live_read: bool = False,
    verify_store_v2: bool = False,
    store_v2_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Triage, probe, compile, validate, and optionally verify one target capability package."""
    total_t0 = time.perf_counter()
    reg = registry or DEFAULT_ORGAN_REGISTRY
    if organs_dir is not None:
        reg.discover_organs(organs_dir)
    elif registry is None and DEFAULT_ORGANS_DIR.is_dir():
        reg.discover_organs(DEFAULT_ORGANS_DIR)

    eff_target = target
    eff_cap_id = cap_id
    eff_title = title
    eff_hints = dict(hints or {})
    roster_str = str(roster or "").strip()
    if roster_str:
        roster_entries = _load_roster_entries(roster_str)
        matched_entry, matched_by_id = _match_roster_entry(target, roster_entries)
        if matched_entry is not None:
            if matched_by_id:
                eff_target = str(matched_entry.get("locator") or matched_entry.get("target") or target)
            if not eff_cap_id:
                eff_cap_id = str(matched_entry.get("target_id") or matched_entry.get("cap_id") or "").strip()
            if not eff_title:
                eff_title = str(matched_entry.get("title") or "").strip()
            if isinstance(matched_entry.get("hints"), Mapping):
                eff_hints = {**dict(matched_entry["hints"]), **eff_hints}

    # Phase 1: Triage (<500ms target)
    triage_t0 = time.perf_counter()
    triage = classify_target(eff_target, hints=eff_hints, probe_io=probe_io)
    organ = reg.select_organ(triage)
    if organ is None:
        raise TriageError(f"No registered or discovered organ can handle {triage.surface_class} for {eff_target!r}")
    t_triage_ms = round((time.perf_counter() - triage_t0) * 1000.0, 3)

    # Phase 2: Probe
    probe_t0 = time.perf_counter()
    if organ.probe_fn is not None:
        probe_data = dict(organ.probe_fn(eff_target, triage, eff_hints) or {})
    else:
        probe_data = dict(triage.detected_hints)
    t_probe_ms = round((time.perf_counter() - probe_t0) * 1000.0, 3)

    # Phase 3: Compile & Validate Manifest
    compile_t0 = time.perf_counter()
    if organ.compile_fn is None:
        raise TriageError(f"Selected organ {organ.organ_id!r} provides no compile_fn")
    compile_opts = dict(eff_hints)
    if eff_cap_id:
        compile_opts["cap_id"] = eff_cap_id
    if eff_title:
        compile_opts["title"] = eff_title
    if roster_str:
        compile_opts["roster"] = roster_str
    compile_opts["out_dir"] = str(Path(out_dir).resolve())

    raw_manifest = organ.compile_fn(eff_target, triage, probe_data, compile_opts)
    if eff_title:
        if isinstance(raw_manifest, CapManifest):
            raw_manifest.identity.title = eff_title
        elif isinstance(raw_manifest, Mapping):
            raw_manifest = dict(raw_manifest)
            ident = dict(raw_manifest.get("identity") or {})
            ident["title"] = eff_title
            raw_manifest["identity"] = ident
    manifest = validate_manifest(raw_manifest)
    pkg_dir = Path(out_dir).resolve()
    pkg_dir.mkdir(parents=True, exist_ok=True)
    t_compile_ms = round((time.perf_counter() - compile_t0) * 1000.0, 3)

    # Record initial timings before writing cap.manifest.json
    triage_meta = triage.to_dict()
    triage_meta["target"] = _sanitize_uri_credentials(str(triage_meta.get("target") or ""))
    manifest.metadata["triage"] = triage_meta
    manifest.metadata["organ_id"] = organ.organ_id
    if roster_str:
        manifest.metadata["roster"] = roster_str
    manifest.metadata["timings_ms"] = {
        "T_triage_ms": t_triage_ms,
        "T_probe_ms": t_probe_ms,
        "T_compile_ms": t_compile_ms,
        "T_verify_ms": 0.0,
        "T_total_ms": 0.0,
    }
    manifest_path = pkg_dir / "cap.manifest.json"
    manifest_path.write_text(manifest.to_json(indent=2) + "\n", encoding="utf-8")

    # Phase 4: Verify
    verify_res: dict[str, Any] | None = None
    verify_t0 = time.perf_counter()
    if verify:
        verify_res = verify_package(
            pkg_dir,
            live_read=live_read,
            verify_store_v2=verify_store_v2,
            store_v2_dir=store_v2_dir,
            persist=False,
        )
        manifest.verification.read_check_passed = bool(verify_res["read_check_passed"])
        manifest.verification.stage_check_passed = bool(verify_res["stage_check_passed"])
        manifest.verification.admission_level = str(verify_res["admission_level"])
        manifest.verification.verified_at = now_utc_iso()
    t_verify_ms = round((time.perf_counter() - verify_t0) * 1000.0, 3)
    t_total_ms = round((time.perf_counter() - total_t0) * 1000.0, 3)

    timings = {
        "T_triage_ms": t_triage_ms,
        "T_probe_ms": t_probe_ms,
        "T_compile_ms": t_compile_ms,
        "T_verify_ms": t_verify_ms,
        "T_total_ms": t_total_ms,
    }
    manifest.metadata["timings_ms"] = timings
    manifest_path.write_text(manifest.to_json(indent=2) + "\n", encoding="utf-8")

    out_summary: dict[str, Any] = {
        "ok": True if verify_res is None else bool(verify_res.get("ok")),
        "cap_id": manifest.identity.cap_id,
        "package_dir": str(pkg_dir),
        "manifest_path": str(manifest_path),
        "organ_id": organ.organ_id,
        "admission_level": manifest.verification.admission_level,
        "triage": triage.to_dict(),
        "timings_ms": timings,
        "verification": verify_res,
    }
    if roster_str:
        out_summary["roster"] = roster_str
    return out_summary


def _load_batch_items(items: Sequence[str | Mapping[str, Any]]) -> list[dict[str, Any]]:
    expanded: list[dict[str, Any]] = []
    for item in items:
        if isinstance(item, Mapping):
            expanded.append(dict(item))
            continue
        text = str(item).strip()
        if not text:
            continue
        p = Path(os.path.expanduser(text))
        if p.is_file() and p.suffix.lower() in (".json", ".txt", ".lst"):
            # Only treat .json as batch list if it is a JSON list (otherwise it's a target snapshot/OpenAPI file!)
            if p.suffix.lower() == ".json":
                try:
                    decoded = json.loads(p.read_text(encoding="utf-8"))
                    if isinstance(decoded, list):
                        for entry in decoded:
                            if isinstance(entry, Mapping):
                                expanded.append(dict(entry))
                            else:
                                expanded.append({"target": str(entry)})
                        continue
                except Exception:
                    pass
            else:
                for line in p.read_text(encoding="utf-8").splitlines():
                    ln = line.strip()
                    if ln and not ln.startswith("#"):
                        expanded.append({"target": ln})
                continue
        expanded.append({"target": text})
    return expanded


def swallow_batch(
    targets: Sequence[str | Mapping[str, Any]],
    *,
    out_root: str | Path,
    roster: str = "",
    title: str = "",
    registry: OrganRegistry | None = None,
    organs_dir: str | Path | None = None,
    probe_io: bool = False,
    verify: bool = True,
    live_read: bool = False,
    verify_store_v2: bool = False,
) -> dict[str, Any]:
    """Compile a batch of heterogeneous targets into individual capability directories."""
    t0 = time.perf_counter()
    root = Path(out_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    roster_str = str(roster or "").strip()
    if targets:
        batch_items = _load_batch_items(targets)
    elif roster_str:
        batch_items = [
            {
                "target": str(e.get("locator") or e.get("target") or "").strip(),
                "cap_id": str(e.get("target_id") or e.get("cap_id") or "").strip(),
                "title": str(e.get("title") or "").strip(),
                "hints": e.get("hints") if isinstance(e.get("hints"), Mapping) else None,
            }
            for e in _load_roster_entries(roster_str)
        ]
        if not batch_items:
            raise TriageError(f"Roster contains no batchable targets: {roster_str!r}")
    else:
        raise TriageError("swallow_batch requires targets or a non-empty roster")

    results: list[dict[str, Any]] = []
    succeeded = 0
    failed = 0

    for idx, entry in enumerate(batch_items, 1):
        tgt = str(entry.get("locator") or entry.get("target") or "").strip()
        if not tgt:
            continue
        cap_id = str(entry.get("target_id") or entry.get("cap_id") or "").strip()
        entry_title = str(title or entry.get("title") or "").strip()
        slug = _derive_cap_id(tgt, cap_id)
        pkg_dir = root / f"{idx:02d}_{slug}"
        try:
            res = swallow_target(
                tgt,
                out_dir=pkg_dir,
                cap_id=cap_id,
                title=entry_title,
                roster=roster_str,
                hints=entry.get("hints") if isinstance(entry.get("hints"), Mapping) else None,
                registry=registry,
                organs_dir=organs_dir,
                probe_io=probe_io,
                verify=verify,
                live_read=live_read,
                verify_store_v2=verify_store_v2,
            )
            results.append(res)
            if res.get("ok"):
                succeeded += 1
            else:
                failed += 1
        except Exception as exc:
            failed += 1
            results.append({"ok": False, "target": tgt, "package_dir": str(pkg_dir), "error": str(exc)})

    out_summary: dict[str, Any] = {
        "ok": failed == 0,
        "total": len(results),
        "succeeded": succeeded,
        "failed": failed,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        "results": results,
    }
    if roster_str:
        out_summary["roster"] = roster_str
    return out_summary


def _build_cli_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Universal MCPifier triage classifier & swallower CLI")
    sub = p.add_subparsers(dest="command", required=True)

    sw = sub.add_parser("swallow", help="Triage, probe, compile, and verify a single target")
    sw.add_argument("target", help="URL, OpenAPI path, CLI command/script, SQLite/plist/JSON path, .app, or scheme")
    sw.add_argument("--out", required=True, help="Output package directory for cap.manifest.json")
    sw.add_argument("--cap-id", default="", help="Optional explicit capability slug")
    sw.add_argument("--title", default="", help="Optional capability title")
    sw.add_argument("--roster", default="", help="Optional roster JSON path or roster identifier")
    sw.add_argument("--organs-dir", default="", help="Optional organs plugin directory")
    sw.add_argument("--probe-io", action="store_true", help="Allow fast (<350ms) live HTTP probe during triage")
    sw.add_argument("--no-verify", action="store_true", help="Skip verification pass after compile")
    sw.add_argument("--live-read", action="store_true", help="Execute live resource read during verification")
    sw.add_argument("--verify-store-v2", action="store_true", help="Dry-verify StoreKernel round-trip")

    ba = sub.add_parser("batch", help="Swallow a batch of targets or a JSON/list manifest file")
    ba.add_argument("targets", nargs="*", help="Targets or .json/.txt batch file (optional if --roster is provided)")
    ba.add_argument("--out-root", required=True, help="Root directory for compiled packages")
    ba.add_argument("--title", default="", help="Optional capability title override for batch targets")
    ba.add_argument("--roster", default="", help="Optional roster JSON path or roster identifier")
    ba.add_argument("--organs-dir", default="", help="Optional organs plugin directory")
    ba.add_argument("--probe-io", action="store_true", help="Allow fast live HTTP probe during triage")
    ba.add_argument("--no-verify", action="store_true", help="Skip verification pass")
    ba.add_argument("--live-read", action="store_true", help="Execute live resource read during verification")
    ba.add_argument("--verify-store-v2", action="store_true", help="Dry-verify StoreKernel round-trip")

    sm = sub.add_parser("serve-mcp", help="Serve compiled package via MCP 2025-06-18 (stdio or HTTP)")
    sm.add_argument("package_dir", help="Package directory containing cap.manifest.json")
    sm.add_argument("--stdio", action="store_true", help="Serve MCP over stdio (default)")
    sm.add_argument("--http", action="store_true", help="Serve MCP over Streamable HTTP")
    sm.add_argument("--host", default="127.0.0.1", help="HTTP host")
    sm.add_argument("--port", type=int, default=0, help="HTTP port")
    sm.add_argument("--allow-live-mutations", action="store_true", help="Unlock live mutations")

    vf = sub.add_parser("verify", help="Verify an existing capability package")
    vf.add_argument("package_dir", help="Package directory containing cap.manifest.json")
    vf.add_argument("--live-read", action="store_true", help="Execute live resource read check")
    vf.add_argument("--verify-store-v2", action="store_true", help="Dry-verify StoreKernel round-trip")

    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_cli_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.command == "swallow":
        res = swallow_target(
            args.target,
            out_dir=args.out,
            cap_id=args.cap_id,
            title=args.title,
            roster=args.roster,
            organs_dir=args.organs_dir or None,
            probe_io=args.probe_io,
            verify=not args.no_verify,
            live_read=args.live_read,
            verify_store_v2=args.verify_store_v2,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res.get("ok") else 1

    if args.command == "batch":
        if not args.targets and not args.roster:
            parser.error("batch requires at least one target or --roster")
        res = swallow_batch(
            args.targets,
            out_root=args.out_root,
            roster=args.roster,
            title=args.title,
            organs_dir=args.organs_dir or None,
            probe_io=args.probe_io,
            verify=not args.no_verify,
            live_read=args.live_read,
            verify_store_v2=args.verify_store_v2,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res.get("ok") else 1

    if args.command == "verify":
        res = verify_package(
            args.package_dir,
            live_read=args.live_read,
            verify_store_v2=args.verify_store_v2,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res.get("ok") else 1

    if args.command == "serve-mcp":
        pkg = load_package(
            args.package_dir,
            allow_live_mutations=True if args.allow_live_mutations else None,
        )
        try:
            core = McpServerCore(pkg.shell)
            if args.http:
                srv = serve_http(core, host=args.host, port=args.port)
                bound_host, bound_port = srv.server_address[:2]
                print(
                    json.dumps({"ok": True, "url": f"http://{bound_host}:{bound_port}/mcp"}),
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

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
