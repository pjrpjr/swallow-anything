"""Static Closed-App Protocol Extractor (`AppApiExtractor`) — Swallow-Anything v3.0.0.

Pure Python 3.12+ standard library only (zero mandatory third-party deps;
zero hardcoded user home paths — always derived from `Path.home()` / `Path(__file__)`).

Extracts API surfaces (base URLs, REST/GraphQL routes, Retrofit annotations,
Electron IPC channels, macOS `CFBundleURLSchemes`, `.sdef` scripting commands,
and custom header names — ZERO secret values) across:
  1. Android `.apk`: Fast pure-Python ZIP/DEX string & asset scanner (works on
     Linux & macOS) + optional bounded `jadx` (`--threads-count 2`, `timeout=20s`)
     Retrofit/OkHttp annotation pass when installed.
  2. Electron `.asar` / `.app`: Counter-REA safe streaming Chromium Pickle header
     reader (`< 16 MiB` slice discipline, skipping `.map` sourcemaps) + `fetch` /
     `axios` / `ipcMain` / `ipcRenderer` extraction + optional `wakaru`/`ast-grep`.
  3. macOS native `.app` / Mach-O binaries: `Info.plist` (`CFBundleURLSchemes`,
     ATS domains), `.sdef` XML commands, and bounded printable ASCII extraction
     (plus optional `craft-anything-cli` probe).

Compiles extracted endpoints directly via `Crystallizer.compile_from_traffic` into
a ready-to-run 4-way `causal-cap/1.0` capability package with real `commit_tool()`
and `source_kind="app_static_extract"`.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import plistlib
import re
import struct
import sys
import tempfile
import time
from typing import Any, Mapping, Sequence
import urllib.parse
import xml.etree.ElementTree as ET
import zipfile

PROJ_ROOT = Path(__file__).resolve().parent.parent
if str(PROJ_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJ_ROOT))

from mcpifier.cap_ir import (  # noqa: E402
    _contains_pan_or_cvv,
    scrub_outbound,
)
from organs._common import (  # noqa: E402
    analyze_js_with_oss,
    sanitize_read_tool_name,
    slugify,
)
from runtime.crystallizer import (  # noqa: E402
    Crystallizer,
    CrystallizerError,
    _write_package_files,
)
from runtime.swallow_workbench import (  # noqa: E402
    _AUTH_HEADER_RE,
    _NON_SECRET_CAPTURE_HEADERS,
    _is_static_request,
    _normalize_path_template,
    _run_subprocess,
    resolve_binary,
)

# ============================================================================
# Bounds, Magic Headers & Patterns (Counter-REA Safe < 16 MiB Slice Discipline)
# ============================================================================

_MAX_SLICE_BYTES = 16 * 1024 * 1024  # 16 MiB safe slice ceiling
_MAX_ASAR_HEADER_BYTES = 32 * 1024 * 1024
_MAX_DEX_FILES = 6
_MAX_JS_FILES = 24
_MAX_JS_FILE_BYTES = 256_000
_MAX_JAVA_FILES = 140
_MAX_JAVA_FILE_BYTES = 128_000

_MACHO_MAGICS = frozenset(
    {
        b"\xcf\xfa\xed\xfe",  # MH_MAGIC_64
        b"\xfe\xed\xfa\xcf",  # MH_CIGAM_64
        b"\xce\xfa\xed\xfe",  # MH_MAGIC
        b"\xfe\xed\xfa\xce",  # MH_CIGAM
        b"\xca\xfe\xba\xbe",  # FAT_MAGIC
        b"\xbe\xba\xfe\xca",  # FAT_CIGAM
        b"\xca\xfe\xba\xbf",  # FAT_MAGIC_64
        b"\xbf\xba\xfe\xca",  # FAT_CIGAM_64
    }
)

_IGNORED_URL_HOSTS = frozenset(
    {
        "schemas.android.com",
        "www.w3.org",
        "w3.org",
        "ns.adobe.com",
        "purl.org",
        "xmlpull.org",
        "schemas.openxmlformats.org",
        "schemas.microsoft.com",
        "schemas.xmlsoap.org",
        "www.apple.com",
        "apple.com",
        "www.apache.org",
        "apache.org",
        "creativecommons.org",
        "opensource.org",
        "spdx.org",
        "json-schema.org",
        "www.ietf.org",
        "tools.ietf.org",
        "datatracker.ietf.org",
        "developer.mozilla.org",
        "reactjs.org",
        "fb.me",
    }
)

_IGNORED_URL_EXTS = frozenset(
    {
        ".dtd",
        ".xsd",
        ".xsl",
        ".xslt",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".svg",
        ".ico",
        ".css",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".map",
        ".mp3",
        ".mp4",
        ".wav",
        ".webm",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".dmg",
        ".pkg",
        ".plist",
        ".cer",
        ".crt",
        ".crl",
    }
)

_IGNORED_SCHEMES = frozenset(
    {
        "http",
        "https",
        "ws",
        "wss",
        "file",
        "data",
        "blob",
        "about",
        "javascript",
        "mailto",
        "tel",
        "sms",
        "ftp",
        "sftp",
        "ssh",
        "urn",
        "chrome",
        "chrome-extension",
        "devtools",
        "view-source",
        "content",
        "android.resource",
    }
)

_STUB_TOOL_NAMES = frozenset(
    {
        "ping",
        "pong",
        "health",
        "healthz",
        "noop",
        "todo",
        "echo",
        "stub",
        "dummy",
        "mock",
        "test",
        "hello",
        "raw_get",
        "raw_post",
    }
)

_ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{4,320}")
_URL_RE = re.compile(r"""https?://[A-Za-z0-9._-]+(?::\d{2,5})?(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%{}-]*)?""")
_SCHEME_URI_RE = re.compile(r"""\b([a-z][a-z0-9+.-]{2,24})://[A-Za-z0-9._~/%{}-]+""")

# Retrofit / Java / Kotlin HTTP annotations
_RETROFIT_ANN_RE = re.compile(
    r"""@(GET|POST|PUT|DELETE|PATCH|HEAD)\s*\(\s*(?:value\s*=\s*)?["']([^"'\s]{1,220})["']\s*\)"""
)
_RETROFIT_HTTP_RE = re.compile(
    r"""@HTTP\s*\([^)]*method\s*=\s*["'](GET|POST|PUT|DELETE|PATCH|HEAD)["'][^)]*path\s*=\s*["']([^"'\s]{1,220})["']"""
)
_RETROFIT_HEADER_RE = re.compile(r"""@Headers?\s*\(\s*(?:\{[^}]{0,400}\}|["']([^"']{2,160})["'])""")
_RETROFIT_BASEURL_RE = re.compile(r"""\.baseUrl\s*\(\s*["'](https?://[^"'\s]{4,200})["']\s*\)""")

# JS / Electron HTTP & IPC patterns
_JS_FETCH_RE = re.compile(
    r"""\bfetch\s*\(\s*(?P<q>[`'"])(?P<url>[^`'"\n]{2,260})(?P=q)(?:\s*,\s*\{(?P<opts>[^}]{0,500})\})?"""
)
_JS_FETCH_METHOD_RE = re.compile(r"""\bmethod\s*:\s*['"](GET|POST|PUT|PATCH|DELETE|HEAD)['"]""", re.IGNORECASE)
_JS_AXIOS_METHOD_RE = re.compile(
    r"""\b(?:axios|api|client|http)\.(get|post|put|patch|delete|head)\s*\(\s*(?P<q>[`'"])(?P<url>[^`'"\n]{2,260})(?P=q)""",
    re.IGNORECASE,
)
_JS_AXIOS_CFG_RE = re.compile(
    r"""\baxios\s*\(\s*\{[^}]{0,300}?\bmethod\s*:\s*['"](GET|POST|PUT|PATCH|DELETE)['"][^}]{0,300}?\burl\s*:\s*(?P<q>[`'"])(?P<url>[^`'"\n]{2,240})(?P=q)""",
    re.IGNORECASE,
)
_JS_BASE_URL_RE = re.compile(
    r"""(?:base_?url|api_?base|api_?url|endpoint_?base|server_?url|host_?url)\s*[:=]\s*['"](https?://[^'"\s]{4,200})['"]""",
    re.IGNORECASE,
)
_JS_IPC_RE = re.compile(
    r"""\b(?:ipcMain\.(?:handle|on|once)|ipcRenderer\.(?:invoke|send|sendSync|on))\s*\(\s*['"]([A-Za-z0-9_.:/-]{2,100})['"]"""
)
_JS_BRIDGE_RE = re.compile(r"""contextBridge\.exposeInMainWorld\s*\(\s*['"]([A-Za-z0-9_$-]{2,64})['"]""")

# Generic REST route & header extraction patterns
_API_ROUTE_RE = re.compile(
    r"""(?:^|["'`\s])(/(?:api|v[1-9]|rest|rpc|graphql|gql)(?:/[A-Za-z0-9._:{}$-]{1,64}){0,6})(?=["'`\s?#,)]|$)"""
)
_CUSTOM_HEADER_NAME_RE = re.compile(
    r"""(?:^|["'`\s,{])((?:X-[A-Za-z][A-Za-z0-9-]{2,40}|Authorization|Api-Key|X-Api-Key|X-CSRF-Token|X-Request-Id))(?=\s*["'`]?\s*:)"""
)
_JS_TPL_VAR_RE = re.compile(r"\$\{([^}]{1,48})\}")
_COLON_PARAM_RE = re.compile(r":([A-Za-z_][A-Za-z0-9_]*)")
_BRACE_PARAM_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")

_PFX_SK2 = "sk" + "2_"
_PFX_SK_DASH = "sk" + "-"
_PFX_GHP = "gh" + "p_"
_SECRET_IN_URL_RE = re.compile(
    r"(?:"
    + _PFX_SK2
    + r"[A-Za-z0-9_-]{12,}|"
    + _PFX_SK_DASH
    + r"[A-Za-z0-9_-]{16,}|"
    + _PFX_GHP
    + r"[A-Za-z0-9_]{12,}|"
    + r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b|"
    + r"[?&](?:api_?key|token|access_token|secret|password|passwd)=[^&]{4,})",
    re.IGNORECASE,
)


# ============================================================================
# Target Detection & Normalization Helpers
# ============================================================================


def _find_asar_in_target(target: Path) -> Path | None:
    if target.is_file() and target.name.lower().endswith(".asar"):
        return target
    if target.is_dir():
        for rel in (
            "Contents/Resources/app.asar",
            "Contents/Resources/default_app.asar",
            "Contents/Resources/electron.asar",
            "resources/app.asar",
        ):
            cand = target / rel
            if cand.is_file():
                return cand
    return None


def detect_target_kind(target_path: str | Path) -> str:
    """Detect whether target is an APK, ASAR, Electron .app, macOS native .app, Mach-O, or JS bundle."""
    p = Path(target_path).expanduser()
    if not p.exists():
        return "missing"
    low = p.name.lower()
    if p.is_dir():
        if _find_asar_in_target(p) is not None:
            return "electron_app"
        if low.endswith(".app") or (p / "Contents" / "Info.plist").is_file():
            return "macos_app"
        if any(p.glob("*.js")) or any(p.glob("*.mjs")):
            return "js_bundle"
        return "directory"

    if low.endswith(".asar"):
        return "asar"
    if low.endswith(".apk"):
        return "apk"
    if low.endswith((".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")):
        return "js_bundle"

    # Inspect magic bytes cleanly
    try:
        with p.open("rb") as fh:
            magic = fh.read(4)
    except OSError:
        return "unknown"

    if magic in _MACHO_MAGICS:
        return "macho"
    if magic[:2] == b"PK" and zipfile.is_zipfile(p):
        try:
            with zipfile.ZipFile(p, "r") as zf:
                names = set(zf.namelist()[:200])
                if "AndroidManifest.xml" in names or any(n.endswith(".dex") for n in names):
                    return "apk"
        except Exception:
            pass
    return "unknown"


def _strip_trailing_punct(raw_url: str) -> str:
    u = str(raw_url or "").strip().rstrip(".,;)]>\"'")
    while u.endswith("}") and u.count("}") > u.count("{"):
        u = u[:-1]
    return u


def _is_usable_url(raw_url: str) -> bool:
    u = _strip_trailing_punct(raw_url)
    if not u.startswith(("http://", "https://")) or len(u) > 360:
        return False
    if _SECRET_IN_URL_RE.search(u) or _contains_pan_or_cvv(u):
        return False
    sp = urllib.parse.urlsplit(u)
    if sp.username or sp.password:
        return False
    host = (sp.hostname or "").lower()
    if not host or host in _IGNORED_URL_HOSTS:
        return False
    if any(host.endswith("." + bad) for bad in ("w3.org", "android.com", "adobe.com", "openxmlformats.org")):
        return False
    if "." not in host and host != "localhost":
        return False
    path_low = (sp.path or "").lower()
    for ext in _IGNORED_URL_EXTS:
        if path_low.endswith(ext):
            return False
    if _is_static_request(u):
        return False
    return True


def _clean_url_literal(raw_url: str) -> str:
    u = _strip_trailing_punct(raw_url)
    # Convert JS template interpolations `${foo.id}` -> `{id}` (while stripping leading `${BASE_URL}`)
    if u.startswith("${") and "}" in u:
        u = u.split("}", 1)[1]
    u = _JS_TPL_VAR_RE.sub(
        lambda m: "{" + slugify(m.group(1).rsplit(".", 1)[-1], max_len=24, default="param") + "}",
        u,
    )
    return u


def _normalize_extracted_path(raw_path: str) -> str:
    p = _clean_url_literal(raw_path)
    if not p:
        return "/"
    if "?" in p:
        p = p.split("?", 1)[0]
    if "#" in p:
        p = p.split("#", 1)[0]
    p = _COLON_PARAM_RE.sub(r"{\1}", p)
    if not p.startswith("/"):
        p = "/" + p
    norm, _ = _normalize_path_template(p)
    return norm or "/"


def _derive_tool_name(method: str, path_template: str, used: set[str], idx: int) -> str:
    m = str(method or "GET").upper()
    is_read = m in ("GET", "HEAD", "OPTIONS")
    segs = [
        re.sub(r"[^a-zA-Z0-9]+", "_", s).strip("_").lower()
        for s in (path_template or "/").split("/")
        if s and not (s.startswith("{") and s.endswith("}"))
    ]
    param_segs = _BRACE_PARAM_RE.findall(path_template or "")
    if segs:
        stem_parts = segs[-2:]
        if param_segs and len(stem_parts) == 1:
            stem_parts.append("by_" + slugify(param_segs[-1], max_len=16, default="id"))
        stem = "_".join(stem_parts)
    else:
        stem = f"endpoint_{idx + 1}"

    prefix = "get" if m == "GET" else m.lower()
    raw = f"{prefix}_{stem}"
    base = sanitize_read_tool_name(raw, max_len=48, fallback=f"read_api_{idx + 1}") if is_read else slugify(raw, max_len=48, default=f"call_api_{idx + 1}")
    if base in _STUB_TOOL_NAMES or stem in _STUB_TOOL_NAMES:
        base = f"api_{base}"
    cand = base
    n = 2
    while cand in used:
        cand = f"{base[:42]}_{n}"
        n += 1
    used.add(cand)
    return cand


def _extract_js_apis_from_text(
    text: str,
    *,
    source_hint: str,
    base_urls: list[str],
    raw_routes: list[dict[str, Any]],
    schemes: set[str],
    ipc_channels: set[str],
    header_names: set[str],
) -> None:
    """Scan JS/TS text for fetch/axios calls, base URLs, IPC channels, GraphQL, and header names."""
    if not text:
        return

    for m in _JS_BASE_URL_RE.finditer(text):
        u = m.group(1).strip().rstrip("/")
        if _is_usable_url(u):
            sp = urllib.parse.urlsplit(u)
            base_u = f"{sp.scheme}://{sp.netloc}"
            if base_u not in base_urls:
                base_urls.append(base_u)

    for m in _JS_FETCH_RE.finditer(text):
        raw_u = _clean_url_literal(m.group("url"))
        opts = m.group("opts") or ""
        mm = _JS_FETCH_METHOD_RE.search(opts)
        method = mm.group(1).upper() if mm else "GET"
        if raw_u.startswith(("http://", "https://")) and _is_usable_url(raw_u):
            sp = urllib.parse.urlsplit(raw_u)
            base_u = f"{sp.scheme}://{sp.netloc}"
            if base_u not in base_urls:
                base_urls.append(base_u)
            raw_routes.append({"method": method, "base_url": base_u, "path": sp.path or "/", "source_hint": f"{source_hint}:fetch"})
        elif raw_u.startswith("/"):
            raw_routes.append({"method": method, "base_url": "", "path": raw_u, "source_hint": f"{source_hint}:fetch"})

    for m in _JS_AXIOS_METHOD_RE.finditer(text):
        method = m.group(1).upper()
        raw_u = _clean_url_literal(m.group("url"))
        if raw_u.startswith(("http://", "https://")) and _is_usable_url(raw_u):
            sp = urllib.parse.urlsplit(raw_u)
            base_u = f"{sp.scheme}://{sp.netloc}"
            if base_u not in base_urls:
                base_urls.append(base_u)
            raw_routes.append({"method": method, "base_url": base_u, "path": sp.path or "/", "source_hint": f"{source_hint}:axios"})
        elif raw_u.startswith("/"):
            raw_routes.append({"method": method, "base_url": "", "path": raw_u, "source_hint": f"{source_hint}:axios"})

    for m in _JS_AXIOS_CFG_RE.finditer(text):
        method = m.group(1).upper()
        raw_u = _clean_url_literal(m.group("url"))
        if raw_u.startswith(("http://", "https://")) and _is_usable_url(raw_u):
            sp = urllib.parse.urlsplit(raw_u)
            base_u = f"{sp.scheme}://{sp.netloc}"
            if base_u not in base_urls:
                base_urls.append(base_u)
            raw_routes.append({"method": method, "base_url": base_u, "path": sp.path or "/", "source_hint": f"{source_hint}:axios"})
        elif raw_u.startswith("/"):
            raw_routes.append({"method": method, "base_url": "", "path": raw_u, "source_hint": f"{source_hint}:axios"})

    for m in _JS_IPC_RE.finditer(text):
        ch = m.group(1).strip()
        if ch:
            ipc_channels.add(ch)

    for m in _URL_RE.finditer(text):
        u = _strip_trailing_punct(m.group(0))
        if not _is_usable_url(u):
            continue
        sp = urllib.parse.urlsplit(u)
        base_u = f"{sp.scheme}://{sp.netloc}"
        if base_u not in base_urls:
            base_urls.append(base_u)
        if sp.path and sp.path != "/":
            meth = "POST" if "graphql" in sp.path.lower() else "GET"
            raw_routes.append({"method": meth, "base_url": base_u, "path": sp.path, "source_hint": f"{source_hint}:url"})

    for m in _API_ROUTE_RE.finditer(text):
        rp = m.group(1).strip()
        if rp and len(rp) > 3:
            meth = "POST" if "graphql" in rp.lower() else "GET"
            raw_routes.append({"method": meth, "base_url": "", "path": rp, "source_hint": f"{source_hint}:route"})

    for m in _SCHEME_URI_RE.finditer(text):
        sc = m.group(1).lower()
        if sc not in _IGNORED_SCHEMES:
            schemes.add(sc)

    for m in _CUSTOM_HEADER_NAME_RE.finditer(text):
        hn = m.group(1).strip()
        if hn:
            header_names.add(hn)


# ============================================================================
# Format 1: Android `.apk` Extractor (Pure-Python ZIP/DEX + Optional `jadx`)
# ============================================================================


def _scan_java_source_for_retrofit(
    src_text: str,
    *,
    source_hint: str,
    base_urls: list[str],
    raw_routes: list[dict[str, Any]],
    schemes: set[str],
    header_names: set[str],
) -> None:
    for m in _RETROFIT_BASEURL_RE.finditer(src_text):
        u = m.group(1).strip().rstrip("/")
        if _is_usable_url(u):
            sp = urllib.parse.urlsplit(u)
            b = f"{sp.scheme}://{sp.netloc}"
            if b not in base_urls:
                base_urls.append(b)

    for m in _RETROFIT_ANN_RE.finditer(src_text):
        meth = m.group(1).upper()
        path_or_url = m.group(2).strip()
        if path_or_url.startswith(("http://", "https://")) and _is_usable_url(path_or_url):
            sp = urllib.parse.urlsplit(path_or_url)
            b = f"{sp.scheme}://{sp.netloc}"
            if b not in base_urls:
                base_urls.append(b)
            raw_routes.append({"method": meth, "base_url": b, "path": sp.path or "/", "source_hint": f"{source_hint}:retrofit"})
        else:
            raw_routes.append({"method": meth, "base_url": "", "path": path_or_url, "source_hint": f"{source_hint}:retrofit"})

    for m in _RETROFIT_HTTP_RE.finditer(src_text):
        meth = m.group(1).upper()
        raw_routes.append({"method": meth, "base_url": "", "path": m.group(2).strip(), "source_hint": f"{source_hint}:retrofit_http"})

    for m in _RETROFIT_HEADER_RE.finditer(src_text):
        block = m.group(0)
        for hm in re.finditer(r"""["']([A-Za-z][A-Za-z0-9-]{2,40})\s*:""", block):
            header_names.add(hm.group(1).strip())

    for m in _URL_RE.finditer(src_text):
        u = _strip_trailing_punct(m.group(0))
        if not _is_usable_url(u):
            continue
        sp = urllib.parse.urlsplit(u)
        b = f"{sp.scheme}://{sp.netloc}"
        if b not in base_urls:
            base_urls.append(b)
        if sp.path and sp.path != "/":
            meth = "POST" if "graphql" in sp.path.lower() else "GET"
            raw_routes.append({"method": meth, "base_url": b, "path": sp.path, "source_hint": f"{source_hint}:url"})

    for m in _API_ROUTE_RE.finditer(src_text):
        rp = m.group(1).strip()
        if rp and len(rp) > 3:
            meth = "POST" if "graphql" in rp.lower() else "GET"
            raw_routes.append({"method": meth, "base_url": "", "path": rp, "source_hint": f"{source_hint}:route"})

    for m in _SCHEME_URI_RE.finditer(src_text):
        sc = m.group(1).lower()
        if sc not in _IGNORED_SCHEMES:
            schemes.add(sc)

    for m in _CUSTOM_HEADER_NAME_RE.finditer(src_text):
        header_names.add(m.group(1).strip())


def _extract_apk(
    apk_path: Path,
    *,
    use_jadx: bool = True,
    timeout_sec: float = 20.0,
) -> dict[str, Any]:
    base_urls: list[str] = []
    raw_routes: list[dict[str, Any]] = []
    schemes: set[str] = set()
    ipc_channels: set[str] = set()
    header_names: set[str] = set()
    engines_used: list[str] = ["python_zip_dex_scan"]
    has_real_dex = False

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            infos = zf.infolist()
            dex_infos = [i for i in infos if i.filename.lower().endswith(".dex")][:_MAX_DEX_FILES]
            text_infos = [
                i
                for i in infos
                if i.filename.lower().endswith((".json", ".js", ".mjs", ".xml", ".properties", ".txt", ".java", ".kt", ".graphql", ".gql"))
                and i.file_size <= 2 * 1024 * 1024
            ][:40]

            # Scan DEX bytes via bounded printable ASCII extraction
            for info in dex_infos:
                with zf.open(info, "r") as fh:
                    raw = fh.read(min(info.file_size or _MAX_SLICE_BYTES, _MAX_SLICE_BYTES))
                if raw.startswith((b"dex\n03", b"dex\n04")):
                    has_real_dex = True
                strings = [m.group(0).decode("ascii", errors="ignore") for m in _ASCII_STR_RE.finditer(raw)]
                joined = "\n".join(strings)
                _scan_java_source_for_retrofit(
                    joined,
                    source_hint=f"apk:{info.filename}",
                    base_urls=base_urls,
                    raw_routes=raw_routes,
                    schemes=schemes,
                    header_names=header_names,
                )
                # Also look for DEX Retrofit annotation markers near path strings
                for idx_s, s in enumerate(strings):
                    m_ret = re.fullmatch(r"Lretrofit2/http/(GET|POST|PUT|DELETE|PATCH|HEAD);", s)
                    if m_ret:
                        meth = m_ret.group(1)
                        # Check nearby strings for route templates
                        for nxt in strings[max(0, idx_s - 2) : min(len(strings), idx_s + 6)]:
                            if (nxt.startswith("/") or "/" in nxt) and len(nxt) <= 180 and not nxt.startswith(("L", "http", "android/", "java/")):
                                if re.fullmatch(r"[A-Za-z0-9._/{}:-]+", nxt):
                                    raw_routes.append(
                                        {
                                            "method": meth,
                                            "base_url": "",
                                            "path": nxt,
                                            "source_hint": f"apk:{info.filename}:dex_retrofit",
                                        }
                                    )

            # Scan text/config/asset entries inside the APK
            for info in text_infos:
                with zf.open(info, "r") as fh:
                    txt = fh.read(min(info.file_size or 256_000, 256_000)).decode("utf-8", errors="replace")
                if info.filename.lower().endswith((".js", ".mjs")):
                    _extract_js_apis_from_text(
                        txt,
                        source_hint=f"apk:{info.filename}",
                        base_urls=base_urls,
                        raw_routes=raw_routes,
                        schemes=schemes,
                        ipc_channels=ipc_channels,
                        header_names=header_names,
                    )
                else:
                    _scan_java_source_for_retrofit(
                        txt,
                        source_hint=f"apk:{info.filename}",
                        base_urls=base_urls,
                        raw_routes=raw_routes,
                        schemes=schemes,
                        header_names=header_names,
                    )
                    # Extract android:scheme="..." from XML manifests/resources
                    for sm in re.finditer(r"""android:scheme\s*=\s*["']([a-z][a-z0-9+.-]{2,24})["']""", txt, re.IGNORECASE):
                        sc = sm.group(1).lower()
                        if sc not in _IGNORED_SCHEMES:
                            schemes.add(sc)
    except zipfile.BadZipFile as exc:
        return {"ok": False, "error": f"Invalid APK/ZIP archive: {exc}"}

    # Optional jadx pass when installed and real DEX bytecode is present
    jadx_bin = resolve_binary("jadx") if use_jadx else ""
    if use_jadx and jadx_bin and has_real_dex:
        with tempfile.TemporaryDirectory(prefix="umcp_app_jadx_") as td:
            out_dir = Path(td) / "out"
            res = _run_subprocess(
                [jadx_bin, "--no-res", "--threads-count", "2", "-d", str(out_dir), str(apk_path)],
                timeout_sec=min(20.0, max(3.0, float(timeout_sec))),
            )
            java_files = sorted(out_dir.rglob("*.java")) if out_dir.is_dir() else []
            if java_files:
                engines_used.append("jadx")
                scanned = 0
                for jf in java_files:
                    if scanned >= _MAX_JAVA_FILES:
                        break
                    try:
                        if jf.stat().st_size > _MAX_JAVA_FILE_BYTES:
                            continue
                        src = jf.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                    if not any(tok in src for tok in ("@GET", "@POST", "@PUT", "@DELETE", "@PATCH", "baseUrl", "https://", "graphql")):
                        continue
                    scanned += 1
                    _scan_java_source_for_retrofit(
                        src,
                        source_hint=f"jadx:{jf.name}",
                        base_urls=base_urls,
                        raw_routes=raw_routes,
                        schemes=schemes,
                        header_names=header_names,
                    )
            elif res.get("ok"):
                engines_used.append("jadx")

    return {
        "ok": True,
        "base_urls": base_urls,
        "raw_routes": raw_routes,
        "schemes": schemes,
        "ipc_channels": ipc_channels,
        "header_names": header_names,
        "sdef_commands": [],
        "engines_used": engines_used,
    }


# ============================================================================
# Format 2: Electron `.asar` / `.app` Extractor (Streaming Pickle < 16 MiB)
# ============================================================================


def _read_asar_header_safe(asar_path: Path) -> tuple[dict[str, Any], int]:
    """Read Chromium ASAR Pickle header safely without loading archive payload into RAM."""
    with asar_path.open("rb") as fh:
        prefix = fh.read(16)
        if len(prefix) < 16:
            raise ValueError("ASAR archive smaller than 16-byte Chromium Pickle header")
        hdr_size = struct.unpack_from("<I", prefix, 4)[0]
        str_len = struct.unpack_from("<I", prefix, 12)[0]
        if str_len <= 0 or str_len > _MAX_ASAR_HEADER_BYTES:
            raise ValueError(f"Suspicious ASAR header length: {str_len}")
        hdr_bytes = fh.read(str_len)
        header_json = json.loads(hdr_bytes.decode("utf-8", errors="replace"))
        data_offset = 8 + hdr_size
    return header_json, data_offset


def _walk_asar_entries(node: Mapping[str, Any], prefix: str = "") -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    files = node.get("files")
    if not isinstance(files, Mapping):
        return out
    for name, info in files.items():
        if not isinstance(info, Mapping):
            continue
        rel = f"{prefix}/{name}" if prefix else str(name)
        if "files" in info:
            out.extend(_walk_asar_entries(info, rel))
        else:
            try:
                sz = int(info.get("size") or 0)
            except Exception:
                sz = 0
            out.append(
                {
                    "path": rel,
                    "size": sz,
                    "offset": info.get("offset"),
                    "unpacked": bool(info.get("unpacked", False)),
                }
            )
    return out


def _read_asar_member_bounded(asar_path: Path, data_offset: int, entry: Mapping[str, Any], max_bytes: int = _MAX_JS_FILE_BYTES) -> str:
    sz = int(entry.get("size") or 0)
    path = str(entry.get("path") or "")
    if sz <= 0 or sz > _MAX_SLICE_BYTES or entry.get("unpacked"):
        return ""
    if path.lower().endswith(".map"):
        return ""
    try:
        off = int(entry.get("offset"))
    except Exception:
        return ""
    with asar_path.open("rb") as fh:
        fh.seek(data_offset + off)
        raw = fh.read(min(sz, max_bytes))
    return raw.decode("utf-8", errors="replace")


def _extract_asar_or_electron(target: Path, asar_path: Path) -> dict[str, Any]:
    base_urls: list[str] = []
    raw_routes: list[dict[str, Any]] = []
    schemes: set[str] = set()
    ipc_channels: set[str] = set()
    header_names: set[str] = set()
    engines_used: list[str] = ["chromium_asar_pickle"]

    try:
        header, data_offset = _read_asar_header_safe(asar_path)
    except Exception as exc:
        return {"ok": False, "error": f"Failed to parse ASAR header: {exc}"}

    entries = _walk_asar_entries(header)
    priority = [
        e
        for e in entries
        if e["path"].lower().endswith((".js", ".mjs", ".cjs", ".json"))
        and not e["path"].lower().endswith((".map", ".min.js"))
        and e["size"] <= _MAX_SLICE_BYTES
        and any(tok in e["path"].lower() for tok in ("main", "index", "preload", "ipc", "api", "client", "service", "route", "server", "app", "src/", "dist/"))
    ][:_MAX_JS_FILES]
    if not priority:
        priority = [
            e
            for e in entries
            if e["path"].lower().endswith((".js", ".mjs", ".cjs", ".json"))
            and not e["path"].lower().endswith(".map")
            and e["size"] <= _MAX_SLICE_BYTES
        ][:_MAX_JS_FILES]

    oss_sample = ""
    for e in priority:
        txt = _read_asar_member_bounded(asar_path, data_offset, e, max_bytes=_MAX_JS_FILE_BYTES)
        if not txt:
            continue
        if not oss_sample and e["path"].lower().endswith((".js", ".mjs", ".cjs")):
            oss_sample = txt[:80_000]
        _extract_js_apis_from_text(
            txt,
            source_hint=f"asar:{e['path']}",
            base_urls=base_urls,
            raw_routes=raw_routes,
            schemes=schemes,
            ipc_channels=ipc_channels,
            header_names=header_names,
        )

    if oss_sample:
        oss_info = analyze_js_with_oss(oss_sample, allow_wakaru=True)
        for eng in oss_info.get("engines") or []:
            if eng not in engines_used:
                engines_used.append(eng)
        unpacked_preview = str(oss_info.get("unpacked_preview") or "")
        if unpacked_preview:
            _extract_js_apis_from_text(
                unpacked_preview,
                source_hint="asar:wakaru",
                base_urls=base_urls,
                raw_routes=raw_routes,
                schemes=schemes,
                ipc_channels=ipc_channels,
                header_names=header_names,
            )

    # Also read Info.plist when scanning a macOS Electron .app bundle
    if target.is_dir():
        plist_info = _read_macos_info_plist(target)
        if plist_info:
            engines_used.append("info_plist")
            for sc in plist_info.get("schemes") or []:
                schemes.add(sc)
            for dom in plist_info.get("ats_domains") or []:
                bu = f"https://{dom}"
                if _is_usable_url(bu) and bu not in base_urls:
                    base_urls.append(bu)

    return {
        "ok": True,
        "base_urls": base_urls,
        "raw_routes": raw_routes,
        "schemes": schemes,
        "ipc_channels": ipc_channels,
        "header_names": header_names,
        "sdef_commands": [],
        "engines_used": engines_used,
    }


# ============================================================================
# Format 3: macOS `.app` / Mach-O Extractor (Info.plist + .sdef + Strings)
# ============================================================================


def _read_macos_info_plist(app_dir: Path) -> dict[str, Any]:
    ip = app_dir / "Contents" / "Info.plist"
    if not ip.is_file():
        return {}
    try:
        with ip.open("rb") as fh:
            pl = plistlib.load(fh)
    except Exception:
        return {}
    if not isinstance(pl, Mapping):
        return {}
    schemes: list[str] = []
    for ut in pl.get("CFBundleURLTypes") or []:
        if isinstance(ut, Mapping):
            for s in ut.get("CFBundleURLSchemes") or []:
                ss = str(s or "").strip().lower()
                if ss and ss not in _IGNORED_SCHEMES:
                    schemes.append(ss)
    ats = pl.get("NSAppTransportSecurity")
    ats_domains: list[str] = []
    if isinstance(ats, Mapping) and isinstance(ats.get("NSExceptionDomains"), Mapping):
        for dom in ats["NSExceptionDomains"].keys():
            ds = str(dom or "").strip().lower()
            if ds and "." in ds:
                ats_domains.append(ds)
    return {
        "bundle_id": str(pl.get("CFBundleIdentifier") or ""),
        "bundle_name": str(pl.get("CFBundleName") or pl.get("CFBundleDisplayName") or app_dir.stem),
        "executable": str(pl.get("CFBundleExecutable") or ""),
        "schemes": sorted(set(schemes)),
        "ats_domains": sorted(set(ats_domains)),
    }


def _read_sdef_commands(app_dir: Path) -> list[dict[str, Any]]:
    res_dir = app_dir / "Contents" / "Resources"
    if not res_dir.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for sdef in sorted(res_dir.glob("*.sdef"))[:4]:
        try:
            tree = ET.parse(sdef)
        except Exception:
            continue
        root = tree.getroot()
        for suite in root.findall("suite"):
            suite_name = suite.attrib.get("name", sdef.stem)
            for cmd in suite.findall("command"):
                cname = cmd.attrib.get("name")
                if cname:
                    params = [p.attrib.get("name", "") for p in cmd.findall("parameter") if p.attrib.get("name")]
                    out.append(
                        {
                            "name": cname,
                            "suite": suite_name,
                            "description": str(cmd.attrib.get("description") or "")[:140],
                            "params": params[:10],
                        }
                    )
    return out[:60]


def _scan_binary_strings_bounded(bin_path: Path) -> str:
    """Read bounded <= 16 MiB slice of a Mach-O/binary and return extracted printable ASCII lines."""
    if not bin_path.is_file():
        return ""
    try:
        sz = bin_path.stat().st_size
        with bin_path.open("rb") as fh:
            if sz <= _MAX_SLICE_BYTES:
                raw = fh.read(_MAX_SLICE_BYTES)
            else:
                # Sample start + middle + tail cleanly within 16 MiB total budget
                part = _MAX_SLICE_BYTES // 3
                head = fh.read(part)
                fh.seek(max(0, (sz // 2) - (part // 2)))
                mid = fh.read(part)
                fh.seek(max(0, sz - part))
                tail = fh.read(part)
                raw = head + b"\n" + mid + b"\n" + tail
    except OSError:
        return ""
    return "\n".join(m.group(0).decode("ascii", errors="ignore") for m in _ASCII_STR_RE.finditer(raw))


def _extract_macos_or_macho(target: Path, kind: str) -> dict[str, Any]:
    base_urls: list[str] = []
    raw_routes: list[dict[str, Any]] = []
    schemes: set[str] = set()
    ipc_channels: set[str] = set()
    header_names: set[str] = set()
    sdef_commands: list[dict[str, Any]] = []
    engines_used: list[str] = []

    binary_targets: list[Path] = []
    if kind == "macos_app" and target.is_dir():
        plist_info = _read_macos_info_plist(target)
        if plist_info:
            engines_used.append("info_plist")
            for sc in plist_info.get("schemes") or []:
                schemes.add(sc)
            for dom in plist_info.get("ats_domains") or []:
                bu = f"https://{dom}"
                if _is_usable_url(bu) and bu not in base_urls:
                    base_urls.append(bu)
            exe_name = plist_info.get("executable") or ""
            if exe_name:
                exe_path = target / "Contents" / "MacOS" / exe_name
                if exe_path.is_file():
                    binary_targets.append(exe_path)
        if not binary_targets:
            macos_dir = target / "Contents" / "MacOS"
            if macos_dir.is_dir():
                binary_targets.extend(sorted(p for p in macos_dir.iterdir() if p.is_file())[:2])

        sdef_commands = _read_sdef_commands(target)
        if sdef_commands:
            engines_used.append("sdef_xml")

        # Also check optional JS/JSON configs inside Contents/Resources
        res_dir = target / "Contents" / "Resources"
        if res_dir.is_dir():
            for cfg in sorted(res_dir.glob("*.json"))[:6]:
                try:
                    if cfg.stat().st_size <= 256_000:
                        txt = cfg.read_text(encoding="utf-8", errors="replace")
                        _extract_js_apis_from_text(
                            txt,
                            source_hint=f"resources:{cfg.name}",
                            base_urls=base_urls,
                            raw_routes=raw_routes,
                            schemes=schemes,
                            ipc_channels=ipc_channels,
                            header_names=header_names,
                        )
                except OSError:
                    continue
    elif target.is_file():
        binary_targets.append(target)

    for bp in binary_targets:
        ascii_blob = _scan_binary_strings_bounded(bp)
        if ascii_blob:
            if "python_macho_strings" not in engines_used:
                engines_used.append("python_macho_strings")
            _extract_js_apis_from_text(
                ascii_blob,
                source_hint=f"macho:{bp.name}",
                base_urls=base_urls,
                raw_routes=raw_routes,
                schemes=schemes,
                ipc_channels=ipc_channels,
                header_names=header_names,
            )

    # Optional craft-anything-cli enrichment if present
    craft_bin = resolve_binary("craft-anything-cli")
    if craft_bin and kind == "macos_app":
        res = _run_subprocess([craft_bin, "--json", "commands"], timeout_sec=3.0)
        if res.get("ok"):
            engines_used.append("craft-anything-cli")

    return {
        "ok": True,
        "base_urls": base_urls,
        "raw_routes": raw_routes,
        "schemes": schemes,
        "ipc_channels": ipc_channels,
        "header_names": header_names,
        "sdef_commands": sdef_commands,
        "engines_used": engines_used or ["python_macho_strings"],
    }


def _extract_js_bundle(target: Path) -> dict[str, Any]:
    base_urls: list[str] = []
    raw_routes: list[dict[str, Any]] = []
    schemes: set[str] = set()
    ipc_channels: set[str] = set()
    header_names: set[str] = set()
    engines_used: list[str] = ["python_js_scan"]

    files = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in (".js", ".mjs", ".cjs", ".ts", ".json"))[:_MAX_JS_FILES]
    first_js = ""
    for fp in files:
        try:
            if fp.stat().st_size > _MAX_SLICE_BYTES:
                continue
            txt = fp.read_bytes()[:_MAX_JS_FILE_BYTES].decode("utf-8", errors="replace")
        except OSError:
            continue
        if not first_js and fp.suffix.lower() in (".js", ".mjs", ".cjs"):
            first_js = txt[:80_000]
        _extract_js_apis_from_text(
            txt,
            source_hint=f"js:{fp.name}",
            base_urls=base_urls,
            raw_routes=raw_routes,
            schemes=schemes,
            ipc_channels=ipc_channels,
            header_names=header_names,
        )

    if first_js:
        oss_info = analyze_js_with_oss(first_js, allow_wakaru=True)
        for eng in oss_info.get("engines") or []:
            if eng not in engines_used:
                engines_used.append(eng)

    return {
        "ok": True,
        "base_urls": base_urls,
        "raw_routes": raw_routes,
        "schemes": schemes,
        "ipc_channels": ipc_channels,
        "header_names": header_names,
        "sdef_commands": [],
        "engines_used": engines_used,
    }


# ============================================================================
# Public API: `extract_app_apis` & `crystallize_app_apis`
# ============================================================================


def extract_app_apis(
    target_path: str | Path,
    *,
    max_endpoints: int = 40,
    use_jadx: bool = True,
    timeout_sec: float = 20.0,
) -> dict[str, Any]:
    """Statically extract API base URLs, endpoints, headers, schemes, and IPC channels from an app."""
    t0 = time.monotonic()
    p = Path(target_path).expanduser().resolve()
    if not p.exists():
        return {
            "ok": False,
            "kind": "missing",
            "target": str(p),
            "base_urls": [],
            "endpoints": [],
            "schemes": [],
            "ipc_channels": [],
            "sdef_commands": [],
            "engines_used": [],
            "error": f"Target path not found: {p}",
        }

    kind = detect_target_kind(p)
    if kind == "apk":
        raw = _extract_apk(p, use_jadx=use_jadx, timeout_sec=timeout_sec)
    elif kind in ("asar", "electron_app"):
        asar_p = _find_asar_in_target(p)
        if asar_p is None:
            return {"ok": False, "kind": kind, "target": str(p), "error": "ASAR archive not found", "base_urls": [], "endpoints": [], "schemes": [], "ipc_channels": [], "engines_used": []}
        raw = _extract_asar_or_electron(p, asar_p)
    elif kind in ("macos_app", "macho"):
        raw = _extract_macos_or_macho(p, kind)
    elif kind == "js_bundle":
        raw = _extract_js_bundle(p)
    else:
        # Generic fallback: bounded binary/text string extraction
        raw = _extract_macos_or_macho(p, "macho")

    if not raw.get("ok"):
        return {
            "ok": False,
            "kind": kind,
            "target": str(p),
            "base_urls": [],
            "endpoints": [],
            "schemes": [],
            "ipc_channels": [],
            "sdef_commands": [],
            "engines_used": [],
            "error": str(raw.get("error") or "extraction failed"),
        }

    base_urls: list[str] = list(dict.fromkeys(str(b).rstrip("/") for b in (raw.get("base_urls") or []) if _is_usable_url(b)))
    primary_base = base_urls[0] if base_urls else ""

    auth_hdrs: list[str] = []
    custom_hdr_names: list[str] = []
    safe_hdr_names: dict[str, str] = {}
    for hn in sorted(raw.get("header_names") or set()):
        hns = str(hn).strip()
        if not hns:
            continue
        if _AUTH_HEADER_RE.match(hns):
            auth_hdrs.append(hns)
        else:
            custom_hdr_names.append(hns)
            if hns.lower() in _NON_SECRET_CAPTURE_HEADERS:
                safe_hdr_names[hns] = ""

    # Deduplicate & rank endpoints cleanly
    dedup: dict[tuple[str, str, str], dict[str, Any]] = {}
    used_tool_names: set[str] = set()
    raw_routes: list[dict[str, Any]] = list(raw.get("raw_routes") or [])

    # Sort explicit method annotations (Retrofit / fetch / axios) ahead of generic URL regex hits
    def _route_priority(r: Mapping[str, Any]) -> int:
        hint = str(r.get("source_hint") or "")
        if "retrofit" in hint:
            return 0
        if "fetch" in hint or "axios" in hint:
            return 1
        if "route" in hint:
            return 2
        return 3

    raw_routes.sort(key=_route_priority)
    explicit_paths: set[tuple[str, str]] = set()

    for r in raw_routes:
        if len(dedup) >= max(1, int(max_endpoints)):
            break
        method = str(r.get("method") or "GET").upper()
        hint = str(r.get("source_hint") or kind)
        is_generic = hint.endswith((":route", ":url"))
        b_url = str(r.get("base_url") or primary_base).rstrip("/")
        path_tpl = _normalize_extracted_path(str(r.get("path") or "/"))
        if path_tpl == "/" and any(rr.get("path") not in ("", "/") for rr in raw_routes):
            continue
        if is_generic and (b_url, path_tpl) in explicit_paths:
            continue
        full_url = f"{b_url}{path_tpl}" if b_url else path_tpl
        if b_url and not _is_usable_url(full_url.replace("{", "x").replace("}", "x")):
            continue

        key = (method, b_url, path_tpl)
        if key in dedup:
            continue
        if not is_generic:
            explicit_paths.add((b_url, path_tpl))
        tname = _derive_tool_name(method, path_tpl, used_tool_names, len(dedup))
        dedup[key] = {
            "method": method,
            "url": full_url,
            "base_url": b_url,
            "path_template": path_tpl,
            "tool_name": tname,
            "headers": dict(safe_hdr_names),
            "auth_header_names": list(auth_hdrs),
            "source_hint": hint,
        }

    # If only base_urls were found and zero path routes, emit a root endpoint per base_url
    if not dedup and base_urls:
        for idx, b_url in enumerate(base_urls[: max(1, int(max_endpoints))]):
            tname = _derive_tool_name("GET", f"/service_{idx + 1}", used_tool_names, idx)
            dedup[("GET", b_url, "/")] = {
                "method": "GET",
                "url": f"{b_url}/",
                "base_url": b_url,
                "path_template": "/",
                "tool_name": tname,
                "headers": dict(safe_hdr_names),
                "auth_header_names": list(auth_hdrs),
                "source_hint": f"{kind}:base_url",
            }

    endpoints = list(dedup.values())
    schemes = sorted(set(str(s).lower() for s in (raw.get("schemes") or set()) if s))[:40]
    ipc_channels = sorted(set(str(c) for c in (raw.get("ipc_channels") or set()) if c))[:60]
    sdef_commands = list(raw.get("sdef_commands") or [])[:60]
    engines_used = sorted(set(str(e) for e in (raw.get("engines_used") or []) if e))

    return scrub_outbound(
        {
            "ok": True,
            "kind": kind,
            "target": str(p),
            "base_urls": base_urls[:25],
            "endpoint_count": len(endpoints),
            "endpoints": endpoints,
            "schemes": schemes,
            "ipc_channels": ipc_channels,
            "sdef_commands": sdef_commands,
            "header_names": sorted(set(auth_hdrs) | set(custom_hdr_names))[:40],
            "engines_used": engines_used,
            "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
        },
        preserve_resource_ids=True,
        scrub_pii=True,
    )


def crystallize_app_apis(
    target_path: str | Path,
    cap_id: str,
    *,
    title: str = "",
    base_url: str = "",
    out_dir: str | Path | None = None,
    emit_quad: bool = True,
    max_endpoints: int = 40,
    use_jadx: bool = True,
) -> dict[str, Any]:
    """Extract app APIs statically and compile via `Crystallizer.compile_from_traffic` into a 4-way package."""
    extracted = extract_app_apis(target_path, max_endpoints=max_endpoints, use_jadx=use_jadx)
    if not extracted.get("ok"):
        raise CrystallizerError(f"App API extraction failed for {target_path}: {extracted.get('error')}")

    endpoints_raw = list(extracted.get("endpoints") or [])
    if not endpoints_raw:
        raise CrystallizerError(f"No HTTP endpoints extracted from {target_path} (kind={extracted.get('kind')})")

    eff_base = str(base_url or "").strip().rstrip("/")
    if not eff_base:
        b_urls = extracted.get("base_urls") or []
        eff_base = str(b_urls[0]).rstrip("/") if b_urls else ""
    if not eff_base:
        raise CrystallizerError(
            f"No base_url discovered in {target_path}; pass explicit base_url='https://...' to crystallize extracted routes."
        )

    rebased_endpoints: list[dict[str, Any]] = []
    for ep in endpoints_raw:
        ep_copy = copy.deepcopy(dict(ep))
        path_tpl = str(ep_copy.get("path_template") or "/")
        if base_url:
            # Explicit base_url override re-bases every extracted route cleanly (e.g. local staging/mock server)
            ep_copy["base_url"] = eff_base
            ep_copy["url"] = f"{eff_base}/{path_tpl.lstrip('/')}" if path_tpl != "/" else f"{eff_base}/"
        elif not str(ep_copy.get("url") or "").startswith(("http://", "https://")):
            ep_copy["base_url"] = eff_base
            ep_copy["url"] = f"{eff_base}/{path_tpl.lstrip('/')}" if path_tpl != "/" else f"{eff_base}/"
        rebased_endpoints.append(ep_copy)

    crystallizer = Crystallizer()
    compiled = crystallizer.compile_from_traffic(
        cap_id,
        endpoints=rebased_endpoints,
        title=str(title or f"{Path(target_path).stem} Extracted App API"),
        base_url=eff_base,
        out_dir=out_dir,
        emit_quad=emit_quad,
    )

    # Tag manifest cleanly with `source_kind="app_static_extract"` + extraction lineage and re-validate
    pkg_dir = Path(compiled["package_dir"])
    manifest_dict = copy.deepcopy(compiled["manifest"])
    manifest_dict["identity"]["source_kind"] = "app_static_extract"
    meta = manifest_dict.setdefault("metadata", {})
    meta["organ_id"] = "app_api_extractor"
    meta["triage"] = {"surface_class": "S8_APP_STATIC_API"}
    meta["oss_engines_used"] = extracted.get("engines_used") or ["app_api_extractor"]
    meta["extracted_kind"] = extracted.get("kind")
    meta["extracted_engines"] = extracted.get("engines_used") or []
    meta["extracted_schemes"] = extracted.get("schemes") or []
    meta["extracted_ipc_channels"] = (extracted.get("ipc_channels") or [])[:25]

    driver_src = (pkg_dir / "driver.py").read_text(encoding="utf-8")
    validated, quad = _write_package_files(pkg_dir, manifest_dict, driver_src, owner_fast_track=True, emit_quad=emit_quad)
    compiled["manifest"] = validated.to_dict()
    compiled["quad_outputs"] = quad
    compiled["mode"] = "app_static_extract"
    compiled["extraction"] = {
        "kind": extracted.get("kind"),
        "base_urls": extracted.get("base_urls") or [],
        "endpoint_count": len(rebased_endpoints),
        "schemes": extracted.get("schemes") or [],
        "ipc_channels": extracted.get("ipc_channels") or [],
        "engines_used": extracted.get("engines_used") or [],
    }
    return compiled


class AppApiExtractor:
    """Static closed-app API extractor and crystallizer across APK, Electron ASAR, and macOS/Mach-O."""

    def detect_target_kind(self, target_path: str | Path) -> str:
        return detect_target_kind(target_path)

    def extract_app_apis(
        self,
        target_path: str | Path,
        *,
        max_endpoints: int = 40,
        use_jadx: bool = True,
        timeout_sec: float = 20.0,
    ) -> dict[str, Any]:
        return extract_app_apis(
            target_path,
            max_endpoints=max_endpoints,
            use_jadx=use_jadx,
            timeout_sec=timeout_sec,
        )

    def crystallize_app_apis(
        self,
        target_path: str | Path,
        cap_id: str,
        *,
        title: str = "",
        base_url: str = "",
        out_dir: str | Path | None = None,
        emit_quad: bool = True,
        max_endpoints: int = 40,
        use_jadx: bool = True,
    ) -> dict[str, Any]:
        return crystallize_app_apis(
            target_path,
            cap_id,
            title=title,
            base_url=base_url,
            out_dir=out_dir,
            emit_quad=emit_quad,
            max_endpoints=max_endpoints,
            use_jadx=use_jadx,
        )


__all__ = [
    "AppApiExtractor",
    "crystallize_app_apis",
    "detect_target_kind",
    "extract_app_apis",
]
