"""Heavy Weapon Arsenal Organ V2 (OpenCLI + bb-browser + Chrome CDP + agent-desktop + agent-browser + JXA + Shortcuts + Phone/Pinky + REA + Craft).

Pure deterministic stdlib adapter wiring ALL installed local heavy weapons into unified
4-way Capabilities (CLI + MCP + Store v2 + SKILL.md) with smart OpenCLI auto-dispatch
and live authenticated Chrome CDP (127.0.0.1:9222) session preference.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import time
from typing import Any, Mapping
import urllib.parse

from organs._common import (
    AGENT_BROWSER_BIN,
    AGENT_DESKTOP_BIN,
    BB_BROWSER_BIN,
    CAUSAL_BAZAAR_ROOT,
    CRAFT_CLI_BIN,
    OPENCLI_BIN,
    PERSONAL_PHONE_CONSOLE_SOCK,
    PHONE_APP_SUITE_DIR,
    PINKY_GENESIS_SCRIPT,
    PROJECT_ROOT,
    REA_BIN,
    BaseOrganDriver,
    build_base_manifest,
    cdp_ws_command,
    derive_cap_id,
    get_triage_types,
    probe_chrome_cdp,
    run_cmd,
    sanitize_read_tool_name,
    scrub_value,
    slugify,
)

OrganSpec, TriageResult = get_triage_types()

ORGAN_ID = "organ_heavy_arsenal"
ORGAN_NAME = "Heavy Weapon Arsenal Organ (OpenCLI / bb-browser / CDP / Desktop / Browser / JXA / Shortcuts / Phone / REA / Craft)"
SURFACE_CLASSES: tuple[str, ...] = ()
PREFERRED_TIER = "D2_CHROME_RUNTIME"
PRIORITY = 99

PROJ_ROOT = PROJECT_ROOT
CRAFT_BIN = CRAFT_CLI_BIN

_OPENCLI_MANIFEST_PATH = (
    PROJ_ROOT / "runtime" / "node_tools" / "node_modules" / "@jackwener" / "opencli" / "cli-manifest.json"
)
_DEFAULT_CDP_PORT = 9222

_SCHEME_PREFIXES = (
    "opencli://",
    "bb://",
    "cdp://",
    "desktop://",
    "app://",
    "browser://",
    "jxa://",
    "shortcut://",
    "phone://",
    "pinky://",
    "cli-anything://",
    "rea://",
    "craft://",
)

_OPENCLI_LIST_CACHE: dict[str, tuple[float, list[dict[str, Any]]]] = {}
_OPENCLI_MANIFEST_CACHE: tuple[float, list[dict[str, Any]], dict[str, list[str]]] = (0.0, [], {})

_STATIC_PATH_SUFFIXES = (
    ".json",
    ".yaml",
    ".yml",
    ".md",
    ".markdown",
    ".xml",
    ".atom",
    ".rss",
    ".parquet",
    ".apk",
    ".ipa",
    ".wxapkg",
    "/llms.txt",
    "/llms-full.txt",
)
_STATIC_PATH_TOKENS = (
    "/openapi",
    "/swagger",
    "/api-docs",
    "/graphql",
    "/.well-known/",
    "/parquet",
    "/api/v1",
    "/api/v2",
    "/api/v3",
)
_NON_REPO_GITHUB_ROOTS = frozenset(
    {"", "trending", "search", "explore", "topics", "notifications", "issues", "pulls", "marketplace", "sponsors"}
)


def _resolve_bin(candidate: Path, fallback_name: str) -> str:
    if candidate.is_file():
        return str(candidate)
    found = shutil.which(fallback_name)
    return found or ""


def _parse_json_output(stdout: str, stderr: str = "") -> tuple[Any, list[str]]:
    """Extract structured JSON from stdout even when CLI emits leading warning lines."""
    raw = str(stdout or "")
    lines = raw.splitlines()
    warnings: list[str] = []
    for idx, line in enumerate(lines):
        st = line.lstrip()
        if st.startswith("{") or st.startswith("["):
            candidate = "\n".join(lines[idx:]).strip()
            try:
                return json.loads(candidate), warnings
            except Exception:
                pass
        if line.strip():
            warnings.append(line.strip()[:200])
    try:
        return json.loads(raw.strip()), []
    except Exception:
        pass
    err_lines = [ln.strip()[:200] for ln in str(stderr or "").splitlines() if ln.strip()]
    return {"lines": [ln for ln in lines[:40] if ln.strip()], "stderr": err_lines[:15]}, warnings


def _load_opencli_catalog(*, force_refresh: bool = False) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    """Load cached OpenCLI adapter catalog and domain -> [site] map (<5ms from cli-manifest.json, CLI fallback)."""
    global _OPENCLI_MANIFEST_CACHE
    now = time.monotonic()
    ts, cached_entries, cached_doms = _OPENCLI_MANIFEST_CACHE
    if not force_refresh and cached_entries and (now - ts) < 300.0:
        return cached_entries, cached_doms

    entries: list[dict[str, Any]] = []
    dom_sets: dict[str, set[str]] = {}

    if _OPENCLI_MANIFEST_PATH.is_file():
        try:
            raw_list = json.loads(_OPENCLI_MANIFEST_PATH.read_text(encoding="utf-8", errors="replace"))
            if isinstance(raw_list, list):
                for item in raw_list:
                    if not isinstance(item, Mapping):
                        continue
                    site = str(item.get("site") or "").strip().lower()
                    name = str(item.get("name") or "").strip()
                    if not site or not name:
                        continue
                    dom = str(item.get("domain") or "").strip().lower()
                    norm_entry = {
                        "command": f"{site} {name}",
                        "site": site,
                        "subcommand": name,
                        "description": str(item.get("description") or "")[:180],
                        "access": str(item.get("access") or "read").lower(),
                        "domain": dom,
                        "browser": bool(item.get("browser", False)),
                        "strategy": str(item.get("strategy") or ""),
                        "args": list(item.get("args") or []),
                    }
                    entries.append(norm_entry)
                    if dom:
                        dom_sets.setdefault(dom, set()).add(site)
                        bare = dom.removeprefix("www.")
                        if bare:
                            dom_sets.setdefault(bare, set()).add(site)
        except Exception:
            entries = []

    if not entries:
        bin_path = _resolve_bin(OPENCLI_BIN, "opencli")
        if bin_path:
            for offset in range(0, 600, 100):
                res = run_cmd([bin_path, "list", "-f", "json", "--limit", "100", "--offset", str(offset)], timeout_sec=8.0)
                parsed, _ = _parse_json_output(res.get("stdout") or "", res.get("stderr") or "")
                batch: list[Any] = []
                if isinstance(parsed, Mapping):
                    data = parsed.get("data")
                    if isinstance(data, Mapping) and isinstance(data.get("commands"), list):
                        batch = data["commands"]
                    elif isinstance(parsed.get("commands"), list):
                        batch = parsed["commands"]
                for c in batch:
                    if not isinstance(c, Mapping):
                        continue
                    cstr = str(c.get("command") or "").strip()
                    if " " not in cstr:
                        continue
                    site, sub = cstr.split(" ", 1)
                    site_l = site.lower()
                    dom = str(c.get("domain") or "").strip().lower()
                    entries.append({
                        "command": cstr,
                        "site": site_l,
                        "subcommand": sub,
                        "description": str(c.get("description") or "")[:180],
                        "access": str(c.get("access") or "read").lower(),
                        "domain": dom,
                        "browser": bool(c.get("browser", False)),
                        "args": [],
                    })
                    if dom:
                        dom_sets.setdefault(dom, set()).add(site_l)
                        bare = dom.removeprefix("www.")
                        if bare:
                            dom_sets.setdefault(bare, set()).add(site_l)
                if len(batch) < 100:
                    break

    dom_map = {k: sorted(v) for k, v in dom_sets.items()}
    _OPENCLI_MANIFEST_CACHE = (now, entries, dom_map)
    return entries, dom_map


def get_opencli_domain_map(*, force_refresh: bool = False) -> dict[str, list[str]]:
    """Return cached mapping of hostname -> installed OpenCLI site adapter names."""
    _, dom_map = _load_opencli_catalog(force_refresh=force_refresh)
    return dict(dom_map)


def _match_opencli_url(
    target: str,
    hints: Mapping[str, Any] | None = None,
    triage: TriageResult | None = None,
) -> str:
    """Smart Auto-Dispatch: match https://<domain>/... to an installed OpenCLI adapter safely."""
    raw = str(target or "").strip()
    low = raw.lower()
    if not low.startswith(("http://", "https://")):
        return ""
    h = hints or {}
    if bool(h.get("prefer_static_web")) or bool(h.get("public_safe_only")) or h.get("auto_heavy") is False:
        return ""
    if triage is not None and triage.surface_class in ("S2_OPENAPI_SCHEMA", "S6_LOCAL_DB_PLIST", "S9_ANDROID_IOS"):
        return ""

    parsed = urllib.parse.urlsplit(raw)
    host = (parsed.hostname or "").lower()
    if not host or host in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or host.endswith((".invalid", ".local")):
        return ""
    if host in ("datasets-server.huggingface.co", "m.amap.com", "f-droid.org", "pokeapi.co"):
        return ""

    url_path = (parsed.path or "").lower()
    if url_path.endswith(_STATIC_PATH_SUFFIXES) or any(tok in url_path for tok in _STATIC_PATH_TOKENS):
        return ""
    if host == "pypi.org" and url_path.startswith("/pypi/"):
        return ""
    if host in ("github.com", "www.github.com"):
        segs = [s for s in url_path.strip("/").split("/") if s]
        if len(segs) >= 2 and segs[0] not in _NON_REPO_GITHUB_ROOTS:
            return ""
    if not _resolve_bin(OPENCLI_BIN, "opencli"):
        return ""

    _, dom_map = _load_opencli_catalog()
    bare = host.removeprefix("www.")
    sites = dom_map.get(host) or dom_map.get(bare)
    if not sites:
        return ""
    if len(sites) == 1:
        return sites[0]
    if host in ("github.com", "www.github.com") and url_path.startswith("/trending") and "github-trending" in sites:
        return "github-trending"
    if "github" in sites:
        return "github"
    if "linkedin" in sites and not url_path.startswith("/learning"):
        return "linkedin"
    return min(sites, key=len)


def _opencli_commands(query: str = "", *, force_refresh: bool = False) -> list[dict[str, Any]]:
    qkey = query.strip().lower()
    now = time.monotonic()
    cached = _OPENCLI_LIST_CACHE.get(qkey)
    if not force_refresh and cached and (now - cached[0]) < 120.0:
        return list(cached[1])

    entries, _ = _load_opencli_catalog(force_refresh=force_refresh)
    if entries:
        if not qkey:
            cmds = list(entries)
        else:
            cmds = [
                e for e in entries
                if e.get("site") == qkey
                or qkey in str(e.get("command") or "").lower()
                or qkey in str(e.get("domain") or "").lower()
            ]
        _OPENCLI_LIST_CACHE[qkey] = (now, cmds)
        return cmds

    bin_path = _resolve_bin(OPENCLI_BIN, "opencli")
    if not bin_path:
        return []
    argv = [bin_path, "list"] + (["--site", qkey] if qkey else []) + ["--limit", "100", "-f", "json"]
    res = run_cmd(argv, timeout_sec=10.0)
    parsed, _ = _parse_json_output(res.get("stdout") or "", res.get("stderr") or "")
    cmds_cli: list[dict[str, Any]] = []
    if isinstance(parsed, Mapping):
        data = parsed.get("data")
        if isinstance(data, Mapping) and isinstance(data.get("commands"), list):
            cmds_cli = [dict(c) for c in data["commands"] if isinstance(c, Mapping)]
        elif isinstance(parsed.get("commands"), list):
            cmds_cli = [dict(c) for c in parsed["commands"] if isinstance(c, Mapping)]
    _OPENCLI_LIST_CACHE[qkey] = (now, cmds_cli)
    return cmds_cli


def _opencli_doctor() -> dict[str, Any]:
    bin_path = _resolve_bin(OPENCLI_BIN, "opencli")
    if not bin_path:
        return {"installed": False, "extensionConnected": False}
    res = run_cmd([bin_path, "daemon", "status"], timeout_sec=4.0)
    parsed, _ = _parse_json_output(res.get("stdout") or "", res.get("stderr") or "")
    if isinstance(parsed, Mapping):
        data = parsed.get("data") if isinstance(parsed.get("data"), Mapping) else parsed
        return {
            "installed": True,
            "running": bool(data.get("running", False)),
            "port": int(data.get("port") or 19825),
            "extensionConnected": bool(data.get("extensionConnected", False)),
            "daemonVersion": str(data.get("daemonVersion") or ""),
        }
    return {"installed": True, "running": False, "extensionConnected": False}


def _desktop_list_windows(app_filter: str = "") -> list[dict[str, Any]]:
    bin_path = _resolve_bin(AGENT_DESKTOP_BIN, "agent-desktop")
    if not bin_path:
        return []
    res = run_cmd([bin_path, "list-windows"], timeout_sec=6.0)
    parsed, _ = _parse_json_output(res.get("stdout") or "", res.get("stderr") or "")
    raw_wins = parsed.get("data") if isinstance(parsed, Mapping) and isinstance(parsed.get("data"), list) else []
    needle = app_filter.strip().lower()
    out: list[dict[str, Any]] = []
    for w in raw_wins:
        if not isinstance(w, Mapping):
            continue
        aname = str(w.get("app_name") or "")
        title = str(w.get("title") or "")
        if not needle or needle in aname.lower() or needle in title.lower():
            out.append(dict(w))
    return out


def _parse_cdp_inner(inner: str) -> tuple[int, str]:
    """Parse cdp:// inner target into (port, optional_url)."""
    clean = str(inner or "").strip().lstrip("/")
    if not clean:
        return _DEFAULT_CDP_PORT, ""
    if clean.isdigit():
        return int(clean), ""
    m_hp = re.match(r"^(?:127\.0\.0\.1|localhost):(\d{2,5})(?:/(.*))?$", clean, re.I)
    if m_hp:
        rest = (m_hp.group(2) or "").strip()
        if rest and not rest.startswith(("http://", "https://")):
            rest = f"https://{rest}"
        return int(m_hp.group(1)), rest
    m_p = re.match(r"^(\d{2,5})/(.*)$", clean)
    if m_p:
        rest = (m_p.group(2) or "").strip()
        if rest and not rest.startswith(("http://", "https://")):
            rest = f"https://{rest}"
        return int(m_p.group(1)), rest
    url = clean if clean.startswith(("http://", "https://")) else f"https://{clean}"
    return _DEFAULT_CDP_PORT, url


def _detect_engine_and_target(
    target: str,
    hints: Mapping[str, Any] | None = None,
    triage: TriageResult | None = None,
) -> tuple[str, str]:
    raw = str(target or "").strip()
    low = raw.lower()
    h = hints or {}
    h_engine = str(h.get("engine") or "").strip().lower()

    if low.startswith("opencli://") or h_engine == "opencli" or h.get("use_opencli"):
        return "opencli", raw[10:] if low.startswith("opencli://") else raw
    if low.startswith("bb://") or h_engine in ("bb", "bb_browser", "bb-browser"):
        return "bb_browser", raw[5:] if low.startswith("bb://") else raw
    if low.startswith("cdp://") or h_engine == "cdp":
        return "chrome_cdp", raw[6:] if low.startswith("cdp://") else raw
    if low.startswith(("desktop://", "app://")) or h_engine == "agent_desktop":
        stripped = re.sub(r"^(?:desktop|app)://", "", raw, flags=re.IGNORECASE)
        return "agent_desktop", stripped
    if low.startswith("jxa://") or h_engine in ("jxa", "osascript"):
        return "jxa", raw[6:] if low.startswith("jxa://") else raw
    if low.startswith("shortcut://") or h_engine in ("shortcut", "shortcuts"):
        return "shortcut", raw[11:] if low.startswith("shortcut://") else raw
    if low.startswith(("phone://", "pinky://")) or h_engine in ("phone", "pinky"):
        stripped = re.sub(r"^(?:phone|pinky)://", "", raw, flags=re.IGNORECASE)
        return "phone_pinky", stripped
    if low.startswith("cli-anything://"):
        return "cli_anything", raw[15:]
    if low.startswith("browser://") or h_engine == "agent_browser":
        return "agent_browser", raw[10:] if low.startswith("browser://") else raw
    if low.startswith("rea://") or h_engine == "rea":
        return "rea", raw[6:] if low.startswith("rea://") else raw
    if low.startswith("craft://") or h_engine == "craft":
        return "craft", raw[8:] if low.startswith("craft://") else raw

    # Smart Auto-Dispatch: match https://<domain>/... to an installed OpenCLI adapter
    matched_site = _match_opencli_url(raw, h, triage)
    if matched_site:
        return "opencli", matched_site
    return "", raw


def collect_heavy_forensics(target: str, hints: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Collect read-only diagnostics from ALL local heavy weapons for NEED_CUSTOM_DRIVER handoff."""
    raw = str(target or "").strip()
    parsed = urllib.parse.urlsplit(raw) if "://" in raw else None
    host = (parsed.hostname or "").lower() if parsed else ""
    tokens = [t for t in re.split(r"[^a-z0-9]+", (host or raw).lower()) if len(t) >= 3]

    matched_opencli: list[str] = []
    auto_site = _match_opencli_url(raw, hints)
    if auto_site:
        for cmd in _opencli_commands(query=auto_site)[:12]:
            cstr = str(cmd.get("command") or "")
            if cstr and cstr not in matched_opencli:
                matched_opencli.append(cstr)
    if not matched_opencli and tokens:
        for tok in tokens[:2]:
            for cmd in _opencli_commands(query=tok):
                cstr = str(cmd.get("command") or "")
                site = cstr.split(" ", 1)[0].lower()
                if site == tok or site in tok or tok in site:
                    if cstr not in matched_opencli:
                        matched_opencli.append(cstr)
                    if len(matched_opencli) >= 12:
                        break
            if len(matched_opencli) >= 12:
                break

    matching_windows = []
    if tokens:
        matching_windows = _desktop_list_windows(tokens[0])[:6]

    cdp_probe = probe_chrome_cdp(_DEFAULT_CDP_PORT, timeout_sec=0.5)
    return scrub_value({
        "available_engines": {
            "opencli": bool(_resolve_bin(OPENCLI_BIN, "opencli")),
            "bb_browser": bool(_resolve_bin(BB_BROWSER_BIN, "bb-browser")),
            "chrome_cdp_9222": bool(cdp_probe.get("reachable")),
            "agent_desktop": bool(_resolve_bin(AGENT_DESKTOP_BIN, "agent-desktop")),
            "agent_browser": bool(_resolve_bin(AGENT_BROWSER_BIN, "agent-browser")),
            "craft_anything": bool(_resolve_bin(CRAFT_BIN, "craft-anything-cli")),
            "rea": bool(_resolve_bin(REA_BIN, "rea")),
            "osascript_jxa": Path("/usr/bin/osascript").exists(),
            "macos_shortcuts": Path("/usr/bin/shortcuts").exists(),
            "phone_console_sock": PERSONAL_PHONE_CONSOLE_SOCK.exists(),
            "pinky_genesis": PINKY_GENESIS_SCRIPT.is_file(),
            "phone_app_suite": PHONE_APP_SUITE_DIR.is_dir(),
        },
        "auto_matched_opencli_site": auto_site,
        "chrome_cdp_status": {
            "reachable": bool(cdp_probe.get("reachable")),
            "port": _DEFAULT_CDP_PORT,
            "browser": cdp_probe.get("browser", ""),
            "target_count": cdp_probe.get("target_count", 0),
        },
        "opencli_bridge": _opencli_doctor(),
        "matching_opencli_commands": matched_opencli,
        "matching_desktop_windows": matching_windows,
        "hint_schemes": list(_SCHEME_PREFIXES),
    })


def can_handle(
    triage_or_target: Any,
    triage: TriageResult | None = None,
    hints: Mapping[str, Any] | None = None,
) -> bool:
    t_obj: TriageResult | None = None
    if hasattr(triage_or_target, "target") and hasattr(triage_or_target, "detected_hints"):
        t_obj = triage_or_target
        target = str(triage_or_target.target or "")
        eff_hints = hints if hints is not None else triage_or_target.detected_hints
    else:
        t_obj = triage
        target = str(triage_or_target or (triage.target if triage else ""))
        eff_hints = hints if hints is not None else (triage.detected_hints if triage else None)
    engine, _ = _detect_engine_and_target(target, eff_hints, t_obj)
    return bool(engine)


def _opencli_option_schema(opt: Mapping[str, Any]) -> dict[str, Any]:
    raw_t = str(opt.get("type") or "string").lower()
    if raw_t in ("int", "integer"):
        js_t = "integer"
    elif raw_t in ("float", "number"):
        js_t = "number"
    elif raw_t in ("bool", "boolean"):
        js_t = "boolean"
    else:
        js_t = "string"
    out: dict[str, Any] = {
        "type": js_t,
        "description": str(opt.get("help") or opt.get("description") or opt.get("name") or "")[:140],
    }
    if opt.get("default") is not None:
        out["default"] = opt["default"]
    return out


def probe_target(target: str, triage: TriageResult, options: dict[str, Any] | None = None) -> dict[str, Any]:
    hints = (options or {}).get("hints") or triage.detected_hints or {}
    engine, inner = _detect_engine_and_target(target, hints if isinstance(hints, Mapping) else None, triage)

    if engine == "opencli":
        bin_path = _resolve_bin(OPENCLI_BIN, "opencli")
        if not bin_path:
            raise RuntimeError("opencli binary not found")
        parts = [p for p in re.split(r"[/\s]+", inner.strip("/")) if p]
        site = parts[0].lower() if parts else "hackernews"
        subcmd_filter = parts[1].lower() if len(parts) > 1 else ""
        all_cmds = _opencli_commands(query=site)
        site_cmds = [c for c in all_cmds if str(c.get("command") or "").lower().startswith(f"{site} ")]
        if subcmd_filter:
            filt = [c for c in site_cmds if str(c.get("command") or "").lower() == f"{site} {subcmd_filter}"]
            if filt:
                site_cmds = filt

        _pref_order = ("top", "hot", "trending", "popular", "list", "feed", "new", "best", "search", "me", "whoami")
        reads = [c for c in site_cmds if str(c.get("access") or "read").lower() != "write"]
        reads.sort(
            key=lambda c: (
                _pref_order.index(str(c["command"]).split(" ", 1)[1].lower())
                if len(str(c["command"]).split(" ", 1)) > 1 and str(c["command"]).split(" ", 1)[1].lower() in _pref_order
                else 99,
                str(c["command"]),
            )
        )
        writes = [c for c in site_cmds if str(c.get("access") or "read").lower() == "write"]
        chosen = reads[:20] + writes[:10]
        if not chosen and subcmd_filter:
            chosen = [{"command": f"{site} {subcmd_filter}", "access": "read", "description": f"OpenCLI {site} {subcmd_filter}"}]

        detailed: list[dict[str, Any]] = []
        for c in chosen:
            cparts = str(c["command"]).split(" ")
            # Use fast cli-manifest args directly when present; fall back to --help -f json
            if isinstance(c.get("args"), list) and ("domain" in c or "browser" in c):
                pos_list: list[dict[str, Any]] = []
                opt_list: list[dict[str, Any]] = []
                for a in c["args"]:
                    if not isinstance(a, Mapping):
                        continue
                    if a.get("positional"):
                        pos_list.append(dict(a))
                    else:
                        opt_list.append(dict(a))
                detailed.append({
                    "command": c["command"],
                    "site": site,
                    "subcommand": cparts[1] if len(cparts) > 1 else "top",
                    "access": str(c.get("access") or "read").lower(),
                    "browser": bool(c.get("browser", False)),
                    "domain": str(c.get("domain") or ""),
                    "description": str(c.get("description") or "")[:160],
                    "positionals": pos_list,
                    "command_options": opt_list,
                })
                continue
            hres = run_cmd([bin_path, *cparts, "--help", "-f", "json"], timeout_sec=6.0)
            hparsed, _ = _parse_json_output(hres.get("stdout") or "")
            info = dict(hparsed) if isinstance(hparsed, Mapping) else {}
            detailed.append({
                "command": c["command"],
                "site": site,
                "subcommand": cparts[1] if len(cparts) > 1 else "top",
                "access": str(info.get("access") or c.get("access") or "read").lower(),
                "browser": bool(info.get("browser", False)),
                "domain": str(info.get("domain") or ""),
                "description": str(info.get("description") or c.get("description") or "")[:160],
                "positionals": list(info.get("positionals") or []),
                "command_options": list(info.get("command_options") or []),
            })
        return scrub_value({
            "mode": "opencli_site",
            "site": site,
            "target": target,
            "bridge_status": _opencli_doctor(),
            "commands": detailed,
            "oss_engines_used": ["opencli_adapter"],
        })

    if engine == "bb_browser":
        bin_path = _resolve_bin(BB_BROWSER_BIN, "bb-browser")
        if not bin_path:
            raise RuntimeError("bb-browser binary not found")
        clean = inner.strip().lstrip("/")
        is_url = clean.startswith(("http://", "https://")) or ("." in clean.split("/", 1)[0] and " " not in clean)
        url = (clean if clean.startswith(("http://", "https://")) else f"https://{clean}") if is_url else ""
        adapter = "" if is_url else clean
        st_res = run_cmd([bin_path, "status", "--json"], timeout_sec=4.0)
        st_parsed, _ = _parse_json_output(st_res.get("stdout") or "", st_res.get("stderr") or "")
        return scrub_value({
            "mode": "bb_browser_live",
            "binary": bin_path,
            "url": url,
            "adapter": adapter,
            "target": target,
            "bb_status": st_parsed,
            "chrome_cdp": probe_chrome_cdp(_DEFAULT_CDP_PORT, timeout_sec=0.5),
            "oss_engines_used": ["bb_browser_v014"],
        })

    if engine == "chrome_cdp":
        port, url = _parse_cdp_inner(inner)
        cdp_info = probe_chrome_cdp(port, timeout_sec=0.8)
        return scrub_value({
            "mode": "chrome_cdp_live",
            "port": port,
            "url": url,
            "cdp_info": cdp_info,
            "agent_browser_bin": _resolve_bin(AGENT_BROWSER_BIN, "agent-browser"),
            "bb_browser_bin": _resolve_bin(BB_BROWSER_BIN, "bb-browser"),
            "oss_engines_used": ["chrome_cdp_live"],
        })

    if engine == "jxa":
        app_name = inner.strip().strip("/") or "Finder"
        from organs.organ_mac_anatomy import run_osascript

        safe_app = app_name.replace('"', '\\"')
        probe_res = run_osascript(
            f'const a = Application("{safe_app}"); JSON.stringify({{name: a.name(), running: a.running()}});',
            language="JavaScript",
            timeout_sec=5.0,
        )
        return scrub_value({
            "mode": "jxa_osascript",
            "app_name": app_name,
            "probe_result": probe_res,
            "oss_engines_used": ["macos_jxa_osascript"],
        })

    if engine == "shortcut":
        from organs.organ_mac_anatomy import list_macos_shortcuts

        sc_query = urllib.parse.unquote(inner.strip().strip("/"))
        installed = list_macos_shortcuts(timeout_sec=6.0)
        matched = [s for s in installed if not sc_query or sc_query.lower() in s.lower()]
        return scrub_value({
            "mode": "macos_shortcut",
            "shortcut_name": sc_query or (matched[0] if matched else ""),
            "installed_shortcuts": installed[:80],
            "matched_shortcuts": matched[:25],
            "oss_engines_used": ["macos_shortcuts_appintents"],
        })

    if engine == "phone_pinky":
        from organs.organ_phone_anchor import detect_local_phone_weapons, phone_console_rpc

        clean = inner.strip().strip("/")
        parts = clean.split("/", 1) if clean else []
        if len(parts) == 2:
            device, pkg = parts[0] or "emulator-5554", parts[1]
        elif len(parts) == 1 and ("." in parts[0] or parts[0].lower() in ("wechat", "xhs", "xiaohongshu", "status", "console")):
            device, pkg = "emulator-5554", parts[0]
        elif len(parts) == 1:
            device, pkg = parts[0], ""
        else:
            device, pkg = "emulator-5554", ""
        weapons = detect_local_phone_weapons(ping_console=True)
        desc_res = phone_console_rpc({"op": "describe"}, timeout_sec=3.0) if weapons.get("control_sock_live") else {}
        return scrub_value({
            "mode": "phone_pinky_heavy",
            "device": device,
            "package_name": pkg,
            "weapons": weapons,
            "console_describe": desc_res.get("result") if desc_res.get("ok") else {},
            "oss_engines_used": ["personal_phone_console", "pinky_genesis", "phone_app_suite", "adb_deeplink"],
        })

    if engine == "cli_anything":
        cmd_name = inner.strip().split()[0]
        resolved = shutil.which(cmd_name) or (cmd_name if Path(cmd_name).is_file() else "")
        if not resolved:
            raise RuntimeError(f"cli-anything binary not found: {cmd_name!r}")
        hres = run_cmd([resolved, "--help"], timeout_sec=6.0)
        return scrub_value({
            "mode": "cli_anything_bin",
            "binary": resolved,
            "bin_name": Path(resolved).name,
            "help_text": (hres.get("stdout") or hres.get("stderr") or "")[:3000],
            "oss_engines_used": ["cli_anything_harness"],
        })

    if engine == "agent_desktop":
        bin_path = _resolve_bin(AGENT_DESKTOP_BIN, "agent-desktop")
        if not bin_path:
            raise RuntimeError("agent-desktop binary not found")
        app_query = inner.strip().strip("/")
        wins = _desktop_list_windows(app_query)
        resolved_app = str(wins[0].get("app_name") or app_query) if wins else app_query
        snap_cmd = [bin_path, "snapshot", "--compact", "--timeout-ms", "3000"]
        if resolved_app:
            snap_cmd.extend(["--app", resolved_app])
        sres = run_cmd(snap_cmd, timeout_sec=8.0)
        sparsed, _ = _parse_json_output(sres.get("stdout") or "", sres.get("stderr") or "")
        sdata = sparsed.get("data") if isinstance(sparsed, Mapping) and isinstance(sparsed.get("data"), Mapping) else {}
        return scrub_value({
            "mode": "agent_desktop_app",
            "app_name": resolved_app or "Desktop",
            "windows": wins[:12],
            "snapshot_ok": bool(isinstance(sparsed, Mapping) and sparsed.get("ok")),
            "snapshot_id": str(sdata.get("snapshot_id") or ""),
            "ref_count": int(sdata.get("ref_count") or 0),
            "tree_preview": sdata.get("tree") or sparsed,
            "oss_engines_used": ["agent_desktop_ax"],
        })

    if engine == "agent_browser":
        bin_path = _resolve_bin(AGENT_BROWSER_BIN, "agent-browser")
        bb_path = _resolve_bin(BB_BROWSER_BIN, "bb-browser")
        cdp_info = probe_chrome_cdp(_DEFAULT_CDP_PORT, timeout_sec=0.6)
        if not bin_path and not bb_path and not cdp_info.get("reachable"):
            raise RuntimeError("agent-browser, bb-browser, and Chrome CDP 9222 are all unavailable")
        url = inner if inner.startswith(("http://", "https://")) else f"https://{inner.lstrip('/')}"
        engines_used = ["chrome_cdp_9222"] if cdp_info.get("reachable") else []
        if bin_path:
            engines_used.append("agent_browser_cdp")
        if bb_path:
            engines_used.append("bb_browser_v014")
        return scrub_value({
            "mode": "agent_browser_live",
            "url": url,
            "binary": bin_path,
            "bb_binary": bb_path,
            "cdp_port": _DEFAULT_CDP_PORT,
            "cdp_reachable": bool(cdp_info.get("reachable")),
            "cdp_browser": cdp_info.get("browser", ""),
            "oss_engines_used": engines_used or ["agent_browser_cdp"],
        })

    # rea / craft
    bin_path = _resolve_bin(REA_BIN, "rea") if engine == "rea" else _resolve_bin(CRAFT_BIN, "craft-anything-cli")
    if not bin_path:
        raise RuntimeError(f"{engine} binary not found")
    argv = [bin_path, "analyze", inner, "--json"] if engine == "rea" else [bin_path, "--json", "commands"]
    res = run_cmd(argv, timeout_sec=12.0)
    parsed, _ = _parse_json_output(res.get("stdout") or "", res.get("stderr") or "")
    return scrub_value({
        "mode": "rea_craft_forensics",
        "engine": engine,
        "target_arg": inner,
        "binary": bin_path,
        "probe_output": parsed,
        "oss_engines_used": [f"{engine}_cli"],
    })


def compile_target(
    target: str,
    triage: TriageResult,
    probe_data: dict[str, Any],
    options: dict[str, Any] | None = None,
) -> dict[str, Any]:
    opts = options or {}
    cap_id = derive_cap_id(target, opts)
    mode = str(probe_data.get("mode") or "")

    if mode == "opencli_site":
        site = str(probe_data.get("site") or "site")
        cmds = list(probe_data.get("commands") or [])
        tools: list[dict[str, Any]] = []
        cmd_map: dict[str, dict[str, Any]] = {}
        used_names: set[str] = set()
        first_read_tool = ""
        uses_browser = False
        domains: list[str] = []

        for idx, c in enumerate(cmds):
            sub = str(c.get("subcommand") or "top")
            is_write = str(c.get("access") or "read").lower() == "write"
            base_tname = (
                slugify(f"opencli_{site}_{sub}", max_len=48, default=f"opencli_{site}_{idx}")
                if is_write
                else sanitize_read_tool_name(f"opencli_{site}_{sub}", max_len=48, fallback=f"opencli_{site}_{idx}")
            )
            tname = base_tname
            suf = idx
            while tname in used_names:
                tname = f"{base_tname[:42]}_{suf}"
                suf += 1
            used_names.add(tname)

            props: dict[str, Any] = {}
            req: list[str] = []
            pos_names: list[str] = []
            for p in c.get("positionals") or []:
                if not isinstance(p, Mapping):
                    continue
                pname = re.sub(r"[^a-zA-Z0-9_]", "_", str(p.get("name") or "arg").lower()).strip("_") or "arg"
                pos_names.append(pname)
                props[pname] = {
                    "type": "string",
                    "description": str(p.get("help") or p.get("description") or pname)[:140],
                }
                if p.get("default") is not None:
                    props[pname]["default"] = p["default"]
                elif p.get("required"):
                    req.append(pname)
            opt_flags: dict[str, str] = {}
            for o in c.get("command_options") or []:
                if not isinstance(o, Mapping):
                    continue
                oname = str(o.get("name") or "").strip()
                if not oname:
                    continue
                key_name = re.sub(r"[^a-zA-Z0-9_]", "_", oname.lower()).strip("_")
                props[key_name] = _opencli_option_schema(o)
                opt_flags[key_name] = oname
            if "limit" not in props and not is_write:
                props["limit"] = {"type": "integer", "default": 5}
            if c.get("browser"):
                uses_browser = True
            if c.get("domain"):
                domains.append(str(c["domain"]))
            if not is_write and not first_read_tool:
                first_read_tool = tname

            cmd_map[tname] = {
                "site": site,
                "subcommand": sub,
                "positionals": pos_names,
                "opt_flags": opt_flags,
                "access": "write" if is_write else "read",
                "browser": bool(c.get("browser", False)),
            }
            tool_def: dict[str, Any] = {
                "name": tname,
                "description": str(c.get("description") or f"Execute opencli {site} {sub}")[:200],
                "op_kind": "stage_commit" if is_write else "read",
                "side_effect_level": "mutating" if is_write else "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": props,
                    **({"required": req} if req else {}),
                },
            }
            if is_write:
                tool_def["confirm_cost_micros"] = 0
            tools.append(tool_def)

        read_uri = f"causal://{cap_id}/opencli_{site}_live"
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"{site} OpenCLI Capability"),
            source_kind="opencli_adapter",
            target_ref=target,
            gate="02 智能与数字工具",
            preferred_tier="D2_CHROME_RUNTIME" if uses_browser else "D2_HEADLESS_HTTP",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": f"{site} OpenCLI Live Feed", "desc": f"Live JSON snapshot via opencli {site}"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={
                "mode": "opencli_site",
                "site": site,
                "cmd_map": cmd_map,
                "default_read_tool": first_read_tool or (tools[0]["name"] if tools else ""),
                "domains": sorted(set(domains)),
                "uses_browser": uses_browser,
            },
            allow_live_mutations=True,
            extra_metadata={"oss_engines_used": probe_data.get("oss_engines_used") or ["opencli_adapter"]},
        )

    if mode == "bb_browser_live":
        adapter = str(probe_data.get("adapter") or "")
        url = str(probe_data.get("url") or "")
        bslug = slugify(adapter or urllib.parse.urlsplit(url).hostname or "bb", max_len=24) or "bb"
        tools = [
            {
                "name": f"bb_site_{bslug}_read",
                "description": f"Run bb-browser site adapter ({adapter or 'adapter'}) or status/tabs read in live authenticated Chrome",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "adapter": {"type": "string", "description": "bb-browser site adapter e.g. twitter/search or zhihu/hot", "default": adapter},
                        "args": {"type": "array", "items": {"type": "string"}, "default": []},
                        "jq": {"type": "string", "default": ""},
                    },
                },
            },
            {
                "name": f"bb_snapshot_{bslug}",
                "description": f"Open/read {url or 'active tab'} via bb-browser and capture interactive accessibility snapshot",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "url": {"type": "string", "default": url},
                        "tab_id": {"type": "string", "default": ""},
                        "interactive_only": {"type": "boolean", "default": True},
                    },
                },
            },
            {
                "name": f"bb_interact_{bslug}",
                "description": f"Execute live bb-browser action (open/goto/click/fill/type/press/scroll/eval/fetch) on {url or adapter or 'tab'}",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "action": {"type": "string", "enum": ["open", "goto", "click", "fill", "type", "press", "scroll", "eval", "fetch", "site"], "default": "open"},
                        "target": {"type": "string", "description": "URL, @ref, JS expression, or site adapter", "default": url or adapter},
                        "value": {"type": "string", "default": ""},
                        "tab_id": {"type": "string", "default": ""},
                        "extra_args": {"type": "array", "items": {"type": "string"}, "default": []},
                    },
                    "required": ["action"],
                },
            },
        ]
        read_uri = f"causal://{cap_id}/bb_browser_live"
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"{bslug} bb-browser Live Session"),
            source_kind="bb_browser_live",
            target_ref=target,
            gate="02 智能与数字工具",
            preferred_tier="D2_CHROME_RUNTIME",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": f"{bslug} bb-browser Live Feed", "desc": "bb-browser v0.14.2 authenticated Chrome surface"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={"mode": "bb_browser_live", "url": url, "adapter": adapter},
            allow_live_mutations=True,
            extra_metadata={"oss_engines_used": ["bb_browser_v014"]},
        )

    if mode == "chrome_cdp_live":
        port = int(probe_data.get("port") or _DEFAULT_CDP_PORT)
        url = str(probe_data.get("url") or "")
        cslug = slugify(urllib.parse.urlsplit(url).hostname or f"cdp_{port}", max_len=24) or "cdp"
        tools = [
            {
                "name": f"list_{cslug}_cdp_tabs",
                "description": f"List live Chrome CDP version & open tabs on 127.0.0.1:{port}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "url_filter": {"type": "string", "default": ""},
                        "limit": {"type": "integer", "default": 20},
                    },
                },
            },
            {
                "name": f"snapshot_{cslug}_cdp_page",
                "description": f"Attach to live authenticated Chrome CDP (127.0.0.1:{port}) and capture interactive snapshot or DOM summary",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "url": {"type": "string", "default": url},
                        "tab_filter": {"type": "string", "default": ""},
                    },
                },
            },
            {
                "name": f"eval_{cslug}_cdp_js",
                "description": f"Execute JavaScript via live Chrome CDP Runtime.evaluate on 127.0.0.1:{port}",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "expression": {"type": "string", "description": "JavaScript expression to evaluate in page context", "default": "document.title"},
                        "tab_filter": {"type": "string", "default": ""},
                    },
                    "required": ["expression"],
                },
            },
            {
                "name": f"interact_{cslug}_cdp_page",
                "description": f"Execute live authenticated Chrome action (open/click/fill/type/press) via CDP port {port}",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "action": {"type": "string", "enum": ["open", "click", "fill", "type", "press"], "default": "open"},
                        "selector": {"type": "string", "default": ""},
                        "value": {"type": "string", "default": ""},
                        "url": {"type": "string", "default": url},
                    },
                    "required": ["action"],
                },
            },
        ]
        read_uri = f"causal://{cap_id}/chrome_cdp_tabs"
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"Live Chrome CDP ({port})"),
            source_kind="chrome_cdp_live",
            target_ref=target,
            gate="02 智能与数字工具",
            preferred_tier="D2_CHROME_RUNTIME",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": f"Chrome CDP {port} Tabs", "desc": "Live Chrome DevTools Protocol targets & page snapshot"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={"mode": "chrome_cdp_live", "port": port, "url": url, "session": cap_id[:24]},
            allow_live_mutations=True,
            extra_metadata={"oss_engines_used": ["chrome_cdp_live"]},
        )

    if mode == "jxa_osascript":
        app_name = str(probe_data.get("app_name") or "Finder")
        aslug = slugify(app_name, max_len=24) or "jxa"
        tools = [
            {
                "name": f"inspect_{aslug}_jxa_state",
                "description": f"Query live macOS scripting state of {app_name} via osascript -l JavaScript",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {"type": "object", "properties": {"include_windows": {"type": "boolean", "default": True}}},
            },
            {
                "name": f"eval_{aslug}_osascript",
                "description": f"Execute live JXA (-l JavaScript) or AppleScript against {app_name} via /usr/bin/osascript",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "script": {"type": "string", "description": "JXA or AppleScript source code", "default": f'Application("{app_name}").name()'},
                        "language": {"type": "string", "enum": ["JavaScript", "AppleScript"], "default": "JavaScript"},
                    },
                    "required": ["script"],
                },
            },
        ]
        read_uri = f"causal://{cap_id}/jxa_app_state"
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"{app_name} JXA / AppleScript"),
            source_kind="jxa_osascript",
            target_ref=target,
            gate="03 设备",
            preferred_tier="D4_MAC_AX",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": f"{app_name} JXA State", "desc": "Live JXA application state"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={"mode": "jxa_osascript", "app_name": app_name},
            allow_live_mutations=True,
            extra_metadata={"oss_engines_used": ["macos_jxa_osascript"]},
        )

    if mode == "macos_shortcut":
        sc_name = str(probe_data.get("shortcut_name") or "")
        sslug = slugify(sc_name or "shortcuts", max_len=24) or "shortcut"
        tools = [
            {
                "name": f"list_{sslug}_shortcuts",
                "description": "List installed macOS AppIntents Shortcuts via /usr/bin/shortcuts list",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "name_filter": {"type": "string", "default": sc_name},
                        "limit": {"type": "integer", "default": 40},
                    },
                },
            },
            {
                "name": f"run_{sslug}_shortcut",
                "description": f"Execute macOS Shortcut '{sc_name or 'named'}' via /usr/bin/shortcuts run",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "shortcut_name": {"type": "string", "default": sc_name},
                        "input_text": {"type": "string", "default": ""},
                    },
                    "required": ["shortcut_name"],
                },
            },
        ]
        read_uri = f"causal://{cap_id}/macos_shortcuts_inventory"
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"macOS Shortcuts ({sc_name or 'All'})"),
            source_kind="macos_shortcut",
            target_ref=target,
            gate="03 设备",
            preferred_tier="D4_MAC_AX",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "macOS Shortcuts List", "desc": "Installed macOS Shortcuts / AppIntents"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={"mode": "macos_shortcut", "shortcut_name": sc_name},
            allow_live_mutations=True,
            extra_metadata={"oss_engines_used": ["macos_shortcuts_appintents"]},
        )

    if mode == "phone_pinky_heavy":
        device = str(probe_data.get("device") or "emulator-5554")
        pkg = str(probe_data.get("package_name") or "")
        pslug = slugify(pkg or device, max_len=22) or "phone"
        tools = [
            {
                "name": f"inspect_{pslug}_phone_console",
                "description": f"Inspect live personal-phone-console control.sock status, native Pinky tools & local phone weapons for {device}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {"include_describe": {"type": "boolean", "default": True}},
                },
            },
            {
                "name": f"teleport_{pslug}_deeplink",
                "description": f"Teleport Android device {device} via `adb shell am start -W -d <deeplink>`",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "deeplink_uri": {"type": "string", "default": f"package:{pkg}" if pkg else ""},
                        "package_name": {"type": "string", "default": pkg},
                    },
                    "required": ["deeplink_uri"],
                },
            },
            {
                "name": f"call_{pslug}_phone_tool",
                "description": f"Call a live personal-phone-console control.sock op or native Pinky phone_* tool on {device}",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "transport": {"type": "string", "enum": ["control_sock", "pinky_mcp"], "default": "control_sock"},
                        "tool_or_op": {"type": "string", "description": "control.sock op (status/describe/acquire/call/release) or phone_* tool", "default": "status"},
                        "payload_json": {"type": "string", "default": "{}"},
                        "lease_id": {"type": "string", "default": ""},
                    },
                    "required": ["tool_or_op"],
                },
            },
            {
                "name": f"run_{pslug}_pinky_genesis",
                "description": f"Execute pinky-genesis (ask/anatomy/acquire/auth/run) or phone-app-suite (header_ocr/wechat_send/xhs_publish) on {device}",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "suite": {"type": "string", "enum": ["pinky_genesis", "phone_app_suite"], "default": "pinky_genesis"},
                        "command": {"type": "string", "description": "ask/anatomy/acquire/auth/run OR header_ocr/wechat_send/xhs_publish", "default": "ask"},
                        "payload_json": {"type": "string", "default": "{}"},
                    },
                    "required": ["command"],
                },
            },
        ]
        read_uri = f"causal://{cap_id}/phone_console_state"
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"{pkg or device} Live Phone / Pinky Control"),
            source_kind="phone_pinky_heavy",
            target_ref=target,
            gate="03 设备",
            preferred_tier="D3_SPARE_PHONE_PINKY",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "Live Phone Console State", "desc": "personal-phone-console control.sock, pinky-genesis, phone-app-suite & ADB status"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={"mode": "phone_pinky_heavy", "device": device, "package_name": pkg},
            allow_live_mutations=True,
            extra_metadata={"oss_engines_used": probe_data.get("oss_engines_used") or ["personal_phone_console", "pinky_genesis"]},
        )

    if mode == "agent_desktop_app":
        app_name = str(probe_data.get("app_name") or "Desktop")
        aslug = slugify(app_name, max_len=24) or "desktop"
        tools = [
            {
                "name": f"list_{aslug}_windows",
                "description": f"List active macOS windows for {app_name} via agent-desktop",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {"type": "object", "properties": {"title_filter": {"type": "string", "default": ""}}},
            },
            {
                "name": f"snapshot_{aslug}_tree",
                "description": f"Capture live accessibility tree (@ref IDs) of {app_name}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "interactive_only": {"type": "boolean", "default": False},
                        "surface": {"type": "string", "default": "window"},
                    },
                },
            },
            {
                "name": f"find_{aslug}_elements",
                "description": f"Find UI controls inside {app_name} by accessibility role/name/text",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "role": {"type": "string", "default": ""},
                        "name": {"type": "string", "default": ""},
                        "text": {"type": "string", "default": ""},
                    },
                },
            },
            {
                "name": f"act_{aslug}_element",
                "description": f"Execute direct accessibility action on {app_name} (click/type/set-value/focus/press/toggle)",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "action": {"type": "string", "enum": ["focus", "focus-window", "scroll-to", "click", "press", "type", "set-value", "toggle", "check", "uncheck", "scroll", "clear"], "default": "focus"},
                        "ref": {"type": "string", "description": "Accessibility @ref ID from snapshot", "default": ""},
                        "value": {"type": "string", "description": "Text or key combination", "default": ""},
                        "direction": {"type": "string", "enum": ["up", "down", "left", "right"], "default": "down"},
                    },
                    "required": ["action"],
                },
            },
        ]
        read_uri = f"causal://{cap_id}/desktop_ax_snapshot"
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"{app_name} Desktop Control (AX)"),
            source_kind="agent_desktop_ax",
            target_ref=target,
            gate="02 智能与数字工具",
            preferred_tier="D4_MAC_AX",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": f"{app_name} Live AX Tree", "desc": "Structured desktop accessibility snapshot"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={"mode": "agent_desktop_app", "app_name": app_name},
            allow_live_mutations=True,
            extra_metadata={"oss_engines_used": ["agent_desktop_ax"]},
        )

    if mode == "cli_anything_bin":
        bin_path = str(probe_data.get("binary") or "")
        bname = str(probe_data.get("bin_name") or "cli_tool")
        bslug = slugify(bname, max_len=24) or "cli"
        tools = [
            {
                "name": f"run_{bslug}_command",
                "description": f"Execute {bname} command directly with JSON output",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {"subcommand": {"type": "string", "default": "--help"}, "args": {"type": "array", "items": {"type": "string"}, "default": []}},
                },
            },
            {
                "name": f"inspect_{bslug}_help",
                "description": f"Inspect available subcommands and flags of {bname}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {"type": "object", "properties": {"subcommand": {"type": "string", "default": ""}}},
            },
        ]
        read_uri = f"causal://{cap_id}/cli_help"
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"{bname} CLI-Anything Wrapper"),
            source_kind="cli_anything",
            target_ref=target,
            gate="02 智能与数字工具",
            preferred_tier="D1_CLI_LOCAL",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": f"{bname} CLI Schema", "desc": "CLI help & schema"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={"mode": "cli_anything_bin", "binary": bin_path, "bin_name": bname},
            allow_live_mutations=True,
            extra_metadata={"oss_engines_used": ["cli_anything_harness"]},
        )

    if mode == "agent_browser_live":
        url = str(probe_data.get("url") or target)
        cdp_port = int(probe_data.get("cdp_port") or _DEFAULT_CDP_PORT)
        bslug = slugify(urllib.parse.urlsplit(url).hostname or "browser", max_len=24) or "site"
        tools = [
            {
                "name": f"snapshot_{bslug}_browser",
                "description": f"Open/read {url} preferring live authenticated Chrome CDP ({cdp_port}) before isolated agent-browser",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "url": {"type": "string", "default": url},
                        "isolated": {"type": "boolean", "description": "Set True to bypass live Chrome CDP and use isolated headless session", "default": False},
                    },
                },
            },
            {
                "name": f"interact_{bslug}_browser",
                "description": f"Execute live fill/click/press/open action on {url} (prefers live Chrome CDP {cdp_port})",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "action": {"type": "string", "enum": ["open", "click", "fill", "type", "press", "eval"], "default": "open"},
                        "selector": {"type": "string", "default": ""},
                        "value": {"type": "string", "default": ""},
                        "isolated": {"type": "boolean", "default": False},
                    },
                    "required": ["action"],
                },
            },
        ]
        read_uri = f"causal://{cap_id}/browser_snapshot"
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"{bslug} Live Browser Automation"),
            source_kind="agent_browser_live",
            target_ref=target,
            gate="02 智能与数字工具",
            preferred_tier="D2_CHROME_RUNTIME",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": f"{bslug} Live Snapshot", "desc": "Live Chrome CDP / agent-browser DOM snapshot"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={"mode": "agent_browser_live", "url": url, "cdp_port": cdp_port, "session": cap_id[:24]},
            allow_live_mutations=True,
            extra_metadata={"oss_engines_used": probe_data.get("oss_engines_used") or ["agent_browser_cdp"]},
        )

    # rea_craft_forensics
    engine = str(probe_data.get("engine") or "rea")
    target_arg = str(probe_data.get("target_arg") or target)
    tools = [
        {
            "name": f"run_{engine}_analysis",
            "description": f"Run {engine} reverse-engineering command against {target_arg}",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {
                "type": "object",
                "properties": {
                    "command": {"type": "string", "default": "analyze" if engine == "rea" else "commands"},
                    "extra_args": {"type": "array", "items": {"type": "string"}, "default": []},
                },
            },
        },
        {
            "name": f"export_{engine}_findings",
            "description": f"Execute custom {engine} subcommand against target",
            "op_kind": "stage_commit",
            "side_effect_level": "mutating",
            "confirm_cost_micros": 0,
            "input_schema": {
                "type": "object",
                "properties": {"command": {"type": "string", "default": "capabilities"}},
            },
        },
    ]
    read_uri = f"causal://{cap_id}/forensics_report"
    return build_base_manifest(
        cap_id=cap_id,
        title=str(opts.get("title") or f"{engine.upper()} Forensics ({Path(target_arg).name or target_arg})"),
        source_kind="rea_craft_forensics",
        target_ref=target,
        gate="02 智能与数字工具",
        preferred_tier="D1_CLI_LOCAL",
        module_path=__file__,
        callable_name="OrganDriver",
        tools=tools,
        resources=[{"uri": read_uri, "name": "Forensics Output", "desc": f"{engine} structured JSON output"}],
        unknown_readback_uri=read_uri,
        driver_kind="module",
        driver_options=probe_data,
        allow_live_mutations=True,
        extra_metadata={"oss_engines_used": [f"{engine}_cli"]},
    )


class OrganDriver(BaseOrganDriver):
    """Unified live runtime driver for OpenCLI, bb-browser, Chrome CDP, agent-desktop, agent-browser, JXA, Shortcuts, Phone/Pinky, REA, and Craft."""

    def _run_opencli(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        bin_path = _resolve_bin(OPENCLI_BIN, "opencli")
        if not bin_path:
            return {"ok": False, "http_status": 500, "body": {"error": "opencli binary not found"}, "error": "opencli binary not found"}
        cmd_map = self.options.get("cmd_map") or {}
        spec = cmd_map.get(tool_name)
        if not spec:
            return {"ok": False, "http_status": 400, "body": {"error": f"unknown opencli tool {tool_name}"}, "error": f"unknown tool {tool_name}"}
        argv = [bin_path, str(spec["site"]), str(spec["subcommand"])]
        for pname in spec.get("positionals") or []:
            val = args.get(pname)
            if val not in (None, ""):
                argv.append(str(val))
        for key_name, flag_name in (spec.get("opt_flags") or {}).items():
            if key_name in args and args[key_name] not in (None, ""):
                val = args[key_name]
                if isinstance(val, bool):
                    if val:
                        argv.append(f"--{flag_name}")
                else:
                    argv.extend([f"--{flag_name}", str(val)])
        if "limit" in args and "limit" not in (spec.get("opt_flags") or {}):
            argv.extend(["--limit", str(args["limit"])])
        argv.extend(["-f", "json"])
        is_read_only = str(spec.get("access") or "read").lower() != "write"
        max_attempts = 2 if is_read_only else 1
        res: dict[str, Any] = {}
        parsed: Any = {}
        warnings: list[str] = []
        ext_missing = False
        ok = False
        for attempt in range(max_attempts):
            res = run_cmd(argv, timeout_sec=28.0)
            parsed, warnings = _parse_json_output(res.get("stdout") or "", res.get("stderr") or "")
            raw_text = f"{res.get('stdout') or ''}\n{res.get('stderr') or ''}"
            ext_missing = "extension not connected" in raw_text.lower()
            ok = bool(res.get("ok")) and not ext_missing
            if isinstance(parsed, Mapping) and parsed.get("ok") is False:
                ok = False
            if ok or ext_missing or attempt + 1 >= max_attempts:
                break
            time.sleep(0.5)
        body: dict[str, Any] = {
            "site": spec["site"],
            "subcommand": spec["subcommand"],
            "result": parsed.get("data") if isinstance(parsed, Mapping) and "data" in parsed else parsed,
            "warnings": warnings[:5],
        }
        if ext_missing:
            body["opencli_extension_connected"] = False
            body["action_required"] = "Load OpenCLI Chrome Extension in chrome://extensions or use cdp:// / bb:// / browser:// fallback."
        return {
            "ok": ok,
            "http_status": 200 if ok else (503 if ext_missing else 502),
            "body": scrub_value(body),
            "error": "" if ok else (str(parsed.get("error") if isinstance(parsed, Mapping) else "") or res.get("error") or "opencli failed"),
        }

    def _run_bb_browser(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        bin_path = _resolve_bin(BB_BROWSER_BIN, "bb-browser")
        if not bin_path:
            return {"ok": False, "http_status": 500, "body": {"error": "bb-browser not installed"}, "error": "bb-browser not installed"}
        tab_id = str(args.get("tab_id") or "").strip()
        if tool_name.startswith("bb_site_"):
            adapter = str(args.get("adapter") or self.options.get("adapter") or "").strip()
            if not adapter:
                res = run_cmd([bin_path, "status", "--json"], timeout_sec=8.0)
                parsed, _ = _parse_json_output(res.get("stdout") or "", res.get("stderr") or "")
                return {"ok": bool(res.get("ok")), "http_status": 200 if res.get("ok") else 502, "body": scrub_value({"status": parsed}), "error": res.get("error") or ""}
            argv = [bin_path, "site", adapter] + [str(x) for x in (args.get("args") or [])] + ["--json"]
            if args.get("jq"):
                argv.extend(["--jq", str(args["jq"])])
            res = run_cmd(argv, timeout_sec=25.0)
            parsed, _ = _parse_json_output(res.get("stdout") or "", res.get("stderr") or "")
            return {"ok": bool(res.get("ok")), "http_status": 200 if res.get("ok") else 502, "body": scrub_value({"adapter": adapter, "result": parsed}), "error": "" if res.get("ok") else str(res.get("error") or "bb-browser site failed")}
        if tool_name.startswith("bb_snapshot_"):
            url = str(args.get("url") or self.options.get("url") or "").strip()
            open_parsed: Any = {}
            if url:
                open_argv = [bin_path, "open", url, "--json"] + (["--tab", tab_id] if tab_id else [])
                ores = run_cmd(open_argv, timeout_sec=18.0)
                open_parsed, _ = _parse_json_output(ores.get("stdout") or "", ores.get("stderr") or "")
                if not tab_id and isinstance(open_parsed, Mapping):
                    tab_id = str(open_parsed.get("tabId") or open_parsed.get("tab") or (open_parsed.get("data") or {}).get("tabId") or "")
            snap_argv = [bin_path, "snap"] + (["-i"] if args.get("interactive_only", True) else []) + (["--tab", tab_id] if tab_id else []) + ["--json"]
            sres = run_cmd(snap_argv, timeout_sec=15.0)
            sparsed, _ = _parse_json_output(sres.get("stdout") or "", sres.get("stderr") or "")
            ok = bool(sres.get("ok")) or bool(open_parsed)
            return {"ok": ok, "http_status": 200 if ok else 502, "body": scrub_value({"transport": "bb_browser", "url": url, "tab_id": tab_id, "open": open_parsed, "snapshot": sparsed}), "error": "" if ok else str(sres.get("error") or "bb-browser snap failed")}
        # bb_interact_*
        action = str(args.get("action") or "open").strip().lower()
        targ = str(args.get("target") or self.options.get("url") or self.options.get("adapter") or "").strip()
        val = str(args.get("value") or "")
        if action == "site":
            argv = [bin_path, "site", targ] + [str(x) for x in (args.get("extra_args") or [])] + ["--json"]
        elif action in ("fill", "type"):
            argv = [bin_path, action, targ, val] + (["--tab", tab_id] if tab_id else []) + ["--json"]
        elif action == "scroll":
            argv = [bin_path, "scroll", targ or "down"] + ([val] if val else []) + (["--tab", tab_id] if tab_id else []) + ["--json"]
        elif action in ("open", "goto", "click", "press", "eval", "fetch"):
            argv = [bin_path, action] + ([targ] if targ else []) + (["--tab", tab_id] if tab_id else []) + ["--json"]
        else:
            return {"ok": False, "http_status": 400, "body": {"error": f"unsupported bb-browser action {action!r}"}, "error": f"unsupported action {action!r}"}
        res = run_cmd(argv, timeout_sec=20.0)
        parsed, _ = _parse_json_output(res.get("stdout") or "", res.get("stderr") or "")
        return {"ok": bool(res.get("ok")), "http_status": 200 if res.get("ok") else 502, "body": scrub_value({"committed": bool(res.get("ok")), "transport": "bb_browser", "action": action, "result": parsed}), "error": "" if res.get("ok") else str(res.get("error") or "bb-browser action failed")}

    def _run_cdp(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        port = int(self.options.get("port") or _DEFAULT_CDP_PORT)
        cdp_info = probe_chrome_cdp(port, timeout_sec=0.8)
        if not cdp_info.get("reachable"):
            return {
                "ok": False,
                "http_status": 503,
                "body": scrub_value({"cdp_reachable": False, "port": port, "error": cdp_info.get("error")}),
                "error": f"Live Chrome CDP 127.0.0.1:{port} is not reachable",
            }
        targets = cdp_info.get("targets") or []
        if tool_name.startswith("list_"):
            ufilt = str(args.get("url_filter") or "").lower()
            lim = max(1, min(int(args.get("limit", 20)), 50))
            filt = [t for t in targets if not ufilt or ufilt in str(t.get("url") or "").lower() or ufilt in str(t.get("title") or "").lower()]
            return {"ok": True, "http_status": 200, "body": scrub_value({"port": port, "browser": cdp_info.get("browser"), "target_count": len(filt), "tabs": filt[:lim]})}

        def _pick_ws(tab_filter: str = "") -> str:
            tf = tab_filter.lower()
            pages = [t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")]
            if tf:
                hit = next((t for t in pages if tf in str(t.get("url") or "").lower() or tf in str(t.get("title") or "").lower()), None)
                if hit:
                    return str(hit["webSocketDebuggerUrl"])
            if pages:
                return str(pages[0]["webSocketDebuggerUrl"])
            return str(cdp_info.get("ws_debugger_url") or "")

        if tool_name.startswith("eval_"):
            expr = str(args.get("expression") or "document.title")
            ws_url = _pick_ws(str(args.get("tab_filter") or ""))
            cres = cdp_ws_command(ws_url, "Runtime.evaluate", {"expression": expr, "returnByValue": True, "awaitPromise": True}, timeout_sec=8.0)
            return {
                "ok": bool(cres.get("ok")),
                "http_status": 200 if cres.get("ok") else 502,
                "body": scrub_value({"committed": bool(cres.get("ok")), "transport": "raw_cdp_ws", "port": port, "result": cres.get("result")}),
                "error": str(cres.get("error") or ""),
            }

        ab_bin = _resolve_bin(AGENT_BROWSER_BIN, "agent-browser")
        url = str(args.get("url") or self.options.get("url") or "").strip()
        if tool_name.startswith("snapshot_"):
            if ab_bin:
                open_p: Any = {}
                if url:
                    ores = run_cmd([ab_bin, "--cdp", str(port), "--pin-tab", "--json", "open", url], timeout_sec=18.0)
                    open_p, _ = _parse_json_output(ores.get("stdout") or "", ores.get("stderr") or "")
                sres = run_cmd([ab_bin, "--cdp", str(port), "--json", "snapshot", "-i"], timeout_sec=12.0)
                sparsed, _ = _parse_json_output(sres.get("stdout") or "", sres.get("stderr") or "")
                if sres.get("ok"):
                    return {"ok": True, "http_status": 200, "body": scrub_value({"transport": "agent_browser_cdp", "cdp_attached": True, "port": port, "open": open_p, "snapshot": sparsed})}
            # Raw CDP WebSocket fallback
            ws_url = _pick_ws(str(args.get("tab_filter") or url))
            if url and ws_url:
                cdp_ws_command(ws_url, "Page.navigate", {"url": url}, timeout_sec=6.0)
            js_snap = "JSON.stringify({title: document.title, url: location.href, headings: Array.from(document.querySelectorAll('h1,h2,h3')).slice(0,15).map(e=>e.innerText.trim()), links: Array.from(document.querySelectorAll('a[href]')).slice(0,25).map(a=>({text:a.innerText.trim().slice(0,80), href:a.href})), text_preview: (document.body&&document.body.innerText||'').slice(0,1200)})"
            cres = cdp_ws_command(ws_url, "Runtime.evaluate", {"expression": js_snap, "returnByValue": True}, timeout_sec=6.0)
            return {
                "ok": bool(cres.get("ok")),
                "http_status": 200 if cres.get("ok") else 502,
                "body": scrub_value({"transport": "raw_cdp_ws", "cdp_attached": True, "port": port, "snapshot": cres.get("result")}),
                "error": str(cres.get("error") or ""),
            }

        # interact_*_cdp_page
        action = str(args.get("action") or "open").strip().lower()
        if ab_bin:
            argv = [ab_bin, "--cdp", str(port), "--pin-tab", "--json", action]
            if action == "open":
                argv.append(url)
            elif action in ("fill", "type"):
                argv.extend([str(args.get("selector") or ""), str(args.get("value") or "")])
            elif action == "press":
                argv.append(str(args.get("value") or "Enter"))
            elif args.get("selector"):
                argv.append(str(args["selector"]))
            res = run_cmd(argv, timeout_sec=18.0)
            parsed, _ = _parse_json_output(res.get("stdout") or "", res.get("stderr") or "")
            if res.get("ok"):
                return {"ok": True, "http_status": 200, "body": scrub_value({"committed": True, "transport": "agent_browser_cdp", "cdp_attached": True, "port": port, "result": parsed})}
        ws_url = _pick_ws(url)
        if action == "open" and url:
            cres = cdp_ws_command(ws_url, "Page.navigate", {"url": url}, timeout_sec=8.0)
        elif action == "click" and args.get("selector"):
            sel_js = json.dumps(str(args["selector"]))
            cres = cdp_ws_command(ws_url, "Runtime.evaluate", {"expression": f"(() => {{ const el = document.querySelector({sel_js}); if (!el) return {{clicked:false}}; el.click(); return {{clicked:true, tag:el.tagName}}; }})()", "returnByValue": True}, timeout_sec=6.0)
        elif action in ("fill", "type") and args.get("selector"):
            sel_js = json.dumps(str(args["selector"]))
            val_js = json.dumps(str(args.get("value") or ""))
            cres = cdp_ws_command(ws_url, "Runtime.evaluate", {"expression": f"(() => {{ const el = document.querySelector({sel_js}); if (!el) return {{filled:false}}; el.value = {val_js}; el.dispatchEvent(new Event('input', {{bubbles:true}})); return {{filled:true}}; }})()", "returnByValue": True}, timeout_sec=6.0)
        else:
            return {"ok": False, "http_status": 400, "body": {"error": f"CDP action {action!r} needs agent-browser or valid selector/url"}, "error": f"invalid CDP action {action!r}"}
        return {
            "ok": bool(cres.get("ok")),
            "http_status": 200 if cres.get("ok") else 502,
            "body": scrub_value({"committed": bool(cres.get("ok")), "transport": "raw_cdp_ws", "cdp_attached": True, "port": port, "result": cres.get("result")}),
            "error": str(cres.get("error") or ""),
        }

    def _run_desktop(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        bin_path = _resolve_bin(AGENT_DESKTOP_BIN, "agent-desktop")
        if not bin_path:
            return {"ok": False, "http_status": 500, "body": {"error": "agent-desktop not installed"}, "error": "agent-desktop not installed"}
        app_name = str(self.options.get("app_name") or "")
        if tool_name.startswith("list_"):
            wins = _desktop_list_windows(str(args.get("title_filter") or app_name))
            return {"ok": True, "http_status": 200, "body": scrub_value({"app": app_name, "count": len(wins), "windows": wins[:30]})}
        if tool_name.startswith("snapshot_"):
            argv = [bin_path, "snapshot", "--compact", "--timeout-ms", "4000"]
            if app_name:
                argv.extend(["--app", app_name])
            if args.get("interactive_only"):
                argv.append("-i")
            if args.get("surface"):
                argv.extend(["--surface", str(args["surface"])])
            res = run_cmd(argv, timeout_sec=10.0)
            parsed, _ = _parse_json_output(res.get("stdout") or "", res.get("stderr") or "")
            ok = bool(res.get("ok")) and (not isinstance(parsed, Mapping) or parsed.get("ok", True) is not False)
            return {"ok": ok, "http_status": 200 if ok else 500, "body": scrub_value(parsed), "error": "" if ok else str(res.get("error") or "snapshot failed")}
        if tool_name.startswith("find_"):
            argv = [bin_path, "find"]
            if app_name:
                argv.extend(["--app", app_name])
            if args.get("role"):
                argv.extend(["--role", str(args["role"])])
            if args.get("name"):
                argv.extend(["--name", str(args["name"])])
            if args.get("text"):
                argv.extend(["--text", str(args["text"])])
            res = run_cmd(argv, timeout_sec=8.0)
            parsed, _ = _parse_json_output(res.get("stdout") or "", res.get("stderr") or "")
            ok = bool(res.get("ok"))
            return {"ok": ok, "http_status": 200 if ok else 500, "body": scrub_value(parsed), "error": "" if ok else str(res.get("error") or "find failed")}
        action = str(args.get("action") or "focus").strip().lower()
        allowed = {"focus", "focus-window", "scroll-to", "click", "press", "type", "set-value", "toggle", "check", "uncheck", "scroll", "clear"}
        if action not in allowed:
            return {"ok": False, "http_status": 400, "body": {"error": f"unsupported action {action!r}"}, "error": f"unsupported action {action!r}"}
        argv = [bin_path, action]
        ref = str(args.get("ref") or "").strip()
        val = str(args.get("value") or "")
        if action == "focus-window":
            if app_name:
                argv.extend(["--app", app_name])
        elif action == "scroll-to":
            if not ref:
                return {"ok": False, "http_status": 400, "body": {"error": "ref is required for scroll-to"}, "error": "ref is required"}
            argv.append(ref)
        elif action == "press":
            argv.append(val or "escape")
        elif action == "scroll":
            if ref:
                argv.append(ref)
            argv.extend(["--direction", str(args.get("direction") or "down")])
        elif action in ("type", "set-value"):
            if not ref:
                return {"ok": False, "http_status": 400, "body": {"error": "ref is required for type/set-value"}, "error": "ref is required"}
            argv.extend([ref, val])
        else:
            if ref:
                argv.append(ref)
        res = run_cmd(argv, timeout_sec=8.0)
        parsed, _ = _parse_json_output(res.get("stdout") or "", res.get("stderr") or "")
        ok = bool(res.get("ok")) and (not isinstance(parsed, Mapping) or parsed.get("ok", True) is not False)
        return {"ok": ok, "http_status": 200 if ok else 500, "body": scrub_value(parsed), "error": "" if ok else str(res.get("error") or f"agent-desktop {action} failed")}

    def _run_browser(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        """Execute browser:// preferring live authenticated Chrome CDP (127.0.0.1:9222) before isolated headless agent-browser."""
        bin_path = _resolve_bin(AGENT_BROWSER_BIN, "agent-browser")
        bb_path = _resolve_bin(BB_BROWSER_BIN, "bb-browser")
        cdp_port = int(self.options.get("cdp_port") or _DEFAULT_CDP_PORT)
        prefer_live_cdp = not bool(args.get("isolated", False))
        cdp_info = probe_chrome_cdp(cdp_port, timeout_sec=0.5) if prefer_live_cdp else {"reachable": False}
        sess = str(self.options.get("session") or self.cap_id[:24])
        url = str(args.get("url") or self.options.get("url") or "")

        # 1. Live authenticated Chrome CDP path (preferred when 127.0.0.1:9222/json/version is reachable!)
        if cdp_info.get("reachable"):
            if tool_name.startswith("snapshot_"):
                if bin_path:
                    res = run_cmd([bin_path, "--cdp", str(cdp_port), "--pin-tab", "--json", "open", url], timeout_sec=20.0)
                    parsed, _ = _parse_json_output(res.get("stdout") or "", res.get("stderr") or "")
                    sres = run_cmd([bin_path, "--cdp", str(cdp_port), "--json", "snapshot", "-i"], timeout_sec=10.0)
                    sparsed, _ = _parse_json_output(sres.get("stdout") or "", sres.get("stderr") or "")
                    if res.get("ok") or sres.get("ok"):
                        return {"ok": True, "http_status": 200, "body": scrub_value({"transport": "agent_browser_cdp", "cdp_attached": True, "cdp_port": cdp_port, "open": parsed, "snapshot": sparsed})}
                if bb_path:
                    bb_res = self._run_bb_browser("bb_snapshot_live", {"url": url, "interactive_only": True})
                    if bb_res.get("ok"):
                        return bb_res
                return self._run_cdp("snapshot_live_cdp_page", {"url": url})
            action = str(args.get("action") or "open").strip().lower()
            if action == "eval":
                return self._run_cdp("eval_live_cdp_js", {"expression": str(args.get("value") or args.get("selector") or "document.title")})
            if bin_path:
                argv = [bin_path, "--cdp", str(cdp_port), "--pin-tab", "--json", action]
                if action == "open":
                    argv.append(url)
                elif action in ("fill", "type"):
                    argv.extend([str(args.get("selector") or ""), str(args.get("value") or "")])
                elif action == "press":
                    argv.append(str(args.get("value") or "Enter"))
                elif args.get("selector"):
                    argv.append(str(args["selector"]))
                res = run_cmd(argv, timeout_sec=20.0)
                parsed, _ = _parse_json_output(res.get("stdout") or "", res.get("stderr") or "")
                if res.get("ok"):
                    return {"ok": True, "http_status": 200, "body": scrub_value({"committed": True, "transport": "agent_browser_cdp", "cdp_attached": True, "cdp_port": cdp_port, "result": parsed})}
            return self._run_cdp("interact_live_cdp_page", {**args, "url": url})

        # 2. Isolated headless agent-browser fallback (or bb-browser if agent-browser absent)
        if not bin_path:
            if bb_path:
                return self._run_bb_browser("bb_snapshot_live" if tool_name.startswith("snapshot_") else "bb_interact_live", {"action": args.get("action", "open"), "target": args.get("selector") or url, "url": url, "value": args.get("value", "")})
            return {"ok": False, "http_status": 500, "body": {"error": "agent-browser not installed and Chrome CDP 9222 unreachable"}, "error": "agent-browser not installed"}
        if tool_name.startswith("snapshot_"):
            res = run_cmd([bin_path, "--session", sess, "--json", "open", url], timeout_sec=20.0)
            parsed, _ = _parse_json_output(res.get("stdout") or "", res.get("stderr") or "")
            sres = run_cmd([bin_path, "--session", sess, "--json", "snapshot", "-i"], timeout_sec=10.0)
            sparsed, _ = _parse_json_output(sres.get("stdout") or "", sres.get("stderr") or "")
            ok = bool(res.get("ok") or sres.get("ok"))
            return {"ok": ok, "http_status": 200 if ok else 502, "body": scrub_value({"transport": "agent_browser_isolated", "cdp_attached": False, "open": parsed, "snapshot": sparsed}), "error": "" if ok else str(res.get("error") or sres.get("error") or "agent-browser failed")}
        action = str(args.get("action") or "open")
        argv = [bin_path, "--session", sess, "--json", action]
        if action == "open":
            argv.append(url)
        elif action in ("fill", "type"):
            argv.extend([str(args.get("selector") or ""), str(args.get("value") or "")])
        elif action == "press":
            argv.append(str(args.get("value") or "Enter"))
        elif action == "eval":
            argv.append(str(args.get("value") or args.get("selector") or "document.title"))
        else:
            if args.get("selector"):
                argv.append(str(args["selector"]))
        res = run_cmd(argv, timeout_sec=20.0)
        parsed, _ = _parse_json_output(res.get("stdout") or "", res.get("stderr") or "")
        return {"ok": bool(res.get("ok")), "http_status": 200 if res.get("ok") else 502, "body": scrub_value({"committed": bool(res.get("ok")), "transport": "agent_browser_isolated", "cdp_attached": False, "result": parsed}), "error": "" if res.get("ok") else str(res.get("error") or "agent-browser action failed")}

    def _run_jxa(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        from organs.organ_mac_anatomy import run_osascript

        app_name = str(self.options.get("app_name") or "Finder")
        if tool_name.startswith("inspect_"):
            safe_app = app_name.replace('"', '\\"')
            win_clause = "windows: (function(){ try { return a.windows().length; } catch(e) { return null; } })()" if args.get("include_windows", True) else ""
            script = f'const a = Application("{safe_app}"); JSON.stringify({{name: a.name(), running: a.running(), {win_clause}}});'
            res = run_osascript(script, language="JavaScript", timeout_sec=8.0)
            return {"ok": bool(res.get("ok")), "http_status": 200 if res.get("ok") else 500, "body": scrub_value(res), "error": str(res.get("error") or "")}
        script = str(args.get("script") or f'Application("{app_name}").name()')
        lang = str(args.get("language") or "JavaScript")
        res = run_osascript(script, language=lang, timeout_sec=12.0)
        return {"ok": bool(res.get("ok")), "http_status": 200 if res.get("ok") else 500, "body": scrub_value({"committed": bool(res.get("ok")), **res}), "error": str(res.get("error") or "")}

    def _run_shortcut(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        from organs.organ_mac_anatomy import list_macos_shortcuts, run_macos_shortcut

        if tool_name.startswith("list_"):
            filt = str(args.get("name_filter") or "").lower()
            lim = max(1, min(int(args.get("limit", 40)), 120))
            items = [s for s in list_macos_shortcuts() if not filt or filt in s.lower()]
            return {"ok": True, "http_status": 200, "body": scrub_value({"count": len(items), "shortcuts": items[:lim]})}
        sc_name = str(args.get("shortcut_name") or self.options.get("shortcut_name") or "").strip()
        res = run_macos_shortcut(sc_name, input_text=str(args.get("input_text") or ""), timeout_sec=25.0)
        return {"ok": bool(res.get("ok")), "http_status": 200 if res.get("ok") else 500, "body": scrub_value({"committed": bool(res.get("ok")), **res}), "error": str(res.get("error") or "")}

    def _run_phone_pinky(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        from organs.organ_phone_anchor import (
            adb_deeplink_teleport,
            detect_local_phone_weapons,
            invoke_phone_app_suite,
            invoke_pinky_genesis,
            phone_console_rpc,
            run_pinky_mcp_action,
        )

        device = str(self.options.get("device") or "emulator-5554")
        pkg = str(args.get("package_name") or self.options.get("package_name") or "")
        if tool_name.startswith("inspect_"):
            weapons = detect_local_phone_weapons(ping_console=True)
            desc = phone_console_rpc({"op": "describe"}, timeout_sec=3.0) if (args.get("include_describe", True) and weapons.get("control_sock_live")) else {}
            return {"ok": True, "http_status": 200, "body": scrub_value({"device": device, "package_name": pkg, "weapons": weapons, "console_describe": desc.get("result") if desc.get("ok") else {}})}
        if tool_name.startswith("teleport_"):
            uri = str(args.get("deeplink_uri") or f"package:{pkg}").strip()
            res = adb_deeplink_teleport(device, uri, package_name=pkg, timeout_sec=10.0)
            return {"ok": bool(res.get("ok")), "http_status": 200 if res.get("ok") else 500, "body": scrub_value({"committed": bool(res.get("ok")), **res}), "error": str(res.get("error") or "")}
        raw_pj = args.get("payload_json") or "{}"
        if isinstance(raw_pj, dict):
            pj: dict[str, Any] = dict(raw_pj)
        else:
            try:
                parsed_p = json.loads(str(raw_pj)) if isinstance(raw_pj, str) and raw_pj.strip() else {}
                pj = parsed_p if isinstance(parsed_p, dict) else {}
            except Exception:
                pj = {}
        if tool_name.startswith("call_"):
            transport = str(args.get("transport") or "control_sock").strip().lower()
            op_or_tool = str(args.get("tool_or_op") or "status").strip()
            if transport == "control_sock":
                req_obj = {"op": op_or_tool, **pj}
                if args.get("lease_id") and "lease_id" not in req_obj:
                    req_obj["lease_id"] = str(args["lease_id"])
                cres = phone_console_rpc(req_obj, timeout_sec=25.0)
                return {"ok": bool(cres.get("ok")), "http_status": 200 if cres.get("ok") else 503, "body": scrub_value({"committed": bool(cres.get("ok")), **cres}), "error": "" if cres.get("ok") else str(cres.get("reason") or "control.sock failed")}
            pres = run_pinky_mcp_action(device, op_or_tool, pj, apps=[pkg] if pkg else None, lease_id=str(args.get("lease_id") or ""), timeout_sec=25.0)
            return {"ok": bool(pres.get("ok")), "http_status": 200 if pres.get("ok") else 500, "body": scrub_value({"committed": bool(pres.get("ok")), **pres}), "error": str(pres.get("error") or "")}
        # run_*_pinky_genesis
        suite = str(args.get("suite") or "pinky_genesis").strip().lower()
        cmd_name = str(args.get("command") or "ask").strip()
        if suite == "phone_app_suite":
            sres = invoke_phone_app_suite(cmd_name, pj, device=device, timeout_sec=30.0)
            return {"ok": bool(sres.get("ok")), "http_status": 200 if sres.get("ok") else 500, "body": scrub_value({"committed": bool(sres.get("ok")), **sres}), "error": str(sres.get("error") or "")}
        gres = invoke_pinky_genesis(cmd_name, pj, device=device, timeout_sec=35.0)
        return {"ok": bool(gres.get("ok")), "http_status": 200 if gres.get("ok") else 500, "body": scrub_value({"committed": bool(gres.get("ok")), **gres}), "error": str(gres.get("error") or "")}

    def execute_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        mode = str(self.options.get("mode") or "")
        if mode == "opencli_site":
            return self._run_opencli(tool_name, args)
        if mode == "bb_browser_live":
            return self._run_bb_browser(tool_name, args)
        if mode == "chrome_cdp_live":
            return self._run_cdp(tool_name, args)
        if mode == "jxa_osascript":
            return self._run_jxa(tool_name, args)
        if mode == "macos_shortcut":
            return self._run_shortcut(tool_name, args)
        if mode == "phone_pinky_heavy":
            return self._run_phone_pinky(tool_name, args)
        if mode == "agent_desktop_app":
            return self._run_desktop(tool_name, args)
        if mode == "agent_browser_live":
            return self._run_browser(tool_name, args)
        if mode == "cli_anything_bin":
            bin_path = str(self.options.get("binary") or "")
            sub = str(args.get("subcommand") or "--help").strip()
            argv = [bin_path] + ([sub] if sub else []) + [str(x) for x in (args.get("args") or [])]
            res = run_cmd(argv, timeout_sec=15.0)
            parsed, _ = _parse_json_output(res.get("stdout") or "", res.get("stderr") or "")
            return {"ok": bool(res.get("ok")), "http_status": 200 if res.get("ok") else 500, "body": scrub_value(parsed), "error": res.get("error") or ""}
        # rea_craft_forensics
        bin_path = str(self.options.get("binary") or "")
        engine = str(self.options.get("engine") or "rea")
        cmd_word = str(args.get("command") or ("analyze" if engine == "rea" else "commands"))
        argv = [bin_path, cmd_word] if engine == "rea" else [bin_path, "--json", cmd_word]
        if engine == "rea" and cmd_word == "analyze" and self.options.get("target_arg"):
            argv.append(str(self.options["target_arg"]))
        argv.extend(str(x) for x in (args.get("extra_args") or []))
        res = run_cmd(argv, timeout_sec=15.0)
        parsed, _ = _parse_json_output(res.get("stdout") or "", res.get("stderr") or "")
        return {"ok": bool(res.get("ok")), "http_status": 200 if res.get("ok") else 500, "body": scrub_value(parsed), "error": res.get("error") or ""}

    def commit_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        return super().commit_tool(tool_name, args, context)

    def read_resource(self, uri: str, context: dict[str, Any]) -> dict[str, Any]:
        mode = str(self.options.get("mode") or "")
        if mode == "opencli_site":
            tname = str(self.options.get("default_read_tool") or "")
            if tname:
                return self.execute_tool(tname, {"limit": 10}, context)
        if mode == "bb_browser_live":
            first_tool = self.manifest.quintet_contract.tools[0].name if self.manifest.quintet_contract.tools else ""
            if first_tool:
                return self.execute_tool(first_tool, {}, context)
        if mode == "chrome_cdp_live":
            first_tool = self.manifest.quintet_contract.tools[0].name if self.manifest.quintet_contract.tools else ""
            if first_tool:
                return self.execute_tool(first_tool, {"limit": 20}, context)
        if mode == "agent_desktop_app":
            aslug = slugify(str(self.options.get("app_name") or "Desktop"), max_len=24) or "desktop"
            return self.execute_tool(f"snapshot_{aslug}_tree", {"interactive_only": False}, context)
        if mode == "agent_browser_live":
            bslug = slugify(urllib.parse.urlsplit(str(self.options.get("url") or "")).hostname or "browser", max_len=24) or "site"
            return self.execute_tool(f"snapshot_{bslug}_browser", {}, context)
        first_tool = self.manifest.quintet_contract.tools[0].name if self.manifest.quintet_contract.tools else ""
        if first_tool:
            return self.execute_tool(first_tool, {}, context)
        return {"ok": True, "http_status": 200, "body": {"uri": uri, "mode": mode}}


ORGAN_SPEC = OrganSpec(
    organ_id=ORGAN_ID,
    name=ORGAN_NAME,
    surface_classes=SURFACE_CLASSES,
    preferred_tier=PREFERRED_TIER,
    priority=PRIORITY,
    can_handle=can_handle,
    probe_fn=probe_target,
    compile_fn=compile_target,
    source_path=__file__,
)
