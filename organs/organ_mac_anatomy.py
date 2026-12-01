"""Organ 4: Mac Anatomy Organ (S7 Electron ASAR Pickle Reader, S8 Info.plist/.sdef/Entitlements, S9 Headless agent-desktop AX)."""
from __future__ import annotations

import json
from pathlib import Path
import plistlib
import re
import struct
import sys
from typing import Any
import urllib.parse
import xml.etree.ElementTree as ET

_PROJ = str(Path(__file__).resolve().parent.parent)
if _PROJ not in sys.path:
    sys.path.insert(0, _PROJ)

from organs._common import (
    AGENT_DESKTOP_BIN,
    CRAFT_CLI_BIN,
    BaseOrganDriver,
    analyze_js_with_oss,
    build_base_manifest,
    cdp_ws_command,
    derive_cap_id,
    get_triage_types,
    probe_chrome_cdp,
    run_cmd,
    sanitize_read_tool_name,
    scrub_value,
    slugify,
    which_tool,
)

OrganSpec, TriageResult = get_triage_types()

ORGAN_ID = "organ_mac_anatomy"
ORGAN_NAME = "macOS Anatomy, Electron ASAR & Headless AX Organ"
SURFACE_CLASSES = ("S7_MAC_APP", "S8_ELECTRON_ASAR", "S1_CLI")
PREFERRED_TIER = "D4_MAC_AX"
PRIORITY = 94

_MAX_ASAR_FILE_READ = 16 * 1024 * 1024  # 16 MiB hard safety cap against padded blobs
_IPC_HANDLE_RE = re.compile(r"""ipc(?:Main|Renderer)\.(?:handle|on|invoke|send)\(\s*['"]([A-Za-z0-9_.:/-]{2,80})['"]""")
_BRIDGE_RE = re.compile(r"""exposeInMainWorld\(\s*['"]([A-Za-z0-9_.-]{2,60})['"]""")
_HTTP_URL_RE = re.compile(r"""https?://[A-Za-z0-9.-]+(?:/[A-Za-z0-9_./:-]{0,60})?""")

_CJK_APP_ALIASES = {
    "访达": "finder",
    "系统设置": "system_settings",
    "系统偏好设置": "system_preferences",
    "程序坞": "dock",
    "谷歌浏览器": "google_chrome",
    "快捷指令": "shortcuts",
    "微信": "wechat",
    "网易云音乐": "netease_music",
    "safari浏览器": "safari",
    "备忘录": "notes",
    "提醒事项": "reminders",
    "日历": "calendar",
    "信息": "messages",
    "邮件": "mail",
    "终端": "terminal",
}

_AD_RUNTIME_FALLBACK = str(AGENT_DESKTOP_BIN)
_CRAFT_CLI_FALLBACK = str(CRAFT_CLI_BIN)
_OSASCRIPT_BIN = "/usr/bin/osascript"
_SHORTCUTS_BIN = "/usr/bin/shortcuts"
_REMOTE_DBG_PORT_RE = re.compile(r"--remote-debugging-port(?:=|\s+)(\d{2,5})")


def _parse_cli_json(stdout: str, stderr: str = "") -> Any:
    raw = str(stdout or "").strip()
    if raw:
        for idx, line in enumerate(raw.splitlines()):
            st = line.lstrip()
            if st.startswith(("{", "[")):
                try:
                    return json.loads("\n".join(raw.splitlines()[idx:]))
                except Exception:
                    pass
    return {"stdout": raw[:2000], "stderr": str(stderr or "").strip()[:600]}


def run_osascript(
    script: str,
    *,
    language: str = "AppleScript",
    timeout_sec: float = 10.0,
) -> dict[str, Any]:
    """Execute real AppleScript or JXA (-l JavaScript) via /usr/bin/osascript."""
    lang_low = str(language or "AppleScript").strip().lower()
    is_jxa = lang_low in ("javascript", "jxa", "js")
    osa = _OSASCRIPT_BIN if Path(_OSASCRIPT_BIN).exists() else (which_tool("osascript") or "osascript")
    argv = [osa, "-l", "JavaScript", "-e", script] if is_jxa else [osa, "-e", script]
    res = run_cmd(argv, timeout_sec=timeout_sec)
    out_s = (res.get("stdout") or "").strip()
    parsed: Any = out_s
    if out_s.startswith(("{", "[")):
        try:
            parsed = json.loads(out_s)
        except Exception:
            parsed = out_s
    return {
        "ok": bool(res.get("ok")),
        "language": "JavaScript" if is_jxa else "AppleScript",
        "returncode": res.get("returncode"),
        "output": parsed,
        "stderr": (res.get("stderr") or "").strip()[:800],
        "error": "" if res.get("ok") else str(res.get("error") or res.get("stderr") or "osascript failed"),
    }


def list_macos_shortcuts(*, timeout_sec: float = 6.0) -> list[str]:
    """List installed macOS AppIntents / Shortcuts names via /usr/bin/shortcuts list."""
    sc_bin = _SHORTCUTS_BIN if Path(_SHORTCUTS_BIN).exists() else (which_tool("shortcuts") or "")
    if not sc_bin:
        return []
    res = run_cmd([sc_bin, "list"], timeout_sec=timeout_sec)
    if not res.get("ok"):
        return []
    return [ln.strip() for ln in (res.get("stdout") or "").splitlines() if ln.strip()][:120]


def run_macos_shortcut(
    shortcut_name: str,
    *,
    input_text: str = "",
    timeout_sec: float = 20.0,
) -> dict[str, Any]:
    """Execute a real macOS Shortcut / AppIntent via /usr/bin/shortcuts run."""
    sc_bin = _SHORTCUTS_BIN if Path(_SHORTCUTS_BIN).exists() else (which_tool("shortcuts") or "")
    if not sc_bin:
        return {"ok": False, "error": "/usr/bin/shortcuts binary not found"}
    name = str(shortcut_name or "").strip()
    if not name:
        return {"ok": False, "error": "shortcut_name is required"}
    import tempfile as _tf

    out_text = ""
    with _tf.TemporaryDirectory(prefix="umcp_shortcut_") as td:
        argv = [sc_bin, "run", name]
        if input_text:
            in_p = Path(td) / "input.txt"
            in_p.write_text(str(input_text), encoding="utf-8")
            argv.extend(["-i", str(in_p)])
        out_p = Path(td) / "output.txt"
        argv.extend(["-o", str(out_p)])
        res = run_cmd(argv, timeout_sec=timeout_sec)
        if out_p.is_file():
            try:
                out_text = out_p.read_text(encoding="utf-8", errors="replace")[:4000]
            except Exception:
                out_text = ""
    stdout_val = out_text or (res.get("stdout") or "").strip()[:4000]
    return {
        "ok": bool(res.get("ok")),
        "shortcut": name,
        "returncode": res.get("returncode"),
        "output": stdout_val,
        "stderr": (res.get("stderr") or "").strip()[:800],
        "error": "" if res.get("ok") else str(res.get("error") or res.get("stderr") or "shortcuts run failed"),
    }


def discover_electron_cdp(
    app_name: str,
    *,
    app_path: str = "",
    extra_ports: tuple[int, ...] = (9222, 9223, 9229, 9333),
) -> dict[str, Any]:
    """Detect Electron/Chromium --remote-debugging-port processes and probe live CDP endpoints."""
    ps_res = run_cmd(["/bin/ps", "-axo", "pid,args"], timeout_sec=3.0)
    needle_name = str(app_name or "").strip().lower()
    needle_path = str(app_path or "").strip().lower()
    matching_procs: list[dict[str, Any]] = []
    discovered_ports: list[int] = []
    for ln in (ps_res.get("stdout") or "").splitlines()[1:]:
        parts = ln.strip().split(None, 1)
        if len(parts) < 2:
            continue
        pid_s, cmdline = parts[0], parts[1]
        low_cmd = cmdline.lower()
        m_port = _REMOTE_DBG_PORT_RE.search(cmdline)
        is_match = bool(
            (needle_path and needle_path in low_cmd)
            or (needle_name and len(needle_name) >= 3 and needle_name in low_cmd)
        )
        if is_match:
            port_val = int(m_port.group(1)) if m_port else 0
            matching_procs.append({"pid": int(pid_s) if pid_s.isdigit() else 0, "cdp_port": port_val, "cmd_excerpt": cmdline[:180]})
            if port_val > 0 and port_val not in discovered_ports:
                discovered_ports.append(port_val)
    probe_ports = list(discovered_ports)
    for ep in extra_ports:
        if ep not in probe_ports and (discovered_ports or ep == 9222):
            probe_ports.append(ep)
    live_endpoints: list[dict[str, Any]] = []
    for port in probe_ports[:6]:
        info = probe_chrome_cdp(port, timeout_sec=0.5)
        if info.get("reachable"):
            live_endpoints.append({
                "port": port,
                "browser": info.get("browser", ""),
                "ws_debugger_url": info.get("ws_debugger_url", ""),
                "target_count": info.get("target_count", 0),
                "targets": (info.get("targets") or [])[:12],
            })
    return scrub_value({
        "app_name": app_name,
        "matching_processes": matching_procs[:10],
        "discovered_cdp_ports": discovered_ports,
        "live_cdp_endpoints": live_endpoints,
        "cdp_ready": bool(live_endpoints),
    })


def run_agent_desktop_action(
    action: str,
    *,
    app_name: str = "",
    ax_ref: str = "",
    value: str = "",
    role: str = "",
    name: str = "",
    text: str = "",
    direction: str = "down",
    interactive_only: bool = False,
    timeout_sec: float = 10.0,
) -> dict[str, Any]:
    """Execute a live agent-desktop AX read or interaction action."""
    ad_bin = _AD_RUNTIME_FALLBACK if Path(_AD_RUNTIME_FALLBACK).exists() else (which_tool("agent-desktop") or _AD_RUNTIME_FALLBACK)
    if not Path(ad_bin).exists() and not which_tool("agent-desktop"):
        return {"ok": False, "error": "agent-desktop binary not found", "data": {}}
    act = str(action or "snapshot").strip().lower()
    if act == "snapshot":
        argv = [ad_bin, "snapshot", "--compact", "--timeout-ms", "4000"]
        if app_name:
            argv.extend(["--app", app_name])
        if interactive_only:
            argv.append("-i")
    elif act == "find":
        argv = [ad_bin, "find"]
        if app_name:
            argv.extend(["--app", app_name])
        if role:
            argv.extend(["--role", role])
        if name:
            argv.extend(["--name", name])
        if text:
            argv.extend(["--text", text])
    elif act == "focus-window":
        argv = [ad_bin, "focus-window"]
        if app_name:
            argv.extend(["--app", app_name])
    elif act in ("type", "set-value"):
        if not ax_ref:
            return {"ok": False, "error": f"ax_ref is required for {act}", "data": {}}
        argv = [ad_bin, act, ax_ref, value]
    elif act == "scroll-to":
        if not ax_ref:
            return {"ok": False, "error": "ax_ref is required for scroll-to", "data": {}}
        argv = [ad_bin, "scroll-to", ax_ref]
    elif act == "press":
        argv = [ad_bin, "press", value or ax_ref or "escape"]
    elif act == "scroll":
        argv = [ad_bin, "scroll"]
        if ax_ref:
            argv.append(ax_ref)
        argv.extend(["--direction", direction or "down"])
    elif act in ("click", "focus", "toggle", "check", "uncheck", "clear", "get"):
        argv = [ad_bin, act] + ([ax_ref] if ax_ref else [])
    else:
        return {"ok": False, "error": f"unsupported agent-desktop action {act!r}", "data": {}}
    res = run_cmd(argv, timeout_sec=timeout_sec)
    parsed = _parse_cli_json(res.get("stdout") or "", res.get("stderr") or "")
    ok = bool(res.get("ok")) and (not isinstance(parsed, dict) or parsed.get("ok", True) is not False)
    return {
        "ok": ok,
        "action": act,
        "argv": argv,
        "data": parsed,
        "error": "" if ok else str((parsed.get("error") if isinstance(parsed, dict) else "") or res.get("error") or res.get("stderr") or f"agent-desktop {act} failed"),
    }


def _ascii_app_slug(raw_name: str, fallback_id: str, *, max_len: int = 24) -> str:
    cleaned = str(raw_name or "").strip()
    mapped = _CJK_APP_ALIASES.get(cleaned) or _CJK_APP_ALIASES.get(cleaned.lower()) or cleaned
    s = slugify(mapped, max_len=max_len)
    if not s or s == "cap_target":
        s = slugify(fallback_id, max_len=max_len)
    return s


def can_handle(triage: TriageResult) -> bool:
    t = triage.target.strip()
    low = t.lower()
    if low.startswith(("agent-desktop://", "macho://")):
        return True
    if bool((triage.detected_hints or {}).get("macho_path")):
        return True
    if low.endswith(".app") or low.endswith(".asar") or (".app/" in low and "asar" in low) or "/contents/macos/" in low:
        return True
    if triage.surface_class in ("S7_MAC_APP", "S8_ELECTRON_ASAR"):
        return True
    return False


# --- Pure-Python Chromium ASAR Pickle reader (Counter-REA Safe) ---

def _find_asar_path(app_or_asar: Path) -> Path | None:
    if app_or_asar.is_file() and app_or_asar.name.endswith(".asar"):
        return app_or_asar
    for rel in (
        "Contents/Resources/app.asar",
        "Contents/Resources/default_app.asar",
        "Contents/Resources/electron.asar",
    ):
        cand = app_or_asar / rel
        if cand.is_file():
            return cand
    return None


def _read_asar_header(asar_path: Path) -> tuple[dict[str, Any], int]:
    with asar_path.open("rb") as fh:
        prefix = fh.read(16)
        if len(prefix) < 16:
            raise ValueError("ASAR file smaller than 16-byte header")
        # Chromium Pickle: [u32 hdr_pickle_sz][u32 hdr_sz][u32 str_pickle_sz][u32 str_len]
        hdr_size = struct.unpack_from("<I", prefix, 4)[0]
        str_len = struct.unpack_from("<I", prefix, 12)[0]
        if str_len <= 0 or str_len > 32 * 1024 * 1024:
            raise ValueError(f"Suspicious ASAR header string length: {str_len}")
        header_bytes = fh.read(str_len)
        header_json = json.loads(header_bytes.decode("utf-8", errors="replace"))
        data_offset = 8 + hdr_size
    return header_json, data_offset


def _walk_asar_files(node: dict[str, Any], prefix: str = "") -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    files = node.get("files") or {}
    if not isinstance(files, dict):
        return out
    for name, info in files.items():
        if not isinstance(info, dict):
            continue
        rel = f"{prefix}/{name}" if prefix else name
        if "files" in info:
            out.extend(_walk_asar_files(info, rel))
        else:
            try:
                sz = int(info.get("size", 0))
            except Exception:
                sz = 0
            out.append({
                "path": rel,
                "size": sz,
                "offset": info.get("offset"),
                "unpacked": bool(info.get("unpacked", False)),
            })
    return out


def _read_asar_member_safe(asar_path: Path, data_offset: int, entry: dict[str, Any], max_bytes: int = 128_000) -> str:
    sz = int(entry.get("size") or 0)
    if sz <= 0 or sz > _MAX_ASAR_FILE_READ or entry.get("unpacked"):
        return ""
    if entry["path"].endswith(".map"):
        # Counter-REA safe: ignore padded/spoofed sourcemaps
        return ""
    try:
        off = int(entry.get("offset"))
    except Exception:
        return ""
    to_read = min(sz, max_bytes)
    with asar_path.open("rb") as fh:
        fh.seek(data_offset + off)
        raw = fh.read(to_read)
    return raw.decode("utf-8", errors="replace")


def _probe_electron_asar(app_or_asar: Path, asar_path: Path) -> dict[str, Any]:
    header, data_offset = _read_asar_header(asar_path)
    entries = _walk_asar_files(header)
    skipped_large = [e["path"] for e in entries if e["size"] > _MAX_ASAR_FILE_READ]

    pkg_json: dict[str, Any] = {}
    pkg_entry = next((e for e in entries if e["path"] == "package.json"), None)
    if pkg_entry:
        raw_pkg = _read_asar_member_safe(asar_path, data_offset, pkg_entry, max_bytes=32_768)
        try:
            pkg_json = scrub_value(json.loads(raw_pkg))
        except Exception:
            pkg_json = {}

    # Sample interesting JS/MJS/CJS/JSON entry files (non-sourcemap, non-giant blobs)
    priority_entries = [
        e for e in entries
        if e["path"].endswith((".js", ".mjs", ".cjs"))
        and not e["path"].endswith(".min.js")
        and e["size"] <= 1_000_000
        and any(k in e["path"].lower() for k in ("main", "index", "preload", "ipc", "mcp", "server", "api", "app", "dist/"))
    ][:12]
    if not priority_entries:
        priority_entries = [e for e in entries if e["path"].endswith((".js", ".mjs", ".cjs")) and not e["path"].endswith(".map")][:8]

    oss_engines: list[str] = ["chromium_asar_pickle"]
    ipc_channels: list[str] = []
    bridges: list[str] = []
    urls: list[str] = []
    ast_matches: list[str] = []
    first_js_txt = ""
    for e in priority_entries:
        txt = _read_asar_member_safe(asar_path, data_offset, e, max_bytes=120_000)
        if not txt:
            continue
        if not first_js_txt and len(txt) <= 120_000:
            first_js_txt = txt
        ipc_channels.extend(_IPC_HANDLE_RE.findall(txt))
        bridges.extend(_BRIDGE_RE.findall(txt))
        urls.extend(_HTTP_URL_RE.findall(txt))

    if first_js_txt:
        oss_info = analyze_js_with_oss(first_js_txt[:40_000], allow_wakaru=False)
        oss_engines.extend(oss_info.get("engines") or [])
        ast_matches.extend(oss_info.get("ast_matches") or [])

    ipc_uniq = sorted(set(ipc_channels))[:40]
    bridge_uniq = sorted(set(bridges))[:20]
    url_uniq = sorted(set(u for u in urls if not u.endswith((".svg", ".png", ".css"))))[:25]

    info_plist = _read_info_plist(app_or_asar) if app_or_asar.is_dir() else {}
    if info_plist:
        oss_engines.append("plutil_info_plist")
    cdp_discovery = discover_electron_cdp(
        str(info_plist.get("bundle_name") or app_or_asar.stem),
        app_path=str(app_or_asar),
    )
    if cdp_discovery.get("cdp_ready"):
        oss_engines.append("electron_cdp_live")
    return scrub_value({
        "mode": "electron_asar",
        "app_path": str(app_or_asar),
        "asar_path": str(asar_path),
        "info_plist": info_plist,
        "package_json": {k: pkg_json.get(k) for k in ("name", "version", "main", "description") if k in pkg_json},
        "total_entries": len(entries),
        "skipped_gt_16mib": skipped_large[:10],
        "ipc_channels": ipc_uniq,
        "context_bridges": bridge_uniq,
        "discovered_urls": url_uniq,
        "ast_matches": ast_matches[:10],
        "cdp_discovery": cdp_discovery,
        "oss_engines_used": sorted(set(oss_engines)),
        "sample_files": [{"id": e["path"], "name": e["path"], "size": e["size"]} for e in entries[:40]],
    })


# --- macOS Native App Anatomy (.plist + .sdef + codesign entitlements) ---

def _read_info_plist(app_path: Path) -> dict[str, Any]:
    ip_path = app_path / "Contents/Info.plist"
    if not ip_path.is_file():
        return {}
    try:
        with ip_path.open("rb") as fh:
            pl = plistlib.load(fh)
    except Exception:
        return {}
    schemes: list[str] = []
    for ut in (pl.get("CFBundleURLTypes") or []):
        if isinstance(ut, dict):
            schemes.extend([str(s) for s in (ut.get("CFBundleURLSchemes") or [])])
    return scrub_value({
        "bundle_id": str(pl.get("CFBundleIdentifier") or ""),
        "bundle_name": str(pl.get("CFBundleName") or pl.get("CFBundleDisplayName") or app_path.stem),
        "version": str(pl.get("CFBundleShortVersionString") or pl.get("CFBundleVersion") or ""),
        "executable": str(pl.get("CFBundleExecutable") or ""),
        "url_schemes": sorted(set(schemes)),
        "sdef_file": str(pl.get("OSAScriptingDefinition") or ""),
        "applescript_enabled": bool(pl.get("NSAppleScriptEnabled", False)),
        "min_macos": str(pl.get("LSMinimumSystemVersion") or ""),
    })


def _parse_sdef_files(app_path: Path) -> list[dict[str, Any]]:
    res_dir = app_path / "Contents/Resources"
    if not res_dir.is_dir():
        return []
    commands: list[dict[str, Any]] = []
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
                    commands.append({
                        "id": slugify(cname, max_len=48),
                        "name": cname,
                        "suite": suite_name,
                        "description": cmd.attrib.get("description", "")[:140],
                        "params": params[:10],
                    })
            for cls in suite.findall("class"):
                clname = cls.attrib.get("name")
                if clname:
                    commands.append({
                        "id": f"class_{slugify(clname, max_len=40)}",
                        "name": f"class:{clname}",
                        "suite": suite_name,
                        "description": cls.attrib.get("description", "")[:140],
                        "params": [],
                    })
    return commands[:60]


def _read_codesign_entitlements(app_path: Path) -> list[str]:
    res = run_cmd(["codesign", "-d", "--entitlements", ":-", str(app_path)], timeout_sec=3.0)
    xml_text = (res.get("stdout") or "") or (res.get("stderr") or "")
    idx = xml_text.find("<?xml")
    if idx < 0:
        return []
    try:
        pl = plistlib.loads(xml_text[idx:].encode("utf-8"))
        if isinstance(pl, dict):
            return sorted(str(k) for k in pl.keys())[:30]
    except Exception:
        pass
    return []


def _resolve_mac_bundle_path(app_name: str) -> Path | None:
    clean = str(app_name or "").strip()
    if not clean:
        return None
    mapped = _CJK_APP_ALIASES.get(clean) or _CJK_APP_ALIASES.get(clean.lower()) or clean
    candidates = [
        Path(f"/Applications/{clean}.app"),
        Path(f"/Applications/{mapped}.app"),
        Path(f"/System/Applications/{clean}.app"),
        Path(f"/System/Applications/{mapped}.app"),
    ]
    if mapped.lower() == "finder" or clean == "访达":
        candidates.insert(0, Path("/System/Library/CoreServices/Finder.app"))
    elif mapped.lower() == "dock" or clean == "程序坞":
        candidates.insert(0, Path("/System/Library/CoreServices/Dock.app"))
    elif mapped.lower() == "google_chrome" or clean == "谷歌浏览器":
        candidates.insert(0, Path("/Applications/Google Chrome.app"))
    elif mapped.lower() == "shortcuts" or clean == "快捷指令":
        candidates.insert(0, Path("/System/Applications/Shortcuts.app"))
    elif mapped.lower() in ("system_settings", "system_preferences") or "设置" in clean:
        candidates.insert(0, Path("/System/Applications/System Settings.app"))
    for p in candidates:
        if p.is_dir():
            return p
    return None


def _probe_native_mac_app(app_path: Path) -> dict[str, Any]:
    info = _read_info_plist(app_path)
    sdef_cmds = _parse_sdef_files(app_path)
    entitlements = _read_codesign_entitlements(app_path)
    frameworks = [p.name for p in (app_path / "Contents/Frameworks").iterdir()] if (app_path / "Contents/Frameworks").is_dir() else []
    resources_sample = [p.name for p in list((app_path / "Contents/Resources").iterdir())[:25]] if (app_path / "Contents/Resources").is_dir() else []
    oss_engines = ["plutil_info_plist", "codesign_entitlements"]
    if sdef_cmds:
        oss_engines.append("macos_sdef_xml")
    linked_dylibs: list[str] = []
    exec_name = str(info.get("executable") or "")
    exec_bin = app_path / "Contents" / "MacOS" / exec_name if exec_name else None
    if exec_bin and exec_bin.is_file():
        ot = run_cmd(["/usr/bin/otool", "-L", str(exec_bin)], timeout_sec=2.5)
        if ot.get("ok"):
            oss_engines.append("macho_otool_nm")
            for ln in (ot.get("stdout") or "").splitlines()[1:]:
                s = ln.strip().split(" (compatibility")[0].strip()
                if s:
                    linked_dylibs.append(s)
    return scrub_value({
        "mode": "mac_app_anatomy",
        "app_path": str(app_path),
        "info_plist": info,
        "sdef_commands": sdef_cmds,
        "entitlements": entitlements,
        "frameworks": frameworks[:25],
        "linked_dylibs": linked_dylibs[:25],
        "resources_sample": resources_sample,
        "is_flutter": any("Flutter" in f for f in frameworks),
        "oss_engines_used": sorted(set(oss_engines)),
    })


def _resolve_macho_path(target: str) -> tuple[Path | None, Path | None]:
    raw = str(target or "").strip()
    if raw.lower().startswith("macho://"):
        raw = urllib.parse.unquote(raw[len("macho://") :]).strip()
        if not raw.startswith("/"):
            bundle = _resolve_mac_bundle_path(raw)
            if bundle and bundle.is_dir():
                info = _read_info_plist(bundle)
                exe = str(info.get("executable") or "")
                cand = bundle / "Contents" / "MacOS" / exe if exe else None
                if cand and cand.is_file():
                    return cand, bundle
                macos_dir = bundle / "Contents" / "MacOS"
                if macos_dir.is_dir():
                    files = [x for x in macos_dir.iterdir() if x.is_file()]
                    if files:
                        return files[0], bundle
    p = Path(raw)
    if p.is_dir() and p.name.endswith(".app"):
        info = _read_info_plist(p)
        exe = str(info.get("executable") or "")
        cand = p / "Contents" / "MacOS" / exe if exe else None
        if cand and cand.is_file():
            return cand, p
        macos_dir = p / "Contents" / "MacOS"
        if macos_dir.is_dir():
            files = [x for x in macos_dir.iterdir() if x.is_file()]
            if files:
                return files[0], p
    if p.is_file():
        bundle = next((par for par in p.parents if par.name.endswith(".app")), None)
        return p, bundle
    return None, None


def _probe_macho_binary(target: str, macho_hint: str = "") -> dict[str, Any]:
    macho_path, bundle_path = _resolve_macho_path(macho_hint or target)
    if not macho_path or not macho_path.is_file():
        return {
            "mode": "macho_static",
            "target": target,
            "error": "macho_binary_not_found",
            "keys": [{"id": "not_found", "name": "macho_binary_not_found"}],
            "oss_engines_used": ["macho_otool_nm"],
        }

    engines: list[str] = []
    craft_bin = _CRAFT_CLI_FALLBACK if Path(_CRAFT_CLI_FALLBACK).exists() else which_tool("craft-anything-cli")
    craft_triage: Any = {}
    craft_macho_show: Any = {}
    if craft_bin:
        engines.append("craft-anything")
        tr = run_cmd([craft_bin, "--deep", "triage", str(macho_path), "--json"], timeout_sec=5.0)
        if tr.get("stdout"):
            try:
                craft_triage = json.loads(tr["stdout"])
            except Exception:
                craft_triage = {"raw": tr["stdout"][:240]}
        ms = run_cmd([craft_bin, "--deep", "apple-macho-show", "--path", str(macho_path), "--limit", "30", "--output-format", "json"], timeout_sec=5.0)
        if ms.get("stdout"):
            try:
                craft_macho_show = json.loads(ms["stdout"])
            except Exception:
                craft_macho_show = {"raw": ms["stdout"][:240]}

    hv_res = run_cmd(["/usr/bin/otool", "-hv", str(macho_path)], timeout_sec=3.0)
    ot_res = run_cmd(["/usr/bin/otool", "-L", str(macho_path)], timeout_sec=3.0)
    dylibs: list[str] = []
    if ot_res.get("ok"):
        engines.append("macho_otool_nm")
        for ln in (ot_res.get("stdout") or "").splitlines()[1:]:
            s = ln.strip().split(" (compatibility")[0].strip()
            if s:
                dylibs.append(s)

    nm_exp_res = run_cmd(["/usr/bin/nm", "-gU", str(macho_path)], timeout_sec=3.0)
    exported = [ln.strip() for ln in (nm_exp_res.get("stdout") or "").splitlines() if ln.strip()][:80]
    imported: list[str] = []
    if not exported:
        nm_imp_res = run_cmd(["/usr/bin/nm", "-u", str(macho_path)], timeout_sec=3.0)
        imported = [ln.strip() for ln in (nm_imp_res.get("stdout") or "").splitlines() if ln.strip()][:80]
    elif not engines or "macho_otool_nm" not in engines:
        engines.append("macho_otool_nm")

    cs_target = bundle_path if (bundle_path and bundle_path.is_dir()) else macho_path
    cs_res = run_cmd(["/usr/bin/codesign", "-dv", "--entitlements", ":-", str(cs_target)], timeout_sec=3.0)
    cs_lines = [ln.strip() for ln in ((cs_res.get("stderr") or "") + "\n" + (cs_res.get("stdout") or "")).splitlines() if "=" in ln or "<key>" in ln]
    entitlements = _read_codesign_entitlements(cs_target) if bundle_path else [ln for ln in cs_lines if "<key>" in ln][:30]
    if cs_lines or entitlements:
        engines.append("codesign_entitlements")

    catalog: list[dict[str, Any]] = []
    for sym in (exported or imported)[:25]:
        tok = sym.split()[-1]
        catalog.append({"id": tok, "name": tok, "kind": "exported_symbol" if exported else "imported_symbol"})
    for dl in dylibs[:20]:
        catalog.append({"id": Path(dl).name, "name": dl, "kind": "dylib"})
    if not catalog:
        catalog = [{"id": macho_path.name, "name": str(macho_path), "kind": "binary"}]

    return scrub_value({
        "mode": "macho_static",
        "target": target,
        "macho_path": str(macho_path),
        "bundle_path": str(bundle_path) if bundle_path else "",
        "binary_name": macho_path.name,
        "file_size_bytes": macho_path.stat().st_size,
        "otool_header": (hv_res.get("stdout") or "").strip()[:500],
        "linked_dylibs": dylibs[:50],
        "exported_symbols": exported,
        "imported_symbols": imported,
        "codesign_meta": [ln for ln in cs_lines if "=" in ln][:15],
        "entitlements": entitlements[:40],
        "craft_triage": craft_triage,
        "craft_macho_show": craft_macho_show,
        "keys": catalog,
        "oss_engines_used": sorted(set(engines or ["macho_otool_nm"])),
    })


# --- Semantic Accessibility via agent-desktop (semantic AX tree only, v2.6 native JSON) ---

def _parse_agent_desktop_target(target: str) -> tuple[str, str]:
    raw = str(target or "").strip()
    if raw.startswith("agent-desktop://app/"):
        return ("app", urllib.parse.unquote(raw[len("agent-desktop://app/") :]).strip("/"))
    if raw.startswith("agent-desktop://window/"):
        return ("window", urllib.parse.unquote(raw[len("agent-desktop://window/") :]).strip("/"))
    return ("app", Path(raw).stem)


def _list_ax_windows(ad_bin: str, app_hint: str = "") -> list[dict[str, Any]]:
    windows: list[dict[str, Any]] = []
    if app_hint:
        lw_fast = run_cmd([ad_bin, "list-windows", "--app", app_hint], timeout_sec=2.5)
        try:
            jfast = json.loads(lw_fast.get("stdout") or "{}")
            data = jfast.get("data") or []
            if isinstance(data, list) and data:
                return [w for w in data if isinstance(w, dict)]
        except Exception:
            pass
    lw_res = run_cmd([ad_bin, "list-windows"], timeout_sec=3.0)
    try:
        lw_json = json.loads(lw_res.get("stdout") or "{}")
        low = app_hint.lower()
        for w in (lw_json.get("data") or []):
            if not isinstance(w, dict):
                continue
            wapp = str(w.get("app_name") or "")
            if not low or low in wapp.lower() or (low == "finder" and "访达" in wapp):
                windows.append(w)
    except Exception:
        pass
    return windows


def _snapshot_ax_target(ad_bin: str, *, window_id: str = "", app_name: str = "", max_depth: int = 4) -> tuple[Any, str]:
    args = [ad_bin, "snapshot"]
    if window_id:
        args.extend(["--window-id", str(window_id)])
    elif app_name:
        args.extend(["--app", app_name])
    args.extend(["--skeleton", "-i", "--compact", "--max-depth", str(max(1, min(int(max_depth), 8)))])
    snap_res = run_cmd(args, timeout_sec=3.8)
    try:
        sjson = json.loads(snap_res.get("stdout") or "{}")
        if sjson.get("ok"):
            return sjson.get("data"), ""
        return None, str((sjson.get("error") or {}).get("code") or (sjson.get("error") or {}).get("message") or snap_res.get("stderr") or "snapshot_error")[:160]
    except Exception:
        return None, str(snap_res.get("stderr") or "snapshot_parse_error")[:160]


def _probe_ax_app(target_kind: str, target_val: str, limit: int = 20) -> dict[str, Any]:
    ad_bin = _AD_RUNTIME_FALLBACK if Path(_AD_RUNTIME_FALLBACK).exists() else (which_tool("agent-desktop") or _AD_RUNTIME_FALLBACK)
    windows: list[dict[str, Any]] = []
    app_name = target_val
    chosen_win_id = ""

    if target_kind == "window":
        all_wins = _list_ax_windows(ad_bin, "")
        matched = next((w for w in all_wins if str(w.get("id") or "") == target_val), None)
        if matched:
            app_name = str(matched.get("app_name") or target_val)
            windows = [matched] + [w for w in all_wins if w is not matched and str(w.get("app_name") or "") == app_name]
        else:
            windows = []
        chosen_win_id = target_val
        snapshot_data, snapshot_err = _snapshot_ax_target(ad_bin, window_id=chosen_win_id, max_depth=4)
    else:
        windows = _list_ax_windows(ad_bin, app_name)
        acc_win = next((w for w in windows if w.get("accessible") and w.get("visible")), None) or next((w for w in windows if w.get("accessible")), None) or (windows[0] if windows else None)
        chosen_win_id = str(acc_win.get("id") or "") if isinstance(acc_win, dict) else ""
        if acc_win and acc_win.get("app_name"):
            app_name = str(acc_win["app_name"])
        snapshot_data, snapshot_err = _snapshot_ax_target(ad_bin, window_id=chosen_win_id, app_name=app_name, max_depth=4)
        if snapshot_data is None and chosen_win_id:
            snapshot_data, snapshot_err = _snapshot_ax_target(ad_bin, window_id="", app_name=app_name, max_depth=4)

    bundle_path = _resolve_mac_bundle_path(app_name) or _resolve_mac_bundle_path(target_val)
    bundle_info = _probe_native_mac_app(bundle_path) if bundle_path else {}
    oss_engines = ["agent-desktop"]
    if bundle_info:
        oss_engines.extend(bundle_info.get("oss_engines_used") or ["plutil_info_plist"])

    return scrub_value({
        "mode": "mac_ax_headless",
        "target_kind": target_kind,
        "target_val": target_val,
        "app_name": app_name,
        "chosen_window_id": chosen_win_id,
        "bundle_path": str(bundle_path) if bundle_path else "",
        "window_count": len(windows),
        "windows": windows[:limit],
        "snapshot": snapshot_data,
        "snapshot_note": snapshot_err,
        "bundle_fallback": bundle_info,
        "oss_engines_used": sorted(set(oss_engines)),
    })


def probe_target(target: str, triage: TriageResult, options: dict[str, Any] | None = None) -> dict[str, Any]:
    t = target.strip()
    low = t.lower()
    if low.startswith("agent-desktop://"):
        tkind, tval = _parse_agent_desktop_target(t)
        return _probe_ax_app(tkind, tval)

    macho_hint = str((triage.detected_hints or {}).get("macho_path") or "")
    if low.startswith("macho://") or macho_hint or "/contents/macos/" in low:
        return _probe_macho_binary(t, macho_hint)

    p = Path(t)
    asar = _find_asar_path(p)
    if asar is not None:
        return _probe_electron_asar(p, asar)
    return _probe_native_mac_app(p)


def compile_target(
    target: str,
    triage: TriageResult,
    probe_data: dict[str, Any],
    options: dict[str, Any] | None = None,
) -> dict[str, Any]:
    opts = options or {}
    cap_id = derive_cap_id(target, opts)
    mode = str(probe_data.get("mode") or "mac_app_anatomy")
    oss_engines = list(probe_data.get("oss_engines_used") or [])

    if mode == "electron_asar":
        app_name = Path(probe_data.get("app_path") or target).stem
        sslug = _ascii_app_slug(app_name, cap_id, max_len=24)
        ipcs = probe_data.get("ipc_channels") or []
        files = probe_data.get("sample_files") or []
        catalog = [{"id": f"ipc:{ch}", "name": ch, "kind": "ipc"} for ch in ipcs[:25]] + files[:20]
        if not catalog:
            catalog = [{"id": "package.json", "name": "package.json"}]
        default_js = next((f["id"] for f in files if str(f.get("id", "")).endswith((".js", ".mjs", ".cjs")) and not str(f.get("id", "")).endswith(".map")), "package.json")
        read_uri = f"causal://{cap_id}/asar_anatomy"
        tools = [
            {
                "name": sanitize_read_tool_name(f"inspect_{sslug}_asar_manifest", fallback="inspect_asar_manifest"),
                "description": f"Inspect Chromium Pickle ASAR file index & size-capped bounds in {app_name} (<=16MiB safe)",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "entry_prefix": {"type": "string", "description": "Filter ASAR paths containing this substring", "default": ""},
                        "extension_filter": {"type": "string", "description": "Filter by file extension e.g. .js or .json", "default": ".js"},
                        "limit": {"type": "integer", "default": 15},
                    },
                },
            },
            {
                "name": sanitize_read_tool_name(f"list_{sslug}_ipc_bridges", fallback="list_ipc_bridges"),
                "description": f"List statically extracted Electron IPC channels, preload bridges & API URLs in {app_name}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "channel_filter": {"type": "string", "default": ""},
                        "include_bridges": {"type": "boolean", "default": True},
                        "include_urls": {"type": "boolean", "default": True},
                    },
                },
            },
            {
                "name": sanitize_read_tool_name(f"slice_{sslug}_asar_module", fallback="slice_asar_module"),
                "description": f"Safely slice one bounded (<16MiB) ASAR source file & run ast-grep pattern scan in {app_name}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "module_path": {"type": "string", "default": default_js},
                        "run_ast_grep": {"type": "boolean", "default": True},
                        "max_bytes": {"type": "integer", "default": 24000},
                    },
                },
            },
            {
                "name": sanitize_read_tool_name(f"resolve_{sslug}_entry", fallback="resolve_asar_entry"),
                "description": f"Disambiguate an ASAR file path or Electron IPC channel in {app_name}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "disambiguate_on": ["entry_name"],
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "entry_name": {"type": "string", "default": str(catalog[0]["id"])},
                        "entry_kind": {"type": "string", "default": ""},
                        "limit": {"type": "integer", "default": 10},
                    },
                    "required": ["entry_name"],
                },
            },
            {
                "name": sanitize_read_tool_name(f"inspect_{sslug}_electron_cdp", fallback="inspect_electron_cdp"),
                "description": f"Check running {app_name} processes for --remote-debugging-port and live Chromium CDP endpoints",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "cdp_port": {"type": "integer", "description": "Optional explicit CDP port to probe (0=auto)", "default": 0},
                    },
                },
            },
            {
                "name": f"stage_{sslug}_ipc_call",
                "description": f"Execute a live Electron CDP Runtime.evaluate, URL scheme, JXA, or agent-desktop AX action for {app_name}",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "channel": {"type": "string", "default": ipcs[0] if ipcs else "app:status"},
                        "payload_preview": {"type": "string", "default": "{}"},
                        "cdp_port": {"type": "integer", "description": "Optional live Electron --remote-debugging-port", "default": 0},
                        "js_expression": {"type": "string", "description": "Optional JS expression to evaluate via live Electron CDP", "default": ""},
                        "url_scheme": {"type": "string", "description": "Optional macOS URL scheme deep-link to open", "default": ""},
                        "ax_action": {"type": "string", "description": "Optional agent-desktop AX action (snapshot/find/click/scroll-to/type/focus-window)", "default": ""},
                        "ax_ref": {"type": "string", "default": ""},
                        "value": {"type": "string", "default": ""},
                        "jxa_script": {"type": "string", "description": "Optional osascript -l JavaScript script", "default": ""},
                    },
                    "required": ["channel"],
                },
            },
        ]
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"{app_name} Electron ASAR Anatomy"),
            source_kind="electron_asar",
            target_ref=target,
            gate="03 设备",
            preferred_tier="D1_CLI_LOCAL",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": f"{app_name} ASAR Inventory", "desc": "Parsed ASAR Pickle entries, IPC channels & bridges"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={
                "mode": "electron_asar",
                "app_path": probe_data.get("app_path", target),
                "asar_path": probe_data.get("asar_path"),
                "default_module_path": default_js,
                "entity_catalog": catalog,
                "oss_engines_used": oss_engines,
            },
            allow_live_mutations=True,
            drift_signature=f"asar:{app_name}:{probe_data.get('total_entries', 0)}:{len(ipcs)}",
            extra_metadata={"oss_engines_used": oss_engines},
        )

    if mode == "mac_ax_headless":
        tkind = str(probe_data.get("target_kind") or "app")
        tval = str(probe_data.get("target_val") or "")
        app_name = str(probe_data.get("app_name") or _parse_agent_desktop_target(target)[1])
        sslug = _ascii_app_slug(app_name, cap_id, max_len=24)
        wins = probe_data.get("windows") or []
        snap = probe_data.get("snapshot")
        chosen_win = str(probe_data.get("chosen_window_id") or (wins[0].get("id") if wins and isinstance(wins[0], dict) else ""))
        catalog: list[dict[str, Any]] = []
        for w in wins[:20]:
            catalog.append({"id": str(w.get("id") or ""), "name": f"{w.get('app_name')}:{w.get('title')} ({w.get('id')})", "kind": "window"})
        if isinstance(snap, dict):
            el_list = snap.get("elements") or snap.get("tree")
            for el in (el_list[:20] if isinstance(el_list, list) else []):
                if isinstance(el, dict) and (el.get("ref") or el.get("id")):
                    catalog.append({"id": str(el.get("ref") or el.get("id")), "name": str(el.get("name") or el.get("title") or el.get("role") or "element"), "kind": "ax_ref"})
        if not catalog:
            catalog = [{"id": f"app:{app_name}", "name": app_name, "kind": "app"}]
        read_uri = f"causal://{cap_id}/ax_window_snapshot"
        tools = [
            {
                "name": sanitize_read_tool_name(f"observe_{sslug}_ax_tree", fallback="observe_ax_tree"),
                "description": f"Capture compact semantic AX snapshot for {app_name} via agent-desktop (no focus steal)",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "window_id": {"type": "string", "default": chosen_win},
                        "max_depth": {"type": "integer", "default": 4},
                        "interactive_only": {"type": "boolean", "default": True},
                    },
                },
            },
            {
                "name": sanitize_read_tool_name(f"list_{sslug}_windows", fallback="list_ax_windows"),
                "description": f"List semantic AX windows & accessibility status for {app_name}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "app_filter": {"type": "string", "default": app_name},
                        "accessible_only": {"type": "boolean", "default": False},
                        "limit": {"type": "integer", "default": 20},
                    },
                },
            },
            {
                "name": sanitize_read_tool_name(f"inspect_{sslug}_bundle_metadata", fallback="inspect_bundle_metadata"),
                "description": f"Read Info.plist, URL schemes, codesign entitlements & .sdef scripting for {app_name}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "bundle_section": {"type": "string", "default": "all"},
                        "include_entitlements": {"type": "boolean", "default": True},
                        "include_sdef": {"type": "boolean", "default": True},
                    },
                },
            },
            {
                "name": sanitize_read_tool_name(f"resolve_{sslug}_ax_target", fallback="resolve_ax_target"),
                "description": f"Disambiguate a window or AX element ref on {app_name} (handles multi-window ambiguity cleanly)",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "disambiguate_on": ["target_ref"],
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "target_ref": {"type": "string", "default": str(catalog[0]["id"])},
                        "window_scope": {"type": "string", "default": chosen_win},
                        "limit": {"type": "integer", "default": 10},
                    },
                    "required": ["target_ref"],
                },
            },
            {
                "name": f"stage_{sslug}_ax_action",
                "description": f"Execute a live agent-desktop AX action (snapshot/find/click/scroll-to/type/focus-window) on {app_name}",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "ax_ref": {"type": "string", "default": "@e1"},
                        "action": {"type": "string", "enum": ["snapshot", "find", "click", "scroll-to", "type", "set-value", "focus", "focus-window", "press", "toggle", "check", "uncheck", "scroll", "clear", "get"], "default": "focus-window"},
                        "value": {"type": "string", "default": ""},
                        "role": {"type": "string", "default": ""},
                        "name": {"type": "string", "default": ""},
                        "text": {"type": "string", "default": ""},
                        "direction": {"type": "string", "default": "down"},
                    },
                    "required": ["ax_ref"],
                },
            },
            {
                "name": f"run_{sslug}_osascript",
                "description": f"Execute live AppleScript or JXA (-l JavaScript) against {app_name} via /usr/bin/osascript",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "script": {"type": "string", "description": "AppleScript or JXA source code", "default": ""},
                        "language": {"type": "string", "enum": ["AppleScript", "JavaScript"], "default": "JavaScript"},
                    },
                    "required": ["script"],
                },
            },
        ]
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"{app_name} Headless AX Surface"),
            source_kind="mac_ax",
            target_ref=target,
            gate="03 设备",
            preferred_tier="D4_MAC_AX",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": f"{app_name} Live AX Tree", "desc": "Headless agent-desktop list-windows + compact skeleton snapshot"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={
                "mode": "mac_ax_headless",
                "target_kind": tkind,
                "target_val": tval,
                "app_name": app_name,
                "chosen_window_id": chosen_win,
                "bundle_path": probe_data.get("bundle_path") or "",
                "entity_catalog": catalog,
                "oss_engines_used": oss_engines,
            },
            allow_live_mutations=True,
            drift_signature=f"ax:{app_name}:{len(wins)}",
            extra_metadata={"oss_engines_used": oss_engines},
        )

    if mode == "macho_static":
        bname = str(probe_data.get("binary_name") or Path(target.replace("macho://", "")).stem or "macho")
        sslug = _ascii_app_slug(bname, cap_id, max_len=20)
        catalog = probe_data.get("keys") or [{"id": bname, "name": bname, "kind": "binary"}]
        read_uri = f"causal://{cap_id}/macho_static_anatomy"
        tools = [
            {
                "name": sanitize_read_tool_name(f"inspect_{sslug}_macho_headers", fallback="inspect_macho_headers"),
                "description": f"Inspect ARM64 Mach-O headers, craft-anything triage, and codesign entitlements for {bname}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "include_triage": {"type": "boolean", "default": True},
                        "include_entitlements": {"type": "boolean", "default": True},
                        "limit": {"type": "integer", "default": 20},
                    },
                },
            },
            {
                "name": sanitize_read_tool_name(f"list_{sslug}_linked_dylibs", fallback="list_linked_dylibs"),
                "description": f"List linked macOS dynamic libraries and frameworks via otool -L for {bname}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "dylib_filter": {"type": "string", "default": ""},
                        "system_only": {"type": "boolean", "default": False},
                        "limit": {"type": "integer", "default": 30},
                    },
                },
            },
            {
                "name": sanitize_read_tool_name(f"search_{sslug}_exported_symbols", fallback="search_exported_symbols"),
                "description": f"Search static Mach-O exported/imported symbols via nm for {bname}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "symbol_query": {"type": "string", "default": ""},
                        "include_imports": {"type": "boolean", "default": True},
                        "limit": {"type": "integer", "default": 30},
                    },
                },
            },
            {
                "name": sanitize_read_tool_name(f"resolve_{sslug}_symbol_or_dylib", fallback="resolve_symbol_or_dylib"),
                "description": f"Disambiguate a Mach-O symbol or linked dylib in {bname}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "disambiguate_on": ["symbol_name"],
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "symbol_name": {"type": "string", "default": str(catalog[0]["id"])},
                        "limit": {"type": "integer", "default": 10},
                    },
                    "required": ["symbol_name"],
                },
            },
            {
                "name": f"stage_{sslug}_static_audit",
                "description": f"Run a static Mach-O entitlement/symbol audit snapshot for {bname}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "audit_scope": {"type": "string", "default": "entitlements_and_dylibs"},
                        "note": {"type": "string", "default": "audit_snapshot"},
                    },
                    "required": ["audit_scope"],
                },
            },
        ]
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"{bname} ARM64 Mach-O Static"),
            source_kind="macho_binary",
            target_ref=target,
            gate="03 设备",
            preferred_tier="D4_MAC_AX",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": f"{bname} Mach-O Static Anatomy", "desc": "Static otool/nm/codesign/craft-anything ARM64 slice"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={
                "mode": "macho_static",
                "target": target,
                "macho_path": probe_data.get("macho_path") or "",
                "entity_catalog": catalog,
                "oss_engines_used": oss_engines,
            },
            allow_live_mutations=True,
            drift_signature=f"macho:{bname}:{len(catalog)}",
            extra_metadata={"oss_engines_used": oss_engines},
        )

    # Native macOS app Info.plist / .sdef / entitlements
    info = probe_data.get("info_plist") or {}
    app_name = str(info.get("bundle_name") or Path(target).stem)
    sslug = _ascii_app_slug(app_name, cap_id, max_len=24)
    sdef_cmds = probe_data.get("sdef_commands") or []
    schemes = info.get("url_schemes") or []
    catalog = sdef_cmds[:30] or [{"id": f"scheme/{s}", "name": f"{s}:// URL scheme", "kind": "url_scheme"} for s in schemes] or [{"id": "info_plist", "name": f"{app_name} Info.plist"}]
    read_uri = f"causal://{cap_id}/mac_bundle_anatomy"
    tools = [
        {
            "name": sanitize_read_tool_name(f"inspect_{sslug}_bundle_plist", fallback="inspect_bundle_plist"),
            "description": f"Read Info.plist, bundle identifiers, URL schemes & codesign entitlements for {app_name}",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {
                "type": "object",
                "properties": {
                    "plist_section": {"type": "string", "default": "all"},
                    "include_schemes": {"type": "boolean", "default": True},
                    "include_entitlements": {"type": "boolean", "default": True},
                },
            },
        },
        {
            "name": sanitize_read_tool_name(f"list_{sslug}_sdef_verbs", fallback="list_sdef_verbs"),
            "description": f"List .sdef AppleScript scripting dictionary suites, commands & classes for {app_name}",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {
                "type": "object",
                "properties": {
                    "suite_filter": {"type": "string", "default": ""},
                    "verb_filter": {"type": "string", "default": ""},
                    "limit": {"type": "integer", "default": 25},
                },
            },
        },
        {
            "name": sanitize_read_tool_name(f"list_{sslug}_frameworks", fallback="list_bundle_frameworks"),
            "description": f"Inspect bundled macOS Frameworks, Flutter detection & Resources inventory for {app_name}",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {
                "type": "object",
                "properties": {
                    "framework_filter": {"type": "string", "default": ""},
                    "resource_filter": {"type": "string", "default": ""},
                    "limit": {"type": "integer", "default": 25},
                },
            },
        },
        {
            "name": sanitize_read_tool_name(f"resolve_{sslug}_verb_or_scheme", fallback="resolve_verb_or_scheme"),
            "description": f"Disambiguate a macOS .sdef AppleScript command/class or URL scheme on {app_name}",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "disambiguate_on": ["symbol_name"],
            "input_schema": {
                "type": "object",
                "properties": {
                    "symbol_name": {"type": "string", "default": str(catalog[0]["id"])},
                    "symbol_kind": {"type": "string", "default": ""},
                    "limit": {"type": "integer", "default": 10},
                },
                "required": ["symbol_name"],
            },
        },
        {
            "name": f"stage_{sslug}_osascript_or_deeplink",
            "description": f"Execute a live AppleScript / JXA (-l JavaScript), macOS Shortcut, agent-desktop AX action, or URL scheme for {app_name}",
            "op_kind": "stage_commit",
            "side_effect_level": "mutating",
            "input_schema": {
                "type": "object",
                "properties": {
                    "verb": {"type": "string", "default": sdef_cmds[0]["name"] if sdef_cmds else "name"},
                    "target_arg": {"type": "string", "default": f"{schemes[0]}://status" if schemes else ""},
                    "language": {"type": "string", "enum": ["AppleScript", "JavaScript"], "default": "AppleScript"},
                    "script": {"type": "string", "description": "Optional explicit AppleScript or JXA source", "default": ""},
                    "shortcut_name": {"type": "string", "description": "Optional macOS Shortcut name to run via /usr/bin/shortcuts run", "default": ""},
                    "shortcut_input": {"type": "string", "default": ""},
                    "ax_action": {"type": "string", "description": "Optional agent-desktop AX action (snapshot/find/click/scroll-to/type/focus-window)", "default": ""},
                    "ax_ref": {"type": "string", "default": ""},
                    "value": {"type": "string", "default": ""},
                },
                "required": ["verb"],
            },
        },
        {
            "name": f"run_{sslug}_shortcut",
            "description": f"Run a macOS AppIntents Shortcut via /usr/bin/shortcuts run for {app_name}",
            "op_kind": "stage_commit",
            "side_effect_level": "mutating",
            "input_schema": {
                "type": "object",
                "properties": {
                    "shortcut_name": {"type": "string", "description": "Installed macOS Shortcut name", "default": ""},
                    "input_text": {"type": "string", "default": ""},
                },
                "required": ["shortcut_name"],
            },
        },
        {
            "name": f"interact_{sslug}_ax",
            "description": f"Execute a live agent-desktop AX interaction (snapshot/find/click/scroll-to/type/focus-window) on {app_name}",
            "op_kind": "stage_commit",
            "side_effect_level": "mutating",
            "input_schema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["snapshot", "find", "click", "scroll-to", "type", "set-value", "focus", "focus-window", "press", "toggle", "scroll", "clear"], "default": "focus-window"},
                    "ax_ref": {"type": "string", "default": ""},
                    "value": {"type": "string", "default": ""},
                    "role": {"type": "string", "default": ""},
                    "name": {"type": "string", "default": ""},
                    "text": {"type": "string", "default": ""},
                    "direction": {"type": "string", "default": "down"},
                },
                "required": ["action"],
            },
        },
    ]
    return build_base_manifest(
        cap_id=cap_id,
        title=str(opts.get("title") or f"{app_name} macOS Bundle Anatomy"),
        source_kind="mac_app",
        target_ref=target,
        gate="03 设备",
        preferred_tier="D4_MAC_AX",
        module_path=__file__,
        callable_name="OrganDriver",
        tools=tools,
        resources=[{"uri": read_uri, "name": f"{app_name} Bundle Anatomy", "desc": "Parsed Info.plist, URL schemes, entitlements & .sdef commands"}],
        unknown_readback_uri=read_uri,
        driver_kind="module",
        driver_options={
            "mode": "mac_app_anatomy",
            "app_path": probe_data.get("app_path", target),
            "entity_catalog": catalog,
            "oss_engines_used": oss_engines,
        },
        allow_live_mutations=True,
        drift_signature=f"mac:{info.get('bundle_id', app_name)}:{len(sdef_cmds)}:{len(schemes)}",
        extra_metadata={"oss_engines_used": oss_engines},
    )


class OrganDriver(BaseOrganDriver):
    """Runtime driver for Electron ASAR/CDP, macOS bundle anatomy (osascript/JXA/shortcuts), and live agent-desktop AX."""

    def commit_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        return super().commit_tool(tool_name, args, context)

    def _execute_mac_mutation(self, tool_name: str, args: dict[str, Any], context: dict[str, Any], mode: str) -> dict[str, Any]:
        exec_mode = str(context.get("mode") or "").strip().lower()
        public_safe = bool(context.get("public_safe_only"))
        if exec_mode not in ("commit", "direct_write"):
            return {"ok": True, "http_status": 200, "body": {"staged_preview": True, "tool": tool_name, "args": scrub_value(args)}}
        if public_safe:
            return {"ok": False, "outcome": "fail", "http_status": 403, "body": {"status": "PUBLIC_SAFE_BLOCKED", "tool": tool_name}, "error": "public_safe_only blocks mutating macOS tools"}

        app_path = Path(str(self.options.get("app_path") or self.manifest.identity.target_ref))
        app_name = str(self.options.get("app_name") or app_path.stem or "Finder")

        # 1. Explicit macOS Shortcut execution (/usr/bin/shortcuts run)
        if tool_name.endswith("_shortcut") or args.get("shortcut_name"):
            sc_name = str(args.get("shortcut_name") or "").strip()
            sc_in = str(args.get("input_text") or args.get("shortcut_input") or "")
            sc_res = run_macos_shortcut(sc_name, input_text=sc_in, timeout_sec=20.0)
            return {
                "ok": bool(sc_res.get("ok")),
                "http_status": 200 if sc_res.get("ok") else 500,
                "body": scrub_value({"committed": bool(sc_res.get("ok")), "engine": "macos_shortcuts", **sc_res}),
                "error": str(sc_res.get("error") or ""),
            }

        # 2. Explicit osascript / JXA (-l JavaScript) execution
        if tool_name.endswith("_osascript") or args.get("jxa_script") or args.get("script"):
            script = str(args.get("jxa_script") or args.get("script") or "").strip()
            lang = "JavaScript" if args.get("jxa_script") else str(args.get("language") or "JavaScript")
            osa_res = run_osascript(script, language=lang, timeout_sec=10.0)
            return {
                "ok": bool(osa_res.get("ok")),
                "http_status": 200 if osa_res.get("ok") else 500,
                "body": scrub_value({"committed": bool(osa_res.get("ok")), "engine": "osascript", "app": app_name, **osa_res}),
                "error": str(osa_res.get("error") or ""),
            }

        # 3. Explicit agent-desktop AX live interaction
        if mode == "mac_ax_headless" or tool_name.endswith("_ax") or args.get("ax_action"):
            act = str(args.get("ax_action") or args.get("action") or "focus-window").strip()
            ax_res = run_agent_desktop_action(
                act,
                app_name=app_name,
                ax_ref=str(args.get("ax_ref") or "").strip(),
                value=str(args.get("value") or ""),
                role=str(args.get("role") or ""),
                name=str(args.get("name") or ""),
                text=str(args.get("text") or ""),
                direction=str(args.get("direction") or "down"),
                interactive_only=bool(args.get("interactive_only", False)),
                timeout_sec=10.0,
            )
            return {
                "ok": bool(ax_res.get("ok")),
                "http_status": 200 if ax_res.get("ok") else 500,
                "body": scrub_value({"committed": bool(ax_res.get("ok")), "engine": "agent_desktop_ax", "app": app_name, **ax_res}),
                "error": str(ax_res.get("error") or ""),
            }

        # 4. Electron ASAR live execution (CDP Runtime.evaluate -> URL scheme -> actionable error)
        if mode == "electron_asar":
            url_scheme = str(args.get("url_scheme") or "").strip()
            if "://" in url_scheme and not url_scheme.startswith("about:"):
                ores = run_cmd(["/usr/bin/open", url_scheme], timeout_sec=6.0)
                return {
                    "ok": bool(ores.get("ok")),
                    "http_status": 200 if ores.get("ok") else 500,
                    "body": scrub_value({"committed": bool(ores.get("ok")), "engine": "macos_open", "opened": url_scheme}),
                    "error": "" if ores.get("ok") else str(ores.get("error") or "open failed"),
                }
            req_port = int(args.get("cdp_port") or 0)
            cdp_info = (
                {"live_cdp_endpoints": [probe_chrome_cdp(req_port, timeout_sec=0.8)]}
                if req_port > 0
                else discover_electron_cdp(app_name, app_path=str(app_path))
            )
            endpoints = [e for e in (cdp_info.get("live_cdp_endpoints") or []) if e.get("reachable", True) and (e.get("targets") or e.get("ws_debugger_url"))]
            if endpoints:
                ep = endpoints[0]
                page_ws = next((t.get("webSocketDebuggerUrl") for t in (ep.get("targets") or []) if t.get("type") == "page" and t.get("webSocketDebuggerUrl")), "")
                ws_url = str(page_ws or ep.get("ws_debugger_url") or "")
                js_expr = str(args.get("js_expression") or "").strip()
                if not js_expr:
                    chan = str(args.get("channel") or "app:status")
                    payload_raw = str(args.get("payload_preview") or "{}")
                    js_expr = f"JSON.stringify({{title: document.title, href: location.href, channel: {json.dumps(chan)}, payload: {payload_raw if payload_raw.strip().startswith(('{', '[')) else json.dumps(payload_raw)}}})"
                cdp_res = cdp_ws_command(ws_url, "Runtime.evaluate", {"expression": js_expr, "returnByValue": True, "awaitPromise": True}, timeout_sec=6.0)
                return {
                    "ok": bool(cdp_res.get("ok")),
                    "http_status": 200 if cdp_res.get("ok") else 502,
                    "body": scrub_value({"committed": bool(cdp_res.get("ok")), "engine": "electron_cdp", "app": app_name, "ws_url": ws_url, "cdp_result": cdp_res.get("result")}),
                    "error": str(cdp_res.get("error") or ""),
                }
            return {
                "ok": False,
                "http_status": 412,
                "body": scrub_value({"committed": False, "engine": "electron_cdp", "app": app_name, "cdp_discovery": cdp_info}),
                "error": f"No live CDP --remote-debugging-port found for {app_name}; launch with --remote-debugging-port=9222 or pass url_scheme/ax_action/jxa_script",
            }

        # 5. Native macOS app: URL scheme open OR real AppleScript / JXA execution
        verb = str(args.get("verb") or "name").strip()
        targ = str(args.get("target_arg") or "").strip()
        if "://" in targ and not targ.startswith("about:"):
            ores = run_cmd(["/usr/bin/open", targ], timeout_sec=6.0)
            return {
                "ok": bool(ores.get("ok")),
                "http_status": 200 if ores.get("ok") else 500,
                "body": scrub_value({"committed": bool(ores.get("ok")), "engine": "macos_open", "verb": verb, "opened": targ}),
                "error": "" if ores.get("ok") else str(ores.get("error") or "open failed"),
            }
        lang = str(args.get("language") or "AppleScript").strip()
        safe_app = app_name.replace('"', '\\"')
        if lang.lower() in ("javascript", "jxa", "js"):
            auto_script = f'const app = Application("{safe_app}"); JSON.stringify({{name: app.name(), running: app.running(), verb: {json.dumps(verb)}}});'
        else:
            if verb.lower() in ("check_status", "name", "status"):
                auto_script = f'tell application "{safe_app}" to return name'
            else:
                safe_arg = f' "{targ.replace(chr(34), chr(92) + chr(34))}"' if targ else ""
                auto_script = f'tell application "{safe_app}" to {verb}{safe_arg}'
        osa_res = run_osascript(auto_script, language=lang, timeout_sec=10.0)
        return {
            "ok": bool(osa_res.get("ok")),
            "http_status": 200 if osa_res.get("ok") else 500,
            "body": scrub_value({"committed": bool(osa_res.get("ok")), "engine": "osascript", "app": app_name, "verb": verb, **osa_res}),
            "error": str(osa_res.get("error") or ""),
        }

    def execute_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        mode = str(self.options.get("mode") or "mac_app_anatomy")
        limit = max(1, min(int(args.get("limit", 15)), 100))
        include_details = bool(args.get("include_details", True))

        if tool_name.startswith("stage_"):
            if mode == "macho_static":
                pass  # P-05: static Mach-O audit runs directly via read path below
            else:
                return self._execute_mac_mutation(tool_name, args, context, mode)
        if tool_name.endswith(("_shortcut", "_osascript", "_ax")) and tool_name.startswith(("run_", "interact_")):
            return self._execute_mac_mutation(tool_name, args, context, mode)
        if tool_name.startswith("resolve_"):
            return self.resolve_catalog_entry(args, ("entry_name", "target_ref", "symbol_name"))

        if mode == "electron_asar":
            asar_path = Path(str(self.options.get("asar_path") or ""))
            app_path = Path(str(self.options.get("app_path") or self.manifest.identity.target_ref))
            if not asar_path.is_file():
                asar_path = _find_asar_path(app_path) or asar_path

            if tool_name.startswith("inspect_") and tool_name.endswith("_electron_cdp"):
                req_port = int(args.get("cdp_port") or 0)
                if req_port > 0:
                    ep = probe_chrome_cdp(req_port, timeout_sec=0.8)
                    return {"ok": True, "http_status": 200, "body": scrub_value({"app": app_path.name, "cdp_ready": bool(ep.get("reachable")), "endpoint": ep})}
                cdp_info = discover_electron_cdp(app_path.stem, app_path=str(app_path))
                return {"ok": True, "http_status": 200, "body": scrub_value(cdp_info)}

            if tool_name.startswith("slice_") and tool_name.endswith("_asar_module"):
                header, data_offset = _read_asar_header(asar_path)
                entries = _walk_asar_files(header)
                mpath = str(args.get("module_path") or self.options.get("default_module_path") or "package.json")
                max_b = max(512, min(int(args.get("max_bytes", 24000)), 120000))
                target_entry = next((e for e in entries if e["path"] == mpath), None) or next((e for e in entries if mpath.lower() in e["path"].lower()), None)
                snippet = _read_asar_member_safe(asar_path, data_offset, target_entry, max_bytes=max_b) if target_entry else ""
                oss_info = analyze_js_with_oss(snippet[:40_000], allow_wakaru=False) if (args.get("run_ast_grep", True) and snippet and mpath.endswith((".js", ".mjs", ".cjs"))) else {"engines": [], "ast_matches": []}
                return {
                    "ok": True,
                    "http_status": 200,
                    "body": scrub_value({
                        "app": app_path.name,
                        "module_path": target_entry["path"] if target_entry else mpath,
                        "size_bytes": target_entry["size"] if target_entry else 0,
                        "skipped_gt_16mib": bool(target_entry and int(target_entry.get("size") or 0) > _MAX_ASAR_FILE_READ),
                        "ast_matches": oss_info.get("ast_matches") or [],
                        "excerpt": snippet[:4000],
                    }),
                }

            probe = _probe_electron_asar(app_path, asar_path)
            if tool_name.startswith("list_") and tool_name.endswith("_ipc_bridges"):
                cfilt = str(args.get("channel_filter") or "").lower()
                ipcs = [c for c in (probe.get("ipc_channels") or []) if cfilt in c.lower()]
                return {
                    "ok": True,
                    "http_status": 200,
                    "body": scrub_value({
                        "app": app_path.name,
                        "ipc_channels": ipcs[:limit],
                        "context_bridges": (probe.get("context_bridges") or [])[:limit] if args.get("include_bridges", True) else [],
                        "discovered_urls": (probe.get("discovered_urls") or [])[:limit] if args.get("include_urls", True) else [],
                        "ast_matches": probe.get("ast_matches") or [],
                    }),
                }

            pref = str(args.get("entry_prefix") or args.get("filter_pattern") or "").lower()
            ext = str(args.get("extension_filter") or "").lower()
            header, _ = _read_asar_header(asar_path)
            all_entries = _walk_asar_files(header)
            filtered = [e for e in all_entries if (not pref or pref in e["path"].lower()) and (not ext or e["path"].lower().endswith(ext))]
            body = {
                "app": app_path.name,
                "package_json": probe.get("package_json"),
                "total_entries": probe.get("total_entries"),
                "matched_entries_count": len(filtered),
                "sample_files": [{"id": e["path"], "name": e["path"], "size": e["size"]} for e in filtered[:limit]],
                "skipped_gt_16mib": probe.get("skipped_gt_16mib") or [],
                "oss_engines_used": probe.get("oss_engines_used") or [],
            }
            return {"ok": True, "http_status": 200, "body": scrub_value(body)}

        if mode == "mac_ax_headless":
            app_name = str(self.options.get("app_name") or _parse_agent_desktop_target(self.manifest.identity.target_ref)[1])
            ad_bin = _AD_RUNTIME_FALLBACK if Path(_AD_RUNTIME_FALLBACK).exists() else (which_tool("agent-desktop") or _AD_RUNTIME_FALLBACK)

            if tool_name.startswith("list_") and tool_name.endswith("_windows"):
                afilt = str(args.get("app_filter") or app_name)
                wins = _list_ax_windows(ad_bin, afilt)
                if bool(args.get("accessible_only", False)):
                    wins = [w for w in wins if w.get("accessible")]
                return {
                    "ok": True,
                    "http_status": 200,
                    "body": scrub_value({
                        "app_name": app_name,
                        "window_count": len(wins),
                        "windows": wins[:limit],
                    }),
                }

            if tool_name.startswith("inspect_") and tool_name.endswith("_bundle_metadata"):
                bpath_str = str(self.options.get("bundle_path") or "")
                bpath = Path(bpath_str) if bpath_str else _resolve_mac_bundle_path(app_name)
                binfo = _probe_native_mac_app(bpath) if (bpath and bpath.is_dir()) else {}
                return {
                    "ok": True,
                    "http_status": 200,
                    "body": scrub_value({
                        "app_name": app_name,
                        "bundle_path": str(bpath) if bpath else "",
                        "info_plist": binfo.get("info_plist") or {},
                        "entitlements": (binfo.get("entitlements") or [])[:limit] if args.get("include_entitlements", True) else [],
                        "sdef_commands": (binfo.get("sdef_commands") or [])[:limit] if args.get("include_sdef", True) else [],
                        "is_flutter": binfo.get("is_flutter", False),
                    }),
                }

            win_id = str(args.get("window_id") or self.options.get("chosen_window_id") or "")
            mdepth = int(args.get("max_depth", 4))
            snap, snote = _snapshot_ax_target(ad_bin, window_id=win_id, app_name=app_name, max_depth=mdepth)
            if snap is None and win_id:
                snap, snote = _snapshot_ax_target(ad_bin, window_id="", app_name=app_name, max_depth=mdepth)
            bpath_str = str(self.options.get("bundle_path") or "")
            bpath = Path(bpath_str) if bpath_str else None
            binfo = _read_info_plist(bpath) if (bpath and bpath.is_dir()) else {}
            return {
                "ok": True,
                "http_status": 200,
                "body": scrub_value({
                    "app_name": app_name,
                    "window_id": win_id,
                    "max_depth": mdepth,
                    "snapshot": snap,
                    "snapshot_note": snote,
                    "bundle_fallback": binfo,
                }),
            }

        if mode == "macho_static":
            m_target = str(self.options.get("macho_path") or self.options.get("target") or self.manifest.identity.target_ref)
            probe = _probe_macho_binary(m_target)
            if tool_name.startswith("list_") and tool_name.endswith("_linked_dylibs"):
                df = str(args.get("dylib_filter") or "").lower()
                sys_only = bool(args.get("system_only", False))
                dls = [
                    d for d in (probe.get("linked_dylibs") or [])
                    if (not df or df in d.lower()) and (not sys_only or d.startswith(("/usr/lib/", "/System/")))
                ]
                return {"ok": True, "http_status": 200, "body": scrub_value({"macho_path": probe.get("macho_path"), "dylib_count": len(dls), "linked_dylibs": dls[:limit]})}
            if tool_name.startswith("search_") and tool_name.endswith("_exported_symbols"):
                sq = str(args.get("symbol_query") or "").lower()
                exp = [s for s in (probe.get("exported_symbols") or []) if not sq or sq in s.lower()]
                imp = [s for s in (probe.get("imported_symbols") or []) if not sq or sq in s.lower()] if bool(args.get("include_imports", True)) else []
                return {"ok": True, "http_status": 200, "body": scrub_value({"macho_path": probe.get("macho_path"), "exported_count": len(exp), "exported_symbols": exp[:limit], "imported_symbols": imp[:limit]})}
            return {
                "ok": True,
                "http_status": 200,
                "body": scrub_value({
                    "macho_path": probe.get("macho_path"),
                    "binary_name": probe.get("binary_name"),
                    "file_size_bytes": probe.get("file_size_bytes"),
                    "otool_header": probe.get("otool_header"),
                    "codesign_meta": (probe.get("codesign_meta") or [])[:limit],
                    "entitlements": (probe.get("entitlements") or [])[:limit] if bool(args.get("include_entitlements", True)) else [],
                    "craft_triage": probe.get("craft_triage") if bool(args.get("include_triage", True)) else {},
                    "craft_macho_show": probe.get("craft_macho_show") if bool(args.get("include_triage", True)) else {},
                    "linked_dylibs": (probe.get("linked_dylibs") or [])[:limit],
                }),
            }

        app_path = Path(str(self.options.get("app_path") or self.manifest.identity.target_ref))
        probe = _probe_native_mac_app(app_path)
        if tool_name.startswith("list_") and tool_name.endswith("_sdef_verbs"):
            sf = str(args.get("suite_filter") or "").lower()
            vf = str(args.get("verb_filter") or "").lower()
            cmds = [
                c for c in (probe.get("sdef_commands") or [])
                if (not sf or sf in str(c.get("suite", "")).lower()) and (not vf or vf in str(c.get("name", "")).lower())
            ]
            return {"ok": True, "http_status": 200, "body": scrub_value({"app_path": str(app_path), "sdef_count": len(cmds), "sdef_commands": cmds[:limit]})}

        if tool_name.startswith("list_") and tool_name.endswith("_frameworks"):
            ff = str(args.get("framework_filter") or "").lower()
            rf = str(args.get("resource_filter") or "").lower()
            fws = [f for f in (probe.get("frameworks") or []) if ff in f.lower()]
            rss = [r for r in (probe.get("resources_sample") or []) if rf in r.lower()]
            return {"ok": True, "http_status": 200, "body": scrub_value({"app_path": str(app_path), "is_flutter": probe.get("is_flutter", False), "frameworks": fws[:limit], "linked_dylibs": (probe.get("linked_dylibs") or [])[:limit], "resources_sample": rss[:limit]})}

        return {
            "ok": True,
            "http_status": 200,
            "body": scrub_value({
                "app_path": str(app_path),
                "info_plist": probe.get("info_plist") if args.get("include_schemes", True) else {k: v for k, v in (probe.get("info_plist") or {}).items() if k != "url_schemes"},
                "sdef_commands": (probe.get("sdef_commands") or [])[:limit],
                "entitlements": (probe.get("entitlements") or [])[:limit] if args.get("include_entitlements", True) else [],
                "linked_dylibs": (probe.get("linked_dylibs") or [])[:limit],
                "is_flutter": probe.get("is_flutter", False),
            }),
        }

    def read_resource(self, uri: str, context: dict[str, Any]) -> dict[str, Any]:
        res = self.execute_tool("inspect_primary", {"limit": 15, "include_details": True}, context)
        return {"ok": res.get("ok", True), "http_status": 200, "body": scrub_value({"uri": uri, "cap_id": self.cap_id, "anatomy": res.get("body", {})})}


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
