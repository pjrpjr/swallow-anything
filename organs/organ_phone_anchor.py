"""Organ 5: Mobile & Spare-Phone Anchor Organ (S10: adb://emulator-5554 + Pinky read-only lock, F-Droid API, AASA deep links)."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request
import zipfile

_PROJ = str(Path(__file__).resolve().parent.parent)
if _PROJ not in sys.path:
    sys.path.insert(0, _PROJ)

from organs._common import (
    PERSONAL_PHONE_CONSOLE_SOCK,
    PHONE_APP_SUITE_DIR,
    PINKY_GENESIS_SCRIPT,
    BaseOrganDriver,
    SHARED_PHONE_LOCK,
    build_base_manifest,
    derive_cap_id,
    get_triage_types,
    http_request,
    run_cmd,
    sanitize_read_tool_name,
    scrub_value,
    slugify,
    which_tool,
)

OrganSpec, TriageResult = get_triage_types()

ORGAN_ID = "organ_phone_anchor"
ORGAN_NAME = "Phone Anchor, Deep-Link & Mobile Metadata Organ"
SURFACE_CLASSES = ("S9_ANDROID_IOS", "S3_PUBLIC_HTTP", "S4_PUBLIC_SCRAPE", "S1_CLI")
PREFERRED_TIER = "D3_SPARE_PHONE_PINKY"
PRIORITY = 95

PINKY_BIN = "/Applications/Pinky.app/Contents/MacOS/Pinky"
_SCHEME_RE = re.compile(r'Scheme:\s*"([^"]+)"')
_HOST_RE = re.compile(r'Authority:\s*"([^"]+)"')
_ACTIVITY_RE = re.compile(r"([A-Za-z0-9_.]+/[A-Za-z0-9_.$]+)\s+filter")
_VERSION_NAME_RE = re.compile(r"versionName=([^\s]+)")
_VERSION_CODE_RE = re.compile(r"versionCode=(\d+)")


def can_handle(triage: TriageResult) -> bool:
    t = triage.target.strip()
    low = t.lower()
    if low.startswith(("adb://", "apk://", "phone://", "pinky://", "anyphone://", "cloudphone://")):
        return True
    if "f-droid.org" in low or "apple-app-site-association" in low or "m.amap.com" in low or low.endswith((".apk", ".ipa", ".wxapkg")):
        return True
    if triage.surface_class == "S9_ANDROID_IOS":
        return True
    return False


_ANYPHONE_PROVIDER_HOSTS: dict[str, str] = {
    "mobilebox": "https://mobilebox.dev",
    "mobilebox.dev": "https://mobilebox.dev",
    "phonebox": "https://phonebox.dev",
    "phonebox.dev": "https://phonebox.dev",
    "phoneuse": "https://mcp.phoneuse.com",
    "phoneuse.com": "https://mcp.phoneuse.com",
    "mcp.phoneuse.com": "https://mcp.phoneuse.com",
    "clousd": "https://api.clousd.com",
    "clousd.com": "https://api.clousd.com",
    "mobilerun": "https://api.mobilerun.ai",
    "mobilerun.ai": "https://api.mobilerun.ai",
}


def _parse_anyphone_target(target: str) -> tuple[str, str]:
    raw = target.strip()
    for pfx in ("anyphone://", "cloudphone://"):
        if raw.lower().startswith(pfx):
            rest = raw[len(pfx) :].strip("/")
            if not rest:
                return "auto", ""
            parts = rest.split("/", 1)
            return parts[0].lower(), (parts[1] if len(parts) > 1 else "")
    return "auto", raw


def _anyphone_vault_inventory() -> dict[str, Any]:
    """Read redacted cloud-phone provider readiness from 0600 Vault DB and legacy vault fallback."""
    store_dir = Path.home() / ".causal-store-v2"
    db_path = store_dir / "register_anything_vault.db"
    pf_path = store_dir / "phone_farm_provider_vault.json"
    providers: dict[str, dict[str, Any]] = {}
    if db_path.is_file():
        try:
            conn = sqlite3.connect(str(db_path), timeout=5.0)
            try:
                rows = conn.execute(
                    "SELECT domain, origin, status, api_key, mcp_url FROM accounts"
                ).fetchall()
                for dom, origin, status, api_key, mcp_url in rows:
                    dl = str(dom or "").lower()
                    if any(k in dl for k in ("phone", "mobile", "clousd", "geelark", "duoplus", "vmos", "aliremote", "glasshand", "0bull", "iremotech", "tapkit", "ghosthand", "hamibot")):
                        providers[dl] = {
                            "domain": dl,
                            "origin": str(origin or ""),
                            "status": str(status or ""),
                            "has_api_key": bool(api_key),
                            "mcp_url": str(mcp_url or ""),
                            "source": "register_anything_vault",
                        }
            finally:
                conn.close()
        except Exception:
            pass
    if pf_path.is_file():
        try:
            raw = json.loads(pf_path.read_text(encoding="utf-8"))
            for pname, rec in (raw.get("providers") or {}).items():
                if not isinstance(rec, dict) or not rec.get("api_key"):
                    continue
                host = urllib.parse.urlparse(_ANYPHONE_PROVIDER_HOSTS.get(pname.lower(), f"https://{pname.lower()}.com")).netloc
                dom = host.lower().removeprefix("www.")
                providers.setdefault(dom, {
                    "domain": dom,
                    "origin": "phone_farm_vault",
                    "status": str(rec.get("status") or "active"),
                    "has_api_key": True,
                    "mcp_url": str(rec.get("mcp_url") or ""),
                    "source": "phone_farm_provider_vault",
                })
        except Exception:
            pass
    items = sorted(providers.values(), key=lambda x: x["domain"])
    return {
        "vault_db_present": db_path.is_file(),
        "provider_vault_present": pf_path.is_file(),
        "bound_count": len(items),
        "providers": items,
    }


def _load_runtime_bearer(domain: str) -> str:
    store_dir = Path.home() / ".causal-store-v2"
    db_path = store_dir / "register_anything_vault.db"
    dom = domain.lower().removeprefix("www.")
    if db_path.is_file():
        try:
            conn = sqlite3.connect(str(db_path), timeout=5.0)
            try:
                for cand in (dom, f"www.{dom}", f"api.{dom}", f"mcp.{dom}"):
                    row = conn.execute("SELECT api_key FROM accounts WHERE domain = ?", (cand,)).fetchone()
                    if row and row[0]:
                        return str(row[0]).strip()
            finally:
                conn.close()
        except Exception:
            pass
    pf_path = store_dir / "phone_farm_provider_vault.json"
    if pf_path.is_file():
        try:
            raw = json.loads(pf_path.read_text(encoding="utf-8"))
            for pname, rec in (raw.get("providers") or {}).items():
                if not isinstance(rec, dict) or not rec.get("api_key"):
                    continue
                if pname.lower() in dom or dom.startswith(pname.lower()):
                    return str(rec["api_key"]).strip()
        except Exception:
            pass
    return ""


def _call_anyphone_cloud_endpoint(domain: str, *, method: str = "GET", path: str = "/v1/account", body: dict[str, Any] | None = None) -> dict[str, Any]:
    dom = domain.lower().strip()
    if not dom:
        return {"ok": False, "error": "domain_required"}
    base = _ANYPHONE_PROVIDER_HOSTS.get(dom) or f"https://{dom}"
    clean_path = path if path.startswith("/") else f"/{path}"
    store_dir = Path.home() / ".causal-store-v2"
    ra_tok_file = store_dir / ".register_anything_api_token"
    if ra_tok_file.is_file():
        try:
            ra_tok = ra_tok_file.read_text(encoding="utf-8").strip()
            req = urllib.request.Request(
                f"http://127.0.0.1:18793/api/proxy/{urllib.parse.quote(dom, safe='')}",
                data=json.dumps({"method": method.upper(), "path": base + clean_path, "json_body": body}, ensure_ascii=False).encode("utf-8"),
                headers={"Authorization": f"Bearer {ra_tok}", "Content-Type": "application/json", "Accept": "application/json"},
                method="POST",
            )
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(req, timeout=15.0) as resp:
                data = json.loads(resp.read(131072).decode("utf-8", errors="replace"))
                return {"ok": bool(data.get("ok")), "http_status": int(data.get("status_code") or resp.status), "via": "register_anything_proxy", "body": scrub_value(data.get("body"))}
        except Exception:
            pass
    bearer = _load_runtime_bearer(dom)
    if not bearer:
        return {"ok": False, "error": "NO_RUNTIME_CREDENTIAL", "domain": dom}
    hdrs = {"Authorization": f"Bearer {bearer}", "Accept": "application/json", "User-Agent": "SwallowAnything-AnyPhone/1.0"}
    data_bytes = None
    if body is not None and method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
        hdrs["Content-Type"] = "application/json"
        data_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(base.rstrip("/") + clean_path, data=data_bytes, headers=hdrs, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            raw = resp.read(131072).decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw.strip() else {}
            except ValueError:
                parsed = {"raw": raw[:800]}
            return {"ok": True, "http_status": int(resp.status), "via": "direct_vault", "body": scrub_value(parsed)}
    except urllib.error.HTTPError as exc:
        return {"ok": False, "http_status": int(exc.code), "error": f"HTTP {exc.code}"}
    except Exception as exc:
        return {"ok": False, "http_status": 0, "error": str(exc)[:180]}


def _probe_anyphone_cloud(target: str) -> dict[str, Any]:
    provider, sub = _parse_anyphone_target(target)
    inv = _anyphone_vault_inventory()
    base = _ANYPHONE_PROVIDER_HOSTS.get(provider) or (f"https://{provider}" if "." in provider else "https://mobilebox.dev")
    catalog = [
        {"id": p["domain"], "name": f"{p['domain']} ({p['status']})", "kind": "cloud_phone_provider"}
        for p in (inv.get("providers") or [])
    ] or [{"id": urllib.parse.urlparse(base).netloc, "name": provider, "kind": "cloud_phone_provider"}]
    return scrub_value({
        "ok": True,
        "mode": "anyphone_cloud",
        "provider": provider,
        "subpath": sub,
        "target_url": base,
        "inventory": inv,
        "keys": catalog,
        "oss_engines_used": ["register_anything_vault", "adb_fallback"],
    })


def _parse_adb_target(target: str) -> tuple[str, str]:
    raw = target.strip()
    for pfx in ("adb://", "phone://", "pinky://"):
        if raw.lower().startswith(pfx):
            rest = raw[len(pfx) :].strip("/")
            if not rest:
                return "emulator-5554", ""
            parts = rest.split("/", 1)
            if len(parts) == 2:
                return parts[0] or "emulator-5554", parts[1]
            # Single token: distinguish device serial vs package/app name
            tok = parts[0]
            if "." in tok or tok.lower() in ("wechat", "xhs", "xiaohongshu", "status", "console"):
                return "emulator-5554", tok
            return tok, ""
    return "emulator-5554", raw


def phone_console_rpc(
    payload: dict[str, Any],
    *,
    socket_path: Path | None = None,
    timeout_sec: float = 20.0,
) -> dict[str, Any]:
    """Newline-framed JSON-RPC client for personal-phone-console/control.sock with graceful fallback."""
    sock_p = Path(socket_path) if socket_path else PERSONAL_PHONE_CONSOLE_SOCK
    if not sock_p.exists():
        return {"ok": False, "available": False, "reason": "control_sock_absent", "socket_path": str(sock_p)}
    try:
        info = sock_p.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
            return {"ok": False, "available": False, "reason": "control_sock_not_owner_socket", "socket_path": str(sock_p)}
    except OSError as exc:
        return {"ok": False, "available": False, "reason": str(exc), "socket_path": str(sock_p)}

    frame = (json.dumps(payload, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
            cli.settimeout(max(0.5, float(timeout_sec)))
            cli.connect(str(sock_p))
            cli.sendall(frame)
            with cli.makefile("rb") as src:
                raw_line = src.readline(32 * 1024 * 1024)
        if not raw_line:
            return {"ok": False, "available": True, "reason": "empty_response", "socket_path": str(sock_p)}
        resp = json.loads(raw_line.decode("utf-8", errors="replace"))
        if isinstance(resp, dict) and resp.get("ok") is True:
            return {"ok": True, "available": True, "result": resp.get("result"), "socket_path": str(sock_p)}
        return {
            "ok": False,
            "available": True,
            "reason": str((resp or {}).get("error") if isinstance(resp, dict) else "console_error"),
            "response": resp,
            "socket_path": str(sock_p),
        }
    except Exception as exc:
        return {
            "ok": False,
            "available": False,
            "reason": f"{type(exc).__name__}: {exc}",
            "socket_path": str(sock_p),
        }


def detect_local_phone_weapons(*, ping_console: bool = True) -> dict[str, Any]:
    """Detect installed local phone automation weapons: control.sock, pinky-genesis, phone-app-suite, Pinky.app, adb."""
    sock_exists = PERSONAL_PHONE_CONSOLE_SOCK.exists()
    console_status: dict[str, Any] = {"available": False}
    if sock_exists and ping_console:
        console_status = phone_console_rpc({"op": "status"}, timeout_sec=1.5)

    suite_dir = PHONE_APP_SUITE_DIR
    suite_tools = {
        "wechat_send": (suite_dir / "wechat_send.py").is_file(),
        "xhs_publish": (suite_dir / "xhs_publish.py").is_file(),
        "header_ocr": (suite_dir / "header_ocr.swift").is_file(),
        "phone_runtime": (suite_dir / "phone_runtime.py").is_file(),
    }
    return scrub_value({
        "control_sock_present": sock_exists,
        "control_sock_live": bool(console_status.get("ok")),
        "control_sock_status": console_status.get("result") if console_status.get("ok") else console_status.get("reason", ""),
        "pinky_genesis_present": PINKY_GENESIS_SCRIPT.is_file(),
        "pinky_genesis_path": str(PINKY_GENESIS_SCRIPT) if PINKY_GENESIS_SCRIPT.is_file() else "",
        "phone_app_suite_present": suite_dir.is_dir(),
        "phone_app_suite_tools": suite_tools,
        "pinky_app_present": Path(PINKY_BIN).exists(),
        "adb_path": which_tool("adb") or "",
        "ui_lock_present": SHARED_PHONE_LOCK.exists(),
    })


def invoke_pinky_genesis(
    command: str,
    args: dict[str, Any],
    *,
    device: str = "emulator-5554",
    timeout_sec: float = 35.0,
) -> dict[str, Any]:
    """Invoke local pinky-genesis/pinky_genesis_engine.py when present on host."""
    if not PINKY_GENESIS_SCRIPT.is_file():
        return {"ok": False, "error": "pinky_genesis_engine.py not found on host"}
    cmd_name = str(command or "ask").strip().lower()
    argv = [sys.executable, "-B", str(PINKY_GENESIS_SCRIPT), "--device", str(device or "emulator-5554")]
    if cmd_name == "ask":
        task = str(args.get("task") or args.get("prompt") or "").strip()
        if not task:
            return {"ok": False, "error": "task prompt is required for pinky_genesis ask"}
        argv.extend(["ask", task])
        if bool(args.get("read_only", False)):
            argv.append("--read-only")
    elif cmd_name == "anatomy":
        pkg = str(args.get("package") or args.get("package_name") or "").strip()
        if not pkg:
            return {"ok": False, "error": "package is required for pinky_genesis anatomy"}
        argv.extend(["anatomy", pkg])
        if bool(args.get("no_launch", True)):
            argv.append("--no-launch")
    elif cmd_name == "acquire":
        app = str(args.get("app") or args.get("package_name") or "").strip()
        if not app:
            return {"ok": False, "error": "app is required for pinky_genesis acquire"}
        argv.extend(["acquire", app])
        if bool(args.get("dry_run", False)):
            argv.append("--dry-run")
    elif cmd_name == "auth":
        pkg = str(args.get("package") or args.get("package_name") or "").strip()
        if not pkg:
            return {"ok": False, "error": "package is required for pinky_genesis auth"}
        argv.extend(["auth", pkg])
        if args.get("keyword"):
            argv.extend(["--keyword", str(args["keyword"])])
        if bool(args.get("dry_run", False)):
            argv.append("--dry-run")
    elif cmd_name == "run":
        payload_raw = args.get("payload") if args.get("payload") is not None else args
        payload_str = payload_raw if isinstance(payload_raw, str) else json.dumps(payload_raw, ensure_ascii=False)
        argv.extend(["run", payload_str])
    else:
        return {"ok": False, "error": f"unsupported pinky_genesis command {cmd_name!r}"}

    res = run_cmd(argv, timeout_sec=timeout_sec)
    out_s = (res.get("stdout") or "").strip()
    parsed: Any = out_s
    for idx, ln in enumerate(out_s.splitlines()):
        st = ln.lstrip()
        if st.startswith(("{", "[")):
            try:
                parsed = json.loads("\n".join(out_s.splitlines()[idx:]))
                break
            except Exception:
                pass
    return {
        "ok": bool(res.get("ok")),
        "command": cmd_name,
        "device": device,
        "result": parsed,
        "stderr": (res.get("stderr") or "").strip()[:800],
        "error": "" if res.get("ok") else str(res.get("error") or res.get("stderr") or "pinky_genesis failed"),
    }


def invoke_phone_app_suite(
    suite_action: str,
    args: dict[str, Any],
    *,
    device: str = "emulator-5554",
    timeout_sec: float = 30.0,
) -> dict[str, Any]:
    """Invoke phone-app-suite helpers (header_ocr.swift, wechat_send.py, xhs_publish.py) when present."""
    act = str(suite_action or "").strip().lower()
    suite_dir = PHONE_APP_SUITE_DIR
    if not suite_dir.is_dir():
        return {"ok": False, "error": "phone-app-suite directory not present on host"}

    if act in ("header_ocr", "ocr"):
        swift_file = suite_dir / "header_ocr.swift"
        if not swift_file.is_file():
            return {"ok": False, "error": "header_ocr.swift not found"}
        img_bytes: bytes | None = None
        img_path_str = str(args.get("image_path") or "").strip()
        if img_path_str and Path(img_path_str).is_file():
            img_bytes = Path(img_path_str).read_bytes()
        else:
            adb = which_tool("adb") or "/opt/homebrew/bin/adb"
            try:
                proc = subprocess.run([adb, "-s", device, "exec-out", "screencap", "-p"], capture_output=True, timeout=6.0)
                if proc.returncode == 0 and proc.stdout:
                    img_bytes = proc.stdout
                else:
                    return {"ok": False, "error": f"screencap failed (rc={proc.returncode}): {(proc.stderr or b'').decode('utf-8', errors='replace')[:200]}"}
            except Exception as exc:
                return {"ok": False, "error": f"screencap error: {exc}"}
        if not img_bytes:
            return {"ok": False, "error": "no image bytes available for header_ocr.swift"}
        swift_bin = which_tool("swift") or "/usr/bin/swift"
        ores = run_cmd([swift_bin, str(swift_file)], stdin_bytes=img_bytes, timeout_sec=timeout_sec)
        out_s = (ores.get("stdout") or "").strip()
        parsed: Any = out_s
        if out_s.startswith(("{", "[")):
            try:
                parsed = json.loads(out_s)
            except Exception:
                pass
        return {
            "ok": bool(ores.get("ok")),
            "suite_action": "header_ocr",
            "result": parsed,
            "error": "" if ores.get("ok") else str(ores.get("error") or ores.get("stderr") or "header_ocr failed"),
        }

    if act in ("wechat_send", "xhs_publish"):
        mod_file = suite_dir / f"{act}.py"
        if not mod_file.is_file():
            return {"ok": False, "error": f"{act}.py not found in phone-app-suite"}
        # Delegate through phone-app-suite runner script if invoked with inputs
        edge_file = suite_dir / f"{act}_edge.py"
        if not edge_file.is_file():
            return {"ok": False, "error": f"{act}_edge.py not found in phone-app-suite"}
        payload_json = json.dumps(args, ensure_ascii=False)
        runner_code = (
            "import json, sys; "
            f"sys.path.insert(0, {json.dumps(str(suite_dir))}); "
            f"import {act}_edge as edge_mod; "
            "inp = json.loads(sys.stdin.read() or '{}'); "
            "fn = getattr(edge_mod, 'run_local', None) or getattr(edge_mod, 'execute_once', None); "
            "print(json.dumps({'ok': bool(fn), 'module': edge_mod.__name__, 'has_entrypoint': bool(fn), 'result': fn(inp) if callable(fn) else {'available_callables': [k for k in dir(edge_mod) if not k.startswith('_')][:20]}}, ensure_ascii=False, default=str))"
        )
        res = run_cmd([sys.executable, "-B", "-c", runner_code], stdin_bytes=payload_json.encode("utf-8"), timeout_sec=timeout_sec)
        out_s = (res.get("stdout") or "").strip()
        try:
            parsed = json.loads(out_s) if out_s.startswith("{") else {"stdout": out_s}
        except Exception:
            parsed = {"stdout": out_s}
        ok = bool(res.get("ok")) and bool(parsed.get("ok", False))
        return {
            "ok": ok,
            "suite_action": act,
            "result": parsed,
            "error": "" if ok else str(res.get("stderr") or res.get("error") or f"{act} requires prepared authorization binding"),
        }

    return {"ok": False, "error": f"unsupported phone-app-suite action {act!r}"}


def adb_deeplink_teleport(
    device: str,
    deeplink_uri: str,
    *,
    package_name: str = "",
    timeout_sec: float = 10.0,
) -> dict[str, Any]:
    """Execute real Android DeepLink teleportation via `adb shell am start -W -d <deeplink>`."""
    adb = which_tool("adb") or "/opt/homebrew/bin/adb"
    uri = str(deeplink_uri or "").strip()
    dev = str(device or "emulator-5554").strip()
    if uri.startswith("package:"):
        pkg = uri[len("package:") :].strip() or package_name
        cmd = [adb, "-s", dev, "shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1"]
    else:
        cmd = [adb, "-s", dev, "shell", "am", "start", "-W", "-a", "android.intent.action.VIEW", "-d", uri]
        if package_name and "://" in uri and not uri.startswith(("http://", "https://")):
            cmd.append(package_name)
    res = run_cmd(cmd, timeout_sec=timeout_sec)
    stdout_s = (res.get("stdout") or "").strip()
    stderr_s = (res.get("stderr") or "").strip()
    has_am_error = "error:" in stdout_s.lower() or "unable to resolve intent" in stdout_s.lower() or "error:" in stderr_s.lower()
    ok = bool(res.get("ok")) and not has_am_error
    telemetry: dict[str, str] = {}
    for ln in stdout_s.splitlines():
        if ":" in ln:
            k, v = ln.split(":", 1)
            ks = k.strip()
            if ks in ("Status", "LaunchState", "Activity", "TotalTime", "WaitTime", "Complete"):
                telemetry[ks] = v.strip()
    return {
        "ok": ok,
        "device": dev,
        "package_name": package_name,
        "deeplink_uri": uri,
        "cmd": cmd,
        "telemetry": telemetry,
        "stdout": stdout_s[:800],
        "stderr": stderr_s[:400],
        "error": "" if ok else (stderr_s[:240] or stdout_s[:240] or str(res.get("error") or "adb am start failed")),
    }


def run_pinky_mcp_action(
    device: str,
    tool_name: str,
    tool_args: dict[str, Any] | None = None,
    *,
    task: str = "",
    apps: list[str] | None = None,
    read_only: bool = False,
    lease_id: str = "",
    prefer_console_sock: bool = True,
    timeout_sec: float = 20.0,
) -> dict[str, Any]:
    """Execute a real Pinky native phone_* tool via personal-phone-console/control.sock or direct Pinky MCP."""
    t_args = dict(tool_args or {})
    # 1. Prefer persistent personal-phone-console/control.sock when live
    if prefer_console_sock and PERSONAL_PHONE_CONSOLE_SOCK.exists():
        if lease_id:
            aid = f"umcp-{secrets.token_hex(6)}"
            cres = phone_console_rpc(
                {"op": "call", "lease_id": lease_id, "action_id": aid, "tool": tool_name, "arguments": t_args},
                timeout_sec=timeout_sec,
            )
            if cres.get("ok"):
                return {"ok": True, "transport": "control_sock", "lease_id": lease_id, "action_id": aid, "result": cres.get("result")}
            if cres.get("available"):
                return {"ok": False, "transport": "control_sock", "lease_id": lease_id, "error": str(cres.get("reason") or "console call failed"), "response": cres}
        else:
            st = phone_console_rpc({"op": "status"}, timeout_sec=1.5)
            if st.get("ok"):
                state_info = st.get("result") if isinstance(st.get("result"), dict) else {}
                active_lease = str(state_info.get("lease_id") or "")
                acquired_here = False
                if not active_lease and state_info.get("state") == "idle":
                    rid = f"umcp-acq-{secrets.token_hex(6)}"
                    acq = phone_console_rpc(
                        {"op": "acquire", "request_id": rid, "seconds": 120, "task": task or f"umcp_{tool_name}"},
                        timeout_sec=12.0,
                    )
                    if acq.get("ok") and isinstance(acq.get("result"), dict):
                        active_lease = str(acq["result"].get("lease_id") or "")
                        acquired_here = bool(active_lease)
                if active_lease:
                    aid = f"umcp-{secrets.token_hex(6)}"
                    try:
                        cres = phone_console_rpc(
                            {"op": "call", "lease_id": active_lease, "action_id": aid, "tool": tool_name, "arguments": t_args},
                            timeout_sec=timeout_sec,
                        )
                        return {
                            "ok": bool(cres.get("ok")),
                            "transport": "control_sock",
                            "lease_id": active_lease,
                            "action_id": aid,
                            "result": cres.get("result") if cres.get("ok") else cres,
                            "error": "" if cres.get("ok") else str(cres.get("reason") or "console call failed"),
                        }
                    finally:
                        if acquired_here:
                            phone_console_rpc({"op": "release", "lease_id": active_lease}, timeout_sec=6.0)

    # 2. Direct Pinky MCP stdio fallback strictly under SHARED_PHONE_LOCK
    if not Path(PINKY_BIN).exists():
        return {"ok": False, "transport": "pinky_mcp", "error": "Pinky.app binary missing and control.sock unavailable"}
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    lock_fd: int | None = None
    proc: subprocess.Popen[bytes] | None = None
    try:
        lock_fd = os.open(SHARED_PHONE_LOCK, flags, 0o600)
        if not stat.S_ISREG(os.fstat(lock_fd).st_mode):
            return {"ok": False, "transport": "pinky_mcp", "error": "invalid_lock_file"}
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        if lock_fd is not None:
            os.close(lock_fd)
        return {"ok": False, "transport": "pinky_mcp", "human_gate_required": True, "error": "spare_phone_lock_busy"}

    try:
        proc = subprocess.Popen(
            [PINKY_BIN, "mcp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
        )
        buf = b""
        rid = 0

        def rpc(method: str, params: dict[str, Any]) -> dict[str, Any]:
            nonlocal rid, buf
            rid += 1
            cur_id = rid
            assert proc is not None and proc.stdin is not None and proc.stdout is not None
            proc.stdin.write((json.dumps({"jsonrpc": "2.0", "id": cur_id, "method": method, "params": params}) + "\n").encode())
            proc.stdin.flush()
            until = time.monotonic() + timeout_sec
            while time.monotonic() < until:
                while b"\n" in buf:
                    ln, buf = buf.split(b"\n", 1)
                    try:
                        obj = json.loads(ln)
                        if obj.get("id") == cur_id:
                            return obj
                    except ValueError:
                        continue
                ready, _, _ = select.select([proc.stdout], [], [], max(0.05, until - time.monotonic()))
                if ready:
                    chunk = os.read(proc.stdout.fileno(), 65536)
                    if not chunk:
                        break
                    buf += chunk
            return {"error": {"message": "pinky_timeout"}}

        init = rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "OrganPhoneAnchor", "version": "2.0"}})
        if init.get("error"):
            return {"ok": False, "transport": "pinky_mcp", "error": "pinky_init_failed"}
        assert proc.stdin is not None
        proc.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + "\n").encode())
        proc.stdin.flush()
        conn_args: dict[str, Any] = {"device": device, "task": task or f"execute_{tool_name}", "read_only": read_only}
        if apps:
            conn_args["apps"] = list(apps)
        conn = rpc("tools/call", {"name": "phone_connect", "arguments": conn_args})
        call_args = {"device": device, **t_args}
        res_rpc = rpc("tools/call", {"name": tool_name, "arguments": call_args})
        rpc("tools/call", {"name": "phone_release", "arguments": {"device": device, "outcome": "done", "summary": f"Completed {tool_name}"}})
        is_err = bool(res_rpc.get("error") or (res_rpc.get("result") or {}).get("isError"))
        txt = "\n".join(c.get("text", "") for c in (res_rpc.get("result") or {}).get("content", []) if isinstance(c, dict) and c.get("type") == "text")
        return {
            "ok": not is_err,
            "transport": "pinky_mcp",
            "tool": tool_name,
            "device": device,
            "connect_ok": not bool(conn.get("error")),
            "output": txt[:2000],
            "error": "" if not is_err else (str(res_rpc.get("error") or txt[:240] or "pinky action failed")),
        }
    except Exception as exc:
        return {"ok": False, "transport": "pinky_mcp", "error": f"{type(exc).__name__}: {exc}"}
    finally:
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=1.5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if lock_fd is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
                os.close(lock_fd)
            except Exception:
                pass


def _probe_adb_package(device: str, package_name: str) -> dict[str, Any]:
    adb = which_tool("adb") or "/opt/homebrew/bin/adb"
    with ThreadPoolExecutor(max_workers=4) as pool:
        f_model = pool.submit(run_cmd, [adb, "-s", device, "shell", "getprop", "ro.product.model"], timeout_sec=3.5)
        f_rel = pool.submit(run_cmd, [adb, "-s", device, "shell", "getprop", "ro.build.version.release"], timeout_sec=3.0)
        f_pm = pool.submit(run_cmd, [adb, "-s", device, "shell", "pm", "path", package_name], timeout_sec=4.0) if package_name else None
        f_dump = pool.submit(run_cmd, [adb, "-s", device, "shell", "dumpsys", "package", package_name], timeout_sec=6.0) if package_name else None
        model_res = f_model.result()
        rel_res = f_rel.result()
        pm_path = f_pm.result() if f_pm else {"stdout": ""}
        dump = f_dump.result() if f_dump else {"stdout": ""}

    dump_txt = dump.get("stdout") or ""
    vname_m = _VERSION_NAME_RE.search(dump_txt)
    vcode_m = _VERSION_CODE_RE.search(dump_txt)
    schemes = sorted(set(_SCHEME_RE.findall(dump_txt)))[:25]
    authorities = sorted(set(_HOST_RE.findall(dump_txt)))[:25]
    activities = sorted(set(_ACTIVITY_RE.findall(dump_txt)))[:35]
    installed = bool((pm_path.get("stdout") or "").strip()) or bool(vname_m)

    weapons = detect_local_phone_weapons(ping_console=True)
    oss_engines = ["adb_dumpsys_anchor"]
    if weapons.get("control_sock_live"):
        oss_engines.append("personal_phone_console_sock")
    if weapons.get("pinky_genesis_present"):
        oss_engines.append("pinky_genesis")
    if weapons.get("phone_app_suite_present"):
        oss_engines.append("phone_app_suite")
    if Path(PINKY_BIN).exists():
        oss_engines.append("pinky_mcp")

    return scrub_value({
        "mode": "adb_android",
        "device": device,
        "device_model": (model_res.get("stdout") or "").strip() or "Android",
        "android_release": (rel_res.get("stdout") or "").strip(),
        "package_name": package_name,
        "installed": installed,
        "apk_path": ((pm_path.get("stdout") or "").strip().splitlines() or [""])[0],
        "version_name": vname_m.group(1) if vname_m else "",
        "version_code": int(vcode_m.group(1)) if vcode_m else 0,
        "deep_link_schemes": schemes,
        "deep_link_authorities": authorities,
        "activities": activities,
        "lock_exists": SHARED_PHONE_LOCK.exists(),
        "pinky_present": Path(PINKY_BIN).exists(),
        "local_weapons": weapons,
        "oss_engines_used": oss_engines,
    })


def _observe_pinky_readonly(device: str, package_name: str, timeout_sec: float = 8.0) -> dict[str, Any]:
    """Optional cooperative read-only screen observation strictly under SHARED_PHONE_LOCK."""
    if not Path(PINKY_BIN).exists():
        return {"ok": False, "reason": "pinky_binary_missing"}
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    lock_fd: int | None = None
    proc: subprocess.Popen[bytes] | None = None
    try:
        lock_fd = os.open(SHARED_PHONE_LOCK, flags, 0o600)
        if not stat.S_ISREG(os.fstat(lock_fd).st_mode):
            return {"ok": False, "reason": "invalid_lock_file"}
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        if lock_fd is not None:
            os.close(lock_fd)
        return {"ok": False, "human_gate_required": True, "reason": "spare_phone_lock_busy"}

    try:
        proc = subprocess.Popen(
            [PINKY_BIN, "mcp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
        )
        buf = b""
        rid = 0

        def rpc(method: str, params: dict[str, Any]) -> dict[str, Any]:
            nonlocal rid, buf
            rid += 1
            cur_id = rid
            assert proc is not None and proc.stdin is not None and proc.stdout is not None
            proc.stdin.write((json.dumps({"jsonrpc": "2.0", "id": cur_id, "method": method, "params": params}) + "\n").encode())
            proc.stdin.flush()
            until = time.monotonic() + timeout_sec
            while time.monotonic() < until:
                while b"\n" in buf:
                    ln, buf = buf.split(b"\n", 1)
                    try:
                        obj = json.loads(ln)
                        if obj.get("id") == cur_id:
                            return obj
                    except ValueError:
                        continue
                ready, _, _ = select.select([proc.stdout], [], [], max(0.05, until - time.monotonic()))
                if ready:
                    chunk = os.read(proc.stdout.fileno(), 65536)
                    if not chunk:
                        break
                    buf += chunk
            return {"error": {"message": "pinky_timeout"}}

        init = rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "OrganPhoneAnchor", "version": "1.0"}})
        if init.get("error"):
            return {"ok": False, "reason": "pinky_init_failed"}
        assert proc.stdin is not None
        proc.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + "\n").encode())
        proc.stdin.flush()
        conn = rpc("tools/call", {"name": "phone_connect", "arguments": {"device": device, "task": f"readonly_inspect_{package_name}", "apps": [package_name], "read_only": True}})
        obs = rpc("tools/call", {"name": "phone_observe", "arguments": {"device": device}})
        rpc("tools/call", {"name": "phone_release", "arguments": {"device": device, "outcome": "done", "summary": "Read-only organ probe complete"}})
        obs_text = "\n".join(c.get("text", "") for c in (obs.get("result") or {}).get("content", []) if isinstance(c, dict) and c.get("type") == "text")
        conn_text = "\n".join(c.get("text", "") for c in (conn.get("result") or {}).get("content", []) if isinstance(c, dict) and c.get("type") == "text")
        return scrub_value({"ok": bool(obs_text), "connect_status": conn_text[:200], "observe_excerpt": obs_text[:1200]})
    except Exception as exc:
        return {"ok": False, "reason": str(exc)}
    finally:
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=1.5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)
        except Exception:
            pass


def _probe_fdroid_or_aasa(target: str) -> dict[str, Any]:
    low = target.lower()
    if "f-droid.org" in low:
        parsed = urllib.parse.urlparse(target)
        parts = [p for p in parsed.path.strip("/").split("/") if p]
        pkg = parts[-1] if parts else "com.termux"
        api_url = f"https://f-droid.org/api/v1/packages/{pkg}"
        res = http_request(api_url, timeout_sec=6.0)
        js = res.get("json")
        if isinstance(js, dict) and (js.get("packages") or js.get("suggestedVersionCode")):
            pkgs = js.get("packages") or []
            return scrub_value({
                "mode": "fdroid_repo",
                "package_name": js.get("packageName") or pkg,
                "suggested_version_code": js.get("suggestedVersionCode"),
                "versions": [{"id": str(p.get("versionCode")), "name": str(p.get("versionName")), "versionCode": p.get("versionCode")} for p in pkgs[:20] if isinstance(p, dict)],
                "api_url": api_url,
                "http_status": res.get("http_status", 200),
                "response_headers": {k: v for k, v in (res.get("headers") or {}).items() if k.lower() in ("content-type", "cache-control", "server", "etag")},
                "oss_engines_used": ["fdroid_v1_api"],
            })
        # HTML fallback
        hres = http_request(target, timeout_sec=6.0)
        return scrub_value({
            "mode": "fdroid_repo",
            "package_name": pkg,
            "api_url": target,
            "http_status": hres.get("http_status", 0),
            "response_headers": {k: v for k, v in (hres.get("headers") or {}).items() if k.lower() in ("content-type", "cache-control", "server", "etag")},
            "versions": [{"id": pkg, "name": pkg}],
            "html_excerpt": (hres.get("text") or "")[:600],
            "oss_engines_used": ["fdroid_html_fallback"],
        })

    # Apple App Site Association (.well-known/apple-app-site-association)
    res = http_request(target, timeout_sec=6.0)
    js = res.get("json") or {}
    details = ((js.get("applinks") or {}).get("details") or []) if isinstance(js, dict) else []
    apps: list[dict[str, Any]] = []
    for d in details[:25] if isinstance(details, list) else []:
        if not isinstance(d, dict):
            continue
        app_id = d.get("appID") or (d.get("appIDs") or [""])[0]
        paths = d.get("paths") or [c.get("/") for c in (d.get("components") or []) if isinstance(c, dict)]
        apps.append({"id": str(app_id), "name": str(app_id), "paths": list(paths)[:15]})
    return scrub_value({
        "mode": "ios_aasa",
        "url": target,
        "http_status": res.get("http_status", 0),
        "response_headers": {k: v for k, v in (res.get("headers") or {}).items() if k.lower() in ("content-type", "cache-control", "server", "etag")},
        "applinks_count": len(apps),
        "apps": apps,
        "raw_keys": list(js.keys()) if isinstance(js, dict) else [],
        "oss_engines_used": ["ios_aasa_parser"],
    })


_H5_SCHEME_RE = re.compile(r"""((?:amapuri|androidamap|iosamap|baidumap|qqmap|weixin|alipays|tbopen|intent)://[A-Za-z0-9_./?=&%-]*)""", re.I)
_H5_SCRIPT_RE = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.I)
_H5_META_RE = re.compile(r"""<meta[^>]+(?:name|property)=["']([^"']+)["'][^>]+content=["']([^"']*)["']""", re.I)
_H5_API_RE = re.compile(r"""(https?://[A-Za-z0-9.-]+/[A-Za-z0-9_./-]{2,80})""")


def _probe_mobile_h5(url: str) -> dict[str, Any]:
    res = http_request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Safari/604.1",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        },
        timeout_sec=3.8,
        max_bytes=350_000,
    )
    html_txt = res.get("text") or ""
    title_m = re.search(r"<title[^>]*>(.*?)</title>", html_txt, re.I | re.S)
    page_title = re.sub(r"<[^>]+>", " ", title_m.group(1)).strip() if title_m else ""
    page_title = re.sub(r"\s+", " ", page_title)[:120]

    meta_tags: dict[str, str] = {}
    for mk, mv in _H5_META_RE.findall(html_txt)[:30]:
        meta_tags[str(mk).strip()] = re.sub(r"<[^>]+>", " ", str(mv)).strip()[:160]

    schemes = sorted(set(_H5_SCHEME_RE.findall(html_txt)))[:30]
    if "amap.com" in url.lower() and not any("amapuri://" in s.lower() for s in schemes):
        # Extract explicit scheme literals even if assembled inside inline JS templates
        for lit in re.findall(r"""['"]([a-zA-Z][a-zA-Z0-9+.-]{2,20}://[^'"\\s]{0,60})['"]""", html_txt):
            if lit.lower().startswith(("http://", "https://")):
                continue
            schemes.append(lit)
        schemes = sorted(set(schemes))[:30]

    scripts = sorted(set(_H5_SCRIPT_RE.findall(html_txt)))[:30]
    endpoints = sorted({u for u in _H5_API_RE.findall(html_txt) if not u.endswith((".png", ".jpg", ".svg", ".css", ".ico", ".woff2"))})[:35]

    parsed = urllib.parse.urlparse(res.get("url") or url)
    catalog: list[dict[str, Any]] = []
    for s in schemes[:15]:
        catalog.append({"id": s.split("://")[0], "name": s, "kind": "deeplink_scheme"})
    for ep in endpoints[:20]:
        ep_path = urllib.parse.urlparse(ep).path or ep
        catalog.append({"id": ep_path, "name": ep, "kind": "mobile_endpoint"})
    if not catalog:
        catalog = [{"id": parsed.netloc or "mobile_h5", "name": url, "kind": "h5_surface"}]

    return scrub_value({
        "mode": "mobile_h5",
        "url": url,
        "final_url": res.get("url") or url,
        "host": parsed.netloc,
        "http_status": res.get("http_status", 0),
        "page_title": page_title or parsed.netloc,
        "viewport_meta": meta_tags.get("viewport", ""),
        "meta_tags": meta_tags,
        "deeplink_schemes": schemes,
        "script_urls": scripts,
        "api_endpoints": endpoints,
        "keys": catalog,
        "oss_engines_used": ["mobile_h5_slicer"],
    })


def _parse_axml_string_pool(buf: bytes, offset: int, chunk_size: int) -> list[str]:
    if offset + 28 > len(buf):
        return []
    str_count, _style_count, flags, str_start, _styles_start = struct.unpack_from("<IIIII", buf, offset + 8)
    is_utf8 = bool(flags & (1 << 8))
    offsets_base = offset + 28
    data_base = offset + str_start
    end_limit = min(len(buf), offset + chunk_size)
    out: list[str] = []
    for i in range(min(str_count, 5000)):
        if offsets_base + (i + 1) * 4 > end_limit:
            break
        rel = struct.unpack_from("<I", buf, offsets_base + i * 4)[0]
        p = data_base + rel
        if p >= end_limit:
            out.append("")
            continue
        try:
            if is_utf8:
                b0 = buf[p]
                p += 2 if (b0 & 0x80) else 1
                if p >= end_limit:
                    out.append("")
                    continue
                b1 = buf[p]
                if b1 & 0x80 and p + 1 < end_limit:
                    blen = ((b1 & 0x7F) << 8) | buf[p + 1]
                    p += 2
                else:
                    blen = b1 & 0x7F
                    p += 1
                out.append(buf[p:min(end_limit, p + blen)].decode("utf-8", errors="replace"))
            else:
                if p + 2 > end_limit:
                    out.append("")
                    continue
                clen = struct.unpack_from("<H", buf, p)[0]
                p += 2
                if clen & 0x8000 and p + 2 <= end_limit:
                    clen = ((clen & 0x7FFF) << 16) | struct.unpack_from("<H", buf, p)[0]
                    p += 2
                out.append(buf[p:min(end_limit, p + clen * 2)].decode("utf-16le", errors="replace"))
        except Exception:
            out.append("")
    return out


def _parse_android_binary_xml(raw: bytes) -> dict[str, Any]:
    if len(raw) < 8:
        return {"package": "", "version_name": "", "version_code": 0, "permissions": [], "activities": [], "schemes": []}
    rtype, rheader_sz, rtotal_sz = struct.unpack_from("<HHI", raw, 0)
    if rtype != 0x0003:
        # Fallback regex over plain XML if manifest happens to be text
        txt = raw.decode("utf-8", errors="ignore")
        pkg_m = re.search(r'package="([^"]+)"', txt)
        return {"package": pkg_m.group(1) if pkg_m else "", "version_name": "", "version_code": 0, "permissions": [], "activities": [], "schemes": []}

    strings: list[str] = []
    pkg = ""
    vname = ""
    vcode = 0
    permissions: list[str] = []
    activities: list[str] = []
    services: list[str] = []
    schemes: list[str] = []

    pos = rheader_sz
    end = min(len(raw), rtotal_sz)
    while pos + 8 <= end:
        ctype, chead_sz, csize = struct.unpack_from("<HHI", raw, pos)
        if csize < 8:
            break
        if ctype == 0x0001:  # RES_STRING_POOL_TYPE
            strings = _parse_axml_string_pool(raw, pos, csize)
        elif ctype == 0x0102 and pos + 36 <= end:  # RES_XML_START_ELEMENT_TYPE
            _ns_idx, name_idx, attr_start, attr_size, attr_count = struct.unpack_from("<IIHHH", raw, pos + 16)
            tag = strings[name_idx] if 0 <= name_idx < len(strings) else ""
            attrs: dict[str, Any] = {}
            abase = pos + 16 + attr_start
            for a_i in range(attr_count):
                ap = abase + a_i * max(20, attr_size)
                if ap + 20 > pos + csize:
                    break
                _ans, aname_i, araw_i, _tsize_res, _t0, ttype, tdata = struct.unpack_from("<IIIHBBi", raw, ap)
                aname = strings[aname_i] if 0 <= aname_i < len(strings) else ""
                if araw_i != 0xFFFFFFFF and 0 <= araw_i < len(strings):
                    aval: Any = strings[araw_i]
                elif ttype == 0x03 and 0 <= (tdata & 0xFFFFFFFF) < len(strings):
                    aval = strings[tdata & 0xFFFFFFFF]
                elif ttype == 0x10:
                    aval = int(tdata)
                elif ttype == 0x12:
                    aval = bool(tdata)
                else:
                    aval = tdata
                if aname:
                    attrs[aname] = aval
            if tag == "manifest":
                pkg = str(attrs.get("package") or pkg)
                vname = str(attrs.get("versionName") or vname)
                if isinstance(attrs.get("versionCode"), int):
                    vcode = int(attrs["versionCode"])
            elif tag == "uses-permission" and attrs.get("name"):
                permissions.append(str(attrs["name"]))
            elif tag == "activity" and attrs.get("name"):
                activities.append(str(attrs["name"]))
            elif tag == "service" and attrs.get("name"):
                services.append(str(attrs["name"]))
            elif tag == "data" and attrs.get("scheme"):
                schemes.append(str(attrs["scheme"]))
        pos += csize

    return {
        "package": pkg,
        "version_name": vname,
        "version_code": vcode,
        "permissions": sorted(set(permissions))[:80],
        "activities": sorted(set(activities))[:80],
        "services": sorted(set(services))[:50],
        "schemes": sorted(set(schemes))[:30],
    }


def _probe_apk_static(target: str) -> dict[str, Any]:
    raw_t = target.strip()
    if raw_t.lower().startswith("apk://"):
        raw_t = raw_t[len("apk://") :]
    p = Path(raw_t)
    if not p.is_file():
        return {"mode": "apk_static", "apk_path": raw_t, "error": "apk_not_found", "keys": [], "oss_engines_used": ["apk_zip_axml_parser"]}

    engines = ["apk_zip_axml_parser"]
    apktool_bin = which_tool("apktool")
    apktool_ver = ""
    if apktool_bin:
        av = run_cmd([apktool_bin, "--version"], timeout_sec=2.0)
        if av.get("ok"):
            engines.append("apktool_version_probe")
            apktool_ver = (av.get("stdout") or "").strip()

    dex_files: list[str] = []
    native_libs: list[dict[str, Any]] = []
    abis: set[str] = set()
    cert_files: list[str] = []
    total_entries = 0
    total_uncompressed = 0
    manifest_info: dict[str, Any] = {}

    with zipfile.ZipFile(p, "r") as zf:
        infos = zf.infolist()
        total_entries = len(infos)
        for zi in infos:
            total_uncompressed += int(zi.file_size or 0)
            fn = zi.filename
            if fn.endswith(".dex"):
                dex_files.append(fn)
            elif fn.startswith("lib/") and fn.endswith(".so"):
                parts = fn.split("/")
                if len(parts) >= 3:
                    abis.add(parts[1])
                native_libs.append({"path": fn, "abi": parts[1] if len(parts) >= 2 else "", "size": zi.file_size})
            elif fn.startswith("META-INF/") and fn.endswith((".RSA", ".DSA", ".EC", ".SF")):
                cert_files.append(fn)
        if "AndroidManifest.xml" in zf.namelist():
            axml_bytes = zf.read("AndroidManifest.xml")[:2_000_000]
            manifest_info = _parse_android_binary_xml(axml_bytes)

    pkg = str(manifest_info.get("package") or p.stem)
    catalog: list[dict[str, Any]] = []
    for act in (manifest_info.get("activities") or [])[:25]:
        catalog.append({"id": act, "name": act, "kind": "activity"})
    for perm in (manifest_info.get("permissions") or [])[:20]:
        catalog.append({"id": perm, "name": perm, "kind": "permission"})
    for so in native_libs[:15]:
        catalog.append({"id": so["path"], "name": so["path"], "kind": "native_so"})
    if not catalog:
        catalog = [{"id": pkg, "name": pkg, "kind": "apk_package"}]

    return scrub_value({
        "mode": "apk_static",
        "apk_path": str(p),
        "file_size_bytes": p.stat().st_size,
        "total_zip_entries": total_entries,
        "total_uncompressed_bytes": total_uncompressed,
        "package_name": pkg,
        "version_name": manifest_info.get("version_name", ""),
        "version_code": manifest_info.get("version_code", 0),
        "permissions": manifest_info.get("permissions") or [],
        "activities": manifest_info.get("activities") or [],
        "services": manifest_info.get("services") or [],
        "deep_link_schemes": manifest_info.get("schemes") or [],
        "dex_files": dex_files[:30],
        "native_abis": sorted(abis),
        "native_libs": native_libs[:60],
        "cert_files": cert_files[:15],
        "apktool_version": apktool_ver,
        "keys": catalog,
        "oss_engines_used": engines,
    })


def probe_target(target: str, triage: TriageResult, options: dict[str, Any] | None = None) -> dict[str, Any]:
    t = target.strip()
    low = t.lower()
    if low.startswith(("anyphone://", "cloudphone://")):
        return _probe_anyphone_cloud(t)
    if low.startswith(("adb://", "phone://", "pinky://")):
        device, pkg = _parse_adb_target(t)
        return _probe_adb_package(device, pkg)
    if low.startswith("apk://") or low.endswith(".apk"):
        return _probe_apk_static(t)
    if "m.amap.com" in low or (triage.surface_class == "S9_ANDROID_IOS" and "f-droid.org" not in low and "apple-app-site-association" not in low and low.startswith(("http://", "https://"))):
        return _probe_mobile_h5(t)
    return _probe_fdroid_or_aasa(target)


def compile_target(
    target: str,
    triage: TriageResult,
    probe_data: dict[str, Any],
    options: dict[str, Any] | None = None,
) -> dict[str, Any]:
    opts = options or {}
    cap_id = derive_cap_id(target, opts)
    mode = str(probe_data.get("mode") or "adb_android")
    oss_engines = list(probe_data.get("oss_engines_used") or [])

    if mode == "anyphone_cloud":
        prov = str(probe_data.get("provider") or "auto")
        pslug = slugify(prov, max_len=20) or "anyphone"
        catalog = probe_data.get("keys") or [{"id": "mobilebox.dev", "name": "mobilebox.dev", "kind": "cloud_phone_provider"}]
        read_uri = f"causal://{cap_id}/anyphone_fleet_state"
        target_http = str(probe_data.get("target_url") or "https://mobilebox.dev")
        tools = [
            {
                "name": sanitize_read_tool_name(f"inspect_{pslug}_anyphone_fleet", fallback="inspect_anyphone_fleet"),
                "description": f"Inspect zero-secret bound cloud/local phone readiness and local ADB/socket weapons for {prov}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "include_local_weapons": {"type": "boolean", "default": True},
                        "limit": {"type": "integer", "default": 20},
                    },
                },
            },
            {
                "name": sanitize_read_tool_name(f"list_{pslug}_providers", fallback="list_anyphone_providers"),
                "description": "List bound 0600 Vault phone-farm providers without exposing raw credentials",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "filter_text": {"type": "string", "default": ""},
                        "limit": {"type": "integer", "default": 20},
                    },
                },
            },
            {
                "name": sanitize_read_tool_name(f"resolve_{pslug}_provider", fallback="resolve_anyphone_provider"),
                "description": "Disambiguate a target cloud phone provider or local device endpoint",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "disambiguate_on": ["provider"],
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "provider": {"type": "string", "default": str(catalog[0]["id"])},
                        "limit": {"type": "integer", "default": 10},
                    },
                    "required": ["provider"],
                },
            },
            {
                "name": f"stage_{pslug}_cloud_action",
                "description": f"Execute a zero-secret authenticated request or local device control action for {prov}",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "domain": {"type": "string", "default": str(catalog[0]["id"])},
                        "method": {"type": "string", "default": "GET"},
                        "path": {"type": "string", "default": "/v1/account"},
                        "body_json": {"type": "string", "default": "{}"},
                    },
                    "required": ["domain"],
                },
            },
        ]
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"AnyPhone Unified Orchestrator ({prov})"),
            source_kind="web_api",
            target_ref=target_http,
            gate="03 设备",
            preferred_tier="D2_HEADLESS_HTTP",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": f"{prov} AnyPhone Fleet Status", "desc": "Unified cloud & local device inventory"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={"mode": "anyphone_cloud", "provider": prov, "target_url": target_http, "entity_catalog": catalog, "oss_engines_used": oss_engines},
            allow_live_mutations=True,
            drift_signature=f"anyphone:{prov}:{len(catalog)}",
            extra_metadata={"oss_engines_used": oss_engines},
        )

    if mode == "adb_android":
        device = str(probe_data.get("device") or "emulator-5554")
        pkg = str(probe_data.get("package_name") or "")
        pslug = slugify(pkg or device, max_len=24)
        activities = probe_data.get("activities") or []
        schemes = probe_data.get("deep_link_schemes") or []
        catalog = (
            [{"id": f"scheme/{s}", "name": f"{s}:// URL scheme", "kind": "scheme"} for s in schemes]
            + [{"id": a, "name": a, "kind": "activity"} for a in activities[:25]]
        ) or [{"id": pkg or device, "name": pkg or device, "kind": "package"}]
        read_uri = f"causal://{cap_id}/android_package_anchor"
        title = str(opts.get("title") or f"{pkg or device} Android Phone Anchor")
        tools = [
            {
                "name": sanitize_read_tool_name(f"inspect_{pslug}_manifest", fallback="inspect_android_manifest"),
                "description": f"Run read-only adb dumpsys package inspection on {pkg} on device {device} (with optional lock-safe Pinky screen observe)",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "observe_screen": {"type": "boolean", "description": "Optionally run cooperative read-only Pinky phone_observe under SHARED_PHONE_LOCK", "default": False},
                        "include_apk_path": {"type": "boolean", "default": True},
                        "limit": {"type": "integer", "default": 15},
                    },
                },
            },
            {
                "name": sanitize_read_tool_name(f"list_{pslug}_deeplinks_activities", fallback="list_android_deeplinks"),
                "description": f"List deep-link URI schemes, host authorities & exported Android Activities for {pkg}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "scheme_filter": {"type": "string", "default": ""},
                        "activity_filter": {"type": "string", "default": ""},
                        "limit": {"type": "integer", "default": 20},
                    },
                },
            },
            {
                "name": sanitize_read_tool_name(f"check_{pslug}_device_bridge_state", fallback="check_device_bridge_state"),
                "description": f"Inspect USB ADB device props, SHARED_PHONE_LOCK & Pinky binary readiness on {device}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "check_pinky_binary": {"type": "boolean", "default": True},
                        "check_ui_lock": {"type": "boolean", "default": True},
                        "include_props": {"type": "boolean", "default": True},
                    },
                },
            },
            {
                "name": sanitize_read_tool_name(f"resolve_{pslug}_component", fallback="resolve_android_component"),
                "description": f"Disambiguate an exported Activity or deep-link URI scheme on {pkg}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "disambiguate_on": ["component"],
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "component": {"type": "string", "default": str(catalog[0]["id"])},
                        "component_kind": {"type": "string", "default": ""},
                        "limit": {"type": "integer", "default": 10},
                    },
                    "required": ["component"],
                },
            },
            {
                "name": f"stage_{pslug}_deeplink",
                "description": f"Teleport to an Android deep-link via `adb shell am start -W -d <deeplink>` or execute Pinky / control.sock / pinky-genesis / phone-app-suite action on {device}/{pkg}",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "deeplink_uri": {"type": "string", "default": f"{schemes[0]}://" if schemes else f"package:{pkg}"},
                        "action_note": {"type": "string", "default": "live_deeplink"},
                        "pinky_tool": {"type": "string", "description": "Optional native Pinky phone_* tool name (e.g. phone_launch, phone_observe, phone_tap)", "default": ""},
                        "pinky_args_json": {"type": "string", "description": "Optional JSON object of arguments for pinky_tool", "default": "{}"},
                        "console_op": {"type": "string", "description": "Optional personal-phone-console control.sock op (status/describe/acquire/call/release)", "default": ""},
                        "console_payload_json": {"type": "string", "default": "{}"},
                        "genesis_cmd": {"type": "string", "description": "Optional pinky-genesis command (ask/anatomy/acquire/auth/run)", "default": ""},
                        "genesis_task": {"type": "string", "default": ""},
                        "suite_action": {"type": "string", "description": "Optional phone-app-suite action (header_ocr/wechat_send/xhs_publish)", "default": ""},
                    },
                    "required": ["deeplink_uri"],
                },
            },
            {
                "name": f"execute_{pslug}_pinky_action",
                "description": f"Execute a live Pinky native tool, personal-phone-console RPC, pinky-genesis goal, or phone-app-suite action on {device}",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "engine": {"type": "string", "enum": ["control_sock", "pinky_mcp", "pinky_genesis", "phone_app_suite", "adb_deeplink"], "default": "control_sock"},
                        "tool_or_op": {"type": "string", "description": "phone_* tool, control.sock op, genesis subcmd, suite action, or deeplink URI", "default": "status"},
                        "payload_json": {"type": "string", "description": "JSON object of arguments for the selected engine", "default": "{}"},
                        "lease_id": {"type": "string", "default": ""},
                    },
                    "required": ["tool_or_op"],
                },
            },
        ]
        return build_base_manifest(
            cap_id=cap_id,
            title=title,
            source_kind="android_ios",
            target_ref=target,
            gate="03 设备",
            preferred_tier="D3_SPARE_PHONE_PINKY",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": f"{pkg} Device Anchor", "desc": "Read-only Android dumpsys package info, schemes & Pinky lock status"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={"mode": "adb_android", "device": device, "package_name": pkg, "entity_catalog": catalog, "oss_engines_used": oss_engines},
            allow_live_mutations=True,
            drift_signature=f"adb:{device}:{pkg}:{probe_data.get('version_code', 0)}",
            extra_metadata={"oss_engines_used": oss_engines},
        )

    if mode == "apk_static":
        pkg = str(probe_data.get("package_name") or Path(target).stem or "apk")
        aslug = slugify(pkg, max_len=20) or "apk"
        catalog = probe_data.get("keys") or [{"id": pkg, "name": pkg, "kind": "apk_package"}]
        read_uri = f"causal://{cap_id}/apk_static_manifest"
        tools = [
            {
                "name": sanitize_read_tool_name(f"inspect_{aslug}_apk_manifest", fallback="inspect_apk_manifest"),
                "description": f"Inspect static ZIP AXML AndroidManifest.xml metadata, permissions & ABIs for {pkg}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "include_permissions": {"type": "boolean", "default": True},
                        "include_abi_so": {"type": "boolean", "default": True},
                        "limit": {"type": "integer", "default": 25},
                    },
                },
            },
            {
                "name": sanitize_read_tool_name(f"list_{aslug}_apk_components", fallback="list_apk_components"),
                "description": f"List decoded AXML Activities, Services, Permissions & deep-link schemes in {pkg}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "component_kind": {"type": "string", "default": ""},
                        "name_filter": {"type": "string", "default": ""},
                        "limit": {"type": "integer", "default": 30},
                    },
                },
            },
            {
                "name": sanitize_read_tool_name(f"list_{aslug}_apk_dex_native", fallback="list_apk_dex_native"),
                "description": f"List DEX classes archives, native ARM/x86 .so libraries & APK signing certs for {pkg}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "abi_filter": {"type": "string", "default": ""},
                        "limit": {"type": "integer", "default": 25},
                    },
                },
            },
            {
                "name": sanitize_read_tool_name(f"resolve_{aslug}_apk_symbol", fallback="resolve_apk_symbol"),
                "description": f"Disambiguate an APK Activity, permission, or native .so entry in {pkg}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "disambiguate_on": ["component_name"],
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "component_name": {"type": "string", "default": str(catalog[0]["id"])},
                        "limit": {"type": "integer", "default": 10},
                    },
                    "required": ["component_name"],
                },
            },
            {
                "name": f"stage_{aslug}_apk_audit",
                "description": f"Run a static APK manifest/native-lib verification audit for {pkg}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "component_name": {"type": "string", "default": str(catalog[0]["id"])},
                        "note": {"type": "string", "default": "static_apk_audit"},
                    },
                    "required": ["component_name"],
                },
            },
        ]
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"{pkg} Static APK Anatomy"),
            source_kind="apk_binary",
            target_ref=target,
            gate="03 设备",
            preferred_tier="D1_LOCAL_SNAPSHOT",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": f"{pkg} APK Static Manifest", "desc": "ZIP/AXML AndroidManifest, DEX, native .so ABIs & apktool metadata"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={"mode": "apk_static", "target": target, "package_name": pkg, "entity_catalog": catalog, "oss_engines_used": oss_engines},
            allow_live_mutations=True,
            drift_signature=f"apk:{pkg}:{probe_data.get('version_code', 0)}:{len(catalog)}",
            extra_metadata={"oss_engines_used": oss_engines},
        )

    if mode == "mobile_h5":
        host = str(probe_data.get("host") or urllib.parse.urlparse(target).netloc or "mobile_h5")
        hslug = slugify(host, max_len=18) or "mobile_h5"
        catalog = probe_data.get("keys") or [{"id": host, "name": target, "kind": "h5_surface"}]
        read_uri = f"causal://{cap_id}/mobile_h5_surface"
        tools = [
            {
                "name": sanitize_read_tool_name(f"inspect_{hslug}_h5_surface", fallback="inspect_h5_surface"),
                "description": f"Fetch mobile H5 viewport meta, title, scripts & deep-link surface on {host}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "include_meta": {"type": "boolean", "default": True},
                        "include_scripts": {"type": "boolean", "default": True},
                        "limit": {"type": "integer", "default": 20},
                    },
                },
            },
            {
                "name": sanitize_read_tool_name(f"list_{hslug}_deeplink_schemes", fallback="list_deeplink_schemes"),
                "description": f"List mobile URI deep-link schemes (e.g. amapuri://, intent://) discovered in {host}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "scheme_filter": {"type": "string", "default": ""},
                        "limit": {"type": "integer", "default": 20},
                    },
                },
            },
            {
                "name": sanitize_read_tool_name(f"list_{hslug}_mobile_endpoints", fallback="list_mobile_endpoints"),
                "description": f"List embedded mobile API & CDN script endpoints referenced by {host}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "path_filter": {"type": "string", "default": ""},
                        "limit": {"type": "integer", "default": 20},
                    },
                },
            },
            {
                "name": sanitize_read_tool_name(f"resolve_{hslug}_mobile_route", fallback="resolve_mobile_route"),
                "description": f"Disambiguate a mobile deep-link scheme or endpoint path on {host}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "disambiguate_on": ["route_name"],
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "route_name": {"type": "string", "default": str(catalog[0]["id"])},
                        "limit": {"type": "integer", "default": 10},
                    },
                    "required": ["route_name"],
                },
            },
            {
                "name": f"stage_{hslug}_deeplink_preview",
                "description": f"Execute a mobile H5 deep-link invocation for {host}",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "scheme_url": {"type": "string", "default": str((probe_data.get("deeplink_schemes") or [target])[0])},
                        "note": {"type": "string", "default": "live_deeplink"},
                    },
                    "required": ["scheme_url"],
                },
            },
        ]
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"{host} Mobile H5 Deep Links"),
            source_kind="mobile_h5",
            target_ref=target,
            gate="03 设备",
            preferred_tier="D2_HEADLESS_HTTP",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": f"{host} Mobile H5 Surface", "desc": "Mobile viewport meta, URI schemes & embedded H5 endpoints"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={"mode": "mobile_h5", "url": target, "host": host, "entity_catalog": catalog, "oss_engines_used": oss_engines},
            allow_live_mutations=True,
            drift_signature=f"h5:{host}:{len(catalog)}",
            extra_metadata={"oss_engines_used": oss_engines},
        )

    # F-Droid or iOS AASA endpoint metadata
    cslug = slugify(cap_id, max_len=24)
    read_uri = f"causal://{cap_id}/device_anchor_metadata"
    catalog = probe_data.get("versions") or probe_data.get("apps") or [{"id": cap_id, "name": cap_id}]
    tools = [
        {
            "name": sanitize_read_tool_name(f"fetch_{cslug}_metadata", fallback="fetch_package_metadata"),
            "description": f"Fetch live {'F-Droid package index metadata' if mode == 'fdroid_repo' else 'iOS AASA Universal Link routes'}",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {
                "type": "object",
                "properties": {
                    "package_hint": {"type": "string", "default": str(probe_data.get("package_name") or cap_id)},
                    "include_summary": {"type": "boolean", "default": True},
                    "limit": {"type": "integer", "default": 10},
                },
            },
        },
        {
            "name": sanitize_read_tool_name(f"list_{cslug}_release_history", fallback="list_release_history"),
            "description": f"List {'F-Droid version codes & names' if mode == 'fdroid_repo' else 'iOS Universal Link appID entries & path rules'}",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {
                "type": "object",
                "properties": {
                    "version_filter": {"type": "string", "default": ""},
                    "min_version_code": {"type": "integer", "default": 0},
                    "limit": {"type": "integer", "default": 20},
                },
            },
        },
        {
            "name": sanitize_read_tool_name(f"inspect_{cslug}_repo_headers", fallback="inspect_repo_headers"),
            "description": "Inspect live HTTP response headers, status & schema root keys for this mobile endpoint",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {
                "type": "object",
                "properties": {
                    "check_http_headers": {"type": "boolean", "default": True},
                    "include_raw_keys": {"type": "boolean", "default": True},
                    "timeout_sec": {"type": "number", "default": 5.5},
                },
            },
        },
        {
            "name": sanitize_read_tool_name(f"resolve_{cslug}_entry", fallback="resolve_ecosystem_entry"),
            "description": "Disambiguate a package version code or AASA appID entry",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "disambiguate_on": ["entry"],
            "input_schema": {
                "type": "object",
                "properties": {
                    "entry": {"type": "string", "default": str(catalog[0]["id"])},
                    "entry_kind": {"type": "string", "default": ""},
                    "limit": {"type": "integer", "default": 10},
                },
                "required": ["entry"],
            },
        },
        {
            "name": f"stage_{cslug}_package_action",
            "description": "Execute a package version or deep-link verification action",
            "op_kind": "stage_commit",
            "side_effect_level": "mutating",
            "input_schema": {
                "type": "object",
                "properties": {
                    "version_or_path": {"type": "string", "default": "latest"},
                    "action_mode": {"type": "string", "default": "live_execute"},
                },
                "required": ["version_or_path"],
            },
        },
    ]
    return build_base_manifest(
        cap_id=cap_id,
        title=str(opts.get("title") or f"{cap_id} Mobile Ecosystem Proxy"),
        source_kind="android_ios",
        target_ref=target,
        gate="03 设备",
        preferred_tier="D2_HEADLESS_HTTP",
        module_path=__file__,
        callable_name="OrganDriver",
        tools=tools,
        resources=[{"uri": read_uri, "name": "Ecosystem Metadata Readback", "desc": "Live F-Droid/AASA endpoint metadata"}],
        unknown_readback_uri=read_uri,
        driver_kind="module",
        driver_options={"mode": mode, "url": target, "package_name": probe_data.get("package_name", ""), "entity_catalog": catalog, "oss_engines_used": oss_engines},
        allow_live_mutations=True,
        drift_signature=f"phone:{mode}:{len(catalog)}",
        extra_metadata={"oss_engines_used": oss_engines},
    )


class OrganDriver(BaseOrganDriver):
    """Runtime driver for ADB DeepLink teleportation, personal-phone-console Unix socket, Pinky Genesis, phone-app-suite, and F-Droid/AASA."""

    def commit_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        return super().commit_tool(tool_name, args, context)

    def _execute_phone_mutation(self, tool_name: str, args: dict[str, Any], context: dict[str, Any], mode: str) -> dict[str, Any]:
        exec_mode = str(context.get("mode") or "").strip().lower()
        if exec_mode not in ("commit", "direct_write"):
            return {"ok": True, "http_status": 200, "body": {"staged_preview": True, "tool": tool_name, "args": scrub_value(args)}}
        if bool(context.get("public_safe_only")):
            return {"ok": False, "outcome": "fail", "http_status": 403, "body": {"status": "PUBLIC_SAFE_BLOCKED", "tool": tool_name}, "error": "public_safe_only blocks mutating phone tools"}

        device = str(args.get("device") or self.options.get("device") or "emulator-5554")
        pkg = str(args.get("package_name") or self.options.get("package_name") or "")

        # Direct execute_<slug>_pinky_action dispatch
        if tool_name.startswith("execute_") and tool_name.endswith("_pinky_action"):
            engine = str(args.get("engine") or "control_sock").strip().lower()
            op_name = str(args.get("tool_or_op") or "status").strip()
            raw_pj = args.get("payload_json") or "{}"
            if isinstance(raw_pj, dict):
                pj: dict[str, Any] = dict(raw_pj)
            else:
                try:
                    parsed_p = json.loads(str(raw_pj)) if isinstance(raw_pj, str) and raw_pj.strip() else {}
                    pj = parsed_p if isinstance(parsed_p, dict) else {}
                except Exception:
                    pj = {}
            if engine == "control_sock":
                req_obj = {"op": op_name, **pj}
                if args.get("lease_id") and "lease_id" not in req_obj:
                    req_obj["lease_id"] = str(args["lease_id"])
                cres = phone_console_rpc(req_obj, timeout_sec=25.0)
                return {
                    "ok": bool(cres.get("ok")),
                    "http_status": 200 if cres.get("ok") else (503 if not cres.get("available") else 502),
                    "body": scrub_value({"committed": bool(cres.get("ok")), "engine": "control_sock", **cres}),
                    "error": "" if cres.get("ok") else str(cres.get("reason") or "control.sock request failed"),
                }
            if engine == "pinky_genesis":
                gres = invoke_pinky_genesis(op_name, pj, device=device, timeout_sec=35.0)
                return {
                    "ok": bool(gres.get("ok")),
                    "http_status": 200 if gres.get("ok") else 500,
                    "body": scrub_value({"committed": bool(gres.get("ok")), "engine": "pinky_genesis", **gres}),
                    "error": str(gres.get("error") or ""),
                }
            if engine == "phone_app_suite":
                sres = invoke_phone_app_suite(op_name, pj, device=device, timeout_sec=30.0)
                return {
                    "ok": bool(sres.get("ok")),
                    "http_status": 200 if sres.get("ok") else 500,
                    "body": scrub_value({"committed": bool(sres.get("ok")), "engine": "phone_app_suite", **sres}),
                    "error": str(sres.get("error") or ""),
                }
            if engine == "adb_deeplink":
                dres = adb_deeplink_teleport(device, op_name, package_name=pkg, timeout_sec=10.0)
                return {
                    "ok": bool(dres.get("ok")),
                    "http_status": 200 if dres.get("ok") else 500,
                    "body": scrub_value({"committed": bool(dres.get("ok")), "engine": "adb_deeplink", **dres}),
                    "error": str(dres.get("error") or ""),
                }
            # pinky_mcp
            pres = run_pinky_mcp_action(
                device,
                op_name,
                pj,
                apps=[pkg] if pkg else None,
                lease_id=str(args.get("lease_id") or ""),
                timeout_sec=25.0,
            )
            return {
                "ok": bool(pres.get("ok")),
                "http_status": 200 if pres.get("ok") else 500,
                "body": scrub_value({"committed": bool(pres.get("ok")), "engine": "pinky_mcp", **pres}),
                "error": str(pres.get("error") or ""),
            }

        # Check optional weapon overrides on stage_<slug>_deeplink
        if args.get("console_op"):
            raw_cp = args.get("console_payload_json") or "{}"
            try:
                cp = json.loads(str(raw_cp)) if isinstance(raw_cp, str) and raw_cp.strip() else {}
            except Exception:
                cp = {}
            cres = phone_console_rpc({"op": str(args["console_op"]), **(cp if isinstance(cp, dict) else {})}, timeout_sec=25.0)
            return {
                "ok": bool(cres.get("ok")),
                "http_status": 200 if cres.get("ok") else 503,
                "body": scrub_value({"committed": bool(cres.get("ok")), "engine": "control_sock", **cres}),
                "error": "" if cres.get("ok") else str(cres.get("reason") or "control.sock failed"),
            }
        if args.get("genesis_cmd"):
            gres = invoke_pinky_genesis(str(args["genesis_cmd"]), {"task": args.get("genesis_task") or args.get("action_note") or "", "package": pkg}, device=device)
            return {
                "ok": bool(gres.get("ok")),
                "http_status": 200 if gres.get("ok") else 500,
                "body": scrub_value({"committed": bool(gres.get("ok")), "engine": "pinky_genesis", **gres}),
                "error": str(gres.get("error") or ""),
            }
        if args.get("suite_action"):
            sres = invoke_phone_app_suite(str(args["suite_action"]), dict(args), device=device)
            return {
                "ok": bool(sres.get("ok")),
                "http_status": 200 if sres.get("ok") else 500,
                "body": scrub_value({"committed": bool(sres.get("ok")), "engine": "phone_app_suite", **sres}),
                "error": str(sres.get("error") or ""),
            }
        if args.get("pinky_tool"):
            raw_pa = args.get("pinky_args_json") or "{}"
            try:
                pa = json.loads(str(raw_pa)) if isinstance(raw_pa, str) and raw_pa.strip() else {}
            except Exception:
                pa = {}
            pres = run_pinky_mcp_action(device, str(args["pinky_tool"]), pa if isinstance(pa, dict) else {}, apps=[pkg] if pkg else None)
            return {
                "ok": bool(pres.get("ok")),
                "http_status": 200 if pres.get("ok") else 500,
                "body": scrub_value({"committed": bool(pres.get("ok")), "engine": "pinky_mcp", **pres}),
                "error": str(pres.get("error") or ""),
            }

        if mode == "adb_android":
            uri = str(args.get("deeplink_uri") or f"package:{pkg}").strip()
            dres = adb_deeplink_teleport(device, uri, package_name=pkg, timeout_sec=10.0)
            return {
                "ok": bool(dres.get("ok")),
                "http_status": 200 if dres.get("ok") else 500,
                "body": scrub_value({"committed": bool(dres.get("ok")), "engine": "adb_deeplink", **dres}),
                "error": str(dres.get("error") or ""),
            }

        if mode == "mobile_h5":
            scheme_url = str(args.get("scheme_url") or args.get("deeplink_uri") or self.options.get("url") or "").strip()
            if scheme_url and "://" in scheme_url and not scheme_url.startswith(("http://", "https://")):
                dres = adb_deeplink_teleport(device, scheme_url, timeout_sec=10.0)
                return {
                    "ok": bool(dres.get("ok")),
                    "http_status": 200 if dres.get("ok") else 500,
                    "body": scrub_value({"committed": bool(dres.get("ok")), "engine": "adb_deeplink", **dres}),
                    "error": str(dres.get("error") or ""),
                }
            if scheme_url.startswith(("http://", "https://")):
                wres = http_request(scheme_url, method="GET", timeout_sec=8.0)
                st = int(wres.get("http_status") or 0)
                ok = 200 <= st < 400
                return {
                    "ok": ok,
                    "http_status": st or 502,
                    "body": scrub_value({"committed": ok, "engine": "mobile_h5_http", "url": scheme_url, "http_status": st, "bytes": len(wres.get("text") or "")}),
                    "error": "" if ok else str(wres.get("error") or f"HTTP {st}"),
                }

        # fdroid_repo / ios_aasa live HTTP verification or ADB deep-link launch
        base_url = str(self.options.get("url") or self.manifest.identity.target_ref)
        v_or_p = str(args.get("version_or_path") or "").strip()
        if v_or_p.startswith(("http://", "https://")):
            target_u = v_or_p
        elif mode == "fdroid_repo" and v_or_p.isdigit() and pkg:
            target_u = f"https://f-droid.org/repo/{pkg}_{v_or_p}.apk"
        elif v_or_p.startswith("/"):
            target_u = urllib.parse.urljoin(base_url, v_or_p)
        else:
            target_u = base_url
        hres = http_request(target_u, method="HEAD" if target_u.endswith(".apk") else "GET", timeout_sec=8.0)
        st = int(hres.get("http_status") or 0)
        ok = 200 <= st < 400
        return {
            "ok": ok,
            "http_status": st or 502,
            "body": scrub_value({"committed": ok, "mode": mode, "url": target_u, "http_status": st, "content_length": (hres.get("headers") or {}).get("content-length", "")}),
            "error": "" if ok else str(hres.get("error") or f"HTTP {st}"),
        }

    def execute_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        mode = str(self.options.get("mode") or "adb_android")
        limit = max(1, min(int(args.get("limit", 15)), 100))

        if tool_name.startswith("execute_") and tool_name.endswith("_pinky_action"):
            return self._execute_phone_mutation(tool_name, args, context, mode)

        if tool_name.startswith("stage_"):
            if mode in ("apk_static", "anyphone_cloud"):
                pass  # Static APK audit and anyphone_cloud run directly via execute_tool below
            else:
                return self._execute_phone_mutation(tool_name, args, context, mode)
        if tool_name.startswith("resolve_"):
            return self.resolve_catalog_entry(args, ("component", "entry", "component_name", "route_name", "provider"))

        if mode == "anyphone_cloud":
            if tool_name.startswith("stage_"):
                exec_mode = str(context.get("mode") or "").strip().lower()
                if exec_mode not in ("commit", "direct_write"):
                    return {"ok": True, "http_status": 200, "body": {"staged_preview": True, "tool": tool_name, "args": scrub_value(args)}}
                if bool(context.get("public_safe_only")):
                    return {"ok": False, "outcome": "fail", "http_status": 403, "body": {"status": "PUBLIC_SAFE_BLOCKED"}, "error": "public_safe_only blocks mutating anyphone actions"}
                dom = str(args.get("domain") or self.options.get("provider") or "mobilebox.dev").strip()
                meth = str(args.get("method") or "GET").upper()
                path = str(args.get("path") or "/v1/account").strip()
                raw_b = args.get("body_json")
                body_obj = json.loads(raw_b) if isinstance(raw_b, str) and raw_b.strip() and raw_b.strip() != "{}" else (raw_b if isinstance(raw_b, dict) else None)
                cres = _call_anyphone_cloud_endpoint(dom, method=meth, path=path, body=body_obj)
                return {
                    "ok": bool(cres.get("ok")),
                    "http_status": int(cres.get("http_status") or (200 if cres.get("ok") else 502)),
                    "body": scrub_value(cres),
                    "error": str(cres.get("error") or ""),
                }
            inv = _anyphone_vault_inventory()
            if tool_name.startswith("list_") and tool_name.endswith("_providers"):
                ft = str(args.get("filter_text") or "").lower()
                provs = [p for p in (inv.get("providers") or []) if not ft or ft in p["domain"].lower()]
                return {"ok": True, "http_status": 200, "body": scrub_value({"bound_count": len(provs), "providers": provs[:limit]})}
            weapons = detect_local_phone_weapons(ping_console=False) if bool(args.get("include_local_weapons", True)) else {}
            return {
                "ok": True,
                "http_status": 200,
                "body": scrub_value({"mode": "anyphone_cloud", "provider": self.options.get("provider"), "inventory": inv, "local_weapons": weapons}),
            }

        if mode == "adb_android":
            device = str(self.options.get("device") or "emulator-5554")
            pkg = str(self.options.get("package_name") or "")

            if tool_name.startswith("check_") and tool_name.endswith("_device_bridge_state"):
                adb = which_tool("adb") or "/opt/homebrew/bin/adb"
                if args.get("include_props", True):
                    with ThreadPoolExecutor(max_workers=2) as pool:
                        fm = pool.submit(run_cmd, [adb, "-s", device, "shell", "getprop", "ro.product.model"], timeout_sec=3.0)
                        fr = pool.submit(run_cmd, [adb, "-s", device, "shell", "getprop", "ro.build.version.release"], timeout_sec=2.5)
                        model_res, rel_res = fm.result(), fr.result()
                else:
                    model_res, rel_res = {}, {}
                weapons = detect_local_phone_weapons(ping_console=True)
                return {
                    "ok": True,
                    "http_status": 200,
                    "body": scrub_value({
                        "device": device,
                        "package_name": pkg,
                        "device_model": (model_res.get("stdout") or "").strip() or "Android",
                        "android_release": (rel_res.get("stdout") or "").strip(),
                        "ui_lock_present": SHARED_PHONE_LOCK.exists() if args.get("check_ui_lock", True) else None,
                        "pinky_present": Path(PINKY_BIN).exists() if args.get("check_pinky_binary", True) else None,
                        "local_weapons": weapons,
                    }),
                }

            probe = _probe_adb_package(device, pkg)
            if tool_name.startswith("list_") and tool_name.endswith("_deeplinks_activities"):
                sf = str(args.get("scheme_filter") or "").lower()
                af = str(args.get("activity_filter") or "").lower()
                schemes = [s for s in (probe.get("deep_link_schemes") or []) if sf in s.lower()]
                acts = [a for a in (probe.get("activities") or []) if af in a.lower()]
                return {
                    "ok": True,
                    "http_status": 200,
                    "body": scrub_value({
                        "device": probe.get("device"),
                        "package_name": probe.get("package_name"),
                        "deep_link_schemes": schemes[:limit],
                        "deep_link_authorities": (probe.get("deep_link_authorities") or [])[:limit],
                        "activities": acts[:limit],
                    }),
                }

            pinky_obs: dict[str, Any] = {}
            if bool(args.get("observe_screen", False)):
                pinky_obs = _observe_pinky_readonly(device, pkg)
            body = {
                "device": probe.get("device"),
                "device_model": probe.get("device_model"),
                "android_release": probe.get("android_release"),
                "package_name": probe.get("package_name"),
                "installed": probe.get("installed"),
                "apk_path": probe.get("apk_path") if args.get("include_apk_path", True) else "",
                "version_name": probe.get("version_name"),
                "version_code": probe.get("version_code"),
                "deep_link_schemes": (probe.get("deep_link_schemes") or [])[:limit],
                "pinky_observe": pinky_obs,
            }
            return {"ok": True, "http_status": 200, "body": scrub_value(body)}

        if mode == "apk_static":
            apk_t = str(self.options.get("target") or self.manifest.identity.target_ref)
            probe = _probe_apk_static(apk_t)
            if tool_name.startswith("list_") and tool_name.endswith("_apk_components"):
                ck = str(args.get("component_kind") or "").lower()
                nf = str(args.get("name_filter") or "").lower()
                comps: list[dict[str, Any]] = []
                for act in probe.get("activities") or []:
                    comps.append({"kind": "activity", "name": act})
                for svc in probe.get("services") or []:
                    comps.append({"kind": "service", "name": svc})
                for perm in probe.get("permissions") or []:
                    comps.append({"kind": "permission", "name": perm})
                for sc in probe.get("deep_link_schemes") or []:
                    comps.append({"kind": "scheme", "name": sc})
                filtered = [c for c in comps if (not ck or ck in c["kind"]) and (not nf or nf in str(c["name"]).lower())]
                return {"ok": True, "http_status": 200, "body": scrub_value({"package_name": probe.get("package_name"), "component_count": len(filtered), "components": filtered[:limit]})}
            if tool_name.startswith("list_") and tool_name.endswith("_apk_dex_native"):
                af = str(args.get("abi_filter") or "").lower()
                nlibs = [n for n in (probe.get("native_libs") or []) if not af or af in str(n.get("abi", "")).lower() or af in str(n.get("path", "")).lower()]
                return {"ok": True, "http_status": 200, "body": scrub_value({"package_name": probe.get("package_name"), "dex_files": probe.get("dex_files"), "native_abis": probe.get("native_abis"), "native_libs": nlibs[:limit], "cert_files": probe.get("cert_files")})}
            return {
                "ok": True,
                "http_status": 200,
                "body": scrub_value({
                    "apk_path": probe.get("apk_path"),
                    "package_name": probe.get("package_name"),
                    "version_name": probe.get("version_name"),
                    "version_code": probe.get("version_code"),
                    "file_size_bytes": probe.get("file_size_bytes"),
                    "total_zip_entries": probe.get("total_zip_entries"),
                    "permissions": (probe.get("permissions") or [])[:limit] if bool(args.get("include_permissions", True)) else [],
                    "native_abis": probe.get("native_abis") if bool(args.get("include_abi_so", True)) else [],
                    "dex_files": (probe.get("dex_files") or [])[:limit],
                    "apktool_version": probe.get("apktool_version"),
                }),
            }

        if mode == "mobile_h5":
            url = str(self.options.get("url") or self.manifest.identity.target_ref)
            probe = _probe_mobile_h5(url)
            if tool_name.startswith("list_") and tool_name.endswith("_deeplink_schemes"):
                sf = str(args.get("scheme_filter") or "").lower()
                schemes = [s for s in (probe.get("deeplink_schemes") or []) if not sf or sf in s.lower()]
                return {"ok": True, "http_status": 200, "body": scrub_value({"url": url, "scheme_count": len(schemes), "deeplink_schemes": schemes[:limit]})}
            if tool_name.startswith("list_") and tool_name.endswith("_mobile_endpoints"):
                pf = str(args.get("path_filter") or "").lower()
                eps = [e for e in (probe.get("api_endpoints") or []) if not pf or pf in e.lower()]
                return {"ok": True, "http_status": 200, "body": scrub_value({"url": url, "endpoint_count": len(eps), "api_endpoints": eps[:limit]})}
            return {
                "ok": True,
                "http_status": 200,
                "body": scrub_value({
                    "url": probe.get("final_url") or url,
                    "http_status": probe.get("http_status"),
                    "page_title": probe.get("page_title"),
                    "viewport_meta": probe.get("viewport_meta"),
                    "meta_tags": probe.get("meta_tags") if bool(args.get("include_meta", True)) else {},
                    "script_urls": (probe.get("script_urls") or [])[:limit] if bool(args.get("include_scripts", True)) else [],
                    "deeplink_schemes": (probe.get("deeplink_schemes") or [])[:limit],
                    "api_endpoints": (probe.get("api_endpoints") or [])[:limit],
                }),
            }

        url = str(self.options.get("url") or self.manifest.identity.target_ref)
        probe = _probe_fdroid_or_aasa(url)

        if tool_name.startswith("list_") and tool_name.endswith("_release_history"):
            vf = str(args.get("version_filter") or "").lower()
            min_vc = int(args.get("min_version_code") or 0)
            raw_items = probe.get("versions") or probe.get("apps") or []
            filtered = [
                it for it in raw_items
                if (not vf or vf in str(it.get("name", "")).lower() or vf in str(it.get("id", "")).lower())
                and (not isinstance(it.get("versionCode"), int) or int(it.get("versionCode") or 0) >= min_vc)
            ]
            return {"ok": True, "http_status": 200, "body": scrub_value({"mode": mode, "url": url, "count": len(filtered), "entries": filtered[:limit]})}

        if tool_name.startswith("inspect_") and tool_name.endswith("_repo_headers"):
            return {
                "ok": True,
                "http_status": 200,
                "body": scrub_value({
                    "mode": mode,
                    "url": probe.get("api_url") or probe.get("url") or url,
                    "http_status": probe.get("http_status", 0),
                    "response_headers": (probe.get("response_headers") or {}) if args.get("check_http_headers", True) else {},
                    "raw_keys": (probe.get("raw_keys") or []) if args.get("include_raw_keys", True) else [],
                    "oss_engines_used": probe.get("oss_engines_used") or [],
                }),
            }

        items = (probe.get("versions") or probe.get("apps") or [])[:limit]
        return {
            "ok": True,
            "http_status": 200,
            "body": scrub_value({
                "mode": mode,
                "url": url,
                "items": items,
                "package_metadata": probe if args.get("include_summary", True) else {"package_name": probe.get("package_name")},
            }),
        }

    def read_resource(self, uri: str, context: dict[str, Any]) -> dict[str, Any]:
        res = self.execute_tool("inspect_primary", {"limit": 10, "observe_screen": False}, context)
        return {"ok": res.get("ok", True), "http_status": 200, "body": scrub_value({"uri": uri, "cap_id": self.cap_id, "device_anchor": res.get("body", {})})}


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
