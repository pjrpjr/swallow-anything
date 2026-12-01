"""Reality IoT Organ (SSDP/UPnP + mDNS Discover / Home Assistant / MQTT 3.1.1 / ONVIF / Serial / BLE).

Pure Python 3.12+ standard library only (zero mandatory third-party deps).
Zone A Owner-Private (`source_kind = "reality_iot"`): strictly refuses
`public_safe_only=True` with `PUBLIC_SSRF_LFI_BLOCKED`.
Gate 8 compliant: implements real `execute_tool` and real `commit_tool`
actions across all hardware/LAN protocols without fake `staged_preview` stubs.
"""
from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import select
import selectors
import signal
import socket
import ssl
import struct
import subprocess
import sys
import time
from typing import Any, Mapping
import urllib.parse
import xml.etree.ElementTree as ET

try:
    import termios
except ImportError:  # pragma: no cover (non-POSIX)
    termios = None  # type: ignore[assignment]

_PROJ = str(Path(__file__).resolve().parent.parent)
if _PROJ not in sys.path:
    sys.path.insert(0, _PROJ)

from organs._common import (
    BaseOrganDriver,
    build_base_manifest,
    derive_cap_id,
    get_triage_types,
    http_request,
    run_cmd,
    scrub_value,
    slugify,
    which_tool,
)

OrganSpec, TriageResult = get_triage_types()

ORGAN_ID = "organ_reality_iot"
ORGAN_NAME = "Reality IoT Organ (SSDP/mDNS Discover / Home Assistant / MQTT 3.1.1 / ONVIF / Serial / BLE)"
SURFACE_CLASSES: tuple[str, ...] = ()
PREFERRED_TIER = "D1_LOCAL_SNAPSHOT"
PRIORITY = 96

REALITY_IOT_SCHEMES: tuple[str, ...] = (
    "iot://",
    "hass://",
    "mqtt://",
    "ble://",
    "onvif://",
    "serial://",
)

_SENSITIVE_QUERY_KEYS = frozenset(
    {"password", "passwd", "pwd", "token", "access_token", "auth_token", "hass_token", "api_key", "apikey", "secret"}
)

_COMMIT_TOOL_NAMES = frozenset(
    {
        "trigger_iot_device_http",
        "call_hass_service",
        "publish_mqtt_message",
        "control_onvif_ptz",
        "write_serial_frame",
        "write_ble_characteristic",
    }
)


# ============================================================================
# Security, Zone A Public-Safe Guard & Safe URI / Secret Helpers
# ============================================================================


_SYSTEM_BIN_FALLBACK_DIRS: tuple[str, ...] = (
    "/usr/sbin",
    "/sbin",
    "/usr/bin",
    "/bin",
    "/opt/homebrew/bin",
    "/opt/homebrew/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
)


def _resolve_sys_bin(name: str) -> str | None:
    """Resolve CLI binary across PATH, runtime dirs, and standard POSIX sbin/bin dirs (launchd-safe)."""
    found = which_tool(name)
    if found:
        return found
    for d in _SYSTEM_BIN_FALLBACK_DIRS:
        cand = Path(d) / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def _blocked_public_response(reason: str, scheme: str = "") -> dict[str, Any]:
    return {
        "ok": False,
        "outcome": "fail",
        "http_status": 400,
        "body": {
            "status": "PUBLIC_SSRF_LFI_BLOCKED",
            "organ_id": ORGAN_ID,
            "scheme": scheme,
            "reason": reason,
            "paid_micros": 0,
        },
        "error": f"PUBLIC_SSRF_LFI_BLOCKED: {reason}",
    }


def _detect_iot_mode(target: str, hints: Mapping[str, Any] | None = None) -> tuple[str, str]:
    raw = str(target or "").strip()
    low = raw.lower()
    h = hints or {}
    if low.startswith("iot://"):
        return "iot_discover", "iot"
    if low.startswith("hass://"):
        return "hass", "hass"
    if low.startswith("mqtt://"):
        return "mqtt", "mqtt"
    if low.startswith("ble://"):
        return "ble", "ble"
    if low.startswith("onvif://"):
        return "onvif", "onvif"
    if low.startswith("serial://"):
        return "serial", "serial"
    if str(h.get("engine") or "").strip().lower() == "reality_iot":
        sch = str(h.get("iot_scheme") or h.get("protocol") or "iot").strip().lower()
        if sch in ("hass", "mqtt", "ble", "onvif", "serial"):
            return sch, sch
        return "iot_discover", "iot"
    return "", ""


def can_handle(
    triage_or_target: Any,
    triage: TriageResult | None = None,
    hints: Mapping[str, Any] | None = None,
) -> bool:
    if hasattr(triage_or_target, "target") and hasattr(triage_or_target, "detected_hints"):
        target = str(triage_or_target.target or "")
        eff_hints = hints if hints is not None else triage_or_target.detected_hints
    else:
        target = str(triage_or_target or (triage.target if triage else ""))
        eff_hints = hints if hints is not None else (triage.detected_hints if triage else None)
    mode, _ = _detect_iot_mode(target, eff_hints)
    return bool(mode)


def _strip_uri_secrets(url: str) -> tuple[str, str, dict[str, str]]:
    """Strip inline password and sensitive query tokens; returns (sanitized_url, transient_secret, safe_query_dict)."""
    parsed = urllib.parse.urlsplit(str(url or "").strip())
    transient_secret = urllib.parse.unquote(parsed.password or "") if parsed.password else ""
    netloc = parsed.netloc or ""
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        if ":" in userinfo:
            user = userinfo.split(":", 1)[0]
            netloc = f"{user}@{hostport}" if user else hostport
    safe_q: dict[str, str] = {}
    clean_pairs: list[tuple[str, str]] = []
    for k, v in urllib.parse.parse_qsl(parsed.query or "", keep_blank_values=True):
        kl = k.strip().lower()
        if kl in _SENSITIVE_QUERY_KEYS:
            if not transient_secret and v:
                transient_secret = v
            continue
        safe_q[k] = v
        clean_pairs.append((k, v))
    clean_url = urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path or "", urllib.parse.urlencode(clean_pairs), ""))
    return clean_url, transient_secret, safe_q


def _resolve_runtime_secret(
    options: Mapping[str, Any],
    context: Mapping[str, Any] | None,
    *,
    env_names: tuple[str, ...],
    session_keys: tuple[str, ...],
) -> str:
    ctx = context or {}
    sess = ctx.get("session") if isinstance(ctx.get("session"), Mapping) else {}
    headers = sess.get("headers") if isinstance(sess.get("headers"), Mapping) else {}
    for container in (
        sess,
        sess.get("tokens") if isinstance(sess.get("tokens"), Mapping) else {},
        sess.get("credentials") if isinstance(sess.get("credentials"), Mapping) else {},
    ):
        if not isinstance(container, Mapping):
            continue
        for sk in session_keys:
            val = container.get(sk)
            if isinstance(val, str) and val:
                return val
    auth_hdr = str(headers.get("Authorization") or headers.get("authorization") or "").strip()
    if auth_hdr.lower().startswith("bearer "):
        return auth_hdr[7:].strip()

    cfg_env = str(options.get("token_env") or options.get("password_env") or "").strip()
    candidates = ([cfg_env] if cfg_env else []) + [e for e in env_names if e and e != cfg_env]
    for env_key in candidates:
        val = os.environ.get(env_key, "")
        if val:
            return val
    return ""


def _parse_json_arg(raw: Any, default: Any) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            return json.loads(raw)
        except Exception:
            return default
    return default


# ============================================================================
# 1. Zero-Config Reality Hardware Sweep (SSDP + mDNS + Serial + BLE)
# ============================================================================


def scan_ssdp_upnp_devices(*, timeout_sec: float = 1.5, search_target: str = "ssdp:all") -> dict[str, Any]:
    """Pure-Python stdlib SSDP/UPnP multicast M-SEARCH on 239.255.255.250:1900."""
    bounded = max(0.2, min(float(timeout_sec), 3.0))
    st = str(search_target or "ssdp:all").strip()
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        f"ST: {st}\r\n"
        "\r\n"
    ).encode("ascii")

    devices: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    err = ""
    t0 = time.monotonic()
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, struct.pack("b", 2))
        except OSError:
            pass
        sock.settimeout(0.25)
        sock.sendto(msg, ("239.255.255.250", 1900))
        deadline = time.monotonic() + bounded
        while time.monotonic() < deadline and len(devices) < 60:
            rem = max(0.05, min(0.25, deadline - time.monotonic()))
            sock.settimeout(rem)
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            text = data.decode("utf-8", errors="replace")
            hdrs: dict[str, str] = {}
            for ln in text.splitlines()[1:]:
                if ":" in ln:
                    hk, hv = ln.split(":", 1)
                    hdrs[hk.strip().lower()] = hv.strip()
            ip = str(addr[0])
            loc = hdrs.get("location", "")
            usn = hdrs.get("usn", "")
            key = (ip, loc, usn)
            if key in seen:
                continue
            seen.add(key)
            devices.append({
                "id": f"ssdp:{ip}:{len(devices) + 1}",
                "name": hdrs.get("server") or hdrs.get("st") or ip,
                "protocol": "ssdp",
                "ip": ip,
                "port": int(addr[1]),
                "location": loc,
                "st": hdrs.get("st", ""),
                "server": hdrs.get("server", ""),
                "usn": usn,
            })
    except OSError as exc:
        err = f"{type(exc).__name__}: {exc}"
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    return {
        "ok": not err or bool(devices),
        "protocol": "ssdp_upnp",
        "count": len(devices),
        "devices": devices,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "error": err,
    }


def _run_streaming_bounded(argv: list[str], *, timeout_sec: float = 1.5, max_bytes: int = 128_000) -> str:
    """Run a streaming discovery CLI (e.g. dns-sd) for a bounded window and collect partial stdout cleanly."""
    proc: subprocess.Popen[bytes] | None = None
    chunks: list[bytes] = []
    total = 0
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        assert proc.stdout is not None
        os.set_blocking(proc.stdout.fileno(), False)
        sel = selectors.DefaultSelector()
        sel.register(proc.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + max(0.2, float(timeout_sec))
        try:
            while time.monotonic() < deadline and total < max_bytes:
                rem = max(0.05, deadline - time.monotonic())
                events = sel.select(timeout=min(0.2, rem))
                for key, _ in events:
                    try:
                        chunk = os.read(key.fd, min(8192, max_bytes - total))
                    except BlockingIOError:
                        continue
                    except OSError:
                        chunk = b""
                    if not chunk:
                        deadline = 0.0
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                if proc.poll() is not None:
                    break
        finally:
            sel.close()
    except OSError:
        return ""
    finally:
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            except OSError:
                try:
                    proc.terminate()
                except OSError:
                    pass
            try:
                out_rem, _ = proc.communicate(timeout=0.35)
                if out_rem:
                    chunks.append(out_rem[: max(0, max_bytes - total)])
            except Exception:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except OSError:
                    pass
                try:
                    proc.wait(timeout=0.3)
                except Exception:
                    pass
    return b"".join(chunks).decode("utf-8", errors="replace")


def scan_mdns_bonjour_services(*, timeout_sec: float = 1.5, service_type: str = "_services._dns-sd._udp") -> dict[str, Any]:
    """Discover LAN mDNS/Bonjour services via macOS dns-sd or Linux avahi-browse (bounded timeout)."""
    bounded = max(0.3, min(float(timeout_sec), 3.0))
    t0 = time.monotonic()
    services: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    engine = "none"

    dns_sd = _resolve_sys_bin("dns-sd")
    avahi = _resolve_sys_bin("avahi-browse")
    if dns_sd:
        engine = "macos_dns_sd"
        raw = _run_streaming_bounded([dns_sd, "-B", service_type, "local."], timeout_sec=bounded)
        for ln in raw.splitlines():
            parts = ln.split()
            if len(parts) >= 7 and parts[1].lower() == "add":
                domain = parts[4]
                stype = parts[5]
                iname = " ".join(parts[6:])
                key = (stype, iname)
                if key in seen:
                    continue
                seen.add(key)
                services.append({
                    "id": f"mdns:{iname}:{stype}",
                    "name": iname,
                    "service_type": stype,
                    "domain": domain,
                    "interface": parts[3],
                })
    elif avahi:
        engine = "linux_avahi_browse"
        res = run_cmd([avahi, "-a", "-t", "-p"], timeout_sec=bounded + 1.0)
        for ln in (res.get("stdout") or "").splitlines():
            if not ln.startswith("+;"):
                continue
            cols = ln.split(";")
            if len(cols) >= 6:
                iname, stype, domain = cols[3], cols[4], cols[5]
                key = (stype, iname)
                if key in seen:
                    continue
                seen.add(key)
                services.append({
                    "id": f"mdns:{iname}:{stype}",
                    "name": iname,
                    "service_type": stype,
                    "domain": domain,
                    "interface": cols[1],
                })

    return {
        "ok": True,
        "protocol": "mdns_bonjour",
        "engine": engine,
        "service_type": service_type,
        "count": len(services),
        "services": services[:60],
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
    }


def list_local_serial_ports() -> list[dict[str, Any]]:
    """Enumerate local USB/Serial character devices on macOS and Linux (optional pyserial enrichment)."""
    ports: list[dict[str, Any]] = []
    seen: set[str] = set()
    try:
        from serial.tools import list_ports as pyserial_lp  # type: ignore[import-not-found]

        for p in pyserial_lp.comports():
            dev = str(getattr(p, "device", "") or "")
            if dev and dev not in seen:
                seen.add(dev)
                ports.append({
                    "id": f"serial:{Path(dev).name}",
                    "name": Path(dev).name,
                    "device": dev,
                    "description": str(getattr(p, "description", "") or ""),
                    "hwid": str(getattr(p, "hwid", "") or ""),
                    "serial_uri": f"serial://{dev}",
                })
    except Exception:
        pass

    patterns = ["/dev/cu.*"] if sys.platform == "darwin" else ["/dev/ttyUSB*", "/dev/ttyACM*", "/dev/ttyAMA*", "/dev/ttyS*"]
    for pat in patterns:
        for dev in sorted(glob.glob(pat)):
            if dev in seen:
                continue
            seen.add(dev)
            name = Path(dev).name
            kind = "bluetooth_serial" if "bluetooth" in name.lower() else "usb_or_uart_serial"
            ports.append({
                "id": f"serial:{name}",
                "name": name,
                "device": dev,
                "description": kind,
                "serial_uri": f"serial://{dev}",
            })
    return ports[:60]


def scan_local_ble_devices(*, timeout_sec: float = 2.0, name_filter: str = "") -> dict[str, Any]:
    """Probe local Bluetooth/BLE adapter and paired/nearby devices (bleak optional; macOS system_profiler stdlib fallback)."""
    nf = name_filter.strip().lower()
    t0 = time.monotonic()
    devices: list[dict[str, Any]] = []
    engine = "none"
    bleak_installed = False

    try:
        import asyncio
        import bleak  # type: ignore[import-not-found]

        bleak_installed = True
        engine = "bleak"

        async def _discover() -> list[Any]:
            return await bleak.BleakScanner.discover(timeout=max(0.5, min(float(timeout_sec), 5.0)))

        found = asyncio.run(_discover())
        for d in found:
            dname = str(getattr(d, "name", "") or "")
            daddr = str(getattr(d, "address", "") or "")
            if nf and nf not in dname.lower() and nf not in daddr.lower():
                continue
            devices.append({
                "id": f"ble:{daddr}",
                "name": dname or daddr,
                "address": daddr,
                "rssi": getattr(d, "rssi", None),
                "ble_uri": f"ble://{daddr}",
            })
    except Exception:
        pass

    sp_bin = _resolve_sys_bin("system_profiler") if sys.platform == "darwin" else None
    btctl_bin = _resolve_sys_bin("bluetoothctl")
    if not devices and sp_bin:
        engine = "macos_system_profiler_bluetooth"
        res = run_cmd([sp_bin, "SPBluetoothDataType", "-json"], timeout_sec=3.5)
        if res.get("ok") and res.get("stdout"):
            try:
                parsed = json.loads(res["stdout"])
                bt_rows = parsed.get("SPBluetoothDataType") or []
                for entry in bt_rows:
                    if not isinstance(entry, Mapping):
                        continue
                    for section_key, is_conn in (("device_connected", True), ("device_not_connected", False)):
                        sec = entry.get(section_key) or []
                        for item in sec:
                            if not isinstance(item, Mapping):
                                continue
                            for dname, meta in item.items():
                                if not isinstance(meta, Mapping):
                                    continue
                                addr = str(meta.get("device_address") or "")
                                if nf and nf not in str(dname).lower() and nf not in addr.lower():
                                    continue
                                devices.append({
                                    "id": f"ble:{addr or slugify(str(dname))}",
                                    "name": str(dname),
                                    "address": addr,
                                    "connected": is_conn,
                                    "minor_type": str(meta.get("device_minorType") or ""),
                                    "vendor_id": str(meta.get("device_vendorID") or ""),
                                    "ble_uri": f"ble://{addr or slugify(str(dname))}",
                                })
            except Exception:
                pass
    elif not devices and btctl_bin:
        engine = "linux_bluetoothctl"
        res = run_cmd([btctl_bin, "devices"], timeout_sec=2.5)
        for ln in (res.get("stdout") or "").splitlines():
            parts = ln.strip().split(" ", 2)
            if len(parts) >= 3 and parts[0] == "Device":
                addr, dname = parts[1], parts[2]
                if nf and nf not in dname.lower() and nf not in addr.lower():
                    continue
                devices.append({
                    "id": f"ble:{addr}",
                    "name": dname,
                    "address": addr,
                    "ble_uri": f"ble://{addr}",
                })

    return {
        "ok": True,
        "protocol": "bluetooth_ble",
        "engine": engine,
        "bleak_installed": bleak_installed,
        "count": len(devices),
        "devices": devices[:50],
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
    }


def run_zero_config_iot_discover(*, timeout_sec: float = 1.5, include_ble: bool = True) -> dict[str, Any]:
    """Concurrent zero-config hardware & LAN sweep (SSDP + mDNS + Serial + BLE)."""
    t0 = time.monotonic()
    bounded = max(0.3, min(float(timeout_sec), 3.0))
    with ThreadPoolExecutor(max_workers=4) as pool:
        f_ssdp = pool.submit(scan_ssdp_upnp_devices, timeout_sec=bounded)
        f_mdns = pool.submit(scan_mdns_bonjour_services, timeout_sec=bounded)
        f_serial = pool.submit(list_local_serial_ports)
        f_ble = pool.submit(scan_local_ble_devices, timeout_sec=bounded) if include_ble else None

        ssdp = f_ssdp.result()
        mdns = f_mdns.result()
        serial_ports = f_serial.result()
        ble = f_ble.result() if f_ble is not None else {"ok": True, "count": 0, "devices": [], "engine": "skipped"}

    return scrub_value({
        "mode": "iot_discover",
        "ssdp_upnp": ssdp,
        "mdns_bonjour": mdns,
        "serial_ports_count": len(serial_ports),
        "serial_ports": serial_ports,
        "bluetooth_ble": ble,
        "total_discovered": int(ssdp.get("count", 0)) + int(mdns.get("count", 0)) + len(serial_ports) + int(ble.get("count", 0)),
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "oss_engines_used": ["stdlib_ssdp_multicast", mdns.get("engine", "mdns"), "serial_dev_scan", ble.get("engine", "ble")],
    })


# ============================================================================
# 2. Home Assistant REST Bridge (hass://http(s)://<host>:<port>)
# ============================================================================


def _parse_hass_target(target: str) -> tuple[str, str, str]:
    """Returns (base_url, token_env, transient_token)."""
    raw = str(target or "").strip()
    inner = re.sub(r"^hass://", "", raw, flags=re.IGNORECASE).strip()
    if not inner.lower().startswith(("http://", "https://")):
        inner = f"http://{inner.lstrip('/')}"
    clean_url, transient_tok, safe_q = _strip_uri_secrets(inner)
    parsed = urllib.parse.urlsplit(clean_url)
    base_url = f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
    token_env = str(safe_q.get("token_env") or "HASS_TOKEN").strip() or "HASS_TOKEN"
    return base_url, token_env, transient_tok


def _hass_request(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    token: str = "",
    json_body: Any = None,
    timeout_sec: float = 6.0,
) -> dict[str, Any]:
    url = f"{base_url.rstrip('/')}{path if path.startswith('/') else '/' + path}"
    hdrs: dict[str, str] = {"Accept": "application/json"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    if json_body is not None:
        hdrs["Content-Type"] = "application/json"
    return http_request(url, method=method, headers=hdrs, json_body=json_body, timeout_sec=timeout_sec)


def _probe_hass(target: str) -> dict[str, Any]:
    base_url, token_env, transient_tok = _parse_hass_target(target)
    eff_tok = transient_tok or os.environ.get(token_env, "") or os.environ.get("HASS_TOKEN", "") or os.environ.get("HOME_ASSISTANT_TOKEN", "")
    st_res = _hass_request(base_url, "/api/states", method="GET", token=eff_tok, timeout_sec=3.0)
    sv_res = _hass_request(base_url, "/api/services", method="GET", token=eff_tok, timeout_sec=3.0)
    entities: list[dict[str, Any]] = []
    if st_res.get("ok") and isinstance(st_res.get("json"), list):
        for item in st_res["json"][:50]:
            if isinstance(item, Mapping):
                eid = str(item.get("entity_id") or "")
                attrs = item.get("attributes") if isinstance(item.get("attributes"), Mapping) else {}
                entities.append({
                    "id": eid,
                    "entity_id": eid,
                    "name": str(attrs.get("friendly_name") or eid),
                    "state": str(item.get("state") or ""),
                    "domain": eid.split(".", 1)[0] if "." in eid else "",
                })
    services_domains: list[str] = []
    if sv_res.get("ok") and isinstance(sv_res.get("json"), list):
        for s in sv_res["json"][:40]:
            if isinstance(s, Mapping) and s.get("domain"):
                services_domains.append(str(s["domain"]))
    return scrub_value({
        "mode": "hass",
        "base_url": base_url,
        "sanitized_uri": f"hass://{base_url}",
        "token_env": token_env,
        "reachable": bool(st_res.get("ok")),
        "http_status": st_res.get("http_status", 0),
        "entity_count": len(entities),
        "entities_preview": entities[:30],
        "service_domains": services_domains[:30],
        "error": st_res.get("error", ""),
        "oss_engines_used": ["home_assistant_rest_api"],
    })


# ============================================================================
# 3. Pure-Python Stdlib MQTT 3.1.1 Binary Codec (CONNECT/CONNACK/PUBLISH/SUBSCRIBE/SUBACK/DISCONNECT)
# ============================================================================


_MQTT_CONNACK_REASONS = {
    0: "connection_accepted",
    1: "unacceptable_protocol_version",
    2: "identifier_rejected",
    3: "server_unavailable",
    4: "bad_username_or_password",
    5: "not_authorized",
}


def _mqtt_encode_remaining_length(n: int) -> bytes:
    if n < 0 or n > 268_435_455:
        raise ValueError(f"invalid MQTT remaining length: {n}")
    out = bytearray()
    while True:
        byte = n % 128
        n //= 128
        if n > 0:
            byte |= 0x80
        out.append(byte)
        if n == 0:
            break
    return bytes(out)


def _mqtt_encode_str(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack("!H", len(b)) + b


def _mqtt_recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("mqtt broker closed connection")
        buf.extend(chunk)
    return bytes(buf)


def mqtt_encode_connect(
    client_id: str,
    *,
    keepalive: int = 30,
    clean_session: bool = True,
    username: str = "",
    password: str = "",
) -> bytes:
    """Encode an OASIS MQTT 3.1.1 CONNECT packet."""
    flags = 0x02 if clean_session else 0x00
    payload = bytearray(_mqtt_encode_str(client_id))
    if username:
        flags |= 0x80
        payload.extend(_mqtt_encode_str(username))
    if password:
        flags |= 0x40
        payload.extend(_mqtt_encode_str(password))
    var_hdr = _mqtt_encode_str("MQTT") + bytes([4, flags]) + struct.pack("!H", int(keepalive))
    body = var_hdr + bytes(payload)
    return bytes([0x10]) + _mqtt_encode_remaining_length(len(body)) + body


def mqtt_encode_publish(
    topic: str,
    payload: bytes | str,
    *,
    qos: int = 0,
    retain: bool = False,
    dup: bool = False,
    packet_id: int = 1,
) -> bytes:
    """Encode an OASIS MQTT 3.1.1 PUBLISH packet."""
    q = max(0, min(int(qos), 1))
    fixed_hdr = 0x30 | ((1 if dup else 0) << 3) | (q << 1) | (1 if retain else 0)
    var_hdr = bytearray(_mqtt_encode_str(topic))
    if q > 0:
        var_hdr.extend(struct.pack("!H", int(packet_id) & 0xFFFF))
    payload_b = payload if isinstance(payload, (bytes, bytearray)) else str(payload).encode("utf-8")
    body = bytes(var_hdr) + bytes(payload_b)
    return bytes([fixed_hdr]) + _mqtt_encode_remaining_length(len(body)) + body


def mqtt_encode_subscribe(topic: str, *, packet_id: int = 1, qos: int = 0) -> bytes:
    """Encode an OASIS MQTT 3.1.1 SUBSCRIBE packet (fixed header 0x82)."""
    var_hdr = struct.pack("!H", int(packet_id) & 0xFFFF)
    payload = _mqtt_encode_str(topic) + bytes([max(0, min(int(qos), 1))])
    body = var_hdr + payload
    return bytes([0x82]) + _mqtt_encode_remaining_length(len(body)) + body


def mqtt_encode_puback(packet_id: int) -> bytes:
    return bytes([0x40, 0x02]) + struct.pack("!H", int(packet_id) & 0xFFFF)


def mqtt_encode_disconnect() -> bytes:
    return bytes([0xE0, 0x00])


def mqtt_read_packet(sock: socket.socket) -> tuple[int, int, bytes]:
    """Read one MQTT 3.1.1 packet -> (packet_type_nibble, flags_nibble, body_bytes)."""
    first = _mqtt_recv_exact(sock, 1)[0]
    ptype = (first >> 4) & 0x0F
    flags = first & 0x0F
    mult = 1
    rem_len = 0
    for _ in range(4):
        b = _mqtt_recv_exact(sock, 1)[0]
        rem_len += (b & 0x7F) * mult
        if not (b & 0x80):
            break
        mult *= 128
    body = _mqtt_recv_exact(sock, min(rem_len, 2_097_152)) if rem_len > 0 else b""
    return ptype, flags, body


def mqtt_decode_publish(flags: int, body: bytes) -> dict[str, Any]:
    """Decode MQTT 3.1.1 PUBLISH body into topic, qos, retain, packet_id, and payload."""
    if len(body) < 2:
        return {"topic": "", "qos": 0, "retain": False, "payload": ""}
    tlen = struct.unpack("!H", body[:2])[0]
    pos = 2 + tlen
    topic = body[2:pos].decode("utf-8", errors="replace")
    qos = (flags >> 1) & 0x03
    retain = bool(flags & 0x01)
    packet_id: int | None = None
    if qos > 0 and pos + 2 <= len(body):
        packet_id = struct.unpack("!H", body[pos : pos + 2])[0]
        pos += 2
    raw_payload = body[pos:]
    try:
        text_payload = raw_payload.decode("utf-8")
        json_payload: Any = None
        st = text_payload.lstrip()
        if st.startswith(("{", "[")):
            try:
                json_payload = json.loads(st)
            except Exception:
                json_payload = None
        return {
            "topic": topic,
            "qos": qos,
            "retain": retain,
            "packet_id": packet_id,
            "payload": text_payload,
            "json": json_payload,
        }
    except UnicodeDecodeError:
        return {
            "topic": topic,
            "qos": qos,
            "retain": retain,
            "packet_id": packet_id,
            "payload_b64": base64.b64encode(raw_payload).decode("ascii"),
            "byte_len": len(raw_payload),
        }


def _mqtt_open_session(
    host: str,
    port: int,
    *,
    username: str = "",
    password: str = "",
    use_tls: bool = False,
    timeout_sec: float = 4.0,
) -> tuple[socket.socket, dict[str, Any]]:
    raw_sock = socket.create_connection((host or "127.0.0.1", int(port or 1883)), timeout=max(0.3, float(timeout_sec)))
    sock: socket.socket = ssl.create_default_context().wrap_socket(raw_sock, server_hostname=host) if use_tls else raw_sock
    sock.settimeout(max(0.3, float(timeout_sec)))
    cid = f"umcp-{os.getpid()}-{int(time.time() * 1000) % 100000}"
    sock.sendall(mqtt_encode_connect(cid, username=username, password=password))
    ptype, _, body = mqtt_read_packet(sock)
    if ptype != 2 or len(body) < 2:
        sock.close()
        raise ConnectionError(f"expected MQTT CONNACK (2), got packet type {ptype}")
    sess_present = bool(body[0] & 0x01)
    rc = int(body[1])
    if rc != 0:
        sock.close()
        raise ConnectionError(f"MQTT CONNACK rejected (rc={rc}: {_MQTT_CONNACK_REASONS.get(rc, 'unknown')})")
    return sock, {"client_id": cid, "session_present": sess_present, "return_code": rc}


def mqtt_subscribe_messages(
    host: str,
    port: int,
    topic: str,
    *,
    wait_sec: float = 2.0,
    max_messages: int = 10,
    username: str = "",
    password: str = "",
    use_tls: bool = False,
) -> dict[str, Any]:
    """Connect via pure-stdlib MQTT 3.1.1, SUBSCRIBE to topic, collect PUBLISH packets, and DISCONNECT."""
    t0 = time.monotonic()
    sock: socket.socket | None = None
    messages: list[dict[str, Any]] = []
    suback_rc: list[int] = []
    try:
        sock, conn_info = _mqtt_open_session(host, port, username=username, password=password, use_tls=use_tls, timeout_sec=max(2.0, wait_sec))
        pkt_id = 1
        sock.sendall(mqtt_encode_subscribe(topic, packet_id=pkt_id, qos=0))
        deadline = time.monotonic() + max(0.2, min(float(wait_sec), 15.0))
        while len(messages) < max(1, int(max_messages)) and time.monotonic() < deadline:
            rem = max(0.05, min(0.5, deadline - time.monotonic()))
            sock.settimeout(rem)
            try:
                ptype, flags, body = mqtt_read_packet(sock)
            except socket.timeout:
                continue
            except EOFError:
                break
            if ptype == 9 and len(body) >= 3:  # SUBACK
                suback_rc = [int(b) for b in body[2:]]
                if any(rc == 0x80 for rc in suback_rc):
                    return {
                        "ok": False,
                        "host": host,
                        "port": port,
                        "topic": topic,
                        "suback_rc": suback_rc,
                        "messages": messages,
                        "error": "MQTT SUBSCRIBE rejected by broker (0x80)",
                    }
            elif ptype == 3:  # PUBLISH
                msg = mqtt_decode_publish(flags, body)
                if msg.get("qos") == 1 and msg.get("packet_id") is not None:
                    try:
                        sock.sendall(mqtt_encode_puback(int(msg["packet_id"])))
                    except OSError:
                        pass
                messages.append(msg)
        try:
            sock.sendall(mqtt_encode_disconnect())
        except OSError:
            pass
        return {
            "ok": True,
            "host": host,
            "port": int(port),
            "topic": topic,
            "connack": conn_info,
            "suback_rc": suback_rc,
            "message_count": len(messages),
            "messages": messages,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "error": "",
        }
    except Exception as exc:
        return {
            "ok": False,
            "host": host,
            "port": int(port),
            "topic": topic,
            "suback_rc": suback_rc,
            "message_count": len(messages),
            "messages": messages,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "error": f"{type(exc).__name__}: {exc}",
        }
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def mqtt_publish_message(
    host: str,
    port: int,
    topic: str,
    payload: Any,
    *,
    retain: bool = False,
    qos: int = 0,
    username: str = "",
    password: str = "",
    use_tls: bool = False,
    timeout_sec: float = 4.0,
) -> dict[str, Any]:
    """Connect via pure-stdlib MQTT 3.1.1, PUBLISH real packet, await PUBACK (if QoS 1), and DISCONNECT."""
    t0 = time.monotonic()
    sock: socket.socket | None = None
    wire_payload = json.dumps(payload, ensure_ascii=False).encode("utf-8") if isinstance(payload, (dict, list)) else (
        payload if isinstance(payload, (bytes, bytearray)) else str(payload).encode("utf-8")
    )
    q = max(0, min(int(qos), 1))
    try:
        sock, conn_info = _mqtt_open_session(host, port, username=username, password=password, use_tls=use_tls, timeout_sec=timeout_sec)
        pkt_id = 2
        sock.sendall(mqtt_encode_publish(topic, wire_payload, qos=q, retain=bool(retain), packet_id=pkt_id))
        puback_received = False
        if q == 1:
            ptype, _, body = mqtt_read_packet(sock)
            if ptype == 4 and len(body) >= 2:
                puback_received = (struct.unpack("!H", body[:2])[0] == pkt_id)
        try:
            sock.sendall(mqtt_encode_disconnect())
        except OSError:
            pass
        return {
            "ok": True,
            "committed": True,
            "host": host,
            "port": int(port),
            "topic": topic,
            "payload_bytes": len(wire_payload),
            "retain": bool(retain),
            "qos": q,
            "puback_received": puback_received,
            "connack": conn_info,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "error": "",
        }
    except Exception as exc:
        return {
            "ok": False,
            "committed": False,
            "host": host,
            "port": int(port),
            "topic": topic,
            "payload_bytes": len(wire_payload),
            "retain": bool(retain),
            "qos": q,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "error": f"{type(exc).__name__}: {exc}",
        }
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _probe_mqtt(target: str) -> dict[str, Any]:
    clean_uri, transient_pwd, safe_q = _strip_uri_secrets(target)
    parsed = urllib.parse.urlsplit(clean_uri)
    host = parsed.hostname or "127.0.0.1"
    try:
        port = parsed.port or 1883
    except ValueError:
        port = 1883
    user = urllib.parse.unquote(parsed.username or "") if parsed.username else ""
    topic = (parsed.path or "").lstrip("/") or "#"
    pwd_env = str(safe_q.get("password_env") or "MQTT_PASSWORD")
    eff_pwd = transient_pwd or os.environ.get(pwd_env, "") or os.environ.get("MQTT_PASSWORD", "")

    reachable = False
    connack: dict[str, Any] = {}
    err = ""
    sock: socket.socket | None = None
    try:
        sock, connack = _mqtt_open_session(host, port, username=user, password=eff_pwd, timeout_sec=1.5)
        reachable = True
        try:
            sock.sendall(mqtt_encode_disconnect())
        except OSError:
            pass
    except Exception as exc:
        err = f"{type(exc).__name__}: {exc}"
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    return scrub_value({
        "mode": "mqtt",
        "host": host,
        "port": port,
        "username": user,
        "default_topic": topic,
        "password_env": pwd_env,
        "sanitized_uri": clean_uri,
        "reachable": reachable,
        "connack": connack,
        "error": err,
        "oss_engines_used": ["stdlib_mqtt_3_1_1"],
    })


# ============================================================================
# 4. ONVIF Pure-Stdlib SOAP Probe & PTZ Control
# ============================================================================


def _xml_escape(val: str) -> str:
    return (
        str(val)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def _onvif_wsse_header(username: str, password: str) -> str:
    if not username:
        return ""
    nonce = os.urandom(16)
    created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    digest = base64.b64encode(hashlib.sha1(nonce + created.encode("utf-8") + password.encode("utf-8")).digest()).decode("ascii")
    nonce_b64 = base64.b64encode(nonce).decode("ascii")
    return (
        '<s:Header><Security s:mustUnderstand="1" xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">'
        "<UsernameToken>"
        f"<Username>{_xml_escape(username)}</Username>"
        '<Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">'
        f"{digest}</Password>"
        '<Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary">'
        f"{nonce_b64}</Nonce>"
        f'<Created xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">{created}</Created>'
        "</UsernameToken></Security></s:Header>"
    )


def _onvif_soap_call(
    endpoint_url: str,
    body_xml: str,
    *,
    soap_action: str = "",
    username: str = "",
    password: str = "",
    timeout_sec: float = 5.0,
) -> dict[str, Any]:
    hdr_xml = _onvif_wsse_header(username, password) if username else ""
    envelope = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:tds="http://www.onvif.org/ver10/device/wsdl" '
        'xmlns:tptz="http://www.onvif.org/ver20/ptz/wsdl" '
        'xmlns:tt="http://www.onvif.org/ver10/schema">'
        f"{hdr_xml}<s:Body>{body_xml}</s:Body></s:Envelope>"
    ).encode("utf-8")
    ctype = f'application/soap+xml; charset=utf-8; action="{soap_action}"' if soap_action else "application/soap+xml; charset=utf-8"
    res = http_request(endpoint_url, method="POST", headers={"Content-Type": ctype}, raw_body=envelope, timeout_sec=timeout_sec)
    fields: dict[str, Any] = {}
    fault = ""
    raw_txt = str(res.get("text") or "")
    if raw_txt.strip().startswith("<"):
        try:
            root = ET.fromstring(raw_txt)
            for el in root.iter():
                local = el.tag.rsplit("}", 1)[-1]
                txt = (el.text or "").strip()
                if local in ("Text", "Reason", "faultstring") and txt and not fault:
                    fault = txt
                if txt and local not in ("Envelope", "Body", "Header"):
                    if local in fields:
                        prev = fields[local]
                        fields[local] = prev + [txt] if isinstance(prev, list) else [prev, txt]
                    else:
                        fields[local] = txt
        except ET.ParseError:
            pass
    ok = bool(res.get("ok")) and not fault
    return {
        "ok": ok,
        "http_status": res.get("http_status", 0),
        "endpoint_url": endpoint_url,
        "fields": fields,
        "fault": fault,
        "raw_preview": raw_txt[:1500] if not fields else "",
        "error": fault or str(res.get("error") or ""),
    }


def _parse_onvif_target(target: str) -> tuple[str, str, str, str]:
    raw = str(target or "").strip()
    inner = re.sub(r"^onvif://", "", raw, flags=re.IGNORECASE).strip()
    if not inner.lower().startswith(("http://", "https://")):
        inner = f"http://{inner.lstrip('/')}"
    clean_url, transient_pwd, safe_q = _strip_uri_secrets(inner)
    parsed = urllib.parse.urlsplit(clean_url)
    user = urllib.parse.unquote(parsed.username or "") if parsed.username else ""
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port
    port_s = f":{port}" if port else ""
    path = parsed.path if parsed.path and parsed.path != "/" else "/onvif/device_service"
    device_url = f"{parsed.scheme}://{host}{port_s}{path}"
    pwd_env = str(safe_q.get("password_env") or "ONVIF_PASSWORD")
    return device_url, user, pwd_env, transient_pwd


def _probe_onvif(target: str) -> dict[str, Any]:
    device_url, user, pwd_env, transient_pwd = _parse_onvif_target(target)
    eff_pwd = transient_pwd or os.environ.get(pwd_env, "") or os.environ.get("ONVIF_PASSWORD", "")
    info = _onvif_soap_call(
        device_url,
        "<tds:GetDeviceInformation/>",
        soap_action="http://www.onvif.org/ver10/device/wsdl/GetDeviceInformation",
        username=user,
        password=eff_pwd,
        timeout_sec=2.5,
    )
    caps = _onvif_soap_call(
        device_url,
        "<tds:GetCapabilities><tds:Category>All</tds:Category></tds:GetCapabilities>",
        soap_action="http://www.onvif.org/ver10/device/wsdl/GetCapabilities",
        username=user,
        password=eff_pwd,
        timeout_sec=2.5,
    ) if info.get("ok") else {"ok": False, "fields": {}}
    parsed = urllib.parse.urlsplit(device_url)
    default_ptz = f"{parsed.scheme}://{parsed.netloc}/onvif/ptz_service"
    xaddrs = caps.get("fields", {}).get("XAddr")
    ptz_xaddr = default_ptz
    if isinstance(xaddrs, list):
        for xa in xaddrs:
            if "ptz" in str(xa).lower():
                ptz_xaddr = str(xa)
                break
    elif isinstance(xaddrs, str) and "ptz" in xaddrs.lower():
        ptz_xaddr = xaddrs
    return scrub_value({
        "mode": "onvif",
        "device_url": device_url,
        "ptz_xaddr": ptz_xaddr,
        "username": user,
        "password_env": pwd_env,
        "sanitized_uri": f"onvif://{device_url}",
        "reachable": bool(info.get("ok")),
        "device_info": info.get("fields") or {},
        "capabilities": caps.get("fields") or {},
        "error": info.get("error", ""),
        "oss_engines_used": ["stdlib_onvif_soap"],
    })


# ============================================================================
# 5. Serial Frame Exchange (stdlib termios + optional pyserial)
# ============================================================================


def _termios_baud(baudrate: int) -> int:
    if termios is None:
        return baudrate
    return int(getattr(termios, f"B{int(baudrate)}", getattr(termios, "B9600", 9600)))


def serial_exchange_frame(
    device_path: str,
    *,
    write_bytes: bytes | None = None,
    baudrate: int = 115200,
    max_read_bytes: int = 1024,
    timeout_sec: float = 1.5,
) -> dict[str, Any]:
    """Bounded read/write frame exchange over a serial/TTY device (pyserial if installed, else pure-stdlib termios)."""
    dev = os.path.expanduser(str(device_path or "").strip())
    if not dev or not os.path.exists(dev):
        return {"ok": False, "device": dev, "error": f"serial device not found: {dev}", "bytes_written": 0, "data_hex": "", "data_text": ""}
    bounded = max(0.1, min(float(timeout_sec), 10.0))

    try:
        import serial as pyserial  # type: ignore[import-not-found]

        with pyserial.Serial(dev, baudrate=int(baudrate), timeout=bounded, write_timeout=bounded) as ser:
            written = 0
            if write_bytes:
                written = int(ser.write(write_bytes) or 0)
                ser.flush()
            rx = ser.read(max(1, min(int(max_read_bytes), 16_384))) if max_read_bytes > 0 else b""
        return {
            "ok": True,
            "transport": "pyserial",
            "device": dev,
            "baudrate": int(baudrate),
            "bytes_written": written,
            "bytes_read": len(rx),
            "data_hex": rx.hex(),
            "data_text": rx.decode("utf-8", errors="replace"),
            "error": "",
        }
    except ImportError:
        pass
    except Exception as exc:
        return {"ok": False, "transport": "pyserial", "device": dev, "error": f"{type(exc).__name__}: {exc}", "bytes_written": 0, "data_hex": "", "data_text": ""}

    # Pure-Python POSIX termios + non-blocking os.open/select fallback
    fd: int | None = None
    try:
        flags = os.O_RDWR | getattr(os, "O_NOCTTY", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(dev, flags)
        if termios is not None and os.isatty(fd):
            try:
                attrs = termios.tcgetattr(fd)
                attrs[0] = 0  # iflag raw
                attrs[1] = 0  # oflag raw
                attrs[2] = (attrs[2] & ~(termios.CSIZE | termios.PARENB)) | termios.CS8 | termios.CREAD | termios.CLOCAL
                attrs[3] = 0  # lflag raw
                spd = _termios_baud(baudrate)
                attrs[4] = spd
                attrs[5] = spd
                termios.tcsetattr(fd, termios.TCSANOW, attrs)
            except termios.error:
                pass

        written = 0
        if write_bytes:
            written = os.write(fd, write_bytes)

        rx_buf = bytearray()
        deadline = time.monotonic() + bounded
        while len(rx_buf) < max_read_bytes and time.monotonic() < deadline:
            rem = max(0.02, deadline - time.monotonic())
            rlist, _, _ = select.select([fd], [], [], min(0.2, rem))
            if not rlist:
                if rx_buf:
                    break
                continue
            try:
                chunk = os.read(fd, min(4096, max_read_bytes - len(rx_buf)))
            except BlockingIOError:
                continue
            if not chunk:
                break
            rx_buf.extend(chunk)
        rx = bytes(rx_buf)
        return {
            "ok": True,
            "transport": "stdlib_termios",
            "device": dev,
            "baudrate": int(baudrate),
            "bytes_written": written,
            "bytes_read": len(rx),
            "data_hex": rx.hex(),
            "data_text": rx.decode("utf-8", errors="replace"),
            "error": "",
        }
    except OSError as exc:
        return {"ok": False, "transport": "stdlib_termios", "device": dev, "error": f"{type(exc).__name__}: {exc}", "bytes_written": 0, "data_hex": "", "data_text": ""}
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


# ============================================================================
# Probe & Compile Entrypoints
# ============================================================================


def probe_target(target: str, triage: TriageResult, options: dict[str, Any] | None = None) -> dict[str, Any]:
    opts = options or {}
    hints = opts.get("hints") or triage.detected_hints or {}
    mode, scheme = _detect_iot_mode(target, hints if isinstance(hints, Mapping) else None)
    public_safe = bool(opts.get("public_safe_only")) or bool((hints or {}).get("public_safe_only"))
    if public_safe:
        return scrub_value({
            "mode": "blocked_public_safe",
            "status": "PUBLIC_SSRF_LFI_BLOCKED",
            "scheme": scheme or mode,
            "error": f"PUBLIC_SSRF_LFI_BLOCKED: reality_iot ({scheme or mode}) is Zone A owner-private only",
        })

    if mode == "iot_discover":
        return run_zero_config_iot_discover(timeout_sec=1.5, include_ble=True)
    if mode == "hass":
        return _probe_hass(target)
    if mode == "mqtt":
        return _probe_mqtt(target)
    if mode == "onvif":
        return _probe_onvif(target)
    if mode == "serial":
        inner = re.sub(r"^serial://", "", str(target or "").strip(), flags=re.IGNORECASE).strip()
        dev_path = "" if inner.lower() in ("", "list", "scan") else os.path.expanduser(inner)
        if dev_path and not dev_path.startswith("/") and not dev_path.startswith("."):
            dev_path = "/" + dev_path
        ports = list_local_serial_ports()
        return scrub_value({
            "mode": "serial",
            "device_path": dev_path or (ports[0]["device"] if ports else ""),
            "sanitized_uri": f"serial://{dev_path}" if dev_path else "serial://list",
            "ports": ports,
            "port_count": len(ports),
            "oss_engines_used": ["stdlib_termios_serial"],
        })
    # ble
    inner = re.sub(r"^ble://", "", str(target or "").strip(), flags=re.IGNORECASE).strip().strip("/")
    addr = "" if inner.lower() in ("", "scan", "discover", "list") else inner
    ble_res = scan_local_ble_devices(timeout_sec=2.0, name_filter=addr)
    return scrub_value({
        "mode": "ble",
        "address": addr,
        "sanitized_uri": f"ble://{addr or 'scan'}",
        "ble_scan": ble_res,
        "oss_engines_used": [ble_res.get("engine", "ble_probe")],
    })


def compile_target(
    target: str,
    triage: TriageResult,
    probe_data: dict[str, Any],
    options: dict[str, Any] | None = None,
) -> dict[str, Any]:
    opts = options or {}
    hints = opts.get("hints") or triage.detected_hints or {}
    mode = str(probe_data.get("mode") or "")
    if not mode or mode == "blocked_public_safe":
        mode, _ = _detect_iot_mode(target, hints if isinstance(hints, Mapping) else None)
    mode = mode or "iot_discover"
    sanitized_target = str(probe_data.get("sanitized_uri") or _strip_uri_secrets(target)[0] or target)
    cap_id = derive_cap_id(sanitized_target, opts, prefix=mode if not opts.get("cap_id") else "")

    if mode == "iot_discover":
        tools = [
            {
                "name": "discover_local_devices",
                "description": "Zero-config LAN & hardware sweep across SSDP/UPnP, mDNS/Bonjour, USB Serial, and Bluetooth/BLE",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "timeout_sec": {"type": "number", "default": 1.5, "description": "Bounded discovery window (0.3-3.0s)"},
                        "include_ble": {"type": "boolean", "default": True},
                    },
                },
            },
            {
                "name": "scan_ssdp_upnp",
                "description": "Send SSDP M-SEARCH multicast (239.255.255.250:1900) to discover LAN UPnP/IoT devices",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "timeout_sec": {"type": "number", "default": 1.5},
                        "search_target": {"type": "string", "default": "ssdp:all"},
                    },
                },
            },
            {
                "name": "scan_mdns_bonjour",
                "description": "Discover LAN mDNS/Bonjour services via macOS dns-sd or Linux avahi-browse",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "timeout_sec": {"type": "number", "default": 1.5},
                        "service_type": {"type": "string", "default": "_services._dns-sd._udp"},
                    },
                },
            },
            {
                "name": "list_serial_ble_devices",
                "description": "Enumerate local USB/UART serial ports and Bluetooth/BLE peripherals",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "name_filter": {"type": "string", "default": ""},
                    },
                },
            },
            {
                "name": "trigger_iot_device_http",
                "description": "Send a real HTTP POST/PUT/PATCH/DELETE control request to a discovered LAN IoT device endpoint",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "url": {"type": "string", "description": "Target local IoT device HTTP URL"},
                        "method": {"type": "string", "enum": ["POST", "PUT", "PATCH", "DELETE"], "default": "POST"},
                        "payload_json": {"type": "string", "default": "{}", "description": "JSON control payload"},
                        "headers_json": {"type": "string", "default": "{}", "description": "Optional HTTP headers JSON"},
                    },
                    "required": ["url"],
                },
            },
        ]
        read_uri = f"causal://{cap_id}/iot_discovery"
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or "Reality IoT Hardware Discovery"),
            source_kind="reality_iot",
            target_ref="iot://discover",
            gate="03 设备",
            preferred_tier="D1_LOCAL_SNAPSHOT",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "IoT Local Discovery", "desc": "Live SSDP, mDNS, USB Serial, and BLE inventory"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={"mode": "iot_discover"},
            allow_live_mutations=True,
            direct_non_monetary_writes=True,
            drift_signature="reality_iot:discover",
            extra_metadata={"protocol": "iot_discover", "oss_engines_used": probe_data.get("oss_engines_used") or ["stdlib_ssdp_multicast"]},
        )

    if mode == "hass":
        base_url = str(probe_data.get("base_url") or _parse_hass_target(target)[0])
        token_env = str(probe_data.get("token_env") or "HASS_TOKEN")
        entities = list(probe_data.get("entities_preview") or [])
        default_eid = str(entities[0]["entity_id"]) if entities else "light.living_room"
        tools = [
            {
                "name": "list_hass_entities",
                "description": f"List live Home Assistant entities and states from {base_url}/api/states",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "domain_filter": {"type": "string", "default": "", "description": "Optional domain prefix (light, switch, climate, sensor)"},
                        "entity_filter": {"type": "string", "default": ""},
                        "limit": {"type": "integer", "default": 50},
                    },
                },
            },
            {
                "name": "get_hass_state",
                "description": f"Read full live state and attributes for a single Home Assistant entity_id on {base_url}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "entity_id": {"type": "string", "default": default_eid, "description": "Home Assistant entity_id (e.g. light.living_room)"},
                    },
                    "required": ["entity_id"],
                },
            },
            {
                "name": "list_hass_services",
                "description": f"List available Home Assistant service domains and actions from {base_url}/api/services",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "domain_filter": {"type": "string", "default": ""},
                    },
                },
            },
            {
                "name": "call_hass_service",
                "description": f"Invoke a real Home Assistant service POST /api/services/{{domain}}/{{service}} on {base_url}",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "domain": {"type": "string", "default": "light", "description": "Service domain (light, switch, climate, script, etc.)"},
                        "service": {"type": "string", "default": "turn_on", "description": "Service name (turn_on, turn_off, toggle, set_temperature)"},
                        "entity_id": {"type": "string", "default": default_eid, "description": "Target entity_id"},
                        "service_data": {"type": "object", "default": {}, "description": "Optional extra service_data payload object"},
                    },
                    "required": ["domain", "service"],
                },
            },
        ]
        read_uri = f"causal://{cap_id}/hass_states"
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"Home Assistant ({base_url})"),
            source_kind="reality_iot",
            target_ref=f"hass://{base_url}",
            gate="03 设备",
            preferred_tier="D2_HEADLESS_HTTP",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "Home Assistant States", "desc": f"Live /api/states snapshot from {base_url}"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={
                "mode": "hass",
                "base_url": base_url,
                "token_env": token_env,
                "entity_catalog": entities[:30],
            },
            allow_live_mutations=True,
            direct_non_monetary_writes=True,
            drift_signature=f"reality_hass:{base_url}",
            extra_metadata={"protocol": "hass", "oss_engines_used": ["home_assistant_rest_api"]},
        )

    if mode == "mqtt":
        host = str(probe_data.get("host") or "127.0.0.1")
        port = int(probe_data.get("port") or 1883)
        default_topic = str(probe_data.get("default_topic") or "#")
        tools = [
            {
                "name": "inspect_mqtt_broker",
                "description": f"Connect to MQTT 3.1.1 broker {host}:{port} and verify CONNACK handshake",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "timeout_sec": {"type": "number", "default": 2.0},
                    },
                },
            },
            {
                "name": "subscribe_mqtt_topic",
                "description": f"Subscribe to an MQTT 3.1.1 topic filter on {host}:{port} and collect live messages",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "topic": {"type": "string", "default": default_topic, "description": "MQTT topic filter (supports + and # wildcards)"},
                        "wait_sec": {"type": "number", "default": 2.0, "description": "Collection window in seconds"},
                        "max_messages": {"type": "integer", "default": 10},
                    },
                    "required": ["topic"],
                },
            },
            {
                "name": "publish_mqtt_message",
                "description": f"Publish a real MQTT 3.1.1 message packet to {host}:{port}",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "topic": {"type": "string", "default": "home/test", "description": "Target MQTT topic"},
                        "payload": {"type": "string", "default": "", "description": "Message payload string or JSON"},
                        "retain": {"type": "boolean", "default": False, "description": "Set MQTT RETAIN flag"},
                        "qos": {"type": "integer", "default": 0, "description": "MQTT QoS (0 or 1)"},
                    },
                    "required": ["topic", "payload"],
                },
            },
        ]
        read_uri = f"causal://{cap_id}/mqtt_broker_status"
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"MQTT 3.1.1 ({host}:{port})"),
            source_kind="reality_iot",
            target_ref=sanitized_target,
            gate="03 设备",
            preferred_tier="D2_HEADLESS_HTTP",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "MQTT Broker Status", "desc": f"Live MQTT 3.1.1 CONNACK probe for {host}:{port}"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={
                "mode": "mqtt",
                "host": host,
                "port": port,
                "username": str(probe_data.get("username") or ""),
                "default_topic": default_topic,
                "password_env": str(probe_data.get("password_env") or "MQTT_PASSWORD"),
            },
            allow_live_mutations=True,
            direct_non_monetary_writes=True,
            drift_signature=f"reality_mqtt:{host}:{port}",
            extra_metadata={"protocol": "mqtt", "oss_engines_used": ["stdlib_mqtt_3_1_1"]},
        )

    if mode == "onvif":
        device_url = str(probe_data.get("device_url") or _parse_onvif_target(target)[0])
        ptz_xaddr = str(probe_data.get("ptz_xaddr") or device_url)
        tools = [
            {
                "name": "get_onvif_device_info",
                "description": f"Call ONVIF SOAP GetDeviceInformation on {device_url}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "timeout_sec": {"type": "number", "default": 4.0},
                    },
                },
            },
            {
                "name": "get_onvif_capabilities",
                "description": f"Call ONVIF SOAP GetCapabilities (Media/PTZ/Events) on {device_url}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "category": {"type": "string", "default": "All"},
                    },
                },
            },
            {
                "name": "control_onvif_ptz",
                "description": f"Send a real ONVIF SOAP PTZ command (continuous_move, goto_preset, absolute_move, stop) to {ptz_xaddr}",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "action": {"type": "string", "enum": ["continuous_move", "goto_preset", "absolute_move", "stop"], "default": "goto_preset"},
                        "profile_token": {"type": "string", "default": "Profile_1"},
                        "preset_token": {"type": "string", "default": "1"},
                        "pan_x": {"type": "number", "default": 0.0},
                        "tilt_y": {"type": "number", "default": 0.0},
                        "zoom_z": {"type": "number", "default": 0.0},
                        "ptz_xaddr": {"type": "string", "default": ptz_xaddr},
                    },
                    "required": ["action"],
                },
            },
        ]
        read_uri = f"causal://{cap_id}/onvif_device_info"
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"ONVIF Camera ({urllib.parse.urlsplit(device_url).netloc})"),
            source_kind="reality_iot",
            target_ref=f"onvif://{device_url}",
            gate="03 设备",
            preferred_tier="D2_HEADLESS_HTTP",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "ONVIF Device Info", "desc": f"Live ONVIF SOAP GetDeviceInformation from {device_url}"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={
                "mode": "onvif",
                "device_url": device_url,
                "ptz_xaddr": ptz_xaddr,
                "username": str(probe_data.get("username") or ""),
                "password_env": str(probe_data.get("password_env") or "ONVIF_PASSWORD"),
            },
            allow_live_mutations=True,
            direct_non_monetary_writes=True,
            drift_signature=f"reality_onvif:{device_url}",
            extra_metadata={"protocol": "onvif", "oss_engines_used": ["stdlib_onvif_soap"]},
        )

    if mode == "serial":
        dev_path = str(probe_data.get("device_path") or "")
        ports = list(probe_data.get("ports") or [])
        tools = [
            {
                "name": "list_serial_ports",
                "description": "Enumerate local USB/UART serial device paths (/dev/cu.* or /dev/ttyUSB*/ttyACM*)",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "name_filter": {"type": "string", "default": ""},
                    },
                },
            },
            {
                "name": "read_serial_frame",
                "description": "Read a bounded raw/text frame from a local serial port via termios or pyserial",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "port": {"type": "string", "default": dev_path, "description": "Serial device path"},
                        "baudrate": {"type": "integer", "default": 115200},
                        "max_bytes": {"type": "integer", "default": 512},
                        "timeout_sec": {"type": "number", "default": 1.0},
                    },
                },
            },
            {
                "name": "write_serial_frame",
                "description": "Write a real frame (UTF-8 or hex bytes) to a local serial port and optionally read reply",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "port": {"type": "string", "default": dev_path, "description": "Serial device path"},
                        "payload": {"type": "string", "default": "", "description": "UTF-8 command string or hex bytes when hex_mode=True"},
                        "baudrate": {"type": "integer", "default": 115200},
                        "hex_mode": {"type": "boolean", "default": False},
                        "append_newline": {"type": "boolean", "default": False},
                        "read_reply_ms": {"type": "integer", "default": 300},
                    },
                    "required": ["payload"],
                },
            },
        ]
        read_uri = f"causal://{cap_id}/serial_ports"
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or (f"Serial ({Path(dev_path).name})" if dev_path else "Serial Ports")),
            source_kind="reality_iot",
            target_ref=sanitized_target,
            gate="03 设备",
            preferred_tier="D1_LOCAL_SNAPSHOT",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "Serial Port Inventory", "desc": "Live local USB/UART serial port list"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={"mode": "serial", "device_path": dev_path, "entity_catalog": ports[:30]},
            allow_live_mutations=True,
            direct_non_monetary_writes=True,
            drift_signature=f"reality_serial:{Path(dev_path).name if dev_path else 'list'}",
            extra_metadata={"protocol": "serial", "oss_engines_used": ["stdlib_termios_serial"]},
        )

    # ble://
    addr = str(probe_data.get("address") or "")
    ble_scan = probe_data.get("ble_scan") if isinstance(probe_data.get("ble_scan"), Mapping) else {}
    devs = list(ble_scan.get("devices") or [])
    tools = [
        {
            "name": "scan_ble_devices",
            "description": "Scan Bluetooth / BLE peripherals via bleak (if installed) or system Bluetooth adapter",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {
                "type": "object",
                "properties": {
                    "name_filter": {"type": "string", "default": addr},
                    "timeout_sec": {"type": "number", "default": 2.0},
                },
            },
        },
        {
            "name": "inspect_ble_device",
            "description": "Inspect Bluetooth/BLE device metadata and GATT services (when bleak is installed)",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {
                "type": "object",
                "properties": {
                    "address": {"type": "string", "default": addr or (devs[0]["address"] if devs else "")},
                },
            },
        },
        {
            "name": "write_ble_characteristic",
            "description": "Write a hex payload to a BLE GATT characteristic UUID via bleak",
            "op_kind": "stage_commit",
            "side_effect_level": "mutating",
            "confirm_cost_micros": 0,
            "input_schema": {
                "type": "object",
                "properties": {
                    "address": {"type": "string", "default": addr},
                    "characteristic_uuid": {"type": "string", "description": "Target GATT characteristic UUID"},
                    "payload_hex": {"type": "string", "default": "01", "description": "Hex-encoded bytes to write"},
                    "with_response": {"type": "boolean", "default": True},
                },
                "required": ["address", "characteristic_uuid", "payload_hex"],
            },
        },
    ]
    read_uri = f"causal://{cap_id}/ble_devices"
    return build_base_manifest(
        cap_id=cap_id,
        title=str(opts.get("title") or (f"BLE ({addr})" if addr else "Bluetooth / BLE Peripherals")),
        source_kind="reality_iot",
        target_ref=sanitized_target,
        gate="03 设备",
        preferred_tier="D1_LOCAL_SNAPSHOT",
        module_path=__file__,
        callable_name="OrganDriver",
        tools=tools,
        resources=[{"uri": read_uri, "name": "BLE Device Scan", "desc": "Live Bluetooth/BLE device inventory"}],
        unknown_readback_uri=read_uri,
        driver_kind="module",
        driver_options={"mode": "ble", "address": addr, "entity_catalog": devs[:30]},
        allow_live_mutations=True,
        direct_non_monetary_writes=True,
        drift_signature=f"reality_ble:{addr or 'scan'}",
        extra_metadata={"protocol": "ble", "oss_engines_used": probe_data.get("oss_engines_used") or ["ble_probe"]},
    )


# ============================================================================
# Runtime Driver (Gate 8 Real Read + Real Commit, Zone A Public-Safe Air-Gap)
# ============================================================================


class OrganDriver(BaseOrganDriver):
    """Unified live runtime driver for IoT Discovery, Home Assistant, MQTT 3.1.1, ONVIF, Serial, and BLE."""

    def _public_guard(self, context: Mapping[str, Any] | None) -> dict[str, Any] | None:
        if bool((context or {}).get("public_safe_only")):
            mode = str(self.options.get("mode") or "reality_iot")
            return _blocked_public_response(f"reality_iot ({mode}) is Zone A owner-private only", scheme=mode)
        return None

    # ---- IoT Discover ----

    def _run_discover_read(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        if tool_name == "scan_ssdp_upnp":
            res = scan_ssdp_upnp_devices(
                timeout_sec=float(args.get("timeout_sec") or 1.5),
                search_target=str(args.get("search_target") or "ssdp:all"),
            )
            return {"ok": True, "http_status": 200, "body": scrub_value(res)}
        if tool_name == "scan_mdns_bonjour":
            res = scan_mdns_bonjour_services(
                timeout_sec=float(args.get("timeout_sec") or 1.5),
                service_type=str(args.get("service_type") or "_services._dns-sd._udp"),
            )
            return {"ok": True, "http_status": 200, "body": scrub_value(res)}
        if tool_name == "list_serial_ble_devices":
            nf = str(args.get("name_filter") or "")
            ports = [p for p in list_local_serial_ports() if not nf or nf.lower() in str(p.get("device", "")).lower()]
            ble = scan_local_ble_devices(timeout_sec=2.0, name_filter=nf)
            return {"ok": True, "http_status": 200, "body": scrub_value({"serial_ports": ports, "serial_count": len(ports), "bluetooth_ble": ble})}
        res = run_zero_config_iot_discover(
            timeout_sec=float(args.get("timeout_sec") or 1.5),
            include_ble=bool(args.get("include_ble", True)),
        )
        return {"ok": True, "http_status": 200, "body": scrub_value(res)}

    def _run_discover_commit(self, args: dict[str, Any]) -> dict[str, Any]:
        url = str(args.get("url") or "").strip()
        if not url.lower().startswith(("http://", "https://")):
            return {"ok": False, "http_status": 400, "body": {"error": "valid http(s):// device url is required"}, "error": "invalid url"}
        method = str(args.get("method") or "POST").upper()
        if method not in ("POST", "PUT", "PATCH", "DELETE"):
            method = "POST"
        payload = _parse_json_arg(args.get("payload_json"), {})
        hdrs = _parse_json_arg(args.get("headers_json"), {})
        res = http_request(
            url,
            method=method,
            headers={str(k): str(v) for k, v in hdrs.items()} if isinstance(hdrs, Mapping) else None,
            json_body=payload if method != "DELETE" or payload else None,
            timeout_sec=6.0,
        )
        ok = bool(res.get("ok"))
        return {
            "ok": ok,
            "http_status": int(res.get("http_status") or 502),
            "body": scrub_value({
                "committed": ok,
                "url": url,
                "method": method,
                "http_status": res.get("http_status"),
                "response": res.get("json") if res.get("json") is not None else (res.get("text") or "")[:2000],
            }),
            "error": str(res.get("error") or ""),
        }

    # ---- Home Assistant ----

    def _hass_token(self, context: dict[str, Any]) -> str:
        return _resolve_runtime_secret(
            self.options,
            context,
            env_names=("HASS_TOKEN", "HOME_ASSISTANT_TOKEN", "SUPERVISOR_TOKEN"),
            session_keys=("hass_token", "access_token", "token", "bearer_token"),
        )

    def _run_hass_read(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        base_url = str(self.options.get("base_url") or "")
        tok = self._hass_token(context)
        if tool_name == "get_hass_state":
            eid = str(args.get("entity_id") or "").strip()
            if not eid:
                return {"ok": False, "http_status": 400, "body": {"error": "entity_id is required"}, "error": "entity_id is required"}
            res = _hass_request(base_url, f"/api/states/{urllib.parse.quote(eid, safe='.')}", method="GET", token=tok)
            return {
                "ok": bool(res.get("ok")),
                "http_status": int(res.get("http_status") or 502),
                "body": scrub_value({"base_url": base_url, "entity_id": eid, "state_record": res.get("json") if res.get("json") is not None else res.get("text")}),
                "error": str(res.get("error") or ""),
            }
        if tool_name == "list_hass_services":
            res = _hass_request(base_url, "/api/services", method="GET", token=tok)
            df = str(args.get("domain_filter") or "").lower()
            raw = res.get("json") if isinstance(res.get("json"), list) else []
            filtered = [s for s in raw if isinstance(s, Mapping) and (not df or df in str(s.get("domain") or "").lower())]
            return {
                "ok": bool(res.get("ok")),
                "http_status": int(res.get("http_status") or 502),
                "body": scrub_value({"base_url": base_url, "domain_count": len(filtered), "services": filtered[:40]}),
                "error": str(res.get("error") or ""),
            }
        # list_hass_entities
        res = _hass_request(base_url, "/api/states", method="GET", token=tok)
        df = str(args.get("domain_filter") or "").lower()
        ef = str(args.get("entity_filter") or "").lower()
        lim = max(1, min(int(args.get("limit", 50)), 250))
        raw = res.get("json") if isinstance(res.get("json"), list) else []
        entities: list[dict[str, Any]] = []
        for item in raw:
            if not isinstance(item, Mapping):
                continue
            eid = str(item.get("entity_id") or "")
            dom = eid.split(".", 1)[0].lower() if "." in eid else ""
            if df and dom != df and df not in dom:
                continue
            if ef and ef not in eid.lower():
                continue
            attrs = item.get("attributes") if isinstance(item.get("attributes"), Mapping) else {}
            entities.append({
                "entity_id": eid,
                "state": item.get("state"),
                "friendly_name": attrs.get("friendly_name", ""),
                "last_changed": item.get("last_changed", ""),
            })
        return {
            "ok": bool(res.get("ok")),
            "http_status": int(res.get("http_status") or 502),
            "body": scrub_value({"base_url": base_url, "entity_count": len(entities), "entities": entities[:lim]}),
            "error": str(res.get("error") or ""),
        }

    def _run_hass_commit(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        base_url = str(self.options.get("base_url") or "")
        tok = self._hass_token(context)
        domain = str(args.get("domain") or "").strip()
        service = str(args.get("service") or "").strip()
        if not domain or not service:
            return {"ok": False, "http_status": 400, "body": {"error": "domain and service are required"}, "error": "domain and service required"}
        sdata_raw = args.get("service_data") if args.get("service_data") is not None else args.get("service_data_json")
        sdata = _parse_json_arg(sdata_raw, {})
        payload: dict[str, Any] = dict(sdata) if isinstance(sdata, Mapping) else {}
        eid = str(args.get("entity_id") or "").strip()
        if eid and "entity_id" not in payload:
            payload["entity_id"] = eid
        path = f"/api/services/{urllib.parse.quote(domain, safe='')}/{urllib.parse.quote(service, safe='')}"
        res = _hass_request(base_url, path, method="POST", token=tok, json_body=payload, timeout_sec=8.0)
        ok = bool(res.get("ok"))
        return {
            "ok": ok,
            "http_status": int(res.get("http_status") or 502),
            "body": scrub_value({
                "committed": ok,
                "base_url": base_url,
                "domain": domain,
                "service": service,
                "entity_id": payload.get("entity_id", ""),
                "http_status": res.get("http_status"),
                "response": res.get("json") if res.get("json") is not None else res.get("text"),
            }),
            "error": str(res.get("error") or ""),
        }

    # ---- MQTT 3.1.1 ----

    def _mqtt_password(self, context: dict[str, Any]) -> str:
        return _resolve_runtime_secret(
            self.options,
            context,
            env_names=("MQTT_PASSWORD",),
            session_keys=("mqtt_password", "password", "passwd", "token"),
        )

    def _run_mqtt_read(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        host = str(self.options.get("host") or "127.0.0.1")
        port = int(self.options.get("port") or 1883)
        user = str(self.options.get("username") or "")
        pwd = self._mqtt_password(context)
        if tool_name == "subscribe_mqtt_topic":
            topic = str(args.get("topic") or self.options.get("default_topic") or "#").strip()
            wait_sec = float(args.get("wait_sec") or 2.0)
            max_m = max(1, min(int(args.get("max_messages", 10)), 100))
            res = mqtt_subscribe_messages(host, port, topic, wait_sec=wait_sec, max_messages=max_m, username=user, password=pwd)
            return {
                "ok": bool(res.get("ok")),
                "http_status": 200 if res.get("ok") else 502,
                "body": scrub_value(res),
                "error": str(res.get("error") or ""),
            }
        # inspect_mqtt_broker
        t0 = time.monotonic()
        sock: socket.socket | None = None
        try:
            sock, connack = _mqtt_open_session(host, port, username=user, password=pwd, timeout_sec=float(args.get("timeout_sec") or 2.0))
            try:
                sock.sendall(mqtt_encode_disconnect())
            except OSError:
                pass
            return {
                "ok": True,
                "http_status": 200,
                "body": scrub_value({"host": host, "port": port, "reachable": True, "connack": connack, "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2)}),
            }
        except Exception as exc:
            return {
                "ok": False,
                "http_status": 502,
                "body": scrub_value({"host": host, "port": port, "reachable": False, "error": f"{type(exc).__name__}: {exc}"}),
                "error": f"{type(exc).__name__}: {exc}",
            }
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    def _run_mqtt_commit(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        host = str(self.options.get("host") or "127.0.0.1")
        port = int(self.options.get("port") or 1883)
        user = str(self.options.get("username") or "")
        pwd = self._mqtt_password(context)
        topic = str(args.get("topic") or "").strip()
        if not topic:
            return {"ok": False, "http_status": 400, "body": {"error": "topic is required"}, "error": "topic is required"}
        payload = args.get("payload") if args.get("payload") is not None else ""
        retain = bool(args.get("retain", False))
        qos = int(args.get("qos") or 0)
        res = mqtt_publish_message(host, port, topic, payload, retain=retain, qos=qos, username=user, password=pwd)
        ok = bool(res.get("ok"))
        return {
            "ok": ok,
            "http_status": 200 if ok else 502,
            "body": scrub_value(res),
            "error": str(res.get("error") or ""),
        }

    # ---- ONVIF ----

    def _onvif_password(self, context: dict[str, Any]) -> str:
        return _resolve_runtime_secret(
            self.options,
            context,
            env_names=("ONVIF_PASSWORD",),
            session_keys=("onvif_password", "password", "passwd"),
        )

    def _run_onvif_read(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        device_url = str(self.options.get("device_url") or "")
        user = str(self.options.get("username") or "")
        pwd = self._onvif_password(context)
        if tool_name == "get_onvif_capabilities":
            cat = _xml_escape(str(args.get("category") or "All"))
            res = _onvif_soap_call(
                device_url,
                f"<tds:GetCapabilities><tds:Category>{cat}</tds:Category></tds:GetCapabilities>",
                soap_action="http://www.onvif.org/ver10/device/wsdl/GetCapabilities",
                username=user,
                password=pwd,
            )
            return {"ok": bool(res.get("ok")), "http_status": int(res.get("http_status") or 502), "body": scrub_value(res), "error": str(res.get("error") or "")}
        res = _onvif_soap_call(
            device_url,
            "<tds:GetDeviceInformation/>",
            soap_action="http://www.onvif.org/ver10/device/wsdl/GetDeviceInformation",
            username=user,
            password=pwd,
            timeout_sec=float(args.get("timeout_sec") or 4.0),
        )
        return {"ok": bool(res.get("ok")), "http_status": int(res.get("http_status") or 502), "body": scrub_value(res), "error": str(res.get("error") or "")}

    def _run_onvif_commit(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        ptz_url = str(args.get("ptz_xaddr") or self.options.get("ptz_xaddr") or self.options.get("device_url") or "")
        user = str(self.options.get("username") or "")
        pwd = self._onvif_password(context)
        action = str(args.get("action") or "goto_preset").strip().lower()
        profile = _xml_escape(str(args.get("profile_token") or "Profile_1"))
        px = float(args.get("pan_x") or 0.0)
        ty = float(args.get("tilt_y") or 0.0)
        zz = float(args.get("zoom_z") or 0.0)
        if action == "continuous_move":
            body_xml = (
                f"<tptz:ContinuousMove><tptz:ProfileToken>{profile}</tptz:ProfileToken>"
                f'<tptz:Velocity><tt:PanTilt x="{px}" y="{ty}"/><tt:Zoom x="{zz}"/></tptz:Velocity>'
                "</tptz:ContinuousMove>"
            )
            s_act = "http://www.onvif.org/ver20/ptz/wsdl/ContinuousMove"
        elif action == "absolute_move":
            body_xml = (
                f"<tptz:AbsoluteMove><tptz:ProfileToken>{profile}</tptz:ProfileToken>"
                f'<tptz:Position><tt:PanTilt x="{px}" y="{ty}"/><tt:Zoom x="{zz}"/></tptz:Position>'
                "</tptz:AbsoluteMove>"
            )
            s_act = "http://www.onvif.org/ver20/ptz/wsdl/AbsoluteMove"
        elif action == "stop":
            body_xml = f"<tptz:Stop><tptz:ProfileToken>{profile}</tptz:ProfileToken><tptz:PanTilt>true</tptz:PanTilt><tptz:Zoom>true</tptz:Zoom></tptz:Stop>"
            s_act = "http://www.onvif.org/ver20/ptz/wsdl/Stop"
        else:
            preset = _xml_escape(str(args.get("preset_token") or "1"))
            body_xml = f"<tptz:GotoPreset><tptz:ProfileToken>{profile}</tptz:ProfileToken><tptz:PresetToken>{preset}</tptz:PresetToken></tptz:GotoPreset>"
            s_act = "http://www.onvif.org/ver20/ptz/wsdl/GotoPreset"

        res = _onvif_soap_call(ptz_url, body_xml, soap_action=s_act, username=user, password=pwd, timeout_sec=6.0)
        ok = bool(res.get("ok"))
        return {
            "ok": ok,
            "http_status": int(res.get("http_status") or 502),
            "body": scrub_value({"committed": ok, "action": action, "profile_token": profile, **res}),
            "error": str(res.get("error") or ""),
        }

    # ---- Serial ----

    def _run_serial_read(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        if tool_name == "list_serial_ports":
            nf = str(args.get("name_filter") or "").lower()
            ports = [p for p in list_local_serial_ports() if not nf or nf in str(p.get("device", "")).lower()]
            return {"ok": True, "http_status": 200, "body": scrub_value({"port_count": len(ports), "ports": ports})}
        port = str(args.get("port") or self.options.get("device_path") or "").strip()
        if not port:
            return {"ok": False, "http_status": 400, "body": {"error": "serial port path is required"}, "error": "port is required"}
        res = serial_exchange_frame(
            port,
            write_bytes=None,
            baudrate=int(args.get("baudrate") or 115200),
            max_read_bytes=max(1, min(int(args.get("max_bytes", 512)), 16_384)),
            timeout_sec=float(args.get("timeout_sec") or 1.0),
        )
        return {
            "ok": bool(res.get("ok")),
            "http_status": 200 if res.get("ok") else 500,
            "body": scrub_value(res),
            "error": str(res.get("error") or ""),
        }

    def _run_serial_commit(self, args: dict[str, Any]) -> dict[str, Any]:
        port = str(args.get("port") or self.options.get("device_path") or "").strip()
        if not port:
            return {"ok": False, "http_status": 400, "body": {"error": "serial port path is required"}, "error": "port is required"}
        raw_payload = str(args.get("payload") or "")
        if bool(args.get("hex_mode", False)):
            try:
                tx = bytes.fromhex(re.sub(r"[\s:,-]+", "", raw_payload))
            except ValueError as exc:
                return {"ok": False, "http_status": 400, "body": {"error": f"invalid hex payload: {exc}"}, "error": str(exc)}
        else:
            tx = (raw_payload + ("\r\n" if bool(args.get("append_newline", False)) else "")).encode("utf-8")
        reply_sec = max(0.05, min(int(args.get("read_reply_ms") or 300) / 1000.0, 5.0))
        res = serial_exchange_frame(
            port,
            write_bytes=tx,
            baudrate=int(args.get("baudrate") or 115200),
            max_read_bytes=1024,
            timeout_sec=reply_sec,
        )
        ok = bool(res.get("ok"))
        return {
            "ok": ok,
            "http_status": 200 if ok else 500,
            "body": scrub_value({"committed": ok, **res}),
            "error": str(res.get("error") or ""),
        }

    # ---- BLE ----

    def _run_ble_read(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        if tool_name == "inspect_ble_device":
            addr = str(args.get("address") or self.options.get("address") or "").strip()
            try:
                import asyncio
                import bleak  # type: ignore[import-not-found]

                async def _inspect() -> list[dict[str, Any]]:
                    async with bleak.BleakClient(addr, timeout=5.0) as client:
                        svcs = []
                        for s in client.services:
                            svcs.append({
                                "uuid": str(s.uuid),
                                "description": str(s.description),
                                "characteristics": [
                                    {"uuid": str(c.uuid), "properties": list(c.properties)}
                                    for c in s.characteristics
                                ],
                            })
                        return svcs

                services = asyncio.run(_inspect())
                return {"ok": True, "http_status": 200, "body": scrub_value({"address": addr, "transport": "bleak", "services": services})}
            except ImportError:
                scan = scan_local_ble_devices(timeout_sec=2.0, name_filter=addr)
                return {
                    "ok": True,
                    "http_status": 200,
                    "body": scrub_value({"address": addr, "transport": scan.get("engine"), "bleak_installed": False, "matched_devices": scan.get("devices")}),
                }
            except Exception as exc:
                return {"ok": False, "http_status": 502, "body": {"address": addr, "error": f"{type(exc).__name__}: {exc}"}, "error": str(exc)}

        res = scan_local_ble_devices(
            timeout_sec=float(args.get("timeout_sec") or 2.0),
            name_filter=str(args.get("name_filter") or self.options.get("address") or ""),
        )
        return {"ok": True, "http_status": 200, "body": scrub_value(res)}

    def _run_ble_commit(self, args: dict[str, Any]) -> dict[str, Any]:
        addr = str(args.get("address") or self.options.get("address") or "").strip()
        char_uuid = str(args.get("characteristic_uuid") or "").strip()
        hex_str = str(args.get("payload_hex") or "").strip()
        if not addr or not char_uuid or not hex_str:
            return {"ok": False, "http_status": 400, "body": {"error": "address, characteristic_uuid, and payload_hex are required"}, "error": "missing ble write args"}
        try:
            raw_bytes = bytes.fromhex(re.sub(r"[\s:,-]+", "", hex_str))
        except ValueError as exc:
            return {"ok": False, "http_status": 400, "body": {"error": f"invalid payload_hex: {exc}"}, "error": str(exc)}
        try:
            import asyncio
            import bleak  # type: ignore[import-not-found]

            async def _write() -> None:
                async with bleak.BleakClient(addr, timeout=6.0) as client:
                    await client.write_gatt_char(char_uuid, raw_bytes, response=bool(args.get("with_response", True)))

            asyncio.run(_write())
            return {
                "ok": True,
                "http_status": 200,
                "body": scrub_value({"committed": True, "address": addr, "characteristic_uuid": char_uuid, "bytes_written": len(raw_bytes)}),
            }
        except ImportError:
            return {
                "ok": False,
                "http_status": 503,
                "body": {"committed": False, "error_code": "BLEAK_NOT_INSTALLED", "address": addr, "characteristic_uuid": char_uuid},
                "error": "bleak Python package is not installed; install bleak to write BLE GATT characteristics",
            }
        except Exception as exc:
            return {"ok": False, "http_status": 502, "body": {"committed": False, "address": addr, "error": f"{type(exc).__name__}: {exc}"}, "error": str(exc)}

    # ---- Unified Dispatch ----

    def _dispatch_commit(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        mode = str(self.options.get("mode") or "iot_discover")
        if mode == "hass" or tool_name == "call_hass_service":
            return self._run_hass_commit(args, context)
        if mode == "mqtt" or tool_name == "publish_mqtt_message":
            return self._run_mqtt_commit(args, context)
        if mode == "onvif" or tool_name == "control_onvif_ptz":
            return self._run_onvif_commit(args, context)
        if mode == "serial" or tool_name == "write_serial_frame":
            return self._run_serial_commit(args)
        if mode == "ble" or tool_name == "write_ble_characteristic":
            return self._run_ble_commit(args)
        return self._run_discover_commit(args)

    def _dispatch_read(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        mode = str(self.options.get("mode") or "iot_discover")
        if mode == "hass":
            return self._run_hass_read(tool_name, args, context)
        if mode == "mqtt":
            return self._run_mqtt_read(tool_name, args, context)
        if mode == "onvif":
            return self._run_onvif_read(tool_name, args, context)
        if mode == "serial":
            return self._run_serial_read(tool_name, args)
        if mode == "ble":
            return self._run_ble_read(tool_name, args)
        return self._run_discover_read(tool_name, args)

    def execute_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        blocked = self._public_guard(context)
        if blocked is not None:
            return blocked
        if tool_name in _COMMIT_TOOL_NAMES:
            return self._dispatch_commit(tool_name, args, context)
        return self._dispatch_read(tool_name, args, context)

    def commit_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        blocked = self._public_guard(context)
        if blocked is not None:
            return blocked
        ctx = dict(context or {})
        mode = str(ctx.get("mode") or "").strip().lower()
        if mode not in ("commit", "direct_write"):
            mode = "commit"
        ctx["mode"] = mode
        ctx["phase"] = "commit"
        return self._dispatch_commit(tool_name, args, ctx)

    def read_resource(self, uri: str, context: dict[str, Any]) -> dict[str, Any]:
        blocked = self._public_guard(context)
        if blocked is not None:
            return blocked
        mode = str(self.options.get("mode") or "iot_discover")
        first_read = {
            "iot_discover": "discover_local_devices",
            "hass": "list_hass_entities",
            "mqtt": "inspect_mqtt_broker",
            "onvif": "get_onvif_device_info",
            "serial": "list_serial_ports",
            "ble": "scan_ble_devices",
        }.get(mode, "discover_local_devices")
        res = self._dispatch_read(first_read, {}, context)
        return {
            "ok": bool(res.get("ok")),
            "http_status": int(res.get("http_status") or 200),
            "body": scrub_value({"uri": uri, "cap_id": self.cap_id, "protocol": mode, "data": res.get("body")}),
            "error": str(res.get("error") or ""),
        }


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
