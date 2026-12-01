"""Swallow-Anything v3.0.0 (Apex Overdrive) comprehensive verification suite.

Covers all 4 V3 Overdrive Axes cleanly on BOTH macOS and Linux CI (stdlib only):
  - Axis 1A: ShadowRecorder (IN_PAGE_SPY_JS, infer_causal_chain, chained live POST
             compilation + Gate 8, record_mitmdump_session har_in without CA/proxy,
             record_mac_session on macOS) & AppApiExtractor (synthetic APK + Electron ASAR
             extraction & crystallization into live working drivers).
  - Axis 1B: organ_deep_protocols (<0.1ms triage for 10 schemes, live AF_UNIX HTTP
             GET/POST commit_tool, live Redis RESP GET/SET/DEL + zero-leak password,
             Zone B public_safe_only -> PUBLIC_SSRF_LFI_BLOCKED).
  - Axis 2B: organ_reality_iot (<0.1ms triage for 6 schemes, pure-stdlib MQTT 3.1.1
             CONNECT/PUBLISH/SUBSCRIBE round-trip, live Home Assistant /api/states +
             call_service commit_tool, Zone B public_safe_only -> PUBLIC_SSRF_LFI_BLOCKED).
  - Axis 2A: MassDevourer (concurrent HTTP + SQLite + bad-target fault isolation) &
             ArsenalBridge (clean empty-dir degradation + synthetic/host indexing).
  - Axis 3:  ReactiveWatcher (deterministic 0-token evaluate_predicate across all
             operators & compounds, zero eval() AST check, end-to-end fs_watch,
             poll_diff, live webhook + anti-storm cooldown_sec / dedupe_sec, valid
             launchd plistlib XML).
  - Axis 4:  WebConsole (live HTTP port=0 across /, /health, /api/overview, /api/search,
             /api/watch, /api/bench, /v1/tools with 0 secret leaks), ClientSetup
             (--dry-run preview + --apply against temp --config-root with .bak backups
             & existing server preservation), CodeModeMCP V3 (<=4 tools, <4096 B,
             /v1/tools OpenAI Tools JSON, tasks/create -> tasks/get Async Tasks), and
             BenchmarkSuite (token_reduction_pct > 80%, gate_8_catch_rate == 1.0).

Run with: ``python3 -B tests/test_apex_v3.py -v``
"""

from __future__ import annotations

import ast
import json
import os
import plistlib
import secrets
import shutil
import socket
import sqlite3
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))

from mcpifier import (  # noqa: E402
    QuintetRuntimeShell,
    load_package,
)
from mcpifier.cap_ir import _contains_pan_or_cvv  # noqa: E402
from mcpifier.triage_swallower import OrganRegistry, classify_target, swallow_target  # noqa: E402
from runtime.app_api_extractor import AppApiExtractor, crystallize_app_apis, extract_app_apis  # noqa: E402
from runtime.arsenal_bridge import ArsenalBridge  # noqa: E402
from runtime.benchmark_suite import BenchmarkSuite, run_benchmark_suite  # noqa: E402
from runtime.client_setup import ClientSetup  # noqa: E402
from runtime.code_mode_mcp import CodeModeEngine, CodeModeMcpCore, serve_http  # noqa: E402
from runtime.hot_swallow_factory import HotSwallowFactory  # noqa: E402
from runtime.mass_devourer import MassDevourer  # noqa: E402
from runtime.reactive_watcher import ReactiveWatcher, evaluate_predicate  # noqa: E402
from runtime.shadow_recorder import (  # noqa: E402
    IN_PAGE_SPY_JS,
    ShadowRecorder,
    compile_recording_to_package,
    infer_causal_chain,
    record_mitmdump_session,
)
from runtime.web_console import create_console_server  # noqa: E402
from tests import judge_audit_harness as jah  # noqa: E402

IS_MAC = sys.platform == "darwin"
HAS_OSASCRIPT = IS_MAC and Path("/usr/bin/osascript").exists()

# Synthesized at runtime so static secret scanners see zero literal secrets.
FAKE_BEARER = "tok" + "_test_bearer_998877665544"
FAKE_REDIS_PWD = "red" + "is_secret_pass_42"
FAKE_HASS_TOK = "ha" + "_long_lived_token_abc123456"
FAKE_SK2 = "sk2" + "_syntheticLeakCheck0123456789"


def _http_json(
    url: str,
    *,
    method: str = "GET",
    body: Any = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, Any, str]:
    """Simple proxy-free stdlib HTTP helper for local test servers."""
    hdrs = dict(headers or {})
    data: bytes | None = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
            except Exception:
                parsed = None
            return int(resp.status), parsed, raw
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = None
        return int(exc.code), parsed, raw


# ============================================================================
# Pure-Stdlib Local Mock Servers & Synthetic Fixtures
# ============================================================================


class _StatefulChainApi:
    """Stateful 3-step CSRF -> Create Order -> Read Order HTTP mock server.

    Issues a FRESH per-call CSRF token on every ``POST /auth/csrf`` and strictly
    validates that ``POST /orders`` echoes the latest live CSRF token in both
    the ``X-CSRF-Token`` header and JSON body — proving live runtime binding
    instead of static replay.
    """

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.csrf_counter = 0
        self.active_csrfs: set[str] = set()
        self.active_sessions: set[str] = set()
        self.orders: dict[str, dict[str, Any]] = {}
        self.requests: list[dict[str, Any]] = []
        api = self

        class _H(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send(self, code: int, obj: Any) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _read_json(self) -> Any:
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                if not raw:
                    return {}
                try:
                    return json.loads(raw.decode("utf-8"))
                except Exception:
                    return {"raw": raw.decode("utf-8", errors="replace")}

            def do_POST(self) -> None:  # noqa: N802
                body = self._read_json()
                with api.lock:
                    api.requests.append(
                        {
                            "method": "POST",
                            "path": self.path,
                            "csrf_header": self.headers.get("X-CSRF-Token", ""),
                            "body": body,
                        }
                    )
                if self.path.startswith("/auth/csrf"):
                    with api.lock:
                        api.csrf_counter += 1
                        csrf = f"live_csrf_{api.csrf_counter:04d}_{secrets.token_hex(3)}"
                        sess = f"live_sess_{api.csrf_counter:04d}_{secrets.token_hex(3)}"
                        api.active_csrfs.add(csrf)
                        api.active_sessions.add(sess)
                    self._send(200, {"csrf_token": csrf, "session_id": sess, "ttl": 300})
                    return

                if self.path.startswith("/orders"):
                    hdr_csrf = self.headers.get("X-CSRF-Token", "")
                    body_csrf = str((body or {}).get("csrf") or "")
                    with api.lock:
                        valid = bool(hdr_csrf) and hdr_csrf == body_csrf and hdr_csrf in api.active_csrfs
                        if not valid:
                            self._send(403, {"error": "invalid_csrf", "got_header": hdr_csrf, "got_body": body_csrf})
                            return
                        oid = f"ord_{len(api.orders) + 101}_{secrets.token_hex(2)}"
                        rec = {
                            "order_id": oid,
                            "item": (body or {}).get("item", "unknown"),
                            "qty": (body or {}).get("qty", 1),
                            "csrf_used": hdr_csrf,
                            "status": "created",
                        }
                        api.orders[oid] = rec
                    self._send(201, rec)
                    return

                if self.path.startswith("/api/v1/items") or self.path.startswith("/v1/notes"):
                    with api.lock:
                        oid = f"itm_{len(api.orders) + 1}"
                        rec = {"id": oid, "created": True, "payload": body}
                        api.orders[oid] = rec
                    self._send(201, rec)
                    return

                self._send(200, {"ok": True, "path": self.path, "echo": body})

            def do_GET(self) -> None:  # noqa: N802
                with api.lock:
                    api.requests.append({"method": "GET", "path": self.path})
                path_only, _, qs = self.path.partition("?")
                if path_only.startswith("/orders/"):
                    oid = path_only.split("/orders/", 1)[1].strip("/")
                    with api.lock:
                        rec = api.orders.get(oid)
                    if not rec:
                        self._send(404, {"error": "order_not_found", "order_id": oid})
                        return
                    self._send(200, {**rec, "confirmed": True, "query": qs})
                    return
                if path_only.startswith("/api/v1/items") or path_only.startswith("/v1/notes"):
                    with api.lock:
                        items = list(api.orders.values()) or [{"id": "seed_1", "name": "alpha"}]
                    self._send(200, {"items": items, "count": len(items)})
                    return
                self._send(200, {"ok": True, "path": path_only, "service": "v3-qa-mock"})

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


class _UnixHttpServer:
    """Pure-stdlib AF_UNIX HTTP/1.1 server supporting GET and POST JSON mutations."""

    def __init__(self, sock_path: Path) -> None:
        self.sock_path = sock_path
        if self.sock_path.exists():
            self.sock_path.unlink()
        self.lock = threading.Lock()
        self.records: list[dict[str, Any]] = [{"id": 1, "name": "boot"}]
        self.requests: list[dict[str, Any]] = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(self.sock_path))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(3.0)
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 65536:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
            if b"\r\n\r\n" not in buf:
                return
            head_raw, rest = buf.split(b"\r\n\r\n", 1)
            lines = head_raw.decode("iso-8859-1", errors="replace").split("\r\n")
            req_line = lines[0].split(" ")
            method = req_line[0].upper() if req_line else "GET"
            path = req_line[1] if len(req_line) > 1 else "/"
            hdrs: dict[str, str] = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    hdrs[k.strip().lower()] = v.strip()
            clen = int(hdrs.get("content-length") or 0)
            while len(rest) < clen:
                more = conn.recv(4096)
                if not more:
                    break
                rest += more
            body_obj: Any = None
            if rest[:clen]:
                try:
                    body_obj = json.loads(rest[:clen].decode("utf-8"))
                except Exception:
                    body_obj = rest[:clen].decode("utf-8", errors="replace")

            with self.lock:
                self.requests.append({"method": method, "path": path, "body": body_obj})
                if method == "POST":
                    new_rec = {"id": len(self.records) + 1, "payload": body_obj}
                    self.records.append(new_rec)
                    status_line = "HTTP/1.1 201 Created"
                    resp_obj: Any = {"created": True, "record": new_rec, "total": len(self.records)}
                else:
                    status_line = "HTTP/1.1 200 OK"
                    resp_obj = {"ok": True, "path": path, "records": list(self.records)}

            raw = json.dumps(resp_obj).encode("utf-8")
            resp = (
                f"{status_line}\r\n"
                "Content-Type: application/json\r\n"
                f"Content-Length: {len(raw)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii") + raw
            conn.sendall(resp)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)
        try:
            if self.sock_path.exists():
                self.sock_path.unlink()
        except OSError:
            pass


class _MockRedisRespServer:
    """Tiny pure-stdlib TCP Redis RESP2 server supporting AUTH/PING/INFO/SCAN/KEYS/GET/SET/DEL."""

    def __init__(self, password: str = "") -> None:
        self.password = password
        self.lock = threading.Lock()
        self.store: dict[str, str] = {"seed:key": "hello_redis_v3"}
        self.commands: list[list[str]] = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = int(self._sock.getsockname()[1])
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    @staticmethod
    def _readline(rfile: Any) -> bytes:
        return rfile.readline()

    def _read_cmd(self, rfile: Any) -> list[str] | None:
        first = self._readline(rfile)
        if not first:
            return None
        if not first.startswith(b"*"):
            return first.decode("utf-8", errors="replace").strip().split()
        n = int(first[1:].strip())
        parts: list[str] = []
        for _ in range(n):
            hdr = self._readline(rfile)
            if not hdr.startswith(b"$"):
                return None
            blen = int(hdr[1:].strip())
            data = rfile.read(blen + 2)[:blen]
            parts.append(data.decode("utf-8", errors="replace"))
        return parts

    @staticmethod
    def _bulk(val: str | None) -> bytes:
        if val is None:
            return b"$-1\r\n"
        b = val.encode("utf-8")
        return f"${len(b)}\r\n".encode("ascii") + b + b"\r\n"

    def _handle(self, conn: socket.socket) -> None:
        authed = not bool(self.password)
        try:
            conn.settimeout(3.0)
            rfile = conn.makefile("rb")
            while True:
                cmd = self._read_cmd(rfile)
                if not cmd:
                    break
                op = cmd[0].upper()
                with self.lock:
                    self.commands.append(cmd)
                if op == "AUTH":
                    supplied = cmd[-1] if len(cmd) >= 2 else ""
                    if supplied == self.password:
                        authed = True
                        conn.sendall(b"+OK\r\n")
                    else:
                        conn.sendall(b"-WRONGPASS invalid password\r\n")
                    continue
                if not authed:
                    conn.sendall(b"-NOAUTH Authentication required.\r\n")
                    continue
                if op == "PING":
                    conn.sendall(b"+PONG\r\n")
                elif op == "SELECT":
                    conn.sendall(b"+OK\r\n")
                elif op == "INFO":
                    conn.sendall(self._bulk("# Server\r\nredis_version:7.2.0-mock\r\n"))
                elif op == "GET":
                    key = cmd[1] if len(cmd) > 1 else ""
                    with self.lock:
                        val = self.store.get(key)
                    conn.sendall(self._bulk(val))
                elif op == "SET":
                    key = cmd[1] if len(cmd) > 1 else ""
                    val = cmd[2] if len(cmd) > 2 else ""
                    with self.lock:
                        self.store[key] = val
                    conn.sendall(b"+OK\r\n")
                elif op == "DEL":
                    removed = 0
                    with self.lock:
                        for k in cmd[1:]:
                            if k in self.store:
                                del self.store[k]
                                removed += 1
                    conn.sendall(f":{removed}\r\n".encode("ascii"))
                elif op == "SCAN":
                    with self.lock:
                        keys = sorted(self.store.keys())
                    resp = b"*2\r\n" + self._bulk("0") + f"*{len(keys)}\r\n".encode("ascii")
                    for k in keys:
                        resp += self._bulk(k)
                    conn.sendall(resp)
                elif op == "KEYS":
                    with self.lock:
                        keys = sorted(self.store.keys())
                    resp = f"*{len(keys)}\r\n".encode("ascii")
                    for k in keys:
                        resp += self._bulk(k)
                    conn.sendall(resp)
                else:
                    conn.sendall(b"+OK\r\n")
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


class _MockMqttBroker:
    """Tiny pure-stdlib TCP MQTT 3.1.1 broker (CONNECT/PUBLISH/SUBSCRIBE/DISCONNECT)."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.retained: dict[str, bytes] = {}
        self.events: list[dict[str, Any]] = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = int(self._sock.getsockname()[1])
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    @staticmethod
    def _recv_exact(conn: socket.socket, n: int) -> bytes:
        out = bytearray()
        while len(out) < n:
            chunk = conn.recv(n - len(out))
            if not chunk:
                raise EOFError("closed")
            out.extend(chunk)
        return bytes(out)

    @classmethod
    def _read_packet(cls, conn: socket.socket) -> tuple[int, int, bytes]:
        fh = cls._recv_exact(conn, 1)[0]
        ptype = fh >> 4
        flags = fh & 0x0F
        mult = 1
        rlen = 0
        while True:
            b = cls._recv_exact(conn, 1)[0]
            rlen += (b & 0x7F) * mult
            if (b & 0x80) == 0:
                break
            mult *= 128
        body = cls._recv_exact(conn, rlen) if rlen else b""
        return ptype, flags, body

    @staticmethod
    def _enc_rem_len(n: int) -> bytes:
        out = bytearray()
        while True:
            d = n % 128
            n //= 128
            if n > 0:
                d |= 0x80
            out.append(d)
            if n == 0:
                break
        return bytes(out)

    @classmethod
    def _build_publish(cls, topic: str, payload: bytes) -> bytes:
        tb = topic.encode("utf-8")
        body = struct.pack("!H", len(tb)) + tb + payload
        return bytes([0x30]) + cls._enc_rem_len(len(body)) + body

    @staticmethod
    def _topic_matches(sub_filter: str, topic: str) -> bool:
        if sub_filter in ("#", topic):
            return True
        if sub_filter.endswith("/#"):
            return topic.startswith(sub_filter[:-1]) or topic == sub_filter[:-2]
        return False

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(3.0)
            while True:
                ptype, flags, body = self._read_packet(conn)
                if ptype == 1:  # CONNECT
                    with self.lock:
                        self.events.append({"packet": "CONNECT"})
                    conn.sendall(bytes([0x20, 0x02, 0x00, 0x00]))  # CONNACK accepted
                elif ptype == 3:  # PUBLISH
                    tlen = struct.unpack("!H", body[:2])[0]
                    topic = body[2 : 2 + tlen].decode("utf-8", errors="replace")
                    pos = 2 + tlen
                    qos = (flags >> 1) & 0x03
                    pkt_id = 0
                    if qos > 0:
                        pkt_id = struct.unpack("!H", body[pos : pos + 2])[0]
                        pos += 2
                    payload = body[pos:]
                    with self.lock:
                        self.events.append({"packet": "PUBLISH", "topic": topic, "qos": qos, "payload": payload.decode("utf-8", errors="replace")})
                        self.retained[topic] = payload
                    if qos == 1:
                        conn.sendall(bytes([0x40, 0x02]) + struct.pack("!H", pkt_id))  # PUBACK
                elif ptype == 8:  # SUBSCRIBE
                    pkt_id = struct.unpack("!H", body[:2])[0]
                    tlen = struct.unpack("!H", body[2:4])[0]
                    topic_filter = body[4 : 4 + tlen].decode("utf-8", errors="replace")
                    with self.lock:
                        self.events.append({"packet": "SUBSCRIBE", "topic": topic_filter})
                        matched = [(t, p) for t, p in self.retained.items() if self._topic_matches(topic_filter, t)]
                    conn.sendall(bytes([0x90, 0x03]) + struct.pack("!H", pkt_id) + bytes([0x00]))  # SUBACK
                    for t, p in matched:
                        conn.sendall(self._build_publish(t, p))
                elif ptype == 14:  # DISCONNECT
                    with self.lock:
                        self.events.append({"packet": "DISCONNECT"})
                    break
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


class _MockHomeAssistantApi:
    """Mock Home Assistant REST server validating Bearer auth on /api/states & /api/services."""

    def __init__(self, expected_token: str) -> None:
        self.expected_token = expected_token
        self.lock = threading.Lock()
        self.states: dict[str, dict[str, Any]] = {
            "light.desk": {
                "entity_id": "light.desk",
                "state": "off",
                "attributes": {"friendly_name": "Desk Lamp", "brightness": 0},
                "last_changed": "2026-12-01T00:00:00Z",
            },
            "sensor.temp": {
                "entity_id": "sensor.temp",
                "state": "21.4",
                "attributes": {"friendly_name": "Room Temp", "unit_of_measurement": "C"},
                "last_changed": "2026-12-01T00:00:00Z",
            },
        }
        self.service_calls: list[dict[str, Any]] = []
        ha = self

        class _H(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send(self, code: int, obj: Any) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _auth_ok(self) -> bool:
                return self.headers.get("Authorization", "") == f"Bearer {ha.expected_token}"

            def do_GET(self) -> None:  # noqa: N802
                if not self._auth_ok():
                    self._send(401, {"message": "Unauthorized"})
                    return
                if self.path == "/api/states":
                    with ha.lock:
                        self._send(200, list(ha.states.values()))
                    return
                if self.path.startswith("/api/states/"):
                    eid = self.path.split("/api/states/", 1)[1]
                    with ha.lock:
                        rec = ha.states.get(eid)
                    if not rec:
                        self._send(404, {"message": "Entity not found"})
                        return
                    self._send(200, rec)
                    return
                if self.path == "/api/services":
                    self._send(200, [{"domain": "light", "services": {"turn_on": {}, "turn_off": {}}}])
                    return
                self._send(200, {"message": "API running."})

            def do_POST(self) -> None:  # noqa: N802
                if not self._auth_ok():
                    self._send(401, {"message": "Unauthorized"})
                    return
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n).decode("utf-8")) if n else {}
                if self.path.startswith("/api/services/"):
                    rest = self.path.split("/api/services/", 1)[1]
                    domain, _, service = rest.partition("/")
                    eid = str(body.get("entity_id") or "")
                    with ha.lock:
                        ha.service_calls.append({"domain": domain, "service": service, "body": body})
                        if eid in ha.states:
                            ha.states[eid]["state"] = "on" if service == "turn_on" else "off"
                            if "brightness" in body:
                                ha.states[eid]["attributes"]["brightness"] = body["brightness"]
                            updated = [dict(ha.states[eid])]
                        else:
                            updated = []
                    self._send(200, updated)
                    return
                self._send(404, {"message": "not found"})

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


def _build_synthetic_apk(path: Path) -> Path:
    """Create a realistic synthetic ZIP/APK fixture with Retrofit endpoints, scheme, and a secret to strip."""
    dex_strings = (
        b"dex\n035\x00"
        b'baseUrl("https://api.v3demo.invalid")\x00'
        b'@GET("/api/v1/items")\x00'
        b'@POST("/api/v1/items")\x00'
        b'@GET("/api/v1/items/{itemId}")\x00'
        b"https://api.v3demo.invalid/api/v1/items\x00"
        b"X-App-Channel: mobile\x00"
        + f"Authorization: Bearer {FAKE_BEARER}\x00".encode("utf-8")
        + b"demoshop://checkout/open\x00"
    )
    manifest_xml = '<manifest package="com.v3demo.shop"><data android:scheme="demoshop" /></manifest>'
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest_xml)
        zf.writestr("classes.dex", dex_strings)
    return path


def _build_synthetic_asar(path: Path) -> Path:
    """Create a valid Chromium Pickle ASAR archive with JS API routes, IPC channels, and an oversized .map to skip."""
    js_src = (
        'const API_BASE = "https://electron.v3demo.invalid";\n'
        'async function listNotes() { return fetch("https://electron.v3demo.invalid/v1/notes"); }\n'
        'async function createNote(d) {\n'
        '  return fetch("https://electron.v3demo.invalid/v1/notes", { method: "POST", headers: { "X-Electron-Client": "desktop" }, body: JSON.stringify(d) });\n'
        '}\n'
        'ipcRenderer.invoke("vault:sync");\n'
        'ipcMain.handle("workspace:export", () => {});\n'
    ).encode("utf-8")
    header_obj = {
        "files": {
            "dist": {
                "files": {
                    "renderer.js": {"size": len(js_src), "offset": "0"},
                    "huge.js.map": {"size": 25 * 1024 * 1024, "offset": str(len(js_src))},
                }
            }
        }
    }
    header_json = json.dumps(header_obj, separators=(",", ":")).encode("utf-8")
    pad = (4 - (len(header_json) % 4)) % 4
    header_padded = header_json + (b"\x00" * pad)
    # Chromium Pickle framing: [u32=4][u32=hdr_payload_size][u32=inner_pickle_size][u32=str_len][header_padded]
    inner_size = 4 + len(header_padded)
    outer_size = 4 + inner_size
    blob = struct.pack("<IIII", 4, outer_size, inner_size, len(header_json)) + header_padded + js_src
    path.write_bytes(blob)
    return path


def _build_synthetic_har(base_url: str, path: Path) -> Path:
    """Build a 3-step causal HAR file with a Bearer header that must be scrubbed."""
    har = {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "startedDateTime": "2026-12-01T10:00:00.000Z",
                    "request": {
                        "method": "POST",
                        "url": f"{base_url}/auth/csrf",
                        "headers": [
                            {"name": "Content-Type", "value": "application/json"},
                            {"name": "Authorization", "value": f"Bearer {FAKE_BEARER}"},
                        ],
                        "postData": {"mimeType": "application/json", "text": json.dumps({"client": "web"})},
                    },
                    "response": {
                        "status": 200,
                        "content": {
                            "mimeType": "application/json",
                            "text": json.dumps({"csrf_token": "har_csrf_771122", "session_id": "har_sess_993311"}),
                        },
                    },
                },
                {
                    "startedDateTime": "2026-12-01T10:00:01.000Z",
                    "request": {
                        "method": "POST",
                        "url": f"{base_url}/orders",
                        "headers": [
                            {"name": "Content-Type", "value": "application/json"},
                            {"name": "X-CSRF-Token", "value": "har_csrf_771122"},
                        ],
                        "postData": {
                            "mimeType": "application/json",
                            "text": json.dumps({"csrf": "har_csrf_771122", "item": "matcha", "qty": 2}),
                        },
                    },
                    "response": {
                        "status": 201,
                        "content": {
                            "mimeType": "application/json",
                            "text": json.dumps({"order_id": "ord_har_5566", "status": "created"}),
                        },
                    },
                },
                {
                    "startedDateTime": "2026-12-01T10:00:02.000Z",
                    "request": {
                        "method": "GET",
                        "url": f"{base_url}/orders/ord_har_5566?session=har_sess_993311",
                        "headers": [],
                    },
                    "response": {
                        "status": 200,
                        "content": {
                            "mimeType": "application/json",
                            "text": json.dumps({"order_id": "ord_har_5566", "item": "matcha", "confirmed": True}),
                        },
                    },
                },
            ],
        }
    }
    path.write_text(json.dumps(har, indent=2), encoding="utf-8")
    return path


# ============================================================================
# Axis 1A: ShadowRecorder & AppApiExtractor
# ============================================================================


class TestAxis1AShadowRecorderAndAppExtractor(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="umcp_v3_ax1a_"))
        self.api = _StatefulChainApi()

    def tearDown(self) -> None:
        self.api.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_infer_causal_chain_three_step_bindings_and_zero_secrets(self) -> None:
        exchanges = [
            {
                "method": "POST",
                "url": f"{self.api.base_url}/auth/csrf",
                "headers": {"Authorization": f"Bearer {FAKE_BEARER}"},
                "body": {"username": "alice", "password": "top_secret_password_99"},
                "response_sample": {"csrf_token": "tok_csrf_887766", "session_id": "sess_abc9988"},
                "http_status": 200,
            },
            {
                "method": "POST",
                "url": f"{self.api.base_url}/orders",
                "headers": {"X-CSRF-Token": "tok_csrf_887766"},
                "body": {"csrf": "tok_csrf_887766", "item": "espresso", "qty": 3},
                "response_sample": {"order_id": "ord_554433", "status": "created"},
                "http_status": 201,
            },
            {
                "method": "GET",
                "url": f"{self.api.base_url}/orders/ord_554433?session=sess_abc9988",
                "headers": {},
                "response_sample": {"order_id": "ord_554433", "item": "espresso", "confirmed": True},
                "http_status": 200,
            },
        ]
        chain = infer_causal_chain(exchanges)
        bindings = chain.get("causal_bindings") or []
        templates = {b["template"] for b in bindings}
        self.assertIn("{{steps.step_0.data.csrf_token}}", templates)
        self.assertIn("{{steps.step_0.data.session_id}}", templates)
        self.assertIn("{{steps.step_1.data.order_id}}", templates)

        locations = {(b["to_step"], b["to_location"], b["template"]) for b in bindings}
        self.assertIn(("step_1", "header", "{{steps.step_0.data.csrf_token}}"), locations)
        self.assertIn(("step_1", "body", "{{steps.step_0.data.csrf_token}}"), locations)
        self.assertIn(("step_2", "path", "{{steps.step_1.data.order_id}}"), locations)
        self.assertIn(("step_2", "query", "{{steps.step_0.data.session_id}}"), locations)

        props = (chain.get("input_schema") or {}).get("properties") or {}
        self.assertIn("item", props)
        self.assertIn("qty", props)
        self.assertNotIn("password", props)

        blob = json.dumps(chain)
        self.assertNotIn(FAKE_BEARER, blob)
        self.assertNotIn("top_secret_password_99", blob)

    def test_compile_recording_live_chained_post_and_gate8(self) -> None:
        har_path = _build_synthetic_har(self.api.base_url, self.tmp / "chain.har")
        rec = ShadowRecorder().record_web_session(har_path=str(har_path))
        self.assertTrue(rec.get("ok"), rec)
        self.assertGreaterEqual(len(rec.get("causal_bindings") or []), 3)

        out_dir = self.tmp / "pkg_chained_orders"
        comp = compile_recording_to_package(
            rec,
            "v3_chained_orders",
            title="V3 Chained Orders",
            out_dir=out_dir,
            emit_quad=True,
        )
        self.assertTrue(comp.get("ok"), comp)
        self.assertEqual(comp.get("mode"), "chained_http")
        self.assertTrue((out_dir / "cap.manifest.json").is_file())
        self.assertTrue((out_dir / "driver.py").is_file())
        self.assertTrue((out_dir / "SKILL.md").is_file())

        # Static Gate 8 check must report 0 violations
        static_errs = jah._static_check_staged_preview_stub(out_dir / "driver.py")
        self.assertEqual(static_errs, [], f"Gate 8 static errors: {static_errs}")

        # Execute real multi-step chained POST through QuintetRuntimeShell (private mode)
        loaded = load_package(out_dir, state_dir=self.tmp / "shell_state", public_safe_only=False)
        manifest = loaded.manifest
        shell = loaded.shell
        write_tool = next(t.name for t in manifest.quintet_contract.tools if t.op_kind != "read")
        res = shell.call_tool(write_tool, {"item": "cortado_v3", "qty": 4})

        self.assertEqual(res.get("status"), "DIRECT_WRITTEN", res)
        self.assertTrue(res.get("direct_write"), res)
        self.assertFalse(res.get("staged_preview", False), res)
        self.assertNotIn("staged_preview", json.dumps(res.get("data") or {}))

        # Server must have minted a fresh live CSRF token and created our new order!
        self.assertGreaterEqual(self.api.csrf_counter, 1)
        created_orders = [o for o in self.api.orders.values() if o.get("item") == "cortado_v3"]
        self.assertEqual(len(created_orders), 1, self.api.orders)
        self.assertTrue(str(created_orders[0]["csrf_used"]).startswith("live_csrf_"))

        # Full Gate 8 runtime audit must pass!
        g8 = jah.gate_8_live_mutation_integrity(out_dir, manifest, tmp_state_dir=self.tmp / "g8_state")
        self.assertTrue(g8.get("passed"), g8)

    def test_record_mitmdump_session_har_in_zero_ca_zero_proxy(self) -> None:
        har_path = _build_synthetic_har(self.api.base_url, self.tmp / "mitm.har")
        rec = record_mitmdump_session(har_in=str(har_path))
        self.assertTrue(rec.get("ok"), rec)
        self.assertFalse(rec.get("ca_installed"), "mitmdump must NEVER install a Root CA")
        self.assertFalse(rec.get("os_proxy_modified"), "mitmdump must NEVER modify OS proxy")
        self.assertEqual(rec.get("source"), "har_in")
        self.assertGreaterEqual(len(rec.get("causal_bindings") or []), 3)
        self.assertNotIn(FAKE_BEARER, json.dumps(rec))

    def test_extract_and_crystallize_apk_and_electron_asar(self) -> None:
        apk_path = _build_synthetic_apk(self.tmp / "demo_shop.apk")
        asar_path = _build_synthetic_asar(self.tmp / "app.asar")
        extractor = AppApiExtractor()

        # 1. APK extraction + crystallization
        apk_ext = extractor.extract_app_apis(apk_path, use_jadx=False)
        self.assertTrue(apk_ext.get("ok"), apk_ext)
        self.assertEqual(apk_ext.get("kind"), "apk")
        self.assertGreaterEqual(len(apk_ext.get("endpoints") or []), 2)
        self.assertIn("demoshop", apk_ext.get("schemes") or [])
        self.assertNotIn(FAKE_BEARER, json.dumps(apk_ext))

        apk_out = self.tmp / "pkg_apk"
        apk_comp = crystallize_app_apis(
            apk_path,
            "v3_apk_shop",
            base_url=self.api.base_url,
            out_dir=apk_out,
            use_jadx=False,
            emit_quad=True,
        )
        self.assertTrue(apk_comp.get("ok"), apk_comp)
        self.assertEqual(jah._static_check_staged_preview_stub(apk_out / "driver.py"), [])

        apk_loaded = load_package(apk_out, state_dir=self.tmp / "st_apk", public_safe_only=False)
        apk_man, apk_shell = apk_loaded.manifest, apk_loaded.shell
        self.assertEqual(apk_man.identity.source_kind, "app_static_extract")
        apk_post = next(t.name for t in apk_man.quintet_contract.tools if t.op_kind != "read")
        r_apk = apk_shell.call_tool(apk_post, {"name": "from_apk_v3"})
        self.assertEqual(r_apk.get("status"), "DIRECT_WRITTEN", r_apk)
        self.assertFalse(r_apk.get("staged_preview", False))

        # 2. Electron ASAR extraction + crystallization (skips 25 MiB .map safely)
        asar_ext = extract_app_apis(asar_path, use_jadx=False)
        self.assertTrue(asar_ext.get("ok"), asar_ext)
        self.assertEqual(asar_ext.get("kind"), "asar")
        self.assertIn("vault:sync", asar_ext.get("ipc_channels") or [])
        self.assertGreaterEqual(len(asar_ext.get("endpoints") or []), 2)

        asar_out = self.tmp / "pkg_asar"
        asar_comp = crystallize_app_apis(
            asar_path,
            "v3_electron_notes",
            base_url=self.api.base_url,
            out_dir=asar_out,
            use_jadx=False,
            emit_quad=True,
        )
        self.assertTrue(asar_comp.get("ok"), asar_comp)
        self.assertEqual(jah._static_check_staged_preview_stub(asar_out / "driver.py"), [])

        asar_loaded = load_package(asar_out, state_dir=self.tmp / "st_asar", public_safe_only=False)
        asar_man, asar_shell = asar_loaded.manifest, asar_loaded.shell
        asar_post = next(t.name for t in asar_man.quintet_contract.tools if t.op_kind != "read")
        r_asar = asar_shell.call_tool(asar_post, {"title": "from_asar_v3"})
        self.assertEqual(r_asar.get("status"), "DIRECT_WRITTEN", r_asar)
        self.assertFalse(r_asar.get("staged_preview", False))

    def test_in_page_spy_js_hygiene_and_optional_mac_session(self) -> None:
        self.assertIn("__SWALLOW_SPY__", IN_PAGE_SPY_JS)
        self.assertIn("window.fetch", IN_PAGE_SPY_JS)
        self.assertIn("XMLHttpRequest", IN_PAGE_SPY_JS)
        self.assertIn("WebSocket", IN_PAGE_SPY_JS)
        self.assertNotIn("turnstile", IN_PAGE_SPY_JS.lower())
        self.assertNotIn("recaptcha", IN_PAGE_SPY_JS.lower())

        if IS_MAC and HAS_OSASCRIPT:
            mac_rec = ShadowRecorder().record_mac_session(
                "Finder",
                steps=[{"engine": "jxa", "script": 'JSON.stringify({app: Application("Finder").id()})'}],
                snapshot_before=False,
            )
            self.assertTrue(mac_rec.get("ok"), mac_rec)
            self.assertEqual(mac_rec.get("kind"), "mac_macro")


# ============================================================================
# Axis 1B: organ_deep_protocols
# ============================================================================


class TestAxis1BDeepProtocolsOrgan(unittest.TestCase):
    def setUp(self) -> None:
        # Short /tmp path avoids macOS 104-byte AF_UNIX sun_path limit
        self.tmp = Path(tempfile.mkdtemp(prefix="umcp_v3_dp_", dir="/tmp"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_sub_0_1ms_triage_routing_and_uri_secret_sanitization(self) -> None:
        reg = OrganRegistry()
        reg.discover_organs()
        targets = [
            "grpc://127.0.0.1:50051",
            "grpcs://api.internal.example:443",
            "docker://local",
            "postgres://alice:super_secret_pg_99@127.0.0.1:5432/appdb",
            "postgresql://127.0.0.1:5432/appdb",
            "mysql://root:my_sql_pwd_77@127.0.0.1:3306/shop",
            f"redis://:{FAKE_REDIS_PWD}@127.0.0.1:6379/0",
            "ssh://ops@127.0.0.1:22",
            "unix:///tmp/sample.sock",
            "localproc://scan",
        ]
        # Warm once
        classify_target(targets[0])

        times_ms: list[float] = []
        for tgt in targets:
            t0 = time.perf_counter()
            tr = classify_target(tgt)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            times_ms.append(dt_ms)
            organ = reg.select_organ(tr)
            self.assertIsNotNone(organ, f"No organ selected for {tgt}")
            assert organ is not None
            self.assertEqual(organ.organ_id, "organ_deep_protocols", f"{tgt} -> {organ.organ_id}")
            self.assertEqual(tr.detected_hints.get("engine"), "deep_protocols")

        avg_ms = sum(times_ms) / len(times_ms)
        budget_ms = 1.0 if os.environ.get("CI") else 0.1
        self.assertLess(avg_ms, budget_ms, f"Deep protocol average triage {avg_ms:.4f}ms exceeded {budget_ms}ms ({times_ms})")

        # Inline credentials must NEVER persist into cap_id or cap.manifest.json
        pg_dir = self.tmp / "pkg_pg_san"
        pg_sw = swallow_target("postgres://alice:super_secret_pg_99@127.0.0.1:5432/appdb", out_dir=pg_dir, probe_io=False)
        self.assertTrue(pg_sw.get("ok"), pg_sw)
        self.assertNotIn("super_secret_pg_99", str(pg_sw.get("cap_id") or ""))
        self.assertNotIn("super_secret_pg_99", (pg_dir / "cap.manifest.json").read_text(encoding="utf-8"))

    def test_live_unix_domain_socket_http_get_and_post_commit(self) -> None:
        sock_path = self.tmp / "u.sock"
        srv = _UnixHttpServer(sock_path)
        try:
            pkg_dir = self.tmp / "pkg_unix"
            sw = swallow_target(f"unix://{sock_path}", out_dir=pkg_dir, cap_id="v3_unix_sock", probe_io=True)
            self.assertTrue(sw.get("ok"), sw)
            self.assertEqual(sw.get("organ_id"), "organ_deep_protocols")
            self.assertEqual(jah._static_check_staged_preview_stub(pkg_dir / "driver.py"), [])

            loaded = load_package(pkg_dir, state_dir=self.tmp / "st_unix", public_safe_only=False)
            manifest, shell = loaded.manifest, loaded.shell
            self.assertEqual(manifest.identity.source_kind, "deep_protocol")

            read_tool = next(t.name for t in manifest.quintet_contract.tools if t.op_kind == "read")
            r_get = shell.call_tool(read_tool, {"path": "/status"})
            self.assertEqual(r_get.get("status"), "OK", r_get)
            self.assertEqual(int((r_get.get("data") or {}).get("http_status") or 0), 200)

            r_post = shell.call_tool(
                "request_unix_http",
                {"method": "POST", "path": "/items", "payload_json": json.dumps({"tag": "unix_commit_v3"})},
            )
            self.assertEqual(r_post.get("status"), "DIRECT_WRITTEN", r_post)
            self.assertFalse(r_post.get("staged_preview", False))
            self.assertTrue((r_post.get("data") or {}).get("committed"), r_post)
            post_reqs = [r for r in srv.requests if r["method"] == "POST" and r["path"] == "/items"]
            self.assertGreaterEqual(len(post_reqs), 1)
            self.assertEqual(post_reqs[-1]["body"], {"tag": "unix_commit_v3"})
        finally:
            srv.close()

    def test_live_redis_resp_get_set_del_and_zero_password_leak(self) -> None:
        rsrv = _MockRedisRespServer(password=FAKE_REDIS_PWD)
        try:
            pkg_dir = self.tmp / "pkg_redis"
            uri = f"redis://:{FAKE_REDIS_PWD}@127.0.0.1:{rsrv.port}/0"
            sw = swallow_target(uri, out_dir=pkg_dir, cap_id="v3_redis_live", probe_io=False)
            self.assertTrue(sw.get("ok"), sw)

            manifest_txt = (pkg_dir / "cap.manifest.json").read_text(encoding="utf-8")
            self.assertNotIn(FAKE_REDIS_PWD, manifest_txt, "Redis password leaked into cap.manifest.json!")
            self.assertEqual(jah._static_check_staged_preview_stub(pkg_dir / "driver.py"), [])

            loaded = load_package(pkg_dir, state_dir=self.tmp / "st_redis", public_safe_only=False)
            shell = loaded.shell
            with mock.patch.dict(os.environ, {"REDIS_PASSWORD": FAKE_REDIS_PWD}):
                r_get0 = shell.call_tool("get_redis_value", {"key": "seed:key"})
                self.assertEqual(r_get0.get("status"), "OK", r_get0)
                self.assertEqual((r_get0.get("data") or {}).get("value"), "hello_redis_v3")

                r_set = shell.call_tool(
                    "redis_set_del",
                    {"action": "set", "key": "v3:counter", "value": "overdrive_99"},
                )
                self.assertEqual(r_set.get("status"), "DIRECT_WRITTEN", r_set)
                self.assertFalse(r_set.get("staged_preview", False))
                self.assertEqual(rsrv.store.get("v3:counter"), "overdrive_99")

                r_get1 = shell.call_tool("get_redis_value", {"key": "v3:counter"})
                self.assertEqual((r_get1.get("data") or {}).get("value"), "overdrive_99")

                r_del = shell.call_tool(
                    "redis_set_del",
                    {"action": "del", "key": "v3:counter"},
                )
                self.assertEqual(r_del.get("status"), "DIRECT_WRITTEN", r_del)
                self.assertNotIn("v3:counter", rsrv.store)
        finally:
            rsrv.close()

    def test_zone_b_public_safe_only_blocks_deep_protocol(self) -> None:
        pkg_dir = self.tmp / "pkg_dp_block"
        sw = swallow_target("localproc://scan", out_dir=pkg_dir, cap_id="v3_dp_block", probe_io=False)
        self.assertTrue(sw.get("ok"), sw)
        loaded = load_package(pkg_dir, state_dir=self.tmp / "st_dp_block", public_safe_only=True)
        manifest, driver = loaded.manifest, loaded.dispatcher

        r_exec = driver.execute_tool("scan_local_ports", {}, {"public_safe_only": True, "mode": "read"})
        self.assertFalse(r_exec.get("ok"))
        self.assertIn("PUBLIC_SSRF_LFI_BLOCKED", json.dumps(r_exec))

        r_commit = driver.commit_tool("invoke_local_http_endpoint", {"port": 8080, "path": "/"}, {"public_safe_only": True, "mode": "direct_write"})
        self.assertFalse(r_commit.get("ok"))
        self.assertIn("PUBLIC_SSRF_LFI_BLOCKED", json.dumps(r_commit))

        redlines = HotSwallowFactory._check_public_redlines(pkg_dir, manifest.to_dict())
        self.assertTrue(any("deep_protocol" in e or "localproc" in e for e in redlines), redlines)


# ============================================================================
# Axis 2B: organ_reality_iot
# ============================================================================


class TestAxis2BRealityIoTOrgan(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="umcp_v3_iot_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_sub_0_1ms_triage_routing_all_reality_iot(self) -> None:
        reg = OrganRegistry()
        reg.discover_organs()
        targets = [
            "iot://discover",
            "hass://http://127.0.0.1:8123",
            "mqtt://127.0.0.1:1883/iot/temp",
            "ble://AA:BB:CC:DD:EE:FF",
            "onvif://http://127.0.0.1:8080",
            "serial:///dev/cu.usbserial-0001",
        ]
        classify_target(targets[0])

        times_ms: list[float] = []
        for tgt in targets:
            t0 = time.perf_counter()
            tr = classify_target(tgt)
            times_ms.append((time.perf_counter() - t0) * 1000.0)
            organ = reg.select_organ(tr)
            self.assertIsNotNone(organ, f"No organ selected for {tgt}")
            assert organ is not None
            self.assertEqual(organ.organ_id, "organ_reality_iot", f"{tgt} -> {organ.organ_id}")
            self.assertEqual(tr.detected_hints.get("engine"), "reality_iot")

        avg_ms = sum(times_ms) / len(times_ms)
        budget_ms = 1.0 if os.environ.get("CI") else 0.1
        self.assertLess(avg_ms, budget_ms, f"Reality IoT average triage {avg_ms:.4f}ms exceeded {budget_ms}ms ({times_ms})")

    def test_live_mqtt_311_connect_publish_subscribe_roundtrip(self) -> None:
        broker = _MockMqttBroker()
        try:
            pkg_dir = self.tmp / "pkg_mqtt"
            sw = swallow_target(f"mqtt://127.0.0.1:{broker.port}/iot/sensors", out_dir=pkg_dir, cap_id="v3_mqtt_live", probe_io=False)
            self.assertTrue(sw.get("ok"), sw)
            self.assertEqual(sw.get("organ_id"), "organ_reality_iot")
            self.assertEqual(jah._static_check_staged_preview_stub(pkg_dir / "driver.py"), [])

            loaded = load_package(pkg_dir, state_dir=self.tmp / "st_mqtt", public_safe_only=False)
            manifest, shell = loaded.manifest, loaded.shell
            self.assertEqual(manifest.identity.source_kind, "reality_iot")

            r_pub = shell.call_tool(
                "publish_mqtt_message",
                {
                    "topic": "home/sensors/livingroom",
                    "payload": json.dumps({"temp_c": 22.5, "unit": "C"}),
                    "retain": True,
                    "qos": 1,
                },
            )
            self.assertEqual(r_pub.get("status"), "DIRECT_WRITTEN", r_pub)
            self.assertFalse(r_pub.get("staged_preview", False))

            r_sub = shell.call_tool(
                "subscribe_mqtt_topic",
                {"topic": "home/sensors/#", "wait_sec": 1.0, "max_messages": 1},
            )
            self.assertEqual(r_sub.get("status"), "OK", r_sub)
            msgs = (r_sub.get("data") or {}).get("messages") or []
            self.assertGreaterEqual(len(msgs), 1, r_sub)
            self.assertEqual(msgs[0].get("topic"), "home/sensors/livingroom")
            self.assertIn("22.5", json.dumps(msgs[0]))

            pkts = {e["packet"] for e in broker.events}
            self.assertTrue({"CONNECT", "PUBLISH", "SUBSCRIBE"}.issubset(pkts), pkts)
        finally:
            broker.close()

    def test_live_home_assistant_states_and_call_service_commit(self) -> None:
        ha = _MockHomeAssistantApi(expected_token=FAKE_HASS_TOK)
        try:
            pkg_dir = self.tmp / "pkg_hass"
            sw = swallow_target(f"hass://{ha.base_url}", out_dir=pkg_dir, cap_id="v3_hass_live", probe_io=False)
            self.assertTrue(sw.get("ok"), sw)
            self.assertEqual(jah._static_check_staged_preview_stub(pkg_dir / "driver.py"), [])

            manifest_txt = (pkg_dir / "cap.manifest.json").read_text(encoding="utf-8")
            self.assertNotIn(FAKE_HASS_TOK, manifest_txt)

            loaded = load_package(pkg_dir, state_dir=self.tmp / "st_hass", public_safe_only=False)
            shell = loaded.shell
            with mock.patch.dict(os.environ, {"HASS_TOKEN": FAKE_HASS_TOK}):
                r_list = shell.call_tool("list_hass_entities", {"domain_filter": "light"})
                self.assertEqual(r_list.get("status"), "OK", r_list)
                entities = (r_list.get("data") or {}).get("entities") or []
                self.assertEqual(len(entities), 1)
                self.assertEqual(entities[0]["entity_id"], "light.desk")
                self.assertEqual(entities[0]["state"], "off")

                r_call = shell.call_tool(
                    "call_hass_service",
                    {
                        "domain": "light",
                        "service": "turn_on",
                        "entity_id": "light.desk",
                        "service_data": {"brightness": 210},
                    },
                )
                self.assertEqual(r_call.get("status"), "DIRECT_WRITTEN", r_call)
                self.assertFalse(r_call.get("staged_preview", False))
                self.assertEqual(ha.states["light.desk"]["state"], "on")
                self.assertEqual(ha.states["light.desk"]["attributes"]["brightness"], 210)
                self.assertEqual(len(ha.service_calls), 1)
        finally:
            ha.close()

    def test_zone_b_public_safe_only_blocks_reality_iot(self) -> None:
        pkg_dir = self.tmp / "pkg_iot_block"
        sw = swallow_target("iot://discover", out_dir=pkg_dir, cap_id="v3_iot_block", probe_io=False)
        self.assertTrue(sw.get("ok"), sw)
        loaded = load_package(pkg_dir, state_dir=self.tmp / "st_iot_block", public_safe_only=True)
        manifest, driver = loaded.manifest, loaded.dispatcher

        r_exec = driver.execute_tool("scan_ssdp_upnp", {}, {"public_safe_only": True, "mode": "read"})
        self.assertFalse(r_exec.get("ok"))
        self.assertIn("PUBLIC_SSRF_LFI_BLOCKED", json.dumps(r_exec))

        r_commit = driver.commit_tool("trigger_iot_device_http", {"url": "http://127.0.0.1:80/api"}, {"public_safe_only": True, "mode": "direct_write"})
        self.assertFalse(r_commit.get("ok"))
        self.assertIn("PUBLIC_SSRF_LFI_BLOCKED", json.dumps(r_commit))

        redlines = HotSwallowFactory._check_public_redlines(pkg_dir, manifest.to_dict())
        self.assertTrue(any("reality_iot" in e or "iot://" in e for e in redlines), redlines)


# ============================================================================
# Axis 2A: MassDevourer & ArsenalBridge
# ============================================================================


class TestAxis2AMassDevourerAndArsenalBridge(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="umcp_v3_ax2a_"))
        self.api = _StatefulChainApi()

    def tearDown(self) -> None:
        self.api.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_mass_devourer_concurrent_http_sqlite_and_bad_target_isolation(self) -> None:
        db1 = self.tmp / "alpha.sqlite3"
        db2 = self.tmp / "beta.sqlite3"
        for dbp, tbl in ((db1, "widgets"), (db2, "metrics")):
            conn = sqlite3.connect(str(dbp))
            conn.execute(f"CREATE TABLE {tbl} (id INTEGER PRIMARY KEY, name TEXT)")
            conn.execute(f"INSERT INTO {tbl} (name) VALUES ('row_1'), ('row_2')")
            conn.commit()
            conn.close()

        targets = [
            f"{self.api.base_url}/api/v1/items",
            str(db1),
            str(db2),
            "",  # bad empty target — must be fault-isolated without crashing batch
        ]
        out_dir = self.tmp / "devour_out"
        res = MassDevourer(out_dir=out_dir, max_workers=4).devour_targets(targets, budget_sec=30.0)
        self.assertTrue(res.get("ok"), res)
        self.assertEqual(res.get("discovered"), 4)
        self.assertEqual(res.get("swallowed"), 3, res)
        self.assertEqual(res.get("failed"), 1, res)
        self.assertGreater(float(res.get("elapsed_ms") or 0), 0.0)
        self.assertGreater(float(res.get("rate_per_min") or 0), 0.0)
        self.assertTrue(Path(res["catalog_path"]).is_file())

    def test_arsenal_bridge_empty_dir_and_synthetic_and_host_organs(self) -> None:
        # 1. Clean empty dir (CI-safe Linux/macOS guarantee)
        empty_dir = self.tmp / "empty_hub"
        empty_dir.mkdir()
        b_empty = ArsenalBridge(arsenal_dir=empty_dir)
        self.assertEqual(b_empty.count(), 0)
        self.assertEqual(b_empty.list_organs(), [])
        self.assertEqual(b_empty.search("parser"), [])
        self.assertIsNone(b_empty.get_organ("nonexistent"))

        # 2. Synthetic hub with 1 manifest
        syn_hub = self.tmp / "syn_hub"
        (syn_hub / "manifests").mkdir(parents=True)
        (syn_hub / "manifests" / "001_demo_tool.json").write_text(
            json.dumps(
                {
                    "card_id": "demo_tool_card",
                    "title": "Demo JSON Parser",
                    "description": "Parses structured records cleanly",
                    "category": "data",
                    "tools": [{"name": "parse", "description": "Parse input"}],
                }
            ),
            encoding="utf-8",
        )
        b_syn = ArsenalBridge(arsenal_dir=syn_hub)
        self.assertEqual(b_syn.count(), 1)
        hits = b_syn.search("parser", limit=5)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["source"], "tech_arsenal_hub")
        self.assertIsNotNone(b_syn.get_organ(hits[0]["cap_id"]))

        # 3. Real host tech-arsenal-hub if installed
        host_hub = Path(os.environ.get("SWALLOW_ARSENAL_DIR", str(Path.home() / ".swallow-anything" / "arsenal-hub")))
        if host_hub.is_dir():
            b_host = ArsenalBridge(arsenal_dir=host_hub)
            self.assertGreater(b_host.count(), 50)
            dev = MassDevourer(out_dir=self.tmp / "arsenal_out", arsenal_bridge=b_host).devour_arsenal(limit=200)
            self.assertTrue(dev.get("ok"), dev)
            self.assertGreater(int(dev.get("swallowed") or 0), 50)


# ============================================================================
# Axis 3: ReactiveWatcher
# ============================================================================


class TestAxis3ReactiveWatcher(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="umcp_v3_watch_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_evaluate_predicate_operators_compounds_and_zero_eval_ast(self) -> None:
        # Static AST verification: ZERO eval()/exec() in runtime/reactive_watcher.py
        tree = ast.parse((PACKAGE_ROOT / "runtime" / "reactive_watcher.py").read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, ("eval", "exec"), "reactive_watcher must NEVER call eval/exec")

        ok, _ = evaluate_predicate({"path": "data.price", "changed": True}, {"data": {"price": 90}}, prev_payload=None)
        self.assertFalse(ok)
        ok, _ = evaluate_predicate({"path": "data.price", "changed": True}, {"data": {"price": 90}}, prev_payload={"data": {"price": 100}})
        self.assertTrue(ok)
        ok, _ = evaluate_predicate({"path": "data.price", "changed": True}, {"data": {"price": 90}}, prev_payload={"data": {"price": 90}})
        self.assertFalse(ok)

        self.assertTrue(evaluate_predicate({"path": "data.price", "lt": 100}, {"data": {"price": 88.5}})[0])
        self.assertFalse(evaluate_predicate({"path": "data.price", "gt": 100}, {"data": {"price": 88.5}})[0])
        self.assertTrue(evaluate_predicate({"path": "data.tags", "contains": "urgent"}, {"data": {"tags": ["ops", "urgent"]}})[0])
        self.assertTrue(evaluate_predicate({"path": "data.msg", "regex": r"ERR-\d{3}"}, {"data": {"msg": "hit ERR-503"}})[0])
        self.assertFalse(evaluate_predicate({"path": "data.msg", "regex": r"ERR-\d{3}"}, {"data": {"msg": "all clear"}})[0])

        compound = {
            "all": [
                {"path": "data.price", "lt": 100},
                {
                    "any": [
                        {"path": "data.status", "equals": "sale"},
                        {"path": "data.tags", "contains": "flash"},
                    ]
                },
            ]
        }
        self.assertTrue(evaluate_predicate(compound, {"data": {"price": 75, "status": "normal", "tags": ["flash"]}})[0])
        self.assertFalse(evaluate_predicate(compound, {"data": {"price": 75, "status": "normal", "tags": ["regular"]}})[0])

    def test_fs_watch_poll_diff_webhook_and_antistorm_suppression(self) -> None:
        fires: list[tuple[str, str, dict[str, Any]]] = []

        def fake_invoker(cap_id: str, tool: str, args: dict[str, Any]) -> dict[str, Any]:
            fires.append((cap_id, tool, dict(args)))
            return {"ok": True, "status": "DIRECT_WRITTEN", "cap_id": cap_id, "tool": tool, "args": args}

        watcher = ReactiveWatcher(state_dir=self.tmp / "wstate", capability_invoker=fake_invoker)

        # 1. fs_watch + cooldown_sec anti-storm
        watched_file = self.tmp / "sensor.txt"
        watched_file.write_text("v1", encoding="utf-8")
        watcher.add_rule(
            rule_id="fs_demo",
            sensor={"type": "fs_watch", "path": str(watched_file), "interval_sec": 0.1},
            predicate={"changed": True},
            action={"type": "call_capability", "cap_id": "reflex_cap", "tool": "on_file", "args": {"sha": "{{event.sha256}}"}},
            cooldown_sec=30.0,
            dedupe_sec=0.0,
        )
        watched_file.write_text("v2_updated", encoding="utf-8")
        t1 = watcher.tick(force=True)
        self.assertGreaterEqual(int(t1.get("fired") or 0), 1, t1)
        self.assertEqual(len(fires), 1)
        self.assertTrue(bool(fires[0][2].get("sha")))

        # Second immediate change within cooldown_sec must be suppressed!
        watched_file.write_text("v3_storm", encoding="utf-8")
        t2 = watcher.tick(force=True)
        self.assertEqual(int(t2.get("fired") or 0), 0, t2)
        self.assertGreaterEqual(int(t2.get("suppressed") or 0), 1, t2)
        self.assertEqual(len(fires), 1)

        # 2. poll_diff with template interpolation
        readings = iter([{"data": {"price": 120}}, {"data": {"price": 82}}])
        watcher.add_rule(
            rule_id="poll_price",
            sensor={"type": "poll_diff", "interval_sec": 0.1, "callable": lambda: next(readings)},
            predicate={"all": [{"path": "data.price", "changed": True}, {"path": "data.price", "lt": 100}]},
            action={"type": "call_capability", "cap_id": "alert_cap", "tool": "notify", "args": {"seen_price": "{{event.data.price}}"}},
            cooldown_sec=0.0,
            dedupe_sec=0.0,
        )
        watcher.tick(force=True)  # baseline 120 -> no fire
        self.assertEqual(len(fires), 1)
        watcher.tick(force=True)  # drop to 82 -> fires with interpolated price!
        self.assertEqual(len(fires), 2)
        self.assertEqual(fires[-1][0], "alert_cap")
        self.assertEqual(str(fires[-1][2].get("seen_price")), "82")

        # 3. Live webhook HTTP server + dedupe_sec anti-storm
        watcher.add_rule(
            rule_id="hook_order",
            sensor={"type": "webhook"},
            predicate={"path": "event.kind", "equals": "order_paid"},
            action={"type": "call_capability", "cap_id": "fulfill_cap", "tool": "ship", "args": {"oid": "{{event.order_id}}"}},
            cooldown_sec=0.0,
            dedupe_sec=60.0,
        )
        daemon = watcher.start_daemon(webhook_port=0, tick_interval_sec=5.0)
        try:
            self.assertTrue(daemon.get("ok"), daemon)
            wh_port = int(daemon["webhook_port"])
            hook_url = f"http://127.0.0.1:{wh_port}/hooks/hook_order"

            st1, body1, _ = _http_json(hook_url, method="POST", body={"kind": "order_paid", "order_id": "ORD-1"})
            self.assertEqual(st1, 200, body1)
            self.assertTrue(body1.get("fired"), body1)
            self.assertEqual(len(fires), 3)
            self.assertEqual(fires[-1][2].get("oid"), "ORD-1")

            # Identical webhook payload within dedupe_sec must be suppressed!
            st2, body2, _ = _http_json(hook_url, method="POST", body={"kind": "order_paid", "order_id": "ORD-1"})
            self.assertEqual(st2, 200, body2)
            self.assertFalse(body2.get("fired"), body2)
            self.assertTrue(body2.get("suppressed"), body2)
            self.assertEqual(len(fires), 3)

            # Distinct webhook payload fires cleanly
            st3, body3, _ = _http_json(hook_url, method="POST", body={"kind": "order_paid", "order_id": "ORD-2"})
            self.assertEqual(st3, 200, body3)
            self.assertTrue(body3.get("fired"), body3)
            self.assertEqual(len(fires), 4)
        finally:
            watcher.stop_daemon()

        # Persistence permissions & events audit
        self.assertEqual(oct(watcher.rules_path.stat().st_mode & 0o777), "0o600")
        self.assertGreaterEqual(len(watcher.tail_events(limit=20)), 3)

    def test_generate_launchd_plist_valid_xml(self) -> None:
        watcher = ReactiveWatcher(state_dir=self.tmp / "wplist")
        xml_text = watcher.generate_launchd_plist(label="com.causal.swallow-watch-qa", webhook_port=8799)
        parsed = plistlib.loads(xml_text.encode("utf-8"))
        self.assertEqual(parsed.get("Label"), "com.causal.swallow-watch-qa")
        self.assertIsInstance(parsed.get("ProgramArguments"), list)
        self.assertTrue(parsed.get("RunAtLoad"))
        self.assertTrue(any("8799" in str(a) for a in parsed["ProgramArguments"]))


# ============================================================================
# Axis 4: WebConsole, ClientSetup, BenchmarkSuite, CodeModeMCP V3
# ============================================================================


class TestAxis4ConsoleSetupBenchCodeMode(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="umcp_v3_ax4_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_web_console_live_http_endpoints_and_zero_secret_leaks(self) -> None:
        watcher = ReactiveWatcher(state_dir=self.tmp / "console_watch")
        srv = create_console_server(
            host="127.0.0.1",
            port=0,
            dynamic_dir=self.tmp / "dyn_empty",
            watcher=watcher,
        )
        port = int(srv.server_address[1])
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            base = f"http://127.0.0.1:{port}"
            st_html, _, html = _http_json(f"{base}/")
            self.assertEqual(st_html, 200)
            self.assertIn("<html", html.lower())
            self.assertNotIn("https://cdn.", html.lower())

            for ep in ("/health", "/api/overview", "/api/search?q=http", "/api/watch", "/api/bench", "/v1/tools"):
                st, obj, raw = _http_json(f"{base}{ep}", timeout=30.0)
                self.assertEqual(st, 200, f"{ep} returned {st}: {raw[:200]}")
                self.assertIsInstance(obj, dict, f"{ep} not JSON dict")
                self.assertTrue(obj.get("ok"), f"{ep} ok!=True: {obj}")
                self.assertEqual(_contains_pan_or_cvv(raw), [], f"PAN/CVV leak on {ep}")
                self.assertNotIn("sk" + "2_", raw, f"store_v2 key leak on {ep}")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_client_setup_dry_run_and_apply_with_backups_and_preservation(self) -> None:
        cfg_root = self.tmp / "fake_home"
        cfg_root.mkdir()
        claude_cfg = cfg_root / ".claude.json"
        cursor_cfg = cfg_root / ".cursor" / "mcp.json"
        codex_cfg = cfg_root / ".codex" / "config.toml"
        cursor_cfg.parent.mkdir(parents=True)
        codex_cfg.parent.mkdir(parents=True)

        orig_claude = json.dumps({"mcpServers": {"keep-me": {"command": "echo", "args": ["ok"]}}}, indent=2) + "\n"
        orig_cursor = json.dumps({"mcpServers": {"existing-cursor": {"command": "node", "args": ["srv.js"]}}}, indent=2) + "\n"
        orig_codex = '[mcp_servers.keep_codex]\ncommand = "echo"\nargs = ["hi"]\n'
        claude_cfg.write_text(orig_claude, encoding="utf-8")
        cursor_cfg.write_text(orig_cursor, encoding="utf-8")
        codex_cfg.write_text(orig_codex, encoding="utf-8")

        setup = ClientSetup(config_root=cfg_root)

        # 1. Dry-run: preview diff returned, ZERO files modified, ZERO .bak created
        dry = setup.run(clients=["claude_code", "cursor", "codex"], apply=False)
        self.assertTrue(dry.get("ok"), dry)
        self.assertEqual(dry.get("mode"), "dry_run")
        self.assertEqual(claude_cfg.read_text(encoding="utf-8"), orig_claude)
        self.assertEqual(cursor_cfg.read_text(encoding="utf-8"), orig_cursor)
        self.assertEqual(codex_cfg.read_text(encoding="utf-8"), orig_codex)
        self.assertEqual(list(cfg_root.rglob("*.bak")), [])
        targeted = [r for r in dry["clients"] if r.get("targeted")]
        self.assertEqual(len(targeted), 3)
        self.assertTrue(all(r.get("diff") for r in targeted))

        # 2. Apply: valid JSON/TOML written + .bak backup + existing servers preserved!
        app = setup.run(clients=["claude_code", "cursor", "codex"], apply=True)
        self.assertTrue(app.get("ok"), app)
        self.assertEqual(app.get("mode"), "apply")

        c_data = json.loads(claude_cfg.read_text(encoding="utf-8"))
        self.assertIn("keep-me", c_data["mcpServers"])
        self.assertIn("swallow-anything", c_data["mcpServers"])

        cur_data = json.loads(cursor_cfg.read_text(encoding="utf-8"))
        self.assertIn("existing-cursor", cur_data["mcpServers"])
        self.assertIn("swallow-anything", cur_data["mcpServers"])

        codex_text = codex_cfg.read_text(encoding="utf-8")
        self.assertIn("[mcp_servers.keep_codex]", codex_text)
        self.assertIn("swallow-anything", codex_text)

        baks = list(cfg_root.rglob("*.bak"))
        self.assertEqual(len(baks), 3, f"Expected 3 .bak files, got {baks}")

        # 3. Re-apply idempotency
        app2 = setup.run(clients=["claude_code", "cursor", "codex"], apply=True)
        self.assertTrue(app2.get("ok"), app2)
        self.assertEqual(app2.get("applied_count"), 0)
        self.assertEqual(app2.get("unchanged_count"), 3)

    def test_code_mode_mcp_v3_budget_openai_tools_and_async_tasks(self) -> None:
        engine = CodeModeEngine(dynamic_dir=self.tmp / "dyn_cm")
        core = CodeModeMcpCore(engine=engine)
        srv = serve_http(core, host="127.0.0.1", port=0)
        port = int(srv.server_address[1])
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            # 1. Strictly <= 4 tools and < 4,096 bytes schema
            tools = core.tools_list_payload()
            schema_bytes = core.tools_schema_bytes()
            self.assertLessEqual(len(tools), 4)
            self.assertLess(schema_bytes, 4096, f"Schema bytes {schema_bytes} >= 4096")

            # 2. HTTP GET /v1/tools returns OpenAI Tools JSON
            st_oa, oa_body, _ = _http_json(f"http://127.0.0.1:{port}/v1/tools")
            self.assertEqual(st_oa, 200, oa_body)
            oa_tools = oa_body.get("tools") or []
            self.assertEqual(len(oa_tools), len(tools))
            for item in oa_tools:
                self.assertEqual(item.get("type"), "function")
                self.assertIn("name", item.get("function") or {})
                self.assertIn("parameters", item.get("function") or {})

            # 3. JSON-RPC tasks/create -> tasks/get Async Task lifecycle
            create_resp, _, _ = core.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 101,
                    "method": "tasks/create",
                    "params": {
                        "kind": "execute_workflow",
                        "arguments": {"code": "result = {'sum': 19 + 23, 'tag': 'async_v3'}", "allow_writes": False},
                    },
                }
            )
            assert create_resp is not None
            task_id = str((create_resp.get("result") or {}).get("task_id") or "")
            self.assertTrue(task_id, create_resp)

            final_task: dict[str, Any] = {}
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                get_resp, _, _ = core.handle_message(
                    {"jsonrpc": "2.0", "id": 102, "method": "tasks/get", "params": {"task_id": task_id}}
                )
                assert get_resp is not None
                final_task = get_resp.get("result") or {}
                if final_task.get("status") in ("completed", "failed"):
                    break
                time.sleep(0.05)

            self.assertEqual(final_task.get("status"), "completed", final_task)
            task_out = (final_task.get("result") or {}).get("result") or {}
            self.assertEqual(task_out.get("sum"), 42)
            self.assertEqual(task_out.get("tag"), "async_v3")
        finally:
            srv.shutdown()
            srv.server_close()
            core.close()

    def test_benchmark_suite_end_to_end_metrics(self) -> None:
        out_file = self.tmp / "v3_bench.json"
        res = run_benchmark_suite(out_path=out_file, dynamic_dir=self.tmp / "dyn_bench", batch_size=4, predicate_evals=500)
        self.assertTrue(res.get("ok"), res)
        self.assertTrue(out_file.is_file())

        summary = res.get("summary") or {}
        self.assertGreater(float(summary.get("token_reduction_pct") or 0.0), 80.0, summary)
        self.assertEqual(float(summary.get("gate_8_catch_rate") or 0.0), 1.0, summary)
        self.assertGreater(float(summary.get("devour_rate_per_min") or 0.0), 0.0, summary)
        self.assertGreater(float(summary.get("watch_predicates_per_sec") or 0.0), 1000.0, summary)
        self.assertEqual(int(summary.get("watch_llm_tokens") or 0), 0, summary)

        # Cross-check BenchmarkSuite metrics directly
        comp = res.get("metrics", {}).get("code_mode_compression", {})
        self.assertLess(int(comp.get("code_mode_bytes") or 99999), 4096)


if __name__ == "__main__":
    unittest.main()
