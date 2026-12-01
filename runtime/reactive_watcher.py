"""0-Token 24/7 Reactive Event & Reflex Engine (`runtime/reactive_watcher.py`).

Pure Python 3.11/3.12+ standard library only (zero mandatory third-party deps).
Zero LLM tokens and ZERO dynamic code evaluation.

Components:
  1. `evaluate_predicate(predicate, payload, *, prev_payload=None) -> tuple[bool, str]`
     Deterministic JSON predicate evaluator (`changed`, `equals`, `not_equals`,
     `gt`, `gte`, `lt`, `lte`, `contains`, `regex`, `exists`, compound `all`/`any`/`not`).
  2. 4 Real Sensor Types: `poll_diff`, `fs_watch`, `webhook` (`ThreadingHTTPServer`),
     and `stream` (SSE / NDJSON / stdlib MQTT 3.1.1).
  3. Reflex Actions: `call_capability` (with `{{event.data.x}}` template interpolation,
     routed through `CodeModeEngine` / `QuintetRuntimeShell`), `execute_code`,
     `webhook_post`, and `notify_log`.
  4. Anti-Storm Guardrails: SHA-256 event dedupe window (`dedupe_sec`), per-rule
     `cooldown_sec`, `max_fires_per_day` (default 200), secret scrubbing, and
     Quintet monetary/Charter enforcement.
  5. Persistence & Lifecycle: `0600` `watch_rules.json`, bounded `watch_events.jsonl`,
     `tick()`, `test_rule()`, `start_daemon()` / `stop_daemon()`, `tail_events()`,
     and `generate_launchd_plist()`.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import plistlib
import re
import secrets
import signal
import socket
import struct
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Mapping, Sequence
import urllib.error
import urllib.parse
import urllib.request

PROJ_ROOT = Path(__file__).resolve().parent.parent
if str(PROJ_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJ_ROOT))

from mcpifier.cap_ir import (  # noqa: E402
    _contains_pan_or_cvv,
    ensure_dir_0700,
    now_utc_iso,
    scrub_outbound,
    scrub_string_secrets,
)
from organs._common import http_request, slugify  # noqa: E402

_TEMPLATE_VAR_RE = re.compile(r"\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}")
_TEMPLATE_EXACT_RE = re.compile(r"^\s*\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}\s*$")
_MAX_FS_HASH_BYTES = 4 * 1024 * 1024
_MAX_WEBHOOK_BODY_BYTES = 1_048_576
_MAX_DIR_SCAN_FILES = 500
_VALID_SENSOR_TYPES = frozenset({"poll_diff", "fs_watch", "webhook", "stream"})
_VALID_ACTION_TYPES = frozenset({"call_capability", "execute_code", "webhook_post", "notify_log", "callable"})


def _default_watch_state_dir() -> Path:
    env_dir = (os.environ.get("SWALLOW_WATCH_STATE_DIR") or "").strip()
    if env_dir:
        return Path(os.path.expanduser(env_dir))
    local_dir = PROJ_ROOT / "runtime" / ".watch_state"
    if os.access(PROJ_ROOT / "runtime", os.W_OK):
        return local_dir
    return Path.home() / ".swallow-anything" / "watch_state"


def _utc_day_str(ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(ts if ts is not None else time.time(), tz=timezone.utc)
    return dt.strftime("%Y-%m-%d")


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _atomic_write_json(path: Path, obj: Any, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(obj, indent=2, ensure_ascii=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _resolve_path_strict(obj: Any, path: str) -> tuple[bool, Any]:
    if not path:
        return True, obj
    cur = obj
    for part in path.split("."):
        if not part:
            continue
        if isinstance(cur, Mapping):
            if part in cur:
                cur = cur[part]
            else:
                return False, None
        elif isinstance(cur, (list, tuple)):
            try:
                idx = int(part)
            except ValueError:
                return False, None
            if -len(cur) <= idx < len(cur):
                cur = cur[idx]
            else:
                return False, None
        else:
            return False, None
    return True, cur


def _resolve_path(obj: Any, path: str | None) -> tuple[bool, Any]:
    """Resolve dotted path across nested dicts/lists, tolerating optional `event.` prefix."""
    raw = str(path or "").strip()
    if not raw:
        return True, obj
    found, val = _resolve_path_strict(obj, raw)
    if found:
        return True, val
    if raw.startswith("event.") and (not isinstance(obj, Mapping) or "event" not in obj):
        return _resolve_path_strict(obj, raw[len("event.") :])
    return False, None


def _to_number(val: Any) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        try:
            return float(s)
        except ValueError:
            return None
    return None


def _values_equal(a: Any, b: Any) -> bool:
    if type(a) is bool or type(b) is bool:
        return type(a) is type(b) and a == b
    na = _to_number(a)
    nb = _to_number(b)
    if na is not None and nb is not None and isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return na == nb
    return a == b


def evaluate_predicate(
    predicate: Mapping[str, Any] | None,
    payload: Any,
    *,
    prev_payload: Any = None,
) -> tuple[bool, str]:
    """Pure deterministic 0-token predicate evaluator (no dynamic code evaluation).

    Supports:
      - Compound: `all`, `any`, `not`
      - Atomic (flat dict `{"path": "data.price", "lt": 100}` or `{"op": "lt", "path": ..., "value": ...}`):
        `changed`, `equals`, `not_equals`, `gt`, `gte`, `lt`, `lte`, `contains`, `regex`, `exists`.
    """
    if predicate is None or (isinstance(predicate, Mapping) and len(predicate) == 0):
        return True, "empty_predicate_match"
    if not isinstance(predicate, Mapping):
        return False, f"invalid_predicate_type:{type(predicate).__name__}"

    # Compound operators
    if "all" in predicate:
        sub_list = predicate.get("all")
        if not isinstance(sub_list, Sequence) or isinstance(sub_list, (str, bytes)):
            return False, "all requires a list of predicates"
        reasons: list[str] = []
        for idx, sub in enumerate(sub_list):
            ok, reason = evaluate_predicate(sub, payload, prev_payload=prev_payload)
            if not ok:
                return False, f"all[{idx}] failed: {reason}"
            reasons.append(reason)
        return True, f"all({len(reasons)}) matched"

    if "any" in predicate:
        sub_list = predicate.get("any")
        if not isinstance(sub_list, Sequence) or isinstance(sub_list, (str, bytes)):
            return False, "any requires a list of predicates"
        failures: list[str] = []
        for idx, sub in enumerate(sub_list):
            ok, reason = evaluate_predicate(sub, payload, prev_payload=prev_payload)
            if ok:
                return True, f"any[{idx}] matched: {reason}"
            failures.append(reason)
        return False, f"any({len(failures)}) unmatched"

    if "not" in predicate:
        ok, reason = evaluate_predicate(predicate.get("not"), payload, prev_payload=prev_payload)
        return (not ok), (f"not({reason}) -> {not ok}")

    # Normalize optional `{"op": "<name>", "path": ..., "value": ...}` style into flat checks
    checks: dict[str, Any] = {}
    path = str(predicate.get("path") or "").strip()
    if "op" in predicate and isinstance(predicate.get("op"), str):
        op_name = str(predicate["op"]).strip().lower()
        val_arg = predicate.get("value", True if op_name in ("changed", "exists") else None)
        checks[op_name] = val_arg

    for key, val in predicate.items():
        if key in ("path", "op", "value", "description", "label"):
            continue
        checks[str(key).strip().lower()] = val

    if not checks:
        return True, "no_operators_match"

    found, curr_val = _resolve_path(payload, path)
    label = path or "<root>"
    matched_reasons: list[str] = []

    for op, expected in checks.items():
        if op == "changed":
            want_changed = bool(expected)
            if prev_payload is None:
                is_changed = False
                if want_changed:
                    return False, f"changed({label}): no previous payload"
                matched_reasons.append(f"unchanged({label}:initial)")
                continue
            prev_found, prev_val = _resolve_path(prev_payload, path)
            curr_canon = _canonical_json(curr_val) if found else "__MISSING__"
            prev_canon = _canonical_json(prev_val) if prev_found else "__MISSING__"
            is_changed = curr_canon != prev_canon
            if is_changed != want_changed:
                return False, f"changed({label})={is_changed} expected {want_changed}"
            matched_reasons.append(f"changed({label})={is_changed}")

        elif op == "exists":
            want_exists = bool(expected)
            actual_exists = bool(found and curr_val is not None)
            if actual_exists != want_exists:
                return False, f"exists({label})={actual_exists} expected {want_exists}"
            matched_reasons.append(f"exists({label})={actual_exists}")

        elif op in ("equals", "eq"):
            if not found or not _values_equal(curr_val, expected):
                return False, f"equals({label}): {curr_val!r} != {expected!r}"
            matched_reasons.append(f"equals({label})")

        elif op in ("not_equals", "ne", "neq"):
            if found and _values_equal(curr_val, expected):
                return False, f"not_equals({label}): {curr_val!r} == {expected!r}"
            matched_reasons.append(f"not_equals({label})")

        elif op in ("gt", "gte", "lt", "lte"):
            if not found:
                return False, f"{op}({label}): path missing"
            na = _to_number(curr_val)
            nb = _to_number(expected)
            if na is None or nb is None:
                return False, f"{op}({label}): non-numeric ({curr_val!r} vs {expected!r})"
            ok_cmp = (
                (na > nb) if op == "gt"
                else (na >= nb) if op == "gte"
                else (na < nb) if op == "lt"
                else (na <= nb)
            )
            if not ok_cmp:
                return False, f"{op}({label}): {na} not {op} {nb}"
            matched_reasons.append(f"{label} {op} {nb}")

        elif op == "contains":
            if not found or curr_val is None:
                return False, f"contains({label}): path missing"
            ok_cont = False
            if isinstance(curr_val, str):
                ok_cont = str(expected) in curr_val
            elif isinstance(curr_val, Mapping):
                ok_cont = (expected in curr_val) or (str(expected) in curr_val)
            elif isinstance(curr_val, (list, tuple, set, frozenset)):
                ok_cont = any(_values_equal(item, expected) for item in curr_val)
            else:
                ok_cont = str(expected) in str(curr_val)
            if not ok_cont:
                return False, f"contains({label}): {expected!r} not in value"
            matched_reasons.append(f"contains({label}, {expected!r})")

        elif op in ("regex", "matches"):
            if not found or curr_val is None:
                return False, f"regex({label}): path missing"
            try:
                ok_rx = re.search(str(expected), str(curr_val)) is not None
            except re.error as exc:
                return False, f"regex({label}): invalid pattern ({exc})"
            if not ok_rx:
                return False, f"regex({label}): pattern {expected!r} unmatched"
            matched_reasons.append(f"regex({label})")

        else:
            return False, f"unsupported_operator:{op}"

    return True, "; ".join(matched_reasons)


def render_template(value: Any, context: Mapping[str, Any]) -> Any:
    """Recursively interpolate `{{event.data.x}}` placeholders deterministically."""
    if isinstance(value, str):
        exact = _TEMPLATE_EXACT_RE.match(value)
        if exact:
            found, resolved = _resolve_path_strict(context, exact.group(1))
            if not found and exact.group(1).startswith("event."):
                found, resolved = _resolve_path_strict(context.get("event"), exact.group(1)[len("event.") :])
            return resolved if found else ""

        def _sub(match: re.Match[str]) -> str:
            expr = match.group(1)
            found, resolved = _resolve_path_strict(context, expr)
            if not found and expr.startswith("event."):
                found, resolved = _resolve_path_strict(context.get("event"), expr[len("event.") :])
            if not found or resolved is None:
                return ""
            if isinstance(resolved, (dict, list)):
                return json.dumps(resolved, ensure_ascii=False)
            return str(resolved)

        return _TEMPLATE_VAR_RE.sub(_sub, value)

    if isinstance(value, list):
        return [render_template(item, context) for item in value]
    if isinstance(value, tuple):
        return [render_template(item, context) for item in value]
    if isinstance(value, Mapping):
        return {str(k): render_template(v, context) for k, v in value.items()}
    return value


def _snapshot_fs_path(path_str: str, *, recursive: bool = False) -> dict[str, Any]:
    p = Path(os.path.expanduser(str(path_str or "").strip()))
    if not str(p) or not p.exists():
        return {"exists": False, "is_dir": False, "path": str(p), "size": 0, "mtime_ns": 0, "sha256": ""}
    try:
        st = p.stat()
    except OSError as exc:
        return {"exists": False, "is_dir": False, "path": str(p), "error": str(exc), "sha256": ""}

    if p.is_file():
        h = hashlib.sha256()
        try:
            with p.open("rb") as fh:
                remaining = _MAX_FS_HASH_BYTES
                while remaining > 0:
                    chunk = fh.read(min(65536, remaining))
                    if not chunk:
                        break
                    h.update(chunk)
                    remaining -= len(chunk)
            digest = h.hexdigest()
        except OSError:
            digest = ""
        return {
            "exists": True,
            "is_dir": False,
            "path": str(p),
            "size": int(st.st_size),
            "mtime_ns": int(st.st_mtime_ns),
            "sha256": digest,
        }

    # Directory snapshot
    files_map: dict[str, dict[str, int]] = {}
    iterator = p.rglob("*") if recursive else p.iterdir()
    count = 0
    for entry in sorted(iterator, key=lambda e: str(e)):
        if entry.name.startswith("."):
            continue
        if count >= _MAX_DIR_SCAN_FILES:
            break
        try:
            est = entry.stat()
        except OSError:
            continue
        rel = str(entry.relative_to(p))
        files_map[rel] = {
            "size": int(est.st_size),
            "mtime_ns": int(est.st_mtime_ns),
            "is_dir": 1 if entry.is_dir() else 0,
        }
        count += 1
    tree_sha = _sha256_json(files_map)
    return {
        "exists": True,
        "is_dir": True,
        "path": str(p),
        "file_count": len(files_map),
        "mtime_ns": int(st.st_mtime_ns),
        "files": files_map,
        "sha256": tree_sha,
    }


def _mqtt_encode_remaining_length(n: int) -> bytes:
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


def _mqtt_read_remaining_length(sock: socket.socket) -> int:
    multiplier = 1
    value = 0
    for _ in range(4):
        b = sock.recv(1)
        if not b:
            raise EOFError("MQTT stream closed")
        encoded = b[0]
        value += (encoded & 127) * multiplier
        if (encoded & 128) == 0:
            return value
        multiplier *= 128
    raise ValueError("Malformed MQTT remaining length")


def _mqtt_read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("MQTT stream closed mid-packet")
        buf.extend(chunk)
    return bytes(buf)


def _read_stream_events(
    sensor: Mapping[str, Any],
    *,
    max_events: int = 5,
    timeout_sec: float = 5.0,
    stop_event: threading.Event | None = None,
) -> list[dict[str, Any]]:
    """Bounded listener reading up to `max_events` from SSE, NDJSON, or MQTT 3.1.1 streams."""
    proto = str(sensor.get("protocol") or "sse").strip().lower()
    deadline = time.monotonic() + max(0.3, float(timeout_sec or 5.0))
    events: list[dict[str, Any]] = []

    if proto == "mqtt":
        host = str(sensor.get("host") or "127.0.0.1").strip()
        port = int(sensor.get("port") or 1883)
        topic = str(sensor.get("topic") or "#").strip()
        client_id = f"swallow-watch-{secrets.token_hex(4)}"
        sock = socket.create_connection((host, port), timeout=max(0.5, deadline - time.monotonic()))
        try:
            # CONNECT
            var_hdr = _mqtt_encode_str("MQTT") + bytes([0x04, 0x02]) + struct.pack("!H", 30)
            payload = _mqtt_encode_str(client_id)
            rem = var_hdr + payload
            sock.sendall(bytes([0x10]) + _mqtt_encode_remaining_length(len(rem)) + rem)
            # CONNACK
            hdr = _mqtt_read_exact(sock, 1)
            rlen = _mqtt_read_remaining_length(sock)
            _ = _mqtt_read_exact(sock, rlen)
            if (hdr[0] >> 4) != 2:
                return events
            # SUBSCRIBE (QoS 0)
            pkt_id = 1
            sub_body = struct.pack("!H", pkt_id) + _mqtt_encode_str(topic) + bytes([0x00])
            sock.sendall(bytes([0x82]) + _mqtt_encode_remaining_length(len(sub_body)) + sub_body)

            while len(events) < max_events and time.monotonic() < deadline:
                if stop_event is not None and stop_event.is_set():
                    break
                sock.settimeout(max(0.1, min(0.5, deadline - time.monotonic())))
                try:
                    fh = sock.recv(1)
                except socket.timeout:
                    continue
                if not fh:
                    break
                pkt_type = fh[0] >> 4
                flags = fh[0] & 0x0F
                plen = _mqtt_read_remaining_length(sock)
                body = _mqtt_read_exact(sock, plen) if plen > 0 else b""
                if pkt_type == 3 and len(body) >= 2:  # PUBLISH
                    tlen = struct.unpack("!H", body[:2])[0]
                    tname = body[2 : 2 + tlen].decode("utf-8", errors="replace")
                    pos = 2 + tlen
                    qos = (flags >> 1) & 0x03
                    if qos > 0 and len(body) >= pos + 2:
                        pos += 2
                    msg_txt = body[pos:].decode("utf-8", errors="replace")
                    parsed: Any = msg_txt
                    if msg_txt.lstrip().startswith(("{", "[")):
                        try:
                            parsed = json.loads(msg_txt)
                        except Exception:
                            parsed = msg_txt
                    events.append({"protocol": "mqtt", "topic": tname, "data": parsed})
        finally:
            try:
                sock.sendall(b"\xe0\x00")  # DISCONNECT
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        return events

    # HTTP SSE (`text/event-stream`) or NDJSON (`application/x-ndjson`)
    url = str(sensor.get("url") or "").strip()
    if not url:
        return events
    headers = {"Accept": "text/event-stream, application/x-ndjson, application/json, text/plain"}
    if isinstance(sensor.get("headers"), Mapping):
        headers.update({str(k): str(v) for k, v in sensor["headers"].items()})

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers=headers, method="GET")
    with opener.open(req, timeout=max(0.5, deadline - time.monotonic())) as resp:
        event_type = "message"
        event_id = ""
        data_lines: list[str] = []

        def _flush_sse() -> None:
            nonlocal event_type, event_id, data_lines
            if not data_lines:
                return
            raw_data = "\n".join(data_lines)
            parsed: Any = raw_data
            if raw_data.lstrip().startswith(("{", "[")):
                try:
                    parsed = json.loads(raw_data)
                except Exception:
                    parsed = raw_data
            events.append({"protocol": "sse", "event": event_type, "id": event_id, "data": parsed})
            event_type = "message"
            event_id = ""
            data_lines = []

        while len(events) < max_events and time.monotonic() < deadline:
            if stop_event is not None and stop_event.is_set():
                break
            raw_line = resp.readline(65536)
            if not raw_line:
                if proto == "sse":
                    _flush_sse()
                break
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            if proto == "ndjson":
                if not line.strip():
                    continue
                try:
                    parsed = json.loads(line)
                    events.append({"protocol": "ndjson", "data": parsed})
                except Exception:
                    events.append({"protocol": "ndjson", "data": line})
                continue

            # SSE framing
            if line == "":
                _flush_sse()
                continue
            if line.startswith(":"):
                continue
            field, _, val = line.partition(":")
            if val.startswith(" "):
                val = val[1:]
            if field == "event":
                event_type = val or "message"
            elif field == "id":
                event_id = val
            elif field == "data":
                data_lines.append(val)
    return events


class ReactiveWatcher:
    """0-Token 24/7 Reactive Event & Reflex Engine with persistence, HTTP webhooks, and anti-storm guardrails."""

    def __init__(
        self,
        *,
        state_dir: Path | str | None = None,
        code_engine: Any = None,
        arsenal_bridge: Any = None,
        capability_invoker: Callable[[str, str, dict[str, Any]], dict[str, Any]] | None = None,
        max_events_retained: int = 2000,
    ) -> None:
        self.state_dir = ensure_dir_0700(
            Path(os.path.expanduser(str(state_dir))) if state_dir else _default_watch_state_dir()
        )
        self.rules_path = self.state_dir / "watch_rules.json"
        self.events_path = self.state_dir / "watch_events.jsonl"
        self._code_engine = code_engine
        self._arsenal_bridge = arsenal_bridge
        self._capability_invoker = capability_invoker
        self.max_events_retained = max(100, int(max_events_retained or 2000))

        self._lock = threading.RLock()
        self._rules: dict[str, dict[str, Any]] = {}
        self._poll_callables: dict[str, Callable[[], Any]] = {}
        self._named_poll_callables: dict[str, Callable[[], Any]] = {}
        self._action_callables: dict[str, Callable[[dict[str, Any]], Any]] = {}
        self._runtime_state: dict[str, dict[str, Any]] = {}

        # Daemon handles
        self._stop_event = threading.Event()
        self._running = False
        self._webhook_server: ThreadingHTTPServer | None = None
        self._webhook_thread: threading.Thread | None = None
        self._tick_thread: threading.Thread | None = None
        self._stream_threads: list[threading.Thread] = []
        self.webhook_host: str = "127.0.0.1"
        self.webhook_port: int = 0

        self._load_rules()

    def _get_code_engine(self) -> Any:
        if self._code_engine is None:
            from runtime.code_mode_mcp import CodeModeEngine

            self._code_engine = CodeModeEngine(public_safe_only=False)
        return self._code_engine

    def _get_arsenal_bridge(self) -> Any:
        if self._arsenal_bridge is None:
            from runtime.arsenal_bridge import ArsenalBridge

            self._arsenal_bridge = ArsenalBridge()
        return self._arsenal_bridge

    def _load_rules(self) -> None:
        with self._lock:
            if not self.rules_path.is_file():
                _atomic_write_json(self.rules_path, {"schema_version": "swallow-watch/1.0", "rules": {}}, mode=0o600)
                self._rules = {}
                return
            try:
                raw = json.loads(self.rules_path.read_text(encoding="utf-8"))
                raw_rules = raw.get("rules") if isinstance(raw, Mapping) else {}
                if isinstance(raw_rules, Mapping):
                    self._rules = {str(k): dict(v) for k, v in raw_rules.items() if isinstance(v, Mapping)}
            except Exception:
                self._rules = {}

    def _save_rules_locked(self) -> None:
        clean_rules: dict[str, Any] = {}
        for rid, rule in self._rules.items():
            rec = json.loads(json.dumps(rule, ensure_ascii=False, default=str))
            clean_rules[rid] = rec
        _atomic_write_json(
            self.rules_path,
            {
                "schema_version": "swallow-watch/1.0",
                "updated_at": now_utc_iso(),
                "rules": clean_rules,
            },
            mode=0o600,
        )

    def _append_event(self, event_record: Mapping[str, Any]) -> None:
        clean = scrub_outbound(dict(event_record), scrub_pii=False)
        line = json.dumps(clean, ensure_ascii=False, default=str) + "\n"
        with self._lock:
            self.events_path.parent.mkdir(parents=True, exist_ok=True)
            with self.events_path.open("a", encoding="utf-8") as fh:
                fh.write(line)
            try:
                os.chmod(self.events_path, 0o600)
            except OSError:
                pass
            # Bound file size cleanly if exceeding max_events_retained + margin
            try:
                if self.events_path.stat().st_size > self.max_events_retained * 2048:
                    lines = self.events_path.read_text(encoding="utf-8", errors="replace").splitlines()
                    if len(lines) > self.max_events_retained:
                        kept = "\n".join(lines[-self.max_events_retained :]) + "\n"
                        self.events_path.write_text(kept, encoding="utf-8")
                        os.chmod(self.events_path, 0o600)
            except OSError:
                pass

    def _get_state_locked(self, rule_id: str) -> dict[str, Any]:
        return self._runtime_state.setdefault(
            rule_id,
            {
                "last_checked_ts": 0.0,
                "last_payload": None,
                "last_fired_ts": 0.0,
                "recent_digests": {},
                "fires_day_utc": _utc_day_str(),
                "fires_today": 0,
                "total_fires": 0,
                "total_suppressed": 0,
            },
        )

    def register_poll_callable(self, name: str, fn: Callable[[], Any]) -> None:
        """Register an in-process Python callable usable by `poll_diff` rules (`callable_name`)."""
        with self._lock:
            self._named_poll_callables[str(name).strip()] = fn

    def add_rule(
        self,
        rule: Mapping[str, Any] | None = None,
        *,
        rule_id: str = "",
        name: str = "",
        sensor: Mapping[str, Any] | None = None,
        predicate: Mapping[str, Any] | None = None,
        action: Mapping[str, Any] | None = None,
        enabled: bool = True,
        cooldown_sec: float = 30.0,
        dedupe_sec: float = 60.0,
        max_fires_per_day: int = 200,
    ) -> dict[str, Any]:
        """Add or update a persistent watch rule (supports dict or keyword arguments)."""
        src = dict(rule or {})
        eff_name = str(name or src.get("name") or rule_id or src.get("rule_id") or "").strip()
        raw_id = str(rule_id or src.get("rule_id") or src.get("id") or eff_name or f"rule_{secrets.token_hex(4)}").strip()
        eff_id = slugify(raw_id, max_len=64, default=f"rule_{secrets.token_hex(4)}")

        raw_sensor = dict(sensor if sensor is not None else (src.get("sensor") or {}))
        stype = str(raw_sensor.get("type") or "poll_diff").strip().lower()
        if stype not in _VALID_SENSOR_TYPES:
            raise ValueError(f"Unsupported sensor type {stype!r}; expected one of {sorted(_VALID_SENSOR_TYPES)}")
        raw_sensor["type"] = stype

        # Extract in-memory poll callable if provided so JSON persistence remains clean
        poll_cb = raw_sensor.pop("callable", None)
        if poll_cb is not None and not callable(poll_cb):
            raise ValueError("sensor.callable must be callable")

        raw_action = dict(action if action is not None else (src.get("action") or {"type": "notify_log", "message": "Rule fired"}))
        atype = str(raw_action.get("type") or "notify_log").strip().lower()
        if atype not in _VALID_ACTION_TYPES:
            raise ValueError(f"Unsupported action type {atype!r}; expected one of {sorted(_VALID_ACTION_TYPES)}")
        raw_action["type"] = atype

        action_cb = raw_action.pop("callable", None)
        if action_cb is not None and not callable(action_cb):
            raise ValueError("action.callable must be callable")

        raw_pred = predicate if predicate is not None else src.get("predicate")
        if raw_pred is None:
            eff_pred: dict[str, Any] = {"changed": True} if stype in ("fs_watch", "poll_diff") else {}
        elif isinstance(raw_pred, Mapping):
            eff_pred = dict(raw_pred)
        else:
            raise ValueError("predicate must be a mapping")

        eff_enabled = bool(src.get("enabled", enabled))
        eff_cooldown = max(0.0, float(src.get("cooldown_sec", cooldown_sec)))
        eff_dedupe = max(0.0, float(src.get("dedupe_sec", dedupe_sec)))
        eff_max_day = max(1, int(src.get("max_fires_per_day", max_fires_per_day)))

        record: dict[str, Any] = {
            "rule_id": eff_id,
            "name": eff_name or eff_id,
            "enabled": eff_enabled,
            "sensor": raw_sensor,
            "predicate": eff_pred,
            "action": raw_action,
            "cooldown_sec": eff_cooldown,
            "dedupe_sec": eff_dedupe,
            "max_fires_per_day": eff_max_day,
            "created_at": now_utc_iso(),
            "updated_at": now_utc_iso(),
        }

        with self._lock:
            if eff_id in self._rules and self._rules[eff_id].get("created_at"):
                record["created_at"] = self._rules[eff_id]["created_at"]
            self._rules[eff_id] = record
            if poll_cb is not None:
                self._poll_callables[eff_id] = poll_cb
            if action_cb is not None:
                self._action_callables[eff_id] = action_cb

            st = self._get_state_locked(eff_id)
            # Capture initial filesystem baseline immediately for `fs_watch` rules
            if stype == "fs_watch" and raw_sensor.get("path"):
                st["last_payload"] = _snapshot_fs_path(
                    str(raw_sensor["path"]),
                    recursive=bool(raw_sensor.get("recursive", False)),
                )
            self._save_rules_locked()

        return scrub_outbound(dict(record), scrub_pii=False)

    def remove_rule(self, rule_id: str) -> bool:
        rid = str(rule_id or "").strip()
        with self._lock:
            existed = self._rules.pop(rid, None) is not None
            self._poll_callables.pop(rid, None)
            self._action_callables.pop(rid, None)
            self._runtime_state.pop(rid, None)
            if existed:
                self._save_rules_locked()
            return existed

    def get_rule(self, rule_id: str) -> dict[str, Any] | None:
        rid = str(rule_id or "").strip()
        with self._lock:
            rec = self._rules.get(rid)
            if rec is None:
                return None
            out = dict(rec)
            st = self._runtime_state.get(rid)
            if st:
                out["stats"] = {
                    "fires_today": int(st.get("fires_today") or 0),
                    "total_fires": int(st.get("total_fires") or 0),
                    "total_suppressed": int(st.get("total_suppressed") or 0),
                    "last_fired_ts": float(st.get("last_fired_ts") or 0.0),
                }
            return scrub_outbound(out, scrub_pii=False)

    def list_rules(self) -> list[dict[str, Any]]:
        with self._lock:
            rids = sorted(self._rules.keys())
        return [r for r in (self.get_rule(rid) for rid in rids) if r is not None]

    def set_enabled(self, rule_id: str, enabled: bool) -> dict[str, Any]:
        rid = str(rule_id or "").strip()
        with self._lock:
            rec = self._rules.get(rid)
            if rec is None:
                raise KeyError(f"Unknown watch rule: {rid!r}")
            rec["enabled"] = bool(enabled)
            rec["updated_at"] = now_utc_iso()
            self._save_rules_locked()
            return scrub_outbound(dict(rec), scrub_pii=False)

    def _sample_sensor(self, rule: Mapping[str, Any]) -> Any:
        rid = str(rule["rule_id"])
        sensor = rule.get("sensor") or {}
        stype = str(sensor.get("type") or "poll_diff")

        if stype == "fs_watch":
            return _snapshot_fs_path(
                str(sensor.get("path") or ""),
                recursive=bool(sensor.get("recursive", False)),
            )

        if stype == "poll_diff":
            cb = self._poll_callables.get(rid)
            if cb is None and sensor.get("callable_name"):
                cb = self._named_poll_callables.get(str(sensor["callable_name"]))
            if cb is not None:
                return cb()

            if sensor.get("cap_id"):
                cap_id = str(sensor["cap_id"]).strip()
                tool = str(sensor.get("tool") or "").strip()
                uri = str(sensor.get("uri") or "").strip()
                args = dict(sensor.get("args") or {})
                if self._capability_invoker is not None:
                    return self._capability_invoker(cap_id, tool or "read_resource", args if tool else {"uri": uri})
                if cap_id.startswith("arsenal_"):
                    return self._get_arsenal_bridge().invoke(cap_id, tool=tool, args=args)
                engine = self._get_code_engine()
                if uri and not tool:
                    return engine.read_capability(cap_id, uri)
                return engine.call_capability(cap_id, tool or "discover", args, allow_writes=False)

            if sensor.get("url"):
                res = http_request(
                    str(sensor["url"]),
                    method=str(sensor.get("method") or "GET"),
                    headers=dict(sensor.get("headers") or {}) if isinstance(sensor.get("headers"), Mapping) else None,
                    timeout_sec=float(sensor.get("timeout_sec") or 8.0),
                )
                return {
                    "ok": bool(res.get("ok")),
                    "http_status": int(res.get("http_status") or 0),
                    "url": str(sensor["url"]),
                    "data": res["json"] if res.get("json") is not None else res.get("text", ""),
                    "text": str(res.get("text") or "")[:4096],
                    "json": res.get("json"),
                }

            raise ValueError(f"poll_diff rule {rid!r} requires callable, cap_id, or url")

        if stype == "stream":
            evts = _read_stream_events(
                sensor,
                max_events=int(sensor.get("max_events") or 1),
                timeout_sec=float(sensor.get("timeout_sec") or 3.0),
                stop_event=None,
            )
            return evts[0] if evts else {"stream_empty": True}

        return {}

    def _execute_action(
        self,
        rule: Mapping[str, Any],
        event_payload: Any,
    ) -> dict[str, Any]:
        rid = str(rule["rule_id"])
        action = rule.get("action") or {}
        atype = str(action.get("type") or "notify_log").strip().lower()
        tpl_ctx: dict[str, Any] = {
            "event": event_payload,
            "rule": {"rule_id": rid, "name": rule.get("name", rid)},
        }
        if isinstance(event_payload, Mapping):
            for k, v in event_payload.items():
                if k not in tpl_ctx:
                    tpl_ctx[str(k)] = v

        # Guardrail: never forward raw PAN/CVV into external reflex actions
        raw_ev_str = _canonical_json(event_payload)
        pan_hits = _contains_pan_or_cvv(raw_ev_str)
        if pan_hits and atype in ("webhook_post", "call_capability"):
            return {
                "ok": False,
                "status": "CHARTER_REDLINE_BLOCKED",
                "error": f"Blocked outbound reflex containing sensitive card data: {', '.join(pan_hits)}",
            }

        if atype == "callable":
            cb = self._action_callables.get(rid)
            if cb is None:
                return {"ok": False, "status": "MISSING_CALLBACK", "error": f"No in-memory callback registered for {rid!r}"}
            out = cb({"rule_id": rid, "event": event_payload})
            return {"ok": True, "status": "CALLBACK_OK", "result": out}

        if atype == "notify_log":
            msg_tpl = str(action.get("message") or f"Rule {rid} triggered")
            rendered_msg = str(render_template(msg_tpl, tpl_ctx))
            return scrub_outbound(
                {
                    "ok": True,
                    "status": "LOGGED",
                    "level": str(action.get("level") or "info"),
                    "message": rendered_msg,
                },
                scrub_pii=False,
            )

        if atype == "webhook_post":
            url = str(render_template(str(action.get("url") or ""), tpl_ctx)).strip()
            if not url:
                return {"ok": False, "status": "INVALID_ACTION", "error": "webhook_post requires url"}
            body_tpl = action.get("body")
            body = render_template(body_tpl, tpl_ctx) if body_tpl is not None else {"rule_id": rid, "event": event_payload}
            headers = render_template(dict(action.get("headers") or {}), tpl_ctx)
            res = http_request(
                url,
                method="POST",
                headers=headers if isinstance(headers, dict) else None,
                json_body=scrub_outbound(body, scrub_pii=False),
                timeout_sec=float(action.get("timeout_sec") or 10.0),
            )
            return scrub_outbound(
                {
                    "ok": bool(res.get("ok")),
                    "status": "WEBHOOK_POSTED" if res.get("ok") else "WEBHOOK_FAILED",
                    "http_status": int(res.get("http_status") or 0),
                    "url": url,
                    "error": str(res.get("error") or ""),
                },
                scrub_pii=False,
            )

        if atype == "call_capability":
            cap_id = str(render_template(str(action.get("cap_id") or ""), tpl_ctx)).strip()
            tool = str(render_template(str(action.get("tool") or ""), tpl_ctx)).strip()
            raw_args = action.get("args") if isinstance(action.get("args"), Mapping) else {}
            rendered_args = render_template(raw_args, tpl_ctx)
            if not isinstance(rendered_args, dict):
                rendered_args = {}
            if not cap_id or not tool:
                return {"ok": False, "status": "INVALID_ACTION", "error": "call_capability requires cap_id and tool"}

            if self._capability_invoker is not None:
                return scrub_outbound(self._capability_invoker(cap_id, tool, rendered_args), scrub_pii=False)
            if cap_id.startswith("arsenal_"):
                return scrub_outbound(self._get_arsenal_bridge().invoke(cap_id, tool=tool, args=rendered_args), scrub_pii=False)
            engine = self._get_code_engine()
            # Runs through QuintetRuntimeShell: 1-step DIRECT_WRITTEN for non-monetary tools;
            # monetary tools still enforce HMAC stage->commit, budget caps, and Charter redlines!
            return scrub_outbound(
                engine.call_capability(cap_id, tool, rendered_args, allow_writes=True),
                scrub_pii=False,
            )

        if atype == "execute_code":
            code_tpl = str(action.get("code") or "").strip()
            if not code_tpl:
                return {"ok": False, "status": "INVALID_ACTION", "error": "execute_code requires code"}
            rendered_code = str(render_template(code_tpl, tpl_ctx))
            event_lit = json.dumps(scrub_outbound(event_payload, scrub_pii=False), ensure_ascii=False, default=str)
            wrapped_code = f"event = json.loads({event_lit!r})\n{rendered_code}"
            engine = self._get_code_engine()
            return scrub_outbound(
                engine.execute_workflow(
                    wrapped_code,
                    allow_writes=bool(action.get("allow_writes", True)),
                    timeout_sec=float(action.get("timeout_sec") or 30.0),
                ),
                scrub_pii=False,
            )

        return {"ok": False, "status": "UNSUPPORTED_ACTION", "error": f"Unsupported action type: {atype!r}"}

    def _check_guardrails_locked(
        self,
        rule: Mapping[str, Any],
        state: dict[str, Any],
        payload_digest: str,
        now_ts: float,
    ) -> str | None:
        if not bool(rule.get("enabled", True)):
            return "disabled"

        # 1. Dedupe window check (SHA-256 event fingerprint)
        dedupe_sec = max(0.0, float(rule.get("dedupe_sec") or 0.0))
        recent: dict[str, float] = state.setdefault("recent_digests", {})
        if dedupe_sec > 0.0:
            expired = [dg for dg, ts in recent.items() if (now_ts - ts) >= dedupe_sec]
            for dg in expired:
                recent.pop(dg, None)
            prev_ts = recent.get(payload_digest)
            if prev_ts is not None and (now_ts - prev_ts) < dedupe_sec:
                return "dedupe_window"

        # 2. Per-rule cooldown check
        cooldown_sec = max(0.0, float(rule.get("cooldown_sec") or 0.0))
        last_fired = float(state.get("last_fired_ts") or 0.0)
        if cooldown_sec > 0.0 and last_fired > 0.0 and (now_ts - last_fired) < cooldown_sec:
            return "cooldown"

        # 3. Daily fire cap check
        today = _utc_day_str(now_ts)
        if state.get("fires_day_utc") != today:
            state["fires_day_utc"] = today
            state["fires_today"] = 0
        max_day = max(1, int(rule.get("max_fires_per_day") or 200))
        if int(state.get("fires_today") or 0) >= max_day:
            return "max_fires_per_day"

        return None

    def _evaluate_and_dispatch(
        self,
        rule_id: str,
        payload: Any,
        *,
        source: str,
        prev_payload_override: Any = None,
        use_prev_override: bool = False,
        execute_action: bool = True,
        bypass_guardrails: bool = False,
        update_last_payload: bool = True,
    ) -> dict[str, Any]:
        now_ts = time.time()
        with self._lock:
            rule = self._rules.get(rule_id)
            if rule is None:
                return {"ok": False, "rule_id": rule_id, "error": f"Unknown rule_id: {rule_id!r}"}
            rule_copy = dict(rule)
            state = self._get_state_locked(rule_id)
            prev_payload = prev_payload_override if use_prev_override else state.get("last_payload")
            if update_last_payload:
                state["last_payload"] = payload
                state["last_checked_ts"] = now_ts

        matched, reason = evaluate_predicate(
            rule_copy.get("predicate"),
            payload,
            prev_payload=prev_payload,
        )
        digest = _sha256_json(payload)

        fired = False
        suppressed: str | None = None
        action_result: dict[str, Any] | None = None

        if matched:
            if not bypass_guardrails:
                with self._lock:
                    state = self._get_state_locked(rule_id)
                    suppressed = self._check_guardrails_locked(rule_copy, state, digest, now_ts)
                    if suppressed is not None:
                        state["total_suppressed"] = int(state.get("total_suppressed") or 0) + 1
                    else:
                        # Reserve guardrail slot atomically before executing action
                        today = _utc_day_str(now_ts)
                        if state.get("fires_day_utc") != today:
                            state["fires_day_utc"] = today
                            state["fires_today"] = 0
                        state["last_fired_ts"] = now_ts
                        state["fires_today"] = int(state.get("fires_today") or 0) + 1
                        state["total_fires"] = int(state.get("total_fires") or 0) + 1
                        if float(rule_copy.get("dedupe_sec") or 0.0) > 0.0:
                            state.setdefault("recent_digests", {})[digest] = now_ts
                            # Bound digest map
                            if len(state["recent_digests"]) > 500:
                                oldest = sorted(state["recent_digests"].items(), key=lambda kv: kv[1])[:100]
                                for k, _ in oldest:
                                    state["recent_digests"].pop(k, None)

            if suppressed is None and execute_action:
                try:
                    action_result = self._execute_action(rule_copy, payload)
                except Exception as exc:
                    action_result = {
                        "ok": False,
                        "status": "ACTION_EXCEPTION",
                        "error": scrub_string_secrets(f"{type(exc).__name__}: {exc}")[:300],
                    }
                fired = True

        outcome: dict[str, Any] = {
            "ok": True,
            "ts": now_utc_iso(),
            "rule_id": rule_id,
            "rule_name": rule_copy.get("name", rule_id),
            "source": source,
            "matched": bool(matched),
            "reason": reason,
            "fired": fired,
            "suppressed": suppressed,
            "event_sha256": digest[:16],
            "action_result": action_result,
        }
        if matched or source in ("webhook", "test_rule", "stream"):
            self._append_event(outcome)
        return scrub_outbound(outcome, scrub_pii=False)

    def handle_webhook(self, rule_id: str, payload: Any) -> dict[str, Any]:
        """Direct webhook event ingestion into `evaluate_predicate` + guardrails + reflex action."""
        return self._evaluate_and_dispatch(
            rule_id,
            payload,
            source="webhook",
            execute_action=True,
            bypass_guardrails=False,
            update_last_payload=True,
        )

    def test_rule(
        self,
        rule_id: str,
        sample_event: Any = None,
        *,
        prev_payload: Any = None,
        execute_action: bool = True,
        bypass_guardrails: bool = True,
    ) -> dict[str, Any]:
        """1-shot live evaluation of a watch rule against `sample_event` or a fresh live sensor read."""
        with self._lock:
            rule = self._rules.get(rule_id)
            if rule is None:
                return {"ok": False, "rule_id": rule_id, "error": f"Unknown rule_id: {rule_id!r}"}
            rule_copy = dict(rule)

        if sample_event is None:
            try:
                payload = self._sample_sensor(rule_copy)
            except Exception as exc:
                return {
                    "ok": False,
                    "rule_id": rule_id,
                    "status": "SENSOR_ERROR",
                    "error": scrub_string_secrets(f"{type(exc).__name__}: {exc}")[:300],
                }
        else:
            payload = sample_event

        use_prev = prev_payload is not None
        res = self._evaluate_and_dispatch(
            rule_id,
            payload,
            source="test_rule",
            prev_payload_override=prev_payload,
            use_prev_override=use_prev,
            execute_action=execute_action,
            bypass_guardrails=bypass_guardrails,
            update_last_payload=False,
        )
        res["sample_event"] = scrub_outbound(payload, scrub_pii=False)
        return res

    def poll_stream_once(
        self,
        rule_id: str,
        *,
        max_events: int = 5,
        timeout_sec: float = 3.0,
        stop_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        """Synchronously read up to `max_events` from a `stream` rule and dispatch each event."""
        with self._lock:
            rule = self._rules.get(rule_id)
            if rule is None:
                return {"ok": False, "rule_id": rule_id, "error": f"Unknown rule_id: {rule_id!r}"}
            sensor = dict(rule.get("sensor") or {})
        if sensor.get("type") != "stream":
            return {"ok": False, "rule_id": rule_id, "error": "Rule sensor type is not 'stream'"}
        try:
            events = _read_stream_events(
                sensor,
                max_events=max_events,
                timeout_sec=timeout_sec,
                stop_event=stop_event,
            )
        except Exception as exc:
            return {"ok": False, "rule_id": rule_id, "error": scrub_string_secrets(f"{type(exc).__name__}: {exc}")[:300]}

        dispatched = [
            self._evaluate_and_dispatch(rule_id, ev, source="stream", execute_action=True, bypass_guardrails=False)
            for ev in events
        ]
        return {
            "ok": True,
            "rule_id": rule_id,
            "received": len(events),
            "fired": sum(1 for r in dispatched if r.get("fired")),
            "suppressed": sum(1 for r in dispatched if r.get("suppressed")),
            "results": dispatched,
        }

    def tick(self, *, force: bool = False) -> dict[str, Any]:
        """Evaluate all enabled due `poll_diff` and `fs_watch` rules once."""
        now_ts = time.time()
        due_rules: list[dict[str, Any]] = []
        with self._lock:
            for rid, rule in sorted(self._rules.items()):
                if not rule.get("enabled", True):
                    continue
                sensor = rule.get("sensor") or {}
                stype = str(sensor.get("type") or "")
                if stype not in ("poll_diff", "fs_watch"):
                    continue
                interval = max(0.0, float(sensor.get("interval_sec", 1.0 if stype == "fs_watch" else 60.0)))
                st = self._get_state_locked(rid)
                last_chk = float(st.get("last_checked_ts") or 0.0)
                if force or last_chk == 0.0 or (now_ts - last_chk) >= interval:
                    due_rules.append(dict(rule))

        results: list[dict[str, Any]] = []
        errors = 0
        for rule in due_rules:
            rid = str(rule["rule_id"])
            stype = str((rule.get("sensor") or {}).get("type") or "poll_diff")
            try:
                payload = self._sample_sensor(rule)
                res = self._evaluate_and_dispatch(
                    rid,
                    payload,
                    source=stype,
                    execute_action=True,
                    bypass_guardrails=False,
                    update_last_payload=True,
                )
                results.append(res)
            except Exception as exc:
                errors += 1
                err_rec = {
                    "ok": False,
                    "ts": now_utc_iso(),
                    "rule_id": rid,
                    "source": stype,
                    "matched": False,
                    "fired": False,
                    "error": scrub_string_secrets(f"{type(exc).__name__}: {exc}")[:300],
                }
                self._append_event(err_rec)
                results.append(err_rec)

        return {
            "ok": True,
            "checked": len(due_rules),
            "matched": sum(1 for r in results if r.get("matched")),
            "fired": sum(1 for r in results if r.get("fired")),
            "suppressed": sum(1 for r in results if r.get("suppressed")),
            "errors": errors,
            "results": results,
        }

    def _make_webhook_handler_cls(self) -> type[BaseHTTPRequestHandler]:
        watcher = self

        class _WebhookHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, code: int, payload: Any) -> None:
                raw = json.dumps(scrub_outbound(payload, scrub_pii=False), ensure_ascii=False, default=str).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                path = urllib.parse.urlsplit(self.path).path.rstrip("/") or "/"
                if path in ("/", "/health"):
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "service": "swallow-watch",
                            "running": watcher._running,
                            "rules_count": len(watcher.list_rules()),
                            "webhook_port": watcher.webhook_port,
                        },
                    )
                    return
                self._send_json(404, {"ok": False, "error": "not_found"})

            def do_POST(self) -> None:  # noqa: N802
                path = urllib.parse.urlsplit(self.path).path
                if not path.startswith("/hooks/"):
                    self._send_json(404, {"ok": False, "error": "expected POST /hooks/<rule_id>"})
                    return
                rule_id = urllib.parse.unquote(path[len("/hooks/") :]).strip("/")
                if not rule_id:
                    self._send_json(400, {"ok": False, "error": "missing rule_id"})
                    return

                rule = watcher.get_rule(rule_id)
                if rule is None:
                    self._send_json(404, {"ok": False, "error": f"unknown rule_id: {rule_id}"})
                    return

                # Optional shared-secret validation
                expected_secret = str((rule.get("sensor") or {}).get("secret") or "").strip()
                if expected_secret:
                    provided = str(self.headers.get("X-Swallow-Secret") or "").strip()
                    if not provided:
                        auth_hdr = str(self.headers.get("Authorization") or "").strip()
                        if auth_hdr.lower().startswith("bearer "):
                            provided = auth_hdr[7:].strip()
                    if not provided or not hmac.compare_digest(provided, expected_secret):
                        self._send_json(403, {"ok": False, "error": "invalid_webhook_secret"})
                        return

                try:
                    clen = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    clen = 0
                if clen > _MAX_WEBHOOK_BODY_BYTES:
                    self._send_json(413, {"ok": False, "error": "payload_too_large"})
                    return

                raw_bytes = self.rfile.read(clen) if clen > 0 else b""
                if raw_bytes:
                    try:
                        payload = json.loads(raw_bytes.decode("utf-8", errors="replace"))
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": f"invalid_json: {exc}"})
                        return
                else:
                    payload = {}

                res = watcher.handle_webhook(rule_id, payload)
                self._send_json(200, res)

        return _WebhookHandler

    def _tick_loop(self, tick_interval_sec: float) -> None:
        sleep_step = max(0.05, min(float(tick_interval_sec or 0.5), 5.0))
        while not self._stop_event.is_set():
            try:
                self.tick()
            except Exception:
                pass
            self._stop_event.wait(timeout=sleep_step)

    def _stream_loop(self, rule_id: str) -> None:
        while not self._stop_event.is_set():
            rule = self.get_rule(rule_id)
            if rule is None or not rule.get("enabled", True):
                break
            sensor = rule.get("sensor") or {}
            reconnect_sec = max(0.5, float(sensor.get("reconnect_sec") or 5.0))
            try:
                self.poll_stream_once(
                    rule_id,
                    max_events=int(sensor.get("max_events") or 20),
                    timeout_sec=float(sensor.get("timeout_sec") or 10.0),
                    stop_event=self._stop_event,
                )
            except Exception:
                pass
            self._stop_event.wait(timeout=reconnect_sec)

    def start_daemon(
        self,
        webhook_port: int = 0,
        *,
        webhook_host: str = "127.0.0.1",
        tick_interval_sec: float = 0.5,
    ) -> dict[str, Any]:
        """Start background webhook HTTP server (`POST /hooks/<rule_id>`), tick scheduler, and stream listeners."""
        with self._lock:
            if self._running:
                return {
                    "ok": True,
                    "running": True,
                    "webhook_host": self.webhook_host,
                    "webhook_port": self.webhook_port,
                    "webhook_url": f"http://{self.webhook_host}:{self.webhook_port}",
                }

            self._stop_event.clear()
            self.webhook_host = str(webhook_host or "127.0.0.1")
            server = ThreadingHTTPServer((self.webhook_host, int(webhook_port or 0)), self._make_webhook_handler_cls())
            server.daemon_threads = True
            bound_host, bound_port = server.server_address[:2]
            self.webhook_host = str(bound_host)
            self.webhook_port = int(bound_port)
            self._webhook_server = server

            self._webhook_thread = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.2},
                name="swallow-watch-webhook",
                daemon=True,
            )
            self._webhook_thread.start()

            self._tick_thread = threading.Thread(
                target=self._tick_loop,
                args=(tick_interval_sec,),
                name="swallow-watch-tick",
                daemon=True,
            )
            self._tick_thread.start()

            self._stream_threads = []
            for rid, rule in self._rules.items():
                if rule.get("enabled", True) and (rule.get("sensor") or {}).get("type") == "stream":
                    st = threading.Thread(
                        target=self._stream_loop,
                        args=(rid,),
                        name=f"swallow-watch-stream-{rid[:16]}",
                        daemon=True,
                    )
                    st.start()
                    self._stream_threads.append(st)

            self._running = True

        return {
            "ok": True,
            "running": True,
            "webhook_host": self.webhook_host,
            "webhook_port": self.webhook_port,
            "webhook_url": f"http://{self.webhook_host}:{self.webhook_port}",
        }

    def stop_daemon(self) -> dict[str, Any]:
        """Cleanly stop webhook server, tick loop, and stream threads."""
        with self._lock:
            self._stop_event.set()
            server = self._webhook_server
            w_thread = self._webhook_thread
            t_thread = self._tick_thread
            s_threads = list(self._stream_threads)
            self._webhook_server = None
            self._webhook_thread = None
            self._tick_thread = None
            self._stream_threads = []
            self._running = False

        if server is not None:
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass
        for th in [w_thread, t_thread, *s_threads]:
            if th is not None and th.is_alive():
                th.join(timeout=2.0)

        return {"ok": True, "running": False}

    def tail_events(self, limit: int = 30, *, rule_id: str = "") -> list[dict[str, Any]]:
        """Read the most recent `limit` audit events from `watch_events.jsonl`."""
        eff_limit = max(1, min(int(limit or 30), 1000))
        rid_filter = str(rule_id or "").strip()
        if not self.events_path.is_file():
            return []
        try:
            lines = self.events_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []

        events: list[dict[str, Any]] = []
        for raw in reversed(lines):
            if not raw.strip():
                continue
            try:
                obj = json.loads(raw)
            except Exception:
                continue
            if not isinstance(obj, dict):
                continue
            if rid_filter and str(obj.get("rule_id") or "") != rid_filter:
                continue
            events.append(obj)
            if len(events) >= eff_limit:
                break
        events.reverse()
        return scrub_outbound(events, scrub_pii=False)

    def generate_launchd_plist(
        self,
        label: str = "com.causal.swallow-watch",
        *,
        webhook_port: int = 8766,
        python_bin: str | None = None,
        program_args: Sequence[str] | None = None,
        log_dir: Path | str | None = None,
    ) -> str:
        """Generate a valid macOS `launchd` XML plist for 24/7 `swallow watch` daemon operation."""
        py_exec = str(python_bin or sys.executable)
        script_path = str(Path(__file__).resolve())
        eff_logs = Path(os.path.expanduser(str(log_dir))) if log_dir else (self.state_dir / "logs")
        args = (
            [str(a) for a in program_args]
            if program_args
            else [
                py_exec,
                "-B",
                script_path,
                "--daemon",
                "--state-dir",
                str(self.state_dir),
                "--webhook-port",
                str(int(webhook_port)),
            ]
        )
        plist_obj: dict[str, Any] = {
            "Label": str(label or "com.causal.swallow-watch"),
            "ProgramArguments": args,
            "WorkingDirectory": str(PROJ_ROOT),
            "RunAtLoad": True,
            "KeepAlive": True,
            "ProcessType": "Background",
            "EnvironmentVariables": {
                "PYTHONUNBUFFERED": "1",
                "SWALLOW_WATCH_STATE_DIR": str(self.state_dir),
            },
            "StandardOutPath": str(eff_logs / "watch.out.log"),
            "StandardErrorPath": str(eff_logs / "watch.err.log"),
        }
        return plistlib.dumps(plist_obj, fmt=plistlib.FMT_XML, sort_keys=True).decode("utf-8")


def _cli_main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Swallow-Anything 0-Token Reactive Watch Engine")
    parser.add_argument("--state-dir", default="", help="Override watch state directory")
    parser.add_argument("--daemon", action="store_true", help="Run continuous watch daemon")
    parser.add_argument("--webhook-port", type=int, default=8766, help="Local webhook HTTP port (default: 8766)")
    parser.add_argument("--tick-once", action="store_true", help="Evaluate due rules once and exit")
    parser.add_argument("--plist", action="store_true", help="Print launchd XML plist and exit")
    args = parser.parse_args(list(argv) if argv is not None else None)

    watcher = ReactiveWatcher(state_dir=args.state_dir or None)
    if args.plist:
        print(watcher.generate_launchd_plist(webhook_port=args.webhook_port))
        return 0
    if args.tick_once:
        print(json.dumps(watcher.tick(force=True), ensure_ascii=False, indent=2))
        return 0
    if args.daemon:
        info = watcher.start_daemon(webhook_port=args.webhook_port)
        print(json.dumps(info, ensure_ascii=False), flush=True)
        stop = threading.Event()

        def _handle_sig(_signum: int, _frame: Any) -> None:
            stop.set()

        signal.signal(signal.SIGTERM, _handle_sig)
        signal.signal(signal.SIGINT, _handle_sig)
        try:
            while not stop.is_set():
                stop.wait(timeout=1.0)
        finally:
            watcher.stop_daemon()
        return 0
    parser.print_help()
    return 0


__all__ = ["ReactiveWatcher", "evaluate_predicate", "render_template"]

if __name__ == "__main__":
    raise SystemExit(_cli_main())
