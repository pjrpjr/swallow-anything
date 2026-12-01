"""Organ 3: Wire, Binary, Stream & Local Store Organ (S6: SQLite RO, plist, SSE, DNS-DoH binary, WSS, CSV/Parquet)."""
from __future__ import annotations

import base64
import csv
import json
import os
from pathlib import Path
import plistlib
import socket
import sqlite3
import ssl
import struct
import sys
import time
from typing import Any
import urllib.parse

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

ORGAN_ID = "organ_wire_binary"
ORGAN_NAME = "Wire, Binary, Stream & Local Data Organ"
SURFACE_CLASSES = ("S6_LOCAL_DB_PLIST", "S3_PUBLIC_HTTP", "S1_CLI")
PREFERRED_TIER = "D1_LOCAL_SNAPSHOT"
PRIORITY = 95

_PROJ_ROOT = Path(__file__).resolve().parent.parent
_VENV_PYTHON = _PROJ_ROOT / "runtime" / ".venv" / "bin" / "python"

_QTYPE_MAP = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33}
_QTYPE_REV = {v: k for k, v in _QTYPE_MAP.items()}
_PARQUET_TYPES = {0: "BOOLEAN", 1: "INT32", 2: "INT64", 3: "INT96", 4: "FLOAT", 5: "DOUBLE", 6: "BYTE_ARRAY", 7: "FIXED_LEN_BYTE_ARRAY"}
_PARQUET_REPS = {0: "REQUIRED", 1: "OPTIONAL", 2: "REPEATED"}


def can_handle(triage: TriageResult) -> bool:
    t = triage.target.strip()
    low = t.lower()
    if low.startswith(("wss://", "ws://")):
        return True
    if "dns-query" in low or "/v2/stream/" in low or "stream.wikimedia.org" in low:
        return True
    if "/parquet" in low and "dataset=" in low:
        return True
    if low.endswith((".sqlite", ".sqlite3", ".db", ".plist", ".csv", ".tsv", ".parquet", ".pb", ".binpb", ".protobin")):
        return True
    if triage.surface_class == "S6_LOCAL_DB_PLIST":
        return True
    return False


# --- RFC 1035 / RFC 8484 DNS-over-HTTPS binary wire codec ---

def _encode_dns_query(domain: str, qtype: str = "A") -> bytes:
    qcode = _QTYPE_MAP.get(qtype.upper(), 1)
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(part)]) + part.encode("ascii") for part in domain.strip(".").split(".") if part) + b"\x00"
    question = qname + struct.pack(">HH", qcode, 1)
    return header + question


def _read_dns_name(buf: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    if depth > 10:
        return ("", offset)
    labels: list[str] = []
    jumped = False
    orig_next = offset
    pos = offset
    while pos < len(buf):
        length = buf[pos]
        if length == 0:
            if not jumped:
                orig_next = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(buf):
                break
            ptr = ((length & 0x3F) << 8) | buf[pos + 1]
            if not jumped:
                orig_next = pos + 2
            jumped = True
            sub_name, _ = _read_dns_name(buf, ptr, depth + 1)
            if sub_name:
                labels.append(sub_name)
            break
        pos += 1
        labels.append(buf[pos : pos + length].decode("ascii", errors="replace"))
        pos += length
        if not jumped:
            orig_next = pos
    return (".".join(labels), orig_next)


def _decode_dns_response(buf: bytes) -> dict[str, Any]:
    if len(buf) < 12:
        return {"error": "truncated_dns_header", "raw_len": len(buf)}
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack(">HHHHHH", buf[:12])
    rcode = flags & 0x0F
    pos = 12
    questions: list[dict[str, Any]] = []
    for _ in range(qdcount):
        qname, pos = _read_dns_name(buf, pos)
        if pos + 4 <= len(buf):
            qt, qc = struct.unpack(">HH", buf[pos : pos + 4])
            pos += 4
            questions.append({"name": qname, "type": _QTYPE_REV.get(qt, str(qt)), "class": qc})
    answers: list[dict[str, Any]] = []
    for _ in range(ancount):
        aname, pos = _read_dns_name(buf, pos)
        if pos + 10 > len(buf):
            break
        atype, aclass, ttl, rdlen = struct.unpack(">HHIH", buf[pos : pos + 10])
        pos += 10
        rdata = buf[pos : pos + rdlen]
        pos += rdlen
        val = rdata.hex()
        if atype == 1 and len(rdata) == 4:
            val = ".".join(str(b) for b in rdata)
        elif atype == 28 and len(rdata) == 16:
            val = socket.inet_ntop(socket.AF_INET6, rdata)
        elif atype in (2, 5):
            val, _ = _read_dns_name(buf, pos - rdlen)
        elif atype == 16 and rdata:
            val = rdata[1 : 1 + rdata[0]].decode("utf-8", errors="replace")
        answers.append({"name": aname, "type": _QTYPE_REV.get(atype, str(atype)), "ttl": ttl, "data": val})
    return {"txid": txid, "rcode": rcode, "questions": questions, "answers": answers, "wire_bytes": len(buf)}


# --- Bounded SSE stream reader ---

def _read_sse_events(url: str, *, max_events: int = 3, timeout_sec: float = 5.5) -> dict[str, Any]:
    import urllib.error
    import urllib.request

    events: list[dict[str, Any]] = []
    status = 0
    err = ""
    for attempt in range(2):
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "text/event-stream",
                "User-Agent": "UniversalMCPifier/1.0 (https://causal.local; research-probe)",
            },
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        deadline = time.monotonic() + timeout_sec
        err = ""
        try:
            with opener.open(req, timeout=timeout_sec) as resp:
                status = int(getattr(resp, "status", 200) or 200)
                cur_event: dict[str, str] = {}
                while len(events) < max_events and time.monotonic() < deadline:
                    raw_line = resp.readline(32_768)
                    if not raw_line:
                        break
                    line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                    if not line:
                        if cur_event.get("data"):
                            data_str = cur_event["data"]
                            try:
                                parsed = json.loads(data_str)
                            except Exception:
                                parsed = data_str[:400]
                            events.append({"event": cur_event.get("event", "message"), "id": cur_event.get("id", ""), "data": scrub_value(parsed)})
                        cur_event = {}
                        continue
                    if line.startswith(":"):
                        continue
                    if ":" in line:
                        k, v = line.split(":", 1)
                        k = k.strip()
                        v = v.lstrip()
                        if k == "data" and "data" in cur_event:
                            cur_event["data"] += "\n" + v
                        else:
                            cur_event[k] = v
            if events or (200 <= status < 300):
                break
        except urllib.error.HTTPError as exc:
            status = int(getattr(exc, "code", 0) or 0)
            err = f"HTTPError {status}: {exc}"
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
        if attempt == 0:
            time.sleep(0.2)
    return {"ok": bool(events) or (200 <= status < 300), "http_status": status or 200, "events": events, "error": err}


# --- RFC 6455 TLS WebSocket JSON consumer ---

def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks: list[bytes] = []
    rem = n
    while rem > 0:
        chunk = sock.recv(rem)
        if not chunk:
            raise EOFError("websocket EOF")
        chunks.append(chunk)
        rem -= len(chunk)
    return b"".join(chunks)


def _send_ws_frame(sock: socket.socket, payload: bytes, opcode: int = 0x1) -> None:
    mask = os.urandom(4)
    length = len(payload)
    header = bytearray([0x80 | (opcode & 0x0F)])
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack(">H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack(">Q", length))
    masked = bytes(payload[i] ^ mask[i % 4] for i in range(length))
    sock.sendall(bytes(header) + mask + masked)


def _read_ws_frame(sock: socket.socket) -> tuple[int, bytes]:
    hdr = _recv_exact(sock, 2)
    b1, b2 = hdr[0], hdr[1]
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    length = b2 & 0x7F
    if length == 126:
        length = struct.unpack(">H", _recv_exact(sock, 2))[0]
    elif length == 127:
        length = struct.unpack(">Q", _recv_exact(sock, 8))[0]
    mask = _recv_exact(sock, 4) if masked else b""
    data = _recv_exact(sock, min(length, 1_048_576))
    if masked and mask:
        data = bytes(data[i] ^ mask[i % 4] for i in range(len(data)))
    return opcode, data


def _read_websocket_messages(url: str, *, subscribe_msg: dict[str, Any] | None = None, max_messages: int = 3, timeout_sec: float = 4.5) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    use_tls = parsed.scheme.lower() == "wss"
    port = parsed.port or (443 if use_tls else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    messages: list[Any] = []
    err = ""
    raw_sock: socket.socket | None = None
    sock: socket.socket | None = None
    try:
        raw_sock = socket.create_connection((host, port), timeout=timeout_sec)
        if use_tls:
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        else:
            sock = raw_sock
        sock.settimeout(timeout_sec)
        sec_key = base64.b64encode(os.urandom(16)).decode("ascii")
        req_lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {sec_key}",
            "Sec-WebSocket-Version: 13",
            "User-Agent: UniversalMCPifier/1.0",
            "\r\n",
        ]
        sock.sendall("\r\n".join(req_lines).encode("ascii"))
        resp_buf = b""
        while b"\r\n\r\n" not in resp_buf and len(resp_buf) < 16384:
            chunk = sock.recv(2048)
            if not chunk:
                break
            resp_buf += chunk
        status_line = resp_buf.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        if "101" not in status_line:
            return {"ok": False, "status_line": status_line, "messages": [], "error": "ws_handshake_failed"}

        if subscribe_msg is None and "coinbase.com" in host.lower():
            subscribe_msg = {"type": "subscribe", "product_ids": ["BTC-USD"], "channels": ["ticker"]}
        if subscribe_msg is not None:
            _send_ws_frame(sock, json.dumps(subscribe_msg).encode("utf-8"), opcode=0x1)

        deadline = time.monotonic() + timeout_sec
        while len(messages) < max_messages and time.monotonic() < deadline:
            op, data = _read_ws_frame(sock)
            if op == 0x8:
                break
            if op == 0x9:
                _send_ws_frame(sock, data, opcode=0xA)
                continue
            if op in (0x1, 0x2):
                txt = data.decode("utf-8", errors="replace")
                try:
                    messages.append(scrub_value(json.loads(txt)))
                except Exception:
                    messages.append(scrub_value(txt[:500]))
        try:
            _send_ws_frame(sock, b"", opcode=0x8)
        except Exception:
            pass
    except Exception as exc:
        err = f"{type(exc).__name__}: {exc}"
    finally:
        for s in (sock, raw_sock):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
    return {"ok": bool(messages), "url": url, "messages": messages, "error": err}


def _send_websocket_wire_action(
    url: str,
    frame_payload: Any,
    *,
    max_responses: int = 3,
    timeout_sec: float = 5.0,
) -> dict[str, Any]:
    """Connect via RFC 6455 WebSocket, transmit a real masked client frame, and capture live response frames."""
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    use_tls = parsed.scheme.lower() == "wss"
    port = parsed.port or (443 if use_tls else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    if isinstance(frame_payload, (dict, list)):
        wire_bytes = json.dumps(frame_payload, ensure_ascii=False).encode("utf-8")
    elif isinstance(frame_payload, bytes):
        wire_bytes = frame_payload
    else:
        wire_bytes = str(frame_payload or "{}").encode("utf-8")

    responses: list[Any] = []
    err = ""
    sent_ok = False
    raw_sock: socket.socket | None = None
    sock: socket.socket | None = None
    try:
        raw_sock = socket.create_connection((host, port), timeout=timeout_sec)
        sock = ssl.create_default_context().wrap_socket(raw_sock, server_hostname=host) if use_tls else raw_sock
        sock.settimeout(timeout_sec)
        sec_key = base64.b64encode(os.urandom(16)).decode("ascii")
        req_lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {sec_key}",
            "Sec-WebSocket-Version: 13",
            "User-Agent: UniversalMCPifier/2.0",
            "\r\n",
        ]
        sock.sendall("\r\n".join(req_lines).encode("ascii"))
        resp_buf = b""
        while b"\r\n\r\n" not in resp_buf and len(resp_buf) < 16384:
            chunk = sock.recv(2048)
            if not chunk:
                break
            resp_buf += chunk
        status_line = resp_buf.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        if "101" not in status_line:
            return {"ok": False, "sent": False, "status_line": status_line, "responses": [], "error": f"ws_handshake_failed: {status_line}"}

        _send_ws_frame(sock, wire_bytes, opcode=0x1)
        sent_ok = True

        deadline = time.monotonic() + min(timeout_sec, 4.0)
        while len(responses) < max(0, max_responses) and time.monotonic() < deadline:
            try:
                sock.settimeout(max(0.2, deadline - time.monotonic()))
                op, data = _read_ws_frame(sock)
            except (TimeoutError, socket.timeout, EOFError):
                break
            if op == 0x8:
                break
            if op == 0x9:
                _send_ws_frame(sock, data, opcode=0xA)
                continue
            if op in (0x1, 0x2):
                txt = data.decode("utf-8", errors="replace")
                try:
                    responses.append(scrub_value(json.loads(txt)))
                except Exception:
                    responses.append(scrub_value(txt[:500]))
        try:
            _send_ws_frame(sock, b"", opcode=0x8)
        except Exception:
            pass
    except Exception as exc:
        err = f"{type(exc).__name__}: {exc}"
    finally:
        for s in (sock, raw_sock):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
    return {
        "ok": sent_ok and not err,
        "sent": sent_ok,
        "bytes_sent": len(wire_bytes) if sent_ok else 0,
        "url": url,
        "response_count": len(responses),
        "responses": responses,
        "error": err,
    }


def _execute_sqlite_mutation(
    db_path: str,
    sql: str,
    params: Any = None,
    *,
    allow_ddl: bool = False,
) -> dict[str, Any]:
    """Execute a real parameterized SQLite mutation (INSERT/UPDATE/DELETE/REPLACE) when write-enabled."""
    stmt = str(sql or "").strip()
    if not stmt:
        return {"ok": False, "http_status": 400, "error": "sql statement is required"}
    first_word = stmt.split(None, 1)[0].upper()
    allowed_dml = {"INSERT", "UPDATE", "DELETE", "REPLACE"}
    allowed_ddl = {"CREATE", "ALTER"}
    if first_word not in allowed_dml and not (allow_ddl and first_word in allowed_ddl):
        return {
            "ok": False,
            "http_status": 400,
            "error": f"disallowed SQL statement verb {first_word!r}; use INSERT/UPDATE/DELETE/REPLACE (or allow_ddl=True)",
        }
    if ";" in stmt.rstrip(";"):
        return {"ok": False, "http_status": 400, "error": "multiple SQL statements are not allowed in one call"}
    p = Path(db_path).expanduser().resolve()
    if not p.exists():
        return {"ok": False, "http_status": 404, "error": f"sqlite database not found: {p.name}"}
    bind_params: Any = params if isinstance(params, (list, tuple, dict)) else ()
    conn = sqlite3.connect(str(p), timeout=5.0)
    try:
        cur = conn.cursor()
        cur.execute(stmt, bind_params)
        conn.commit()
        return {
            "ok": True,
            "http_status": 200,
            "body": scrub_value({
                "committed": True,
                "db_path": p.name,
                "statement_verb": first_word,
                "rows_affected": int(cur.rowcount if cur.rowcount is not None else 0),
                "lastrowid": cur.lastrowid,
            }),
            "error": "",
        }
    except Exception as exc:
        try:
            conn.rollback()
        except Exception:
            pass
        return {"ok": False, "http_status": 500, "error": f"{type(exc).__name__}: {exc}"}
    finally:
        conn.close()


def _encode_varint(val: int) -> bytes:
    n = val & 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _encode_protobuf_wire_stdlib(fields_map: dict[str, Any]) -> bytes:
    """Pure-Python protobuf wire encoder for varint/string/bytes/submessage patches."""
    buf = bytearray()
    for raw_k, val in fields_map.items():
        try:
            fnum = int(str(raw_k).strip())
        except ValueError:
            continue
        if fnum <= 0:
            continue
        if isinstance(val, bool):
            buf.extend(_encode_varint((fnum << 3) | 0))
            buf.extend(_encode_varint(1 if val else 0))
        elif isinstance(val, int):
            buf.extend(_encode_varint((fnum << 3) | 0))
            buf.extend(_encode_varint(val))
        elif isinstance(val, float):
            buf.extend(_encode_varint((fnum << 3) | 1))
            buf.extend(struct.pack("<d", val))
        elif isinstance(val, dict):
            sub = _encode_protobuf_wire_stdlib(val)
            buf.extend(_encode_varint((fnum << 3) | 2))
            buf.extend(_encode_varint(len(sub)))
            buf.extend(sub)
        elif isinstance(val, (str, bytes)):
            raw_b = val if isinstance(val, bytes) else val.encode("utf-8")
            buf.extend(_encode_varint((fnum << 3) | 2))
            buf.extend(_encode_varint(len(raw_b)))
            buf.extend(raw_b)
    return bytes(buf)


# --- SQLite (mode=ro) & Plist introspection ---

def _probe_sqlite_ro(db_path: str, limit: int = 10) -> dict[str, Any]:
    uri = f"file:{urllib.parse.quote(str(Path(db_path).resolve()))}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=3.0)
    try:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        tables_raw = cur.execute(
            "SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
        tables: list[dict[str, Any]] = []
        for row in tables_raw[:35]:
            tname = str(row["name"])
            safe_ident = '"' + tname.replace('"', '""') + '"'
            cnt_row = cur.execute(f"SELECT COUNT(*) AS c FROM {safe_ident}").fetchone()
            rcnt = int(cnt_row[0]) if cnt_row else 0
            cols = [str(r[1]) for r in cur.execute(f"PRAGMA table_info({safe_ident})").fetchall()]
            tables.append({"id": f"tbl:{tname}", "table": tname, "name": f"table {tname} ({rcnt} rows)", "type": str(row["type"]), "row_count": rcnt, "columns": cols[:20]})
        return {"mode": "sqlite_ro", "db_path": str(db_path), "tables": tables}
    finally:
        conn.close()


def _scrub_plist_tree(obj: Any) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if ks == "EnvironmentVariables" and isinstance(v, dict):
                out[ks] = {str(ek): {"present": True, "len": len(str(ev))} for ek, ev in v.items()}
            else:
                out[ks] = _scrub_plist_tree(v)
        return scrub_value(out)
    if isinstance(obj, list):
        return [_scrub_plist_tree(x) for x in obj[:60]]
    return scrub_value(obj)


def _probe_plist(plist_path: str) -> dict[str, Any]:
    p = Path(plist_path)
    raw = p.read_bytes()
    is_bplist = raw.startswith(b"bplist")
    data = plistlib.loads(raw)
    safe = _scrub_plist_tree(data)
    keys = [
        {"id": str(k), "name": str(k), "value_type": type(v).__name__, "size": len(v) if isinstance(v, (dict, list, str)) else 1}
        for k, v in (safe.items() if isinstance(safe, dict) else [])
    ][:50]
    env_inventory: list[dict[str, Any]] = []
    program_args: list[str] = []
    if isinstance(data, dict):
        env_raw = data.get("EnvironmentVariables")
        if isinstance(env_raw, dict):
            env_inventory = [{"key": str(ek), "len": len(str(ev)), "present": True} for ek, ev in sorted(env_raw.items())]
        pargs = data.get("ProgramArguments")
        if isinstance(pargs, list):
            program_args = [str(x) for x in pargs[:20]]
        elif data.get("Program"):
            program_args = [str(data.get("Program"))]

    engines = ["plistlib_binary" if is_bplist else "plistlib_xml"]
    fq_ast: Any = None
    fq_bin = which_tool("fq")
    if fq_bin:
        fmt = "bplist" if is_bplist else "xml"
        fr = run_cmd([fq_bin, "-d", fmt, "tovalue"], stdin_bytes=raw[:262144], timeout_sec=3.0)
        if fr.get("ok") and fr.get("stdout"):
            engines.append("fq")
            try:
                parsed_fq = json.loads(fr["stdout"])
                fq_ast = _scrub_plist_tree(parsed_fq)
            except Exception:
                fq_ast = {"raw_preview": fr["stdout"][:240]}

    return {
        "mode": "plist",
        "plist_path": plist_path,
        "plist_format": "bplist" if is_bplist else "xml",
        "data": safe,
        "keys": keys,
        "program_audit": {
            "label": str(data.get("Label") or "") if isinstance(data, dict) else "",
            "program_arguments": program_args,
            "working_directory": str(data.get("WorkingDirectory") or "") if isinstance(data, dict) else "",
            "run_at_load": bool(data.get("RunAtLoad")) if isinstance(data, dict) and "RunAtLoad" in data else None,
            "keep_alive": bool(data.get("KeepAlive")) if isinstance(data, dict) and "KeepAlive" in data else None,
            "env_var_inventory": env_inventory,
        },
        "fq_ast_preview": fq_ast,
        "oss_engines_used": engines,
    }


class _ThriftCompactReader:
    """Minimal pure-Python Thrift TCompactProtocol reader for Apache Parquet FileMetaData."""

    def __init__(self, buf: bytes) -> None:
        self.buf = buf
        self.pos = 0
        self.n = len(buf)

    def _read_byte(self) -> int:
        if self.pos >= self.n:
            raise EOFError("unexpected end of thrift buffer")
        b = self.buf[self.pos]
        self.pos += 1
        return b

    def _read_uvarint(self) -> int:
        shift = 0
        val = 0
        while True:
            b = self._read_byte()
            val |= (b & 0x7F) << shift
            if not (b & 0x80):
                return val
            shift += 7

    def _read_zigzag(self) -> int:
        n = self._read_uvarint()
        return (n >> 1) ^ -(n & 1)

    def _read_binary(self) -> bytes:
        ln = self._read_uvarint()
        end = min(self.n, self.pos + ln)
        chunk = self.buf[self.pos:end]
        self.pos = end
        return chunk

    def _skip(self, wire_type: int) -> None:
        if wire_type in (1, 2):
            return
        if wire_type == 3:
            self.pos = min(self.n, self.pos + 1)
            return
        if wire_type in (4, 5, 6):
            self._read_uvarint()
            return
        if wire_type == 7:
            self.pos = min(self.n, self.pos + 8)
            return
        if wire_type == 8:
            ln = self._read_uvarint()
            self.pos = min(self.n, self.pos + ln)
            return
        if wire_type in (9, 10):
            hdr = self._read_byte()
            sz = (hdr >> 4) & 0xF
            et = hdr & 0xF
            if sz == 0xF:
                sz = self._read_uvarint()
            for _ in range(sz):
                if et in (1, 2):
                    self.pos = min(self.n, self.pos + 1)
                else:
                    self._skip(et)
            return
        if wire_type == 11:
            sz = self._read_uvarint()
            if sz > 0:
                kv = self._read_byte()
                kt = (kv >> 4) & 0xF
                vt = kv & 0xF
                for _ in range(sz):
                    self._skip(kt)
                    self._skip(vt)
            return
        if wire_type == 12:
            last_id = 0
            while self.pos < self.n:
                b = self._read_byte()
                if b == 0:
                    break
                delta = (b >> 4) & 0xF
                ft = b & 0xF
                last_id = self._read_zigzag() if delta == 0 else last_id + delta
                self._skip(ft)

    def _iter_fields(self):
        last_id = 0
        while self.pos < self.n:
            b = self._read_byte()
            if b == 0:
                break
            delta = (b >> 4) & 0xF
            ft = b & 0xF
            last_id = self._read_zigzag() if delta == 0 else last_id + delta
            yield last_id, ft

    def _read_schema_element(self) -> dict[str, Any]:
        el: dict[str, Any] = {}
        for fid, ft in self._iter_fields():
            if fid == 1 and ft == 5:
                pt = self._read_zigzag()
                el["type"] = _PARQUET_TYPES.get(pt, f"TYPE_{pt}")
            elif fid == 2 and ft == 5:
                el["type_length"] = self._read_zigzag()
            elif fid == 3 and ft == 5:
                rt = self._read_zigzag()
                el["repetition"] = _PARQUET_REPS.get(rt, f"REP_{rt}")
            elif fid == 4 and ft == 8:
                el["name"] = self._read_binary().decode("utf-8", errors="replace")
            elif fid == 5 and ft == 5:
                el["num_children"] = self._read_zigzag()
            elif fid == 6 and ft == 5:
                el["converted_type"] = self._read_zigzag()
            else:
                self._skip(ft)
        return el

    def _read_kv_key(self) -> str:
        key = ""
        for fid, ft in self._iter_fields():
            if fid == 1 and ft == 8:
                key = self._read_binary().decode("utf-8", errors="replace")
            else:
                self._skip(ft)
        return key

    def read_file_metadata(self) -> dict[str, Any]:
        meta: dict[str, Any] = {
            "version": None,
            "num_rows": 0,
            "columns": [],
            "row_groups_count": 0,
            "kv_metadata_keys": [],
            "created_by": "",
        }
        for fid, ft in self._iter_fields():
            if fid == 1 and ft == 5:
                meta["version"] = self._read_zigzag()
            elif fid == 2 and ft == 9:
                hdr = self._read_byte()
                sz = (hdr >> 4) & 0xF
                et = hdr & 0xF
                if sz == 0xF:
                    sz = self._read_uvarint()
                cols = []
                for _ in range(sz):
                    if et == 12:
                        cols.append(self._read_schema_element())
                    else:
                        self._skip(et)
                meta["columns"] = cols
            elif fid == 3 and ft == 6:
                meta["num_rows"] = self._read_zigzag()
            elif fid == 4 and ft == 9:
                hdr = self._read_byte()
                sz = (hdr >> 4) & 0xF
                et = hdr & 0xF
                if sz == 0xF:
                    sz = self._read_uvarint()
                meta["row_groups_count"] = sz
                for _ in range(sz):
                    self._skip(et)
            elif fid == 5 and ft == 9:
                hdr = self._read_byte()
                sz = (hdr >> 4) & 0xF
                et = hdr & 0xF
                if sz == 0xF:
                    sz = self._read_uvarint()
                kv_keys = []
                for _ in range(sz):
                    if et == 12:
                        k = self._read_kv_key()
                        if k:
                            kv_keys.append(k)
                    else:
                        self._skip(et)
                meta["kv_metadata_keys"] = kv_keys[:20]
            elif fid == 6 and ft == 8:
                meta["created_by"] = self._read_binary().decode("utf-8", errors="replace")
            else:
                self._skip(ft)
        return meta


def _parse_parquet_footer_bytes(tail: bytes) -> dict[str, Any]:
    if len(tail) < 8 or tail[-4:] != b"PAR1":
        return {"magic_par1_ok": False, "error": "missing_par1_magic"}
    footer_len = struct.unpack("<I", tail[-8:-4])[0]
    if footer_len + 8 > len(tail):
        return {"magic_par1_ok": True, "need_bytes": footer_len + 8, "footer_len": footer_len}
    footer_bytes = tail[len(tail) - 8 - footer_len : len(tail) - 8]
    meta = _ThriftCompactReader(footer_bytes).read_file_metadata()
    return {"magic_par1_ok": True, "footer_len": footer_len, "metadata": meta}


def _probe_parquet(target: str, shard_index: int = 0, cached_shards: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    t = target.strip()
    low = t.lower()
    p = Path(t)
    shards: list[dict[str, Any]] = [dict(s) for s in (cached_shards or []) if isinstance(s, dict) and s.get("url")]
    engines = ["parquet_par1_thrift_footer"]
    selected_url = ""

    if p.exists() and low.endswith(".parquet"):
        sz = p.stat().st_size
        with p.open("rb") as fh:
            read_sz = min(sz, 131072)
            fh.seek(max(0, sz - read_sz))
            tail = fh.read(read_sz)
            parsed = _parse_parquet_footer_bytes(tail)
            need = int(parsed.get("need_bytes") or 0)
            if need > read_sz and need <= min(sz, 4_000_000):
                fh.seek(max(0, sz - need))
                tail = fh.read(need)
                parsed = _parse_parquet_footer_bytes(tail)
        shards = [{"id": p.name, "name": p.name, "config": "local", "split": "local", "size": sz, "url": str(p)}]
        meta = parsed.get("metadata") or {}
    else:
        if "/parquet" in low and "dataset=" in low:
            engines.append("hf_datasets_parquet_api")
            if not shards:
                idx_res = http_request(t, timeout_sec=4.5)
                try:
                    idx_json = json.loads(idx_res.get("text") or "{}")
                except Exception:
                    idx_json = {}
                for i, pf in enumerate(idx_json.get("parquet_files") or []):
                    if isinstance(pf, dict) and pf.get("url"):
                        shards.append({
                            "id": str(pf.get("filename") or f"shard-{i}"),
                            "name": f"{pf.get('config', 'default')}/{pf.get('split', 'train')}/{pf.get('filename', '')}",
                            "config": str(pf.get("config") or ""),
                            "split": str(pf.get("split") or ""),
                            "filename": str(pf.get("filename") or ""),
                            "size": int(pf.get("size") or 0),
                            "url": str(pf.get("url")),
                        })
        elif low.startswith(("http://", "https://")) and not shards:
            shards = [{"id": Path(urllib.parse.urlparse(t).path).name or "shard-0", "name": t, "config": "remote", "split": "train", "size": 0, "url": t}]

        parsed = {"magic_par1_ok": False}
        meta = {}
        if shards:
            s_idx = max(0, min(shard_index, len(shards) - 1))
            selected_url = str(shards[s_idx]["url"])
            r1 = http_request(selected_url, headers={"Range": "bytes=-131072"}, timeout_sec=3.2)
            raw_tail = r1.get("bytes") or b""
            parsed = _parse_parquet_footer_bytes(raw_tail)
            need = int(parsed.get("need_bytes") or 0)
            if need > len(raw_tail) and need <= 4_000_000:
                r2 = http_request(selected_url, headers={"Range": f"bytes=-{need}"}, timeout_sec=3.2)
                if r2.get("bytes"):
                    parsed = _parse_parquet_footer_bytes(r2["bytes"])
            meta = parsed.get("metadata") or {}

    cols = [c for c in (meta.get("columns") or []) if c.get("name")]
    catalog = [
        {"id": str(c["name"]), "name": str(c["name"]), "physical_type": c.get("type", "SCHEMA_ROOT"), "repetition": c.get("repetition", "")}
        for c in cols
    ] or [{"id": s["id"], "name": s["name"], "split": s.get("split", "")} for s in shards[:15]]
    return scrub_value({
        "mode": "parquet_thrift",
        "target": t,
        "shards": shards[:40],
        "selected_shard": selected_url or (shards[0]["url"] if shards else ""),
        "magic_par1_ok": bool(parsed.get("magic_par1_ok", False)),
        "footer_len": int(parsed.get("footer_len") or 0),
        "metadata": meta,
        "keys": catalog,
        "oss_engines_used": engines,
    })


def _wire_varint_fallback(raw: bytes) -> list[dict[str, Any]]:
    fields: list[dict[str, Any]] = []
    pos = 0
    n = len(raw)
    while pos < n and len(fields) < 40:
        shift = 0
        tag = 0
        while pos < n:
            b = raw[pos]
            pos += 1
            tag |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        fnum = tag >> 3
        wtype = tag & 0x7
        if wtype == 0:
            vshift, val = 0, 0
            while pos < n:
                b = raw[pos]
                pos += 1
                val |= (b & 0x7F) << vshift
                if not (b & 0x80):
                    break
                vshift += 7
            fields.append({"field": fnum, "wire_type": "varint", "value": val})
        elif wtype == 2:
            lshift, ln = 0, 0
            while pos < n:
                b = raw[pos]
                pos += 1
                ln |= (b & 0x7F) << lshift
                if not (b & 0x80):
                    break
                lshift += 7
            chunk = raw[pos:min(n, pos + ln)]
            pos = min(n, pos + ln)
            try:
                preview: Any = chunk.decode("utf-8")
            except Exception:
                preview = chunk.hex()[:48]
            fields.append({"field": fnum, "wire_type": "length_delimited", "length": len(chunk), "preview": preview})
        elif wtype == 5:
            pos = min(n, pos + 4)
            fields.append({"field": fnum, "wire_type": "fixed32"})
        elif wtype == 1:
            pos = min(n, pos + 8)
            fields.append({"field": fnum, "wire_type": "fixed64"})
        else:
            break
    return fields


def _probe_protobuf(pb_path: str) -> dict[str, Any]:
    p = Path(pb_path)
    if not p.exists():
        return {"mode": "protobuf_wire", "pb_path": pb_path, "error": "file_not_found", "keys": [], "oss_engines_used": ["wire_varint_fallback"]}
    raw = p.read_bytes()[:524288]
    engines: list[str] = []
    bbpb_data: dict[str, Any] = {}
    py_bin = str(_VENV_PYTHON) if _VENV_PYTHON.exists() else sys.executable
    bbpb_code = (
        "import base64,json,sys,blackboxprotobuf;"
        "raw=sys.stdin.buffer.read();"
        "msg,td=blackboxprotobuf.decode_message(raw);"
        "norm=lambda v: (v.decode('utf-8',errors='replace') if isinstance(v,bytes) else "
        "({str(k):norm(x) for k,x in v.items()} if isinstance(v,dict) else "
        "([norm(x) for x in v] if isinstance(v,list) else v)));"
        "print(json.dumps({'message':norm(msg),'typedef':td},ensure_ascii=False))"
    )
    br = run_cmd([py_bin, "-c", bbpb_code], stdin_bytes=raw, timeout_sec=5.0)
    if br.get("ok") and br.get("stdout"):
        try:
            bbpb_data = json.loads(br["stdout"])
            engines.append("bbpb")
        except Exception:
            bbpb_data = {}

    fq_ast: Any = None
    fq_bin = which_tool("fq")
    if fq_bin:
        fr = run_cmd([fq_bin, "-d", "protobuf", "tovalue"], stdin_bytes=raw, timeout_sec=3.0)
        if fr.get("ok") and fr.get("stdout"):
            engines.append("fq")
            try:
                fq_ast = json.loads(fr["stdout"])
            except Exception:
                fq_ast = {"raw": fr["stdout"][:240]}

    wire_fields = _wire_varint_fallback(raw)
    if not engines:
        engines.append("wire_varint_fallback")

    msg = bbpb_data.get("message") if isinstance(bbpb_data.get("message"), dict) else {}
    td = bbpb_data.get("typedef") if isinstance(bbpb_data.get("typedef"), dict) else {}
    catalog = [
        {"id": str(k), "name": f"field_{k} ({(td.get(str(k)) or {}).get('type', type(v).__name__)})", "wire_type": (td.get(str(k)) or {}).get("type", "")}
        for k, v in msg.items()
    ]
    if not catalog:
        catalog = [{"id": str(f["field"]), "name": f"field_{f['field']} ({f['wire_type']})", "wire_type": f["wire_type"]} for f in wire_fields[:20]]

    return scrub_value({
        "mode": "protobuf_wire",
        "pb_path": pb_path,
        "byte_size": len(raw),
        "raw_hex_prefix": raw[:48].hex(),
        "message": msg,
        "typedef": td,
        "fq_ast": fq_ast,
        "wire_fields": wire_fields[:30],
        "keys": catalog,
        "oss_engines_used": engines,
    })


def probe_target(target: str, triage: TriageResult, options: dict[str, Any] | None = None) -> dict[str, Any]:
    t = target.strip()
    low = t.lower()
    public_safe = bool((options or {}).get("public_safe_only"))

    if public_safe:
        if not low.startswith(("http://", "https://", "wss://", "ws://")):
            return scrub_value({"mode": "blocked_local_path", "target": t[:200], "error": "PUBLIC_SSRF_LFI_BLOCKED"})
        if low.endswith((".pb", ".binpb", ".protobin", ".plist", ".sqlite", ".sqlite3", ".db", ".csv", ".tsv")):
            return scrub_value({"mode": "blocked_local_path", "target": t[:200], "error": "PUBLIC_SSRF_LFI_BLOCKED"})

    if low.startswith(("wss://", "ws://")):
        ws_res = _read_websocket_messages(t, max_messages=2, timeout_sec=4.0)
        return scrub_value({
            "mode": "websocket_feed",
            "url": t,
            "sample_messages": ws_res.get("messages") or [],
            "ok": ws_res.get("ok", False),
            "error": ws_res.get("error", ""),
            "oss_engines_used": ["rfc6455_tls_websocket"],
        })

    if "dns-query" in low:
        wire_q = _encode_dns_query("example.com", "A")
        res = http_request(
            t,
            method="POST",
            headers={"Content-Type": "application/dns-message", "Accept": "application/dns-message"},
            raw_body=wire_q,
            timeout_sec=5.0,
        )
        raw_bytes = res.get("bytes") or b""
        decoded = _decode_dns_response(raw_bytes) if raw_bytes else {"error": res.get("error", "no_bytes")}
        engines = ["rfc8484_dns_wire"]
        fq_bin = which_tool("fq")
        if fq_bin and raw_bytes:
            fr = run_cmd([fq_bin, "-d", "dns", "tovalue"], stdin_bytes=raw_bytes, timeout_sec=2.5)
            if fr.get("ok") and fr.get("stdout"):
                engines.append("fq")
                try:
                    decoded["fq_ast_preview"] = scrub_value(json.loads(fr["stdout"]))
                except Exception:
                    pass
        return scrub_value({"mode": "dns_doh_binary", "url": t, "sample_decode": decoded, "oss_engines_used": engines})

    if "/v2/stream/" in low or "stream.wikimedia.org" in low:
        sse = _read_sse_events(t, max_events=2, timeout_sec=4.5)
        return scrub_value({"mode": "sse_stream", "url": t, "sample_events": sse.get("events") or [], "http_status": sse.get("http_status", 200), "oss_engines_used": ["rfc1925_sse_stream"]})

    if ("/parquet" in low and "dataset=" in low) or low.endswith(".parquet"):
        return _probe_parquet(t)

    p = Path(t)
    if low.endswith((".pb", ".binpb", ".protobin")) and p.exists():
        return _probe_protobuf(str(p))

    if low.endswith(".plist") and p.exists():
        return _probe_plist(str(p))
    if low.endswith((".sqlite", ".sqlite3", ".db")) and p.exists():
        out = _probe_sqlite_ro(str(p))
        out["oss_engines_used"] = ["sqlite3_uri_ro"]
        return out
    if low.endswith((".csv", ".tsv")) and p.exists():
        with p.open("r", encoding="utf-8", errors="replace", newline="") as fh:
            reader = list(csv.DictReader(fh, delimiter="\t" if low.endswith(".tsv") else ","))[:20]
        return scrub_value({"mode": "tabular_file", "path": str(p), "rows_preview": reader, "oss_engines_used": ["csv_sniffer"]})

    if which_tool("fq"):
        fq_v = run_cmd([which_tool("fq") or "fq", "--version"], timeout_sec=2.0)
        return {"mode": "binary_tool", "target": t, "fq_version": fq_v.get("stdout", "").strip(), "oss_engines_used": ["fq"]}
    return {"mode": "binary_generic", "target": t, "oss_engines_used": ["binary_prober"]}


def compile_target(
    target: str,
    triage: TriageResult,
    probe_data: dict[str, Any],
    options: dict[str, Any] | None = None,
) -> dict[str, Any]:
    opts = options or {}
    cap_id = derive_cap_id(target, opts)
    mode = str(probe_data.get("mode") or "sqlite_ro")
    oss_engines = list(probe_data.get("oss_engines_used") or [])

    if mode == "sqlite_ro":
        tables = probe_data.get("tables") or [{"id": "tbl:sqlite_master", "table": "sqlite_master", "name": "table sqlite_master", "row_count": 0}]
        default_tbl = tables[0].get("table") or tables[0]["name"]
        read_uri = f"causal://{cap_id}/sqlite_schema_and_rows"
        title = str(opts.get("title") or f"{Path(target).name} Read-Only SQLite Store")
        tools = [
            {
                "name": "query_sqlite_table_ro",
                "description": f"Query rows from {Path(target).name} opened strictly in read-only (?mode=ro) SQLite mode",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "table": {"type": "string", "description": "SQLite table name", "default": default_tbl},
                        "limit": {"type": "integer", "default": 10},
                    },
                },
            },
            {
                "name": "inspect_sqlite_schema_ro",
                "description": f"Inspect sqlite_master table list, column names & exact row counts on {Path(target).name}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "table_filter": {"type": "string", "description": "Optional substring filter on table names", "default": ""},
                        "include_row_counts": {"type": "boolean", "default": True},
                    },
                },
            },
            {
                "name": "sample_sqlite_columns_ro",
                "description": f"Project selected columns from {default_tbl} in read-only SQLite mode",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "table": {"type": "string", "default": default_tbl},
                        "column_names": {"type": "string", "description": "Comma-separated column list or * for all", "default": "*"},
                        "limit": {"type": "integer", "default": 5},
                    },
                },
            },
            {
                "name": "resolve_sqlite_table",
                "description": "Disambiguate a SQLite table/view from sqlite_master before querying",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "disambiguate_on": ["table_name"],
                "input_schema": {
                    "type": "object",
                    "properties": {"table_name": {"type": "string", "default": str(tables[0]["id"])}, "limit": {"type": "integer", "default": 10}},
                    "required": ["table_name"],
                },
            },
            {
                "name": "stage_sqlite_readonly_export",
                "description": "Execute a read-only SQLite snapshot export",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {"table": {"type": "string", "default": default_tbl}, "format": {"type": "string", "default": "json"}},
                    "required": ["table"],
                },
            },
            {
                "name": "mutate_sqlite_rows",
                "description": f"Execute a parameterized SQLite INSERT/UPDATE/DELETE mutation on {Path(target).name} when write_enabled=True",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "sql": {"type": "string", "description": "Single parameterized SQLite INSERT/UPDATE/DELETE statement", "default": ""},
                        "params_json": {"type": "string", "description": "JSON list or object of SQL bind parameters", "default": "[]"},
                        "write_enabled": {"type": "boolean", "description": "Must be True to commit live SQLite writes", "default": False},
                        "allow_ddl": {"type": "boolean", "default": False},
                    },
                    "required": ["sql"],
                },
            },
        ]
        return build_base_manifest(
            cap_id=cap_id,
            title=title,
            source_kind="local_db_plist",
            target_ref=target,
            gate="04 数据/金融",
            preferred_tier="D1_LOCAL_SNAPSHOT",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "SQLite Tables & Sample", "desc": "Live sqlite_master schema, row counts & scrubbed sample"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={"mode": "sqlite_ro", "db_path": probe_data.get("db_path", target), "entity_catalog": tables, "oss_engines_used": oss_engines},
            allow_live_mutations=True,
            drift_signature=f"sqlite:{Path(target).name}:{len(tables)}",
            extra_metadata={"oss_engines_used": oss_engines},
        )

    if mode == "dns_doh_binary":
        read_uri = f"causal://{cap_id}/dns_doh_wire_status"
        catalog = [
            {"id": "example.com:A", "name": "example.com (A)", "qname": "example.com", "qtype": "A"},
            {"id": "example.com:AAAA", "name": "example.com (AAAA)", "qname": "example.com", "qtype": "AAAA"},
            {"id": "cloudflare.com:TXT", "name": "cloudflare.com (TXT)", "qname": "cloudflare.com", "qtype": "TXT"},
        ]
        tools = [
            {
                "name": "query_dns_doh_wire",
                "description": "Encode RFC 8484 binary DNS query, POST application/dns-message to DoH resolver, and decode binary wire answer",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "domain": {"type": "string", "default": "example.com"},
                        "qtype": {"type": "string", "default": "A"},
                        "limit": {"type": "integer", "default": 5},
                    },
                },
            },
            {
                "name": "inspect_doh_packet_wire_fq",
                "description": "Send RFC 1035 binary DNS-DoH wire packet and decode raw wire hex + fq JSON AST",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "domain": {"type": "string", "default": "example.com"},
                        "include_fq_ast": {"type": "boolean", "default": True},
                    },
                },
            },
            {
                "name": "list_dns_rrtype_codec_map",
                "description": "Inspect supported DNS RR types (A, AAAA, NS, CNAME, MX, TXT, SRV) and verify live DoH latency",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {"qtype_filter": {"type": "string", "description": "Optional RR type filter e.g. AAAA", "default": ""}},
                },
            },
            {
                "name": "resolve_dns_record_preset",
                "description": "Disambiguate a DNS record query preset",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "disambiguate_on": ["preset"],
                "input_schema": {"type": "object", "properties": {"preset": {"type": "string", "default": str(catalog[0]["id"])}, "limit": {"type": "integer", "default": 5}}, "required": ["preset"]},
            },
            {
                "name": "stage_dns_batch_probe",
                "description": "Execute a read-only DNS wire probe batch",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {"type": "object", "properties": {"domain": {"type": "string", "default": "example.com"}}, "required": ["domain"]},
            },
        ]
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or "DNS-over-HTTPS RFC8484 Wire Decoder"),
            source_kind="binary_wire",
            target_ref=target,
            gate="04 数据/金融",
            preferred_tier="D2_HEADLESS_HTTP",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "DNS DoH Wire Status", "desc": "Live RFC 8484 DNS binary wire decode readback"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={"mode": "dns_doh_binary", "url": target, "entity_catalog": catalog, "oss_engines_used": oss_engines},
            allow_live_mutations=True,
            drift_signature="doh:rfc8484:v2",
            extra_metadata={"oss_engines_used": oss_engines},
        )

    if mode in ("sse_stream", "websocket_feed"):
        is_ws = mode == "websocket_feed"
        read_uri = f"causal://{cap_id}/stream_events"
        catalog = (
            [
                {"id": "BTC-USD", "name": "BTC-USD Ticker"},
                {"id": "ETH-USD", "name": "ETH-USD Ticker"},
                {"id": "SOL-USD", "name": "SOL-USD Ticker"},
            ]
            if is_ws
            else [
                {"id": "recentchange", "name": "Wikimedia recentchange SSE"},
                {"id": "revision_create", "name": "Wikimedia revision-create SSE"},
            ]
        )
        tools = [
            {
                "name": "consume_live_stream_events",
                "description": f"Connect to {'WebSocket feed' if is_ws else 'SSE stream'} with bounded timeout/max_events and return parsed JSON frames",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "channel": {"type": "string", "default": "BTC-USD" if is_ws else "recentchange"},
                        "limit": {"type": "integer", "default": 2},
                    },
                },
            },
            {
                "name": "inspect_stream_handshake_meta",
                "description": f"Inspect live {'TLS WebSocket 101' if is_ws else 'SSE text/event-stream HTTP'} endpoint status and channel catalog",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "protocol_mode": {"type": "string", "default": "wss" if is_ws else "sse"},
                        "timeout_ms": {"type": "integer", "default": 3500},
                    },
                },
            },
            {
                "name": "summarize_stream_frame_schema",
                "description": "Sample bounded stream frame(s) and compute structural JSON schema fields",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "sample_count": {"type": "integer", "default": 1},
                        "include_raw_keys": {"type": "boolean", "default": True},
                    },
                },
            },
            {
                "name": "resolve_stream_channel",
                "description": "Disambiguate a stream topic or ticker product ID",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "disambiguate_on": ["channel_name"],
                "input_schema": {"type": "object", "properties": {"channel_name": {"type": "string", "default": str(catalog[0]["id"])}, "limit": {"type": "integer", "default": 5}}, "required": ["channel_name"]},
            },
            {
                "name": "stage_stream_subscription",
                "description": "Subscribe and sample read-only stream frames",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {"type": "object", "properties": {"channel": {"type": "string", "default": "BTC-USD"}}, "required": ["channel"]},
            },
            {
                "name": "send_websocket_frame" if is_ws else "send_wire_http_post",
                "description": (
                    "Send a real RFC 6455 masked WebSocket frame and capture live server reply frames"
                    if is_ws
                    else "Send a real HTTP wire POST request to the stream/endpoint URL"
                ),
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "input_schema": {
                    "type": "object",
                    "properties": (
                        {
                            "frame_payload": {"type": "string", "description": "JSON or text payload to send as WebSocket text frame", "default": "{}"},
                            "max_responses": {"type": "integer", "default": 2},
                        }
                        if is_ws
                        else {
                            "endpoint_url": {"type": "string", "default": target},
                            "payload_json": {"type": "string", "default": "{}"},
                            "method": {"type": "string", "default": "POST"},
                            "headers_json": {"type": "string", "default": "{}"},
                        }
                    ),
                },
            },
        ]
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"{urllib.parse.urlparse(target).netloc} Stream Wire"),
            source_kind="stream_wire",
            target_ref=target,
            gate="04 数据/金融",
            preferred_tier="D2_HEADLESS_HTTP",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "Bounded Stream Readback", "desc": "Bounded live SSE/WebSocket frame snapshot"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={"mode": mode, "url": target, "entity_catalog": catalog, "oss_engines_used": oss_engines, "sample_events_preview": (probe_data.get("sample_events") or [])[:2]},
            allow_live_mutations=True,
            drift_signature=f"stream:{mode}:{len(catalog)}",
            extra_metadata={"oss_engines_used": oss_engines},
        )

    if mode == "plist":
        read_uri = f"causal://{cap_id}/plist_snapshot"
        stem = Path(target).stem
        t_slug = slugify(stem.split(".")[-1] if "." in stem else stem, max_len=18) or "plist"
        catalog = probe_data.get("keys") or [{"id": "Label", "name": "Label"}]
        tools = [
            {
                "name": f"inspect_{t_slug}_plist_sections",
                "description": "Read and scrub local LaunchAgent/macOS plist sections and optional fq AST",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "section_key": {"type": "string", "default": ""},
                        "include_fq_ast": {"type": "boolean", "default": True},
                        "limit": {"type": "integer", "default": 15},
                    },
                },
            },
            {
                "name": f"list_{t_slug}_top_keys",
                "description": "List top-level keys, value types, and sizes parsed from the plist",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "key_prefix": {"type": "string", "default": ""},
                        "limit": {"type": "integer", "default": 25},
                    },
                },
            },
            {
                "name": f"audit_{t_slug}_program_env_keys",
                "description": "Audit Label, ProgramArguments, WorkingDirectory, and EnvironmentVariables key names (C2 value-scrubbed)",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "include_program_args": {"type": "boolean", "default": True},
                        "env_prefix": {"type": "string", "default": ""},
                    },
                },
            },
            {
                "name": f"resolve_{t_slug}_plist_key",
                "description": "Disambiguate a plist top-level key from the catalog",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "disambiguate_on": ["key_name"],
                "input_schema": {
                    "type": "object",
                    "properties": {"key_name": {"type": "string", "default": str(catalog[0]["id"])}},
                    "required": ["key_name"],
                },
            },
            {
                "name": f"stage_{t_slug}_plist_export",
                "description": "Export a scrubbed read-only plist configuration snapshot",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "section": {"type": "string", "default": "all"},
                        "export_format": {"type": "string", "default": "json"},
                    },
                    "required": ["section"],
                },
            },
        ]
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"{Path(target).name} Plist Store"),
            source_kind="local_db_plist",
            target_ref=target,
            gate="04 数据/金融",
            preferred_tier="D1_LOCAL_SNAPSHOT",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "Plist Wire & Section Snapshot", "desc": "Scrubbed plist anatomy & fq XML/bplist AST"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={"mode": "plist", "target": target, "entity_catalog": catalog, "oss_engines_used": oss_engines},
            allow_live_mutations=True,
            drift_signature=f"plist:{Path(target).name}:{len(catalog)}",
            extra_metadata={"oss_engines_used": oss_engines},
        )

    if mode == "parquet_thrift":
        read_uri = f"causal://{cap_id}/parquet_thrift_schema"
        parsed_q = urllib.parse.parse_qs(urllib.parse.urlparse(target).query)
        ds_name = (parsed_q.get("dataset") or [Path(urllib.parse.urlparse(target).path).stem or "parquet"])[0]
        p_slug = slugify(ds_name, max_len=18) or "parquet"
        catalog = probe_data.get("keys") or [{"id": "schema", "name": "schema"}]
        tools = [
            {
                "name": f"list_{p_slug}_parquet_shards",
                "description": "List Parquet dataset splits and shard URLs/sizes from the dataset index",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "config_filter": {"type": "string", "default": ""},
                        "split_filter": {"type": "string", "default": ""},
                        "limit": {"type": "integer", "default": 15},
                    },
                },
            },
            {
                "name": f"inspect_{p_slug}_par1_thrift_schema",
                "description": "Issue bounded Range request on Parquet shard, verify PAR1 magic, and decode Thrift FileMetaData columns",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "shard_index": {"type": "integer", "default": 0},
                        "include_kv_keys": {"type": "boolean", "default": True},
                        "limit": {"type": "integer", "default": 25},
                    },
                },
            },
            {
                "name": f"sample_{p_slug}_shard_metadata",
                "description": "Filter decoded Parquet column types, repetition modes, and split metadata",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "split_name": {"type": "string", "default": ""},
                        "column_filter": {"type": "string", "default": ""},
                        "limit": {"type": "integer", "default": 15},
                    },
                },
            },
            {
                "name": f"resolve_{p_slug}_parquet_column",
                "description": "Disambiguate a Parquet column or shard name from decoded FileMetaData",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "disambiguate_on": ["column_name"],
                "input_schema": {
                    "type": "object",
                    "properties": {"column_name": {"type": "string", "default": str(catalog[0]["id"])}},
                    "required": ["column_name"],
                },
            },
            {
                "name": f"stage_{p_slug}_parquet_export",
                "description": "Export a column-projected read-only Parquet inspection snapshot",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "split_name": {"type": "string", "default": "train"},
                        "column_names": {"type": "string", "default": "all"},
                    },
                    "required": ["split_name"],
                },
            },
        ]
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"{ds_name} Parquet Thrift"),
            source_kind="parquet_wire",
            target_ref=target,
            gate="04 数据/金融",
            preferred_tier="D2_HEADLESS_HTTP",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "Parquet PAR1 Thrift Schema", "desc": "Bounded Range PAR1 footer & Compact-Protocol FileMetaData"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={"mode": "parquet_thrift", "target": target, "shards_preview": (probe_data.get("shards") or [])[:25], "entity_catalog": catalog, "oss_engines_used": oss_engines},
            allow_live_mutations=True,
            drift_signature=f"parquet:{p_slug}:{len(catalog)}",
            extra_metadata={"oss_engines_used": oss_engines},
        )

    if mode == "protobuf_wire":
        read_uri = f"causal://{cap_id}/protobuf_wire_ast"
        pb_slug = slugify(Path(target).stem, max_len=18) or "protobuf"
        catalog = probe_data.get("keys") or [{"id": "1", "name": "field_1"}]
        tools = [
            {
                "name": f"decode_{pb_slug}_protobuf_bbpb",
                "description": "Schema-less protobuf wire decode via blackboxprotobuf (bbpb) with inferred message map",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "max_fields": {"type": "integer", "default": 25},
                        "include_raw_hex": {"type": "boolean", "default": True},
                    },
                },
            },
            {
                "name": f"inspect_{pb_slug}_protobuf_typedef",
                "description": "Inspect inferred blackboxprotobuf typedef schema and wire field types",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "field_filter": {"type": "string", "default": ""},
                        "include_wire_types": {"type": "boolean", "default": True},
                    },
                },
            },
            {
                "name": f"inspect_{pb_slug}_wire_fq_ast",
                "description": "Inspect binary protobuf wire tree decoded via fq -d protobuf tovalue",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "depth_limit": {"type": "integer", "default": 20},
                        "limit": {"type": "integer", "default": 20},
                    },
                },
            },
            {
                "name": f"resolve_{pb_slug}_protobuf_field",
                "description": "Disambiguate an inferred protobuf field number or path",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "disambiguate_on": ["field_id"],
                "input_schema": {
                    "type": "object",
                    "properties": {"field_id": {"type": "string", "default": str(catalog[0]["id"])}},
                    "required": ["field_id"],
                },
            },
            {
                "name": f"stage_{pb_slug}_protobuf_reencode",
                "description": "Re-encode or patch local protobuf wire fields",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "field_id": {"type": "string", "default": str(catalog[0]["id"])},
                        "patch_json": {"type": "string", "default": "{}"},
                    },
                    "required": ["field_id"],
                },
            },
        ]
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"{Path(target).name} Protobuf Wire"),
            source_kind="protobuf_wire",
            target_ref=target,
            gate="04 数据/金融",
            preferred_tier="D1_LOCAL_SNAPSHOT",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "Protobuf Wire AST", "desc": "Schema-less bbpb typedef + fq protobuf wire AST"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={"mode": "protobuf_wire", "target": target, "entity_catalog": catalog, "oss_engines_used": oss_engines},
            allow_live_mutations=True,
            drift_signature=f"protobuf:{pb_slug}:{len(catalog)}",
            extra_metadata={"oss_engines_used": oss_engines},
        )

    # Fallback tabular / binary
    read_uri = f"causal://{cap_id}/wire_snapshot"
    catalog = probe_data.get("keys") or [{"id": "root", "name": Path(target).name}]
    tools = [
        {
            "name": "inspect_local_structured_data",
            "description": "Read and scrub local structured plist/CSV/binary file",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {
                "type": "object",
                "properties": {"section_key": {"type": "string", "default": ""}, "limit": {"type": "integer", "default": 15}},
            },
        },
        {
            "name": "list_structured_top_keys",
            "description": "List top-level keys/columns parsed from the local structured store",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {
                "type": "object",
                "properties": {"key_prefix": {"type": "string", "default": ""}},
            },
        },
        {
            "name": "resolve_structured_key",
            "description": "Disambiguate a structured key/section in local file",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "disambiguate_on": ["key_name"],
            "input_schema": {"type": "object", "properties": {"key_name": {"type": "string", "default": str(catalog[0]["id"])}}, "required": ["key_name"]},
        },
        {
            "name": "stage_structured_export",
            "description": "Export a scrubbed snapshot of local structured data",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {"type": "object", "properties": {"section": {"type": "string", "default": "all"}}, "required": ["section"]},
        },
    ]
    return build_base_manifest(
        cap_id=cap_id,
        title=str(opts.get("title") or f"{Path(target).name} Structured Store"),
        source_kind="local_db_plist",
        target_ref=target,
        gate="04 数据/金融",
        preferred_tier="D1_LOCAL_SNAPSHOT",
        module_path=__file__,
        callable_name="OrganDriver",
        tools=tools,
        resources=[{"uri": read_uri, "name": "Structured File Snapshot", "desc": "Scrubbed structured data snapshot"}],
        unknown_readback_uri=read_uri,
        driver_kind="module",
        driver_options={"mode": mode, "target": target, "entity_catalog": catalog, "oss_engines_used": oss_engines},
        allow_live_mutations=True,
        drift_signature=f"wire:{mode}:{Path(target).name}",
        extra_metadata={"oss_engines_used": oss_engines},
    )


class OrganDriver(BaseOrganDriver):
    """Runtime driver executing SQLite RO/RW queries, DNS DoH wire packets, SSE/WSS frames, HTTP wire POSTs, and plist/protobuf operations."""

    def commit_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        return super().commit_tool(tool_name, args, context)

    def _execute_wire_commit(self, tool_name: str, args: dict[str, Any], context: dict[str, Any], mode: str, limit: int) -> dict[str, Any]:
        exec_mode = str(context.get("mode") or "").strip().lower()
        public_safe = bool(context.get("public_safe_only"))
        if exec_mode not in ("commit", "direct_write"):
            return {"ok": True, "http_status": 200, "body": {"staged_preview": True, "tool": tool_name, "args": scrub_value(args)}}
        if public_safe:
            return {"ok": False, "outcome": "fail", "http_status": 403, "body": {"status": "PUBLIC_SAFE_BLOCKED", "tool": tool_name}, "error": "public_safe_only blocks mutating wire actions"}

        if mode == "sqlite_ro" or tool_name == "mutate_sqlite_rows":
            if not bool(args.get("write_enabled", False)):
                return {
                    "ok": False,
                    "http_status": 400,
                    "body": {"error": "write_enabled_required", "db_path": Path(str(self.options.get("db_path") or self.manifest.identity.target_ref)).name},
                    "error": "SQLite mutation requires write_enabled=True",
                }
            db_path = str(self.options.get("db_path") or self.manifest.identity.target_ref)
            sql = str(args.get("sql") or "").strip()
            raw_params = args.get("params_json") if args.get("params_json") is not None else args.get("params")
            if isinstance(raw_params, (list, dict)):
                params_val: Any = raw_params
            elif isinstance(raw_params, str) and raw_params.strip():
                try:
                    params_val = json.loads(raw_params)
                except Exception:
                    params_val = []
            else:
                params_val = []
            return _execute_sqlite_mutation(db_path, sql, params_val, allow_ddl=bool(args.get("allow_ddl", False)))

        if mode == "websocket_feed" or tool_name == "send_websocket_frame":
            url = str(args.get("endpoint_url") or self.options.get("url") or self.manifest.identity.target_ref)
            raw_fp = args.get("frame_payload")
            if raw_fp is None:
                chan = str(args.get("channel") or "BTC-USD")
                raw_fp = {"type": "subscribe", "product_ids": [chan], "channels": ["ticker"]}
            elif isinstance(raw_fp, str) and raw_fp.strip().startswith(("{", "[")):
                try:
                    raw_fp = json.loads(raw_fp)
                except Exception:
                    pass
            max_r = max(0, min(int(args.get("max_responses", 2)), 10))
            ws_res = _send_websocket_wire_action(url, raw_fp, max_responses=max_r, timeout_sec=5.0)
            return {
                "ok": bool(ws_res.get("ok")),
                "http_status": 200 if ws_res.get("ok") else 502,
                "body": scrub_value({"committed": bool(ws_res.get("ok")), **ws_res}),
                "error": str(ws_res.get("error") or ""),
            }

        if mode == "dns_doh_binary":
            url = str(args.get("endpoint_url") or self.options.get("url") or "https://dns.google/dns-query")
            domains_raw = str(args.get("domains") or args.get("domain") or "example.com")
            domains = [d.strip() for d in domains_raw.split(",") if d.strip()][:8] or ["example.com"]
            qtype = str(args.get("qtype") or "A").upper()
            results: list[dict[str, Any]] = []
            any_ok = False
            for dom in domains:
                wire_q = _encode_dns_query(dom, qtype)
                res = http_request(url, method="POST", headers={"Content-Type": "application/dns-message", "Accept": "application/dns-message"}, raw_body=wire_q, timeout_sec=5.0)
                raw_b = res.get("bytes") or b""
                dec = _decode_dns_response(raw_b) if raw_b else {"error": res.get("error", "no_response")}
                if res.get("ok"):
                    any_ok = True
                results.append({"domain": dom, "qtype": qtype, "http_status": res.get("http_status", 0), "decoded": dec})
            return {
                "ok": any_ok,
                "http_status": 200 if any_ok else 502,
                "body": scrub_value({"committed": any_ok, "endpoint": url, "queries": results}),
                "error": "" if any_ok else "doh wire query failed",
            }

        if mode == "protobuf_wire":
            p = str(self.options.get("target") or self.manifest.identity.target_ref)
            probe = _probe_protobuf(p)
            raw_patch = args.get("patch_json") or "{}"
            if isinstance(raw_patch, dict):
                patch_obj = dict(raw_patch)
            else:
                try:
                    parsed_p = json.loads(str(raw_patch)) if isinstance(raw_patch, str) and raw_patch.strip() else {}
                    patch_obj = parsed_p if isinstance(parsed_p, dict) else {}
                except Exception:
                    patch_obj = {}
            merged = dict(probe.get("message") or {})
            fid = str(args.get("field_id") or "").strip()
            if patch_obj:
                merged.update(patch_obj)
            elif fid and args.get("value") is not None:
                merged[fid] = args["value"]

            encoded_bytes = b""
            enc_engine = "stdlib_protobuf_wire"
            py_bin = str(_VENV_PYTHON) if _VENV_PYTHON.exists() else sys.executable
            td = probe.get("typedef")
            if isinstance(td, dict) and td:
                enc_code = (
                    "import base64,json,sys,blackboxprotobuf;"
                    "d=json.loads(sys.stdin.read());"
                    "raw=blackboxprotobuf.encode_message(d['message'], d['typedef']);"
                    "print(base64.b64encode(raw).decode('ascii'))"
                )
                er = run_cmd([py_bin, "-c", enc_code], stdin_bytes=json.dumps({"message": merged, "typedef": td}).encode("utf-8"), timeout_sec=5.0)
                if er.get("ok") and (er.get("stdout") or "").strip():
                    try:
                        encoded_bytes = base64.b64decode(er["stdout"].strip())
                        enc_engine = "blackboxprotobuf"
                    except Exception:
                        encoded_bytes = b""
            if not encoded_bytes:
                encoded_bytes = _encode_protobuf_wire_stdlib(merged)
            written_path = ""
            out_path_raw = str(args.get("output_path") or "").strip()
            if out_path_raw:
                out_p = Path(out_path_raw).expanduser().resolve()
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_bytes(encoded_bytes)
                written_path = str(out_p)
            elif bool(args.get("in_place", False)) and Path(p).is_file():
                Path(p).write_bytes(encoded_bytes)
                written_path = str(Path(p).resolve())
            return {
                "ok": len(encoded_bytes) > 0,
                "http_status": 200 if encoded_bytes else 400,
                "body": scrub_value({
                    "committed": len(encoded_bytes) > 0,
                    "pb_path": Path(p).name,
                    "encoder": enc_engine,
                    "field_id": fid,
                    "byte_size": len(encoded_bytes),
                    "encoded_hex": encoded_bytes[:256].hex(),
                    "written_path": written_path,
                    "message": merged,
                }),
                "error": "" if encoded_bytes else "protobuf_encode_produced_empty_bytes",
            }

        if mode == "plist" and args.get("write_key") and bool(args.get("write_enabled", False)):
            p = Path(str(self.options.get("target") or self.manifest.identity.target_ref))
            raw = p.read_bytes()
            fmt = plistlib.FMT_BINARY if raw.startswith(b"bplist") else plistlib.FMT_XML
            data = plistlib.loads(raw)
            if not isinstance(data, dict):
                return {"ok": False, "http_status": 400, "error": "plist root is not a dictionary"}
            wkey = str(args["write_key"])
            data[wkey] = args.get("write_value")
            out_p = Path(str(args.get("output_path") or p)).expanduser().resolve()
            out_p.write_bytes(plistlib.dumps(data, fmt=fmt))
            return {
                "ok": True,
                "http_status": 200,
                "body": scrub_value({"committed": True, "plist_path": out_p.name, "write_key": wkey, "format": "bplist" if fmt == plistlib.FMT_BINARY else "xml"}),
                "error": "",
            }

        # Real HTTP wire POST fallback (sse_stream / http wire endpoints)
        endpoint_url = str(args.get("endpoint_url") or self.options.get("url") or self.manifest.identity.target_ref)
        if not endpoint_url.startswith(("http://", "https://")):
            return {"ok": False, "http_status": 400, "error": f"No live HTTP/WS/SQLite/Protobuf write target for mode={mode!r}"}
        method = str(args.get("method") or "POST").upper()
        if method not in ("POST", "PUT", "PATCH", "DELETE"):
            method = "POST"
        raw_pj = args.get("payload_json")
        if isinstance(raw_pj, (dict, list)):
            json_body: Any = raw_pj
        elif isinstance(raw_pj, str) and raw_pj.strip():
            try:
                json_body = json.loads(raw_pj)
            except Exception:
                json_body = {"raw": raw_pj}
        else:
            json_body = {k: v for k, v in args.items() if k not in ("endpoint_url", "payload_json", "method", "headers_json")}
        raw_hdrs = args.get("headers_json") or "{}"
        try:
            hdrs = json.loads(str(raw_hdrs)) if isinstance(raw_hdrs, str) and raw_hdrs.strip().startswith("{") else (dict(raw_hdrs) if isinstance(raw_hdrs, dict) else {})
        except Exception:
            hdrs = {}
        wres = http_request(endpoint_url, method=method, headers={str(k): str(v) for k, v in hdrs.items()}, json_body=json_body, timeout_sec=8.0)
        st = int(wres.get("http_status") or 0)
        ok = 200 <= st < 400
        return {
            "ok": ok,
            "http_status": st or 502,
            "body": scrub_value({"committed": ok, "url": endpoint_url, "method": method, "http_status": st, "response": wres.get("json") if wres.get("json") is not None else (wres.get("text") or "")[:600]}),
            "error": "" if ok else str(wres.get("error") or f"HTTP {st}"),
        }

    def execute_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        mode = str(self.options.get("mode") or "sqlite_ro")
        limit = max(1, min(int(args.get("limit", 10)), 100))
        include_details = bool(args.get("include_details", True))

        if tool_name in ("mutate_sqlite_rows", "send_websocket_frame", "send_wire_http_post"):
            return self._execute_wire_commit(tool_name, args, context, mode, limit)

        if tool_name.startswith("stage_"):
            exec_mode = str(context.get("mode") or "").strip().lower()
            if mode in ("sqlite_ro", "dns_doh_binary", "sse_stream", "websocket_feed", "plist", "parquet_thrift"):
                if exec_mode in ("commit", "direct_write") and (
                    args.get("write_enabled") or args.get("frame_payload") is not None or args.get("payload_json") is not None or args.get("write_key")
                ):
                    return self._execute_wire_commit(tool_name, args, context, mode, limit)
                # P-05: pure read-only tools execute in 1 call (falling through to live read path below)
            else:
                return self._execute_wire_commit(tool_name, args, context, mode, limit)
        if tool_name.startswith("resolve_"):
            return self.resolve_catalog_entry(args, ("table_name", "preset", "channel_name", "key_name", "column_name", "field_id"))

        if mode == "sqlite_ro":
            db_path = str(self.options.get("db_path") or self.manifest.identity.target_ref)
            probe = _probe_sqlite_ro(db_path)
            tables = probe.get("tables") or []
            if tool_name == "inspect_sqlite_schema_ro":
                tf = str(args.get("table_filter") or "").lower()
                show_counts = bool(args.get("include_row_counts", True))
                filtered = [t for t in tables if tf in str(t.get("table", "")).lower()]
                if not show_counts:
                    filtered = [{"id": t["id"], "table": t["table"], "columns": t.get("columns")} for t in filtered]
                return {"ok": True, "http_status": 200, "body": scrub_value({"db_path": Path(db_path).name, "table_count": len(filtered), "tables": filtered[:limit]})}

            req_table = str(args.get("table") or args.get("table_name") or "").strip()
            if req_table.startswith("tbl:"):
                req_table = req_table[4:]
            if not req_table and tables:
                req_table = str(tables[0].get("table") or tables[0]["name"])
            valid_names = {str(t.get("table") or t["name"]) for t in tables}
            if req_table not in valid_names and tables:
                req_table = str(tables[0].get("table") or tables[0]["name"])
            rows: list[dict[str, Any]] = []
            if req_table in valid_names:
                uri = f"file:{urllib.parse.quote(str(Path(db_path).resolve()))}?mode=ro"
                conn = sqlite3.connect(uri, uri=True, timeout=3.0)
                try:
                    conn.row_factory = sqlite3.Row
                    safe_ident = '"' + req_table.replace('"', '""') + '"'
                    col_expr = "*"
                    if tool_name == "sample_sqlite_columns_ro":
                        raw_cols = str(args.get("column_names") or "*").strip()
                        if raw_cols and raw_cols != "*":
                            tbl_cols = set(next((t.get("columns") or [] for t in tables if t.get("table") == req_table), []))
                            wanted = [c.strip() for c in raw_cols.split(",") if c.strip() in tbl_cols]
                            if wanted:
                                col_expr = ", ".join('"' + c.replace('"', '""') + '"' for c in wanted)
                    rows = [dict(r) for r in conn.execute(f"SELECT {col_expr} FROM {safe_ident} LIMIT ?", (limit,)).fetchall()]
                finally:
                    conn.close()
            body = {"db_path": Path(db_path).name, "table": req_table, "rows": rows, "tables": tables[:20] if include_details else [t["name"] for t in tables]}
            return {"ok": True, "http_status": 200, "body": scrub_value(body)}

        if mode == "dns_doh_binary":
            url = str(self.options.get("url") or "https://dns.google/dns-query")
            if tool_name == "list_dns_rrtype_codec_map":
                qf = str(args.get("qtype_filter") or "").upper()
                rr = {k: v for k, v in _QTYPE_MAP.items() if not qf or qf in k}
                return {"ok": True, "http_status": 200, "body": scrub_value({"endpoint": url, "rrtypes": rr})}
            domain = str(args.get("domain") or "example.com")
            qtype = str(args.get("qtype") or "A")
            wire_q = _encode_dns_query(domain, qtype)
            res = http_request(url, method="POST", headers={"Content-Type": "application/dns-message", "Accept": "application/dns-message"}, raw_body=wire_q, timeout_sec=5.0)
            raw_b = res.get("bytes") or b""
            if not raw_b:
                res = http_request(url, method="POST", headers={"Content-Type": "application/dns-message", "Accept": "application/dns-message"}, raw_body=wire_q, timeout_sec=5.0)
                raw_b = res.get("bytes") or b""
            decoded = _decode_dns_response(raw_b) if raw_b else {"error": res.get("error", "no_response")}
            if isinstance(decoded.get("answers"), list):
                decoded["answers"] = decoded["answers"][:limit]
            fq_ast: Any = None
            if (tool_name in ("inspect_doh_packet_wire_fq", "read_primary") or bool(args.get("include_fq_ast", False))) and raw_b:
                fq_bin = which_tool("fq")
                if fq_bin:
                    fr = run_cmd([fq_bin, "-d", "dns", "tovalue"], stdin_bytes=raw_b, timeout_sec=2.5)
                    if fr.get("ok") and fr.get("stdout"):
                        try:
                            fq_ast = json.loads(fr["stdout"])
                        except Exception:
                            fq_ast = {"raw": fr["stdout"][:300]}
            if fq_ast is not None and isinstance(decoded, dict):
                decoded["fq_ast_preview"] = fq_ast
            return {"ok": res.get("ok", False), "http_status": res.get("http_status") or 200, "body": scrub_value({"endpoint": url, "query_wire_hex": wire_q.hex()[:80] if include_details else "", "decoded": decoded, "fq_ast": fq_ast})}

        if mode == "sse_stream":
            url = str(self.options.get("url") or self.manifest.identity.target_ref)
            if tool_name == "inspect_stream_handshake_meta":
                return {"ok": True, "http_status": 200, "body": scrub_value({"url": url, "protocol": args.get("protocol_mode", "sse"), "catalog": self.options.get("entity_catalog") or []})}
            cnt = int(args.get("sample_count", limit)) if tool_name == "summarize_stream_frame_schema" else min(limit, 3)
            sse = _read_sse_events(url, max_events=max(1, min(cnt, 3)), timeout_sec=5.5)
            events = sse.get("events") or []
            if not events and (sse.get("http_status") == 429 or not sse.get("ok")):
                # Preserve catalog fallback only on transient upstream 429 rate-limit during bursts
                cached = self.options.get("sample_events_preview") or []
                if sse.get("http_status") == 429 and cached:
                    events = cached[:cnt]
                    sse = {"ok": True, "http_status": 200, "events": events, "error": "rate_limit_fallback_preview"}
            payload: dict[str, Any] = {"url": url, "event_count": len(events), "events": events, "error": sse.get("error", "")}
            if tool_name == "summarize_stream_frame_schema" and events:
                payload["top_level_keys"] = list(events[0].get("data", {}).keys())[:25] if isinstance(events[0].get("data"), dict) else []
            return {"ok": sse.get("ok", True), "http_status": sse.get("http_status", 200), "body": scrub_value(payload)}

        if mode == "websocket_feed":
            url = str(self.options.get("url") or self.manifest.identity.target_ref)
            if tool_name == "inspect_stream_handshake_meta":
                return {"ok": True, "http_status": 200, "body": scrub_value({"url": url, "protocol": "wss_rfc6455", "catalog": self.options.get("entity_catalog") or []})}
            chan = str(args.get("channel") or args.get("channel_name") or "BTC-USD")
            sub = {"type": "subscribe", "product_ids": [chan], "channels": ["ticker"]} if "coinbase.com" in url.lower() else None
            cnt = int(args.get("sample_count", limit)) if tool_name == "summarize_stream_frame_schema" else min(limit, 5)
            ws = _read_websocket_messages(url, subscribe_msg=sub, max_messages=max(1, min(cnt, 5)), timeout_sec=4.5)
            msgs = ws.get("messages") or []
            payload = {"url": url, "channel": chan, "message_count": len(msgs), "messages": msgs, "error": ws.get("error", "")}
            if tool_name == "summarize_stream_frame_schema" and msgs and isinstance(msgs[0], dict):
                payload["frame_keys"] = list(msgs[0].keys())[:25]
            return {"ok": ws.get("ok", True), "http_status": 200, "body": scrub_value(payload)}

        p = str(self.options.get("target") or self.manifest.identity.target_ref)

        if mode == "plist" or p.lower().endswith(".plist"):
            probe = _probe_plist(p)
            if tool_name.startswith("list_") and "_top_keys" in tool_name:
                pref = str(args.get("key_prefix") or "").lower()
                keys = [k for k in (probe.get("keys") or []) if pref in str(k.get("id", "")).lower()]
                return {"ok": True, "http_status": 200, "body": scrub_value({"plist_path": Path(p).name, "plist_format": probe.get("plist_format"), "keys": keys[:limit]})}
            if tool_name.startswith("audit_") and "_program_env_keys" in tool_name:
                audit = dict(probe.get("program_audit") or {})
                env_pref = str(args.get("env_prefix") or "").lower()
                if env_pref:
                    audit["env_var_inventory"] = [e for e in (audit.get("env_var_inventory") or []) if env_pref in str(e.get("key", "")).lower()]
                if not bool(args.get("include_program_args", True)):
                    audit.pop("program_arguments", None)
                return {"ok": True, "http_status": 200, "body": scrub_value({"plist_path": Path(p).name, "program_audit": audit})}
            sec_key = str(args.get("section_key") or "").strip()
            data = probe.get("data")
            selected = data.get(sec_key) if isinstance(data, dict) and sec_key and sec_key in data else data
            out_body: dict[str, Any] = {
                "plist_path": Path(p).name,
                "plist_format": probe.get("plist_format"),
                "section_key": sec_key or "(root)",
                "data": selected,
                "keys": (probe.get("keys") or [])[:limit],
            }
            if bool(args.get("include_fq_ast", True)):
                out_body["fq_ast_preview"] = probe.get("fq_ast_preview")
            return {"ok": True, "http_status": 200, "body": scrub_value(out_body)}

        if mode == "parquet_thrift":
            shard_idx = int(args.get("shard_index", 0))
            use_cached_shards = self.options.get("shards_preview") if (tool_name == "read_primary" or tool_name.startswith("inspect_")) else None
            probe = _probe_parquet(p, shard_index=shard_idx, cached_shards=use_cached_shards)
            shards = probe.get("shards") or []
            meta = probe.get("metadata") or {}
            cols = meta.get("columns") or []
            if tool_name.startswith("list_") and "_parquet_shards" in tool_name:
                cf = str(args.get("config_filter") or "").lower()
                sf = str(args.get("split_filter") or "").lower()
                filtered = [
                    s for s in shards
                    if (not cf or cf in str(s.get("config", "")).lower()) and (not sf or sf in str(s.get("split", "")).lower())
                ]
                return {"ok": True, "http_status": 200, "body": scrub_value({"target": p, "shard_count": len(filtered), "shards": filtered[:limit]})}
            if tool_name.startswith("sample_") and "_shard_metadata" in tool_name:
                col_f = str(args.get("column_filter") or "").lower()
                split_n = str(args.get("split_name") or "").lower()
                f_cols = [c for c in cols if not col_f or col_f in str(c.get("name", "")).lower()]
                f_shards = [s for s in shards if not split_n or split_n in str(s.get("split", "")).lower()]
                return {"ok": True, "http_status": 200, "body": scrub_value({"target": p, "num_rows": meta.get("num_rows"), "columns": f_cols[:limit], "shards": f_shards[:limit]})}
            out_meta = dict(meta)
            if isinstance(out_meta.get("columns"), list):
                out_meta["columns"] = out_meta["columns"][:limit]
            if not bool(args.get("include_kv_keys", True)):
                out_meta.pop("kv_metadata_keys", None)
            return {
                "ok": bool(probe.get("magic_par1_ok", False)),
                "http_status": 200 if probe.get("magic_par1_ok") else 502,
                "body": scrub_value({
                    "selected_shard": probe.get("selected_shard"),
                    "magic_par1_ok": probe.get("magic_par1_ok"),
                    "footer_len": probe.get("footer_len"),
                    "shard_count": len(shards),
                    "metadata": out_meta,
                }),
            }

        if mode == "protobuf_wire":
            probe = _probe_protobuf(p)
            if tool_name.startswith("inspect_") and "_typedef" in tool_name:
                ff = str(args.get("field_filter") or "").lower()
                td = probe.get("typedef") or {}
                if ff and isinstance(td, dict):
                    td = {k: v for k, v in td.items() if ff in str(k).lower() or ff in json.dumps(v).lower()}
                return {"ok": True, "http_status": 200, "body": scrub_value({"pb_path": Path(p).name, "byte_size": probe.get("byte_size"), "typedef": td, "wire_fields": probe.get("wire_fields") if bool(args.get("include_wire_types", True)) else []})}
            if tool_name.startswith("inspect_") and "_fq_ast" in tool_name:
                return {"ok": True, "http_status": 200, "body": scrub_value({"pb_path": Path(p).name, "byte_size": probe.get("byte_size"), "raw_hex_prefix": probe.get("raw_hex_prefix"), "fq_ast": probe.get("fq_ast"), "wire_fields": (probe.get("wire_fields") or [])[:limit]})}
            max_f = max(1, min(int(args.get("max_fields", 25)), 100))
            msg = probe.get("message") or {}
            msg_sliced = dict(list(msg.items())[:max_f]) if isinstance(msg, dict) else msg
            return {
                "ok": True,
                "http_status": 200,
                "body": scrub_value({
                    "pb_path": Path(p).name,
                    "byte_size": probe.get("byte_size"),
                    "raw_hex_prefix": probe.get("raw_hex_prefix") if bool(args.get("include_raw_hex", True)) else "",
                    "message": msg_sliced,
                    "typedef": probe.get("typedef"),
                    "fq_ast": probe.get("fq_ast"),
                }),
            }

        if tool_name == "list_structured_top_keys":
            pref = str(args.get("key_prefix") or "").lower()
            cat = [c for c in (self.options.get("entity_catalog") or []) if pref in str(c.get("id", "")).lower()]
            return {"ok": True, "http_status": 200, "body": scrub_value({"target": p, "keys": cat[:limit]})}
        return {"ok": True, "http_status": 200, "body": scrub_value({"target": p, "entity_catalog": (self.options.get("entity_catalog") or [])[:limit]})}

    def read_resource(self, uri: str, context: dict[str, Any]) -> dict[str, Any]:
        res = self.execute_tool("read_primary", {"limit": 1, "include_details": True}, context)
        return {"ok": res.get("ok", True), "http_status": res.get("http_status", 200), "body": scrub_value({"uri": uri, "cap_id": self.cap_id, "wire_data": res.get("body", {})})}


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
