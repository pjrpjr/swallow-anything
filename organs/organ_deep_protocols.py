"""Deep Protocols Organ (gRPC / Docker / Postgres / MySQL / Redis / SSH / Unix Socket / LocalProc).

Pure Python 3.12+ standard library only (zero mandatory third-party deps).
Zone A Owner-Private (`source_kind = "deep_protocol"`): strictly refuses
`public_safe_only=True` with `PUBLIC_SSRF_LFI_BLOCKED`.
Gate 8 compliant: implements real `execute_tool` and real `commit_tool`
mutations across every protocol without fake `staged_preview` stubs.
"""
from __future__ import annotations

import base64
import gzip
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sys
import time
from typing import Any, Mapping
import urllib.parse
import zlib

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

ORGAN_ID = "organ_deep_protocols"
ORGAN_NAME = "Deep Protocols Organ (gRPC / Docker / Postgres / MySQL / Redis / SSH / Unix Socket / LocalProc)"
SURFACE_CLASSES: tuple[str, ...] = ()
PREFERRED_TIER = "D2_HEADLESS_HTTP"
PRIORITY = 96

DEEP_PROTOCOL_SCHEMES: tuple[str, ...] = (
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

_SENSITIVE_QUERY_KEYS = frozenset(
    {"password", "passwd", "pwd", "token", "access_token", "auth_token", "api_key", "apikey", "secret"}
)
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_FORBIDDEN_PRIVATE_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".lan",
    ".home",
    ".home.arpa",
    ".arpa",
    ".corp",
    ".intranet",
)
_SAFE_SQL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.$]{0,127}$")
_READONLY_SQL_START_RE = re.compile(r"^\s*(SELECT|WITH|EXPLAIN|SHOW|DESCRIBE|DESC)\b", re.IGNORECASE)
_SSH_READONLY_ALLOWED_HEADS = frozenset(
    {
        "ls",
        "ll",
        "cat",
        "head",
        "tail",
        "stat",
        "wc",
        "ps",
        "df",
        "du",
        "free",
        "uname",
        "uptime",
        "whoami",
        "id",
        "pwd",
        "hostname",
        "date",
        "which",
        "grep",
        "egrep",
        "fgrep",
        "rg",
        "ss",
        "netstat",
        "lsof",
        "ip",
        "ifconfig",
        "git",
        "docker",
        "systemctl",
        "journalctl",
    }
)
_SSH_FORBIDDEN_SHELL_META_RE = re.compile(r"(?:[;&|`<>]|\$\(|\n|\r|\brm\b|\bmkfs\b|\bdd\b|\breboot\b|\bshutdown\b)")
_GRPC_RPC_LINE_RE = re.compile(
    r"^\s*rpc\s+([A-Za-z0-9_]+)\s*\(\s*(stream\s+)?([.A-Za-z0-9_]+)\s*\)\s*returns\s*\(\s*(stream\s+)?([.A-Za-z0-9_]+)\s*\)",
    re.MULTILINE,
)

_COMMIT_TOOL_NAMES = frozenset(
    {
        "invoke_grpc_method",
        "exec_docker_command",
        "manage_docker_container",
        "execute_db_query",
        "redis_set_del",
        "run_ssh_command",
        "request_unix_http",
        "invoke_local_http_endpoint",
    }
)


# ============================================================================
# Security, Zone A Public-Safe Guards & Safe URI / Secret Helpers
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


def _is_local_or_private_host(host: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    if not h or h in ("localhost", "0.0.0.0", "::", "::1"):
        return True
    if any(h.endswith(suf) for suf in _FORBIDDEN_PRIVATE_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(h)
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None:
            ip = mapped
        if ip in _CGNAT_NET:
            return True
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified or ip.is_multicast:
            return True
        return not ip.is_global
    except ValueError:
        pass
    if "." not in h:
        return True
    return False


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


def _check_public_safe_block(target: str, scheme: str) -> str:
    """Return a non-empty block reason for Zone A deep protocols in public_safe_only mode."""
    low = (scheme or "").strip().lower()
    if low in ("docker", "unix", "localproc"):
        return f"local_host_protocol_blocked:{low}"
    parsed = urllib.parse.urlsplit(str(target or "").strip())
    host = (parsed.hostname or "").strip().lower()
    if _is_local_or_private_host(host):
        return f"local_or_private_target_blocked:{low}:{host or 'empty'}"
    return f"zone_a_deep_protocol_blocked:{low}"


def _parse_safe_uri(
    raw: str,
    *,
    default_port: int | None = None,
    default_password_env: str = "",
) -> tuple[dict[str, Any], str]:
    """Parse URI safely without leaking inline passwords into manifests, options, or logs.

    Returns ``(safe_meta, transient_password)``.
    """
    text = str(raw or "").strip()
    parsed = urllib.parse.urlsplit(text)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip()
    try:
        port = parsed.port if parsed.port is not None else default_port
    except ValueError:
        port = default_port
    username = urllib.parse.unquote(parsed.username or "") if parsed.username else ""
    transient_password = urllib.parse.unquote(parsed.password or "") if parsed.password else ""

    raw_q = urllib.parse.parse_qsl(parsed.query or "", keep_blank_values=True)
    safe_q: dict[str, str] = {}
    clean_q_pairs: list[tuple[str, str]] = []
    password_env = default_password_env
    for k, v in raw_q:
        kl = k.strip().lower()
        if kl in ("password_env", "pass_env", "secret_env") and v.strip():
            password_env = v.strip()
            safe_q[k] = v.strip()
            clean_q_pairs.append((k, v.strip()))
            continue
        if kl in _SENSITIVE_QUERY_KEYS:
            if not transient_password and v:
                transient_password = v
            continue
        safe_q[k] = v
        clean_q_pairs.append((k, v))

    # Reconstruct sanitized URI without password or sensitive query params
    host_fmt = f"[{host}]" if (":" in host and not host.startswith("[")) else host
    port_part = f":{port}" if port is not None else ""
    user_part = f"{urllib.parse.quote(username, safe='')}@" if username else ""
    netloc_clean = f"{user_part}{host_fmt}{port_part}" if host_fmt else ""
    query_clean = urllib.parse.urlencode(clean_q_pairs)
    sanitized_uri = urllib.parse.urlunsplit((scheme, netloc_clean, parsed.path or "", query_clean, ""))

    safe_meta: dict[str, Any] = {
        "scheme": scheme,
        "host": host,
        "port": port,
        "username": username,
        "path": parsed.path or "",
        "database": (parsed.path or "").lstrip("/"),
        "password_env": password_env,
        "has_password_ref": bool(transient_password or password_env),
        "query_params": safe_q,
        "sanitized_uri": sanitized_uri,
    }
    return safe_meta, transient_password


def _resolve_runtime_secret(
    options: Mapping[str, Any],
    context: Mapping[str, Any] | None,
    *,
    env_names: tuple[str, ...],
    session_keys: tuple[str, ...] = ("password", "passwd", "token", "secret"),
) -> str:
    """Resolve runtime credential strictly from context['session'] or environment variable."""
    ctx = context or {}
    sess = ctx.get("session") if isinstance(ctx.get("session"), Mapping) else {}
    for container in (
        sess,
        sess.get("credentials") if isinstance(sess.get("credentials"), Mapping) else {},
        sess.get("tokens") if isinstance(sess.get("tokens"), Mapping) else {},
    ):
        if not isinstance(container, Mapping):
            continue
        for sk in session_keys:
            val = container.get(sk)
            if isinstance(val, str) and val:
                return val
    cfg_env = str(options.get("password_env") or "").strip()
    candidates = ([cfg_env] if cfg_env else []) + [e for e in env_names if e and e != cfg_env]
    for env_key in candidates:
        val = os.environ.get(env_key, "")
        if val:
            return val
    return ""


def _detect_protocol_mode(
    target: str,
    hints: Mapping[str, Any] | None = None,
) -> tuple[str, str]:
    raw = str(target or "").strip()
    low = raw.lower()
    h = hints or {}
    if low.startswith("grpc://"):
        return "grpc", "grpc"
    if low.startswith("grpcs://"):
        return "grpc", "grpcs"
    if low.startswith("docker://"):
        return "docker", "docker"
    if low.startswith(("postgres://", "postgresql://")):
        return "postgres", "postgres"
    if low.startswith("mysql://"):
        return "mysql", "mysql"
    if low.startswith("redis://"):
        return "redis", "redis"
    if low.startswith("ssh://"):
        return "ssh", "ssh"
    if low.startswith("unix://"):
        return "unix", "unix"
    if low.startswith("localproc://"):
        return "localproc", "localproc"
    if str(h.get("engine") or "").strip().lower() == "deep_protocols":
        p_hint = str(h.get("protocol_scheme") or h.get("protocol") or "localproc").strip().lower()
        if p_hint in ("grpc", "grpcs"):
            return "grpc", p_hint
        if p_hint in ("docker", "postgres", "mysql", "redis", "ssh", "unix", "localproc"):
            return p_hint, p_hint
        if p_hint == "postgresql":
            return "postgres", "postgres"
        return "localproc", "localproc"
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
    mode, _ = _detect_protocol_mode(target, eff_hints)
    return bool(mode)


# ============================================================================
# 1. Pure-Python Stdlib HTTP-over-Unix-Domain-Socket Client
# ============================================================================


def _decode_chunked_body(raw: bytes) -> bytes:
    out = bytearray()
    pos = 0
    n = len(raw)
    while pos < n:
        crlf = raw.find(b"\r\n", pos)
        if crlf < 0:
            break
        size_line = raw[pos:crlf].split(b";", 1)[0].strip()
        try:
            chunk_len = int(size_line, 16)
        except ValueError:
            break
        pos = crlf + 2
        if chunk_len == 0:
            break
        out.extend(raw[pos : pos + chunk_len])
        pos += chunk_len + 2
    return bytes(out)


def _decompress_http_body(raw: bytes, headers: Mapping[str, str]) -> bytes:
    enc = (headers.get("content-encoding") or "").lower()
    if "gzip" in enc:
        try:
            return gzip.decompress(raw)
        except Exception:
            try:
                return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw)
            except Exception:
                return raw
    if "deflate" in enc:
        try:
            return zlib.decompress(raw)
        except Exception:
            try:
                return zlib.decompress(raw, -zlib.MAX_WBITS)
            except Exception:
                return raw
    return raw


def unix_socket_http_request(
    sock_path: str,
    path: str = "/",
    *,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    json_body: Any = None,
    raw_body: bytes | None = None,
    timeout_sec: float = 5.0,
    max_bytes: int = 1_048_576,
) -> dict[str, Any]:
    """Pure-Python stdlib HTTP/1.1 client over AF_UNIX domain sockets."""
    resolved_sock = str(Path(os.path.expanduser(sock_path)))
    req_path = path if str(path or "").startswith("/") else f"/{path or ''}"
    req_method = str(method or "GET").upper()
    req_headers: dict[str, str] = {
        "Host": "localhost",
        "User-Agent": "UniversalMCPifier/3.0",
        "Accept": "application/json, text/plain, */*",
        "Connection": "close",
    }
    if headers:
        for k, v in headers.items():
            req_headers[str(k)] = str(v)

    body_bytes = raw_body
    if json_body is not None:
        body_bytes = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    if body_bytes is not None:
        req_headers["Content-Length"] = str(len(body_bytes))

    head_lines = [f"{req_method} {req_path} HTTP/1.1"]
    for k, v in req_headers.items():
        clean_k = re.sub(r"[\r\n]", "", k)
        clean_v = re.sub(r"[\r\n]", "", v)
        head_lines.append(f"{clean_k}: {clean_v}")
    wire_req = ("\r\n".join(head_lines) + "\r\n\r\n").encode("ascii", errors="replace") + (body_bytes or b"")

    t0 = time.monotonic()
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(max(0.2, float(timeout_sec)))
        sock.connect(resolved_sock)
        sock.sendall(wire_req)
        chunks: list[bytes] = []
        total = 0
        while total < max_bytes:
            try:
                chunk = sock.recv(min(65536, max_bytes - total))
            except socket.timeout:
                break
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw_resp = b"".join(chunks)
    except OSError as exc:
        return {
            "ok": False,
            "http_status": 0,
            "socket_path": resolved_sock,
            "path": req_path,
            "method": req_method,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "headers": {},
            "text": "",
            "json": None,
            "error": f"{type(exc).__name__}: {exc}",
        }
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    sep_idx = raw_resp.find(b"\r\n\r\n")
    if sep_idx < 0:
        text = raw_resp.decode("utf-8", errors="replace")
        return {
            "ok": False,
            "http_status": 0,
            "socket_path": resolved_sock,
            "path": req_path,
            "method": req_method,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "headers": {},
            "text": text[:2000],
            "json": None,
            "error": "malformed_http_response_on_unix_socket",
        }

    head_raw = raw_resp[:sep_idx].decode("latin-1", errors="replace")
    body_raw = raw_resp[sep_idx + 4 :]
    header_lines = head_raw.split("\r\n")
    status_line = header_lines[0] if header_lines else ""
    parts = status_line.split(" ", 2)
    try:
        status_code = int(parts[1]) if len(parts) >= 2 else 0
    except ValueError:
        status_code = 0

    resp_headers: dict[str, str] = {}
    for ln in header_lines[1:]:
        if ":" in ln:
            hk, hv = ln.split(":", 1)
            resp_headers[hk.strip().lower()] = hv.strip()

    if "chunked" in (resp_headers.get("transfer-encoding") or "").lower():
        body_raw = _decode_chunked_body(body_raw)
    body_raw = _decompress_http_body(body_raw, resp_headers)
    text = body_raw.decode("utf-8", errors="replace")
    parsed_json: Any = None
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        try:
            parsed_json = json.loads(stripped)
        except Exception:
            parsed_json = None

    return {
        "ok": 200 <= status_code < 400,
        "http_status": status_code,
        "socket_path": resolved_sock,
        "path": req_path,
        "method": req_method,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "headers": resp_headers,
        "bytes_len": len(body_raw),
        "text": text[:16_000],
        "json": parsed_json,
        "error": "" if (200 <= status_code < 400) else f"http_{status_code}",
    }


def _parse_unix_target(target: str) -> tuple[str, str]:
    raw = str(target or "").strip()
    inner = re.sub(r"^unix://", "", raw, flags=re.IGNORECASE)
    default_path = "/"
    if "#" in inner:
        inner, frag = inner.split("#", 1)
        if frag.strip():
            default_path = frag.strip() if frag.strip().startswith("/") else f"/{frag.strip()}"
    if "?" in inner:
        inner, qs = inner.split("?", 1)
        qparams = dict(urllib.parse.parse_qsl(qs))
        if qparams.get("path"):
            p = qparams["path"].strip()
            default_path = p if p.startswith("/") else f"/{p}"
    sock_path = os.path.expanduser(inner.strip())
    if sock_path and not sock_path.startswith("/") and not sock_path.startswith("."):
        sock_path = "/" + sock_path
    return sock_path, default_path


# ============================================================================
# 2. Pure-Python Stdlib Redis RESP TCP Client
# ============================================================================


class _RedisRespError(Exception):
    """Error frame returned by Redis server (`-ERR ...`)."""


def _encode_resp_command(*parts: Any) -> bytes:
    buf = bytearray(f"*{len(parts)}\r\n".encode("ascii"))
    for p in parts:
        b = p if isinstance(p, (bytes, bytearray)) else str(p).encode("utf-8")
        buf.extend(f"${len(b)}\r\n".encode("ascii"))
        buf.extend(b)
        buf.extend(b"\r\n")
    return bytes(buf)


def _read_resp_line(stream: Any) -> bytes:
    line = stream.readline(65536)
    if not line:
        raise EOFError("redis connection closed")
    if line.endswith(b"\r\n"):
        return line[:-2]
    return line.rstrip(b"\r\n")


def _read_resp_value(stream: Any, depth: int = 0) -> Any:
    if depth > 8:
        raise ValueError("redis RESP nesting depth exceeded")
    line = _read_resp_line(stream)
    if not line:
        return None
    prefix = line[:1]
    payload = line[1:]
    if prefix == b"+":
        return payload.decode("utf-8", errors="replace")
    if prefix == b"-":
        raise _RedisRespError(payload.decode("utf-8", errors="replace"))
    if prefix == b":":
        return int(payload.decode("ascii"))
    if prefix == b"$":
        length = int(payload.decode("ascii"))
        if length < 0:
            return None
        data = stream.read(length)
        if len(data) < length:
            raise EOFError("truncated redis bulk string")
        stream.read(2)  # trailing CRLF
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            return {"_encoding": "base64", "data": base64.b64encode(data).decode("ascii")}
    if prefix == b"*":
        count = int(payload.decode("ascii"))
        if count < 0:
            return None
        return [_read_resp_value(stream, depth + 1) for _ in range(min(count, 2000))]
    if prefix == b"_":
        return None
    if prefix == b"#":
        return payload[:1] == b"t"
    if prefix == b",":
        return float(payload.decode("ascii"))
    if prefix == b"%":
        pairs = int(payload.decode("ascii"))
        out: dict[str, Any] = {}
        for _ in range(min(pairs, 1000)):
            k = _read_resp_value(stream, depth + 1)
            v = _read_resp_value(stream, depth + 1)
            out[str(k)] = v
        return out
    if prefix == b"~":
        count = int(payload.decode("ascii"))
        return [_read_resp_value(stream, depth + 1) for _ in range(min(count, 2000))]
    return line.decode("utf-8", errors="replace")


def redis_resp_execute(
    host: str,
    port: int,
    commands: list[tuple[Any, ...]],
    *,
    username: str = "",
    password: str = "",
    db: int = 0,
    timeout_sec: float = 4.0,
) -> dict[str, Any]:
    """Execute one or more Redis RESP commands over a pure-stdlib TCP socket."""
    t0 = time.monotonic()
    sock: socket.socket | None = None
    stream: Any = None
    results: list[Any] = []
    try:
        sock = socket.create_connection((host or "127.0.0.1", int(port or 6379)), timeout=max(0.3, float(timeout_sec)))
        sock.settimeout(max(0.3, float(timeout_sec)))
        stream = sock.makefile("rb")

        if password:
            if username:
                sock.sendall(_encode_resp_command("AUTH", username, password))
                try:
                    _read_resp_value(stream)
                except _RedisRespError:
                    sock.sendall(_encode_resp_command("AUTH", password))
                    _read_resp_value(stream)
            else:
                sock.sendall(_encode_resp_command("AUTH", password))
                _read_resp_value(stream)

        if db and int(db) > 0:
            sock.sendall(_encode_resp_command("SELECT", int(db)))
            _read_resp_value(stream)

        for cmd in commands:
            sock.sendall(_encode_resp_command(*cmd))
            results.append(_read_resp_value(stream))

        try:
            sock.sendall(_encode_resp_command("QUIT"))
        except OSError:
            pass
        return {
            "ok": True,
            "host": host or "127.0.0.1",
            "port": int(port or 6379),
            "db": int(db or 0),
            "results": results,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "error": "",
        }
    except _RedisRespError as exc:
        return {
            "ok": False,
            "host": host or "127.0.0.1",
            "port": int(port or 6379),
            "db": int(db or 0),
            "results": results,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "error": f"RedisError: {exc}",
        }
    except Exception as exc:
        return {
            "ok": False,
            "host": host or "127.0.0.1",
            "port": int(port or 6379),
            "db": int(db or 0),
            "results": results,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "error": f"{type(exc).__name__}: {exc}",
        }
    finally:
        if stream is not None:
            try:
                stream.close()
            except Exception:
                pass
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _parse_redis_info_text(raw: str) -> dict[str, Any]:
    sections: dict[str, dict[str, str]] = {}
    cur = "general"
    for ln in str(raw or "").splitlines():
        s = ln.strip()
        if not s:
            continue
        if s.startswith("#"):
            cur = s.lstrip("#").strip().lower() or "general"
            sections.setdefault(cur, {})
            continue
        if ":" in s:
            k, v = s.split(":", 1)
            sections.setdefault(cur, {})[k.strip()] = v.strip()
    return sections


# ============================================================================
# 3. gRPC Reflection & Invocation (via grpcurl)
# ============================================================================


def _grpc_base_argv(grpcurl_bin: str, host_port: str, plaintext: bool, timeout_sec: float = 6.0) -> list[str]:
    argv = [grpcurl_bin]
    if plaintext:
        argv.append("-plaintext")
    argv.extend(["-connect-timeout", "3", "-max-time", str(max(2, int(timeout_sec)))])
    return argv


def _probe_grpc(target: str) -> dict[str, Any]:
    is_tls = target.lower().startswith("grpcs://")
    default_port = 443 if is_tls else 50051
    safe, _ = _parse_safe_uri(target, default_port=default_port)
    host = safe["host"] or "127.0.0.1"
    port = int(safe["port"] or default_port)
    host_port = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    service_filter = safe["database"].strip("/")
    grpcurl_bin = _resolve_sys_bin("grpcurl")

    if not grpcurl_bin:
        return scrub_value({
            "mode": "grpc",
            "host": host,
            "port": port,
            "host_port": host_port,
            "plaintext": not is_tls,
            "service_filter": service_filter,
            "sanitized_uri": safe["sanitized_uri"],
            "grpcurl_installed": False,
            "reflection_available": False,
            "services": [],
            "methods": [],
            "error_code": "GRPCURL_NOT_INSTALLED",
            "error": "grpcurl binary not found on PATH; install grpcurl for gRPC reflection and calls",
            "oss_engines_used": ["grpc_reflection_probe"],
        })

    list_argv = _grpc_base_argv(grpcurl_bin, host_port, not is_tls, timeout_sec=5.0) + [host_port, "list"]
    lres = run_cmd(list_argv, timeout_sec=6.0)
    if not lres.get("ok"):
        err_txt = (lres.get("stderr") or lres.get("error") or "").strip()
        refl_err = "does not support the reflection" in err_txt.lower() or "unimplemented" in err_txt.lower()
        return scrub_value({
            "mode": "grpc",
            "host": host,
            "port": port,
            "host_port": host_port,
            "plaintext": not is_tls,
            "service_filter": service_filter,
            "sanitized_uri": safe["sanitized_uri"],
            "grpcurl_installed": True,
            "reflection_available": False,
            "services": [],
            "methods": [],
            "error_code": "GRPC_REFLECTION_UNAVAILABLE" if refl_err else "GRPC_CONNECT_FAILED",
            "error": err_txt[:300] or "grpcurl list failed",
            "oss_engines_used": ["grpcurl"],
        })

    services = [ln.strip() for ln in (lres.get("stdout") or "").splitlines() if ln.strip()]
    if service_filter:
        matched = [s for s in services if service_filter.lower() in s.lower()]
        if matched:
            services = matched

    methods: list[dict[str, Any]] = []
    for svc in services[:8]:
        if svc.startswith("grpc.reflection."):
            continue
        dres = run_cmd(_grpc_base_argv(grpcurl_bin, host_port, not is_tls, timeout_sec=4.0) + [host_port, "describe", svc], timeout_sec=5.0)
        if dres.get("ok") and dres.get("stdout"):
            for m in _GRPC_RPC_LINE_RE.finditer(dres["stdout"]):
                mname = m.group(1)
                methods.append({
                    "service": svc,
                    "method": mname,
                    "full_method": f"{svc}/{mname}",
                    "client_streaming": bool(m.group(2)),
                    "request_type": m.group(3),
                    "server_streaming": bool(m.group(4)),
                    "response_type": m.group(5),
                })

    return scrub_value({
        "mode": "grpc",
        "host": host,
        "port": port,
        "host_port": host_port,
        "plaintext": not is_tls,
        "service_filter": service_filter,
        "sanitized_uri": safe["sanitized_uri"],
        "grpcurl_installed": True,
        "reflection_available": True,
        "services": services[:40],
        "methods": methods[:60],
        "error_code": "",
        "error": "",
        "oss_engines_used": ["grpcurl"],
    })


# ============================================================================
# 4. Docker Daemon Inspector (CLI + /var/run/docker.sock HTTP fallback)
# ============================================================================


def _find_docker_socket() -> str:
    env_host = os.environ.get("DOCKER_HOST", "").strip()
    if env_host.lower().startswith("unix://"):
        cand = os.path.expanduser(env_host[7:])
        if os.path.exists(cand):
            return cand
    candidates = [
        "/var/run/docker.sock",
        str(Path.home() / ".docker" / "run" / "docker.sock"),
        str(Path.home() / ".colima" / "default" / "docker.sock"),
        str(Path.home() / ".orbstack" / "run" / "docker.sock"),
    ]
    for p in candidates:
        if os.path.exists(p):
            return p
    return "/var/run/docker.sock"


def _parse_ndjson_or_json(text: str) -> list[dict[str, Any]]:
    raw = (text or "").strip()
    if not raw:
        return []
    if raw.startswith("["):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                return [dict(x) for x in parsed if isinstance(x, Mapping)]
        except Exception:
            pass
    items: list[dict[str, Any]] = []
    for ln in raw.splitlines():
        s = ln.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
            if isinstance(obj, Mapping):
                items.append(dict(obj))
        except Exception:
            continue
    return items


def _docker_list_containers(*, all_containers: bool = True, name_filter: str = "") -> dict[str, Any]:
    docker_bin = _resolve_sys_bin("docker")
    nf = name_filter.strip().lower()
    if docker_bin:
        argv = [docker_bin, "ps", "--no-trunc", "--format", "{{json .}}"]
        if all_containers:
            argv.insert(2, "-a")
        res = run_cmd(argv, timeout_sec=5.0)
        if res.get("ok"):
            rows = _parse_ndjson_or_json(res.get("stdout") or "")
            containers: list[dict[str, Any]] = []
            for r in rows:
                cname = str(r.get("Names") or r.get("Name") or "").lstrip("/")
                cid = str(r.get("ID") or "")
                img = str(r.get("Image") or "")
                if nf and nf not in cname.lower() and nf not in cid.lower() and nf not in img.lower():
                    continue
                containers.append({
                    "id": cid[:12],
                    "full_id": cid,
                    "name": cname,
                    "image": img,
                    "state": str(r.get("State") or ""),
                    "status": str(r.get("Status") or ""),
                    "ports": str(r.get("Ports") or ""),
                })
            return {"ok": True, "transport": "docker_cli", "containers": containers, "error": ""}
        cli_err = res.get("error") or res.get("stderr") or "docker ps failed"
    else:
        cli_err = "docker CLI not found"

    sock_path = _find_docker_socket()
    if os.path.exists(sock_path):
        q = "/containers/json?all=1" if all_containers else "/containers/json"
        hres = unix_socket_http_request(sock_path, q, method="GET", timeout_sec=4.0)
        if hres.get("ok") and isinstance(hres.get("json"), list):
            containers = []
            for r in hres["json"]:
                if not isinstance(r, Mapping):
                    continue
                names = r.get("Names") or []
                cname = str(names[0] if isinstance(names, list) and names else "").lstrip("/")
                cid = str(r.get("Id") or "")
                img = str(r.get("Image") or "")
                if nf and nf not in cname.lower() and nf not in cid.lower() and nf not in img.lower():
                    continue
                containers.append({
                    "id": cid[:12],
                    "full_id": cid,
                    "name": cname,
                    "image": img,
                    "state": str(r.get("State") or ""),
                    "status": str(r.get("Status") or ""),
                    "ports": r.get("Ports") or [],
                })
            return {"ok": True, "transport": "docker_unix_socket", "socket_path": sock_path, "containers": containers, "error": ""}
        return {"ok": False, "transport": "docker_unix_socket", "socket_path": sock_path, "containers": [], "error": hres.get("error") or cli_err}

    return {"ok": False, "transport": "none", "socket_path": sock_path, "containers": [], "error": cli_err}


def _docker_list_images() -> list[dict[str, Any]]:
    docker_bin = _resolve_sys_bin("docker")
    if docker_bin:
        res = run_cmd([docker_bin, "images", "--format", "{{json .}}"], timeout_sec=4.0)
        if res.get("ok"):
            return _parse_ndjson_or_json(res.get("stdout") or "")[:40]
    sock_path = _find_docker_socket()
    if os.path.exists(sock_path):
        hres = unix_socket_http_request(sock_path, "/images/json", method="GET", timeout_sec=3.0)
        if hres.get("ok") and isinstance(hres.get("json"), list):
            return [dict(x) for x in hres["json"][:40] if isinstance(x, Mapping)]
    return []


def _strip_docker_log_headers(raw_text: str) -> str:
    # Docker multiplexed stream headers have 8-byte prefixes starting with \x01 or \x02
    cleaned_lines: list[str] = []
    for ln in raw_text.splitlines():
        if len(ln) >= 8 and ord(ln[0]) in (0, 1, 2) and ord(ln[1]) == 0 and ord(ln[2]) == 0:
            cleaned_lines.append(ln[8:])
        else:
            cleaned_lines.append(ln)
    return "\n".join(cleaned_lines)


def _probe_docker(target: str) -> dict[str, Any]:
    inner = re.sub(r"^docker://", "", str(target or "").strip(), flags=re.IGNORECASE).strip()
    custom_sock = inner if inner.startswith("/") and ".sock" in inner else ""
    name_filter = "" if (not inner or inner in ("local", "localhost", "daemon") or custom_sock) else inner.strip("/")
    c_res = _docker_list_containers(all_containers=True, name_filter=name_filter)
    imgs = _docker_list_images() if c_res.get("ok") else []
    return scrub_value({
        "mode": "docker",
        "sanitized_uri": target,
        "socket_path": custom_sock or _find_docker_socket(),
        "name_filter": name_filter,
        "docker_cli_installed": bool(_resolve_sys_bin("docker")),
        "daemon_reachable": bool(c_res.get("ok")),
        "transport": c_res.get("transport", ""),
        "containers": (c_res.get("containers") or [])[:40],
        "images_count": len(imgs),
        "images_preview": imgs[:15],
        "error": c_res.get("error", ""),
        "oss_engines_used": ["docker_cli" if _resolve_sys_bin("docker") else "docker_unix_socket"],
    })


# ============================================================================
# 5. PostgreSQL / MySQL CLI Helpers (Password via env_extra ONLY!)
# ============================================================================


def _parse_tsv_table(stdout: str, *, max_rows: int = 200) -> tuple[list[str], list[dict[str, Any]]]:
    lines = [ln for ln in (stdout or "").splitlines() if ln.strip()]
    if not lines:
        return [], []
    headers = [h.strip() for h in lines[0].split("\t")]
    rows: list[dict[str, Any]] = []
    for ln in lines[1 : max_rows + 1]:
        vals = ln.split("\t")
        row = {headers[i]: (vals[i] if i < len(vals) else None) for i in range(len(headers))}
        rows.append(row)
    return headers, rows


def _run_postgres_sql(
    opts: Mapping[str, Any],
    sql: str,
    *,
    password: str = "",
    timeout_sec: float = 8.0,
    max_rows: int = 200,
) -> dict[str, Any]:
    psql_bin = _resolve_sys_bin("psql")
    if not psql_bin:
        return {"ok": False, "error_code": "PSQL_NOT_INSTALLED", "error": "psql binary not found on PATH", "columns": [], "rows": []}
    host = str(opts.get("host") or "127.0.0.1")
    port = int(opts.get("port") or 5432)
    username = str(opts.get("username") or "")
    database = str(opts.get("database") or "postgres")
    argv = [psql_bin, "-h", host, "-p", str(port), "-X", "-A", "-F", "\t", "-v", "ON_ERROR_STOP=1", "--pset=footer=off"]
    if username:
        argv.extend(["-U", username])
    if database:
        argv.extend(["-d", database])
    argv.extend(["-c", sql])
    env_extra: dict[str, str] = {"PGCONNECT_TIMEOUT": "4"}
    if password:
        env_extra["PGPASSWORD"] = password
    res = run_cmd(argv, timeout_sec=timeout_sec, env_extra=env_extra)
    if not res.get("ok"):
        return {
            "ok": False,
            "error_code": "PG_QUERY_FAILED",
            "error": (res.get("stderr") or res.get("error") or "psql execution failed").strip()[:400],
            "columns": [],
            "rows": [],
            "elapsed_ms": res.get("elapsed_ms", 0.0),
        }
    cols, rows = _parse_tsv_table(res.get("stdout") or "", max_rows=max_rows)
    return {
        "ok": True,
        "columns": cols,
        "rows": rows,
        "row_count": len(rows),
        "raw_output": (res.get("stdout") or "")[:4000] if not rows else "",
        "elapsed_ms": res.get("elapsed_ms", 0.0),
        "error": "",
    }


def _run_mysql_sql(
    opts: Mapping[str, Any],
    sql: str,
    *,
    password: str = "",
    timeout_sec: float = 8.0,
    max_rows: int = 200,
) -> dict[str, Any]:
    mysql_bin = _resolve_sys_bin("mysql")
    if not mysql_bin:
        return {"ok": False, "error_code": "MYSQL_NOT_INSTALLED", "error": "mysql CLI binary not found on PATH", "columns": [], "rows": []}
    host = str(opts.get("host") or "127.0.0.1")
    port = int(opts.get("port") or 3306)
    username = str(opts.get("username") or "")
    database = str(opts.get("database") or "")
    argv = [mysql_bin, "-h", host, "-P", str(port), "--connect-timeout=4", "--batch", "--raw"]
    if username:
        argv.extend(["-u", username])
    if database:
        argv.append(database)
    argv.extend(["-e", sql])
    env_extra: dict[str, str] = {}
    if password:
        env_extra["MYSQL_PWD"] = password
    res = run_cmd(argv, timeout_sec=timeout_sec, env_extra=env_extra or None)
    if not res.get("ok"):
        return {
            "ok": False,
            "error_code": "MYSQL_QUERY_FAILED",
            "error": (res.get("stderr") or res.get("error") or "mysql execution failed").strip()[:400],
            "columns": [],
            "rows": [],
            "elapsed_ms": res.get("elapsed_ms", 0.0),
        }
    cols, rows = _parse_tsv_table(res.get("stdout") or "", max_rows=max_rows)
    return {
        "ok": True,
        "columns": cols,
        "rows": rows,
        "row_count": len(rows),
        "raw_output": (res.get("stdout") or "")[:4000] if not rows else "",
        "elapsed_ms": res.get("elapsed_ms", 0.0),
        "error": "",
    }


def _probe_sql_db(target: str, engine: str) -> dict[str, Any]:
    default_port = 5432 if engine == "postgres" else 3306
    default_env = "PGPASSWORD" if engine == "postgres" else "MYSQL_PWD"
    safe, transient_pwd = _parse_safe_uri(target, default_port=default_port, default_password_env=default_env)
    eff_pwd = transient_pwd or os.environ.get(safe["password_env"] or default_env, "")
    if engine == "postgres":
        q_res = _run_postgres_sql(
            safe,
            "SELECT table_schema, table_name, table_type FROM information_schema.tables "
            "WHERE table_schema NOT IN ('pg_catalog','information_schema') ORDER BY table_schema, table_name LIMIT 40;",
            password=eff_pwd,
            timeout_sec=5.0,
        )
    else:
        q_res = _run_mysql_sql(
            safe,
            "SELECT table_schema, table_name, table_type FROM information_schema.tables "
            "WHERE table_schema NOT IN ('mysql','information_schema','performance_schema','sys') LIMIT 40;",
            password=eff_pwd,
            timeout_sec=5.0,
        )
    # Discard transient_pwd immediately; never put into probe_data!
    return scrub_value({
        "mode": engine,
        "engine": engine,
        "host": safe["host"] or "127.0.0.1",
        "port": int(safe["port"] or default_port),
        "username": safe["username"],
        "database": safe["database"],
        "password_env": safe["password_env"],
        "sanitized_uri": safe["sanitized_uri"],
        "cli_installed": bool(_resolve_sys_bin("psql" if engine == "postgres" else "mysql")),
        "reachable": bool(q_res.get("ok")),
        "tables": (q_res.get("rows") or [])[:40],
        "error_code": q_res.get("error_code", ""),
        "error": q_res.get("error", ""),
        "oss_engines_used": ["psql_cli" if engine == "postgres" else "mysql_cli"],
    })


def _probe_redis(target: str) -> dict[str, Any]:
    safe, transient_pwd = _parse_safe_uri(target, default_port=6379, default_password_env="REDIS_PASSWORD")
    eff_pwd = transient_pwd or os.environ.get(safe["password_env"] or "REDIS_PASSWORD", "")
    db_raw = safe["database"].split("/", 1)[0]
    try:
        db_idx = int(db_raw) if db_raw.isdigit() else 0
    except ValueError:
        db_idx = 0

    ping_res = redis_resp_execute(
        safe["host"] or "127.0.0.1",
        int(safe["port"] or 6379),
        [("PING",), ("INFO", "server")],
        username=safe["username"],
        password=eff_pwd,
        db=db_idx,
        timeout_sec=2.5,
    )
    sample_keys: list[str] = []
    info_parsed: dict[str, Any] = {}
    if ping_res.get("ok"):
        res_list = ping_res.get("results") or []
        if len(res_list) >= 2 and isinstance(res_list[1], str):
            info_parsed = _parse_redis_info_text(res_list[1])
        scan_res = redis_resp_execute(
            safe["host"] or "127.0.0.1",
            int(safe["port"] or 6379),
            [("SCAN", "0", "COUNT", "25")],
            username=safe["username"],
            password=eff_pwd,
            db=db_idx,
            timeout_sec=2.0,
        )
        if scan_res.get("ok") and scan_res.get("results"):
            first = scan_res["results"][0]
            if isinstance(first, list) and len(first) >= 2 and isinstance(first[1], list):
                sample_keys = [str(k) for k in first[1][:25]]
        else:
            keys_res = redis_resp_execute(
                safe["host"] or "127.0.0.1",
                int(safe["port"] or 6379),
                [("KEYS", "*")],
                username=safe["username"],
                password=eff_pwd,
                db=db_idx,
                timeout_sec=2.0,
            )
            if keys_res.get("ok") and keys_res.get("results") and isinstance(keys_res["results"][0], list):
                sample_keys = [str(k) for k in keys_res["results"][0][:25]]

    return scrub_value({
        "mode": "redis",
        "host": safe["host"] or "127.0.0.1",
        "port": int(safe["port"] or 6379),
        "username": safe["username"],
        "db": db_idx,
        "password_env": safe["password_env"],
        "sanitized_uri": safe["sanitized_uri"],
        "reachable": bool(ping_res.get("ok")),
        "pong": (ping_res.get("results") or [""])[0] if ping_res.get("ok") else "",
        "server_info": info_parsed,
        "sample_keys": sample_keys,
        "error": ping_res.get("error", ""),
        "oss_engines_used": ["stdlib_redis_resp_tcp"],
    })


# ============================================================================
# 6. SSH Bounded Helper
# ============================================================================


def _run_ssh_cmd(
    host: str,
    remote_cmd: str,
    *,
    username: str = "",
    port: int = 22,
    identity_file: str = "",
    timeout_sec: float = 10.0,
) -> dict[str, Any]:
    ssh_bin = _resolve_sys_bin("ssh")
    if not ssh_bin:
        return {"ok": False, "error_code": "SSH_NOT_INSTALLED", "error": "ssh binary not found on PATH", "stdout": "", "stderr": ""}
    dest = f"{username}@{host}" if username else host
    argv = [
        ssh_bin,
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=6",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ServerAliveInterval=5",
        "-o", "ServerAliveCountMax=1",
        "-p", str(int(port or 22)),
    ]
    if identity_file:
        argv.extend(["-i", os.path.expanduser(identity_file)])
    argv.extend([dest, remote_cmd])
    res = run_cmd(argv, timeout_sec=max(2.0, min(float(timeout_sec), 60.0)))
    return {
        "ok": bool(res.get("ok")),
        "returncode": res.get("returncode", -1),
        "timed_out": bool(res.get("timed_out")),
        "elapsed_ms": res.get("elapsed_ms", 0.0),
        "stdout": (res.get("stdout") or "")[:32_000],
        "stderr": (res.get("stderr") or "")[:8_000],
        "error": res.get("error", ""),
    }


def _probe_ssh(target: str) -> dict[str, Any]:
    safe, _ = _parse_safe_uri(target, default_port=22)
    host = safe["host"] or "localhost"
    port = int(safe["port"] or 22)
    username = safe["username"]
    id_file = str((safe.get("query_params") or {}).get("identity_file") or "")
    return scrub_value({
        "mode": "ssh",
        "host": host,
        "port": port,
        "username": username,
        "remote_path": safe["path"],
        "identity_file": id_file,
        "sanitized_uri": safe["sanitized_uri"],
        "ssh_installed": bool(_resolve_sys_bin("ssh")),
        "oss_engines_used": ["openssh_batch_client"],
    })


# ============================================================================
# 7. LocalProc Port & Unix Domain Socket Discovery (lsof + Linux /proc/net)
# ============================================================================


def _scan_local_tcp_listeners(proc_filter: str = "", *, limit: int = 80) -> list[dict[str, Any]]:
    pf = proc_filter.strip().lower()
    if pf in ("scan", "all", "*"):
        pf = ""
    listeners: list[dict[str, Any]] = []
    seen: set[tuple[int, str, int]] = set()
    lsof_bin = _resolve_sys_bin("lsof")
    if lsof_bin:
        res = run_cmd([lsof_bin, "-nP", "-iTCP", "-sTCP:LISTEN"], timeout_sec=4.0)
        if res.get("stdout"):
            for ln in res["stdout"].splitlines()[1:]:
                parts = ln.split()
                if len(parts) < 9:
                    continue
                cmd = parts[0]
                try:
                    pid = int(parts[1])
                except ValueError:
                    continue
                user = parts[2]
                fd = parts[3]
                proto = parts[4]
                name_field = parts[8]
                if ":" not in name_field:
                    continue
                addr, port_s = name_field.rsplit(":", 1)
                try:
                    port = int(port_s)
                except ValueError:
                    continue
                if pf and pf not in cmd.lower() and pf != str(pid) and pf != str(port):
                    continue
                key = (pid, addr, port)
                if key in seen:
                    continue
                seen.add(key)
                clean_host = addr.strip("[]")
                is_loopback = clean_host in ("127.0.0.1", "::1", "localhost", "*", "0.0.0.0", "::")
                listeners.append({
                    "id": f"tcp:{pid}:{port}",
                    "name": f"{cmd}:{port}",
                    "command": cmd,
                    "pid": pid,
                    "user": user,
                    "fd": fd,
                    "ip_version": proto,
                    "bind_address": clean_host,
                    "port": port,
                    "http_url": f"http://127.0.0.1:{port}/" if is_loopback else "",
                })
                if len(listeners) >= limit:
                    break
            return listeners

    # Linux /proc/net/tcp fallback
    for pnet in ("/proc/net/tcp", "/proc/net/tcp6"):
        if not os.path.isfile(pnet):
            continue
        try:
            with open(pnet, "r", encoding="utf-8", errors="replace") as fh:
                for ln in fh.readlines()[1:]:
                    parts = ln.split()
                    if len(parts) < 4 or parts[3] != "0A":  # 0A == TCP_LISTEN
                        continue
                    ip_hex, port_hex = parts[1].split(":", 1)
                    port = int(port_hex, 16)
                    if len(ip_hex) == 8:
                        octets = [str(int(ip_hex[i : i + 2], 16)) for i in (6, 4, 2, 0)]
                        addr = ".".join(octets)
                    else:
                        addr = "::"
                    if pf and pf != str(port):
                        continue
                    key = (0, addr, port)
                    if key in seen:
                        continue
                    seen.add(key)
                    listeners.append({
                        "id": f"tcp:0:{port}",
                        "name": f"tcp:{port}",
                        "command": "proc_net",
                        "pid": 0,
                        "user": "",
                        "fd": "",
                        "ip_version": "IPv6" if pnet.endswith("6") else "IPv4",
                        "bind_address": addr,
                        "port": port,
                        "http_url": f"http://127.0.0.1:{port}/" if addr in ("127.0.0.1", "0.0.0.0", "::") else "",
                    })
                    if len(listeners) >= limit:
                        break
        except OSError:
            continue
    return listeners


def _scan_local_unix_sockets(proc_filter: str = "", *, limit: int = 80) -> list[dict[str, Any]]:
    pf = proc_filter.strip().lower()
    if pf in ("scan", "all", "*"):
        pf = ""
    sockets_out: list[dict[str, Any]] = []
    seen_paths: set[tuple[int, str]] = set()
    lsof_bin = _resolve_sys_bin("lsof")
    if lsof_bin:
        res = run_cmd([lsof_bin, "-nP", "-U"], timeout_sec=4.0)
        if res.get("stdout"):
            for ln in res["stdout"].splitlines()[1:]:
                parts = ln.split(None, 8)
                if len(parts) < 9:
                    continue
                cmd, pid_s, user, fd = parts[0], parts[1], parts[2], parts[3]
                try:
                    pid = int(pid_s)
                except ValueError:
                    continue
                rest = parts[8].strip()
                # Extract filesystem socket path starting with '/'
                m_path = re.search(r"(/[^\s]+)", rest)
                if not m_path:
                    continue
                spath = m_path.group(1)
                if pf and pf not in cmd.lower() and pf not in spath.lower() and pf != str(pid):
                    continue
                key = (pid, spath)
                if key in seen_paths:
                    continue
                seen_paths.add(key)
                sockets_out.append({
                    "id": f"unix:{pid}:{Path(spath).name}",
                    "name": f"{cmd}:{Path(spath).name}",
                    "command": cmd,
                    "pid": pid,
                    "user": user,
                    "fd": fd,
                    "socket_path": spath,
                    "unix_uri": f"unix://{spath}",
                })
                if len(sockets_out) >= limit:
                    break
            return sockets_out

    if os.path.isfile("/proc/net/unix"):
        try:
            with open("/proc/net/unix", "r", encoding="utf-8", errors="replace") as fh:
                for ln in fh.readlines()[1:]:
                    parts = ln.split()
                    if len(parts) < 8 or not parts[7].startswith("/"):
                        continue
                    spath = parts[7]
                    if pf and pf not in spath.lower():
                        continue
                    key = (0, spath)
                    if key in seen_paths:
                        continue
                    seen_paths.add(key)
                    sockets_out.append({
                        "id": f"unix:0:{Path(spath).name}",
                        "name": Path(spath).name,
                        "command": "proc_net",
                        "pid": 0,
                        "user": "",
                        "fd": "",
                        "socket_path": spath,
                        "unix_uri": f"unix://{spath}",
                    })
                    if len(sockets_out) >= limit:
                        break
        except OSError:
            pass
    return sockets_out


def _probe_localproc(target: str) -> dict[str, Any]:
    inner = re.sub(r"^localproc://", "", str(target or "").strip(), flags=re.IGNORECASE).strip().strip("/")
    proc_filter = "" if inner.lower() in ("", "scan", "all", "*") else inner
    tcp_ports = _scan_local_tcp_listeners(proc_filter, limit=40)
    unix_socks = _scan_local_unix_sockets(proc_filter, limit=40)
    return scrub_value({
        "mode": "localproc",
        "proc_filter": proc_filter,
        "sanitized_uri": target,
        "tcp_listeners_count": len(tcp_ports),
        "tcp_listeners": tcp_ports[:30],
        "unix_sockets_count": len(unix_socks),
        "unix_sockets": unix_socks[:30],
        "oss_engines_used": ["lsof_localproc" if _resolve_sys_bin("lsof") else "proc_net_localproc"],
    })


def _probe_unix(target: str) -> dict[str, Any]:
    sock_path, default_path = _parse_unix_target(target)
    exists = os.path.exists(sock_path) if sock_path else False
    probe_resp: dict[str, Any] = {}
    if exists:
        probe_resp = unix_socket_http_request(sock_path, default_path, method="GET", timeout_sec=2.0)
    return scrub_value({
        "mode": "unix",
        "socket_path": sock_path,
        "default_path": default_path,
        "sanitized_uri": f"unix://{sock_path}",
        "socket_exists": exists,
        "http_reachable": bool(probe_resp.get("ok")),
        "probe_status": probe_resp.get("http_status", 0),
        "probe_preview": probe_resp.get("json") if probe_resp.get("json") is not None else (probe_resp.get("text") or "")[:400],
        "error": probe_resp.get("error", "") if exists else ("" if not sock_path else f"socket_not_found: {sock_path}"),
        "oss_engines_used": ["stdlib_af_unix_http"],
    })


# ============================================================================
# Probe & Compile Entrypoints
# ============================================================================


def probe_target(target: str, triage: TriageResult, options: dict[str, Any] | None = None) -> dict[str, Any]:
    opts = options or {}
    hints = opts.get("hints") or triage.detected_hints or {}
    mode, scheme = _detect_protocol_mode(target, hints if isinstance(hints, Mapping) else None)
    public_safe = bool(opts.get("public_safe_only")) or bool((hints or {}).get("public_safe_only"))
    if public_safe:
        reason = _check_public_safe_block(target, scheme or mode)
        return scrub_value({
            "mode": "blocked_public_safe",
            "status": "PUBLIC_SSRF_LFI_BLOCKED",
            "scheme": scheme or mode,
            "error": f"PUBLIC_SSRF_LFI_BLOCKED: {reason}",
        })

    if mode == "grpc":
        return _probe_grpc(target)
    if mode == "docker":
        return _probe_docker(target)
    if mode in ("postgres", "mysql"):
        return _probe_sql_db(target, mode)
    if mode == "redis":
        return _probe_redis(target)
    if mode == "ssh":
        return _probe_ssh(target)
    if mode == "unix":
        return _probe_unix(target)
    return _probe_localproc(target)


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
        mode, _ = _detect_protocol_mode(target, hints if isinstance(hints, Mapping) else None)
    mode = mode or "localproc"
    sanitized_target = str(probe_data.get("sanitized_uri") or _parse_safe_uri(target)[0]["sanitized_uri"] or target)
    cap_id = derive_cap_id(sanitized_target, opts, prefix=mode if not opts.get("cap_id") else "")

    if mode == "grpc":
        host_port = str(probe_data.get("host_port") or "127.0.0.1:50051")
        services = list(probe_data.get("services") or [])
        methods = list(probe_data.get("methods") or [])
        default_sym = services[0] if services else "grpc.health.v1.Health"
        default_method = methods[0]["full_method"] if methods else "grpc.health.v1.Health/Check"
        catalog = [{"id": m["full_method"], "name": m["full_method"], "service": m["service"]} for m in methods[:30]] or [
            {"id": s, "name": s} for s in services[:20]
        ]
        tools = [
            {
                "name": "list_grpc_services",
                "description": f"List gRPC services exposed via reflection on {host_port}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "service_filter": {"type": "string", "default": "", "description": "Optional substring filter"},
                        "limit": {"type": "integer", "default": 40},
                    },
                },
            },
            {
                "name": "describe_grpc_symbol",
                "description": f"Describe a gRPC service, method, or protobuf message symbol on {host_port}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "symbol": {"type": "string", "default": default_sym, "description": "Fully-qualified service/method/message symbol"},
                    },
                    "required": ["symbol"],
                },
            },
            {
                "name": "call_grpc_readonly",
                "description": f"Call a read-only gRPC unary method on {host_port} with JSON payload",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "method": {"type": "string", "default": default_method, "description": "Full method (package.Service/Method)"},
                        "payload_json": {"type": "string", "default": "{}", "description": "JSON request message"},
                        "metadata_json": {"type": "string", "default": "{}", "description": "Optional gRPC metadata headers as JSON"},
                    },
                    "required": ["method"],
                },
            },
            {
                "name": "invoke_grpc_method",
                "description": f"Invoke any mutating or write gRPC RPC method on {host_port}",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "method": {"type": "string", "default": default_method, "description": "Full gRPC method (package.Service/Method)"},
                        "payload_json": {"type": "string", "default": "{}", "description": "JSON request payload"},
                        "metadata_json": {"type": "string", "default": "{}", "description": "Optional gRPC headers JSON"},
                    },
                    "required": ["method"],
                },
            },
        ]
        read_uri = f"causal://{cap_id}/grpc_services"
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"gRPC ({host_port})"),
            source_kind="deep_protocol",
            target_ref=sanitized_target,
            gate="02 智能与数字工具",
            preferred_tier="D2_HEADLESS_HTTP",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "gRPC Reflection Services", "desc": f"Live gRPC service list on {host_port}"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={
                "mode": "grpc",
                "host": probe_data.get("host") or "127.0.0.1",
                "port": int(probe_data.get("port") or 50051),
                "host_port": host_port,
                "plaintext": bool(probe_data.get("plaintext", True)),
                "entity_catalog": catalog,
            },
            allow_live_mutations=True,
            direct_non_monetary_writes=True,
            drift_signature=f"deep_grpc:{host_port}",
            extra_metadata={"protocol": "grpc", "oss_engines_used": probe_data.get("oss_engines_used") or ["grpcurl"]},
        )

    if mode == "docker":
        containers = list(probe_data.get("containers") or [])
        default_cid = str(containers[0]["name"] or containers[0]["id"]) if containers else ""
        catalog = [{"id": c.get("id", ""), "name": c.get("name", ""), "image": c.get("image", "")} for c in containers[:30]]
        tools = [
            {
                "name": "list_docker_containers",
                "description": "List local Docker containers (and optional images) via Docker CLI or Unix socket",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "all_containers": {"type": "boolean", "default": True, "description": "Include stopped containers"},
                        "name_filter": {"type": "string", "default": str(probe_data.get("name_filter") or "")},
                        "include_images": {"type": "boolean", "default": False},
                    },
                },
            },
            {
                "name": "inspect_docker_container",
                "description": "Inspect configuration, mounts, ports, and runtime state of a Docker container",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "container": {"type": "string", "default": default_cid, "description": "Container ID or name"},
                    },
                    "required": ["container"],
                },
            },
            {
                "name": "read_docker_logs",
                "description": "Read recent stdout/stderr log lines from a Docker container",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "container": {"type": "string", "default": default_cid, "description": "Container ID or name"},
                        "tail": {"type": "integer", "default": 80, "description": "Trailing lines to fetch"},
                    },
                    "required": ["container"],
                },
            },
            {
                "name": "exec_docker_command",
                "description": "Execute a shell command inside a running Docker container",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "container": {"type": "string", "default": default_cid, "description": "Container ID or name"},
                        "command": {"type": "string", "default": "uname -a", "description": "Command to execute inside container"},
                        "workdir": {"type": "string", "default": "", "description": "Optional working directory"},
                        "user": {"type": "string", "default": "", "description": "Optional user"},
                    },
                    "required": ["container", "command"],
                },
            },
            {
                "name": "manage_docker_container",
                "description": "Start, stop, restart, pause, or unpause a Docker container",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "container": {"type": "string", "default": default_cid, "description": "Container ID or name"},
                        "action": {
                            "type": "string",
                            "enum": ["start", "stop", "restart", "pause", "unpause"],
                            "default": "restart",
                            "description": "Lifecycle action",
                        },
                    },
                    "required": ["container", "action"],
                },
            },
        ]
        read_uri = f"causal://{cap_id}/docker_containers"
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or "Docker Engine (Local)"),
            source_kind="deep_protocol",
            target_ref=sanitized_target,
            gate="02 智能与数字工具",
            preferred_tier="D2_HEADLESS_HTTP",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "Docker Containers", "desc": "Live Docker container & daemon state"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={
                "mode": "docker",
                "socket_path": str(probe_data.get("socket_path") or _find_docker_socket()),
                "name_filter": str(probe_data.get("name_filter") or ""),
                "entity_catalog": catalog,
            },
            allow_live_mutations=True,
            direct_non_monetary_writes=True,
            drift_signature=f"deep_docker:{cap_id}",
            extra_metadata={"protocol": "docker", "oss_engines_used": probe_data.get("oss_engines_used") or ["docker"]},
        )

    if mode in ("postgres", "mysql"):
        host = str(probe_data.get("host") or "127.0.0.1")
        port = int(probe_data.get("port") or (5432 if mode == "postgres" else 3306))
        db_name = str(probe_data.get("database") or "")
        tables = list(probe_data.get("tables") or [])
        default_table = str(tables[0].get("table_name") or "") if tables and isinstance(tables[0], Mapping) else ""
        catalog = [
            {"id": str(t.get("table_name") or ""), "name": str(t.get("table_name") or ""), "schema": str(t.get("table_schema") or "")}
            for t in tables[:30]
            if isinstance(t, Mapping)
        ]
        tools = [
            {
                "name": "list_db_tables",
                "description": f"List user tables and views in {mode} database {db_name or host}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "table_filter": {"type": "string", "default": ""},
                        "limit": {"type": "integer", "default": 50},
                    },
                },
            },
            {
                "name": "describe_db_table",
                "description": f"Inspect columns and types of a table in {mode}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "table_name": {"type": "string", "default": default_table, "description": "Table identifier"},
                    },
                    "required": ["table_name"],
                },
            },
            {
                "name": "query_db_readonly",
                "description": f"Run a read-only SELECT/EXPLAIN/SHOW query against {mode}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "sql": {"type": "string", "default": "SELECT 1 AS ok;", "description": "Single read-only SQL statement"},
                        "limit": {"type": "integer", "default": 50},
                    },
                    "required": ["sql"],
                },
            },
            {
                "name": "execute_db_query",
                "description": f"Execute a mutating SQL statement (INSERT/UPDATE/DELETE/DDL) against {mode}",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "sql": {"type": "string", "description": "SQL statement to execute"},
                    },
                    "required": ["sql"],
                },
            },
        ]
        read_uri = f"causal://{cap_id}/db_schema"
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"{mode.upper()} ({host}:{port}/{db_name})"),
            source_kind="deep_protocol",
            target_ref=sanitized_target,
            gate="04 数据/金融",
            preferred_tier="D2_HEADLESS_HTTP",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": f"{mode.upper()} Schema", "desc": f"Live table catalog for {host}:{port}"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={
                "mode": mode,
                "host": host,
                "port": port,
                "username": str(probe_data.get("username") or ""),
                "database": db_name,
                "password_env": str(probe_data.get("password_env") or ("PGPASSWORD" if mode == "postgres" else "MYSQL_PWD")),
                "entity_catalog": catalog,
            },
            allow_live_mutations=True,
            direct_non_monetary_writes=True,
            drift_signature=f"deep_{mode}:{host}:{port}:{db_name}",
            extra_metadata={"protocol": mode, "oss_engines_used": probe_data.get("oss_engines_used") or [mode]},
        )

    if mode == "redis":
        host = str(probe_data.get("host") or "127.0.0.1")
        port = int(probe_data.get("port") or 6379)
        db_idx = int(probe_data.get("db") or 0)
        sample_keys = list(probe_data.get("sample_keys") or [])
        default_key = str(sample_keys[0]) if sample_keys else "health:ping"
        catalog = [{"id": k, "name": k} for k in sample_keys[:30]]
        tools = [
            {
                "name": "inspect_redis_info",
                "description": f"PING and inspect Redis server/keyspace INFO on {host}:{port}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "section": {"type": "string", "default": "server", "description": "Redis INFO section (server, keyspace, memory, clients)"},
                    },
                },
            },
            {
                "name": "scan_redis_keys",
                "description": f"Scan keys matching a glob pattern on Redis {host}:{port} db={db_idx}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "pattern": {"type": "string", "default": "*", "description": "Key glob pattern"},
                        "limit": {"type": "integer", "default": 50},
                    },
                },
            },
            {
                "name": "get_redis_value",
                "description": f"Read a key's value (string/hash/list/set/zset) from Redis {host}:{port}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "key": {"type": "string", "default": default_key, "description": "Redis key name"},
                    },
                    "required": ["key"],
                },
            },
            {
                "name": "redis_set_del",
                "description": f"Write (SET), delete (DEL), or expire (EXPIRE) a key on Redis {host}:{port}",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "action": {"type": "string", "enum": ["set", "del", "expire"], "default": "set"},
                        "key": {"type": "string", "default": default_key, "description": "Target Redis key"},
                        "value": {"type": "string", "default": "", "description": "String value for SET"},
                        "ttl_sec": {"type": "integer", "default": 0, "description": "Optional EX TTL in seconds"},
                    },
                    "required": ["action", "key"],
                },
            },
        ]
        read_uri = f"causal://{cap_id}/redis_state"
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"Redis ({host}:{port}/{db_idx})"),
            source_kind="deep_protocol",
            target_ref=sanitized_target,
            gate="04 数据/金融",
            preferred_tier="D2_HEADLESS_HTTP",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "Redis Server State", "desc": f"Live PING/INFO & sample keys on {host}:{port}"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={
                "mode": "redis",
                "host": host,
                "port": port,
                "username": str(probe_data.get("username") or ""),
                "db": db_idx,
                "password_env": str(probe_data.get("password_env") or "REDIS_PASSWORD"),
                "entity_catalog": catalog,
            },
            allow_live_mutations=True,
            direct_non_monetary_writes=True,
            drift_signature=f"deep_redis:{host}:{port}:{db_idx}",
            extra_metadata={"protocol": "redis", "oss_engines_used": ["stdlib_redis_resp_tcp"]},
        )

    if mode == "ssh":
        host = str(probe_data.get("host") or "localhost")
        port = int(probe_data.get("port") or 22)
        username = str(probe_data.get("username") or "")
        dest_label = f"{username}@{host}:{port}" if username else f"{host}:{port}"
        tools = [
            {
                "name": "inspect_ssh_host",
                "description": f"Inspect remote host uptime, kernel, and working directory over SSH ({dest_label})",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "include_disk": {"type": "boolean", "default": False},
                    },
                },
            },
            {
                "name": "run_ssh_readonly",
                "description": f"Run a safe read-only inspection command on {dest_label} via BatchMode SSH",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "command": {"type": "string", "default": "uname -a", "description": "Read-only inspection command (ls, ps, df, cat, uname, etc.)"},
                    },
                    "required": ["command"],
                },
            },
            {
                "name": "run_ssh_command",
                "description": f"Execute an arbitrary remote shell command on {dest_label} via BatchMode SSH",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "command": {"type": "string", "default": "echo ok", "description": "Remote shell command"},
                        "timeout_sec": {"type": "number", "default": 15.0, "description": "Bounded execution timeout in seconds"},
                    },
                    "required": ["command"],
                },
            },
        ]
        read_uri = f"causal://{cap_id}/ssh_host_status"
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"SSH ({dest_label})"),
            source_kind="deep_protocol",
            target_ref=sanitized_target,
            gate="02 智能与数字工具",
            preferred_tier="D2_HEADLESS_HTTP",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "SSH Host Status", "desc": f"Live BatchMode SSH status for {dest_label}"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={
                "mode": "ssh",
                "host": host,
                "port": port,
                "username": username,
                "identity_file": str(probe_data.get("identity_file") or ""),
            },
            allow_live_mutations=True,
            direct_non_monetary_writes=True,
            drift_signature=f"deep_ssh:{dest_label}",
            extra_metadata={"protocol": "ssh", "oss_engines_used": ["openssh_batch_client"]},
        )

    if mode == "unix":
        sock_path = str(probe_data.get("socket_path") or _parse_unix_target(target)[0])
        default_path = str(probe_data.get("default_path") or "/")
        tools = [
            {
                "name": "inspect_unix_socket",
                "description": f"Inspect Unix domain socket metadata and probe HTTP GET {default_path}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "default": default_path, "description": "HTTP path to probe over AF_UNIX"},
                    },
                },
            },
            {
                "name": "get_unix_http",
                "description": f"Send a real HTTP GET request over AF_UNIX socket {Path(sock_path).name or sock_path}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "default": default_path, "description": "HTTP request path (e.g. /health or /api/items)"},
                        "headers_json": {"type": "string", "default": "{}", "description": "Optional HTTP headers JSON"},
                    },
                    "required": ["path"],
                },
            },
            {
                "name": "request_unix_http",
                "description": f"Send a real HTTP POST/PUT/PATCH/DELETE JSON call over AF_UNIX socket {Path(sock_path).name or sock_path}",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "confirm_cost_micros": 0,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "method": {"type": "string", "enum": ["POST", "PUT", "PATCH", "DELETE"], "default": "POST"},
                        "path": {"type": "string", "default": default_path, "description": "HTTP request path"},
                        "payload_json": {"type": "string", "default": "{}", "description": "JSON request body"},
                        "headers_json": {"type": "string", "default": "{}", "description": "Optional HTTP headers JSON"},
                    },
                    "required": ["path"],
                },
            },
        ]
        read_uri = f"causal://{cap_id}/unix_socket_status"
        return build_base_manifest(
            cap_id=cap_id,
            title=str(opts.get("title") or f"Unix Socket HTTP ({Path(sock_path).name or sock_path})"),
            source_kind="deep_protocol",
            target_ref=f"unix://{sock_path}",
            gate="02 智能与数字工具",
            preferred_tier="D2_HEADLESS_HTTP",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "Unix Socket Status", "desc": f"Live HTTP-over-AF_UNIX probe for {Path(sock_path).name}"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={
                "mode": "unix",
                "socket_path": sock_path,
                "default_path": default_path,
            },
            allow_live_mutations=True,
            direct_non_monetary_writes=True,
            drift_signature=f"deep_unix:{Path(sock_path).name}",
            extra_metadata={"protocol": "unix", "oss_engines_used": ["stdlib_af_unix_http"]},
        )

    # localproc://
    proc_filter = str(probe_data.get("proc_filter") or "")
    tcp_listeners = list(probe_data.get("tcp_listeners") or [])
    unix_sockets = list(probe_data.get("unix_sockets") or [])
    catalog = (tcp_listeners[:15] + unix_sockets[:15])
    tools = [
        {
            "name": "scan_local_ports",
            "description": "Discover local TCP listening ports and loopback HTTP services via lsof or /proc/net",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {
                "type": "object",
                "properties": {
                    "proc_filter": {"type": "string", "default": proc_filter, "description": "Optional process name, PID, or port filter"},
                    "limit": {"type": "integer", "default": 40},
                },
            },
        },
        {
            "name": "scan_local_sockets",
            "description": "Discover active local Unix domain sockets owned by running processes",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {
                "type": "object",
                "properties": {
                    "proc_filter": {"type": "string", "default": proc_filter, "description": "Optional process or socket path filter"},
                    "limit": {"type": "integer", "default": 40},
                },
            },
        },
        {
            "name": "inspect_local_process",
            "description": "Inspect both TCP ports and Unix domain sockets for a local process (optionally probing localhost HTTP)",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {
                "type": "object",
                "properties": {
                    "proc_filter": {"type": "string", "default": proc_filter, "description": "Process name, PID, or port"},
                    "probe_http": {"type": "boolean", "default": False, "description": "Optionally send GET / to up to 3 matched loopback ports"},
                },
            },
        },
        {
            "name": "invoke_local_http_endpoint",
            "description": "Send a real HTTP POST/PUT/PATCH/DELETE JSON request to a discovered localhost port or Unix domain socket",
            "op_kind": "stage_commit",
            "side_effect_level": "mutating",
            "confirm_cost_micros": 0,
            "input_schema": {
                "type": "object",
                "properties": {
                    "port": {"type": "integer", "default": 0, "description": "Localhost TCP port (127.0.0.1:<port>)"},
                    "socket_path": {"type": "string", "default": "", "description": "Optional AF_UNIX socket path instead of TCP port"},
                    "method": {"type": "string", "enum": ["POST", "PUT", "PATCH", "DELETE"], "default": "POST"},
                    "path": {"type": "string", "default": "/", "description": "HTTP path"},
                    "payload_json": {"type": "string", "default": "{}", "description": "JSON request body"},
                },
                "required": ["path"],
            },
        },
    ]
    read_uri = f"causal://{cap_id}/localproc_discovery"
    return build_base_manifest(
        cap_id=cap_id,
        title=str(opts.get("title") or (f"LocalProc ({proc_filter})" if proc_filter else "LocalProc Discovery")),
        source_kind="deep_protocol",
        target_ref=sanitized_target,
        gate="03 设备",
        preferred_tier="D1_LOCAL_SNAPSHOT",
        module_path=__file__,
        callable_name="OrganDriver",
        tools=tools,
        resources=[{"uri": read_uri, "name": "Local Process Ports & Sockets", "desc": "Live local TCP listeners and Unix domain sockets"}],
        unknown_readback_uri=read_uri,
        driver_kind="module",
        driver_options={
            "mode": "localproc",
            "proc_filter": proc_filter,
            "entity_catalog": catalog,
        },
        allow_live_mutations=True,
        direct_non_monetary_writes=True,
        drift_signature=f"deep_localproc:{proc_filter or 'all'}",
        extra_metadata={"protocol": "localproc", "oss_engines_used": probe_data.get("oss_engines_used") or ["lsof_localproc"]},
    )


# ============================================================================
# Runtime Driver (Gate 8 Real Read + Real Commit, Zone A Public-Safe Air-Gap)
# ============================================================================


def _parse_json_arg(raw: Any, default: Any) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            return json.loads(raw)
        except Exception:
            return default
    return default


class OrganDriver(BaseOrganDriver):
    """Unified live runtime driver for gRPC, Docker, Postgres, MySQL, Redis, SSH, Unix Socket, and LocalProc."""

    def _public_guard(self, context: Mapping[str, Any] | None) -> dict[str, Any] | None:
        if bool((context or {}).get("public_safe_only")):
            mode = str(self.options.get("mode") or "deep_protocol")
            reason = _check_public_safe_block(str(self.manifest.identity.target_ref or ""), mode)
            return _blocked_public_response(reason, scheme=mode)
        return None

    # ---- gRPC ----

    def _grpc_invoke(self, args: dict[str, Any], *, is_write: bool) -> dict[str, Any]:
        grpcurl_bin = _resolve_sys_bin("grpcurl")
        host_port = str(self.options.get("host_port") or "127.0.0.1:50051")
        plaintext = bool(self.options.get("plaintext", True))
        if not grpcurl_bin:
            return {
                "ok": False,
                "http_status": 503,
                "body": {"error_code": "GRPCURL_NOT_INSTALLED", "host_port": host_port},
                "error": "grpcurl binary not found on PATH",
            }
        method = str(args.get("method") or "").strip()
        if not method:
            return {"ok": False, "http_status": 400, "body": {"error": "method is required"}, "error": "method is required"}
        payload = _parse_json_arg(args.get("payload_json"), {})
        metadata = _parse_json_arg(args.get("metadata_json"), {})
        argv = _grpc_base_argv(grpcurl_bin, host_port, plaintext, timeout_sec=10.0)
        if isinstance(metadata, Mapping):
            for k, v in metadata.items():
                argv.extend(["-H", f"{k}: {v}"])
        argv.extend(["-d", "@", host_port, method])
        stdin_b = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        res = run_cmd(argv, timeout_sec=12.0, stdin_bytes=stdin_b)
        out_txt = (res.get("stdout") or "").strip()
        parsed_out: Any = out_txt
        if out_txt.startswith(("{", "[")):
            try:
                parsed_out = json.loads(out_txt)
            except Exception:
                parsed_out = out_txt[:4000]
        ok = bool(res.get("ok"))
        return {
            "ok": ok,
            "http_status": 200 if ok else 502,
            "body": scrub_value({
                **({"committed": ok} if is_write else {}),
                "host_port": host_port,
                "method": method,
                "response": parsed_out,
                "elapsed_ms": res.get("elapsed_ms", 0.0),
                "stderr": (res.get("stderr") or "")[:600] if not ok else "",
            }),
            "error": "" if ok else (res.get("error") or res.get("stderr") or "grpcurl invoke failed")[:300],
        }

    def _run_grpc_read(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        grpcurl_bin = _resolve_sys_bin("grpcurl")
        host_port = str(self.options.get("host_port") or "127.0.0.1:50051")
        plaintext = bool(self.options.get("plaintext", True))
        if not grpcurl_bin:
            return {
                "ok": False,
                "http_status": 503,
                "body": {"error_code": "GRPCURL_NOT_INSTALLED", "host_port": host_port},
                "error": "grpcurl binary not found on PATH",
            }
        if tool_name == "describe_grpc_symbol":
            sym = str(args.get("symbol") or "").strip()
            if not sym:
                return {"ok": False, "http_status": 400, "body": {"error": "symbol is required"}, "error": "symbol is required"}
            argv = _grpc_base_argv(grpcurl_bin, host_port, plaintext, timeout_sec=6.0) + [host_port, "describe", sym]
            res = run_cmd(argv, timeout_sec=7.0)
            ok = bool(res.get("ok"))
            return {
                "ok": ok,
                "http_status": 200 if ok else 502,
                "body": scrub_value({
                    "host_port": host_port,
                    "symbol": sym,
                    "descriptor": (res.get("stdout") or "")[:8000],
                    "methods": [
                        {"method": m.group(1), "request_type": m.group(3), "response_type": m.group(5)}
                        for m in _GRPC_RPC_LINE_RE.finditer(res.get("stdout") or "")
                    ],
                }),
                "error": "" if ok else (res.get("error") or res.get("stderr") or "grpcurl describe failed")[:300],
            }
        if tool_name == "call_grpc_readonly":
            return self._grpc_invoke(args, is_write=False)

        # list_grpc_services
        argv = _grpc_base_argv(grpcurl_bin, host_port, plaintext, timeout_sec=6.0) + [host_port, "list"]
        res = run_cmd(argv, timeout_sec=7.0)
        ok = bool(res.get("ok"))
        sfilt = str(args.get("service_filter") or "").lower()
        lim = max(1, min(int(args.get("limit", 40)), 200))
        svcs = [ln.strip() for ln in (res.get("stdout") or "").splitlines() if ln.strip() and (not sfilt or sfilt in ln.lower())]
        return {
            "ok": ok,
            "http_status": 200 if ok else 502,
            "body": scrub_value({"host_port": host_port, "service_count": len(svcs), "services": svcs[:lim]}),
            "error": "" if ok else (res.get("error") or res.get("stderr") or "grpcurl list failed")[:300],
        }

    # ---- Docker ----

    def _run_docker_read(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        sock_path = str(self.options.get("socket_path") or _find_docker_socket())
        docker_bin = _resolve_sys_bin("docker")

        if tool_name == "inspect_docker_container":
            cid = str(args.get("container") or "").strip()
            if not cid:
                return {"ok": False, "http_status": 400, "body": {"error": "container is required"}, "error": "container is required"}
            if docker_bin:
                res = run_cmd([docker_bin, "inspect", cid], timeout_sec=6.0)
                if res.get("ok"):
                    parsed = _parse_json_arg(res.get("stdout"), [])
                    item = parsed[0] if isinstance(parsed, list) and parsed else parsed
                    return {"ok": True, "http_status": 200, "body": scrub_value({"container": cid, "transport": "docker_cli", "inspect": item})}
            if os.path.exists(sock_path):
                hres = unix_socket_http_request(sock_path, f"/containers/{urllib.parse.quote(cid, safe='')}/json", method="GET", timeout_sec=5.0)
                return {
                    "ok": bool(hres.get("ok")),
                    "http_status": hres.get("http_status") or 502,
                    "body": scrub_value({"container": cid, "transport": "docker_unix_socket", "inspect": hres.get("json") or hres.get("text")}),
                    "error": str(hres.get("error") or ""),
                }
            return {"ok": False, "http_status": 503, "body": {"error": "docker daemon unreachable"}, "error": "docker daemon unreachable"}

        if tool_name == "read_docker_logs":
            cid = str(args.get("container") or "").strip()
            if not cid:
                return {"ok": False, "http_status": 400, "body": {"error": "container is required"}, "error": "container is required"}
            tail = max(1, min(int(args.get("tail", 80)), 500))
            if docker_bin:
                res = run_cmd([docker_bin, "logs", "--tail", str(tail), cid], timeout_sec=6.0)
                if res.get("ok"):
                    combined = ((res.get("stdout") or "") + ("\n" + res["stderr"] if res.get("stderr") else "")).strip()
                    return {"ok": True, "http_status": 200, "body": scrub_value({"container": cid, "tail": tail, "logs": combined[-12_000:]})}
            if os.path.exists(sock_path):
                hres = unix_socket_http_request(
                    sock_path,
                    f"/containers/{urllib.parse.quote(cid, safe='')}/logs?stdout=1&stderr=1&tail={tail}",
                    method="GET",
                    timeout_sec=5.0,
                )
                return {
                    "ok": bool(hres.get("ok")),
                    "http_status": hres.get("http_status") or 502,
                    "body": scrub_value({"container": cid, "tail": tail, "logs": _strip_docker_log_headers(str(hres.get("text") or ""))[-12_000:]}),
                    "error": str(hres.get("error") or ""),
                }
            return {"ok": False, "http_status": 503, "body": {"error": "docker daemon unreachable"}, "error": "docker daemon unreachable"}

        # list_docker_containers
        nf = str(args.get("name_filter") or self.options.get("name_filter") or "")
        all_c = bool(args.get("all_containers", True))
        c_res = _docker_list_containers(all_containers=all_c, name_filter=nf)
        body: dict[str, Any] = {
            "transport": c_res.get("transport"),
            "container_count": len(c_res.get("containers") or []),
            "containers": c_res.get("containers") or [],
        }
        if bool(args.get("include_images", False)) and c_res.get("ok"):
            imgs = _docker_list_images()
            body["images_count"] = len(imgs)
            body["images"] = imgs
        return {
            "ok": bool(c_res.get("ok")),
            "http_status": 200 if c_res.get("ok") else 503,
            "body": scrub_value(body),
            "error": str(c_res.get("error") or ""),
        }

    def _run_docker_commit(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        sock_path = str(self.options.get("socket_path") or _find_docker_socket())
        docker_bin = _resolve_sys_bin("docker")
        cid = str(args.get("container") or "").strip()
        if not cid:
            return {"ok": False, "http_status": 400, "body": {"error": "container is required"}, "error": "container is required"}

        if tool_name == "manage_docker_container":
            action = str(args.get("action") or "restart").strip().lower()
            if action not in ("start", "stop", "restart", "pause", "unpause"):
                return {"ok": False, "http_status": 400, "body": {"error": f"unsupported action {action!r}"}, "error": f"unsupported action {action!r}"}
            if docker_bin:
                res = run_cmd([docker_bin, action, cid], timeout_sec=15.0)
                ok = bool(res.get("ok"))
                return {
                    "ok": ok,
                    "http_status": 200 if ok else 502,
                    "body": scrub_value({"committed": ok, "container": cid, "action": action, "stdout": (res.get("stdout") or "").strip(), "stderr": (res.get("stderr") or "").strip()}),
                    "error": "" if ok else (res.get("error") or f"docker {action} failed"),
                }
            if os.path.exists(sock_path):
                hres = unix_socket_http_request(
                    sock_path,
                    f"/containers/{urllib.parse.quote(cid, safe='')}/{action}",
                    method="POST",
                    timeout_sec=15.0,
                )
                ok = bool(hres.get("ok")) or hres.get("http_status") in (204, 304)
                return {
                    "ok": ok,
                    "http_status": hres.get("http_status") or 502,
                    "body": scrub_value({"committed": ok, "container": cid, "action": action, "http_status": hres.get("http_status")}),
                    "error": "" if ok else str(hres.get("error") or f"docker socket {action} failed"),
                }
            return {"ok": False, "http_status": 503, "body": {"error": "docker daemon unreachable"}, "error": "docker daemon unreachable"}

        # exec_docker_command
        cmd_raw = args.get("command")
        if not cmd_raw:
            return {"ok": False, "http_status": 400, "body": {"error": "command is required"}, "error": "command is required"}
        cmd_argv = cmd_raw if isinstance(cmd_raw, list) else ["sh", "-c", str(cmd_raw)]
        workdir = str(args.get("workdir") or "").strip()
        user = str(args.get("user") or "").strip()

        if docker_bin:
            argv = [docker_bin, "exec"]
            if workdir:
                argv.extend(["-w", workdir])
            if user:
                argv.extend(["-u", user])
            argv.append(cid)
            argv.extend(str(x) for x in cmd_argv)
            res = run_cmd(argv, timeout_sec=20.0)
            ok = bool(res.get("ok"))
            return {
                "ok": ok,
                "http_status": 200 if ok else 502,
                "body": scrub_value({
                    "committed": ok,
                    "transport": "docker_cli",
                    "container": cid,
                    "returncode": res.get("returncode"),
                    "stdout": (res.get("stdout") or "")[:16_000],
                    "stderr": (res.get("stderr") or "")[:4_000],
                }),
                "error": "" if ok else (res.get("error") or "docker exec failed"),
            }
        if os.path.exists(sock_path):
            create_payload: dict[str, Any] = {"AttachStdout": True, "AttachStderr": True, "Cmd": [str(x) for x in cmd_argv]}
            if workdir:
                create_payload["WorkingDir"] = workdir
            if user:
                create_payload["User"] = user
            cres = unix_socket_http_request(
                sock_path,
                f"/containers/{urllib.parse.quote(cid, safe='')}/exec",
                method="POST",
                json_body=create_payload,
                timeout_sec=8.0,
            )
            exec_id = str((cres.get("json") or {}).get("Id") or "") if isinstance(cres.get("json"), Mapping) else ""
            if not exec_id:
                return {"ok": False, "http_status": cres.get("http_status") or 502, "body": scrub_value(cres), "error": cres.get("error") or "docker exec create failed"}
            sres = unix_socket_http_request(
                sock_path,
                f"/exec/{urllib.parse.quote(exec_id, safe='')}/start",
                method="POST",
                json_body={"Detach": False, "Tty": False},
                timeout_sec=15.0,
            )
            ok = bool(sres.get("ok"))
            return {
                "ok": ok,
                "http_status": sres.get("http_status") or 502,
                "body": scrub_value({
                    "committed": ok,
                    "transport": "docker_unix_socket",
                    "container": cid,
                    "exec_id": exec_id,
                    "output": _strip_docker_log_headers(str(sres.get("text") or ""))[:16_000],
                }),
                "error": "" if ok else str(sres.get("error") or "docker exec start failed"),
            }
        return {"ok": False, "http_status": 503, "body": {"error": "docker daemon unreachable"}, "error": "docker daemon unreachable"}

    # ---- SQL (Postgres / MySQL) ----

    def _run_sql_read(self, tool_name: str, args: dict[str, Any], context: dict[str, Any], engine: str) -> dict[str, Any]:
        env_names = ("PGPASSWORD", "POSTGRES_PASSWORD", "DATABASE_PASSWORD") if engine == "postgres" else ("MYSQL_PWD", "MYSQL_PASSWORD", "DATABASE_PASSWORD")
        pwd = _resolve_runtime_secret(self.options, context, env_names=env_names)
        runner = _run_postgres_sql if engine == "postgres" else _run_mysql_sql
        limit = max(1, min(int(args.get("limit", 50)), 500))

        if tool_name == "list_db_tables":
            if engine == "postgres":
                sql = (
                    "SELECT table_schema, table_name, table_type FROM information_schema.tables "
                    f"WHERE table_schema NOT IN ('pg_catalog','information_schema') ORDER BY table_schema, table_name LIMIT {limit};"
                )
            else:
                sql = (
                    "SELECT table_schema, table_name, table_type FROM information_schema.tables "
                    f"WHERE table_schema NOT IN ('mysql','information_schema','performance_schema','sys') LIMIT {limit};"
                )
            res = runner(self.options, sql, password=pwd, max_rows=limit)
            tf = str(args.get("table_filter") or "").lower()
            rows = [r for r in (res.get("rows") or []) if not tf or tf in str(r.get("table_name") or "").lower()]
            return {
                "ok": bool(res.get("ok")),
                "http_status": 200 if res.get("ok") else 502,
                "body": scrub_value({"engine": engine, "database": self.options.get("database"), "table_count": len(rows), "tables": rows[:limit]}),
                "error": str(res.get("error") or ""),
            }

        if tool_name == "describe_db_table":
            tname = str(args.get("table_name") or "").strip()
            if not tname or not _SAFE_SQL_IDENT_RE.match(tname):
                return {"ok": False, "http_status": 400, "body": {"error": "valid table_name identifier is required"}, "error": "invalid table_name"}
            clean_tbl = tname.split(".")[-1]
            if engine == "postgres":
                sql = (
                    "SELECT column_name, data_type, is_nullable, column_default FROM information_schema.columns "
                    f"WHERE table_name = '{clean_tbl}' ORDER BY ordinal_position;"
                )
            else:
                sql = f"DESCRIBE `{clean_tbl}`;"
            res = runner(self.options, sql, password=pwd, max_rows=200)
            return {
                "ok": bool(res.get("ok")),
                "http_status": 200 if res.get("ok") else 502,
                "body": scrub_value({"engine": engine, "table_name": tname, "columns": res.get("rows") or []}),
                "error": str(res.get("error") or ""),
            }

        # query_db_readonly
        sql = str(args.get("sql") or "SELECT 1 AS ok;").strip()
        if not _READONLY_SQL_START_RE.match(sql):
            return {"ok": False, "http_status": 400, "body": {"error": "query_db_readonly only permits SELECT/WITH/EXPLAIN/SHOW/DESCRIBE"}, "error": "non-readonly SQL rejected"}
        if ";" in sql.rstrip(";"):
            return {"ok": False, "http_status": 400, "body": {"error": "multiple SQL statements are not allowed"}, "error": "multi-statement SQL rejected"}
        res = runner(self.options, sql, password=pwd, max_rows=limit)
        return {
            "ok": bool(res.get("ok")),
            "http_status": 200 if res.get("ok") else 502,
            "body": scrub_value({
                "engine": engine,
                "columns": res.get("columns") or [],
                "row_count": res.get("row_count", 0),
                "rows": res.get("rows") or [],
                "elapsed_ms": res.get("elapsed_ms", 0.0),
            }),
            "error": str(res.get("error") or ""),
        }

    def _run_sql_commit(self, args: dict[str, Any], context: dict[str, Any], engine: str) -> dict[str, Any]:
        sql = str(args.get("sql") or "").strip()
        if not sql:
            return {"ok": False, "http_status": 400, "body": {"error": "sql is required"}, "error": "sql is required"}
        env_names = ("PGPASSWORD", "POSTGRES_PASSWORD", "DATABASE_PASSWORD") if engine == "postgres" else ("MYSQL_PWD", "MYSQL_PASSWORD", "DATABASE_PASSWORD")
        pwd = _resolve_runtime_secret(self.options, context, env_names=env_names)
        runner = _run_postgres_sql if engine == "postgres" else _run_mysql_sql
        res = runner(self.options, sql, password=pwd, timeout_sec=15.0, max_rows=200)
        ok = bool(res.get("ok"))
        return {
            "ok": ok,
            "http_status": 200 if ok else 502,
            "body": scrub_value({
                "committed": ok,
                "engine": engine,
                "columns": res.get("columns") or [],
                "row_count": res.get("row_count", 0),
                "rows": res.get("rows") or [],
                "raw_output": res.get("raw_output", ""),
                "elapsed_ms": res.get("elapsed_ms", 0.0),
            }),
            "error": str(res.get("error") or ""),
        }

    # ---- Redis ----

    def _run_redis_read(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        host = str(self.options.get("host") or "127.0.0.1")
        port = int(self.options.get("port") or 6379)
        user = str(self.options.get("username") or "")
        db_idx = int(self.options.get("db") or 0)
        pwd = _resolve_runtime_secret(self.options, context, env_names=("REDIS_PASSWORD",))

        if tool_name == "scan_redis_keys":
            pat = str(args.get("pattern") or "*")
            lim = max(1, min(int(args.get("limit", 50)), 500))
            sres = redis_resp_execute(host, port, [("SCAN", "0", "MATCH", pat, "COUNT", str(lim))], username=user, password=pwd, db=db_idx)
            keys: list[str] = []
            cursor = "0"
            if sres.get("ok") and sres.get("results"):
                first = sres["results"][0]
                if isinstance(first, list) and len(first) >= 2:
                    cursor = str(first[0])
                    keys = [str(k) for k in (first[1] if isinstance(first[1], list) else [])][:lim]
            else:
                kres = redis_resp_execute(host, port, [("KEYS", pat)], username=user, password=pwd, db=db_idx)
                if kres.get("ok") and kres.get("results") and isinstance(kres["results"][0], list):
                    sres = kres
                    keys = [str(k) for k in kres["results"][0][:lim]]
            return {
                "ok": bool(sres.get("ok")),
                "http_status": 200 if sres.get("ok") else 502,
                "body": scrub_value({"host": host, "port": port, "db": db_idx, "pattern": pat, "cursor": cursor, "key_count": len(keys), "keys": keys}),
                "error": str(sres.get("error") or ""),
            }

        if tool_name == "get_redis_value":
            key = str(args.get("key") or "").strip()
            if not key:
                return {"ok": False, "http_status": 400, "body": {"error": "key is required"}, "error": "key is required"}
            gres = redis_resp_execute(host, port, [("GET", key)], username=user, password=pwd, db=db_idx)
            if not gres.get("ok") and "WRONGTYPE" in str(gres.get("error") or ""):
                tres = redis_resp_execute(host, port, [("TYPE", key)], username=user, password=pwd, db=db_idx)
                ktype = str((tres.get("results") or [""])[0]).lower()
                if ktype == "hash":
                    gres = redis_resp_execute(host, port, [("HGETALL", key)], username=user, password=pwd, db=db_idx)
                elif ktype == "list":
                    gres = redis_resp_execute(host, port, [("LRANGE", key, "0", "99")], username=user, password=pwd, db=db_idx)
                elif ktype == "set":
                    gres = redis_resp_execute(host, port, [("SMEMBERS", key)], username=user, password=pwd, db=db_idx)
                elif ktype == "zset":
                    gres = redis_resp_execute(host, port, [("ZRANGE", key, "0", "99", "WITHSCORES")], username=user, password=pwd, db=db_idx)
            val = (gres.get("results") or [None])[0] if gres.get("ok") else None
            return {
                "ok": bool(gres.get("ok")),
                "http_status": 200 if gres.get("ok") else 502,
                "body": scrub_value({"host": host, "port": port, "db": db_idx, "key": key, "exists": val is not None, "value": val}),
                "error": str(gres.get("error") or ""),
            }

        # inspect_redis_info
        sec = str(args.get("section") or "server").strip()
        ires = redis_resp_execute(host, port, [("PING",), ("INFO", sec)], username=user, password=pwd, db=db_idx)
        res_list = ires.get("results") or []
        pong = res_list[0] if len(res_list) >= 1 else ""
        info_obj = _parse_redis_info_text(str(res_list[1])) if len(res_list) >= 2 else {}
        return {
            "ok": bool(ires.get("ok")),
            "http_status": 200 if ires.get("ok") else 502,
            "body": scrub_value({"host": host, "port": port, "db": db_idx, "pong": pong, "section": sec, "info": info_obj}),
            "error": str(ires.get("error") or ""),
        }

    def _run_redis_commit(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        host = str(self.options.get("host") or "127.0.0.1")
        port = int(self.options.get("port") or 6379)
        user = str(self.options.get("username") or "")
        db_idx = int(self.options.get("db") or 0)
        pwd = _resolve_runtime_secret(self.options, context, env_names=("REDIS_PASSWORD",))
        action = str(args.get("action") or "set").strip().lower()
        key = str(args.get("key") or "").strip()
        if not key:
            return {"ok": False, "http_status": 400, "body": {"error": "key is required"}, "error": "key is required"}
        if action == "set":
            val = str(args.get("value") if args.get("value") is not None else "")
            ttl = int(args.get("ttl_sec") or 0)
            cmd: tuple[Any, ...] = ("SET", key, val, "EX", str(ttl)) if ttl > 0 else ("SET", key, val)
        elif action == "del":
            cmd = ("DEL", key)
        elif action == "expire":
            ttl = max(1, int(args.get("ttl_sec") or 60))
            cmd = ("EXPIRE", key, str(ttl))
        else:
            return {"ok": False, "http_status": 400, "body": {"error": f"unsupported redis action {action!r}"}, "error": f"unsupported action {action!r}"}
        res = redis_resp_execute(host, port, [cmd], username=user, password=pwd, db=db_idx)
        ok = bool(res.get("ok"))
        return {
            "ok": ok,
            "http_status": 200 if ok else 502,
            "body": scrub_value({
                "committed": ok,
                "host": host,
                "port": port,
                "db": db_idx,
                "action": action,
                "key": key,
                "reply": (res.get("results") or [None])[0] if ok else None,
            }),
            "error": str(res.get("error") or ""),
        }

    # ---- SSH ----

    def _run_ssh_read(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        host = str(self.options.get("host") or "localhost")
        port = int(self.options.get("port") or 22)
        user = str(self.options.get("username") or "")
        sess = context.get("session") if isinstance(context.get("session"), Mapping) else {}
        id_file = str(sess.get("identity_file") or self.options.get("identity_file") or "")

        if tool_name == "run_ssh_readonly":
            cmd = str(args.get("command") or "uname -a").strip()
            head = cmd.split()[0] if cmd.split() else ""
            if not head or head not in _SSH_READONLY_ALLOWED_HEADS or _SSH_FORBIDDEN_SHELL_META_RE.search(cmd):
                return {
                    "ok": False,
                    "http_status": 400,
                    "body": {"error": f"command {cmd!r} rejected by readonly allowlist; use run_ssh_command for mutating commands"},
                    "error": "ssh_readonly_command_rejected",
                }
            res = _run_ssh_cmd(host, cmd, username=user, port=port, identity_file=id_file, timeout_sec=10.0)
            return {
                "ok": bool(res.get("ok")),
                "http_status": 200 if res.get("ok") else 502,
                "body": scrub_value({"host": host, "port": port, "command": cmd, **res}),
                "error": str(res.get("error") or ""),
            }

        probe_cmd = "uname -a && uptime && pwd" + (" && df -h /" if args.get("include_disk") else "")
        res = _run_ssh_cmd(host, probe_cmd, username=user, port=port, identity_file=id_file, timeout_sec=10.0)
        return {
            "ok": bool(res.get("ok")),
            "http_status": 200 if res.get("ok") else 502,
            "body": scrub_value({"host": host, "port": port, "username": user, **res}),
            "error": str(res.get("error") or ""),
        }

    def _run_ssh_commit(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        host = str(self.options.get("host") or "localhost")
        port = int(self.options.get("port") or 22)
        user = str(self.options.get("username") or "")
        sess = context.get("session") if isinstance(context.get("session"), Mapping) else {}
        id_file = str(sess.get("identity_file") or self.options.get("identity_file") or "")
        cmd = str(args.get("command") or "").strip()
        if not cmd:
            return {"ok": False, "http_status": 400, "body": {"error": "command is required"}, "error": "command is required"}
        timeout = float(args.get("timeout_sec") or 15.0)
        res = _run_ssh_cmd(host, cmd, username=user, port=port, identity_file=id_file, timeout_sec=timeout)
        ok = bool(res.get("ok"))
        return {
            "ok": ok,
            "http_status": 200 if ok else 502,
            "body": scrub_value({"committed": ok, "host": host, "port": port, "command": cmd, **res}),
            "error": str(res.get("error") or ""),
        }

    # ---- Unix Socket HTTP ----

    def _run_unix_read(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        sock_path = str(self.options.get("socket_path") or "")
        path = str(args.get("path") or self.options.get("default_path") or "/")
        hdrs = _parse_json_arg(args.get("headers_json"), {})
        if not sock_path:
            return {"ok": False, "http_status": 400, "body": {"error": "socket_path missing"}, "error": "socket_path missing"}
        res = unix_socket_http_request(
            sock_path,
            path,
            method="GET",
            headers=hdrs if isinstance(hdrs, Mapping) else None,
            timeout_sec=5.0,
        )
        return {
            "ok": bool(res.get("ok")),
            "http_status": int(res.get("http_status") or 502),
            "body": scrub_value({
                "socket_path": Path(sock_path).name,
                "path": path,
                "http_status": res.get("http_status"),
                "headers": res.get("headers"),
                "data": res.get("json") if res.get("json") is not None else res.get("text"),
                "elapsed_ms": res.get("elapsed_ms"),
            }),
            "error": str(res.get("error") or ""),
        }

    def _run_unix_commit(self, args: dict[str, Any]) -> dict[str, Any]:
        sock_path = str(args.get("socket_path") or self.options.get("socket_path") or "")
        if not sock_path:
            return {"ok": False, "http_status": 400, "body": {"error": "socket_path is required"}, "error": "socket_path is required"}
        method = str(args.get("method") or "POST").upper()
        if method not in ("POST", "PUT", "PATCH", "DELETE"):
            method = "POST"
        path = str(args.get("path") or self.options.get("default_path") or "/")
        payload = _parse_json_arg(args.get("payload_json"), {})
        hdrs = _parse_json_arg(args.get("headers_json"), {})
        res = unix_socket_http_request(
            sock_path,
            path,
            method=method,
            headers=hdrs if isinstance(hdrs, Mapping) else None,
            json_body=payload if method != "DELETE" or payload else None,
            timeout_sec=8.0,
        )
        ok = bool(res.get("ok"))
        return {
            "ok": ok,
            "http_status": int(res.get("http_status") or 502),
            "body": scrub_value({
                "committed": ok,
                "socket_path": Path(sock_path).name,
                "method": method,
                "path": path,
                "http_status": res.get("http_status"),
                "response": res.get("json") if res.get("json") is not None else res.get("text"),
                "elapsed_ms": res.get("elapsed_ms"),
            }),
            "error": str(res.get("error") or ""),
        }

    # ---- LocalProc ----

    def _run_localproc_read(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        pf = str(args.get("proc_filter") if args.get("proc_filter") is not None else (self.options.get("proc_filter") or ""))
        lim = max(1, min(int(args.get("limit", 40)), 200))
        if tool_name == "scan_local_ports":
            ports = _scan_local_tcp_listeners(pf, limit=lim)
            return {"ok": True, "http_status": 200, "body": scrub_value({"proc_filter": pf, "port_count": len(ports), "tcp_listeners": ports})}
        if tool_name == "scan_local_sockets":
            socks = _scan_local_unix_sockets(pf, limit=lim)
            return {"ok": True, "http_status": 200, "body": scrub_value({"proc_filter": pf, "socket_count": len(socks), "unix_sockets": socks})}

        ports = _scan_local_tcp_listeners(pf, limit=lim)
        socks = _scan_local_unix_sockets(pf, limit=lim)
        probes: list[dict[str, Any]] = []
        if bool(args.get("probe_http", False)):
            for p in ports[:3]:
                if p.get("http_url"):
                    hres = http_request(str(p["http_url"]), method="GET", timeout_sec=0.8)
                    probes.append({"url": p["http_url"], "http_status": hres.get("http_status"), "ok": hres.get("ok")})
        return {
            "ok": True,
            "http_status": 200,
            "body": scrub_value({
                "proc_filter": pf,
                "tcp_listeners_count": len(ports),
                "tcp_listeners": ports[:lim],
                "unix_sockets_count": len(socks),
                "unix_sockets": socks[:lim],
                "http_probes": probes,
            }),
        }

    def _run_localproc_commit(self, args: dict[str, Any]) -> dict[str, Any]:
        sock_path = str(args.get("socket_path") or "").strip()
        if sock_path:
            return self._run_unix_commit(args)
        port = int(args.get("port") or 0)
        if port <= 0 or port > 65535:
            return {"ok": False, "http_status": 400, "body": {"error": "provide either valid localhost port (1-65535) or socket_path"}, "error": "port or socket_path required"}
        method = str(args.get("method") or "POST").upper()
        if method not in ("POST", "PUT", "PATCH", "DELETE"):
            method = "POST"
        path = str(args.get("path") or "/")
        if not path.startswith("/"):
            path = "/" + path
        payload = _parse_json_arg(args.get("payload_json"), {})
        url = f"http://127.0.0.1:{port}{path}"
        res = http_request(url, method=method, json_body=payload, timeout_sec=6.0)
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

    # ---- Unified Dispatch ----

    def _dispatch_commit(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        mode = str(self.options.get("mode") or "localproc")
        if mode == "grpc" or tool_name == "invoke_grpc_method":
            return self._grpc_invoke(args, is_write=True)
        if mode == "docker" or tool_name in ("exec_docker_command", "manage_docker_container"):
            return self._run_docker_commit(tool_name, args)
        if mode in ("postgres", "mysql") or tool_name == "execute_db_query":
            return self._run_sql_commit(args, context, mode if mode in ("postgres", "mysql") else "postgres")
        if mode == "redis" or tool_name == "redis_set_del":
            return self._run_redis_commit(args, context)
        if mode == "ssh" or tool_name == "run_ssh_command":
            return self._run_ssh_commit(args, context)
        if mode == "unix" or tool_name == "request_unix_http":
            return self._run_unix_commit(args)
        return self._run_localproc_commit(args)

    def _dispatch_read(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        mode = str(self.options.get("mode") or "localproc")
        if mode == "grpc":
            return self._run_grpc_read(tool_name, args)
        if mode == "docker":
            return self._run_docker_read(tool_name, args)
        if mode in ("postgres", "mysql"):
            return self._run_sql_read(tool_name, args, context, mode)
        if mode == "redis":
            return self._run_redis_read(tool_name, args, context)
        if mode == "ssh":
            return self._run_ssh_read(tool_name, args, context)
        if mode == "unix":
            return self._run_unix_read(tool_name, args)
        return self._run_localproc_read(tool_name, args)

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
        mode = str(self.options.get("mode") or "localproc")
        first_read = {
            "grpc": "list_grpc_services",
            "docker": "list_docker_containers",
            "postgres": "list_db_tables",
            "mysql": "list_db_tables",
            "redis": "inspect_redis_info",
            "ssh": "inspect_ssh_host",
            "unix": "inspect_unix_socket",
            "localproc": "inspect_local_process",
        }.get(mode, "inspect_local_process")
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
