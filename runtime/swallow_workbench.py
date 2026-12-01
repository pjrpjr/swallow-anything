"""Unshackled 0-LLM Swallowing Workbench (`SwallowWorkbench`).

Pure Python 3.12+ standard library only (zero mandatory third-party dependencies).
Provides direct physical inspection, capture, and execution primitives across:
  - Web: Live Chrome CDP (`127.0.0.1:<port>`), RFC 6455 WebSocket network/DOM
    inspection, WebMCP detection, HAR parsing + compact SQLite endpoint indexing,
    Zone A Owner-Private MAIN-world JS RPC (`Runtime.evaluate` / `bb-browser`).
  - macOS: `osascript` (JXA / AppleScript), `/usr/bin/shortcuts`, `agent-desktop`
    Accessibility Tree control, and running Electron/Chromium CDP port discovery.
  - Phone: `adb` devices & DeepLink teleportation, `personal-phone-console/control.sock`
    owner Unix socket JSON-RPC, and `pinky-genesis` / `phone-app-suite` status & recipes.
  - Binary & Protocol: `rea`, `craft-anything-cli`, `fq`, `bbpb`, `wakaru`,
    `ast-grep`, `jadx`, `grpcurl`, and read-only `sqlite3` schema inspection.
"""
from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any, Mapping, Sequence
import urllib.error
import urllib.parse
import urllib.request

PROJ_ROOT = Path(__file__).resolve().parent.parent
if str(PROJ_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJ_ROOT))

from mcpifier.cap_ir import now_utc_iso, scrub_outbound  # noqa: E402
from organs._common import infer_shape  # noqa: E402

CAUSAL_BAZAAR_ROOT = PROJ_ROOT.parent
USER_HOME = Path.home()

# Dynamic tool path search order derived strictly from Path(__file__) and Path.home().
_BINARY_SEARCH_DIRS: tuple[Path, ...] = (
    PROJ_ROOT / "runtime" / "bin",
    PROJ_ROOT / "runtime" / ".venv" / "bin",
    PROJ_ROOT / "runtime" / "node_tools" / "node_modules" / ".bin",
    CAUSAL_BAZAAR_ROOT / "agent-desktop-runtime" / "bin",
    CAUSAL_BAZAAR_ROOT / "mother-browser-executor" / "bin",
    CAUSAL_BAZAAR_ROOT / "eval-rea-craft" / "bin",
    USER_HOME / ".local" / "node24" / "bin",
    USER_HOME / ".local" / "bin",
    Path("/opt/homebrew/bin"),
    Path("/usr/local/bin"),
    Path("/usr/bin"),
)

_PHONE_CONSOLE_DIR = CAUSAL_BAZAAR_ROOT / "personal-phone-console"
_PHONE_CONSOLE_SOCK = _PHONE_CONSOLE_DIR / "control.sock"
_PINKY_GENESIS_DIR = CAUSAL_BAZAAR_ROOT / "pinky-genesis"
_PHONE_APP_SUITE_DIR = CAUSAL_BAZAAR_ROOT / "phone-app-suite"
_CHROME_DEVTOOLS_PORT_FILE = USER_HOME / "Library" / "Application Support" / "Google" / "Chrome" / "DevToolsActivePort"

_STATIC_EXTS = frozenset(
    {
        ".js",
        ".mjs",
        ".cjs",
        ".css",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".avif",
        ".svg",
        ".ico",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".map",
        ".mp4",
        ".webm",
        ".mp3",
        ".wav",
        ".wasm",
    }
)
_STATIC_MIME_PREFIXES = ("image/", "font/", "audio/", "video/", "text/css")
_AUTH_HEADER_RE = re.compile(
    r"(?i)^(authorization|cookie|x-api-key|api-key|x-auth-token|x-csrf-token|x-xsrf-token|x-access-token|x-session-token|token|satoken|.*token.*|.*secret.*|.*auth.*)$"
)
_NON_SECRET_CAPTURE_HEADERS = frozenset(
    {
        "accept",
        "accept-language",
        "content-type",
        "x-requested-with",
        "rsc",
        "next-router-state-tree",
        "apollographql-client-name",
        "apollographql-client-version",
        "trpc-accept",
    }
)
_CAPTCHA_BYPASS_RE = re.compile(
    r"(?i)\b(?:solve[_\s-]*captcha|bypass[_\s-]*captcha|turnstile[_\s-]*bypass|2captcha|anticaptcha|capsolver|recaptcha[_\s-]*solve|hcaptcha[_\s-]*solve)\b"
)
_UUID_SEG_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX_SEG_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_INT_SEG_RE = re.compile(r"^\d{1,20}$")
_JS_FUNC_RE = re.compile(r"^\s*(?:async\s+)?(?:\([^)]*\)\s*=>|[A-Za-z_$][A-Za-z0-9_$]*\s*=>|function\b)")

SUPPORTED_WORKBENCH_OPS: tuple[str, ...] = (
    "inventory",
    "web_cdp_probe",
    "web_traffic_capture",
    "web_main_world_rpc",
    "mac_control",
    "phone_control",
    "binary_protocol_probe",
)

_WEBMCP_PROBE_JS = r"""
(() => {
  const navMC = typeof navigator !== 'undefined' && typeof navigator.modelContext !== 'undefined';
  const docMC = typeof document !== 'undefined' && typeof document.modelContext !== 'undefined';
  const formTools = [];
  if (typeof document !== 'undefined') {
    const nodes = document.querySelectorAll('form[toolname], [toolname]');
    for (const el of Array.from(nodes).slice(0, 25)) {
      formTools.push({
        tag: (el.tagName || '').toLowerCase(),
        toolname: el.getAttribute('toolname') || '',
        tooldescription: (el.getAttribute('tooldescription') || '').slice(0, 160),
        action: (el.getAttribute('action') || '').slice(0, 160),
        method: (el.getAttribute('method') || 'GET').toUpperCase(),
      });
    }
  }
  const frameworks = [];
  if (typeof window !== 'undefined') {
    if (window.__NEXT_DATA__ || document.getElementById('__NEXT_DATA__')) frameworks.push('nextjs');
    if (window.__NUXT__ || window.__NUXT_DATA__) frameworks.push('nuxt');
    if (window.__APOLLO_STATE__) frameworks.push('apollo_graphql');
    if (window.__remixContext) frameworks.push('remix');
    if (window.__next_f) frameworks.push('nextjs_rsc');
  }
  return {
    href: typeof location !== 'undefined' ? String(location.href || '') : '',
    title: typeof document !== 'undefined' ? String(document.title || '') : '',
    readyState: typeof document !== 'undefined' ? String(document.readyState || '') : '',
    webmcp: {
      navigator_modelContext: navMC,
      document_modelContext: docMC,
      declarative_tools: formTools,
      detected: Boolean(navMC || docMC || formTools.length > 0),
    },
    frameworks,
    form_count: typeof document !== 'undefined' ? document.forms.length : 0,
  };
})()
""".strip()


def _scrub_zone_a(value: Any) -> Any:
    """Scrub secrets/credentials/PAN/CVV while preserving owner PII in Zone A."""
    return scrub_outbound(value, preserve_resource_ids=True, scrub_pii=False)


def _combined_path() -> str:
    dirs = [str(d) for d in _BINARY_SEARCH_DIRS if d.exists()]
    sys_path = os.environ.get("PATH", "")
    if sys_path:
        dirs.append(sys_path)
    return os.pathsep.join(dirs)


def resolve_binary(name: str, *, aliases: Sequence[str] = ()) -> str:
    """Resolve an executable across local swallow-anything runtime dirs and PATH."""
    candidates = [name, *aliases]
    path_str = _combined_path()
    for cand in candidates:
        if not cand:
            continue
        p = Path(cand)
        if p.is_absolute() and p.is_file() and os.access(p, os.X_OK):
            return str(p)
        found = shutil.which(cand, path=path_str)
        if found:
            return found
    if name == "agent-browser":
        mbe_bin = CAUSAL_BAZAAR_ROOT / "mother-browser-executor" / "bin"
        if mbe_bin.is_dir():
            matches = sorted(mbe_bin.glob("agent-browser*"), reverse=True)
            for m in matches:
                if m.is_file() and os.access(m, os.X_OK):
                    return str(m)
    return ""


def _run_subprocess(
    argv: Sequence[str],
    *,
    timeout_sec: float = 10.0,
    cwd: str | Path | None = None,
    stdin_bytes: bytes | None = None,
    env_extra: Mapping[str, str] | None = None,
    max_output_bytes: int = 512_000,
) -> dict[str, Any]:
    """Run a bounded subprocess with PGID cleanup and zero hardcoded user paths."""
    env = os.environ.copy()
    env["PATH"] = _combined_path()
    env.setdefault("NO_COLOR", "1")
    if any(env.get(k) for k in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy")):
        env.setdefault("NODE_USE_ENV_PROXY", "1")
    if env_extra:
        for k, v in env_extra.items():
            env[str(k)] = str(v)

    t0 = time.monotonic()
    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(
            list(argv),
            stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(cwd) if cwd else None,
            env=env,
            start_new_session=True,
        )
        out_b, err_b = proc.communicate(input=stdin_bytes, timeout=max(0.2, float(timeout_sec)))
        rc = proc.returncode
        timed_out = False
    except subprocess.TimeoutExpired:
        timed_out = True
        rc = -9
        if proc is not None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
            try:
                out_b, err_b = proc.communicate(timeout=1.0)
            except Exception:
                out_b, err_b = b"", b"timeout"
        else:
            out_b, err_b = b"", b"timeout"
    except OSError as exc:
        return {
            "ok": False,
            "returncode": -1,
            "timed_out": False,
            "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
            "stdout": "",
            "stderr": str(exc),
            "error": str(exc),
        }

    out_s = (out_b or b"")[:max_output_bytes].decode("utf-8", errors="replace")
    err_s = (err_b or b"")[:max_output_bytes].decode("utf-8", errors="replace")
    return {
        "ok": (rc == 0 and not timed_out),
        "returncode": rc,
        "timed_out": timed_out,
        "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
        "stdout": out_s,
        "stderr": err_s,
        "error": ("timeout" if timed_out else (err_s.strip()[:300] if rc != 0 else "")),
    }


def _parse_json_loose(stdout: str) -> Any:
    """Parse JSON from stdout even if CLI emitted prefix log/warning lines."""
    raw = str(stdout or "").strip()
    if not raw:
        return None
    try:
        return json.loads(raw)
    except Exception:
        pass
    lines = raw.splitlines()
    for idx, line in enumerate(lines):
        st = line.lstrip()
        if st.startswith(("{", "[")):
            cand = "\n".join(lines[idx:]).strip()
            try:
                return json.loads(cand)
            except Exception:
                pass
    for line in reversed(lines):
        st = line.strip()
        if st.startswith(("{", "[")):
            try:
                return json.loads(st)
            except Exception:
                pass
    return None


def _local_http_json(url: str, *, method: str = "GET", timeout_sec: float = 2.0) -> tuple[bool, int, Any, str]:
    """Direct loopback HTTP JSON call bypassing any host HTTP/HTTPS proxy."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, method=method.upper())
    try:
        with opener.open(req, timeout=max(0.2, float(timeout_sec))) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            raw = resp.read(2_000_000).decode("utf-8", errors="replace")
            parsed = _parse_json_loose(raw)
            return (200 <= status < 300), status, parsed if parsed is not None else raw, ""
    except urllib.error.HTTPError as exc:
        return False, int(exc.code), None, f"HTTP {exc.code}: {exc.reason}"
    except Exception as exc:
        return False, 0, None, f"{type(exc).__name__}: {exc}"


# ============================================================================
# Pure Stdlib RFC 6455 WebSocket Client for Chrome DevTools Protocol (CDP)
# ============================================================================


class _CDPWebSocket:
    """Minimal RFC 6455 client for local Chrome DevTools Protocol sockets."""

    def __init__(self, ws_url: str, *, timeout_sec: float = 10.0) -> None:
        self.ws_url = ws_url
        self.timeout_sec = max(0.5, float(timeout_sec))
        self._sock: socket.socket | None = None
        self._buf = bytearray()
        self._next_id = 1
        self._events: list[dict[str, Any]] = []

    def __enter__(self) -> "_CDPWebSocket":
        self.connect()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def connect(self) -> None:
        parsed = urllib.parse.urlsplit(self.ws_url)
        if parsed.scheme not in ("ws", "wss"):
            raise ValueError(f"Unsupported WebSocket scheme: {parsed.scheme!r}")
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "wss" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        raw_sock = socket.create_connection((host, port), timeout=self.timeout_sec)
        raw_sock.settimeout(self.timeout_sec)
        if parsed.scheme == "wss":
            ctx = ssl.create_default_context()
            raw_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        self._sock = raw_sock

        key_b64 = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        host_hdr = f"{host}:{port}" if parsed.port else host
        handshake = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key_b64}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        ).encode("ascii")
        self._sock.sendall(handshake)

        # Read HTTP upgrade response headers cleanly
        header_end = -1
        while header_end == -1:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise ConnectionError("CDP WebSocket closed during handshake")
            self._buf.extend(chunk)
            header_end = self._buf.find(b"\r\n\r\n")
            if len(self._buf) > 65536:
                raise ConnectionError("Oversized WebSocket handshake response")

        header_bytes = bytes(self._buf[:header_end])
        del self._buf[: header_end + 4]
        status_line = header_bytes.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        if " 101 " not in status_line:
            raise ConnectionError(f"CDP WebSocket upgrade failed: {status_line}")

        expected_accept = base64.b64encode(
            hashlib.sha1((key_b64 + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        hdr_text = header_bytes.decode("latin-1", errors="replace")
        accept_ok = False
        for line in hdr_text.splitlines()[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                if k.strip().lower() == "sec-websocket-accept" and v.strip() == expected_accept:
                    accept_ok = True
                    break
        if not accept_ok:
            raise ConnectionError("Invalid Sec-WebSocket-Accept from CDP endpoint")

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._send_frame(0x8, b"")
            except Exception:
                pass
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None

    def _read_exact(self, n: int, deadline: float) -> bytes:
        assert self._sock is not None
        while len(self._buf) < n:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("CDP WebSocket read timed out")
            self._sock.settimeout(min(remaining, 1.0))
            try:
                chunk = self._sock.recv(max(4096, n - len(self._buf)))
            except socket.timeout:
                if time.monotonic() >= deadline:
                    raise TimeoutError("CDP WebSocket read timed out")
                continue
            if not chunk:
                raise EOFError("CDP WebSocket closed by peer")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        assert self._sock is not None
        first_byte = 0x80 | (opcode & 0x0F)
        mask_key = secrets.token_bytes(4)
        length = len(payload)
        header = bytearray([first_byte])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
        self._sock.sendall(bytes(header) + masked)

    def _recv_message(self, deadline: float) -> str | None:
        fragments: list[bytes] = []
        msg_opcode: int | None = None
        while True:
            b1, b2 = self._read_exact(2, deadline)
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                (length,) = struct.unpack("!H", self._read_exact(2, deadline))
            elif length == 127:
                (length,) = struct.unpack("!Q", self._read_exact(8, deadline))
            if length > 32 * 1024 * 1024:
                raise ValueError(f"Oversized CDP frame: {length}")
            mask_key = self._read_exact(4, deadline) if masked else b""
            payload = self._read_exact(length, deadline) if length else b""
            if masked and payload:
                payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))

            if opcode == 0x9:  # ping -> pong
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:  # pong
                continue
            if opcode == 0x8:  # close
                return None

            if opcode != 0x0:
                msg_opcode = opcode
            fragments.append(payload)
            if fin:
                full = b"".join(fragments)
                if msg_opcode == 0x1 or msg_opcode is None:
                    return full.decode("utf-8", errors="replace")
                return full.decode("utf-8", errors="replace")

    def send_command(
        self,
        method: str,
        params: Mapping[str, Any] | None = None,
        *,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        frame = json.dumps({"id": req_id, "method": method, "params": dict(params or {})}, ensure_ascii=False)
        self._send_frame(0x1, frame.encode("utf-8"))
        deadline = time.monotonic() + max(0.5, float(timeout_sec or self.timeout_sec))
        while True:
            raw = self._recv_message(deadline)
            if raw is None:
                raise EOFError("CDP WebSocket closed before command reply")
            try:
                msg = json.loads(raw)
            except Exception:
                continue
            if not isinstance(msg, dict):
                continue
            if msg.get("id") == req_id:
                return msg
            if "method" in msg:
                self._events.append(msg)

    def drain_events(self) -> list[dict[str, Any]]:
        out = list(self._events)
        self._events.clear()
        return out

    def collect_events(self, duration_sec: float = 5.0, *, max_events: int = 800) -> list[dict[str, Any]]:
        events = self.drain_events()
        deadline = time.monotonic() + max(0.1, float(duration_sec))
        while len(events) < max_events and time.monotonic() < deadline:
            try:
                raw = self._recv_message(deadline)
            except (TimeoutError, EOFError):
                break
            if raw is None:
                break
            try:
                msg = json.loads(raw)
            except Exception:
                continue
            if isinstance(msg, dict) and "method" in msg:
                events.append(msg)
        return events


# ============================================================================
# Traffic Normalization, Schema Inference, & Compact SQLite Endpoint Indexing
# ============================================================================


def _is_static_request(url: str, mime_type: str = "", resource_type: str = "") -> bool:
    rt = resource_type.strip().lower()
    if rt in ("image", "stylesheet", "font", "media", "manifest", "ping", "cspviolationreport"):
        return True
    mt = mime_type.strip().lower().split(";", 1)[0]
    if mt and any(mt.startswith(p) for p in _STATIC_MIME_PREFIXES):
        return True
    parsed = urllib.parse.urlsplit(url)
    path_low = (parsed.path or "").lower()
    for ext in _STATIC_EXTS:
        if path_low.endswith(ext):
            return True
    return False


def _normalize_path_template(path: str) -> tuple[str, list[str]]:
    """Convert concrete IDs/UUIDs/hashes in URL paths into named `{param}` templates."""
    if not path or path == "/":
        return "/", []
    parts = path.split("/")
    out_parts: list[str] = []
    params: list[str] = []
    seen_names: dict[str, int] = {}

    def _unique(base: str) -> str:
        cnt = seen_names.get(base, 0) + 1
        seen_names[base] = cnt
        return base if cnt == 1 else f"{base}_{cnt}"

    for idx, seg in enumerate(parts):
        if not seg:
            out_parts.append("")
            continue
        if seg.startswith("{") and seg.endswith("}") and len(seg) > 2:
            pname = re.sub(r"[^a-zA-Z0-9_]", "_", seg[1:-1]).strip("_") or "id"
            out_parts.append("{" + pname + "}")
            if pname not in params:
                params.append(pname)
            continue
        prev = parts[idx - 1].lower() if idx > 0 else ""
        prev_stem = re.sub(r"[^a-z0-9]+", "_", prev).strip("_")
        if prev_stem.endswith("s") and len(prev_stem) > 3:
            prev_stem = prev_stem[:-1]
        if _UUID_SEG_RE.match(seg):
            pname = _unique(f"{prev_stem}_id" if prev_stem and prev_stem not in ("api", "v1", "v2", "v3") else "uuid")
            out_parts.append("{" + pname + "}")
            params.append(pname)
        elif _INT_SEG_RE.match(seg):
            pname = _unique(f"{prev_stem}_id" if prev_stem and prev_stem not in ("api", "v1", "v2", "v3") else "id")
            out_parts.append("{" + pname + "}")
            params.append(pname)
        elif _HEX_SEG_RE.match(seg):
            pname = _unique(f"{prev_stem}_hash" if prev_stem and prev_stem not in ("api", "v1", "v2", "v3") else "hash")
            out_parts.append("{" + pname + "}")
            params.append(pname)
        else:
            out_parts.append(seg)
    return "/".join(out_parts) or "/", params


def _detect_protocol_flavor(
    url: str,
    headers: Mapping[str, str],
    body_obj: Any,
    mime_type: str = "",
) -> tuple[str, str]:
    """Identify GraphQL / tRPC / RSC / WebSocket / REST-JSON flavor and optional op name."""
    parsed = urllib.parse.urlsplit(url)
    path_low = (parsed.path or "").lower()
    if parsed.scheme in ("ws", "wss"):
        return "websocket", ""
    hdr_low = {str(k).lower(): str(v) for k, v in headers.items()}
    if "rsc" in hdr_low or "_rsc=" in (parsed.query or "") or "text/x-component" in mime_type.lower():
        return "rsc", ""
    if "/trpc/" in path_low or "trpc-accept" in hdr_low:
        op = path_low.split("/trpc/", 1)[-1].strip("/")
        return "trpc", op[:64]
    if "graphql" in path_low or (isinstance(body_obj, Mapping) and ("query" in body_obj or "operationName" in body_obj)):
        op = ""
        if isinstance(body_obj, Mapping):
            op = str(body_obj.get("operationName") or "").strip()
            if not op and isinstance(body_obj.get("query"), str):
                m = re.search(r"\b(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)", body_obj["query"])
                if m:
                    op = m.group(1)
        return "graphql", op[:64]
    if "json" in mime_type.lower() or isinstance(body_obj, (dict, list)):
        return "rest_json", ""
    return "http", ""


def _compact_sample(value: Any, *, max_chars: int = 1200) -> Any:
    """Scrub and truncate a sample payload so captures never dump megabytes into context."""
    cleaned = _scrub_zone_a(value)
    if isinstance(cleaned, str):
        return cleaned[:max_chars]
    try:
        raw = json.dumps(cleaned, ensure_ascii=False)
        if len(raw) <= max_chars:
            return cleaned
    except Exception:
        pass
    return infer_shape(cleaned, max_bytes=max_chars)


def _headers_to_map(raw_headers: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(raw_headers, Mapping):
        for k, v in raw_headers.items():
            out[str(k)] = str(v)
    elif isinstance(raw_headers, list):
        for item in raw_headers:
            if isinstance(item, Mapping) and item.get("name"):
                out[str(item["name"])] = str(item.get("value") or "")
    return out


def _extract_auth_and_safe_headers(headers: Mapping[str, str]) -> tuple[list[str], dict[str, str]]:
    auth_names: list[str] = []
    safe_headers: dict[str, str] = {}
    for k, v in headers.items():
        ks = str(k).strip()
        kl = ks.lower()
        if _AUTH_HEADER_RE.match(ks):
            if ks not in auth_names:
                auth_names.append(ks)
        elif kl in _NON_SECRET_CAPTURE_HEADERS:
            safe_headers[ks] = str(v)[:180]
    return sorted(set(auth_names)), safe_headers


def _write_endpoints_sqlite(db_path: Path, endpoints: Sequence[Mapping[str, Any]]) -> str:
    """Persist compact endpoint catalog into a queryable SQLite index."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS endpoints (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                method TEXT NOT NULL,
                host TEXT NOT NULL,
                path_template TEXT NOT NULL,
                protocol TEXT NOT NULL,
                operation TEXT NOT NULL,
                http_status INTEGER,
                hit_count INTEGER NOT NULL,
                auth_headers_json TEXT NOT NULL,
                query_params_json TEXT NOT NULL,
                body_shape_json TEXT NOT NULL,
                response_shape_json TEXT NOT NULL,
                sample_url TEXT NOT NULL
            )
            """
        )
        conn.execute("DELETE FROM endpoints")
        for ep in endpoints:
            conn.execute(
                """
                INSERT INTO endpoints (
                    method, host, path_template, protocol, operation, http_status,
                    hit_count, auth_headers_json, query_params_json, body_shape_json,
                    response_shape_json, sample_url
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(ep.get("method") or "GET"),
                    str(ep.get("host") or ""),
                    str(ep.get("path_template") or "/"),
                    str(ep.get("protocol") or "http"),
                    str(ep.get("operation") or ""),
                    int(ep.get("http_status") or 0),
                    int(ep.get("hit_count") or 1),
                    json.dumps(ep.get("auth_header_names") or [], ensure_ascii=False),
                    json.dumps(ep.get("query_params") or {}, ensure_ascii=False),
                    json.dumps(ep.get("body_shape") or {}, ensure_ascii=False),
                    json.dumps(ep.get("response_shape") or {}, ensure_ascii=False),
                    str(ep.get("sample_url") or "")[:400],
                ),
            )
        conn.commit()
    finally:
        conn.close()
    try:
        os.chmod(db_path, 0o600)
    except OSError:
        pass
    return str(db_path)


def _catalog_exchanges(
    raw_exchanges: Sequence[Mapping[str, Any]],
    *,
    filter_domain: str = "",
    max_endpoints: int = 80,
) -> list[dict[str, Any]]:
    """Group raw HTTP/WS exchanges into a deduplicated, secret-free endpoint catalog."""
    filt = filter_domain.strip().lower()
    grouped: dict[tuple[str, str, str, str], dict[str, Any]] = {}

    for ex in raw_exchanges:
        url = str(ex.get("url") or "").strip()
        if not url or not url.startswith(("http://", "https://", "ws://", "wss://")):
            continue
        parsed = urllib.parse.urlsplit(url)
        host = (parsed.hostname or "").lower()
        if filt and filt not in host and filt not in url.lower():
            continue
        mime = str(ex.get("mime_type") or "")
        rtype = str(ex.get("resource_type") or "")
        if _is_static_request(url, mime, rtype):
            continue

        method = str(ex.get("method") or "GET").upper()
        req_headers = _headers_to_map(ex.get("headers"))
        auth_names, safe_headers = _extract_auth_and_safe_headers(req_headers)

        raw_body = ex.get("body")
        body_obj: Any = None
        if isinstance(raw_body, (dict, list)):
            body_obj = raw_body
        elif isinstance(raw_body, str) and raw_body.strip():
            body_obj = _parse_json_loose(raw_body)
            if body_obj is None:
                # Try form-urlencoded
                if "application/x-www-form-urlencoded" in (req_headers.get("content-type") or req_headers.get("Content-Type") or "").lower():
                    body_obj = {k: (v[0] if len(v) == 1 else v) for k, v in urllib.parse.parse_qs(raw_body).items()}
                else:
                    body_obj = raw_body[:600]

        raw_resp = ex.get("response_body")
        resp_obj: Any = None
        if isinstance(raw_resp, (dict, list)):
            resp_obj = raw_resp
        elif isinstance(raw_resp, str) and raw_resp.strip():
            resp_obj = _parse_json_loose(raw_resp)
            if resp_obj is None:
                resp_obj = raw_resp[:600]

        protocol, op_name = _detect_protocol_flavor(url, req_headers, body_obj, mime)
        path_tpl, path_params = _normalize_path_template(parsed.path or "/")
        qpairs = urllib.parse.parse_qs(parsed.query or "", keep_blank_values=True)
        query_params = {k: (v[0] if len(v) == 1 else v) for k, v in qpairs.items()}

        key = (method, host, path_tpl, op_name)
        if key not in grouped:
            if len(grouped) >= max_endpoints:
                continue
            scheme_host = f"{parsed.scheme}://{parsed.netloc}"
            grouped[key] = {
                "method": method,
                "url": f"{scheme_host}{path_tpl}",
                "sample_url": f"{scheme_host}{parsed.path}",
                "base_url": scheme_host,
                "host": host,
                "path_template": path_tpl,
                "path_params": path_params,
                "protocol": protocol,
                "operation": op_name,
                "http_status": int(ex.get("http_status") or 0),
                "mime_type": mime.split(";", 1)[0],
                "hit_count": 1,
                "auth_header_names": auth_names,
                "headers": safe_headers,
                "query_params": _scrub_zone_a(query_params),
                "body_shape": infer_shape(_scrub_zone_a(body_obj), max_bytes=1024) if body_obj is not None else None,
                "body_sample": _compact_sample(body_obj, max_chars=1000) if body_obj is not None else None,
                "response_shape": infer_shape(_scrub_zone_a(resp_obj), max_bytes=1024) if resp_obj is not None else None,
                "response_sample": _compact_sample(resp_obj, max_chars=1000) if resp_obj is not None else None,
            }
        else:
            entry = grouped[key]
            entry["hit_count"] = int(entry["hit_count"]) + 1
            for ah in auth_names:
                if ah not in entry["auth_header_names"]:
                    entry["auth_header_names"].append(ah)
            if not entry["http_status"] and ex.get("http_status"):
                entry["http_status"] = int(ex["http_status"])
            if entry["body_sample"] is None and body_obj is not None:
                entry["body_shape"] = infer_shape(_scrub_zone_a(body_obj), max_bytes=1024)
                entry["body_sample"] = _compact_sample(body_obj, max_chars=1000)
            if entry["response_sample"] is None and resp_obj is not None:
                entry["response_shape"] = infer_shape(_scrub_zone_a(resp_obj), max_bytes=1024)
                entry["response_sample"] = _compact_sample(resp_obj, max_chars=1000)

    return sorted(grouped.values(), key=lambda e: (-int(e["hit_count"]), str(e["host"]), str(e["path_template"]), str(e["method"])))


# ============================================================================
# SwallowWorkbench Class
# ============================================================================


class SwallowWorkbench:
    """Unshackled 0-LLM physical workbench across Web, macOS, Phone, and Binary/Protocol surfaces."""

    def __init__(self, *, default_cdp_port: int = 9222) -> None:
        self.default_cdp_port = int(default_cdp_port)

    # -------------------- 1. Weapon Inventory --------------------

    def _probe_opencli_status(self) -> dict[str, Any]:
        bin_path = resolve_binary("opencli")
        if not bin_path:
            return {"available": False, "path": "", "bridge_running": False, "extension_connected": False}
        res = _run_subprocess([bin_path, "daemon", "status"], timeout_sec=3.0)
        parsed = _parse_json_loose(res.get("stdout") or "")
        data = parsed.get("data") if isinstance(parsed, Mapping) and isinstance(parsed.get("data"), Mapping) else (parsed if isinstance(parsed, Mapping) else {})
        return {
            "available": True,
            "path": bin_path,
            "bridge_running": bool(data.get("running", False)),
            "port": int(data.get("port") or 19825),
            "extension_connected": bool(data.get("extensionConnected", False)),
            "daemon_version": str(data.get("daemonVersion") or ""),
        }

    def _probe_bb_browser_status(self) -> dict[str, Any]:
        bin_path = resolve_binary("bb-browser")
        if not bin_path:
            return {"available": False, "path": "", "running": False}
        res = _run_subprocess([bin_path, "status", "--json"], timeout_sec=3.0)
        parsed = _parse_json_loose(res.get("stdout") or "")
        running = False
        if isinstance(parsed, Mapping):
            data = parsed.get("data") if isinstance(parsed.get("data"), Mapping) else parsed
            running = bool(data.get("running") or data.get("connected") or parsed.get("ok"))
        return {
            "available": True,
            "path": bin_path,
            "running": running,
            "status_detail": _scrub_zone_a(parsed) if isinstance(parsed, Mapping) else (res.get("stdout") or "").strip()[:160],
        }

    def _probe_cdp_summary(self, port: int) -> dict[str, Any]:
        ok_v, st_v, ver_obj, err_v = _local_http_json(f"http://127.0.0.1:{port}/json/version", timeout_sec=1.5)
        ok_t, _, tabs_obj, _ = _local_http_json(f"http://127.0.0.1:{port}/json", timeout_sec=1.5) if ok_v else (False, 0, None, "")
        tabs: list[dict[str, Any]] = []
        if ok_t and isinstance(tabs_obj, list):
            for t in tabs_obj:
                if isinstance(t, Mapping) and t.get("type") == "page":
                    tabs.append({
                        "id": str(t.get("id") or ""),
                        "title": str(t.get("title") or "")[:120],
                        "url": str(t.get("url") or "")[:200],
                    })
        return {
            "reachable": bool(ok_v and isinstance(ver_obj, Mapping)),
            "port": port,
            "http_status": st_v,
            "browser": str(ver_obj.get("Browser") or "") if isinstance(ver_obj, Mapping) else "",
            "protocol_version": str(ver_obj.get("Protocol-Version") or "") if isinstance(ver_obj, Mapping) else "",
            "tab_count": len(tabs),
            "tabs": tabs[:12],
            "devtools_active_port_file": _CHROME_DEVTOOLS_PORT_FILE.exists(),
            "error": "" if ok_v else err_v,
        }

    def _probe_adb_devices(self) -> dict[str, Any]:
        bin_path = resolve_binary("adb")
        if not bin_path:
            return {"available": False, "path": "", "device_count": 0, "devices": []}
        res = _run_subprocess([bin_path, "devices", "-l"], timeout_sec=3.0)
        devices: list[dict[str, Any]] = []
        for line in (res.get("stdout") or "").splitlines():
            st = line.strip()
            if not st or st.startswith("List of devices") or st.startswith("*"):
                continue
            parts = st.split()
            if len(parts) < 2:
                continue
            entry: dict[str, Any] = {"serial": parts[0], "state": parts[1]}
            for kv in parts[2:]:
                if ":" in kv:
                    k, v = kv.split(":", 1)
                    entry[k] = v
            devices.append(entry)
        return {
            "available": True,
            "path": bin_path,
            "ok": bool(res.get("ok")),
            "device_count": len(devices),
            "devices": devices,
        }

    def _probe_phone_console_socket(self) -> dict[str, Any]:
        sock = _PHONE_CONSOLE_SOCK
        exists = sock.exists()
        is_sock = False
        if exists:
            try:
                is_sock = stat.S_ISSOCK(sock.lstat().st_mode)
            except OSError:
                is_sock = False
        ping_ok = False
        ping_state = ""
        if is_sock:
            ping = self._console_socket_rpc({"op": "status"}, timeout_sec=2.0)
            ping_ok = bool(ping.get("ok"))
            if isinstance(ping.get("result"), Mapping):
                ping_state = str(ping["result"].get("state") or "")
        return {
            "available": bool(is_sock),
            "path": str(sock),
            "responsive": ping_ok,
            "state": ping_state,
        }

    def inventory(self, *, cdp_port: int | None = None, fast: bool = False) -> dict[str, Any]:
        """Fast report of all live available local weapons across Web/Mac/Phone/Binary surfaces."""
        t0 = time.monotonic()
        port = int(cdp_port or self.default_cdp_port)

        if fast:
            opencli_info = {"available": bool(resolve_binary("opencli")), "path": resolve_binary("opencli")}
            bb_info = {"available": bool(resolve_binary("bb-browser")), "path": resolve_binary("bb-browser")}
            cdp_info = self._probe_cdp_summary(port)
            adb_info = {"available": bool(resolve_binary("adb")), "path": resolve_binary("adb")}
            sock_info = {"available": _PHONE_CONSOLE_SOCK.exists(), "path": str(_PHONE_CONSOLE_SOCK)}
        else:
            with ThreadPoolExecutor(max_workers=5) as pool:
                f_opencli = pool.submit(self._probe_opencli_status)
                f_bb = pool.submit(self._probe_bb_browser_status)
                f_cdp = pool.submit(self._probe_cdp_summary, port)
                f_adb = pool.submit(self._probe_adb_devices)
                f_sock = pool.submit(self._probe_phone_console_socket)
                opencli_info = f_opencli.result()
                bb_info = f_bb.result()
                cdp_info = f_cdp.result()
                adb_info = f_adb.result()
                sock_info = f_sock.result()

        def _bin_entry(name: str, *aliases: str) -> dict[str, Any]:
            p = resolve_binary(name, aliases=aliases)
            return {"available": bool(p), "path": p}

        weapons: dict[str, Any] = {
            "opencli": opencli_info,
            "bb_browser": bb_info,
            "chrome_cdp": cdp_info,
            "agent_browser": _bin_entry("agent-browser", "agent-browser-0.43.0"),
            "agent_desktop": _bin_entry("agent-desktop"),
            "osascript": _bin_entry("osascript"),
            "shortcuts": _bin_entry("shortcuts"),
            "adb": adb_info,
            "phone_console_socket": sock_info,
            "pinky_genesis": {
                "available": (_PINKY_GENESIS_DIR / "pinky_genesis_engine.py").is_file(),
                "dir": str(_PINKY_GENESIS_DIR),
                "has_manifest": (_PINKY_GENESIS_DIR / "manifest.json").is_file(),
            },
            "phone_app_suite": {
                "available": _PHONE_APP_SUITE_DIR.is_dir(),
                "dir": str(_PHONE_APP_SUITE_DIR),
                "has_playbooks": (_PHONE_APP_SUITE_DIR / "playbooks.json").is_file(),
                "has_header_ocr": (_PHONE_APP_SUITE_DIR / "header_ocr.swift").is_file(),
            },
            "rea": _bin_entry("rea"),
            "craft": _bin_entry("craft-anything-cli"),
            "fq": _bin_entry("fq"),
            "bbpb": _bin_entry("bbpb"),
            "wakaru": _bin_entry("wakaru"),
            "ast_grep": _bin_entry("ast-grep", "sg"),
            "jadx": _bin_entry("jadx"),
            "mitmdump": _bin_entry("mitmdump"),
            "grpcurl": _bin_entry("grpcurl"),
            "sqlite3": _bin_entry("sqlite3"),
        }

        avail = [k for k, v in weapons.items() if bool(v.get("available") or v.get("reachable"))]
        missing = [k for k in weapons if k not in avail]
        return _scrub_zone_a(
            {
                "ok": True,
                "zone": "zone_a_owner_private",
                "timestamp": now_utc_iso(),
                "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
                "weapons": weapons,
                "summary": {
                    "available_count": len(avail),
                    "total_count": len(weapons),
                    "available": avail,
                    "missing": missing,
                },
            }
        )

    # -------------------- 2. Web CDP Probe & WebMCP Detection --------------------

    def _cdp_list_tabs(self, port: int, *, timeout_sec: float = 2.0) -> tuple[bool, list[dict[str, Any]], str]:
        ok, _, tabs_raw, err = _local_http_json(f"http://127.0.0.1:{port}/json", timeout_sec=timeout_sec)
        if not ok or not isinstance(tabs_raw, list):
            return False, [], err or "CDP /json unavailable"
        pages = [dict(t) for t in tabs_raw if isinstance(t, Mapping) and t.get("type") == "page"]
        return True, pages, ""

    @staticmethod
    def _match_tab(tabs: Sequence[Mapping[str, Any]], query: str) -> dict[str, Any] | None:
        if not tabs:
            return None
        q = str(query or "").strip().lower()
        if not q:
            for t in tabs:
                u = str(t.get("url") or "").lower()
                if u.startswith(("http://", "https://")):
                    return dict(t)
            return dict(tabs[0])

        q_host = urllib.parse.urlsplit(q).hostname if "://" in q else ""
        # Exact ID or exact URL first
        for t in tabs:
            if str(t.get("id") or "").lower() == q or str(t.get("url") or "").lower() == q:
                return dict(t)
        # Substring URL / host / title match
        for t in tabs:
            u = str(t.get("url") or "").lower()
            title = str(t.get("title") or "").lower()
            if q in u or (q_host and q_host in u) or q in title:
                return dict(t)
        return None

    def web_cdp_probe(
        self,
        url: str = "",
        port: int = 9222,
        *,
        open_if_missing: bool = False,
        timeout_sec: float = 8.0,
    ) -> dict[str, Any]:
        """Inspect live Chrome CDP tabs, detect WebMCP, focus/open target tab, or fall back cleanly."""
        port = int(port or self.default_cdp_port)
        ok_v, _, ver_obj, err_v = _local_http_json(f"http://127.0.0.1:{port}/json/version", timeout_sec=2.0)
        ok_tabs, pages, err_tabs = self._cdp_list_tabs(port, timeout_sec=2.0) if ok_v else (False, [], err_v)

        if ok_v and ok_tabs and isinstance(ver_obj, Mapping):
            matched = self._match_tab(pages, url)
            opened_new = False
            if url and matched is None and open_if_missing:
                target_u = url if "://" in url else f"https://{url}"
                enc = urllib.parse.quote(target_u, safe=":/?&=%#")
                ok_new, _, new_tab, _ = _local_http_json(f"http://127.0.0.1:{port}/json/new?{enc}", method="PUT", timeout_sec=3.0)
                if not ok_new:
                    ok_new, _, new_tab, _ = _local_http_json(f"http://127.0.0.1:{port}/json/new?{enc}", method="GET", timeout_sec=3.0)
                if ok_new and isinstance(new_tab, Mapping):
                    matched = dict(new_tab)
                    pages.append(matched)
                    opened_new = True
                    time.sleep(0.8)

            if matched and matched.get("id") and url:
                _local_http_json(f"http://127.0.0.1:{port}/json/activate/{matched['id']}", timeout_sec=1.5)

            page_meta: dict[str, Any] = {}
            webmcp_info: dict[str, Any] = {"detected": False}
            if matched and matched.get("webSocketDebuggerUrl"):
                try:
                    with _CDPWebSocket(str(matched["webSocketDebuggerUrl"]), timeout_sec=timeout_sec) as ws:
                        reply = ws.send_command(
                            "Runtime.evaluate",
                            {
                                "expression": _WEBMCP_PROBE_JS,
                                "returnByValue": True,
                                "awaitPromise": False,
                            },
                            timeout_sec=min(5.0, timeout_sec),
                        )
                        val = ((reply.get("result") or {}).get("result") or {}).get("value")
                        if isinstance(val, Mapping):
                            page_meta = dict(val)
                            if isinstance(val.get("webmcp"), Mapping):
                                webmcp_info = dict(val["webmcp"])
                except Exception as exc:
                    page_meta = {"probe_error": f"{type(exc).__name__}: {exc}"}

            compact_tabs = [
                {"id": str(t.get("id") or ""), "title": str(t.get("title") or "")[:120], "url": str(t.get("url") or "")[:240]}
                for t in pages[:25]
            ]
            return _scrub_zone_a(
                {
                    "ok": True,
                    "transport": "chrome_cdp",
                    "cdp_reachable": True,
                    "port": port,
                    "browser": str(ver_obj.get("Browser") or ""),
                    "tab_count": len(pages),
                    "tabs": compact_tabs,
                    "matched_tab": (
                        {
                            "id": str(matched.get("id") or ""),
                            "title": str(matched.get("title") or "")[:120],
                            "url": str(matched.get("url") or "")[:240],
                            "opened_new": opened_new,
                        }
                        if matched
                        else None
                    ),
                    "webmcp": webmcp_info,
                    "page_meta": page_meta,
                }
            )

        # Fallback 1: bb-browser
        bb_bin = resolve_binary("bb-browser")
        if bb_bin:
            res = _run_subprocess([bb_bin, "tab", "list", "--json"], timeout_sec=min(5.0, timeout_sec))
            parsed = _parse_json_loose(res.get("stdout") or "")
            if res.get("ok") and parsed is not None:
                raw_tabs = parsed.get("data") if isinstance(parsed, Mapping) else parsed
                bb_tabs = raw_tabs if isinstance(raw_tabs, list) else []
                return _scrub_zone_a(
                    {
                        "ok": True,
                        "transport": "bb_browser",
                        "cdp_reachable": False,
                        "port": port,
                        "cdp_error": err_tabs,
                        "fallback_used": "bb-browser",
                        "tab_count": len(bb_tabs),
                        "tabs": bb_tabs[:20],
                        "webmcp": {"detected": False, "note": "probe via bb-browser eval if target tab is active"},
                    }
                )

        # Fallback 2: agent-browser availability report
        ab_bin = resolve_binary("agent-browser", aliases=("agent-browser-0.43.0",))
        return _scrub_zone_a(
            {
                "ok": False,
                "transport": "agent_browser_available" if ab_bin else "unavailable",
                "cdp_reachable": False,
                "port": port,
                "cdp_error": err_tabs or err_v,
                "fallback_used": "agent-browser" if ab_bin else "",
                "agent_browser_path": ab_bin,
                "bb_browser_path": bb_bin,
                "tabs": [],
                "webmcp": {"detected": False},
                "hint": f"Start Chrome with --remote-debugging-port={port}, or start bb-browser daemon, or use agent-browser.",
            }
        )

    # -------------------- 3. Web Traffic Capture (CDP WebSocket + HAR) --------------------

    def _parse_har_file(self, har_path: str) -> tuple[list[dict[str, Any]], str]:
        p = Path(har_path).expanduser()
        if not p.is_file():
            return [], f"HAR file not found: {p}"
        try:
            raw = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        except Exception as exc:
            return [], f"Invalid HAR JSON: {exc}"
        entries = ((raw.get("log") or {}).get("entries") or []) if isinstance(raw, Mapping) else []
        exchanges: list[dict[str, Any]] = []
        for entry in entries:
            if not isinstance(entry, Mapping):
                continue
            req = entry.get("request") if isinstance(entry.get("request"), Mapping) else {}
            resp = entry.get("response") if isinstance(entry.get("response"), Mapping) else {}
            content = resp.get("content") if isinstance(resp.get("content"), Mapping) else {}
            post_data = req.get("postData") if isinstance(req.get("postData"), Mapping) else {}
            resp_text = content.get("text")
            if isinstance(resp_text, str) and content.get("encoding") == "base64":
                try:
                    resp_text = base64.b64decode(resp_text).decode("utf-8", errors="replace")
                except Exception:
                    pass
            exchanges.append(
                {
                    "method": str(req.get("method") or "GET").upper(),
                    "url": str(req.get("url") or ""),
                    "headers": req.get("headers") or [],
                    "body": post_data.get("text"),
                    "http_status": int(resp.get("status") or 0),
                    "mime_type": str(content.get("mimeType") or ""),
                    "response_body": resp_text,
                    "resource_type": str(entry.get("_resourceType") or ""),
                }
            )
        return exchanges, ""

    def web_traffic_capture(
        self,
        url: str = "",
        *,
        port: int = 9222,
        har_path: str = "",
        wait_sec: float = 5.0,
        filter_domain: str = "",
        max_endpoints: int = 80,
        sqlite_index_path: str = "",
    ) -> dict[str, Any]:
        """Capture live CDP network XHR/Fetch/GraphQL/tRPC/RSC/WS exchanges OR parse a HAR file."""
        t0 = time.monotonic()
        port = int(port or self.default_cdp_port)
        eff_filter = filter_domain.strip()
        if not eff_filter and url and "://" in url:
            eff_filter = (urllib.parse.urlsplit(url).hostname or "").strip()

        # Mode A: HAR File Parsing
        if har_path:
            exchanges, err = self._parse_har_file(har_path)
            if err:
                return {"ok": False, "source": "har", "har_path": str(har_path), "error": err, "endpoints": []}
            endpoints = _catalog_exchanges(exchanges, filter_domain=eff_filter, max_endpoints=max_endpoints)
            db_written = ""
            if sqlite_index_path:
                db_written = _write_endpoints_sqlite(Path(sqlite_index_path).expanduser(), endpoints)
            return _scrub_zone_a(
                {
                    "ok": True,
                    "source": "har",
                    "har_path": str(Path(har_path).expanduser()),
                    "raw_exchange_count": len(exchanges),
                    "endpoint_count": len(endpoints),
                    "endpoints": endpoints,
                    "sqlite_index_path": db_written,
                    "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
                }
            )

        # Mode B: Live Chrome CDP RFC 6455 Network Capture
        ok_tabs, pages, err_tabs = self._cdp_list_tabs(port, timeout_sec=2.0)
        if ok_tabs and pages:
            matched = self._match_tab(pages, url)
            if url and matched is None:
                target_u = url if "://" in url else f"https://{url}"
                enc = urllib.parse.quote(target_u, safe=":/?&=%#")
                ok_new, _, new_tab, _ = _local_http_json(f"http://127.0.0.1:{port}/json/new?{enc}", method="PUT", timeout_sec=3.0)
                if not ok_new:
                    ok_new, _, new_tab, _ = _local_http_json(f"http://127.0.0.1:{port}/json/new?{enc}", method="GET", timeout_sec=3.0)
                if ok_new and isinstance(new_tab, Mapping):
                    matched = dict(new_tab)
            if matched is None:
                matched = pages[0]

            ws_url = str(matched.get("webSocketDebuggerUrl") or "")
            if ws_url:
                req_map: dict[str, dict[str, Any]] = {}
                ws_map: dict[str, dict[str, Any]] = {}
                finished_ids: list[str] = []
                try:
                    with _CDPWebSocket(ws_url, timeout_sec=max(6.0, wait_sec + 5.0)) as ws:
                        ws.send_command("Network.enable", {"maxPostDataSize": 65536}, timeout_sec=4.0)
                        if url:
                            target_u = url if "://" in url else f"https://{url}"
                            cur_u = str(matched.get("url") or "")
                            if cur_u != target_u:
                                ws.send_command("Page.enable", {}, timeout_sec=3.0)
                                ws.send_command("Page.navigate", {"url": target_u}, timeout_sec=5.0)
                        events = ws.collect_events(duration_sec=max(0.5, float(wait_sec)), max_events=1200)
                        for ev in events:
                            m = str(ev.get("method") or "")
                            p = ev.get("params") if isinstance(ev.get("params"), Mapping) else {}
                            rid = str(p.get("requestId") or "")
                            if m == "Network.requestWillBeSent" and rid:
                                req = p.get("request") if isinstance(p.get("request"), Mapping) else {}
                                req_map[rid] = {
                                    "method": str(req.get("method") or "GET").upper(),
                                    "url": str(req.get("url") or ""),
                                    "headers": req.get("headers") or {},
                                    "body": req.get("postData"),
                                    "resource_type": str(p.get("type") or ""),
                                    "http_status": 0,
                                    "mime_type": "",
                                    "response_body": None,
                                }
                            elif m == "Network.responseReceived" and rid and rid in req_map:
                                resp = p.get("response") if isinstance(p.get("response"), Mapping) else {}
                                req_map[rid]["http_status"] = int(resp.get("status") or 0)
                                req_map[rid]["mime_type"] = str(resp.get("mimeType") or "")
                            elif m == "Network.loadingFinished" and rid and rid in req_map:
                                finished_ids.append(rid)
                            elif m == "Network.webSocketCreated" and rid:
                                ws_map[rid] = {
                                    "method": "WS",
                                    "url": str(p.get("url") or ""),
                                    "headers": {},
                                    "body": None,
                                    "http_status": 101,
                                    "mime_type": "application/websocket",
                                    "response_body": None,
                                    "resource_type": "WebSocket",
                                }
                            elif m == "Network.webSocketFrameSent" and rid in ws_map:
                                payload = str((p.get("response") or {}).get("payloadData") or "")
                                if ws_map[rid]["body"] is None and payload:
                                    ws_map[rid]["body"] = payload[:800]
                            elif m == "Network.webSocketFrameReceived" and rid in ws_map:
                                payload = str((p.get("response") or {}).get("payloadData") or "")
                                if ws_map[rid]["response_body"] is None and payload:
                                    ws_map[rid]["response_body"] = payload[:800]

                        # Fetch bounded response bodies for up to 30 non-static requests
                        fetched = 0
                        for rid in finished_ids:
                            if fetched >= 30:
                                break
                            item = req_map.get(rid)
                            if not item or _is_static_request(item["url"], item["mime_type"], item["resource_type"]):
                                continue
                            try:
                                b_rep = ws.send_command("Network.getResponseBody", {"requestId": rid}, timeout_sec=1.5)
                                res_obj = b_rep.get("result") if isinstance(b_rep.get("result"), Mapping) else {}
                                b_text = res_obj.get("body")
                                if isinstance(b_text, str):
                                    if res_obj.get("base64Encoded"):
                                        b_text = base64.b64decode(b_text)[:16384].decode("utf-8", errors="replace")
                                    item["response_body"] = b_text[:16384]
                                    fetched += 1
                            except Exception:
                                continue
                except Exception as exc:
                    return _scrub_zone_a(
                        {
                            "ok": False,
                            "source": "chrome_cdp",
                            "port": port,
                            "error": f"CDP capture failed: {type(exc).__name__}: {exc}",
                            "endpoints": [],
                        }
                    )

                all_ex = list(req_map.values()) + list(ws_map.values())
                endpoints = _catalog_exchanges(all_ex, filter_domain=eff_filter, max_endpoints=max_endpoints)
                db_written = ""
                if sqlite_index_path:
                    db_written = _write_endpoints_sqlite(Path(sqlite_index_path).expanduser(), endpoints)
                return _scrub_zone_a(
                    {
                        "ok": True,
                        "source": "chrome_cdp",
                        "port": port,
                        "tab": {"id": str(matched.get("id") or ""), "url": str(matched.get("url") or "")[:240]},
                        "raw_exchange_count": len(all_ex),
                        "endpoint_count": len(endpoints),
                        "endpoints": endpoints,
                        "sqlite_index_path": db_written,
                        "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
                    }
                )

        # Fallback: bb-browser network requests
        bb_bin = resolve_binary("bb-browser")
        if bb_bin:
            argv = [bb_bin, "network", "requests", "--exclude-static", "--json", "--limit", str(max_endpoints)]
            if eff_filter:
                argv.extend(["--filter", eff_filter])
            res = _run_subprocess(argv, timeout_sec=min(8.0, max(3.0, wait_sec)))
            parsed = _parse_json_loose(res.get("stdout") or "")
            if res.get("ok") and parsed is not None:
                items = parsed.get("data") if isinstance(parsed, Mapping) else parsed
                if isinstance(items, list):
                    ex_list = [
                        {
                            "method": str(it.get("method") or "GET").upper(),
                            "url": str(it.get("url") or ""),
                            "headers": it.get("requestHeaders") or it.get("headers") or {},
                            "http_status": int(it.get("status") or 0),
                            "mime_type": str(it.get("mimeType") or ""),
                            "resource_type": str(it.get("type") or ""),
                        }
                        for it in items
                        if isinstance(it, Mapping)
                    ]
                    endpoints = _catalog_exchanges(ex_list, filter_domain=eff_filter, max_endpoints=max_endpoints)
                    db_written = _write_endpoints_sqlite(Path(sqlite_index_path).expanduser(), endpoints) if sqlite_index_path else ""
                    return _scrub_zone_a(
                        {
                            "ok": True,
                            "source": "bb_browser",
                            "raw_exchange_count": len(ex_list),
                            "endpoint_count": len(endpoints),
                            "endpoints": endpoints,
                            "sqlite_index_path": db_written,
                            "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
                        }
                    )

        return _scrub_zone_a(
            {
                "ok": False,
                "source": "unavailable",
                "port": port,
                "error": f"Chrome CDP :{port} unreachable ({err_tabs}) and no har_path provided.",
                "endpoints": [],
                "hint": "Provide har_path='<file>.har' OR start Chrome with --remote-debugging-port=9222.",
            }
        )

    # -------------------- 4. Zone A MAIN-World JS RPC --------------------

    @staticmethod
    def _wrap_main_world_js(js_expr: str, args: Mapping[str, Any] | None = None) -> str:
        expr = str(js_expr or "").strip()
        if args is not None and _JS_FUNC_RE.match(expr):
            args_json = json.dumps(dict(args), ensure_ascii=False)
            return f"({expr})({args_json})"
        return expr

    def web_main_world_rpc(
        self,
        tab_match: str,
        js_expr: str,
        *,
        port: int = 9222,
        timeout_sec: float = 15.0,
        args: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute JS / async fetch inside MAIN world of a logged-in owner tab (Zone A ONLY)."""
        raw_js = str(js_expr or "").strip()
        if not raw_js:
            return {"ok": False, "zone": "zone_a_owner_private", "error": "js_expr is required"}
        if _CAPTCHA_BYPASS_RE.search(raw_js):
            return {
                "ok": False,
                "zone": "zone_a_owner_private",
                "error": "REDLINE_BLOCKED: Automated CAPTCHA/anti-bot bypass is strictly forbidden.",
            }

        wrapped = self._wrap_main_world_js(raw_js, args)
        port = int(port or self.default_cdp_port)
        t0 = time.monotonic()

        # Primary: Live Chrome CDP Runtime.evaluate in MAIN world
        ok_tabs, pages, err_tabs = self._cdp_list_tabs(port, timeout_sec=2.0)
        if ok_tabs and pages:
            matched = self._match_tab(pages, tab_match)
            if matched and matched.get("webSocketDebuggerUrl"):
                try:
                    with _CDPWebSocket(str(matched["webSocketDebuggerUrl"]), timeout_sec=timeout_sec + 2.0) as ws:
                        reply = ws.send_command(
                            "Runtime.evaluate",
                            {
                                "expression": wrapped,
                                "awaitPromise": True,
                                "returnByValue": True,
                                "userGesture": True,
                                "timeout": int(max(1.0, float(timeout_sec)) * 1000),
                            },
                            timeout_sec=timeout_sec + 1.5,
                        )
                    res_box = reply.get("result") if isinstance(reply.get("result"), Mapping) else {}
                    exc_details = res_box.get("exceptionDetails")
                    if exc_details:
                        exc_obj = exc_details.get("exception") if isinstance(exc_details, Mapping) else {}
                        msg = str(
                            (exc_obj.get("description") if isinstance(exc_obj, Mapping) else "")
                            or (exc_details.get("text") if isinstance(exc_details, Mapping) else "")
                            or "JS runtime exception"
                        )
                        return _scrub_zone_a(
                            {
                                "ok": False,
                                "zone": "zone_a_owner_private",
                                "transport": "chrome_cdp",
                                "port": port,
                                "tab": {"id": str(matched.get("id") or ""), "url": str(matched.get("url") or "")[:240]},
                                "error": msg[:400],
                                "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
                            }
                        )
                    remote_obj = res_box.get("result") if isinstance(res_box.get("result"), Mapping) else {}
                    val = remote_obj.get("value") if "value" in remote_obj else remote_obj.get("description")
                    return _scrub_zone_a(
                        {
                            "ok": True,
                            "zone": "zone_a_owner_private",
                            "transport": "chrome_cdp",
                            "port": port,
                            "tab": {
                                "id": str(matched.get("id") or ""),
                                "title": str(matched.get("title") or "")[:120],
                                "url": str(matched.get("url") or "")[:240],
                            },
                            "value": val,
                            "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
                        }
                    )
                except Exception as exc:
                    return _scrub_zone_a(
                        {
                            "ok": False,
                            "zone": "zone_a_owner_private",
                            "transport": "chrome_cdp",
                            "port": port,
                            "error": f"{type(exc).__name__}: {exc}",
                            "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
                        }
                    )

        # Fallback: bb-browser eval
        bb_bin = resolve_binary("bb-browser")
        if bb_bin:
            argv = [bb_bin, "eval", wrapped, "--json"]
            if tab_match:
                dom = urllib.parse.urlsplit(tab_match).hostname if "://" in tab_match else tab_match
                if dom:
                    argv.extend(["--domain", dom])
            res = _run_subprocess(argv, timeout_sec=timeout_sec)
            parsed = _parse_json_loose(res.get("stdout") or "")
            if res.get("ok"):
                val = parsed.get("data") if isinstance(parsed, Mapping) and "data" in parsed else (parsed if parsed is not None else (res.get("stdout") or "").strip())
                return _scrub_zone_a(
                    {
                        "ok": True,
                        "zone": "zone_a_owner_private",
                        "transport": "bb_browser",
                        "tab_match": tab_match,
                        "value": val,
                        "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
                    }
                )
            bb_err = str((parsed.get("error") if isinstance(parsed, Mapping) else "") or res.get("error") or "bb-browser eval failed")
            return _scrub_zone_a(
                {
                    "ok": False,
                    "zone": "zone_a_owner_private",
                    "transport": "bb_browser",
                    "port": port,
                    "cdp_error": err_tabs,
                    "error": bb_err[:300],
                    "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
                }
            )

        return _scrub_zone_a(
            {
                "ok": False,
                "zone": "zone_a_owner_private",
                "transport": "unavailable",
                "port": port,
                "error": f"No live CDP tab matching {tab_match!r} on :{port} ({err_tabs}) and bb-browser unavailable.",
            }
        )

    # -------------------- 5. Unified Mac Control --------------------

    def mac_control(self, action: str, **params: Any) -> dict[str, Any]:
        """Unified real macOS control primitive: JXA, AppleScript, Shortcuts, agent-desktop AX, Electron CDP."""
        act = str(action or "").strip().lower()
        timeout_sec = float(params.get("timeout_sec") or 15.0)

        if act in ("jxa", "applescript"):
            bin_path = resolve_binary("osascript")
            if not bin_path:
                return {"ok": False, "action": act, "error": "osascript binary not found"}
            script = str(params.get("script") or params.get("code") or "").strip()
            if not script:
                return {"ok": False, "action": act, "error": "script parameter is required"}
            argv = [bin_path]
            if act == "jxa":
                argv.extend(["-l", "JavaScript"])
            argv.append("-")
            res = _run_subprocess(argv, timeout_sec=timeout_sec, stdin_bytes=script.encode("utf-8"))
            stdout = (res.get("stdout") or "").strip()
            stderr = (res.get("stderr") or "").strip()
            parsed = _parse_json_loose(stdout)
            return _scrub_zone_a(
                {
                    "ok": bool(res.get("ok")),
                    "action": act,
                    "returncode": res.get("returncode"),
                    "stdout": stdout,
                    "stderr": stderr,
                    "json": parsed,
                    "elapsed_ms": res.get("elapsed_ms"),
                    "error": res.get("error") or "",
                }
            )

        if act == "shortcuts_list":
            bin_path = resolve_binary("shortcuts")
            if not bin_path:
                return {"ok": False, "action": act, "error": "shortcuts binary not found"}
            res = _run_subprocess([bin_path, "list"], timeout_sec=timeout_sec)
            names = [ln.strip() for ln in (res.get("stdout") or "").splitlines() if ln.strip()]
            return _scrub_zone_a(
                {
                    "ok": bool(res.get("ok")),
                    "action": act,
                    "count": len(names),
                    "shortcuts": names,
                    "elapsed_ms": res.get("elapsed_ms"),
                    "error": res.get("error") or "",
                }
            )

        if act == "shortcuts_run":
            bin_path = resolve_binary("shortcuts")
            if not bin_path:
                return {"ok": False, "action": act, "error": "shortcuts binary not found"}
            name = str(params.get("name") or params.get("shortcut") or "").strip()
            if not name:
                return {"ok": False, "action": act, "error": "shortcut name is required"}
            raw_in = params.get("input") if "input" in params else params.get("input_text")
            input_path_arg = str(params.get("input_path") or "").strip()
            with tempfile.TemporaryDirectory(prefix="umcp_sc_") as td:
                argv = [bin_path, "run", name]
                if input_path_arg and Path(input_path_arg).expanduser().exists():
                    argv.extend(["-i", str(Path(input_path_arg).expanduser())])
                elif raw_in not in (None, ""):
                    cand_p = Path(str(raw_in)).expanduser()
                    if len(str(raw_in)) < 260 and cand_p.is_file():
                        argv.extend(["-i", str(cand_p)])
                    else:
                        in_file = Path(td) / "input.txt"
                        in_file.write_text(
                            json.dumps(raw_in, ensure_ascii=False) if isinstance(raw_in, (dict, list)) else str(raw_in),
                            encoding="utf-8",
                        )
                        argv.extend(["-i", str(in_file)])
                out_file = Path(td) / "output.txt"
                if params.get("capture_output_file", True):
                    argv.extend(["-o", str(out_file)])
                res = _run_subprocess(argv, timeout_sec=max(timeout_sec, 10.0))
                out_text = (res.get("stdout") or "").strip()
                if out_file.is_file():
                    file_text = out_file.read_text(encoding="utf-8", errors="replace").strip()
                    if file_text and not out_text:
                        out_text = file_text
            return _scrub_zone_a(
                {
                    "ok": bool(res.get("ok")),
                    "action": act,
                    "name": name,
                    "stdout": out_text,
                    "json": _parse_json_loose(out_text),
                    "stderr": (res.get("stderr") or "").strip(),
                    "elapsed_ms": res.get("elapsed_ms"),
                    "error": res.get("error") or "",
                }
            )

        if act in ("ax_windows", "ax_snapshot", "ax_find", "ax_act"):
            bin_path = resolve_binary("agent-desktop")
            if not bin_path:
                return {"ok": False, "action": act, "error": "agent-desktop binary not found"}
            app = str(params.get("app") or params.get("app_name") or "").strip()
            if act == "ax_windows":
                res = _run_subprocess([bin_path, "list-windows"], timeout_sec=timeout_sec)
                parsed = _parse_json_loose(res.get("stdout") or "")
                raw_wins = parsed.get("data") if isinstance(parsed, Mapping) and isinstance(parsed.get("data"), list) else []
                needle = str(params.get("title_filter") or app).strip().lower()
                wins = [
                    dict(w)
                    for w in raw_wins
                    if isinstance(w, Mapping)
                    and (not needle or needle in str(w.get("app_name") or "").lower() or needle in str(w.get("title") or "").lower())
                ]
                return _scrub_zone_a(
                    {
                        "ok": bool(res.get("ok")),
                        "action": act,
                        "count": len(wins),
                        "windows": wins[:40],
                        "elapsed_ms": res.get("elapsed_ms"),
                        "error": res.get("error") or "",
                    }
                )
            if act == "ax_snapshot":
                argv = [bin_path, "snapshot", "--compact", "--timeout-ms", str(int(params.get("timeout_ms") or 4000))]
                if app:
                    argv.extend(["--app", app])
                if params.get("interactive_only"):
                    argv.append("-i")
                if params.get("surface"):
                    argv.extend(["--surface", str(params["surface"])])
                res = _run_subprocess(argv, timeout_sec=timeout_sec)
                parsed = _parse_json_loose(res.get("stdout") or "")
                ok = bool(res.get("ok")) and (not isinstance(parsed, Mapping) or parsed.get("ok", True) is not False)
                return _scrub_zone_a(
                    {
                        "ok": ok,
                        "action": act,
                        "app": app,
                        "data": parsed if parsed is not None else (res.get("stdout") or "")[:4000],
                        "elapsed_ms": res.get("elapsed_ms"),
                        "error": "" if ok else (res.get("error") or str(parsed.get("error") if isinstance(parsed, Mapping) else "ax_snapshot failed")),
                    }
                )
            if act == "ax_find":
                argv = [bin_path, "find"]
                if app:
                    argv.extend(["--app", app])
                for flag in ("role", "name", "text"):
                    if params.get(flag):
                        argv.extend([f"--{flag}", str(params[flag])])
                res = _run_subprocess(argv, timeout_sec=timeout_sec)
                parsed = _parse_json_loose(res.get("stdout") or "")
                return _scrub_zone_a(
                    {
                        "ok": bool(res.get("ok")),
                        "action": act,
                        "app": app,
                        "data": parsed if parsed is not None else (res.get("stdout") or "")[:4000],
                        "elapsed_ms": res.get("elapsed_ms"),
                        "error": res.get("error") or "",
                    }
                )
            # ax_act
            sub = str(params.get("sub_action") or params.get("ax_action") or params.get("verb") or "focus").strip().lower()
            allowed = {
                "focus",
                "focus-window",
                "scroll-to",
                "click",
                "press",
                "type",
                "set-value",
                "toggle",
                "check",
                "uncheck",
                "scroll",
                "clear",
            }
            if sub not in allowed:
                return {"ok": False, "action": act, "error": f"Unsupported ax_act sub_action {sub!r}; allowed={sorted(allowed)}"}
            argv = [bin_path, sub]
            ref = str(params.get("ref") or "").strip()
            val = str(params.get("value") or "")
            if sub == "focus-window":
                if app:
                    argv.extend(["--app", app])
            elif sub == "scroll-to":
                if not ref:
                    return {"ok": False, "action": act, "error": "ref is required for scroll-to"}
                argv.append(ref)
            elif sub == "press":
                argv.append(val or "escape")
            elif sub == "scroll":
                if ref:
                    argv.append(ref)
                argv.extend(["--direction", str(params.get("direction") or "down")])
            elif sub in ("type", "set-value"):
                if not ref:
                    return {"ok": False, "action": act, "error": f"ref is required for {sub}"}
                argv.extend([ref, val])
            else:
                if ref:
                    argv.append(ref)
                elif app:
                    argv.extend(["--app", app])
            res = _run_subprocess(argv, timeout_sec=timeout_sec)
            parsed = _parse_json_loose(res.get("stdout") or "")
            ok = bool(res.get("ok")) and (not isinstance(parsed, Mapping) or parsed.get("ok", True) is not False)
            return _scrub_zone_a(
                {
                    "ok": ok,
                    "action": act,
                    "sub_action": sub,
                    "app": app,
                    "ref": ref,
                    "data": parsed if parsed is not None else (res.get("stdout") or "")[:4000],
                    "elapsed_ms": res.get("elapsed_ms"),
                    "error": "" if ok else (res.get("error") or str(parsed.get("error") if isinstance(parsed, Mapping) else "ax_act failed")),
                }
            )

        if act == "electron_cdp":
            res = _run_subprocess(["/bin/ps", "-axo", "pid=,comm=,args="], timeout_sec=4.0)
            apps: list[dict[str, Any]] = []
            seen_ports: set[int] = set()
            for line in (res.get("stdout") or "").splitlines():
                st = line.strip()
                if not st:
                    continue
                low = st.lower()
                has_dbg = "--remote-debugging-port" in low or "--inspect" in low
                is_electron = "electron" in low or "helper (renderer)" in low or "/frameworks/electron framework" in low
                if not (has_dbg or is_electron):
                    continue
                parts = st.split(None, 2)
                pid = int(parts[0]) if parts and parts[0].isdigit() else 0
                comm = parts[1] if len(parts) > 1 else ""
                cmd_args = parts[2] if len(parts) > 2 else ""
                m_port = re.search(r"--remote-debugging-port(?:=|\s+)(\d+)", cmd_args)
                dbg_port = int(m_port.group(1)) if m_port else 0
                app_match = re.search(r"/([^/]+)\.app/", cmd_args)
                app_name = app_match.group(1) if app_match else Path(comm).name
                if dbg_port:
                    seen_ports.add(dbg_port)
                apps.append({"pid": pid, "app": app_name, "debug_port": dbg_port, "has_cdp_flag": bool(dbg_port)})

            # Deduplicate by (app, debug_port)
            dedup: dict[tuple[str, int], dict[str, Any]] = {}
            for a in apps:
                dedup.setdefault((a["app"], a["debug_port"]), a)

            live_endpoints: list[dict[str, Any]] = []
            for p in sorted(seen_ports)[:10]:
                ok_v, _, ver, _ = _local_http_json(f"http://127.0.0.1:{p}/json/version", timeout_sec=1.0)
                if ok_v and isinstance(ver, Mapping):
                    live_endpoints.append({"port": p, "browser": str(ver.get("Browser") or ""), "reachable": True})
            return _scrub_zone_a(
                {
                    "ok": True,
                    "action": act,
                    "electron_processes": list(dedup.values())[:30],
                    "discovered_debug_ports": sorted(seen_ports),
                    "live_cdp_endpoints": live_endpoints,
                }
            )

        return {
            "ok": False,
            "action": act,
            "error": f"Unknown mac_control action {action!r}",
            "supported_actions": [
                "jxa",
                "applescript",
                "shortcuts_list",
                "shortcuts_run",
                "ax_windows",
                "ax_snapshot",
                "ax_find",
                "ax_act",
                "electron_cdp",
            ],
        }

    # -------------------- 6. Unified Phone Control --------------------

    def _console_socket_rpc(
        self,
        payload: Mapping[str, Any],
        *,
        socket_path: str | Path | None = None,
        timeout_sec: float = 20.0,
    ) -> dict[str, Any]:
        sock_path = Path(socket_path).expanduser() if socket_path else _PHONE_CONSOLE_SOCK
        if not sock_path.exists():
            return {"ok": False, "error": f"Phone console socket not found: {sock_path}"}
        try:
            info = sock_path.lstat()
        except OSError as exc:
            return {"ok": False, "error": f"Cannot stat socket {sock_path}: {exc}"}
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid() or (stat.S_IMODE(info.st_mode) & 0o077):
            return {"ok": False, "error": "Console socket is not private (0600) to current OS owner"}

        raw_req = (json.dumps(dict(payload), ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(max(0.5, float(timeout_sec)))
                s.connect(str(sock_path))
                s.sendall(raw_req)
                buf = bytearray()
                while True:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    if b"\n" in chunk or len(buf) > 4 * 1024 * 1024:
                        break
            line = bytes(buf).split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
            if not line:
                return {"ok": False, "error": "Empty reply from personal-phone-console/control.sock"}
            parsed = json.loads(line)
            if isinstance(parsed, Mapping):
                return _scrub_zone_a(dict(parsed))
            return {"ok": True, "result": _scrub_zone_a(parsed)}
        except Exception as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def phone_control(self, action: str, **params: Any) -> dict[str, Any]:
        """Unified real Phone control primitive: ADB devices, DeepLinks, console.sock RPC, Pinky status/recipes."""
        act = str(action or "").strip().lower()
        timeout_sec = float(params.get("timeout_sec") or 15.0)

        if act == "devices":
            info = self._probe_adb_devices()
            return _scrub_zone_a({"action": act, **info})

        if act == "deeplink":
            bin_path = resolve_binary("adb")
            if not bin_path:
                return {"ok": False, "action": act, "error": "adb binary not found"}
            uri = str(params.get("uri") or params.get("deeplink") or "").strip()
            if not uri:
                return {"ok": False, "action": act, "error": "uri is required for deeplink"}
            serial = str(params.get("serial") or "").strip()
            package = str(params.get("package") or "").strip()
            argv = [bin_path]
            if serial:
                argv.extend(["-s", serial])
            argv.extend(["shell", "am", "start", "-W", "-a", "android.intent.action.VIEW", "-d", uri])
            if package:
                argv.append(package)
            res = _run_subprocess(argv, timeout_sec=timeout_sec)
            stdout = (res.get("stdout") or "").strip()
            am_info: dict[str, str] = {}
            for line in stdout.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    am_info[k.strip()] = v.strip()
            ok = bool(res.get("ok")) and "error:" not in stdout.lower()
            return _scrub_zone_a(
                {
                    "ok": ok,
                    "action": act,
                    "uri": uri,
                    "serial": serial,
                    "package": package,
                    "am_result": am_info,
                    "stdout": stdout[:1500],
                    "stderr": (res.get("stderr") or "").strip()[:500],
                    "elapsed_ms": res.get("elapsed_ms"),
                    "error": "" if ok else (res.get("error") or stdout[:240]),
                }
            )

        if act == "console_rpc":
            payload = params.get("payload")
            if not isinstance(payload, Mapping):
                rpc_op = str(params.get("rpc_op") or params.get("op") or "status").strip()
                payload = {"op": rpc_op}
                for k in ("request_id", "seconds", "task", "lease_id", "action_id", "tool", "arguments", "blob_id", "offset", "length"):
                    if k in params and params[k] is not None:
                        payload[k] = params[k]
            reply = self._console_socket_rpc(
                payload,
                socket_path=params.get("socket_path"),
                timeout_sec=timeout_sec,
            )
            return _scrub_zone_a({"action": act, **reply})

        if act == "pinky_status":
            genesis_manifest: dict[str, Any] = {}
            gm_path = _PINKY_GENESIS_DIR / "manifest.json"
            if gm_path.is_file():
                try:
                    genesis_manifest = json.loads(gm_path.read_text(encoding="utf-8", errors="replace"))
                except Exception:
                    genesis_manifest = {}
            suite_state: dict[str, Any] = {}
            ss_path = _PHONE_APP_SUITE_DIR / "service-state.json"
            if ss_path.is_file():
                try:
                    suite_state = json.loads(ss_path.read_text(encoding="utf-8", errors="replace"))
                except Exception:
                    suite_state = {}
            sock_status = self._probe_phone_console_socket()
            adb_status = self._probe_adb_devices()
            return _scrub_zone_a(
                {
                    "ok": True,
                    "action": act,
                    "pinky_genesis": {
                        "present": (_PINKY_GENESIS_DIR / "pinky_genesis_engine.py").is_file(),
                        "card_id": str(genesis_manifest.get("card_id") or ""),
                        "hand_id": str(genesis_manifest.get("hand_id") or ""),
                        "title": str(genesis_manifest.get("title") or ""),
                    },
                    "phone_app_suite": {
                        "present": _PHONE_APP_SUITE_DIR.is_dir(),
                        "has_playbooks": (_PHONE_APP_SUITE_DIR / "playbooks.json").is_file(),
                        "has_header_ocr": (_PHONE_APP_SUITE_DIR / "header_ocr.swift").is_file(),
                        "has_wechat_module": (_PHONE_APP_SUITE_DIR / "phone_wechat.py").is_file(),
                        "service_state_keys": sorted(suite_state.keys())[:20] if isinstance(suite_state, Mapping) else [],
                    },
                    "console_socket": sock_status,
                    "adb": adb_status,
                }
            )

        if act == "pinky_recipes":
            recipes: list[dict[str, Any]] = []
            pb_path = _PHONE_APP_SUITE_DIR / "playbooks.json"
            if pb_path.is_file():
                try:
                    raw = json.loads(pb_path.read_text(encoding="utf-8", errors="replace"))
                    if isinstance(raw, list):
                        for item in raw:
                            if isinstance(item, Mapping):
                                recipes.append(
                                    {
                                        "source": "phone-app-suite/playbooks.json",
                                        "card_id": str(item.get("card_id") or ""),
                                        "title": str(item.get("title") or ""),
                                        "gate": str(item.get("gate") or ""),
                                        "is_public": int(bool(item.get("is_public", 0))),
                                        "inputs_spec": str(item.get("inputs_spec") or "")[:240],
                                    }
                                )
                except Exception:
                    pass
            gm_path = _PINKY_GENESIS_DIR / "manifest.json"
            if gm_path.is_file():
                try:
                    gm = json.loads(gm_path.read_text(encoding="utf-8", errors="replace"))
                    if isinstance(gm, Mapping):
                        recipes.append(
                            {
                                "source": "pinky-genesis/manifest.json",
                                "card_id": str(gm.get("card_id") or ""),
                                "title": str(gm.get("title") or ""),
                                "gate": str(gm.get("gate") or ""),
                                "is_public": int(bool(gm.get("is_public", 0))),
                            }
                        )
                except Exception:
                    pass
            return _scrub_zone_a({"ok": True, "action": act, "count": len(recipes), "recipes": recipes})

        return {
            "ok": False,
            "action": act,
            "error": f"Unknown phone_control action {action!r}",
            "supported_actions": ["devices", "deeplink", "console_rpc", "pinky_status", "pinky_recipes"],
        }

    # -------------------- 7. Binary & Protocol Forensics Probe --------------------

    def _inspect_sqlite_readonly(self, target_path: Path) -> dict[str, Any]:
        if not target_path.is_file():
            return {"ok": False, "engine": "sqlite3", "error": f"SQLite file not found: {target_path}"}
        uri = f"file:{urllib.parse.quote(str(target_path.resolve()))}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=3.0)
        try:
            tables: list[dict[str, Any]] = []
            cur = conn.execute("SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
            for name, create_sql in cur.fetchall()[:60]:
                safe_name = str(name).replace('"', '""')
                cols = [
                    {"name": row[1], "type": row[2], "pk": bool(row[5])}
                    for row in conn.execute(f'PRAGMA table_info("{safe_name}")').fetchall()
                ]
                try:
                    (cnt,) = conn.execute(f'SELECT COUNT(*) FROM "{safe_name}"').fetchone()
                except Exception:
                    cnt = -1
                tables.append({"name": name, "row_count": int(cnt), "columns": cols[:30], "sql_preview": str(create_sql or "")[:240]})
            return _scrub_zone_a(
                {
                    "ok": True,
                    "engine": "sqlite3",
                    "target": str(target_path),
                    "table_count": len(tables),
                    "tables": tables,
                }
            )
        except Exception as exc:
            return {"ok": False, "engine": "sqlite3", "target": str(target_path), "error": f"{type(exc).__name__}: {exc}"}
        finally:
            conn.close()

    def _detect_binary_engine(self, target: str) -> str:
        raw = str(target or "").strip()
        p = Path(raw).expanduser()
        ext = p.suffix.lower()
        if ext in (".sqlite", ".sqlite3", ".db"):
            return "sqlite3"
        if p.is_file():
            try:
                head = p.read_bytes()[:16]
                if head.startswith(b"SQLite format 3\x00"):
                    return "sqlite3"
            except OSError:
                pass
        if ext in (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"):
            return "wakaru" if resolve_binary("wakaru") else "ast-grep"
        if ext in (".pb", ".binpb", ".protobuf", ".wire"):
            return "bbpb"
        if ext in (".apk", ".dex", ".aar"):
            return "jadx"
        if ":" in raw and not p.exists() and not raw.startswith(("/", ".")):
            return "grpcurl"
        if ext in (".pcap", ".pcapng", ".mp4", ".png", ".jpg", ".der", ".msgpack", ".cbor", ".elf", ".macho", ".bin"):
            return "fq"
        return "rea" if resolve_binary("rea") else ("fq" if resolve_binary("fq") else "craft")

    def binary_protocol_probe(
        self,
        target: str,
        *,
        engine: str = "auto",
        extra_args: Sequence[str] | None = None,
        timeout_sec: float = 12.0,
    ) -> dict[str, Any]:
        """Unified concise JSON diagnostics over rea, craft, fq, bbpb, wakaru, ast-grep, jadx, grpcurl, sqlite3."""
        eff = str(engine or "auto").strip().lower().replace("_", "-")
        if eff == "auto":
            eff = self._detect_binary_engine(target)
        if eff == "craft-anything-cli":
            eff = "craft"
        if eff == "astgrep":
            eff = "ast-grep"
        extras = [str(a) for a in (extra_args or [])]

        if eff == "sqlite3":
            return self._inspect_sqlite_readonly(Path(target).expanduser())

        if eff == "rea":
            bin_path = resolve_binary("rea")
            if not bin_path:
                return {"ok": False, "engine": "rea", "error": "rea binary not found"}
            argv = [bin_path, *extras] if extras else [bin_path, "analyze", target, "--json"]
            res = _run_subprocess(argv, timeout_sec=timeout_sec)
            parsed = _parse_json_loose(res.get("stdout") or "")
            return _scrub_zone_a(
                {
                    "ok": bool(res.get("ok")),
                    "engine": "rea",
                    "target": target,
                    "data": parsed if parsed is not None else (res.get("stdout") or "")[:3000],
                    "elapsed_ms": res.get("elapsed_ms"),
                    "error": res.get("error") or "",
                }
            )

        if eff == "craft":
            bin_path = resolve_binary("craft-anything-cli")
            if not bin_path:
                return {"ok": False, "engine": "craft", "error": "craft-anything-cli binary not found"}
            argv = [bin_path, "--json", *extras] if extras else [bin_path, "--json", "commands"]
            res = _run_subprocess(argv, timeout_sec=timeout_sec)
            parsed = _parse_json_loose(res.get("stdout") or "")
            return _scrub_zone_a(
                {
                    "ok": bool(res.get("ok")),
                    "engine": "craft",
                    "target": target,
                    "data": parsed if parsed is not None else (res.get("stdout") or "")[:3000],
                    "elapsed_ms": res.get("elapsed_ms"),
                    "error": res.get("error") or "",
                }
            )

        if eff == "fq":
            bin_path = resolve_binary("fq")
            if not bin_path:
                return {"ok": False, "engine": "fq", "error": "fq binary not found"}
            argv = [bin_path, *extras, target] if extras else [bin_path, "-o", "json", "d", target]
            res = _run_subprocess(argv, timeout_sec=timeout_sec)
            parsed = _parse_json_loose(res.get("stdout") or "")
            return _scrub_zone_a(
                {
                    "ok": bool(res.get("ok")),
                    "engine": "fq",
                    "target": target,
                    "data": _compact_sample(parsed, max_chars=3000) if parsed is not None else (res.get("stdout") or "")[:3000],
                    "elapsed_ms": res.get("elapsed_ms"),
                    "error": res.get("error") or "",
                }
            )

        if eff == "bbpb":
            bin_path = resolve_binary("bbpb")
            if not bin_path:
                return {"ok": False, "engine": "bbpb", "error": "bbpb binary not found"}
            p = Path(target).expanduser()
            if not p.is_file():
                return {"ok": False, "engine": "bbpb", "error": f"Protobuf payload file not found: {p}"}
            raw_bytes = p.read_bytes()[:262_144]
            argv = [bin_path, *extras] if extras else [bin_path, "-j"]
            res = _run_subprocess(argv, timeout_sec=timeout_sec, stdin_bytes=raw_bytes)
            parsed = _parse_json_loose(res.get("stdout") or "")
            return _scrub_zone_a(
                {
                    "ok": bool(res.get("ok")),
                    "engine": "bbpb",
                    "target": str(p),
                    "byte_size": len(raw_bytes),
                    "data": _compact_sample(parsed, max_chars=3000) if parsed is not None else (res.get("stdout") or "")[:3000],
                    "elapsed_ms": res.get("elapsed_ms"),
                    "error": res.get("error") or "",
                }
            )

        if eff == "wakaru":
            bin_path = resolve_binary("wakaru")
            if not bin_path:
                return {"ok": False, "engine": "wakaru", "error": "wakaru binary not found"}
            p = Path(target).expanduser()
            if not p.is_file():
                return {"ok": False, "engine": "wakaru", "error": f"JS file not found: {p}"}
            with tempfile.TemporaryDirectory(prefix="umcp_wb_wakaru_") as td:
                out_dir = Path(td) / "out"
                argv = [bin_path, str(p), *(extras or ["--unpack=auto", "--force", "-o", str(out_dir), "--json"])]
                res = _run_subprocess(argv, timeout_sec=timeout_sec)
                files = sorted(out_dir.rglob("*.js")) if out_dir.is_dir() else []
                preview = files[0].read_text(encoding="utf-8", errors="replace")[:1500] if files else (res.get("stdout") or "")[:1500]
                return _scrub_zone_a(
                    {
                        "ok": bool(res.get("ok")) or bool(files),
                        "engine": "wakaru",
                        "target": str(p),
                        "module_count": len(files),
                        "modules": [f.name for f in files[:30]],
                        "preview": preview,
                        "elapsed_ms": res.get("elapsed_ms"),
                        "error": res.get("error") or "",
                    }
                )

        if eff == "ast-grep":
            bin_path = resolve_binary("ast-grep", aliases=("sg",))
            if not bin_path:
                return {"ok": False, "engine": "ast-grep", "error": "ast-grep binary not found"}
            argv = [bin_path, "run", *extras, target] if extras else [bin_path, "run", "--pattern", "fetch($$$)", "--json=compact", target]
            res = _run_subprocess(argv, timeout_sec=timeout_sec)
            parsed = _parse_json_loose(res.get("stdout") or "")
            matches = []
            if isinstance(parsed, list):
                for row in parsed[:30]:
                    if isinstance(row, Mapping):
                        matches.append(
                            {
                                "file": str(row.get("file") or ""),
                                "line": ((row.get("range") or {}).get("start") or {}).get("line"),
                                "text": str(row.get("text") or "").replace("\n", " ")[:200],
                            }
                        )
            return _scrub_zone_a(
                {
                    "ok": bool(res.get("ok")) or bool(matches),
                    "engine": "ast-grep",
                    "target": target,
                    "match_count": len(matches),
                    "matches": matches,
                    "elapsed_ms": res.get("elapsed_ms"),
                    "error": res.get("error") or "",
                }
            )

        if eff == "jadx":
            bin_path = resolve_binary("jadx")
            if not bin_path:
                return {"ok": False, "engine": "jadx", "error": "jadx binary not found"}
            p = Path(target).expanduser()
            if not p.is_file():
                return {"ok": False, "engine": "jadx", "error": f"APK/DEX file not found: {p}"}
            with tempfile.TemporaryDirectory(prefix="umcp_wb_jadx_") as td:
                out_dir = Path(td) / "jadx_out"
                argv = [bin_path, *(extras or ["--no-res", "--threads-count", "2", "-d", str(out_dir)]), str(p)]
                res = _run_subprocess(argv, timeout_sec=max(timeout_sec, 15.0))
                java_files = sorted(out_dir.rglob("*.java")) if out_dir.is_dir() else []
                return _scrub_zone_a(
                    {
                        "ok": bool(res.get("ok")) or bool(java_files),
                        "engine": "jadx",
                        "target": str(p),
                        "class_count": len(java_files),
                        "sample_classes": [str(f.relative_to(out_dir)) for f in java_files[:30]],
                        "elapsed_ms": res.get("elapsed_ms"),
                        "error": res.get("error") or "",
                    }
                )

        if eff == "grpcurl":
            bin_path = resolve_binary("grpcurl")
            if not bin_path:
                return {"ok": False, "engine": "grpcurl", "error": "grpcurl binary not found"}
            argv = [bin_path, *extras, target] if extras else [bin_path, "-plaintext", target, "list"]
            res = _run_subprocess(argv, timeout_sec=timeout_sec)
            services = [ln.strip() for ln in (res.get("stdout") or "").splitlines() if ln.strip()]
            return _scrub_zone_a(
                {
                    "ok": bool(res.get("ok")),
                    "engine": "grpcurl",
                    "target": target,
                    "services": services[:50],
                    "stdout": (res.get("stdout") or "")[:2000],
                    "elapsed_ms": res.get("elapsed_ms"),
                    "error": res.get("error") or "",
                }
            )

        return {
            "ok": False,
            "engine": eff,
            "error": f"Unsupported binary_protocol_probe engine {engine!r}",
            "supported_engines": ["auto", "rea", "craft", "fq", "bbpb", "wakaru", "ast-grep", "jadx", "grpcurl", "sqlite3"],
        }

    # -------------------- 8. Unified Dispatch Entrypoint --------------------

    def dispatch(self, op: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """Single clean entrypoint dispatching any SwallowWorkbench operation."""
        op_name = str(op or "").strip().lower()
        p = dict(params or {})

        if op_name == "inventory":
            return self.inventory(
                cdp_port=int(p["cdp_port"]) if p.get("cdp_port") is not None else None,
                fast=bool(p.get("fast", False)),
            )

        if op_name == "web_cdp_probe":
            return self.web_cdp_probe(
                url=str(p.get("url") or ""),
                port=int(p.get("port") or self.default_cdp_port),
                open_if_missing=bool(p.get("open_if_missing", False)),
                timeout_sec=float(p.get("timeout_sec") or 8.0),
            )

        if op_name == "web_traffic_capture":
            return self.web_traffic_capture(
                url=str(p.get("url") or ""),
                port=int(p.get("port") or self.default_cdp_port),
                har_path=str(p.get("har_path") or ""),
                wait_sec=float(p.get("wait_sec") or 5.0),
                filter_domain=str(p.get("filter_domain") or ""),
                max_endpoints=int(p.get("max_endpoints") or 80),
                sqlite_index_path=str(p.get("sqlite_index_path") or ""),
            )

        if op_name == "web_main_world_rpc":
            return self.web_main_world_rpc(
                tab_match=str(p.get("tab_match") or ""),
                js_expr=str(p.get("js_expr") or ""),
                port=int(p.get("port") or self.default_cdp_port),
                timeout_sec=float(p.get("timeout_sec") or 15.0),
                args=p.get("args") if isinstance(p.get("args"), Mapping) else None,
            )

        if op_name == "mac_control":
            action = str(p.pop("action", "") or "")
            return self.mac_control(action, **p)

        if op_name == "phone_control":
            action = str(p.pop("action", "") or "")
            return self.phone_control(action, **p)

        if op_name == "binary_protocol_probe":
            return self.binary_protocol_probe(
                target=str(p.get("target") or ""),
                engine=str(p.get("engine") or "auto"),
                extra_args=p.get("extra_args") if isinstance(p.get("extra_args"), (list, tuple)) else None,
                timeout_sec=float(p.get("timeout_sec") or 12.0),
            )

        return {
            "ok": False,
            "error": f"Unknown SwallowWorkbench op {op!r}",
            "supported_ops": list(SUPPORTED_WORKBENCH_OPS),
        }


_DEFAULT_WORKBENCH = SwallowWorkbench()


def get_workbench() -> SwallowWorkbench:
    return _DEFAULT_WORKBENCH


def dispatch_workbench(op: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
    return _DEFAULT_WORKBENCH.dispatch(op, params)
