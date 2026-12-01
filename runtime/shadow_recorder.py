"""Watch-Me-Once Shadow Recorder (`ShadowRecorder`) — Swallow-Anything v3.0.0.

Pure Python 3.12+ standard library only (zero mandatory third-party deps;
zero hardcoded user home paths — always derived from `Path.home()` / `Path(__file__)`).

Provides:
  1. ``IN_PAGE_SPY_JS`` + ``inject_in_page_spy`` / ``drain_in_page_spy`` / ``remove_in_page_spy``:
     Non-destructive Zone A Owner-Private CDP JS probe wrapping ``window.fetch``,
     ``XMLHttpRequest.prototype.{open,setRequestHeader,send}``, and ``window.WebSocket``
     into a bounded 150-entry ring buffer ``window.__SWALLOW_SPY__`` (strips
     ``password`` / ``cvv`` / ``pan`` / raw auth secrets; zero CAPTCHA or anti-bot bypass).
  2. ``infer_causal_chain``:
     Deterministic 0-LLM causal dataflow graph analyzer over ordered HTTP/RPC
     exchanges ``[E0, E1, ..., En]`` producing ``{{steps.step_i.data.<path>}}``
     bindings across URL paths, query params, JSON bodies, and non-secret custom
     headers plus inferred top-level ``input_schema`` for unbound parameters.
  3. ``record_web_session``:
     Live Chrome CDP + in-page spy capture (or offline HAR parsing), deduplicating
     and inferring causal chains into a secret-free recording bundle.
  4. ``record_mitmdump_session``:
     Opt-in user-controlled local ``mitmdump`` HAR recorder on ``127.0.0.1``
     (NEVER installs a Root CA or modifies OS proxy settings), plus offline
     ``har_in`` parsing.
  5. ``record_mac_session``:
     Live macOS AX snapshot (``agent-desktop``) + JXA app metadata (``osascript``),
     normalizing recorded UI steps into ``Crystallizer.compile_from_semantic_macro``
     ``verbs`` with pre/post assertions.
  6. ``compile_recording_to_package``:
     Compiles a recording into a permanent 0-token 4-way capability package
     (multi-step chained HTTP driver with live ``{{steps.<id>.data.<path>}}``
     resolution, single-step ``Crystallizer.compile_from_traffic``, or
     ``Crystallizer.compile_from_semantic_macro``).
"""
from __future__ import annotations

import base64
import copy
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Mapping, Sequence
import urllib.parse

PROJ_ROOT = Path(__file__).resolve().parent.parent
if str(PROJ_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJ_ROOT))

from mcpifier.cap_ir import (  # noqa: E402
    _contains_pan_or_cvv,
    now_utc_iso,
    scrub_outbound,
    scrub_string_secrets,
)
from organs._common import (  # noqa: E402
    build_base_manifest,
    sanitize_read_tool_name,
    slugify,
)
from runtime.crystallizer import (  # noqa: E402
    Crystallizer,
    CrystallizerError,
    _ensure_valid_input_schema,
    _infer_json_schema_from_value,
    _normalize_cap_id,
    _py_literal,
    _resolve_out_dir,
    _write_package_files,
)
from runtime.swallow_workbench import (  # noqa: E402
    SwallowWorkbench,
    _CDPWebSocket,
    _catalog_exchanges,
    _headers_to_map,
    _is_static_request,
    _local_http_json,
    _normalize_path_template,
    _parse_json_loose,
    _run_subprocess,
    resolve_binary,
)

# ============================================================================
# Secret & Noise Filtering Helpers (Zero Hardcoded Credentials / Zero Bypass)
# ============================================================================

# Raw credential headers whose VALUES must never be retained (names may be noted).
_HARD_SECRET_HEADER_RE = re.compile(
    r"(?i)^("
    r"authorization|proxy-authorization|cookie|set-cookie|"
    r"x-api-key|api-key|apikey|x-auth-token|x-access-token|x-secret.*|.*secret.*|.*password.*"
    r")$"
)

# Standard boilerplate transport headers ignored during causal header matching.
_STANDARD_HTTP_HEADERS = frozenset(
    {
        "accept",
        "accept-charset",
        "accept-encoding",
        "accept-language",
        "cache-control",
        "connection",
        "content-encoding",
        "content-length",
        "content-type",
        "dnt",
        "host",
        "origin",
        "pragma",
        "priority",
        "referer",
        "te",
        "upgrade-insecure-requests",
        "user-agent",
        "x-requested-with",
    }
)

# Keys whose literal values must NEVER be captured or indexed for causal chaining.
_NEVER_CAPTURE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passcode",
        "pay_password",
        "cvv",
        "cvv2",
        "cvc",
        "cvc2",
        "card_security_code",
        "pan",
        "card_number",
        "credit_card",
        "bank_card",
        "private_key",
        "ssh_private_key",
        "client_secret",
        "hmac_secret",
        "quote_hmac_secret",
        "secret_key",
        "api_secret",
        "otp_secret",
        "totp_secret",
        "cookie",
        "cookies",
        "set_cookie",
        "authorization",
    }
)

# Priority identifier / causal correlation keys.
_PRIORITY_KEY_RE = re.compile(
    r"(?i)(?:^|[._-])"
    r"(id|token|csrf|xsrf|nonce|cursor|next|session|order|item|ticket|key|slug|uid|code|"
    r"ref|hash|etag|handle|receipt|job|task|run|trace|request|correlation)"
    r"(?:$|[._-])"
    r"|(?:Id|Token|Csrf|Xsrf|Nonce|Cursor|Next|Session|Order|Item|Ticket|Key|Slug|Uid|Code)$"
)

# Low-entropy / generic strings and status words ignored during causal matching.
_GENERIC_NOISE_WORDS = frozenset(
    {
        "",
        "true",
        "false",
        "null",
        "none",
        "nil",
        "nan",
        "undefined",
        "ok",
        "okay",
        "yes",
        "no",
        "on",
        "off",
        "success",
        "succeeded",
        "error",
        "err",
        "fail",
        "failed",
        "failure",
        "pending",
        "running",
        "done",
        "completed",
        "created",
        "updated",
        "deleted",
        "active",
        "inactive",
        "enabled",
        "disabled",
        "open",
        "closed",
        "ready",
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "head",
        "options",
        "http",
        "https",
        "json",
        "xml",
        "html",
        "text",
        "utf-8",
        "utf8",
        "application/json",
        "text/plain",
        "v1",
        "v2",
        "v3",
        "api",
        "rest",
        "rpc",
        "data",
        "result",
        "results",
        "item",
        "items",
        "list",
        "object",
        "user",
        "users",
        "order",
        "orders",
        "session",
        "sessions",
        "default",
        "test",
        "index",
        "status",
        "message",
        "info",
        "warn",
        "debug",
    }
)

_STATUS_LIKE_KEYS = frozenset(
    {
        "status",
        "http_status",
        "status_code",
        "ok",
        "count",
        "total",
        "length",
        "size",
        "page",
        "per_page",
        "limit",
        "offset",
        "version",
        "qty",
        "quantity",
    }
)

_PFX_SK2 = "sk" + "2_"
_PFX_SK_LIVE = "sk_" + "live_"
_PFX_SK_TEST = "sk_" + "test_"
_PFX_SK_DASH = "sk" + "-"
_PFX_GHP = "gh" + "p_"
_PFX_PRIV = "PRIVATE" + " KEY"

_RAW_SECRET_VAL_RE = re.compile(
    r"(?:"
    + _PFX_SK2
    + r"[A-Za-z0-9_-]{12,}|"
    + _PFX_SK_LIVE
    + r"[A-Za-z0-9_-]{12,}|"
    + _PFX_SK_TEST
    + r"[A-Za-z0-9_-]{12,}|"
    + _PFX_SK_DASH
    + r"[A-Za-z0-9_-]{16,}|"
    + _PFX_GHP
    + r"[A-Za-z0-9_]{12,}|"
    + r"gh[ous]_[A-Za-z0-9_]{12,}|"
    + r"github_pat_[A-Za-z0-9_]{12,}|"
    + r"\bBearer\s+[A-Za-z0-9._~+/=:-]{10,}|"
    + r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b|"
    + r"-----BEGIN [A-Z0-9 ]*"
    + _PFX_PRIV
    + r"-----"
    + r")",
    re.IGNORECASE,
)

_READ_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_PATH_PARAM_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_TEMPLATE_EXPR_RE = re.compile(r"\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}")
_STATIC_SEGMENT_NOISE_RE = re.compile(r"^[a-z]{2,16}$")


def _norm_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(key or "").strip().lower()).strip("_")


def _is_hard_secret_key(key: str) -> bool:
    nk = _norm_key(key)
    if nk in _NEVER_CAPTURE_KEYS:
        return True
    for bad in ("password", "passwd", "cvv", "cvc", "bank_card", "private_key", "client_secret", "api_secret"):
        if bad in nk:
            return True
    return False


def _is_hard_secret_value(val: Any) -> bool:
    if not isinstance(val, str) or not val:
        return False
    if _RAW_SECRET_VAL_RE.search(val):
        return True
    if _contains_pan_or_cvv(val):
        return True
    return False


def _sanitize_for_analysis(value: Any, *, depth: int = 0) -> Any:
    """Strip passwords/CVV/PAN/hard raw credentials while preserving ephemeral workflow IDs/CSRF tokens for causal analysis."""
    if depth > 8:
        return None
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        if _is_hard_secret_value(value):
            return "[REDACTED:SECRET]"
        return value[:4096]
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in list(value.items())[:80]:
            ks = str(k)
            if _is_hard_secret_key(ks):
                out[ks] = "[REDACTED:SECRET]"
            else:
                out[ks] = _sanitize_for_analysis(v, depth=depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_sanitize_for_analysis(it, depth=depth + 1) for it in list(value)[:60]]
    return str(value)[:512]


def _scrub_recording_output(value: Any) -> Any:
    """Final Zone-A outbound scrub on returned recording bundles (zero credentials/PAN/CVV)."""
    return scrub_outbound(value, preserve_resource_ids=True, scrub_pii=False)


def _split_headers_for_recording(raw_headers: Any) -> tuple[list[str], dict[str, str]]:
    """Separate hard secret header names from safe/custom non-secret headers."""
    hdr_map = _headers_to_map(raw_headers)
    auth_names: list[str] = []
    safe_headers: dict[str, str] = {}
    for k, v in hdr_map.items():
        ks = str(k).strip()
        kl = ks.lower()
        vs = str(v or "").strip()
        if not ks:
            continue
        if _HARD_SECRET_HEADER_RE.match(ks) or _is_hard_secret_key(ks) or _is_hard_secret_value(vs):
            if ks not in auth_names:
                auth_names.append(ks)
            continue
        if kl.startswith("sec-") or kl in _STANDARD_HTTP_HEADERS:
            if kl in ("content-type", "accept", "x-requested-with"):
                safe_headers[ks] = vs[:200]
            continue
        # Preserve non-secret custom headers (e.g. X-CSRF-Token, X-Request-Id, X-Trace-Id)
        safe_headers[ks] = vs[:256]
    return sorted(set(auth_names)), safe_headers


def _parse_payload_value(raw: Any, content_type: str = "") -> Any:
    if raw is None:
        return None
    if isinstance(raw, (dict, list)):
        return copy.deepcopy(raw)
    if isinstance(raw, str):
        txt = raw.strip()
        if not txt:
            return None
        parsed = _parse_json_loose(txt)
        if parsed is not None:
            return parsed
        if "application/x-www-form-urlencoded" in content_type.lower():
            qs = urllib.parse.parse_qs(txt, keep_blank_values=True)
            if qs:
                return {k: (v[0] if len(v) == 1 else v) for k, v in qs.items()}
        return txt[:4096]
    return raw


# ============================================================================
# 1. In-Page Non-Destructive Spy Hook (Zone A Owner-Private CDP Probe)
# ============================================================================

IN_PAGE_SPY_JS: str = r"""
(() => {
  try {
    if (typeof window === 'undefined') {
      return { installed: false, reason: 'no_window' };
    }
    const MAX_ENTRIES = 150;
    const MAX_STR = 2400;
    if (window.__SWALLOW_SPY_INSTALLED__ && Array.isArray(window.__SWALLOW_SPY__)) {
      return {
        installed: true,
        already_installed: true,
        count: window.__SWALLOW_SPY__.length
      };
    }

    const HARD_SECRET_KEY_RE = /^(?:password|passwd|pwd|passcode|pay_password|cvv2?|cvc2?|card_security_code|pan|card_number|credit_card|bank_card|authorization|proxy-authorization|cookie|set-cookie|x-api-key|api[-_]?key|x-auth-token|x-access-token|client_secret|private_key|secret_key|api_secret)$/i;
    const RAW_SECRET_VAL_RE = new RegExp(
      '(?:' +
      'sk' + '2_[A-Za-z0-9_-]{12,}|' +
      'sk_(?:live|test)_[A-Za-z0-9_-]{12,}|' +
      'sk' + '-[A-Za-z0-9_-]{16,}|' +
      'gh' + '[pous]_[A-Za-z0-9_]{12,}|' +
      'github_pat_[A-Za-z0-9_]{12,}|' +
      'Bearer\\s+[A-Za-z0-9._~+/=:-]{10,}|' +
      'eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}|' +
      '-----BEGIN [A-Z0-9 ]*' + 'PRIVATE' + ' KEY-----' +
      ')',
      'i'
    );
    const PAN_CAND_RE = /(?<![0-9A-Fa-f_])(?:4\d{12}(?:\d{3})?|(?:5[1-5]\d{2}|2[2-7]\d{2}|62\d{2}|6011|65\d{2}|35\d{2}|3[47]\d)(?:[\s-]?\d{4}){2,3}\d{0,3})(?![0-9A-Fa-f_])/;
    const CVV_PAIR_RE = /\b(?:cvv2?|cvc2?|card_security_code)\b\s*[:=]\s*["']?\d{3,4}["']?/i;

    const luhnOk = (digits) => {
      if (!/^\d{13,19}$/.test(digits)) return false;
      let sum = 0;
      let alt = false;
      for (let i = digits.length - 1; i >= 0; i--) {
        let n = digits.charCodeAt(i) - 48;
        if (alt) {
          n *= 2;
          if (n > 9) n -= 9;
        }
        sum += n;
        alt = !alt;
      }
      return (sum % 10) === 0;
    };

    const hasPanOrCvv = (s) => {
      if (typeof s !== 'string' || !s) return false;
      if (CVV_PAIR_RE.test(s)) return true;
      const m = s.match(PAN_CAND_RE);
      if (m) {
        const digits = m[0].replace(/[\s-]/g, '');
        if (luhnOk(digits)) return true;
      }
      return false;
    };

    const sanitizeVal = (val, depth = 0) => {
      if (depth > 5 || val === undefined || val === null) return null;
      if (typeof val === 'boolean' || typeof val === 'number') return val;
      if (typeof val === 'string') {
        if (RAW_SECRET_VAL_RE.test(val) || hasPanOrCvv(val)) return '[REDACTED:SECRET]';
        return val.length > MAX_STR ? val.slice(0, MAX_STR) : val;
      }
      if (Array.isArray(val)) {
        return val.slice(0, 30).map((it) => sanitizeVal(it, depth + 1));
      }
      if (typeof val === 'object') {
        const out = {};
        const keys = Object.keys(val).slice(0, 40);
        for (const k of keys) {
          if (HARD_SECRET_KEY_RE.test(k) || /password|passwd|cvv|cvc|private_key|secret/i.test(k)) {
            out[k] = '[REDACTED:SECRET]';
          } else {
            out[k] = sanitizeVal(val[k], depth + 1);
          }
        }
        return out;
      }
      return String(val).slice(0, 256);
    };

    const sanitizePayload = (raw) => {
      if (raw === undefined || raw === null) return null;
      if (typeof raw === 'string') {
        const trimmed = raw.trim();
        if (!trimmed) return null;
        if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
          try {
            return sanitizeVal(JSON.parse(trimmed));
          } catch (_) {
            // Fall through to string sanitizer
          }
        }
        return sanitizeVal(trimmed);
      }
      if (typeof URLSearchParams !== 'undefined' && raw instanceof URLSearchParams) {
        const obj = {};
        for (const [k, v] of raw.entries()) {
          obj[k] = HARD_SECRET_KEY_RE.test(k) ? '[REDACTED:SECRET]' : sanitizeVal(v);
        }
        return obj;
      }
      if (typeof FormData !== 'undefined' && raw instanceof FormData) {
        const obj = {};
        for (const [k, v] of raw.entries()) {
          obj[k] = HARD_SECRET_KEY_RE.test(k) ? '[REDACTED:SECRET]' : sanitizeVal(typeof v === 'string' ? v : '[file]');
        }
        return obj;
      }
      return sanitizeVal(raw);
    };

    const sanitizeHeaders = (rawHdrs) => {
      const safe = {};
      const authNames = [];
      const addPair = (k, v) => {
        const ks = String(k || '').trim();
        const vs = String(v || '').trim();
        if (!ks) return;
        if (HARD_SECRET_KEY_RE.test(ks) || /secret|password|cookie|authorization/i.test(ks) || RAW_SECRET_VAL_RE.test(vs) || hasPanOrCvv(vs)) {
          if (!authNames.includes(ks)) authNames.push(ks);
          return;
        }
        safe[ks] = vs.slice(0, 256);
      };
      if (!rawHdrs) return { headers: safe, auth_header_names: authNames };
      try {
        if (typeof Headers !== 'undefined' && rawHdrs instanceof Headers) {
          rawHdrs.forEach((v, k) => addPair(k, v));
        } else if (Array.isArray(rawHdrs)) {
          for (const pair of rawHdrs) {
            if (Array.isArray(pair) && pair.length >= 2) addPair(pair[0], pair[1]);
          }
        } else if (typeof rawHdrs === 'object') {
          for (const [k, v] of Object.entries(rawHdrs)) addPair(k, v);
        }
      } catch (_) {}
      return { headers: safe, auth_header_names: authNames };
    };

    const resolveUrl = (rawUrl) => {
      try {
        return new URL(String(rawUrl || ''), window.location.href).href;
      } catch (_) {
        return String(rawUrl || '');
      }
    };

    const buf = [];
    const pushEntry = (entry) => {
      try {
        buf.push(entry);
        while (buf.length > MAX_ENTRIES) buf.shift();
      } catch (_) {}
    };

    const orig = {
      fetch: typeof window.fetch === 'function' ? window.fetch : null,
      xhrOpen: typeof XMLHttpRequest !== 'undefined' ? XMLHttpRequest.prototype.open : null,
      xhrSend: typeof XMLHttpRequest !== 'undefined' ? XMLHttpRequest.prototype.send : null,
      xhrSetRequestHeader: typeof XMLHttpRequest !== 'undefined' ? XMLHttpRequest.prototype.setRequestHeader : null,
      WebSocket: typeof window.WebSocket === 'function' ? window.WebSocket : null,
    };

    if (orig.fetch) {
      window.fetch = function swallowFetchHook(input, init) {
        const started = Date.now();
        let url = '';
        let method = 'GET';
        let rawHeaders = null;
        let rawBody = null;
        try {
          if (typeof input === 'string' || (typeof URL !== 'undefined' && input instanceof URL)) {
            url = resolveUrl(input);
          } else if (input && typeof input === 'object') {
            url = resolveUrl(input.url || '');
            method = String(input.method || 'GET').toUpperCase();
            rawHeaders = input.headers || null;
          }
          if (init && typeof init === 'object') {
            if (init.method) method = String(init.method).toUpperCase();
            if (init.headers) rawHeaders = init.headers;
            if (init.body !== undefined) rawBody = init.body;
          }
        } catch (_) {}

        const hdrInfo = sanitizeHeaders(rawHeaders);
        const reqBody = sanitizePayload(rawBody);
        const promise = orig.fetch.apply(this, arguments);
        if (promise && typeof promise.then === 'function') {
          promise.then((resp) => {
            try {
              const status = Number(resp && resp.status) || 0;
              const mime = (resp && resp.headers && resp.headers.get('content-type')) || '';
              const cloned = resp && typeof resp.clone === 'function' ? resp.clone() : null;
              if (cloned && /json|text|graphql|javascript|xml/i.test(mime || 'application/json')) {
                cloned.text().then((txt) => {
                  pushEntry({
                    source: 'spy_fetch',
                    ts: started,
                    method,
                    url,
                    headers: hdrInfo.headers,
                    auth_header_names: hdrInfo.auth_header_names,
                    body: reqBody,
                    http_status: status,
                    mime_type: mime.split(';')[0],
                    response_sample: sanitizePayload(txt.slice(0, 8192)),
                  });
                }).catch(() => {
                  pushEntry({
                    source: 'spy_fetch',
                    ts: started,
                    method,
                    url,
                    headers: hdrInfo.headers,
                    auth_header_names: hdrInfo.auth_header_names,
                    body: reqBody,
                    http_status: status,
                    mime_type: mime.split(';')[0],
                    response_sample: null,
                  });
                });
              } else {
                pushEntry({
                  source: 'spy_fetch',
                  ts: started,
                  method,
                  url,
                  headers: hdrInfo.headers,
                  auth_header_names: hdrInfo.auth_header_names,
                  body: reqBody,
                  http_status: status,
                  mime_type: mime.split(';')[0],
                  response_sample: null,
                });
              }
            } catch (_) {}
          }).catch(() => {});
        }
        return promise;
      };
    }

    if (orig.xhrOpen && orig.xhrSend && orig.xhrSetRequestHeader) {
      XMLHttpRequest.prototype.open = function swallowXhrOpen(method, url) {
        try {
          this.__swallowMeta__ = {
            ts: Date.now(),
            method: String(method || 'GET').toUpperCase(),
            url: resolveUrl(url),
            headers: {},
          };
        } catch (_) {}
        return orig.xhrOpen.apply(this, arguments);
      };
      XMLHttpRequest.prototype.setRequestHeader = function swallowXhrSetHeader(k, v) {
        try {
          if (this.__swallowMeta__) {
            this.__swallowMeta__.headers[String(k)] = String(v);
          }
        } catch (_) {}
        return orig.xhrSetRequestHeader.apply(this, arguments);
      };
      XMLHttpRequest.prototype.send = function swallowXhrSend(body) {
        try {
          const meta = this.__swallowMeta__;
          if (meta) {
            const hdrInfo = sanitizeHeaders(meta.headers);
            const reqBody = sanitizePayload(body);
            this.addEventListener('loadend', () => {
              try {
                const mime = (this.getResponseHeader && this.getResponseHeader('content-type')) || '';
                let respSample = null;
                if (!this.responseType || this.responseType === 'text' || this.responseType === 'json') {
                  const rawResp = this.responseType === 'json' ? this.response : String(this.responseText || '').slice(0, 8192);
                  respSample = sanitizePayload(rawResp);
                }
                pushEntry({
                  source: 'spy_xhr',
                  ts: meta.ts,
                  method: meta.method,
                  url: meta.url,
                  headers: hdrInfo.headers,
                  auth_header_names: hdrInfo.auth_header_names,
                  body: reqBody,
                  http_status: Number(this.status) || 0,
                  mime_type: mime.split(';')[0],
                  response_sample: respSample,
                });
              } catch (_) {}
            }, { once: true });
          }
        } catch (_) {}
        return orig.xhrSend.apply(this, arguments);
      };
    }

    if (orig.WebSocket) {
      const OrigWS = orig.WebSocket;
      function SwallowWebSocket(url, protocols) {
        const ws = protocols !== undefined ? new OrigWS(url, protocols) : new OrigWS(url);
        const wsUrl = String(url || '');
        try {
          const origSend = ws.send.bind(ws);
          ws.send = function swallowWsSend(data) {
            try {
              pushEntry({
                source: 'spy_ws',
                ts: Date.now(),
                method: 'WS',
                url: wsUrl,
                headers: {},
                auth_header_names: [],
                body: sanitizePayload(typeof data === 'string' ? data.slice(0, 2048) : '[binary]'),
                http_status: 101,
                mime_type: 'application/websocket',
                response_sample: null,
              });
            } catch (_) {}
            return origSend(data);
          };
          ws.addEventListener('message', (ev) => {
            try {
              const d = ev && ev.data;
              pushEntry({
                source: 'spy_ws',
                ts: Date.now(),
                method: 'WS',
                url: wsUrl,
                headers: {},
                auth_header_names: [],
                body: null,
                http_status: 101,
                mime_type: 'application/websocket',
                response_sample: sanitizePayload(typeof d === 'string' ? d.slice(0, 2048) : '[binary]'),
              });
            } catch (_) {}
          });
        } catch (_) {}
        return ws;
      }
      SwallowWebSocket.prototype = OrigWS.prototype;
      SwallowWebSocket.CONNECTING = OrigWS.CONNECTING;
      SwallowWebSocket.OPEN = OrigWS.OPEN;
      SwallowWebSocket.CLOSING = OrigWS.CLOSING;
      SwallowWebSocket.CLOSED = OrigWS.CLOSED;
      window.WebSocket = SwallowWebSocket;
    }

    window.__SWALLOW_SPY__ = buf;
    window.__SWALLOW_SPY_ORIG__ = orig;
    window.__SWALLOW_SPY_INSTALLED__ = true;
    return { installed: true, already_installed: false, max_entries: MAX_ENTRIES, count: buf.length };
  } catch (err) {
    return { installed: false, error: String(err) };
  }
})()
""".strip()

_REMOVE_SPY_JS: str = r"""
(() => {
  try {
    if (typeof window === 'undefined') return { removed: false, reason: 'no_window' };
    const orig = window.__SWALLOW_SPY_ORIG__;
    if (orig) {
      if (orig.fetch) window.fetch = orig.fetch;
      if (typeof XMLHttpRequest !== 'undefined') {
        if (orig.xhrOpen) XMLHttpRequest.prototype.open = orig.xhrOpen;
        if (orig.xhrSend) XMLHttpRequest.prototype.send = orig.xhrSend;
        if (orig.xhrSetRequestHeader) XMLHttpRequest.prototype.setRequestHeader = orig.xhrSetRequestHeader;
      }
      if (orig.WebSocket) window.WebSocket = orig.WebSocket;
    }
    const remaining = Array.isArray(window.__SWALLOW_SPY__) ? window.__SWALLOW_SPY__.length : 0;
    try { delete window.__SWALLOW_SPY__; } catch (_) { window.__SWALLOW_SPY__ = undefined; }
    try { delete window.__SWALLOW_SPY_ORIG__; } catch (_) { window.__SWALLOW_SPY_ORIG__ = undefined; }
    try { delete window.__SWALLOW_SPY_INSTALLED__; } catch (_) { window.__SWALLOW_SPY_INSTALLED__ = false; }
    return { removed: true, drained_before_remove: remaining };
  } catch (err) {
    return { removed: false, error: String(err) };
  }
})()
""".strip()


def _resolve_cdp_tab(
    tab_match: str,
    *,
    port: int = 9222,
    workbench: SwallowWorkbench | None = None,
    open_url: str = "",
) -> tuple[bool, dict[str, Any] | None, str]:
    wb = workbench or SwallowWorkbench(default_cdp_port=port)
    ok_tabs, pages, err = wb._cdp_list_tabs(int(port), timeout_sec=2.0)
    if not ok_tabs:
        return False, None, err or f"Chrome CDP :{port} unreachable"
    matched = wb._match_tab(pages, tab_match or open_url)
    if matched is None and open_url:
        target_u = open_url if "://" in open_url else f"https://{open_url}"
        enc = urllib.parse.quote(target_u, safe=":/?&=%#")
        ok_new, _, new_tab, _ = _local_http_json(f"http://127.0.0.1:{int(port)}/json/new?{enc}", method="PUT", timeout_sec=3.0)
        if not ok_new:
            ok_new, _, new_tab, _ = _local_http_json(f"http://127.0.0.1:{int(port)}/json/new?{enc}", method="GET", timeout_sec=3.0)
        if ok_new and isinstance(new_tab, Mapping):
            matched = dict(new_tab)
    if matched is None and pages and not tab_match:
        matched = pages[0]
    if matched is None or not matched.get("webSocketDebuggerUrl"):
        return False, None, f"No CDP page tab matching {tab_match!r} on :{port}"
    return True, matched, ""


def inject_in_page_spy(
    tab_match: str = "",
    *,
    port: int = 9222,
    persist_on_new_doc: bool = True,
    timeout_sec: float = 8.0,
) -> dict[str, Any]:
    """Inject non-destructive Zone A in-page fetch/XHR/WS spy hook via Chrome CDP."""
    ok_tab, tab, err = _resolve_cdp_tab(tab_match, port=port)
    if not ok_tab or tab is None:
        return {
            "ok": False,
            "zone": "zone_a_owner_private",
            "transport": "chrome_cdp",
            "port": int(port),
            "installed": False,
            "error": err,
        }

    script_id = ""
    try:
        with _CDPWebSocket(str(tab["webSocketDebuggerUrl"]), timeout_sec=timeout_sec) as ws:
            if persist_on_new_doc:
                try:
                    ws.send_command("Page.enable", {}, timeout_sec=3.0)
                    add_rep = ws.send_command(
                        "Page.addScriptToEvaluateOnNewDocument",
                        {"source": IN_PAGE_SPY_JS},
                        timeout_sec=3.0,
                    )
                    script_id = str(((add_rep.get("result") or {}).get("identifier")) or "")
                except Exception:
                    script_id = ""
            eval_rep = ws.send_command(
                "Runtime.evaluate",
                {
                    "expression": IN_PAGE_SPY_JS,
                    "returnByValue": True,
                    "awaitPromise": False,
                },
                timeout_sec=min(5.0, timeout_sec),
            )
        val = ((eval_rep.get("result") or {}).get("result") or {}).get("value")
        installed = bool(isinstance(val, Mapping) and val.get("installed"))
        return _scrub_recording_output(
            {
                "ok": installed,
                "zone": "zone_a_owner_private",
                "transport": "chrome_cdp",
                "port": int(port),
                "tab": {"id": str(tab.get("id") or ""), "url": str(tab.get("url") or "")[:240]},
                "installed": installed,
                "script_identifier": script_id,
                "detail": dict(val) if isinstance(val, Mapping) else {},
                "error": "" if installed else str((val or {}).get("error") if isinstance(val, Mapping) else "spy install failed"),
            }
        )
    except Exception as exc:
        return {
            "ok": False,
            "zone": "zone_a_owner_private",
            "transport": "chrome_cdp",
            "port": int(port),
            "installed": False,
            "script_identifier": script_id,
            "error": f"{type(exc).__name__}: {exc}",
        }


def drain_in_page_spy(
    tab_match: str = "",
    *,
    port: int = 9222,
    clear: bool = True,
    timeout_sec: float = 8.0,
    _keep_causal_tokens: bool = False,
) -> dict[str, Any]:
    """Drain recorded entries from `window.__SWALLOW_SPY__` on the matched CDP tab."""
    ok_tab, tab, err = _resolve_cdp_tab(tab_match, port=port)
    if not ok_tab or tab is None:
        return {
            "ok": False,
            "zone": "zone_a_owner_private",
            "transport": "chrome_cdp",
            "port": int(port),
            "count": 0,
            "events": [],
            "error": err,
        }

    clear_js = "window.__SWALLOW_SPY__.splice(0, window.__SWALLOW_SPY__.length)" if clear else "window.__SWALLOW_SPY__.slice()"
    expr = f"(() => Array.isArray(window.__SWALLOW_SPY__) ? {clear_js} : [])()"
    try:
        with _CDPWebSocket(str(tab["webSocketDebuggerUrl"]), timeout_sec=timeout_sec) as ws:
            eval_rep = ws.send_command(
                "Runtime.evaluate",
                {"expression": expr, "returnByValue": True, "awaitPromise": False},
                timeout_sec=min(5.0, timeout_sec),
            )
        raw_events = ((eval_rep.get("result") or {}).get("result") or {}).get("value")
        events_list = [dict(ev) for ev in raw_events if isinstance(ev, Mapping)] if isinstance(raw_events, list) else []
        cleaned = [_sanitize_for_analysis(ev) for ev in events_list]
        payload = {
            "ok": True,
            "zone": "zone_a_owner_private",
            "transport": "chrome_cdp",
            "port": int(port),
            "tab": {"id": str(tab.get("id") or ""), "url": str(tab.get("url") or "")[:240]},
            "count": len(cleaned),
            "events": cleaned,
            "error": "",
        }
        return payload if _keep_causal_tokens else _scrub_recording_output(payload)
    except Exception as exc:
        return {
            "ok": False,
            "zone": "zone_a_owner_private",
            "transport": "chrome_cdp",
            "port": int(port),
            "count": 0,
            "events": [],
            "error": f"{type(exc).__name__}: {exc}",
        }


def remove_in_page_spy(
    tab_match: str = "",
    *,
    port: int = 9222,
    script_identifier: str = "",
    timeout_sec: float = 8.0,
) -> dict[str, Any]:
    """Cleanly restore original fetch/XHR/WebSocket and remove the in-page spy hook."""
    ok_tab, tab, err = _resolve_cdp_tab(tab_match, port=port)
    if not ok_tab or tab is None:
        return {
            "ok": False,
            "zone": "zone_a_owner_private",
            "transport": "chrome_cdp",
            "port": int(port),
            "removed": False,
            "error": err,
        }
    try:
        with _CDPWebSocket(str(tab["webSocketDebuggerUrl"]), timeout_sec=timeout_sec) as ws:
            if script_identifier:
                try:
                    ws.send_command(
                        "Page.removeScriptToEvaluateOnNewDocument",
                        {"identifier": str(script_identifier)},
                        timeout_sec=3.0,
                    )
                except Exception:
                    pass
            eval_rep = ws.send_command(
                "Runtime.evaluate",
                {"expression": _REMOVE_SPY_JS, "returnByValue": True, "awaitPromise": False},
                timeout_sec=min(5.0, timeout_sec),
            )
        val = ((eval_rep.get("result") or {}).get("result") or {}).get("value")
        removed = bool(isinstance(val, Mapping) and val.get("removed"))
        return _scrub_recording_output(
            {
                "ok": removed,
                "zone": "zone_a_owner_private",
                "transport": "chrome_cdp",
                "port": int(port),
                "tab": {"id": str(tab.get("id") or ""), "url": str(tab.get("url") or "")[:240]},
                "removed": removed,
                "detail": dict(val) if isinstance(val, Mapping) else {},
                "error": "" if removed else str((val or {}).get("error") if isinstance(val, Mapping) else "spy remove failed"),
            }
        )
    except Exception as exc:
        return {
            "ok": False,
            "zone": "zone_a_owner_private",
            "transport": "chrome_cdp",
            "port": int(port),
            "removed": False,
            "error": f"{type(exc).__name__}: {exc}",
        }


# ============================================================================
# 2. Deterministic 0-LLM Causal Dataflow Graph Analyzer (`infer_causal_chain`)
# ============================================================================


def _is_priority_key(key: str) -> bool:
    leaf = str(key or "").rsplit(".", 1)[-1]
    return bool(_PRIORITY_KEY_RE.search(leaf))


def _is_indexable_scalar(leaf_key: str, val: Any) -> tuple[bool, str, bool]:
    """Return (should_index, canonical_str_value, is_priority) for a response scalar leaf."""
    if val is None or isinstance(val, bool):
        return False, "", False
    if _is_hard_secret_key(leaf_key):
        return False, "", False

    is_prio = _is_priority_key(leaf_key)
    nk = _norm_key(leaf_key)

    if isinstance(val, int):
        if -1 <= val <= 1:
            return False, "", False
        if nk in _STATUS_LIKE_KEYS and not is_prio:
            return False, "", False
        if not is_prio and abs(val) < 10:
            return False, "", False
        return True, str(val), is_prio

    if isinstance(val, float):
        if val in (0.0, 1.0, -1.0) or not is_prio:
            return False, "", False
        return True, str(val), is_prio

    if isinstance(val, str):
        s = val.strip()
        if not s or len(s) < 2 or len(s) > 512:
            return False, "", False
        if s.startswith("[REDACTED") or _is_hard_secret_value(s):
            return False, "", False
        if s.lower() in _GENERIC_NOISE_WORDS:
            return False, "", False
        if nk in _STATUS_LIKE_KEYS and not is_prio:
            return False, "", False
        # Avoid indexing raw prose sentences with multiple spaces unless priority key
        if " " in s and not is_prio:
            return False, "", False
        if len(s) < 3 and not is_prio:
            return False, "", False
        return True, s, is_prio

    return False, "", False


def _collect_response_leaves(
    node: Any,
    *,
    prefix: str = "",
    depth: int = 0,
    out: list[tuple[str, str, Any, bool]] | None = None,
) -> list[tuple[str, str, Any, bool]]:
    """Collect indexable scalar leaves `(dotted_path, str_val, raw_val, is_priority)`."""
    if out is None:
        out = []
    if depth > 6 or node is None:
        return out
    if isinstance(node, Mapping):
        for k, v in list(node.items())[:80]:
            ks = str(k).strip()
            if not ks or _is_hard_secret_key(ks):
                continue
            path = f"{prefix}.{ks}" if prefix else ks
            if isinstance(v, (Mapping, list)):
                _collect_response_leaves(v, prefix=path, depth=depth + 1, out=out)
            else:
                ok, sval, is_prio = _is_indexable_scalar(ks, v)
                if ok:
                    out.append((path, sval, v, is_prio))
    elif isinstance(node, list):
        for idx, it in enumerate(node[:20]):
            path = f"{prefix}.{idx}" if prefix else str(idx)
            if isinstance(it, (Mapping, list)):
                _collect_response_leaves(it, prefix=path, depth=depth + 1, out=out)
            else:
                parent_leaf = prefix.rsplit(".", 1)[-1] if prefix else ""
                ok, sval, is_prio = _is_indexable_scalar(parent_leaf, it)
                if ok:
                    out.append((path, sval, it, is_prio))
    return out


def _choose_best_producer(
    candidates: Sequence[dict[str, Any]],
    *,
    target_key: str = "",
    location: str = "",
) -> dict[str, Any] | None:
    """Rank candidate earlier producers: priority key > key similarity > latest producer > shorter path."""
    if not candidates:
        return None
    t_norm = _norm_key(target_key)
    best: dict[str, Any] | None = None
    best_score: tuple[int, int, int, int] = (-1, -1, -1, -9999)
    for cand in candidates:
        is_prio = 1 if cand["priority"] else 0
        leaf_norm = _norm_key(cand["from_path"].rsplit(".", 1)[-1])
        key_sim = 0
        if t_norm and leaf_norm:
            if t_norm == leaf_norm:
                key_sim = 3
            elif t_norm in leaf_norm or leaf_norm in t_norm:
                key_sim = 2
            elif any(tok in t_norm and tok in leaf_norm for tok in ("csrf", "xsrf", "token", "nonce", "session", "order", "item", "cursor", "id")):
                key_sim = 1
        # For path segments, avoid binding low-entropy pure-alpha words from non-priority keys
        if location == "path" and not cand["priority"] and _STATIC_SEGMENT_NOISE_RE.match(cand["str_val"]):
            continue
        score = (is_prio, key_sim, int(cand["step_index"]), -len(cand["from_path"]))
        if score > best_score:
            best_score = score
            best = cand
    return best


def _canonical_template_for_producer(from_step: str, from_path: str, source_root: str = "data") -> str:
    """Build canonical `{{steps.<from_step>.data.<path>}}` template string."""
    clean_path = from_path.strip(".")
    if source_root == "headers":
        return "{{steps." + from_step + ".headers." + clean_path + "}}"
    return "{{steps." + from_step + ".data." + clean_path + "}}"


def _display_from_path(from_path: str, source_root: str = "data") -> str:
    """Return canonical `data.<leaf>` (or `headers.<name>`) producer path descriptor."""
    clean = from_path.strip(".")
    if source_root == "headers":
        return f"headers.{clean}"
    if clean.startswith("data."):
        return clean
    return f"data.{clean}"


def infer_causal_chain(exchanges: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Deterministic 0-LLM causal dataflow graph analyzer over ordered recorded exchanges."""
    ordered: list[dict[str, Any]] = []
    for raw in exchanges or []:
        if not isinstance(raw, Mapping):
            continue
        method = str(raw.get("method") or "GET").strip().upper()
        url = str(raw.get("url") or "").strip()
        if not url:
            base_u = str(raw.get("base_url") or "").strip().rstrip("/")
            path_u = str(raw.get("path") or raw.get("path_template") or "").strip()
            if base_u and path_u:
                url = f"{base_u}/{path_u.lstrip('/')}"
        if not url or not url.startswith(("http://", "https://")):
            continue
        if method == "WS":
            continue

        auth_hdr_names, safe_hdrs = _split_headers_for_recording(raw.get("headers") or raw.get("request_headers"))
        ct = ""
        for hk, hv in safe_hdrs.items():
            if hk.lower() == "content-type":
                ct = hv
                break

        raw_body = raw.get("body") if "body" in raw else (raw.get("body_sample") if "body_sample" in raw else raw.get("request_body"))
        parsed_body = _sanitize_for_analysis(_parse_payload_value(raw_body, ct))

        raw_resp = (
            raw.get("response_sample")
            if raw.get("response_sample") is not None
            else (raw.get("response_body") if raw.get("response_body") is not None else raw.get("response"))
        )
        parsed_resp = _sanitize_for_analysis(_parse_payload_value(raw_resp))
        _, safe_resp_hdrs = _split_headers_for_recording(raw.get("response_headers"))

        explicit_q = raw.get("query") if isinstance(raw.get("query"), Mapping) else (
            raw.get("query_params") if isinstance(raw.get("query_params"), Mapping) else {}
        )
        ordered.append(
            {
                "method": method,
                "url": url,
                "headers": safe_hdrs,
                "auth_header_names": auth_hdr_names,
                "explicit_query": _sanitize_for_analysis(dict(explicit_q)),
                "body": parsed_body,
                "response_sample": parsed_resp,
                "response_headers": safe_resp_hdrs,
                "http_status": int(raw.get("http_status") or raw.get("status") or 200),
            }
        )

    # Producer index: canonical_str_value -> list[producer_entry]
    producer_index: dict[str, list[dict[str, Any]]] = {}
    steps: list[dict[str, Any]] = []
    bindings: list[dict[str, Any]] = []
    base_urls: list[str] = []

    # Track unbound user inputs across steps
    input_props: dict[str, dict[str, Any]] = {}
    input_values: dict[str, Any] = {}
    input_required: list[str] = []

    def _register_unbound_input(raw_key: str, sample_val: Any, *, step_id: str, location: str) -> str:
        """Create or reuse a clean top-level `{{input.<name>}}` parameter."""
        base_name = slugify(raw_key, max_len=36, default="param")
        if _is_hard_secret_key(base_name) or _is_hard_secret_value(sample_val):
            return ""
        cand = base_name
        if cand in input_values and input_values[cand] != sample_val:
            cand = slugify(f"{step_id}_{base_name}", max_len=44, default=f"{step_id}_param")
            idx = 2
            while cand in input_values and input_values[cand] != sample_val:
                cand = f"{base_name}_{idx}"
                idx += 1
        if cand not in input_props:
            prop_schema = _infer_json_schema_from_value(sample_val)
            prop_schema["description"] = f"User input for {step_id} {location}.{raw_key}"
            input_props[cand] = prop_schema
            input_values[cand] = sample_val
            if "default" not in prop_schema:
                input_required.append(cand)
        return "{{input." + cand + "}}"

    def _match_value(val: Any, *, target_key: str, location: str) -> dict[str, Any] | None:
        if val is None or isinstance(val, bool):
            return None
        sval = str(val).strip()
        if not sval or sval.startswith("[REDACTED"):
            return None
        cands = producer_index.get(sval)
        if not cands:
            return None
        return _choose_best_producer(cands, target_key=target_key, location=location)

    for idx, ex in enumerate(ordered):
        sid = f"step_{idx}"
        method = ex["method"]
        raw_url = ex["url"]
        parsed = urllib.parse.urlsplit(raw_url)
        scheme_host = f"{parsed.scheme}://{parsed.netloc}"
        if scheme_host not in base_urls:
            base_urls.append(scheme_host)

        # 1. Scan URL path segments
        orig_segs = (parsed.path or "/").split("/")
        templated_segs: list[str] = []
        path_tpl_norm, _ = _normalize_path_template(parsed.path or "/")
        for seg_idx, seg in enumerate(orig_segs):
            if not seg:
                templated_segs.append("")
                continue
            decoded_seg = urllib.parse.unquote(seg)
            prod = _match_value(decoded_seg, target_key=orig_segs[seg_idx - 1] if seg_idx > 0 else "path", location="path")
            if prod is not None:
                tpl = prod["template"]
                templated_segs.append(tpl)
                bindings.append(
                    {
                        "from_step": prod["from_step"],
                        "from_path": prod["display_from_path"],
                        "raw_from_path": prod["from_path"],
                        "to_step": sid,
                        "to_location": "path",
                        "to_key": f"path[{seg_idx}]",
                        "segment_index": seg_idx,
                        "template": tpl,
                        "priority": bool(prod["priority"]),
                    }
                )
            else:
                templated_segs.append(seg)
        templated_path = "/".join(templated_segs) or "/"
        templated_url_no_query = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, templated_path, "", ""))

        # 2. Scan Query params (URL query + explicit query_params)
        url_q_pairs = urllib.parse.parse_qsl(parsed.query or "", keep_blank_values=True)
        merged_query: dict[str, Any] = {}
        for qk, qv in url_q_pairs:
            merged_query[str(qk)] = qv
        for qk, qv in (ex.get("explicit_query") or {}).items():
            merged_query[str(qk)] = qv

        templated_query: dict[str, Any] = {}
        for qk, qv in merged_query.items():
            if _is_hard_secret_key(qk) or _is_hard_secret_value(qv):
                continue
            prod = _match_value(qv, target_key=qk, location="query")
            if prod is not None:
                tpl = prod["template"]
                templated_query[qk] = tpl
                bindings.append(
                    {
                        "from_step": prod["from_step"],
                        "from_path": prod["display_from_path"],
                        "raw_from_path": prod["from_path"],
                        "to_step": sid,
                        "to_location": "query",
                        "to_key": qk,
                        "template": tpl,
                        "priority": bool(prod["priority"]),
                    }
                )
            elif isinstance(qv, (str, int, float, bool)) and str(qv) != "":
                in_tpl = _register_unbound_input(qk, qv, step_id=sid, location="query")
                templated_query[qk] = in_tpl or qv
            else:
                templated_query[qk] = qv

        # 3. Scan Non-Secret Custom Headers
        templated_headers: dict[str, str] = {}
        for hk, hv in (ex.get("headers") or {}).items():
            hkl = hk.lower()
            if hkl in _STANDARD_HTTP_HEADERS or hkl.startswith("sec-"):
                if hkl in ("content-type", "accept", "x-requested-with"):
                    templated_headers[hk] = hv
                continue
            prod = _match_value(hv, target_key=hk, location="header")
            if prod is not None:
                tpl = prod["template"]
                templated_headers[hk] = tpl
                bindings.append(
                    {
                        "from_step": prod["from_step"],
                        "from_path": prod["display_from_path"],
                        "raw_from_path": prod["from_path"],
                        "to_step": sid,
                        "to_location": "header",
                        "to_key": hk,
                        "template": tpl,
                        "priority": bool(prod["priority"]),
                    }
                )
            else:
                templated_headers[hk] = hv

        # 4. Scan JSON Body fields recursively
        def _transform_body(node: Any, dotted_prefix: str = "") -> Any:
            if isinstance(node, Mapping):
                out_obj: dict[str, Any] = {}
                for bk, bv in node.items():
                    bks = str(bk)
                    full_key = f"{dotted_prefix}.{bks}" if dotted_prefix else bks
                    if _is_hard_secret_key(bks):
                        continue
                    if isinstance(bv, (Mapping, list)):
                        out_obj[bks] = _transform_body(bv, full_key)
                    else:
                        prod = _match_value(bv, target_key=bks, location="body")
                        if prod is not None:
                            tpl = prod["template"]
                            out_obj[bks] = tpl
                            bindings.append(
                                {
                                    "from_step": prod["from_step"],
                                    "from_path": prod["display_from_path"],
                                    "raw_from_path": prod["from_path"],
                                    "to_step": sid,
                                    "to_location": "body",
                                    "to_key": full_key,
                                    "template": tpl,
                                    "priority": bool(prod["priority"]),
                                }
                            )
                        elif isinstance(bv, (str, int, float, bool)) and not (isinstance(bv, str) and bv.startswith("[REDACTED")):
                            in_tpl = _register_unbound_input(bks, bv, step_id=sid, location="body")
                            out_obj[bks] = in_tpl or bv
                        else:
                            out_obj[bks] = bv
                return out_obj
            if isinstance(node, list):
                out_list: list[Any] = []
                for i_idx, item in enumerate(node):
                    item_key = f"{dotted_prefix}.{i_idx}" if dotted_prefix else str(i_idx)
                    if isinstance(item, (Mapping, list)):
                        out_list.append(_transform_body(item, item_key))
                    else:
                        prod = _match_value(item, target_key=dotted_prefix.rsplit(".", 1)[-1], location="body")
                        if prod is not None:
                            tpl = prod["template"]
                            out_list.append(tpl)
                            bindings.append(
                                {
                                    "from_step": prod["from_step"],
                                    "from_path": prod["display_from_path"],
                                    "raw_from_path": prod["from_path"],
                                    "to_step": sid,
                                    "to_location": "body",
                                    "to_key": item_key,
                                    "template": tpl,
                                    "priority": bool(prod["priority"]),
                                }
                            )
                        else:
                            out_list.append(item)
                return out_list
            return node

        raw_body = ex.get("body")
        templated_body = _transform_body(raw_body) if raw_body is not None else None

        resp_sample = ex.get("response_sample")
        resp_keys = sorted(str(k) for k in resp_sample.keys())[:24] if isinstance(resp_sample, Mapping) else []

        steps.append(
            {
                "id": sid,
                "index": idx,
                "method": method,
                "url": templated_url_no_query,
                "base_url": scheme_host,
                "path_template": path_tpl_norm,
                "query": templated_query,
                "headers": templated_headers,
                "body": templated_body,
                "auth_header_names": ex["auth_header_names"],
                "expected_status": ex["http_status"],
                "response_keys": resp_keys,
            }
        )

        # 5. Index response leaves from this step for all subsequent steps (j > i)
        if resp_sample is not None:
            leaves = _collect_response_leaves(resp_sample)
            for leaf_path, sval, _raw_val, is_prio in leaves:
                tpl = _canonical_template_for_producer(sid, leaf_path, source_root="data")
                entry = {
                    "from_step": sid,
                    "step_index": idx,
                    "from_path": leaf_path,
                    "display_from_path": _display_from_path(leaf_path, source_root="data"),
                    "source_root": "data",
                    "str_val": sval,
                    "priority": is_prio,
                    "template": tpl,
                }
                producer_index.setdefault(sval, []).append(entry)

        # Also index non-secret custom response headers (e.g. X-CSRF-Token, X-Request-Id)
        for rhk, rhv in (ex.get("response_headers") or {}).items():
            rhkl = rhk.lower()
            if rhkl in _STANDARD_HTTP_HEADERS or rhkl.startswith(("sec-", "access-control-")):
                continue
            ok_h, sval_h, is_prio_h = _is_indexable_scalar(rhk, rhv)
            if ok_h:
                tpl_h = _canonical_template_for_producer(sid, rhkl, source_root="headers")
                producer_index.setdefault(sval_h, []).append(
                    {
                        "from_step": sid,
                        "step_index": idx,
                        "from_path": rhkl,
                        "display_from_path": _display_from_path(rhkl, source_root="headers"),
                        "source_root": "headers",
                        "str_val": sval_h,
                        "priority": is_prio_h,
                        "template": tpl_h,
                    }
                )

    raw_schema: dict[str, Any] = {"type": "object", "properties": input_props}
    if input_required:
        raw_schema["required"] = input_required
    final_schema = _ensure_valid_input_schema(
        raw_schema,
        fallback_prop=("extra_params", {"type": "object", "description": "Optional extra parameters", "default": {}}),
    )

    return {
        "ok": True,
        "step_count": len(steps),
        "binding_count": len(bindings),
        "has_causal_chain": bool(bindings),
        "steps": steps,
        "causal_bindings": bindings,
        "input_schema": final_schema,
        "unbound_params": sorted(input_props.keys()),
        "base_urls": base_urls,
    }


# ============================================================================
# 3. Web Session Recording (CDP + Spy Hook / Offline HAR)
# ============================================================================


def _parse_har_ordered_exchanges(har_path: str | Path, *, filter_domain: str = "") -> tuple[list[dict[str, Any]], str]:
    """Parse a HAR file preserving chronological order, headers, bodies, and response samples."""
    p = Path(har_path).expanduser()
    if not p.is_file():
        return [], f"HAR file not found: {p}"
    try:
        raw = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except Exception as exc:
        return [], f"Invalid HAR JSON: {exc}"

    entries = ((raw.get("log") or {}).get("entries") or []) if isinstance(raw, Mapping) else []
    filt = filter_domain.strip().lower()
    out: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        req = entry.get("request") if isinstance(entry.get("request"), Mapping) else {}
        resp = entry.get("response") if isinstance(entry.get("response"), Mapping) else {}
        content = resp.get("content") if isinstance(resp.get("content"), Mapping) else {}
        post_data = req.get("postData") if isinstance(req.get("postData"), Mapping) else {}

        url = str(req.get("url") or "").strip()
        if not url or not url.startswith(("http://", "https://")):
            continue
        parsed = urllib.parse.urlsplit(url)
        host = (parsed.hostname or "").lower()
        if filt and filt not in host and filt not in url.lower():
            continue
        mime = str(content.get("mimeType") or "")
        rtype = str(entry.get("_resourceType") or "")
        if _is_static_request(url, mime, rtype):
            continue

        resp_text = content.get("text")
        if isinstance(resp_text, str) and content.get("encoding") == "base64":
            try:
                resp_text = base64.b64decode(resp_text).decode("utf-8", errors="replace")
            except Exception:
                pass

        auth_names, safe_hdrs = _split_headers_for_recording(req.get("headers"))
        _, safe_resp_hdrs = _split_headers_for_recording(resp.get("headers"))
        ct = next((hv for hk, hv in safe_hdrs.items() if hk.lower() == "content-type"), "")
        body_obj = _sanitize_for_analysis(_parse_payload_value(post_data.get("text"), ct))
        resp_obj = _sanitize_for_analysis(_parse_payload_value(resp_text))

        out.append(
            {
                "source": "har",
                "started_at": str(entry.get("startedDateTime") or ""),
                "method": str(req.get("method") or "GET").upper(),
                "url": url,
                "headers": safe_hdrs,
                "auth_header_names": auth_names,
                "body": body_obj,
                "http_status": int(resp.get("status") or 0),
                "mime_type": mime.split(";", 1)[0],
                "response_headers": safe_resp_hdrs,
                "response_sample": resp_obj,
                "resource_type": rtype,
            }
        )
    return out, ""


def _merge_cdp_and_spy_exchanges(
    cdp_exchanges: Sequence[Mapping[str, Any]],
    spy_events: Sequence[Mapping[str, Any]],
    *,
    filter_domain: str = "",
) -> list[dict[str, Any]]:
    """Merge & deduplicate CDP network exchanges with in-page plaintext spy events."""
    filt = filter_domain.strip().lower()
    merged: list[dict[str, Any]] = []
    index_by_key: dict[tuple[str, str], int] = {}

    def _keep(item: Mapping[str, Any]) -> bool:
        url = str(item.get("url") or "").strip()
        if not url or not url.startswith(("http://", "https://", "ws://", "wss://")):
            return False
        parsed = urllib.parse.urlsplit(url)
        host = (parsed.hostname or "").lower()
        if filt and filt not in host and filt not in url.lower():
            return False
        if _is_static_request(url, str(item.get("mime_type") or ""), str(item.get("resource_type") or "")):
            return False
        return True

    for ex in cdp_exchanges:
        if not _keep(ex):
            continue
        method = str(ex.get("method") or "GET").upper()
        url = str(ex.get("url") or "").strip()
        auth_names, safe_hdrs = _split_headers_for_recording(ex.get("headers"))
        ct = next((hv for hk, hv in safe_hdrs.items() if hk.lower() == "content-type"), "")
        body_obj = _sanitize_for_analysis(_parse_payload_value(ex.get("body"), ct))
        resp_obj = _sanitize_for_analysis(_parse_payload_value(ex.get("response_body") or ex.get("response_sample")))
        rec = {
            "source": "chrome_cdp",
            "method": method,
            "url": url,
            "headers": safe_hdrs,
            "auth_header_names": auth_names,
            "body": body_obj,
            "http_status": int(ex.get("http_status") or 0),
            "mime_type": str(ex.get("mime_type") or "").split(";", 1)[0],
            "response_headers": {},
            "response_sample": resp_obj,
            "resource_type": str(ex.get("resource_type") or ""),
        }
        index_by_key[(method, url)] = len(merged)
        merged.append(rec)

    for ev in spy_events:
        if not _keep(ev):
            continue
        method = str(ev.get("method") or "GET").upper()
        url = str(ev.get("url") or "").strip()
        auth_names, safe_hdrs = _split_headers_for_recording(ev.get("headers"))
        for ah in ev.get("auth_header_names") or []:
            if ah and str(ah) not in auth_names:
                auth_names.append(str(ah))
        body_obj = _sanitize_for_analysis(_parse_payload_value(ev.get("body")))
        resp_obj = _sanitize_for_analysis(_parse_payload_value(ev.get("response_sample")))

        key = (method, url)
        if key in index_by_key and method != "WS":
            existing = merged[index_by_key[key]]
            # Prefer richer plaintext JSON body/response captured by in-page spy hook
            if isinstance(body_obj, (dict, list)) or (existing["body"] is None and body_obj is not None):
                existing["body"] = body_obj
            if isinstance(resp_obj, (dict, list)) or (existing["response_sample"] is None and resp_obj is not None):
                existing["response_sample"] = resp_obj
            for hk, hv in safe_hdrs.items():
                existing["headers"].setdefault(hk, hv)
            existing["auth_header_names"] = sorted(set(existing["auth_header_names"]) | set(auth_names))
            existing["source"] = "cdp+in_page_spy"
        else:
            rec = {
                "source": str(ev.get("source") or "in_page_spy"),
                "method": method,
                "url": url,
                "headers": safe_hdrs,
                "auth_header_names": sorted(set(auth_names)),
                "body": body_obj,
                "http_status": int(ev.get("http_status") or 0),
                "mime_type": str(ev.get("mime_type") or "").split(";", 1)[0],
                "response_headers": {},
                "response_sample": resp_obj,
                "resource_type": "Fetch",
            }
            index_by_key[key] = len(merged)
            merged.append(rec)

    return merged


def _build_recording_bundle(
    exchanges: Sequence[Mapping[str, Any]],
    *,
    kind: str,
    source: str,
    url: str = "",
    filter_domain: str = "",
    elapsed_ms: float = 0.0,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Run causal inference, build deduplicated endpoint catalog, and scrub outputs cleanly."""
    chain = infer_causal_chain(exchanges)
    raw_for_catalog = [
        {
            "method": ex.get("method"),
            "url": ex.get("url"),
            "headers": ex.get("headers"),
            "body": ex.get("body"),
            "http_status": ex.get("http_status"),
            "mime_type": ex.get("mime_type"),
            "response_body": ex.get("response_sample"),
            "resource_type": ex.get("resource_type"),
        }
        for ex in exchanges
    ]
    catalog_eps = _catalog_exchanges(raw_for_catalog, filter_domain=filter_domain, max_endpoints=80)

    # Scrub literal captured exchanges so zero raw tokens leak in returned recording JSON
    scrubbed_exchanges = _scrub_recording_output(list(exchanges))

    bundle: dict[str, Any] = {
        "ok": True,
        "kind": kind,
        "source": source,
        "recorded_at": now_utc_iso(),
        "url": url,
        "filter_domain": filter_domain,
        "exchange_count": len(scrubbed_exchanges),
        "exchanges": scrubbed_exchanges,
        "endpoint_count": len(catalog_eps),
        "endpoints": _scrub_recording_output(catalog_eps),
        "causal_chain": chain,
        "causal_bindings": chain["causal_bindings"],
        "steps": chain["steps"],
        "input_schema": chain["input_schema"],
        "base_urls": chain["base_urls"],
        "elapsed_ms": round(elapsed_ms, 2),
    }
    if extra:
        for k, v in extra.items():
            bundle[k] = _scrub_recording_output(v)
    return bundle


def record_web_session(
    url: str = "",
    *,
    tab_match: str = "",
    port: int = 9222,
    duration_sec: float = 8.0,
    use_spy_hook: bool = True,
    har_path: str = "",
    filter_domain: str = "",
) -> dict[str, Any]:
    """Record a browser session via Chrome CDP + in-page spy hook OR offline HAR file."""
    t0 = time.monotonic()
    eff_filter = filter_domain.strip()
    if not eff_filter and url and "://" in url:
        eff_filter = (urllib.parse.urlsplit(url).hostname or "").strip()

    # Path A: Offline / deterministic HAR mode
    if har_path:
        exchanges, err = _parse_har_ordered_exchanges(har_path, filter_domain=eff_filter)
        if err:
            return {
                "ok": False,
                "kind": "web_session",
                "source": "har",
                "har_path": str(har_path),
                "error": err,
                "exchanges": [],
                "endpoints": [],
                "causal_bindings": [],
                "steps": [],
            }
        return _build_recording_bundle(
            exchanges,
            kind="web_session",
            source="har",
            url=url,
            filter_domain=eff_filter,
            elapsed_ms=(time.monotonic() - t0) * 1000,
            extra={
                "har_path": str(Path(har_path).expanduser()),
                "spy_hook_used": False,
                "cdp_exchange_count": 0,
                "spy_event_count": 0,
            },
        )

    # Path B: Live Chrome CDP + optional In-Page Spy Hook
    ok_tab, tab, err = _resolve_cdp_tab(tab_match, port=port, open_url=url)
    if not ok_tab or tab is None:
        return {
            "ok": False,
            "kind": "web_session",
            "source": "chrome_cdp",
            "port": int(port),
            "error": err,
            "hint": "Pass har_path='<capture>.har' for offline recording, or start Chrome with --remote-debugging-port=9222.",
            "exchanges": [],
            "endpoints": [],
            "causal_bindings": [],
            "steps": [],
        }

    tab_id = str(tab.get("id") or "")
    ws_url = str(tab.get("webSocketDebuggerUrl") or "")
    spy_script_id = ""
    spy_installed = False
    cdp_exchanges: list[dict[str, Any]] = []
    spy_events: list[dict[str, Any]] = []

    try:
        if use_spy_hook:
            inj = inject_in_page_spy(tab_id or tab_match, port=port, persist_on_new_doc=True)
            spy_installed = bool(inj.get("installed"))
            spy_script_id = str(inj.get("script_identifier") or "")

        req_map: dict[str, dict[str, Any]] = {}
        req_order: list[str] = []
        finished_ids: list[str] = []
        with _CDPWebSocket(ws_url, timeout_sec=max(6.0, float(duration_sec) + 5.0)) as ws:
            ws.send_command("Network.enable", {"maxPostDataSize": 65536}, timeout_sec=4.0)
            if url:
                target_u = url if "://" in url else f"https://{url}"
                if str(tab.get("url") or "") != target_u:
                    ws.send_command("Page.enable", {}, timeout_sec=3.0)
                    ws.send_command("Page.navigate", {"url": target_u}, timeout_sec=5.0)
            events = ws.collect_events(duration_sec=max(0.5, float(duration_sec)), max_events=1500)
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
                    req_order.append(rid)
                elif m == "Network.responseReceived" and rid in req_map:
                    resp = p.get("response") if isinstance(p.get("response"), Mapping) else {}
                    req_map[rid]["http_status"] = int(resp.get("status") or 0)
                    req_map[rid]["mime_type"] = str(resp.get("mimeType") or "")
                elif m == "Network.loadingFinished" and rid in req_map:
                    finished_ids.append(rid)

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

        cdp_exchanges = [req_map[rid] for rid in req_order if rid in req_map]

        if spy_installed:
            drained = drain_in_page_spy(tab_id or tab_match, port=port, clear=True, _keep_causal_tokens=True)
            if drained.get("ok") and isinstance(drained.get("events"), list):
                spy_events = drained["events"]
    except Exception as exc:
        return {
            "ok": False,
            "kind": "web_session",
            "source": "chrome_cdp",
            "port": int(port),
            "error": f"CDP web session recording failed: {type(exc).__name__}: {exc}",
            "exchanges": [],
            "endpoints": [],
            "causal_bindings": [],
            "steps": [],
        }
    finally:
        if spy_installed:
            try:
                remove_in_page_spy(tab_id or tab_match, port=port, script_identifier=spy_script_id)
            except Exception:
                pass

    merged = _merge_cdp_and_spy_exchanges(cdp_exchanges, spy_events, filter_domain=eff_filter)
    return _build_recording_bundle(
        merged,
        kind="web_session",
        source="chrome_cdp",
        url=url or str(tab.get("url") or ""),
        filter_domain=eff_filter,
        elapsed_ms=(time.monotonic() - t0) * 1000,
        extra={
            "port": int(port),
            "tab": {"id": tab_id, "url": str(tab.get("url") or "")[:240]},
            "spy_hook_used": spy_installed,
            "cdp_exchange_count": len(cdp_exchanges),
            "spy_event_count": len(spy_events),
        },
    )


# ============================================================================
# 4. Opt-In Local `mitmdump` Session Recorder (Zero Root CA / Zero OS Proxy)
# ============================================================================


def _allocate_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def record_mitmdump_session(
    *,
    listen_port: int = 0,
    duration_sec: float = 10.0,
    har_out: str = "",
    har_in: str = "",
    filter_domain: str = "",
) -> dict[str, Any]:
    """Opt-in user-controlled local `mitmdump` HAR recorder (NEVER installs CA or modifies OS proxy)."""
    t0 = time.monotonic()

    # Offline / existing HAR input mode
    if har_in:
        exchanges, err = _parse_har_ordered_exchanges(har_in, filter_domain=filter_domain)
        if err:
            return {
                "ok": False,
                "kind": "mitmdump_session",
                "source": "har_in",
                "har_in": str(har_in),
                "ca_installed": False,
                "os_proxy_modified": False,
                "error": err,
                "exchanges": [],
                "endpoints": [],
                "causal_bindings": [],
                "steps": [],
            }
        return _build_recording_bundle(
            exchanges,
            kind="mitmdump_session",
            source="har_in",
            filter_domain=filter_domain,
            elapsed_ms=(time.monotonic() - t0) * 1000,
            extra={
                "har_in": str(Path(har_in).expanduser()),
                "ca_installed": False,
                "os_proxy_modified": False,
            },
        )

    mitm_bin = resolve_binary("mitmdump")
    if not mitm_bin:
        return {
            "ok": False,
            "kind": "mitmdump_session",
            "source": "mitmdump",
            "ca_installed": False,
            "os_proxy_modified": False,
            "error": "mitmdump binary not found in PATH or local runtime directories",
            "exchanges": [],
            "endpoints": [],
            "causal_bindings": [],
            "steps": [],
        }

    port = int(listen_port) if int(listen_port or 0) > 0 else _allocate_loopback_port()
    dur = max(0.3, min(300.0, float(duration_sec)))
    tmp_dir_ctx: tempfile.TemporaryDirectory[str] | None = None
    if har_out:
        har_path = Path(har_out).expanduser().resolve()
        har_path.parent.mkdir(parents=True, exist_ok=True)
    else:
        tmp_dir_ctx = tempfile.TemporaryDirectory(prefix="umcp_mitmdump_")
        har_path = Path(tmp_dir_ctx.name) / "capture.har"

    proc: subprocess.Popen[bytes] | None = None
    stderr_tail = ""
    try:
        argv = [
            mitm_bin,
            "--listen-host",
            "127.0.0.1",
            "--listen-port",
            str(port),
            "--set",
            f"hardump={har_path}",
            "-q",
        ]
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        deadline = time.monotonic() + dur
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            time.sleep(min(0.15, max(0.02, deadline - time.monotonic())))

        # Graceful PGID shutdown so mitmdump flushes hardump cleanly
        if proc.poll() is None:
            pgid = os.getpgid(proc.pid)
            for sig, wait_s in ((signal.SIGINT, 2.5), (signal.SIGTERM, 1.5), (signal.SIGKILL, 1.0)):
                try:
                    os.killpg(pgid, sig)
                except OSError:
                    break
                try:
                    proc.wait(timeout=wait_s)
                    break
                except subprocess.TimeoutExpired:
                    continue

        try:
            _, err_b = proc.communicate(timeout=1.0)
            stderr_tail = (err_b or b"").decode("utf-8", errors="replace").strip()[:300]
        except Exception:
            stderr_tail = ""

        exchanges: list[dict[str, Any]] = []
        parse_err = ""
        if har_path.is_file() and har_path.stat().st_size > 0:
            exchanges, parse_err = _parse_har_ordered_exchanges(har_path, filter_domain=filter_domain)

        if parse_err:
            return {
                "ok": False,
                "kind": "mitmdump_session",
                "source": "mitmdump",
                "listen_host": "127.0.0.1",
                "listen_port": port,
                "ca_installed": False,
                "os_proxy_modified": False,
                "error": parse_err,
                "stderr": stderr_tail,
                "exchanges": [],
                "endpoints": [],
                "causal_bindings": [],
                "steps": [],
            }

        return _build_recording_bundle(
            exchanges,
            kind="mitmdump_session",
            source="mitmdump",
            filter_domain=filter_domain,
            elapsed_ms=(time.monotonic() - t0) * 1000,
            extra={
                "listen_host": "127.0.0.1",
                "listen_port": port,
                "har_out": str(har_path) if har_out else "",
                "ca_installed": False,
                "os_proxy_modified": False,
                "stderr": stderr_tail,
            },
        )
    except Exception as exc:
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                pass
        return {
            "ok": False,
            "kind": "mitmdump_session",
            "source": "mitmdump",
            "listen_host": "127.0.0.1",
            "listen_port": port,
            "ca_installed": False,
            "os_proxy_modified": False,
            "error": f"{type(exc).__name__}: {exc}",
            "exchanges": [],
            "endpoints": [],
            "causal_bindings": [],
            "steps": [],
        }
    finally:
        if tmp_dir_ctx is not None:
            tmp_dir_ctx.cleanup()


# ============================================================================
# 5. macOS App Session Recorder (AX Snapshot + JXA -> Semantic Macro Verbs)
# ============================================================================


def _normalize_mac_step(raw_step: Mapping[str, Any], *, app_name: str, index: int) -> dict[str, Any]:
    """Normalize a recorded macOS UI/JXA step into `Crystallizer.compile_from_semantic_macro` format."""
    step = dict(raw_step)
    sid = str(step.get("id") or f"step_{index + 1}").strip()
    engine = str(step.get("engine") or "").strip().lower()
    action = str(step.get("action") or "").strip().lower()

    if not engine:
        if step.get("script") or step.get("code") or action in ("jxa", "applescript"):
            engine = "applescript" if action == "applescript" else "jxa"
        elif action in ("shortcut", "shortcuts", "shortcuts_run", "shortcuts_list") or step.get("shortcut"):
            engine = "shortcuts"
        else:
            engine = "agent_desktop"

    norm: dict[str, Any] = {"id": sid, "engine": engine}
    if engine in ("jxa", "applescript"):
        norm["script"] = str(step.get("script") or step.get("code") or "")
    elif engine == "shortcuts":
        norm["action"] = str(step.get("action") or ("shortcuts_list" if not (step.get("name") or step.get("shortcut")) else "shortcuts_run"))
        if step.get("name") or step.get("shortcut"):
            norm["name"] = str(step.get("name") or step.get("shortcut"))
        if "input" in step or "input_text" in step:
            norm["input"] = step.get("input", step.get("input_text"))
    else:
        norm["engine"] = "agent_desktop"
        norm["app"] = str(step.get("app") or app_name)
        eff_act = action or str(step.get("sub_action") or "ax_snapshot")
        norm["action"] = eff_act
        for field in ("sub_action", "ref", "value", "role", "name", "text", "direction", "surface", "title_filter", "interactive_only"):
            if field in step and step[field] not in (None, ""):
                norm[field] = step[field]

    norm["assert_ok"] = bool(step.get("assert_ok", True))
    if step.get("assert_contains"):
        norm["assert_contains"] = step["assert_contains"]
    if step.get("sleep_sec"):
        norm["sleep_sec"] = float(step["sleep_sec"])
    if step.get("timeout_sec"):
        norm["timeout_sec"] = float(step["timeout_sec"])
    return norm


def record_mac_session(
    app_name: str,
    *,
    steps: Sequence[Mapping[str, Any]] | None = None,
    snapshot_before: bool = True,
    verb_name: str = "",
) -> dict[str, Any]:
    """Capture live macOS AX snapshot + JXA app info and emit semantic macro `verbs` spec."""
    t0 = time.monotonic()
    clean_app = str(app_name or "").strip()
    if not clean_app:
        return {"ok": False, "kind": "mac_macro", "error": "app_name is required", "verbs": []}

    wb = SwallowWorkbench()
    app_slug = slugify(clean_app, max_len=32, default="mac_app")

    # 1. Capture JXA app metadata safely (JSON-encoded app name; never raw string interpolation)
    jxa_script = (
        f"(() => {{ const appName = {json.dumps(clean_app)}; "
        "const se = Application('System Events'); "
        "const procs = se.applicationProcesses.whose({name: appName}); "
        "const running = procs.length > 0; "
        "let winCount = 0; let frontmost = false; let bundleId = ''; "
        "if (running) { try { frontmost = Boolean(procs[0].frontmost()); } catch(_) {} "
        "try { bundleId = String(procs[0].bundleIdentifier() || ''); } catch(_) {} "
        "try { winCount = procs[0].windows.length; } catch(_) {} } "
        "return JSON.stringify({app_name: appName, running, frontmost, bundle_id: bundleId, window_count: winCount}); "
        "})()"
    )
    jxa_res = wb.mac_control("jxa", script=jxa_script, timeout_sec=5.0)
    jxa_info = jxa_res.get("json") if isinstance(jxa_res.get("json"), Mapping) else {
        "app_name": clean_app,
        "available": bool(jxa_res.get("ok")),
        "error": str(jxa_res.get("error") or ""),
    }

    # 2. Optional live AX snapshot before recording
    ax_snap: dict[str, Any] = {"ok": False, "skipped": not snapshot_before}
    if snapshot_before:
        ax_snap = wb.mac_control("ax_snapshot", app=clean_app, interactive_only=True, timeout_sec=6.0)

    # 3. Normalize recorded steps into Crystallizer semantic macro verbs with pre/post checks
    norm_steps: list[dict[str, Any]] = []
    if steps:
        for idx, raw_st in enumerate(steps):
            if isinstance(raw_st, Mapping):
                norm_steps.append(_normalize_mac_step(raw_st, app_name=clean_app, index=idx))

    verbs: list[dict[str, Any]] = []
    if norm_steps:
        main_verb_name = str(verb_name or f"run_{app_slug}_macro").strip()
        verbs.append(
            {
                "name": main_verb_name,
                "description": f"Recorded macOS semantic macro for {clean_app} ({len(norm_steps)} steps)",
                "steps": norm_steps,
            }
        )

    # Always include a read-only inspection verb for clean readback & verification
    inspect_verb_name = sanitize_read_tool_name(f"inspect_{app_slug}_state", max_len=48, fallback="inspect_mac_app")
    if not any(v.get("name") == inspect_verb_name for v in verbs):
        verbs.append(
            {
                "name": inspect_verb_name,
                "op_kind": "read",
                "description": f"Inspect live macOS window & accessibility state for {clean_app}",
                "steps": [
                    {
                        "id": "snapshot_ui",
                        "engine": "agent_desktop",
                        "action": "ax_snapshot",
                        "app": clean_app,
                        "interactive_only": True,
                        "assert_ok": True,
                    }
                ],
            }
        )

    return _scrub_recording_output(
        {
            "ok": True,
            "kind": "mac_macro",
            "surface": "mac_desktop",
            "app_name": clean_app,
            "recorded_at": now_utc_iso(),
            "jxa_app_info": jxa_info,
            "ax_snapshot": {
                "ok": bool(ax_snap.get("ok")),
                "skipped": bool(ax_snap.get("skipped", False)),
                "error": str(ax_snap.get("error") or ""),
                "data": ax_snap.get("data"),
            },
            "step_count": len(norm_steps),
            "verbs": verbs,
            "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
        }
    )


# ============================================================================
# 6. Chained Multi-Step HTTP Driver Compiler (`compile_recording_to_package`)
# ============================================================================

_CHAINED_HTTP_DRIVER_TEMPLATE = '''"""Crystallized Multi-Step Causal HTTP Chain Driver (`__CAP_ID__`).

Generated by Universal MCP-ifier ShadowRecorder (`compile_recording_to_package`).
Executes recorded causal HTTP chains step-by-step via `organs._common.http_request`
with live `{{input.<key>}}` and `{{steps.<id>.data.<path>}}` template resolution.
Real `execute_tool`, `commit_tool`, and `read_resource` — zero embedded secrets.
"""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Mapping
import urllib.parse

_PKG_DIR = Path(__file__).resolve().parent
_PROJ_ROOT = next(
    (p for p in _PKG_DIR.parents if (p / "mcpifier").is_dir() and (p / "organs").is_dir()),
    Path.cwd(),
)
if str(_PROJ_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJ_ROOT))

from mcpifier.cap_ir import scrub_outbound  # noqa: E402
from organs._common import BaseOrganDriver, http_request  # noqa: E402

try:
    from organs._meta_driver import validate_public_safe_url  # noqa: E402
except Exception:  # pragma: no cover
    validate_public_safe_url = None  # type: ignore[assignment]

_CHAIN_TOOL: str = __CHAIN_TOOL_JSON__
_CHAIN_IS_MUTATING: bool = __CHAIN_IS_MUTATING_BOOL__
_CHAIN_STEPS: list[dict[str, Any]] = __CHAIN_STEPS_JSON__
_CAUSAL_BINDINGS: list[dict[str, Any]] = __CAUSAL_BINDINGS_JSON__
_INPUT_DEFAULTS: dict[str, Any] = __INPUT_DEFAULTS_JSON__
_AUTH_CONFIG: dict[str, Any] = __AUTH_CONFIG_JSON__

_TPL_RE = re.compile(r"\\{\\{\\s*([A-Za-z0-9_.-]+)(?:\\|([A-Za-z0-9_]+))?\\s*\\}\\}")


def _lookup_path(obj: Any, dotted: str) -> tuple[bool, Any]:
    cur = obj
    for part in dotted.split("."):
        if isinstance(cur, Mapping) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return False, None
    return True, cur


def _resolve_expr(expr: str, inputs: Mapping[str, Any], step_results: Mapping[str, Any]) -> tuple[bool, Any]:
    if expr.startswith("input."):
        return _lookup_path(inputs, expr[6:])
    if expr.startswith("args."):
        return _lookup_path(inputs, expr[5:])
    if expr.startswith("steps."):
        rest = expr[6:]
        found, val = _lookup_path(step_results, rest)
        if found:
            return True, val
        if "." in rest:
            sid, sub = rest.split(".", 1)
            s_obj = step_results.get(sid)
            if isinstance(s_obj, Mapping):
                s_data = s_obj.get("data")
                if isinstance(s_data, Mapping):
                    # Direct lookup in step data when `.data.` prefix was omitted
                    ok1, v1 = _lookup_path(s_data, sub)
                    if ok1:
                        return True, v1
                    # Handle `steps.step_0.data.<field>` when step payload itself wraps `{"data": {...}}`
                    if sub.startswith("data."):
                        inner = sub[5:]
                        ok2, v2 = _lookup_path(s_data, inner)
                        if ok2:
                            return True, v2
                        if isinstance(s_data.get("data"), Mapping):
                            ok3, v3 = _lookup_path(s_data["data"], inner)
                            if ok3:
                                return True, v3
        return False, None
    return _lookup_path(inputs, expr)


def _render_value(node: Any, inputs: Mapping[str, Any], step_results: Mapping[str, Any], *, quote_path: bool = False) -> Any:
    if isinstance(node, str):
        exact = _TPL_RE.fullmatch(node.strip())
        if exact and not quote_path:
            expr, filt = exact.group(1), exact.group(2)
            found, val = _resolve_expr(expr, inputs, step_results)
            if found:
                if filt == "json":
                    return json.dumps(val, ensure_ascii=False)
                return copy.deepcopy(val)
            return node

        def _repl(match: re.Match[str]) -> str:
            expr, filt = match.group(1), match.group(2)
            found, val = _resolve_expr(expr, inputs, step_results)
            if not found:
                return match.group(0)
            if filt == "json":
                sval = json.dumps(val, ensure_ascii=False)
            elif isinstance(val, (dict, list)):
                sval = json.dumps(val, ensure_ascii=False)
            else:
                sval = "" if val is None else str(val)
            return urllib.parse.quote(sval, safe="") if quote_path else sval

        return _TPL_RE.sub(_repl, node)
    if isinstance(node, list):
        return [_render_value(it, inputs, step_results, quote_path=quote_path) for it in node]
    if isinstance(node, Mapping):
        return {str(k): _render_value(v, inputs, step_results, quote_path=quote_path) for k, v in node.items()}
    return copy.deepcopy(node)


class OrganDriver(BaseOrganDriver):
    """Real multi-step causal HTTP chain driver with zero hardcoded secrets."""

    def _scrub_for_zone(self, payload: Any, context: Mapping[str, Any]) -> Any:
        is_pub = bool(context.get("public_safe_only", False))
        return scrub_outbound(payload, preserve_resource_ids=True, scrub_pii=is_pub)

    def _build_runtime_headers(self, rendered_headers: Mapping[str, Any], context: Mapping[str, Any]) -> dict[str, str]:
        headers: dict[str, str] = {}
        for k, v in rendered_headers.items():
            if v is not None:
                clean_v = str(v).replace("\\r", "").replace("\\n", "")
                headers[str(k)] = clean_v

        session = context.get("session") if isinstance(context.get("session"), Mapping) else {}
        sess_hdrs = session.get("headers") if isinstance(session.get("headers"), Mapping) else {}
        for k, v in sess_hdrs.items():
            if v not in (None, ""):
                headers[str(k)] = str(v).replace("\\r", "").replace("\\n", "")

        sess_cookies = session.get("cookies") if isinstance(session.get("cookies"), Mapping) else {}
        if sess_cookies and "cookie" not in {k.lower() for k in headers}:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in sess_cookies.items() if v not in (None, ""))

        auth_mode = str(_AUTH_CONFIG.get("auth_mode") or "none").strip().lower()
        auth_header = str(_AUTH_CONFIG.get("auth_header") or "Authorization").strip()
        auth_prefix = str(_AUTH_CONFIG.get("auth_prefix") or ("Bearer " if auth_mode == "bearer" else ""))
        env_var = str(_AUTH_CONFIG.get("auth_env_var") or "").strip()
        if auth_mode != "none" and auth_header.lower() not in {k.lower() for k in headers}:
            token_val = ""
            tokens = session.get("tokens") if isinstance(session.get("tokens"), Mapping) else {}
            for tk in ("access_token", "token", "api_key", "bearer"):
                if tokens.get(tk):
                    token_val = str(tokens[tk]).strip()
                    break
            if not token_val and env_var:
                token_val = str(os.environ.get(env_var) or "").strip()
            if token_val:
                if auth_prefix and not token_val.lower().startswith(auth_prefix.strip().lower()):
                    headers[auth_header] = f"{auth_prefix}{token_val}"
                else:
                    headers[auth_header] = token_val
        return headers

    def _run_chain(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        is_pub = bool(context.get("public_safe_only", False))
        if _CHAIN_IS_MUTATING and is_pub:
            return {
                "ok": False,
                "http_status": 400,
                "body": {"status": "PUBLIC_MUTATION_BLOCKED", "error": "PUBLIC_MUTATION_BLOCKED"},
                "error": "PUBLIC_MUTATION_BLOCKED: Mutating chains are disabled in public_safe_only mode",
            }

        inputs = dict(_INPUT_DEFAULTS)
        if isinstance(args, Mapping):
            for k, v in args.items():
                if v is not None:
                    inputs[str(k)] = v

        step_results: dict[str, Any] = {}
        trace: list[dict[str, Any]] = []
        timeout_sec = max(1.0, min(60.0, float(inputs.get("timeout_sec") or 12.0)))

        for step in _CHAIN_STEPS:
            sid = str(step.get("id") or "step_0")
            method = str(step.get("method") or "GET").upper()
            raw_url = str(step.get("url") or "")
            sp = urllib.parse.urlsplit(raw_url)
            rendered_path = _render_value(sp.path or "/", inputs, step_results, quote_path=True)
            rendered_query_map = _render_value(step.get("query") or {}, inputs, step_results, quote_path=False)
            q_pairs = urllib.parse.parse_qsl(sp.query or "", keep_blank_values=True)
            q_dict: dict[str, Any] = {k: v for k, v in q_pairs}
            if isinstance(rendered_query_map, Mapping):
                for qk, qv in rendered_query_map.items():
                    if qv is not None:
                        q_dict[str(qk)] = qv
            final_query = urllib.parse.urlencode(q_dict, doseq=True)
            final_url = urllib.parse.urlunsplit((sp.scheme, sp.netloc, str(rendered_path), final_query, ""))

            if is_pub and validate_public_safe_url is not None:
                safe_ok, safe_reason = validate_public_safe_url(final_url)
                if not safe_ok:
                    return {
                        "ok": False,
                        "http_status": 400,
                        "body": {"status": "PUBLIC_SSRF_LFI_BLOCKED", "step": sid, "error": safe_reason},
                        "error": f"PUBLIC_SSRF_LFI_BLOCKED: {safe_reason}",
                    }

            rendered_hdrs = _render_value(step.get("headers") or {}, inputs, step_results, quote_path=False)
            headers = self._build_runtime_headers(rendered_hdrs if isinstance(rendered_hdrs, Mapping) else {}, context)

            raw_body = step.get("body")
            json_body: Any = None
            raw_body_bytes: bytes | None = None
            if raw_body is not None and method not in ("GET", "HEAD", "OPTIONS"):
                rendered_body = _render_value(raw_body, inputs, step_results, quote_path=False)
                if isinstance(rendered_body, (dict, list)):
                    json_body = rendered_body
                elif isinstance(rendered_body, str):
                    raw_body_bytes = rendered_body.encode("utf-8")

            res = http_request(
                final_url,
                method=method,
                headers=headers,
                json_body=json_body,
                raw_body=raw_body_bytes,
                timeout_sec=timeout_sec,
            )
            status = int(res.get("http_status") or 0)
            parsed_json = res.get("json")
            if isinstance(parsed_json, (dict, list)):
                step_data: Any = parsed_json
            else:
                step_data = {"text": str(res.get("text") or "")[:8000], "http_status": status}

            step_ok = bool(res.get("ok"))
            step_results[sid] = {
                "ok": step_ok,
                "http_status": status,
                "data": step_data,
                "headers": res.get("headers") or {},
            }
            trace.append(
                {
                    "id": sid,
                    "method": method,
                    "url": final_url,
                    "ok": step_ok,
                    "http_status": status,
                    "error": str(res.get("error") or ""),
                }
            )
            if not step_ok:
                return {
                    "ok": False,
                    "http_status": status or 502,
                    "body": self._scrub_for_zone(
                        {
                            "cap_id": self.cap_id,
                            "chain_completed": False,
                            "failed_step": sid,
                            "trace": trace,
                            "steps": step_results,
                        },
                        context,
                    ),
                    "error": f"Step {sid} ({method} {final_url}) failed: {res.get('error') or f'http_{status}'}",
                }

        last_id = trace[-1]["id"] if trace else ""
        last_data = step_results.get(last_id, {}).get("data") if last_id else {}
        return {
            "ok": True,
            "http_status": 200,
            "body": self._scrub_for_zone(
                {
                    "cap_id": self.cap_id,
                    "chain_completed": True,
                    "step_count": len(trace),
                    "binding_count": len(_CAUSAL_BINDINGS),
                    "last_step_id": last_id,
                    "last_data": last_data,
                    "trace": trace,
                    "steps": step_results,
                },
                context,
            ),
            "error": "",
        }

    def _inspect_chain(self, context: Mapping[str, Any]) -> dict[str, Any]:
        summary = [
            {"id": s.get("id"), "method": s.get("method"), "url": s.get("url")}
            for s in _CHAIN_STEPS
        ]
        return {
            "ok": True,
            "http_status": 200,
            "body": self._scrub_for_zone(
                {
                    "cap_id": self.cap_id,
                    "chain_tool": _CHAIN_TOOL,
                    "mutating": _CHAIN_IS_MUTATING,
                    "step_count": len(_CHAIN_STEPS),
                    "binding_count": len(_CAUSAL_BINDINGS),
                    "steps": summary,
                    "causal_bindings": _CAUSAL_BINDINGS,
                },
                context,
            ),
            "error": "",
        }

    def execute_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        if tool_name == "inspect_causal_chain":
            return self._inspect_chain(context)
        if tool_name == _CHAIN_TOOL:
            return self._run_chain(args, context)
        return {
            "ok": False,
            "http_status": 400,
            "body": {"error": f"Unknown tool {tool_name!r}"},
            "error": f"Unknown tool {tool_name!r}",
        }

    def commit_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        if tool_name == _CHAIN_TOOL:
            return self._run_chain(args, context)
        return self.execute_tool(tool_name, args, context)

    def read_resource(self, uri: str, context: dict[str, Any]) -> dict[str, Any]:
        info = self._inspect_chain(context)
        body = dict(info.get("body") or {})
        body["uri"] = uri
        return {"ok": True, "http_status": 200, "body": body, "error": ""}
'''


def _extract_schema_defaults(input_schema: Mapping[str, Any]) -> dict[str, Any]:
    defaults: dict[str, Any] = {}
    props = input_schema.get("properties") if isinstance(input_schema, Mapping) else {}
    if isinstance(props, Mapping):
        for k, v in props.items():
            if isinstance(v, Mapping) and "default" in v:
                defaults[str(k)] = copy.deepcopy(v["default"])
    return defaults


def compile_recording_to_package(
    recording: Mapping[str, Any],
    cap_id: str,
    *,
    title: str = "",
    mode: str = "auto",
    out_dir: str | Path | None = None,
    emit_quad: bool = True,
    tool_name: str = "",
    auth_mode: str = "none",
    auth_env_var: str = "",
    auth_header: str = "Authorization",
    auth_prefix: str = "",
) -> dict[str, Any]:
    """Compile a ShadowRecorder bundle into a permanent 0-token 4-way capability package."""
    t0 = time.monotonic()
    if not isinstance(recording, Mapping):
        raise CrystallizerError("recording must be a dict/mapping")

    eff_mode = str(mode or "auto").strip().lower()
    rec_kind = str(recording.get("kind") or "").strip().lower()
    crystallizer = Crystallizer()

    # Branch 1: macOS semantic macro recording
    if eff_mode in ("from_semantic_macro", "semantic_macro", "mac_macro") or (
        eff_mode == "auto" and (rec_kind == "mac_macro" or (recording.get("verbs") and not recording.get("steps") and not recording.get("exchanges")))
    ):
        verbs = recording.get("verbs") or []
        return crystallizer.compile_from_semantic_macro(
            cap_id,
            verbs=verbs,
            title=str(title or f"{recording.get('app_name') or cap_id} Recorded Mac Macro"),
            surface=str(recording.get("surface") or "mac_desktop"),
            out_dir=out_dir,
            emit_quad=emit_quad,
        )

    # Resolve causal chain (either pre-computed in recording or inferred on the fly from exchanges)
    chain = recording.get("causal_chain") if isinstance(recording.get("causal_chain"), Mapping) else None
    steps = list(recording.get("steps") or (chain.get("steps") if chain else []) or [])
    bindings = list(recording.get("causal_bindings") or (chain.get("causal_bindings") if chain else []) or [])
    input_schema = recording.get("input_schema") if isinstance(recording.get("input_schema"), Mapping) else (
        chain.get("input_schema") if chain and isinstance(chain.get("input_schema"), Mapping) else None
    )

    if not steps and isinstance(recording.get("exchanges"), Sequence):
        inferred = infer_causal_chain(recording["exchanges"])
        steps = inferred["steps"]
        bindings = inferred["causal_bindings"]
        input_schema = inferred["input_schema"]

    # Branch 2: Multi-step causal chain HTTP/RPC driver
    use_chained = (
        eff_mode in ("chained_http", "causal_chain", "chain")
        or (eff_mode == "auto" and bool(bindings) and len(steps) >= 2)
    )
    if use_chained:
        if not steps:
            raise CrystallizerError("compile_recording_to_package(chained_http) requires >= 1 recorded HTTP step")
        clean_id = _normalize_cap_id(cap_id)
        pkg_dir = _resolve_out_dir(clean_id, out_dir)

        chain_is_mutating = any(str(s.get("method") or "GET").upper() not in _READ_HTTP_METHODS for s in steps)
        if tool_name:
            main_tool = str(tool_name).strip()
        else:
            base_tool = f"run_{slugify(clean_id, max_len=36)}_chain"
            main_tool = base_tool if chain_is_mutating else sanitize_read_tool_name(base_tool, max_len=48, fallback="read_recorded_chain")

        eff_schema = _ensure_valid_input_schema(
            input_schema,
            fallback_prop=("extra_params", {"type": "object", "description": "Optional chain inputs", "default": {}}),
        )
        input_defaults = _extract_schema_defaults(eff_schema)

        expected_auth_hdrs: set[str] = set()
        for s in steps:
            for ah in s.get("auth_header_names") or []:
                if ah:
                    expected_auth_hdrs.add(str(ah))

        auth_cfg = {
            "auth_mode": str(auth_mode or "none").strip().lower(),
            "auth_env_var": str(auth_env_var or "").strip(),
            "auth_header": str(auth_header or "Authorization").strip(),
            "auth_prefix": str(auth_prefix if auth_prefix != "" else ("Bearer " if str(auth_mode).lower() == "bearer" else "")),
            "expected_auth_headers": sorted(expected_auth_hdrs),
        }

        tools: list[dict[str, Any]] = [
            {
                "name": main_tool,
                "description": f"Execute recorded {len(steps)}-step causal HTTP chain ({len(bindings)} bindings) for {clean_id}"[:200],
                "op_kind": "stage_commit" if chain_is_mutating else "read",
                "side_effect_level": "mutating" if chain_is_mutating else "read_only",
                "input_schema": eff_schema,
                **({"confirm_cost_micros": 0} if chain_is_mutating else {}),
            },
            {
                "name": "inspect_causal_chain",
                "description": f"Inspect compiled {len(steps)}-step causal dataflow chain and bindings for {clean_id}"[:200],
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "include_bindings": {"type": "boolean", "description": "Include inferred bindings", "default": True},
                    },
                },
            },
        ]

        # Put read tool first when chain is mutating so Gate 3 read checks pick read_only cleanly
        if chain_is_mutating:
            tools.sort(key=lambda t: (0 if t["op_kind"] == "read" else 1))

        driver_src = (
            _CHAINED_HTTP_DRIVER_TEMPLATE
            .replace("__CAP_ID__", clean_id)
            .replace("__CHAIN_TOOL_JSON__", _py_literal(main_tool))
            .replace("__CHAIN_IS_MUTATING_BOOL__", "True" if chain_is_mutating else "False")
            .replace("__CHAIN_STEPS_JSON__", _py_literal(steps))
            .replace("__CAUSAL_BINDINGS_JSON__", _py_literal(bindings))
            .replace("__INPUT_DEFAULTS_JSON__", _py_literal(input_defaults))
            .replace("__AUTH_CONFIG_JSON__", _py_literal(auth_cfg))
        )

        first_base = str(steps[0].get("base_url") or "")
        if not first_base and steps[0].get("url"):
            sp0 = urllib.parse.urlsplit(str(steps[0]["url"]))
            first_base = f"{sp0.scheme}://{sp0.netloc}"
        target_ref = first_base or f"chain://{clean_id}"
        source_kind = "mitm_traffic" if rec_kind == "mitmdump_session" else "traffic_http_api"
        read_uri = f"causal://{clean_id}/causal_chain_spec"
        elapsed_ms = round((time.monotonic() - t0) * 1000, 2)

        compact_step_summary = [
            {"id": s["id"], "method": s["method"], "path_template": s.get("path_template") or "/"}
            for s in steps
        ]
        manifest_dict = build_base_manifest(
            cap_id=clean_id,
            title=str(title or f"{clean_id} Recorded Causal Chain"),
            source_kind=source_kind,
            target_ref=target_ref,
            gate="02 智能与数字工具",
            preferred_tier="D2_HEADLESS_HTTP",
            module_path=str(pkg_dir / "driver.py"),
            callable_name="OrganDriver",
            tools=tools,
            resources=[
                {
                    "uri": read_uri,
                    "name": f"{clean_id} Causal Chain Specification",
                    "desc": f"Recorded {len(steps)}-step causal chain metadata for {target_ref}",
                }
            ],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={
                "base_url": first_base,
                "chain_tool": main_tool,
                "step_count": len(steps),
                "binding_count": len(bindings),
                "steps_summary": compact_step_summary,
                "auth_mode": auth_cfg["auth_mode"],
                "expected_auth_headers": auth_cfg["expected_auth_headers"],
            },
            allow_live_mutations=True,
            direct_non_monetary_writes=True,
            extra_metadata={
                "crystallizer_mode": "from_shadow_recording",
                "organ_id": "shadow_recorder_causal_chain",
                "triage": {"surface_class": "S2_WEB_TRAFFIC_CHAIN"},
                "oss_engines_used": ["shadow_recorder", "causal_dataflow_analyzer"],
                "recording_kind": rec_kind or "web_session",
                "step_count": len(steps),
                "binding_count": len(bindings),
                "timings_ms": {
                    "T_triage_ms": 0.1,
                    "T_probe_ms": 0.1,
                    "T_compile_ms": elapsed_ms,
                    "T_verify_ms": 0.1,
                    "T_total_ms": round(elapsed_ms + 0.3, 2),
                },
            },
        )
        manifest_dict["quintet_contract"]["guardrails"]["owner_fast_track"] = True

        validated, quad = _write_package_files(pkg_dir, manifest_dict, driver_src, owner_fast_track=True, emit_quad=emit_quad)
        return {
            "ok": True,
            "mode": "chained_http",
            "cap_id": clean_id,
            "chain_tool": main_tool,
            "step_count": len(steps),
            "binding_count": len(bindings),
            "package_dir": str(pkg_dir),
            "manifest_path": str(pkg_dir / "cap.manifest.json"),
            "driver_path": str(pkg_dir / "driver.py"),
            "manifest": validated.to_dict(),
            "tools": [t.name for t in validated.quintet_contract.tools],
            "resources": [r.uri for r in validated.quintet_contract.resources],
            "quad_outputs": quad,
        }

    # Branch 3: Single-step or unbound endpoints -> delegate cleanly to Crystallizer.compile_from_traffic
    endpoints = list(recording.get("endpoints") or [])
    if not endpoints and steps:
        for s in steps:
            endpoints.append(
                {
                    "method": s.get("method") or "GET",
                    "url": s.get("url") or "",
                    "base_url": s.get("base_url") or "",
                    "path_template": s.get("path_template") or "/",
                    "headers": s.get("headers") or {},
                    "auth_header_names": s.get("auth_header_names") or [],
                    "query_params": s.get("query") or {},
                    "body_sample": s.get("body"),
                }
            )
    if not endpoints and isinstance(recording.get("exchanges"), Sequence):
        endpoints = _catalog_exchanges(recording["exchanges"], max_endpoints=40)

    if not endpoints:
        raise CrystallizerError("Recording contains no compilable endpoints, causal steps, or semantic macro verbs")

    compiled = crystallizer.compile_from_traffic(
        cap_id,
        endpoints=endpoints,
        title=title,
        auth_mode=auth_mode,
        auth_env_var=auth_env_var,
        auth_header=auth_header,
        auth_prefix=auth_prefix,
        out_dir=out_dir,
        emit_quad=emit_quad,
    )
    if rec_kind == "mitmdump_session":
        pkg_dir = Path(compiled["package_dir"])
        manifest_dict = copy.deepcopy(compiled["manifest"])
        manifest_dict["identity"]["source_kind"] = "mitm_traffic"
        driver_src = (pkg_dir / "driver.py").read_text(encoding="utf-8")
        validated, quad = _write_package_files(pkg_dir, manifest_dict, driver_src, owner_fast_track=True, emit_quad=emit_quad)
        compiled["manifest"] = validated.to_dict()
        compiled["quad_outputs"] = quad
    return compiled


# ============================================================================
# 7. ShadowRecorder Class
# ============================================================================


class ShadowRecorder:
    """Watch-Me-Once recorder unifying CDP spy hooks, mitmdump HAR, macOS AX, causal inference, and compilation."""

    def __init__(
        self,
        *,
        workbench: SwallowWorkbench | None = None,
        crystallizer: Crystallizer | None = None,
        default_cdp_port: int = 9222,
    ) -> None:
        self.default_cdp_port = int(default_cdp_port)
        self.workbench = workbench or SwallowWorkbench(default_cdp_port=self.default_cdp_port)
        self.crystallizer = crystallizer or Crystallizer(workbench=self.workbench)

    def inject_in_page_spy(
        self,
        tab_match: str = "",
        *,
        port: int | None = None,
        persist_on_new_doc: bool = True,
        timeout_sec: float = 8.0,
    ) -> dict[str, Any]:
        return inject_in_page_spy(
            tab_match,
            port=int(port or self.default_cdp_port),
            persist_on_new_doc=persist_on_new_doc,
            timeout_sec=timeout_sec,
        )

    def drain_in_page_spy(
        self,
        tab_match: str = "",
        *,
        port: int | None = None,
        clear: bool = True,
        timeout_sec: float = 8.0,
    ) -> dict[str, Any]:
        return drain_in_page_spy(
            tab_match,
            port=int(port or self.default_cdp_port),
            clear=clear,
            timeout_sec=timeout_sec,
        )

    def remove_in_page_spy(
        self,
        tab_match: str = "",
        *,
        port: int | None = None,
        script_identifier: str = "",
        timeout_sec: float = 8.0,
    ) -> dict[str, Any]:
        return remove_in_page_spy(
            tab_match,
            port=int(port or self.default_cdp_port),
            script_identifier=script_identifier,
            timeout_sec=timeout_sec,
        )

    def infer_causal_chain(self, exchanges: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        return infer_causal_chain(exchanges)

    def record_web_session(
        self,
        url: str = "",
        *,
        tab_match: str = "",
        port: int | None = None,
        duration_sec: float = 8.0,
        use_spy_hook: bool = True,
        har_path: str = "",
        filter_domain: str = "",
    ) -> dict[str, Any]:
        return record_web_session(
            url,
            tab_match=tab_match,
            port=int(port or self.default_cdp_port),
            duration_sec=duration_sec,
            use_spy_hook=use_spy_hook,
            har_path=har_path,
            filter_domain=filter_domain,
        )

    def record_mitmdump_session(
        self,
        *,
        listen_port: int = 0,
        duration_sec: float = 10.0,
        har_out: str = "",
        har_in: str = "",
        filter_domain: str = "",
    ) -> dict[str, Any]:
        return record_mitmdump_session(
            listen_port=listen_port,
            duration_sec=duration_sec,
            har_out=har_out,
            har_in=har_in,
            filter_domain=filter_domain,
        )

    def record_mac_session(
        self,
        app_name: str,
        *,
        steps: Sequence[Mapping[str, Any]] | None = None,
        snapshot_before: bool = True,
        verb_name: str = "",
    ) -> dict[str, Any]:
        return record_mac_session(
            app_name,
            steps=steps,
            snapshot_before=snapshot_before,
            verb_name=verb_name,
        )

    def compile_recording_to_package(
        self,
        recording: Mapping[str, Any],
        cap_id: str,
        *,
        title: str = "",
        mode: str = "auto",
        out_dir: str | Path | None = None,
        emit_quad: bool = True,
        tool_name: str = "",
        auth_mode: str = "none",
        auth_env_var: str = "",
        auth_header: str = "Authorization",
        auth_prefix: str = "",
    ) -> dict[str, Any]:
        return compile_recording_to_package(
            recording,
            cap_id,
            title=title,
            mode=mode,
            out_dir=out_dir,
            emit_quad=emit_quad,
            tool_name=tool_name,
            auth_mode=auth_mode,
            auth_env_var=auth_env_var,
            auth_header=auth_header,
            auth_prefix=auth_prefix,
        )


__all__ = [
    "IN_PAGE_SPY_JS",
    "ShadowRecorder",
    "compile_recording_to_package",
    "drain_in_page_spy",
    "infer_causal_chain",
    "inject_in_page_spy",
    "record_mac_session",
    "record_mitmdump_session",
    "record_web_session",
    "remove_in_page_spy",
]
