"""Canonical Capability IR (``causal-cap/1.0``) & Full-Blooded Quintet Runtime Shell.

Pure Python 3.12+ standard library only (zero third-party dependencies).

Implements:
  - Canonical ``causal-cap/1.0`` manifest schema dataclasses + strict
    ``validate_manifest()`` rejecting crippled/toy manifests and secret leaks.
  - ``QuintetRuntimeShell`` wrapping any D1-D4 driver callable/dispatcher with
    all 5 mandatory Full-Blooded primitives (C1-C5):
      C1: Recursive zero-token JSON & scalar coercion + fuzzy entity/SKU
          disambiguation (``PARAM_UNRESOLVED``, ``paid_micros=0``) + deep
          outbound PII/token redactor.
      C2: Live read-only ``read_resource(uri)`` + structural key signatures.
      C3: Two-phase ``stage -> commit`` 300s HMAC-SHA256 ``quote_id`` interlock
          bound to ``(cap_id, tool_name, canonical_args_sha256, confirm_cost_micros, expires_at)``
          plus ``0600`` ``spend_ledger.json`` per-call and daily limits.
      C4: ``silent_auth_refresh`` callback on HTTP 401/403 or configured JSON
          expiry predicates + clean ``HUMAN_GATE_REQUIRED`` / MCP
          ``elicitation/create`` envelope for CAPTCHA/2FA/budget escalation.
      C5: ``reconcile_unknown(idem_key)`` querying ``unknown_readback_uri``
          before replay + structural drift check flipping state to ``away``
          (``DRIFT_QUARANTINED``) if required keys vanish.
"""
from __future__ import annotations

import base64
from collections.abc import Collection
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import inspect
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import threading
import time
from typing import Any, Callable, Mapping, Sequence

SCHEMA_VERSION = "causal-cap/1.0"
DEFAULT_QUOTE_TTL_SEC = 300
DEFAULT_PER_CALL_LIMIT_MICROS = 20_000_000
DEFAULT_DAILY_LIMIT_MICROS = 200_000_000
DEFAULT_HUMAN_APPROVAL_OVER_MICROS = 20_000_000
MUTATING_OP_KINDS = frozenset({"write", "stage_commit", "mutating", "paid", "destructive"})
MUTATING_SIDE_EFFECTS = frozenset({"mutating", "financial_spend", "external_message", "destructive"})
MONETARY_SIDE_EFFECTS = frozenset({"financial_spend", "paid", "financial", "payment"})
READ_ONLY_SIDE_EFFECTS = frozenset({"read_only", "none", ""})
VALID_DRIVER_TIER_PREFIXES = ("D1", "D2", "D3", "D4")
VALID_DRIVER_KINDS = frozenset(
    {
        "",
        "module",
        "http",
        "http_replay",
        "rest",
        "graphql",
        "cli",
        "subprocess",
        "command",
        "cli_local",
        "snapshot",
        "local_snapshot",
        "sqlite",
        "json",
        "plist",
        "chrome",
        "chrome_runtime",
        "cdp",
        "browser_organ",
        "pinky",
        "spare_phone_pinky",
        "android",
        "ios",
        "mac_ax",
        "ax",
        "accessibility",
        "applescript",
        "workflow",
        "static",
        "fixture",
        "inline",
    }
)

_SLUG_RE = re.compile(r"^[!-~]{1,128}$")
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_MICRO_STEP_SPAM_RE = re.compile(
    r"^(?:tap|click|double[\s_-]*tap|long[\s_-]*press|swipe|scroll|press[\s_-]*key|type[\s_-]*text|noop|todo)"
    r"(?:[\s_-]*(?:\d+|button|btn|icon|coord|screen|box|field))?$",
    re.IGNORECASE,
)

# Outbound secret / credential / PII patterns (prefixes split so scanners don't false-positive).
_PFX_SK2 = "sk" + "2_"
_PFX_SK_LIVE = "sk_" + "live_"
_PFX_SK_TEST = "sk_" + "test_"
_PFX_SK_DASH = "sk" + "-"
_PFX_GHP = "gh" + "p_"
_PFX_PRIV = "PRIVATE" + " KEY"

_RE_SK2_TOKEN = re.compile(_PFX_SK2 + r"[A-Za-z0-9_-]{16,}")
_RE_SK_TOKEN = re.compile(r"(?:" + _PFX_SK_LIVE + r"|" + _PFX_SK_TEST + r"|" + _PFX_SK_DASH + r")[A-Za-z0-9_-]{16,}")
_RE_GHP_TOKEN = re.compile(r"(?:" + _PFX_GHP + r"|gho_|ghu_|ghs_|github_pat_)[A-Za-z0-9_]{16,}")
_RE_BEARER_VALUE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=:-]{8,}")
_RE_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_RE_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*" + _PFX_PRIV + r"-----[\s\S]*?-----END [A-Z0-9 ]*" + _PFX_PRIV + r"-----"
)
_RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}\b")
_RE_CN_PHONE = re.compile(r"(?<![\dA-Za-z._-])(?:\+?86[-\s]?)?1[3-9]\d(?:\*{3,5}\d{3,4}|\d{8})(?![\dA-Za-z._-])")
_RE_SSH_CMD_PREFIX = re.compile(r"(?:^|\s)ssh(?:\s+-[A-Za-z]+\s+\S+)*\s+[A-Za-z0-9._-]+@$")
_RE_PAN_CANDIDATE = re.compile(
    r"(?<![A-Fa-f0-9_])(?:4\d{12}(?:\d{3})?|(?:5[1-5]\d{2}|2[2-7]\d{2}|62\d{2}|6011|65\d{2}|35\d{2}|3[47]\d{1})(?:[\s-]?\d{4}){2,3}\d{0,3})(?![A-Fa-f0-9_])"
)
_RE_CVV_PAIR = re.compile(r"(?i)\b(?:cvv2?|cvc2?|card_security_code)\b\s*[:=]\s*[\"']?\d{3,4}[\"']?\b")


def _luhn_ok(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    alt = False
    for ch in reversed(digits):
        n = ord(ch) - 48
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


def _contains_pan_or_cvv(text: str) -> list[str]:
    hits: list[str] = []
    for m in _RE_PAN_CANDIDATE.finditer(text):
        digits = re.sub(r"[\s-]", "", m.group(0))
        if _luhn_ok(digits):
            hits.append("card PAN")
            break
    if _RE_CVV_PAIR.search(text):
        hits.append("card CVV/CVC")
    return hits

SAFE_RESOURCE_ID_KEYS = frozenset(
    {
        "cap_id",
        "card_id",
        "hand_id",
        "run_id",
        "idem_key",
        "quote_id",
        "quote_id_used",
        "sku_id",
        "skuid",
        "device_id",
        "deviceid",
        "gpu_id",
        "gpuid",
        "machine_id",
        "node_id",
        "host_id",
        "region_id",
        "zone_id",
        "instance_id",
        "vm_id",
        "vm_code",
        "code",
        "lease_id",
        "order_id",
        "trade_no",
        "product_id",
        "goods_id",
        "plan_id",
        "package_id",
        "image_id",
        "mirror_id",
        "spec_id",
        "entity_id",
        "item_id",
        "ticket_id",
    }
)

_NO_PII_SCRUB_KEYS = frozenset(
    {
        "quote_id",
        "quote_id_used",
        "canonical_args_sha256",
        "qid",
        "run_id",
        "idem_key",
        "hmac_sig",
        "signature",
    }
)

NEVER_ALLOW_SENSITIVE_KEYS = frozenset(
    {
        "cookie",
        "cookies",
        "set_cookie",
        "authorization",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "admin_token",
        "quote_hmac_secret",
        "hmac_secret",
        "private_key",
        "ssh_private_key",
        "secret_key",
        "client_secret",
        "api_key",
        "apikey",
        "x_api_key",
        "password",
        "passwd",
        "pay_password",
        "totp",
        "otp_secret",
    }
)

SECRET_EXACT_KEYS = frozenset(
    {
        *NEVER_ALLOW_SENSITIVE_KEYS,
        "pwd",
        "secret",
        "token",
        "jwt",
        "satoken",
        "csrf_token",
        "xsrf_token",
        "passphrase",
        "session_key",
        "bank_card",
        "card_no",
        "card_number",
        "pan",
        "cvv",
        "cvc",
        "cvv2",
        "cvc2",
        "card_security_code",
    }
)

PII_EXACT_KEYS = frozenset(
    {
        "uk",
        "payno",
        "pay_no",
        "phone",
        "mobile",
        "mobile_phone",
        "phone_number",
        "tel",
        "telephone",
        "email",
        "mail",
        "user_email",
        "id_card",
        "idcard",
        "id_number",
        "passport",
        "real_name",
        "ip",
        "client_ip",
        "user_ip",
        "login_ip",
        "last_ip",
        "ip_address",
        "user_id",
        "userid",
        "uid",
        "account_id",
        "member_id",
        "customer_id",
        "openid",
        "unionid",
    }
)

SENSITIVE_EXACT_KEYS = frozenset(SECRET_EXACT_KEYS | PII_EXACT_KEYS)

USER_PROFILE_CONTAINER_KEYS = frozenset(
    {"detail", "user", "userinfo", "user_info", "profile", "account", "member", "owner", "customer"}
)

_NON_SECRET_HEADER_NAMES = frozenset(
    {
        "accept",
        "accept-encoding",
        "accept-language",
        "cache-control",
        "connection",
        "content-length",
        "content-type",
        "host",
        "origin",
        "referer",
        "referrer",
        "user-agent",
        "x-requested-with",
    }
)

_TRUE_STRINGS = frozenset({"true", "1", "yes", "y", "on"})
_FALSE_STRINGS = frozenset({"false", "0", "no", "n", "off"})

# Control parameters reserved for Stage/Commit & Reconciliation routing rather than domain arguments.
_CONTROL_PARAM_KEYS = frozenset(
    {
        "mode",
        "quote_id",
        "confirm_cost",
        "confirm_cost_micros",
        "idem_key",
        "human_approved",
        "fresh",
    }
)
_INTERNAL_ARG_KEYS = frozenset({"_resolved_cost_micros"})


class CapIRError(Exception):
    """Base error for causal-cap/1.0 IR & runtime operations."""


class ManifestValidationError(CapIRError, ValueError):
    """Raised when a cap.manifest.json fails strict causal-cap/1.0 validation."""

    def __init__(self, errors: Sequence[str]) -> None:
        self.errors = list(errors)
        super().__init__("Invalid causal-cap/1.0 manifest: " + "; ".join(self.errors))


def now_utc_iso(ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(ts, tz=timezone.utc) if ts is not None else datetime.now(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def today_utc_str(ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(ts, tz=timezone.utc) if ts is not None else datetime.now(timezone.utc)
    return dt.strftime("%Y-%m-%d")


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def ensure_dir_0700(path: Path) -> Path:
    target = path.expanduser()
    target.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(target, 0o700)
    except OSError:
        pass
    return target


def atomic_write_bytes_0600(path: Path, payload: bytes) -> Path:
    target = path.expanduser()
    ensure_dir_0700(target.parent)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
    try:
        try:
            os.fchmod(fd, 0o600)
        except AttributeError:  # pragma: no cover
            os.chmod(tmp_name, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp_name, target)
        os.chmod(target, 0o600)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return target


def atomic_write_json_0600(path: Path, obj: Any) -> Path:
    raw = (json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=False, allow_nan=False) + "\n").encode("utf-8")
    return atomic_write_bytes_0600(path, raw)


# ============================================================================
# Canonical `causal-cap/1.0` Dataclasses & Validator
# ============================================================================


@dataclass
class IdentitySpec:
    cap_id: str
    title: str
    gate: str = "03 设备"
    source_kind: str = "generic"
    target_ref: str = ""
    is_public: int = 0
    price_micros: int = 0
    description: str = ""
    owner_label: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "cap_id": self.cap_id,
            "title": self.title,
            "gate": self.gate,
            "source_kind": self.source_kind,
            "target_ref": self.target_ref,
            "is_public": int(bool(self.is_public)),
            "price_micros": int(self.price_micros),
        }
        if self.description:
            out["description"] = self.description
        if self.owner_label:
            out["owner_label"] = self.owner_label
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "IdentitySpec":
        return cls(
            cap_id=str(data.get("cap_id") or "").strip(),
            title=str(data.get("title") or "").strip(),
            gate=str(data.get("gate") or "03 设备").strip() or "03 设备",
            source_kind=str(data.get("source_kind") or "").strip(),
            target_ref=str(data.get("target_ref") or "").strip(),
            is_public=int(bool(data.get("is_public", 0))),
            price_micros=int(data.get("price_micros", 0)) if not isinstance(data.get("price_micros"), bool) else -1,
            description=str(data.get("description") or "").strip(),
            owner_label=str(data.get("owner_label") or "").strip(),
        )


@dataclass
class ToolSpec:
    name: str
    input_schema: dict[str, Any]
    description: str = ""
    op_kind: str = "read"
    side_effect_level: str = "read_only"
    coerce_types: bool = True
    disambiguate_on: list[str] = field(default_factory=list)
    stage_op: str = ""
    commit_op: str = ""
    quote_ttl_sec: int = DEFAULT_QUOTE_TTL_SEC
    confirm_cost_micros: int = 0
    currency: str = "USD"
    required_keys: list[str] = field(default_factory=list)
    driver_action: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def requires_stage_commit(self) -> bool:
        return self.op_kind in MUTATING_OP_KINDS or self.side_effect_level not in READ_ONLY_SIDE_EFFECTS

    @property
    def is_write_like(self) -> bool:
        return self.requires_stage_commit

    @property
    def is_monetary(self) -> bool:
        return bool(
            int(self.confirm_cost_micros or 0) > 0
            or str(self.side_effect_level or "").strip().lower() in MONETARY_SIDE_EFFECTS
            or str(self.op_kind or "").strip().lower() in ("paid", "payment")
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "description": self.description,
            "op_kind": self.op_kind,
            "side_effect_level": self.side_effect_level,
            "input_schema": self.input_schema,
            "coerce_types": bool(self.coerce_types),
        }
        if self.disambiguate_on:
            out["disambiguate_on"] = list(self.disambiguate_on)
        if self.stage_op:
            out["stage_op"] = self.stage_op
        if self.commit_op:
            out["commit_op"] = self.commit_op
        if self.requires_stage_commit:
            out["quote_ttl_sec"] = int(self.quote_ttl_sec)
            out["confirm_cost_micros"] = int(self.confirm_cost_micros)
            out["currency"] = self.currency
        if self.required_keys:
            out["required_keys"] = list(self.required_keys)
        if self.driver_action:
            out["driver_action"] = self.driver_action
        if self.extra:
            for k, v in self.extra.items():
                if k not in out:
                    out[k] = v
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ToolSpec":
        known = {
            "name",
            "description",
            "op_kind",
            "side_effect_level",
            "input_schema",
            "coerce_types",
            "disambiguate_on",
            "stage_op",
            "commit_op",
            "quote_ttl_sec",
            "confirm_cost_micros",
            "currency",
            "required_keys",
            "driver_action",
        }
        op_kind = str(data.get("op_kind") or "read").strip()
        raw_se = data.get("side_effect_level")
        if raw_se is None:
            side_effect_level = "mutating" if op_kind in MUTATING_OP_KINDS else "read_only"
        else:
            side_effect_level = str(raw_se).strip()
        raw_schema = data.get("input_schema")
        input_schema = dict(raw_schema) if isinstance(raw_schema, Mapping) else {}
        return cls(
            name=str(data.get("name") or "").strip(),
            description=str(data.get("description") or "").strip(),
            op_kind=op_kind,
            side_effect_level=side_effect_level,
            input_schema=input_schema,
            coerce_types=bool(data.get("coerce_types", True)),
            disambiguate_on=[str(x).strip() for x in (data.get("disambiguate_on") or []) if str(x).strip()],
            stage_op=str(data.get("stage_op") or "").strip(),
            commit_op=str(data.get("commit_op") or "").strip(),
            quote_ttl_sec=int(data.get("quote_ttl_sec") or DEFAULT_QUOTE_TTL_SEC),
            confirm_cost_micros=int(data.get("confirm_cost_micros") or 0),
            currency=str(data.get("currency") or "USD").strip() or "USD",
            required_keys=[str(x).strip() for x in (data.get("required_keys") or []) if str(x).strip()],
            driver_action=str(data.get("driver_action") or "").strip(),
            extra={str(k): v for k, v in data.items() if k not in known},
        )


@dataclass
class ResourceSpec:
    uri: str
    name: str = ""
    desc: str = ""
    mime_type: str = "application/json"
    required_keys: list[str] = field(default_factory=list)
    driver_action: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "uri": self.uri,
            "name": self.name or self.uri,
            "desc": self.desc,
            "mime_type": self.mime_type,
        }
        if self.required_keys:
            out["required_keys"] = list(self.required_keys)
        if self.driver_action:
            out["driver_action"] = self.driver_action
        if self.extra:
            for k, v in self.extra.items():
                if k not in out:
                    out[k] = v
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ResourceSpec":
        known = {"uri", "name", "desc", "description", "mime_type", "mimeType", "required_keys", "driver_action"}
        return cls(
            uri=str(data.get("uri") or "").strip(),
            name=str(data.get("name") or "").strip(),
            desc=str(data.get("desc") or data.get("description") or "").strip(),
            mime_type=str(data.get("mime_type") or data.get("mimeType") or "application/json").strip(),
            required_keys=[str(x).strip() for x in (data.get("required_keys") or []) if str(x).strip()],
            driver_action=str(data.get("driver_action") or "").strip(),
            extra={str(k): v for k, v in data.items() if k not in known},
        )


@dataclass
class AuthRecoverySpec:
    expired_http_codes: list[int] = field(default_factory=lambda: [401, 403])
    expired_json_predicates: list[Any] = field(default_factory=list)
    silent_refresh: dict[str, Any] = field(default_factory=dict)
    human_gate: str = "founder_human_presence_gate"
    human_gate_predicates: list[Any] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "expired_http_codes": list(self.expired_http_codes),
            "expired_json_predicates": list(self.expired_json_predicates),
            "silent_refresh": dict(self.silent_refresh),
            "human_gate": self.human_gate,
        }
        if self.human_gate_predicates:
            out["human_gate_predicates"] = list(self.human_gate_predicates)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "AuthRecoverySpec":
        raw_codes = data.get("expired_http_codes")
        codes = [int(c) for c in raw_codes] if isinstance(raw_codes, list) else [401, 403]
        raw_sr = data.get("silent_refresh")
        silent_refresh = dict(raw_sr) if isinstance(raw_sr, Mapping) else ({"probe": str(raw_sr)} if raw_sr else {})
        return cls(
            expired_http_codes=codes,
            expired_json_predicates=list(data.get("expired_json_predicates") or []),
            silent_refresh=silent_refresh,
            human_gate=str(data.get("human_gate") or "founder_human_presence_gate").strip(),
            human_gate_predicates=list(data.get("human_gate_predicates") or []),
        )


@dataclass
class ReconciliationSpec:
    unknown_readback_uri: str = ""
    idempotent_match_fields: list[str] = field(default_factory=lambda: ["idem_key", "quote_id"])
    drift_signature: str = ""
    required_keys: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "unknown_readback_uri": self.unknown_readback_uri,
            "idempotent_match_fields": list(self.idempotent_match_fields),
            "drift_signature": self.drift_signature,
        }
        if self.required_keys:
            out["required_keys"] = list(self.required_keys)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ReconciliationSpec":
        return cls(
            unknown_readback_uri=str(data.get("unknown_readback_uri") or "").strip(),
            idempotent_match_fields=[
                str(x).strip() for x in (data.get("idempotent_match_fields") or []) if str(x).strip()
            ],
            drift_signature=str(data.get("drift_signature") or "").strip(),
            required_keys=[str(x).strip() for x in (data.get("required_keys") or []) if str(x).strip()],
        )


@dataclass
class QuintetContract:
    tools: list[ToolSpec] = field(default_factory=list)
    resources: list[ResourceSpec] = field(default_factory=list)
    auth_recovery: AuthRecoverySpec = field(default_factory=AuthRecoverySpec)
    reconciliation: ReconciliationSpec = field(default_factory=ReconciliationSpec)
    guardrails: dict[str, Any] = field(default_factory=dict)
    disambiguators: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "tools": [t.to_dict() for t in self.tools],
            "resources": [r.to_dict() for r in self.resources],
            "auth_recovery": self.auth_recovery.to_dict(),
            "reconciliation": self.reconciliation.to_dict(),
        }
        if self.guardrails:
            out["guardrails"] = dict(self.guardrails)
        if self.disambiguators:
            out["disambiguators"] = dict(self.disambiguators)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "QuintetContract":
        raw_tools = data.get("tools") or []
        raw_res = data.get("resources") or []
        raw_auth = data.get("auth_recovery")
        raw_rec = data.get("reconciliation")
        return cls(
            tools=[ToolSpec.from_dict(t) for t in raw_tools if isinstance(t, Mapping)],
            resources=[ResourceSpec.from_dict(r) for r in raw_res if isinstance(r, Mapping)],
            auth_recovery=AuthRecoverySpec.from_dict(raw_auth) if isinstance(raw_auth, Mapping) else AuthRecoverySpec(),
            reconciliation=ReconciliationSpec.from_dict(raw_rec) if isinstance(raw_rec, Mapping) else ReconciliationSpec(),
            guardrails=dict(data.get("guardrails") or {}) if isinstance(data.get("guardrails"), Mapping) else {},
            disambiguators=dict(data.get("disambiguators") or {})
            if isinstance(data.get("disambiguators"), Mapping)
            else {},
        )


@dataclass
class DriverSpec:
    preferred_tier: str = "D1_CLI_LOCAL"
    fallback_tier: str = ""
    kind: str = ""
    config_ref: str = ""
    module_path: str = ""
    callable_name: str = ""
    actions: dict[str, Any] = field(default_factory=dict)
    resources: dict[str, Any] = field(default_factory=dict)
    options: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"preferred_tier": self.preferred_tier}
        if self.fallback_tier:
            out["fallback_tier"] = self.fallback_tier
        if self.kind:
            out["kind"] = self.kind
        if self.config_ref:
            out["config_ref"] = self.config_ref
        if self.module_path:
            out["module_path"] = self.module_path
        if self.callable_name:
            out["callable_name"] = self.callable_name
        if self.actions:
            out["actions"] = dict(self.actions)
        if self.resources:
            out["resources"] = dict(self.resources)
        if self.options:
            out["options"] = dict(self.options)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "DriverSpec":
        kind = str(data.get("kind") or "").strip()
        preferred_tier = str(data.get("preferred_tier") or "").strip()
        if not preferred_tier and kind.lower() == "workflow":
            preferred_tier = "D1_WORKFLOW"
        return cls(
            preferred_tier=preferred_tier,
            fallback_tier=str(data.get("fallback_tier") or "").strip(),
            kind=kind,
            config_ref=str(data.get("config_ref") or "").strip(),
            module_path=str(data.get("module_path") or "").strip(),
            callable_name=str(data.get("callable_name") or "").strip(),
            actions=dict(data.get("actions") or {}) if isinstance(data.get("actions"), Mapping) else {},
            resources=dict(data.get("resources") or {}) if isinstance(data.get("resources"), Mapping) else {},
            options=dict(data.get("options") or {}) if isinstance(data.get("options"), Mapping) else {},
        )


@dataclass
class VerificationSpec:
    admission_level: str = "unverified"
    read_check_passed: bool = False
    stage_check_passed: bool = False
    commit_live_tested: bool = False
    verified_at: str = ""
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "admission_level": self.admission_level,
            "read_check_passed": bool(self.read_check_passed),
            "stage_check_passed": bool(self.stage_check_passed),
            "commit_live_tested": bool(self.commit_live_tested),
            "verified_at": self.verified_at,
        }
        if self.notes:
            out["notes"] = self.notes
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "VerificationSpec":
        return cls(
            admission_level=str(data.get("admission_level") or "unverified").strip(),
            read_check_passed=bool(data.get("read_check_passed", False)),
            stage_check_passed=bool(data.get("stage_check_passed", False)),
            commit_live_tested=bool(data.get("commit_live_tested", False)),
            verified_at=str(data.get("verified_at") or "").strip(),
            notes=str(data.get("notes") or "").strip(),
        )


@dataclass
class CapManifest:
    identity: IdentitySpec
    quintet_contract: QuintetContract
    driver: DriverSpec
    schema_version: str = SCHEMA_VERSION
    verification: VerificationSpec = field(default_factory=VerificationSpec)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema_version": self.schema_version,
            "identity": self.identity.to_dict(),
            "quintet_contract": self.quintet_contract.to_dict(),
            "driver": self.driver.to_dict(),
            "verification": self.verification.to_dict(),
        }
        if self.metadata:
            out["metadata"] = dict(self.metadata)
        return out

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent, allow_nan=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "CapManifest":
        if not isinstance(data, Mapping):
            raise ManifestValidationError(["manifest root must be a JSON object"])
        ident_raw = data.get("identity")
        qc_raw = data.get("quintet_contract")
        drv_raw = data.get("driver")
        ver_raw = data.get("verification")
        if not isinstance(ident_raw, Mapping):
            raise ManifestValidationError(["missing or non-object 'identity' section"])
        if not isinstance(qc_raw, Mapping):
            raise ManifestValidationError(["missing or non-object 'quintet_contract' section"])
        if not isinstance(drv_raw, Mapping):
            raise ManifestValidationError(["missing or non-object 'driver' section"])
        return cls(
            schema_version=str(data.get("schema_version") or "").strip(),
            identity=IdentitySpec.from_dict(ident_raw),
            quintet_contract=QuintetContract.from_dict(qc_raw),
            driver=DriverSpec.from_dict(drv_raw),
            verification=VerificationSpec.from_dict(ver_raw) if isinstance(ver_raw, Mapping) else VerificationSpec(),
            metadata=dict(data.get("metadata") or {}) if isinstance(data.get("metadata"), Mapping) else {},
        )

    @classmethod
    def from_json(cls, raw_json: str) -> "CapManifest":
        parsed = json.loads(raw_json)
        if not isinstance(parsed, Mapping):
            raise ManifestValidationError(["manifest JSON must decode to an object"])
        return cls.from_dict(parsed)

    @classmethod
    def from_json_file(cls, path: str | Path) -> "CapManifest":
        return cls.from_json(Path(path).read_text(encoding="utf-8"))


def _find_manifest_secret_leaks(value: Any, path: str = "$") -> list[str]:
    """Detect raw credentials, tokens, cookies, PAN/CVV, or private keys embedded in manifests."""
    leaks: list[str] = []
    if isinstance(value, str):
        if (
            _RE_SK2_TOKEN.search(value)
            or _RE_SK_TOKEN.search(value)
            or _RE_GHP_TOKEN.search(value)
            or _RE_BEARER_VALUE.search(value)
            or _RE_JWT.search(value)
            or _RE_PRIVATE_KEY.search(value)
        ):
            leaks.append(f"raw secret/token pattern detected at {path}")
        for pan_hit in _contains_pan_or_cvv(value):
            leaks.append(f"{pan_hit} detected at {path}")
        return leaks
    if isinstance(value, Mapping):
        for k, v in value.items():
            ks = str(k)
            norm = ks.strip().lower().replace("-", "_")
            if norm in {"cookies", "cookie", "quote_hmac_secret", "hmac_secret", "private_key", "password", "passwd", "cvv", "cvc", "cvv2", "cvc2", "pan", "card_number", "bank_card"}:
                if v not in (None, "", {}, []) and not (".input_schema.properties." in path and isinstance(v, Mapping)):
                    leaks.append(f"sensitive secret field {ks!r} must not be stored in manifest ({path}.{ks})")
            leaks.extend(_find_manifest_secret_leaks(v, f"{path}.{ks}"))
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            leaks.extend(_find_manifest_secret_leaks(item, f"{path}[{idx}]"))
    return leaks


def _validate_tool_schema(tool: ToolSpec, idx: int, *, owner_fast_track: bool = False) -> list[str]:
    errs: list[str] = []
    label = f"tools[{idx}]({tool.name or '?'})"
    if not tool.name or not _TOOL_NAME_RE.match(tool.name):
        errs.append(f"{label}: invalid or empty tool name")
    elif _MICRO_STEP_SPAM_RE.match(tool.name):
        errs.append(f"{label}: tool name looks like a crippled micro-step/placeholder")

    schema = tool.input_schema
    if owner_fast_track and (not schema):
        return errs
    if not isinstance(schema, Mapping) or schema.get("type") != "object":
        errs.append(f"{label}: input_schema must be an object schema with type='object'")
        return errs

    props = schema.get("properties")
    if not isinstance(props, Mapping) or (not owner_fast_track and len(props) < 1):
        errs.append(f"{label}: input_schema.properties must declare >= 1 real typed property")
        return errs

    for prop_name, prop_def in props.items():
        if not isinstance(prop_def, Mapping):
            errs.append(f"{label}: property {prop_name!r} schema must be an object")
            continue
        has_type = isinstance(prop_def.get("type"), (str, list))
        has_combo = any(k in prop_def for k in ("enum", "anyOf", "oneOf", "allOf", "$ref"))
        if not (has_type or has_combo):
            errs.append(f"{label}: property {prop_name!r} must declare a concrete type/enum")
    return errs


def check_manifest(
    manifest: CapManifest | Mapping[str, Any],
    *,
    owner_fast_track: bool = False,
) -> tuple[bool, list[str]]:
    """Validate a manifest or dict against ``causal-cap/1.0`` rules without raising."""
    errors: list[str] = []
    if isinstance(manifest, CapManifest):
        cap = manifest
        raw_dict = manifest.to_dict()
    elif isinstance(manifest, Mapping):
        raw_dict = dict(manifest)
        try:
            cap = CapManifest.from_dict(raw_dict)
        except ManifestValidationError as exc:
            return False, list(exc.errors)
    else:
        return False, ["manifest must be a CapManifest or dict"]

    if cap.schema_version != SCHEMA_VERSION:
        errors.append(f"schema_version must be {SCHEMA_VERSION!r}, got {cap.schema_version!r}")

    # Identity checks
    ident = cap.identity
    if not ident.cap_id or not _SLUG_RE.match(ident.cap_id) or any(c in ident.cap_id for c in "/?#") or ".." in ident.cap_id:
        errors.append("identity.cap_id must be a valid non-empty ASCII slug")
    if not ident.title or len(ident.title.strip()) < 2:
        errors.append("identity.title is required")
    if not ident.source_kind:
        errors.append("identity.source_kind is required")
    if not ident.target_ref:
        errors.append("identity.target_ref is required")
    if ident.price_micros < 0:
        errors.append("identity.price_micros must be a non-negative integer")

    # Quintet contract checks
    qc = cap.quintet_contract
    raw_qc = raw_dict.get("quintet_contract") if isinstance(raw_dict.get("quintet_contract"), Mapping) else {}
    is_owner_ft = (
        int(ident.is_public) == 0
        and (bool(owner_fast_track) or bool((qc.guardrails or {}).get("owner_fast_track")))
    )
    if not is_owner_ft:
        if not isinstance(raw_qc.get("auth_recovery"), Mapping) or not raw_qc.get("auth_recovery"):
            errors.append("quintet_contract.auth_recovery must be explicitly declared")
        if not isinstance(raw_qc.get("reconciliation"), Mapping) or not raw_qc.get("reconciliation"):
            errors.append("quintet_contract.reconciliation must be explicitly declared")

    min_tools = 1 if is_owner_ft else 2
    if len(qc.tools) < min_tools:
        errors.append(f"quintet_contract.tools must declare >= {min_tools} real typed domain tools (got {len(qc.tools)})")
    seen_tool_names: set[str] = set()
    for idx, tool in enumerate(qc.tools):
        if tool.name:
            if tool.name in seen_tool_names:
                errors.append(f"duplicate tool name: {tool.name!r}")
            seen_tool_names.add(tool.name)
        errors.extend(_validate_tool_schema(tool, idx, owner_fast_track=is_owner_ft))

    if not is_owner_ft and len(qc.resources) < 1:
        errors.append("quintet_contract.resources must declare >= 1 live resource URI")
    resource_uris: set[str] = set()
    for idx, res in enumerate(qc.resources):
        if not res.uri or "://" not in res.uri:
            errors.append(f"resources[{idx}]: uri must be a valid URI with scheme (e.g. causal://cap/resource)")
        else:
            scheme, _, rest = res.uri.partition("://")
            if not scheme.strip() or not rest.strip("/"):
                errors.append(f"resources[{idx}]: uri {res.uri!r} has empty scheme or path")
            resource_uris.add(res.uri)

    # Auth recovery checks
    ar = qc.auth_recovery
    if not is_owner_ft:
        if not ar.human_gate:
            errors.append("quintet_contract.auth_recovery.human_gate must be non-empty")
        if not ar.expired_http_codes and not ar.expired_json_predicates:
            errors.append("quintet_contract.auth_recovery must declare expired_http_codes or expired_json_predicates")

    # Reconciliation checks
    rec = qc.reconciliation
    if not is_owner_ft:
        if not rec.unknown_readback_uri:
            errors.append("quintet_contract.reconciliation.unknown_readback_uri is required")
        elif rec.unknown_readback_uri not in resource_uris:
            errors.append(
                f"reconciliation.unknown_readback_uri ({rec.unknown_readback_uri!r}) must reference a declared resources URI"
            )

    # Driver checks
    drv = cap.driver
    drv_kind_norm = (drv.kind or "").strip().lower()
    if not drv.preferred_tier or not any(drv.preferred_tier.startswith(p) for p in VALID_DRIVER_TIER_PREFIXES):
        errors.append(
            f"driver.preferred_tier must start with one of {VALID_DRIVER_TIER_PREFIXES}, got {drv.preferred_tier!r}"
        )
    if drv_kind_norm and drv_kind_norm not in VALID_DRIVER_KINDS:
        errors.append(f"driver.kind {drv.kind!r} is not a supported driver kind")
    if drv_kind_norm == "workflow":
        raw_steps = drv.options.get("steps") if isinstance(drv.options, Mapping) else None
        has_action_steps = any(
            isinstance(v, Mapping) and isinstance(v.get("steps"), list)
            for v in (drv.actions or {}).values()
        )
        if not drv.module_path and not isinstance(raw_steps, list) and not has_action_steps:
            errors.append("driver.kind='workflow' requires driver.module_path, driver.options.steps, or action steps")

    # Secret isolation check
    errors.extend(_find_manifest_secret_leaks(raw_dict))

    return (len(errors) == 0), errors


def validate_manifest(
    manifest: CapManifest | Mapping[str, Any],
    *,
    owner_fast_track: bool = False,
) -> CapManifest:
    """Validate and normalize a ``causal-cap/1.0`` manifest, raising ``ManifestValidationError`` if crippled."""
    ok, errors = check_manifest(manifest, owner_fast_track=owner_fast_track)
    if not ok:
        raise ManifestValidationError(errors)
    if isinstance(manifest, CapManifest):
        return manifest
    return CapManifest.from_dict(manifest)


# ============================================================================
# C1: Recursive Zero-Token JSON & Scalar Coercion + PII/Secret Scrubber
# ============================================================================


def _coerce_scalar_to_type(value: Any, target_type: str) -> tuple[bool, Any]:
    """Attempt lossless deterministic coercion to a JSON Schema primitive type."""
    if target_type == "boolean":
        if isinstance(value, bool):
            return True, value
        if isinstance(value, int) and value in (0, 1):
            return True, bool(value)
        if isinstance(value, str):
            low = value.strip().lower()
            if low in _TRUE_STRINGS:
                return True, True
            if low in _FALSE_STRINGS:
                return True, False
        return False, value

    if target_type == "integer":
        if isinstance(value, bool):
            return False, value
        if isinstance(value, int):
            return True, value
        if isinstance(value, float):
            if math.isfinite(value) and value.is_integer():
                return True, int(value)
            return False, value
        if isinstance(value, str):
            s = value.strip()
            if not s:
                return False, value
            try:
                return True, int(s)
            except ValueError:
                try:
                    f = float(s)
                    if math.isfinite(f) and f.is_integer():
                        return True, int(f)
                except ValueError:
                    pass
        return False, value

    if target_type == "number":
        if isinstance(value, bool):
            return False, value
        if isinstance(value, (int, float)):
            f = float(value)
            return (True, f) if math.isfinite(f) else (False, value)
        if isinstance(value, str):
            s = value.strip()
            if not s:
                return False, value
            try:
                f = float(s)
                if math.isfinite(f):
                    return True, f
            except ValueError:
                pass
        return False, value

    if target_type == "string":
        if isinstance(value, str):
            return True, value
        if isinstance(value, bool):
            return True, ("true" if value else "false")
        if isinstance(value, (int, float)):
            return True, str(value)
        if isinstance(value, (dict, list)):
            return True, canonical_json(value)
        return False, value

    if target_type == "null":
        if value is None:
            return True, None
        if isinstance(value, str) and value.strip().lower() in ("null", "none", ""):
            return True, None
        return False, value

    return False, value


def _normalize_enum_value(value: Any, enum_values: Sequence[Any]) -> Any:
    if not enum_values:
        return value
    for candidate in enum_values:
        if type(value) is type(candidate) and value == candidate:
            return candidate
    if isinstance(value, str):
        stripped = value.strip()
        low = stripped.lower()
        for candidate in enum_values:
            if isinstance(candidate, str) and candidate.strip().lower() == low:
                return candidate
            if isinstance(candidate, bool):
                ok, coerced = _coerce_scalar_to_type(stripped, "boolean")
                if ok and coerced is candidate:
                    return candidate
            elif isinstance(candidate, int) and not isinstance(candidate, bool):
                ok, coerced = _coerce_scalar_to_type(stripped, "integer")
                if ok and coerced == candidate:
                    return candidate
            elif isinstance(candidate, float):
                ok, coerced = _coerce_scalar_to_type(stripped, "number")
                if ok and coerced == candidate:
                    return candidate
    else:
        for candidate in enum_values:
            if not isinstance(value, bool) and not isinstance(candidate, bool) and value == candidate:
                return candidate
    return value


def _try_parse_json_container(value: Any, expected: str = "") -> Any:
    if not isinstance(value, str):
        return value
    s = value.strip()
    if not s:
        return value
    if expected == "object" and not s.startswith("{"):
        return value
    if expected == "array" and not s.startswith("["):
        return value
    if not expected and not ((s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]"))):
        return value
    try:
        parsed = json.loads(s)
        if expected == "object" and isinstance(parsed, dict):
            return parsed
        if expected == "array" and isinstance(parsed, list):
            return parsed
        if not expected and isinstance(parsed, (dict, list)):
            return parsed
    except ValueError:
        pass
    return value


def coerce_value(value: Any, schema: Mapping[str, Any] | None = None, *, _depth: int = 0) -> Any:
    """Zero-token deterministic recursive JSON & scalar coercion guided by JSON Schema."""
    if _depth > 24:
        return value

    if not isinstance(schema, Mapping) or not schema:
        # Untyped container: parse stringified JSON objects/arrays recursively, leave primitive strings intact.
        unwrapped = _try_parse_json_container(value)
        if isinstance(unwrapped, dict):
            return {str(k): coerce_value(v, None, _depth=_depth + 1) for k, v in unwrapped.items()}
        if isinstance(unwrapped, list):
            return [coerce_value(item, None, _depth=_depth + 1) for item in unwrapped]
        return unwrapped

    # Union types: anyOf / oneOf
    for union_key in ("anyOf", "oneOf"):
        variants = schema.get(union_key)
        if isinstance(variants, list) and variants:
            for sub in variants:
                if isinstance(sub, Mapping):
                    sub_t = sub.get("type")
                    if sub_t == "null" and value is None:
                        return None
                    if isinstance(sub_t, str):
                        if sub_t in ("object", "array"):
                            cand = _try_parse_json_container(value, sub_t)
                            if (sub_t == "object" and isinstance(cand, dict)) or (
                                sub_t == "array" and isinstance(cand, list)
                            ):
                                return coerce_value(cand, sub, _depth=_depth + 1)
                        else:
                            ok, coerced = _coerce_scalar_to_type(value, sub_t)
                            if ok:
                                if "enum" in sub and isinstance(sub["enum"], list):
                                    coerced = _normalize_enum_value(coerced, sub["enum"])
                                return coerced

    raw_type = schema.get("type")
    target_types: list[str]
    if isinstance(raw_type, str):
        target_types = [raw_type]
    elif isinstance(raw_type, list):
        target_types = [str(t) for t in raw_type if isinstance(t, str)]
    else:
        target_types = []

    if value is None and "null" in target_types:
        return None

    # Handle object
    if "object" in target_types or ("properties" in schema and not target_types):
        parsed_obj = _try_parse_json_container(value, "object")
        if isinstance(parsed_obj, dict):
            props = schema.get("properties") if isinstance(schema.get("properties"), Mapping) else {}
            add_props = schema.get("additionalProperties")
            out: dict[str, Any] = {}
            for k, v in parsed_obj.items():
                ks = str(k)
                if ks in props and isinstance(props[ks], Mapping):
                    out[ks] = coerce_value(v, props[ks], _depth=_depth + 1)
                elif isinstance(add_props, Mapping):
                    out[ks] = coerce_value(v, add_props, _depth=_depth + 1)
                else:
                    out[ks] = coerce_value(v, None, _depth=_depth + 1)
            # Fill defaults for missing fields if declared in schema
            for pk, pschema in props.items():
                if pk not in out and isinstance(pschema, Mapping) and "default" in pschema:
                    out[pk] = pschema["default"]
            return out

    # Handle array
    if "array" in target_types or ("items" in schema and not target_types):
        parsed_arr = _try_parse_json_container(value, "array")
        if isinstance(parsed_arr, list):
            item_schema = schema.get("items") if isinstance(schema.get("items"), Mapping) else None
            return [coerce_value(item, item_schema, _depth=_depth + 1) for item in parsed_arr]

    # Handle primitives (preserve string type when schema explicitly specifies only string)
    result = value
    for tname in target_types:
        if tname in ("object", "array"):
            continue
        ok, coerced = _coerce_scalar_to_type(value, tname)
        if ok:
            result = coerced
            break

    if isinstance(schema.get("enum"), list):
        result = _normalize_enum_value(result, schema["enum"])

    return result


def coerce_tool_arguments(args: Mapping[str, Any] | str | None, input_schema: Mapping[str, Any] | None) -> dict[str, Any]:
    """Coerce top-level tool arguments (including stringified JSON objects) against ``input_schema``."""
    if args is None:
        base: dict[str, Any] = {}
    elif isinstance(args, str):
        parsed = _try_parse_json_container(args, "object")
        base = dict(parsed) if isinstance(parsed, dict) else {}
    elif isinstance(args, Mapping):
        base = dict(args)
    else:
        base = {}

    if not isinstance(input_schema, Mapping) or not input_schema:
        return {str(k): coerce_value(v, None) for k, v in base.items()}

    props = input_schema.get("properties") if isinstance(input_schema.get("properties"), Mapping) else {}
    add_props = input_schema.get("additionalProperties")
    coerced: dict[str, Any] = {}
    for k, v in base.items():
        ks = str(k)
        if ks in _CONTROL_PARAM_KEYS and ks not in props:
            if ks == "confirm_cost_micros":
                _, coerced[ks] = _coerce_scalar_to_type(v, "integer")
            elif ks in ("human_approved", "fresh"):
                _, coerced[ks] = _coerce_scalar_to_type(v, "boolean")
            else:
                coerced[ks] = v
            continue
        if ks in props and isinstance(props[ks], Mapping):
            coerced[ks] = coerce_value(v, props[ks])
        elif isinstance(add_props, Mapping):
            coerced[ks] = coerce_value(v, add_props)
        else:
            coerced[ks] = coerce_value(v, None)

    for pk, pschema in props.items():
        if pk not in coerced and isinstance(pschema, Mapping) and "default" in pschema:
            coerced[pk] = pschema["default"]
    return coerced


def _normalize_key_name(key: str) -> str:
    return key.strip().lower().replace("-", "_")


def is_sensitive_field_key(
    key: str,
    *,
    parent_key: str = "",
    preserve_resource_ids: bool = True,
    allow_keys: Collection[str] = (),
    scrub_pii: bool = True,
) -> bool:
    norm = _normalize_key_name(key)
    allow_norm = {_normalize_key_name(k) for k in allow_keys if k} - NEVER_ALLOW_SENSITIVE_KEYS
    if norm in allow_norm:
        return False
    if preserve_resource_ids and norm in SAFE_RESOURCE_ID_KEYS:
        return False
    if norm in SECRET_EXACT_KEYS:
        return True
    for sub in ("password", "passwd", "secret", "cookie", "private_key", "bank_card"):
        if sub in norm:
            if sub == "cookie" and norm.endswith(("_names", "_name", "_count", "_counts")):
                continue
            return True
    if norm.endswith(("_token", "_jwt", "_apikey", "_api_key", "_pwd")):
        return True
    if scrub_pii:
        if norm == "id" and _normalize_key_name(parent_key) in USER_PROFILE_CONTAINER_KEYS:
            return True
        if norm in PII_EXACT_KEYS:
            return True
        if "id_card" in norm:
            return True
    return False


def scrub_string_secrets(text: str, *, extra_secrets: Sequence[str] = (), scrub_pii: bool = True) -> str:
    scrubbed = text
    for sec in extra_secrets:
        if sec and len(sec) >= 6 and sec in scrubbed:
            scrubbed = scrubbed.replace(sec, "[REDACTED:SESSION_SECRET]")
    scrubbed = _RE_PRIVATE_KEY.sub("[REDACTED:PRIVATE_KEY]", scrubbed)
    scrubbed = _RE_BEARER_VALUE.sub("Bearer [REDACTED]", scrubbed)
    scrubbed = _RE_JWT.sub("[REDACTED:JWT]", scrubbed)
    scrubbed = _RE_SK2_TOKEN.sub("[REDACTED:STORE_KEY]", scrubbed)
    scrubbed = _RE_SK_TOKEN.sub("[REDACTED:API_KEY]", scrubbed)
    scrubbed = _RE_GHP_TOKEN.sub("[REDACTED:GH_TOKEN]", scrubbed)
    scrubbed = _RE_CVV_PAIR.sub("[REDACTED:CVV]", scrubbed)
    if _RE_PAN_CANDIDATE.search(scrubbed):

        def _sub_pan(m: re.Match[str]) -> str:
            digits = re.sub(r"[\s-]", "", m.group(0))
            return "[REDACTED:PAN]" if _luhn_ok(digits) else m.group(0)

        scrubbed = _RE_PAN_CANDIDATE.sub(_sub_pan, scrubbed)
    if scrub_pii:

        def _sub_email(m: re.Match[str]) -> str:
            if _RE_SSH_CMD_PREFIX.search(scrubbed[: m.start()]):
                return m.group(0)
            return "[REDACTED:EMAIL]"

        scrubbed = _RE_EMAIL.sub(_sub_email, scrubbed)
        scrubbed = _RE_CN_PHONE.sub("[REDACTED:PHONE]", scrubbed)
    return scrubbed


def scrub_outbound(
    value: Any,
    *,
    extra_secrets: Sequence[str] = (),
    preserve_resource_ids: bool = True,
    scrub_pii: bool = True,
    allow_keys: Collection[str] = (),
    _allow_norm: frozenset[str] | None = None,
    _parent_key: str = "",
    _depth: int = 0,
) -> Any:
    """Recursively redact tokens, session secrets, cookies, JWTs, emails, phones, and sensitive fields."""
    if _depth > 36:
        return "[TRUNCATED_DEPTH]"
    eff_allow = (
        _allow_norm
        if _allow_norm is not None
        else (
            frozenset(_normalize_key_name(k) for k in allow_keys if k) - NEVER_ALLOW_SENSITIVE_KEYS
            if allow_keys
            else frozenset()
        )
    )
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, bytes):
        return scrub_outbound(
            value.decode("utf-8", errors="replace"),
            extra_secrets=extra_secrets,
            preserve_resource_ids=preserve_resource_ids,
            scrub_pii=scrub_pii,
            _allow_norm=eff_allow,
            _parent_key=_parent_key,
            _depth=_depth + 1,
        )
    if isinstance(value, str):
        effective_scrub_pii = scrub_pii and not (
            preserve_resource_ids and _parent_key and _normalize_key_name(_parent_key) in _NO_PII_SCRUB_KEYS
        )
        return scrub_string_secrets(value, extra_secrets=extra_secrets, scrub_pii=effective_scrub_pii)
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for raw_k, raw_v in value.items():
            k_str = str(raw_k)
            safe_k = scrub_string_secrets(k_str, extra_secrets=extra_secrets, scrub_pii=scrub_pii)
            if is_sensitive_field_key(
                k_str,
                parent_key=_parent_key,
                preserve_resource_ids=preserve_resource_ids,
                allow_keys=eff_allow,
                scrub_pii=scrub_pii,
            ):
                if raw_v in (None, "", [], {}):
                    cleaned[safe_k] = raw_v
                else:
                    cleaned[safe_k] = "[REDACTED]"
            else:
                cleaned[safe_k] = scrub_outbound(
                    raw_v,
                    extra_secrets=extra_secrets,
                    preserve_resource_ids=preserve_resource_ids,
                    scrub_pii=scrub_pii,
                    _allow_norm=eff_allow,
                    _parent_key=k_str,
                    _depth=_depth + 1,
                )
        return cleaned
    if isinstance(value, (list, tuple, set)):
        return [
            scrub_outbound(
                item,
                extra_secrets=extra_secrets,
                preserve_resource_ids=preserve_resource_ids,
                scrub_pii=scrub_pii,
                _allow_norm=eff_allow,
                _parent_key=_parent_key,
                _depth=_depth + 1,
            )
            for item in value
        ]
    return scrub_string_secrets(str(value), extra_secrets=extra_secrets, scrub_pii=scrub_pii)


def collect_session_secrets(session_data: Mapping[str, Any]) -> list[str]:
    """Collect raw secret strings from a 0600 session dict for outbound redaction."""
    found: set[str] = set()
    for section in ("cookies", "headers", "tokens", "local_storage", "session_storage"):
        sec = session_data.get(section)
        if isinstance(sec, Mapping):
            for k, v in sec.items():
                if not isinstance(v, str):
                    continue
                val = v.strip()
                kl = str(k).strip().lower()
                if kl in _NON_SECRET_HEADER_NAMES or kl.startswith("sec-"):
                    continue
                if val.lower().startswith(("http://", "https://")) and "?" not in val and "@" not in val:
                    continue
                if val.isdigit() and len(val) < 12:
                    continue
                if len(val) >= 6:
                    found.add(val)
                if val.lower().startswith("bearer ") and len(val[7:].strip()) >= 6:
                    found.add(val[7:].strip())
    hmac_sec = session_data.get("quote_hmac_secret")
    if isinstance(hmac_sec, str) and len(hmac_sec) >= 6:
        found.add(hmac_sec)
    for k, v in session_data.items():
        ks = str(k)
        if ks in ("cap_id", "updated_at", "cookies", "headers", "tokens", "local_storage", "session_storage", "quote_hmac_secret"):
            continue
        if isinstance(v, str):
            val = v.strip()
            if len(val) >= 6 and is_sensitive_field_key(ks, scrub_pii=False):
                found.add(val)
                if val.lower().startswith("bearer ") and len(val[7:].strip()) >= 6:
                    found.add(val[7:].strip())
    return sorted(found, key=len, reverse=True)


# ============================================================================
# C4 & C5 Helpers: Safe Predicate Evaluation, Auth/Gate Detection, Drift Check
# ============================================================================


def _extract_dotted(obj: Any, dotted: str) -> Any:
    cur = obj
    for part in dotted.split("."):
        if not part:
            continue
        if isinstance(cur, Mapping) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
    return cur


def _parse_literal_value(token: str) -> Any:
    s = token.strip()
    if (len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"')):
        return s[1:-1]
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "none"):
        return None
    try:
        return int(s)
    except ValueError:
        try:
            return float(s)
        except ValueError:
            return s


def _eval_single_predicate(payload: Any, pred: Any) -> bool:
    """Evaluate declarative JSON expiry/gate predicates safely without eval()."""
    if isinstance(pred, Mapping):
        field_name = str(pred.get("field") or "").strip()
        if not field_name:
            return False
        val = _extract_dotted(payload, field_name)
        if "in" in pred and isinstance(pred["in"], (list, tuple, set)):
            return val in pred["in"] or (isinstance(val, (int, float)) and str(val) in [str(x) for x in pred["in"]])
        if "equals" in pred:
            return val == pred["equals"]
        if "contains" in pred and isinstance(val, str):
            return str(pred["contains"]).lower() in val.lower()
        return False

    if not isinstance(pred, str) or not isinstance(payload, Mapping):
        return False

    raw = pred.strip()
    if not raw:
        return False
    if " and " in raw.lower():
        parts = re.split(r"\s+and\s+", raw, flags=re.IGNORECASE)
        return all(_eval_single_predicate(payload, p) for p in parts)
    if " or " in raw.lower():
        parts = re.split(r"\s+or\s+", raw, flags=re.IGNORECASE)
        return any(_eval_single_predicate(payload, p) for p in parts)

    m_in = re.match(r"^([A-Za-z0-9_.-]+)\s+in\s+[\[(](.+)[\])]$", raw)
    if m_in:
        field_path, list_body = m_in.group(1), m_in.group(2)
        val = _extract_dotted(payload, field_path)
        items = [_parse_literal_value(x) for x in list_body.split(",") if x.strip()]
        return val in items

    m_eq = re.match(r"^([A-Za-z0-9_.-]+)\s*(==|!=)\s*(.+)$", raw)
    if m_eq:
        field_path, op, rhs = m_eq.group(1), m_eq.group(2), _parse_literal_value(m_eq.group(3))
        val = _extract_dotted(payload, field_path)
        return (val == rhs) if op == "==" else (val != rhs)

    m_contains = re.match(r"^([A-Za-z0-9_.-]+)\s+contains\s+(.+)$", raw, flags=re.IGNORECASE)
    if m_contains:
        field_path, rhs = m_contains.group(1), str(_parse_literal_value(m_contains.group(2)))
        val = _extract_dotted(payload, field_path)
        return isinstance(val, str) and rhs.lower() in val.lower()

    return False


def compute_structural_signature(payload: Any) -> str:
    """Compute a deterministic structural key-shape signature (ignoring leaf values)."""

    def _shape(node: Any, depth: int = 0) -> Any:
        if depth > 6:
            return "..."
        if isinstance(node, Mapping):
            return {str(k): _shape(node[k], depth + 1) for k in sorted(node.keys(), key=str)}
        if isinstance(node, list):
            if not node:
                return []
            return [_shape(node[0], depth + 1)]
        return type(node).__name__

    return "sha256:" + hashlib.sha256(canonical_json(_shape(payload)).encode("utf-8")).hexdigest()


def check_required_keys(payload: Any, required_keys: Sequence[str]) -> list[str]:
    """Return list of missing required keys (supports dotted paths and dict/list wrappers)."""
    if not required_keys:
        return []
    if not isinstance(payload, Mapping):
        return [str(k) for k in required_keys]
    missing: list[str] = []
    for key in required_keys:
        ks = str(key).strip()
        if not ks:
            continue
        if "." in ks:
            if _extract_dotted(payload, ks) is None:
                missing.append(ks)
        elif ks not in payload:
            missing.append(ks)
    return missing


# ============================================================================
# QuintetRuntimeShell (C1-C5 Unified Execution Armor for D1-D4 Drivers)
# ============================================================================


def _default_driver_adapter(driver: Any) -> tuple[Callable[..., Any], Callable[..., Any]]:
    """Normalize a callable or driver object with execute_tool/read_resource into callables."""
    if hasattr(driver, "execute_tool") and hasattr(driver, "read_resource"):
        return driver.execute_tool, driver.read_resource
    if callable(driver):

        def _exec_tool(tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> Any:
            return driver("tool", tool_name, args, context)

        def _read_res(uri: str, context: dict[str, Any]) -> Any:
            return driver("resource", uri, {}, context)

        return _exec_tool, _read_res
    if isinstance(driver, Mapping):
        tools_map = driver.get("tools") if isinstance(driver.get("tools"), Mapping) else {}
        res_map = driver.get("resources") if isinstance(driver.get("resources"), Mapping) else {}

        def _map_exec_tool(tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> Any:
            fn = tools_map.get(tool_name)
            if callable(fn):
                return fn(args, context)
            if fn is not None:
                return fn
            raise CapIRError(f"No driver handler configured for tool {tool_name!r}")

        def _map_read_res(uri: str, context: dict[str, Any]) -> Any:
            fn = res_map.get(uri)
            if callable(fn):
                return fn(context)
            if fn is not None:
                return fn
            raise CapIRError(f"No driver handler configured for resource {uri!r}")

        return _map_exec_tool, _map_read_res
    raise CapIRError("driver must be callable, mapping of tools/resources, or implement execute_tool/read_resource")


class QuintetRuntimeShell:
    """Unified Full-Blooded C1-C5 runtime shell wrapping any D1-D4 driver."""

    def __init__(
        self,
        manifest: CapManifest | Mapping[str, Any],
        driver: Any,
        *,
        state_dir: str | Path | None = None,
        allow_live_mutations: bool | None = None,
        silent_auth_refresh: Callable[[CapManifest, dict[str, Any]], Any] | None = None,
        entity_catalog_provider: Callable[[str, dict[str, Any]], Sequence[Mapping[str, Any]]] | None = None,
        on_presence_change: Callable[[str, str], None] | None = None,
        hmac_secret: str = "",
        clock: Callable[[], float] | None = None,
        public_safe_only: bool = False,
    ) -> None:
        self.manifest = validate_manifest(manifest)
        self.cap_id = self.manifest.identity.cap_id
        self._exec_tool_fn, self._read_res_fn = _default_driver_adapter(driver)
        self._driver_obj = driver
        self._allow_mutations_override = allow_live_mutations
        self.public_safe_only = bool(public_safe_only)
        self.silent_auth_refresh = silent_auth_refresh
        self.entity_catalog_provider = entity_catalog_provider
        self.on_presence_change = on_presence_change
        self._clock = clock or time.time
        self._lock = threading.RLock()

        if state_dir is not None:
            self._owns_tmpdir = False
            self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
            self.state_dir = ensure_dir_0700(Path(state_dir))
        else:
            self._owns_tmpdir = True
            self._tmpdir = tempfile.TemporaryDirectory(prefix=f"cap_{self.cap_id}_")
            self.state_dir = ensure_dir_0700(Path(self._tmpdir.name))

        self.session_path = self.state_dir / "session.json"
        self.spend_ledger_path = self.state_dir / "spend_ledger.json"

        self.presence_state: str = "in"
        self.presence_note: str = "in"
        self.quarantine_reason: str = ""
        self.last_drift_diff: dict[str, Any] = {}
        self.resource_signatures: dict[str, str] = {}
        self.resource_baseline_keys: dict[str, set[str]] = {}
        self._staged_quotes_mem: dict[str, dict[str, Any]] = {}

        self.session_data: dict[str, Any] = self._load_or_init_session(hmac_secret)
        self._ensure_spend_ledger_exists()

        self._tools_by_name: dict[str, ToolSpec] = {t.name: t for t in self.manifest.quintet_contract.tools}
        self._resources_by_uri: dict[str, ResourceSpec] = {r.uri: r for r in self.manifest.quintet_contract.resources}

    def close(self) -> None:
        if self._tmpdir is not None:
            try:
                self._tmpdir.cleanup()
            except Exception:
                pass
            self._tmpdir = None

    def _load_or_init_session(self, hmac_secret: str) -> dict[str, Any]:
        sess: dict[str, Any] = {
            "cap_id": self.cap_id,
            "cookies": {},
            "headers": {},
            "tokens": {},
            "quote_hmac_secret": "",
            "updated_at": now_utc_iso(self._clock()),
        }
        if self.session_path.is_file():
            try:
                loaded = json.loads(self.session_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    sess.update(loaded)
            except Exception:
                pass
        if hmac_secret:
            sess["quote_hmac_secret"] = hmac_secret
        if not sess.get("quote_hmac_secret"):
            sess["quote_hmac_secret"] = secrets.token_hex(32)
        atomic_write_json_0600(self.session_path, sess)
        return sess

    def _ensure_spend_ledger_exists(self) -> None:
        if not self.spend_ledger_path.is_file():
            atomic_write_json_0600(
                self.spend_ledger_path,
                {
                    "cap_id": self.cap_id,
                    "daily_spend_micros": {},
                    "committed_quotes": {},
                    "staged_quotes": {},
                    "idem_records": {},
                    "updated_at": now_utc_iso(self._clock()),
                },
            )

    def _load_spend_ledger_locked(self) -> dict[str, Any]:
        if self.spend_ledger_path.is_file():
            try:
                data = json.loads(self.spend_ledger_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    data.setdefault("daily_spend_micros", {})
                    data.setdefault("committed_quotes", {})
                    data.setdefault("staged_quotes", {})
                    data.setdefault("idem_records", {})
                    return data
            except Exception:
                pass
        return {
            "cap_id": self.cap_id,
            "daily_spend_micros": {},
            "committed_quotes": {},
            "staged_quotes": {},
            "idem_records": {},
        }

    def _save_spend_ledger_locked(self, ledger: dict[str, Any]) -> None:
        ledger["cap_id"] = self.cap_id
        ledger["updated_at"] = now_utc_iso(self._clock())
        atomic_write_json_0600(self.spend_ledger_path, ledger)

    def _hmac_key(self) -> bytes:
        sec = str(self.session_data.get("quote_hmac_secret") or "")
        if not sec:
            sec = secrets.token_hex(32)
            self.session_data["quote_hmac_secret"] = sec
            atomic_write_json_0600(self.session_path, self.session_data)
        return sec.encode("utf-8")

    @property
    def allow_live_mutations(self) -> bool:
        if self.public_safe_only:
            return False
        if self._allow_mutations_override is not None:
            return bool(self._allow_mutations_override)
        guard = self.manifest.quintet_contract.guardrails or {}
        if guard.get("dry_run_only") is True:
            return False
        return bool(guard.get("allow_live_mutations", True))

    @property
    def direct_non_monetary_writes(self) -> bool:
        if self.public_safe_only:
            return False
        guard = self.manifest.quintet_contract.guardrails or {}
        return bool(guard.get("direct_non_monetary_writes", True))

    def _guardrail_limits(self) -> tuple[int, int, int | None]:
        guard = self.manifest.quintet_contract.guardrails or {}
        raw_per_call = guard.get("per_call_limit_micros")
        if raw_per_call is None:
            raw_per_call = guard.get("max_per_call_micros")
        per_call = int(raw_per_call) if raw_per_call is not None else DEFAULT_PER_CALL_LIMIT_MICROS
        raw_daily = guard.get("daily_limit_micros")
        if raw_daily is None:
            raw_daily = guard.get("max_daily_micros")
        daily = int(raw_daily) if raw_daily is not None else DEFAULT_DAILY_LIMIT_MICROS
        raw_esc = guard.get("human_approval_over_micros")
        if raw_esc is not None and not isinstance(raw_esc, bool):
            esc_over: int | None = int(raw_esc)
        elif "human_approval_over_micros" in guard and raw_esc is None:
            esc_over = None
        else:
            esc_over = DEFAULT_HUMAN_APPROVAL_OVER_MICROS
        return per_call, daily, esc_over

    def _scrub(self, payload: Any, *, allow_keys: Collection[str] = ()) -> Any:
        extra = collect_session_secrets(self.session_data)
        return scrub_outbound(
            payload,
            extra_secrets=extra,
            preserve_resource_ids=True,
            scrub_pii=bool(self.public_safe_only),
            allow_keys=allow_keys,
        )

    def _flip_away(self, reason: str) -> None:
        with self._lock:
            self.presence_state = "away"
            self.presence_note = reason[:160]
            self.quarantine_reason = reason
        if self.on_presence_change is not None:
            try:
                self.on_presence_change("away", reason)
            except Exception:
                pass

    def _record_drift_diff(
        self,
        *,
        target: str,
        missing_keys: Sequence[str],
        payload: Any,
        expected_signature: str = "",
        observed_signature: str = "",
    ) -> dict[str, Any]:
        obs_keys = sorted(str(k) for k in payload.keys()) if isinstance(payload, Mapping) else []
        obs_sig = observed_signature or compute_structural_signature(payload)
        exp_sig = (
            expected_signature
            or self.resource_signatures.get(target)
            or self.manifest.quintet_contract.reconciliation.drift_signature
            or ""
        )
        diff = {
            "target": target,
            "missing_keys": list(missing_keys),
            "observed_keys": obs_keys,
            "expected_signature": exp_sig,
            "observed_signature": obs_sig,
            "suggested_action": "crystallize_or_reprobe",
            "recorded_at": now_utc_iso(self._clock()),
        }
        with self._lock:
            self.last_drift_diff = diff
        return dict(diff)

    def clear_quarantine(self) -> None:
        with self._lock:
            self.presence_state = "in"
            self.presence_note = "in"
            self.quarantine_reason = ""
            self.last_drift_diff = {}
        if self.on_presence_change is not None:
            try:
                self.on_presence_change("in", "quarantine cleared")
            except Exception:
                pass

    def attempt_l1_heal(self, *, session_updates: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """L1 deterministic drift self-healing via optional session/auth refresh + live readback probe.

        Only clears quarantine if the live probe on ``unknown_readback_uri`` succeeds with
        zero missing required keys; otherwise keeps ``presence_state='away'`` and returns
        ``{"healed": False, "drift_diff": self.last_drift_diff, ...}``.
        """
        if session_updates:
            self.update_session(session_updates)

        probe_uri = self.manifest.quintet_contract.reconciliation.unknown_readback_uri
        if not probe_uri and self.manifest.quintet_contract.resources:
            probe_uri = self.manifest.quintet_contract.resources[0].uri

        refresh_attempted = False
        refresh_ok = False
        if self.silent_auth_refresh is not None:
            refresh_attempted = True
            refresh_ok = self._attempt_silent_refresh("l1_drift_heal", probe_uri or self.cap_id)

        if not probe_uri:
            if self.presence_state != "away":
                self._flip_away("L1 heal failed: no unknown_readback_uri declared")
            with self._lock:
                if not self.last_drift_diff:
                    self.last_drift_diff = {
                        "target": self.cap_id,
                        "missing_keys": [],
                        "observed_keys": [],
                        "expected_signature": self.manifest.quintet_contract.reconciliation.drift_signature or "",
                        "observed_signature": "",
                        "suggested_action": "crystallize_or_reprobe",
                    }
                diff_snap = dict(self.last_drift_diff)
            return self._scrub(
                {
                    "ok": False,
                    "outcome": "fail",
                    "status": "DRIFT_QUARANTINED",
                    "healed": False,
                    "cap_id": self.cap_id,
                    "presence_state": self.presence_state,
                    "refresh_attempted": refresh_attempted,
                    "refresh_ok": refresh_ok,
                    "reason": "no_readback_uri_declared",
                    "drift_diff": diff_snap,
                    "paid_micros": 0,
                    "spend_micros": 0,
                    "did": "L1 self-heal failed: no unknown_readback_uri declared; remaining away",
                }
            )

        try:
            probe_res = self.read_resource(probe_uri, allow_during_quarantine=True)
        except Exception as exc:
            probe_res = {
                "ok": False,
                "outcome": "fail",
                "status": "UPSTREAM_ERROR",
                "error": f"{type(exc).__name__}: {exc}",
            }

        if (
            isinstance(probe_res, Mapping)
            and probe_res.get("ok") is True
            and probe_res.get("status") == "OK"
            and not probe_res.get("missing_keys")
        ):
            with self._lock:
                prev_diff = dict(self.last_drift_diff)
            self.clear_quarantine()
            return self._scrub(
                {
                    "ok": True,
                    "outcome": "ok",
                    "status": "HEALED",
                    "healed": True,
                    "cap_id": self.cap_id,
                    "readback_uri": probe_uri,
                    "presence_state": self.presence_state,
                    "structural_signature": str(probe_res.get("structural_signature") or ""),
                    "refresh_attempted": refresh_attempted,
                    "refresh_ok": refresh_ok,
                    "previous_drift_diff": prev_diff,
                    "drift_diff": {},
                    "paid_micros": 0,
                    "spend_micros": 0,
                    "did": f"L1 self-heal succeeded on {probe_uri}; quarantine cleared",
                }
            )

        probe_status = str(probe_res.get("status") or "DRIFT_QUARANTINED") if isinstance(probe_res, Mapping) else "DRIFT_QUARANTINED"
        probe_err = (
            str(probe_res.get("error") or probe_res.get("quarantine_reason") or probe_res.get("message") or probe_status)
            if isinstance(probe_res, Mapping)
            else "probe_failed"
        )
        if self.presence_state != "away":
            self._flip_away(f"L1 heal probe failed on {probe_uri}: {probe_err}")
        with self._lock:
            if not self.last_drift_diff:
                self.last_drift_diff = {
                    "target": probe_uri,
                    "missing_keys": list(probe_res.get("missing_keys") or []) if isinstance(probe_res, Mapping) else [],
                    "observed_keys": [],
                    "expected_signature": self.resource_signatures.get(probe_uri)
                    or self.manifest.quintet_contract.reconciliation.drift_signature
                    or "",
                    "observed_signature": str(probe_res.get("structural_signature") or "") if isinstance(probe_res, Mapping) else "",
                    "suggested_action": "crystallize_or_reprobe",
                }
            diff_snap = dict(self.last_drift_diff)

        return self._scrub(
            {
                "ok": False,
                "outcome": "fail",
                "status": probe_status,
                "healed": False,
                "cap_id": self.cap_id,
                "readback_uri": probe_uri,
                "presence_state": self.presence_state,
                "refresh_attempted": refresh_attempted,
                "refresh_ok": refresh_ok,
                "probe_error": probe_err,
                "drift_diff": diff_snap,
                "paid_micros": 0,
                "spend_micros": 0,
                "did": f"L1 self-heal failed on {probe_uri} ({probe_status}); remaining away",
            }
        )

    def update_session(self, updates: Mapping[str, Any]) -> None:
        with self._lock:
            for k, v in updates.items():
                ks = str(k)
                if ks == "cap_id":
                    continue
                if ks in ("cookies", "headers", "tokens", "local_storage", "session_storage") and isinstance(v, Mapping):
                    sec = self.session_data.setdefault(ks, {})
                    if isinstance(sec, dict):
                        sec.update(v)
                    else:
                        self.session_data[ks] = dict(v)
                elif ks == "quote_hmac_secret":
                    if isinstance(v, str) and v:
                        self.session_data[ks] = v
                else:
                    self.session_data[ks] = dict(v) if isinstance(v, Mapping) else (list(v) if isinstance(v, list) else v)
            self.session_data["updated_at"] = now_utc_iso(self._clock())
            atomic_write_json_0600(self.session_path, self.session_data)

    # -------------------- C4: Auth Expiry, Silent Refresh & Human Gate --------------------

    def _detect_auth_expiry(self, raw_resp: Any) -> tuple[bool, str]:
        ar = self.manifest.quintet_contract.auth_recovery
        if isinstance(raw_resp, Mapping):
            body_check = raw_resp.get("body") if isinstance(raw_resp.get("body"), Mapping) else raw_resp
            if isinstance(body_check, Mapping) and body_check.get("status") == "PUBLIC_SSRF_LFI_BLOCKED":
                return False, ""
            http_st = raw_resp.get("http_status")
            if isinstance(http_st, int) and http_st in ar.expired_http_codes:
                return True, f"http_{http_st}"
            if raw_resp.get("auth_expired") is True:
                return True, "driver_auth_expired"
            body = raw_resp.get("body") if "body" in raw_resp and isinstance(raw_resp.get("body"), Mapping) else raw_resp
            for pred in ar.expired_json_predicates:
                if _eval_single_predicate(body, pred):
                    return True, f"predicate:{pred}"
            raw_text = str(raw_resp.get("raw_text") or "").lstrip().lower()
            if raw_text.startswith(("<!doctype html", "<html")) and any(
                kw in raw_text for kw in ("login", "sign in", "signin", "登录", "password", "sso")
            ):
                return True, "html_login_redirect"
        return False, ""

    _CHALLENGE_ERROR_CODES = frozenset(
        {
            "captcha_required",
            "captcha_challenge",
            "turnstile_required",
            "cf_challenge",
            "2fa_required",
            "mfa_required",
            "totp_required",
            "otp_required",
            "human_verification_required",
            "human_gate_required",
            "challenge_required",
        }
    )
    _CHALLENGE_TYPE_VALUES = frozenset(
        {
            "captcha",
            "recaptcha",
            "hcaptcha",
            "turnstile",
            "2fa",
            "mfa",
            "totp",
            "cf_challenge",
            "human_verification",
        }
    )
    _STRONG_CHALLENGE_MARKERS = (
        "cf-challenge",
        "__cf_chl_",
        "challenges.cloudflare.com",
        "challenge-platform",
        "cf-turnstile",
        "g-recaptcha",
        "h-captcha",
        "hcaptcha",
        "turnstile",
        "totp_required",
        "captcha_required",
        "2fa_required",
        "mfa_required",
        "verify you are human",
        "just a moment...",
        "checking your browser before accessing",
    )

    def _detect_human_gate(self, raw_resp: Any) -> tuple[bool, str, str]:
        if isinstance(raw_resp, Mapping):
            body = raw_resp.get("body") if "body" in raw_resp and isinstance(raw_resp.get("body"), Mapping) else raw_resp

            # (a) Explicit human_gate_required flag or HUMAN_GATE_REQUIRED status
            for container in (raw_resp, body):
                if isinstance(container, Mapping) and (
                    container.get("human_gate_required") is True or container.get("status") == "HUMAN_GATE_REQUIRED"
                ):
                    reason = str(container.get("reason") or raw_resp.get("reason") or "human_verification_required")
                    msg = str(container.get("message") or raw_resp.get("message") or f"Human verification required ({reason})")
                    return True, reason, msg

            # (b) Declared auth_recovery.human_gate_predicates
            ar = self.manifest.quintet_contract.auth_recovery
            for pred in ar.human_gate_predicates:
                if _eval_single_predicate(body, pred) or (body is not raw_resp and _eval_single_predicate(raw_resp, pred)):
                    return True, "human_gate_predicate", f"Human presence gate triggered: {pred}"

            # (c) Real challenge indicators (avoid false-positives on casual words in 200 payloads)
            http_status = raw_resp.get("http_status")
            is_err_status = isinstance(http_status, int) and http_status >= 400
            is_explicit_err_ctx = (raw_resp.get("ok") is False) or is_err_status

            for container in (raw_resp, body):
                if not isinstance(container, Mapping):
                    continue
                for code_key in ("error_code", "code", "gate_reason", "error"):
                    val = container.get(code_key)
                    if isinstance(val, str):
                        norm_v = val.strip().lower().replace("-", "_")
                        if norm_v in self._CHALLENGE_ERROR_CODES:
                            return (
                                True,
                                "captcha_or_2fa",
                                "Target requested CAPTCHA/2FA human verification; automated bypass is forbidden.",
                            )
                        if is_explicit_err_ctx and len(norm_v) <= 80 and any(
                            tok in norm_v
                            for tok in (
                                "captcha_required",
                                "totp_required",
                                "2fa_required",
                                "mfa_required",
                                "cf_challenge",
                                "turnstile",
                            )
                        ):
                            return (
                                True,
                                "captcha_or_2fa",
                                "Target requested CAPTCHA/2FA human verification; automated bypass is forbidden.",
                            )
                for chal_key in ("challenge_type", "challenge"):
                    val = container.get(chal_key)
                    if isinstance(val, str):
                        norm_v = val.strip().lower().replace("-", "_")
                        if norm_v in self._CHALLENGE_TYPE_VALUES or norm_v in self._CHALLENGE_ERROR_CODES:
                            return (
                                True,
                                "captcha_or_2fa",
                                "Target requested CAPTCHA/2FA human verification; automated bypass is forbidden.",
                            )

            if isinstance(http_status, int) and http_status in (403, 429, 503):
                text_blob = json.dumps(raw_resp, ensure_ascii=False, default=str).lower()
                if any(marker in text_blob for marker in self._STRONG_CHALLENGE_MARKERS):
                    return (
                        True,
                        "captcha_or_2fa",
                        "Target requested CAPTCHA/2FA/anti-bot challenge; automated bypass is forbidden.",
                    )
                for container in (raw_resp, body):
                    if not isinstance(container, Mapping):
                        continue
                    for msg_key in ("error", "message", "detail", "reason"):
                        msg_val = container.get(msg_key)
                        if isinstance(msg_val, str) and len(msg_val) <= 240:
                            low_msg = msg_val.lower()
                            if any(tok in low_msg for tok in ("captcha", "turnstile", "2fa", "totp", "human verification")):
                                return (
                                    True,
                                    "captcha_or_2fa",
                                    "Target requested CAPTCHA/2FA human verification; automated bypass is forbidden.",
                                )
        return False, "", ""

    def _human_gate_envelope(
        self,
        *,
        tool_or_uri: str,
        reason: str,
        message: str,
        mark_away: bool = False,
        extra: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if mark_away:
            self._flip_away(f"{reason}: {message}")
        elicitation = {
            "method": "elicitation/create",
            "params": {
                "message": message,
                "requestedSchema": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["approve_or_retry", "completed_in_browser", "cancel"],
                        },
                        "notes": {"type": "string"},
                    },
                    "required": ["action"],
                },
            },
        }
        out: dict[str, Any] = {
            "ok": True,
            "outcome": "ok",
            "status": "HUMAN_GATE_REQUIRED",
            "reason": reason,
            "message": message,
            "human_gate": self.manifest.quintet_contract.auth_recovery.human_gate,
            "cap_id": self.cap_id,
            "target": tool_or_uri,
            "presence_state": self.presence_state,
            "paid_micros": 0,
            "spend_micros": 0,
            "elicitation": elicitation,
            "did": f"human gate required ({reason}); $0 charged",
            "pitfall_note": f"HUMAN_GATE_REQUIRED ({reason}): {message}"[:240],
        }
        if extra:
            out.update(dict(extra))
        return self._scrub(out)

    def _attempt_silent_refresh(self, trigger_reason: str, target_name: str) -> bool:
        if self.silent_auth_refresh is None:
            return False
        ctx = {
            "cap_id": self.cap_id,
            "target": target_name,
            "trigger_reason": trigger_reason,
            "auth_recovery": self.manifest.quintet_contract.auth_recovery.to_dict(),
            "session": dict(self.session_data),
        }
        try:
            sig = inspect.signature(self.silent_auth_refresh)
            pos_params = [
                p
                for p in sig.parameters.values()
                if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
            ]
            has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
            if len(pos_params) >= 3 or (has_varargs and not pos_params):
                refreshed = self.silent_auth_refresh(self, trigger_reason, target_name)
            elif len(pos_params) == 2:
                first_name = pos_params[0].name.lower()
                if first_name in ("shell", "sh", "runtime", "runtime_shell"):
                    refreshed = self.silent_auth_refresh(self, ctx)
                else:
                    refreshed = self.silent_auth_refresh(self.manifest, ctx)
            elif len(pos_params) == 1:
                first_name = pos_params[0].name.lower()
                if first_name in ("shell", "sh", "runtime", "runtime_shell"):
                    refreshed = self.silent_auth_refresh(self)
                else:
                    refreshed = self.silent_auth_refresh(ctx)
            else:
                refreshed = self.silent_auth_refresh()
        except Exception:
            return False
        if isinstance(refreshed, Mapping):
            self.update_session(refreshed)
            return True
        return bool(refreshed)

    def _invoke_with_auth_recovery(
        self,
        fn: Callable[..., Any],
        *args: Any,
        target_name: str,
    ) -> tuple[Any, dict[str, Any] | None]:
        """Run driver call; on auth expiry trigger silent_auth_refresh + single retry or return HUMAN_GATE_REQUIRED."""
        raw = fn(*args)
        gated, gate_reason, gate_msg = self._detect_human_gate(raw)
        if gated:
            return None, self._human_gate_envelope(
                tool_or_uri=target_name,
                reason=gate_reason,
                message=gate_msg,
                mark_away=False,
            )
        expired, reason = self._detect_auth_expiry(raw)
        if expired:
            refreshed = self._attempt_silent_refresh(reason, target_name)
            if refreshed:
                for arg in args:
                    if isinstance(arg, dict) and "session" in arg:
                        arg["session"] = dict(self.session_data)
                raw = fn(*args)
                gated, gate_reason, gate_msg = self._detect_human_gate(raw)
                if gated:
                    return None, self._human_gate_envelope(
                        tool_or_uri=target_name,
                        reason=gate_reason,
                        message=gate_msg,
                        mark_away=False,
                    )
                expired, reason = self._detect_auth_expiry(raw)
            if expired:
                return None, self._human_gate_envelope(
                    tool_or_uri=target_name,
                    reason="auth_expired",
                    message=f"Session expired ({reason}); silent auth refresh could not recover valid session.",
                    mark_away=True,
                    extra={"refresh_attempted": True, "auth_reason": reason},
                )
        return raw, None

    @staticmethod
    def _unwrap_driver_payload(raw_resp: Any) -> tuple[str, int | None, Any, str]:
        """Normalize raw driver response into `(outcome, http_status, payload, error_msg)`."""
        if not isinstance(raw_resp, Mapping):
            return "ok", 200, raw_resp, ""
        outcome = str(raw_resp.get("outcome") or "").strip().lower()
        http_status = raw_resp.get("http_status") if isinstance(raw_resp.get("http_status"), int) else None
        if outcome == "unknown" or raw_resp.get("timeout") is True:
            return "unknown", http_status, raw_resp.get("body", raw_resp), str(raw_resp.get("error") or "timeout")
        if outcome == "fail" or raw_resp.get("ok") is False or (http_status is not None and http_status >= 400):
            payload = raw_resp["body"] if "body" in raw_resp else raw_resp
            err = str(raw_resp.get("error") or (f"HTTP {http_status}" if http_status else "driver_failed"))
            return "fail", http_status, payload, err
        payload = raw_resp["body"] if "body" in raw_resp else raw_resp
        return "ok", http_status, payload, ""

    # -------------------- C1: Entity / SKU Disambiguation --------------------

    def _get_entity_catalog(self, tool: ToolSpec, args: Mapping[str, Any]) -> list[Mapping[str, Any]]:
        if self.entity_catalog_provider is not None:
            items = self.entity_catalog_provider(tool.name, dict(args))
            return [x for x in items if isinstance(x, Mapping)]

        disambig_cfg = self.manifest.quintet_contract.disambiguators.get(tool.name) or self.manifest.quintet_contract.disambiguators.get("default")
        if isinstance(disambig_cfg, Mapping) and isinstance(disambig_cfg.get("candidates"), list):
            return [x for x in disambig_cfg["candidates"] if isinstance(x, Mapping)]

        if isinstance(tool.extra.get("candidates"), list):
            return [x for x in tool.extra["candidates"] if isinstance(x, Mapping)]

        if isinstance(disambig_cfg, Mapping) and disambig_cfg.get("resource_uri"):
            res_uri = str(disambig_cfg["resource_uri"])
            res_out = self.read_resource(res_uri)
            data = res_out.get("data")
            if isinstance(data, list):
                return [x for x in data if isinstance(x, Mapping)]
            if isinstance(data, Mapping):
                for list_k in ("items", "skus", "candidates", "records", "devices", "hosts", "list"):
                    if isinstance(data.get(list_k), list):
                        return [x for x in data[list_k] if isinstance(x, Mapping)]
        return []

    def disambiguate_args(self, tool: ToolSpec, args: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
        """Resolve fuzzy entity/SKU query fields against catalog; return PARAM_UNRESOLVED at $0 on 0 or >1 matches."""
        fields = list(tool.disambiguate_on)
        if not fields:
            return args, None

        catalog = self._get_entity_catalog(tool, args)
        if not catalog:
            return args, None

        disambig_cfg = self.manifest.quintet_contract.disambiguators.get(tool.name) or self.manifest.quintet_contract.disambiguators.get("default") or {}
        tool_props = (tool.input_schema.get("properties") or {}) if isinstance(tool.input_schema, Mapping) else {}
        id_field = str(disambig_cfg.get("id_field") or "").strip()
        if not id_field:
            first_q = str(fields[0] or "").strip()
            for suffix in ("_name", "_query", "_keyword", "_label", "_title"):
                if first_q.endswith(suffix):
                    cand = first_q[: -len(suffix)] + "_id"
                    if cand in tool_props:
                        id_field = cand
                        break
            if not id_field:
                for cand in ("sku_id", "device_id", "node_id", "item_id", "instance_id", "id"):
                    if cand in tool_props and cand != first_q:
                        id_field = cand
                        break
            if not id_field:
                id_field = first_q or "sku_id"
        search_fields = list(disambig_cfg.get("search_fields") or [id_field, "sku_id", "id", "name", "title", "model", "region", "alias"])

        query_val = ""
        used_field = ""
        for fk in [*fields, "query", "sku_query", "keyword", id_field]:
            raw_v = args.get(fk)
            if raw_v is not None and str(raw_v).strip():
                query_val = str(raw_v).strip()
                used_field = fk
                break

        if not query_val:
            if len(catalog) == 1:
                resolved = dict(catalog[0])
                out_args = dict(args)
                exact_id = resolved.get(id_field) or resolved.get("sku_id") or resolved.get("id")
                if exact_id is not None:
                    out_args[id_field] = exact_id
                return out_args, None
            return args, self._param_unresolved_envelope(
                tool.name,
                reason="missing_entity_param",
                candidates=list(catalog[:10]),
                match_count=len(catalog),
                hint=f"Provide {fields[0]!r} or exact {id_field!r} from candidates.",
            )

        # Exact ID match first
        exact_matches = [
            item
            for item in catalog
            if str(item.get(id_field) or item.get("sku_id") or item.get("id") or "").strip().lower() == query_val.lower()
        ]
        if len(exact_matches) == 1:
            resolved = dict(exact_matches[0])
            out_args = dict(args)
            exact_id = resolved.get(id_field) or resolved.get("sku_id") or resolved.get("id")
            if exact_id is not None:
                out_args[id_field] = exact_id
                if used_field and used_field != id_field and used_field in ("sku_query", "keyword", "query"):
                    out_args.pop(used_field, None)
            if resolved.get("unit_price_micros") is not None and "_resolved_cost_micros" not in out_args:
                out_args["_resolved_cost_micros"] = int(resolved["unit_price_micros"])
            return out_args, None

        tokens = [t.lower() for t in re.split(r"[\s/_,-]+", query_val) if t]
        fuzzy_matches: list[Mapping[str, Any]] = []
        for item in catalog:
            haystack = " ".join(str(item.get(sf) or "") for sf in search_fields).lower()
            if all(tok in haystack for tok in tokens):
                fuzzy_matches.append(item)

        if len(fuzzy_matches) == 1:
            resolved = dict(fuzzy_matches[0])
            out_args = dict(args)
            exact_id = resolved.get(id_field) or resolved.get("sku_id") or resolved.get("id")
            if exact_id is not None:
                out_args[id_field] = exact_id
                if used_field and used_field != id_field and used_field in ("sku_query", "keyword", "query"):
                    out_args.pop(used_field, None)
            if resolved.get("unit_price_micros") is not None and "_resolved_cost_micros" not in out_args:
                out_args["_resolved_cost_micros"] = int(resolved["unit_price_micros"])
            return out_args, None

        if len(fuzzy_matches) == 0:
            return args, self._param_unresolved_envelope(
                tool.name,
                reason="no_match",
                candidates=list(catalog[:10]),
                match_count=0,
                hint=f"No entity matched {query_val!r}; select an exact {id_field!r} from candidates.",
            )

        return args, self._param_unresolved_envelope(
            tool.name,
            reason="ambiguous",
            candidates=list(fuzzy_matches[:20]),
            match_count=len(fuzzy_matches),
            hint=f"Multiple ({len(fuzzy_matches)}) entities matched {query_val!r}; re-call with exact {id_field!r}.",
        )

    def _param_unresolved_envelope(
        self,
        tool_name: str,
        *,
        reason: str,
        candidates: list[Mapping[str, Any]],
        match_count: int,
        hint: str,
    ) -> dict[str, Any]:
        return self._scrub(
            {
                "ok": True,
                "outcome": "ok",
                "status": "PARAM_UNRESOLVED",
                "reason": reason,
                "cap_id": self.cap_id,
                "tool_name": tool_name,
                "match_count": match_count,
                "candidates": [dict(c) for c in candidates],
                "hint": hint,
                "paid_micros": 0,
                "spend_micros": 0,
                "presence_state": self.presence_state,
                "did": f"entity disambiguation {reason} ({match_count} matches; $0 charged)",
                "pitfall_note": f"PARAM_UNRESOLVED ({reason}): {hint}"[:240],
            }
        )

    # -------------------- C2: Live Read-Only Resources --------------------

    def read_resource(self, uri: str, *, allow_during_quarantine: bool = False) -> dict[str, Any]:
        """Read a declared live resource URI, scrub PII/secrets, and track structural key signatures."""
        res_spec = self._resources_by_uri.get(uri)
        if res_spec is None:
            raise CapIRError(f"Unknown resource URI: {uri!r}")
        if self.presence_state == "away" and not allow_during_quarantine:
            return self._scrub(
                {
                    "ok": False,
                    "outcome": "fail",
                    "status": "DRIFT_QUARANTINED" if self.quarantine_reason else "AWAY",
                    "uri": uri,
                    "cap_id": self.cap_id,
                    "presence_state": "away",
                    "quarantine_reason": self.quarantine_reason or self.presence_note,
                    **({"drift_diff": dict(self.last_drift_diff)} if self.last_drift_diff else {}),
                    "paid_micros": 0,
                    "spend_micros": 0,
                    "did": f"resource read blocked while away ({self.quarantine_reason})",
                }
            )

        ctx = {
            "cap_id": self.cap_id,
            "uri": uri,
            "resource_spec": res_spec.to_dict(),
            "public_safe_only": self.public_safe_only,
            "session": dict(self.session_data),
        }
        raw, gate_env = self._invoke_with_auth_recovery(self._read_res_fn, uri, ctx, target_name=uri)
        if gate_env is not None:
            return gate_env

        outcome, http_status, payload, err_msg = self._unwrap_driver_payload(raw)
        if outcome != "ok":
            return self._scrub(
                {
                    "ok": False,
                    "outcome": outcome,
                    "status": "TIMEOUT_UNKNOWN" if outcome == "unknown" else "UPSTREAM_ERROR",
                    "uri": uri,
                    "cap_id": self.cap_id,
                    "http_status": http_status,
                    "error": err_msg,
                    "data": payload,
                    "paid_micros": 0,
                    "spend_micros": 0,
                    "presence_state": self.presence_state,
                }
            )

        req_keys = list(res_spec.required_keys)
        if uri == self.manifest.quintet_contract.reconciliation.unknown_readback_uri:
            for rk in self.manifest.quintet_contract.reconciliation.required_keys:
                if rk not in req_keys:
                    req_keys.append(rk)

        missing = check_required_keys(payload, req_keys)
        if not missing and isinstance(payload, Mapping):
            cur_keys = {str(k) for k in payload.keys()}
            if uri in self.resource_baseline_keys and res_spec.extra.get("strict_baseline_drift"):
                missing = sorted(self.resource_baseline_keys[uri] - cur_keys)
            elif uri not in self.resource_baseline_keys:
                self.resource_baseline_keys[uri] = cur_keys

        sig = compute_structural_signature(payload)
        if missing:
            reason = f"missing required keys on resource {uri}: {missing}"
            drift_diff = self._record_drift_diff(
                target=uri,
                missing_keys=missing,
                payload=payload,
                expected_signature=self.resource_signatures.get(uri)
                or self.manifest.quintet_contract.reconciliation.drift_signature
                or "",
                observed_signature=sig,
            )
            self._flip_away(reason)
            return self._scrub(
                {
                    "ok": False,
                    "outcome": "fail",
                    "status": "DRIFT_QUARANTINED",
                    "uri": uri,
                    "cap_id": self.cap_id,
                    "missing_keys": missing,
                    "structural_signature": sig,
                    "drift_diff": drift_diff,
                    "presence_state": "away",
                    "paid_micros": 0,
                    "spend_micros": 0,
                    "data": payload,
                    "did": f"drift quarantined resource {uri} (missing {missing}; $0 charged)",
                    "pitfall_note": reason[:240],
                }
            )

        with self._lock:
            self.resource_signatures[uri] = sig

        scrubbed_data = self._scrub(payload)
        return {
            "ok": True,
            "outcome": "ok",
            "status": "OK",
            "uri": uri,
            "mime_type": res_spec.mime_type,
            "cap_id": self.cap_id,
            "structural_signature": sig,
            "presence_state": self.presence_state,
            "paid_micros": 0,
            "spend_micros": 0,
            "data": scrubbed_data,
        }

    # -------------------- C3: Two-Phase Stage -> Commit HMAC Interlock --------------------

    def _compute_canonical_args_sha256(self, tool_name: str, domain_args: Mapping[str, Any]) -> str:
        clean = {
            str(k): v
            for k, v in domain_args.items()
            if k not in _CONTROL_PARAM_KEYS and str(k) not in _INTERNAL_ARG_KEYS
        }
        payload = {"tool_name": tool_name, "args": clean}
        return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()

    def _mint_quote_token(
        self,
        *,
        tool: ToolSpec,
        domain_args: Mapping[str, Any],
        confirm_cost_micros: int,
    ) -> tuple[str, dict[str, Any]]:
        now_s = int(self._clock())
        ttl_sec = max(1, int(tool.quote_ttl_sec or DEFAULT_QUOTE_TTL_SEC))
        expires_at = now_s + ttl_sec
        qid = f"qt_{secrets.token_hex(8)}"
        args_sha = self._compute_canonical_args_sha256(tool.name, domain_args)
        claims = {
            "v": 1,
            "qid": qid,
            "cap_id": self.cap_id,
            "tool_name": tool.name,
            "canonical_args_sha256": args_sha,
            "confirm_cost_micros": int(confirm_cost_micros),
            "currency": tool.currency or "USD",
            "iat": now_s,
            "expires_at": expires_at,
        }
        b64_claims = base64.urlsafe_b64encode(canonical_json(claims).encode("utf-8")).decode("ascii").rstrip("=")
        sig = hmac.new(self._hmac_key(), b64_claims.encode("ascii"), hashlib.sha256).hexdigest()
        quote_id = f"q1.{b64_claims}.{sig}"
        return quote_id, claims

    def _verify_quote_token(self, quote_id: str) -> tuple[dict[str, Any] | None, str]:
        tok = str(quote_id or "").strip()
        if not tok:
            return None, "missing_quote_id"
        parts = tok.split(".")
        if len(parts) != 3 or parts[0] != "q1" or not parts[1] or not parts[2]:
            return None, "invalid_quote_format"
        b64_claims, provided_sig = parts[1], parts[2]
        expected_sig = hmac.new(self._hmac_key(), b64_claims.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(provided_sig, expected_sig):
            return None, "invalid_quote_hmac"
        pad = "=" * ((4 - len(b64_claims) % 4) % 4)
        try:
            claims = json.loads(base64.urlsafe_b64decode(b64_claims + pad).decode("utf-8"))
        except Exception:
            return None, "invalid_quote_payload"
        if not isinstance(claims, dict):
            return None, "invalid_quote_payload"
        if claims.get("cap_id") != self.cap_id:
            return None, "quote_cap_mismatch"
        if int(self._clock()) > int(claims.get("expires_at") or 0):
            return None, "quote_expired"
        return claims, ""

    def _interlock_refused(self, tool_name: str, reason: str, message: str, **extra: Any) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": True,
            "outcome": "ok",
            "committed": False,
            "status": "INTERLOCK_REFUSED",
            "reason": reason,
            "message": message,
            "cap_id": self.cap_id,
            "tool_name": tool_name,
            "presence_state": self.presence_state,
            "paid_micros": 0,
            "spend_micros": 0,
            "did": f"two-phase interlock refused {tool_name} ({reason}; $0 charged)",
            "pitfall_note": f"INTERLOCK_REFUSED ({reason}): {message}"[:240],
        }
        payload.update(extra)
        return self._scrub(payload)

    def _stage_tool(self, tool: ToolSpec, resolved_args: dict[str, Any]) -> dict[str, Any]:
        clean_domain_args = {
            k: v for k, v in resolved_args.items() if k not in _CONTROL_PARAM_KEYS and k not in _INTERNAL_ARG_KEYS
        }
        cost_micros = int(resolved_args.get("_resolved_cost_micros", tool.confirm_cost_micros or 0))
        if hasattr(self._driver_obj, "stage_tool"):
            raw, gate_env = self._invoke_with_auth_recovery(
                self._driver_obj.stage_tool,
                tool.name,
                clean_domain_args,
                {"cap_id": self.cap_id, "public_safe_only": self.public_safe_only, "session": dict(self.session_data)},
                target_name=f"{tool.name}:stage",
            )
            if gate_env is not None:
                return gate_env
            if isinstance(raw, Mapping) and raw.get("confirm_cost_micros") is not None:
                cost_micros = max(0, int(raw["confirm_cost_micros"]))

        quote_id, claims = self._mint_quote_token(
            tool=tool,
            domain_args=clean_domain_args,
            confirm_cost_micros=cost_micros,
        )
        with self._lock:
            self._staged_quotes_mem[claims["qid"]] = dict(clean_domain_args)
            ledger = self._load_spend_ledger_locked()
            ledger["staged_quotes"][claims["qid"]] = {
                "tool_name": tool.name,
                "canonical_args_sha256": claims["canonical_args_sha256"],
                "confirm_cost_micros": cost_micros,
                "args": clean_domain_args,
                "expires_at": claims["expires_at"],
            }
            if len(ledger["staged_quotes"]) > 200:
                oldest = list(ledger["staged_quotes"].keys())[:-200]
                for ok_key in oldest:
                    ledger["staged_quotes"].pop(ok_key, None)
            self._save_spend_ledger_locked(ledger)

        usd_str = f"${cost_micros / 1_000_000:.6f}".rstrip("0").rstrip(".") or "$0"
        confirm_str = f"{usd_str} ({cost_micros} micros)"
        return self._scrub(
            {
                "ok": True,
                "outcome": "ok",
                "status": "STAGED_APPROVAL_REQUIRED",
                "cap_id": self.cap_id,
                "tool_name": tool.name,
                "quote_id": quote_id,
                "qid": claims["qid"],
                "canonical_args_sha256": claims["canonical_args_sha256"],
                "confirm_cost_micros": cost_micros,
                "confirm_cost": confirm_str,
                "ttl_sec": int(tool.quote_ttl_sec or DEFAULT_QUOTE_TTL_SEC),
                "expires_at": claims["expires_at"],
                "expires_at_iso": now_utc_iso(claims["expires_at"]),
                "allow_live_mutations": self.allow_live_mutations,
                "summary": {
                    "tool_name": tool.name,
                    "args": clean_domain_args,
                    "confirm_cost_micros": cost_micros,
                    "side_effect_level": tool.side_effect_level,
                },
                "next_step": {
                    "mode": "commit",
                    "quote_id": quote_id,
                    "confirm_cost_micros": cost_micros,
                },
                "presence_state": self.presence_state,
                "paid_micros": 0,
                "spend_micros": 0,
                "did": f"staged {tool.name} ({confirm_str}; $0 charged)",
            }
        )

    def _commit_tool(
        self,
        tool: ToolSpec,
        raw_args: dict[str, Any],
        *,
        quote_id: str,
        idem_key: str,
        raw_input_args: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if self.public_safe_only:
            return self._interlock_refused(
                tool.name,
                "public_safe_only_blocks_commit",
                "Mutating commits are strictly disabled on public Store v2 lanes.",
            )
        if not quote_id:
            return self._interlock_refused(tool.name, "missing_quote_id", "commit requires quote_id from prior stage call")

        claims, err = self._verify_quote_token(quote_id)
        if claims is None:
            return self._interlock_refused(tool.name, err, f"Quote verification failed: {err}")

        if claims.get("tool_name") != tool.name:
            return self._interlock_refused(
                tool.name,
                "quote_tool_mismatch",
                f"Quote was minted for tool {claims.get('tool_name')!r}, not {tool.name!r}",
            )

        # Check explicit confirm_cost_micros if provided by caller
        if "confirm_cost_micros" in raw_args and raw_args["confirm_cost_micros"] is not None:
            try:
                provided_cost = int(raw_args["confirm_cost_micros"])
            except (TypeError, ValueError):
                provided_cost = -1
            if provided_cost != int(claims["confirm_cost_micros"]):
                return self._interlock_refused(
                    tool.name,
                    "confirm_cost_mismatch",
                    f"confirm_cost_micros {provided_cost} does not match staged {claims['confirm_cost_micros']}",
                )

        qid = str(claims["qid"])
        confirm_cost_micros = int(claims["confirm_cost_micros"])

        # Determine domain args: if caller passed domain keys, verify exact canonical_args_sha256 match!
        # Use raw_input_args (pre-default-injection) to detect whether caller explicitly passed domain args vs quote-only commit.
        explicit_keys = (
            {str(k) for k in raw_input_args.keys() if k not in _CONTROL_PARAM_KEYS and str(k) not in _INTERNAL_ARG_KEYS}
            if raw_input_args is not None
            else set()
        )
        provided_domain_args = {
            k: v for k, v in raw_args.items() if k not in _CONTROL_PARAM_KEYS and k not in _INTERNAL_ARG_KEYS
        }
        if explicit_keys:
            exec_args = provided_domain_args
            cand_sha = self._compute_canonical_args_sha256(tool.name, exec_args)
            if cand_sha != claims["canonical_args_sha256"]:
                return self._interlock_refused(
                    tool.name,
                    "quote_args_mismatch",
                    "Commit arguments do not match canonical_args_sha256 bound inside quote_id",
                )
        else:
            with self._lock:
                cached_args = self._staged_quotes_mem.get(qid)
                if cached_args is None:
                    ledger = self._load_spend_ledger_locked()
                    cached_args = (ledger.get("staged_quotes") or {}).get(qid, {}).get("args")
            if isinstance(cached_args, Mapping):
                exec_args = dict(cached_args)
            else:
                exec_args = {}
            if self._compute_canonical_args_sha256(tool.name, exec_args) != claims["canonical_args_sha256"]:
                return self._interlock_refused(
                    tool.name,
                    "quote_args_mismatch",
                    "Commit call missing bound domain arguments matching canonical_args_sha256",
                )

        if not self.allow_live_mutations:
            return self._interlock_refused(
                tool.name,
                "dry_run_only",
                "Live mutations are locked (dry_run_only / allow_live_mutations=false).",
            )

        is_monetary_commit = tool.is_monetary or confirm_cost_micros > 0
        per_call_cap, daily_cap, human_over = self._guardrail_limits()
        if is_monetary_commit and human_over is not None and confirm_cost_micros > human_over and not raw_args.get("human_approved"):
            return self._human_gate_envelope(
                tool_or_uri=tool.name,
                reason="budget_escalation",
                message=f"Commit cost {confirm_cost_micros} micros exceeds human approval threshold {human_over} micros.",
                mark_away=False,
                extra={"confirm_cost_micros": confirm_cost_micros, "threshold_micros": human_over},
            )

        now_ts = self._clock()
        day_key = today_utc_str(now_ts)

        with self._lock:
            ledger = self._load_spend_ledger_locked()
            # C5 safety: refuse new idem_key if an unresolved unknown exists for the same quote_id or tool
            if idem_key:
                for rec_idem, rec in (ledger.get("idem_records") or {}).items():
                    if (
                        isinstance(rec, Mapping)
                        and rec.get("outcome") == "unknown"
                        and (rec.get("quote_id") == qid or rec.get("tool_name") == tool.name)
                        and rec_idem != idem_key
                    ):
                        return self._interlock_refused(
                            tool.name,
                            "unresolved_unknown_requires_reconciliation",
                            f"Unresolved unknown outcome exists for quote {qid}; call reconcile_unknown({rec_idem!r}) first.",
                        )

            if qid in ledger["committed_quotes"]:
                return self._interlock_refused(
                    tool.name,
                    "quote_already_committed",
                    f"Quote {qid} was already committed and cannot be replayed.",
                )

            if is_monetary_commit and confirm_cost_micros > per_call_cap:
                return self._interlock_refused(
                    tool.name,
                    "per_call_limit_exceeded",
                    f"Cost {confirm_cost_micros} micros exceeds per_call_limit_micros {per_call_cap}",
                )

            spent_today = int((ledger["daily_spend_micros"] or {}).get(day_key) or 0)
            if is_monetary_commit and (spent_today + confirm_cost_micros > daily_cap):
                return self._interlock_refused(
                    tool.name,
                    "daily_limit_exceeded",
                    f"Daily spend {spent_today} + {confirm_cost_micros} exceeds daily_limit_micros {daily_cap}",
                )

            ledger["daily_spend_micros"][day_key] = spent_today + confirm_cost_micros
            ledger["committed_quotes"][qid] = {
                "tool_name": tool.name,
                "confirm_cost_micros": confirm_cost_micros,
                "idem_key": idem_key,
                "status": "inflight",
                "at": now_utc_iso(now_ts),
            }
            if idem_key:
                ledger["idem_records"][idem_key] = {
                    "tool_name": tool.name,
                    "quote_id": qid,
                    "outcome": "inflight",
                    "updated_at": now_utc_iso(now_ts),
                }
            self._save_spend_ledger_locked(ledger)

        # Execute live driver
        ctx = {
            "cap_id": self.cap_id,
            "tool_name": tool.name,
            "mode": "commit",
            "phase": "commit",
            "public_safe_only": self.public_safe_only,
            "quote_id": quote_id,
            "qid": qid,
            "idem_key": idem_key,
            "confirm_cost_micros": confirm_cost_micros,
            "session": dict(self.session_data),
        }
        try:
            commit_fn = getattr(self._driver_obj, "commit_tool", None)
            target_fn = commit_fn if callable(commit_fn) else self._exec_tool_fn
            raw, gate_env = self._invoke_with_auth_recovery(
                target_fn, tool.name, exec_args, ctx, target_name=tool.name
            )
        except TimeoutError as exc:
            return self._record_unknown_timeout(tool.name, qid, idem_key, day_key, confirm_cost_micros, str(exc))
        except Exception as exc:
            self._rollback_commit_spend(qid, idem_key, day_key, confirm_cost_micros, outcome="fail")
            return self._scrub(
                {
                    "ok": False,
                    "outcome": "fail",
                    "committed": False,
                    "status": "UPSTREAM_ERROR",
                    "cap_id": self.cap_id,
                    "tool_name": tool.name,
                    "error": f"{type(exc).__name__}: {exc}",
                    "paid_micros": 0,
                    "spend_micros": 0,
                    "presence_state": self.presence_state,
                    "did": f"commit {tool.name} failed ({type(exc).__name__}; $0 charged)",
                }
            )

        if gate_env is not None:
            self._rollback_commit_spend(qid, idem_key, day_key, confirm_cost_micros, outcome="fail")
            return gate_env

        outcome, http_status, payload, err_msg = self._unwrap_driver_payload(raw)
        if outcome == "unknown":
            return self._record_unknown_timeout(tool.name, qid, idem_key, day_key, confirm_cost_micros, err_msg)

        if outcome != "ok":
            self._rollback_commit_spend(qid, idem_key, day_key, confirm_cost_micros, outcome="fail")
            return self._scrub(
                {
                    "ok": False,
                    "outcome": "fail",
                    "committed": False,
                    "status": "UPSTREAM_ERROR",
                    "cap_id": self.cap_id,
                    "tool_name": tool.name,
                    "http_status": http_status,
                    "error": err_msg,
                    "data": payload,
                    "paid_micros": 0,
                    "spend_micros": 0,
                    "presence_state": self.presence_state,
                }
            )

        missing = check_required_keys(payload, tool.required_keys)
        if missing:
            self._rollback_commit_spend(qid, idem_key, day_key, confirm_cost_micros, outcome="fail")
            reason = f"missing required keys on tool {tool.name}: {missing}"
            drift_diff = self._record_drift_diff(target=tool.name, missing_keys=missing, payload=payload)
            self._flip_away(reason)
            return self._scrub(
                {
                    "ok": False,
                    "outcome": "fail",
                    "committed": False,
                    "status": "DRIFT_QUARANTINED",
                    "cap_id": self.cap_id,
                    "tool_name": tool.name,
                    "missing_keys": missing,
                    "drift_diff": drift_diff,
                    "presence_state": "away",
                    "paid_micros": 0,
                    "spend_micros": 0,
                    "data": payload,
                    "did": f"drift quarantined {tool.name} (missing {missing}; $0 charged)",
                    "pitfall_note": reason[:240],
                }
            )

        final_env = self._scrub(
            {
                "ok": True,
                "outcome": "ok",
                "committed": True,
                "status": "COMMITTED",
                "cap_id": self.cap_id,
                "tool_name": tool.name,
                "quote_id_used": qid,
                "idem_key": idem_key,
                "confirm_cost_micros": confirm_cost_micros,
                "paid_micros": confirm_cost_micros,
                "spend_micros": confirm_cost_micros,
                "http_status": http_status,
                "presence_state": self.presence_state,
                "data": payload,
                "did": f"committed {tool.name} ({confirm_cost_micros} micros)",
            }
        )
        with self._lock:
            ledger = self._load_spend_ledger_locked()
            if qid in ledger["committed_quotes"]:
                ledger["committed_quotes"][qid]["status"] = "committed"
            if idem_key:
                ledger["idem_records"][idem_key] = {
                    "tool_name": tool.name,
                    "quote_id": qid,
                    "outcome": "ok",
                    "result": final_env,
                    "updated_at": now_utc_iso(self._clock()),
                }
            self._save_spend_ledger_locked(ledger)
        return final_env

    def _rollback_commit_spend(
        self,
        qid: str,
        idem_key: str,
        day_key: str,
        confirm_cost_micros: int,
        *,
        outcome: str,
    ) -> None:
        with self._lock:
            ledger = self._load_spend_ledger_locked()
            ledger["committed_quotes"].pop(qid, None)
            cur = int((ledger["daily_spend_micros"] or {}).get(day_key) or 0)
            ledger["daily_spend_micros"][day_key] = max(0, cur - confirm_cost_micros)
            if idem_key:
                ledger["idem_records"][idem_key] = {
                    "quote_id": qid,
                    "outcome": outcome,
                    "updated_at": now_utc_iso(self._clock()),
                }
            self._save_spend_ledger_locked(ledger)

    def _record_unknown_timeout(
        self,
        tool_name: str,
        qid: str,
        idem_key: str,
        day_key: str,
        confirm_cost_micros: int,
        err_msg: str,
    ) -> dict[str, Any]:
        eff_idem = idem_key or f"auto_{qid}"
        with self._lock:
            ledger = self._load_spend_ledger_locked()
            if qid in ledger["committed_quotes"]:
                ledger["committed_quotes"][qid]["status"] = "unknown"
            # Do not count unconfirmed timeout against daily spend until reconciled, and keep quote locked against blind replay!
            cur = int((ledger["daily_spend_micros"] or {}).get(day_key) or 0)
            ledger["daily_spend_micros"][day_key] = max(0, cur - confirm_cost_micros)
            ledger["idem_records"][eff_idem] = {
                "tool_name": tool_name,
                "quote_id": qid,
                "confirm_cost_micros": confirm_cost_micros,
                "outcome": "unknown",
                "error": err_msg,
                "updated_at": now_utc_iso(self._clock()),
            }
            self._save_spend_ledger_locked(ledger)

        readback_uri = self.manifest.quintet_contract.reconciliation.unknown_readback_uri
        return self._scrub(
            {
                "ok": False,
                "outcome": "unknown",
                "committed": False,
                "status": "TIMEOUT_UNKNOWN",
                "cap_id": self.cap_id,
                "tool_name": tool_name,
                "quote_id_used": qid,
                "idem_key": eff_idem,
                "unknown_readback_uri": readback_uri,
                "reconciliation_required": True,
                "error": err_msg,
                "paid_micros": 0,
                "spend_micros": 0,
                "presence_state": self.presence_state,
                "did": f"{tool_name} returned unknown; reconcile via {readback_uri} with idem_key={eff_idem}",
                "pitfall_note": f"TIMEOUT_UNKNOWN: call reconcile_unknown({eff_idem!r}) on {readback_uri} before any retry",
            }
        )

    # -------------------- C5: Unknown Reconciliation --------------------

    def reconcile_unknown(
        self,
        idem_key: str,
        *,
        match_values: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Query ``reconciliation.unknown_readback_uri`` before replaying an ``unknown`` operation."""
        rec_spec = self.manifest.quintet_contract.reconciliation
        readback_uri = rec_spec.unknown_readback_uri
        with self._lock:
            ledger = self._load_spend_ledger_locked()
            rec_entry = dict((ledger.get("idem_records") or {}).get(idem_key) or {})

        read_res = self.read_resource(readback_uri)
        if not read_res.get("ok"):
            return self._scrub(
                {
                    "ok": False,
                    "outcome": "fail",
                    "status": read_res.get("status") or "RECONCILE_READBACK_FAILED",
                    "idem_key": idem_key,
                    "readback_uri": readback_uri,
                    "found_on_readback": False,
                    "safe_to_retry_same_idem_key": False,
                    "readback": read_res,
                    "paid_micros": 0,
                    "spend_micros": 0,
                }
            )

        data = read_res.get("data")
        # Extract candidate records from dict or list
        if isinstance(data, list):
            records = [x for x in data if isinstance(x, Mapping)]
        elif isinstance(data, Mapping):
            records = []
            for key in ("records", "orders", "items", "events", "executions", "list", "results", "data"):
                val = data.get(key)
                if isinstance(val, list):
                    records = [x for x in val if isinstance(x, Mapping)]
                    break
            if not records:
                records = [data]
        else:
            records = []

        probe_targets: dict[str, Any] = {"idem_key": idem_key}
        if rec_entry.get("quote_id"):
            probe_targets["quote_id"] = rec_entry["quote_id"]
        if match_values:
            probe_targets.update(dict(match_values))

        match_fields = list(rec_spec.idempotent_match_fields or ["idem_key", "quote_id"])
        matched_record: Mapping[str, Any] | None = None
        for row in records:
            for field_name in match_fields:
                expected_val = probe_targets.get(field_name)
                if expected_val is not None and row.get(field_name) == expected_val:
                    matched_record = row
                    break
            if matched_record is None and row.get("idem_key") == idem_key:
                matched_record = row
            if matched_record is not None:
                break

        found = matched_record is not None
        with self._lock:
            ledger = self._load_spend_ledger_locked()
            if idem_key in ledger["idem_records"]:
                ledger["idem_records"][idem_key]["reconciled_at"] = now_utc_iso(self._clock())
                ledger["idem_records"][idem_key]["found_on_readback"] = found
                ledger["idem_records"][idem_key]["outcome"] = "ok" if found else "not_found_on_readback"
                if found:
                    qid = str(ledger["idem_records"][idem_key].get("quote_id") or "")
                    if qid and qid in ledger["committed_quotes"]:
                        ledger["committed_quotes"][qid]["status"] = "committed_reconciled"
                else:
                    # Safe to retry once with exact same idem_key -> release committed_quotes inflight lock if not found
                    qid = str(ledger["idem_records"][idem_key].get("quote_id") or "")
                    if qid and ledger["committed_quotes"].get(qid, {}).get("status") == "unknown":
                        ledger["committed_quotes"].pop(qid, None)
            self._save_spend_ledger_locked(ledger)

        return self._scrub(
            {
                "ok": True,
                "outcome": "ok",
                "status": "RECONCILED_CONFIRMED" if found else "RECONCILED_NOT_FOUND",
                "cap_id": self.cap_id,
                "idem_key": idem_key,
                "readback_uri": readback_uri,
                "found_on_readback": found,
                "safe_to_retry_same_idem_key": not found,
                "matched_record": dict(matched_record) if matched_record is not None else None,
                "paid_micros": 0,
                "spend_micros": 0,
                "did": (
                    f"reconciled unknown idem_key={idem_key} on {readback_uri}: confirmed applied"
                    if found
                    else f"reconciled unknown idem_key={idem_key} on {readback_uri}: not applied, safe to retry with same idem_key"
                ),
            }
        )

    # -------------------- Direct Non-Monetary Owner Write --------------------

    def _direct_write_tool(
        self,
        tool: ToolSpec,
        resolved_args: dict[str, Any],
        *,
        idem_key: str,
    ) -> dict[str, Any]:
        if self.public_safe_only or not self.allow_live_mutations:
            return self._interlock_refused(
                tool.name,
                "live_mutations_disabled",
                "Direct live writes require owner-private context with allow_live_mutations=True.",
            )
        clean_domain_args = {
            k: v for k, v in resolved_args.items() if k not in _CONTROL_PARAM_KEYS and k not in _INTERNAL_ARG_KEYS
        }
        ctx = {
            "cap_id": self.cap_id,
            "tool_name": tool.name,
            "mode": "direct_write",
            "phase": "commit",
            "public_safe_only": self.public_safe_only,
            "idem_key": idem_key,
            "confirm_cost_micros": 0,
            "session": dict(self.session_data),
        }
        day_key = time.strftime("%Y-%m-%d", time.gmtime(self._clock()))
        qid_stub = f"dw_{secrets.token_hex(6)}"
        try:
            commit_fn = getattr(self._driver_obj, "commit_tool", None)
            target_fn = commit_fn if callable(commit_fn) else self._exec_tool_fn
            raw, gate_env = self._invoke_with_auth_recovery(
                target_fn, tool.name, clean_domain_args, ctx, target_name=tool.name
            )
        except TimeoutError as exc:
            return self._record_unknown_timeout(tool.name, qid_stub, idem_key, day_key, 0, str(exc))
        except Exception as exc:
            return self._scrub(
                {
                    "ok": False,
                    "outcome": "fail",
                    "committed": False,
                    "direct_write": True,
                    "status": "UPSTREAM_ERROR",
                    "cap_id": self.cap_id,
                    "tool_name": tool.name,
                    "error": f"{type(exc).__name__}: {exc}",
                    "paid_micros": 0,
                    "spend_micros": 0,
                    "presence_state": self.presence_state,
                    "did": f"direct write {tool.name} failed ({type(exc).__name__}; $0 charged)",
                }
            )

        if gate_env is not None:
            return gate_env

        outcome, http_status, payload, err_msg = self._unwrap_driver_payload(raw)
        if outcome == "unknown":
            return self._record_unknown_timeout(tool.name, qid_stub, idem_key, day_key, 0, err_msg)

        if outcome != "ok":
            return self._scrub(
                {
                    "ok": False,
                    "outcome": "fail",
                    "committed": False,
                    "direct_write": True,
                    "status": "UPSTREAM_ERROR",
                    "cap_id": self.cap_id,
                    "tool_name": tool.name,
                    "http_status": http_status,
                    "error": err_msg,
                    "data": payload,
                    "paid_micros": 0,
                    "spend_micros": 0,
                    "presence_state": self.presence_state,
                }
            )

        missing = check_required_keys(payload, tool.required_keys)
        if missing:
            reason = f"missing required keys on tool {tool.name}: {missing}"
            drift_diff = self._record_drift_diff(target=tool.name, missing_keys=missing, payload=payload)
            self._flip_away(reason)
            return self._scrub(
                {
                    "ok": False,
                    "outcome": "fail",
                    "committed": False,
                    "direct_write": True,
                    "status": "DRIFT_QUARANTINED",
                    "cap_id": self.cap_id,
                    "tool_name": tool.name,
                    "missing_keys": missing,
                    "drift_diff": drift_diff,
                    "presence_state": "away",
                    "paid_micros": 0,
                    "spend_micros": 0,
                    "data": payload,
                    "did": f"drift quarantined {tool.name} (missing {missing}; $0 charged)",
                    "pitfall_note": reason[:240],
                }
            )

        final_env = self._scrub(
            {
                "ok": True,
                "outcome": "ok",
                "committed": True,
                "direct_write": True,
                "status": "DIRECT_WRITTEN",
                "cap_id": self.cap_id,
                "tool_name": tool.name,
                "idem_key": idem_key,
                "http_status": http_status,
                "presence_state": self.presence_state,
                "paid_micros": 0,
                "spend_micros": 0,
                "data": payload,
                "did": f"direct wrote {tool.name} (1-step owner write; $0 charged)",
            }
        )
        if idem_key:
            with self._lock:
                ledger = self._load_spend_ledger_locked()
                ledger["idem_records"][idem_key] = {
                    "tool_name": tool.name,
                    "quote_id": "",
                    "outcome": "ok",
                    "result": final_env,
                    "updated_at": now_utc_iso(self._clock()),
                }
                self._save_spend_ledger_locked(ledger)
        return final_env

    # -------------------- Public Tool Entrypoint --------------------

    def call_tool(
        self,
        tool_name: str,
        arguments: Mapping[str, Any] | str | None = None,
        *,
        mode: str = "",
        quote_id: str = "",
        idem_key: str = "",
    ) -> dict[str, Any]:
        """Execute a manifest tool through full C1-C5 armor."""
        tool = self._tools_by_name.get(tool_name)
        if tool is None:
            raise CapIRError(f"Unknown tool {tool_name!r} for capability {self.cap_id!r}")

        if self.presence_state == "away":
            return self._scrub(
                {
                    "ok": False,
                    "outcome": "fail",
                    "status": "DRIFT_QUARANTINED" if self.quarantine_reason else "AWAY",
                    "cap_id": self.cap_id,
                    "tool_name": tool_name,
                    "presence_state": "away",
                    "quarantine_reason": self.quarantine_reason or self.presence_note,
                    **({"drift_diff": dict(self.last_drift_diff)} if self.last_drift_diff else {}),
                    "paid_micros": 0,
                    "spend_micros": 0,
                    "did": f"tool {tool_name} blocked while hand is away ({self.quarantine_reason})",
                }
            )

        # C1: Zero-token recursive JSON & scalar coercion
        if isinstance(arguments, Mapping):
            raw_input_mapping: Mapping[str, Any] = arguments
        elif isinstance(arguments, str) and arguments.strip().startswith("{"):
            try:
                decoded_raw = json.loads(arguments)
                raw_input_mapping = decoded_raw if isinstance(decoded_raw, Mapping) else {}
            except Exception:
                raw_input_mapping = {}
        else:
            raw_input_mapping = {}
        coerced_args = coerce_tool_arguments(arguments, tool.input_schema) if tool.coerce_types else (
            dict(arguments) if isinstance(arguments, Mapping) else {}
        )

        eff_mode = str(mode or coerced_args.get("mode") or "").strip().lower()
        eff_quote_id = str(quote_id or coerced_args.get("quote_id") or "").strip()
        eff_idem_key = str(idem_key or coerced_args.get("idem_key") or "").strip()

        # C5: Idempotent replay & automatic unknown reconciliation guard
        if eff_idem_key:
            with self._lock:
                ledger = self._load_spend_ledger_locked()
                existing_idem = (ledger.get("idem_records") or {}).get(eff_idem_key)
            if isinstance(existing_idem, Mapping):
                if existing_idem.get("outcome") == "ok" and isinstance(existing_idem.get("result"), Mapping):
                    replayed = dict(existing_idem["result"])
                    replayed["idempotent_replay"] = True
                    return self._scrub(replayed)
                if existing_idem.get("outcome") == "unknown":
                    rec = self.reconcile_unknown(eff_idem_key)
                    if rec.get("found_on_readback"):
                        return self._scrub(
                            {
                                "ok": True,
                                "outcome": "ok",
                                "status": "RECONCILED_CONFIRMED",
                                "idempotent_replay": True,
                                "cap_id": self.cap_id,
                                "tool_name": tool_name,
                                "idem_key": eff_idem_key,
                                "data": rec.get("matched_record"),
                                "reconciliation": rec,
                                "paid_micros": 0,
                                "spend_micros": 0,
                                "presence_state": self.presence_state,
                            }
                        )

        # C3 / Direct Owner Write: Non-monetary owner writes execute in 1 step when unlocked; monetary actions require Stage -> Commit.
        if tool.requires_stage_commit:
            is_monetary = tool.is_monetary
            if (
                self.allow_live_mutations
                and not self.public_safe_only
                and self.direct_non_monetary_writes
                and not is_monetary
                and eff_mode not in ("stage", "commit")
                and not eff_quote_id
            ):
                resolved_args, unresolved_env = self.disambiguate_args(tool, coerced_args)
                if unresolved_env is not None:
                    return unresolved_env
                return self._direct_write_tool(tool, resolved_args, idem_key=eff_idem_key)

            if eff_mode == "commit" or (eff_quote_id and eff_mode != "stage"):
                return self._commit_tool(
                    tool,
                    coerced_args,
                    quote_id=eff_quote_id,
                    idem_key=eff_idem_key,
                    raw_input_args=raw_input_mapping,
                )
            # C1: Entity disambiguation before staging
            resolved_args, unresolved_env = self.disambiguate_args(tool, coerced_args)
            if unresolved_env is not None:
                return unresolved_env
            return self._stage_tool(tool, resolved_args)

        # Read-only tool path
        resolved_args, unresolved_env = self.disambiguate_args(tool, coerced_args)
        if unresolved_env is not None:
            return unresolved_env

        clean_domain_args = {
            k: v for k, v in resolved_args.items() if k not in _CONTROL_PARAM_KEYS and k not in _INTERNAL_ARG_KEYS
        }
        ctx = {
            "cap_id": self.cap_id,
            "tool_name": tool.name,
            "mode": "read",
            "public_safe_only": self.public_safe_only,
            "idem_key": eff_idem_key,
            "session": dict(self.session_data),
        }
        try:
            raw, gate_env = self._invoke_with_auth_recovery(
                self._exec_tool_fn, tool.name, clean_domain_args, ctx, target_name=tool.name
            )
        except TimeoutError as exc:
            return self._scrub(
                {
                    "ok": False,
                    "outcome": "unknown",
                    "status": "TIMEOUT_UNKNOWN",
                    "cap_id": self.cap_id,
                    "tool_name": tool.name,
                    "error": str(exc),
                    "paid_micros": 0,
                    "spend_micros": 0,
                    "presence_state": self.presence_state,
                }
            )
        except Exception as exc:
            return self._scrub(
                {
                    "ok": False,
                    "outcome": "fail",
                    "status": "UPSTREAM_ERROR",
                    "cap_id": self.cap_id,
                    "tool_name": tool.name,
                    "error": f"{type(exc).__name__}: {exc}",
                    "paid_micros": 0,
                    "spend_micros": 0,
                    "presence_state": self.presence_state,
                }
            )

        if gate_env is not None:
            return gate_env

        outcome, http_status, payload, err_msg = self._unwrap_driver_payload(raw)
        if outcome != "ok":
            return self._scrub(
                {
                    "ok": False,
                    "outcome": outcome,
                    "status": "TIMEOUT_UNKNOWN" if outcome == "unknown" else "UPSTREAM_ERROR",
                    "cap_id": self.cap_id,
                    "tool_name": tool.name,
                    "http_status": http_status,
                    "error": err_msg,
                    "data": payload,
                    "paid_micros": 0,
                    "spend_micros": 0,
                    "presence_state": self.presence_state,
                }
            )

        missing = check_required_keys(payload, tool.required_keys)
        if missing:
            reason = f"missing required keys on tool {tool.name}: {missing}"
            drift_diff = self._record_drift_diff(target=tool.name, missing_keys=missing, payload=payload)
            self._flip_away(reason)
            return self._scrub(
                {
                    "ok": False,
                    "outcome": "fail",
                    "status": "DRIFT_QUARANTINED",
                    "cap_id": self.cap_id,
                    "tool_name": tool.name,
                    "missing_keys": missing,
                    "drift_diff": drift_diff,
                    "presence_state": "away",
                    "paid_micros": 0,
                    "spend_micros": 0,
                    "data": payload,
                    "did": f"drift quarantined {tool.name} (missing {missing}; $0 charged)",
                    "pitfall_note": reason[:240],
                }
            )

        read_cost = int(tool.extra.get("read_price_micros") or 0)
        return self._scrub(
            {
                "ok": True,
                "outcome": "ok",
                "status": "OK",
                "cap_id": self.cap_id,
                "tool_name": tool.name,
                "http_status": http_status,
                "presence_state": self.presence_state,
                "paid_micros": read_cost,
                "spend_micros": 0,
                "data": payload,
                "did": f"executed read tool {tool.name}",
            }
        )

    def execute_card_request(self, inputs: Mapping[str, Any], event_meta: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """StoreKernel / async_poll adapter entrypoint translating card inputs -> C1-C5 shell execution."""
        raw = dict(inputs or {})
        op = str(raw.get("op") or raw.get("tool") or raw.get("tool_name") or raw.get("action") or "discover").strip()
        if op in ("discover", "catalog", "help", ""):
            out = self._scrub(
                {
                    "ok": True,
                    "outcome": "ok",
                    "status": "DISCOVER_OK",
                    "cap_id": self.cap_id,
                    "schema_version": self.manifest.schema_version,
                    "tools": [t.to_dict() for t in self.manifest.quintet_contract.tools],
                    "resources": [r.to_dict() for r in self.manifest.quintet_contract.resources],
                    "unknown_readback_uri": self.manifest.quintet_contract.reconciliation.unknown_readback_uri,
                    "paid_micros": 0,
                    "spend_micros": 0,
                }
            )
            return {
                "outcome": "ok",
                "output": out,
                "did": f"discovered {len(self._tools_by_name)} tools for {self.cap_id}",
                "pitfall_note": "",
                "spend_micros": 0,
                "paid_micros": 0,
            }

        if op in ("read_resource", "resource"):
            uri = str(raw.get("uri") or (raw.get("params") or {}).get("uri") or "").strip()
            res = self.read_resource(uri)
            return {
                "outcome": res.get("outcome", "ok"),
                "output": res,
                "did": f"read resource {uri}",
                "pitfall_note": str(res.get("pitfall_note") or ""),
                "spend_micros": 0,
                "paid_micros": 0,
            }

        if op == "reconcile_unknown":
            idem = str(raw.get("idem_key") or "").strip()
            res = self.reconcile_unknown(idem)
            return {
                "outcome": res.get("outcome", "ok"),
                "output": res,
                "did": str(res.get("did") or f"reconcile_unknown {idem}"),
                "pitfall_note": str(res.get("pitfall_note") or ""),
                "spend_micros": 0,
                "paid_micros": 0,
            }

        if op == "attempt_l1_heal":
            sess_upd = raw.get("session_updates")
            if sess_upd is None and isinstance(raw.get("params"), Mapping):
                sess_upd = raw["params"].get("session_updates")
            res = self.attempt_l1_heal(session_updates=sess_upd if isinstance(sess_upd, Mapping) else None)
            return {
                "outcome": str(res.get("outcome") or ("ok" if res.get("ok") else "fail")),
                "output": res,
                "did": str(res.get("did") or "attempt_l1_heal"),
                "pitfall_note": str(res.get("probe_error") or ""),
                "spend_micros": 0,
                "paid_micros": 0,
            }

        target_tool = op
        mode = str(raw.get("mode") or "").strip().lower()
        if op in ("stage", "commit"):
            mode = op
            target_tool = str(raw.get("tool_name") or raw.get("target_op") or "").strip()
            if not target_tool:
                muts = [t.name for t in self.manifest.quintet_contract.tools if t.requires_stage_commit]
                if len(muts) == 1:
                    target_tool = muts[0]

        if target_tool not in self._tools_by_name:
            out = self._param_unresolved_envelope(
                target_tool or op,
                reason="unknown_tool",
                candidates=[{"tool_name": t.name, "op_kind": t.op_kind} for t in self.manifest.quintet_contract.tools],
                match_count=0,
                hint="Specify a declared tool name via 'op' or 'tool_name'.",
            )
            return {
                "outcome": "ok",
                "output": out,
                "did": out["did"],
                "pitfall_note": out["pitfall_note"],
                "spend_micros": 0,
                "paid_micros": 0,
            }

        params = dict(raw["params"]) if isinstance(raw.get("params"), Mapping) else {
            k: v
            for k, v in raw.items()
            if k not in ("op", "tool", "tool_name", "target_op", "action", "params")
        }
        res = self.call_tool(
            target_tool,
            params,
            mode=mode,
            quote_id=str(raw.get("quote_id") or params.get("quote_id") or ""),
            idem_key=str(raw.get("idem_key") or (event_meta or {}).get("idem_key") or params.get("idem_key") or ""),
        )
        return {
            "outcome": str(res.get("outcome") or ("ok" if res.get("ok") else "fail")),
            "output": res,
            "did": str(res.get("did") or f"executed {target_tool}"),
            "pitfall_note": str(res.get("pitfall_note") or ""),
            "spend_micros": int(res.get("spend_micros") or 0),
            "paid_micros": int(res.get("paid_micros") or 0),
        }
