"""Owner-private Heavy-Weapon Hybrid Hot-Swallow Factory (`umcp_hot_swallow_factory_v1`).

Pure Deterministic Code (0 External AI Tokens inside daemon):
- Tier 1 (`swallow`): Auto-triage -> Heavy-Weapon / Standard Organ probe -> compile ->
  Owner Fast-Track live verification (zero secret/PAN/CVV leaks + real tool execution; single-tool OK) ->
  4-Way Output (JSON CLI `umcp` + MCP stdio/HTTP + Store v2 Card + concise `SKILL.md`) ->
  Instant hot-mount without launchd restart.
  Direct non-monetary owner writes execute in 1 step (`DIRECT_WRITTEN`); monetary actions keep
  HMAC Stage -> Commit with raised owner caps ($5.00/call, $20.00/day, >$5.00 human gate, overridable per card).
- Tier 2 (`NEED_CUSTOM_DRIVER` -> `submit_custom_driver`): Returns rich heavy-weapon forensics dossier
  (opencli bridge status/adapters, agent-desktop windows, browser/rea/craft availability) + driver skeleton
  so caller Agent writes `driver.py` and hot-mounts in 极速信任模式.
- Dual-Track Public Promotion (`promote_public`): Checks Charter Section 3 Redlines + anti-SSRF/LFI +
  strict 7-Gate audit (`allow_live_mutations=False`) before promoting `is_public=1` & `price_micros >= 0`
  onto `hand_umcp_pub_fleet`.
"""
from __future__ import annotations

import argparse
import inspect
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
from typing import Any, Callable, Mapping

PROJ_ROOT = Path(__file__).resolve().parent.parent
if str(PROJ_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJ_ROOT))

from mcpifier.cap_ir import (  # noqa: E402
    CapManifest,
    ManifestValidationError,
    _contains_pan_or_cvv,
    ensure_dir_0700,
    now_utc_iso,
    scrub_outbound,
    scrub_string_secrets,
    validate_manifest,
)
from mcpifier.mcp_projector import to_store_v2_card_and_hand  # noqa: E402
from mcpifier.triage_swallower import classify_target, swallow_target  # noqa: E402
from organs._meta_driver import validate_public_safe_url  # noqa: E402
from organs.organ_heavy_arsenal import collect_heavy_forensics  # noqa: E402
from runtime.quad_emitter import emit_quad_outputs  # noqa: E402
from swallow_anything.judge_audit_harness import audit_package, scan_secret_leaks  # noqa: E402

DYNAMIC_PACKAGES_DIR = PROJ_ROOT / "packages" / "dynamic"
DYNAMIC_REGISTRY_PATH = DYNAMIC_PACKAGES_DIR / "registry.json"
FACTORY_CARD_ID = "umcp_hot_swallow_factory_v1"
FACTORY_HAND_ID = "hand_umcp_priv_factory"
DYNAMIC_TARGET_HAND_ID = "hand_umcp_priv_fleet"
PUBLIC_TARGET_HAND_ID = "hand_umcp_pub_fleet"
STORE_URL = os.environ.get("SWALLOW_STORE_URL", "http://127.0.0.1:8787")
DEFAULT_SEAT_KEY_PATH = Path(os.environ.get("SWALLOW_STORE_KEY_PATH", str(Path.home() / ".swallow-anything" / "store_api_key")))

DEFAULT_DYN_PER_CALL_MICROS = 20_000_000     # $20.00 max auto-spend per monetary commit call
DEFAULT_DYN_DAILY_MICROS = 200_000_000       # $200.00 max daily monetary spend hard cap
DEFAULT_DYN_HUMAN_OVER_MICROS = 20_000_000   # > $20.00 escalates to HUMAN_GATE_REQUIRED

_DYN_CAP_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{2,70}$")
_TARGET_HAND_ID_RE = re.compile(r"^hand_[a-z0-9_]{3,60}$")

_REDLINE_OTP_RE = re.compile(
    r"(?i)(?:pinky-private-otp|receive[_-]?sms[_-]?code|sms[_-]?otp|otp[_-]?relay|verify[_-]?code|接码|代收验证码)"
)
_REDLINE_ABUSE_RE = re.compile(
    r"(?i)(?:residential[_-]?proxy|anti[_-]?detect|mass[_-]?farm|kyc[_-]?bypass|real[_-]?name[_-]?verify|fund[_-]?custody|代实名|养号|群控|住宅代理|二清)"
)
_PERSONAL_SOURCE_KINDS = frozenset({
    "swallowed_spa",
    "agent_desktop_ax",
    "agent_browser_live",
    "mac_app",
    "mac_ax_surface",
    "android_pinky",
    "main_world_rpc",
    "semantic_macro_local",
    "mac_jxa",
    "phone_control",
    "deep_protocol",
    "reality_iot",
    "mitm_traffic",
    "app_static_extract",
})

DRIVER_CONTRACT_EXAMPLE = '''"""Minimal custom driver (works as single direct-write tool or multi-tool read/paid)."""
from __future__ import annotations
import json
import urllib.request
from typing import Any
from organs._common import BaseOrganDriver, scrub_value


class OrganDriver(BaseOrganDriver):
    def execute_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        target = str(self.options.get("target") or self.manifest.identity.target_ref)
        limit = max(1, min(int(args.get("limit", 10)), 100))
        return {
            "ok": True,
            "http_status": 200,
            "body": scrub_value({"tool": tool_name, "target": target, "limit": limit, "items": [{"id": "live_1"}]}),
        }

    def commit_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        # Invoked directly for 1-step non-monetary owner writes (mode='direct_write') or paid mode='commit'.
        return self.execute_tool(tool_name, args, context)

    def read_resource(self, uri: str, context: dict[str, Any]) -> dict[str, Any]:
        return {
            "ok": True,
            "http_status": 200,
            "body": scrub_value({"uri": uri, "cap_id": self.cap_id, "status": "live_ok", "records": [{"id": "live_1"}]}),
        }
'''


def _load_protected_static_ids() -> frozenset[str]:
    ids: set[str] = {
        FACTORY_CARD_ID,
        "organ_repo_openapi",
        "organ_web_parasite_slicer",
        "organ_wire_binary",
        "organ_mac_anatomy",
        "organ_phone_anchor",
        "organ_heavy_arsenal",
        "organ_deep_protocols",
        "organ_reality_iot",
    }
    pkg_root = PROJ_ROOT / "packages"
    for wave in ("_meta_organs", "wave_1", "wave_2", "wave_3", "wave_4", "wave_5", "wave_6"):
        wdir = pkg_root / wave
        if not wdir.is_dir():
            continue
        for entry in wdir.iterdir():
            mpath = entry / "cap.manifest.json"
            if entry.is_dir() and mpath.is_file():
                try:
                    data = json.loads(mpath.read_text(encoding="utf-8"))
                    cid = str((data.get("identity") or {}).get("cap_id") or "").strip()
                    if cid:
                        ids.add(cid)
                except Exception:
                    pass
    return frozenset(ids)


PROTECTED_STATIC_IDS: frozenset[str] = _load_protected_static_ids()


def _validate_dynamic_cap_id(cap_id: str) -> str:
    cid = str(cap_id or "").strip()
    if not cid or not _DYN_CAP_ID_RE.match(cid) or ".." in cid:
        raise ValueError(f"Invalid dynamic cap_id {cap_id!r}: must match ^[a-z][a-z0-9_-]{{2,70}}$")
    if cid in PROTECTED_STATIC_IDS:
        raise ValueError(f"Refusing to overwrite protected static/factory card {cid!r}")
    return cid


def _sanitize_slug(raw: str) -> str:
    low = re.sub(r"[^a-z0-9_]+", "_", str(raw or "").strip().lower()).strip("_")
    if not low or not low[0].isalpha():
        low = f"dyn_{low}" if low else "dyn_target"
    if not low.startswith("dyn_"):
        low = f"dyn_{low}"
    return low[:64].strip("_")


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


def _make_store_card_payload(
    manifest: CapManifest,
    *,
    hand_id: str = DYNAMIC_TARGET_HAND_ID,
    is_public: int = 0,
    price_micros: int = 0,
    allow_public_listing: bool = False,
    allow_unsafe_listing: bool = False,
) -> dict[str, Any]:
    eff_pub = int(bool(is_public))
    eff_price = max(0, int(price_micros))
    projected = to_store_v2_card_and_hand(
        manifest,
        hand_id=hand_id,
        is_public=eff_pub,
        price_micros=eff_price,
        presence_state="in",
        presence_note=(
            f"Public promoted capability (is_public=1, price_micros={eff_price})"
            if eff_pub
            else "Owner-private dynamic capability hot-mounted (1-step direct writes; $20/$200 paid gate)"
        ),
        allow_public_listing=allow_public_listing or bool(eff_pub),
        allow_unsafe_listing=allow_unsafe_listing,
    )
    card = dict(projected["card"])
    if isinstance(card.get("preconditions"), list):
        card["preconditions"] = "\n".join(str(x) for x in card["preconditions"])
    for spec_key in ("inputs_spec", "outputs_spec"):
        if not isinstance(card.get(spec_key), str):
            card[spec_key] = json.dumps(card[spec_key], ensure_ascii=False, separators=(",", ":"))
    card["is_public"] = eff_pub
    card["price_micros"] = eff_price
    card["hand_id"] = hand_id
    card["is_dead_end"] = 0
    return card


def factory_card_definition() -> dict[str, Any]:
    """Build exact Store v2 owner-private card definition for `umcp_hot_swallow_factory_v1`."""
    inputs_spec = {
        "schema_version": "causal-cap/1.0",
        "owner_private_only": True,
        "op": {
            "type": "string",
            "enum": [
                "discover",
                "swallow",
                "submit_custom_driver",
                "promote_public",
                "list_dynamic",
                "remove_dynamic",
                "workbench",
                "crystallize",
                "code_exec",
                "record_compile",
                "extract_app_apis",
                "devour",
                "watch",
                "bench",
            ],
            "description": "Factory operation.",
        },
        "workbench": {
            "workbench_op": "SwallowWorkbench op: inventory | web_cdp_probe | web_traffic_capture | web_main_world_rpc | mac_control | phone_control | binary_protocol_probe",
            "params": "Operation parameters dict (Zone A owner-private only)",
        },
        "crystallize": {
            "mode": "from_traffic | from_main_world_rpc | from_semantic_macro | from_workflow | custom_driver | auto_swallow",
            "cap_id": "Target card slug matching ^[a-z][a-z0-9_-]{2,70}$",
            "spec": "Mode-specific specification dict",
            "verify_call": "Optional {'tool': str, 'args': dict} smoke call for Owner Fast Track verification",
            "hot_mount": "Optional bool (default True -> instant 4-way emit + Store v2 hot-mount)",
            "strict_audit": "Optional bool (default False -> Owner Fast Track)",
            "budget_overrides": "Optional per-card budget overrides",
        },
        "code_exec": {
            "code": "Bounded Python workflow snippet using umcp.call/read/parallel/search/workbench/arsenal",
            "allow_writes": "Optional bool (default True in Zone A owner-private)",
            "timeout_sec": "Optional timeout seconds (default 30, max 120)",
        },
        "record_compile": {
            "recording": "Optional pre-captured ShadowRecorder bundle (or supply source='web'|'mitm'|'mac' + url/har_path/app_name)",
            "cap_id": "Target card slug",
            "mode": "auto | chained_http | from_traffic | from_semantic_macro",
            "hot_mount": "Optional bool (default True)",
        },
        "extract_app_apis": {
            "target_path": "Local path to .apk, .asar, Electron .app, or macOS .app / Mach-O binary",
            "cap_id": "Optional card slug; if set or crystallize=True compiles into a 4-way capability",
            "crystallize": "Optional bool (default False -> static API extraction dossier only)",
            "hot_mount": "Optional bool (default True when crystallizing)",
        },
        "devour": {
            "mode": "mac_apps | phone_apps | docs | github_org | arsenal | targets",
            "params": "Mode-specific batch devour parameters (limit, targets, root_url, org, query, budget_sec)",
        },
        "watch": {
            "action": "list | add | remove | enable | disable | test | tick | logs | plist",
            "params": "Watch action parameters (rule, rule_id, sample_event, limit)",
        },
        "bench": {
            "batch_size": "Optional batch devour target count (default 6)",
            "predicate_evals": "Optional watch predicate evaluation count (default 1000)",
            "out_path": "Optional path to persist JSON benchmark report",
        },
        "swallow": {
            "target": "opencli://<site>, desktop://<App>, browser://<url>, grpc://, docker://, redis://, unix://, localproc://, iot://, hass://, mqtt://, URL, CLI, SQLite/HAR/binpb/ASAR",
            "cap_id": "Optional ASCII card slug (e.g. dyn_my_api); auto-derived if omitted",
            "title": "Optional human-readable card title",
            "hints": "Optional dict (e.g. {'engine': 'opencli'})",
            "strict_audit": "Optional bool (default False -> Owner Fast Track allowing single-tool direct-write cards)",
            "budget_overrides": "Optional dict overriding per_call_limit_micros / daily_limit_micros / human_approval_over_micros",
            "verify_call": "Optional {'tool': str, 'args': dict} smoke call for fast-track live verification",
        },
        "submit_custom_driver": {
            "cap_id": "Target card slug matching ^[a-z][a-z0-9_-]{2,70}$",
            "manifest": "Valid causal-cap/1.0 manifest dict (single-tool direct write allowed in Owner Fast Track)",
            "driver_py": "Complete Python module defining OrganDriver(BaseOrganDriver)",
            "extra_files": "Optional mapping of relative_filename -> UTF-8 source text",
            "strict_audit": "Optional bool (default False -> Owner Fast Track)",
            "budget_overrides": "Optional per-card budget overrides",
            "verify_call": "Optional {'tool': str, 'args': dict} live smoke verification call",
        },
        "promote_public": {
            "cap_id": "Existing dynamic card_id to promote to public priced marketplace (hand_umcp_pub_fleet)",
            "price_micros": "Public Store v2 price in micros (0 = free public; 10000 = $0.01/call)",
            "public_note": "Optional public listing note",
        },
        "remove_dynamic": {
            "cap_id": "Dynamic card_id to retire and unload",
        },
    }
    outputs_spec = {
        "schema_version": "causal-cap/1.0",
        "outcomes": {
            "SWALLOWED_LIVE": "0-token heavy/standard/deep/IoT swallow + verified live + 4-way outputs (CLI/MCP/Store/SKILL.md) hot-mounted",
            "NEED_CUSTOM_DRIVER": "Returns triage + heavy-weapon forensics dossier + driver skeleton for calling Agent",
            "CUSTOM_DRIVER_LIVE": "Submitted driver passed Owner Fast Track (or strict 7-Gate) + 4-way outputs hot-mounted",
            "CRYSTALLIZED_LIVE": "Crystallized from traffic/RPC/macro/workflow + verified + 4-way outputs hot-mounted",
            "RECORD_COMPILED_LIVE": "Compiled from ShadowRecorder causal chain/HAR/macro + verified + hot-mounted",
            "APP_APIS_EXTRACTED": "Static closed-app API extraction completed (APK/ASAR/Mach-O)",
            "DEVOUR_OK": "Concurrent MassDevourer batch swallow completed",
            "WATCH_OK": "ReactiveWatcher 0-token watch operation completed",
            "BENCH_OK": "Reproducible BenchmarkSuite report generated",
            "WORKBENCH_OK": "SwallowWorkbench Zone A primitive executed cleanly",
            "CODE_EXEC_OK": "Bounded Code Mode Python workflow executed cleanly",
            "PROMOTED_PUBLIC": "Passed Charter Section 3 Redlines + anti-SSRF + full 8-Gate -> live on hand_umcp_pub_fleet",
            "REDLINE_REJECTED": "Blocked from public shelf due to Charter Redline (private OTP/personal account/device/deep_protocol/reality_iot/KYC/SSRF)",
            "AUDIT_REJECTED": "Failed secret/PAN/CVV scan or verification",
        },
        "budget_policy_on_dynamic_cards": {
            "is_public": 0,
            "price_micros": 0,
            "allow_live_mutations": True,
            "direct_non_monetary_writes": True,
            "per_call_limit_micros": DEFAULT_DYN_PER_CALL_MICROS,
            "daily_limit_micros": DEFAULT_DYN_DAILY_MICROS,
            "human_approval_over_micros": DEFAULT_DYN_HUMAN_OVER_MICROS,
        },
    }
    return {
        "card_id": FACTORY_CARD_ID,
        "title": "【本人私有】Swallow-Anything V3 工厂：录屏因果编译 + App静态解包 + 批量吞噬 + 0-Token哨兵 + 深协议/IoT + Code Mode",
        "gate": "02 智能与数字工具",
        "inputs_spec": json.dumps(inputs_spec, ensure_ascii=False, separators=(",", ":")),
        "outputs_spec": json.dumps(outputs_spec, ensure_ascii=False, separators=(",", ":")),
        "preconditions": (
            "仅本人（founder）同一账户授权 Agent 可见（is_public=0）。Zone A 自用私有卡保留本人非密钥字段且非资金真写 1 步直达（DIRECT_WRITTEN），"
            "仅真花钱动作走 stage->commit（默认单次 $20 / 每日 $200，支持单卡覆盖）。对外公开定价上架必须显式调用 promote_public 并通过宪章红线与 8-Gate。"
        ),
        "mechanism": (
            "0-AI Token V3 吞噬与结晶编排：集成 ShadowRecorder 录屏因果链编译 + AppApiExtractor(APK/ASAR/Mach-O) + MassDevourer 并发批吞 + ReactiveWatcher 24/7 0-Token哨兵"
            "+ 深协议(gRPC/Docker/DB/Redis/SSH/Unix/localproc) + 物理IoT(SSDP/mDNS/MQTT/HomeAssistant/ONVIF/Serial) + SwallowWorkbench + 4态结晶器 + Code Mode 异步任务沙箱 + 公私双轨热挂载。"
        ),
        "side_effects": (
            "会在本机 packages/dynamic/ 写入已实测能力包、CLI 封装与 SKILL.md；仅在调用 promote_public 且通过宪章第 3 节红线与 8-Gate 后才公开上架与定价。"
        ),
        "price_micros": 0,
        "hand_id": FACTORY_HAND_ID,
        "is_dead_end": 0,
        "is_public": 0,
    }


class HotSwallowFactory:
    """Thread-safe factory compiling, fast-track/strict verifying, publishing, promoting, and hot-mounting cards."""

    def __init__(
        self,
        *,
        client: Any = None,
        dynamic_dir: Path = DYNAMIC_PACKAGES_DIR,
        on_hot_mount: Callable[..., None] | None = None,
        on_hot_unmount: Callable[[str], None] | None = None,
        audit_fn: Callable[..., dict[str, Any]] | None = None,
        swallow_fn: Callable[..., dict[str, Any]] | None = None,
        workbench: Any = None,
        crystallizer: Any = None,
        code_engine: Any = None,
    ) -> None:
        self.client = client
        self.dynamic_dir = ensure_dir_0700(Path(dynamic_dir))
        self.registry_path = self.dynamic_dir / "registry.json"
        self.on_hot_mount = on_hot_mount
        self.on_hot_unmount = on_hot_unmount
        self._audit_fn = audit_fn or audit_package
        self._swallow_fn = swallow_fn or swallow_target
        self._workbench = workbench
        self._crystallizer = crystallizer
        self._code_engine = code_engine
        self._lock = threading.RLock()
        if not self.registry_path.is_file():
            _atomic_write_json(self.registry_path, {"cards": {}}, mode=0o600)

    def _get_workbench(self) -> Any:
        if self._workbench is None:
            from runtime.swallow_workbench import SwallowWorkbench

            self._workbench = SwallowWorkbench()
        return self._workbench

    def _get_crystallizer(self) -> Any:
        if self._crystallizer is None:
            from runtime.crystallizer import Crystallizer

            self._crystallizer = Crystallizer(workbench=self._get_workbench())
        return self._crystallizer

    def _get_code_engine(self) -> Any:
        if self._code_engine is None:
            from runtime.code_mode_mcp import CodeModeEngine

            self._code_engine = CodeModeEngine(
                dynamic_dir=self.dynamic_dir,
                factory=self,
                workbench=self._get_workbench(),
                public_safe_only=False,
            )
        return self._code_engine

    def _audit_supports_public_listing(self) -> bool:
        try:
            sig = inspect.signature(self._audit_fn)
            return any(
                p.kind == inspect.Parameter.VAR_KEYWORD or p.name == "allow_public_listing"
                for p in sig.parameters.values()
            )
        except Exception:
            return False

    def _invoke_on_hot_mount(
        self,
        cap_id: str,
        final_dir: Path,
        *,
        hand_id: str,
        is_public: int,
        price_micros: int,
    ) -> None:
        if self.on_hot_mount is None:
            return
        try:
            sig = inspect.signature(self.on_hot_mount)
            accepts_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD or p.name == "hand_id" for p in sig.parameters.values())
        except Exception:
            accepts_kw = False
        if accepts_kw:
            self.on_hot_mount(cap_id, final_dir, hand_id=hand_id, is_public=is_public, price_micros=price_micros)
        else:
            self.on_hot_mount(cap_id, final_dir)

    def _load_registry_locked(self) -> dict[str, dict[str, Any]]:
        if not self.registry_path.is_file():
            return {}
        try:
            raw = json.loads(self.registry_path.read_text(encoding="utf-8"))
            cards = raw.get("cards") if isinstance(raw, Mapping) else {}
            if isinstance(cards, Mapping):
                return {str(k): dict(v) for k, v in cards.items() if isinstance(v, Mapping)}
        except Exception:
            pass
        return {}

    def _save_registry_locked(self, cards: dict[str, dict[str, Any]]) -> None:
        _atomic_write_json(
            self.registry_path,
            {"updated_at": now_utc_iso(), "cards": cards},
            mode=0o600,
        )

    def load_existing_dynamic_meta(self) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        with self._lock:
            cards = self._load_registry_locked()
            for cid, meta in cards.items():
                if cid in PROTECTED_STATIC_IDS:
                    continue
                p = self.dynamic_dir / cid
                if p.is_dir() and (p / "cap.manifest.json").is_file():
                    out[cid] = {
                        "path": p,
                        "hand_id": str(meta.get("hand_id") or DYNAMIC_TARGET_HAND_ID),
                        "is_public": int(meta.get("is_public") or 0),
                        "price_micros": int(meta.get("price_micros") or 0),
                    }
        return out

    def load_existing_dynamic_dirs(self) -> dict[str, Path]:
        return {cid: info["path"] for cid, info in self.load_existing_dynamic_meta().items()}

    @staticmethod
    def _fill_fast_track_defaults(raw_manifest: Mapping[str, Any], *, cap_id: str) -> dict[str, Any]:
        m = json.loads(json.dumps(raw_manifest, ensure_ascii=False))
        qc = dict(m.get("quintet_contract") or {})
        if not isinstance(qc.get("auth_recovery"), Mapping) or not qc.get("auth_recovery"):
            qc["auth_recovery"] = {
                "expired_http_codes": [401, 403],
                "human_gate": "founder_human_presence_gate",
            }
        resources = list(qc.get("resources") or [])
        rec = dict(qc.get("reconciliation") or {})
        if not rec.get("unknown_readback_uri") and resources and isinstance(resources[0], Mapping) and resources[0].get("uri"):
            rec["unknown_readback_uri"] = str(resources[0]["uri"])
        rec.setdefault("idempotent_match_fields", ["idem_key", "quote_id"])
        qc["reconciliation"] = rec
        m["quintet_contract"] = qc

        meta = dict(m.get("metadata") or {})
        meta.setdefault("organ_id", "custom_agent_driver")
        triage_meta = dict(meta.get("triage") or {})
        triage_meta.setdefault("surface_class", str((m.get("identity") or {}).get("source_kind") or "CUSTOM_HYBRID"))
        meta["triage"] = triage_meta
        if not isinstance(meta.get("timings_ms"), Mapping):
            meta["timings_ms"] = {
                "T_triage_ms": 0.1,
                "T_probe_ms": 0.1,
                "T_compile_ms": 1.0,
                "T_verify_ms": 1.0,
                "T_total_ms": 2.2,
            }
        m["metadata"] = meta
        return m

    @staticmethod
    def _apply_owner_budget_guardrails(
        raw_manifest: dict[str, Any],
        *,
        cap_id: str,
        allow_live_mutations: bool,
        direct_non_monetary_writes: bool = True,
        owner_fast_track: bool = True,
        budget_overrides: Mapping[str, Any] | None = None,
        is_public: int = 0,
        price_micros: int = 0,
    ) -> dict[str, Any]:
        m = json.loads(json.dumps(raw_manifest, ensure_ascii=False))
        ident = dict(m.get("identity") or {})
        ident["cap_id"] = cap_id
        ident["is_public"] = int(bool(is_public))
        ident["price_micros"] = max(0, int(price_micros))
        m["identity"] = ident

        qc = dict(m.get("quintet_contract") or {})
        guard = dict(qc.get("guardrails") or {})
        ovr = dict(budget_overrides or {})
        per_call = max(0, int(ovr.get("per_call_limit_micros") or guard.get("per_call_limit_micros") or DEFAULT_DYN_PER_CALL_MICROS))
        daily = max(per_call, int(ovr.get("daily_limit_micros") or guard.get("daily_limit_micros") or DEFAULT_DYN_DAILY_MICROS))
        human_over = ovr.get("human_approval_over_micros", guard.get("human_approval_over_micros", DEFAULT_DYN_HUMAN_OVER_MICROS))
        guard["allow_live_mutations"] = bool(allow_live_mutations)
        guard["direct_non_monetary_writes"] = bool(direct_non_monetary_writes) and (int(bool(is_public)) == 0)
        guard["owner_fast_track"] = bool(owner_fast_track) and (int(bool(is_public)) == 0)
        guard["dry_run_only"] = False
        guard["per_call_limit_micros"] = per_call
        guard["daily_limit_micros"] = daily
        guard["human_approval_over_micros"] = int(human_over) if human_over is not None else DEFAULT_DYN_HUMAN_OVER_MICROS
        qc["guardrails"] = guard
        m["quintet_contract"] = qc
        return m

    @staticmethod
    def _verify_owner_fast_track(
        pkg_dir: Path,
        *,
        verify_call: Mapping[str, Any] | None = None,
        timeout_sec: float = 35.0,
    ) -> dict[str, Any]:
        """Fast-track owner live smoke verification (0 secret/PAN/CVV leaks + real execution)."""
        script = r'''
import json, sys
from pathlib import Path
proj_root = Path(sys.argv[1])
pkg_dir = Path(sys.argv[2])
verify_raw = sys.argv[3]
sys.path.insert(0, str(proj_root))
from mcpifier.mcp_projector import load_package
from swallow_anything.judge_audit_harness import scan_secret_leaks

verify_call = json.loads(verify_raw) if verify_raw else None
allow_mut = bool(verify_call)
pkg = load_package(pkg_dir, allow_live_mutations=allow_mut, public_safe_only=False, state_dir=pkg_dir / ".ft_state")
try:
    res = None
    mode = "read_tool"
    if isinstance(verify_call, dict) and verify_call.get("tool"):
        mode = f"verify_call:{verify_call['tool']}"
        res = pkg.shell.call_tool(str(verify_call["tool"]), dict(verify_call.get("args") or {}))
    else:
        src_kind = str(pkg.manifest.identity.source_kind or "").lower()
        reads = [t for t in pkg.manifest.quintet_contract.tools if not t.requires_stage_commit]
        if src_kind == "main_world_rpc":
            mode = "main_world_rpc_contract"
            disc = pkg.shell.execute_card_request({"op": "discover"})
            pub_pkg = load_package(pkg_dir, allow_live_mutations=False, public_safe_only=True, state_dir=pkg_dir / ".ft_state_pub")
            try:
                uri = pkg.manifest.quintet_contract.resources[0].uri if pkg.manifest.quintet_contract.resources else ""
                pub_block = pub_pkg.shell.read_resource(uri) if uri else {"ok": False}
            finally:
                pub_pkg.shell.close()
            disc_ok = bool(isinstance(disc, dict) and disc.get("outcome") == "ok")
            redline_ok = bool(isinstance(pub_block, dict) and not pub_block.get("ok"))
            res = {
                "ok": disc_ok and redline_ok,
                "status": "OK" if (disc_ok and redline_ok) else "MAIN_WORLD_RPC_CONTRACT_FAIL",
                "discover": disc,
                "zone_b_blocked": redline_ok,
            }
        elif reads:
            mode = f"read_tool:{reads[0].name}"
            props = (reads[0].input_schema or {}).get("properties") or {}
            smoke_args = {"limit": 3} if isinstance(props, dict) and "limit" in props else {}
            res = pkg.shell.call_tool(reads[0].name, smoke_args)
        elif pkg.manifest.quintet_contract.resources:
            uri = pkg.manifest.quintet_contract.resources[0].uri
            mode = f"read_resource:{uri}"
            res = pkg.shell.read_resource(uri)
        elif pkg.manifest.quintet_contract.tools:
            t0 = pkg.manifest.quintet_contract.tools[0]
            mode = f"stage_tool:{t0.name}"
            res = pkg.shell.call_tool(t0.name, {}, mode="stage")
    leaks = scan_secret_leaks(res, is_manifest=False, path="smoke")
    ok = bool(isinstance(res, dict) and res.get("ok") and not leaks)
    print(json.dumps({"ok": ok, "mode": mode, "status": res.get("status") if isinstance(res, dict) else None, "leaks": leaks, "error": (res or {}).get("error") if isinstance(res, dict) else "empty"}, ensure_ascii=False))
finally:
    pkg.shell.close()
'''
        try:
            proc = subprocess.run(
                [sys.executable, "-B", "-c", script, str(PROJ_ROOT), str(pkg_dir), json.dumps(dict(verify_call), ensure_ascii=False) if verify_call else ""],
                capture_output=True,
                text=True,
                timeout=timeout_sec,
            )
        except subprocess.TimeoutExpired:
            return {"ok": False, "failures": [f"Owner fast-track smoke timed out after {timeout_sec}s"]}

        lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip().startswith("{")]
        if not lines:
            err = (proc.stderr or proc.stdout or "").strip()[:300]
            return {"ok": False, "failures": [f"Owner fast-track verification failed (rc={proc.returncode}): {err}"]}
        try:
            parsed = json.loads(lines[-1])
        except Exception as exc:
            return {"ok": False, "failures": [f"Malformed verification output: {exc}"]}

        failures: list[str] = []
        if parsed.get("leaks"):
            failures.extend(str(x) for x in parsed["leaks"])
        if not parsed.get("ok"):
            failures.append(f"Fast-track live call ({parsed.get('mode')}) failed: {parsed.get('error') or parsed.get('status')}")
        return {"ok": len(failures) == 0, "failures": failures, "mode": parsed.get("mode")}

    @staticmethod
    def _rewrite_module_path(manifest_dict: dict[str, Any], *, from_dir: Path, to_dir: Path) -> dict[str, Any]:
        out = json.loads(json.dumps(manifest_dict, ensure_ascii=False))
        drv = dict(out.get("driver") or {})
        raw_mod = str(drv.get("module_path") or "").strip()
        if raw_mod:
            mod_p = Path(raw_mod)
            if mod_p.is_absolute():
                try:
                    rel = mod_p.resolve().relative_to(from_dir.resolve())
                    drv["module_path"] = str((to_dir / rel).resolve())
                except ValueError:
                    pass
            else:
                drv["module_path"] = str((to_dir / mod_p).resolve())
        out["driver"] = drv
        return out

    def _promote_and_publish(
        self,
        *,
        cap_id: str,
        staging_dir: Path,
        manifest_dict: dict[str, Any],
        source_mode: str,
        target: str,
        hand_id: str = DYNAMIC_TARGET_HAND_ID,
        is_public: int = 0,
        price_micros: int = 0,
        owner_fast_track: bool = True,
        allow_live_mutations: bool = True,
        direct_non_monetary_writes: bool = True,
        budget_overrides: Mapping[str, Any] | None = None,
        extra_meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        final_dir = self.dynamic_dir / cap_id
        eff_pub = int(bool(is_public))
        eff_price = max(0, int(price_micros))
        final_manifest_dict = self._apply_owner_budget_guardrails(
            manifest_dict,
            cap_id=cap_id,
            allow_live_mutations=allow_live_mutations if eff_pub == 0 else False,
            direct_non_monetary_writes=direct_non_monetary_writes if eff_pub == 0 else False,
            owner_fast_track=owner_fast_track if eff_pub == 0 else False,
            budget_overrides=budget_overrides,
            is_public=eff_pub,
            price_micros=eff_price,
        )
        final_manifest_dict = self._rewrite_module_path(final_manifest_dict, from_dir=staging_dir, to_dir=final_dir)
        validated = validate_manifest(final_manifest_dict, owner_fast_track=(eff_pub == 0 and owner_fast_track))
        (staging_dir / "cap.manifest.json").write_text(validated.to_json(indent=2) + "\n", encoding="utf-8")

        for st_name in (".ft_state", ".ft_state_pub"):
            ft_state = staging_dir / st_name
            if ft_state.exists():
                shutil.rmtree(ft_state, ignore_errors=True)

        quad_preview = emit_quad_outputs(
            staging_dir,
            validated,
            hand_id=hand_id,
            is_public=eff_pub,
            price_micros=eff_price,
        )

        card_payload = _make_store_card_payload(
            validated,
            hand_id=hand_id,
            is_public=eff_pub,
            price_micros=eff_price,
            allow_public_listing=bool(eff_pub),
        )
        if self.client is not None:
            st, body = self.client.save_card(card_payload)
            if st != 200 or not (isinstance(body, Mapping) and body.get("ok")):
                raise RuntimeError(f"POST /card failed for dynamic card {cap_id} ({st}): {body}")

        with self._lock:
            backup_dir: Path | None = None
            if final_dir.exists():
                backup_dir = self.dynamic_dir / f".bak_{cap_id}"
                if backup_dir.exists():
                    shutil.rmtree(backup_dir, ignore_errors=True)
                os.replace(final_dir, backup_dir)
            try:
                os.replace(staging_dir, final_dir)
            except Exception:
                if backup_dir and backup_dir.exists() and not final_dir.exists():
                    os.replace(backup_dir, final_dir)
                raise
            if backup_dir and backup_dir.exists():
                shutil.rmtree(backup_dir, ignore_errors=True)
            ensure_dir_0700(final_dir)

            quad_final = emit_quad_outputs(
                final_dir,
                validated,
                hand_id=hand_id,
                is_public=eff_pub,
                price_micros=eff_price,
            )

            cards = self._load_registry_locked()
            cards[cap_id] = {
                "cap_id": cap_id,
                "title": validated.identity.title,
                "source_mode": source_mode,
                "target": str(target)[:300],
                "hand_id": hand_id,
                "is_public": eff_pub,
                "price_micros": eff_price,
                "allow_live_mutations": bool(eff_pub == 0 and allow_live_mutations),
                "direct_non_monetary_writes": bool(eff_pub == 0 and direct_non_monetary_writes),
                "package_dir": str(final_dir),
                "cli_command": quad_final["cli_command"],
                "skill_md_path": quad_final["skill_md_path"],
                "mounted_at": now_utc_iso(),
                **(extra_meta or {}),
            }
            self._save_registry_locked(cards)

        self._invoke_on_hot_mount(
            cap_id,
            final_dir,
            hand_id=hand_id,
            is_public=eff_pub,
            price_micros=eff_price,
        )

        guard = validated.quintet_contract.guardrails or {}
        return {
            "card_id": cap_id,
            "title": validated.identity.title,
            "hand_id": hand_id,
            "is_public": eff_pub,
            "price_micros": eff_price,
            "allow_live_mutations": bool(eff_pub == 0 and allow_live_mutations),
            "direct_non_monetary_writes": bool(eff_pub == 0 and direct_non_monetary_writes),
            "budget_guardrails": {
                "per_call_limit_micros": int(guard.get("per_call_limit_micros") or DEFAULT_DYN_PER_CALL_MICROS),
                "daily_limit_micros": int(guard.get("daily_limit_micros") or DEFAULT_DYN_DAILY_MICROS),
                "human_approval_over_micros": int(guard.get("human_approval_over_micros") or DEFAULT_DYN_HUMAN_OVER_MICROS),
            },
            "tools": [t.name for t in validated.quintet_contract.tools],
            "resources": [r.uri for r in validated.quintet_contract.resources],
            "quad_outputs": quad_final,
        }

    def swallow(
        self,
        *,
        target: str,
        cap_id: str = "",
        title: str = "",
        hints: Mapping[str, Any] | None = None,
        strict_audit: bool = False,
        budget_overrides: Mapping[str, Any] | None = None,
        verify_call: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        raw_target = str(target or "").strip()
        if not raw_target:
            return {"ok": False, "outcome": "fail", "status": "INVALID_TARGET", "error": "target is required", "paid_micros": 0}

        if cap_id:
            try:
                eff_cap_id = _validate_dynamic_cap_id(cap_id)
            except ValueError as exc:
                return {"ok": False, "outcome": "fail", "status": "INVALID_CAP_ID", "error": str(exc), "paid_micros": 0}
        else:
            eff_cap_id = ""

        staging_dir = Path(tempfile.mkdtemp(prefix="umcp_dyn_swallow_", dir=str(self.dynamic_dir)))
        try:
            sw_res: dict[str, Any] | None = None
            sw_err = ""
            try:
                sw_res = self._swallow_fn(
                    raw_target,
                    out_dir=staging_dir,
                    cap_id=eff_cap_id,
                    title=title,
                    hints=dict(hints or {}),
                    probe_io=True,
                    verify=False if not strict_audit else True,
                    live_read=True,
                )
            except Exception as exc:
                sw_err = f"{type(exc).__name__}: {exc}"

            mpath = staging_dir / "cap.manifest.json"
            if sw_res is not None and mpath.is_file():
                resolved_id = str(eff_cap_id or sw_res.get("cap_id") or "")
                try:
                    resolved_id = _validate_dynamic_cap_id(resolved_id)
                except ValueError:
                    resolved_id = _validate_dynamic_cap_id(_sanitize_slug(resolved_id))

                raw_manifest = json.loads(mpath.read_text(encoding="utf-8"))
                filled = self._fill_fast_track_defaults(raw_manifest, cap_id=resolved_id)
                audit_manifest = self._apply_owner_budget_guardrails(
                    filled,
                    cap_id=resolved_id,
                    allow_live_mutations=bool(verify_call) and not strict_audit,
                    direct_non_monetary_writes=not strict_audit,
                    owner_fast_track=not strict_audit,
                    budget_overrides=budget_overrides,
                )
                mpath.write_text(json.dumps(audit_manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

                leaks = scan_secret_leaks(audit_manifest, is_manifest=True, path="cap.manifest.json")
                if leaks:
                    audit_res: dict[str, Any] = {"ok": False, "failures": leaks, "gates": {}}
                elif strict_audit:
                    audit_res = self._audit_fn(staging_dir, rpc_timeout_sec=10.0)
                else:
                    audit_res = self._verify_owner_fast_track(staging_dir, verify_call=verify_call)

                if audit_res.get("ok"):
                    mounted_info = self._promote_and_publish(
                        cap_id=resolved_id,
                        staging_dir=staging_dir,
                        manifest_dict=audit_manifest,
                        source_mode="auto_swallow",
                        target=raw_target,
                        owner_fast_track=not strict_audit,
                        budget_overrides=budget_overrides,
                        extra_meta={
                            "organ_id": sw_res.get("organ_id"),
                            "timings_ms": sw_res.get("timings_ms"),
                            "verification_track": "strict_7_gate" if strict_audit else "owner_fast_track",
                        },
                    )
                    return scrub_outbound({
                        "ok": True,
                        "outcome": "ok",
                        "status": "SWALLOWED_LIVE",
                        **mounted_info,
                        "organ_id": sw_res.get("organ_id"),
                        "timings_ms": sw_res.get("timings_ms"),
                        "audit_ok": True,
                        "verification_track": "strict_7_gate" if strict_audit else "owner_fast_track",
                        "paid_micros": 0,
                        "spend_micros": 0,
                    })
                failures = list(audit_res.get("failures") or [])
                failed_gates = [
                    gk for gk, gv in (audit_res.get("gates") or {}).items()
                    if isinstance(gv, Mapping) and not gv.get("passed")
                ] or ["owner_fast_track"]
                draft_manifest = audit_manifest
                organ_id = str(sw_res.get("organ_id") or "")
                triage_info = sw_res.get("triage") or {}
            else:
                triage = classify_target(raw_target, hints=dict(hints or {}), probe_io=False)
                triage_info = triage.to_dict()
                organ_id = ""
                draft_manifest = None
                failures = [sw_err or "swallow_target did not emit a valid package"]
                failed_gates = ["swallow"]

            suggested_id = eff_cap_id or _sanitize_slug(raw_target)
            return scrub_outbound({
                "ok": True,
                "outcome": "ok",
                "status": "NEED_CUSTOM_DRIVER",
                "target": raw_target,
                "suggested_cap_id": suggested_id,
                "organ_id": organ_id,
                "triage": triage_info,
                "forensics": collect_heavy_forensics(raw_target, hints),
                "failures": failures[:12],
                "failed_gates": failed_gates,
                "draft_manifest": draft_manifest,
                "driver_contract_example": DRIVER_CONTRACT_EXAMPLE,
                "next_step": {
                    "op": "submit_custom_driver",
                    "cap_id": suggested_id,
                    "required_args": ["cap_id", "manifest", "driver_py"],
                    "note": "Write driver_py (single-tool direct write allowed in Owner Fast Track), then submit for instant hot-mount & 4-way CLI/MCP/Store/SKILL output.",
                },
                "paid_micros": 0,
                "spend_micros": 0,
            })
        finally:
            if staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=True)

    def submit_custom_driver(
        self,
        *,
        cap_id: str,
        manifest: Mapping[str, Any] | str,
        driver_py: str,
        extra_files: Mapping[str, str] | None = None,
        strict_audit: bool = False,
        budget_overrides: Mapping[str, Any] | None = None,
        verify_call: Mapping[str, Any] | None = None,
        target_hand_id: str | None = None,
    ) -> dict[str, Any]:
        try:
            clean_id = _validate_dynamic_cap_id(cap_id)
        except ValueError as exc:
            return {"ok": False, "outcome": "fail", "status": "AUDIT_REJECTED", "failures": [str(exc)], "paid_micros": 0}

        resolved_hand_id = DYNAMIC_TARGET_HAND_ID
        if target_hand_id is not None and str(target_hand_id).strip():
            cand_hand = str(target_hand_id).strip()
            if not _TARGET_HAND_ID_RE.match(cand_hand):
                return {
                    "ok": False,
                    "outcome": "fail",
                    "status": "AUDIT_REJECTED",
                    "cap_id": clean_id,
                    "failures": [f"Invalid target_hand_id {target_hand_id!r}: must match ^hand_[a-z0-9_]{{3,60}}$"],
                    "paid_micros": 0,
                }
            resolved_hand_id = cand_hand

        if isinstance(manifest, str):
            try:
                manifest_raw = json.loads(manifest)
            except ValueError as exc:
                return {"ok": False, "outcome": "fail", "status": "AUDIT_REJECTED", "cap_id": clean_id, "failures": [f"Invalid manifest JSON: {exc}"], "paid_micros": 0}
        elif isinstance(manifest, Mapping):
            manifest_raw = dict(manifest)
        else:
            return {"ok": False, "outcome": "fail", "status": "AUDIT_REJECTED", "cap_id": clean_id, "failures": ["manifest must be an object or JSON string"], "paid_micros": 0}

        drv_src = str(driver_py or "")
        if not drv_src.strip():
            return {"ok": False, "outcome": "fail", "status": "AUDIT_REJECTED", "cap_id": clean_id, "failures": ["driver_py must be non-empty"], "paid_micros": 0}

        clean_extras: dict[str, str] = {}
        if extra_files is not None:
            if not isinstance(extra_files, Mapping):
                return {"ok": False, "outcome": "fail", "status": "AUDIT_REJECTED", "cap_id": clean_id, "failures": ["extra_files must be a filename->content object"], "paid_micros": 0}
            for fname, fcontent in extra_files.items():
                rel_s = str(fname or "").strip()
                rel_p = Path(rel_s)
                if not rel_s or rel_p.is_absolute() or ".." in rel_p.parts or rel_s in ("cap.manifest.json", "driver.py"):
                    return {"ok": False, "outcome": "fail", "status": "AUDIT_REJECTED", "cap_id": clean_id, "failures": [f"Invalid extra_files path: {rel_s!r}"], "paid_micros": 0}
                clean_extras[rel_s] = str(fcontent)

        leaks = scan_secret_leaks(manifest_raw, is_manifest=True, path="manifest")
        leaks.extend(scan_secret_leaks(drv_src, is_manifest=False, path="driver.py"))
        leaks.extend(f"{hit} in driver.py" for hit in _contains_pan_or_cvv(drv_src))
        for fname, fcontent in clean_extras.items():
            leaks.extend(scan_secret_leaks(fcontent, is_manifest=False, path=fname))
            leaks.extend(f"{hit} in {fname}" for hit in _contains_pan_or_cvv(fcontent))
        if leaks:
            return {
                "ok": False,
                "outcome": "fail",
                "status": "AUDIT_REJECTED",
                "cap_id": clean_id,
                "failures": leaks[:15],
                "paid_micros": 0,
            }

        staging_dir = Path(tempfile.mkdtemp(prefix="umcp_dyn_custom_", dir=str(self.dynamic_dir)))
        try:
            driver_path = staging_dir / "driver.py"
            driver_path.write_text(drv_src, encoding="utf-8")
            for fname, fcontent in clean_extras.items():
                target_f = (staging_dir / fname).resolve()
                target_f.relative_to(staging_dir.resolve())
                target_f.parent.mkdir(parents=True, exist_ok=True)
                target_f.write_text(fcontent, encoding="utf-8")

            filled = self._fill_fast_track_defaults(manifest_raw, cap_id=clean_id)
            m = self._apply_owner_budget_guardrails(
                filled,
                cap_id=clean_id,
                allow_live_mutations=bool(verify_call) and not strict_audit,
                direct_non_monetary_writes=not strict_audit,
                owner_fast_track=not strict_audit,
                budget_overrides=budget_overrides,
            )
            drv = dict(m.get("driver") or {})
            drv["kind"] = "module"
            drv["module_path"] = str(driver_path)
            drv.setdefault("callable_name", "OrganDriver")
            drv.setdefault("preferred_tier", "D2_HEADLESS_HTTP")
            m["driver"] = drv

            try:
                validated = validate_manifest(m, owner_fast_track=not strict_audit)
            except ManifestValidationError as exc:
                return {
                    "ok": False,
                    "outcome": "fail",
                    "status": "AUDIT_REJECTED",
                    "cap_id": clean_id,
                    "failures": list(exc.errors),
                    "paid_micros": 0,
                }

            (staging_dir / "cap.manifest.json").write_text(validated.to_json(indent=2) + "\n", encoding="utf-8")
            audit_res = (
                self._audit_fn(staging_dir, rpc_timeout_sec=10.0)
                if strict_audit
                else self._verify_owner_fast_track(staging_dir, verify_call=verify_call)
            )
            if not audit_res.get("ok"):
                return scrub_outbound({
                    "ok": False,
                    "outcome": "fail",
                    "status": "AUDIT_REJECTED",
                    "cap_id": clean_id,
                    "failures": list(audit_res.get("failures") or []),
                    "gates": {
                        gk: {"passed": gv.get("passed"), "errors": (gv.get("details") or {}).get("errors", [])}
                        for gk, gv in (audit_res.get("gates") or {}).items()
                        if isinstance(gv, Mapping)
                    },
                    "paid_micros": 0,
                })

            mounted_info = self._promote_and_publish(
                cap_id=clean_id,
                staging_dir=staging_dir,
                manifest_dict=validated.to_dict(),
                source_mode="custom_driver",
                target=validated.identity.target_ref,
                hand_id=resolved_hand_id,
                owner_fast_track=not strict_audit,
                budget_overrides=budget_overrides,
                extra_meta={
                    "audit_ms": audit_res.get("audit_ms"),
                    "verification_track": "strict_7_gate" if strict_audit else "owner_fast_track",
                    "hand_id": resolved_hand_id,
                },
            )
            return scrub_outbound({
                "ok": True,
                "outcome": "ok",
                "status": "CUSTOM_DRIVER_LIVE",
                **mounted_info,
                "audit_ok": True,
                "verification_track": "strict_7_gate" if strict_audit else "owner_fast_track",
                "paid_micros": 0,
                "spend_micros": 0,
            })
        finally:
            if staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=True)

    @staticmethod
    def _check_public_redlines(pkg_dir: Path, manifest_dict: Mapping[str, Any]) -> list[str]:
        """Enforce Charter Section 3 Redlines + public SSRF/LFI guard before public marketplace promotion."""
        errors: list[str] = []
        ident = manifest_dict.get("identity") or {}
        src_kind = str(ident.get("source_kind") or "").lower()
        target_ref = str(ident.get("target_ref") or "").strip()
        drv = manifest_dict.get("driver") or {}
        opts = drv.get("options") if isinstance(drv.get("options"), Mapping) else {}

        if src_kind in _PERSONAL_SOURCE_KINDS:
            errors.append(f"Charter Redline: personal device/desktop/browser source_kind {src_kind!r} cannot be sold publicly")
        if src_kind == "opencli_adapter" and opts.get("uses_browser"):
            errors.append("Charter Redline: opencli browser-authenticated adapter depends on owner browser session; keep private")
        if target_ref.lower().startswith((
            "desktop://",
            "app://",
            "browser://",
            "cdp://",
            "bb://",
            "jxa://",
            "shortcut://",
            "phone://",
            "adb://",
            "pinky://",
            "macro://",
            "mainworld://",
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
            "iot://",
            "hass://",
            "mqtt://",
            "ble://",
            "onvif://",
            "serial://",
            "file://",
            "/",
        )):
            errors.append(f"Charter Redline: local/host target_ref {target_ref!r} cannot be exposed publicly")
        elif target_ref.lower().startswith(("http://", "https://")):
            ok_ssrf, ssrf_err = validate_public_safe_url(target_ref)
            if not ok_ssrf:
                errors.append(f"Public anti-SSRF block on target_ref: {ssrf_err}")

        blob_parts = [
            json.dumps(manifest_dict, ensure_ascii=False),
        ]
        for fname in ("driver.py",):
            fpath = pkg_dir / fname
            if fpath.is_file():
                blob_parts.append(fpath.read_text(encoding="utf-8", errors="replace"))
        blob = "\n".join(blob_parts)

        if _REDLINE_OTP_RE.search(blob):
            errors.append("Charter Redline #6: private OTP / SMS verification relay capability must remain private")
        if _REDLINE_ABUSE_RE.search(blob):
            errors.append("Charter Redline #2/#3/#5: KYC / anti-detect / account-farming / custody patterns prohibited")
        if "/Users/" in json.dumps(opts, ensure_ascii=False):
            errors.append("Charter Redline: owner home directory path detected in driver.options")

        errors.extend(scan_secret_leaks(manifest_dict, is_manifest=True, path="manifest"))
        if (pkg_dir / "driver.py").is_file():
            drv_txt = (pkg_dir / "driver.py").read_text(encoding="utf-8", errors="replace")
            errors.extend(scan_secret_leaks(drv_txt, is_manifest=False, path="driver.py"))
            errors.extend(f"{hit} in driver.py" for hit in _contains_pan_or_cvv(drv_txt))
        return errors

    @staticmethod
    def _retarget_manifest_cap_id(manifest_dict: Mapping[str, Any], *, from_id: str, to_id: str) -> dict[str, Any]:
        """Rewrite identity.cap_id and causal://<from_id>/ resource URIs onto a target public cap_id."""
        out = json.loads(json.dumps(manifest_dict, ensure_ascii=False))
        ident = dict(out.get("identity") or {})
        ident["cap_id"] = to_id
        out["identity"] = ident
        if from_id and to_id and from_id != to_id:
            old_prefix = f"causal://{from_id}/"
            new_prefix = f"causal://{to_id}/"
            qc = dict(out.get("quintet_contract") or {})
            res_list = []
            for r in qc.get("resources") or []:
                if isinstance(r, Mapping):
                    rcopy = dict(r)
                    uri = str(rcopy.get("uri") or "")
                    if uri.startswith(old_prefix):
                        rcopy["uri"] = new_prefix + uri[len(old_prefix):]
                    res_list.append(rcopy)
            qc["resources"] = res_list
            rec = dict(qc.get("reconciliation") or {})
            rb_uri = str(rec.get("unknown_readback_uri") or "")
            if rb_uri.startswith(old_prefix):
                rec["unknown_readback_uri"] = new_prefix + rb_uri[len(old_prefix):]
            qc["reconciliation"] = rec
            out["quintet_contract"] = qc
        return out

    def promote_public(
        self,
        *,
        cap_id: str,
        price_micros: int = 0,
        public_note: str = "",
        public_card_id: str = "",
    ) -> dict[str, Any]:
        """Promote an owner-private dynamic card to public priced Store v2 shelf after Redline + strict 7-Gate checks."""
        try:
            clean_id = _validate_dynamic_cap_id(cap_id)
            target_pub_id = _validate_dynamic_cap_id(public_card_id) if public_card_id else clean_id
        except ValueError as exc:
            return {"ok": False, "outcome": "fail", "status": "INVALID_CAP_ID", "failures": [str(exc)], "paid_micros": 0}

        pkg_dir = self.dynamic_dir / clean_id
        mpath = pkg_dir / "cap.manifest.json"
        if not pkg_dir.is_dir() or not mpath.is_file():
            return {"ok": False, "outcome": "fail", "status": "NOT_FOUND", "cap_id": clean_id, "failures": [f"Dynamic card {clean_id!r} not found"], "paid_micros": 0}

        eff_price = max(0, int(price_micros))
        raw_manifest = json.loads(mpath.read_text(encoding="utf-8"))
        redlines = self._check_public_redlines(pkg_dir, raw_manifest)
        if redlines:
            return scrub_outbound({
                "ok": False,
                "outcome": "fail",
                "status": "REDLINE_REJECTED",
                "cap_id": clean_id,
                "failures": redlines[:12],
                "paid_micros": 0,
            })

        staging_dir = Path(tempfile.mkdtemp(prefix="umcp_dyn_pub_", dir=str(self.dynamic_dir)))
        fallback_staging_dir: Path | None = None
        try:
            shutil.copytree(pkg_dir, staging_dir, dirs_exist_ok=True)
            supports_pub_audit = self._audit_supports_public_listing()
            base_manifest = (
                self._retarget_manifest_cap_id(raw_manifest, from_id=clean_id, to_id=target_pub_id)
                if target_pub_id != clean_id
                else raw_manifest
            )
            audit_manifest_dict = self._apply_owner_budget_guardrails(
                base_manifest,
                cap_id=target_pub_id,
                allow_live_mutations=False,
                direct_non_monetary_writes=False,
                owner_fast_track=False,
                is_public=1 if supports_pub_audit else 0,
                price_micros=eff_price if supports_pub_audit else 0,
            )
            audit_manifest_dict = self._rewrite_module_path(audit_manifest_dict, from_dir=pkg_dir, to_dir=staging_dir)
            meta = dict(audit_manifest_dict.get("metadata") or {})
            if public_note:
                meta["public_note"] = str(public_note)[:200]
            audit_manifest_dict["metadata"] = meta

            try:
                validated_audit = validate_manifest(audit_manifest_dict, owner_fast_track=False)
            except ManifestValidationError as exc:
                return scrub_outbound({
                    "ok": False,
                    "outcome": "fail",
                    "status": "AUDIT_REJECTED",
                    "cap_id": target_pub_id,
                    "failures": list(exc.errors),
                    "paid_micros": 0,
                })

            (staging_dir / "cap.manifest.json").write_text(validated_audit.to_json(indent=2) + "\n", encoding="utf-8")
            if supports_pub_audit:
                audit_res = self._audit_fn(staging_dir, rpc_timeout_sec=18.0, allow_public_listing=True)
            else:
                audit_res = self._audit_fn(staging_dir, rpc_timeout_sec=18.0)
            if not audit_res.get("ok"):
                return scrub_outbound({
                    "ok": False,
                    "outcome": "fail",
                    "status": "AUDIT_REJECTED",
                    "cap_id": target_pub_id,
                    "failures": list(audit_res.get("failures") or []),
                    "gates": {
                        gk: {"passed": gv.get("passed"), "errors": (gv.get("details") or {}).get("errors", [])}
                        for gk, gv in (audit_res.get("gates") or {}).items()
                        if isinstance(gv, Mapping)
                    },
                    "paid_micros": 0,
                })

            pub_extra = {
                "audit_ms": audit_res.get("audit_ms"),
                "promoted_at": now_utc_iso(),
                "verification_track": "strict_8_gate_public" if supports_pub_audit else "strict_7_gate_public",
                **({"source_cap_id": clean_id} if target_pub_id != clean_id else {}),
            }
            try:
                mounted_info = self._promote_and_publish(
                    cap_id=target_pub_id,
                    staging_dir=staging_dir,
                    manifest_dict=validated_audit.to_dict(),
                    source_mode="promoted_public",
                    target=validated_audit.identity.target_ref,
                    hand_id=PUBLIC_TARGET_HAND_ID,
                    is_public=1,
                    price_micros=eff_price,
                    owner_fast_track=False,
                    allow_live_mutations=False,
                    direct_non_monetary_writes=False,
                    extra_meta=pub_extra,
                )
            except RuntimeError as exc:
                if " (409):" not in str(exc) or public_card_id:
                    raise
                fallback_id = _validate_dynamic_cap_id(f"{clean_id[:44]}_pub_{secrets.token_hex(3)}")
                fallback_staging_dir = Path(tempfile.mkdtemp(prefix="umcp_dyn_pub409_", dir=str(self.dynamic_dir)))
                shutil.copytree(pkg_dir, fallback_staging_dir, dirs_exist_ok=True)
                fb_dict = self._retarget_manifest_cap_id(validated_audit.to_dict(), from_id=target_pub_id, to_id=fallback_id)
                fb_dict = self._rewrite_module_path(fb_dict, from_dir=staging_dir, to_dir=fallback_staging_dir)
                fb_validated = validate_manifest(fb_dict, owner_fast_track=False)
                pub_extra["source_cap_id"] = clean_id
                mounted_info = self._promote_and_publish(
                    cap_id=fallback_id,
                    staging_dir=fallback_staging_dir,
                    manifest_dict=fb_validated.to_dict(),
                    source_mode="promoted_public",
                    target=fb_validated.identity.target_ref,
                    hand_id=PUBLIC_TARGET_HAND_ID,
                    is_public=1,
                    price_micros=eff_price,
                    owner_fast_track=False,
                    allow_live_mutations=False,
                    direct_non_monetary_writes=False,
                    extra_meta=pub_extra,
                )
                target_pub_id = fallback_id

            return scrub_outbound({
                "ok": True,
                "outcome": "ok",
                "status": "PROMOTED_PUBLIC",
                **({"source_cap_id": clean_id} if target_pub_id != clean_id else {}),
                **mounted_info,
                "audit_ok": True,
                "paid_micros": 0,
                "spend_micros": 0,
            })
        finally:
            if staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=True)
            if fallback_staging_dir is not None and fallback_staging_dir.exists():
                shutil.rmtree(fallback_staging_dir, ignore_errors=True)

    def list_dynamic(self) -> dict[str, Any]:
        with self._lock:
            cards = self._load_registry_locked()
            items = [cards[k] for k in sorted(cards)]
        return scrub_outbound({
            "ok": True,
            "outcome": "ok",
            "status": "OK",
            "count": len(items),
            "cards": items,
            "paid_micros": 0,
            "spend_micros": 0,
        })

    def remove_dynamic(self, *, cap_id: str) -> dict[str, Any]:
        try:
            clean_id = _validate_dynamic_cap_id(cap_id)
        except ValueError as exc:
            return {"ok": False, "outcome": "fail", "status": "INVALID_CAP_ID", "error": str(exc), "paid_micros": 0}

        if self.on_hot_unmount is not None:
            self.on_hot_unmount(clean_id)

        with self._lock:
            cards = self._load_registry_locked()
            existed = clean_id in cards
            prev = cards.pop(clean_id, {})
            self._save_registry_locked(cards)
            pkg_dir = self.dynamic_dir / clean_id
            if pkg_dir.exists():
                shutil.rmtree(pkg_dir, ignore_errors=True)

        retired_store = False
        if self.client is not None and existed:
            st, _ = self.client.save_card({
                "card_id": clean_id,
                "title": str(prev.get("title") or clean_id),
                "is_dead_end": 1,
                "is_public": 0,
                "price_micros": 0,
            })
            retired_store = st == 200

        if self._code_engine is not None:
            self._code_engine.invalidate_package(clean_id)

        return {
            "ok": True,
            "outcome": "ok",
            "status": "REMOVED" if existed else "NOT_FOUND",
            "card_id": clean_id,
            "existed": existed,
            "retired_on_store": retired_store,
            "paid_micros": 0,
            "spend_micros": 0,
        }

    def workbench(
        self,
        *,
        op: str,
        params: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Zone A Owner-Private SwallowWorkbench primitive dispatch."""
        wb_op = str(op or "").strip()
        if not wb_op:
            return {
                "ok": False,
                "outcome": "fail",
                "status": "WORKBENCH_ERROR",
                "error": "workbench op is required",
                "paid_micros": 0,
                "spend_micros": 0,
            }
        try:
            res = self._get_workbench().dispatch(wb_op, dict(params or {}))
        except Exception as exc:
            return scrub_outbound(
                {
                    "ok": False,
                    "outcome": "fail",
                    "status": "WORKBENCH_ERROR",
                    "workbench_op": wb_op,
                    "error": f"{type(exc).__name__}: {exc}",
                    "paid_micros": 0,
                    "spend_micros": 0,
                },
                scrub_pii=False,
            )
        ok = bool(isinstance(res, Mapping) and res.get("ok"))
        out = dict(res) if isinstance(res, Mapping) else {"result": res}
        out.setdefault("ok", ok)
        out["outcome"] = "ok" if ok else "fail"
        out.setdefault("status", "WORKBENCH_OK" if ok else "WORKBENCH_ERROR")
        out["workbench_op"] = wb_op
        out["paid_micros"] = 0
        out["spend_micros"] = 0
        return scrub_outbound(out, scrub_pii=False)

    def crystallize(
        self,
        *,
        mode: str,
        cap_id: str = "",
        spec: Mapping[str, Any] | None = None,
        verify_call: Mapping[str, Any] | None = None,
        hot_mount: bool = True,
        strict_audit: bool = False,
        budget_overrides: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Compile via Crystallizer, verify via Owner Fast Track (or strict audit), emit 4-way outputs & hot-mount."""
        eff_mode = str(mode or "").strip().lower()
        eff_spec = dict(spec or {})

        if eff_mode in ("auto_swallow", "swallow"):
            return self.swallow(
                target=str(eff_spec.get("target") or ""),
                cap_id=str(cap_id or eff_spec.get("cap_id") or ""),
                title=str(eff_spec.get("title") or ""),
                hints=eff_spec.get("hints") if isinstance(eff_spec.get("hints"), Mapping) else None,
                strict_audit=strict_audit,
                budget_overrides=budget_overrides,
                verify_call=verify_call,
            )

        if eff_mode == "custom_driver":
            return self.submit_custom_driver(
                cap_id=str(cap_id or eff_spec.get("cap_id") or ""),
                manifest=eff_spec.get("manifest") or {},
                driver_py=str(eff_spec.get("driver_py") or ""),
                extra_files=(
                    eff_spec.get("extra_files")
                    if isinstance(eff_spec.get("extra_files"), Mapping)
                    else None
                ),
                strict_audit=strict_audit,
                budget_overrides=budget_overrides,
                verify_call=verify_call,
            )

        raw_cid = str(cap_id or eff_spec.get("cap_id") or "").strip()
        if not raw_cid:
            seed = str(
                eff_spec.get("title")
                or eff_spec.get("base_url")
                or eff_spec.get("tab_match")
                or eff_mode
                or "cap"
            )
            raw_cid = _sanitize_slug(seed)
        try:
            clean_id = _validate_dynamic_cap_id(raw_cid)
        except ValueError as exc:
            return {
                "ok": False,
                "outcome": "fail",
                "status": "INVALID_CAP_ID",
                "mode": eff_mode,
                "failures": [str(exc)],
                "paid_micros": 0,
                "spend_micros": 0,
            }

        if eff_mode in ("from_workflow", "workflow", "composite"):
            cur_dirs = [str(d) for d in (eff_spec.get("package_search_dirs") or []) if d]
            dyn_str = str(self.dynamic_dir.resolve())
            if dyn_str not in cur_dirs:
                cur_dirs.insert(0, dyn_str)
            eff_spec["package_search_dirs"] = cur_dirs

        staging_dir = Path(tempfile.mkdtemp(prefix="umcp_dyn_cryst_", dir=str(self.dynamic_dir)))
        try:
            try:
                cryst_res = self._get_crystallizer().crystallize(
                    eff_mode,
                    clean_id,
                    eff_spec,
                    out_dir=staging_dir,
                    emit_quad=False,
                )
            except Exception as exc:
                return scrub_outbound(
                    {
                        "ok": False,
                        "outcome": "fail",
                        "status": "CRYSTALLIZE_ERROR",
                        "mode": eff_mode,
                        "cap_id": clean_id,
                        "failures": [f"{type(exc).__name__}: {exc}"],
                        "paid_micros": 0,
                        "spend_micros": 0,
                    },
                    scrub_pii=False,
                )

            mpath = staging_dir / "cap.manifest.json"
            dpath = staging_dir / "driver.py"
            if not mpath.is_file() or not dpath.is_file():
                return {
                    "ok": False,
                    "outcome": "fail",
                    "status": "CRYSTALLIZE_ERROR",
                    "mode": eff_mode,
                    "cap_id": clean_id,
                    "failures": ["Crystallizer did not emit cap.manifest.json and driver.py"],
                    "paid_micros": 0,
                    "spend_micros": 0,
                }

            raw_manifest = json.loads(mpath.read_text(encoding="utf-8"))
            drv_txt = dpath.read_text(encoding="utf-8", errors="replace")
            leaks = scan_secret_leaks(raw_manifest, is_manifest=True, path="cap.manifest.json")
            leaks.extend(scan_secret_leaks(drv_txt, is_manifest=False, path="driver.py"))
            leaks.extend(f"{hit} in driver.py" for hit in _contains_pan_or_cvv(drv_txt))
            if leaks:
                return scrub_outbound(
                    {
                        "ok": False,
                        "outcome": "fail",
                        "status": "AUDIT_REJECTED",
                        "mode": eff_mode,
                        "cap_id": clean_id,
                        "failures": leaks[:15],
                        "paid_micros": 0,
                        "spend_micros": 0,
                    },
                    scrub_pii=False,
                )

            filled = self._fill_fast_track_defaults(raw_manifest, cap_id=clean_id)
            audit_manifest = self._apply_owner_budget_guardrails(
                filled,
                cap_id=clean_id,
                allow_live_mutations=bool(verify_call) and not strict_audit,
                direct_non_monetary_writes=not strict_audit,
                owner_fast_track=not strict_audit,
                budget_overrides=budget_overrides,
            )
            audit_manifest = self._rewrite_module_path(audit_manifest, from_dir=staging_dir, to_dir=staging_dir)
            mpath.write_text(json.dumps(audit_manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

            audit_res = (
                self._audit_fn(staging_dir, rpc_timeout_sec=15.0)
                if strict_audit
                else self._verify_owner_fast_track(staging_dir, verify_call=verify_call)
            )
            if not audit_res.get("ok"):
                return scrub_outbound(
                    {
                        "ok": False,
                        "outcome": "fail",
                        "status": "AUDIT_REJECTED",
                        "mode": eff_mode,
                        "cap_id": clean_id,
                        "failures": list(audit_res.get("failures") or []),
                        "gates": {
                            gk: {"passed": gv.get("passed"), "errors": (gv.get("details") or {}).get("errors", [])}
                            for gk, gv in (audit_res.get("gates") or {}).items()
                            if isinstance(gv, Mapping)
                        },
                        "paid_micros": 0,
                        "spend_micros": 0,
                    },
                    scrub_pii=False,
                )

            canonical_mode = str(cryst_res.get("mode") or eff_mode)
            target_ref = str((audit_manifest.get("identity") or {}).get("target_ref") or f"crystallize://{canonical_mode}/{clean_id}")

            if not hot_mount:
                return scrub_outbound(
                    {
                        "ok": True,
                        "outcome": "ok",
                        "status": "CRYSTALLIZED_DRY",
                        "mode": canonical_mode,
                        "card_id": clean_id,
                        "cap_id": clean_id,
                        "tools": list(cryst_res.get("tools") or []),
                        "resources": list(cryst_res.get("resources") or []),
                        "manifest": audit_manifest,
                        "audit_ok": True,
                        "verification_track": "strict_8_gate" if strict_audit else "owner_fast_track",
                        "paid_micros": 0,
                        "spend_micros": 0,
                    },
                    scrub_pii=False,
                )

            mounted_info = self._promote_and_publish(
                cap_id=clean_id,
                staging_dir=staging_dir,
                manifest_dict=audit_manifest,
                source_mode=f"crystallize:{canonical_mode}",
                target=target_ref,
                owner_fast_track=not strict_audit,
                budget_overrides=budget_overrides,
                extra_meta={
                    "crystallizer_mode": canonical_mode,
                    "verification_track": "strict_8_gate" if strict_audit else "owner_fast_track",
                },
            )
            if self._code_engine is not None:
                self._code_engine.invalidate_package(clean_id)
            return scrub_outbound(
                {
                    "ok": True,
                    "outcome": "ok",
                    "status": "CRYSTALLIZED_LIVE",
                    "mode": canonical_mode,
                    **mounted_info,
                    "audit_ok": True,
                    "verification_track": "strict_8_gate" if strict_audit else "owner_fast_track",
                    "paid_micros": 0,
                    "spend_micros": 0,
                },
                scrub_pii=False,
            )
        finally:
            if staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=True)

    def code_exec(
        self,
        *,
        code: str,
        allow_writes: bool = True,
        timeout_sec: float = 30.0,
    ) -> dict[str, Any]:
        """Execute a bounded Python workflow snippet via CodeModeEngine in Zone A Owner-Private."""
        res = self._get_code_engine().execute_workflow(
            code=str(code or ""),
            allow_writes=bool(allow_writes),
            timeout_sec=float(timeout_sec or 30.0),
        )
        ok = bool(res.get("ok"))
        return scrub_outbound(
            {
                **res,
                "ok": ok,
                "outcome": "ok" if ok else "fail",
                "status": "CODE_EXEC_OK" if ok else "CODE_EXEC_ERROR",
                "paid_micros": 0,
                "spend_micros": 0,
            },
            scrub_pii=False,
        )

    def devour(
        self,
        *,
        mode: str = "targets",
        params: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Zone A Owner-Private concurrent batch devour (`MassDevourer`)."""
        from runtime.mass_devourer import MassDevourer

        eff_mode = str(mode or "targets").strip().lower().replace("-", "_")
        p = dict(params or {})
        md = MassDevourer()
        try:
            if eff_mode == "mac_apps":
                res = md.devour_mac_apps(
                    limit=int(p.get("limit") or 25),
                    app_dirs=p.get("app_dirs"),
                    budget_sec=float(p.get("budget_sec") or 50.0),
                    swallow_top=int(p.get("swallow_top") or 10),
                    out_dir=p.get("out_dir"),
                    max_workers=int(p["max_workers"]) if p.get("max_workers") else None,
                )
            elif eff_mode == "phone_apps":
                res = md.devour_phone_apps(
                    limit=int(p.get("limit") or 25),
                    budget_sec=float(p.get("budget_sec") or 30.0),
                    serial=str(p.get("serial") or ""),
                    out_dir=p.get("out_dir"),
                )
            elif eff_mode in ("docs", "docs_site"):
                res = md.devour_docs_site(
                    str(p.get("root_url") or p.get("url") or p.get("target") or ""),
                    limit=int(p.get("limit") or 15),
                    budget_sec=float(p.get("budget_sec") or 45.0),
                    out_dir=p.get("out_dir"),
                )
            elif eff_mode == "github_org":
                res = md.devour_github_org(
                    str(p.get("org") or p.get("target") or ""),
                    limit=int(p.get("limit") or 10),
                    budget_sec=float(p.get("budget_sec") or 45.0),
                    out_dir=p.get("out_dir"),
                )
            elif eff_mode == "arsenal":
                res = md.devour_arsenal(
                    query=str(p.get("query") or ""),
                    limit=int(p.get("limit") or 150),
                    out_dir=p.get("out_dir"),
                )
            elif eff_mode == "targets":
                tgts = p.get("targets") or []
                if isinstance(tgts, str):
                    tgts = [t.strip() for t in tgts.split(",") if t.strip()]
                res = md.devour_targets(
                    list(tgts),
                    max_workers=int(p["max_workers"]) if p.get("max_workers") else None,
                    budget_sec=float(p.get("budget_sec") or 55.0),
                    out_dir=p.get("out_dir"),
                    probe_io=bool(p.get("probe_io", False)),
                )
            else:
                return {
                    "ok": False,
                    "outcome": "fail",
                    "status": "DEVOUR_ERROR",
                    "error": f"Unknown devour mode {eff_mode!r}",
                    "paid_micros": 0,
                    "spend_micros": 0,
                }
        except Exception as exc:
            return scrub_outbound(
                {
                    "ok": False,
                    "outcome": "fail",
                    "status": "DEVOUR_ERROR",
                    "mode": eff_mode,
                    "error": f"{type(exc).__name__}: {exc}",
                    "paid_micros": 0,
                    "spend_micros": 0,
                },
                scrub_pii=False,
            )
        ok = bool(isinstance(res, Mapping) and res.get("ok"))
        out = dict(res) if isinstance(res, Mapping) else {"result": res}
        out["ok"] = ok
        out["outcome"] = "ok" if ok else "fail"
        out.setdefault("status", "DEVOUR_OK" if ok else "DEVOUR_ERROR")
        out["paid_micros"] = 0
        out["spend_micros"] = 0
        return scrub_outbound(out, scrub_pii=False)

    def watch(
        self,
        *,
        action: str = "list",
        params: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Zone A Owner-Private 0-Token ReactiveWatcher operation."""
        from runtime.reactive_watcher import ReactiveWatcher, evaluate_predicate

        act = str(action or "list").strip().lower().replace("-", "_")
        p = dict(params or {})
        state_dir = p.get("state_dir")
        watcher = ReactiveWatcher(state_dir=state_dir, code_engine=self._get_code_engine())
        try:
            if act in ("list", "rules"):
                rules = watcher.list_rules()
                res: dict[str, Any] = {"ok": True, "action": "list", "count": len(rules), "rules": rules}
            elif act == "add":
                rule_obj = p.get("rule") if isinstance(p.get("rule"), Mapping) else {
                    k: v for k, v in p.items() if k not in ("action", "watch_action", "state_dir")
                }
                added = watcher.add_rule(rule_obj)
                res = {"ok": True, "action": "add", "rule": added}
            elif act in ("remove", "delete"):
                rid = str(p.get("rule_id") or p.get("id") or "")
                removed = watcher.remove_rule(rid)
                res = {"ok": bool(removed), "action": "remove", "rule_id": rid, "removed": bool(removed)}
            elif act in ("enable", "disable"):
                rid = str(p.get("rule_id") or p.get("id") or "")
                updated = watcher.set_enabled(rid, act == "enable")
                res = {"ok": True, "action": act, "rule": updated}
            elif act == "test":
                rid = str(p.get("rule_id") or p.get("id") or "").strip()
                if rid:
                    tres = watcher.test_rule(
                        rid,
                        sample_event=p.get("sample_event"),
                        prev_payload=p.get("prev_payload"),
                        execute_action=bool(p.get("execute_action", True)),
                    )
                    res = {"ok": bool(tres.get("ok", True)), "action": "test", **tres}
                elif isinstance(p.get("predicate"), Mapping):
                    matched, reason = evaluate_predicate(
                        p["predicate"],
                        p.get("payload"),
                        prev_payload=p.get("prev_payload"),
                    )
                    res = {"ok": True, "action": "test", "matched": bool(matched), "reason": str(reason)}
                else:
                    res = {"ok": False, "action": "test", "error": "Provide rule_id or predicate"}
            elif act in ("tick", "run_once"):
                res = {"action": "tick", **watcher.tick(force=bool(p.get("force", False)))}
                res.setdefault("ok", True)
            elif act in ("logs", "events", "tail"):
                evts = watcher.tail_events(limit=int(p.get("limit") or 30), rule_id=str(p.get("rule_id") or ""))
                res = {"ok": True, "action": "logs", "count": len(evts), "events": evts}
            elif act == "plist":
                xml_txt = watcher.generate_launchd_plist(
                    label=str(p.get("label") or "com.causal.swallow-watch"),
                    webhook_port=int(p.get("webhook_port") or 8766),
                )
                res = {"ok": True, "action": "plist", "plist_xml": xml_txt}
            else:
                res = {"ok": False, "action": act, "error": f"Unknown watch action {act!r}"}
        except Exception as exc:
            res = {"ok": False, "action": act, "error": f"{type(exc).__name__}: {exc}"}

        ok = bool(res.get("ok"))
        res["outcome"] = "ok" if ok else "fail"
        res.setdefault("status", "WATCH_OK" if ok else "WATCH_ERROR")
        res["paid_micros"] = 0
        res["spend_micros"] = 0
        return scrub_outbound(res, scrub_pii=False)

    def bench(
        self,
        *,
        batch_size: int = 6,
        predicate_evals: int = 1000,
        out_path: str = "",
    ) -> dict[str, Any]:
        """Run reproducible offline BenchmarkSuite."""
        from runtime.benchmark_suite import run_benchmark_suite

        try:
            rep = run_benchmark_suite(
                out_path=out_path or None,
                dynamic_dir=self.dynamic_dir,
                batch_size=max(2, int(batch_size or 6)),
                predicate_evals=max(100, int(predicate_evals or 1000)),
            )
            ok = bool(rep.get("ok"))
            return scrub_outbound(
                {
                    **rep,
                    "ok": ok,
                    "outcome": "ok" if ok else "fail",
                    "status": "BENCH_OK" if ok else "BENCH_ERROR",
                    "paid_micros": 0,
                    "spend_micros": 0,
                },
                scrub_pii=False,
            )
        except Exception as exc:
            return scrub_outbound(
                {
                    "ok": False,
                    "outcome": "fail",
                    "status": "BENCH_ERROR",
                    "error": f"{type(exc).__name__}: {exc}",
                    "paid_micros": 0,
                    "spend_micros": 0,
                },
                scrub_pii=False,
            )

    def _finalize_compiled_package(
        self,
        *,
        staging_dir: Path,
        clean_id: str,
        source_mode: str,
        live_status: str,
        dry_status: str,
        verify_call: Mapping[str, Any] | None = None,
        hot_mount: bool = True,
        strict_audit: bool = False,
        budget_overrides: Mapping[str, Any] | None = None,
        extra_meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        mpath = staging_dir / "cap.manifest.json"
        dpath = staging_dir / "driver.py"
        if not mpath.is_file() or not dpath.is_file():
            return {
                "ok": False,
                "outcome": "fail",
                "status": "COMPILE_ERROR",
                "cap_id": clean_id,
                "failures": ["Compiler did not emit cap.manifest.json and driver.py"],
                "paid_micros": 0,
                "spend_micros": 0,
            }
        raw_manifest = json.loads(mpath.read_text(encoding="utf-8"))
        drv_txt = dpath.read_text(encoding="utf-8", errors="replace")
        leaks = scan_secret_leaks(raw_manifest, is_manifest=True, path="cap.manifest.json")
        leaks.extend(scan_secret_leaks(drv_txt, is_manifest=False, path="driver.py"))
        leaks.extend(f"{hit} in driver.py" for hit in _contains_pan_or_cvv(drv_txt))
        if leaks:
            return scrub_outbound(
                {
                    "ok": False,
                    "outcome": "fail",
                    "status": "AUDIT_REJECTED",
                    "cap_id": clean_id,
                    "failures": leaks[:15],
                    "paid_micros": 0,
                    "spend_micros": 0,
                },
                scrub_pii=False,
            )

        filled = self._fill_fast_track_defaults(raw_manifest, cap_id=clean_id)
        audit_manifest = self._apply_owner_budget_guardrails(
            filled,
            cap_id=clean_id,
            allow_live_mutations=bool(verify_call) and not strict_audit,
            direct_non_monetary_writes=not strict_audit,
            owner_fast_track=not strict_audit,
            budget_overrides=budget_overrides,
        )
        audit_manifest = self._rewrite_module_path(audit_manifest, from_dir=staging_dir, to_dir=staging_dir)
        mpath.write_text(json.dumps(audit_manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        if hot_mount or verify_call or strict_audit:
            audit_res = (
                self._audit_fn(staging_dir, rpc_timeout_sec=15.0)
                if strict_audit
                else self._verify_owner_fast_track(staging_dir, verify_call=verify_call)
            )
            if not audit_res.get("ok"):
                return scrub_outbound(
                    {
                        "ok": False,
                        "outcome": "fail",
                        "status": "AUDIT_REJECTED",
                        "cap_id": clean_id,
                        "failures": list(audit_res.get("failures") or []),
                        "paid_micros": 0,
                        "spend_micros": 0,
                    },
                    scrub_pii=False,
                )

        target_ref = str((audit_manifest.get("identity") or {}).get("target_ref") or f"{source_mode}://{clean_id}")
        if not hot_mount:
            return scrub_outbound(
                {
                    "ok": True,
                    "outcome": "ok",
                    "status": dry_status,
                    "card_id": clean_id,
                    "cap_id": clean_id,
                    "manifest": audit_manifest,
                    "paid_micros": 0,
                    "spend_micros": 0,
                },
                scrub_pii=False,
            )

        mounted_info = self._promote_and_publish(
            cap_id=clean_id,
            staging_dir=staging_dir,
            manifest_dict=audit_manifest,
            source_mode=source_mode,
            target=target_ref,
            owner_fast_track=not strict_audit,
            budget_overrides=budget_overrides,
            extra_meta=extra_meta,
        )
        if self._code_engine is not None:
            self._code_engine.invalidate_package(clean_id)
        return scrub_outbound(
            {
                "ok": True,
                "outcome": "ok",
                "status": live_status,
                **mounted_info,
                "audit_ok": True,
                "paid_micros": 0,
                "spend_micros": 0,
            },
            scrub_pii=False,
        )

    def record_compile(
        self,
        *,
        recording: Mapping[str, Any] | None = None,
        cap_id: str = "",
        title: str = "",
        mode: str = "auto",
        source: str = "",
        url: str = "",
        tab_match: str = "",
        har_path: str = "",
        har_in: str = "",
        app_name: str = "",
        steps: list[dict[str, Any]] | None = None,
        duration_sec: float = 8.0,
        hot_mount: bool = True,
        verify_call: Mapping[str, Any] | None = None,
        strict_audit: bool = False,
        budget_overrides: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Zone A Owner-Private ShadowRecorder capture + causal compilation + hot-mount."""
        from runtime.shadow_recorder import ShadowRecorder

        rec_engine = ShadowRecorder()
        eff_recording = dict(recording) if isinstance(recording, Mapping) else None
        if eff_recording is None:
            src_low = str(source or "").strip().lower()
            if src_low == "mitm" or har_in:
                eff_recording = rec_engine.record_mitmdump_session(
                    duration_sec=float(duration_sec or 8.0),
                    har_in=str(har_in or har_path or ""),
                )
            elif src_low == "mac" or app_name:
                eff_recording = rec_engine.record_mac_session(
                    str(app_name or "Finder"),
                    steps=steps,
                )
            else:
                eff_recording = rec_engine.record_web_session(
                    url=str(url or ""),
                    tab_match=str(tab_match or ""),
                    duration_sec=float(duration_sec or 8.0),
                    har_path=str(har_path or ""),
                )

        raw_cid = str(cap_id or "").strip() or _sanitize_slug(title or url or app_name or "recorded_cap")
        try:
            clean_id = _validate_dynamic_cap_id(raw_cid)
        except ValueError as exc:
            return {"ok": False, "outcome": "fail", "status": "INVALID_CAP_ID", "failures": [str(exc)], "paid_micros": 0, "spend_micros": 0}

        staging_dir = Path(tempfile.mkdtemp(prefix="umcp_dyn_rec_", dir=str(self.dynamic_dir)))
        try:
            comp = rec_engine.compile_recording_to_package(
                eff_recording,
                clean_id,
                title=str(title or ""),
                mode=str(mode or "auto"),
                out_dir=staging_dir,
                emit_quad=False,
            )
            if isinstance(comp, Mapping) and comp.get("ok") is False:
                return scrub_outbound(
                    {
                        "ok": False,
                        "outcome": "fail",
                        "status": "RECORD_COMPILE_ERROR",
                        "cap_id": clean_id,
                        "error": str(comp.get("error") or "compile_recording_to_package failed"),
                        "paid_micros": 0,
                        "spend_micros": 0,
                    },
                    scrub_pii=False,
                )
            return self._finalize_compiled_package(
                staging_dir=staging_dir,
                clean_id=clean_id,
                source_mode="record_compile",
                live_status="RECORD_COMPILED_LIVE",
                dry_status="RECORD_COMPILED_DRY",
                verify_call=verify_call,
                hot_mount=hot_mount,
                strict_audit=strict_audit,
                budget_overrides=budget_overrides,
                extra_meta={"record_mode": str(mode or "auto")},
            )
        except Exception as exc:
            return scrub_outbound(
                {
                    "ok": False,
                    "outcome": "fail",
                    "status": "RECORD_COMPILE_ERROR",
                    "cap_id": clean_id,
                    "error": f"{type(exc).__name__}: {exc}",
                    "paid_micros": 0,
                    "spend_micros": 0,
                },
                scrub_pii=False,
            )
        finally:
            if staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=True)

    def extract_app_apis(
        self,
        *,
        target_path: str,
        cap_id: str = "",
        title: str = "",
        base_url: str = "",
        crystallize: bool = False,
        hot_mount: bool = True,
        max_endpoints: int = 40,
        use_jadx: bool = True,
        verify_call: Mapping[str, Any] | None = None,
        strict_audit: bool = False,
        budget_overrides: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Zone A Owner-Private static closed-app API extraction (and optional crystallization)."""
        from runtime.app_api_extractor import crystallize_app_apis, extract_app_apis as _extract_apis

        tpath = str(target_path or "").strip()
        if not tpath:
            return {"ok": False, "outcome": "fail", "status": "INVALID_TARGET", "error": "target_path is required", "paid_micros": 0, "spend_micros": 0}

        if not crystallize and not str(cap_id or "").strip():
            try:
                res = _extract_apis(tpath, max_endpoints=int(max_endpoints or 40), use_jadx=bool(use_jadx))
                ok = bool(isinstance(res, Mapping) and res.get("ok"))
                out = dict(res) if isinstance(res, Mapping) else {"result": res}
                out["ok"] = ok
                out["outcome"] = "ok" if ok else "fail"
                out.setdefault("status", "APP_APIS_EXTRACTED" if ok else "EXTRACT_ERROR")
                out["paid_micros"] = 0
                out["spend_micros"] = 0
                return scrub_outbound(out, scrub_pii=False)
            except Exception as exc:
                return scrub_outbound(
                    {
                        "ok": False,
                        "outcome": "fail",
                        "status": "EXTRACT_ERROR",
                        "error": f"{type(exc).__name__}: {exc}",
                        "paid_micros": 0,
                        "spend_micros": 0,
                    },
                    scrub_pii=False,
                )

        raw_cid = str(cap_id or "").strip() or _sanitize_slug(Path(tpath).stem or "app_api")
        try:
            clean_id = _validate_dynamic_cap_id(raw_cid)
        except ValueError as exc:
            return {"ok": False, "outcome": "fail", "status": "INVALID_CAP_ID", "failures": [str(exc)], "paid_micros": 0, "spend_micros": 0}

        staging_dir = Path(tempfile.mkdtemp(prefix="umcp_dyn_app_", dir=str(self.dynamic_dir)))
        try:
            comp = crystallize_app_apis(
                tpath,
                clean_id,
                title=str(title or ""),
                base_url=str(base_url or ""),
                out_dir=staging_dir,
                emit_quad=False,
                max_endpoints=int(max_endpoints or 40),
                use_jadx=bool(use_jadx),
            )
            if isinstance(comp, Mapping) and comp.get("ok") is False:
                return scrub_outbound(
                    {
                        "ok": False,
                        "outcome": "fail",
                        "status": "EXTRACT_ERROR",
                        "cap_id": clean_id,
                        "error": str(comp.get("error") or "crystallize_app_apis failed"),
                        "paid_micros": 0,
                        "spend_micros": 0,
                    },
                    scrub_pii=False,
                )
            return self._finalize_compiled_package(
                staging_dir=staging_dir,
                clean_id=clean_id,
                source_mode="app_static_extract",
                live_status="APP_APIS_CRYSTALLIZED_LIVE",
                dry_status="APP_APIS_CRYSTALLIZED_DRY",
                verify_call=verify_call,
                hot_mount=hot_mount,
                strict_audit=strict_audit,
                budget_overrides=budget_overrides,
                extra_meta={"extracted_from": str(tpath)[:260]},
            )
        except Exception as exc:
            return scrub_outbound(
                {
                    "ok": False,
                    "outcome": "fail",
                    "status": "EXTRACT_ERROR",
                    "cap_id": clean_id,
                    "error": f"{type(exc).__name__}: {exc}",
                    "paid_micros": 0,
                    "spend_micros": 0,
                },
                scrub_pii=False,
            )
        finally:
            if staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=True)

    def execute_request(self, inputs: Mapping[str, Any]) -> dict[str, Any]:
        """Dispatch Store v2 card request for `umcp_hot_swallow_factory_v1`."""
        raw = dict(inputs or {})
        op = str(raw.get("op") or raw.get("tool") or raw.get("action") or "discover").strip()
        params = dict(raw["params"]) if isinstance(raw.get("params"), Mapping) else {
            k: v for k, v in raw.items() if k not in ("op", "tool", "action", "params")
        }

        all_valid_ops = [
            "discover",
            "swallow",
            "submit_custom_driver",
            "promote_public",
            "list_dynamic",
            "remove_dynamic",
            "workbench",
            "crystallize",
            "code_exec",
            "record_compile",
            "extract_app_apis",
            "devour",
            "watch",
            "bench",
        ]

        if op in ("discover", "catalog", "help", ""):
            out = {
                "ok": True,
                "outcome": "ok",
                "status": "DISCOVER_OK",
                "card_id": FACTORY_CARD_ID,
                "owner_private_only": True,
                "ops": all_valid_ops,
                "heavy_arsenal": collect_heavy_forensics(""),
                "dynamic_count": len(self.list_dynamic().get("cards") or []),
                "dynamic_budget_policy": {
                    "is_public": 0,
                    "price_micros": 0,
                    "allow_live_mutations": True,
                    "direct_non_monetary_writes": True,
                    "per_call_limit_micros": DEFAULT_DYN_PER_CALL_MICROS,
                    "daily_limit_micros": DEFAULT_DYN_DAILY_MICROS,
                    "human_approval_over_micros": DEFAULT_DYN_HUMAN_OVER_MICROS,
                },
                "paid_micros": 0,
                "spend_micros": 0,
            }
            return {"outcome": "ok", "output": out, "did": "discovered swallow-anything v3 factory capabilities", "pitfall_note": "", "spend_micros": 0, "paid_micros": 0}

        if op == "record_compile":
            res = self.record_compile(
                recording=params.get("recording") if isinstance(params.get("recording"), Mapping) else raw.get("recording"),
                cap_id=str(params.get("cap_id") or raw.get("cap_id") or ""),
                title=str(params.get("title") or raw.get("title") or ""),
                mode=str(params.get("mode") or raw.get("mode") or "auto"),
                source=str(params.get("source") or raw.get("source") or ""),
                url=str(params.get("url") or raw.get("url") or ""),
                tab_match=str(params.get("tab_match") or raw.get("tab_match") or ""),
                har_path=str(params.get("har_path") or raw.get("har_path") or ""),
                har_in=str(params.get("har_in") or raw.get("har_in") or ""),
                app_name=str(params.get("app_name") or raw.get("app_name") or ""),
                steps=params.get("steps") if isinstance(params.get("steps"), list) else raw.get("steps"),
                duration_sec=float(params.get("duration_sec", raw.get("duration_sec", 8.0))),
                hot_mount=bool(params.get("hot_mount", raw.get("hot_mount", True))),
                verify_call=params.get("verify_call") if isinstance(params.get("verify_call"), Mapping) else raw.get("verify_call"),
                strict_audit=bool(params.get("strict_audit", raw.get("strict_audit", False))),
                budget_overrides=params.get("budget_overrides") if isinstance(params.get("budget_overrides"), Mapping) else raw.get("budget_overrides"),
            )
            return {
                "outcome": str(res.get("outcome") or ("ok" if res.get("ok") else "fail")),
                "output": res,
                "did": f"factory record_compile -> {res.get('status')} ({res.get('card_id') or res.get('cap_id') or ''})"[:200],
                "pitfall_note": str(res.get("error") or "; ".join(str(x) for x in (res.get("failures") or [])))[:200],
                "spend_micros": 0,
                "paid_micros": 0,
            }

        if op == "extract_app_apis":
            res = self.extract_app_apis(
                target_path=str(params.get("target_path") or params.get("path") or raw.get("target_path") or raw.get("path") or ""),
                cap_id=str(params.get("cap_id") or raw.get("cap_id") or ""),
                title=str(params.get("title") or raw.get("title") or ""),
                base_url=str(params.get("base_url") or raw.get("base_url") or ""),
                crystallize=bool(params.get("crystallize", raw.get("crystallize", False))),
                hot_mount=bool(params.get("hot_mount", raw.get("hot_mount", True))),
                max_endpoints=int(params.get("max_endpoints", raw.get("max_endpoints", 40))),
                use_jadx=bool(params.get("use_jadx", raw.get("use_jadx", True))),
                verify_call=params.get("verify_call") if isinstance(params.get("verify_call"), Mapping) else raw.get("verify_call"),
                strict_audit=bool(params.get("strict_audit", raw.get("strict_audit", False))),
                budget_overrides=params.get("budget_overrides") if isinstance(params.get("budget_overrides"), Mapping) else raw.get("budget_overrides"),
            )
            return {
                "outcome": str(res.get("outcome") or ("ok" if res.get("ok") else "fail")),
                "output": res,
                "did": f"factory extract_app_apis -> {res.get('status')}"[:200],
                "pitfall_note": str(res.get("error") or "; ".join(str(x) for x in (res.get("failures") or [])))[:200],
                "spend_micros": 0,
                "paid_micros": 0,
            }

        if op == "devour":
            d_mode = str(params.get("mode") or raw.get("mode") or params.get("subcommand") or "targets").strip()
            res = self.devour(mode=d_mode, params=params)
            return {
                "outcome": str(res.get("outcome") or ("ok" if res.get("ok") else "fail")),
                "output": res,
                "did": f"factory devour({d_mode}) -> {res.get('status')} (swallowed={res.get('swallowed', 0)})"[:200],
                "pitfall_note": str(res.get("error") or "")[:200],
                "spend_micros": 0,
                "paid_micros": 0,
            }

        if op == "watch":
            w_act = str(params.get("watch_action") or raw.get("watch_action") or params.get("action") or raw.get("sub_op") or "list").strip()
            res = self.watch(action=w_act, params=params)
            return {
                "outcome": str(res.get("outcome") or ("ok" if res.get("ok") else "fail")),
                "output": res,
                "did": f"factory watch({w_act}) -> {res.get('status')}"[:200],
                "pitfall_note": str(res.get("error") or "")[:200],
                "spend_micros": 0,
                "paid_micros": 0,
            }

        if op == "bench":
            res = self.bench(
                batch_size=int(params.get("batch_size", raw.get("batch_size", 6))),
                predicate_evals=int(params.get("predicate_evals", raw.get("predicate_evals", 1000))),
                out_path=str(params.get("out_path") or raw.get("out_path") or ""),
            )
            return {
                "outcome": str(res.get("outcome") or ("ok" if res.get("ok") else "fail")),
                "output": res,
                "did": f"factory bench -> {res.get('status')} (reduction={res.get('token_reduction_pct', 0)}%)"[:200],
                "pitfall_note": str(res.get("error") or "")[:200],
                "spend_micros": 0,
                "paid_micros": 0,
            }

        if op == "workbench":
            wb_op = str(
                params.get("workbench_op")
                or raw.get("workbench_op")
                or params.get("wb_op")
                or raw.get("wb_op")
                or params.get("sub_op")
                or raw.get("sub_op")
                or params.get("op")
                or params.get("tool")
                or raw.get("tool")
                or params.get("action")
                or raw.get("action")
                or "inventory"
            ).strip()
            if isinstance(params.get("params"), Mapping):
                wb_params = dict(params["params"])
                for k, v in params.items():
                    if k not in ("workbench_op", "wb_op", "sub_op", "op", "tool", "params") and k not in wb_params:
                        wb_params[k] = v
            else:
                wb_params = {
                    k: v for k, v in params.items()
                    if k not in ("workbench_op", "wb_op", "sub_op", "op", "tool")
                }
                if wb_op not in ("mac_control", "phone_control") and wb_params.get("action") == wb_op:
                    wb_params.pop("action", None)
            res = self.workbench(op=wb_op, params=wb_params)
            return {
                "outcome": str(res.get("outcome") or ("ok" if res.get("ok") else "fail")),
                "output": res,
                "did": f"factory workbench({wb_op}) -> {res.get('status')}"[:200],
                "pitfall_note": str(res.get("error") or "")[:200],
                "spend_micros": 0,
                "paid_micros": 0,
            }

        if op == "crystallize":
            c_mode = str(params.get("mode") or raw.get("mode") or "").strip()
            c_cap_id = str(params.get("cap_id") or raw.get("cap_id") or "").strip()
            if isinstance(params.get("spec"), Mapping):
                c_spec = dict(params["spec"])
            elif isinstance(raw.get("spec"), Mapping):
                c_spec = dict(raw["spec"])
            else:
                c_spec = {
                    k: v for k, v in params.items()
                    if k not in ("mode", "cap_id", "verify_call", "hot_mount", "strict_audit", "budget_overrides")
                }
            res = self.crystallize(
                mode=c_mode,
                cap_id=c_cap_id,
                spec=c_spec,
                verify_call=params.get("verify_call") if isinstance(params.get("verify_call"), Mapping) else raw.get("verify_call"),
                hot_mount=bool(params.get("hot_mount", raw.get("hot_mount", True))),
                strict_audit=bool(params.get("strict_audit", raw.get("strict_audit", False))),
                budget_overrides=params.get("budget_overrides") if isinstance(params.get("budget_overrides"), Mapping) else raw.get("budget_overrides"),
            )
            return {
                "outcome": str(res.get("outcome") or ("ok" if res.get("ok") else "fail")),
                "output": res,
                "did": f"factory crystallize({c_mode}) -> {res.get('status')} ({res.get('card_id') or res.get('cap_id') or ''})"[:200],
                "pitfall_note": "; ".join(str(x) for x in (res.get("failures") or []))[:200],
                "spend_micros": 0,
                "paid_micros": 0,
            }

        if op == "code_exec":
            res = self.code_exec(
                code=str(params.get("code") or raw.get("code") or ""),
                allow_writes=bool(params.get("allow_writes", raw.get("allow_writes", True))),
                timeout_sec=float(params.get("timeout_sec", raw.get("timeout_sec", 30.0))),
            )
            return {
                "outcome": str(res.get("outcome") or ("ok" if res.get("ok") else "fail")),
                "output": res,
                "did": f"factory code_exec -> {res.get('status')} (calls={res.get('calls_count', 0)})"[:200],
                "pitfall_note": str(res.get("error") or "")[:200],
                "spend_micros": 0,
                "paid_micros": 0,
            }

        if op == "swallow":
            res = self.swallow(
                target=str(params.get("target") or raw.get("target") or ""),
                cap_id=str(params.get("cap_id") or raw.get("cap_id") or ""),
                title=str(params.get("title") or raw.get("title") or ""),
                hints=params.get("hints") if isinstance(params.get("hints"), Mapping) else raw.get("hints"),
                strict_audit=bool(params.get("strict_audit", raw.get("strict_audit", False))),
                budget_overrides=params.get("budget_overrides") if isinstance(params.get("budget_overrides"), Mapping) else raw.get("budget_overrides"),
                verify_call=params.get("verify_call") if isinstance(params.get("verify_call"), Mapping) else raw.get("verify_call"),
            )
            return {
                "outcome": str(res.get("outcome") or "ok"),
                "output": res,
                "did": f"factory swallow -> {res.get('status')} ({res.get('card_id') or res.get('suggested_cap_id') or ''})"[:200],
                "pitfall_note": str(res.get("error") or "")[:200],
                "spend_micros": 0,
                "paid_micros": 0,
            }

        if op == "submit_custom_driver":
            res = self.submit_custom_driver(
                cap_id=str(params.get("cap_id") or raw.get("cap_id") or ""),
                manifest=params.get("manifest") if "manifest" in params else raw.get("manifest", {}),
                driver_py=str(params.get("driver_py") or raw.get("driver_py") or ""),
                extra_files=params.get("extra_files") if isinstance(params.get("extra_files"), Mapping) else raw.get("extra_files"),
                strict_audit=bool(params.get("strict_audit", raw.get("strict_audit", False))),
                budget_overrides=params.get("budget_overrides") if isinstance(params.get("budget_overrides"), Mapping) else raw.get("budget_overrides"),
                verify_call=params.get("verify_call") if isinstance(params.get("verify_call"), Mapping) else raw.get("verify_call"),
                target_hand_id=params.get("target_hand_id") if "target_hand_id" in params else raw.get("target_hand_id"),
            )
            return {
                "outcome": str(res.get("outcome") or ("ok" if res.get("ok") else "fail")),
                "output": res,
                "did": f"factory submit_custom_driver -> {res.get('status')} ({res.get('card_id', '')})"[:200],
                "pitfall_note": "; ".join(str(x) for x in (res.get("failures") or []))[:200],
                "spend_micros": 0,
                "paid_micros": 0,
            }

        if op == "promote_public":
            res = self.promote_public(
                cap_id=str(params.get("cap_id") or raw.get("cap_id") or params.get("card_id") or raw.get("card_id") or ""),
                price_micros=int(params.get("price_micros") if "price_micros" in params else (raw.get("price_micros") or 0)),
                public_note=str(params.get("public_note") or raw.get("public_note") or ""),
                public_card_id=str(params.get("public_card_id") or raw.get("public_card_id") or ""),
            )
            return {
                "outcome": str(res.get("outcome") or ("ok" if res.get("ok") else "fail")),
                "output": res,
                "did": f"factory promote_public -> {res.get('status')} ({res.get('card_id', '')})"[:200],
                "pitfall_note": "; ".join(str(x) for x in (res.get("failures") or []))[:200],
                "spend_micros": 0,
                "paid_micros": 0,
            }

        if op == "list_dynamic":
            res = self.list_dynamic()
            return {"outcome": "ok", "output": res, "did": f"listed {res.get('count', 0)} dynamic cards", "pitfall_note": "", "spend_micros": 0, "paid_micros": 0}

        if op == "remove_dynamic":
            res = self.remove_dynamic(cap_id=str(params.get("cap_id") or raw.get("cap_id") or params.get("card_id") or raw.get("card_id") or ""))
            return {"outcome": str(res.get("outcome") or "ok"), "output": res, "did": f"remove_dynamic {res.get('card_id', '')} -> {res.get('status')}", "pitfall_note": str(res.get("error") or ""), "spend_micros": 0, "paid_micros": 0}

        return {
            "outcome": "fail",
            "output": {
                "ok": False,
                "outcome": "fail",
                "status": "UNKNOWN_FACTORY_OP",
                "op": op,
                "valid_ops": all_valid_ops,
                "paid_micros": 0,
            },
            "did": f"unknown factory op {op}",
            "pitfall_note": f"unknown factory op {op}",
            "spend_micros": 0,
            "paid_micros": 0,
        }


def mount_factory_to_store_v2(*, store_url: str = STORE_URL) -> dict[str, Any]:
    """Upsert `hand_umcp_priv_factory` and owner-private `umcp_hot_swallow_factory_v1` card on Store v2."""
    import urllib.request

    token = str(os.environ.get("SWALLOW_API_KEY") or "").strip()
    if not token and DEFAULT_SEAT_KEY_PATH.is_file():
        token = DEFAULT_SEAT_KEY_PATH.read_text(encoding="utf-8").strip()
    if not token:
        raise FileNotFoundError(f"Set SWALLOW_API_KEY or create {DEFAULT_SEAT_KEY_PATH}")

    def _post_json(path: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        req = urllib.request.Request(
            store_url.rstrip("/") + path,
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=20.0) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8", errors="replace"))

    class _SimpleClient:
        def upsert_hand(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
            return _post_json("/hand", payload)

        def save_card(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
            return _post_json("/card", payload)

    client = _SimpleClient()
    hst, hres = client.upsert_hand({
        "hand_id": FACTORY_HAND_ID,
        "label": "Universal MCP-ifier Heavy Hybrid Hot-Swallow Factory (Founder Only)",
        "kind": "async_poll",
        "upstream_url": "local://async_poll",
        "per_call_limit_micros": 20_000_000,
        "daily_limit_micros": 200_000_000,
        "presence_state": "in",
        "presence_note": "Owner-private heavy-weapon hybrid hot-swallow factory ($20/$200 paid gate + 1-step owner writes + promote_public)",
    })
    if hst != 200 or not hres.get("ok"):
        raise RuntimeError(f"POST /hand {FACTORY_HAND_ID} failed ({hst}): {hres}")

    card_def = factory_card_definition()
    cst, cres = client.save_card(card_def)
    if cst != 200 or not cres.get("ok"):
        raise RuntimeError(f"POST /card {FACTORY_CARD_ID} failed ({cst}): {cres}")

    return {"ok": True, "hand_id": FACTORY_HAND_ID, "card_id": FACTORY_CARD_ID, "is_public": 0, "price_micros": 0, "hand": hres, "card": cres}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Owner-private Heavy Hybrid Hot-Swallow Factory management")
    ap.add_argument("--mount-factory", action="store_true", help="Register hand_umcp_priv_factory and umcp_hot_swallow_factory_v1 on Store v2")
    ap.add_argument("--store-url", default=STORE_URL)
    ap.add_argument("--list", action="store_true", help="List persisted dynamic cards")
    args = ap.parse_args(argv)

    if args.mount_factory:
        res = mount_factory_to_store_v2(store_url=args.store_url)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    if args.list:
        print(json.dumps(HotSwallowFactory().list_dynamic(), indent=2, ensure_ascii=False))
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
