"""High-Speed Concurrent Batch Swallower (`runtime/mass_devourer.py`).

Pure Python 3.11/3.12+ standard library only (zero mandatory third-party deps).
Zero hardcoded user home paths: derives defaults from env vars, `Path.home()`,
and `Path(__file__)`. Enforces bounded wall-clock budgets, per-target timeouts,
and strict per-target fault isolation across `ThreadPoolExecutor`.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError, as_completed
import json
import os
from pathlib import Path
import plistlib
import re
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Mapping, Sequence
import urllib.parse
import xml.etree.ElementTree as ET

PROJ_ROOT = Path(__file__).resolve().parent.parent
if str(PROJ_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJ_ROOT))

from mcpifier.cap_ir import (  # noqa: E402
    ensure_dir_0700,
    now_utc_iso,
    scrub_outbound,
    scrub_string_secrets,
    validate_manifest,
)
from mcpifier.triage_swallower import (  # noqa: E402
    DEFAULT_ORGANS_DIR,
    OrganRegistry,
    swallow_target,
)
from organs._common import (  # noqa: E402
    http_request,
    run_cmd,
    slugify,
    which_tool,
)
from runtime.arsenal_bridge import ArsenalBridge  # noqa: E402
from runtime.quad_emitter import emit_quad_outputs  # noqa: E402

_MARKDOWN_LINK_RE = re.compile(r"\[[^\]]+\]\((https?://[^)\s]+)\)")
_BARE_URL_RE = re.compile(r"https?://[^\s<>\"'`)\]]+")
_HREF_RE = re.compile(r"""(?:href|src)=["']([^"'#]+)["']""", re.IGNORECASE)
_ADB_SCHEME_RE = re.compile(r'Scheme:\s*"([^"]+)"')
_ADB_HOST_RE = re.compile(r'Authority:\s*"([^"]+)"')
_ADB_VERSION_RE = re.compile(r"versionName=([^\s]+)")
_STATIC_ASSET_EXTS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp",
    ".css", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".wav", ".webm", ".avi", ".mov",
    ".zip", ".tar", ".gz", ".tgz", ".dmg", ".pkg", ".exe", ".pdf",
})
_DOC_PRIORITY_TOKENS = ("openapi", "swagger", "llms.txt", "llms-full.txt", "/api", "/docs", "/reference", ".json", ".md", ".yaml")


def _default_devour_dir() -> Path:
    env_dir = (os.environ.get("SWALLOW_DEVOUR_DIR") or "").strip()
    if env_dir:
        return Path(os.path.expanduser(env_dir))
    local_dir = PROJ_ROOT / "runtime" / ".devour_catalog"
    if os.access(PROJ_ROOT / "runtime", os.W_OK):
        return local_dir
    return Path.home() / ".swallow-anything" / "devour_catalog"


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


def _rate_per_min(swallowed: int, elapsed_sec: float) -> float:
    if swallowed <= 0:
        return 0.0
    return round((float(swallowed) / max(float(elapsed_sec), 0.001)) * 60.0, 2)


def _normalize_same_host_url(raw_url: str, base_url: str, expected_host: str) -> str | None:
    cand = urllib.parse.urljoin(base_url, raw_url.strip())
    parsed = urllib.parse.urlsplit(cand)
    if parsed.scheme not in ("http", "https"):
        return None
    host = (parsed.hostname or "").lower()
    if host != expected_host.lower():
        return None
    ext = Path(parsed.path.lower()).suffix
    if ext in _STATIC_ASSET_EXTS:
        return None
    # Strip fragment and normalize
    clean = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))
    return clean


def _inspect_mac_app_bundle(app_path: Path) -> dict[str, Any] | None:
    """Fast O(1) read-only inspection & scoring of a macOS `.app` bundle."""
    contents = app_path / "Contents"
    info_plist = contents / "Info.plist"
    resources = contents / "Resources"

    info: dict[str, Any] = {}
    if info_plist.is_file():
        try:
            loaded = plistlib.loads(info_plist.read_bytes())
            if isinstance(loaded, dict):
                info = loaded
        except Exception:
            info = {}

    name = str(
        info.get("CFBundleDisplayName")
        or info.get("CFBundleName")
        or app_path.stem
    ).strip()
    bundle_id = str(info.get("CFBundleIdentifier") or "").strip()
    version = str(info.get("CFBundleShortVersionString") or info.get("CFBundleVersion") or "").strip()

    # URL schemes
    schemes: list[str] = []
    raw_url_types = info.get("CFBundleURLTypes")
    if isinstance(raw_url_types, list):
        for entry in raw_url_types:
            if isinstance(entry, Mapping):
                for s in entry.get("CFBundleURLSchemes") or []:
                    ss = str(s or "").strip()
                    if ss and ss not in schemes:
                        schemes.append(ss)

    # Scripting definitions (.sdef), AppIntents (extract.actionsdata), Electron (app.asar)
    sdef_files: list[str] = []
    osa_def = str(info.get("OSAScriptingDefinition") or "").strip()
    if osa_def and (resources / osa_def).is_file():
        sdef_files.append(osa_def)
    if resources.is_dir():
        try:
            for item in resources.iterdir():
                if item.is_file() and item.suffix.lower() == ".sdef" and item.name not in sdef_files:
                    sdef_files.append(item.name)
                    if len(sdef_files) >= 5:
                        break
        except OSError:
            pass

    appintents_file = resources / "Metadata.appintents" / "extract.actionsdata"
    has_appintents = appintents_file.is_file()
    if not has_appintents and resources.is_dir():
        alt = resources / "extract.actionsdata"
        has_appintents = alt.is_file()

    asar_path = resources / "app.asar"
    has_electron_asar = asar_path.is_file()
    apple_script_enabled = bool(info.get("NSAppleScriptEnabled"))

    signals: list[str] = []
    score = 5 if info else 1
    if sdef_files:
        score += 40
        signals.append("sdef")
    if has_appintents:
        score += 30
        signals.append("appintents")
    if has_electron_asar:
        score += 30
        signals.append("electron_asar")
    if schemes:
        score += 20
        signals.append("url_schemes")
    if apple_script_enabled:
        score += 15
        signals.append("applescript")

    return {
        "name": name,
        "app_path": str(app_path),
        "bundle_id": bundle_id,
        "version": version,
        "score": score,
        "signals": signals,
        "sdef_files": sdef_files,
        "has_appintents": has_appintents,
        "has_electron_asar": has_electron_asar,
        "url_schemes": schemes[:16],
    }


class MassDevourer:
    """High-speed concurrent batch swallower with bounded wall-clock budgets and fault isolation."""

    def __init__(
        self,
        *,
        out_dir: Path | str | None = None,
        max_workers: int = 8,
        default_budget_sec: float = 60.0,
        per_target_timeout_sec: float = 20.0,
        arsenal_bridge: ArsenalBridge | None = None,
        swallow_fn: Callable[..., dict[str, Any]] | None = None,
    ) -> None:
        self.default_out_dir = Path(os.path.expanduser(str(out_dir))) if out_dir else _default_devour_dir()
        self.max_workers = max(1, min(int(max_workers or 8), 16))
        self.default_budget_sec = max(1.0, float(default_budget_sec or 60.0))
        self.per_target_timeout_sec = max(1.0, float(per_target_timeout_sec or 20.0))
        self._arsenal_bridge = arsenal_bridge
        self._swallow_fn = swallow_fn or swallow_target
        self._registry_lock = threading.RLock()
        self._registry: OrganRegistry | None = None

    def _get_arsenal_bridge(self) -> ArsenalBridge:
        if self._arsenal_bridge is None:
            self._arsenal_bridge = ArsenalBridge()
        return self._arsenal_bridge

    def _get_registry(self) -> OrganRegistry:
        with self._registry_lock:
            if self._registry is None:
                reg = OrganRegistry(load_builtins=True)
                if DEFAULT_ORGANS_DIR.is_dir():
                    reg.discover_organs(DEFAULT_ORGANS_DIR)
                self._registry = reg
            return self._registry

    def _resolve_out_dir(self, out_dir: Path | str | None, subdir: str = "") -> Path:
        base = Path(os.path.expanduser(str(out_dir))) if out_dir else (self.default_out_dir / subdir if subdir else self.default_out_dir)
        return ensure_dir_0700(base)

    def _swallow_one(
        self,
        target: str,
        pkg_dir: Path,
        *,
        cap_id: str = "",
        title: str = "",
        hints: Mapping[str, Any] | None = None,
        emit_quad: bool = True,
        probe_io: bool = False,
        verify: bool = False,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        raw_target = str(target or "").strip()
        if not raw_target:
            return {
                "ok": False,
                "target": raw_target,
                "status": "INVALID_TARGET",
                "elapsed_ms": 0.0,
                "error": "empty target",
            }
        try:
            kwargs: dict[str, Any] = {
                "out_dir": pkg_dir,
                "cap_id": cap_id,
                "title": title,
                "hints": dict(hints or {}) if hints else None,
                "probe_io": bool(probe_io),
                "verify": bool(verify),
                "live_read": False,
            }
            if self._swallow_fn is swallow_target:
                kwargs["registry"] = self._get_registry()
            res = self._swallow_fn(raw_target, **kwargs)
            ok = bool(isinstance(res, Mapping) and res.get("ok", True))
            eff_cap_id = str((res or {}).get("cap_id") or cap_id or pkg_dir.name)
            quad: dict[str, Any] | None = None
            mpath = pkg_dir / "cap.manifest.json"
            if ok and emit_quad and mpath.is_file():
                try:
                    raw_m = json.loads(mpath.read_text(encoding="utf-8"))
                    manifest = validate_manifest(raw_m, owner_fast_track=True)
                    quad = emit_quad_outputs(
                        pkg_dir,
                        manifest,
                        hand_id="hand_umcp_priv_fleet",
                        is_public=0,
                        price_micros=0,
                    )
                except Exception:
                    quad = None
            item: dict[str, Any] = {
                "ok": ok,
                "target": raw_target,
                "cap_id": eff_cap_id,
                "organ_id": str((res or {}).get("organ_id") or ""),
                "surface_class": str((((res or {}).get("triage") or {}).get("surface_class")) or ""),
                "package_dir": str(pkg_dir),
                "manifest_path": str(mpath) if mpath.is_file() else "",
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            }
            if quad:
                item["skill_md_path"] = quad.get("skill_md_path")
                item["cli_bin"] = quad.get("cli_bin")
            if not ok:
                item["error"] = scrub_string_secrets(str((res or {}).get("error") or "swallow_failed"))[:300]
            return item
        except Exception as exc:
            return {
                "ok": False,
                "target": raw_target,
                "status": "SWALLOW_ERROR",
                "package_dir": str(pkg_dir),
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "error": scrub_string_secrets(f"{type(exc).__name__}: {exc}")[:300],
            }

    def devour_targets(
        self,
        targets: Sequence[str],
        *,
        max_workers: int | None = None,
        budget_sec: float | None = None,
        out_dir: Path | str | None = None,
        emit_quad: bool = True,
        probe_io: bool = False,
        verify: bool = False,
        mode: str = "targets",
        extra_catalog_meta: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Generic parallel batch swallower for arbitrary targets (URLs, files, schemes)."""
        t0 = time.monotonic()
        eff_budget = max(1.0, float(budget_sec if budget_sec is not None else min(self.default_budget_sec, 55.0)))
        deadline = t0 + eff_budget
        eff_out = self._resolve_out_dir(out_dir, subdir=mode)

        raw_list = [str(t or "").strip() for t in (targets or [])]
        clean_targets: list[str] = []
        seen: set[str] = set()
        empty_count = 0
        for t in raw_list:
            if not t:
                empty_count += 1
                continue
            if t not in seen:
                seen.add(t)
                clean_targets.append(t)

        # Pre-warm organ registry once on the calling thread to avoid concurrent discovery races
        if self._swallow_fn is swallow_target and clean_targets:
            self._get_registry()

        workers = max(1, min(int(max_workers or self.max_workers), max(1, len(clean_targets)), 16))
        ordered_items: list[dict[str, Any] | None] = [None] * len(clean_targets)

        if clean_targets:
            pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="swallow-devour")
            fut_to_idx: dict[Any, tuple[int, str, Path]] = {}
            try:
                for idx, tgt in enumerate(clean_targets):
                    if time.monotonic() >= deadline:
                        ordered_items[idx] = {
                            "ok": False,
                            "target": tgt,
                            "status": "BUDGET_EXCEEDED",
                            "elapsed_ms": 0.0,
                            "error": f"Skipped after wall-clock budget ({eff_budget:.1f}s) expired",
                        }
                        continue
                    slug = slugify(Path(tgt).stem if "://" not in tgt else tgt.split("://", 1)[1], max_len=44, default=f"target_{idx}")
                    pkg_dir = eff_out / f"{idx + 1:03d}_{slug}"
                    fut = pool.submit(
                        self._swallow_one,
                        tgt,
                        pkg_dir,
                        emit_quad=emit_quad,
                        probe_io=probe_io,
                        verify=verify,
                    )
                    fut_to_idx[fut] = (idx, tgt, pkg_dir)

                pending = set(fut_to_idx.keys())
                while pending:
                    rem = deadline - time.monotonic()
                    if rem <= 0.0:
                        break
                    try:
                        for fut in as_completed(list(pending), timeout=min(rem, self.per_target_timeout_sec)):
                            pending.discard(fut)
                            idx, tgt, pkg_dir = fut_to_idx[fut]
                            try:
                                ordered_items[idx] = fut.result(timeout=0.05)
                            except Exception as exc:
                                ordered_items[idx] = {
                                    "ok": False,
                                    "target": tgt,
                                    "status": "WORKER_ERROR",
                                    "package_dir": str(pkg_dir),
                                    "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                                    "error": scrub_string_secrets(f"{type(exc).__name__}: {exc}")[:300],
                                }
                    except FuturesTimeoutError:
                        break

                for fut in list(pending):
                    fut.cancel()
                    idx, tgt, pkg_dir = fut_to_idx[fut]
                    ordered_items[idx] = {
                        "ok": False,
                        "target": tgt,
                        "status": "TIMEOUT",
                        "package_dir": str(pkg_dir),
                        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                        "error": f"Target exceeded budget/timeout ({eff_budget:.1f}s)",
                    }
            finally:
                timed_out_any = any(
                    isinstance(it, Mapping) and it.get("status") in ("TIMEOUT", "BUDGET_EXCEEDED")
                    for it in ordered_items
                )
                pool.shutdown(wait=not timed_out_any, cancel_futures=True)

        items: list[dict[str, Any]] = [it for it in ordered_items if it is not None]
        for _ in range(empty_count):
            items.append({"ok": False, "target": "", "status": "INVALID_TARGET", "error": "empty target"})

        swallowed = sum(1 for it in items if it.get("ok"))
        failed = len(items) - swallowed
        elapsed_sec = time.monotonic() - t0
        elapsed_ms = round(elapsed_sec * 1000.0, 2)
        rate = _rate_per_min(swallowed, elapsed_sec)

        catalog_path = eff_out / "devour_catalog.json"
        catalog_doc: dict[str, Any] = {
            "schema_version": "swallow-devour-catalog/1.0",
            "mode": mode,
            "generated_at": now_utc_iso(),
            "discovered": len(items),
            "swallowed": swallowed,
            "failed": failed,
            "elapsed_ms": elapsed_ms,
            "rate_per_min": rate,
            "items": items,
        }
        if extra_catalog_meta:
            catalog_doc["meta"] = dict(extra_catalog_meta)
        _atomic_write_json(catalog_path, scrub_outbound(catalog_doc, scrub_pii=False), mode=0o600)

        return scrub_outbound(
            {
                "ok": (swallowed > 0) or (failed == 0),
                "mode": mode,
                "discovered": len(items),
                "swallowed": swallowed,
                "failed": failed,
                "elapsed_ms": elapsed_ms,
                "rate_per_min": rate,
                "catalog_path": str(catalog_path),
                "items": items,
            },
            scrub_pii=False,
        )

    def devour_mac_apps(
        self,
        *,
        limit: int = 25,
        app_dirs: Sequence[str | Path] | None = None,
        budget_sec: float = 50.0,
        swallow_top: int = 10,
        out_dir: Path | str | None = None,
        max_workers: int | None = None,
        emit_quad: bool = True,
    ) -> dict[str, Any]:
        """Scan macOS `.app` directories, rank scriptable/Electron/AppIntent apps, and swallow top candidates."""
        t0 = time.monotonic()
        eff_budget = max(2.0, float(budget_sec or 50.0))
        eff_limit = max(1, min(int(limit or 25), 500))
        eff_out = self._resolve_out_dir(out_dir, subdir="mac_apps")

        if app_dirs is not None:
            search_dirs = [Path(os.path.expanduser(str(d))) for d in app_dirs]
        else:
            search_dirs = [
                Path("/Applications"),
                Path("/System/Applications"),
                Path.home() / "Applications",
            ]

        app_bundles: list[Path] = []
        seen_paths: set[str] = set()
        for root in search_dirs:
            if not root.is_dir():
                continue
            try:
                entries = sorted(root.iterdir(), key=lambda p: p.name.lower())
            except OSError:
                continue
            for entry in entries:
                if entry.name.startswith("."):
                    continue
                if entry.is_dir() and entry.suffix.lower() == ".app":
                    key = str(entry)
                    if key not in seen_paths:
                        seen_paths.add(key)
                        app_bundles.append(entry)
                elif entry.is_dir() and entry.name in ("Utilities", "Setapp"):
                    try:
                        for sub in sorted(entry.iterdir(), key=lambda p: p.name.lower()):
                            if sub.is_dir() and sub.suffix.lower() == ".app":
                                key = str(sub)
                                if key not in seen_paths:
                                    seen_paths.add(key)
                                    app_bundles.append(sub)
                    except OSError:
                        pass

        ranked: list[dict[str, Any]] = []
        for bundle in app_bundles:
            info = _inspect_mac_app_bundle(bundle)
            if info is not None:
                ranked.append(info)
        ranked.sort(key=lambda r: (-int(r["score"]), str(r["name"]).lower()))
        discovered_items = ranked[:eff_limit]

        top_n = max(0, min(int(swallow_top), len(discovered_items)))
        to_swallow = discovered_items[:top_n]

        rem_budget = max(2.0, eff_budget - (time.monotonic() - t0))
        swallow_map: dict[str, dict[str, Any]] = {}
        if to_swallow:
            batch_res = self.devour_targets(
                [it["app_path"] for it in to_swallow],
                max_workers=max_workers or self.max_workers,
                budget_sec=rem_budget,
                out_dir=eff_out,
                emit_quad=emit_quad,
                probe_io=False,
                verify=False,
                mode="mac_apps",
            )
            for row in batch_res.get("items") or []:
                swallow_map[str(row.get("target") or "")] = dict(row)

        merged_items: list[dict[str, Any]] = []
        swallowed = 0
        failed = 0
        for meta in discovered_items:
            row = dict(meta)
            sw = swallow_map.get(meta["app_path"])
            if sw is not None:
                row["swallowed"] = bool(sw.get("ok"))
                row["cap_id"] = sw.get("cap_id") or ""
                row["package_dir"] = sw.get("package_dir") or ""
                row["manifest_path"] = sw.get("manifest_path") or ""
                row["skill_md_path"] = sw.get("skill_md_path") or ""
                row["swallow_elapsed_ms"] = sw.get("elapsed_ms", 0.0)
                if sw.get("ok"):
                    swallowed += 1
                else:
                    failed += 1
                    row["error"] = sw.get("error") or "swallow_failed"
            else:
                row["swallowed"] = False
            merged_items.append(row)

        elapsed_sec = time.monotonic() - t0
        elapsed_ms = round(elapsed_sec * 1000.0, 2)
        rate = _rate_per_min(swallowed, elapsed_sec)
        catalog_path = eff_out / "devour_catalog.json"
        catalog_doc = {
            "schema_version": "swallow-devour-catalog/1.0",
            "mode": "mac_apps",
            "generated_at": now_utc_iso(),
            "scanned_dirs": [str(d) for d in search_dirs if d.is_dir()],
            "total_bundles_seen": len(app_bundles),
            "discovered": len(merged_items),
            "swallowed": swallowed,
            "failed": failed,
            "elapsed_ms": elapsed_ms,
            "rate_per_min": rate,
            "items": merged_items,
        }
        _atomic_write_json(catalog_path, scrub_outbound(catalog_doc, scrub_pii=False), mode=0o600)

        return scrub_outbound(
            {
                "ok": (swallowed > 0) or (failed == 0),
                "mode": "mac_apps",
                "discovered": len(merged_items),
                "swallowed": swallowed,
                "failed": failed,
                "elapsed_ms": elapsed_ms,
                "rate_per_min": rate,
                "catalog_path": str(catalog_path),
                "items": merged_items,
            },
            scrub_pii=False,
        )

    def devour_phone_apps(
        self,
        *,
        limit: int = 25,
        budget_sec: float = 30.0,
        serial: str = "",
        out_dir: Path | str | None = None,
        max_workers: int | None = None,
    ) -> dict[str, Any]:
        """Query connected Android device via `adb`, probe exported deeplink schemes concurrently, and index targets."""
        t0 = time.monotonic()
        eff_budget = max(2.0, float(budget_sec or 30.0))
        deadline = t0 + eff_budget
        eff_limit = max(1, min(int(limit or 25), 200))

        adb_bin = which_tool("adb")
        if not adb_bin:
            return {
                "ok": True,
                "mode": "phone_apps",
                "available": False,
                "reason": "adb_not_found",
                "discovered": 0,
                "swallowed": 0,
                "failed": 0,
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "rate_per_min": 0.0,
                "items": [],
            }

        eff_serial = str(serial or "").strip()
        if not eff_serial:
            dev_res = run_cmd([adb_bin, "devices"], timeout_sec=min(4.0, eff_budget))
            if not dev_res.get("ok"):
                return {
                    "ok": True,
                    "mode": "phone_apps",
                    "available": False,
                    "reason": "adb_devices_failed",
                    "error": str(dev_res.get("error") or ""),
                    "discovered": 0,
                    "swallowed": 0,
                    "failed": 0,
                    "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                    "rate_per_min": 0.0,
                    "items": [],
                }
            for ln in (dev_res.get("stdout") or "").splitlines()[1:]:
                parts = ln.strip().split()
                if len(parts) >= 2 and parts[1] == "device":
                    eff_serial = parts[0]
                    break

        if not eff_serial:
            return {
                "ok": True,
                "mode": "phone_apps",
                "available": False,
                "reason": "no_android_device_attached",
                "discovered": 0,
                "swallowed": 0,
                "failed": 0,
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "rate_per_min": 0.0,
                "items": [],
            }

        pm_res = run_cmd(
            [adb_bin, "-s", eff_serial, "shell", "pm", "list", "packages", "-3"],
            timeout_sec=min(8.0, max(1.0, deadline - time.monotonic())),
        )
        if not pm_res.get("ok"):
            return {
                "ok": False,
                "mode": "phone_apps",
                "available": True,
                "device_serial": eff_serial,
                "reason": "pm_list_failed",
                "error": scrub_string_secrets(str(pm_res.get("error") or ""))[:300],
                "discovered": 0,
                "swallowed": 0,
                "failed": 1,
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "rate_per_min": 0.0,
                "items": [],
            }

        packages: list[str] = []
        for ln in (pm_res.get("stdout") or "").splitlines():
            s = ln.strip()
            if s.startswith("package:"):
                pkg = s[len("package:") :].strip()
                if pkg:
                    packages.append(pkg)
        packages = sorted(set(packages))[:eff_limit]

        def _probe_pkg(pkg: str) -> dict[str, Any]:
            rem = max(0.5, min(4.0, deadline - time.monotonic()))
            dr = run_cmd([adb_bin, "-s", eff_serial, "shell", "dumpsys", "package", pkg], timeout_sec=rem)
            txt = dr.get("stdout") or ""
            schemes = sorted(set(_ADB_SCHEME_RE.findall(txt)))[:20]
            hosts = sorted(set(_ADB_HOST_RE.findall(txt)))[:20]
            ver_m = _ADB_VERSION_RE.search(txt)
            return {
                "ok": bool(dr.get("ok")),
                "package": pkg,
                "target": f"adb://{eff_serial}/{pkg}",
                "version_name": ver_m.group(1) if ver_m else "",
                "schemes": schemes,
                "authorities": hosts,
                "deeplink_count": len(schemes),
                "error": "" if dr.get("ok") else str(dr.get("error") or "dumpsys_failed")[:200],
            }

        items: list[dict[str, Any]] = []
        workers = max(1, min(int(max_workers or self.max_workers), max(1, len(packages)), 8))
        if packages:
            pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="swallow-adb")
            try:
                futs = {pool.submit(_probe_pkg, pkg): pkg for pkg in packages}
                rem = max(0.2, deadline - time.monotonic())
                try:
                    for fut in as_completed(futs, timeout=rem):
                        pkg = futs[fut]
                        try:
                            items.append(fut.result(timeout=0.05))
                        except Exception as exc:
                            items.append({"ok": False, "package": pkg, "target": f"adb://{eff_serial}/{pkg}", "schemes": [], "error": str(exc)[:200]})
                except FuturesTimeoutError:
                    for fut, pkg in futs.items():
                        if not fut.done():
                            fut.cancel()
                            items.append({"ok": False, "package": pkg, "target": f"adb://{eff_serial}/{pkg}", "schemes": [], "error": "timeout"})
            finally:
                pool.shutdown(wait=False, cancel_futures=True)

        items.sort(key=lambda r: (-int(r.get("deeplink_count") or 0), str(r.get("package") or "")))
        swallowed = sum(1 for it in items if it.get("ok"))
        failed = len(items) - swallowed
        elapsed_sec = time.monotonic() - t0
        elapsed_ms = round(elapsed_sec * 1000.0, 2)
        rate = _rate_per_min(swallowed, elapsed_sec)

        eff_out = self._resolve_out_dir(out_dir, subdir="phone_apps")
        catalog_path = eff_out / "devour_catalog.json"
        _atomic_write_json(
            catalog_path,
            {
                "schema_version": "swallow-devour-catalog/1.0",
                "mode": "phone_apps",
                "generated_at": now_utc_iso(),
                "device_serial": eff_serial,
                "discovered": len(packages),
                "swallowed": swallowed,
                "failed": failed,
                "elapsed_ms": elapsed_ms,
                "rate_per_min": rate,
                "items": items,
            },
            mode=0o600,
        )

        return scrub_outbound(
            {
                "ok": True,
                "mode": "phone_apps",
                "available": True,
                "device_serial": eff_serial,
                "discovered": len(packages),
                "swallowed": swallowed,
                "failed": failed,
                "elapsed_ms": elapsed_ms,
                "rate_per_min": rate,
                "catalog_path": str(catalog_path),
                "items": items,
            },
            scrub_pii=False,
        )

    def devour_docs_site(
        self,
        root_url: str,
        *,
        limit: int = 15,
        budget_sec: float = 45.0,
        out_dir: Path | str | None = None,
        max_workers: int | None = None,
    ) -> dict[str, Any]:
        """Probe `root_url`, `/llms.txt`, `/sitemap.xml`, `/openapi.json`, `/swagger.json` and swallow unique same-host targets."""
        t0 = time.monotonic()
        raw_root = str(root_url or "").strip()
        parsed = urllib.parse.urlsplit(raw_root)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return {
                "ok": False,
                "mode": "docs_site",
                "root_url": raw_root,
                "discovered": 0,
                "swallowed": 0,
                "failed": 1,
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "rate_per_min": 0.0,
                "items": [],
                "error": f"Invalid root_url: {raw_root!r}",
            }

        eff_budget = max(3.0, float(budget_sec or 45.0))
        eff_limit = max(1, min(int(limit or 15), 100))
        origin = f"{parsed.scheme}://{parsed.netloc}"
        host = (parsed.hostname or "").lower()

        probe_urls = {
            "root": raw_root,
            "llms_txt": f"{origin}/llms.txt",
            "sitemap_xml": f"{origin}/sitemap.xml",
            "openapi_json": f"{origin}/openapi.json",
            "swagger_json": f"{origin}/swagger.json",
        }
        probe_timeout = min(5.0, max(1.0, eff_budget * 0.25))
        probe_results: dict[str, dict[str, Any]] = {}

        with ThreadPoolExecutor(max_workers=5, thread_name_prefix="swallow-docs-probe") as pool:
            futs = {
                pool.submit(http_request, u, timeout_sec=probe_timeout, max_bytes=512_000): name
                for name, u in probe_urls.items()
            }
            for fut in as_completed(futs):
                name = futs[fut]
                try:
                    probe_results[name] = fut.result()
                except Exception as exc:
                    probe_results[name] = {"ok": False, "url": probe_urls[name], "error": str(exc)}

        priority_urls: list[str] = []
        secondary_urls: list[str] = []
        seen: set[str] = set()

        def _add(url_str: str, *, priority: bool = False) -> None:
            norm = _normalize_same_host_url(url_str, raw_root, host)
            if not norm or norm in seen:
                return
            seen.add(norm)
            if priority or any(tok in norm.lower() for tok in _DOC_PRIORITY_TOKENS):
                priority_urls.append(norm)
            else:
                secondary_urls.append(norm)

        # OpenAPI / Swagger specs take highest priority if valid JSON
        for spec_key in ("openapi_json", "swagger_json"):
            pr = probe_results.get(spec_key) or {}
            js = pr.get("json")
            if pr.get("ok") and isinstance(js, Mapping) and (js.get("openapi") or js.get("swagger") or js.get("paths")):
                _add(probe_urls[spec_key], priority=True)

        # /llms.txt links
        llms_pr = probe_results.get("llms_txt") or {}
        if llms_pr.get("ok") and (llms_pr.get("text") or "").strip():
            _add(probe_urls["llms_txt"], priority=True)
            txt = str(llms_pr.get("text") or "")
            for m in _MARKDOWN_LINK_RE.findall(txt):
                _add(m, priority=True)
            for m in _BARE_URL_RE.findall(txt):
                _add(m.rstrip(".,;:"), priority=False)

        # /sitemap.xml <loc> entries
        sm_pr = probe_results.get("sitemap_xml") or {}
        if sm_pr.get("ok") and "<loc" in (sm_pr.get("text") or "").lower():
            try:
                root_el = ET.fromstring(str(sm_pr.get("text") or ""))
                for el in root_el.iter():
                    if el.tag.lower().endswith("loc") and el.text:
                        _add(el.text.strip(), priority=False)
                        if len(seen) >= eff_limit * 4:
                            break
            except Exception:
                for m in re.findall(r"<loc>\s*(https?://[^<\s]+)\s*</loc>", str(sm_pr.get("text") or ""), re.IGNORECASE):
                    _add(m, priority=False)

        # Root HTML / JSON page
        root_pr = probe_results.get("root") or {}
        _add(raw_root, priority=True)
        if root_pr.get("ok") and root_pr.get("text"):
            for href in _HREF_RE.findall(str(root_pr.get("text") or "")):
                _add(href, priority=False)
                if len(seen) >= eff_limit * 5:
                    break

        selected = (priority_urls + secondary_urls)[:eff_limit]
        rem_budget = max(2.0, eff_budget - (time.monotonic() - t0))
        probe_summary = {
            name: {"ok": bool(pr.get("ok")), "http_status": int(pr.get("http_status") or 0), "url": probe_urls[name]}
            for name, pr in probe_results.items()
        }

        res = self.devour_targets(
            selected,
            max_workers=max_workers or self.max_workers,
            budget_sec=rem_budget,
            out_dir=self._resolve_out_dir(out_dir, subdir="docs_site"),
            emit_quad=True,
            probe_io=False,
            verify=False,
            mode="docs_site",
            extra_catalog_meta={"root_url": raw_root, "probes": probe_summary},
        )
        res["root_url"] = raw_root
        res["probes"] = probe_summary
        res["elapsed_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
        res["rate_per_min"] = _rate_per_min(int(res.get("swallowed") or 0), (time.monotonic() - t0))
        return res

    def devour_github_org(
        self,
        org: str,
        *,
        limit: int = 10,
        budget_sec: float = 45.0,
        out_dir: Path | str | None = None,
        max_workers: int | None = None,
    ) -> dict[str, Any]:
        """List top public repos of a GitHub org/user and concurrently swallow them."""
        t0 = time.monotonic()
        clean_org = str(org or "").strip()
        if "github.com/" in clean_org:
            clean_org = clean_org.split("github.com/", 1)[1].strip("/").split("/")[0]
        clean_org = re.sub(r"[^A-Za-z0-9_.-]", "", clean_org)
        if not clean_org:
            return {
                "ok": False,
                "mode": "github_org",
                "org": org,
                "discovered": 0,
                "swallowed": 0,
                "failed": 1,
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "rate_per_min": 0.0,
                "items": [],
                "error": "org must be non-empty",
            }

        eff_budget = max(3.0, float(budget_sec or 45.0))
        eff_limit = max(1, min(int(limit or 10), 100))

        headers: dict[str, str] = {"Accept": "application/vnd.github+json"}
        gh_tok = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
        if gh_tok:
            headers["Authorization"] = f"Bearer {gh_tok}"

        repo_urls: list[str] = []
        source_method = "github_rest_api"
        api_timeout = min(8.0, max(2.0, eff_budget * 0.25))

        for endpoint in (
            f"https://api.github.com/orgs/{clean_org}/repos?type=public&sort=updated&per_page={eff_limit}",
            f"https://api.github.com/users/{clean_org}/repos?type=public&sort=updated&per_page={eff_limit}",
        ):
            res = http_request(endpoint, headers=headers, timeout_sec=api_timeout, bypass_proxy=False)
            if res.get("ok") and isinstance(res.get("json"), list):
                for r in res["json"][:eff_limit]:
                    if isinstance(r, Mapping) and r.get("html_url"):
                        repo_urls.append(str(r["html_url"]))
                if repo_urls:
                    break
            elif int(res.get("http_status") or 0) != 404:
                break

        # Fallback to `gh repo list` CLI if REST API failed or rate-limited
        if not repo_urls:
            gh_bin = which_tool("gh")
            if gh_bin:
                source_method = "gh_cli"
                gh_res = run_cmd(
                    [gh_bin, "repo", "list", clean_org, "--visibility", "public", "--json", "url,name", "--limit", str(eff_limit)],
                    timeout_sec=min(10.0, max(2.0, eff_budget * 0.3)),
                )
                if gh_res.get("ok") and (gh_res.get("stdout") or "").strip().startswith("["):
                    try:
                        parsed = json.loads(gh_res["stdout"])
                        if isinstance(parsed, list):
                            for r in parsed[:eff_limit]:
                                if isinstance(r, Mapping) and r.get("url"):
                                    repo_urls.append(str(r["url"]))
                    except Exception:
                        pass

        if not repo_urls:
            return {
                "ok": False,
                "mode": "github_org",
                "org": clean_org,
                "source_method": source_method,
                "discovered": 0,
                "swallowed": 0,
                "failed": 0,
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "rate_per_min": 0.0,
                "items": [],
                "error": f"No public repositories discovered for GitHub org/user {clean_org!r}",
            }

        rem_budget = max(2.0, eff_budget - (time.monotonic() - t0))
        out = self.devour_targets(
            repo_urls[:eff_limit],
            max_workers=max_workers or self.max_workers,
            budget_sec=rem_budget,
            out_dir=self._resolve_out_dir(out_dir, subdir=f"github_{slugify(clean_org, max_len=32)}"),
            emit_quad=True,
            probe_io=False,
            verify=False,
            mode="github_org",
            extra_catalog_meta={"org": clean_org, "source_method": source_method},
        )
        out["org"] = clean_org
        out["source_method"] = source_method
        out["elapsed_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
        out["rate_per_min"] = _rate_per_min(int(out.get("swallowed") or 0), (time.monotonic() - t0))
        return out

    def devour_arsenal(
        self,
        *,
        query: str = "",
        limit: int = 150,
        out_dir: Path | str | None = None,
    ) -> dict[str, Any]:
        """Absorb all `tech-arsenal-hub` organs via `ArsenalBridge` in <1s into a unified searchable catalog."""
        t0 = time.monotonic()
        bridge = self._get_arsenal_bridge()
        items = bridge.list_organs(query=query, limit=limit)
        elapsed_sec = time.monotonic() - t0
        elapsed_ms = round(elapsed_sec * 1000.0, 2)
        rate = _rate_per_min(len(items), elapsed_sec)

        eff_out = self._resolve_out_dir(out_dir, subdir="arsenal")
        catalog_path = eff_out / "devour_catalog.json"
        catalog_doc = {
            "schema_version": "swallow-devour-catalog/1.0",
            "mode": "arsenal",
            "generated_at": now_utc_iso(),
            "arsenal_dir": str(bridge.arsenal_dir),
            "query": str(query or ""),
            "discovered": len(items),
            "swallowed": len(items),
            "failed": 0,
            "elapsed_ms": elapsed_ms,
            "rate_per_min": rate,
            "items": items,
        }
        _atomic_write_json(catalog_path, scrub_outbound(catalog_doc, scrub_pii=False), mode=0o600)

        return scrub_outbound(
            {
                "ok": True,
                "mode": "arsenal",
                "arsenal_dir": str(bridge.arsenal_dir),
                "discovered": len(items),
                "swallowed": len(items),
                "failed": 0,
                "elapsed_ms": elapsed_ms,
                "rate_per_min": rate,
                "catalog_path": str(catalog_path),
                "items": items,
            },
            scrub_pii=False,
        )


__all__ = ["MassDevourer"]
