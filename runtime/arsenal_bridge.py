"""Zero-Copy Unified Indexer & Invoker for `tech-arsenal-hub` (`runtime/arsenal_bridge.py`).

Pure Python 3.11/3.12+ standard library only (zero mandatory third-party deps).
Zero hardcoded user home paths: resolves via `arsenal_dir` argument,
`SWALLOW_ARSENAL_DIR` env var, or `Path.home() / ".swallow-anything/arsenal-hub"`.
Degrades cleanly to 0 entries on machines without `tech-arsenal-hub` (e.g., Linux CI).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shlex
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Mapping

PROJ_ROOT = Path(__file__).resolve().parent.parent
if str(PROJ_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJ_ROOT))

from mcpifier.cap_ir import scrub_outbound, scrub_string_secrets  # noqa: E402
from organs._common import slugify  # noqa: E402

_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9_.\u4e00-\u9fff-]+")
_RESULT_SENTINEL = "__ARSENAL_BRIDGE_RESULT__:"
_DEFAULT_TIMEOUT_SEC = 30.0
_MAX_TIMEOUT_SEC = 120.0
_MAX_OUTPUT_BYTES = 1_048_576

_SUBPROCESS_PY_RUNNER = r"""
import importlib
import importlib.util
import json
import os
from pathlib import Path
import sys

SENTINEL = "__ARSENAL_BRIDGE_RESULT__:"

def _load_target(spec: str, module_path: str, callable_name: str):
    if module_path and callable_name:
        p = Path(module_path).expanduser().resolve()
        if p.is_file():
            m_spec = importlib.util.spec_from_file_location("_arsenal_dyn_mod", str(p))
            if m_spec is None or m_spec.loader is None:
                raise RuntimeError(f"Unable to load module spec from {p}")
            mod = importlib.util.module_from_spec(m_spec)
            m_spec.loader.exec_module(mod)
            return getattr(mod, callable_name)
    raw_mod, sep, fn_name = (spec or "").rpartition(":")
    if not sep or not raw_mod or not fn_name:
        raise ValueError(f"Invalid python_target spec: {spec!r}")
    mod_path = Path(raw_mod).expanduser()
    if mod_path.is_file():
        m_spec = importlib.util.spec_from_file_location("_arsenal_file_mod", str(mod_path))
        if m_spec is None or m_spec.loader is None:
            raise RuntimeError(f"Unable to load module spec from {mod_path}")
        mod = importlib.util.module_from_spec(m_spec)
        m_spec.loader.exec_module(mod)
        return getattr(mod, fn_name)
    mod = importlib.import_module(raw_mod)
    return getattr(mod, fn_name)

def main() -> int:
    req = json.loads(sys.stdin.read() or "{}")
    arsenal_dir = req.get("arsenal_dir") or ""
    if arsenal_dir:
        ad = Path(arsenal_dir)
        for p in (ad, ad / "tech_arsenal"):
            sp = str(p)
            if p.is_dir() and sp not in sys.path:
                sys.path.insert(0, sp)
    fn = _load_target(
        str(req.get("python_target") or ""),
        str(req.get("module_path") or ""),
        str(req.get("callable_name") or ""),
    )
    payload = req.get("args")
    if not isinstance(payload, dict):
        payload = {}
    out = fn(payload)
    print(SENTINEL + json.dumps({"ok": True, "data": out}, ensure_ascii=False, default=str), flush=True)
    return 0

if __name__ == "__main__":
    try:
        _rc = main()
    except Exception as exc:
        print(
            SENTINEL + json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False),
            flush=True,
        )
        raise SystemExit(1)
    raise SystemExit(_rc)
"""


def _default_arsenal_dir() -> Path:
    env_dir = (os.environ.get("SWALLOW_ARSENAL_DIR") or "").strip()
    if env_dir:
        return Path(os.path.expanduser(env_dir))
    mac_default = Path.home() / ".swallow-anything" / "arsenal-hub"
    if mac_default.is_dir():
        return mac_default
    sibling = PROJ_ROOT.parent / "tech-arsenal-hub"
    if sibling.is_dir():
        return sibling
    return mac_default


def _parse_inputs_spec(raw: Any) -> dict[str, Any]:
    if isinstance(raw, Mapping):
        return dict(raw)
    if isinstance(raw, str):
        text = raw.strip()
        if text.startswith("{"):
            try:
                parsed = json.loads(text)
                if isinstance(parsed, dict):
                    return parsed
            except Exception:
                return {}
    return {}


def _extract_tools_and_op_key(
    manifest: Mapping[str, Any],
    input_schema: Mapping[str, Any],
) -> tuple[list[str], str]:
    """Derive tool/op names and dispatch key (`op`/`action`/`mode`) from a manifest."""
    explicit_tools = manifest.get("tools")
    if isinstance(explicit_tools, list) and explicit_tools:
        names: list[str] = []
        for item in explicit_tools:
            if isinstance(item, str) and item.strip():
                names.append(item.strip())
            elif isinstance(item, Mapping) and item.get("name"):
                names.append(str(item["name"]).strip())
        if names:
            return names[:32], "op"

    props = input_schema.get("properties")
    if isinstance(props, Mapping):
        for candidate_key in ("op", "action", "mode", "command"):
            prop = props.get(candidate_key)
            if isinstance(prop, Mapping):
                enum_vals = prop.get("enum")
                if isinstance(enum_vals, list) and enum_vals:
                    clean = [str(v).strip() for v in enum_vals if str(v).strip()]
                    if clean:
                        return clean[:32], candidate_key

    pt = str(manifest.get("python_target") or "").strip()
    if ":" in pt:
        fn_name = pt.rpartition(":")[2].strip()
        if fn_name:
            return [fn_name], "op"
    if manifest.get("callable_name"):
        return [str(manifest["callable_name"]).strip()], "op"
    return ["invoke"], "op"


def _make_arsenal_cap_id(raw_id: str, fallback_stem: str) -> tuple[str, str]:
    base = slugify(raw_id or fallback_stem, max_len=60, default="organ")
    if base.startswith("arsenal_"):
        slug = base[len("arsenal_") :] or base
        return base, slug
    return f"arsenal_{base}", base


def _run_bounded_subprocess(
    argv: list[str],
    *,
    timeout_sec: float,
    cwd: Path | None = None,
    env_extra: dict[str, str] | None = None,
    stdin_bytes: bytes | None = None,
) -> dict[str, Any]:
    env = os.environ.copy()
    env.setdefault("NO_COLOR", "1")
    env.setdefault("PYTHONUNBUFFERED", "1")
    if env_extra:
        env.update(env_extra)
    t0 = time.monotonic()
    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(cwd) if cwd and cwd.is_dir() else None,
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
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "stdout": "",
            "stderr": str(exc),
            "error": str(exc),
        }

    out_s = (out_b or b"")[:_MAX_OUTPUT_BYTES].decode("utf-8", errors="replace")
    err_s = (err_b or b"")[:_MAX_OUTPUT_BYTES].decode("utf-8", errors="replace")
    return {
        "ok": (rc == 0 and not timed_out),
        "returncode": rc,
        "timed_out": timed_out,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "stdout": out_s,
        "stderr": err_s,
        "error": "timeout" if timed_out else (err_s.strip()[:300] if rc != 0 else ""),
    }


class ArsenalBridge:
    """Zero-copy cached indexer, keyword searcher, and safe invoker for `tech-arsenal-hub`."""

    def __init__(
        self,
        arsenal_dir: Path | str | None = None,
        *,
        cache_ttl_sec: float = 60.0,
        public_safe_only: bool = False,
    ) -> None:
        if arsenal_dir is not None and str(arsenal_dir).strip():
            self.arsenal_dir = Path(os.path.expanduser(str(arsenal_dir).strip()))
        else:
            self.arsenal_dir = _default_arsenal_dir()
        self.cache_ttl_sec = max(1.0, float(cache_ttl_sec))
        self.public_safe_only = bool(public_safe_only)
        self._lock = threading.RLock()
        self._cache_ts: float = 0.0
        self._cache_sig: tuple[str, int, int] = ("", 0, 0)
        self._organs: list[dict[str, Any]] = []
        self._alias_map: dict[str, dict[str, Any]] = {}

    def _resolve_manifests_dir(self) -> Path | None:
        root = self.arsenal_dir
        if not root.is_dir():
            return None
        for cand in (root / "tech_arsenal" / "manifests", root / "manifests", root):
            if cand.is_dir():
                try:
                    for entry in cand.iterdir():
                        if entry.is_file() and entry.suffix.lower() == ".json":
                            return cand
                except OSError:
                    continue
        return None

    def _dir_signature(self, mdir: Path | None) -> tuple[str, int, int]:
        if mdir is None or not mdir.is_dir():
            return ("", 0, 0)
        try:
            st = mdir.stat()
            json_files = [p for p in mdir.iterdir() if p.is_file() and p.suffix.lower() == ".json"]
            return (str(mdir), int(st.st_mtime_ns), len(json_files))
        except OSError:
            return (str(mdir), 0, 0)

    def _scan_locked(self, *, force: bool = False) -> list[dict[str, Any]]:
        now = time.monotonic()
        mdir = self._resolve_manifests_dir()
        sig = self._dir_signature(mdir)
        if not force and self._cache_ts > 0.0 and sig == self._cache_sig and (now - self._cache_ts) < self.cache_ttl_sec:
            return self._organs

        organs: list[dict[str, Any]] = []
        alias_map: dict[str, dict[str, Any]] = {}

        if mdir is not None and mdir.is_dir():
            for fp in sorted(mdir.glob("*.json")):
                if fp.name.startswith("."):
                    continue
                try:
                    raw = json.loads(fp.read_text(encoding="utf-8", errors="replace"))
                except Exception:
                    continue
                if not isinstance(raw, Mapping):
                    continue
                # Must look like an organ manifest (skip unrelated state JSON if scanning root)
                if not any(
                    raw.get(k)
                    for k in ("card_id", "cap_id", "python_target", "cli_command", "command", "entrypoint", "module_path")
                ):
                    continue

                card_id = str(raw.get("card_id") or raw.get("cap_id") or fp.stem).strip()
                hand_id = str(raw.get("hand_id") or "").strip()
                cap_id, slug = _make_arsenal_cap_id(card_id, fp.stem)
                title = str(raw.get("title") or card_id or fp.stem).strip()
                mechanism = str(raw.get("mechanism") or "").strip()
                presence_note = str(raw.get("presence_note") or "").strip()
                description = str(raw.get("description") or mechanism or presence_note or title).strip()
                category = str(raw.get("category") or raw.get("gate") or "general").strip()
                input_schema = _parse_inputs_spec(raw.get("inputs_spec") or raw.get("input_schema"))
                tools, op_key = _extract_tools_and_op_key(raw, input_schema)
                python_target = str(raw.get("python_target") or "").strip()
                module_path = str(raw.get("module_path") or "").strip()
                callable_name = str(raw.get("callable_name") or "").strip()
                cli_command = raw.get("cli_command") or raw.get("command") or raw.get("entrypoint")
                is_public = bool(raw.get("is_public", False))
                try:
                    price_micros = max(0, int(raw.get("price_micros") or 0))
                except (TypeError, ValueError):
                    price_micros = 0
                try:
                    exec_timeout = max(1.0, min(float(raw.get("exec_timeout") or _DEFAULT_TIMEOUT_SEC), _MAX_TIMEOUT_SEC))
                except (TypeError, ValueError):
                    exec_timeout = _DEFAULT_TIMEOUT_SEC

                record: dict[str, Any] = {
                    "cap_id": cap_id,
                    "slug": slug,
                    "card_id": card_id,
                    "hand_id": hand_id,
                    "manifest_stem": fp.stem,
                    "title": title,
                    "description": description[:400],
                    "category": category,
                    "tools": tools,
                    "op_key": op_key,
                    "input_schema": input_schema,
                    "outputs_spec": str(raw.get("outputs_spec") or "")[:300],
                    "preconditions": str(raw.get("preconditions") or "")[:300],
                    "side_effects": str(raw.get("side_effects") or "")[:300],
                    "manifest_path": str(fp.resolve()),
                    "python_target": python_target,
                    "module_path": module_path,
                    "callable_name": callable_name,
                    "cli_command": cli_command,
                    "exec_timeout": exec_timeout,
                    "is_public": is_public,
                    "price_micros": price_micros,
                    "source": "tech_arsenal_hub",
                    "origin": "tech_arsenal_hub",
                    "surface": "arsenal",
                    "source_kind": "tech_arsenal_organ",
                }
                organs.append(record)

                # Index all lookup aliases (exact & case-insensitive)
                stem_clean = fp.stem.lower()
                stem_no_num = re.sub(r"^\d+_", "", stem_clean)
                for alias in (
                    cap_id,
                    cap_id.lower(),
                    slug,
                    slug.lower(),
                    card_id,
                    card_id.lower(),
                    hand_id,
                    hand_id.lower(),
                    fp.stem,
                    stem_clean,
                    f"arsenal_{stem_clean}",
                    stem_no_num,
                    f"arsenal_{stem_no_num}" if stem_no_num else "",
                ):
                    if alias and alias not in alias_map:
                        alias_map[alias] = record

        self._organs = organs
        self._alias_map = alias_map
        self._cache_sig = sig
        self._cache_ts = now
        return self._organs

    def refresh(self) -> int:
        """Force re-scan of `tech-arsenal-hub` manifests and return indexed count."""
        with self._lock:
            return len(self._scan_locked(force=True))

    def count(self) -> int:
        """Return total indexed organ count (0 on machines without `tech-arsenal-hub`)."""
        with self._lock:
            return len(self._scan_locked())

    @staticmethod
    def _compact_entry(rec: Mapping[str, Any], *, include_schema: bool = False, score: float | None = None) -> dict[str, Any]:
        out: dict[str, Any] = {
            "cap_id": rec["cap_id"],
            "slug": rec["slug"],
            "card_id": rec["card_id"],
            "title": str(rec["title"])[:160],
            "description": str(rec["description"])[:240],
            "category": rec["category"],
            "tools": list(rec["tools"]),
            "manifest_path": rec["manifest_path"],
            "is_public": int(bool(rec["is_public"])),
            "price_micros": int(rec["price_micros"]),
            "source": "tech_arsenal_hub",
            "origin": "tech_arsenal_hub",
            "surface": "arsenal",
            "source_kind": "tech_arsenal_organ",
        }
        if include_schema:
            out["input_schema"] = rec.get("input_schema") or {}
        if score is not None:
            out["score"] = round(float(score), 2)
        return out

    def list_organs(
        self,
        query: str = "",
        limit: int = 50,
        *,
        category: str = "",
        include_schema: bool = False,
    ) -> list[dict[str, Any]]:
        """Fast cached listing (with optional query/category filter) of Arsenal organs."""
        q_raw = str(query or "").strip()
        if q_raw:
            return self.search(q_raw, limit=limit, category=category, include_schema=include_schema)

        cat_filter = str(category or "").strip().lower()
        with self._lock:
            organs = list(self._scan_locked())

        items: list[dict[str, Any]] = []
        for rec in organs:
            if self.public_safe_only and not rec.get("is_public"):
                continue
            if cat_filter and cat_filter not in str(rec.get("category") or "").lower():
                continue
            items.append(self._compact_entry(rec, include_schema=include_schema))

        if limit is not None and int(limit) > 0:
            items = items[: int(limit)]
        return scrub_outbound(items, scrub_pii=self.public_safe_only)

    def search(
        self,
        query: str,
        limit: int = 15,
        *,
        category: str = "",
        include_schema: bool = False,
    ) -> list[dict[str, Any]]:
        """Keyword/score search returning compact dicts compatible with `CodeModeEngine.search_capabilities`."""
        q_raw = str(query or "").strip().lower()
        q_tokens = [t for t in _TOKEN_SPLIT_RE.split(q_raw) if t]
        cat_filter = str(category or "").strip().lower()
        eff_limit = max(1, min(int(limit or 15), 500))

        with self._lock:
            organs = list(self._scan_locked())

        scored: list[tuple[float, dict[str, Any]]] = []
        for rec in organs:
            if self.public_safe_only and not rec.get("is_public"):
                continue
            cat_l = str(rec.get("category") or "").lower()
            if cat_filter and cat_filter not in cat_l:
                continue

            if not q_tokens:
                score = 10.0 if rec.get("is_public") else 8.0
                scored.append((score, self._compact_entry(rec, include_schema=include_schema, score=score)))
                continue

            cid_l = str(rec["cap_id"]).lower()
            slug_l = str(rec["slug"]).lower()
            card_l = str(rec["card_id"]).lower()
            stem_l = str(rec["manifest_stem"]).lower()
            title_l = str(rec["title"]).lower()
            desc_l = str(rec["description"]).lower()
            tools_l = " ".join(str(t) for t in (rec.get("tools") or [])).lower()
            props_l = " ".join(str(k) for k in ((rec.get("input_schema") or {}).get("properties") or {}).keys()).lower()
            hay = f"{cid_l} {slug_l} {card_l} {stem_l} {title_l} {desc_l} {cat_l} {tools_l} {props_l}"

            score = 0.0
            matched = 0
            for tok in q_tokens:
                if tok in (cid_l, slug_l, card_l, stem_l):
                    score += 100.0
                    matched += 1
                elif tok in cid_l or tok in slug_l or tok in card_l or tok in stem_l:
                    score += 45.0
                    matched += 1
                elif tok in tools_l:
                    score += 30.0
                    matched += 1
                elif tok in title_l:
                    score += 22.0
                    matched += 1
                elif tok in cat_l or tok in desc_l or tok in props_l:
                    score += 12.0
                    matched += 1
                elif tok in hay:
                    score += 8.0
                    matched += 1

            if matched == 0:
                continue
            if matched == len(q_tokens):
                score += 15.0
            if q_raw and q_raw in title_l:
                score += 10.0
            scored.append((score, self._compact_entry(rec, include_schema=include_schema, score=score)))

        scored.sort(key=lambda pair: (-pair[0], str(pair[1].get("cap_id") or "")))
        top = [it for _, it in scored[:eff_limit]]
        return scrub_outbound(top, scrub_pii=self.public_safe_only)

    def get_organ(self, cap_id_or_slug: str) -> dict[str, Any] | None:
        """Resolve full organ metadata by `cap_id`, `card_id`, `hand_id`, `slug`, or manifest stem."""
        key = str(cap_id_or_slug or "").strip()
        if not key:
            return None
        with self._lock:
            self._scan_locked()
            rec = self._alias_map.get(key) or self._alias_map.get(key.lower())
        if rec is None:
            return None
        if self.public_safe_only and not rec.get("is_public"):
            return None
        return scrub_outbound(dict(rec), scrub_pii=self.public_safe_only)

    def _resolve_python_executable(self) -> str:
        venv_py = self.arsenal_dir / ".venv" / "bin" / "python"
        if venv_py.is_file() and os.access(venv_py, os.X_OK):
            return str(venv_py)
        return sys.executable

    def invoke(
        self,
        cap_id_or_slug: str,
        tool: str = "",
        args: Mapping[str, Any] | None = None,
        *,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Safely invoke an Arsenal organ's Python/CLI entrypoint with hard timeout & secret scrubbing."""
        key = str(cap_id_or_slug or "").strip()
        with self._lock:
            self._scan_locked()
            rec = self._alias_map.get(key) or self._alias_map.get(key.lower())

        if rec is None:
            return {
                "ok": False,
                "status": "ORGAN_NOT_FOUND",
                "cap_id": key,
                "source": "tech_arsenal_hub",
                "error": f"Unknown Arsenal organ: {key!r}",
            }

        if self.public_safe_only and not rec.get("is_public"):
            return {
                "ok": False,
                "status": "OWNER_PRIVATE_ONLY",
                "cap_id": rec["cap_id"],
                "source": "tech_arsenal_hub",
                "error": f"Arsenal organ {rec['cap_id']!r} is owner-private (is_public=false)",
            }

        eff_timeout = max(
            1.0,
            min(
                float(timeout_sec if timeout_sec is not None else rec.get("exec_timeout") or _DEFAULT_TIMEOUT_SEC),
                _MAX_TIMEOUT_SEC,
            ),
        )
        payload = dict(args or {})
        clean_tool = str(tool or "").strip()
        op_key = str(rec.get("op_key") or "op")
        fn_name = str(rec.get("python_target") or "").rpartition(":")[2].strip()
        if clean_tool and clean_tool not in ("invoke", "run", "default", fn_name):
            if op_key not in payload:
                payload[op_key] = clean_tool

        # Path 1: Python module/file callable (`python_target` or `module_path` + `callable_name`)
        if rec.get("python_target") or (rec.get("module_path") and rec.get("callable_name")):
            py_bin = self._resolve_python_executable()
            req_obj = {
                "arsenal_dir": str(self.arsenal_dir),
                "python_target": rec.get("python_target") or "",
                "module_path": rec.get("module_path") or "",
                "callable_name": rec.get("callable_name") or "",
                "args": payload,
            }
            existing_pp = os.environ.get("PYTHONPATH", "")
            pp_parts = [str(self.arsenal_dir), str(self.arsenal_dir / "tech_arsenal")]
            if existing_pp:
                pp_parts.append(existing_pp)
            env_extra = {
                "PYTHONPATH": os.pathsep.join(pp_parts),
                "NO_PROXY": os.environ.get("NO_PROXY", "*"),
            }
            sub = _run_bounded_subprocess(
                [py_bin, "-B", "-c", _SUBPROCESS_PY_RUNNER],
                timeout_sec=eff_timeout,
                cwd=self.arsenal_dir if self.arsenal_dir.is_dir() else None,
                env_extra=env_extra,
                stdin_bytes=json.dumps(req_obj, ensure_ascii=False).encode("utf-8"),
            )
            parsed_envelope: dict[str, Any] | None = None
            for line in reversed((sub.get("stdout") or "").splitlines()):
                if _RESULT_SENTINEL in line:
                    raw_json = line.split(_RESULT_SENTINEL, 1)[1].strip()
                    try:
                        cand = json.loads(raw_json)
                        if isinstance(cand, dict):
                            parsed_envelope = cand
                            break
                    except Exception:
                        pass

            if sub.get("timed_out"):
                return scrub_outbound(
                    {
                        "ok": False,
                        "status": "TIMEOUT",
                        "cap_id": rec["cap_id"],
                        "tool": clean_tool or (rec["tools"][0] if rec["tools"] else "invoke"),
                        "source": "tech_arsenal_hub",
                        "elapsed_ms": sub["elapsed_ms"],
                        "error": f"Arsenal organ timed out after {eff_timeout:.1f}s",
                    },
                    scrub_pii=self.public_safe_only,
                )

            if parsed_envelope is not None and parsed_envelope.get("ok"):
                data = parsed_envelope.get("data")
                inner_ok = bool(data.get("ok", True)) if isinstance(data, Mapping) else True
                return scrub_outbound(
                    {
                        "ok": inner_ok,
                        "status": "OK" if inner_ok else "ORGAN_ERROR",
                        "cap_id": rec["cap_id"],
                        "tool": clean_tool or (rec["tools"][0] if rec["tools"] else "invoke"),
                        "source": "tech_arsenal_hub",
                        "elapsed_ms": sub["elapsed_ms"],
                        "result": data,
                    },
                    scrub_pii=self.public_safe_only,
                )

            err_msg = (
                str(parsed_envelope.get("error"))
                if parsed_envelope and parsed_envelope.get("error")
                else (sub.get("error") or sub.get("stderr") or sub.get("stdout") or "invocation_failed")
            )
            return scrub_outbound(
                {
                    "ok": False,
                    "status": "INVOCATION_FAILED",
                    "cap_id": rec["cap_id"],
                    "tool": clean_tool or (rec["tools"][0] if rec["tools"] else "invoke"),
                    "source": "tech_arsenal_hub",
                    "returncode": sub.get("returncode"),
                    "elapsed_ms": sub["elapsed_ms"],
                    "error": scrub_string_secrets(str(err_msg))[:500],
                },
                scrub_pii=self.public_safe_only,
            )

        # Path 2: CLI / command entrypoint manifest
        cli_cmd = rec.get("cli_command")
        if cli_cmd:
            argv = [str(x) for x in cli_cmd] if isinstance(cli_cmd, list) else shlex.split(str(cli_cmd))
            if clean_tool and clean_tool not in ("invoke", "run"):
                argv.append(clean_tool)
            sub = _run_bounded_subprocess(
                argv,
                timeout_sec=eff_timeout,
                cwd=self.arsenal_dir if self.arsenal_dir.is_dir() else None,
                stdin_bytes=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            )
            stdout_txt = (sub.get("stdout") or "").strip()
            parsed: Any = stdout_txt
            if stdout_txt.startswith(("{", "[")):
                try:
                    parsed = json.loads(stdout_txt)
                except Exception:
                    parsed = stdout_txt
            return scrub_outbound(
                {
                    "ok": bool(sub.get("ok")),
                    "status": "TIMEOUT" if sub.get("timed_out") else ("OK" if sub.get("ok") else "INVOCATION_FAILED"),
                    "cap_id": rec["cap_id"],
                    "tool": clean_tool or "invoke",
                    "source": "tech_arsenal_hub",
                    "elapsed_ms": sub["elapsed_ms"],
                    "result": parsed,
                    "error": scrub_string_secrets(str(sub.get("error") or ""))[:400],
                },
                scrub_pii=self.public_safe_only,
            )

        return {
            "ok": False,
            "status": "NO_ENTRYPOINT",
            "cap_id": rec["cap_id"],
            "source": "tech_arsenal_hub",
            "error": "Manifest defines neither python_target nor cli_command",
        }


__all__ = ["ArsenalBridge"]
