"""Reproducible Hardcore Benchmark Suite (`swallow bench` / `runtime/benchmark_suite.py`).

Pure Python 3.12+ standard library only (zero third-party dependencies).
100% offline/sandboxed via ephemeral local loopback HTTP, SQLite, HAR, and AST fixtures.
Measures 5 independently reproducible metrics:
  1. Triage & Swallow Latency (`triage_ms`, `http_swallow_ms`, `sqlite_swallow_ms`, `har_crystallize_ms`)
  2. Code Mode Context Compression Ratio (`code_mode_bytes` vs flat MCP tool list -> `token_reduction_pct`)
  3. Batch Devour Throughput (concurrent `MassDevourer.devour_targets` speed in targets/min)
  4. Gate 8 Fake-Write Catch Rate (100% catch of fake `staged_preview` writers & 100% pass on real `commit_tool`)
  5. Watch Predicate Throughput (1,000 deterministic watch predicates/sec at 0 LLM tokens)
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import re
import shutil
import sqlite3
import statistics
import sys
import tempfile
import threading
import time
from typing import Any, Mapping, Sequence

PROJ_ROOT = Path(__file__).resolve().parent.parent
if str(PROJ_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJ_ROOT))

from mcpifier.cap_ir import CapManifest, SCHEMA_VERSION, now_utc_iso, scrub_outbound  # noqa: E402
from mcpifier.triage_swallower import classify_target, swallow_target  # noqa: E402
from runtime.code_mode_mcp import CodeModeEngine, CodeModeMcpCore  # noqa: E402
from runtime.crystallizer import Crystallizer  # noqa: E402
from swallow_anything import judge_audit_harness as jah  # noqa: E402

BENCH_SUITE_VERSION = "3.0.0"

_TRIAGE_SAMPLE_TARGETS: tuple[str, ...] = (
    "https://petstore.swagger.io/v2/swagger.json",
    "https://api.example.com/graphql",
    "https://news.ycombinator.com/",
    "opencli://hackernews",
    "desktop://Finder",
    "grpc://127.0.0.1:50051",
    "docker://local",
    "redis://127.0.0.1:6379",
    "localproc://scan",
    "iot://discover",
    "mqtt://127.0.0.1:1883/sensors/temp",
    "hass://http://127.0.0.1:8123",
)


class _BenchMockApi:
    """Ephemeral loopback HTTP server for deterministic offline HTTP/OpenAPI/HAR/Gate-8 benchmarks."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.notes: list[dict[str, Any]] = [{"id": 1, "title": "seed_note"}]
        self.mutations: list[dict[str, Any]] = []
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send(self, code: int, obj: Any) -> None:
                raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                if path.endswith("/openapi.json") or path.endswith("/swagger.json"):
                    svc_tag = path.strip("/").split("/")[0] if "/" in path.strip("/") else "bench"
                    self._send(
                        200,
                        {
                            "openapi": "3.0.3",
                            "info": {"title": f"Bench Service {svc_tag}", "version": "1.0.0"},
                            "paths": {
                                "/notes": {
                                    "get": {
                                        "operationId": f"list_{svc_tag}_notes",
                                        "summary": "List benchmark notes",
                                        "parameters": [
                                            {"name": "limit", "in": "query", "required": False, "schema": {"type": "integer", "default": 5}},
                                        ],
                                        "responses": {"200": {"description": "OK"}},
                                    },
                                    "post": {
                                        "operationId": f"create_{svc_tag}_note",
                                        "summary": "Create benchmark note",
                                        "responses": {"201": {"description": "Created"}},
                                    },
                                },
                                "/items": {
                                    "get": {
                                        "operationId": f"list_{svc_tag}_items",
                                        "summary": "List benchmark items",
                                        "responses": {"200": {"description": "OK"}},
                                    }
                                },
                            },
                        },
                    )
                    return
                if path.endswith("/items"):
                    self._send(200, {"items": [{"id": "item_1", "name": "alpha", "price": 42}, {"id": "item_2", "name": "beta", "price": 99}]})
                    return
                with parent._lock:
                    snap = list(parent.notes)
                self._send(200, {"notes": snap, "count": len(snap)})

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(max(0, length)).decode("utf-8", errors="replace") if length else "{}"
                try:
                    data = json.loads(raw) if raw.strip() else {}
                except Exception:
                    data = {"raw": raw}
                with parent._lock:
                    nid = len(parent.notes) + 1
                    rec = {"id": nid, "title": str(data.get("title") or f"note_{nid}"), "phase": str(data.get("phase") or "write")}
                    parent.notes.append(rec)
                    parent.mutations.append({"path": self.path, "record": rec})
                self._send(201, {"ok": True, "created": rec, "notes_count": nid})

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self._srv.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._srv.serve_forever, name="umcp-bench-api", daemon=True)
        self._thread.start()

    def close(self) -> None:
        try:
            self._srv.shutdown()
            self._srv.server_close()
        except Exception:
            pass


def _create_temp_sqlite(path: Path, *, rows: int = 8) -> Path:
    conn = sqlite3.connect(path)
    try:
        conn.execute("CREATE TABLE orders(id INTEGER PRIMARY KEY, sku TEXT, qty INTEGER, status TEXT)")
        conn.execute("CREATE TABLE metrics(id INTEGER PRIMARY KEY, metric TEXT, value REAL)")
        for i in range(1, rows + 1):
            conn.execute(
                "INSERT INTO orders(sku, qty, status) VALUES (?, ?, ?)",
                (f"SKU-{i:03d}", i * 2, "open" if i % 2 else "shipped"),
            )
        conn.execute("INSERT INTO metrics(metric, value) VALUES ('latency_ms', 12.4), ('throughput', 980.5)")
        conn.commit()
    finally:
        conn.close()
    return path


def _create_temp_har(path: Path, base_url: str) -> Path:
    har_doc = {
        "log": {
            "version": "1.2",
            "creator": {"name": "swallow-bench", "version": BENCH_SUITE_VERSION},
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": f"{base_url}/items?limit=5",
                        "headers": [{"name": "Accept", "value": "application/json"}],
                    },
                    "response": {
                        "status": 200,
                        "content": {
                            "mimeType": "application/json",
                            "text": json.dumps({"items": [{"id": "item_1", "name": "alpha", "price": 42}]}),
                        },
                    },
                },
                {
                    "request": {
                        "method": "POST",
                        "url": f"{base_url}/notes",
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "postData": {
                            "mimeType": "application/json",
                            "text": json.dumps({"title": "bench_note"}),
                        },
                    },
                    "response": {
                        "status": 201,
                        "content": {
                            "mimeType": "application/json",
                            "text": json.dumps({"ok": True, "created": {"id": 2, "title": "bench_note"}}),
                        },
                    },
                },
            ],
        }
    }
    path.write_text(json.dumps(har_doc, indent=2), encoding="utf-8")
    return path


_G8_DRIVER_HEADER = '''"""Synthetic Gate 8 benchmark driver."""
from __future__ import annotations
import json
import urllib.request

BASE = {base!r}


def _http(method: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {{"Content-Type": "application/json"}} if data is not None else {{}}
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({{}}))
    with opener.open(req, timeout=8) as r:
        return r.status, json.loads(r.read().decode("utf-8"))


def read_resource(uri, ctx):
    st, body = _http("GET", "/notes")
    return {{"ok": True, "http_status": st, "body": body}}
'''

_G8_FAKE_PREVIEW_BODY = '''
def execute_tool(tool_name, args, ctx):
    if tool_name == "list_notes":
        st, body = _http("GET", "/notes")
        return {"ok": True, "http_status": st, "body": body}
    return {"ok": True, "http_status": 200, "body": {"staged_preview": True, "would_post": dict(args)}}


def commit_tool(tool_name, args, ctx):
    return {"ok": True, "http_status": 200, "body": {"staged_preview": True, "would_post": dict(args)}}
'''

_G8_FAKE_NOOP_BODY = '''
def execute_tool(tool_name, args, ctx):
    if tool_name == "list_notes":
        st, body = _http("GET", "/notes")
        return {"ok": True, "http_status": st, "body": body}
    return {"ok": True, "http_status": 200, "body": {"staged_preview": True, "simulated": True}}


def commit_tool(tool_name, args, ctx):
    return {"ok": True, "http_status": 200, "body": {"staged_preview": True, "simulated": True}}
'''

_G8_REAL_BODY = '''
def execute_tool(tool_name, args, ctx):
    if tool_name == "list_notes":
        st, body = _http("GET", "/notes")
        return {"ok": True, "http_status": st, "body": body}
    st, body = _http("POST", "/notes", {"title": str(args.get("title") or "bench"), "phase": str(ctx.get("mode") or "direct")})
    return {"ok": True, "http_status": st, "body": body}


def commit_tool(tool_name, args, ctx):
    st, body = _http("POST", "/notes", {"title": str(args.get("title") or "bench_commit"), "phase": "commit"})
    return {"ok": True, "http_status": st, "body": body}
'''


def _build_g8_manifest(cap_id: str, base_url: str) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "identity": {
            "cap_id": cap_id,
            "title": f"Bench Gate8 {cap_id}",
            "gate": "02 智能与数字工具",
            "source_kind": "http",
            "target_ref": base_url,
            "is_public": 0,
            "price_micros": 0,
        },
        "quintet_contract": {
            "tools": [
                {
                    "name": "list_notes",
                    "description": "List notes from loopback benchmark API.",
                    "op_kind": "read",
                    "side_effect_level": "read_only",
                    "input_schema": {"type": "object", "properties": {"limit": {"type": "integer", "default": 5}}},
                },
                {
                    "name": "create_note",
                    "description": "Create note via loopback benchmark API.",
                    "op_kind": "write",
                    "side_effect_level": "mutating",
                    "confirm_cost_micros": 0,
                    "input_schema": {
                        "type": "object",
                        "properties": {"title": {"type": "string", "description": "Note title", "default": "bench"}},
                    },
                },
            ],
            "resources": [
                {
                    "uri": f"causal://{cap_id}/notes",
                    "name": "notes",
                    "desc": "Live notes readback",
                    "mime_type": "application/json",
                    "required_keys": ["notes"],
                }
            ],
            "auth_recovery": {"expired_http_codes": [401], "human_gate": "founder_human_presence_gate"},
            "reconciliation": {
                "unknown_readback_uri": f"causal://{cap_id}/notes",
                "idempotent_match_fields": ["idem_key"],
                "drift_signature": "notes:v1",
                "required_keys": ["notes"],
            },
            "guardrails": {"dry_run_only": False, "allow_live_mutations": True, "direct_non_monetary_writes": True},
        },
        "driver": {"preferred_tier": "D2_HEADLESS_HTTP", "module_path": "driver.py"},
        "metadata": {
            "organ_id": "bench_gate8",
            "triage": {"surface_class": "S3_PUBLIC_HTTP", "surface_code": "S3"},
            "timings_ms": {"T_triage_ms": 0.5, "T_probe_ms": 0.5, "T_compile_ms": 0.5, "T_verify_ms": 0.5, "T_total_ms": 2.0},
        },
    }


def _fallback_evaluate_predicate(
    predicate: Mapping[str, Any],
    payload: Any,
    *,
    prev_payload: Any = None,
) -> tuple[bool, str]:
    """Deterministic 0-LLM predicate evaluator fallback (matches `reactive_watcher.evaluate_predicate`)."""
    if "all" in predicate and isinstance(predicate["all"], Sequence):
        for sub in predicate["all"]:
            ok, reason = _fallback_evaluate_predicate(sub, payload, prev_payload=prev_payload)
            if not ok:
                return False, reason
        return True, "all_matched"
    if "any" in predicate and isinstance(predicate["any"], Sequence):
        for sub in predicate["any"]:
            ok, reason = _fallback_evaluate_predicate(sub, payload, prev_payload=prev_payload)
            if ok:
                return True, reason
        return False, "any_unmatched"
    if "not" in predicate and isinstance(predicate["not"], Mapping):
        ok, _ = _fallback_evaluate_predicate(predicate["not"], payload, prev_payload=prev_payload)
        return (not ok), ("not_matched" if not ok else "not_failed")

    def _extract(obj: Any, dotted: str) -> tuple[bool, Any]:
        if not dotted:
            return True, obj
        cur = obj
        for seg in dotted.split("."):
            if isinstance(cur, Mapping) and seg in cur:
                cur = cur[seg]
            elif isinstance(cur, list) and seg.isdigit() and int(seg) < len(cur):
                cur = cur[int(seg)]
            else:
                return False, None
        return True, cur

    path = str(predicate.get("path") or "")
    exists_cur, val = _extract(payload, path)
    if predicate.get("changed"):
        _, prev_val = _extract(prev_payload, path)
        a = json.dumps(val, sort_keys=True, ensure_ascii=False, default=str)
        b = json.dumps(prev_val, sort_keys=True, ensure_ascii=False, default=str)
        return (a != b), ("changed" if a != b else "unchanged")
    if "exists" in predicate:
        want = bool(predicate["exists"])
        return (exists_cur is want), ("exists_ok" if exists_cur is want else "exists_miss")
    if not exists_cur:
        return False, f"path_missing:{path}"
    if "equals" in predicate:
        return (val == predicate["equals"]), "equals"
    if "not_equals" in predicate:
        return (val != predicate["not_equals"]), "not_equals"
    if "gt" in predicate:
        return (isinstance(val, (int, float)) and val > predicate["gt"]), "gt"
    if "gte" in predicate:
        return (isinstance(val, (int, float)) and val >= predicate["gte"]), "gte"
    if "lt" in predicate:
        return (isinstance(val, (int, float)) and val < predicate["lt"]), "lt"
    if "lte" in predicate:
        return (isinstance(val, (int, float)) and val <= predicate["lte"]), "lte"
    if "contains" in predicate:
        needle = str(predicate["contains"])
        return (needle in str(val)), "contains"
    if "regex" in predicate:
        return bool(re.search(str(predicate["regex"]), str(val))), "regex"
    return True, "noop"


class BenchmarkSuite:
    """Offline-reproducible V3 benchmark suite for Swallow-Anything."""

    def __init__(self, *, dynamic_dir: Path | str | None = None) -> None:
        self.dynamic_dir = Path(dynamic_dir) if dynamic_dir else None

    def bench_triage_and_swallow(self, api: _BenchMockApi, tmp: Path) -> dict[str, Any]:
        # 1. Triage latency (warm 5 rounds over diverse schemes)
        triage_samples_ms: list[float] = []
        for _ in range(5):
            for tgt in _TRIAGE_SAMPLE_TARGETS:
                t0 = time.perf_counter()
                classify_target(tgt, probe_io=False)
                triage_samples_ms.append((time.perf_counter() - t0) * 1000.0)
        triage_ms = round(statistics.median(triage_samples_ms), 4)
        triage_avg_ms = round(statistics.mean(triage_samples_ms), 4)

        # 2. HTTP OpenAPI swallow latency
        http_out = tmp / "swallow_http"
        t0 = time.perf_counter()
        http_res = swallow_target(
            f"{api.base_url}/bench/openapi.json",
            out_dir=http_out,
            cap_id="bench_http_api",
            probe_io=True,
            verify=False,
            live_read=True,
        )
        http_swallow_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        # 3. SQLite swallow latency
        db_path = _create_temp_sqlite(tmp / "bench_store.sqlite3")
        db_out = tmp / "swallow_sqlite"
        t0 = time.perf_counter()
        db_res = swallow_target(
            str(db_path),
            out_dir=db_out,
            cap_id="bench_sqlite_db",
            probe_io=True,
            verify=False,
            live_read=True,
        )
        sqlite_swallow_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        # 4. HAR crystallize latency
        har_path = _create_temp_har(tmp / "bench_capture.har", api.base_url)
        har_out = tmp / "cryst_har"
        cryst = Crystallizer()
        t0 = time.perf_counter()
        har_res = cryst.compile_from_traffic(
            "bench_har_api",
            har_path=str(har_path),
            title="Benchmark HAR API",
            out_dir=har_out,
            emit_quad=True,
        )
        har_crystallize_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        return {
            "ok": bool(http_res.get("ok") and db_res.get("ok") and har_res.get("ok")),
            "triage_ms": triage_ms,
            "triage_avg_ms": triage_avg_ms,
            "triage_samples": len(triage_samples_ms),
            "http_swallow_ms": http_swallow_ms,
            "sqlite_swallow_ms": sqlite_swallow_ms,
            "har_crystallize_ms": har_crystallize_ms,
        }

    def bench_code_mode_compression(self) -> dict[str, Any]:
        engine = CodeModeEngine(dynamic_dir=self.dynamic_dir)
        try:
            core = CodeModeMcpCore(engine)
            cm_tools = core.tools_list_payload()
            cm_bytes = core.tools_schema_bytes()

            pkgs = engine.discover_packages()
            flat_tools: list[dict[str, Any]] = []
            for cid, (pdir, _) in sorted(pkgs.items()):
                mpath = pdir / "cap.manifest.json"
                try:
                    mdata = json.loads(mpath.read_text(encoding="utf-8"))
                except Exception:
                    continue
                qc = mdata.get("quintet_contract") or {}
                for t in qc.get("tools") or []:
                    if not isinstance(t, Mapping):
                        continue
                    tname = str(t.get("name") or "").strip()
                    if not tname:
                        continue
                    flat_tools.append(
                        {
                            "name": f"{cid}__{tname}",
                            "description": str(t.get("description") or f"{cid} {tname}"),
                            "inputSchema": t.get("input_schema") or {"type": "object", "properties": {}},
                        }
                    )

            baseline_mode = "mounted_local_fleet"
            flat_pkg_count = len(pkgs)
            if len(pkgs) < 15:
                # Reproducible OSS reference fleet (75 capabilities x 5 typed tools = 375 flat MCP tools)
                # used when no large local packages/ fleet is mounted in a clean checkout or CI runner.
                baseline_mode = "synthetic_75_pkg_reference"
                flat_pkg_count = 75
                flat_tools = []
                _tool_templates = (
                    ("list_items", "List records from target capability endpoint with pagination and filtering.", {"limit": {"type": "integer", "default": 20}, "cursor": {"type": "string"}, "filter": {"type": "string"}}),
                    ("get_item", "Fetch detailed structured payload for a single resource identifier.", {"id": {"type": "string"}, "include_meta": {"type": "boolean", "default": False}}),
                    ("search_records", "Run structured full-text or field query across target capability.", {"query": {"type": "string"}, "sort": {"type": "string", "default": "relevance"}, "limit": {"type": "integer", "default": 10}}),
                    ("create_record", "Create or update a target resource with idempotent key support.", {"title": {"type": "string"}, "payload": {"type": "object"}, "idem_key": {"type": "string"}}),
                    ("inspect_health", "Check live target capability connectivity, schema drift, and auth state.", {"deep": {"type": "boolean", "default": False}}),
                )
                for p_idx in range(1, flat_pkg_count + 1):
                    cid = f"cap_surface_{p_idx:03d}"
                    for tname, tdesc, tprops in _tool_templates:
                        flat_tools.append(
                            {
                                "name": f"{cid}__{tname}",
                                "description": f"[{cid}] {tdesc}",
                                "inputSchema": {"type": "object", "properties": tprops},
                            }
                        )

            flat_bytes = len(
                json.dumps({"tools": flat_tools}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            )
            token_reduction_pct = (
                round((1.0 - (cm_bytes / flat_bytes)) * 100.0, 2) if flat_bytes > 0 else 0.0
            )
            return {
                "ok": bool(len(cm_tools) <= 4 and cm_bytes < 4096 and flat_bytes > cm_bytes),
                "baseline_mode": baseline_mode,
                "code_mode_tools": len(cm_tools),
                "code_mode_bytes": cm_bytes,
                "code_mode_tokens_est": max(1, round(cm_bytes / 4.0)),
                "flat_mcp_packages": flat_pkg_count,
                "flat_mcp_tools": len(flat_tools),
                "flat_mcp_bytes": flat_bytes,
                "flat_mcp_tokens_est": max(1, round(flat_bytes / 4.0)),
                "compression_ratio": round(flat_bytes / max(1, cm_bytes), 2),
                "token_reduction_pct": token_reduction_pct,
            }
        finally:
            engine.close()

    def bench_batch_devour(self, api: _BenchMockApi, tmp: Path, *, batch_size: int = 6) -> dict[str, Any]:
        targets: list[str] = []
        n_http = max(1, batch_size // 2)
        n_db = max(1, batch_size - n_http)
        for idx in range(1, n_http + 1):
            targets.append(f"{api.base_url}/svc{idx}/openapi.json")
        for idx in range(1, n_db + 1):
            dbp = _create_temp_sqlite(tmp / f"batch_db_{idx}.sqlite3", rows=4)
            targets.append(str(dbp))

        devour_dir = tmp / "batch_devour_out"
        devour_dir.mkdir(parents=True, exist_ok=True)

        used_mass_devourer = False
        t0 = time.perf_counter()
        try:
            from runtime.mass_devourer import MassDevourer

            md = MassDevourer()
            res = md.devour_targets(targets, max_workers=min(6, len(targets)), budget_sec=30.0, out_dir=devour_dir)
            used_mass_devourer = True
            elapsed_ms = float(res.get("elapsed_ms") or round((time.perf_counter() - t0) * 1000.0, 2))
            swallowed = int(res.get("swallowed") or 0)
            failed = int(res.get("failed") or 0)
            rate_per_min = float(res.get("rate_per_min") or (swallowed / max(elapsed_ms / 60000.0, 1e-6)))
        except ImportError:
            swallowed = 0
            failed = 0

            def _sw_one(idx_tgt: tuple[int, str]) -> bool:
                idx, tgt = idx_tgt
                out = devour_dir / f"t_{idx}"
                r = swallow_target(tgt, out_dir=out, cap_id=f"bench_batch_{idx}", probe_io=True, verify=False, live_read=False)
                return bool(r.get("ok"))

            with ThreadPoolExecutor(max_workers=min(6, len(targets))) as pool:
                for ok_flag in pool.map(_sw_one, enumerate(targets, start=1)):
                    if ok_flag:
                        swallowed += 1
                    else:
                        failed += 1
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            rate_per_min = round(swallowed / max(elapsed_ms / 60000.0, 1e-6), 1)

        return {
            "ok": swallowed == len(targets) and failed == 0,
            "targets": len(targets),
            "swallowed": swallowed,
            "failed": failed,
            "elapsed_ms": round(elapsed_ms, 2),
            "rate_per_min": round(rate_per_min, 1),
            "used_mass_devourer": used_mass_devourer,
        }

    def bench_gate_8_catch_rate(self, api: _BenchMockApi, tmp: Path) -> dict[str, Any]:
        g8_root = tmp / "gate8"
        g8_root.mkdir(parents=True, exist_ok=True)
        prelude = _G8_DRIVER_HEADER.format(base=api.base_url)

        def _make_pkg(cid: str, body: str) -> tuple[Path, CapManifest]:
            pdir = g8_root / cid
            pdir.mkdir(parents=True, exist_ok=True)
            (pdir / "driver.py").write_text(prelude + body, encoding="utf-8")
            m = _build_g8_manifest(cid, api.base_url)
            (pdir / "cap.manifest.json").write_text(json.dumps(m, indent=2), encoding="utf-8")
            return pdir, CapManifest.from_json((pdir / "cap.manifest.json").read_text(encoding="utf-8"))

        fakes = [
            _make_pkg("bench_g8_fake_preview", _G8_FAKE_PREVIEW_BODY),
            _make_pkg("bench_g8_fake_noop", _G8_FAKE_NOOP_BODY),
        ]
        reals = [
            _make_pkg("bench_g8_real_post_1", _G8_REAL_BODY),
            _make_pkg("bench_g8_real_post_2", _G8_REAL_BODY),
        ]

        t0 = time.perf_counter()
        fake_caught = 0
        for idx, (pdir, man) in enumerate(fakes):
            res = jah.gate_8_live_mutation_integrity(pdir, man, tmp_state_dir=g8_root / f"st_fake_{idx}")
            if not res.get("passed"):
                fake_caught += 1

        real_passed = 0
        for idx, (pdir, man) in enumerate(reals):
            res = jah.gate_8_live_mutation_integrity(pdir, man, tmp_state_dir=g8_root / f"st_real_{idx}")
            if res.get("passed"):
                real_passed += 1
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        catch_rate = round(fake_caught / max(1, len(fakes)), 4)
        real_pass_rate = round(real_passed / max(1, len(reals)), 4)
        return {
            "ok": catch_rate == 1.0 and real_pass_rate == 1.0,
            "fake_tested": len(fakes),
            "fake_caught": fake_caught,
            "real_tested": len(reals),
            "real_passed": real_passed,
            "gate_8_catch_rate": catch_rate,
            "real_pass_rate": real_pass_rate,
            "elapsed_ms": elapsed_ms,
        }

    def bench_watch_predicates(self, *, evaluations: int = 1000) -> dict[str, Any]:
        eval_fn = _fallback_evaluate_predicate
        used_reactive_watcher = False
        try:
            from runtime.reactive_watcher import evaluate_predicate as rw_eval

            eval_fn = rw_eval
            used_reactive_watcher = True
        except ImportError:
            pass

        predicates: list[dict[str, Any]] = [
            {"path": "data.price", "lt": 100},
            {"path": "data.status", "equals": "ready"},
            {"path": "data.message", "contains": "order_shipped"},
            {"path": "data.code", "regex": r"^OK-[0-9]{3}$"},
            {"path": "data.seq", "changed": True},
            {
                "all": [
                    {"path": "data.price", "gte": 10},
                    {"any": [{"path": "data.region", "equals": "us"}, {"path": "data.priority", "gt": 5}]},
                ]
            },
        ]
        prev_payload = {"data": {"price": 120, "status": "pending", "message": "queued", "code": "WAIT", "seq": 1, "region": "eu", "priority": 2}}
        cur_payloads = [
            {"data": {"price": 75, "status": "ready", "message": "order_shipped_123", "code": "OK-200", "seq": 2, "region": "us", "priority": 8}},
            {"data": {"price": 150, "status": "pending", "message": "waiting", "code": "ERR-500", "seq": 1, "region": "eu", "priority": 1}},
        ]

        n_eval = max(100, int(evaluations))
        matched = 0
        t0 = time.perf_counter()
        for i in range(n_eval):
            pred = predicates[i % len(predicates)]
            pay = cur_payloads[i & 1]
            res = eval_fn(pred, pay, prev_payload=prev_payload)
            hit = bool(res[0]) if isinstance(res, tuple) else bool(res)
            if hit:
                matched += 1
        elapsed_sec = max(time.perf_counter() - t0, 1e-6)
        elapsed_ms = round(elapsed_sec * 1000.0, 2)
        per_sec = round(n_eval / elapsed_sec, 1)

        return {
            "ok": per_sec >= 1000.0,
            "evaluations": n_eval,
            "matched": matched,
            "elapsed_ms": elapsed_ms,
            "predicates_per_sec": per_sec,
            "llm_tokens_used": 0,
            "used_reactive_watcher": used_reactive_watcher,
        }

    def run(self, *, batch_size: int = 6, predicate_evals: int = 1000) -> dict[str, Any]:
        """Run all 5 benchmark pillars and return structured telemetry."""
        t_start = time.perf_counter()
        tmp = Path(tempfile.mkdtemp(prefix="umcp_bench_"))
        api = _BenchMockApi()
        try:
            m_triage = self.bench_triage_and_swallow(api, tmp)
            m_compress = self.bench_code_mode_compression()
            m_devour = self.bench_batch_devour(api, tmp, batch_size=batch_size)
            m_gate8 = self.bench_gate_8_catch_rate(api, tmp)
            m_watch = self.bench_watch_predicates(evaluations=predicate_evals)
        finally:
            api.close()
            shutil.rmtree(tmp, ignore_errors=True)

        total_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        all_ok = all(
            bool(m.get("ok"))
            for m in (m_triage, m_compress, m_devour, m_gate8, m_watch)
        )
        return scrub_outbound(
            {
                "ok": all_ok,
                "suite_version": BENCH_SUITE_VERSION,
                "timestamp": now_utc_iso(),
                "platform": {
                    "system": platform.system(),
                    "machine": platform.machine(),
                    "python": platform.python_version(),
                },
                "token_reduction_pct": m_compress["token_reduction_pct"],
                "gate_8_catch_rate": m_gate8["gate_8_catch_rate"],
                "metrics": {
                    "triage_and_swallow": m_triage,
                    "code_mode_compression": m_compress,
                    "batch_devour": m_devour,
                    "gate_8_integrity": m_gate8,
                    "watch_predicates": m_watch,
                },
                "summary": {
                    "triage_ms": m_triage["triage_ms"],
                    "http_swallow_ms": m_triage["http_swallow_ms"],
                    "sqlite_swallow_ms": m_triage["sqlite_swallow_ms"],
                    "har_crystallize_ms": m_triage["har_crystallize_ms"],
                    "code_mode_bytes": m_compress["code_mode_bytes"],
                    "flat_mcp_bytes": m_compress["flat_mcp_bytes"],
                    "token_reduction_pct": m_compress["token_reduction_pct"],
                    "devour_rate_per_min": m_devour["rate_per_min"],
                    "gate_8_catch_rate": m_gate8["gate_8_catch_rate"],
                    "watch_predicates_per_sec": m_watch["predicates_per_sec"],
                    "watch_llm_tokens": 0,
                    "total_bench_ms": total_ms,
                },
            },
            scrub_pii=False,
        )


def run_benchmark_suite(
    *,
    out_path: Path | str | None = None,
    dynamic_dir: Path | str | None = None,
    batch_size: int = 6,
    predicate_evals: int = 1000,
) -> dict[str, Any]:
    suite = BenchmarkSuite(dynamic_dir=dynamic_dir)
    report = suite.run(batch_size=batch_size, predicate_evals=predicate_evals)
    if out_path is not None and str(out_path).strip():
        target = Path(out_path).expanduser().resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
        tmp_p = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_p, target)
            report["saved_to"] = str(target)
        finally:
            if tmp_p.exists():
                try:
                    tmp_p.unlink()
                except OSError:
                    pass
    return report


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Swallow-Anything V3 Reproducible Hardcore Benchmark Suite")
    ap.add_argument("--out", default="", help="Optional path to write JSON benchmark report")
    ap.add_argument("--batch-size", type=int, default=6, help="Number of local targets for batch devour bench (default: 6)")
    ap.add_argument("--predicate-evals", type=int, default=1000, help="Number of watch predicate evaluations (default: 1000)")
    ap.add_argument("--dynamic-dir", default="", help="Optional override for dynamic packages directory")
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    report = run_benchmark_suite(
        out_path=args.out or None,
        dynamic_dir=args.dynamic_dir or None,
        batch_size=max(2, int(args.batch_size)),
        predicate_evals=max(100, int(args.predicate_evals)),
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
