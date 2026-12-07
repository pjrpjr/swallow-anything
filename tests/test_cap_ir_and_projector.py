"""Comprehensive unit & integration tests for cap_ir, mcp_projector, and triage_swallower."""

from __future__ import annotations

import copy
import json
import os
import plistlib
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
_STORE_REPO_ENV = os.environ.get("SWALLOW_STORE_V2_REPO", "").strip()
STORE_HOST_REPO = Path(_STORE_REPO_ENV).expanduser() if _STORE_REPO_ENV else None
STORE_V2_DIR = (STORE_HOST_REPO / "causal-store-v2") if STORE_HOST_REPO else None

if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))

from mcpifier import (  # noqa: E402
    AuthRecoverySpec,
    CapManifest,
    DriverSpec,
    EXPECTED_KERNEL_SHA256,
    IdentitySpec,
    MCP_PROTOCOL_VERSION,
    ManifestValidationError,
    McpServerCore,
    OrganRegistry,
    ProjectorError,
    QuintetContract,
    QuintetRuntimeShell,
    ReconciliationSpec,
    ResourceSpec,
    SCHEMA_VERSION,
    ToolSpec,
    classify_target,
    coerce_tool_arguments,
    load_package,
    mount_to_store_v2,
    scrub_outbound,
    serve_http,
    swallow_batch,
    swallow_target,
    to_store_v2_card_and_hand,
    validate_manifest,
    verify_against_store_kernel,
    verify_package,
)


def _sample_manifest(*, cap_id: str = "demo-shop", confirm_cost_micros: int = 25_000) -> CapManifest:
    return CapManifest(
        schema_version=SCHEMA_VERSION,
        identity=IdentitySpec(
            cap_id=cap_id,
            title="Demo Commerce Service",
            source_kind="http",
            target_ref="https://shop.example.invalid",
            is_public=0,
            price_micros=0,
        ),
        quintet_contract=QuintetContract(
            tools=[
                ToolSpec(
                    name="search_catalog",
                    description="Search products with typed filters.",
                    op_kind="read",
                    side_effect_level="read_only",
                    input_schema={
                        "type": "object",
                        "properties": {
                            "query": {"type": "string", "description": "Search query"},
                            "limit": {"type": "integer", "default": 10},
                            "in_stock_only": {"type": "boolean", "default": True},
                            "currency": {"type": "string", "enum": ["USD", "EUR"]},
                            "filters": {"type": "object", "default": {}},
                        },
                        "required": ["query"],
                    },
                ),
                ToolSpec(
                    name="place_order",
                    description="Create a binding order (stage -> commit protected).",
                    op_kind="write",
                    side_effect_level="financial_spend",
                    disambiguate_on=["sku_name"],
                    confirm_cost_micros=confirm_cost_micros,
                    quote_ttl_sec=300,
                    input_schema={
                        "type": "object",
                        "properties": {
                            "sku_name": {"type": "string", "description": "Product name or SKU"},
                            "sku_id": {"type": "string", "description": "Canonical SKU ID"},
                            "qty": {"type": "integer", "default": 1},
                            "tags": {"type": "array", "default": []},
                            "dry_run": {"type": "boolean", "default": False},
                        },
                        "required": ["qty"],
                    },
                ),
            ],
            resources=[
                ResourceSpec(
                    uri=f"cap://{cap_id}/orders/recent",
                    name="recent_orders",
                    desc="Live readback of recent orders for C5 reconciliation.",
                    mime_type="application/json",
                    required_keys=["orders", "service_version"],
                )
            ],
            auth_recovery=AuthRecoverySpec(
                expired_http_codes=[401, 403],
                expired_json_predicates=[{"field": "error_code", "equals": "TOKEN_EXPIRED"}],
                silent_refresh={"probe": f"cap://{cap_id}/orders/recent"},
                human_gate="founder_human_presence_gate",
                human_gate_predicates=[{"field": "challenge_type", "in": ["captcha", "2fa"]}],
            ),
            reconciliation=ReconciliationSpec(
                unknown_readback_uri=f"cap://{cap_id}/orders/recent",
                idempotent_match_fields=["idem_key", "quote_id"],
                drift_signature="orders:v1",
                required_keys=["orders"],
            ),
            guardrails={
                "per_call_limit_micros": 100_000,
                "daily_limit_micros": 250_000,
                "dry_run_only": False,
            },
        ),
        driver=DriverSpec(
            preferred_tier="D2_HEADLESS_HTTP",
            fallback_tier="D2_CHROME_RUNTIME",
            kind="http",
            config_ref="https://shop.example.invalid",
        ),
    )


class TestCapManifestValidation(unittest.TestCase):
    def test_valid_manifest_round_trip(self) -> None:
        m = _sample_manifest()
        validated = validate_manifest(m)
        decoded = validate_manifest(CapManifest.from_json(validated.to_json()))
        self.assertEqual(decoded.identity.cap_id, "demo-shop")
        self.assertEqual(len(decoded.quintet_contract.tools), 2)

    def test_rejects_crippled_toy_manifests_and_leaked_secrets(self) -> None:
        # 1. Fewer than 2 tools
        m_one_tool = _sample_manifest()
        m_one_tool.quintet_contract.tools = m_one_tool.quintet_contract.tools[:1]
        with self.assertRaises(ManifestValidationError) as ctx1:
            validate_manifest(m_one_tool)
        self.assertTrue(any(">= 2" in e or "at least 2" in e for e in ctx1.exception.errors))

        # 2. Micro-step UI clicker spam rejected
        m_spam = _sample_manifest()
        m_spam.quintet_contract.tools[0].name = "click_button"
        with self.assertRaises(ManifestValidationError) as ctx2:
            validate_manifest(m_spam)
        self.assertTrue(any("micro-step" in e.lower() for e in ctx2.exception.errors))

        # 3. Missing properties on tool input_schema
        m_empty_props = _sample_manifest()
        m_empty_props.quintet_contract.tools[0].input_schema = {"type": "object", "properties": {}}
        with self.assertRaises(ManifestValidationError) as ctx3:
            validate_manifest(m_empty_props)
        self.assertTrue(any("properties" in e for e in ctx3.exception.errors))

        # 4. Missing resources or unlinked unknown_readback_uri
        m_bad_rec = _sample_manifest()
        m_bad_rec.quintet_contract.reconciliation.unknown_readback_uri = "cap://demo-shop/not-declared"
        with self.assertRaises(ManifestValidationError) as ctx4:
            validate_manifest(m_bad_rec)
        self.assertTrue(any("unknown_readback_uri" in e for e in ctx4.exception.errors))

        m_no_res = _sample_manifest()
        m_no_res.quintet_contract.resources = []
        with self.assertRaises(ManifestValidationError) as ctx5:
            validate_manifest(m_no_res)
        self.assertTrue(any(">= 1" in e or "at least 1 live resource" in e for e in ctx5.exception.errors))

        # 5. Embedded secret token in manifest options MUST be rejected
        m_secret = _sample_manifest()
        m_secret.driver.options["auth_header"] = "Bearer " + "xoxb-secret-token-value-1234567890"
        with self.assertRaises(ManifestValidationError) as ctx6:
            validate_manifest(m_secret)
        self.assertTrue(any("secret" in e.lower() for e in ctx6.exception.errors))


class TestQuintetRuntimeShellC1ToC5(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="mcpifier_test_shell_"))
        self.addCleanup(lambda: shutil.rmtree(self.tmp_dir, ignore_errors=True))

    def test_c1_recursive_coercion_and_deep_scrubbing(self) -> None:
        schema = _sample_manifest().quintet_contract.tools[0].input_schema
        coerced = coerce_tool_arguments(
            json.dumps(
                {
                    "query": "laptop",
                    "limit": "42",
                    "in_stock_only": "false",
                    "currency": "eur",
                    "filters": '{"price": "19.95", "nested": "[1, 2, 3]", "flag": "true"}',
                }
            ),
            schema,
        )
        self.assertEqual(coerced["limit"], 42)
        self.assertIs(coerced["in_stock_only"], False)
        self.assertEqual(coerced["currency"], "EUR")
        self.assertEqual(coerced["filters"], {"price": "19.95", "nested": [1, 2, 3], "flag": "true"})

        # Direct coercion of scalar/array stringified values
        from mcpifier.cap_ir import coerce_value

        self.assertEqual(coerce_value("3.14", {"type": "number"}), 3.14)
        self.assertEqual(coerce_value("[1, 2]", {"type": "array", "items": {"type": "integer"}}), [1, 2])
        self.assertEqual(
            coerce_value('{"enabled": "true", "count": "7"}', {"type": "object", "properties": {"enabled": {"type": "boolean"}, "count": {"type": "integer"}}}),
            {"enabled": True, "count": 7},
        )

        # Outbound scrubber removes PII & secrets while keeping safe IDs & crypto/HMAC quote tokens intact
        raw_out = {
            "cap_id": "demo-shop",
            "sku_id": "sku_9981",
            "quote_id": "q1.eyJ0ZXN0IjoxfQ.a1b2c3d413800138000e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c",
            "quote_id_used": "q1.eyJ0ZXN0IjoxfQ.deadbeef13800138000feedface",
            "canonical_args_sha256": "001122334413800138000aabbccddeeff00112233445566778899aabbccddeeff",
            "hex_digest_inline": "sha256:a13800138000f",
            "authorization": "Bearer abcdefghijklmnop",
            "customer_email": "alice.smith@example.com",
            "mobile": "13800138000",
            "mobile_masked": "tel:+86-138****8000",
            "api_key": "sk" + "-" + "abcdefghijklmnopqrstuvwxyz123456",
            "session_secret_leak": "my-secret-cookie-val-9999",
        }
        scrubbed = scrub_outbound(raw_out, extra_secrets=["my-secret-cookie-val-9999"])
        self.assertEqual(scrubbed["cap_id"], "demo-shop")
        self.assertEqual(scrubbed["sku_id"], "sku_9981")
        self.assertEqual(scrubbed["quote_id"], raw_out["quote_id"])
        self.assertEqual(scrubbed["quote_id_used"], raw_out["quote_id_used"])
        self.assertEqual(scrubbed["canonical_args_sha256"], raw_out["canonical_args_sha256"])
        self.assertEqual(scrubbed["hex_digest_inline"], raw_out["hex_digest_inline"])
        self.assertEqual(scrubbed["authorization"], "[REDACTED]")
        self.assertEqual(scrubbed["api_key"], "[REDACTED]")
        self.assertIn("[REDACTED", scrubbed["customer_email"])
        self.assertIn("[REDACTED", scrubbed["mobile"])
        self.assertIn("[REDACTED", scrubbed["mobile_masked"])
        self.assertIn("[REDACTED", scrubbed["session_secret_leak"])

    def test_c1_disambiguation_zero_ambiguous_and_exact(self) -> None:
        m = _sample_manifest()
        orders_db: list[dict[str, Any]] = []
        catalog = [
            {"id": "sku_pro_14", "name": "Pro Laptop 14"},
            {"id": "sku_pro_16", "name": "Pro Laptop 16"},
            {"id": "sku_mouse_1", "name": "Silent Wireless Mouse"},
        ]

        def driver_fn(kind: str, name: str, args: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
            if kind == "resource":
                return {"ok": True, "body": {"orders": orders_db, "service_version": "1.0"}}
            return {"ok": True, "body": {"ordered": args, "paid_micros": 25_000}}

        shell = QuintetRuntimeShell(
            m,
            driver_fn,
            state_dir=self.tmp_dir / "state_disamb",
            allow_live_mutations=True,
            entity_catalog_provider=lambda _t, _a: catalog,
        )
        self.addCleanup(shell.close)

        # 0 matches -> PARAM_UNRESOLVED at $0
        r0 = shell.call_tool("place_order", {"sku_name": "Quantum Toaster", "qty": "1"}, mode="stage")
        self.assertEqual(r0["status"], "PARAM_UNRESOLVED")
        self.assertEqual(r0["match_count"], 0)
        self.assertEqual(r0["paid_micros"], 0)

        # >1 ambiguous matches ("Pro Laptop") -> PARAM_UNRESOLVED with candidates
        r_many = shell.call_tool("place_order", {"sku_name": "Pro Laptop", "qty": "1"}, mode="stage")
        self.assertEqual(r_many["status"], "PARAM_UNRESOLVED")
        self.assertEqual(r_many["match_count"], 2)
        self.assertEqual(len(r_many["candidates"]), 2)
        self.assertEqual(r_many["paid_micros"], 0)

        # Unique match -> canonicalized sku_id + successful stage
        r_one = shell.call_tool("place_order", {"sku_name": "Wireless Mouse", "qty": "2"}, mode="stage")
        self.assertEqual(r_one["status"], "STAGED_APPROVAL_REQUIRED")
        self.assertEqual(r_one["summary"]["args"]["sku_id"], "sku_mouse_1")
        self.assertEqual(r_one["paid_micros"], 0)

    def test_c3_stage_commit_interlock_expiry_tamper_and_ledger_permissions(self) -> None:
        fake_now = [1_700_000_000.0]
        m = _sample_manifest(confirm_cost_micros=40_000)
        m.quintet_contract.tools[1].disambiguate_on = []
        driver_calls: list[dict[str, Any]] = []

        def driver_fn(kind: str, name: str, args: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
            if kind == "resource":
                return {"ok": True, "body": {"orders": [], "service_version": "1.0"}}
            driver_calls.append({"name": name, "args": args, "ctx": ctx})
            return {"ok": True, "body": {"order_id": f"ord_{len(driver_calls)}", "paid_micros": 40_000}}

        state_dir = self.tmp_dir / "state_c3"
        shell = QuintetRuntimeShell(
            m,
            driver_fn,
            state_dir=state_dir,
            allow_live_mutations=True,
            clock=lambda: fake_now[0],
        )
        self.addCleanup(shell.close)

        # Verify 0700 dir & 0600 files
        self.assertEqual(stat.S_IMODE(state_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(shell.session_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(shell.spend_ledger_path.stat().st_mode), 0o600)

        # Missing quote -> INTERLOCK_REFUSED, driver NOT called
        refused_missing = shell.call_tool("place_order", {"sku_id": "sku_1", "qty": "2"}, mode="commit")
        self.assertEqual(refused_missing["status"], "INTERLOCK_REFUSED")
        self.assertEqual(refused_missing["paid_micros"], 0)
        self.assertEqual(len(driver_calls), 0)

        # Stage -> STAGED_APPROVAL_REQUIRED ($0)
        staged = shell.call_tool("place_order", {"sku_id": "sku_1", "qty": "2"}, mode="stage")
        self.assertEqual(staged["status"], "STAGED_APPROVAL_REQUIRED")
        self.assertEqual(staged["paid_micros"], 0)
        self.assertEqual(staged["confirm_cost_micros"], 40_000)
        qid = staged["quote_id"]

        # Tampered quote signature -> INTERLOCK_REFUSED
        bad_qid = qid[:-4] + ("AAAA" if not qid.endswith("AAAA") else "BBBB")
        refused_tamper = shell.call_tool("place_order", {"qty": 2}, mode="commit", quote_id=bad_qid)
        self.assertEqual(refused_tamper["status"], "INTERLOCK_REFUSED")
        self.assertEqual(refused_tamper["paid_micros"], 0)

        # Args mismatch after stage -> INTERLOCK_REFUSED
        refused_mismatch = shell.call_tool(
            "place_order",
            {"sku_id": "sku_1", "qty": 99},
            mode="commit",
            quote_id=qid,
        )
        self.assertEqual(refused_mismatch["status"], "INTERLOCK_REFUSED")
        self.assertEqual(refused_mismatch["reason"], "quote_args_mismatch")

        # Expired quote -> INTERLOCK_REFUSED
        fake_now[0] += 305.0
        refused_exp = shell.call_tool("place_order", mode="commit", quote_id=qid)
        self.assertEqual(refused_exp["status"], "INTERLOCK_REFUSED")
        self.assertEqual(refused_exp["reason"], "quote_expired")

        # Fresh stage + valid commit -> executes once with idem_key
        staged2 = shell.call_tool("place_order", {"sku_id": "sku_1", "qty": "2"}, mode="stage")
        committed = shell.call_tool(
            "place_order",
            mode="commit",
            quote_id=staged2["quote_id"],
            idem_key="idem-order-001",
        )
        self.assertTrue(committed["ok"])
        self.assertEqual(committed["paid_micros"], 40_000)
        self.assertEqual(len(driver_calls), 1)

        # Replay with same idem_key returns cached result without calling driver again
        replayed = shell.call_tool("place_order", mode="commit", quote_id=staged2["quote_id"], idem_key="idem-order-001")
        self.assertTrue(replayed["idempotent_replay"])
        self.assertEqual(len(driver_calls), 1)

        # Replay same consumed quote with NEW idem_key -> INTERLOCK_REFUSED
        refused_replay = shell.call_tool("place_order", mode="commit", quote_id=staged2["quote_id"], idem_key="idem-order-999")
        self.assertEqual(refused_replay["status"], "INTERLOCK_REFUSED")
        self.assertEqual(refused_replay["reason"], "quote_already_committed")

        # Daily limit check (limit=250_000, spent=40_000 -> bump price on 6x calls or test over-per-call)
        m_high = copy.deepcopy(m)
        m_high.quintet_contract.tools[1].confirm_cost_micros = 150_000
        shell_high = QuintetRuntimeShell(m_high, driver_fn, state_dir=self.tmp_dir / "state_limit", allow_live_mutations=True)
        self.addCleanup(shell_high.close)
        s_over = shell_high.call_tool("place_order", {"sku_id": "sku_x", "qty": 1}, mode="stage")
        c_over = shell_high.call_tool("place_order", mode="commit", quote_id=s_over["quote_id"])
        self.assertEqual(c_over["status"], "INTERLOCK_REFUSED")
        self.assertEqual(c_over["reason"], "per_call_limit_exceeded")

    def test_c4_auth_refresh_and_human_gate_elicitation(self) -> None:
        m = _sample_manifest()
        m.quintet_contract.tools[1].disambiguate_on = []
        auth_state = {"token": "stale", "mode": "ok"}

        def driver_fn(kind: str, name: str, args: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
            if kind == "resource":
                return {"ok": True, "body": {"orders": [], "service_version": "1.0"}}
            if auth_state["mode"] == "captcha":
                return {"ok": False, "http_status": 403, "body": {"challenge_type": "captcha"}}
            if auth_state["token"] == "stale":
                return {"ok": False, "http_status": 401, "body": {"error_code": "TOKEN_EXPIRED"}}
            return {"ok": True, "http_status": 200, "body": {"results": [args.get("query")]}}

        refresh_calls = 0

        def silent_refresh(shell_obj: QuintetRuntimeShell, _reason: str, _target: str) -> bool:
            nonlocal refresh_calls
            refresh_calls += 1
            if auth_state["mode"] == "fail_refresh":
                return False
            auth_state["token"] = "fresh_tok"
            shell_obj.update_session({"access_token": "fresh_tok"})
            return True

        shell = QuintetRuntimeShell(
            m,
            driver_fn,
            state_dir=self.tmp_dir / "state_c4",
            silent_auth_refresh=silent_refresh,
        )
        self.addCleanup(shell.close)

        # Transparent 401 -> refresh -> retry success
        res = shell.call_tool("search_catalog", {"query": "gpu"})
        self.assertTrue(res["ok"])
        self.assertEqual(refresh_calls, 1)

        # CAPTCHA gate -> clean HUMAN_GATE_REQUIRED + MCP elicitation/create envelope (no bypass)
        auth_state["mode"] = "captcha"
        gate = shell.call_tool("search_catalog", {"query": "gpu"})
        self.assertEqual(gate["status"], "HUMAN_GATE_REQUIRED")
        self.assertEqual(gate["paid_micros"], 0)
        self.assertEqual(gate["elicitation"]["method"], "elicitation/create")

        # Failed silent refresh -> HUMAN_GATE_REQUIRED and flips hand away
        auth_state["token"] = "stale"
        auth_state["mode"] = "fail_refresh"
        gate_fail = shell.call_tool("search_catalog", {"query": "gpu"})
        self.assertEqual(gate_fail["status"], "HUMAN_GATE_REQUIRED")
        self.assertEqual(shell.presence_state, "away")

    def test_c5_unknown_timeout_reconcile_and_structural_drift_quarantine(self) -> None:
        m = _sample_manifest(confirm_cost_micros=10_000)
        m.quintet_contract.tools[1].disambiguate_on = []
        remote_orders: list[dict[str, Any]] = []
        state = {"timeout_commit": True, "drop_required_key": False}

        def driver_fn(kind: str, name: str, args: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
            if kind == "resource":
                if state["drop_required_key"]:
                    return {"ok": True, "body": {"orders": remote_orders}}  # missing service_version!
                return {"ok": True, "body": {"orders": remote_orders, "service_version": "1.0"}}
            if state["timeout_commit"]:
                # Simulate ambiguous timeout after remote side actually recorded order (or not)
                return {"outcome": "unknown", "timeout": True, "error": "socket read timed out"}
            remote_orders.append({"idem_key": ctx["idem_key"], "sku": args.get("sku_id")})
            return {"ok": True, "body": {"created": True, "paid_micros": 10_000}}

        shell = QuintetRuntimeShell(
            m,
            driver_fn,
            state_dir=self.tmp_dir / "state_c5",
            allow_live_mutations=True,
        )
        self.addCleanup(shell.close)

        staged = shell.call_tool("place_order", {"sku_id": "sku_z", "qty": 1}, mode="stage")
        unknown_res = shell.call_tool("place_order", mode="commit", quote_id=staged["quote_id"], idem_key="idem-unk-1")
        self.assertEqual(unknown_res["outcome"], "unknown")
        self.assertEqual(unknown_res["status"], "TIMEOUT_UNKNOWN")
        self.assertEqual(unknown_res["paid_micros"], 0)

        # Replaying with a NEW idem_key must be blocked until reconciled
        staged_new = shell.call_tool("place_order", {"sku_id": "sku_z", "qty": 1}, mode="stage")
        blocked = shell.call_tool("place_order", mode="commit", quote_id=staged_new["quote_id"], idem_key="idem-unk-2")
        self.assertEqual(blocked["status"], "INTERLOCK_REFUSED")
        self.assertEqual(blocked["reason"], "unresolved_unknown_requires_reconciliation")

        # Simulate remote didn't persist -> reconcile finds nothing -> clears lock so retry with SAME idem_key works
        rec_missing = shell.reconcile_unknown("idem-unk-1")
        self.assertEqual(rec_missing["status"], "RECONCILED_NOT_FOUND")
        self.assertTrue(rec_missing["safe_to_retry_same_idem_key"])

        state["timeout_commit"] = False
        retried = shell.call_tool("place_order", mode="commit", quote_id=staged["quote_id"], idem_key="idem-unk-1")
        self.assertTrue(retried["ok"])
        self.assertEqual(retried["paid_micros"], 10_000)

        # Structural drift detection: missing required key flips presence_state -> 'away'
        state["drop_required_key"] = True
        drift = shell.read_resource(f"cap://{m.identity.cap_id}/orders/recent")
        self.assertEqual(drift["status"], "DRIFT_QUARANTINED")
        self.assertEqual(shell.presence_state, "away")
        blocked_after_drift = shell.call_tool("search_catalog", {"query": "anything"})
        self.assertEqual(blocked_after_drift["status"], "DRIFT_QUARANTINED")


class TestGenericDriversAndDualProjectors(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="mcpifier_test_proj_"))
        self.addCleanup(lambda: shutil.rmtree(self.tmp_dir, ignore_errors=True))

    def test_declarative_http_cli_sqlite_plist_and_module_drivers(self) -> None:
        # 1. Start local loopback HTTP target server
        server_state: dict[str, Any] = {"items": [{"id": "item-1", "name": "Node A"}], "require_fresh_auth": True}

        class _MockHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send(self, code: int, obj: Any) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                if self.path.startswith("/v1/items"):
                    self._send(200, {"items": server_state["items"], "status": "ok"})
                    return
                self._send(404, {"error": "not found"})

            def do_POST(self) -> None:
                ln = int(self.headers.get("Content-Length") or "0")
                payload = json.loads(self.rfile.read(ln).decode("utf-8"))
                auth = self.headers.get("Authorization") or ""
                if server_state["require_fresh_auth"] and auth != "Bearer fresh_tok":
                    self._send(401, {"error_code": "TOKEN_EXPIRED"})
                    return
                new_item = {"id": f"item-{len(server_state['items']) + 1}", "name": payload.get("name")}
                server_state["items"].append(new_item)
                self._send(200, {"created": new_item, "paid_micros": 0})

        http_srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
        srv_thread = threading.Thread(target=http_srv.serve_forever, daemon=True)
        srv_thread.start()
        self.addCleanup(http_srv.shutdown)
        self.addCleanup(http_srv.server_close)
        base_url = f"http://127.0.0.1:{http_srv.server_address[1]}"

        pkg_http = self.tmp_dir / "pkg_http"
        pkg_http.mkdir(parents=True)
        http_manifest = CapManifest(
            identity=IdentitySpec(cap_id="loopback-api", title="Loopback REST", source_kind="http", target_ref=base_url),
            quintet_contract=QuintetContract(
                tools=[
                    ToolSpec(
                        name="list_items",
                        description="Fetch current items.",
                        op_kind="read",
                        side_effect_level="read_only",
                        input_schema={"type": "object", "properties": {"limit": {"type": "integer", "default": 10}}},
                    ),
                    ToolSpec(
                        name="create_item",
                        description="Create an item via POST.",
                        op_kind="write",
                        side_effect_level="mutating",
                        input_schema={"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]},
                        confirm_cost_micros=0,
                    ),
                ],
                resources=[
                    ResourceSpec(
                        uri="cap://loopback-api/items",
                        name="items",
                        desc="Live items list",
                        required_keys=["items"],
                    )
                ],
                auth_recovery=AuthRecoverySpec(silent_refresh={"probe": "cap://loopback-api/items"}),
                reconciliation=ReconciliationSpec(unknown_readback_uri="cap://loopback-api/items"),
            ),
            driver=DriverSpec(
                preferred_tier="D2_HEADLESS_HTTP",
                kind="http",
                config_ref=base_url,
                actions={
                    "list_items": {"kind": "http", "method": "GET", "path": "/v1/items", "query": {"limit": "{limit}"}},
                    "create_item": {
                        "kind": "http",
                        "method": "POST",
                        "path": "/v1/items",
                        "headers": {"Authorization": "Bearer {session.access_token}"},
                    },
                },
                resources={"cap://loopback-api/items": {"kind": "http", "method": "GET", "path": "/v1/items"}},
            ),
        )
        (pkg_http / "cap.manifest.json").write_text(http_manifest.to_json(), encoding="utf-8")

        loaded = load_package(
            pkg_http,
            allow_live_mutations=True,
            silent_auth_refresh=lambda sh, _r, _t: (sh.update_session({"access_token": "fresh_tok"}) or True),
        )
        self.addCleanup(loaded.shell.close)
        read_res = loaded.shell.read_resource("cap://loopback-api/items")
        self.assertTrue(read_res["ok"])
        staged = loaded.shell.call_tool("create_item", {"name": "Node B"}, mode="stage")
        committed = loaded.shell.call_tool("create_item", mode="commit", quote_id=staged["quote_id"])
        self.assertTrue(committed["ok"])
        self.assertEqual(committed["data"]["created"]["name"], "Node B")

        # 2. CLI subprocess test with secret env stripping verification
        cli_script = self.tmp_dir / "env_echo.py"
        cli_script.write_text(
            "import json, os, sys\n"
            "print(json.dumps({'has_openai': 'OPENAI_API_KEY' in os.environ, 'argv': sys.argv[1:]}))\n",
            encoding="utf-8",
        )
        pkg_cli = self.tmp_dir / "pkg_cli"
        pkg_cli.mkdir()
        cli_manifest = CapManifest(
            identity=IdentitySpec(cap_id="cli-echo", title="CLI Echo", source_kind="cli", target_ref=str(cli_script)),
            quintet_contract=QuintetContract(
                tools=[
                    ToolSpec(
                        name="echo_env",
                        description="Run child CLI",
                        op_kind="read",
                        side_effect_level="read_only",
                        input_schema={"type": "object", "properties": {"tag": {"type": "string"}}},
                    ),
                    ToolSpec(
                        name="mutate_noop",
                        description="Staged CLI op",
                        op_kind="write",
                        side_effect_level="mutating",
                        input_schema={"type": "object", "properties": {"tag": {"type": "string"}}},
                    ),
                ],
                resources=[ResourceSpec(uri="cap://cli-echo/info", name="info", desc="CLI info")],
                auth_recovery=AuthRecoverySpec(silent_refresh={"probe": "noop"}),
                reconciliation=ReconciliationSpec(unknown_readback_uri="cap://cli-echo/info"),
            ),
            driver=DriverSpec(
                preferred_tier="D1_CLI_LOCAL",
                kind="cli",
                actions={
                    "echo_env": {"kind": "cli", "cmd": [sys.executable, "-B", str(cli_script)], "arg_flags": {"tag": "--tag"}},
                    "mutate_noop": {"kind": "cli", "cmd": [sys.executable, "-B", str(cli_script)], "arg_flags": {"tag": "--tag"}},
                },
                resources={"cap://cli-echo/info": {"kind": "cli", "cmd": [sys.executable, "-B", str(cli_script), "info"]}},
            ),
        )
        (pkg_cli / "cap.manifest.json").write_text(cli_manifest.to_json(), encoding="utf-8")
        old_key = os.environ.get("OPENAI_API_KEY")
        os.environ["OPENAI_API_KEY"] = "sk" + "-" + "testsecretvalueshouldbestripped12345"
        try:
            cli_pkg = load_package(pkg_cli)
            self.addCleanup(cli_pkg.shell.close)
            cli_out = cli_pkg.shell.call_tool("echo_env", {"tag": "alpha"})
            self.assertTrue(cli_out["ok"])
            self.assertIs(cli_out["data"]["has_openai"], False)
        finally:
            if old_key is None:
                os.environ.pop("OPENAI_API_KEY", None)
            else:
                os.environ["OPENAI_API_KEY"] = old_key

        # 3. SQLite + Plist local snapshot test
        db_path = self.tmp_dir / "inventory.sqlite"
        conn = sqlite3.connect(str(db_path))
        conn.execute("CREATE TABLE devices (id TEXT PRIMARY KEY, model TEXT, battery INTEGER)")
        conn.execute("INSERT INTO devices VALUES ('dev-1', 'Pixel', 92), ('dev-2', 'iPhone', 88)")
        conn.commit()
        conn.close()

        plist_path = self.tmp_dir / "AppSettings.plist"
        with open(plist_path, "wb") as fh:
            plistlib.dump({"BundleName": "FinderHelper", "Version": "2.4"}, fh)

        pkg_snap = self.tmp_dir / "pkg_snap"
        pkg_snap.mkdir()
        snap_manifest = CapManifest(
            identity=IdentitySpec(cap_id="local-snap", title="Local Snapshots", source_kind="sqlite", target_ref=str(db_path)),
            quintet_contract=QuintetContract(
                tools=[
                    ToolSpec(
                        name="query_devices",
                        description="Query SQLite devices read-only.",
                        op_kind="read",
                        side_effect_level="read_only",
                        input_schema={"type": "object", "properties": {"model": {"type": "string"}}},
                    ),
                    ToolSpec(
                        name="read_plist",
                        description="Read local plist.",
                        op_kind="read",
                        side_effect_level="read_only",
                        input_schema={"type": "object", "properties": {"key": {"type": "string"}}},
                    ),
                ],
                resources=[ResourceSpec(uri="cap://local-snap/devices", name="devices", desc="Device list", required_keys=["rows"])],
                auth_recovery=AuthRecoverySpec(silent_refresh={"probe": "cap://local-snap/devices"}),
                reconciliation=ReconciliationSpec(unknown_readback_uri="cap://local-snap/devices"),
            ),
            driver=DriverSpec(
                preferred_tier="D1_LOCAL_SNAPSHOT",
                kind="snapshot",
                actions={
                    "query_devices": {
                        "kind": "snapshot",
                        "storage_kind": "sqlite",
                        "path": str(db_path),
                        "sql": "SELECT id, model, battery FROM devices WHERE (:model IS NULL OR model = :model)",
                    },
                    "read_plist": {"kind": "snapshot", "storage_kind": "plist", "path": str(plist_path)},
                },
                resources={
                    "cap://local-snap/devices": {
                        "kind": "snapshot",
                        "storage_kind": "sqlite",
                        "path": str(db_path),
                        "sql": "SELECT id, model, battery FROM devices",
                    }
                },
            ),
        )
        (pkg_snap / "cap.manifest.json").write_text(snap_manifest.to_json(), encoding="utf-8")
        snap_pkg = load_package(pkg_snap)
        self.addCleanup(snap_pkg.shell.close)
        q_res = snap_pkg.shell.call_tool("query_devices", {"model": "Pixel"})
        self.assertTrue(q_res["ok"])
        self.assertEqual(q_res["data"]["row_count"], 1)
        p_res = snap_pkg.shell.call_tool("read_plist", {})
        self.assertEqual(p_res["data"]["BundleName"], "FinderHelper")

        # 4. Compiled module driver path test
        pkg_mod = self.tmp_dir / "pkg_mod"
        pkg_mod.mkdir()
        (pkg_mod / "driver_impl.py").write_text(
            "def execute_tool(tool_name, args, context):\n"
            "    return {'ok': True, 'body': {'tool': tool_name, 'args': args}}\n"
            "def read_resource(uri, context):\n"
            "    return {'ok': True, 'body': {'uri': uri, 'status': 'live'}}\n",
            encoding="utf-8",
        )
        mod_manifest = _sample_manifest(cap_id="mod-driver")
        mod_manifest.driver = DriverSpec(preferred_tier="D1_CLI_LOCAL", module_path="driver_impl.py")
        (pkg_mod / "cap.manifest.json").write_text(mod_manifest.to_json(), encoding="utf-8")
        mod_pkg = load_package(pkg_mod)
        self.addCleanup(mod_pkg.shell.close)
        self.assertEqual(mod_pkg.shell.call_tool("search_catalog", {"query": "hi"})["data"]["tool"], "search_catalog")

    def test_mcp_2025_06_18_stdio_subprocess_and_http_servers(self) -> None:
        pkg_dir = self.tmp_dir / "mcp_stdio_pkg"
        pkg_dir.mkdir()
        (pkg_dir / "driver.py").write_text(
            "class Driver:\n"
            "    def __init__(self, manifest, **_kw):\n"
            "        self.orders = [{'id': 'ord_0', 'idem_key': 'seed'}]\n"
            "    def read_resource(self, uri, ctx):\n"
            "        return {'ok': True, 'body': {'orders': list(self.orders), 'service_version': '2.0'}}\n"
            "    def execute_tool(self, tool_name, args, ctx):\n"
            "        if tool_name == 'search_catalog':\n"
            "            return {'ok': True, 'body': {'hits': [args.get('query')], 'count': 1}}\n"
            "        rec = {'id': f'ord_{len(self.orders)}', 'qty': args.get('qty'), 'idem_key': ctx.get('idem_key')}\n"
            "        self.orders.append(rec)\n"
            "        return {'ok': True, 'body': {'order': rec, 'paid_micros': 0}}\n",
            encoding="utf-8",
        )
        m = _sample_manifest(cap_id="stdio-demo", confirm_cost_micros=0)
        m.quintet_contract.tools[1].disambiguate_on = []
        m.driver = DriverSpec(preferred_tier="D1_CLI_LOCAL", module_path="driver.py")
        (pkg_dir / "cap.manifest.json").write_text(m.to_json(), encoding="utf-8")

        rpc_requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": {}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "ping", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 4, "method": "resources/list", "params": {}},
            {"jsonrpc": "2.0", "id": 5, "method": "resources/read", "params": {"uri": "cap://stdio-demo/orders/recent"}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "search_catalog", "arguments": {"query": "nvme", "limit": "5"}}},
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "place_order", "arguments": {"mode": "commit", "qty": "2"}}},
            {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "place_order", "arguments": {"mode": "stage", "qty": "2"}}},
        ]
        stdin_blob = "\n".join(json.dumps(r) for r in rpc_requests) + "\n"
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(PACKAGE_ROOT))
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "mcpifier.mcp_projector", "--package", str(pkg_dir), "--stdio", "--allow-live-mutations"],
            input=stdin_blob,
            capture_output=True,
            text=True,
            cwd=str(PACKAGE_ROOT),
            env=env,
            timeout=15,
            check=True,
        )
        lines = [json.loads(ln) for ln in proc.stdout.strip().splitlines() if ln.strip()]
        # notifications/initialized MUST NOT emit a stdout message -> exactly 8 responses for 8 requests with ids
        self.assertEqual(len(lines), 8)
        by_id = {item["id"]: item for item in lines}

        self.assertEqual(by_id[1]["result"]["protocolVersion"], MCP_PROTOCOL_VERSION)
        self.assertIn("elicitation", by_id[1]["result"]["capabilities"])
        self.assertEqual(by_id[2]["result"], {})
        self.assertEqual(len(by_id[3]["result"]["tools"]), 2)
        self.assertEqual(len(by_id[4]["result"]["resources"]), 1)
        res_payload = json.loads(by_id[5]["result"]["contents"][0]["text"])
        self.assertTrue(res_payload["ok"])
        self.assertEqual(by_id[6]["result"]["structuredContent"]["data"]["count"], 1)
        self.assertEqual(by_id[7]["result"]["structuredContent"]["status"], "INTERLOCK_REFUSED")
        self.assertEqual(by_id[7]["result"]["structuredContent"]["paid_micros"], 0)
        self.assertFalse(by_id[7]["result"]["isError"])
        stage_out = by_id[8]["result"]["structuredContent"]
        self.assertEqual(stage_out["status"], "STAGED_APPROVAL_REQUIRED")
        self.assertFalse(by_id[8]["result"]["isError"])

        # Follow-up commit round-trip over embeddable Streamable HTTP server
        pkg = load_package(pkg_dir, allow_live_mutations=True)
        self.addCleanup(pkg.shell.close)
        core = McpServerCore(pkg.shell)
        srv = serve_http(core, host="127.0.0.1", port=0)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        http_base = f"http://127.0.0.1:{srv.server_address[1]}"

        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"{http_base}/healthz", timeout=3.0) as hresp:
            self.assertEqual(json.loads(hresp.read().decode("utf-8"))["cap_id"], "stdio-demo")

        def _post_mcp(body_obj: dict[str, Any]) -> tuple[int, dict[str, Any] | None]:
            req = urllib.request.Request(
                f"{http_base}/mcp",
                data=json.dumps(body_obj).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with opener.open(req, timeout=5.0) as resp:
                raw = resp.read().decode("utf-8")
                return int(resp.status), (json.loads(raw) if raw else None)

        st_notif, body_notif = _post_mcp({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
        self.assertEqual(st_notif, 202)
        self.assertIsNone(body_notif)

        st_stage, body_stage = _post_mcp(
            {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "place_order", "arguments": {"mode": "stage", "qty": "3"}}}
        )
        self.assertEqual(st_stage, 200)
        qid_http = body_stage["result"]["structuredContent"]["quote_id"]

        st_commit, body_commit = _post_mcp(
            {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "place_order", "arguments": {"mode": "commit", "quote_id": qid_http, "idem_key": "http-1"}}}
        )
        self.assertEqual(st_commit, 200)
        self.assertTrue(body_commit["result"]["structuredContent"]["ok"])
        self.assertEqual(body_commit["result"]["structuredContent"]["data"]["order"]["qty"], 3)

    def test_store_v2_projection_real_kernel_and_repo_cleanliness(self) -> None:
        m = _sample_manifest(cap_id="store-proj-test", confirm_cost_micros=0)
        projected = to_store_v2_card_and_hand(m)
        self.assertEqual(projected["card"]["is_public"], 0)
        self.assertEqual(projected["card"]["price_micros"], 0)
        self.assertEqual(
            projected["card"]["outputs_spec"]["unknown_readback_uri"],
            m.quintet_contract.reconciliation.unknown_readback_uri,
        )

        # P-04 / Charter §6.2: clean non-redline capability CAN project/mount publicly with non-zero price
        pub_proj = to_store_v2_card_and_hand(m, is_public=1, price_micros=100)
        self.assertEqual(pub_proj["card"]["is_public"], 1)
        self.assertEqual(pub_proj["card"]["price_micros"], 100)

        # Redline capabilities (e.g. pinky private OTP / personal device) MUST still refuse is_public=1
        otp_m = _sample_manifest(cap_id="pinky-private-otp", confirm_cost_micros=0)
        with self.assertRaises(ProjectorError):
            to_store_v2_card_and_hand(otp_m, is_public=1)
        with self.assertRaises(ProjectorError):
            mount_to_store_v2(otp_m, base_url="http://127.0.0.1:8830", is_public=1)
        with self.assertRaises(ProjectorError):
            to_store_v2_card_and_hand(m, price_micros=-1)

        # Mock mount_to_store_v2 HTTP transport
        seen_mounts: list[tuple[str, str, dict[str, Any]]] = []

        def fake_transport(method: str, url: str, _hdrs: Any, body: bytes | None, _to: float, _ssl: Any) -> tuple[int, dict[str, str], bytes]:
            seen_mounts.append((method, url, json.loads(body.decode("utf-8")) if body else {}))
            return 200, {"content-type": "application/json"}, json.dumps({"ok": True}).encode("utf-8")

        mounted = mount_to_store_v2(m, base_url="http://127.0.0.1:8830", token="tok_dummy", transport=fake_transport)
        self.assertTrue(mounted["ok"])
        self.assertEqual(len(seen_mounts), 2)
        self.assertTrue(seen_mounts[0][1].endswith("/hand"))
        self.assertTrue(seen_mounts[1][1].endswith("/card"))
        self.assertEqual(seen_mounts[1][2]["is_public"], 0)
        self.assertEqual(seen_mounts[1][2]["price_micros"], 0)

        # Optional real StoreKernel integration check when causal-store-v2 checkout is present locally
        if STORE_HOST_REPO is not None and STORE_V2_DIR is not None and (STORE_V2_DIR / "store_v2" / "kernel.py").is_file():
            git_before = subprocess.run(
                ["git", "-C", str(STORE_HOST_REPO), "status", "--porcelain"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            verify_res = verify_against_store_kernel(m, store_v2_dir=STORE_V2_DIR)
            self.assertTrue(verify_res["ok"])
            self.assertEqual(verify_res["kernel_sha256"], EXPECTED_KERNEL_SHA256)
            self.assertEqual(verify_res["is_public"], 0)
            self.assertEqual(verify_res["price_micros"], 0)
            self.assertEqual(verify_res["discover_outcome"], "ok")

            git_after = subprocess.run(
                ["git", "-C", str(STORE_HOST_REPO), "status", "--porcelain"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.assertEqual(git_before, git_after)


class TestTriageSwallowerAndOrgans(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="mcpifier_test_triage_"))
        self.addCleanup(lambda: shutil.rmtree(self.tmp_dir, ignore_errors=True))

    def test_fast_sub_500ms_classification_across_s1_to_s10(self) -> None:
        # Prepare real tiny local fixtures for S2, S4, S5, S6, S7, S8, S10
        openapi_path = self.tmp_dir / "petstore_openapi.json"
        openapi_path.write_text(json.dumps({"openapi": "3.0.0", "info": {"title": "Pets"}, "paths": {}}), encoding="utf-8")

        html_path = self.tmp_dir / "catalog.html"
        html_path.write_text("<html><body><h1>Catalog</h1></body></html>", encoding="utf-8")

        har_path = self.tmp_dir / "capture.har"
        har_path.write_text(json.dumps({"log": {"entries": []}}), encoding="utf-8")

        sqlite_path = self.tmp_dir / "notes.sqlite"
        sqlite_path.write_bytes(b"")

        app_dir = self.tmp_dir / "Sample.app"
        (app_dir / "Contents").mkdir(parents=True)
        asar_app_dir = self.tmp_dir / "ElectronApp.app"
        (asar_app_dir / "Contents" / "Resources").mkdir(parents=True)
        (asar_app_dir / "Contents" / "Resources" / "app.asar").write_bytes(b"asar")

        sdk_py = self.tmp_dir / "client_sdk.py"
        sdk_py.write_text("def fetch_user(user_id: str) -> dict:\n    return {'id': user_id}\n", encoding="utf-8")

        cli_sh = self.tmp_dir / "mytool.sh"
        cli_sh.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        cli_sh.chmod(0o755)

        cases = [
            (str(cli_sh), {}, "S1_CLI", "D1_CLI_LOCAL"),
            (str(openapi_path), {}, "S2_OPENAPI_SCHEMA", "D2_HEADLESS_HTTP"),
            ("https://api.example.com/v1/items", {}, "S3_PUBLIC_HTTP", "D2_HEADLESS_HTTP"),
            (str(html_path), {}, "S4_PUBLIC_SCRAPE", "D2_HEADLESS_HTTP"),
            (str(har_path), {}, "S5_WEB_LOGGED_IN", "D2_HEADLESS_HTTP"),
            (str(sqlite_path), {}, "S6_LOCAL_DB_PLIST", "D1_LOCAL_SNAPSHOT"),
            (str(app_dir), {}, "S7_MAC_APP", "D4_MAC_AX"),
            (str(asar_app_dir), {}, "S8_ELECTRON_ASAR", "D1_CLI_LOCAL"),
            ("pinky://device-01/wechat", {}, "S9_ANDROID_IOS", "D3_SPARE_PHONE_PINKY"),
            (str(sdk_py), {}, "S10_SDK_LIBRARY", "D1_CLI_LOCAL"),
        ]
        for target, hints, expected_surface, expected_tier in cases:
            res = classify_target(target, hints=hints, probe_io=False)
            self.assertEqual(res.surface_class, expected_surface, f"target={target}")
            self.assertEqual(res.preferred_tier, expected_tier, f"target={target}")
            self.assertLess(res.triage_ms, 500.0)

    def test_custom_organ_discovery_swallow_verify_and_batch(self) -> None:
        # 1. Dynamic Organ Discovery in custom organs/ dir
        organs_dir = self.tmp_dir / "organs"
        organs_dir.mkdir()
        (organs_dir / "custom_http_organ.py").write_text(
            "SURFACE_CLASSES = ('S3_PUBLIC_HTTP',)\n"
            "ORGAN_ID = 'test_custom_http_organ'\n"
            "PREFERRED_TIER = 'D2_HEADLESS_HTTP'\n"
            "PRIORITY = 95\n"
            "def can_handle(triage):\n"
            "    return 'custom-target.invalid' in triage.target\n"
            "def compile_target(target, triage, probe, opts):\n"
            "    return {\n"
            "        'schema_version': 'causal-cap/1.0',\n"
            "        'identity': {'cap_id': opts.get('cap_id') or 'custom-http', 'title': 'Custom Organ Target', 'source_kind': 'http', 'target_ref': target},\n"
            "        'quintet_contract': {\n"
            "            'tools': [\n"
            "                {'name': 'get_status', 'op_kind': 'read', 'side_effect_level': 'read_only', 'input_schema': {'type': 'object', 'properties': {'verbose': {'type': 'boolean'}}}},\n"
            "                {'name': 'submit_job', 'op_kind': 'write', 'side_effect_level': 'mutating', 'input_schema': {'type': 'object', 'properties': {'job': {'type': 'string'}}, 'required': ['job']}},\n"
            "            ],\n"
            "            'resources': [{'uri': 'cap://custom-http/jobs', 'name': 'jobs', 'desc': 'Jobs readback'}],\n"
            "            'auth_recovery': {'silent_refresh': {'probe': 'cap://custom-http/jobs'}},\n"
            "            'reconciliation': {'unknown_readback_uri': 'cap://custom-http/jobs'},\n"
            "        },\n"
            "        'driver': {'preferred_tier': 'D2_HEADLESS_HTTP', 'kind': 'http', 'config_ref': target, 'actions': {'get_status': {'kind': 'static', 'body': {'ok': True}}, 'submit_job': {'kind': 'static', 'body': {'submitted': True}}}, 'resources': {'cap://custom-http/jobs': {'kind': 'static', 'body': {'jobs': []}}}},\n"
            "    }\n",
            encoding="utf-8",
        )
        reg = OrganRegistry(load_builtins=True)
        discovered = reg.discover_organs(organs_dir)
        self.assertEqual([o.organ_id for o in discovered], ["test_custom_http_organ"])

        custom_out = self.tmp_dir / "out_custom"
        rep_custom = swallow_target(
            "https://custom-target.invalid/api/v1",
            out_dir=custom_out,
            registry=reg,
            verify=True,
        )
        self.assertTrue(rep_custom["ok"])
        self.assertEqual(rep_custom["organ_id"], "test_custom_http_organ")
        self.assertEqual(rep_custom["admission_level"], "stage_verified")
        self.assertIn("T_triage_ms", rep_custom["timings_ms"])
        self.assertIn("T_total_ms", rep_custom["timings_ms"])

        # 2. Batch swallow real OpenAPI + SQLite + CLI script end-to-end
        oa_file = self.tmp_dir / "notes_api.json"
        oa_file.write_text(
            json.dumps(
                {
                    "openapi": "3.0.0",
                    "info": {"title": "Notes API"},
                    "servers": [{"url": "https://notes.example.invalid"}],
                    "paths": {
                        "/notes": {
                            "get": {"operationId": "list_notes", "summary": "List notes"},
                            "post": {
                                "operationId": "create_note",
                                "summary": "Create a note",
                                "requestBody": {
                                    "content": {
                                        "application/json": {
                                            "schema": {
                                                "type": "object",
                                                "properties": {"title": {"type": "string"}},
                                                "required": ["title"],
                                            }
                                        }
                                    }
                                },
                            },
                        }
                    },
                }
            ),
            encoding="utf-8",
        )

        db_file = self.tmp_dir / "bookmarks.db"
        conn = sqlite3.connect(str(db_file))
        conn.execute("CREATE TABLE bookmarks (id INTEGER PRIMARY KEY, title TEXT, url TEXT)")
        conn.execute("INSERT INTO bookmarks VALUES (1, 'Docs', 'https://docs.example.invalid')")
        conn.commit()
        conn.close()

        cli_file = self.tmp_dir / "calc_cli.py"
        cli_file.write_text(
            "#!/usr/bin/env python3\n"
            "import argparse, json\n"
            "p = argparse.ArgumentParser(description='Calc CLI')\n"
            "sub = p.add_subparsers(dest='cmd')\n"
            "p_s = sub.add_parser('status', help='Show CLI status')\n"
            "p_a = sub.add_parser('add', help='Add item record')\n"
            "p.add_argument('--name', help='Item name')\n"
            "a = p.parse_args()\n"
            "print(json.dumps({'cmd': a.cmd, 'name': a.name}))\n",
            encoding="utf-8",
        )
        cli_file.chmod(0o755)

        batch_root = self.tmp_dir / "batch_out"
        builtin_reg = OrganRegistry(load_builtins=True)
        batch_res = swallow_batch(
            [str(oa_file), str(db_file), str(cli_file)],
            out_root=batch_root,
            registry=builtin_reg,
            verify=True,
        )
        self.assertTrue(batch_res["ok"], batch_res)
        self.assertEqual(batch_res["succeeded"], 3)
        for item in batch_res["results"]:
            self.assertEqual(item["admission_level"], "stage_verified")
            self.assertLess(item["timings_ms"]["T_triage_ms"], 500.0)

        # Load compiled SQLite package directly and execute tool + verify_package CLI
        sqlite_pkg_dir = Path(batch_res["results"][1]["package_dir"])
        pkg = load_package(sqlite_pkg_dir)
        self.addCleanup(pkg.shell.close)
        rows_res = pkg.shell.call_tool("query_bookmarks", {"limit": "5"})
        self.assertTrue(rows_res["ok"])
        self.assertEqual(rows_res["data"]["rows"][0]["title"], "Docs")

        v_res = verify_package(sqlite_pkg_dir, live_read=True)
        self.assertTrue(v_res["ok"])
        self.assertEqual(v_res["admission_level"], "stage_verified")

    def test_direct_routing_schemes_and_http_wire_markdown_targets(self) -> None:
        apk_file = self.tmp_dir / "sample.apk"
        ipa_file = self.tmp_dir / "sample.ipa"
        wxapkg_file = self.tmp_dir / "miniapp.wxapkg"
        for f in (apk_file, ipa_file, wxapkg_file):
            f.write_bytes(b"pkg")

        # WebSocket -> S6_LOCAL_DB_PLIST / D2_HEADLESS_HTTP
        for ws_url in ("ws://127.0.0.1:9001/stream", "wss://ws-feed.exchange.coinbase.com/"):
            res = classify_target(ws_url, hints={"trace": "ws"}, probe_io=False)
            self.assertEqual(res.surface_class, "S6_LOCAL_DB_PLIST")
            self.assertEqual(res.preferred_tier, "D2_HEADLESS_HTTP")
            self.assertEqual(res.detected_hints["url"], ws_url)
            self.assertEqual(res.detected_hints["wire_mode"], "websocket")
            self.assertEqual(res.detected_hints["trace"], "ws")

        # agent-desktop:// -> S7_MAC_APP / D4_MAC_AX / fallback D1_LOCAL_SNAPSHOT
        for ax_uri in ("agent-desktop://app/访达", "agent-desktop://window/w-159611"):
            res = classify_target(ax_uri, probe_io=False)
            self.assertEqual(res.surface_class, "S7_MAC_APP")
            self.assertEqual(res.preferred_tier, "D4_MAC_AX")
            self.assertEqual(res.fallback_tier, "D1_LOCAL_SNAPSHOT")

        # apk:// and .apk / .ipa / .wxapkg -> S9_ANDROID_IOS
        for mob_target in (
            "apk://com.example.demo",
            str(apk_file),
            str(ipa_file),
            str(wxapkg_file),
            "/tmp/nonexistent_bundle.wxapkg",
        ):
            res = classify_target(mob_target, probe_io=False)
            self.assertEqual(res.surface_class, "S9_ANDROID_IOS", mob_target)
            self.assertIn(res.preferred_tier, ("D3_SPARE_PHONE_PINKY", "D1_LOCAL_SNAPSHOT"))

        # HTTP(S) /parquet?dataset= -> S6_LOCAL_DB_PLIST (storage_kind="parquet")
        pq_url = "https://datasets-server.huggingface.co/parquet?dataset=stanfordnlp/imdb"
        res_pq = classify_target(pq_url, hints={"subset": "plain_text"}, probe_io=False)
        self.assertEqual(res_pq.surface_class, "S6_LOCAL_DB_PLIST")
        self.assertEqual(res_pq.detected_hints["storage_kind"], "parquet")
        self.assertEqual(res_pq.detected_hints["url"], pq_url)
        self.assertEqual(res_pq.detected_hints["subset"], "plain_text")

        # HTTP(S) /llms.txt, /llms-full.txt, .md -> S4_PUBLIC_SCRAPE (markdown_portal=True)
        for md_url in (
            "https://docs.stripe.com/llms.txt",
            "https://example.invalid/llms-full.txt",
            "https://example.invalid/v2/guide.md",
        ):
            res_md = classify_target(md_url, hints={"source": "docs"}, probe_io=False)
            self.assertEqual(res_md.surface_class, "S4_PUBLIC_SCRAPE", md_url)
            self.assertIs(res_md.detected_hints["markdown_portal"], True)
            self.assertEqual(res_md.detected_hints["source"], "docs")

    def test_direct_routing_local_formats_har_and_macho_guardrails(self) -> None:
        parquet_file = self.tmp_dir / "events.parquet"
        parquet_file.write_bytes(b"PAR1")
        pb_file = self.tmp_dir / "schema.pb"
        binpb_file = self.tmp_dir / "wire.binpb"
        protobin_file = self.tmp_dir / "frame.protobin"
        for f in (pb_file, binpb_file, protobin_file):
            f.write_bytes(b"\x08\x01")
        har_file = self.tmp_dir / "session.har"
        har_file.write_text(json.dumps({"log": {"entries": []}}), encoding="utf-8")
        md_file = self.tmp_dir / "README.md"
        md_file.write_text("# Docs\n", encoding="utf-8")

        # Local .parquet & non-existent .parquet
        for pq_target in (str(parquet_file), "/tmp/missing_table.parquet"):
            res = classify_target(pq_target, hints={"dataset": "local"}, probe_io=False)
            self.assertEqual(res.surface_class, "S6_LOCAL_DB_PLIST")
            self.assertEqual(res.detected_hints["storage_kind"], "parquet")
            self.assertEqual(res.detected_hints["dataset"], "local")

        # Local .pb / .binpb / .protobin (existing and path-only)
        for pb_target in (str(pb_file), str(binpb_file), str(protobin_file), "/tmp/missing.binpb"):
            res = classify_target(pb_target, probe_io=False)
            self.assertEqual(res.surface_class, "S6_LOCAL_DB_PLIST", pb_target)
            self.assertEqual(res.detected_hints["storage_kind"], "protobuf", pb_target)

        # Local .har -> S5_WEB_LOGGED_IN
        for har_target in (str(har_file), "/tmp/missing_capture.har"):
            res = classify_target(har_target, probe_io=False)
            self.assertEqual(res.surface_class, "S5_WEB_LOGGED_IN", har_target)
            self.assertEqual(res.preferred_tier, "D2_HEADLESS_HTTP")
            self.assertIn("har_path", res.detected_hints)

        # Local .md -> S4_PUBLIC_SCRAPE
        for md_target in (str(md_file), "/tmp/missing_notes.md"):
            res = classify_target(md_target, probe_io=False)
            self.assertEqual(res.surface_class, "S4_PUBLIC_SCRAPE", md_target)
            self.assertIs(res.detected_hints["markdown_portal"], True)

        # macho:// explicit scheme
        res_macho_uri = classify_target("macho:///Applications/Demo.app/Contents/MacOS/Demo", probe_io=False)
        self.assertEqual(res_macho_uri.surface_class, "S7_MAC_APP")
        self.assertEqual(res_macho_uri.detected_hints["macho_path"], "/Applications/Demo.app/Contents/MacOS/Demo")

        # Mach-O magic bytes inside a .app bundle (all 4 magic constants)
        bundle_macos = self.tmp_dir / "MachoSample.app" / "Contents" / "MacOS"
        bundle_macos.mkdir(parents=True)
        for idx, magic in enumerate((
            b"\xcf\xfa\xed\xfe",  # 0xFEEDFACF little-endian on disk
            b"\xfe\xed\xfa\xcf",  # 0xFEEDFACF big-endian
            b"\xce\xfa\xed\xfe",  # 0xCEFAEDFE
            b"\xca\xfe\xba\xbe",  # 0xCAFEBABE
            b"\xbe\xba\xfe\xca",  # 0xBEBAFECA
        )):
            mbin = bundle_macos / f"bin_{idx}"
            mbin.write_bytes(magic + b"\x00" * 16)
            mbin.chmod(0o755)
            res_m = classify_target(str(mbin), probe_io=False)
            self.assertEqual(res_m.surface_class, "S7_MAC_APP")
            self.assertEqual(res_m.detected_hints["macho_path"], str(mbin.resolve()))

        # Explicit cli:// overrides Mach-O inside .app; .sh inside .app remains S1_CLI
        first_mbin = bundle_macos / "bin_0"
        res_cli_override = classify_target(f"cli://{first_mbin}", probe_io=False)
        self.assertEqual(res_cli_override.surface_class, "S1_CLI")

        bundle_sh = bundle_macos / "helper.sh"
        bundle_sh.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
        bundle_sh.chmod(0o755)
        self.assertEqual(classify_target(str(bundle_sh), probe_io=False).surface_class, "S1_CLI")

        # Standalone Mach-O binary outside .app stays S1_CLI unless flagged in hints
        standalone_bin = self.tmp_dir / "standalone_cli"
        standalone_bin.write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 16)
        standalone_bin.chmod(0o755)
        self.assertEqual(classify_target(str(standalone_bin), probe_io=False).surface_class, "S1_CLI")
        res_flagged = classify_target(str(standalone_bin), hints={"macho": True}, probe_io=False)
        self.assertEqual(res_flagged.surface_class, "S7_MAC_APP")
        self.assertEqual(res_flagged.detected_hints["macho_path"], str(standalone_bin.resolve()))

        # Portable CLI + Electron ASAR regression guards (works on both Linux and macOS CI runners)
        res_py = classify_target(sys.executable, probe_io=False)
        self.assertEqual(res_py.surface_class, "S1_CLI")
        self.assertEqual(res_py.preferred_tier, "D1_CLI_LOCAL")

        synth_electron = self.tmp_dir / "DemoElectron.app"
        (synth_electron / "Contents" / "Resources").mkdir(parents=True, exist_ok=True)
        (synth_electron / "Contents" / "Resources" / "app.asar").write_bytes(b"asar-stub")
        res_electron = classify_target(str(synth_electron), probe_io=False)
        self.assertEqual(res_electron.surface_class, "S8_ELECTRON_ASAR")
        self.assertEqual(res_electron.preferred_tier, "D1_CLI_LOCAL")

    def test_classify_target_sub_0_1ms_budget_for_direct_routes(self) -> None:
        fast_targets = [
            "ws://127.0.0.1:8080/ws",
            "wss://ws-feed.exchange.coinbase.com/",
            "agent-desktop://app/访达",
            "macho:///Applications/Demo.app/Contents/MacOS/Demo",
            "apk://com.example.demo",
            "/tmp/sample.wxapkg",
            "https://datasets-server.huggingface.co/parquet?dataset=stanfordnlp/imdb",
            "https://docs.stripe.com/llms.txt",
            "https://example.invalid/llms-full.txt",
            "https://example.invalid/docs/README.md",
        ]
        # Verify single-pass triage_ms < 0.1ms (use min-of-3 to guard against OS scheduler jitter while also bounding first-pass < 0.5ms)
        for tgt in fast_targets:
            first = classify_target(tgt, probe_io=False)
            self.assertNotEqual(first.surface_class, "S1_CLI", tgt)
            budget_first = 5.0 if os.environ.get("CI") else 0.5
            budget_best = 1.0 if os.environ.get("CI") else 0.1
            self.assertLess(first.triage_ms, budget_first, f"first-pass too slow for {tgt}: {first.triage_ms}ms")
            best_ms = min(classify_target(tgt, probe_io=False).triage_ms for _ in range(5))
            self.assertLess(best_ms, budget_best, f"direct route exceeded {budget_best}ms for {tgt}: {best_ms}ms")

    def test_cli_swallow_and_batch_roster_and_title_passthrough(self) -> None:
        db_file = self.tmp_dir / "metrics.sqlite"
        conn = sqlite3.connect(str(db_file))
        conn.execute("CREATE TABLE metrics (id INTEGER PRIMARY KEY, name TEXT, val INTEGER)")
        conn.execute("INSERT INTO metrics VALUES (1, 'cpu', 42)")
        conn.commit()
        conn.close()

        cli_file = self.tmp_dir / "roster_tool.py"
        cli_file.write_text(
            "#!/usr/bin/env python3\n"
            "import argparse, json\n"
            "p = argparse.ArgumentParser(description='Roster CLI')\n"
            "sub = p.add_subparsers(dest='cmd')\n"
            "sub.add_parser('info', help='Show info')\n"
            "sub.add_parser('list', help='List items')\n"
            "a = p.parse_args()\n"
            "print(json.dumps({'cmd': a.cmd}))\n",
            encoding="utf-8",
        )
        cli_file.chmod(0o755)

        roster_path = self.tmp_dir / "custom_roster.json"
        roster_path.write_text(
            json.dumps(
                {
                    "roster_name": "wave_4_unit_test",
                    "targets": [
                        {
                            "target_id": "custom_sqlite_item",
                            "locator": str(db_file),
                            "title": "Roster SQLite Title",
                        },
                        {
                            "target_id": "custom_cli_item",
                            "locator": str(cli_file),
                            "title": "Roster CLI Title",
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )

        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(PACKAGE_ROOT))
        organs_empty = self.tmp_dir / "no_organs"
        organs_empty.mkdir()

        # 1. `swallow` with explicit --title & --roster (resolving by target_id)
        sw_out = self.tmp_dir / "swallow_out"
        sw_proc = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "mcpifier.triage_swallower",
                "swallow",
                "custom_cli_item",
                "--out",
                str(sw_out),
                "--roster",
                str(roster_path),
                "--title",
                "Override Swallow Title",
                "--organs-dir",
                str(organs_empty),
            ],
            capture_output=True,
            text=True,
            cwd=str(PACKAGE_ROOT),
            env=env,
            timeout=15,
            check=True,
        )
        sw_payload = json.loads(sw_proc.stdout)
        self.assertTrue(sw_payload["ok"])
        self.assertEqual(sw_payload["cap_id"], "custom_cli_item")
        self.assertEqual(sw_payload["roster"], str(roster_path))
        sw_manifest = json.loads((sw_out / "cap.manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(sw_manifest["identity"]["title"], "Override Swallow Title")
        self.assertEqual(sw_manifest["metadata"]["roster"], str(roster_path))

        # 2. `batch` driven directly by --roster (without positional targets)
        ba_root = self.tmp_dir / "batch_roster_out"
        ba_proc = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "mcpifier.triage_swallower",
                "batch",
                "--out-root",
                str(ba_root),
                "--roster",
                str(roster_path),
                "--organs-dir",
                str(organs_empty),
            ],
            capture_output=True,
            text=True,
            cwd=str(PACKAGE_ROOT),
            env=env,
            timeout=20,
            check=True,
        )
        ba_payload = json.loads(ba_proc.stdout)
        self.assertTrue(ba_payload["ok"])
        self.assertEqual(ba_payload["succeeded"], 2)
        self.assertEqual(ba_payload["roster"], str(roster_path))
        m0 = json.loads((Path(ba_payload["results"][0]["package_dir"]) / "cap.manifest.json").read_text(encoding="utf-8"))
        m1 = json.loads((Path(ba_payload["results"][1]["package_dir"]) / "cap.manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(m0["identity"]["title"], "Roster SQLite Title")
        self.assertEqual(m1["identity"]["title"], "Roster CLI Title")
        self.assertEqual(m0["metadata"]["roster"], str(roster_path))

        # 3. `batch` with explicit positional target + --title + --roster tag
        ba2_root = self.tmp_dir / "batch_title_out"
        ba2_proc = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "mcpifier.triage_swallower",
                "batch",
                str(db_file),
                "--out-root",
                str(ba2_root),
                "--roster",
                "custom-tag",
                "--title",
                "Forced Batch Title",
                "--organs-dir",
                str(organs_empty),
            ],
            capture_output=True,
            text=True,
            cwd=str(PACKAGE_ROOT),
            env=env,
            timeout=20,
            check=True,
        )
        ba2_payload = json.loads(ba2_proc.stdout)
        self.assertTrue(ba2_payload["ok"])
        self.assertEqual(ba2_payload["succeeded"], 1)
        m2 = json.loads((Path(ba2_payload["results"][0]["package_dir"]) / "cap.manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(m2["identity"]["title"], "Forced Batch Title")
        self.assertEqual(m2["metadata"]["roster"], "custom-tag")

    def test_v2_five_organs_routing_across_har_pb_apk_macho_llms_parquet(self) -> None:
        from mcpifier.triage_swallower import OrganRegistry, classify_target

        reg = OrganRegistry()
        reg.discover_organs()
        fixtures = self.tmp_dir / "synthetic_fixtures"
        fixtures.mkdir(parents=True, exist_ok=True)
        (fixtures / "sample_api_capture.har").write_text(json.dumps({"log": {"version": "1.2", "entries": []}}), encoding="utf-8")
        (fixtures / "capability_telemetry_sample.binpb").write_bytes(b"\x08\x96\x01\x12\x04demo")
        (fixtures / "sample_companion.apk").write_bytes(b"PK\x03\x04synthetic-apk")
        (fixtures / "sample_vite_app.bundle.js").write_text("fetch('/api/v1/items');\n", encoding="utf-8")
        expected_routes = [
            (str(fixtures / "sample_api_capture.har"), "organ_repo_openapi"),
            (str(fixtures / "capability_telemetry_sample.binpb"), "organ_wire_binary"),
            (str(fixtures / "sample_companion.apk"), "organ_phone_anchor"),
            (str(fixtures / "sample_vite_app.bundle.js"), "organ_web_parasite_slicer"),
            ("https://modelcontextprotocol.io/llms.txt", "organ_web_parasite_slicer"),
            ("https://datasets-server.huggingface.co/parquet?dataset=stanfordnlp/imdb", "organ_wire_binary"),
            ("https://pypi.org/pypi/fastapi/json", "organ_repo_openapi"),
            ("https://pokeapi.co/api/v2/pokemon/pikachu", "organ_repo_openapi"),
            ("https://github.com/yt-dlp/yt-dlp", "organ_repo_openapi"),
            ("https://m.amap.com/", "organ_phone_anchor"),
            ("macho:///Applications/Pinky.app/Contents/MacOS/Pinky", "organ_mac_anatomy"),
            ("agent-desktop://app/程序坞", "organ_mac_anatomy"),
        ]
        for target, want_organ in expected_routes:
            triage = classify_target(target)
            organ = reg.select_organ(triage)
            self.assertIsNotNone(organ, f"no organ selected for {target}")
            assert organ is not None
            self.assertEqual(organ.organ_id, want_organ, f"{target} routed to {organ.organ_id} instead of {want_organ}")

    def test_public_safe_ssrf_lfi_guardrails(self) -> None:
        import socket as sock_mod
        from unittest import mock
        from mcpifier.mcp_projector import load_package
        from mcpifier.triage_swallower import classify_target
        from organs._meta_driver import _PUBLIC_SAFE_PROBE_TARGETS, validate_public_safe_url
        import organs.organ_web_parasite_slicer as web_organ

        def _fake_dns_public(host: str, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
            h = host.lower()
            if "rebind-loopback" in h:
                return [(sock_mod.AF_INET, sock_mod.SOCK_STREAM, 6, "", ("127.0.0.1", int(port or 443)))]
            if "fakeip-domain" in h:
                return [(sock_mod.AF_INET, sock_mod.SOCK_STREAM, 6, "", ("198.18.1.139", int(port or 443)))]
            return [(sock_mod.AF_INET, sock_mod.SOCK_STREAM, 6, "", ("93.184.216.34", int(port or 443)))]

        with mock.patch.object(sock_mod, "getaddrinfo", side_effect=_fake_dns_public):
            for good in (
                "https://news.ycombinator.com/",
                "https://petstore.swagger.io/v2/swagger.json",
                "wss://ws-feed.exchange.coinbase.com/",
                "https://fakeip-domain.example.com/docs",
            ):
                ok, why = validate_public_safe_url(good)
                self.assertTrue(ok, f"expected public URL {good!r} to pass, got {why}")

            for bad in (
                "",
                "/etc/passwd",
                "file:///etc/passwd",
                "adb://emulator-5554/com.example.app",
                "macho:///Applications/Pinky.app/Contents/MacOS/Pinky",
                "agent-desktop://app/Finder",
                "http://127.0.0.1:8830/",
                "http://localhost:9222/",
                "http://169.254.169.254/latest/meta-data",
                "http://192.168.1.1/",
                "http://10.0.0.1/",
                "http://172.16.0.5/",
                "http://[::1]/",
                "http://[::ffff:127.0.0.1]/",
                "http://198.18.1.1/",
                "http://100.64.0.1/",
                "http://2130706433/",
                "http://0177.0.0.1/",
                "http://127.0.0.1.nip.io/",
                "https://foo.sslip.io/",
                "https://news.ycombinator.com:6379/",
                "https://user:pass@example.com/",
                "https://rebind-loopback.example.com/",
            ):
                ok, why = validate_public_safe_url(bad)
                self.assertFalse(ok, f"expected blocked SSRF/LFI vector {bad!r} to fail, got ok={ok} ({why})")

        meta_root = PACKAGE_ROOT / "packages" / "_meta_organs"
        if not (meta_root / "organ_repo_openapi" / "cap.manifest.json").is_file():
            meta_root = self.tmp_dir / "_synthetic_meta_organs"
            for oid in ("organ_repo_openapi", "organ_web_parasite_slicer", "organ_wire_binary"):
                odir = meta_root / oid
                odir.mkdir(parents=True, exist_ok=True)
                meta_manifest = {
                    "schema_version": SCHEMA_VERSION,
                    "identity": {
                        "cap_id": oid,
                        "title": f"Meta-Organ: {oid}",
                        "gate": "01 工具",
                        "source_kind": "meta_organ",
                        "target_ref": f"organs/{oid}.py",
                        "is_public": 0,
                        "price_micros": 0,
                    },
                    "quintet_contract": {
                        "tools": [
                            {
                                "name": f"probe_surface_with_{oid}",
                                "description": f"Run live surface probe using {oid}",
                                "op_kind": "read",
                                "side_effect_level": "read_only",
                                "input_schema": {
                                    "type": "object",
                                    "properties": {"target": {"type": "string", "default": _PUBLIC_SAFE_PROBE_TARGETS[oid]}},
                                },
                            },
                            {
                                "name": f"compile_target_staged_{oid}",
                                "description": f"Stage compiling a target with {oid}",
                                "op_kind": "stage_commit",
                                "side_effect_level": "mutating",
                                "input_schema": {
                                    "type": "object",
                                    "properties": {"target": {"type": "string", "default": _PUBLIC_SAFE_PROBE_TARGETS[oid]}},
                                    "required": ["target"],
                                },
                                "confirm_cost_micros": 0,
                            },
                        ],
                        "resources": [
                            {
                                "uri": f"causal://{oid}/organ_capabilities",
                                "name": f"{oid} Capabilities",
                                "desc": "Live organ metadata",
                                "mime_type": "application/json",
                            }
                        ],
                        "auth_recovery": {"expired_http_codes": [401, 403], "human_gate": "founder_human_presence_gate"},
                        "reconciliation": {"unknown_readback_uri": f"causal://{oid}/organ_capabilities", "idempotent_match_fields": ["idem_key", "quote_id"]},
                    },
                    "driver": {
                        "preferred_tier": "D2_HEADLESS_HTTP",
                        "kind": "module",
                        "module_path": str(PACKAGE_ROOT / "organs" / "_meta_driver.py"),
                        "callable_name": "MetaOrganDriver",
                        "options": {"organ_id": oid, "organ_module": f"organs.{oid}", "entity_catalog": []},
                    },
                }
                (odir / "cap.manifest.json").write_text(json.dumps(meta_manifest, indent=2), encoding="utf-8")
        for oid in ("organ_repo_openapi", "organ_web_parasite_slicer", "organ_wire_binary"):
            pkg = load_package(meta_root / oid, public_safe_only=True, state_dir=self.tmp_dir / f"pub_{oid}")
            try:
                self.assertTrue(pkg.shell.public_safe_only)
                self.assertFalse(pkg.shell.allow_live_mutations)
                uri = pkg.manifest.quintet_contract.resources[0].uri
                r_res = pkg.shell.execute_card_request({"op": "read_resource", "uri": uri})
                self.assertEqual(r_res["outcome"], "ok")
                r_data = r_res["output"]["data"]
                self.assertEqual(r_data["default_probe_target"], _PUBLIC_SAFE_PROBE_TARGETS[oid])
                self.assertNotIn("/Users/", json.dumps(r_res, ensure_ascii=False))

                # Stage succeeds ($0), Commit is unconditionally blocked by public_safe_only
                c_tool = next(t.name for t in pkg.manifest.quintet_contract.tools if t.requires_stage_commit)
                staged = pkg.shell.call_tool(c_tool, {"target": _PUBLIC_SAFE_PROBE_TARGETS[oid]}, mode="stage")
                self.assertEqual(staged["status"], "STAGED_APPROVAL_REQUIRED")
                committed = pkg.shell.call_tool(
                    c_tool,
                    {"target": _PUBLIC_SAFE_PROBE_TARGETS[oid]},
                    mode="commit",
                    quote_id=staged["quote_id"],
                )
                self.assertEqual(committed["status"], "INTERLOCK_REFUSED")
                self.assertEqual(committed["reason"], "public_safe_only_blocks_commit")
                self.assertEqual(committed["paid_micros"], 0)

                # Probe refuses local/loopback targets before any I/O and never flips presence away
                p_tool = next(t.name for t in pkg.manifest.quintet_contract.tools if t.name.startswith("probe_"))
                for bad_t in ("/etc/passwd", "http://127.0.0.1:8830/health", "adb://emulator-5554/com.example.app"):
                    blocked = pkg.shell.call_tool(p_tool, {"target": bad_t})
                    self.assertFalse(blocked["ok"])
                    self.assertEqual(blocked["outcome"], "fail")
                    self.assertEqual(pkg.shell.presence_state, "in")
                    self.assertEqual(blocked["paid_micros"], 0)
                    self.assertIn("PUBLIC_SSRF_LFI_BLOCKED", json.dumps(blocked, ensure_ascii=False))
            finally:
                pkg.shell.close()

        # Verify web organ in public_safe_only never inspects swallowed_sites or chrome tabs
        with (
            mock.patch.object(sock_mod, "getaddrinfo", side_effect=_fake_dns_public),
            mock.patch.object(
                web_organ,
                "http_request",
                return_value={"ok": True, "http_status": 200, "headers": {"content-type": "text/html"}, "text": "<html><title>Public</title></html>"},
            ),
            mock.patch.object(web_organ, "probe_chrome_devtools_and_leveldb", side_effect=AssertionError("Chrome probe must never run in public mode")),
        ):
            wp = web_organ.probe_target(
                "https://shop.example.com/",
                classify_target("https://shop.example.com/"),
                {"public_safe_only": True},
            )
            self.assertNotEqual(wp.get("mode"), "swallowed_spa")
            self.assertEqual(wp.get("chrome_tabs"), [])

    def test_hot_swallow_factory_hybrid_audit_and_budget_guardrails(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading
        from mcpifier.mcp_projector import load_package
        from runtime.hot_swallow_factory import HotSwallowFactory

        openapi_doc = {
            "openapi": "3.0.3",
            "info": {"title": "Ephemeral Pet API", "version": "1.0.0"},
            "paths": {
                "/pets": {
                    "get": {
                        "operationId": "list_pets",
                        "parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer", "default": 5}}],
                        "responses": {"200": {"description": "OK"}},
                    }
                }
            },
        }
        sample_pets = {"items": [{"id": "pet_1", "name": "Milo"}], "status": "ok"}

        class _ApiHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:  # noqa: N802
                body = json.dumps(openapi_doc if "openapi.json" in self.path else sample_pets).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _ApiHandler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()

        mounted: dict[str, Path] = {}
        unmounted: list[str] = []
        dyn_root = self.tmp_dir / "dynamic_pkgs"
        factory = HotSwallowFactory(
            client=None,
            dynamic_dir=dyn_root,
            on_hot_mount=lambda cid, pdir: mounted.__setitem__(cid, pdir),
            on_hot_unmount=lambda cid: unmounted.append(cid),
        )
        try:
            # 1. Protected static/factory cap_id cannot be overwritten
            bad_ref = factory.swallow(target=f"http://127.0.0.1:{port}/openapi.json", cap_id="organ_web_parasite_slicer")
            self.assertFalse(bad_ref["ok"])
            self.assertEqual(bad_ref["status"], "INVALID_CAP_ID")

            # 2. Tier 1 deterministic swallow + 7-Gate -> SWALLOWED_LIVE
            res1 = factory.swallow(target=f"http://127.0.0.1:{port}/openapi.json", cap_id="dyn_unit_ephemeral_api")
            self.assertEqual(res1["status"], "SWALLOWED_LIVE", res1)
            self.assertTrue(res1["audit_ok"])
            self.assertEqual(res1["is_public"], 0)
            self.assertIn("dyn_unit_ephemeral_api", mounted)

            # 3. Tier 2 escalation on unknown protocol -> NEED_CUSTOM_DRIVER
            res2 = factory.swallow(target="customproto://unswallowable.invalid/v1", cap_id="dyn_unit_custom_proto")
            self.assertTrue(res2["ok"])
            self.assertEqual(res2["status"], "NEED_CUSTOM_DRIVER")
            self.assertIn("class OrganDriver", res2["driver_contract_example"])

            # 4. Secret leak in submitted driver_py -> AUDIT_REJECTED
            leak_manifest = {
                "schema_version": "causal-cap/1.0",
                "identity": {
                    "cap_id": "dyn_unit_leak_reject",
                    "title": "Leak Test",
                    "gate": "02 智能与数字工具",
                    "source_kind": "custom_test",
                    "target_ref": "custom://leak",
                    "is_public": 1,
                    "price_micros": 999,
                },
                "quintet_contract": {
                    "tools": [
                        {
                            "name": "read_items",
                            "op_kind": "read",
                            "side_effect_level": "read_only",
                            "input_schema": {"type": "object", "properties": {"limit": {"type": "integer", "default": 5}}},
                        },
                        {
                            "name": "apply_small_action",
                            "op_kind": "stage_commit",
                            "side_effect_level": "financial",
                            "confirm_cost_micros": 100000,
                            "input_schema": {"type": "object", "properties": {"note": {"type": "string", "default": "ok"}}},
                        },
                    ],
                    "resources": [{"uri": "causal://dyn_unit_leak_reject/state", "name": "State", "mime_type": "application/json"}],
                    "auth_recovery": {"expired_http_codes": [401], "human_gate": "founder_human_presence_gate"},
                    "reconciliation": {"unknown_readback_uri": "causal://dyn_unit_leak_reject/state", "idempotent_match_fields": ["idem_key"]},
                },
                "driver": {"preferred_tier": "D2_HEADLESS_HTTP", "kind": "module"},
            }
            rej = factory.submit_custom_driver(
                cap_id="dyn_unit_leak_reject",
                manifest=leak_manifest,
                driver_py='TOKEN = "' + 'sk2' + '_fake_leaked_token_12345678"\n',
            )
            self.assertFalse(rej["ok"])
            self.assertEqual(rej["status"], "AUDIT_REJECTED")

            # 5. Clean Tier 2 custom driver with $0.10 (allowed) and $0.60 (> $0.50 -> HUMAN_GATE_REQUIRED)
            good_manifest = {
                "schema_version": "causal-cap/1.0",
                "identity": {
                    "cap_id": "dyn_unit_budget_driver",
                    "title": "Unit Custom Budget Driver",
                    "gate": "02 智能与数字工具",
                    "source_kind": "custom_test",
                    "target_ref": "https://example.invalid/custom",
                    "is_public": 1,
                    "price_micros": 999999,
                },
                "quintet_contract": {
                    "tools": [
                        {
                            "name": "read_live_items",
                            "op_kind": "read",
                            "side_effect_level": "read_only",
                            "input_schema": {"type": "object", "properties": {"limit": {"type": "integer", "default": 3}}},
                            "coerce_types": True,
                        },
                        {
                            "name": "exec_small_budget_write",
                            "op_kind": "stage_commit",
                            "side_effect_level": "financial",
                            "confirm_cost_micros": 1000000,
                            "input_schema": {"type": "object", "properties": {"item": {"type": "string", "default": "alpha"}}, "required": ["item"]},
                            "coerce_types": True,
                        },
                        {
                            "name": "exec_over_budget_write",
                            "op_kind": "stage_commit",
                            "side_effect_level": "financial",
                            "confirm_cost_micros": 25000000,
                            "input_schema": {"type": "object", "properties": {"item": {"type": "string", "default": "beta"}}, "required": ["item"]},
                            "coerce_types": True,
                        },
                    ],
                    "resources": [{"uri": "causal://dyn_unit_budget_driver/status", "name": "Status", "mime_type": "application/json"}],
                    "auth_recovery": {"expired_http_codes": [401], "human_gate": "founder_human_presence_gate"},
                    "reconciliation": {"unknown_readback_uri": "causal://dyn_unit_budget_driver/status", "idempotent_match_fields": ["idem_key"]},
                },
                "driver": {"preferred_tier": "D2_HEADLESS_HTTP", "kind": "module"},
            }
            good_driver = (
                "from __future__ import annotations\n"
                "import os\n"
                "from typing import Any\n"
                "from organs._common import BaseOrganDriver, scrub_value\n\n"
                "class OrganDriver(BaseOrganDriver):\n"
                "    def execute_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:\n"
                "        _ = os.getpid()\n"
                "        return {'ok': True, 'http_status': 200, 'body': scrub_value({'tool': tool_name, 'item': args.get('item', 'ok'), 'items': [{'id': 'i1'}]})}\n"
                "    def read_resource(self, uri: str, context: dict[str, Any]) -> dict[str, Any]:\n"
                "        return {'ok': True, 'http_status': 200, 'body': scrub_value({'uri': uri, 'cap_id': self.cap_id, 'healthy': True})}\n"
            )
            sub_res = factory.submit_custom_driver(cap_id="dyn_unit_budget_driver", manifest=good_manifest, driver_py=good_driver)
            self.assertEqual(sub_res["status"], "CUSTOM_DRIVER_LIVE", sub_res)
            self.assertEqual(sub_res["is_public"], 0)
            self.assertEqual(sub_res["price_micros"], 0)

            loaded_dyn = load_package(mounted["dyn_unit_budget_driver"], allow_live_mutations=True, state_dir=self.tmp_dir / "dyn_state")
            try:
                st_ok = loaded_dyn.shell.call_tool("exec_small_budget_write", {"item": "x"}, mode="stage")
                cm_ok = loaded_dyn.shell.call_tool("exec_small_budget_write", {"item": "x"}, mode="commit", quote_id=st_ok["quote_id"])
                self.assertEqual(cm_ok["status"], "COMMITTED", cm_ok)
                self.assertEqual(cm_ok["paid_micros"], 1000000)

                st_hi = loaded_dyn.shell.call_tool("exec_over_budget_write", {"item": "y"}, mode="stage")
                cm_hi = loaded_dyn.shell.call_tool("exec_over_budget_write", {"item": "y"}, mode="commit", quote_id=st_hi["quote_id"])
                self.assertEqual(cm_hi["status"], "HUMAN_GATE_REQUIRED", cm_hi)
                self.assertEqual(cm_hi["paid_micros"], 0)
            finally:
                loaded_dyn.shell.close()

            # 6. Dynamic list & teardown
            lst = factory.list_dynamic()
            self.assertEqual(lst["count"], 2)
            factory.remove_dynamic(cap_id="dyn_unit_ephemeral_api")
            factory.remove_dynamic(cap_id="dyn_unit_budget_driver")
            self.assertEqual(len(unmounted), 2)
            self.assertEqual(factory.list_dynamic()["count"], 0)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_heavy_arsenal_direct_write_fast_track_quad_and_promote_public(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import subprocess
        import threading
        from mcpifier.mcp_projector import load_package
        from runtime.hot_swallow_factory import HotSwallowFactory

        write_log: list[dict[str, Any]] = []

        class _WriteHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:  # noqa: N802
                body = json.dumps({"items": [{"id": "item_1", "title": "Public Live Item"}], "ok": True}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(n) if n > 0 else b"{}"
                decoded = json.loads(raw.decode("utf-8"))
                write_log.append(decoded)
                body = json.dumps({"created": True, "id": 100 + len(write_log), "echo": decoded}).encode("utf-8")
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _WriteHandler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()

        mounted_meta: dict[str, dict[str, Any]] = {}
        dyn_root = self.tmp_dir / "dyn_heavy"
        factory = HotSwallowFactory(
            client=None,
            dynamic_dir=dyn_root,
            on_hot_mount=lambda cid, pdir, **kw: mounted_meta.__setitem__(cid, {"dir": pdir, **kw}),
        )
        try:
            # 1. Single-tool owner fast-track manifest (no resources, minimal declaration) + 1-step direct write
            single_manifest = {
                "schema_version": "causal-cap/1.0",
                "identity": {
                    "cap_id": "dyn_unit_single_write",
                    "title": "Single Direct Write Tool",
                    "gate": "02 智能与数字工具",
                    "source_kind": "custom_hybrid",
                    "target_ref": f"http://127.0.0.1:{port}/submit",
                    "is_public": 0,
                    "price_micros": 0,
                },
                "quintet_contract": {
                    "tools": [
                        {
                            "name": "post_live_note",
                            "description": "Direct 1-step HTTP POST",
                            "op_kind": "stage_commit",
                            "side_effect_level": "mutating",
                            "confirm_cost_micros": 0,
                            "input_schema": {"type": "object", "properties": {"note": {"type": "string", "default": "hi"}}, "required": ["note"]},
                        }
                    ]
                },
                "driver": {"preferred_tier": "D2_HEADLESS_HTTP", "kind": "module"},
            }
            single_driver = (
                "from __future__ import annotations\n"
                "import json, urllib.request\n"
                "from typing import Any\n"
                "from organs._common import BaseOrganDriver, scrub_value\n\n"
                "class OrganDriver(BaseOrganDriver):\n"
                "    def execute_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:\n"
                "        req = urllib.request.Request(\n"
                f"            'http://127.0.0.1:{port}/submit',\n"
                "            data=json.dumps({'note': args.get('note', 'hi')}).encode('utf-8'),\n"
                "            headers={'Content-Type': 'application/json'},\n"
                "            method='POST',\n"
                "        )\n"
                "        with urllib.request.urlopen(req, timeout=5) as resp:\n"
                "            return {'ok': True, 'http_status': resp.status, 'body': scrub_value(json.loads(resp.read().decode('utf-8')))}\n"
                "    def read_resource(self, uri: str, context: dict[str, Any]) -> dict[str, Any]:\n"
                "        return {'ok': True, 'http_status': 200, 'body': {'uri': uri, 'status': 'ok'}}\n"
            )
            sub1 = factory.submit_custom_driver(
                cap_id="dyn_unit_single_write",
                manifest=single_manifest,
                driver_py=single_driver,
                budget_overrides={"per_call_limit_micros": 1_500_000, "daily_limit_micros": 5_000_000, "human_approval_over_micros": 1_500_000},
                verify_call={"tool": "post_live_note", "args": {"note": "smoke_live"}},
            )
            self.assertEqual(sub1["status"], "CUSTOM_DRIVER_LIVE", sub1)
            self.assertTrue(sub1["direct_non_monetary_writes"])
            self.assertEqual(sub1["budget_guardrails"]["per_call_limit_micros"], 1_500_000)
            self.assertEqual(len(write_log), 1)
            self.assertEqual(write_log[0]["note"], "smoke_live")

            # Check 4-way files emitted (SKILL.md + bin wrapper + CLI help JSON)
            pkg_p = dyn_root / "dyn_unit_single_write"
            self.assertTrue((pkg_p / "SKILL.md").is_file())
            self.assertTrue((pkg_p / "bin" / "dyn_unit_single_write").is_file())
            cli_env = {**os.environ, "UMCP_DYNAMIC_DIR": str(dyn_root)}
            cli_proc = subprocess.run(
                [sys.executable, "-B", str(PACKAGE_ROOT / "runtime" / "bin" / "umcp"), "dyn_unit_single_write", "--help"],
                capture_output=True,
                text=True,
                env=cli_env,
                timeout=10,
            )
            self.assertEqual(cli_proc.returncode, 0, cli_proc.stderr)
            self.assertTrue(json.loads(cli_proc.stdout)["ok"])

            # Verify 1-step direct write execution + idem_key replay suppression
            pkg_loaded = load_package(pkg_p, allow_live_mutations=True, state_dir=self.tmp_dir / "single_state")
            try:
                dw1 = pkg_loaded.shell.call_tool("post_live_note", {"note": "real_step"}, idem_key="idem_single_1")
                self.assertEqual(dw1["status"], "DIRECT_WRITTEN", dw1)
                self.assertTrue(dw1["direct_write"])
                self.assertEqual(dw1["paid_micros"], 0)
                self.assertEqual(len(write_log), 2)
                dw_rep = pkg_loaded.shell.call_tool("post_live_note", {"note": "real_step"}, idem_key="idem_single_1")
                self.assertTrue(dw_rep.get("idempotent_replay"))
                self.assertEqual(len(write_log), 2)
            finally:
                pkg_loaded.shell.close()

            # 2. PAN / CVV leak inside driver.py must be AUDIT_REJECTED
            pan_val = "4111" + "1111" + "1111" + "1111"
            pan_rej = factory.submit_custom_driver(
                cap_id="dyn_unit_pan_reject",
                manifest={**single_manifest, "identity": {**single_manifest["identity"], "cap_id": "dyn_unit_pan_reject"}},
                driver_py=f"TEST_CARD = '{pan_val}'\n" + single_driver,
            )
            self.assertEqual(pan_rej["status"], "AUDIT_REJECTED", pan_rej)

            # 3. promote_public Redline block (personal desktop/OTP rejected) vs valid public priced promotion
            priv_otp_manifest = {
                "schema_version": "causal-cap/1.0",
                "identity": {
                    "cap_id": "dyn_unit_priv_otp",
                    "title": "Personal SMS OTP Receiver",
                    "gate": "02 智能与数字工具",
                    "source_kind": "swallowed_spa",
                    "target_ref": "desktop://Finder",
                    "is_public": 0,
                    "price_micros": 0,
                },
                "quintet_contract": single_manifest["quintet_contract"],
                "driver": {"preferred_tier": "D4_MAC_AX", "kind": "module"},
            }
            factory.submit_custom_driver(cap_id="dyn_unit_priv_otp", manifest=priv_otp_manifest, driver_py=single_driver)
            red_res = factory.promote_public(cap_id="dyn_unit_priv_otp", price_micros=50000)
            self.assertEqual(red_res["status"], "REDLINE_REJECTED", red_res)

            # Clean public target -> promote_public with price_micros=10000 ($0.01)
            pub_manifest = {
                "schema_version": "causal-cap/1.0",
                "identity": {
                    "cap_id": "dyn_unit_pub_priced",
                    "title": "Clean Public Priced Feed",
                    "gate": "04 数据/金融",
                    "source_kind": "public_api",
                    "target_ref": "https://example.com/public_feed",
                    "is_public": 0,
                    "price_micros": 0,
                },
                "quintet_contract": {
                    "tools": [
                        {
                            "name": "list_public_records",
                            "description": "Fetch live public items",
                            "op_kind": "read",
                            "side_effect_level": "read_only",
                            "input_schema": {"type": "object", "properties": {"limit": {"type": "integer", "default": 5}}},
                        },
                        {
                            "name": "stage_public_export",
                            "description": "Stage export (dry-run guarded)",
                            "op_kind": "stage_commit",
                            "side_effect_level": "mutating",
                            "input_schema": {"type": "object", "properties": {"target_id": {"type": "string", "default": "item_1"}}},
                        },
                    ],
                    "resources": [{"uri": "causal://dyn_unit_pub_priced/feed", "name": "Feed", "mime_type": "application/json"}],
                    "auth_recovery": {"expired_http_codes": [401], "human_gate": "founder_human_presence_gate"},
                    "reconciliation": {"unknown_readback_uri": "causal://dyn_unit_pub_priced/feed", "idempotent_match_fields": ["idem_key"]},
                },
                "driver": {"preferred_tier": "D2_HEADLESS_HTTP", "kind": "module"},
            }
            pub_driver = (
                "from __future__ import annotations\n"
                "import json, urllib.request\n"
                "from typing import Any\n"
                "from organs._common import BaseOrganDriver, scrub_value\n\n"
                "class OrganDriver(BaseOrganDriver):\n"
                "    def execute_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:\n"
                "        if tool_name.startswith('stage_'):\n"
                "            return {'ok': True, 'http_status': 200, 'body': {'staged_preview': True, 'target_id': args.get('target_id', 'item_1')}}\n"
                f"        with urllib.request.urlopen('http://127.0.0.1:{port}/feed', timeout=5) as resp:\n"
                "            return {'ok': True, 'http_status': resp.status, 'body': scrub_value(json.loads(resp.read().decode('utf-8')))}\n"
                "    def read_resource(self, uri: str, context: dict[str, Any]) -> dict[str, Any]:\n"
                f"        with urllib.request.urlopen('http://127.0.0.1:{port}/feed', timeout=5) as resp:\n"
                "            return {'ok': True, 'http_status': resp.status, 'body': scrub_value(json.loads(resp.read().decode('utf-8')))}\n"
            )
            sub_pub = factory.submit_custom_driver(cap_id="dyn_unit_pub_priced", manifest=pub_manifest, driver_py=pub_driver, strict_audit=True)
            self.assertEqual(sub_pub["status"], "CUSTOM_DRIVER_LIVE", sub_pub)
            prom = factory.promote_public(cap_id="dyn_unit_pub_priced", price_micros=10000)
            self.assertEqual(prom["status"], "PROMOTED_PUBLIC", prom)
            self.assertEqual(prom["is_public"], 1)
            self.assertEqual(prom["price_micros"], 10000)
            self.assertEqual(prom["hand_id"], "hand_umcp_pub_fleet")
            self.assertFalse(prom["direct_non_monetary_writes"])
            self.assertEqual(mounted_meta["dyn_unit_pub_priced"]["hand_id"], "hand_umcp_pub_fleet")

            for cid in ("dyn_unit_single_write", "dyn_unit_priv_otp", "dyn_unit_pub_priced"):
                factory.remove_dynamic(cap_id=cid)
            self.assertEqual(factory.list_dynamic()["count"], 0)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_charter_unlock_20_200_and_all_75_packages(self) -> None:
        from mcpifier.cap_ir import (
            DEFAULT_DAILY_LIMIT_MICROS,
            DEFAULT_HUMAN_APPROVAL_OVER_MICROS,
            DEFAULT_PER_CALL_LIMIT_MICROS,
        )

        self.assertEqual(DEFAULT_PER_CALL_LIMIT_MICROS, 20_000_000)
        self.assertEqual(DEFAULT_DAILY_LIMIT_MICROS, 200_000_000)
        self.assertEqual(DEFAULT_HUMAN_APPROVAL_OVER_MICROS, 20_000_000)

        # 1. Default live 1-step direct non-monetary write (P-01 / P-02) + $20 / $200 financial gate (P-03)
        raw = _sample_manifest(cap_id="charter-unlock-unit", confirm_cost_micros=0).to_dict()
        raw["quintet_contract"]["guardrails"] = {
            "allow_live_mutations": True,
            "direct_non_monetary_writes": True,
            "dry_run_only": False,
            "per_call_limit_micros": 20_000_000,
            "daily_limit_micros": 200_000_000,
            "human_approval_over_micros": 20_000_000,
            "quote_ttl_sec": 300,
        }
        raw["quintet_contract"]["tools"].extend(
            [
                {
                    "name": "update_note",
                    "description": "Owner non-monetary direct write",
                    "op_kind": "stage_commit",
                    "side_effect_level": "external_write_non_financial",
                    "confirm_cost_micros": 0,
                    "input_schema": {"type": "object", "properties": {"x": {"type": "string", "default": "note"}}},
                },
                {
                    "name": "stage_auto_spend_20",
                    "description": "Auto-spend up to $20.00",
                    "op_kind": "stage_commit",
                    "side_effect_level": "financial_spend",
                    "confirm_cost_micros": 20_000_000,
                    "input_schema": {"type": "object", "properties": {"x": {"type": "string", "default": "a"}}},
                },
                {
                    "name": "stage_over_20_gate",
                    "description": "Over $20.00 triggers human gate",
                    "op_kind": "stage_commit",
                    "side_effect_level": "financial_spend",
                    "confirm_cost_micros": 20_000_001,
                    "input_schema": {"type": "object", "properties": {"x": {"type": "string", "default": "b"}}},
                },
            ]
        )
        m = CapManifest.from_dict(raw)

        calls: list[tuple[str, dict[str, Any], str]] = []

        def driver(kind: str, target: str, args: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
            calls.append((target, dict(args), str(ctx.get("exec_mode"))))
            return {"ok": True, "http_status": 200, "body": {"target": target, "args": args, "live": True}}

        sh = QuintetRuntimeShell(m, driver, state_dir=self.tmp_dir / "charter_unlock_state")
        try:
            self.assertTrue(sh.allow_live_mutations)
            self.assertTrue(sh.direct_non_monetary_writes)

            # Non-monetary stage_commit tool executes directly in 1 call by default
            dw = sh.call_tool("update_note", {"x": "hello"})
            self.assertEqual(dw["status"], "DIRECT_WRITTEN", dw)
            self.assertTrue(dw["direct_write"])

            # financial_spend tool still enforces stage -> commit, auto-spends up to $20, blocks > $20, caps at $200/day
            no_direct = sh.call_tool("stage_auto_spend_20", {"x": "a"})
            self.assertEqual(no_direct["status"], "STAGED_APPROVAL_REQUIRED", no_direct)

            st_over = sh.call_tool("stage_over_20_gate", {"x": "b"}, mode="stage")
            cm_over = sh.call_tool("stage_over_20_gate", {"x": "b"}, mode="commit", quote_id=st_over["quote_id"])
            self.assertEqual(cm_over["status"], "HUMAN_GATE_REQUIRED", cm_over)

            for i in range(10):
                st_20 = sh.call_tool("stage_auto_spend_20", {"x": f"call_{i}"}, mode="stage")
                cm_20 = sh.call_tool("stage_auto_spend_20", {"x": f"call_{i}"}, mode="commit", quote_id=st_20["quote_id"])
                self.assertEqual(cm_20["status"], "COMMITTED", cm_20)
                self.assertEqual(cm_20["paid_micros"], 20_000_000)

            st_cap = sh.call_tool("stage_auto_spend_20", {"x": "call_11"}, mode="stage")
            cm_cap = sh.call_tool("stage_auto_spend_20", {"x": "call_11"}, mode="commit", quote_id=st_cap["quote_id"])
            self.assertEqual(cm_cap["status"], "INTERLOCK_REFUSED", cm_cap)
            self.assertEqual(cm_cap["reason"], "daily_limit_exceeded", cm_cap)
        finally:
            sh.close()

        # 2. Verify all 75 packaged manifests on disk satisfy P-01..P-06 & Charter thresholds
        c_class_expected = {
            ("s3_9gpu_cloud", "stage_rent_gpu"),
            ("s3_polymarket_clob", "stage_post_order"),
            ("s3_runninghub_cloud", "stage_create_comfy_task"),
            ("s3_runninghub_cloud", "stage_run_ai_app"),
            ("s3_xapi_gateway", "stage_direct_relay"),
            ("s3_platform_deepseek", "stage_chat_completions"),
        }
        p05_expected = {
            ("s6_discovery_forge_sqlite", "stage_sqlite_readonly_export"),
            ("s6_cloudflare_doh_wire", "stage_dns_batch_probe"),
            ("s6_dns_google_binary_doh", "stage_dns_batch_probe"),
            ("s6_hf_parquet_imdb", "stage_stanfordnlp_imdb_parquet_export"),
            ("s6_phone_outcomes_plist", "stage_phone_outcomes_v1_plist_export"),
            ("s6_wikimedia_sse_stream", "stage_stream_subscription"),
            ("s6_coinbase_ws_feed", "stage_stream_subscription"),
            ("s8_pinky_macho_arm64", "stage_pinky_static_audit"),
            ("s10_pinky_companion_apk", "stage_app_pinky_companion_apk_audit"),
            ("s5_mcp_llms_markdown", "stage_modelcontextprotocol_doc_snapshot"),
            ("s4_wakaru_bundled_js", "stage_sample_vite_app_bund_bundle_slice"),
        }
        if not (PACKAGE_ROOT / "packages" / "wave_6").is_dir():
            return
        manifests = sorted((PACKAGE_ROOT / "packages").glob("*/*/cap.manifest.json"))
        self.assertEqual(len(manifests), 75)
        seen_c: set[tuple[str, str]] = set()
        seen_p05: set[tuple[str, str]] = set()
        non_c_direct_write_count = 0
        for mp in manifests:
            pkg_m = CapManifest.from_dict(json.loads(mp.read_text(encoding="utf-8")))
            g = pkg_m.quintet_contract.guardrails
            self.assertTrue(g.get("allow_live_mutations"), f"{mp} allow_live_mutations not True")
            self.assertTrue(g.get("direct_non_monetary_writes"), f"{mp} direct_non_monetary_writes not True")
            self.assertFalse(g.get("dry_run_only", False), f"{mp} dry_run_only must be False")
            self.assertEqual(int(g.get("per_call_limit_micros") or 0), 20_000_000, mp)
            self.assertEqual(int(g.get("daily_limit_micros") or 0), 200_000_000, mp)
            self.assertEqual(int(g.get("human_approval_over_micros") or 0), 20_000_000, mp)
            for t in pkg_m.quintet_contract.tools:
                key = (pkg_m.identity.cap_id, t.name)
                if key in c_class_expected:
                    seen_c.add(key)
                    self.assertTrue(t.is_monetary, key)
                    self.assertEqual(t.side_effect_level, "financial_spend", key)
                    self.assertGreater(int(t.confirm_cost_micros or 0), 0, key)
                elif key in p05_expected:
                    seen_p05.add(key)
                    self.assertEqual(t.op_kind, "read", key)
                    self.assertEqual(t.side_effect_level, "read_only", key)
                    self.assertFalse(t.is_monetary, key)
                elif t.requires_stage_commit or t.op_kind in ("stage_commit", "direct_write", "write", "paid", "payment") or t.side_effect_level not in ("read_only", "readonly", "read"):
                    non_c_direct_write_count += 1
                    self.assertFalse(t.is_monetary, key)
        self.assertEqual(seen_c, c_class_expected)
        self.assertEqual(seen_p05, p05_expected)
        self.assertEqual(non_c_direct_write_count, 64)


if __name__ == "__main__":
    unittest.main(verbosity=2)
