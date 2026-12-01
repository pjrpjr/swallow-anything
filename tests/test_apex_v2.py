"""Swallow-Anything V2 (Apex) comprehensive verification suite.

Covers:
  1. Two-Zone Firewall (Zone A owner-private PII passthrough vs Zone B public full scrubbing)
  2. Human-gate precision (no false positives on casual "captcha"/"2fa" words)
  3. L1 deterministic drift self-healing (heal on recovery / honest quarantine on persistent drift)
  4. Gate 8 Live Mutation Integrity (fake staged_preview driver rejected, real commit driver passes)
  5. Real writes across upgraded organs (organ_repo_openapi + organ_web_parasite_slicer)
  6. SwallowWorkbench primitives (inventory, JXA, shortcuts_list, HAR traffic capture)
  7. Crystallizer 4 modes (traffic, main_world_rpc + Zone B redline, semantic_macro JXA, workflow)
  8. Code Mode MCP stdio server (<= 4 tools, < 4 KB schema, search + parallel execute_workflow)

Pure stdlib; run with ``python3 -B tests/test_apex_v2.py -v``.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))

from mcpifier import (  # noqa: E402
    AuthRecoverySpec,
    CapManifest,
    DriverSpec,
    IdentitySpec,
    QuintetContract,
    QuintetRuntimeShell,
    ReconciliationSpec,
    ResourceSpec,
    SCHEMA_VERSION,
    ToolSpec,
    load_package,
    scrub_outbound,
)

PY = sys.executable or "python3"
IS_MAC = sys.platform == "darwin"
HAS_OSASCRIPT = IS_MAC and Path("/usr/bin/osascript").exists()
HAS_SHORTCUTS = IS_MAC and Path("/usr/bin/shortcuts").exists()

# Assembled at runtime so this source never contains literal secret-shaped tokens.
FAKE_SK2 = "sk2" + "_" + "liveAbCdEf0123456789XyZ"
FAKE_BEARER_TOK = "abcDEF123456789xyzTOKEN"
FAKE_PAN = "4111" + "1111" + "1111" + "1111"  # Luhn-valid Visa test PAN
FAKE_CVV = "737"
OWNER_EMAIL = "owner.alice@example.com"
OWNER_PHONE = "13800138000"
OWNER_UID = "u_owner_998877"


# ============================================================================
# Shared helpers
# ============================================================================


_BOARD_HTML = (
    "<!doctype html><html><head><title>QA Board</title></head><body><h1>QA Board</h1>"
    "<article><h2>Post one</h2><p>hello world text</p></article>"
    "<article><h2>Post two</h2><p>more text here</p></article>"
    "<form action='/items' method='post'><input name='title'></form><a href='/a'>A</a></body></html>"
)


class _RecordingApi:
    """Tiny loopback JSON API recording every request (method, path, body)."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.items: list[dict[str, Any]] = [{"id": 1, "title": "seed", "done": False}]
        self.lock = threading.Lock()
        api = self

        class _H(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send(self, code: int, body: Any) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _body(self) -> Any:
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                if not raw:
                    return None
                try:
                    return json.loads(raw.decode("utf-8"))
                except Exception:
                    return raw.decode("utf-8", errors="replace")

            def _record(self, body: Any = None) -> None:
                with api.lock:
                    api.requests.append({"method": self.command, "path": self.path, "body": body})

            def do_GET(self) -> None:  # noqa: N802
                self._record()
                if self.path.startswith("/board"):
                    raw = _BOARD_HTML.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                if self.path.startswith("/items") or self.path.startswith("/notes") or self.path.startswith("/pets"):
                    self._send(200, {"items": api.items, "notes": api.items, "count": len(api.items), "service_version": "2.0"})
                    return
                if self.path.startswith("/openapi.json"):
                    self._send(200, api.openapi_spec())
                    return
                self._send(200, {"ok": True, "path": self.path, "items": api.items, "service_version": "2.0"})

            def _mutate(self, code: int) -> None:
                body = self._body()
                self._record(body)
                with api.lock:
                    new_id = 100 + len(api.items)
                    rec = {"id": new_id, "echo": (body or {}).get("title") if isinstance(body, dict) else None, "received": body}
                    api.items.append({"id": new_id, "title": rec["echo"], "done": False})
                self._send(code, rec)

            def do_POST(self) -> None:  # noqa: N802
                self._mutate(201)

            def do_PUT(self) -> None:  # noqa: N802
                self._mutate(200)

            def do_PATCH(self) -> None:  # noqa: N802
                self._mutate(200)

            def do_DELETE(self) -> None:  # noqa: N802
                self._record()
                self._send(200, {"deleted": True, "path": self.path})

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def openapi_spec(self) -> dict[str, Any]:
        return {
            "openapi": "3.0.3",
            "info": {"title": "QA Petstore Mini", "version": "1.0.0"},
            "servers": [{"url": self.base_url}],
            "paths": {
                "/pets": {
                    "get": {
                        "operationId": "listPets",
                        "summary": "List pets",
                        "parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer"}}],
                        "responses": {"200": {"description": "ok"}},
                    },
                    "post": {
                        "operationId": "createPet",
                        "summary": "Create a pet",
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {"title": {"type": "string"}, "tag": {"type": "string"}},
                                        "required": ["title"],
                                    }
                                }
                            }
                        },
                        "responses": {"201": {"description": "created"}},
                    },
                },
                "/pets/{petId}": {
                    "get": {
                        "operationId": "getPet",
                        "summary": "Get a pet",
                        "parameters": [{"name": "petId", "in": "path", "required": True, "schema": {"type": "string"}}],
                        "responses": {"200": {"description": "ok"}},
                    },
                    "put": {
                        "operationId": "updatePet",
                        "summary": "Update a pet",
                        "parameters": [{"name": "petId", "in": "path", "required": True, "schema": {"type": "string"}}],
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {"type": "object", "properties": {"title": {"type": "string"}}}
                                }
                            }
                        },
                        "responses": {"200": {"description": "ok"}},
                    },
                },
            },
        }

    def mutations(self) -> list[dict[str, Any]]:
        with self.lock:
            return [r for r in self.requests if r["method"] in ("POST", "PUT", "PATCH", "DELETE")]

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


def _firewall_manifest(cap_id: str = "apex-firewall-demo") -> CapManifest:
    return CapManifest(
        schema_version=SCHEMA_VERSION,
        identity=IdentitySpec(
            cap_id=cap_id,
            title="Apex Firewall Demo",
            source_kind="http",
            target_ref="https://owner.example.invalid",
            is_public=0,
            price_micros=0,
        ),
        quintet_contract=QuintetContract(
            tools=[
                ToolSpec(
                    name="get_owner_profile",
                    description="Read the owner's own account profile.",
                    op_kind="read",
                    side_effect_level="read_only",
                    input_schema={
                        "type": "object",
                        "properties": {"detail": {"type": "boolean", "default": True}},
                    },
                ),
                ToolSpec(
                    name="update_owner_note",
                    description="Update a private owner note (non-monetary write).",
                    op_kind="write",
                    side_effect_level="mutating",
                    confirm_cost_micros=0,
                    input_schema={
                        "type": "object",
                        "properties": {"note": {"type": "string", "description": "Note text"}},
                        "required": ["note"],
                    },
                ),
            ],
            resources=[
                ResourceSpec(
                    uri=f"cap://{cap_id}/profile",
                    name="profile",
                    desc="Live profile readback",
                    mime_type="application/json",
                    required_keys=["profile", "service_version"],
                )
            ],
            auth_recovery=AuthRecoverySpec(
                expired_http_codes=[401],
                human_gate="founder_human_presence_gate",
            ),
            reconciliation=ReconciliationSpec(
                unknown_readback_uri=f"cap://{cap_id}/profile",
                idempotent_match_fields=["idem_key"],
                drift_signature="profile:v1",
                required_keys=["profile"],
            ),
            guardrails={"dry_run_only": False, "per_call_limit_micros": 100_000, "daily_limit_micros": 250_000},
        ),
        driver=DriverSpec(
            preferred_tier="D2_HEADLESS_HTTP",
            fallback_tier="D2_CHROME_RUNTIME",
            kind="http",
            config_ref="https://owner.example.invalid",
        ),
    )


def _leaky_owner_payload() -> dict[str, Any]:
    return {
        "profile": {
            "email": OWNER_EMAIL,
            "phone": OWNER_PHONE,
            "user_id": OWNER_UID,
            "display": f"contact {OWNER_EMAIL} / {OWNER_PHONE}",
        },
        "service_version": "1.0",
        "store_key_echo": f"key={FAKE_SK2}",
        "auth_echo": f"Authorization: Bearer {FAKE_BEARER_TOK}",
        "card_text": f"card {FAKE_PAN} cvv: {FAKE_CVV}",
        "cvv": FAKE_CVV,
        "api_key": "plain-api-key-value-123456",
    }


def _assert_no_secret_material(tc: unittest.TestCase, blob: str) -> None:
    tc.assertNotIn(FAKE_SK2, blob)
    tc.assertNotIn(FAKE_BEARER_TOK, blob)
    tc.assertNotIn(FAKE_PAN, blob)
    tc.assertNotIn(f"cvv: {FAKE_CVV}", blob)
    tc.assertNotIn('"cvv": "737"', blob)
    tc.assertNotIn("plain-api-key-value-123456", blob)


# ============================================================================
# 1. Two-Zone Firewall
# ============================================================================


class TestTwoZoneFirewall(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="apex_fw_"))
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))

    def _driver(self, kind: str, name: str, args: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
        return {"ok": True, "http_status": 200, "body": _leaky_owner_payload()}

    def test_zone_a_owner_private_preserves_owner_pii_but_scrubs_secrets(self) -> None:
        shell = QuintetRuntimeShell(_firewall_manifest(), self._driver, state_dir=self.tmp / "zone_a", public_safe_only=False)
        self.addCleanup(shell.close)
        res = shell.call_tool("get_owner_profile", {"detail": True})
        self.assertTrue(res["ok"], res)
        blob = json.dumps(res, ensure_ascii=False)
        prof = res["data"]["profile"]
        self.assertEqual(prof["email"], OWNER_EMAIL)
        self.assertEqual(prof["phone"], OWNER_PHONE)
        self.assertEqual(prof["user_id"], OWNER_UID)
        self.assertIn(OWNER_EMAIL, prof["display"])
        self.assertIn(OWNER_PHONE, prof["display"])
        _assert_no_secret_material(self, blob)
        self.assertIn("[REDACTED", res["data"]["store_key_echo"])
        self.assertIn("Bearer [REDACTED]", res["data"]["auth_echo"])
        self.assertIn("[REDACTED", res["data"]["card_text"])
        self.assertEqual(res["data"]["cvv"], "[REDACTED]")

        # Resource readback in Zone A also keeps owner PII
        rr = shell.read_resource(f"cap://{shell.cap_id}/profile")
        self.assertEqual(rr["data"]["profile"]["email"], OWNER_EMAIL)
        _assert_no_secret_material(self, json.dumps(rr, ensure_ascii=False))

    def test_zone_b_public_scrubs_all_pii_and_secrets(self) -> None:
        shell = QuintetRuntimeShell(_firewall_manifest(), self._driver, state_dir=self.tmp / "zone_b", public_safe_only=True)
        self.addCleanup(shell.close)
        self.assertFalse(shell.allow_live_mutations)
        res = shell.call_tool("get_owner_profile", {"detail": True})
        blob = json.dumps(res, ensure_ascii=False)
        self.assertNotIn(OWNER_EMAIL, blob)
        self.assertNotIn(OWNER_PHONE, blob)
        self.assertNotIn(OWNER_UID, blob)
        _assert_no_secret_material(self, blob)

        # Zone B never performs live writes
        w = shell.call_tool("update_owner_note", {"note": "hi"})
        self.assertNotIn(w.get("status"), ("DIRECT_WRITTEN", "COMMITTED"))
        self.assertEqual(w.get("paid_micros", 0), 0)

    def test_scrub_outbound_scrub_pii_flag_semantics(self) -> None:
        a = scrub_outbound(_leaky_owner_payload(), scrub_pii=False)
        b = scrub_outbound(_leaky_owner_payload(), scrub_pii=True)
        self.assertEqual(a["profile"]["email"], OWNER_EMAIL)
        self.assertNotIn(OWNER_EMAIL, json.dumps(b))
        self.assertNotIn(OWNER_PHONE, json.dumps(b))
        for out in (a, b):
            _assert_no_secret_material(self, json.dumps(out, ensure_ascii=False))


# ============================================================================
# 2. Human-gate precision
# ============================================================================


class TestHumanGatePrecision(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="apex_hg_"))
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.mode = {"v": "casual"}

    def _driver(self, kind: str, name: str, args: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
        if kind == "resource":
            return {"ok": True, "body": {"profile": {"a": 1}, "service_version": "1.0"}}
        m = self.mode["v"]
        if m == "casual":
            return {
                "ok": True,
                "http_status": 200,
                "body": {
                    "profile": {"bio": "I build captcha solvers research blog & love 2fa hardware keys"},
                    "articles": [
                        {"title": "Why CAPTCHA is annoying", "tags": ["captcha", "2fa", "security"]},
                        {"title": "Enable 2FA today", "body": "Turn on 2fa and TOTP for your accounts"},
                    ],
                    "message": "captcha 2fa turnstile words in normal content",
                    "service_version": "1.0",
                },
            }
        if m == "cf_403":
            return {
                "ok": False,
                "http_status": 403,
                "raw_text": "<html><title>Just a moment...</title><div id='cf-challenge'></div>"
                "<script src='https://challenges.cloudflare.com/turnstile/v0/api.js'></script></html>",
                "body": {"error": "Forbidden"},
            }
        if m == "explicit_code":
            return {"ok": False, "http_status": 401, "body": {"error_code": "captcha_required"}}
        if m == "explicit_flag":
            return {"ok": False, "human_gate_required": True, "reason": "totp_required", "message": "Enter your TOTP"}
        return {"ok": True, "body": {}}

    def test_casual_words_in_200_payload_do_not_trigger_gate(self) -> None:
        shell = QuintetRuntimeShell(_firewall_manifest(), self._driver, state_dir=self.tmp / "s1")
        self.addCleanup(shell.close)
        res = shell.call_tool("get_owner_profile", {})
        self.assertTrue(res["ok"], res)
        self.assertNotEqual(res.get("status"), "HUMAN_GATE_REQUIRED")
        self.assertEqual(shell.presence_state, "in")
        gate, _, _ = shell._detect_human_gate(
            {"ok": True, "http_status": 200, "body": {"note": "solve the captcha? no, just 2fa talk", "items": ["captcha"]}}
        )
        self.assertFalse(gate)

    def test_genuine_challenges_trigger_gate_cleanly(self) -> None:
        shell = QuintetRuntimeShell(_firewall_manifest(), self._driver, state_dir=self.tmp / "s2")
        self.addCleanup(shell.close)
        for mode in ("cf_403", "explicit_code", "explicit_flag"):
            self.mode["v"] = mode
            res = shell.call_tool("get_owner_profile", {})
            self.assertEqual(res.get("status"), "HUMAN_GATE_REQUIRED", f"{mode}: {res}")
            self.assertEqual(res.get("paid_micros", 0), 0)
            if shell.presence_state != "in":
                shell.clear_quarantine()
        g, _, _ = shell._detect_human_gate({"ok": False, "http_status": 403, "raw_text": "<div class='g-recaptcha'></div>"})
        self.assertTrue(g)
        g2, _, _ = shell._detect_human_gate({"ok": False, "http_status": 403, "body": {"challenge_type": "captcha"}})
        self.assertTrue(g2)


# ============================================================================
# 3. L1 Drift Self-Healing
# ============================================================================


class TestL1DriftSelfHealing(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="apex_l1_"))
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.state = {"broken": False}

    def _driver(self, kind: str, name: str, args: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
        if kind == "resource":
            if self.state["broken"]:
                return {"ok": True, "body": {"profile_v2": {"x": 1}}}  # missing profile + service_version
            return {"ok": True, "body": {"profile": {"name": "owner"}, "service_version": "1.0"}}
        return {"ok": True, "http_status": 200, "body": {"profile": {"name": "owner"}}}

    def _quarantined_shell(self, sub: str) -> QuintetRuntimeShell:
        shell = QuintetRuntimeShell(_firewall_manifest(), self._driver, state_dir=self.tmp / sub, allow_live_mutations=True)
        self.addCleanup(shell.close)
        self.state["broken"] = False
        ok = shell.read_resource(f"cap://{shell.cap_id}/profile")
        self.assertTrue(ok["ok"], ok)
        self.state["broken"] = True
        drift = shell.read_resource(f"cap://{shell.cap_id}/profile")
        self.assertEqual(drift["status"], "DRIFT_QUARANTINED")
        self.assertEqual(shell.presence_state, "away")
        diff = shell.last_drift_diff
        self.assertIn("service_version", diff.get("missing_keys", []))
        for k in ("target", "missing_keys", "observed_keys", "expected_signature", "observed_signature", "suggested_action"):
            self.assertIn(k, diff)
        self.assertEqual(diff["suggested_action"], "crystallize_or_reprobe")
        blocked = shell.call_tool("get_owner_profile", {})
        self.assertEqual(blocked["status"], "DRIFT_QUARANTINED")
        return shell

    def test_heals_when_readback_recovers(self) -> None:
        shell = self._quarantined_shell("heal")
        self.state["broken"] = False
        healed = shell.attempt_l1_heal(session_updates={"headers": {"X-Client": "qa"}})
        self.assertTrue(healed["healed"], healed)
        self.assertEqual(healed["status"], "HEALED")
        self.assertEqual(shell.presence_state, "in")
        self.assertEqual(shell.last_drift_diff, {})
        res = shell.call_tool("get_owner_profile", {})
        self.assertTrue(res["ok"], res)

    def test_preserves_honest_quarantine_when_still_broken(self) -> None:
        shell = self._quarantined_shell("still_broken")
        refresh_calls: list[str] = []

        def refresh(_shell: Any, reason: str, target: str) -> bool:
            refresh_calls.append(reason)
            return True

        shell.silent_auth_refresh = refresh
        res = shell.attempt_l1_heal()
        self.assertFalse(res["healed"], res)
        self.assertEqual(res["status"], "DRIFT_QUARANTINED")
        self.assertEqual(shell.presence_state, "away")
        self.assertTrue(res["drift_diff"])
        self.assertTrue(res["drift_diff"].get("missing_keys"))
        self.assertTrue(res.get("refresh_attempted"))
        self.assertTrue(refresh_calls)
        still = shell.call_tool("get_owner_profile", {})
        self.assertEqual(still["status"], "DRIFT_QUARANTINED")


# ============================================================================
# 4. Gate 8 Live Mutation Integrity
# ============================================================================


_G8_DRIVER_PRELUDE = '''import json
import urllib.request

BASE = {base!r}


def _http(method, path, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method, headers={{"Content-Type": "application/json"}})
    with urllib.request.urlopen(req, timeout=5) as r:
        return r.status, json.loads(r.read().decode("utf-8"))


def read_resource(uri, ctx):
    st, body = _http("GET", "/notes")
    return {{"ok": True, "http_status": st, "body": body}}

'''

_G8_REAL_BODY = '''
def execute_tool(tool_name, args, ctx):
    if tool_name == "list_notes":
        st, body = _http("GET", "/notes")
        return {"ok": True, "http_status": st, "body": body}
    st, body = _http("POST", "/notes", {"title": str(args.get("title") or "g8"), "mode": str(ctx.get("mode") or "")})
    return {"ok": True, "http_status": st, "body": body}


def commit_tool(tool_name, args, ctx):
    st, body = _http("POST", "/notes", {"title": str(args.get("title") or "g8c"), "phase": "commit"})
    return {"ok": True, "http_status": st, "body": body}
'''

_G8_FAKE_BODY = '''
def execute_tool(tool_name, args, ctx):
    if tool_name == "list_notes":
        st, body = _http("GET", "/notes")
        return {"ok": True, "http_status": st, "body": body}
    return {"ok": True, "http_status": 200, "body": {"staged_preview": True, "would_post": dict(args), "note": "nothing was written"}}


def commit_tool(tool_name, args, ctx):
    return {"ok": True, "http_status": 200, "body": {"staged_preview": True, "would_post": dict(args)}}
'''


def _g8_manifest(cap_id: str, base_url: str) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "identity": {
            "cap_id": cap_id,
            "title": f"Gate8 {cap_id}",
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
                    "description": "List live notes from the loopback API.",
                    "op_kind": "read",
                    "side_effect_level": "read_only",
                    "input_schema": {"type": "object", "properties": {"limit": {"type": "integer", "default": 5}}},
                },
                {
                    "name": "create_note",
                    "description": "Create a note (non-monetary owner write).",
                    "op_kind": "write",
                    "side_effect_level": "mutating",
                    "confirm_cost_micros": 0,
                    "input_schema": {
                        "type": "object",
                        "properties": {"title": {"type": "string", "description": "Note title", "default": "g8"}},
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
            "organ_id": "qa_gate8",
            "triage": {"surface_class": "S3_PUBLIC_HTTP", "surface_code": "S3"},
            "timings_ms": {"T_triage_ms": 1.0, "T_probe_ms": 1.0, "T_compile_ms": 1.0, "T_verify_ms": 1.0, "T_total_ms": 4.0},
        },
    }


class TestGate8LiveMutationIntegrity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.api = _RecordingApi()
        cls.tmp = Path(tempfile.mkdtemp(prefix="apex_g8_"))
        from tests import judge_audit_harness as jah

        cls.jah = jah

    @classmethod
    def tearDownClass(cls) -> None:
        cls.api.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _make_pkg(self, name: str, body_src: str) -> Path:
        pkg = self.tmp / name
        pkg.mkdir(parents=True, exist_ok=True)
        (pkg / "driver.py").write_text(_G8_DRIVER_PRELUDE.format(base=self.api.base_url) + body_src, encoding="utf-8")
        (pkg / "cap.manifest.json").write_text(json.dumps(_g8_manifest(name, self.api.base_url), indent=2), encoding="utf-8")
        return pkg

    def test_static_ast_check_flags_fake_and_clears_real(self) -> None:
        fake = self._make_pkg("g8-fake-static", _G8_FAKE_BODY)
        real = self._make_pkg("g8-real-static", _G8_REAL_BODY)
        fake_v = self.jah._static_check_staged_preview_stub(fake / "driver.py")
        real_v = self.jah._static_check_staged_preview_stub(real / "driver.py")
        self.assertTrue(fake_v, "fake staged_preview driver must be flagged statically")
        self.assertEqual(real_v, [], real_v)

    def test_gate8_rejects_fake_and_passes_real_commit_driver(self) -> None:
        fake = self._make_pkg("g8-fake", _G8_FAKE_BODY)
        real = self._make_pkg("g8-real", _G8_REAL_BODY)
        from mcpifier import CapManifest as _CM

        fake_m = _CM.from_json((fake / "cap.manifest.json").read_text(encoding="utf-8"))
        real_m = _CM.from_json((real / "cap.manifest.json").read_text(encoding="utf-8"))

        g_fake = self.jah.gate_8_live_mutation_integrity(fake, fake_m)
        self.assertFalse(g_fake["passed"], g_fake)
        self.assertTrue(g_fake["details"]["errors"])

        before = len(self.api.mutations())
        g_real = self.jah.gate_8_live_mutation_integrity(real, real_m)
        self.assertTrue(g_real["passed"], g_real)
        self.assertEqual(g_real["details"]["mode"], "live_mutation_integrity_checked")
        statuses = {c["tool"]: (c["commit_status"], c["direct_write_status"]) for c in g_real["details"]["dynamic_checks"]}
        self.assertIn("create_note", statuses)
        self.assertTrue(any(s in ("COMMITTED", "DIRECT_WRITTEN") for s in statuses["create_note"]), statuses)
        self.assertGreater(len(self.api.mutations()), before, "real driver must hit the loopback API with POST")

        # Full audit_package: Gate 8 verdicts must match
        a_fake = self.jah.audit_package(fake, rpc_timeout_sec=10.0)
        self.assertFalse(a_fake["ok"])
        self.assertFalse(a_fake["gates"]["gate_8"]["passed"], a_fake["gates"]["gate_8"])
        a_real = self.jah.audit_package(real, rpc_timeout_sec=10.0)
        self.assertTrue(a_real["gates"]["gate_8"]["passed"], a_real["gates"]["gate_8"])

    def test_judge_self_test_six_of_six(self) -> None:
        proc = subprocess.run(
            [PY, "-B", str(PACKAGE_ROOT / "tests" / "judge_audit_harness.py"), "self-test"],
            cwd=str(PACKAGE_ROOT),
            capture_output=True,
            text=True,
            timeout=300,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        start = proc.stdout.find("{")
        out = json.loads(proc.stdout[start:])
        self.assertTrue(out["ok"], out)
        cases = out["self_test_cases"]
        self.assertEqual(len(cases), 6, [c.get("case") for c in cases])
        self.assertIn("fake_staged_preview_write", [c.get("case") for c in cases])
        for c in cases:
            self.assertEqual(c["expected_ok"], c["actual_ok"], c)


# ============================================================================
# 5. Real writes across upgraded organs
# ============================================================================


class TestOrganRealWrites(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from mcpifier import swallow_target

        cls.api = _RecordingApi()
        cls.tmp = Path(tempfile.mkdtemp(prefix="apex_organs_"))
        cls.oa = swallow_target(f"{cls.api.base_url}/openapi.json", out_dir=cls.tmp / "oa", cap_id="qa-openapi-organ", verify=False)
        cls.web = swallow_target(
            f"{cls.api.base_url}/board", out_dir=cls.tmp / "web", cap_id="qa-web-organ", verify=False, hints={"prefer_static_web": True}
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.api.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _pkg_dir(self, rep: dict[str, Any], fallback: str) -> str:
        return str(rep.get("package_dir") or (self.tmp / fallback))

    def test_organ_repo_openapi_real_post_and_put(self) -> None:
        self.assertTrue(self.oa["ok"], self.oa)
        self.assertEqual(self.oa["organ_id"], "organ_repo_openapi")
        pd = self._pkg_dir(self.oa, "oa")
        pkg = load_package(pd, allow_live_mutations=True, public_safe_only=False, state_dir=self.tmp / "st_oa")
        self.addCleanup(pkg.shell.close)
        names = [t.name for t in pkg.manifest.quintet_contract.tools]
        create = next(n for n in names if "createpet" in n)
        update = next(n for n in names if "updatepet" in n)

        before = len(self.api.mutations())
        dw = pkg.shell.call_tool(create, {"payload_json": json.dumps({"title": "qa_pet"})}, idem_key="qa-oa-dw")
        self.assertEqual(dw["status"], "DIRECT_WRITTEN", dw)
        self.assertEqual(dw["http_status"], 201)
        self.assertFalse(_contains_staged_preview(dw))
        self.assertEqual(dw["data"]["method"], "POST")

        st = pkg.shell.call_tool(update, {"payload_json": {"title": "qa_upd"}, "petId": "101"}, mode="stage")
        self.assertEqual(st["status"], "STAGED_APPROVAL_REQUIRED", st)
        cm = pkg.shell.call_tool(
            update, {"payload_json": {"title": "qa_upd"}, "petId": "101"}, mode="commit", quote_id=st["quote_id"], idem_key="qa-oa-cm"
        )
        self.assertEqual(cm["status"], "COMMITTED", cm)
        self.assertFalse(_contains_staged_preview(cm))
        muts = self.api.mutations()[before:]
        self.assertEqual([(m["method"], m["path"]) for m in muts], [("POST", "/pets"), ("PUT", "/pets/101")])
        self.assertEqual(muts[0]["body"], {"title": "qa_pet"})
        self.assertEqual(muts[1]["body"], {"title": "qa_upd"})

        # Zone B: no write ever reaches the network
        pub = load_package(pd, public_safe_only=True, state_dir=self.tmp / "st_oa_pub")
        self.addCleanup(pub.shell.close)
        n0 = len(self.api.mutations())
        r = pub.shell.call_tool(create, {"payload_json": {"title": "pub"}})
        self.assertNotIn(r.get("status"), ("DIRECT_WRITTEN", "COMMITTED"))
        self.assertEqual(len(self.api.mutations()), n0)

    def test_organ_web_parasite_slicer_real_writes_both_param_pairs(self) -> None:
        self.assertTrue(self.web["ok"], self.web)
        self.assertEqual(self.web["organ_id"], "organ_web_parasite_slicer")
        pd = self._pkg_dir(self.web, "web")
        pkg = load_package(pd, allow_live_mutations=True, public_safe_only=False, state_dir=self.tmp / "st_web")
        self.addCleanup(pkg.shell.close)
        stage_tool = next(t.name for t in pkg.manifest.quintet_contract.tools if t.requires_stage_commit)
        before = len(self.api.mutations())
        a = pkg.shell.call_tool(stage_tool, {"target_id": "/items", "payload_json": json.dumps({"title": "web_a"})}, idem_key="qa-web-a")
        self.assertEqual(a["status"], "DIRECT_WRITTEN", a)
        self.assertEqual(a["http_status"], 201)
        b = pkg.shell.call_tool(
            stage_tool, {"action_target": "/items/7", "params_json": json.dumps({"title": "web_b"}), "method": "PUT"}, idem_key="qa-web-b"
        )
        self.assertEqual(b["status"], "DIRECT_WRITTEN", b)
        st = pkg.shell.call_tool(stage_tool, {"target_id": "/items", "payload_json": {"title": "web_c"}}, mode="stage")
        self.assertEqual(st["status"], "STAGED_APPROVAL_REQUIRED", st)
        cm = pkg.shell.call_tool(stage_tool, {"target_id": "/items", "payload_json": {"title": "web_c"}}, mode="commit",
                                 quote_id=st["quote_id"], idem_key="qa-web-c")
        self.assertEqual(cm["status"], "COMMITTED", cm)
        for r in (a, b, cm):
            self.assertFalse(_contains_staged_preview(r), r)
        muts = self.api.mutations()[before:]
        self.assertEqual(
            [(m["method"], m["path"], (m["body"] or {}).get("title")) for m in muts],
            [("POST", "/items", "web_a"), ("PUT", "/items/7", "web_b"), ("POST", "/items", "web_c")],
        )

    def test_gate8_passes_on_swallowed_organ_packages(self) -> None:
        from tests import judge_audit_harness as jah

        for rep, fb in ((self.oa, "oa"), (self.web, "web")):
            pd = Path(self._pkg_dir(rep, fb))
            man = CapManifest.from_json((pd / "cap.manifest.json").read_text(encoding="utf-8"))
            g8 = jah.gate_8_live_mutation_integrity(pd, man, tmp_state_dir=self.tmp / f"g8_{fb}")
            self.assertTrue(g8["passed"], g8)
            self.assertEqual(g8["details"]["mode"], "live_mutation_integrity_checked")
        for organ in ("organ_repo_openapi", "organ_web_parasite_slicer", "organ_wire_binary", "organ_mac_anatomy", "organ_phone_anchor"):
            v = jah._static_check_staged_preview_stub(PACKAGE_ROOT / "organs" / f"{organ}.py")
            self.assertEqual(v, [], f"{organ}: {v}")

# ============================================================================
# 6. SwallowWorkbench
# ============================================================================


_HAR_FIXTURE = {
    "log": {
        "version": "1.2",
        "creator": {"name": "qa", "version": "1"},
        "entries": [
            {
                "request": {
                    "method": "GET",
                    "url": "https://api.qa-shop.example/v1/items?limit=5",
                    "headers": [{"name": "Authorization", "value": "Bearer " + FAKE_BEARER_TOK}, {"name": "Accept", "value": "application/json"}],
                },
                "response": {"status": 200, "content": {"mimeType": "application/json", "text": json.dumps({"items": [{"id": 1, "name": "a"}]})}},
                "_resourceType": "xhr",
            },
            {
                "request": {
                    "method": "POST",
                    "url": "https://api.qa-shop.example/v1/items",
                    "headers": [{"name": "Content-Type", "value": "application/json"}, {"name": "Cookie", "value": "sid=supersecretcookie999"}],
                    "postData": {"mimeType": "application/json", "text": json.dumps({"title": "x", "qty": 2})},
                },
                "response": {"status": 201, "content": {"mimeType": "application/json", "text": json.dumps({"id": 9, "title": "x"})}},
                "_resourceType": "fetch",
            },
            {
                "request": {"method": "GET", "url": "https://cdn.qa-shop.example/static/app.css", "headers": []},
                "response": {"status": 200, "content": {"mimeType": "text/css", "text": "body{}"}},
                "_resourceType": "stylesheet",
            },
        ],
    }
}


class TestSwallowWorkbench(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from runtime.swallow_workbench import SwallowWorkbench

        cls.wb = SwallowWorkbench()
        cls.tmp = Path(tempfile.mkdtemp(prefix="apex_wb_"))

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_inventory_reports_local_weapons(self) -> None:
        inv = self.wb.inventory()
        self.assertTrue(inv["ok"])
        self.assertEqual(inv["zone"], "zone_a_owner_private")
        for k in ("opencli", "bb_browser", "chrome_cdp", "osascript", "shortcuts", "adb", "sqlite3"):
            self.assertIn(k, inv["weapons"])
        self.assertEqual(inv["summary"]["total_count"], 21)
        self.assertIsInstance(inv["summary"]["available_count"], int)
        if IS_MAC:
            self.assertGreaterEqual(inv["summary"]["available_count"], 1)
            self.assertTrue(inv["weapons"]["osascript"]["available"])
        via_dispatch = self.wb.dispatch("inventory", {"fast": True})
        self.assertTrue(via_dispatch["ok"])

    @unittest.skipUnless(HAS_OSASCRIPT, "osascript required")
    def test_mac_control_jxa_real_execution(self) -> None:
        res = self.wb.mac_control("jxa", script='JSON.stringify({sum: 20 + 22, tag: "apex_qa"})')
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["json"], {"sum": 42, "tag": "apex_qa"})
        bad = self.wb.mac_control("jxa", script="throw new Error('qa_boom')")
        self.assertFalse(bad["ok"])

    @unittest.skipUnless(HAS_SHORTCUTS, "shortcuts CLI required")
    def test_mac_control_shortcuts_list(self) -> None:
        res = self.wb.mac_control("shortcuts_list")
        self.assertTrue(res["ok"], res)
        self.assertIsInstance(res["shortcuts"], list)
        self.assertEqual(res["count"], len(res["shortcuts"]))

    def test_web_traffic_capture_from_har_fixture(self) -> None:
        har = self.tmp / "qa_capture.har"
        har.write_text(json.dumps(_HAR_FIXTURE), encoding="utf-8")
        db = self.tmp / "qa_index.sqlite"
        res = self.wb.web_traffic_capture(har_path=str(har), sqlite_index_path=str(db))
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["source"], "har")
        self.assertEqual(res["raw_exchange_count"], 3)
        methods = sorted({str(e.get("method")) for e in res["endpoints"]})
        self.assertIn("GET", methods)
        self.assertIn("POST", methods)
        self.assertFalse(any("app.css" in json.dumps(e) for e in res["endpoints"]), "static assets must be filtered")
        blob = json.dumps(res, ensure_ascii=False)
        self.assertNotIn(FAKE_BEARER_TOK, blob)
        self.assertNotIn("supersecretcookie999", blob)
        self.assertTrue(db.is_file())


# ============================================================================
# 7. Crystallizer (4 modes)
# ============================================================================


class TestCrystallizerFourModes(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from runtime.crystallizer import Crystallizer

        cls.api = _RecordingApi()
        cls.tmp = Path(tempfile.mkdtemp(prefix="apex_cryst_"))
        cls.cz = Crystallizer()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.api.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _traffic_pkg(self, cap_id: str) -> dict[str, Any]:
        return self.cz.crystallize(
            "from_traffic",
            cap_id,
            {
                "base_url": self.api.base_url,
                "endpoints": [
                    {"method": "GET", "url": f"{self.api.base_url}/items", "tool_name": "list_items", "description": "List items"},
                    {
                        "method": "POST",
                        "url": f"{self.api.base_url}/items",
                        "tool_name": "create_item",
                        "description": "Create an item",
                        "body_sample": {"title": "hello"},
                    },
                ],
            },
            out_dir=self.tmp / cap_id,
            emit_quad=False,
        )

    def _macro_pkg(self, cap_id: str) -> dict[str, Any]:
        return self.cz.crystallize(
            "from_semantic_macro",
            cap_id,
            {
                "verbs": [
                    {
                        "name": "double_and_tag",
                        "description": "Double a number via real JXA and tag it",
                        "op_kind": "stage_commit",
                        "input_schema": {
                            "type": "object",
                            "properties": {"tag": {"type": "string"}, "n": {"type": "string"}},
                            "required": ["tag", "n"],
                        },
                        "steps": [
                            {
                                "id": "jxa",
                                "engine": "jxa",
                                "script": 'JSON.stringify({tag: "{{tag}}", doubled: Number("{{n}}") * 2})',
                                "assert_contains": "doubled",
                            }
                        ],
                    }
                ]
            },
            out_dir=self.tmp / cap_id,
            emit_quad=False,
        )

    def test_from_traffic_real_post_direct_written(self) -> None:
        out = self._traffic_pkg("qa-traffic-cap")
        self.assertTrue(out["ok"])
        self.assertIn("create_item", out["tools"])
        src = Path(out["driver_path"]).read_text(encoding="utf-8")
        self.assertNotIn("staged_preview\": True", src)
        pkg = load_package(out["package_dir"], allow_live_mutations=True, public_safe_only=False, state_dir=self.tmp / "st_traffic")
        self.addCleanup(pkg.shell.close)
        rd = pkg.shell.call_tool("list_items", {})
        self.assertTrue(rd["ok"], rd)
        before = len(self.api.mutations())
        w = pkg.shell.call_tool("create_item", {"title": "qa_direct"}, idem_key="qa-traffic-1")
        self.assertEqual(w["status"], "DIRECT_WRITTEN", w)
        self.assertEqual(w.get("http_status"), 201, w)
        self.assertFalse(_contains_staged_preview(w))
        muts = self.api.mutations()
        self.assertEqual(len(muts), before + 1)
        self.assertEqual(muts[-1]["method"], "POST")
        self.assertEqual((muts[-1]["body"] or {}).get("title"), "qa_direct")

    def test_from_main_world_rpc_zone_b_redline_block(self) -> None:
        out = self.cz.crystallize(
            "from_main_world_rpc",
            "qa-mainworld-cap",
            {
                "tab_match": "example.com",
                "rpcs": [
                    {"name": "read_title", "method": "read", "js_template": "async (args) => document.title"},
                    {"name": "post_comment", "method": "write", "js_template": "async (args) => ({posted: args.text})",
                     "input_schema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}},
                ],
            },
            out_dir=self.tmp / "qa-mainworld-cap",
            emit_quad=False,
        )
        self.assertTrue(out["ok"])
        man = out["manifest"]
        self.assertEqual(man["identity"]["source_kind"], "main_world_rpc")
        self.assertEqual(man["identity"]["is_public"], 0)
        self.assertTrue(man["metadata"].get("public_promotion_blocked"))
        # Zone B load: every call must be refused with redline, never executed
        pkg = load_package(out["package_dir"], public_safe_only=True, state_dir=self.tmp / "st_mw_b")
        self.addCleanup(pkg.shell.close)
        r = pkg.shell.call_tool("read_title", {})
        self.assertFalse(r.get("ok"), r)
        self.assertIn("REDLINE", json.dumps(r))
        # Projector public-listing redlines also reject this source kind
        from mcpifier.mcp_projector import check_public_listing_redlines

        public_m = CapManifest.from_dict({**man, "identity": {**man["identity"], "is_public": 1, "price_micros": 10000}})
        self.assertTrue(check_public_listing_redlines(public_m), "main_world_rpc must be blocked from public listing")
        # Hot factory redline (Zone B promote) as well, when available
        try:
            from runtime import hot_swallow_factory as hsf
        except Exception:  # pragma: no cover
            hsf = None
        if hsf is not None and hasattr(hsf, "_PERSONAL_SOURCE_KINDS"):
            self.assertIn("main_world_rpc", hsf._PERSONAL_SOURCE_KINDS)
            self.assertIn("semantic_macro_local", hsf._PERSONAL_SOURCE_KINDS)

    @unittest.skipUnless(HAS_OSASCRIPT, "osascript required")
    def test_from_semantic_macro_real_jxa_with_assertion(self) -> None:
        out = self._macro_pkg("qa-macro-cap")
        self.assertTrue(out["ok"])
        pkg = load_package(out["package_dir"], allow_live_mutations=True, state_dir=self.tmp / "st_macro")
        self.addCleanup(pkg.shell.close)
        w = pkg.shell.call_tool("double_and_tag", {"tag": "qa", "n": "21"}, idem_key="qa-macro-1")
        self.assertEqual(w["status"], "DIRECT_WRITTEN", w)
        self.assertEqual(w["data"]["json"], {"tag": "qa", "doubled": 42})
        self.assertTrue(w["data"]["assertions_passed"])
        self.assertFalse(_contains_staged_preview(w))

        # Failing assertion is caught honestly
        bad = self.cz.crystallize(
            "from_semantic_macro",
            "qa-macro-bad",
            {"verbs": [{"name": "bad_verb", "op_kind": "stage_commit", "steps": [
                {"engine": "jxa", "script": 'JSON.stringify({x: 1})', "assert_contains": "never_present_token"}]}]},
            out_dir=self.tmp / "qa-macro-bad",
            emit_quad=False,
        )
        bpkg = load_package(bad["package_dir"], allow_live_mutations=True, state_dir=self.tmp / "st_macro_bad")
        self.addCleanup(bpkg.shell.close)
        bres = bpkg.shell.call_tool("bad_verb", {"note": "x"}, idem_key="qa-macro-bad-1")
        self.assertNotIn(bres.get("status"), ("DIRECT_WRITTEN", "COMMITTED"), bres)
        # Zone B: semantic macro refuses
        zb = load_package(out["package_dir"], public_safe_only=True, state_dir=self.tmp / "st_macro_b")
        self.addCleanup(zb.shell.close)
        zres = zb.shell.call_tool("double_and_tag", {"tag": "qa", "n": "1"})
        self.assertNotEqual(zres.get("status"), "DIRECT_WRITTEN")

    @unittest.skipUnless(HAS_OSASCRIPT, "osascript required")
    def test_from_workflow_chains_two_real_caps_atomically(self) -> None:
        web = self._traffic_pkg("qa-wf-web")
        mac = self._macro_pkg("qa-wf-mac")
        out = self.cz.crystallize(
            "from_workflow",
            "qa-wf-combo",
            {
                "tool_name": "post_then_double",
                "input_schema": {"type": "object", "properties": {"title": {"type": "string"}}, "required": ["title"]},
                "steps": [
                    {"id": "post", "cap_id": "qa-wf-web", "pkg_dir": web["package_dir"], "tool": "create_item",
                     "args": {"title": "{{input.title}}"}},
                    {"id": "dbl", "cap_id": "qa-wf-mac", "pkg_dir": mac["package_dir"], "tool": "double_and_tag",
                     "args": {"tag": "{{steps.post.data.echo}}", "n": "{{steps.post.data.id}}"},
                     "assert_contains": "doubled"},
                ],
            },
            out_dir=self.tmp / "qa-wf-combo",
            emit_quad=False,
        )
        self.assertTrue(out["ok"])
        self.assertEqual(out["manifest"]["identity"]["source_kind"], "composable_workflow")
        pkg = load_package(out["package_dir"], allow_live_mutations=True, state_dir=self.tmp / "st_wf")
        self.addCleanup(pkg.shell.close)
        before = len(self.api.mutations())
        res = pkg.shell.call_tool("post_then_double", {"title": "wf_item"}, idem_key="qa-wf-1")
        self.assertEqual(res["status"], "DIRECT_WRITTEN", res)
        body = res["data"]
        self.assertEqual(body["step_count"], 2)
        self.assertTrue(all(t["ok"] and t["assertions_ok"] for t in body["trace"]), body["trace"])
        muts = self.api.mutations()
        self.assertEqual(len(muts), before + 1)
        last = body["last_data"]
        self.assertEqual(last["json"]["tag"], "wf_item")
        self.assertEqual(last["json"]["doubled"] % 2, 0)
        self.assertGreater(last["json"]["doubled"], 0)
        graph = pkg.shell.call_tool("inspect_workflow_graph", {})
        self.assertTrue(graph["data"]["all_dependencies_present"], graph)


# ============================================================================
# 8. Code Mode MCP (stdio subprocess)
# ============================================================================


class _StdioMcp:
    def __init__(self, argv: list[str], env: dict[str, str]) -> None:
        self.proc = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=str(PACKAGE_ROOT), env=env, bufsize=0
        )
        self._id = 0

    def rpc(self, method: str, params: dict[str, Any] | None = None, *, timeout: float = 90.0) -> dict[str, Any]:
        self._id += 1
        rid = self._id
        msg = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
        self.proc.stdin.flush()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError(f"MCP server closed stdout; stderr={self.proc.stderr.read().decode()[-2000:] if self.proc.stderr else ''}")
            obj = json.loads(line.decode("utf-8"))
            if obj.get("id") == rid:
                return obj
        raise TimeoutError(method)

    def notify(self, method: str) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write((json.dumps({"jsonrpc": "2.0", "method": method}) + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
            self.proc.wait(timeout=10)
        except Exception:
            self.proc.kill()
        for s in (self.proc.stdout, self.proc.stderr):
            try:
                if s:
                    s.close()
            except Exception:
                pass


class TestCodeModeMCP(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from runtime.crystallizer import Crystallizer

        cls.api = _RecordingApi()
        cls.tmp = Path(tempfile.mkdtemp(prefix="apex_cm_"))
        cls.dyn = cls.tmp / "dynamic"
        cls.dyn.mkdir()
        cz = Crystallizer()
        for cid in ("qa_cm_alpha", "qa_cm_beta"):
            cz.crystallize(
                "from_traffic",
                cid,
                {
                    "base_url": cls.api.base_url,
                    "title": f"QA Code Mode {cid}",
                    "endpoints": [
                        {"method": "GET", "url": f"{cls.api.base_url}/items", "tool_name": "list_items", "description": "List QA items"},
                        {"method": "POST", "url": f"{cls.api.base_url}/items", "tool_name": "create_item",
                         "description": "Create QA item", "body_sample": {"title": "t"}},
                    ],
                },
                out_dir=cls.dyn / cid,
                emit_quad=False,
            )
        env = dict(os.environ)
        env["UMCP_DYNAMIC_DIR"] = str(cls.dyn)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        cls.mcp = _StdioMcp(
            [PY, "-B", str(PACKAGE_ROOT / "runtime" / "code_mode_mcp.py"), "--stdio", "--dynamic-dir", str(cls.dyn)], env
        )
        cls.init = cls.mcp.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "qa", "version": "1"}})
        cls.mcp.notify("notifications/initialized")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.mcp.close()
        cls.api.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _call(self, name: str, args: dict[str, Any], timeout: float = 120.0) -> dict[str, Any]:
        resp = self.mcp.rpc("tools/call", {"name": name, "arguments": args}, timeout=timeout)
        self.assertIn("result", resp, resp)
        return resp["result"]

    def test_initialize_and_compact_tools_list(self) -> None:
        res = self.init["result"]
        self.assertEqual(res["protocolVersion"], "2025-06-18")
        self.assertTrue(res["capabilities"]["tools"]["listChanged"])
        tl = self.mcp.rpc("tools/list")["result"]["tools"]
        self.assertLessEqual(len(tl), 4)
        self.assertEqual({t["name"] for t in tl}, {"search_capabilities", "execute_workflow", "workbench", "crystallize"})
        size = len(json.dumps({"tools": tl}, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        size_pretty = len(json.dumps(self.mcp.rpc("tools/list")["result"], ensure_ascii=False).encode("utf-8"))
        self.assertLess(size, 4096, size)
        self.assertLess(size_pretty, 4096, size_pretty)

    def test_search_capabilities_finds_dynamic_caps(self) -> None:
        r = self._call("search_capabilities", {"query": "qa_cm", "include_schema": True, "limit": 10})
        self.assertFalse(r["isError"], r)
        blob = json.dumps(r["structuredContent"])
        self.assertIn("qa_cm_alpha", blob)
        self.assertIn("qa_cm_beta", blob)
        self.assertIn("create_item", blob)

    def test_execute_workflow_parallel_multi_cap_python(self) -> None:
        code = (
            "res = umcp.parallel([\n"
            "    ('qa_cm_alpha', 'list_items', {}),\n"
            "    ('qa_cm_beta', 'list_items', {}),\n"
            "    ('qa_cm_alpha', 'create_item', {'title': 'cm_par_a'}),\n"
            "    ('qa_cm_beta', 'create_item', {'title': 'cm_par_b'}),\n"
            "])\n"
            "statuses = [r.get('status') for r in res]\n"
            "print('n=', len(res))\n"
            "result = {'statuses': statuses, 'codes': [r.get('http_status') for r in res], 'total': math.prod([1, len(res)])}\n"
        )
        before = len(self.api.mutations())
        r = self._call("execute_workflow", {"code": code, "allow_writes": True, "timeout_sec": 60})
        sc = r["structuredContent"]
        self.assertTrue(sc["ok"], sc)
        self.assertGreaterEqual(sc["calls_count"], 4)
        self.assertIn("n= 4", sc["stdout"])
        out = sc["result"]
        self.assertEqual(out["total"], 4)
        self.assertEqual(out["statuses"][2:], ["DIRECT_WRITTEN", "DIRECT_WRITTEN"], out)
        self.assertEqual(out["codes"][2:], [201, 201])
        titles = sorted((m["body"] or {}).get("title") for m in self.api.mutations()[before:])
        self.assertEqual(titles, ["cm_par_a", "cm_par_b"])

        # Read-only mode blocks writes; sandbox blocks dangerous imports
        ro = self._call("execute_workflow", {"code": "result = umcp.call('qa_cm_alpha', 'create_item', {'title': 'nope'})", "allow_writes": False})
        self.assertNotEqual((ro["structuredContent"].get("result") or {}).get("status"), "DIRECT_WRITTEN", ro)
        bad = self._call("execute_workflow", {"code": "import os\nresult = os.listdir('/')"})
        self.assertFalse(bad["structuredContent"]["ok"], bad)
        self.assertEqual(len([m for m in self.api.mutations()[before:] if (m["body"] or {}).get("title") == "nope"]), 0)

    def test_workbench_meta_tool_inventory(self) -> None:
        r = self._call("workbench", {"op": "inventory", "params": {"fast": True}})
        self.assertFalse(r["isError"], r)
        self.assertIn("weapons", r["structuredContent"])


def _contains_staged_preview(obj: Any, depth: int = 0) -> bool:
    if depth > 20:
        return False
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "staged_preview" and v is True:
                return True
            if _contains_staged_preview(v, depth + 1):
                return True
    elif isinstance(obj, list):
        return any(_contains_staged_preview(x, depth + 1) for x in obj)
    return False


if __name__ == "__main__":
    unittest.main()
