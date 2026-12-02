"""Offline unit tests for anyphone:// & cloudphone:// organ, control.sock fallback, and hand sharding."""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mcpifier import load_package
from mcpifier.triage_swallower import OrganRegistry, classify_target, swallow_target
from organs import _common as common_mod
from organs import organ_phone_anchor as phone_organ
from runtime.hot_swallow_factory import HotSwallowFactory


class TestAnyPhoneOrganAndSharding(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_anyphone_triage_probe_compile_and_zero_secret_runtime(self) -> None:
        t_auto = classify_target("anyphone://auto")
        self.assertEqual(t_auto.surface_class, "S9_ANDROID_IOS")
        reg = OrganRegistry()
        reg.discover_organs()
        organ = reg.select_organ(t_auto)
        self.assertIsNotNone(organ)
        assert organ is not None
        self.assertEqual(organ.organ_id, "organ_phone_anchor")

        # Compile synthetic cloudphone target into tempdir and exercise read + stage + read_resource
        out_dir = self.tmp_dir / "pkg_anyphone"
        sw_res = swallow_target(
            "cloudphone://mobilebox.dev",
            out_dir=out_dir,
            cap_id="test_anyphone_cloud_v1",
            registry=reg,
        )
        pkg_dir = Path(sw_res["package_dir"])
        pkg = load_package(pkg_dir, allow_live_mutations=True, public_safe_only=False, state_dir=self.tmp_dir / "state")
        try:
            r_list = pkg.shell.call_tool("list_mobilebox_dev_providers", {"limit": 5})
            self.assertTrue(r_list["ok"])
            r_res = pkg.shell.read_resource("causal://test_anyphone_cloud_v1/anyphone_fleet_state")
            self.assertTrue(r_res["ok"])
            r_stage = pkg.shell.call_tool(
                "stage_mobilebox_dev_cloud_action",
                {"domain": "mobilebox.dev", "method": "GET", "path": "/v1/account"},
                mode="stage",
            )
            self.assertTrue(r_stage["ok"])
        finally:
            pkg.shell.close()

        # Verify public_safe_only never runs live cloud mutations
        pub_pkg = load_package(pkg_dir, allow_live_mutations=True, public_safe_only=True, state_dir=self.tmp_dir / "state_pub")
        try:
            drv_block = pub_pkg.dispatcher.execute_tool(
                "stage_mobilebox_dev_cloud_action",
                {"domain": "mobilebox.dev", "method": "POST", "path": "/v1/phones"},
                {"mode": "direct_write", "public_safe_only": True},
            )
            self.assertFalse(drv_block["ok"])
            self.assertEqual(drv_block["http_status"], 403)
        finally:
            pub_pkg.shell.close()

    def test_console_sock_portable_fallback(self) -> None:
        fake_root = self.tmp_dir / "bazaar_root"
        sock_dir = fake_root / "personal-phone-console"
        sock_dir.mkdir(parents=True)
        fake_sock = sock_dir / "control.sock"
        fake_sock.write_text("", encoding="utf-8")

        fake_home = self.tmp_dir / "empty_home"
        fake_home.mkdir()
        with mock.patch.dict(os.environ, {"SWALLOW_PHONE_CONSOLE_SOCK": ""}, clear=False), \
             mock.patch.object(common_mod.Path, "home", return_value=fake_home), \
             mock.patch.object(common_mod, "CAUSAL_BAZAAR_ROOT", fake_root):
            resolved = common_mod._resolve_personal_phone_console_sock()
        self.assertEqual(resolved, fake_sock)

    def test_factory_target_hand_id_sharding_and_validation(self) -> None:
        dyn_dir = self.tmp_dir / "dyn"
        dyn_dir.mkdir(parents=True)
        factory = HotSwallowFactory(dynamic_dir=dyn_dir, client=None)

        minimal_driver = '''"""Minimal custom driver for sharding test."""
from typing import Any
from organs._common import BaseOrganDriver, scrub_value

class OrganDriver(BaseOrganDriver):
    def execute_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        return {"ok": True, "http_status": 200, "body": scrub_value({"tool": tool_name, "items": [{"id": "n1"}]})}
    def commit_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        return self.execute_tool(tool_name, args, context)
    def read_resource(self, uri: str, context: dict[str, Any]) -> dict[str, Any]:
        return {"ok": True, "http_status": 200, "body": scrub_value({"uri": uri, "records": [{"id": "n1"}]})}
'''
        manifest = {
            "schema_version": "causal-cap/1.0",
            "identity": {
                "cap_id": "dyn_shard_test_v1",
                "title": "Shard Test Adapter",
                "gate": "03 设备",
                "source_kind": "web_api",
                "target_ref": "https://mobilebox.dev",
            },
            "quintet_contract": {
                "tools": [
                    {"name": "probe_shard", "description": "Probe shard", "op_kind": "read", "side_effect_level": "read_only", "input_schema": {"type": "object", "properties": {}}},
                ],
                "resources": [{"uri": "causal://dyn_shard_test_v1/status", "name": "Status", "desc": "Status"}],
                "auth_recovery": {"expired_http_codes": [401], "silent_refresh": {"strategy": "none"}, "human_gate": "owner"},
                "reconciliation": {"unknown_readback_uri": "causal://dyn_shard_test_v1/status", "idempotent_match_fields": ["idem_key"]},
                "guardrails": {"allow_live_mutations": False, "direct_non_monetary_writes": False, "dry_run_only": False},
            },
            "driver": {"preferred_tier": "D2_HEADLESS_HTTP", "kind": "module", "callable_name": "OrganDriver"},
        }

        bad = factory.submit_custom_driver(
            cap_id="dyn_shard_test_v1",
            manifest=manifest,
            driver_py=minimal_driver,
            target_hand_id="invalid_hand!",
        )
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["status"], "AUDIT_REJECTED")

        ok = factory.submit_custom_driver(
            cap_id="dyn_shard_test_v1",
            manifest=manifest,
            driver_py=minimal_driver,
            target_hand_id="hand_anyphone_shard_01",
            verify_call={"tool": "probe_shard", "args": {}},
        )
        self.assertTrue(ok["ok"], ok)
        self.assertEqual(ok.get("hand_id"), "hand_anyphone_shard_01")
        reg_data = json.loads((dyn_dir / "registry.json").read_text(encoding="utf-8"))
        self.assertEqual(reg_data["cards"]["dyn_shard_test_v1"]["hand_id"], "hand_anyphone_shard_01")

    def test_vault_inventory_reads_synthetic_sqlite_without_secrets(self) -> None:
        fake_home = self.tmp_dir / "home_vault"
        store_dir = fake_home / ".causal-store-v2"
        store_dir.mkdir(parents=True)
        db = store_dir / "register_anything_vault.db"
        conn = sqlite3.connect(str(db))
        conn.execute("CREATE TABLE accounts(domain TEXT, origin TEXT, status TEXT, api_key TEXT, mcp_url TEXT)")
        fake_secret = "tok" + "_should_never_leak_999"
        conn.execute("INSERT INTO accounts VALUES(?,?,?,?,?)", ("mobilebox.dev", "dedicated_signup", "active", fake_secret, "https://mobilebox.dev/mcp"))
        conn.commit()
        conn.close()
        with mock.patch.object(phone_organ.Path, "home", return_value=fake_home):
            inv = phone_organ._anyphone_vault_inventory()
        self.assertEqual(inv["bound_count"], 1)
        self.assertNotIn(fake_secret, json.dumps(inv))


if __name__ == "__main__":
    unittest.main()
