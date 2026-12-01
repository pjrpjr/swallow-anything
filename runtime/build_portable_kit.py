"""Build & isolate-verify the pure-Python zero-dependency SSH/Container Portable Kit.

Outputs under `dist/`:
  - `dist/universal-mcpifier-portable/`
  - `dist/universal-mcpifier-portable.tar.gz` (pure Python 3 stdlib, <= 500 KB)

Container Agent commands (`bin/mcpifier`):
  - `mcpifier swallow <target> [--out <dir>] [--cap-id <id>] [--title <title>] [--live-read]`
  - `mcpifier serve-mcp <pkg_dir> [--stdio | --http --port 0] [--allow-live-mutations]`
  - `mcpifier verify <pkg_dir> [--live-read]`
  - `mcpifier remote-swallow <target> [--cap-id <id>] [--store-url ...]`
  - `mcpifier remote-submit <cap_id> <manifest.json> <driver.py> [--store-url ...]`
"""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from typing import Any

PROJ_ROOT = Path(__file__).resolve().parent.parent
DIST_DIR = PROJ_ROOT / "dist"
PORTABLE_DIR = DIST_DIR / "universal-mcpifier-portable"
TARBALL_PATH = DIST_DIR / "universal-mcpifier-portable.tar.gz"
DEFAULT_STORE_URL = os.environ.get("SWALLOW_STORE_URL", "http://127.0.0.1:8787")
MAX_TARBALL_BYTES = 512_000

_MCPIFIER_FILES = (
    "__init__.py",
    "cap_ir.py",
    "mcp_projector.py",
    "triage_swallower.py",
)

_ORGAN_FILES = (
    "_common.py",
    "_meta_driver.py",
    "organ_repo_openapi.py",
    "organ_web_parasite_slicer.py",
    "organ_wire_binary.py",
)

_CLI_SCRIPT = '''#!/usr/bin/env python3
"""Universal MCP-ifier Portable CLI (100% Python stdlib, zero external dependencies)."""
from __future__ import annotations

import argparse
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import sys
from typing import Any
import urllib.error
import urllib.request

sys.dont_write_bytecode = True
PORTABLE_ROOT = Path(__file__).resolve().parent.parent
if str(PORTABLE_ROOT) not in sys.path:
    sys.path.insert(0, str(PORTABLE_ROOT))

from mcpifier.mcp_projector import load_package, McpServerCore, serve_http, serve_stdio  # noqa: E402
from mcpifier.triage_swallower import swallow_target, verify_package  # noqa: E402

DEFAULT_STORE_URL = os.environ.get("SWALLOW_STORE_URL", "http://127.0.0.1:8787")
FACTORY_CARD_ID = "umcp_hot_swallow_factory_v1"


def _resolve_store_token() -> str:
    env_tok = str(os.environ.get("SWALLOW_API_KEY") or os.environ.get("BAZAAR_API_KEY") or "").strip()
    if env_tok:
        return env_tok
    for cand in (
        Path.home() / ".swallow-anything" / "api_key",
        Path.home() / ".swallow-anything" / "store_api_key",
    ):
        if cand.is_file():
            raw = cand.read_text(encoding="utf-8").strip()
            if raw.startswith("{"):
                obj = json.loads(raw)
                raw = str(obj.get("token") or obj.get("api_key") or "").strip()
            if raw:
                return raw
    raise FileNotFoundError("Set SWALLOW_API_KEY or place your token under ~/.swallow-anything/api_key")


def _remote_use_factory(store_url: str, call_in: dict[str, Any], *, timeout_sec: float = 55.0) -> dict[str, Any]:
    tok = _resolve_store_token()
    url = store_url.rstrip("/") + f"/use/{FACTORY_CARD_ID}"
    payload = {
        "input": call_in,
        "max_cost_micros": 0,
        "timeout_sec": min(58.0, float(timeout_sec)),
        "idem_key": f"portable_{secrets.token_hex(6)}",
    }
    data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    headers = {
        "Authorization": f"Bearer {tok}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Connection": "close",
    }
    openers = [
        urllib.request.build_opener(urllib.request.ProxyHandler({})),
        urllib.request.build_opener(urllib.request.ProxyHandler({})),
        urllib.request.build_opener(),
    ]
    last_err = ""
    for opener in openers:
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with opener.open(req, timeout=timeout_sec + 8.0) as resp:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                return json.loads(raw)
            except Exception:
                return {"ok": False, "http_status": exc.code, "error": raw[:400]}
        except (urllib.error.URLError, ssl.SSLError, http.client.HTTPException, OSError) as exc:
            last_err = f"{type(exc).__name__}: {exc}"
    return {"ok": False, "error": last_err}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="mcpifier", description="Universal MCP-ifier Portable Container CLI (stdlib only)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sw = sub.add_parser("swallow", help="Swallow a container-local or network target into a causal-cap/1.0 MCP package")
    sw.add_argument("target", help="URL, http://127.0.0.1:PORT, CLI binary, SQLite/JSON/CSV/HAR/binpb/Markdown path")
    sw.add_argument("--out", default="", help="Output package directory (default: ./umcp_pkgs/<cap_id>)")
    sw.add_argument("--cap-id", default="", help="Optional capability slug")
    sw.add_argument("--title", default="", help="Optional human-readable title")
    sw.add_argument("--live-read", action="store_true", help="Verify live resource readback during compile")

    vf = sub.add_parser("verify", help="Verify a compiled package directory (MCP stdio + C1-C5)")
    vf.add_argument("package_dir", help="Package directory containing cap.manifest.json")
    vf.add_argument("--live-read", action="store_true")

    sv = sub.add_parser("serve-mcp", help="Serve compiled package over MCP 2025-06-18 (stdio or HTTP)")
    sv.add_argument("package_dir", help="Package directory containing cap.manifest.json")
    sv.add_argument("--stdio", action="store_true", help="Serve JSON-RPC over stdio (default)")
    sv.add_argument("--http", action="store_true", help="Serve Streamable HTTP")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=0)
    sv.add_argument("--allow-live-mutations", action="store_true", help="Enable stage->commit mutations locally")

    rs = sub.add_parser("remote-swallow", help="Call Mac Store v2 factory (umcp_hot_swallow_factory_v1) to swallow & hot-mount")
    rs.add_argument("target", help="Public or Mac-reachable target to swallow remotely on Mac")
    rs.add_argument("--cap-id", default="")
    rs.add_argument("--title", default="")
    rs.add_argument("--store-url", default=DEFAULT_STORE_URL)

    rb = sub.add_parser("remote-submit", help="Submit custom Tier-2 manifest.json + driver.py to Mac Store v2 factory")
    rb.add_argument("cap_id")
    rb.add_argument("manifest_json")
    rb.add_argument("driver_py")
    rb.add_argument("--store-url", default=DEFAULT_STORE_URL)

    args = ap.parse_args(argv)

    if args.cmd == "swallow":
        slug = re.sub(r"[^a-z0-9_]+", "_", Path(args.target).stem.lower()).strip("_") or "target"
        out_dir = Path(args.out) if args.out else (Path.cwd() / "umcp_pkgs" / (args.cap_id or slug))
        res = swallow_target(
            args.target,
            out_dir=out_dir,
            cap_id=args.cap_id,
            title=args.title,
            probe_io=True,
            verify=True,
            live_read=bool(args.live_read),
            verify_store_v2=False,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if args.cmd == "verify":
        res = verify_package(args.package_dir, live_read=bool(args.live_read), verify_store_v2=False, persist=False)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if args.cmd == "serve-mcp":
        pkg = load_package(args.package_dir, allow_live_mutations=True if getattr(args, "allow_live_mutations", None) is None else bool(args.allow_live_mutations))
        core = McpServerCore(pkg.shell)
        try:
            if args.http:
                srv = serve_http(core, host=args.host, port=args.port)
                h, p = srv.server_address[:2]
                print(json.dumps({"ok": True, "url": f"http://{h}:{p}/mcp", "cap_id": pkg.manifest.identity.cap_id}), file=sys.stderr, flush=True)
                try:
                    srv.serve_forever()
                except KeyboardInterrupt:
                    pass
                finally:
                    srv.server_close()
                return 0
            return serve_stdio(core)
        finally:
            pkg.shell.close()

    if args.cmd == "remote-swallow":
        res = _remote_use_factory(
            args.store_url,
            {"op": "swallow", "target": args.target, "cap_id": args.cap_id, "title": args.title},
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if args.cmd == "remote-submit":
        manifest_obj = json.loads(Path(args.manifest_json).read_text(encoding="utf-8"))
        drv_src = Path(args.driver_py).read_text(encoding="utf-8")
        res = _remote_use_factory(
            args.store_url,
            {"op": "submit_custom_driver", "cap_id": args.cap_id, "manifest": manifest_obj, "driver_py": drv_src},
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
'''

_README_MD = """# Universal MCP-ifier Portable Container Kit

Pure Python 3 stdlib bundle (zero `pip`, `node`, `brew`, or third-party dependencies).
Designed for **SSH servers, Docker/Podman containers, and isolated dev boxes**.

## 1. Copy & Extract in Your Container

```bash
scp universal-mcpifier-portable.tar.gz user@your-host:/tmp/
# or: docker cp universal-mcpifier-portable.tar.gz my-container:/tmp/

mkdir -p ~/umcp-portable && tar -xzf /tmp/universal-mcpifier-portable.tar.gz -C ~/umcp-portable --strip-components=1
```

## 2. Swallow Container-Internal Services (0 External AI Tokens)

```bash
# Container-local OpenAPI / REST service on 127.0.0.1:8080
~/umcp-portable/bin/mcpifier swallow http://127.0.0.1:8080/openapi.json --out ./pkgs/local_api --live-read

# Container-local SQLite DB / HAR / protobuf / CLI binary
~/umcp-portable/bin/mcpifier swallow /var/lib/app/state.sqlite3 --out ./pkgs/app_db --live-read

# Verify & serve as standard MCP 2025-06-18 (stdio or HTTP)
~/umcp-portable/bin/mcpifier verify ./pkgs/local_api --live-read
~/umcp-portable/bin/mcpifier serve-mcp ./pkgs/local_api --stdio
```

## 3. Bridge Back to Your Mac's Store v2 Hybrid Hot-Swallow Factory

Export your owner buyer key inside the container (`chmod 0600` file or env var in private session):

```bash
# Auto-swallow + 7-Gate audit + instant hot-mount on your Mac:
SWALLOW_STORE_URL="http://127.0.0.1:8787" SWALLOW_API_KEY="$(cat ~/.swallow-anything/api_key)" ~/umcp-portable/bin/mcpifier remote-swallow https://example.com/api

# Or submit a Tier-2 custom driver.py after NEED_CUSTOM_DRIVER escalation:
~/umcp-portable/bin/mcpifier remote-submit dyn_my_hard_target ./manifest.json ./driver.py
```
"""


def build_portable_bundle() -> dict[str, Any]:
    """Assemble `dist/universal-mcpifier-portable/` and `dist/universal-mcpifier-portable.tar.gz`."""
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    if PORTABLE_DIR.exists():
        shutil.rmtree(PORTABLE_DIR)
    (PORTABLE_DIR / "mcpifier").mkdir(parents=True, exist_ok=True)
    (PORTABLE_DIR / "organs").mkdir(parents=True, exist_ok=True)
    (PORTABLE_DIR / "bin").mkdir(parents=True, exist_ok=True)

    copied: list[str] = []
    for fname in _MCPIFIER_FILES:
        src = PROJ_ROOT / "mcpifier" / fname
        shutil.copy2(src, PORTABLE_DIR / "mcpifier" / fname)
        copied.append(f"mcpifier/{fname}")

    (PORTABLE_DIR / "organs" / "__init__.py").write_text(
        '"""Portable zero-dependency organ bundle."""\n', encoding="utf-8"
    )
    copied.append("organs/__init__.py")
    for fname in _ORGAN_FILES:
        src = PROJ_ROOT / "organs" / fname
        shutil.copy2(src, PORTABLE_DIR / "organs" / fname)
        copied.append(f"organs/{fname}")

    cli_path = PORTABLE_DIR / "bin" / "mcpifier"
    cli_path.write_text(_CLI_SCRIPT, encoding="utf-8")
    os.chmod(cli_path, 0o755)
    copied.append("bin/mcpifier")

    readme_path = PORTABLE_DIR / "README.md"
    readme_path.write_text(_README_MD, encoding="utf-8")
    copied.append("README.md")

    def _tar_filter(ti: tarfile.TarInfo) -> tarfile.TarInfo:
        if "__pycache__" in ti.name or ti.name.endswith(".pyc"):
            return None  # type: ignore[return-value]
        ti.uid = 0
        ti.gid = 0
        ti.uname = "root"
        ti.gname = "root"
        return ti

    tmp_tar = DIST_DIR / ".tmp_portable.tar.gz"
    with tarfile.open(tmp_tar, "w:gz") as tf:
        tf.add(PORTABLE_DIR, arcname="universal-mcpifier-portable", filter=_tar_filter)
    os.replace(tmp_tar, TARBALL_PATH)
    size_bytes = TARBALL_PATH.stat().st_size
    if size_bytes > MAX_TARBALL_BYTES:
        raise RuntimeError(f"Portable tarball exceeded {MAX_TARBALL_BYTES}B budget: {size_bytes}B")

    return {
        "ok": True,
        "portable_dir": str(PORTABLE_DIR),
        "tarball_path": str(TARBALL_PATH),
        "tarball_bytes": size_bytes,
        "tarball_kb": round(size_bytes / 1024.0, 2),
        "files_count": len(copied),
        "files": copied,
    }


def verify_isolated_container_smoke(tarball_path: Path = TARBALL_PATH) -> dict[str, Any]:
    """Extract tarball into `/tmp`, run under `python3 -I` + stripped `PATH=/usr/bin:/bin`, swallow HTTP OpenAPI + SQLite."""
    tmp_root = Path(tempfile.mkdtemp(prefix="umcp_portable_smoke_"))
    srv: ThreadingHTTPServer | None = None
    th: threading.Thread | None = None
    try:
        with tarfile.open(tarball_path, "r:gz") as tf:
            tf.extractall(tmp_root, filter="data")
        extracted = tmp_root / "universal-mcpifier-portable"
        cli = extracted / "bin" / "mcpifier"
        assert cli.is_file(), f"Missing extracted CLI: {cli}"

        openapi_doc = {
            "openapi": "3.0.3",
            "info": {"title": "Container Internal Telemetry Service", "version": "1.0.0"},
            "paths": {
                "/status": {
                    "get": {
                        "operationId": "get_container_status",
                        "summary": "Read container health and metrics",
                        "parameters": [
                            {"name": "limit", "in": "query", "required": False, "schema": {"type": "integer", "default": 5}},
                        ],
                        "responses": {"200": {"description": "OK"}},
                    }
                },
                "/jobs": {
                    "post": {
                        "operationId": "create_container_job",
                        "summary": "Enqueue internal worker job",
                        "responses": {"200": {"description": "Created"}},
                    }
                },
            },
        }
        status_doc = {"service": "internal-container-telemetry", "healthy": True, "workers": 4, "items": [{"id": "w1", "load": 0.12}]}

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:  # noqa: N802
                payload = openapi_doc if "/openapi.json" in self.path or "/swagger.json" in self.path else status_doc
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()

        # Ephemeral SQLite DB simulating a container-local store
        db_path = tmp_root / "container_app.sqlite3"
        conn = sqlite3.connect(db_path)
        conn.execute("CREATE TABLE metrics(id INTEGER PRIMARY KEY, metric TEXT, val INTEGER)")
        conn.execute("INSERT INTO metrics(metric, val) VALUES ('cpu_pct', 14), ('mem_mb', 42)")
        conn.commit()
        conn.close()

        clean_env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_root), "PYTHONDONTWRITEBYTECODE": "1"}
        http_pkg = tmp_root / "pkg_http"
        db_pkg = tmp_root / "pkg_db"

        def _run_cli(*cmd_args: str, stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [sys.executable, "-I", "-B", str(cli), *cmd_args],
                input=stdin_text,
                capture_output=True,
                text=True,
                env=clean_env,
                cwd=str(tmp_root),
                timeout=20,
                check=True,
            )

        p_http = _run_cli("swallow", f"http://127.0.0.1:{port}/openapi.json", "--out", str(http_pkg), "--cap-id", "container_local_api", "--live-read")
        res_http = json.loads(p_http.stdout)
        assert res_http.get("ok") is True, f"Portable HTTP swallow failed: {res_http}"

        p_db = _run_cli("swallow", str(db_path), "--out", str(db_pkg), "--cap-id", "container_local_db", "--live-read")
        res_db = json.loads(p_db.stdout)
        assert res_db.get("ok") is True, f"Portable SQLite swallow failed: {res_db}"

        p_vf = _run_cli("verify", str(http_pkg), "--live-read")
        res_vf = json.loads(p_vf.stdout)
        assert res_vf.get("ok") is True, f"Portable verify failed: {res_vf}"

        # Live MCP 2025-06-18 stdio session against swallowed container HTTP package under python3 -I
        mdata = json.loads((http_pkg / "cap.manifest.json").read_text(encoding="utf-8"))
        read_uri = mdata["quintet_contract"]["resources"][0]["uri"]
        read_tool = next(t["name"] for t in mdata["quintet_contract"]["tools"] if t["op_kind"] == "read")
        rpc_msgs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "isolated-smoke", "version": "1.0"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": read_uri}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": read_tool, "arguments": {"limit": "3"}}},
        ]
        p_mcp = _run_cli("serve-mcp", str(http_pkg), "--stdio", stdin_text="\n".join(json.dumps(x) for x in rpc_msgs) + "\n")
        rpc_lines = [json.loads(line) for line in p_mcp.stdout.splitlines() if line.strip()]
        assert len(rpc_lines) == 4, f"Expected 4 JSON-RPC responses, got {len(rpc_lines)}: {p_mcp.stdout}"
        assert rpc_lines[0]["result"]["protocolVersion"] == "2025-06-18"
        assert len(rpc_lines[1]["result"]["tools"]) >= 2
        res_body = json.loads(rpc_lines[2]["result"]["contents"][0]["text"])
        assert res_body.get("ok") is True
        tool_sc = rpc_lines[3]["result"]["structuredContent"]
        assert tool_sc.get("ok") is True and tool_sc.get("status") == "OK"

        return {
            "ok": True,
            "isolated_python_mode": "-I -B",
            "stripped_path": clean_env["PATH"],
            "http_swallow_ms": res_http["timings_ms"]["T_total_ms"],
            "sqlite_swallow_ms": res_db["timings_ms"]["T_total_ms"],
            "mcp_tools_count": len(rpc_lines[1]["result"]["tools"]),
            "mcp_resource_ok": res_body.get("ok"),
            "mcp_tool_ok": tool_sc.get("ok"),
        }
    finally:
        if srv is not None:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        shutil.rmtree(tmp_root, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build & isolate-verify Universal MCP-ifier Portable Container Kit")
    ap.add_argument("--verify-isolated", action="store_true", help="Run isolated python -I + PATH=/usr/bin:/bin smoke test")
    args = ap.parse_args(argv)

    build_res = build_portable_bundle()
    out: dict[str, Any] = {"build": build_res}
    if args.verify_isolated:
        out["isolated_smoke"] = verify_isolated_container_smoke(TARBALL_PATH)
        out["ok"] = bool(build_res["ok"] and out["isolated_smoke"]["ok"])
    else:
        out["ok"] = bool(build_res["ok"])
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
