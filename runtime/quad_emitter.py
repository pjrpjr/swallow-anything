"""4-Way Capability Output Emitter: Local JSON CLI + MCP + Store v2 + Concise SKILL.md."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shlex
from typing import Any

from mcpifier.cap_ir import CapManifest

PROJ_ROOT = Path(__file__).resolve().parent.parent
UMCP_CLI_PATH = PROJ_ROOT / "runtime" / "bin" / "umcp"
_USER_HOME_PATH_RE = re.compile(r"/Users/[^/\s\"'`,;)]+")


def _portable_path(path: Path) -> str:
    """Format a path without leaking `/Users/<username>` into generated docs or wrappers."""
    resolved = Path(path).resolve()
    try:
        rel_proj = resolved.relative_to(PROJ_ROOT.resolve())
        return rel_proj.as_posix() or "."
    except ValueError:
        pass
    try:
        rel_home = resolved.relative_to(Path.home().resolve())
        return "~/" + rel_home.as_posix()
    except ValueError:
        pass
    return _USER_HOME_PATH_RE.sub("~", str(resolved))


def _sanitize_skill_text(text: str) -> str:
    home_str = str(Path.home())
    cleaned = text.replace(home_str, "~")
    return _USER_HOME_PATH_RE.sub("~", cleaned)


def _shell_fallback_umcp_expr() -> str:
    resolved = UMCP_CLI_PATH.resolve()
    try:
        rel_home = resolved.relative_to(Path.home().resolve()).as_posix()
        return f'"$HOME/{rel_home}"'
    except ValueError:
        return shlex.quote(str(resolved))


def _trim_utf8_bytes(text: str, max_bytes: int = 1950) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    trimmed = raw[: max_bytes - 1].decode("utf-8", errors="ignore").rstrip()
    return trimmed + "\n"


def emit_quad_outputs(
    pkg_dir: Path,
    manifest: CapManifest,
    *,
    hand_id: str,
    is_public: int,
    price_micros: int,
) -> dict[str, Any]:
    """Write `<pkg_dir>/SKILL.md` (<2 KB) and `<pkg_dir>/bin/<cap_id>` wrapper alongside `cap.manifest.json`."""
    pkg = Path(pkg_dir).resolve()
    cap_id = manifest.identity.cap_id
    title = manifest.identity.title

    bin_dir = pkg / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    cli_wrapper = bin_dir / cap_id
    fallback_expr = _shell_fallback_umcp_expr()
    wrapper_src = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "if command -v swallow >/dev/null 2>&1; then\n"
        f"  exec swallow {shlex.quote(cap_id)} \"$@\"\n"
        "elif command -v umcp >/dev/null 2>&1; then\n"
        f"  exec umcp {shlex.quote(cap_id)} \"$@\"\n"
        "else\n"
        f"  exec {fallback_expr} {shlex.quote(cap_id)} \"$@\"\n"
        "fi\n"
    )
    cli_wrapper.write_text(wrapper_src, encoding="utf-8")
    os.chmod(cli_wrapper, 0o700)

    first_tool = manifest.quintet_contract.tools[0].name if manifest.quintet_contract.tools else "discover"
    first_res = manifest.quintet_contract.resources[0].uri if manifest.quintet_contract.resources else ""
    guard = manifest.quintet_contract.guardrails or {}
    per_call = int(guard.get("per_call_limit_micros") or 20_000_000)
    daily = int(guard.get("daily_limit_micros") or 200_000_000)

    tool_lines = []
    for t in manifest.quintet_contract.tools[:10]:
        is_paid = int(t.confirm_cost_micros or 0) > 0 or str(t.side_effect_level).lower() in (
            "financial_spend",
            "paid",
            "financial",
            "payment",
        )
        kind = (
            f"paid(${t.confirm_cost_micros / 1_000_000:.2f}, stage->commit)"
            if is_paid
            else ("direct-write" if t.requires_stage_commit else "read")
        )
        tool_lines.append(f"- `{t.name}` ({kind}): {t.description[:96]}")

    portable_pkg = _portable_path(pkg)
    mcp_cmd = f"python3 -B -m mcpifier.mcp_projector --package {shlex.quote(portable_pkg)} --stdio"
    codemode_snippet = f"result = umcp.call({cap_id!r}, {first_tool!r}, {{}})"

    lines = [
        "---",
        f"name: {cap_id}",
        f"description: {title[:160].replace(':', ' ')}",
        "---",
        f"# {title} (`{cap_id}`)",
        "",
        f"- **Store v2**: `{cap_id}` (hand=`{hand_id}`, `is_public={int(bool(is_public))}`, `price_micros={int(price_micros)}`)",
        f"- **CLI (JSON)**: `swallow {cap_id} {first_tool}` (or `umcp {cap_id} {first_tool}`)",
        f"- **Code Mode**: `swallow code \"{codemode_snippet}\"` (MCP tool: `execute_workflow`)",
        f"- **MCP (2025-06-18)**: `swallow serve-codemode --stdio` | `{mcp_cmd}`",
        f"- **Write Policy**: direct_write=`{bool(guard.get('direct_non_monetary_writes', False))}`; paid gate=`${per_call / 1_000_000:.2f}`/call, `${daily / 1_000_000:.2f}`/day",
        "",
        "## Tools",
        *tool_lines,
        "",
    ]
    if first_res:
        lines.append("## Resource")
        lines.append(f"- `{first_res}` (`swallow {cap_id} read {first_res}`)")
        lines.append("")

    skill_md = _trim_utf8_bytes(_sanitize_skill_text("\n".join(lines)), max_bytes=1950)
    skill_path = pkg / "SKILL.md"
    skill_path.write_text(skill_md, encoding="utf-8")
    os.chmod(skill_path, 0o600)

    return {
        "cli_bin": str(cli_wrapper),
        "cli_command": f"umcp {cap_id} {first_tool}",
        "swallow_command": f"swallow {cap_id} {first_tool}",
        "codemode_snippet": codemode_snippet,
        "mcp_command": mcp_cmd,
        "skill_md_path": str(skill_path),
        "store_v2_card_id": cap_id,
        "hand_id": hand_id,
        "is_public": int(bool(is_public)),
        "price_micros": int(price_micros),
    }
