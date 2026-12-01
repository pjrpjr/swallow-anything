"""One-Click AI Client MCP Injector (`swallow setup` / `runtime/client_setup.py`).

Pure Python 3.12+ standard library only (zero third-party dependencies).
Auto-detects MCP config files (via `Path.home()`, cross-platform macOS/Linux/Windows) for:
  - Claude Desktop (`claude_desktop`)
  - Claude Code (`claude_code` -> `~/.claude.json`)
  - Cursor (`cursor` -> `~/.cursor/mcp.json`)
  - Windsurf (`windsurf` -> `~/.codeium/windsurf/mcp_config.json`)
  - Antigravity (`antigravity` -> `~/.gemini/antigravity/mcp_config.json`)
  - Codex (`codex` -> `~/.codex/config.toml` or `~/.codex/config.json`)

Default mode is safe `--dry-run` preview (returns detected clients + exact unified diff
without touching disk). `--apply` creates a timestamped `.bak` backup and atomically
writes the updated config without clobbering any existing servers.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import difflib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import sys
import tempfile
from typing import Any, Mapping, Sequence

PROJ_ROOT = Path(__file__).resolve().parent.parent
if str(PROJ_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJ_ROOT))

from mcpifier.cap_ir import scrub_outbound  # noqa: E402

DEFAULT_SERVER_NAME = "swallow-anything"

CLIENT_ALIASES: dict[str, str] = {
    "claude": "claude_desktop",
    "claude-desktop": "claude_desktop",
    "claude_desktop": "claude_desktop",
    "claudedesktop": "claude_desktop",
    "claude-code": "claude_code",
    "claude_code": "claude_code",
    "claudecode": "claude_code",
    "cursor": "cursor",
    "windsurf": "windsurf",
    "codeium": "windsurf",
    "antigravity": "antigravity",
    "agy": "antigravity",
    "codex": "codex",
}

ALL_CLIENT_IDS: tuple[str, ...] = (
    "claude_desktop",
    "claude_code",
    "cursor",
    "windsurf",
    "antigravity",
    "codex",
)


@dataclass(frozen=True)
class ClientSpec:
    client_id: str
    display_name: str
    config_path: Path
    config_format: str  # "json" | "toml"
    detect_root: Path
    exists: bool
    detected: bool


def _current_os() -> str:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return "darwin"
    if sys_name.startswith("win"):
        return "windows"
    return "linux"


def _resolve_base_home(config_root: Path | str | None = None) -> Path:
    if config_root is not None and str(config_root).strip():
        return Path(config_root).expanduser().resolve()
    return Path.home().resolve()


def _claude_desktop_path(base_home: Path, *, os_name: str, is_custom_root: bool) -> tuple[Path, Path]:
    if os_name == "darwin":
        app_dir = base_home / "Library" / "Application Support" / "Claude"
        return app_dir / "claude_desktop_config.json", app_dir
    if os_name == "windows":
        if not is_custom_root and os.environ.get("APPDATA"):
            app_dir = Path(os.environ["APPDATA"]) / "Claude"
        else:
            app_dir = base_home / "AppData" / "Roaming" / "Claude"
        return app_dir / "claude_desktop_config.json", app_dir
    app_dir = base_home / ".config" / "Claude"
    return app_dir / "claude_desktop_config.json", app_dir


def resolve_client_specs(
    *,
    config_root: Path | str | None = None,
    os_name: str | None = None,
) -> list[ClientSpec]:
    """Resolve config paths and detection flags for all supported AI clients."""
    eff_os = (os_name or _current_os()).strip().lower()
    is_custom_root = bool(config_root is not None and str(config_root).strip())
    base_home = _resolve_base_home(config_root)

    claude_cfg, claude_dir = _claude_desktop_path(base_home, os_name=eff_os, is_custom_root=is_custom_root)

    codex_dir = base_home / ".codex"
    codex_toml = codex_dir / "config.toml"
    codex_json = codex_dir / "config.json"
    if codex_json.is_file() and not codex_toml.is_file():
        codex_path, codex_fmt = codex_json, "json"
    else:
        codex_path, codex_fmt = codex_toml, "toml"

    raw_specs: list[tuple[str, str, Path, str, Path]] = [
        ("claude_desktop", "Claude Desktop", claude_cfg, "json", claude_dir),
        ("claude_code", "Claude Code", base_home / ".claude.json", "json", base_home / ".claude"),
        ("cursor", "Cursor", base_home / ".cursor" / "mcp.json", "json", base_home / ".cursor"),
        ("windsurf", "Windsurf", base_home / ".codeium" / "windsurf" / "mcp_config.json", "json", base_home / ".codeium" / "windsurf"),
        ("antigravity", "Antigravity", base_home / ".gemini" / "antigravity" / "mcp_config.json", "json", base_home / ".gemini" / "antigravity"),
        ("codex", "Codex", codex_path, codex_fmt, codex_dir),
    ]

    specs: list[ClientSpec] = []
    for cid, label, cfg_path, cfg_fmt, det_root in raw_specs:
        exists = cfg_path.is_file()
        detected = exists or det_root.is_dir()
        specs.append(
            ClientSpec(
                client_id=cid,
                display_name=label,
                config_path=cfg_path,
                config_format=cfg_fmt,
                detect_root=det_root,
                exists=exists,
                detected=detected,
            )
        )
    return specs


def resolve_swallow_command(*, prefer_python: bool = False) -> dict[str, Any]:
    """Build the exact `swallow-anything` Code Mode MCP stdio command entry."""
    if not prefer_python and _current_os() != "windows":
        candidates: list[Path] = []
        local_swallow = Path.home() / ".local" / "bin" / "swallow"
        candidates.append(local_swallow)
        which_swallow = shutil.which("swallow")
        if which_swallow:
            candidates.append(Path(which_swallow))
        repo_umcp = PROJ_ROOT / "runtime" / "bin" / "umcp"
        candidates.append(repo_umcp)

        for cand in candidates:
            try:
                if cand.is_file() and os.access(cand, os.X_OK):
                    return {
                        "command": str(cand),
                        "args": ["serve-codemode", "--stdio"],
                    }
            except OSError:
                continue

    code_mode_script = (PROJ_ROOT / "runtime" / "code_mode_mcp.py").resolve()
    return {
        "command": sys.executable,
        "args": ["-B", str(code_mode_script), "--stdio"],
    }


def normalize_client_selection(clients: Sequence[str] | str | None) -> list[str] | None:
    """Parse `--clients claude,cursor,...` into canonical client IDs (None means auto-detect)."""
    if clients is None:
        return None
    if isinstance(clients, str):
        raw_items = [tok.strip() for tok in clients.split(",") if tok.strip()]
    else:
        raw_items = []
        for item in clients:
            raw_items.extend(tok.strip() for tok in str(item).split(",") if tok.strip())
    if not raw_items:
        return None
    resolved: list[str] = []
    for tok in raw_items:
        low = tok.lower()
        if low == "all":
            return list(ALL_CLIENT_IDS)
        mapped = CLIENT_ALIASES.get(low)
        if not mapped:
            valid = ", ".join(sorted(ALL_CLIENT_IDS))
            raise ValueError(f"Unknown client {tok!r}. Supported: {valid}, all")
        if mapped not in resolved:
            resolved.append(mapped)
    return resolved


def _toml_escape_str(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _render_toml_server_block(server_name: str, entry: Mapping[str, Any]) -> str:
    key_part = _toml_escape_str(server_name) if not re.fullmatch(r"[A-Za-z0-9_]+", server_name) else server_name
    cmd = _toml_escape_str(str(entry.get("command") or ""))
    args_list = [str(a) for a in (entry.get("args") or [])]
    args_rendered = ", ".join(_toml_escape_str(a) for a in args_list)
    lines = [
        f"[mcp_servers.{key_part}]",
        f"command = {cmd}",
        f"args = [{args_rendered}]",
    ]
    env_map = entry.get("env")
    if isinstance(env_map, Mapping) and env_map:
        lines.append(f"[mcp_servers.{key_part}.env]")
        for ek, ev in sorted(env_map.items()):
            lines.append(f"{_toml_escape_str(str(ek))} = {_toml_escape_str(str(ev))}")
    return "\n".join(lines) + "\n"


def _merge_toml_mcp_server(existing_text: str, server_name: str, entry: Mapping[str, Any]) -> tuple[str, bool]:
    """Insert or replace `[mcp_servers."<server_name>"]` in TOML while preserving all other sections."""
    block = _render_toml_server_block(server_name, entry)
    if not existing_text.strip():
        return block, False

    lines = existing_text.splitlines(keepends=True)
    header_pat = re.compile(
        r"^\s*\[\s*mcp_servers\.(?:"
        + re.escape(f'"{server_name}"')
        + r"|"
        + re.escape(f"'{server_name}'")
        + r"|"
        + re.escape(server_name)
        + r")(?:\.env)?\s*\]\s*(?:#.*)?$"
    )
    any_table_pat = re.compile(r"^\s*\[.+\]\s*(?:#.*)?$")

    out_lines: list[str] = []
    skipping = False
    replaced = False
    for ln in lines:
        if header_pat.match(ln):
            if not replaced:
                if out_lines and out_lines[-1].strip():
                    out_lines.append("\n")
                out_lines.append(block)
                replaced = True
            skipping = True
            continue
        if skipping and any_table_pat.match(ln):
            skipping = False
        if not skipping:
            out_lines.append(ln)

    if not replaced:
        if out_lines and not out_lines[-1].endswith("\n"):
            out_lines.append("\n")
        if out_lines and out_lines[-1].strip():
            out_lines.append("\n")
        out_lines.append(block)

    new_text = "".join(out_lines)
    if not new_text.endswith("\n"):
        new_text += "\n"
    return new_text, replaced


def _merge_json_mcp_server(existing_text: str, server_name: str, entry: Mapping[str, Any]) -> tuple[str, bool]:
    """Insert or update `mcpServers[server_name]` in JSON while preserving every existing key & server."""
    if existing_text.strip():
        parsed = json.loads(existing_text)
        if not isinstance(parsed, dict):
            raise ValueError("Existing JSON config root must be a JSON object")
    else:
        parsed = {}

    mcp_servers = parsed.get("mcpServers")
    if mcp_servers is None:
        mcp_servers = {}
        parsed["mcpServers"] = mcp_servers
    elif not isinstance(mcp_servers, dict):
        raise ValueError("Existing 'mcpServers' field must be a JSON object")

    already_present = server_name in mcp_servers
    mcp_servers[server_name] = dict(entry)
    new_text = json.dumps(parsed, indent=2, ensure_ascii=False) + "\n"
    return new_text, already_present


def _unified_diff(old_text: str, new_text: str, path_label: str) -> str:
    diff_lines = difflib.unified_diff(
        old_text.splitlines(keepends=True),
        new_text.splitlines(keepends=True),
        fromfile=f"a/{path_label}",
        tofile=f"b/{path_label}",
        n=3,
    )
    return "".join(diff_lines)


def _atomic_write_text(path: Path, text: str, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp_path, mode)
        except OSError:
            pass
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _create_backup(path: Path) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    bak_path = path.with_name(f"{path.name}.{stamp}.bak")
    counter = 1
    while bak_path.exists():
        bak_path = path.with_name(f"{path.name}.{stamp}.{counter}.bak")
        counter += 1
    shutil.copy2(path, bak_path)
    try:
        os.chmod(bak_path, 0o600)
    except OSError:
        pass
    return bak_path


class ClientSetup:
    """Safe one-click MCP config detector, dry-run diff generator, and atomic injector."""

    def __init__(
        self,
        *,
        config_root: Path | str | None = None,
        server_name: str = DEFAULT_SERVER_NAME,
        prefer_python: bool = False,
        os_name: str | None = None,
    ) -> None:
        self.config_root = Path(config_root).expanduser().resolve() if (config_root and str(config_root).strip()) else None
        self.server_name = str(server_name or DEFAULT_SERVER_NAME).strip()
        self.prefer_python = bool(prefer_python)
        self.os_name = os_name

    def build_entry(self) -> dict[str, Any]:
        return resolve_swallow_command(prefer_python=self.prefer_python)

    def detect(self) -> list[ClientSpec]:
        return resolve_client_specs(config_root=self.config_root, os_name=self.os_name)

    def run(
        self,
        *,
        clients: Sequence[str] | str | None = None,
        apply: bool = False,
        include_missing: bool = False,
    ) -> dict[str, Any]:
        """Preview (`apply=False`, default) or atomically apply (`apply=True`) MCP configs."""
        selected_ids = normalize_client_selection(clients)
        specs = self.detect()
        entry = self.build_entry()

        if selected_ids is not None:
            target_set = set(selected_ids)
        else:
            detected_ids = [s.client_id for s in specs if s.detected]
            if include_missing:
                target_set = set(ALL_CLIENT_IDS)
            elif detected_ids:
                target_set = set(detected_ids)
            elif self.config_root is not None:
                # Fresh sandbox `--config-root` with no pre-existing files: preview/apply all clients cleanly.
                target_set = set(ALL_CLIENT_IDS)
            else:
                target_set = set()

        results: list[dict[str, Any]] = []
        applied_count = 0
        unchanged_count = 0
        error_count = 0

        for spec in specs:
            is_targeted = spec.client_id in target_set
            row: dict[str, Any] = {
                "client": spec.client_id,
                "display_name": spec.display_name,
                "config_path": str(spec.config_path),
                "format": spec.config_format,
                "exists": spec.exists,
                "detected": spec.detected,
                "targeted": is_targeted,
                "status": "skipped",
                "backup_path": None,
                "changed": False,
                "diff": "",
            }
            if not is_targeted:
                results.append(row)
                continue

            old_text = ""
            if spec.config_path.is_file():
                try:
                    old_text = spec.config_path.read_text(encoding="utf-8")
                except Exception as exc:
                    row["status"] = "error"
                    row["error"] = f"Failed to read {spec.config_path}: {exc}"
                    error_count += 1
                    results.append(row)
                    continue

            try:
                if spec.config_format == "toml":
                    new_text, already_configured = _merge_toml_mcp_server(old_text, self.server_name, entry)
                else:
                    new_text, already_configured = _merge_json_mcp_server(old_text, self.server_name, entry)
            except Exception as exc:
                row["status"] = "error"
                row["error"] = f"Failed to parse/merge {spec.config_format}: {exc}"
                error_count += 1
                results.append(row)
                continue

            changed = old_text != new_text
            row["already_configured"] = already_configured
            row["changed"] = changed
            row["diff"] = _unified_diff(old_text, new_text, spec.config_path.name)

            if not changed:
                row["status"] = "unchanged"
                unchanged_count += 1
                results.append(row)
                continue

            if not apply:
                row["status"] = "dry_run_preview"
                results.append(row)
                continue

            try:
                if spec.config_path.is_file():
                    bak_path = _create_backup(spec.config_path)
                    row["backup_path"] = str(bak_path)
                _atomic_write_text(spec.config_path, new_text, mode=0o600)
                row["status"] = "applied"
                row["exists"] = True
                applied_count += 1
            except Exception as exc:
                row["status"] = "error"
                row["error"] = f"Failed to write config: {exc}"
                error_count += 1
            results.append(row)

        detected_names = [s.client_id for s in specs if s.detected]
        return scrub_outbound(
            {
                "ok": error_count == 0,
                "mode": "apply" if apply else "dry_run",
                "server_name": self.server_name,
                "mcp_entry": entry,
                "config_root": str(self.config_root) if self.config_root else str(Path.home().resolve()),
                "detected_clients": detected_names,
                "detected_count": len(detected_names),
                "targeted_count": len(target_set),
                "applied_count": applied_count,
                "unchanged_count": unchanged_count,
                "error_count": error_count,
                "clients": results,
                "hint": (
                    "Dry-run preview only; no files modified. Re-run with --apply to create .bak backups and write configs."
                    if not apply
                    else "Applied MCP config atomically with timestamped .bak backups for existing files."
                ),
            },
            scrub_pii=False,
        )


def run_setup(
    *,
    clients: Sequence[str] | str | None = None,
    apply: bool = False,
    config_root: Path | str | None = None,
    server_name: str = DEFAULT_SERVER_NAME,
    prefer_python: bool = False,
    include_missing: bool = False,
) -> dict[str, Any]:
    setup = ClientSetup(
        config_root=config_root,
        server_name=server_name,
        prefer_python=prefer_python,
    )
    return setup.run(clients=clients, apply=apply, include_missing=include_missing)


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Swallow-Anything One-Click AI Client MCP Injector (default: safe --dry-run preview)"
    )
    ap.add_argument(
        "--clients",
        default="",
        help="Comma-separated clients: claude,claude-code,cursor,windsurf,antigravity,codex,all",
    )
    ap.add_argument(
        "--apply",
        action="store_true",
        help="Create timestamped .bak backups and atomically write MCP configs",
    )
    ap.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview changes without writing (default behavior)",
    )
    ap.add_argument(
        "--config-root",
        default="",
        help="Override home directory root (useful for isolated testing)",
    )
    ap.add_argument(
        "--server-name",
        default=DEFAULT_SERVER_NAME,
        help="MCP server key name (default: swallow-anything)",
    )
    ap.add_argument(
        "--prefer-python",
        action="store_true",
        help="Use `python3 -B runtime/code_mode_mcp.py --stdio` instead of `swallow` binary",
    )
    ap.add_argument(
        "--include-missing",
        action="store_true",
        help="Include clients whose config directory does not yet exist",
    )
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    eff_apply = bool(args.apply) and not bool(args.dry_run)
    try:
        res = run_setup(
            clients=args.clients or None,
            apply=eff_apply,
            config_root=args.config_root or None,
            server_name=args.server_name,
            prefer_python=bool(args.prefer_python),
            include_missing=bool(args.include_missing),
        )
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2, ensure_ascii=False))
        return 2
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
