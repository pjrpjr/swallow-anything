"""Runtime driver exposing each of the 5 swallowing organs as a full-blooded Quintet Meta-Capability."""
from __future__ import annotations

import importlib
import ipaddress
import json
from pathlib import Path
import re
import socket
import sys
import time
from typing import Any
import urllib.parse

_PROJ = str(Path(__file__).resolve().parent.parent)
if _PROJ not in sys.path:
    sys.path.insert(0, _PROJ)

from mcpifier.triage_swallower import classify_target

from organs._common import _PUBLIC_URL_VALIDATOR, BaseOrganDriver, scrub_value, which_tool

_DEFAULT_SAFE_PROBE_TARGETS = {
    "organ_repo_openapi": sys.executable,
    "organ_web_parasite_slicer": "https://news.ycombinator.com/",
    "organ_wire_binary": "https://cloudflare-dns.com/dns-query",
    "organ_mac_anatomy": "/Applications/Safari.app",
    "organ_phone_anchor": "adb://emulator-5554/com.example.app",
}

_PUBLIC_SAFE_PROBE_TARGETS = {
    "organ_repo_openapi": "https://petstore.swagger.io/v2/swagger.json",
    "organ_web_parasite_slicer": "https://news.ycombinator.com/",
    "organ_wire_binary": "https://cloudflare-dns.com/dns-query",
}

_ALLOWED_PUBLIC_SCHEMES = frozenset({"https", "http", "wss", "ws"})
_ALLOWED_PUBLIC_PORTS = frozenset({None, 80, 443})
_FORBIDDEN_HOST_SUFFIXES = (
    ".local",
    ".internal",
    ".lan",
    ".home",
    ".home.arpa",
    ".localhost",
    ".arpa",
    ".corp",
    ".intranet",
    ".ts.net",
    ".nip.io",
    ".sslip.io",
    ".xip.io",
    ".localtest.me",
    ".lvh.me",
)
_EMBEDDED_PRIVATE_RE = re.compile(
    r"(?:"
    r"127[.-]0[.-]0[.-]1|"
    r"169[.-]254[.-]|"
    r"192[.-]168[.-]|"
    r"(?:^|[.-])10[.-]\d+[.-]\d+[.-]\d+|"
    r"172[.-](?:1[6-9]|2\d|3[01])[.-]|"
    r"0[.-]0[.-]0[.-]0"
    r")"
)
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_FAKE_IP_NET = ipaddress.ip_network("198.18.0.0/15")


def _unwrap_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    return mapped if mapped is not None else ip_obj


def _is_nonpublic_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_fake_ip: bool) -> bool:
    ip = _unwrap_ip(ip_obj)
    if ip in _FAKE_IP_NET:
        return not allow_fake_ip
    if ip in _CGNAT_NET:
        return True
    if not ip.is_global:
        return True
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return True
    return False


def _try_parse_literal_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    # Catch octal / hex / single-integer / short-form IPv4 literals accepted by POSIX resolvers (e.g. 2130706433, 0177.0.0.1, 0x7f.1)
    if re.fullmatch(r"(?:0x[0-9a-f]+|0[0-7]*|[0-9]+)(?:\.(?:0x[0-9a-f]+|0[0-7]*|[0-9]+)){0,3}", host):
        try:
            packed = socket.inet_aton(host)
            return ipaddress.ip_address(packed)
        except OSError:
            return None
    return None


def validate_public_safe_url(target: str) -> tuple[bool, str]:
    """Validate URL-only public target with strict anti-SSRF and anti-LFI checks (Fake-IP aware for validated domains)."""
    raw = str(target or "").strip()
    if not raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return False, "empty_or_control_chars"

    try:
        parsed = urllib.parse.urlparse(raw)
    except Exception:
        return False, "url_parse_failed"

    scheme = (parsed.scheme or "").strip().lower()
    if scheme not in _ALLOWED_PUBLIC_SCHEMES:
        return False, f"disallowed_scheme:{scheme or 'none'}"

    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        return False, "userinfo_forbidden"

    try:
        port = parsed.port
    except ValueError:
        return False, "invalid_port"
    if port not in _ALLOWED_PUBLIC_PORTS:
        return False, f"disallowed_port:{port}"

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "missing_host"

    literal_ip = _try_parse_literal_ip(host)
    if literal_ip is not None:
        if _is_nonpublic_ip(literal_ip, allow_fake_ip=False):
            return False, f"nonpublic_ip_literal:{literal_ip}"
        return True, "ok_ip_literal"

    if "." not in host or ".." in host or any(not lbl for lbl in host.split(".")):
        return False, "single_label_or_malformed_host"

    if host == "localhost" or any(host.endswith(suf) for suf in _FORBIDDEN_HOST_SUFFIXES):
        return False, f"forbidden_host_suffix:{host}"

    if _EMBEDDED_PRIVATE_RE.search(host):
        return False, f"embedded_private_ip_host:{host}"

    lookup_port = port or (443 if scheme in ("https", "wss") else 80)
    try:
        infos = socket.getaddrinfo(host, lookup_port, type=socket.SOCK_STREAM)
    except OSError:
        return False, "dns_resolution_failed"

    if not infos:
        return False, "dns_no_records"

    for info in infos:
        addr_raw = str(info[4][0]).split("%", 1)[0]
        try:
            resolved_ip = ipaddress.ip_address(addr_raw)
        except ValueError:
            return False, "dns_invalid_ip"
        # Allow 198.18.0.0/15 Fake-IP only after the hostname passed multi-label, suffix, and embedded-IP checks.
        if _is_nonpublic_ip(resolved_ip, allow_fake_ip=True):
            return False, f"resolved_nonpublic_ip:{resolved_ip}"

    return True, "ok"


class MetaOrganDriver(BaseOrganDriver):
    """Runtime driver wrapping one OrganSpec for direct MCP invocation."""

    def _load_organ(self) -> Any:
        mod_name = str(self.options.get("organ_module") or "")
        return importlib.import_module(mod_name)

    @staticmethod
    def _blocked_public_response(organ_id: str, target: str, reason: str) -> dict[str, Any]:
        return {
            "ok": False,
            "outcome": "fail",
            "http_status": 400,
            "body": scrub_value({
                "status": "PUBLIC_SSRF_LFI_BLOCKED",
                "organ_id": organ_id,
                "reason": reason,
                "target_redacted": True,
                "paid_micros": 0,
            }),
            "error": f"PUBLIC_SSRF_LFI_BLOCKED: {reason}",
        }

    def execute_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        limit = max(1, min(int(args.get("max_items", args.get("limit", 10))), 100))
        include_details = bool(args.get("include_details", True))
        organ_id = str(self.options.get("organ_id") or self.cap_id)
        public_safe = bool(context.get("public_safe_only"))
        default_targets = _PUBLIC_SAFE_PROBE_TARGETS if public_safe else _DEFAULT_SAFE_PROBE_TARGETS

        if tool_name.startswith("compile_") or tool_name.startswith("stage_"):
            target_val = str(args.get("target") or default_targets.get(organ_id) or "").strip()
            exec_mode = str(context.get("mode") or "").strip().lower()
            if public_safe:
                ok_url, reason = validate_public_safe_url(target_val)
                if not ok_url:
                    return self._blocked_public_response(organ_id, target_val, reason)
                if exec_mode in ("commit", "direct_write"):
                    return {"ok": False, "outcome": "fail", "http_status": 403, "body": {"status": "PUBLIC_SAFE_BLOCKED", "organ_id": organ_id}, "error": "public_safe_only blocks mutating compile"}
            if public_safe or exec_mode not in ("commit", "direct_write"):
                return {
                    "ok": True,
                    "http_status": 200,
                    "body": scrub_value({
                        "staged_preview": True,
                        "organ_id": organ_id,
                        "target": target_val,
                        "target_cap_id": args.get("target_cap_id", ""),
                        "dry_run": bool(public_safe or exec_mode == "stage"),
                        "public_safe_only": public_safe,
                    }),
                }
            mod = self._load_organ()
            spec = mod.ORGAN_SPEC
            triage = classify_target(target_val)
            probe = spec.probe_fn(target_val, triage, {}) if spec.probe_fn else {}
            compiled = spec.compile_fn(target_val, triage, probe, {"cap_id": str(args.get("target_cap_id") or "")})
            return {
                "ok": True,
                "http_status": 200,
                "body": scrub_value({
                    "committed": True,
                    "dry_run": False,
                    "organ_id": organ_id,
                    "target": target_val,
                    "compiled_cap_id": (compiled.get("identity") or {}).get("cap_id") if isinstance(compiled, dict) else getattr(getattr(compiled, "identity", None), "cap_id", ""),
                    "tools_count": len((compiled.get("quintet_contract") or {}).get("tools") or []) if isinstance(compiled, dict) else len(compiled.quintet_contract.tools),
                }),
            }

        if tool_name.startswith("select_"):
            return self.resolve_catalog_entry(args, ("preset_name",))

        mod = self._load_organ()
        spec = mod.ORGAN_SPEC

        if tool_name.endswith("_dependencies"):
            bfilt = str(args.get("binary_filter") or "").lower()
            tools_status = {
                "wakaru": bool(which_tool("wakaru")),
                "ast_grep": bool(which_tool("ast-grep")),
                "fq": bool(which_tool("fq")),
                "grpcurl": bool(which_tool("grpcurl")),
                "bbpb": bool(which_tool("bbpb")),
                "agent_desktop": bool(which_tool("agent-desktop")),
                "adb": bool(which_tool("adb")),
                "rea": bool(which_tool("rea")),
            }
            if bfilt:
                tools_status = {k: v for k, v in tools_status.items() if bfilt in k.lower()}
            return {
                "ok": True,
                "http_status": 200,
                "body": scrub_value({
                    "organ_id": organ_id,
                    "surface_classes": list(spec.surface_classes),
                    "preferred_tier": spec.preferred_tier,
                    "priority": spec.priority,
                    "runtime_tools": tools_status if args.get("check_binaries", True) else {},
                    "species_catalog": self.get_entity_catalog("read", {}) if args.get("include_catalog", True) else [],
                    "oss_engines_supported": self.options.get("oss_engines_supported") or [],
                }),
            }

        target = str(args.get("target") or default_targets.get(organ_id) or "").strip()
        if public_safe:
            ok_url, reason = validate_public_safe_url(target)
            if not ok_url:
                return self._blocked_public_response(organ_id, target, reason)

        t0 = time.monotonic()
        triage = classify_target(target)
        can_h = bool(spec.can_handle(triage)) if spec.can_handle else True
        probe_opts = {"public_safe_only": True} if public_safe else {}
        tok = _PUBLIC_URL_VALIDATOR.set(validate_public_safe_url) if public_safe else None
        try:
            probe = spec.probe_fn(target, triage, probe_opts) if spec.probe_fn else {}
        finally:
            if tok is not None:
                _PUBLIC_URL_VALIDATOR.reset(tok)
        elapsed_ms = round((time.monotonic() - t0) * 1000, 2)

        trimmed_probe: dict[str, Any] = {}
        if isinstance(probe, dict):
            for k, v in probe.items():
                if isinstance(v, list):
                    trimmed_probe[k] = v[:limit]
                else:
                    trimmed_probe[k] = v

        body = {
            "organ_id": organ_id,
            "target": target,
            "can_handle": can_h,
            "surface_class": triage.surface_class,
            "surface_hint": str(args.get("surface_hint") or ""),
            "elapsed_ms": elapsed_ms,
            "probe_keys": list(probe.keys()) if isinstance(probe, dict) else [],
            "probe_data": trimmed_probe if include_details else {"mode": trimmed_probe.get("mode", "")},
        }
        return {"ok": True, "http_status": 200, "body": scrub_value(body)}

    def read_resource(self, uri: str, context: dict[str, Any]) -> dict[str, Any]:
        mod = self._load_organ()
        spec = mod.ORGAN_SPEC
        organ_id = str(self.options.get("organ_id") or spec.organ_id)
        public_safe = bool(context.get("public_safe_only"))
        default_targets = _PUBLIC_SAFE_PROBE_TARGETS if public_safe else _DEFAULT_SAFE_PROBE_TARGETS
        tools_status = {
            "wakaru": bool(which_tool("wakaru")),
            "ast_grep": bool(which_tool("ast-grep")),
            "fq": bool(which_tool("fq")),
            "grpcurl": bool(which_tool("grpcurl")),
            "agent_desktop": bool(which_tool("agent-desktop")),
            "adb": bool(which_tool("adb")),
            "rea": bool(which_tool("rea")),
        }
        return {
            "ok": True,
            "http_status": 200,
            "body": scrub_value({
                "uri": uri,
                "organ_id": organ_id,
                "name": spec.name,
                "surface_classes": list(spec.surface_classes),
                "preferred_tier": spec.preferred_tier,
                "priority": spec.priority,
                "public_safe_only": public_safe,
                "default_probe_target": default_targets.get(organ_id, ""),
                "species_catalog": self.get_entity_catalog("read", {}),
                "runtime_tools": tools_status,
            }),
        }
