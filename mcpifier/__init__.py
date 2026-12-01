"""Universal MCPifier: pure-stdlib capability compiler, C1-C5 runtime shell, and dual projector."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

from .cap_ir import (
    AuthRecoverySpec,
    CapIRError,
    CapManifest,
    DriverSpec,
    IdentitySpec,
    ManifestValidationError,
    QuintetContract,
    QuintetRuntimeShell,
    ReconciliationSpec,
    ResourceSpec,
    SCHEMA_VERSION,
    ToolSpec,
    VerificationSpec,
    atomic_write_json_0600,
    check_manifest,
    check_required_keys,
    coerce_tool_arguments,
    coerce_value,
    collect_session_secrets,
    compute_structural_signature,
    ensure_dir_0700,
    scrub_outbound,
    scrub_string_secrets,
    validate_manifest,
)

if TYPE_CHECKING:
    from .mcp_projector import (
        EXPECTED_KERNEL_SHA256,
        GenericDriverDispatcher,
        LoadedCapPackage,
        MCP_PROTOCOL_VERSION,
        McpHttpHandler,
        McpServerCore,
        ProjectorError,
        ThreadingMcpHttpServer,
        load_package,
        mount_to_store_v2,
        serve_http,
        serve_stdio,
        to_store_v2_card_and_hand,
        verify_against_store_kernel,
    )
    from .triage_swallower import (
        DEFAULT_ORGAN_REGISTRY,
        OrganRegistry,
        OrganSpec,
        SURFACE_CLASSES,
        TriageError,
        TriageResult,
        classify_target,
        discover_organs,
        list_organs,
        register_organ,
        swallow_batch,
        swallow_target,
        unregister_organ,
        verify_package,
    )

__version__ = "1.0.0"

_LAZY_EXPORTS: dict[str, str] = {
    "EXPECTED_KERNEL_SHA256": ".mcp_projector",
    "GenericDriverDispatcher": ".mcp_projector",
    "LoadedCapPackage": ".mcp_projector",
    "MCP_PROTOCOL_VERSION": ".mcp_projector",
    "McpHttpHandler": ".mcp_projector",
    "McpServerCore": ".mcp_projector",
    "ProjectorError": ".mcp_projector",
    "ThreadingMcpHttpServer": ".mcp_projector",
    "load_package": ".mcp_projector",
    "mount_to_store_v2": ".mcp_projector",
    "serve_http": ".mcp_projector",
    "serve_stdio": ".mcp_projector",
    "to_store_v2_card_and_hand": ".mcp_projector",
    "verify_against_store_kernel": ".mcp_projector",
    "DEFAULT_ORGAN_REGISTRY": ".triage_swallower",
    "OrganRegistry": ".triage_swallower",
    "OrganSpec": ".triage_swallower",
    "SURFACE_CLASSES": ".triage_swallower",
    "TriageError": ".triage_swallower",
    "TriageResult": ".triage_swallower",
    "classify_target": ".triage_swallower",
    "discover_organs": ".triage_swallower",
    "list_organs": ".triage_swallower",
    "register_organ": ".triage_swallower",
    "swallow_batch": ".triage_swallower",
    "swallow_target": ".triage_swallower",
    "unregister_organ": ".triage_swallower",
    "verify_package": ".triage_swallower",
}


def __getattr__(name: str) -> Any:
    mod_rel = _LAZY_EXPORTS.get(name)
    if mod_rel is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod = importlib.import_module(mod_rel, __name__)
    val = getattr(mod, name)
    globals()[name] = val
    return val


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


__all__ = [
    "__version__",
    "SCHEMA_VERSION",
    "MCP_PROTOCOL_VERSION",
    "EXPECTED_KERNEL_SHA256",
    "SURFACE_CLASSES",
    "DEFAULT_ORGAN_REGISTRY",
    "CapIRError",
    "ManifestValidationError",
    "ProjectorError",
    "TriageError",
    "IdentitySpec",
    "ToolSpec",
    "ResourceSpec",
    "AuthRecoverySpec",
    "ReconciliationSpec",
    "QuintetContract",
    "DriverSpec",
    "VerificationSpec",
    "CapManifest",
    "LoadedCapPackage",
    "TriageResult",
    "OrganSpec",
    "OrganRegistry",
    "QuintetRuntimeShell",
    "GenericDriverDispatcher",
    "McpServerCore",
    "McpHttpHandler",
    "ThreadingMcpHttpServer",
    "check_manifest",
    "validate_manifest",
    "coerce_value",
    "coerce_tool_arguments",
    "scrub_string_secrets",
    "scrub_outbound",
    "collect_session_secrets",
    "compute_structural_signature",
    "check_required_keys",
    "ensure_dir_0700",
    "atomic_write_json_0600",
    "load_package",
    "serve_stdio",
    "serve_http",
    "to_store_v2_card_and_hand",
    "verify_against_store_kernel",
    "mount_to_store_v2",
    "register_organ",
    "unregister_organ",
    "list_organs",
    "discover_organs",
    "classify_target",
    "swallow_target",
    "swallow_batch",
    "verify_package",
]
