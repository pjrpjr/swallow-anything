"""Package CLI entrypoint (`swallow` & `umcp`) wrapping `runtime/bin/umcp`."""

from __future__ import annotations

from importlib.machinery import SourceFileLoader
import importlib.util
from pathlib import Path
import sys
from typing import Sequence


def _load_umcp_module():
    candidates = [
        Path(__file__).resolve().parent.parent / "runtime" / "bin" / "umcp",
        Path(__file__).resolve().parent / "bin" / "umcp",
    ]
    umcp_path = next((p for p in candidates if p.is_file()), None)
    if umcp_path is None:
        raise FileNotFoundError(f"Could not locate runtime/bin/umcp in {[str(p) for p in candidates]}")
    loader = SourceFileLoader("swallow_anything_umcp_cli", str(umcp_path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    if spec is None:
        raise ImportError(f"Failed to construct import spec for {umcp_path}")
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def main(argv: Sequence[str] | None = None) -> int:
    mod = _load_umcp_module()
    args = list(sys.argv[1:] if argv is None else argv)
    return int(mod.main(args))


if __name__ == "__main__":
    raise SystemExit(main())
