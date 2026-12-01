"""Organ 1: Repo, CLI Binary & OpenAPI / Swagger / GraphQL / Typed REST Swallower (S1 + S2)."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import shlex
import sys
import tempfile
from typing import Any
import urllib.parse

_PROJ = str(Path(__file__).resolve().parent.parent)
if _PROJ not in sys.path:
    sys.path.insert(0, _PROJ)

from organs._common import (
    BaseOrganDriver,
    NODE_BIN,
    analyze_js_with_oss,
    build_base_manifest,
    derive_cap_id,
    find_swallowed_site_dir,
    get_triage_types,
    http_get_json,
    http_get_text,
    http_request,
    infer_shape,
    run_cmd,
    sanitize_read_tool_name,
    scrub_value,
    slugify,
    which_tool,
)

OrganSpec, TriageResult = get_triage_types()

ORGAN_ID = "organ_repo_openapi"
ORGAN_NAME = "Repo, CLI & OpenAPI/GraphQL Organ"
SURFACE_CLASSES = ("S1_CLI", "S2_OPENAPI_SCHEMA", "S3_PUBLIC_HTTP", "S10_SDK_LIBRARY")
PREFERRED_TIER = "D2_HEADLESS_HTTP"
PRIORITY = 92

_FLAG_RE = re.compile(r"^\s*(?:-[A-Za-z0-9],\s*)?(--?[A-Za-z][A-Za-z0-9_-]{1,36})(?:[=\s]+<([^>]+)>|[=\s]+([A-Z0-9_-]{2,20}))?(?:\s{2,}(.*))?$")
_SUBCMD_RE = re.compile(r"^\s{1,6}([a-zA-Z][a-zA-Z0-9:_-]{1,32})\s{2,}(.+)$")
_SAFE_READ_FLAGS = {
    "ffmpeg": ["-version", "-hide_banner"],
    "rea": ["--help"],
    "agent-desktop": ["--help"],
    "craft-anything-cli": ["--help"],
}


def _looks_like_cli(target: str) -> bool:
    t = target.strip()
    if "://" in t or t.startswith(("adb://", "agent-desktop://", "macho://", "apk://")):
        return False
    if t.endswith(".app") or (".app/" in t and "/Contents/" not in t):
        return False
    if t.lower().endswith(
        (".sqlite", ".sqlite3", ".db", ".plist", ".asar", ".csv", ".parquet", ".pb", ".binpb", ".protobin", ".har", ".md", ".markdown", ".apk", ".ipa", ".wxapkg", ".js", ".mjs", ".cjs")
    ):
        return False
    p = Path(t)
    if p.exists() and p.is_file() and os.access(p, os.X_OK):
        return True
    first = shlex.split(t)[0] if t else ""
    if first and which_tool(first):
        return True
    return False


def _looks_like_api_schema(target: str) -> bool:
    low = target.lower()
    if any(k in low for k in ("f-droid.org", ".atom", "arxiv.org", "m.amap.com", "apple-app-site-association", "/parquet?dataset=", "/llms.txt", "/llms-full.txt")):
        return False
    if low.endswith((".md", ".markdown", ".js", ".mjs", ".cjs")):
        return False
    if "/pypi/" in low and (low.endswith("/json") or "/json?" in low or "pypi.org/pypi/" in low):
        return True
    if "pokeapi.co/api/" in low:
        return True
    if any(k in low for k in ("swagger", "openapi", "graphql", "/v2/", "/v3/", "api.", "open-meteo.com", "github.com/")):
        return True
    return False


def _is_github_repo_target(target: str) -> bool:
    low = str(target or "").strip().lower()
    if "github.com/" not in low:
        return False
    segs = [s for s in urllib.parse.urlparse(low).path.split("/") if s]
    return len(segs) >= 2


def can_handle(triage: TriageResult) -> bool:
    t = triage.target.strip()
    low = t.lower()
    if low.endswith(".har") or bool(triage.detected_hints.get("har_path")):
        return True
    if low.startswith(("adb://", "agent-desktop://", "wss://", "ws://", "macho://", "apk://")):
        return False
    if low.endswith((".app", ".sqlite", ".sqlite3", ".db", ".plist", ".asar", ".parquet", ".pb", ".binpb", ".protobin", ".apk", ".ipa", ".wxapkg", ".md", ".markdown", ".js", ".mjs", ".cjs")):
        return False
    if any(k in low for k in ("f-droid.org", "apple-app-site-association", "m.amap.com", "/parquet?dataset=", "/llms.txt", "/llms-full.txt")):
        return False
    if find_swallowed_site_dir(t) is not None and not _is_github_repo_target(t):
        return False
    if triage.surface_class == "S2_OPENAPI_SCHEMA":
        return True
    if _looks_like_cli(t):
        return True
    if _looks_like_api_schema(t):
        return True
    if triage.surface_class == "S1_CLI":
        return True
    return False


def _probe_cli(target: str) -> dict[str, Any]:
    raw_t = target.strip()
    p_cand = Path(os.path.expanduser(raw_t))
    if p_cand.exists() and p_cand.is_file():
        bin_path = str(p_cand)
    else:
        parts = shlex.split(raw_t)
        bin_path = which_tool(parts[0]) or parts[0]
    help_res = run_cmd([bin_path, "--help"], timeout_sec=5.0)
    if not help_res["ok"] and not help_res["stdout"]:
        help_res = run_cmd([bin_path, "-h"], timeout_sec=5.0)
    combined_help = (help_res.get("stdout") or "") + "\n" + (help_res.get("stderr") or "")

    ver_flag = "--version"
    bname_low = Path(bin_path).name.lower()
    if bname_low == "ffmpeg":
        ver_flag = "-version"
    ver_res = run_cmd([bin_path, ver_flag], timeout_sec=4.0)
    ver_line = ((ver_res.get("stdout") or ver_res.get("stderr") or "").splitlines() or [""])[0][:200]

    subcommands: list[dict[str, str]] = []
    flags: list[dict[str, str]] = []
    seen_sub: set[str] = set()
    seen_flags: set[str] = set()
    for line in combined_help.splitlines()[:320]:
        fm = _FLAG_RE.match(line)
        if fm:
            fname = fm.group(1)
            if fname not in seen_flags:
                seen_flags.add(fname)
                arg_hint = fm.group(2) or fm.group(3) or ""
                flags.append(
                    {
                        "flag": fname,
                        "arg_type": "integer" if any(k in arg_hint.lower() for k in ("num", "int", "count", "port")) else ("string" if arg_hint else "boolean"),
                        "description": (fm.group(4) or "").strip()[:120],
                    }
                )
            continue
        sm = _SUBCMD_RE.match(line)
        if sm:
            sc = sm.group(1)
            desc = sm.group(2).strip()
            if sc.lower() not in {"usage", "options", "commands", "examples", "error", bname_low} and sc not in seen_sub:
                seen_sub.add(sc)
                subcommands.append({"id": sc, "name": sc, "description": desc[:140]})

    # Secondary deep probe for multimedia / capability CLIs + optional AST analysis on script CLIs
    oss_engines = ["cli_help_introspector"]
    extra_probe: dict[str, Any] = {}
    bname = Path(bin_path).name
    if bname == "ffmpeg":
        enc = run_cmd([bin_path, "-hide_banner", "-encoders"], timeout_sec=4.0)
        extra_probe["encoder_count"] = len([ln for ln in (enc.get("stdout") or "").splitlines() if ln.startswith(" V") or ln.startswith(" A")])
    elif bname == "rea":
        caps = run_cmd([bin_path, "capabilities"], timeout_sec=5.0)
        if caps.get("stdout"):
            extra_probe["capabilities_preview"] = caps["stdout"][:600]
    elif bname == "agent-desktop":
        st = run_cmd([bin_path, "status"], timeout_sec=4.0)
        if st.get("stdout"):
            extra_probe["status_preview"] = st["stdout"][:500]
        oss_engines.append("agent-desktop")

    try:
        bp = Path(bin_path)
        if bp.is_file() and bp.stat().st_size <= 65_000:
            raw_head = bp.read_bytes()[:4096]
            if b"node" in raw_head or bp.suffix in (".js", ".mjs", ".cjs"):
                ast_info = analyze_js_with_oss(bp.read_text(encoding="utf-8", errors="replace"), allow_wakaru=False)
                oss_engines.extend(ast_info.get("engines") or [])
    except Exception:
        pass

    return {
        "mode": "cli",
        "binary": bin_path,
        "binary_name": bname,
        "version_line": ver_line,
        "help_excerpt": combined_help[:2400],
        "subcommands": subcommands[:40],
        "flags": flags[:30],
        "extra": extra_probe,
        "oss_engines_used": sorted(set(oss_engines)),
    }


def _extract_openapi_ops(spec: dict[str, Any], base_url: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
    resolved_base = base_url
    servers = spec.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict) and servers[0].get("url"):
        su = str(servers[0]["url"])
        if su.startswith("http"):
            resolved_base = su.rstrip("/")
        elif su.startswith("/") and base_url:
            p = urllib.parse.urlparse(base_url)
            resolved_base = f"{p.scheme}://{p.netloc}{su.rstrip('/')}"
    elif spec.get("host"):
        scheme = "https"
        schemes = spec.get("schemes") or []
        if isinstance(schemes, list) and "https" not in schemes and schemes:
            scheme = str(schemes[0])
        bp = str(spec.get("basePath") or "").rstrip("/")
        resolved_base = f"{scheme}://{spec['host']}{bp}"

    spec_security = spec.get("security")
    reads: list[dict[str, Any]] = []
    writes: list[dict[str, Any]] = []
    paths = spec.get("paths") or {}
    if isinstance(paths, dict):
        for path, methods in list(paths.items())[:250]:
            if not isinstance(methods, dict):
                continue
            for method, op in methods.items():
                m = method.upper()
                if m not in {"GET", "POST", "PUT", "PATCH", "DELETE"} or not isinstance(op, dict):
                    continue
                op_id = str(op.get("operationId") or f"{m.lower()}_{path}").strip()
                params = []
                default_qs: dict[str, str] = {}
                for pr in (op.get("parameters") or [])[:8]:
                    if isinstance(pr, dict) and pr.get("name"):
                        schema = pr.get("schema") or {}
                        ptype = schema.get("type") or pr.get("type") or "string"
                        if ptype not in {"string", "integer", "number", "boolean", "array", "object"}:
                            ptype = "string"
                        enum_vals = schema.get("enum") or pr.get("enum") or ((schema.get("items") or {}).get("enum") if isinstance(schema.get("items"), dict) else None)
                        has_spec_default = ("default" in schema) or ("default" in pr) or bool(isinstance(enum_vals, list) and enum_vals)
                        dval = schema.get("default") if "default" in schema else pr.get("default")
                        if dval is None and isinstance(enum_vals, list) and enum_vals:
                            dval = enum_vals[0]
                        if pr.get("in") == "query" and dval is not None and (pr.get("required") or enum_vals):
                            default_qs[str(pr["name"])] = str(dval)
                        params.append(
                            {
                                "name": str(pr["name"]),
                                "in": str(pr.get("in") or "query"),
                                "required": bool(pr.get("required", False)),
                                "type": ptype,
                                "has_spec_default": has_spec_default,
                                "description": str(pr.get("description") or "")[:100],
                            }
                        )
                low_p = f"{str(path).lower()} {op_id.lower()}"
                op_sec = op.get("security")
                score = 0
                if op_sec == []:
                    score += 100
                elif op_sec is not None and len(op_sec) > 0:
                    score -= 60
                elif spec_security:
                    score -= 30
                if "{" not in str(path):
                    score += 30
                if not any(p["required"] for p in params):
                    score += 20
                if re.search(r"/(notifications?|settings?|billing|usage|whoami|oauth|token|auth|login|account|admin|webhook|metrics|private|secrets?|keys?|user/|mcp\b)", low_p):
                    score -= 80
                if re.search(r"/(trending|quicksearch|models|datasets|spaces|tags|docs|public|health|status|search|items|pet|store/inventory|users|posts|comments|catalog|list)", low_p):
                    score += 25
                entry = {
                    "operation_id": slugify(op_id, max_len=60),
                    "raw_id": op_id,
                    "method": m,
                    "path": str(path),
                    "summary": str(op.get("summary") or op.get("description") or f"{m} {path}")[:140],
                    "params": params,
                    "default_query": default_qs,
                    "has_path_param": "{" in str(path),
                    "public_score": score,
                }
                if m == "GET":
                    reads.append(entry)
                else:
                    writes.append(entry)
    reads.sort(key=lambda e: (-int(e.get("public_score", 0)), bool(e.get("has_path_param")), len(str(e.get("path", "")))))
    return reads, writes, resolved_base


def _probe_graphql(url: str) -> dict[str, Any] | None:
    query = {
        "query": (
            "{ __schema { queryType { name fields { name description args { name type { kind } } "
            "type { name kind ofType { name kind ofType { name kind } } } } } "
            "types { name kind fields { name type { kind ofType { kind } } } } "
            "mutationType { name fields { name } } } }"
        )
    }
    res = http_request(url, method="POST", json_body=query, timeout_sec=6.0)
    data = res.get("json")
    if isinstance(data, dict) and isinstance(data.get("data"), dict) and data["data"].get("__schema"):
        schema = data["data"]["__schema"]
        qfields = ((schema.get("queryType") or {}).get("fields") or [])[:40]
        mfields = ((schema.get("mutationType") or {}).get("fields") or [])[:20]

        types_by_name: dict[str, list[dict[str, Any]]] = {}
        types_by_low: dict[str, list[dict[str, Any]]] = {}
        for t in (schema.get("types") or []):
            if not isinstance(t, dict) or not t.get("name") or str(t["name"]).startswith("__"):
                continue
            if t.get("kind") == "OBJECT" and isinstance(t.get("fields"), list):
                types_by_name[str(t["name"])] = t["fields"]
                types_by_low[str(t["name"]).lower()] = t["fields"]

        def _extract_subfields(tref: Any, qname: str) -> list[str]:
            tname = None
            cur = tref
            for _ in range(4):
                if not isinstance(cur, dict):
                    break
                if cur.get("name"):
                    tname = str(cur["name"])
                    break
                cur = cur.get("ofType")
            flds = types_by_name.get(tname or "")
            if not flds:
                ql = qname.lower()
                cands = [ql, ql[:-3] + "y" if ql.endswith("ies") else ql.rstrip("s")]
                for c in cands:
                    if c in types_by_low:
                        flds = types_by_low[c]
                        break
            if isinstance(flds, list) and flds:
                scalars: list[str] = []
                for sf in flds:
                    if not isinstance(sf, dict) or not sf.get("name"):
                        continue
                    st = sf.get("type") or {}
                    sk = st.get("kind")
                    ok = (st.get("ofType") or {}).get("kind")
                    if sk == "SCALAR" or (sk == "NON_NULL" and ok == "SCALAR"):
                        scalars.append(str(sf["name"]))
                return (scalars or ["__typename"])[:4]
            return []

        queries = []
        for f in qfields:
            if not isinstance(f, dict) or not f.get("name"):
                continue
            qname = f["name"]
            args_list = [a for a in (f.get("args") or []) if isinstance(a, dict)]
            has_req_arg = any((a.get("type") or {}).get("kind") == "NON_NULL" for a in args_list)
            subf = _extract_subfields(f.get("type"), qname)
            sel = " ".join(subf) if subf else "__typename"
            sample_q = f"{{ {qname} {{ {sel} }} }}"
            queries.append({
                "id": qname,
                "name": qname,
                "args": [a["name"] for a in args_list if a.get("name")],
                "has_required_arg": has_req_arg,
                "subfields": subf,
                "sample_query": sample_q,
                "description": (f.get("description") or "")[:120],
            })
        queries.sort(key=lambda item: (1 if item["has_required_arg"] else 0, len(item["args"])))
        mutations = [{"id": f["name"], "name": f["name"]} for f in mfields if isinstance(f, dict) and f.get("name")]
        return {
            "mode": "graphql",
            "endpoint": url,
            "queries": queries,
            "mutations": mutations,
            "shape": infer_shape(schema),
            "oss_engines_used": ["graphql_introspection"],
        }
    return None


def _extract_github_html_and_readme(owner: str, repo: str, *, include_manifests: bool = True, fast_readback: bool = False) -> dict[str, Any]:
    """Fetch GitHub HTML page + raw README/manifest files without hitting rate-limited api.github.com."""
    html_url = f"https://github.com/{owner}/{repo}"
    raw_base = f"https://raw.githubusercontent.com/{owner}/{repo}"
    if fast_readback:
        targets: dict[str, tuple[str, int]] = {
            "readme_head": (f"{raw_base}/HEAD/README.md", 64_000),
        }
        req_timeout = 2.0
    else:
        targets = {
            "html": (html_url, 400_000),
            "readme_head": (f"{raw_base}/HEAD/README.md", 220_000),
        }
        if include_manifests:
            for mf in ("pyproject.toml", "Cargo.toml", "HARNESS.md", "package.json"):
                targets[f"mf:{mf}"] = (f"{raw_base}/HEAD/{mf}", 48_000)
        req_timeout = 3.0

    def _fetch_one(item: tuple[str, tuple[str, int]]) -> tuple[str, dict[str, Any]]:
        k, (u, mb) = item
        return k, http_request(u, timeout_sec=req_timeout, max_bytes=mb)

    fetched: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=max(1, min(6, len(targets)))) as pool:
        for k, res in pool.map(_fetch_one, targets.items()):
            fetched[k] = res

    readme_res = fetched.get("readme_head") or {}
    readme_text = str(readme_res.get("text") or "") if readme_res.get("ok") else ""
    if not readme_text and not fast_readback:
        for br in ("main", "master"):
            rr = http_request(f"{raw_base}/{br}/README.md", timeout_sec=3.0, max_bytes=220_000)
            if rr.get("ok") and rr.get("text"):
                readme_text = str(rr["text"])
                break

    html_res = fetched.get("html") or {}
    html_text = str(html_res.get("text") or "")
    title_m = re.search(r"<title[^>]*>(.*?)</title>", html_text, re.IGNORECASE | re.DOTALL)
    title_str = " ".join(title_m.group(1).split())[:160] if title_m else f"{owner}/{repo}"
    desc_m = re.search(r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']{1,300})["\']', html_text, re.IGNORECASE)
    if not desc_m:
        desc_m = re.search(r'<meta[^>]+content=["\']([^"\']{1,300})["\'][^>]+name=["\']description["\']', html_text, re.IGNORECASE)
    desc_str = " ".join(desc_m.group(1).split()) if desc_m else ""

    files: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    # Extract tree/blob links and embedded JSON tree items from GitHub HTML
    tree_pat = re.compile(rf'href="/{re.escape(owner)}/{re.escape(repo)}/(blob|tree)/[^/]+/([^"?#]+)"')
    for kind, fpath in tree_pat.findall(html_text):
        clean_p = urllib.parse.unquote(fpath).strip("/")
        if clean_p and "/" not in clean_p and clean_p not in seen_paths:
            seen_paths.add(clean_p)
            files.append({"id": clean_p, "name": clean_p, "type": "dir" if kind == "tree" else "file"})
    for m in re.finditer(r'"name":"([^"/\\]{1,64})","path":"([^"/\\]{1,64})","contentType":"(file|directory)"', html_text):
        nm, pth, ct = m.group(1), m.group(2), m.group(3)
        if pth not in seen_paths:
            seen_paths.add(pth)
            files.append({"id": pth, "name": nm, "type": "dir" if ct == "directory" else "file"})

    manifest_snippets: dict[str, str] = {}
    for k, mres in fetched.items():
        if k.startswith("mf:") and mres.get("ok") and mres.get("text"):
            fname = k[3:]
            manifest_snippets[fname] = str(mres["text"])[:1600]
            if fname not in seen_paths:
                seen_paths.add(fname)
                files.append({"id": fname, "name": fname, "type": "file"})

    if readme_text and "README.md" not in seen_paths:
        seen_paths.add("README.md")
        files.insert(0, {"id": "README.md", "name": "README.md", "type": "file"})

    headings: list[str] = []
    for line in (readme_text + "\n" + manifest_snippets.get("HARNESS.md", "")).splitlines()[:500]:
        hm = re.match(r"^\s{0,3}(#{1,3})\s+(.+?)\s*$", line)
        if hm:
            htxt = re.sub(r"[`*_\[\]]", "", hm.group(2)).strip()[:120]
            if htxt and htxt not in headings:
                headings.append(htxt)
                if len(headings) >= 30:
                    break

    cli_flags: list[str] = []
    for fm in re.finditer(r"(?<![A-Za-z0-9-])(--[a-zA-Z0-9][a-zA-Z0-9_-]{1,36})", readme_text[:100_000]):
        fl = fm.group(1)
        if fl not in cli_flags:
            cli_flags.append(fl)
            if len(cli_flags) >= 40:
                break

    return {
        "html_status": html_res.get("http_status", 0),
        "title": title_str,
        "description": desc_str,
        "files": files[:40],
        "readme_headings": headings,
        "cli_flags": cli_flags,
        "readme_excerpt": readme_text[:2400],
        "manifest_files": sorted(manifest_snippets.keys()),
        "manifest_snippets": manifest_snippets,
    }


def _probe_github_repo(url: str, *, fast_readback: bool = False) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(url)
    parts = [p for p in parsed.path.strip("/").split("/") if p]
    owner, repo = parts[0], parts[1].removesuffix(".git")
    api_url = f"https://api.github.com/repos/{owner}/{repo}"
    if fast_readback:
        fb = _extract_github_html_and_readme(owner, repo, include_manifests=False, fast_readback=True)
        meta: Any = {}
        tree: Any = []
        res: dict[str, Any] = {"http_status": 403}
    else:
        with ThreadPoolExecutor(max_workers=3) as pool:
            f_meta = pool.submit(http_get_json, api_url, timeout_sec=3.2)
            f_tree = pool.submit(http_get_json, f"{api_url}/contents", timeout_sec=3.2)
            f_fb = pool.submit(_extract_github_html_and_readme, owner, repo, include_manifests=True)
            meta, res = f_meta.result()
            tree, tree_res = f_tree.result()
            fb = f_fb.result()

    api_status = int(res.get("http_status") or 0)
    api_ok = (api_status == 200 and isinstance(meta, dict) and bool(meta.get("full_name")))
    api_files = [
        {"id": item.get("path", ""), "name": item.get("name", ""), "type": item.get("type", "")}
        for item in (tree if isinstance(tree, list) else [])[:30]
        if isinstance(item, dict) and item.get("path")
    ]
    merged_files: list[dict[str, Any]] = []
    seen: set[str] = set()
    for f in api_files + (fb.get("files") or []):
        fid = str(f.get("id") or f.get("name") or "")
        if fid and fid not in seen:
            seen.add(fid)
            merged_files.append(f)

    oss_engines: list[str] = []
    if api_ok and api_status not in (403, 429):
        oss_engines.append("github_api")
    if not api_ok or api_status in (403, 429) or fb.get("readme_headings") or fb.get("files"):
        oss_engines.append("github_raw_html_fallback")

    return {
        "mode": "github_repo",
        "owner": owner,
        "repo": repo,
        "api_url": api_url,
        "html_url": f"https://github.com/{owner}/{repo}",
        "repo_meta": scrub_value({
            "full_name": (meta or {}).get("full_name") if api_ok else f"{owner}/{repo}",
            "description": ((meta or {}).get("description") if api_ok else "") or fb.get("description") or fb.get("title") or "",
            "default_branch": (meta or {}).get("default_branch", "HEAD") if api_ok else "HEAD",
            "stargazers_count": (meta or {}).get("stargazers_count", 0) if api_ok else 0,
            "http_status": api_status if api_ok else (fb.get("html_status") or 200),
            "api_rate_limited": api_status in (403, 429) or not api_ok,
        }),
        "files": merged_files[:35],
        "readme_headings": fb.get("readme_headings") or [],
        "cli_flags": fb.get("cli_flags") or [],
        "readme_excerpt": fb.get("readme_excerpt") or "",
        "manifest_files": fb.get("manifest_files") or [],
        "oss_engines_used": oss_engines or ["github_raw_html_fallback"],
    }


_HAR_SENSITIVE_HEADER_RE = re.compile(r"(?i)^(authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|proxy-authorization)$")


def _probe_har_file(har_path: str) -> dict[str, Any]:
    """Convert HAR 1.2 traffic capture to OpenAPI via har-to-openapi + pure-Python HAR entry fallback."""
    p = Path(os.path.expanduser(har_path)).resolve()
    raw_har = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    entries = ((raw_har.get("log") or {}).get("entries") or []) if isinstance(raw_har, dict) else []

    oss_engines: list[str] = []
    openapi_doc: dict[str, Any] = {}
    har_cli = str(NODE_BIN / "har-to-openapi")
    if not Path(har_cli).exists():
        har_cli = which_tool("har-to-openapi") or ""
    if har_cli and Path(har_cli).exists():
        with tempfile.TemporaryDirectory(prefix="umcp_har_") as td:
            out_oa = Path(td) / "openapi.json"
            hr = run_cmd(
                [har_cli, str(p), "-f", "json", "--force-all-requests-in-same-spec", "-o", str(out_oa)],
                timeout_sec=8.0,
            )
            oss_engines.append("har-to-openapi")
            if out_oa.is_file():
                try:
                    openapi_doc = json.loads(out_oa.read_text(encoding="utf-8"))
                except Exception:
                    openapi_doc = {}
            elif hr.get("stdout", "").lstrip().startswith("{"):
                try:
                    openapi_doc = json.loads(hr["stdout"])
                except Exception:
                    openapi_doc = {}

    # Pure-Python HAR entry & auth-header slicer (always runs to capture auth header metadata safely)
    oss_engines.append("har_entry_slicer")
    synthesized_paths: dict[str, Any] = {}
    auth_headers: list[dict[str, Any]] = []
    seen_auth: set[tuple[str, str]] = set()
    entry_summaries: list[dict[str, Any]] = []
    hosts: list[str] = []

    for ent in entries[:80]:
        if not isinstance(ent, dict):
            continue
        req = ent.get("request") or {}
        resp = ent.get("response") or {}
        method = str(req.get("method") or "GET").upper()
        url = str(req.get("url") or "")
        if not url:
            continue
        pu = urllib.parse.urlparse(url)
        if pu.netloc and pu.netloc not in hosts:
            hosts.append(pu.netloc)
        rpath = pu.path or "/"
        status = int(resp.get("status") or 0)
        entry_summaries.append({
            "id": f"{method.lower()}_{slugify(rpath, max_len=40)}",
            "method": method,
            "host": pu.netloc,
            "path": rpath,
            "status": status,
            "mime_type": str(((resp.get("content") or {}).get("mimeType")) or ""),
            "query_keys": [str(q.get("name")) for q in (req.get("queryString") or []) if isinstance(q, dict) and q.get("name")],
        })
        for hdr in (req.get("headers") or []):
            if not isinstance(hdr, dict):
                continue
            hname = str(hdr.get("name") or "").strip()
            hval = str(hdr.get("value") or "").strip()
            if not hname:
                continue
            is_auth = bool(_HAR_SENSITIVE_HEADER_RE.match(hname) or "token" in hname.lower() or "key" in hname.lower() or "auth" in hname.lower())
            if is_auth or hname.lower().startswith("x-"):
                scheme_hint = hval.split(" ", 1)[0] if (is_auth and " " in hval) else ("redacted_auth" if is_auth else hval[:40])
                sig = (hname.lower(), rpath)
                if sig not in seen_auth:
                    seen_auth.add(sig)
                    auth_headers.append({
                        "header_name": hname,
                        "is_auth": is_auth,
                        "scheme_hint": "[REDACTED]" if (is_auth and scheme_hint not in ("Bearer", "Basic", "Token")) else scheme_hint,
                        "path": rpath,
                        "method": method,
                    })
        # Pure-Python OpenAPI fallback synthesis per path+method
        path_bucket = synthesized_paths.setdefault(rpath, {})
        if method.lower() not in path_bucket:
            q_params = [
                {"name": str(q.get("name")), "in": "query", "required": False, "schema": {"type": "string"}}
                for q in (req.get("queryString") or []) if isinstance(q, dict) and q.get("name")
            ]
            path_bucket[method.lower()] = {
                "operationId": slugify(f"{method}_{rpath}", max_len=50),
                "summary": f"{method} {rpath} (HAR status {status})",
                "parameters": q_params,
                "responses": {str(status or 200): {"description": "Captured HAR response"}},
            }

    if not isinstance(openapi_doc, dict) or not (openapi_doc.get("paths")):
        openapi_doc = {
            "openapi": "3.0.0",
            "info": {"title": f"{p.stem} HAR OpenAPI", "version": "1.0.0"},
            "servers": [{"url": f"https://{hosts[0]}"}] if hosts else [],
            "paths": synthesized_paths,
        }

    base_url = f"https://{hosts[0]}" if hosts else ""
    reads, writes, resolved_base = _extract_openapi_ops(openapi_doc, base_url)
    schemas = list(((openapi_doc.get("components") or {}).get("schemas") or {}).keys())[:30]
    return scrub_value({
        "mode": "har_openapi",
        "har_path": str(p),
        "title": str(((openapi_doc.get("info") or {}).get("title")) or f"{p.stem} HAR OpenAPI"),
        "openapi_version": str(openapi_doc.get("openapi") or "3.0.0"),
        "base_url": resolved_base or base_url,
        "hosts": hosts,
        "read_ops": reads[:40],
        "write_ops": writes[:30],
        "schemas": schemas,
        "auth_headers": auth_headers[:30],
        "entries": entry_summaries[:50],
        "total_paths": len(openapi_doc.get("paths") or {}),
        "oss_engines_used": sorted(set(oss_engines)),
    })


def _verify_openapi_public_reads(reads: list[dict[str, Any]], base_url: str) -> list[dict[str, Any]]:
    candidates = [
        r for r in reads
        if not r.get("has_path_param")
        and all((not p.get("required")) or (p.get("name") in (r.get("default_query") or {})) for p in (r.get("params") or []))
    ][:6]
    if not candidates or not base_url:
        return reads

    def _check_one(rop: dict[str, Any]) -> tuple[str, int]:
        rel = str(rop.get("path") or "/")
        dq = rop.get("default_query") or {}
        if dq and "?" not in rel:
            rel = f"{rel}?{urllib.parse.urlencode(dq)}"
        url = rel if rel.startswith("http") else f"{base_url.rstrip('/')}/{rel.lstrip('/')}"
        res = http_request(url, method="GET", timeout_sec=3.5, max_bytes=250_000)
        return str(rop.get("operation_id") or ""), int(res.get("http_status") or 0)

    statuses: dict[str, int] = {}
    with ThreadPoolExecutor(max_workers=min(5, len(candidates))) as pool:
        for oid, st in pool.map(_check_one, candidates):
            statuses[oid] = st

    verified: list[dict[str, Any]] = []
    untested: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    for r in reads:
        oid = str(r.get("operation_id") or "")
        st = statuses.get(oid)
        if st is None:
            untested.append(r)
        elif 200 <= st < 300:
            r["verified_public"] = True
            r["verified_status"] = st
            verified.append(r)
        else:
            r["verified_public"] = False
            r["verified_status"] = st
            rejected.append(r)
    return verified + untested + rejected


def _probe_http_openapi_or_rest(target: str) -> dict[str, Any]:
    low = target.lower()
    if "github.com/" in low and "api.github.com" not in low and not low.endswith((".json", ".yaml", ".yml")):
        parts = [p for p in urllib.parse.urlparse(target).path.strip("/").split("/") if p]
        if len(parts) >= 2 and parts[1] != ".well-known":
            return _probe_github_repo(target)

    if "graphql" in low:
        gql = _probe_graphql(target)
        if gql:
            return gql

    # Single initial fetch of target first to reuse JSON/HTML and avoid slow sequential redundant calls
    parsed = urllib.parse.urlparse(target)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    first_res = http_request(target, method="GET", timeout_sec=7.0, max_bytes=12_000_000)
    first_js = first_res.get("json")
    if isinstance(first_js, dict) and ("paths" in first_js or "openapi" in first_js or "swagger" in first_js):
        reads, writes, resolved_base = _extract_openapi_ops(first_js, origin)
        eff_base = resolved_base or origin
        reads = _verify_openapi_public_reads(reads, eff_base)
        return {
            "mode": "openapi",
            "spec_url": target,
            "openapi_version": str(first_js.get("openapi") or first_js.get("swagger") or "3.0"),
            "title": str(((first_js.get("info") or {}).get("title")) or parsed.netloc),
            "base_url": eff_base,
            "read_ops": reads[:60],
            "write_ops": writes[:40],
            "total_paths": len(first_js.get("paths") or {}),
            "oss_engines_used": ["openapi_schema_extractor"],
        }

    # Skip OpenAPI suffix discovery when parameterized endpoint already returned live API JSON
    skip_suffix_discovery = bool(parsed.query and first_res.get("ok") and isinstance(first_js, (dict, list)))
    if not skip_suffix_discovery and not low.endswith((".json", ".yaml", ".yml")):
        discovery_urls = [
            f"{origin}/openapi.json",
            f"{origin}/swagger.json",
            f"{origin}/v2/swagger.json",
        ]
        with ThreadPoolExecutor(max_workers=3) as pool:
            disc_results = list(pool.map(lambda u: (u, http_request(u, method="GET", timeout_sec=3.5, max_bytes=12_000_000)), discovery_urls))
        for curl_url, res in disc_results:
            js = res.get("json")
            if isinstance(js, dict) and ("paths" in js or "openapi" in js or "swagger" in js):
                reads, writes, resolved_base = _extract_openapi_ops(js, origin)
                eff_base = resolved_base or origin
                reads = _verify_openapi_public_reads(reads, eff_base)
                return {
                    "mode": "openapi",
                    "spec_url": curl_url,
                    "openapi_version": str(js.get("openapi") or js.get("swagger") or "3.0"),
                    "title": str(((js.get("info") or {}).get("title")) or parsed.netloc),
                    "base_url": eff_base,
                    "read_ops": reads[:60],
                    "write_ops": writes[:40],
                    "total_paths": len(js.get("paths") or {}),
                    "oss_engines_used": ["openapi_schema_extractor"],
                }

    # Discover linked openapi/swagger spec URL inside HTML docs
    if "/graphql" not in low:
        text0 = str(first_res.get("text") or "")
        for m_spec in re.findall(r'https?://[^\s"\'<>]+(?:openapi|swagger)[^\s"\'<>]*\.(?:json|ya?ml)', text0)[:3]:
            spec_res = http_request(m_spec, method="GET", timeout_sec=5.0, max_bytes=12_000_000)
            sjs = spec_res.get("json")
            if isinstance(sjs, dict) and ("paths" in sjs or "openapi" in sjs or "swagger" in sjs):
                reads, writes, resolved_base = _extract_openapi_ops(sjs, origin)
                eff_base = resolved_base or origin
                reads = _verify_openapi_public_reads(reads, eff_base)
                return {
                    "mode": "openapi",
                    "spec_url": m_spec,
                    "openapi_version": str(sjs.get("openapi") or sjs.get("swagger") or "3.1"),
                    "title": str(((sjs.get("info") or {}).get("title")) or parsed.netloc),
                    "base_url": eff_base,
                    "read_ops": reads[:60],
                    "write_ops": writes[:40],
                    "total_paths": len(sjs.get("paths") or {}),
                    "oss_engines_used": ["openapi_schema_extractor"],
                }

    # Typed REST API fallback (reuse initial response when sample_url == target)
    sample_url = target
    api_paths: list[str] = []
    if "open-meteo.com" in low and "?" not in low:
        sample_url = "https://api.open-meteo.com/v1/forecast?latitude=35.6762&longitude=139.6503&current_weather=true"
    elif "huggingface.co" in low and "/api/" not in low:
        sample_url = "https://huggingface.co/api/models?limit=5"
    else:
        txt0 = str(first_res.get("text") or "")
        if txt0 and not first_js:
            api_paths = sorted(set(re.findall(r"(/api/[a-zA-Z0-9_/-]{2,40})", txt0)))[:20]
            if api_paths and "?" not in target:
                sample_url = f"{origin}{api_paths[0]}"
    sample_res = first_res if sample_url == target else http_request(sample_url, method="GET", timeout_sec=6.0)
    sample_json = sample_res.get("json")
    qs_dict = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlparse(sample_url).query).items() if v}
    is_pypi = "pypi.org/pypi/" in low and isinstance(sample_json, dict)
    is_pokeapi = "pokeapi.co/api/" in low and isinstance(sample_json, dict)
    engines = ["typed_rest_prober"]
    extra_rest: dict[str, Any] = {}
    if is_pypi:
        engines.append("pypi_warehouse_json")
        pinfo = sample_json.get("info") if isinstance(sample_json.get("info"), dict) else {}
        prel = sample_json.get("releases") if isinstance(sample_json.get("releases"), dict) else {}
        rel_keys = list(prel.keys())[-15:]
        deps = [str(d) for d in (pinfo.get("requires_dist") or [])[:20]]
        extra_rest = {
            "rest_flavor": "pypi_warehouse",
            "package_name": str(pinfo.get("name") or "fastapi"),
            "version": str(pinfo.get("version") or ""),
            "releases_recent": rel_keys,
            "requires_dist": deps,
        }
    elif is_pokeapi:
        engines.append("hypermedia_link_follower")
        abilities = [
            {"name": (a.get("ability") or {}).get("name"), "url": (a.get("ability") or {}).get("url")}
            for a in (sample_json.get("abilities") or [])[:10] if isinstance(a, dict)
        ]
        types = [(t.get("type") or {}).get("name") for t in (sample_json.get("types") or []) if isinstance(t, dict)]
        species_url = str((sample_json.get("species") or {}).get("url") or "")
        extra_rest = {
            "rest_flavor": "pokeapi_hypermedia",
            "pokemon": str(sample_json.get("name") or "pikachu"),
            "abilities": abilities,
            "types": types,
            "species_url": species_url,
        }
    return {
        "mode": "typed_rest",
        "base_url": origin,
        "sample_url": sample_url,
        "query_params": qs_dict,
        "discovered_paths": api_paths,
        "http_status": sample_res.get("http_status") or first_res.get("http_status", 0),
        "sample_shape": infer_shape(sample_json if sample_json is not None else (sample_res.get("text") or first_res.get("text") or "")[:1200]),
        "sample_keys": list(sample_json.keys())[:25] if isinstance(sample_json, dict) else [],
        "doc_excerpt": ((first_res.get("text") or "")[:1000]),
        "extra_rest": extra_rest,
        "oss_engines_used": engines,
    }


def probe_target(target: str, triage: TriageResult, options: dict[str, Any] | None = None) -> dict[str, Any]:
    raw = target.strip()
    public_safe = bool((options or {}).get("public_safe_only"))
    if public_safe:
        if not raw.lower().startswith(("http://", "https://")) or raw.lower().endswith(".har"):
            return scrub_value({
                "mode": "blocked_local_path",
                "target": raw[:200],
                "error": "PUBLIC_SSRF_LFI_BLOCKED",
            })
        return scrub_value(_probe_http_openapi_or_rest(raw))
    if raw.lower().endswith(".har") or bool(triage.detected_hints.get("har_path")):
        hpath = str(triage.detected_hints.get("har_path") or triage.detected_hints.get("path") or raw)
        return scrub_value(_probe_har_file(hpath))
    if _looks_like_cli(raw):
        return scrub_value(_probe_cli(raw))
    return scrub_value(_probe_http_openapi_or_rest(raw))


def compile_target(
    target: str,
    triage: TriageResult,
    probe_data: dict[str, Any],
    options: dict[str, Any] | None = None,
) -> dict[str, Any]:
    opts = options or {}
    cap_id = derive_cap_id(target, opts)
    mode = str(probe_data.get("mode") or "typed_rest")

    oss_engines = list(probe_data.get("oss_engines_used") or [])

    if mode == "cli":
        bname = str(probe_data.get("binary_name") or Path(target).name)
        b_slug = sanitize_read_tool_name(bname, max_len=28, fallback="cli_tool")
        bin_path = str(probe_data.get("binary") or target)
        subs = probe_data.get("subcommands") or []
        flags_list = probe_data.get("flags") or []
        catalog = [
            {
                "id": f"subcmd:{s['id']}",
                "name": f"{s['id']}: {s['description'][:42]}".rstrip(": ") if s.get("description") else f"subcommand {s['id']}",
                "description": s.get("description", ""),
            }
            for s in subs[:25]
        ] if subs else [
            {"id": "subcmd:version", "name": f"{bname} version", "description": "Inspect binary version & build flags"},
            {"id": "subcmd:help", "name": f"{bname} help", "description": "Inspect CLI help sections & flags"},
        ]
        default_sub = str(subs[0]["id"]) if subs else "version"
        title = str(opts.get("title") or f"{bname} CLI Capability")
        read_uri = f"causal://{cap_id}/cli_surface"
        tools = [
            {
                "name": f"inspect_{b_slug}_surface",
                "description": f"Run live read-only inspection on {bname} (--version/--help/capabilities/subcommands) with line slicing",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "section": {"type": "string", "description": "help, version, formats, codecs, skills, or subcommand", "default": "summary"},
                        "limit": {"type": "integer", "description": "Max output lines or items", "default": 25},
                        "include_details": {"type": "boolean", "description": "Include full help/flag metadata", "default": True},
                    },
                },
            },
            {
                "name": f"list_{b_slug}_flags",
                "description": f"List and filter parsed CLI option flags and argument types for {bname}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "flag_filter": {"type": "string", "description": "Optional substring filter over CLI option names", "default": ""},
                        "arg_type": {"type": "string", "description": "Optional type filter: all, string, integer, boolean", "default": "all"},
                    },
                },
            },
            {
                "name": f"inspect_{b_slug}_subcommand_help",
                "description": f"Run live --help on a specific {bname} subcommand ({default_sub}) and return its exact flags & usage",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "command_name": {"type": "string", "description": "Subcommand to inspect via --help", "default": default_sub},
                        "max_lines": {"type": "integer", "description": "Max help lines to return", "default": 30},
                    },
                    "required": ["command_name"],
                },
            },
            {
                "name": f"resolve_{b_slug}_subcommand",
                "description": f"Disambiguate and inspect a specific {bname} subcommand/capability before invocation",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "disambiguate_on": ["subcommand"],
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "subcommand": {"type": "string", "default": str(catalog[0]["id"]), "description": "Subcommand or capability id/name"},
                        "limit": {"type": "integer", "default": 20},
                    },
                    "required": ["subcommand"],
                },
            },
            {
                "name": f"stage_{slugify(bname, max_len=24)}_command",
                "description": f"Stage a bounded {bname} invocation command plan (C3 stage -> commit interlock, dry-run guarded)",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "subcommand": {"type": "string", "description": "Subcommand or operation name", "default": default_sub},
                        "args_json": {"type": "string", "description": "JSON list of string arguments", "default": "[]"},
                        "working_dir": {"type": "string", "description": "Optional working directory for staged invocation", "default": "."},
                    },
                    "required": ["subcommand"],
                },
            },
        ]
        return build_base_manifest(
            cap_id=cap_id,
            title=title,
            source_kind="cli",
            target_ref=target,
            gate="01 工具",
            preferred_tier="D1_CLI_LOCAL",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[
                {"uri": read_uri, "name": f"{bname} CLI Surface", "desc": f"Live parsed CLI help, version, flags & subcommands for {bname}"},
            ],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={
                "mode": "cli",
                "binary": bin_path,
                "binary_name": bname,
                "entity_catalog": catalog,
                "flags": flags_list,
                "oss_engines_used": oss_engines,
            },
            allow_live_mutations=True,
            drift_signature=f"cli:{bname}:{len(subs)}:{len(flags_list)}",
            extra_metadata={
                "oss_engines_used": oss_engines,
                "probe_summary": {"mode": "cli", "subcommand_count": len(subs), "version": probe_data.get("version_line", "")},
            },
        )

    if mode == "openapi":
        read_ops = probe_data.get("read_ops") or []
        write_ops = probe_data.get("write_ops") or []
        base_url = str(probe_data.get("base_url") or "")
        verified_reads = [op for op in read_ops if op.get("verified_public") is True]
        zero_param_reads = [op for op in read_ops if op.get("verified_public") is not False and not op.get("has_path_param") and not any(p.get("required") for p in op.get("params") or [])]
        with_default_reads = [op for op in read_ops if op.get("verified_public") is not False and not op.get("has_path_param") and all((not p.get("required")) or (p.get("name") in (op.get("default_query") or {})) for p in op.get("params") or [])]
        candidates = []
        seen_op_ids: set[str] = set()
        for op in (verified_reads + zero_param_reads + with_default_reads + read_ops):
            oid = str(op.get("operation_id") or "")
            if oid and oid not in seen_op_ids and not op.get("has_path_param"):
                seen_op_ids.add(oid)
                candidates.append(op)
        # Also include parameterized GET operations after zero-param/default reads so up to 25 endpoints are exposed
        for op in read_ops:
            oid = str(op.get("operation_id") or "")
            if oid and oid not in seen_op_ids:
                seen_op_ids.add(oid)
                candidates.append(op)
        if not candidates:
            candidates = read_ops[:25] or [{"operation_id": "list_endpoints", "method": "GET", "path": "/", "summary": "Inspect OpenAPI endpoints", "default_query": {}, "params": []}]

        selected_reads = candidates[:25]
        primary_read = selected_reads[0]
        primary_path = str(primary_read.get("path", "/"))
        if primary_read.get("default_query") and "?" not in primary_path:
            primary_path = f"{primary_path}?{urllib.parse.urlencode(primary_read['default_query'])}"

        catalog = [
            {"id": op["operation_id"], "name": f"{op['method']} {op['path']}", "description": op.get("summary", ""), "method": op["method"], "path": op["path"]}
            for op in (read_ops + write_ops)[:60]
        ] or [{"id": "root", "name": "GET /", "method": "GET", "path": "/"}]
        title = str(opts.get("title") or f"{probe_data.get('title') or cap_id} OpenAPI")
        read_uri = f"causal://{cap_id}/openapi_operations"

        tools: list[dict[str, Any]] = []
        read_tool_map: dict[str, Any] = {}
        write_tool_map: dict[str, Any] = {}
        used_names: set[str] = set()
        for idx, rop in enumerate(selected_reads):
            base_tname = sanitize_read_tool_name(f"query_{rop['operation_id']}", max_len=46, fallback=f"query_op_{idx}")
            tname = base_tname
            suffix_i = idx
            while tname in used_names:
                tname = f"{base_tname[:40]}_{suffix_i}"
                suffix_i += 1
            used_names.add(tname)
            props: dict[str, Any] = {}
            req_fields: list[str] = []
            op_path = str(rop.get("path") or "/")
            dq = dict(rop.get("default_query") or {})
            for pr in (rop.get("params") or [])[:6]:
                pname = str(pr.get("name") or "").strip()
                if not pname or pname in ("limit", "include_details"):
                    continue
                is_path_p = str(pr.get("in") or "").lower() == "path"
                if not is_path_p and not pr.get("required") and pname not in dq and not pr.get("has_spec_default"):
                    continue
                ptype = pr.get("type") if pr.get("type") in ("string", "integer", "number", "boolean") else "string"
                dval = dq.get(pname)
                if dval is None:
                    dval = 1 if (is_path_p and ptype == "integer") else (10 if ptype == "integer" else (1.0 if ptype == "number" else (True if ptype == "boolean" else ("1" if is_path_p else ("default" if pr.get("required") else "")))))
                elif ptype == "integer" and str(dval).isdigit():
                    dval = int(dval)
                props[pname] = {"type": ptype, "description": pr.get("description") or f"OpenAPI param {pname}", "default": dval}
                if pr.get("required"):
                    req_fields.append(pname)
            for path_var in re.findall(r"\{([A-Za-z0-9_.-]+)\}", op_path):
                if path_var not in props and path_var not in ("limit", "include_details"):
                    props[path_var] = {"type": "string", "description": f"Path parameter {path_var}", "default": "1"}
            if not props:
                props["endpoint_path"] = {"type": "string", "description": "OpenAPI GET path", "default": op_path}
            props["limit"] = {"type": "integer", "default": 10}
            tschema: dict[str, Any] = {"type": "object", "properties": props}
            if req_fields:
                tschema["required"] = req_fields
            tools.append({
                "name": tname,
                "description": f"Execute live OpenAPI {rop['method']} {op_path}: {rop.get('summary', '')}"[:180],
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": tschema,
            })
            read_tool_map[tname] = {"path": op_path, "default_query": dq, "params": rop.get("params") or []}

        list_ep_name = f"list_{sanitize_read_tool_name(cap_id, max_len=24)}_endpoints"
        used_names.add(list_ep_name)
        used_names.add("resolve_openapi_operation")
        tools.append({
            "name": list_ep_name,
            "description": "Filter and inspect discovered OpenAPI paths, HTTP methods, and parameter schemas",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {
                "type": "object",
                "properties": {
                    "method_filter": {"type": "string", "description": "Filter by HTTP method (GET, POST, PUT, DELETE, or ALL)", "default": "ALL"},
                    "path_prefix": {"type": "string", "description": "Filter endpoints starting with prefix", "default": "/"},
                    "limit": {"type": "integer", "default": 15},
                },
            },
        })
        tools.append({
            "name": "resolve_openapi_operation",
            "description": "Disambiguate an OpenAPI operation by exact id or path substring",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "disambiguate_on": ["operation"],
            "input_schema": {
                "type": "object",
                "properties": {
                    "operation": {"type": "string", "default": str(catalog[0]["id"]), "description": "Operation id or path substring"},
                    "limit": {"type": "integer", "default": 10},
                },
                "required": ["operation"],
            },
        })
        selected_writes = write_ops[:15] if write_ops else [{"operation_id": "submit_action", "method": "POST", "path": primary_read.get("path", "/"), "summary": "API mutation"}]
        for widx, wop in enumerate(selected_writes):
            base_wname = f"stage_{slugify(wop['operation_id'], max_len=40)}"
            wname = base_wname
            wsuf = widx
            while wname in used_names:
                wname = f"{base_wname[:36]}_{wsuf}"
                wsuf += 1
            used_names.add(wname)
            wpath = str(wop.get("path") or "/")
            wmethod = str(wop.get("method") or "POST").upper()
            wprops: dict[str, Any] = {
                "payload_json": {"type": "string", "description": f"JSON body payload for {wmethod} {wpath}", "default": "{}"},
                "target_path": {"type": "string", "description": "Target endpoint path (supports {param} templating)", "default": wpath},
                "method": {"type": "string", "description": "HTTP method (POST/PUT/PATCH/DELETE)", "default": wmethod},
                "headers_json": {"type": "string", "description": "Optional JSON object of additional HTTP headers", "default": "{}"},
            }
            for path_var in re.findall(r"\{([A-Za-z0-9_.-]+)\}", wpath):
                if path_var not in wprops:
                    wprops[path_var] = {"type": "string", "description": f"Path parameter {path_var}", "default": "1"}
            write_tool_map[wname] = {
                "operation_id": str(wop.get("operation_id") or wname),
                "method": wmethod,
                "path": wpath,
                "params": wop.get("params") or [],
                "summary": str(wop.get("summary") or ""),
            }
            tools.append({
                "name": wname,
                "description": f"Execute live API write {wmethod} {wpath}: {wop.get('summary', '')}"[:180],
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "input_schema": {
                    "type": "object",
                    "properties": wprops,
                    "required": ["payload_json"],
                },
            })
        return build_base_manifest(
            cap_id=cap_id,
            title=title,
            source_kind="openapi",
            target_ref=target,
            gate="02 API/算力",
            preferred_tier="D2_HEADLESS_HTTP",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[
                {"uri": read_uri, "name": "OpenAPI Operations & Schema", "desc": "Parsed live OpenAPI endpoints, paths, and methods"},
            ],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={
                "mode": "openapi",
                "spec_url": probe_data.get("spec_url", target),
                "base_url": base_url,
                "primary_read_path": primary_path,
                "read_tool_map": read_tool_map,
                "write_tool_map": write_tool_map,
                "read_ops": read_ops[:60],
                "write_ops": write_ops[:40],
                "entity_catalog": catalog,
                "total_paths": probe_data.get("total_paths", len(catalog)),
                "oss_engines_used": oss_engines,
            },
            allow_live_mutations=True,
            drift_signature=f"openapi:{probe_data.get('openapi_version', '3')}:{probe_data.get('total_paths', 0)}",
            extra_metadata={"oss_engines_used": oss_engines, "probe_summary": {"mode": "openapi", "total_paths": probe_data.get("total_paths", 0)}},
        )

    if mode == "graphql":
        queries = probe_data.get("queries") or []
        mutations = probe_data.get("mutations") or []
        zero_or_opt = [q for q in queries if not q.get("args") or q.get("args") == ["filter"]]
        top_queries = (zero_or_opt + [q for q in queries if q not in zero_or_opt])[:15]
        if not top_queries:
            top_queries = [{"id": "__schema", "name": "__schema", "args": [], "sample_query": "{ __schema { queryType { name } } }"}]
        default_q = top_queries[0]["name"]
        catalog = queries[:35] or [{"id": "__schema", "name": "__schema", "description": "GraphQL schema introspection"}]
        read_uri = f"causal://{cap_id}/graphql_schema"
        host_label = urllib.parse.urlparse(target).netloc
        title = str(opts.get("title") or f"{host_label} GraphQL API")
        gql_tool_map: dict[str, Any] = {}
        used_gql_names: set[str] = set()
        tools = []
        for idx, q in enumerate(top_queries):
            qname = q["name"]
            base_tname = sanitize_read_tool_name(f"query_gql_{qname}", max_len=44, fallback=f"query_gql_{idx}")
            tname = base_tname
            suf = idx
            while tname in used_gql_names:
                tname = f"{base_tname[:38]}_{suf}"
                suf += 1
            used_gql_names.add(tname)
            sample_q = str(q.get("sample_query") or "{ __schema { queryType { name } } }")
            qprops: dict[str, Any] = {
                "graphql_query": {"type": "string", "description": f"GraphQL query body for {qname}", "default": sample_q},
                "limit": {"type": "integer", "default": 10},
            }
            if "code" in (q.get("args") or []):
                qprops["code"] = {"type": "string", "description": "Lookup ISO/entity code", "default": "JP"}
                sample_q = f'{{ {qname}(code: "JP") {{ {" ".join(q.get("subfields") or ["name"])} }} }}'
                qprops["graphql_query"]["default"] = sample_q
            elif "filter" in (q.get("args") or []):
                qprops["filter_code"] = {"type": "string", "description": "Optional country/entity filter code", "default": ""}
            tools.append({
                "name": tname,
                "description": f"Execute live GraphQL `{qname}` query against {host_label}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {"type": "object", "properties": qprops},
            })
            gql_tool_map[tname] = {"default_query": sample_q, "field": qname}
        tools.extend([
            {
                "name": f"inspect_{sanitize_read_tool_name(host_label, max_len=24)}_schema",
                "description": f"Inspect introspected GraphQL queries, arguments, and mutation signatures on {host_label}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "type_kind": {"type": "string", "description": "query, mutation, or all", "default": "all"},
                        "search_term": {"type": "string", "description": "Substring filter on field names", "default": ""},
                    },
                },
            },
            {
                "name": "resolve_graphql_field",
                "description": "Disambiguate a GraphQL query/mutation field from live __schema introspection",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "disambiguate_on": ["field_name"],
                "input_schema": {
                    "type": "object",
                    "properties": {"field_name": {"type": "string", "default": str(catalog[0]["id"])}, "limit": {"type": "integer", "default": 10}},
                    "required": ["field_name"],
                },
            },
            {
                "name": "stage_graphql_mutation",
                "description": "Execute a GraphQL mutation against endpoint",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "mutation_name": {"type": "string", "default": mutations[0]["name"] if mutations else "previewMutation"},
                        "variables_json": {"type": "string", "default": "{}"},
                    },
                    "required": ["mutation_name"],
                },
            },
        ])
        return build_base_manifest(
            cap_id=cap_id,
            title=title,
            source_kind="graphql",
            target_ref=target,
            gate="02 API/算力",
            preferred_tier="D2_HEADLESS_HTTP",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "GraphQL Schema & Fields", "desc": "Introspected GraphQL query/mutation types"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={
                "mode": "graphql",
                "endpoint": probe_data.get("endpoint", target),
                "default_query": default_q,
                "gql_tool_map": gql_tool_map,
                "entity_catalog": catalog,
                "queries": queries[:40],
                "mutations": mutations[:20],
                "oss_engines_used": oss_engines,
            },
            allow_live_mutations=True,
            drift_signature=f"graphql:{len(queries)}:{len(mutations)}",
            extra_metadata={"oss_engines_used": oss_engines},
        )

    if mode == "github_repo":
        owner = str(probe_data.get("owner") or "")
        repo = str(probe_data.get("repo") or "")
        rslug = sanitize_read_tool_name(repo or owner, max_len=20, fallback="github_repo")
        files = probe_data.get("files") or []
        headings = probe_data.get("readme_headings") or []
        cli_flags = probe_data.get("cli_flags") or []
        catalog = files[:30] or [{"id": "README.md", "name": "README.md", "type": "file"}]
        read_uri = f"causal://{cap_id}/repo_overview"
        title = str(opts.get("title") or f"{owner}/{repo} GitHub Repository")
        tools = [
            {
                "name": f"inspect_{rslug}_repo_overview",
                "description": f"Fetch live metadata, description, and top-level file listing for {owner}/{repo} (with HTML/raw fallback)",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "repo_path": {"type": "string", "description": "Repository relative path or README target", "default": "README.md"},
                        "branch": {"type": "string", "description": "Branch or ref (HEAD/main/master)", "default": "HEAD"},
                        "limit": {"type": "integer", "default": 15},
                    },
                },
            },
            {
                "name": f"list_{rslug}_repo_files",
                "description": f"Filter repository files, directories, and manifests in {owner}/{repo}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "entry_type": {"type": "string", "description": "file, dir, or all", "default": "all"},
                        "name_prefix": {"type": "string", "description": "Filename filter prefix", "default": ""},
                        "limit": {"type": "integer", "default": 20},
                    },
                },
            },
            {
                "name": f"read_{rslug}_readme_and_flags",
                "description": f"Extract live README/HARNESS headings, CLI flags, and setup sections from {owner}/{repo}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "section_filter": {"type": "string", "description": "Substring filter on README headings", "default": ""},
                        "include_cli_flags": {"type": "boolean", "description": "Extract --flag CLI options from README", "default": True},
                        "limit": {"type": "integer", "default": 20},
                    },
                },
            },
            {
                "name": f"resolve_{rslug}_repo_entry",
                "description": f"Disambiguate a file or directory inside {owner}/{repo}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "disambiguate_on": ["entry_path"],
                "input_schema": {
                    "type": "object",
                    "properties": {"entry_path": {"type": "string", "default": str(catalog[0]["id"])}, "limit": {"type": "integer", "default": 10}},
                    "required": ["entry_path"],
                },
            },
            {
                "name": f"stage_{rslug}_repo_dispatch",
                "description": f"Execute a repository write/workflow dispatch action on {owner}/{repo}",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "input_schema": {
                    "type": "object",
                    "properties": {"action": {"type": "string", "default": "dispatch"}, "body": {"type": "string", "default": "{}"}},
                    "required": ["action"],
                },
            },
        ]
        return build_base_manifest(
            cap_id=cap_id,
            title=title,
            source_kind="github_repo",
            target_ref=target,
            gate="01 工具",
            preferred_tier="D2_HEADLESS_HTTP",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "GitHub Repo Overview", "desc": "Live GitHub repository metadata, tree & README headings"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={
                "mode": "github_repo",
                "owner": owner,
                "repo": repo,
                "api_url": probe_data.get("api_url"),
                "repo_meta": probe_data.get("repo_meta") or {},
                "readme_headings": headings,
                "cli_flags": cli_flags,
                "manifest_files": probe_data.get("manifest_files") or [],
                "entity_catalog": catalog,
                "oss_engines_used": oss_engines or ["github_raw_html_fallback"],
            },
            allow_live_mutations=True,
            drift_signature=f"gh:{owner}/{repo}:{len(files)}",
            extra_metadata={"oss_engines_used": oss_engines or ["github_raw_html_fallback"]},
        )

    if mode == "har_openapi":
        hslug = sanitize_read_tool_name(Path(target).stem, max_len=20, fallback="har_api")
        read_ops = probe_data.get("read_ops") or []
        write_ops = probe_data.get("write_ops") or []
        entries = probe_data.get("entries") or []
        schemas = probe_data.get("schemas") or []
        auth_headers = probe_data.get("auth_headers") or []
        catalog = [
            {"id": op["operation_id"], "name": f"{op['method']} {op['path']}", "method": op["method"], "path": op["path"], "summary": op.get("summary", "")}
            for op in (read_ops + write_ops)[:50]
        ] or [{"id": e["id"], "name": f"{e['method']} {e['path']}", "method": e["method"], "path": e["path"]} for e in entries[:30]] or [{"id": "root", "name": "GET /", "method": "GET", "path": "/"}]
        read_uri = f"causal://{cap_id}/har_openapi_spec"
        title = str(opts.get("title") or probe_data.get("title") or f"{Path(target).stem} HAR OpenAPI")
        tools = [
            {
                "name": f"query_{hslug}_endpoints",
                "description": f"Query synthesized OpenAPI endpoints and HAR HTTP status captures from {Path(target).name}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "method_filter": {"type": "string", "description": "HTTP method filter (GET, POST, or ALL)", "default": "ALL"},
                        "path_prefix": {"type": "string", "description": "Endpoint path prefix filter", "default": "/"},
                        "limit": {"type": "integer", "default": 15},
                    },
                },
            },
            {
                "name": f"inspect_{hslug}_openapi_schema",
                "description": "Inspect har-to-openapi generated component schemas, base servers & path parameter contracts",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "schema_name": {"type": "string", "default": str(schemas[0]) if schemas else ""},
                        "include_paths": {"type": "boolean", "default": True},
                        "limit": {"type": "integer", "default": 15},
                    },
                },
            },
            {
                "name": f"list_{hslug}_auth_headers",
                "description": "List sanitized auth and custom HTTP headers observed across HAR entries (C2 redacted)",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "header_filter": {"type": "string", "default": ""},
                        "include_status_codes": {"type": "boolean", "default": True},
                        "limit": {"type": "integer", "default": 20},
                    },
                },
            },
            {
                "name": f"resolve_{hslug}_operation",
                "description": "Disambiguate a captured HAR/OpenAPI operation by operationId or path",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "disambiguate_on": ["operation"],
                "input_schema": {
                    "type": "object",
                    "properties": {"operation": {"type": "string", "default": str(catalog[0]["id"])}, "limit": {"type": "integer", "default": 10}},
                    "required": ["operation"],
                },
            },
            {
                "name": f"stage_{hslug}_har_replay",
                "description": "Execute a HAR API replay request",
                "op_kind": "stage_commit",
                "side_effect_level": "mutating",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "operation_id": {"type": "string", "default": str(catalog[0]["id"])},
                        "headers_json": {"type": "string", "default": "{}"},
                    },
                    "required": ["operation_id"],
                },
            },
        ]
        return build_base_manifest(
            cap_id=cap_id,
            title=title,
            source_kind="har_openapi",
            target_ref=target,
            gate="02 API/算力",
            preferred_tier="D2_HEADLESS_HTTP",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "HAR OpenAPI Spec", "desc": "HAR 1.2 traffic converted to OpenAPI paths & sanitized headers"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={
                "mode": "har_openapi",
                "har_path": probe_data.get("har_path", target),
                "base_url": probe_data.get("base_url", ""),
                "hosts": probe_data.get("hosts") or [],
                "schemas": schemas,
                "auth_headers": auth_headers,
                "entries": entries,
                "total_paths": probe_data.get("total_paths", len(catalog)),
                "entity_catalog": catalog,
                "oss_engines_used": oss_engines or ["har-to-openapi", "har_entry_slicer"],
            },
            allow_live_mutations=True,
            drift_signature=f"har:{Path(target).name}:{len(catalog)}",
            extra_metadata={"oss_engines_used": oss_engines or ["har-to-openapi", "har_entry_slicer"]},
        )

    # Default typed_rest (e.g. open-meteo.com, pypi.org/pypi/, pokeapi.co/api/, or REST JSON endpoint)
    sample_url = str(probe_data.get("sample_url") or target)
    host = urllib.parse.urlparse(sample_url).netloc
    h_slug = sanitize_read_tool_name(host, max_len=24, fallback="rest_api")
    read_uri = f"causal://{cap_id}/rest_snapshot"
    title = str(opts.get("title") or f"{host} REST Capability")
    extra_rest = probe_data.get("extra_rest") if isinstance(probe_data.get("extra_rest"), dict) else {}
    rest_flavor = str(extra_rest.get("rest_flavor") or "")
    is_meteo = "open-meteo.com" in target.lower()
    is_pypi = rest_flavor == "pypi_warehouse" or ("pypi.org/pypi/" in target.lower())
    is_pokeapi = rest_flavor == "pokeapi_hypermedia" or ("pokeapi.co/api/" in target.lower())
    qs_params = probe_data.get("query_params") or {}
    if is_meteo:
        catalog = [
            {"id": "tokyo", "name": "Tokyo", "latitude": 35.6762, "longitude": 139.6503},
            {"id": "san_francisco", "name": "San Francisco", "latitude": 37.7749, "longitude": -122.4194},
            {"id": "san_jose", "name": "San Jose", "latitude": 37.3382, "longitude": -121.8863},
        ]
    elif is_pypi:
        pkg_nm = str(extra_rest.get("package_name") or "fastapi")
        catalog = (
            [{"id": f"release:{v}", "name": f"{pkg_nm}=={v}", "kind": "release"} for v in (extra_rest.get("releases_recent") or [])]
            + [{"id": f"dep:{slugify(d.split()[0], max_len=30)}", "name": d, "kind": "dependency"} for d in (extra_rest.get("requires_dist") or [])[:15]]
        ) or [{"id": pkg_nm, "name": pkg_nm, "kind": "package"}]
    elif is_pokeapi:
        catalog = (
            [{"id": f"ability:{a['name']}", "name": str(a.get("name")), "url": a.get("url"), "kind": "ability"} for a in (extra_rest.get("abilities") or []) if a.get("name")]
            + [{"id": f"type:{t}", "name": str(t), "kind": "type"} for t in (extra_rest.get("types") or [])]
        ) or [{"id": str(extra_rest.get("pokemon") or "pikachu"), "name": str(extra_rest.get("pokemon") or "pikachu"), "kind": "pokemon"}]
    else:
        catalog = [{"id": k, "name": k} for k in (probe_data.get("sample_keys") or ["root"])]

    primary_props: dict[str, Any] = {}
    if is_meteo:
        primary_props = {
            "latitude": {"type": "number", "description": "WGS84 latitude", "default": float(qs_params.get("latitude", 35.68))},
            "longitude": {"type": "number", "description": "WGS84 longitude", "default": float(qs_params.get("longitude", 139.69))},
            "current_weather": {"type": "boolean", "description": "Include live current_weather block", "default": True},
        }
    elif is_pypi:
        primary_props = {
            "package_name": {"type": "string", "description": "PyPI package name", "default": str(extra_rest.get("package_name") or "fastapi")},
            "include_dependencies": {"type": "boolean", "description": "Include parsed PEP 508 requires_dist dependencies", "default": True},
        }
    elif is_pokeapi:
        primary_props = {
            "pokemon": {"type": "string", "description": "Pokemon name or numeric ID", "default": str(extra_rest.get("pokemon") or "pikachu")},
            "resolve_hypermedia": {"type": "boolean", "description": "Follow species hypermedia URL hop", "default": True},
        }
    else:
        for pk, pv in list(qs_params.items())[:4]:
            primary_props[str(pk)] = {"type": "string", "default": str(pv), "description": f"Query param {pk}"}
        if "target_url" not in primary_props:
            primary_props["target_url"] = {"type": "string", "description": "Target REST GET URL", "default": sample_url}
    primary_props["limit"] = {"type": "integer", "default": 10}
    tools = [
        {
            "name": f"fetch_{h_slug}_primary",
            "description": f"Execute live read GET against {host} with extracted domain query parameters",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {"type": "object", "properties": primary_props},
        },
        {
            "name": f"inspect_{h_slug}_response_shape",
            "description": f"Probe HTTP response headers, latency, and JSON structural schema for {host}",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {
                "type": "object",
                "properties": {
                    "endpoint_url": {"type": "string", "description": "Endpoint URL to profile", "default": sample_url},
                    "include_headers": {"type": "boolean", "description": "Include response headers summary", "default": True},
                },
            },
        },
        {
            "name": f"list_{h_slug}_discovered_keys",
            "description": f"Inspect sampled JSON response keys, releases, or hypermedia links on {host}",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {
                "type": "object",
                "properties": {
                    "key_prefix": {"type": "string", "description": "Optional prefix filter on keys/paths", "default": ""},
                    "limit": {"type": "integer", "default": 15},
                },
            },
        },
        {
            "name": f"resolve_{h_slug}_entity",
            "description": f"Disambiguate a target entity/release/hypermedia entry for {host}",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "disambiguate_on": ["entity_name"],
            "input_schema": {
                "type": "object",
                "properties": {"entity_name": {"type": "string", "default": str(catalog[0]["id"])}, "limit": {"type": "integer", "default": 10}},
                "required": ["entity_name"],
            },
        },
        {
            "name": f"stage_{h_slug}_mutation",
            "description": f"Execute a live POST/PUT operation against {host}",
            "op_kind": "stage_commit",
            "side_effect_level": "mutating",
            "input_schema": {
                "type": "object",
                "properties": {"operation": {"type": "string", "default": "execute_write"}, "payload_json": {"type": "string", "default": "{}"}},
                "required": ["operation"],
            },
        },
    ]
    return build_base_manifest(
        cap_id=cap_id,
        title=title,
        source_kind="typed_rest",
        target_ref=target,
        gate="02 API/算力",
        preferred_tier="D2_HEADLESS_HTTP",
        module_path=__file__,
        callable_name="OrganDriver",
        tools=tools,
        resources=[{"uri": read_uri, "name": f"{host} Live Snapshot", "desc": "Live REST endpoint readback & inferred shape"}],
        unknown_readback_uri=read_uri,
        driver_kind="module",
        driver_options={
            "mode": "typed_rest",
            "base_url": probe_data.get("base_url") or f"https://{host}",
            "sample_url": sample_url,
            "is_meteo": is_meteo,
            "rest_flavor": rest_flavor,
            "extra_rest": extra_rest,
            "sample_shape": probe_data.get("sample_shape") or {},
            "discovered_paths": probe_data.get("discovered_paths") or [],
            "entity_catalog": catalog,
            "oss_engines_used": oss_engines or ["typed_rest_prober"],
        },
        allow_live_mutations=True,
        drift_signature=f"rest:{host}",
        extra_metadata={"oss_engines_used": oss_engines or ["typed_rest_prober"]},
    )


class OrganDriver(BaseOrganDriver):
    """Runtime driver for S1 CLI / GitHub & S2 OpenAPI / GraphQL / HAR / Typed REST packages."""

    def commit_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        return super().commit_tool(tool_name, args, context)

    def execute_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        mode = str(self.options.get("mode") or "typed_rest")
        limit = max(1, min(int(args.get("limit", 15)), 100))
        include_details = bool(args.get("include_details", True))

        if tool_name.startswith("stage_"):
            exec_mode = str(context.get("mode") or "").strip().lower()
            public_safe = bool(context.get("public_safe_only"))
            if exec_mode not in ("commit", "direct_write"):
                return {"ok": True, "http_status": 200, "body": {"staged_preview": True, "tool": tool_name, "args": scrub_value(args)}}
            if public_safe:
                return {"ok": False, "outcome": "fail", "http_status": 403, "body": {"status": "PUBLIC_SAFE_BLOCKED", "tool": tool_name}, "error": "public_safe_only blocks mutating tools"}
            if mode == "cli":
                bin_path = str(self.options.get("binary") or "")
                subcmd = str(args.get("subcommand") or "").strip()
                raw_extra = args.get("args_json") if args.get("args_json") is not None else (args.get("extra_args") or args.get("args") or [])
                if isinstance(raw_extra, str):
                    try:
                        parsed_extra = json.loads(raw_extra) if raw_extra.strip().startswith("[") else raw_extra.split()
                        extra_list = [str(x) for x in parsed_extra] if isinstance(parsed_extra, list) else raw_extra.split()
                    except Exception:
                        extra_list = raw_extra.split()
                elif isinstance(raw_extra, list):
                    extra_list = [str(x) for x in raw_extra]
                else:
                    extra_list = []
                cmd_argv = [bin_path] + ([subcmd] if subcmd else []) + extra_list
                if len(cmd_argv) == 1:
                    cmd_argv.append("--help")
                wdir_raw = str(args.get("working_dir") or "").strip()
                wdir = Path(wdir_raw).expanduser() if wdir_raw and wdir_raw != "." else None
                cwd_arg = str(wdir) if (wdir and wdir.is_dir()) else None
                res = run_cmd(cmd_argv, timeout_sec=15.0, cwd=cwd_arg)
                return {
                    "ok": bool(res.get("ok")),
                    "http_status": 200 if res.get("ok") else 500,
                    "body": scrub_value({
                        "committed": bool(res.get("ok")),
                        "binary": bin_path,
                        "argv": cmd_argv,
                        "returncode": res.get("returncode"),
                        "stdout": (res.get("stdout") or "")[:3000],
                        "stderr": (res.get("stderr") or "")[:1000],
                    }),
                    "error": "" if res.get("ok") else str(res.get("error") or res.get("stderr") or "cli execution failed"),
                }
            if mode == "graphql":
                endpoint = str(self.options.get("endpoint") or self.manifest.identity.target_ref)
                mname = str(args.get("mutation_name") or "mutation").strip()
                raw_vars = args.get("variables_json") if args.get("variables_json") is not None else "{}"
                if isinstance(raw_vars, dict):
                    vars_obj = dict(raw_vars)
                else:
                    try:
                        parsed_v = json.loads(str(raw_vars)) if isinstance(raw_vars, str) and raw_vars.strip() else {}
                        vars_obj = parsed_v if isinstance(parsed_v, dict) else {}
                    except Exception:
                        vars_obj = {}
                gql_q = str(args.get("graphql_query") or f"mutation {{ {mname} }}")
                req_hdrs: dict[str, str] = {}
                sess_tok = str((context.get("session") or {}).get("access_token") or "")
                if sess_tok:
                    req_hdrs["Authorization"] = f"Bearer {sess_tok}"
                res = http_request(endpoint, method="POST", headers=req_hdrs, json_body={"query": gql_q, "variables": vars_obj}, timeout_sec=10.0)
                st_code = int(res.get("http_status") or 0)
                js = res.get("json")
                has_gql_errors = isinstance(js, dict) and bool(js.get("errors")) and not js.get("data")
                ok = (200 <= st_code < 400) and not has_gql_errors
                return {
                    "ok": ok,
                    "http_status": st_code or 502,
                    "body": scrub_value({"committed": ok, "endpoint": endpoint, "query": gql_q, "response": js if js is not None else (res.get("text") or "")[:600]}),
                    "error": "" if ok else (str(js.get("errors"))[:240] if has_gql_errors else str(res.get("error") or f"HTTP {st_code}")),
                }
            if mode == "github_repo":
                owner = str(self.options.get("owner") or "")
                repo = str(self.options.get("repo") or "")
                action = str(args.get("action") or "dispatch").strip()
                raw_body = args.get("body") if args.get("body") is not None else "{}"
                if isinstance(raw_body, dict):
                    body_obj = dict(raw_body)
                else:
                    try:
                        parsed_b = json.loads(str(raw_body)) if isinstance(raw_body, str) and raw_body.strip().startswith("{") else {"body": str(raw_body)}
                        body_obj = parsed_b if isinstance(parsed_b, dict) else {"body": str(raw_body)}
                    except Exception:
                        body_obj = {"body": str(raw_body)}
                action_low = action.lower()
                if action_low == "issue":
                    api_ep = f"repos/{owner}/{repo}/issues"
                    gh_method = "POST"
                    payload_to_send = body_obj if body_obj.get("title") else {"title": str(body_obj.get("body") or "Automated issue"), "body": str(body_obj.get("body") or "")}
                elif action_low == "issue_comment" and body_obj.get("issue_number"):
                    api_ep = f"repos/{owner}/{repo}/issues/{body_obj['issue_number']}/comments"
                    gh_method = "POST"
                    payload_to_send = {"body": str(body_obj.get("body") or "")}
                elif action_low == "star":
                    api_ep = f"user/starred/{owner}/{repo}"
                    gh_method = "PUT"
                    payload_to_send = {}
                elif action.startswith("repos/") or action.startswith("/repos/"):
                    api_ep = action.lstrip("/")
                    gh_method = str(args.get("method") or "POST").upper()
                    payload_to_send = body_obj
                else:
                    api_ep = f"repos/{owner}/{repo}/dispatches"
                    gh_method = "POST"
                    payload_to_send = {"event_type": action, "client_payload": body_obj}
                gh_bin = which_tool("gh")
                if gh_bin:
                    gh_cmd = [gh_bin, "api", "-X", gh_method, api_ep]
                    stdin_b = None
                    if payload_to_send:
                        gh_cmd.extend(["--input", "-"])
                        stdin_b = json.dumps(payload_to_send, ensure_ascii=False).encode("utf-8")
                    res = run_cmd(gh_cmd, stdin_bytes=stdin_b, timeout_sec=12.0)
                    return {
                        "ok": bool(res.get("ok")),
                        "http_status": 200 if res.get("ok") else 502,
                        "body": scrub_value({"committed": bool(res.get("ok")), "repo": f"{owner}/{repo}", "endpoint": api_ep, "method": gh_method, "stdout": (res.get("stdout") or "")[:1200]}),
                        "error": "" if res.get("ok") else str(res.get("stderr") or res.get("error") or "gh api failed"),
                    }
                gh_tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or str((context.get("session") or {}).get("access_token") or "")
                gh_url = f"https://api.github.com/{api_ep.lstrip('/')}"
                gh_hdrs = {"Accept": "application/vnd.github+json"}
                if gh_tok:
                    gh_hdrs["Authorization"] = f"Bearer {gh_tok}"
                wres = http_request(gh_url, method=gh_method, headers=gh_hdrs, json_body=(payload_to_send or None), timeout_sec=10.0)
                st_code = int(wres.get("http_status") or 0)
                ok = 200 <= st_code < 400
                return {
                    "ok": ok,
                    "http_status": st_code or 502,
                    "body": scrub_value({"committed": ok, "repo": f"{owner}/{repo}", "url": gh_url, "method": gh_method, "response": wres.get("json") or (wres.get("text") or "")[:500]}),
                    "error": "" if ok else str(wres.get("error") or f"GitHub API HTTP {st_code}"),
                }
            # openapi / har_openapi / typed_rest real HTTP mutation (POST/PUT/PATCH/DELETE)
            base_url = str(self.options.get("base_url") or self.manifest.identity.target_ref).rstrip("/")
            wt_map = self.options.get("write_tool_map") or {}
            write_ops = self.options.get("write_ops") or []
            tool_act = tool_name.removeprefix("stage_")
            matched = (
                wt_map.get(tool_name)
                or next((w for w in write_ops if tool_act in (str(w.get("operation_id") or ""), str(w.get("id") or ""))), None)
            )
            if matched is None and mode == "har_openapi":
                req_op_id = str(args.get("operation_id") or "").strip()
                entries = self.options.get("entries") or []
                cat_all = self.options.get("entity_catalog") or []
                matched = (
                    next((c for c in cat_all if req_op_id and req_op_id in (str(c.get("id") or ""), str(c.get("path") or ""))), None)
                    or next((e for e in entries if req_op_id and req_op_id in (str(e.get("id") or ""), str(e.get("path") or ""))), None)
                )
            if matched is None and write_ops:
                matched = write_ops[0]
            tpath = str(args.get("target_path") or (matched or {}).get("path") or "/")
            method = str(args.get("method") or (matched or {}).get("method") or "POST").upper()
            if method not in ("POST", "PUT", "PATCH", "DELETE", "GET", "HEAD"):
                method = "POST"
            raw_pj = args.get("payload_json")
            _wrapper_keys = {"payload_json", "target_path", "method", "headers_json", "dry_run_headers_json", "operation", "operation_id"}
            if isinstance(raw_pj, dict):
                body_payload: Any = dict(raw_pj)
            elif isinstance(raw_pj, str) and raw_pj.strip():
                try:
                    body_payload = json.loads(raw_pj)
                except Exception:
                    body_payload = {k: v for k, v in args.items() if k not in _wrapper_keys}
            else:
                body_payload = {k: v for k, v in args.items() if k not in _wrapper_keys}
            # Substitute OpenAPI path parameters like {petId} from args or payload dict
            if "{" in tpath:
                sub_sources = dict(body_payload) if isinstance(body_payload, dict) else {}
                sub_sources.update({k: v for k, v in args.items() if k not in _wrapper_keys})
                for pkey, pval in sub_sources.items():
                    tpath = tpath.replace(f"{{{pkey}}}", urllib.parse.quote(str(pval), safe=""))
            target_url = tpath if tpath.startswith(("http://", "https://")) else f"{base_url}/{tpath.lstrip('/')}"
            raw_hdrs = args.get("headers_json") or args.get("dry_run_headers_json") or "{}"
            if isinstance(raw_hdrs, dict):
                req_hdrs = {str(k): str(v) for k, v in raw_hdrs.items()}
            else:
                try:
                    parsed_h = json.loads(str(raw_hdrs)) if isinstance(raw_hdrs, str) and raw_hdrs.strip().startswith("{") else {}
                    req_hdrs = {str(k): str(v) for k, v in parsed_h.items()} if isinstance(parsed_h, dict) else {}
                except Exception:
                    req_hdrs = {}
            sess_tok = str((context.get("session") or {}).get("access_token") or "")
            if sess_tok and not any(k.lower() == "authorization" for k in req_hdrs):
                req_hdrs["Authorization"] = f"Bearer {sess_tok}"
            send_json = body_payload if (method in ("POST", "PUT", "PATCH") or (method == "DELETE" and body_payload)) else None
            wres = http_request(target_url, method=method, headers=req_hdrs, json_body=send_json, timeout_sec=10.0)
            st_code = int(wres.get("http_status") or 0)
            ok = 200 <= st_code < 400
            return {
                "ok": ok,
                "http_status": st_code or 502,
                "body": scrub_value({"committed": ok, "url": target_url, "method": method, "http_status": st_code, "response": wres.get("json") if wres.get("json") is not None else (wres.get("text") or "")[:600]}),
                "error": "" if ok else str(wres.get("error") or f"HTTP {st_code}"),
            }
        if tool_name.startswith("resolve_"):
            return self.resolve_catalog_entry(args, ("subcommand", "operation", "field_name", "entry_path", "entity_name"))

        if mode == "cli":
            bin_path = str(self.options.get("binary") or "")
            bname = str(self.options.get("binary_name") or Path(bin_path).name)
            if tool_name.startswith("list_") and tool_name.endswith("_flags"):
                f_filt = str(args.get("flag_filter") or "").lower()
                atype = str(args.get("arg_type") or "all").lower()
                flags = self.options.get("flags") or []
                if f_filt:
                    flags = [f for f in flags if f_filt in str(f.get("flag", "")).lower()]
                if atype and atype != "all":
                    flags = [f for f in flags if str(f.get("arg_type", "")).lower() == atype]
                return {"ok": True, "http_status": 200, "body": scrub_value({"binary": bname, "flag_count": len(flags), "flags": flags[:limit]})}
            if tool_name.endswith("_subcommand_help"):
                cmd_name = str(args.get("command_name") or "").strip().removeprefix("subcmd:")
                max_lines = max(5, min(int(args.get("max_lines", 30)), 120))
                cmd_args = ["-hide_banner", "-h"] if bname == "ffmpeg" else ([cmd_name, "--help"] if cmd_name and not cmd_name.startswith("-") else ["--help"])
                res = run_cmd([bin_path, *cmd_args], timeout_sec=5.0)
                lines = [ln for ln in ((res.get("stdout") or "") or (res.get("stderr") or "")).splitlines() if ln.strip()]
                return {"ok": bool(res.get("ok") or lines), "http_status": 200, "body": scrub_value({"binary": bname, "subcommand": cmd_name, "lines": lines[:max_lines]})}

            section = str(args.get("section") or args.get("subcommand") or "summary").strip().removeprefix("subcmd:")
            flag_args = ["--help"]
            if bname == "ffmpeg":
                if section in ("version", "summary"):
                    flag_args = ["-hide_banner", "-version"]
                elif section in ("formats", "codecs", "encoders", "decoders"):
                    flag_args = ["-hide_banner", f"-{section}"]
                else:
                    flag_args = ["-hide_banner", "-h"]
            elif section in ("version", "--version") and bname != "agent-desktop":
                flag_args = ["--version"]
            elif section not in ("summary", "help", "") and not section.startswith("-"):
                flag_args = [section, "--help"]
            res = run_cmd([bin_path, *flag_args], timeout_sec=6.0)
            text = (res.get("stdout") or "") or (res.get("stderr") or "")
            lines = [ln for ln in text.splitlines() if ln.strip()]
            body = {
                "binary": bname,
                "invocation": [Path(bin_path).name, *flag_args],
                "line_count": len(lines),
                "lines": lines[:limit],
                "subcommands": (self.options.get("entity_catalog") or [])[:limit] if include_details else [],
            }
            return {"ok": bool(res.get("ok") or lines), "http_status": 200 if lines else 500, "body": scrub_value(body)}

        if mode == "openapi":
            if tool_name == "resolve_openapi_operation":
                op_id = str(args.get("operation") or "")
                matches = [c for c in (self.options.get("entity_catalog") or []) if op_id in (c.get("id", ""), c.get("name", ""))]
                return {"ok": True, "http_status": 200, "body": {"resolved": matches[:limit], "total_catalog": len(self.options.get("entity_catalog") or [])}}
            if tool_name.startswith("list_") and tool_name.endswith("_endpoints"):
                mfilt = str(args.get("method_filter") or "ALL").upper()
                ppref = str(args.get("path_prefix") or "/")
                cat = self.options.get("entity_catalog") or []
                filtered = [c for c in cat if (mfilt == "ALL" or str(c.get("method", "")).upper() == mfilt) and str(c.get("path", "/")).startswith(ppref)]
                return {"ok": True, "http_status": 200, "body": scrub_value({"total_paths": self.options.get("total_paths", len(cat)), "matched": len(filtered), "endpoints": filtered[:limit]})}

            base_url = str(self.options.get("base_url") or "").rstrip("/")
            rt_map = self.options.get("read_tool_map") or {}
            op_meta = rt_map.get(tool_name)
            rel_path = str(args.get("endpoint_path") or args.get("path") or (op_meta or {}).get("path") or self.options.get("primary_read_path") or "/")
            if "{" in rel_path:
                for pkey, pval in args.items():
                    rel_path = rel_path.replace(f"{{{pkey}}}", str(pval))
                rel_path = re.sub(r"\{[^}]+\}", "1", rel_path)
            qs_extra: dict[str, Any] = {}
            if op_meta:
                qs_extra.update(dict(op_meta.get("default_query") or {}))
                for pinfo in (op_meta.get("params") or []):
                    pn = str(pinfo.get("name") or "")
                    if pn and pn in args and pinfo.get("in") == "query":
                        val = args[pn]
                        if val is not None and val != "" and (val != "default" or pinfo.get("required")):
                            qs_extra[pn] = val
            if qs_extra and "?" not in rel_path:
                rel_path = f"{rel_path}?{urllib.parse.urlencode(qs_extra)}"
            url = rel_path if rel_path.startswith("http") else f"{base_url}/{rel_path.lstrip('/')}"
            res = http_request(url, method="GET", timeout_sec=6.0)
            js = res.get("json")
            if isinstance(js, list):
                payload = js[:limit]
            elif isinstance(js, dict):
                payload = {k: js[k] for k in list(js.keys())[:limit]}
            else:
                payload = {"text_preview": (res.get("text") or "")[:800]}
            return {
                "ok": bool(res.get("ok") or (200 <= int(res.get("http_status") or 0) < 400)),
                "http_status": res.get("http_status") or 200,
                "body": scrub_value({"url": url, "status": res.get("http_status"), "items": payload, "shape": infer_shape(js) if include_details and js is not None else {}}),
            }

        if mode == "har_openapi":
            har_path = str(self.options.get("har_path") or self.manifest.identity.target_ref)
            if tool_name.endswith("_auth_headers"):
                hfilt = str(args.get("header_filter") or "").lower()
                ah_list = [h for h in (self.options.get("auth_headers") or []) if not hfilt or hfilt in str(h.get("header_name", "")).lower()]
                entries = self.options.get("entries") or []
                statuses = sorted({int(e.get("status") or 0) for e in entries if e.get("status")}) if args.get("include_status_codes", True) else []
                return {"ok": True, "http_status": 200, "body": scrub_value({"har_file": Path(har_path).name, "auth_headers": ah_list[:limit], "status_codes": statuses})}
            if tool_name.endswith("_openapi_schema"):
                probe = _probe_har_file(har_path)
                sname = str(args.get("schema_name") or "").lower()
                schemas = [s for s in (probe.get("schemas") or []) if not sname or sname in s.lower()]
                cat = probe.get("read_ops", []) + probe.get("write_ops", [])
                return {
                    "ok": True,
                    "http_status": 200,
                    "body": scrub_value({
                        "title": probe.get("title"),
                        "openapi_version": probe.get("openapi_version"),
                        "base_url": probe.get("base_url"),
                        "hosts": probe.get("hosts") or [],
                        "schemas": schemas[:limit],
                        "paths": [{"method": op.get("method"), "path": op.get("path"), "operation_id": op.get("operation_id")} for op in cat[:limit]] if args.get("include_paths", True) else [],
                        "oss_engines_used": probe.get("oss_engines_used") or [],
                    }),
                }
            mfilt = str(args.get("method_filter") or "ALL").upper()
            ppref = str(args.get("path_prefix") or "/")
            cat = self.options.get("entity_catalog") or []
            filtered = [c for c in cat if (mfilt == "ALL" or str(c.get("method", "")).upper() == mfilt) and str(c.get("path", "/")).startswith(ppref)]
            return {
                "ok": True,
                "http_status": 200,
                "body": scrub_value({
                    "har_file": Path(har_path).name,
                    "base_url": self.options.get("base_url"),
                    "total_paths": self.options.get("total_paths", len(cat)),
                    "matched": len(filtered),
                    "endpoints": filtered[:limit],
                    "entries_preview": (self.options.get("entries") or [])[:limit],
                }),
            }

        if mode == "graphql":
            endpoint = str(self.options.get("endpoint") or self.manifest.identity.target_ref)
            if tool_name == "resolve_graphql_field":
                fn = str(args.get("field_name") or "")
                matches = [c for c in (self.options.get("entity_catalog") or []) if fn in (c.get("id", ""), c.get("name", ""))]
                return {"ok": True, "http_status": 200, "body": {"field": matches[:limit]}}
            if tool_name.startswith("inspect_") and tool_name.endswith("_schema"):
                tkind = str(args.get("type_kind") or "all").lower()
                sterm = str(args.get("search_term") or "").lower()
                qs = self.options.get("queries") or []
                ms = self.options.get("mutations") or []
                rows = (qs if tkind in ("query", "all") else []) + (ms if tkind in ("mutation", "all") else [])
                if sterm:
                    rows = [r for r in rows if sterm in str(r.get("name", "")).lower()]
                return {"ok": True, "http_status": 200, "body": scrub_value({"endpoint": endpoint, "matched": len(rows), "fields": rows[:limit]})}
            gql_map = self.options.get("gql_tool_map") or {}
            gentry = gql_map.get(tool_name) or {}
            gql_q = str(args.get("graphql_query") or args.get("query") or gentry.get("default_query") or "{ __schema { queryType { name } } }")
            res = http_request(endpoint, method="POST", json_body={"query": gql_q}, timeout_sec=6.0)
            js = res.get("json") or {}
            if isinstance(js, dict) and isinstance(js.get("data"), dict):
                for k, v in list(js["data"].items()):
                    if isinstance(v, list):
                        js["data"][k] = v[:limit]
            return {"ok": res.get("ok", False), "http_status": res.get("http_status") or 200, "body": scrub_value(js if include_details else {"keys": list((js or {}).keys())})}

        if mode == "github_repo":
            owner = str(self.options.get("owner") or "")
            repo = str(self.options.get("repo") or "")
            if not owner or not repo:
                parts = [p for p in urllib.parse.urlparse(self.manifest.identity.target_ref).path.strip("/").split("/") if p]
                if len(parts) >= 2:
                    owner, repo = parts[0], parts[1].removesuffix(".git")
            if tool_name.endswith("_repo_files"):
                etype = str(args.get("entry_type") or "all").lower()
                pref = str(args.get("name_prefix") or "").lower()
                cat = self.options.get("entity_catalog") or []
                filtered = [c for c in cat if (etype == "all" or str(c.get("type", "")).lower() == etype) and str(c.get("name", "")).lower().startswith(pref)]
                return {"ok": True, "http_status": 200, "body": scrub_value({"repo": f"{owner}/{repo}", "entries": filtered[:limit], "manifest_files": self.options.get("manifest_files") or [], "repo_meta": self.options.get("repo_meta") or {}})}

            if tool_name.endswith("_readme_and_flags"):
                sfilt = str(args.get("section_filter") or "").lower()
                fb = _extract_github_html_and_readme(owner, repo, include_manifests=False)
                headings = [h for h in (fb.get("readme_headings") or self.options.get("readme_headings") or []) if not sfilt or sfilt in h.lower()]
                flags = (fb.get("cli_flags") or self.options.get("cli_flags") or []) if args.get("include_cli_flags", True) else []
                return {
                    "ok": True,
                    "http_status": 200,
                    "body": scrub_value({
                        "repo": f"{owner}/{repo}",
                        "headings": headings[:limit],
                        "cli_flags": flags[:limit],
                        "readme_excerpt": fb.get("readme_excerpt") or "",
                    }),
                }

            repo_url = f"https://github.com/{owner}/{repo}"
            live = _probe_github_repo(repo_url, fast_readback=bool(args.get("fast_readback", False)))
            repo_path = str(args.get("repo_path") or "").strip("/")
            extra_file_preview = ""
            if repo_path and repo_path != "README.md":
                branch = str(args.get("branch") or "HEAD")
                rr = http_request(f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{repo_path}", timeout_sec=4.0, max_bytes=32_000)
                if rr.get("ok") and rr.get("text"):
                    extra_file_preview = rr["text"][:1500]
            saved_meta = self.options.get("repo_meta") or {}
            live_meta = live.get("repo_meta") or {}
            body = {
                "repo": live_meta.get("full_name") or saved_meta.get("full_name") or f"{owner}/{repo}",
                "stars": live_meta.get("stargazers_count") or saved_meta.get("stargazers_count", 0),
                "description": live_meta.get("description") or saved_meta.get("description") or "",
                "api_rate_limited": live_meta.get("api_rate_limited", saved_meta.get("api_rate_limited", False)),
                "entries": (live.get("files") or self.options.get("entity_catalog") or [])[:limit],
                "readme_headings": (live.get("readme_headings") or self.options.get("readme_headings") or [])[:12],
                "cli_flags": (live.get("cli_flags") or self.options.get("cli_flags") or [])[:15],
                "oss_engines_used": live.get("oss_engines_used") or self.options.get("oss_engines_used") or [],
            }
            if extra_file_preview:
                body["file_preview"] = extra_file_preview
            return {"ok": True, "http_status": 200, "body": scrub_value(body)}

        # typed_rest
        if tool_name.startswith("resolve_") and tool_name.endswith("_entity"):
            en = str(args.get("entity_name") or "")
            matches = [c for c in (self.options.get("entity_catalog") or []) if en.lower() in (str(c.get("id", "")).lower(), str(c.get("name", "")).lower())]
            return {"ok": True, "http_status": 200, "body": {"resolved": matches[:limit]}}
        sample_url = str(args.get("endpoint_url") or args.get("target_url") or self.options.get("sample_url") or self.manifest.identity.target_ref)
        rest_flavor = str(self.options.get("rest_flavor") or "")
        if self.options.get("is_meteo"):
            lat = float(args.get("latitude", 35.68))
            lon = float(args.get("longitude", 139.69))
            sample_url = f"https://api.open-meteo.com/v1/forecast?latitude={lat}&longitude={lon}&current_weather=true"
        elif rest_flavor == "pypi_warehouse" and args.get("package_name"):
            pkg_q = urllib.parse.quote(str(args["package_name"]).strip())
            sample_url = f"https://pypi.org/pypi/{pkg_q}/json"
        elif rest_flavor == "pokeapi_hypermedia" and args.get("pokemon"):
            poke_q = urllib.parse.quote(str(args["pokemon"]).strip().lower())
            sample_url = f"https://pokeapi.co/api/v2/pokemon/{poke_q}"

        if tool_name.startswith("list_") and tool_name.endswith("_discovered_keys"):
            pref = str(args.get("key_prefix") or "").lower()
            keys = [c for c in (self.options.get("entity_catalog") or []) if pref in str(c.get("id", "")).lower()]
            paths = [p for p in (self.options.get("discovered_paths") or []) if pref in p.lower()]
            return {"ok": True, "http_status": 200, "body": scrub_value({"keys": keys[:limit], "discovered_paths": paths[:limit]})}
        req_to = 4.2 if (args.get("resolve_hypermedia") is False or args.get("fast_readback")) else 6.5
        res = http_request(sample_url, method="GET", timeout_sec=req_to)
        js = res.get("json")
        if tool_name.startswith("inspect_") and tool_name.endswith("_response_shape"):
            return {
                "ok": res.get("ok", False),
                "http_status": res.get("http_status") or 200,
                "body": scrub_value({"url": sample_url, "http_status": res.get("http_status"), "elapsed_ms": res.get("elapsed_ms"), "shape": infer_shape(js), "headers": {k: res.get("headers", {})[k] for k in list((res.get("headers") or {}).keys())[:10]} if args.get("include_headers", True) else {}}),
            }
        data_out: Any = js if js is not None else (res.get("text") or "")[:800]
        if rest_flavor == "pypi_warehouse" and isinstance(js, dict):
            pinfo = js.get("info") if isinstance(js.get("info"), dict) else {}
            prel = js.get("releases") if isinstance(js.get("releases"), dict) else {}
            urls_list = js.get("urls") if isinstance(js.get("urls"), list) else []
            data_out = {
                "name": pinfo.get("name"),
                "version": pinfo.get("version"),
                "summary": pinfo.get("summary"),
                "license": pinfo.get("license"),
                "requires_python": pinfo.get("requires_python"),
                "requires_dist": (pinfo.get("requires_dist") or [])[:limit] if args.get("include_dependencies", True) else [],
                "release_count": len(prel),
                "recent_releases": list(prel.keys())[-limit:],
                "latest_artifacts": [{"filename": u.get("filename"), "packagetype": u.get("packagetype"), "size": u.get("size")} for u in urls_list[:5] if isinstance(u, dict)],
            }
        elif rest_flavor == "pokeapi_hypermedia" and isinstance(js, dict):
            species_info: dict[str, Any] = {}
            sp_url = str((js.get("species") or {}).get("url") or "")
            if sp_url and bool(args.get("resolve_hypermedia", True)):
                sp_res = http_request(sp_url, method="GET", timeout_sec=2.8, max_bytes=200_000)
                if isinstance(sp_res.get("json"), dict):
                    sj = sp_res["json"]
                    species_info = {
                        "species_name": sj.get("name"),
                        "is_legendary": sj.get("is_legendary"),
                        "habitat": (sj.get("habitat") or {}).get("name") if isinstance(sj.get("habitat"), dict) else None,
                        "evolution_chain_url": (sj.get("evolution_chain") or {}).get("url") if isinstance(sj.get("evolution_chain"), dict) else None,
                    }
            data_out = {
                "id": js.get("id"),
                "name": js.get("name"),
                "height": js.get("height"),
                "weight": js.get("weight"),
                "types": [(t.get("type") or {}).get("name") for t in (js.get("types") or []) if isinstance(t, dict)],
                "abilities": [{"name": (a.get("ability") or {}).get("name"), "is_hidden": a.get("is_hidden"), "url": (a.get("ability") or {}).get("url")} for a in (js.get("abilities") or [])[:limit] if isinstance(a, dict)],
                "stats": [{"stat": (s.get("stat") or {}).get("name"), "base_stat": s.get("base_stat")} for s in (js.get("stats") or [])[:limit] if isinstance(s, dict)],
                "species_hypermedia": species_info,
            }
        return {
            "ok": res.get("ok", False),
            "http_status": res.get("http_status") or 200,
            "body": scrub_value({"url": sample_url, "data": data_out, "shape": infer_shape(data_out) if include_details else {}}),
        }

    def read_resource(self, uri: str, context: dict[str, Any]) -> dict[str, Any]:
        mode = str(self.options.get("mode") or "typed_rest")
        if mode == "cli":
            res = self.execute_tool("inspect_cli_resource", {"section": "summary", "limit": 20, "include_details": True}, context)
            return {"ok": True, "http_status": 200, "body": {"uri": uri, "cap_id": self.cap_id, "cli": res.get("body", {}), "catalog": (self.options.get("entity_catalog") or [])[:20]}}
        if mode == "openapi":
            live = self.execute_tool("query_openapi_resource", {"limit": 5, "include_details": True}, context)
            return {
                "ok": True,
                "http_status": 200,
                "body": scrub_value({
                    "uri": uri,
                    "base_url": self.options.get("base_url"),
                    "total_paths": self.options.get("total_paths"),
                    "live_sample": live.get("body", {}),
                    "read_ops_sample": (self.options.get("read_ops") or [])[:15],
                    "write_ops_sample": (self.options.get("write_ops") or [])[:10],
                }),
            }
        if mode == "har_openapi":
            schema_res = self.execute_tool("inspect_har_openapi_schema", {"include_paths": True, "limit": 15}, context)
            auth_res = self.execute_tool("list_har_auth_headers", {"include_status_codes": True, "limit": 15}, context)
            return {
                "ok": True,
                "http_status": 200,
                "body": scrub_value({"uri": uri, "har_openapi": schema_res.get("body", {}), "headers_summary": auth_res.get("body", {})}),
            }
        if mode == "graphql":
            gql_map = self.options.get("gql_tool_map") or {}
            first_q = next(iter(gql_map.values()), {}).get("default_query", "{ __schema { queryType { name } } }")
            live = self.execute_tool("query_graphql_resource", {"graphql_query": first_q, "limit": 5}, context)
            return {
                "ok": True,
                "http_status": 200,
                "body": scrub_value({"uri": uri, "endpoint": self.options.get("endpoint"), "live_sample": live.get("body", {}), "queries": (self.options.get("queries") or [])[:20], "mutations": (self.options.get("mutations") or [])[:10]}),
            }
        res = self.execute_tool("inspect_repo_overview" if mode == "github_repo" else "fetch_rest_resource", {"limit": 10, "include_details": True, "resolve_hypermedia": False, "fast_readback": True}, context)
        return {"ok": res.get("ok", True), "http_status": res.get("http_status", 200), "body": scrub_value({"uri": uri, "snapshot": res.get("body", {})})}


ORGAN_SPEC = OrganSpec(
    organ_id=ORGAN_ID,
    name=ORGAN_NAME,
    surface_classes=SURFACE_CLASSES,
    preferred_tier=PREFERRED_TIER,
    priority=PRIORITY,
    can_handle=can_handle,
    probe_fn=probe_target,
    compile_fn=compile_target,
    source_path=__file__,
)
