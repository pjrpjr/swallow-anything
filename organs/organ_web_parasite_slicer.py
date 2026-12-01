"""Organ 2: Web Parasite Slicer (S3 Chrome Logged-In SPA, S4 Dynamic JS/Shadow DOM, S5 Legacy HTML/Atom/SSR)."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import sys
from typing import Any
import urllib.parse
import xml.etree.ElementTree as ET

_PROJ = str(Path(__file__).resolve().parent.parent)
if _PROJ not in sys.path:
    sys.path.insert(0, _PROJ)

from organs._common import (
    BaseOrganDriver,
    VENV_PYTHON,
    analyze_js_with_oss,
    build_base_manifest,
    derive_cap_id,
    domain_from_target,
    find_swallowed_site_dir,
    get_triage_types,
    http_request,
    infer_shape,
    load_runtime_site_session,
    load_swallowed_action_map,
    probe_chrome_devtools_and_leveldb,
    run_cmd,
    sanitize_read_tool_name,
    scrub_value,
    slugify,
)

OrganSpec, TriageResult = get_triage_types()

ORGAN_ID = "organ_web_parasite_slicer"
ORGAN_NAME = "Web Parasite, Shadow DOM, SSR & Feed Slicer Organ"
SURFACE_CLASSES = ("S3_PUBLIC_HTTP", "S4_PUBLIC_SCRAPE", "S5_WEB_LOGGED_IN", "S10_SDK_LIBRARY")
PREFERRED_TIER = "D2_HEADLESS_HTTP"
PRIORITY = 90

_NEXT_DATA_RE = re.compile(r'<script[^>]+id=["\']__NEXT_DATA__["\'][^>]*>(.*?)</script>', re.DOTALL | re.IGNORECASE)
_NUXT_DATA_RE = re.compile(r'<script[^>]+id=["\']__NUXT_DATA__["\'][^>]*>(.*?)</script>', re.DOTALL | re.IGNORECASE)
_SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.IGNORECASE)
_MODULEPRELOAD_RE = re.compile(r'<link[^>]+href=["\']([^"\']+\.m?js(?:\?[^"\']*)?)["\']', re.IGNORECASE)
_JS_IMPORT_RE = re.compile(r'\bimport\(\s*["\']([^"\']+\.m?js(?:\?[^"\']*)?)["\']\s*\)')
_MANIFEST_LINK_RE = re.compile(r'<link[^>]+(?:rel=["\']manifest["\'][^>]*href=["\']([^"\']+)["\']|href=["\']([^"\']+)["\'][^>]*rel=["\']manifest["\'])', re.IGNORECASE)
_META_TAG_RE = re.compile(r'<meta[^>]+(?:name|property)=["\']([^"\']{1,60})["\'][^>]+content=["\']([^"\']{1,300})["\']', re.IGNORECASE)
_CUSTOM_TAG_RE = re.compile(r"<([a-z][a-z0-9]+-[a-z0-9-]+)\b", re.IGNORECASE)
_CE_DEFINE_RE = re.compile(r'customElements\.define\(\s*["\']([a-z][a-z0-9-]+)["\']')
_API_ROUTE_RE = re.compile(r'["\']((?:https?://[^"\'\s]{4,80})?/(?:api|v[1-9]|weapi|mapi|clob|openapi|task)/[A-Za-z0-9_./:-]{2,70})["\']')


def _unwrap_redirect_href(href: str) -> str:
    if "uddg=" in href:
        try:
            q = urllib.parse.urlparse(href).query
            vals = urllib.parse.parse_qs(q).get("uddg")
            if vals and vals[0]:
                return vals[0]
        except Exception:
            pass
    return href


class _StructuredHtmlParser(HTMLParser):
    """Lightweight stdlib HTML parser extracting titles, tables, definition lists, forms, and ranked items."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_title = False
        self.title_parts: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self._cur_form: dict[str, Any] | None = None
        self.tables: list[list[list[str]]] = []
        self._cur_table: list[list[str]] | None = None
        self._cur_row: list[str] | None = None
        self._cur_cell: list[str] | None = None
        self.definition_lists: list[dict[str, str]] = []
        self._in_dt = False
        self._in_dd = False
        self._dt_parts: list[str] = []
        self._dd_parts: list[str] = []
        self._last_dt = ""
        self.links: list[dict[str, str]] = []
        self._cur_link_href: str | None = None
        self._cur_link_text: list[str] = []
        self.headings: list[str] = []
        self._in_heading = False
        self._heading_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "title":
            self.in_title = True
        elif t in ("h1", "h2", "h3") and len(self.headings) < 30:
            self._in_heading = True
            self._heading_parts = []
        elif t == "form" and len(self.forms) < 15:
            self._cur_form = {"action": attr_map.get("action", ""), "method": (attr_map.get("method") or "GET").upper(), "inputs": []}
        elif t in ("input", "select", "textarea") and self._cur_form is not None:
            name = attr_map.get("name") or attr_map.get("id")
            if name:
                self._cur_form["inputs"].append({"name": name, "type": attr_map.get("type", t)})
        elif t == "table" and len(self.tables) < 10:
            self._cur_table = []
        elif t == "tr" and self._cur_table is not None:
            self._cur_row = []
        elif t in ("td", "th") and self._cur_row is not None:
            self._cur_cell = []
        elif t == "dt" and len(self.definition_lists) < 60:
            self._in_dt = True
            self._dt_parts = []
        elif t == "dd" and len(self.definition_lists) < 60:
            self._in_dd = True
            self._dd_parts = []
        elif t == "a" and len(self.links) < 140:
            href = attr_map.get("href", "")
            if href and not href.startswith(("javascript:", "#")):
                self._cur_link_href = _unwrap_redirect_href(href)
                self._cur_link_text = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self.in_title = False
        elif t in ("h1", "h2", "h3") and self._in_heading:
            txt = " ".join("".join(self._heading_parts).split())
            if txt:
                self.headings.append(txt[:160])
            self._in_heading = False
        elif t == "form" and self._cur_form is not None:
            self.forms.append(self._cur_form)
            self._cur_form = None
        elif t in ("td", "th") and self._cur_cell is not None and self._cur_row is not None:
            self._cur_row.append(" ".join("".join(self._cur_cell).split())[:160])
            self._cur_cell = None
        elif t == "tr" and self._cur_row is not None and self._cur_table is not None:
            if any(self._cur_row) and len(self._cur_table) < 40:
                self._cur_table.append(self._cur_row)
            self._cur_row = None
        elif t == "table" and self._cur_table is not None:
            if self._cur_table:
                self.tables.append(self._cur_table)
            self._cur_table = None
        elif t == "dt" and self._in_dt:
            self._last_dt = " ".join("".join(self._dt_parts).split())[:140]
            self._in_dt = False
        elif t == "dd" and self._in_dd:
            dd_txt = " ".join("".join(self._dd_parts).split())[:220]
            if self._last_dt or dd_txt:
                self.definition_lists.append({"term": self._last_dt, "definition": dd_txt})
            self._in_dd = False
        elif t == "a" and self._cur_link_href is not None:
            txt = " ".join("".join(self._cur_link_text).split())
            if txt and len(txt) >= 3:
                self.links.append({"title": txt[:140], "href": self._cur_link_href[:240]})
            self._cur_link_href = None
            self._cur_link_text = []

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)
        if self._in_heading:
            self._heading_parts.append(data)
        if self._cur_cell is not None:
            self._cur_cell.append(data)
        if self._in_dt:
            self._dt_parts.append(data)
        if self._in_dd:
            self._dd_parts.append(data)
        if self._cur_link_href is not None:
            self._cur_link_text.append(data)


def can_handle(triage: TriageResult) -> bool:
    t = triage.target.strip()
    low = t.lower()
    if low.endswith((".har", ".parquet", ".pb", ".binpb", ".protobin", ".sqlite", ".sqlite3", ".db", ".plist", ".apk", ".ipa", ".wxapkg", ".app", ".asar")):
        return False
    if low.startswith(("adb://", "agent-desktop://", "macho://", "apk://", "ws://", "wss://")):
        return False
    if any(k in low for k in (
        "dns-query",
        "wikimedia.org/v2/stream",
        "f-droid.org",
        "apple-app-site-association",
        "swagger",
        "openapi",
        "graphql",
        "open-meteo.com",
        "huggingface.co/docs/hub/api",
        "pypi.org/pypi/",
        "pokeapi.co/api/",
        "m.amap.com",
        "/parquet?dataset=",
    )):
        return False
    if low.startswith(("http://", "https://")):
        if "github.com/" in low and len([s for s in urllib.parse.urlparse(low).path.split("/") if s]) >= 2:
            return False
        return True
    if low.endswith((".md", ".markdown")) or bool(triage.detected_hints.get("markdown_portal")):
        return True
    if low.endswith((".js", ".mjs", ".cjs")) or bool(triage.detected_hints.get("js_bundle")):
        return True
    return False


def _parse_atom_or_rss(xml_text: str, limit: int = 20) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return items
    # Handle Atom (<entry>) and RSS (<item>) regardless of XML namespace
    for elem in root.iter():
        local = elem.tag.split("}")[-1].lower()
        if local in ("entry", "item"):
            rec: dict[str, Any] = {}
            for child in list(elem):
                clocal = child.tag.split("}")[-1].lower()
                if clocal in ("id", "guid"):
                    rec["id"] = (child.text or "").strip()
                elif clocal == "title":
                    rec["title"] = " ".join((child.text or "").split())[:180]
                elif clocal in ("published", "updated", "pubdate"):
                    rec.setdefault("published", (child.text or "").strip())
                elif clocal in ("summary", "description"):
                    rec["summary"] = " ".join((child.text or "").split())[:220]
                elif clocal == "link":
                    href = child.attrib.get("href") or (child.text or "").strip()
                    if href and "link" not in rec:
                        rec["link"] = href
            if rec.get("title") or rec.get("id"):
                rec.setdefault("id", rec.get("link") or rec.get("title", "")[:40])
                rec.setdefault("name", rec.get("title") or rec.get("id", ""))
                items.append(rec)
                if len(items) >= limit:
                    break
    return items


def _deref_nuxt_value(arr: list[Any], idx: int, seen: set[int] | None = None, depth: int = 0) -> Any:
    if depth > 4 or not isinstance(idx, int) or idx < 0 or idx >= len(arr):
        return None
    seen = seen or set()
    if idx in seen:
        return None
    val = arr[idx]
    if isinstance(val, (str, int, float, bool)) or val is None:
        return val
    seen2 = seen | {idx}
    if isinstance(val, list):
        # Skip devalue typed wrappers like ["ShallowReactive", 2] or ["Set", ...]
        if len(val) == 2 and isinstance(val[0], str) and val[0] in ("ShallowReactive", "Reactive", "Ref", "ShallowRef") and isinstance(val[1], int):
            return _deref_nuxt_value(arr, val[1], seen2, depth + 1)
        return [_deref_nuxt_value(arr, x, seen2, depth + 1) if isinstance(x, int) else x for x in val[:20]]
    if isinstance(val, dict):
        return {str(k): (_deref_nuxt_value(arr, v, seen2, depth + 1) if isinstance(v, int) else v) for k, v in list(val.items())[:25]}
    return val


def _read_chrome_tabs_readonly(domain: str) -> list[dict[str, str]]:
    """Silent artifact inspection (NEVER connects WS or probes DevToolsActivePort)."""
    return probe_chrome_devtools_and_leveldb(domain).get("tabs") or []


def _is_markdown_portal(target: str, triage: TriageResult | None = None, headers: dict[str, str] | None = None) -> bool:
    low = target.strip().lower()
    path_low = urllib.parse.urlparse(low).path if "://" in low else low
    if path_low.endswith(("/llms.txt", "/llms-full.txt", ".md", ".markdown")):
        return True
    if triage is not None and bool(triage.detected_hints.get("markdown_portal")):
        return True
    if headers and "text/markdown" in str(headers.get("content-type") or "").lower():
        return True
    return False


def _parse_markdown_portal(md_text: str, source_ref: str) -> dict[str, Any]:
    """Parse Markdown / llms.txt headings, sections, and topic links."""
    sections: list[dict[str, Any]] = []
    links: list[dict[str, str]] = []
    cur_section = "Overview"
    cur_level = 1
    sec_links = 0
    sec_preview: list[str] = []

    def _flush() -> None:
        if cur_section or sec_preview:
            sections.append({
                "id": slugify(cur_section, max_len=44, default="section"),
                "name": cur_section[:120],
                "level": cur_level,
                "links_count": sec_links,
                "preview": " ".join(sec_preview)[:240],
            })

    for line in (md_text or "")[:512_000].splitlines()[:2500]:
        hm = re.match(r"^\s{0,3}(#{1,4})\s+(.+?)\s*$", line)
        if hm:
            _flush()
            cur_level = len(hm.group(1))
            cur_section = re.sub(r"[`*_\[\]]", "", hm.group(2)).strip() or "Section"
            sec_links = 0
            sec_preview = []
            continue
        for lm in re.finditer(r"\[([^\]]{2,120})\]\(([^)\s]{2,240})\)", line):
            sec_links += 1
            if len(links) < 120:
                links.append({
                    "id": slugify(lm.group(1), max_len=44, default="doc_link"),
                    "title": " ".join(lm.group(1).split())[:120],
                    "url": urllib.parse.urljoin(source_ref, lm.group(2)) if source_ref.startswith(("http://", "https://")) else lm.group(2),
                    "section": cur_section[:80],
                })
        clean = line.strip()
        if clean and len(sec_preview) < 3 and not clean.startswith("```"):
            sec_preview.append(clean[:100])
    _flush()
    return {"sections": [s for s in sections if s["name"]][:45], "links": links}


def _run_markitdown_probe(raw_text: str, suffix: str = ".md") -> tuple[str, bool]:
    if not VENV_PYTHON.exists() or not raw_text.strip():
        return "", False
    import tempfile
    try:
        with tempfile.TemporaryDirectory(prefix="umcp_md_") as td:
            in_p = Path(td) / f"portal{suffix}"
            in_p.write_text(raw_text[:256_000], encoding="utf-8")
            code = (
                "import json, sys; from markitdown import MarkItDown; "
                "r = MarkItDown().convert(sys.argv[1]); "
                "print(json.dumps({'text': (getattr(r, 'text_content', '') or '')[:3000]}))"
            )
            rr = run_cmd([str(VENV_PYTHON), "-c", code, str(in_p)], timeout_sec=4.5)
            if rr.get("ok") and rr.get("stdout"):
                obj = json.loads(rr["stdout"])
                txt = str(obj.get("text") or "")
                if txt.strip():
                    return txt, True
    except Exception:
        pass
    return "", False


def _probe_markdown_portal(target: str) -> dict[str, Any]:
    raw = target.strip()
    is_http = raw.lower().startswith(("http://", "https://"))
    if is_http:
        res = http_request(raw, method="GET", timeout_sec=8.0, max_bytes=512_000)
        text = str(res.get("text") or "")
        status = int(res.get("http_status") or 0)
        ctype = str((res.get("headers") or {}).get("content-type") or "text/markdown")
        suf = ".txt" if raw.lower().endswith(".txt") else ".md"
    else:
        p = Path(os.path.expanduser(raw)).resolve()
        text = p.read_text(encoding="utf-8", errors="replace")[:512_000] if p.is_file() else ""
        status = 200 if p.is_file() else 404
        ctype = "text/markdown"
        suf = p.suffix or ".md"

    parsed = _parse_markdown_portal(text, raw)
    md_preview, md_used = _run_markitdown_probe(text, suffix=suf)
    engines = ["markdown_llms_slicer"]
    if md_used:
        engines.insert(0, "markitdown")
    return scrub_value({
        "mode": "markdown_llms",
        "url": raw,
        "domain": domain_from_target(raw) if is_http else Path(raw).name,
        "http_status": status,
        "content_type": ctype,
        "bytes_read": len(text.encode("utf-8", errors="replace")),
        "sections": parsed["sections"],
        "links": parsed["links"],
        "markitdown_preview": (md_preview or text[:2000])[:2000],
        "oss_engines_used": engines,
    })


def _probe_js_bundle(js_path: str) -> dict[str, Any]:
    p = Path(os.path.expanduser(js_path)).resolve()
    jtxt = p.read_text(encoding="utf-8", errors="replace")[:512_000] if p.is_file() else ""
    ast_res = analyze_js_with_oss(jtxt, allow_wakaru=True)
    api_routes = sorted(set(_API_ROUTE_RE.findall(jtxt) + _API_ROUTE_RE.findall(ast_res.get("unpacked_preview") or "")))[:25]
    custom_els = sorted(set(_CE_DEFINE_RE.findall(jtxt) + _CE_DEFINE_RE.findall(ast_res.get("unpacked_preview") or "")))[:20]
    exports: list[str] = []
    for pat in (r"export\s*\{([^}]{2,140})\}", r"export\s+(?:async\s+)?(?:function|const|class)\s+([A-Za-z0-9_$]+)"):
        for m in re.findall(pat, jtxt + "\n" + (ast_res.get("unpacked_preview") or "")):
            for part in str(m).split(","):
                nm = part.strip().split(" as ")[-1].strip()
                if nm and nm not in exports:
                    exports.append(nm)
    engines = list(ast_res.get("engines") or [])
    if "js_bundle_slicer" not in engines:
        engines.append("js_bundle_slicer")
    return scrub_value({
        "mode": "js_bundle_slicer",
        "js_path": str(p),
        "file_name": p.name,
        "size_bytes": len(jtxt.encode("utf-8", errors="replace")),
        "wakaru_unbundled": bool(ast_res.get("wakaru_unbundled")),
        "unpacked_modules": ast_res.get("unpacked_modules") or [],
        "ast_matches": ast_res.get("ast_matches") or [],
        "api_routes": api_routes,
        "custom_elements": custom_els,
        "module_exports": exports[:25],
        "unpacked_preview": str(ast_res.get("unpacked_preview") or jtxt[:2000])[:2500],
        "oss_engines_used": sorted(set(engines)),
    })


def _extract_web_facts(target: str, html_or_text: str, headers: dict[str, str], *, run_parallel_bundles: bool = True) -> dict[str, Any]:
    ctype = (headers.get("content-type") or "").lower()
    stripped = (html_or_text or "").lstrip()

    if "xml" in ctype or stripped.startswith("<?xml") or "<feed" in stripped[:300].lower() or "<rss" in stripped[:300].lower():
        entries = _parse_atom_or_rss(html_or_text, limit=25)
        return {"subtype": "atom_rss_xml", "entries": entries, "count": len(entries), "oss_engines_used": ["xml_atom_feed_parser"]}

    if "json" in ctype or (stripped.startswith(("{", "[")) and not stripped.startswith("<")):
        try:
            parsed_json = json.loads(html_or_text)
        except Exception:
            parsed_json = None
        if isinstance(parsed_json, (dict, list)) and bool(parsed_json):
            raw_items: list[Any] = []
            if isinstance(parsed_json, list):
                raw_items = parsed_json[:25]
            else:
                for ck in ("items", "results", "records", "entries", "data", "rows", "list"):
                    cand = parsed_json.get(ck)
                    if isinstance(cand, list) and cand:
                        raw_items = cand[:25]
                        break
                if not raw_items:
                    raw_items = [parsed_json]
            json_entries: list[dict[str, Any]] = []
            dom_name = domain_from_target(target)
            for idx, item in enumerate(raw_items):
                if isinstance(item, dict):
                    rec = dict(item)
                    eid = str(rec.get("id") or rec.get("key") or rec.get("slug") or rec.get("name") or f"record_{idx + 1}")
                    etitle = str(rec.get("title") or rec.get("name") or rec.get("label") or rec.get("summary") or f"{dom_name} #{eid}")[:160]
                    rec.setdefault("id", eid)
                    rec.setdefault("title", etitle)
                    json_entries.append(rec)
                else:
                    json_entries.append({"id": f"item_{idx + 1}", "title": str(item)[:160], "value": item})
            top_keys = sorted(str(k) for k in parsed_json.keys())[:25] if isinstance(parsed_json, dict) else [f"array[{len(parsed_json)}]"]
            doc_title = str(json_entries[0].get("title") or f"{dom_name} JSON API")[:140]
            return {
                "subtype": "json_rest_document",
                "title": doc_title,
                "entries": json_entries,
                "count": len(json_entries),
                "json_keys": top_keys,
                "api_routes": [urllib.parse.urlsplit(target).path or "/"],
                "oss_engines_used": ["json_rest_extractor"],
            }

    parser = _StructuredHtmlParser()
    try:
        parser.feed(html_or_text[:500_000])
    except Exception:
        pass

    next_m = _NEXT_DATA_RE.search(html_or_text)
    nuxt_m = _NUXT_DATA_RE.search(html_or_text)
    ssr_info: dict[str, Any] = {}
    oss_engines: list[str] = ["html_dom_slicer"]
    if next_m:
        try:
            ndata = json.loads(next_m.group(1))
            ssr_info = {"framework": "nextjs", "page": ndata.get("page"), "props_keys": list(((ndata.get("props") or {}).get("pageProps") or {}).keys())[:20]}
            oss_engines.append("nextjs_ssr_extractor")
        except Exception:
            ssr_info = {"framework": "nextjs_raw"}
    elif nuxt_m:
        try:
            narr = json.loads(nuxt_m.group(1))
            if isinstance(narr, list) and narr:
                ssr_info = {"framework": "nuxt_devalue", "array_len": len(narr), "deref_root": _deref_nuxt_value(narr, 0)}
                oss_engines.append("nuxt_devalue_hydrator")
        except Exception:
            ssr_info = {"framework": "nuxt_raw"}

    custom_tags = sorted(set(_CUSTOM_TAG_RE.findall(html_or_text)))[:30]
    raw_scripts = _SCRIPT_SRC_RE.findall(html_or_text) + _MODULEPRELOAD_RE.findall(html_or_text) + _JS_IMPORT_RE.findall(html_or_text)
    script_srcs = list(dict.fromkeys(raw_scripts))[:30]
    manifest_m = _MANIFEST_LINK_RE.search(html_or_text)
    manifest_href = (manifest_m.group(1) or manifest_m.group(2) or "") if manifest_m else ""
    meta_tags: list[dict[str, str]] = []
    seen_meta: set[str] = set()
    for mk, mv in _META_TAG_RE.findall(html_or_text):
        mkl = mk.strip().lower()
        if mkl and mv.strip() and mkl not in seen_meta and mkl not in ("viewport", "referrer", "robots"):
            seen_meta.add(mkl)
            meta_tags.append({"key": mkl, "value": " ".join(mv.split())[:200]})
    iframe_srcs = re.findall(r'<iframe[^>]+src=["\']([^"\']+)["\']', html_or_text, re.IGNORECASE)[:5]
    api_routes = sorted(set(_API_ROUTE_RE.findall(html_or_text)))[:25]
    ast_matches: list[str] = []
    module_exports: list[str] = []
    unpacked_modules: list[str] = []
    manifest_info: dict[str, Any] = {}
    if _MODULEPRELOAD_RE.search(html_or_text):
        oss_engines.append("esm_modulepreload_slicer")

    ce_components: list[dict[str, Any]] = []
    if run_parallel_bundles:
        parsed = urllib.parse.urlparse(target)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        base_dir_url = target if target.endswith("/") else target.rsplit("/", 1)[0] + "/"
        tasks: list[tuple[str, str]] = []
        if custom_tags or "shoelace" in target.lower():
            tasks.append(("ce", f"{origin}/dist/custom-elements.json"))
            tasks.append(("ce2", f"{origin}/custom-elements.json"))
        if manifest_href:
            tasks.append(("manifest", urllib.parse.urljoin(base_dir_url, manifest_href)))
        prioritized_scripts = [
            s for s in script_srcs
            if any(tok in s.lower() for tok in ("nodes/", "entry/", "index", "main", "app", "home-components", "lit", "tslib", "hydrate"))
        ]
        ordered_scripts = list(dict.fromkeys(prioritized_scripts + script_srcs))
        for idx, src in enumerate(ordered_scripts[:4]):
            js_url = urllib.parse.urljoin(base_dir_url if src.startswith("./") else f"{origin}/", src)
            if parsed.netloc in js_url or src.startswith(("/", "./")) or any(cdn in js_url for cdn in ("music.126.net", "mermaid", "nuxt", "cdn.jsdelivr", "excalidraw", "lit.dev")):
                tasks.append((f"js_{idx}", js_url))
        # NetEase / frame-shell sites often place main links inside iframe /discover
        if iframe_srcs and len(parser.links) < 5:
            for idx, isrc in enumerate(iframe_srcs[:2]):
                iurl = urllib.parse.urljoin(f"{origin}/", isrc)
                if parsed.netloc in iurl:
                    tasks.append((f"iframe_{idx}", iurl))

        if tasks:
            def _fetch_sub(pair: tuple[str, str]) -> tuple[str, dict[str, Any]]:
                kind, u = pair
                mb = 600_000 if kind.startswith("ce") else 512_000
                return kind, http_request(u, timeout_sec=3.0, max_bytes=mb)

            with ThreadPoolExecutor(max_workers=4) as pool:
                fetched = list(pool.map(_fetch_sub, tasks))
            for kind, f_res in fetched:
                if kind == "manifest" and isinstance(f_res.get("json"), dict):
                    mjs = f_res["json"]
                    manifest_info = {k: mjs[k] for k in ("name", "short_name", "start_url", "scope", "description", "display") if k in mjs}
                elif kind.startswith("ce") and not ce_components:
                    ce_json = f_res.get("json")
                    if isinstance(ce_json, dict) and isinstance(ce_json.get("modules"), list):
                        for mod in ce_json["modules"][:40]:
                            for decl in (mod.get("declarations") or []):
                                if isinstance(decl, dict) and decl.get("tagName"):
                                    ce_components.append({"id": decl["tagName"], "name": decl["tagName"], "summary": str(decl.get("summary") or decl.get("description") or "")[:120]})
                        if ce_components:
                            oss_engines.append("custom_elements_manifest")
                elif kind.startswith("js_") and f_res.get("text"):
                    jtxt = f_res["text"]
                    found_r = _API_ROUTE_RE.findall(jtxt)
                    if found_r:
                        api_routes = sorted(set(api_routes) | set(found_r))[:25]
                    found_ce = _CE_DEFINE_RE.findall(jtxt)
                    if found_ce:
                        custom_tags = sorted(set(custom_tags) | set(found_ce))[:35]
                    for exp_m in re.findall(r"export\s*\{([^}]{2,140})\}", jtxt)[-2:]:
                        for part in exp_m.split(",")[:10]:
                            pname = part.strip().split(" as ")[-1].strip()
                            if pname and pname not in module_exports:
                                module_exports.append(pname)
                    if len(ast_matches) < 5 or "wakaru" not in oss_engines:
                        ast_res = analyze_js_with_oss(jtxt, allow_wakaru=True)
                        oss_engines.extend(ast_res.get("engines") or [])
                        for um in (ast_res.get("unpacked_modules") or []):
                            if um not in unpacked_modules:
                                unpacked_modules.append(um)
                        for am in (ast_res.get("ast_matches") or []):
                            if am not in ast_matches:
                                ast_matches.append(am)
                elif kind.startswith("iframe_") and f_res.get("text"):
                    ip = _StructuredHtmlParser()
                    try:
                        ip.feed(f_res["text"][:300_000])
                        parser.links.extend(ip.links[:30])
                        parser.headings.extend(ip.headings[:10])
                    except Exception:
                        pass

    return {
        "subtype": "ssr_hydration" if ssr_info else ("shadow_dom_spa" if (custom_tags or ce_components) else "html_structured"),
        "title": " ".join("".join(parser.title_parts).split())[:140],
        "headings": parser.headings[:15],
        "tables": parser.tables[:5],
        "definition_lists": parser.definition_lists[:35],
        "forms": parser.forms[:10],
        "links": parser.links[:35],
        "meta_tags": meta_tags[:15],
        "manifest_href": manifest_href,
        "manifest_info": manifest_info,
        "iframe_srcs": iframe_srcs,
        "custom_elements": custom_tags,
        "ce_components": ce_components[:40],
        "script_srcs": script_srcs[:30],
        "module_exports": module_exports[:20],
        "unpacked_modules": unpacked_modules[:25],
        "api_routes": api_routes,
        "ast_matches": ast_matches[:10],
        "ssr": ssr_info,
        "oss_engines_used": sorted(set(oss_engines)),
    }


def probe_target(target: str, triage: TriageResult, options: dict[str, Any] | None = None) -> dict[str, Any]:
    raw = target.strip()
    low = raw.lower()
    public_safe = bool((options or {}).get("public_safe_only"))
    if public_safe and not low.startswith(("http://", "https://")):
        return scrub_value({
            "mode": "blocked_local_path",
            "url": raw[:200],
            "error": "PUBLIC_SSRF_LFI_BLOCKED",
        })
    if not public_safe and low.endswith((".js", ".mjs", ".cjs")) and not low.startswith(("http://", "https://")):
        return _probe_js_bundle(str(triage.detected_hints.get("path") or raw))
    if _is_markdown_portal(raw, triage=triage):
        if public_safe and not low.startswith(("http://", "https://")):
            return {"mode": "blocked_local_path", "error": "PUBLIC_SSRF_LFI_BLOCKED"}
        return _probe_markdown_portal(str(triage.detected_hints.get("path") or raw) if not low.startswith(("http://", "https://")) else raw)

    domain = domain_from_target(raw)
    site_dir = None if public_safe else find_swallowed_site_dir(raw)

    if site_dir is not None:
        chrome_meta = probe_chrome_devtools_and_leveldb(domain)
        chrome_tabs = chrome_meta.get("tabs") or _read_chrome_tabs_readonly(domain)
        oss_engines = ["action_map_parasite"] + (chrome_meta.get("engines") or [])
        am = load_swallowed_action_map(site_dir) or {}
        actions = am.get("actions") or {}
        reads: list[dict[str, Any]] = []
        writes: list[dict[str, Any]] = []
        for aname, ainfo in list(actions.items())[:80]:
            if not isinstance(ainfo, dict):
                continue
            tier = str(ainfo.get("safety_tier") or "read").lower()
            entry = {
                "id": slugify(aname, max_len=55),
                "name": str(ainfo.get("name") or aname),
                "method": str(ainfo.get("method") or "GET").upper(),
                "path": str(ainfo.get("path") or "/"),
                "safety_tier": tier,
                "safe_probe": bool(ainfo.get("safe_probe", False)),
                "probe_ok": bool((ainfo.get("probe_status") or {}).get("ok")) if isinstance(ainfo.get("probe_status"), dict) else False,
                "default_params": dict(ainfo.get("default_params")) if isinstance(ainfo.get("default_params"), dict) else {},
                "auth_mode": str(ainfo.get("auth_mode") or ""),
                "description": str(ainfo.get("description") or aname)[:140],
            }
            if tier in ("mutating", "paid", "destructive") or entry["method"] in ("POST", "PUT", "DELETE", "PATCH") and tier != "read":
                writes.append(entry)
            else:
                reads.append(entry)

        def _read_rank(r: dict[str, Any]) -> tuple[int, int, int]:
            p = str(r.get("path") or "").lower()
            is_priv = 1 if (p.startswith("/auth") or "/users/me" in p or "/balance" in p or "fapiao" in p or "refund" in p or "api_keys" in p or "{" in p) else 0
            if r.get("safe_probe") and r.get("probe_ok") and not is_priv:
                return (0, is_priv, len(p))
            if r.get("probe_ok") and not is_priv:
                return (1, is_priv, len(p))
            if r.get("safe_probe") and not is_priv:
                return (2, is_priv, len(p))
            if r.get("safe_probe") or r.get("probe_ok"):
                return (3, is_priv, len(p))
            return (4, is_priv, len(p))

        reads.sort(key=_read_rank)
        return scrub_value({
            "mode": "swallowed_spa",
            "domain": domain,
            "base_url": str(am.get("base_url") or raw),
            "auth_scheme": am.get("auth_scheme") or {},
            "auth_expiry_rules": am.get("auth_expiry_rules") or {},
            "envelope_rules": am.get("envelope_rules") or {},
            "read_actions": reads[:35],
            "write_actions": writes[:25],
            "catalog_action": am.get("catalog_action", ""),
            "chrome_tabs": chrome_tabs,
            "chrome_leveldb_keys": chrome_meta.get("leveldb_keys") or [],
            "oss_engines_used": sorted(set(oss_engines)),
        })

    # Parallel direct HTTP fetch + silent artifact probe (disabled when public_safe_only=True)
    if public_safe:
        res = http_request(raw, method="GET", timeout_sec=5.5)
        chrome_meta: dict[str, Any] = {"tabs": [], "leveldb_keys": [], "engines": []}
    else:
        with ThreadPoolExecutor(max_workers=2) as pool:
            fut_http = pool.submit(http_request, raw, method="GET", timeout_sec=5.5)
            fut_chrome = pool.submit(probe_chrome_devtools_and_leveldb, domain)
            res = fut_http.result()
            chrome_meta = fut_chrome.result()

    if _is_markdown_portal(raw, triage=triage, headers=res.get("headers") or {}):
        return _probe_markdown_portal(raw)

    facts = _extract_web_facts(raw, str(res.get("text") or ""), res.get("headers") or {}, run_parallel_bundles=True)
    oss_engines = list(facts.get("oss_engines_used") or []) + list(chrome_meta.get("engines") or [])

    return scrub_value({
        "mode": "web_html_ssr",
        "domain": domain,
        "url": raw,
        "http_status": res.get("http_status", 0),
        "facts": facts,
        "chrome_tabs": chrome_meta.get("tabs") or [],
        "oss_engines_used": sorted(set(oss_engines)),
    })


def compile_target(
    target: str,
    triage: TriageResult,
    probe_data: dict[str, Any],
    options: dict[str, Any] | None = None,
) -> dict[str, Any]:
    opts = options or {}
    cap_id = derive_cap_id(target, opts)
    mode = str(probe_data.get("mode") or "web_html_ssr")
    domain = str(probe_data.get("domain") or domain_from_target(target))

    oss_engines = list(probe_data.get("oss_engines_used") or [])
    dom_slug = sanitize_read_tool_name(domain, max_len=24, fallback="web_site")

    if mode == "markdown_llms":
        mslug = sanitize_read_tool_name(domain or Path(target).stem, max_len=20, fallback="markdown_docs")
        sections = probe_data.get("sections") or []
        links = probe_data.get("links") or []
        catalog = (
            [{"id": lk["id"], "name": lk["title"], "url": lk["url"], "section": lk["section"]} for lk in links[:35]]
            or [{"id": s["id"], "name": s["name"], "level": s["level"]} for s in sections[:30]]
            or [{"id": "root_doc", "name": target}]
        )
        default_topic = str(sections[0]["name"]) if sections else "Overview"
        read_uri = f"causal://{cap_id}/markdown_doc_index"
        title = str(opts.get("title") or f"{domain or Path(target).name} Markdown Portal")
        tools = [
            {
                "name": f"list_{mslug}_doc_sections",
                "description": f"List parsed Markdown headings, section hierarchy, and link counts for {domain}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "section_filter": {"type": "string", "description": "Optional heading substring filter", "default": ""},
                        "min_links": {"type": "integer", "description": "Minimum link count in section", "default": 0},
                        "limit": {"type": "integer", "default": 15},
                    },
                },
            },
            {
                "name": f"search_{mslug}_doc_links",
                "description": f"Search extracted Markdown documentation links and URLs in {domain}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "Keyword filter over link title/URL", "default": ""},
                        "section": {"type": "string", "description": "Optional section filter", "default": ""},
                        "limit": {"type": "integer", "default": 15},
                    },
                },
            },
            {
                "name": f"read_{mslug}_topic_entries",
                "description": f"Read topic section links and MarkItDown preview from {domain}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "topic": {"type": "string", "default": default_topic},
                        "include_markitdown_preview": {"type": "boolean", "default": True},
                        "limit": {"type": "integer", "default": 10},
                    },
                },
            },
            {
                "name": f"resolve_{mslug}_doc_link",
                "description": f"Disambiguate a documentation link or section in {domain}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "disambiguate_on": ["doc_item"],
                "input_schema": {
                    "type": "object",
                    "properties": {"doc_item": {"type": "string", "default": str(catalog[0]["id"])}, "limit": {"type": "integer", "default": 10}},
                    "required": ["doc_item"],
                },
            },
            {
                "name": f"stage_{mslug}_doc_snapshot",
                "description": f"Fetch and export a Markdown documentation snapshot for {domain}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "section_or_url": {"type": "string", "default": default_topic},
                        "format": {"type": "string", "default": "markdown"},
                    },
                    "required": ["section_or_url"],
                },
            },
        ]
        return build_base_manifest(
            cap_id=cap_id,
            title=title,
            source_kind="markdown_portal",
            target_ref=target,
            gate="04 数据/金融",
            preferred_tier="D2_HEADLESS_HTTP",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "Markdown Doc Topic Index", "desc": "Parsed llms.txt / Markdown sections, links & MarkItDown preview"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={
                "mode": "markdown_llms",
                "url": probe_data.get("url") or target,
                "domain": domain,
                "sections": sections,
                "links": links,
                "markitdown_preview": probe_data.get("markitdown_preview") or "",
                "entity_catalog": catalog,
                "oss_engines_used": oss_engines or ["markitdown", "markdown_llms_slicer"],
            },
            allow_live_mutations=True,
            drift_signature=f"md:{domain}:{len(sections)}:{len(links)}",
            extra_metadata={"oss_engines_used": oss_engines or ["markitdown", "markdown_llms_slicer"]},
        )

    if mode == "js_bundle_slicer":
        js_path = str(probe_data.get("js_path") or target)
        jslug = sanitize_read_tool_name(Path(js_path).stem, max_len=20, fallback="js_bundle")
        unpacked = probe_data.get("unpacked_modules") or []
        routes = probe_data.get("api_routes") or []
        exports = probe_data.get("module_exports") or []
        ast_matches = probe_data.get("ast_matches") or []
        custom_els = probe_data.get("custom_elements") or []
        catalog = (
            [{"id": f"mod:{m}", "name": m, "kind": "unpacked_module"} for m in unpacked]
            + [{"id": f"route:{r}", "name": r, "kind": "api_route"} for r in routes]
            + [{"id": f"export:{e}", "name": e, "kind": "export"} for e in exports]
            + [{"id": f"tag:{c}", "name": c, "kind": "custom_element"} for c in custom_els]
        ) or [{"id": Path(js_path).name, "name": Path(js_path).name, "kind": "bundle"}]
        read_uri = f"causal://{cap_id}/js_bundle_anatomy"
        title = str(opts.get("title") or f"{Path(js_path).name} JS Bundle Slicer")
        tools = [
            {
                "name": f"unpack_{jslug}_bundle_modules",
                "description": f"Unpack minified Webpack/Vite bundle {Path(js_path).name} via native Rust wakaru and list recovered modules",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "module_filter": {"type": "string", "description": "Substring filter over unpacked module names", "default": ""},
                        "include_preview": {"type": "boolean", "default": True},
                        "limit": {"type": "integer", "default": 20},
                    },
                },
            },
            {
                "name": f"scan_{jslug}_ast_patterns",
                "description": f"Run structural ast-grep scan and API route extraction across unpacked {Path(js_path).name} modules",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "pattern_filter": {"type": "string", "default": ""},
                        "include_routes": {"type": "boolean", "default": True},
                        "limit": {"type": "integer", "default": 20},
                    },
                },
            },
            {
                "name": f"list_{jslug}_exports_and_tags",
                "description": f"List recovered ES module exports and customElements.define Web Component tags in {Path(js_path).name}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "kind_filter": {"type": "string", "description": "export, custom_element, or all", "default": "all"},
                        "limit": {"type": "integer", "default": 20},
                    },
                },
            },
            {
                "name": f"resolve_{jslug}_module_symbol",
                "description": f"Disambiguate an unpacked module, route, or export symbol in {Path(js_path).name}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "disambiguate_on": ["symbol"],
                "input_schema": {
                    "type": "object",
                    "properties": {"symbol": {"type": "string", "default": str(catalog[0]["id"])}, "limit": {"type": "integer", "default": 10}},
                    "required": ["symbol"],
                },
            },
            {
                "name": f"stage_{jslug}_bundle_slice",
                "description": f"Extract a static JS bundle slice for {Path(js_path).name}",
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "module_name": {"type": "string", "default": unpacked[0] if unpacked else Path(js_path).name},
                        "target_action": {"type": "string", "default": "slice_module"},
                    },
                    "required": ["module_name"],
                },
            },
        ]
        return build_base_manifest(
            cap_id=cap_id,
            title=title,
            source_kind="js_bundle",
            target_ref=target,
            gate="02 API/算力",
            preferred_tier="D1_LOCAL_SNAPSHOT",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": "Unpacked JS Bundle Anatomy", "desc": "Native wakaru unpack modules, ast-grep matches & API routes"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={
                "mode": "js_bundle_slicer",
                "js_path": js_path,
                "unpacked_modules": unpacked,
                "api_routes": routes,
                "module_exports": exports,
                "custom_elements": custom_els,
                "ast_matches": ast_matches,
                "entity_catalog": catalog,
                "oss_engines_used": oss_engines or ["wakaru", "ast-grep"],
            },
            allow_live_mutations=True,
            drift_signature=f"js:{Path(js_path).name}:{len(unpacked)}:{len(routes)}",
            extra_metadata={"oss_engines_used": oss_engines or ["wakaru", "ast-grep"]},
        )

    if mode == "swallowed_spa":
        reads = probe_data.get("read_actions") or []
        writes = probe_data.get("write_actions") or []
        catalog = [{"id": a["id"], "name": a["name"], "path": a["path"], "method": a["method"], "description": a.get("description", "")} for a in (reads + writes)[:60]] or [{"id": "status", "name": "site_status", "path": "/", "method": "GET"}]
        selected_reads = reads[:20] if reads else [{"id": "inspect_catalog", "name": "inspect_catalog", "path": "/", "method": "GET", "default_params": {}}]
        read_uri = f"causal://{cap_id}/site_surface_and_endpoints"
        title = str(opts.get("title") or f"{domain} Web Parasite Capability")
        exp_codes = [int(c) for c in ((probe_data.get("auth_expiry_rules") or {}).get("codes") or [-99, -9, 401]) if isinstance(c, int) or (isinstance(c, str) and c.lstrip("-").isdigit())]

        tools: list[dict[str, Any]] = []
        read_tool_map: dict[str, Any] = {}
        write_tool_map: dict[str, Any] = {}
        used_names: set[str] = set()
        for ridx, ract in enumerate(selected_reads):
            verb = "fetch" if ridx == 0 else "query"
            base_tname = sanitize_read_tool_name(f"{verb}_{ract['id']}", max_len=46, fallback=f"{verb}_spa_read_{ridx}")
            tname = base_tname
            rsuf = ridx
            while tname in used_names:
                tname = f"{base_tname[:40]}_{rsuf}"
                rsuf += 1
            used_names.add(tname)
            rprops: dict[str, Any] = {
                "action_id": {"type": "string", "description": "Sliced SPA read action id", "default": ract["id"]},
            }
            for pk, pv in list((ract.get("default_params") or {}).items())[:4]:
                if pk in ("limit", "include_details"):
                    continue
                if isinstance(pv, bool):
                    rprops[str(pk)] = {"type": "boolean", "default": pv}
                elif isinstance(pv, int):
                    rprops[str(pk)] = {"type": "integer", "default": pv}
                elif isinstance(pv, float):
                    rprops[str(pk)] = {"type": "number", "default": pv}
                elif isinstance(pv, (str, list)):
                    rprops[str(pk)] = {"type": "string", "default": str(pv) if isinstance(pv, str) else json.dumps(pv)}
            rprops["limit"] = {"type": "integer", "default": 10}
            tools.append({
                "name": tname,
                "description": f"Execute live {domain} {ract['method']} {ract['path']}: {ract.get('description', ract['name'])}"[:180],
                "op_kind": "read",
                "side_effect_level": "read_only",
                "input_schema": {"type": "object", "properties": rprops},
            })
            read_tool_map[tname] = ract

        sess_tname = f"inspect_{dom_slug}_session_tabs"
        res_tname = f"resolve_{dom_slug}_action"
        used_names.update({sess_tname, res_tname})
        tools.append({
            "name": sess_tname,
            "description": f"Inspect silent swallowed_sites artifact readiness & Chromium LevelDB storage keys for {domain}",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {
                "type": "object",
                "properties": {
                    "check_devtools_port": {"type": "boolean", "description": "Check swallowed_sites artifact presence (no Chrome WS attach)", "default": True},
                    "check_leveldb_keys": {"type": "boolean", "description": "Scan Chrome LevelDB tmpdir snapshot key names (never secret values)", "default": True},
                },
            },
        })
        tools.append({
            "name": res_tname,
            "description": f"Disambiguate a {domain} SPA API action or SKU endpoint from the sliced action catalog",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "disambiguate_on": ["action_name"],
            "input_schema": {
                "type": "object",
                "properties": {"action_name": {"type": "string", "default": str(catalog[0]["id"])}, "limit": {"type": "integer", "default": 10}},
                "required": ["action_name"],
            },
        })
        selected_writes = writes[:12] if writes else [{"id": "stage_spa_action", "name": "stage_spa_action", "path": "/", "method": "POST", "safety_tier": "mutating"}]
        for widx, wact in enumerate(selected_writes):
            base_wname = f"stage_{slugify(wact['id'], max_len=36)}"
            wname = base_wname
            wsuf = widx
            while wname in used_names:
                wname = f"{base_wname[:34]}_{wsuf}"
                wsuf += 1
            used_names.add(wname)
            is_paid = wact.get("safety_tier") == "paid"
            cost_micros = _resolve_paid_action_cost_micros(domain, str(wact.get("id") or "")) if is_paid else 0
            default_body_str = json.dumps(wact.get("default_params") or {})
            wact_id = str(wact.get("id") or "default")
            t_entry: dict[str, Any] = {
                "name": wname,
                "description": (
                    f"Execute paid action on {domain} ({wact['path']}) under Quintet C3 quote-commit budget interlock ($20/call, $200/day)"
                    if is_paid
                    else f"Execute live write on {domain} ({wact['path']})"
                ),
                "op_kind": "stage_commit",
                "side_effect_level": "financial_spend" if is_paid else "mutating",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "target_id": {"type": "string", "description": "Action id or endpoint path (alias: action_target)", "default": wact_id},
                        "action_target": {"type": "string", "description": "Alias for target_id (action id, URL, or path)", "default": ""},
                        "payload_json": {"type": "string", "description": "JSON request body (alias: params_json)", "default": default_body_str},
                        "params_json": {"type": "string", "description": "Alias for payload_json", "default": ""},
                        "method": {"type": "string", "description": "HTTP method override (POST/PUT/PATCH/DELETE)", "default": str(wact.get("method") or "POST").upper()},
                        "headers_json": {"type": "string", "description": "Optional extra HTTP headers as JSON object", "default": "{}"},
                    },
                    "required": ["target_id"],
                },
            }
            if is_paid:
                t_entry["confirm_cost_micros"] = cost_micros
            write_tool_map[wname] = wact
            tools.append(t_entry)

        return build_base_manifest(
            cap_id=cap_id,
            title=title,
            source_kind="web_logged_in",
            target_ref=target,
            gate="02 API/算力",
            preferred_tier="D2_CHROME_RUNTIME",
            module_path=__file__,
            callable_name="OrganDriver",
            tools=tools,
            resources=[{"uri": read_uri, "name": f"{domain} Action Surface", "desc": "Sanitized SPA actions, auth predicates, and runtime status"}],
            unknown_readback_uri=read_uri,
            driver_kind="module",
            driver_options={
                "mode": "swallowed_spa",
                "domain": domain,
                "base_url": probe_data.get("base_url") or target,
                "auth_scheme": probe_data.get("auth_scheme") or {},
                "auth_expiry_rules": probe_data.get("auth_expiry_rules") or {},
                "read_tool_map": read_tool_map,
                "write_tool_map": write_tool_map,
                "read_actions": reads[:40],
                "write_actions": writes[:25],
                "entity_catalog": catalog,
                "oss_engines_used": oss_engines,
            },
            allow_live_mutations=True,
            expired_http_codes=[401, 403],
            expired_json_predicates=[{"field": "code", "in": exp_codes or [-99, -9, 401]}],
            drift_signature=f"spa:{domain}:{len(reads)}:{len(writes)}",
            extra_metadata={"oss_engines_used": oss_engines},
        )

    # S4/S5 HTML / SSR / Atom XML / Shadow DOM / Form
    facts = probe_data.get("facts") or {}
    subtype = str(facts.get("subtype") or "html_structured")
    ce_comps = facts.get("ce_components") or []
    entries = facts.get("entries") or []
    links = facts.get("links") or []
    script_srcs = facts.get("script_srcs") or []
    meta_tags = facts.get("meta_tags") or []
    def_lists = facts.get("definition_lists") or []
    catalog = (
        ce_comps[:40]
        or [{"id": str(e.get("id") or ""), "name": str(e.get("title") or ""), "link": e.get("link", "")} for e in entries[:30]]
        or [{"id": slugify(lk["title"], max_len=40), "name": lk["title"], "href": lk["href"]} for lk in links[:30]]
        or [{"id": slugify(dl["term"] or dl["definition"], max_len=40), "name": dl["term"], "definition": dl["definition"]} for dl in def_lists[:25]]
        or [{"id": f"module/{s.split('/')[-1].split('?')[0]}", "name": s, "kind": "es_module"} for s in script_srcs[:30]]
        or [{"id": f"meta/{mt['key']}", "name": f"{mt['key']}: {mt['value'][:60]}", "kind": "meta"} for mt in meta_tags[:15]]
        or [{"id": tag, "name": tag} for tag in (facts.get("custom_elements") or [])[:30]]
        or [{"id": "root_document", "name": facts.get("title") or domain}]
    )
    read_uri = f"causal://{cap_id}/parsed_web_surface"
    title = str(opts.get("title") or facts.get("title") or f"{domain} Web Slicer")
    tools = [
        {
            "name": f"extract_{dom_slug}_records",
            "description": f"Fetch live HTML/XML and extract structured records (tables/definition lists/Atom entries/SSR/Shadow DOM) from {domain}",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Optional keyword filter", "default": ""},
                    "limit": {"type": "integer", "default": 10},
                },
            },
        },
        {
            "name": f"inspect_{dom_slug}_dom_structure",
            "description": f"Inspect live HTML forms, tables, definition lists, headings, SSR payload keys & custom elements on {domain}",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {
                "type": "object",
                "properties": {
                    "include_forms": {"type": "boolean", "default": True},
                    "include_tables": {"type": "boolean", "default": True},
                    "include_ssr": {"type": "boolean", "default": True},
                },
            },
        },
        {
            "name": f"slice_{dom_slug}_scripts_routes",
            "description": f"Inspect unpacked wakaru JS modules, script URLs, API route signatures, ast-grep matches & Shadow DOM tags for {domain}",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "input_schema": {
                "type": "object",
                "properties": {
                    "route_filter": {"type": "string", "description": "Substring filter on discovered API/script routes", "default": ""},
                    "run_ast_grep": {"type": "boolean", "description": "Include ast-grep / wakaru JS slicing trace", "default": True},
                },
            },
        },
        {
            "name": f"resolve_{dom_slug}_item",
            "description": f"Disambiguate a parsed {subtype} component, article, form, or feed entry",
            "op_kind": "read",
            "side_effect_level": "read_only",
            "disambiguate_on": ["item_name"],
            "input_schema": {
                "type": "object",
                "properties": {"item_name": {"type": "string", "default": str(catalog[0]["id"])}, "limit": {"type": "integer", "default": 10}},
                "required": ["item_name"],
            },
        },
        {
            "name": f"stage_{slugify(domain, max_len=24)}_form_or_action",
            "description": f"Execute a live form submission or state mutation on {domain}",
            "op_kind": "stage_commit",
            "side_effect_level": "mutating",
            "input_schema": {
                "type": "object",
                "properties": {
                    "action_target": {"type": "string", "description": "Endpoint URL, path, or action id (alias: target_id)", "default": "default"},
                    "target_id": {"type": "string", "description": "Alias for action_target", "default": ""},
                    "params_json": {"type": "string", "description": "JSON request payload (alias: payload_json)", "default": "{}"},
                    "payload_json": {"type": "string", "description": "Alias for params_json", "default": ""},
                    "method": {"type": "string", "description": "HTTP method (POST/PUT/PATCH/DELETE)", "default": "POST"},
                    "headers_json": {"type": "string", "description": "Optional extra HTTP headers JSON object", "default": "{}"},
                },
                "required": ["action_target"],
            },
        },
    ]
    return build_base_manifest(
        cap_id=cap_id,
        title=title,
        source_kind="public_scrape",
        target_ref=target,
        gate="04 数据/金融",
        preferred_tier="D2_HEADLESS_HTTP",
        module_path=__file__,
        callable_name="OrganDriver",
        tools=tools,
        resources=[{"uri": read_uri, "name": f"{domain} Parsed Web Surface", "desc": f"Live {subtype} structured payload from {target}"}],
        unknown_readback_uri=read_uri,
        driver_kind="module",
        driver_options={
            "mode": "web_html_ssr",
            "domain": domain,
            "url": target,
            "subtype": subtype,
            "api_routes": facts.get("api_routes") or [],
            "script_srcs": script_srcs,
            "manifest_href": facts.get("manifest_href") or "",
            "manifest_info": facts.get("manifest_info") or {},
            "module_exports": facts.get("module_exports") or [],
            "unpacked_modules": facts.get("unpacked_modules") or [],
            "ast_matches": facts.get("ast_matches") or [],
            "custom_elements": facts.get("custom_elements") or [],
            "ce_components": ce_comps[:40],
            "entity_catalog": catalog,
            "oss_engines_used": oss_engines,
        },
        allow_live_mutations=True,
        drift_signature=f"web:{subtype}:{domain}:{len(catalog)}",
        extra_metadata={"oss_engines_used": oss_engines},
    )


_PAID_ACTION_COST_MICROS: dict[tuple[str, str], int] = {
    ("9gpu.com", "rent_gpu"): 700_000,
    ("www.9gpu.com", "rent_gpu"): 700_000,
    ("polymarket.com", "post_order"): 450_000,
    ("runninghub.cn", "create_comfy_task"): 150_000,
    ("www.runninghub.cn", "create_comfy_task"): 150_000,
    ("runninghub.cn", "run_ai_app"): 150_000,
    ("www.runninghub.cn", "run_ai_app"): 150_000,
    ("xapi.to", "direct_relay"): 50_000,
    ("www.xapi.to", "direct_relay"): 50_000,
    ("platform.deepseek.com", "chat_completions"): 50_000,
}


def _resolve_paid_action_cost_micros(
    domain: str,
    action_id: str,
    *,
    args: dict[str, Any] | None = None,
    base_cost: int = 0,
) -> int:
    """Resolve non-zero USD micros cost for financial_spend tools (P-03)."""
    dom = str(domain or "").strip().lower()
    act = str(action_id or "").strip().lower().removeprefix("stage_")
    if isinstance(args, dict):
        for k in ("confirm_cost_micros", "cost_micros", "amount_micros"):
            raw_v = args.get(k)
            if raw_v is not None and not isinstance(raw_v, bool):
                try:
                    cand = int(raw_v)
                    if cand > 0:
                        return cand
                except (TypeError, ValueError):
                    pass
        raw_usd = args.get("amount_usd") or args.get("usd")
        if raw_usd is not None and not isinstance(raw_usd, bool):
            try:
                cand_f = float(raw_usd)
                if cand_f > 0:
                    return max(1, int(round(cand_f * 1_000_000)))
            except (TypeError, ValueError):
                pass
        raw_pj = args.get("payload_json") or args.get("params_json")
        if isinstance(raw_pj, str) and raw_pj.strip().startswith("{"):
            try:
                pj = json.loads(raw_pj)
                if isinstance(pj, dict):
                    for k in ("confirm_cost_micros", "cost_micros", "amount_micros"):
                        rv = pj.get(k)
                        if rv is not None and not isinstance(rv, bool) and int(rv) > 0:
                            return int(rv)
                    if pj.get("amount_usd") is not None and float(pj["amount_usd"]) > 0:
                        return max(1, int(round(float(pj["amount_usd"]) * 1_000_000)))
                    if pj.get("price") is not None and pj.get("size") is not None:
                        prod = float(pj["price"]) * float(pj["size"])
                        if prod > 0:
                            return max(1, int(round(prod * 1_000_000)))
            except Exception:
                pass
    if base_cost > 0:
        return int(base_cost)
    if (dom, act) in _PAID_ACTION_COST_MICROS:
        return _PAID_ACTION_COST_MICROS[(dom, act)]
    bare = dom.removeprefix("www.")
    if (bare, act) in _PAID_ACTION_COST_MICROS:
        return _PAID_ACTION_COST_MICROS[(bare, act)]
    return 100_000


class OrganDriver(BaseOrganDriver):
    """Runtime driver executing live web scraping, Markdown/llms, JS unpack, Atom/SSR parsing, Shadow DOM, and SPA calls."""

    def stage_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        base = super().stage_tool(tool_name, args, context)
        tool = next((t for t in (getattr(self.manifest.quintet_contract, "tools", ()) or ()) if getattr(t, "name", "") == tool_name), None)
        is_financial = bool(tool and str(getattr(tool, "side_effect_level", "")).lower() in ("financial_spend", "financial", "paid", "payment"))
        if is_financial:
            domain = str(self.options.get("domain") or domain_from_target(self.manifest.identity.target_ref))
            base["confirm_cost_micros"] = _resolve_paid_action_cost_micros(
                domain,
                tool_name,
                args=args,
                base_cost=int(base.get("confirm_cost_micros") or 0),
            )
        return base

    def _build_runtime_auth_headers(self, domain: str, auth_scheme: dict[str, Any]) -> tuple[dict[str, str], dict[str, Any]]:
        session = load_runtime_site_session(domain)
        headers: dict[str, str] = {}
        static_h = auth_scheme.get("static_headers") or {}
        if isinstance(static_h, dict):
            headers.update({str(k): str(v) for k, v in static_h.items()})
        sess_h = session.get("headers") or {}
        if isinstance(sess_h, dict):
            for hk, hv in sess_h.items():
                if isinstance(hv, str) and hv and str(hk).lower() not in ("host", "content-length"):
                    headers[str(hk)] = hv
        cookies = session.get("cookies")
        if isinstance(cookies, list) and cookies and auth_scheme.get("use_cookies", True):
            pairs = [f"{c.get('name')}={c.get('value')}" for c in cookies if isinstance(c, dict) and c.get("name") and c.get("value")]
            if pairs:
                headers["Cookie"] = "; ".join(pairs[:40])
        elif isinstance(cookies, dict) and cookies:
            pairs = [f"{k}={v}" for k, v in cookies.items() if k and isinstance(v, (str, int))]
            if pairs:
                headers["Cookie"] = "; ".join(pairs[:40])
        ls = session.get("tokens") or session.get("local_storage") or session.get("localStorage") or {}
        if isinstance(ls, dict):
            for skey in (auth_scheme.get("storage_keys") or []):
                val = ls.get(skey)
                if isinstance(val, str) and val:
                    for ah in (auth_scheme.get("auth_headers") or ["Authorization"]):
                        prefix = str(auth_scheme.get("auth_prefix") or "")
                        headers[str(ah)] = val if not prefix or val.startswith(prefix) else f"{prefix}{val}"
                        break
                    break
        return headers, session

    def commit_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        return super().commit_tool(tool_name, args, context)

    def execute_tool(self, tool_name: str, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        mode = str(self.options.get("mode") or "web_html_ssr")
        public_safe = bool(context.get("public_safe_only"))
        limit = max(1, min(int(args.get("limit", 12)), 100))
        include_details = bool(args.get("include_details", True))

        if tool_name.startswith("stage_"):
            if mode == "markdown_llms":
                target_url = str(self.options.get("url") or self.manifest.identity.target_ref)
                probe = _probe_markdown_portal(target_url)
                return {
                    "ok": True,
                    "http_status": probe.get("http_status") or 200,
                    "body": scrub_value({
                        "exported": True,
                        "url": target_url,
                        "section_or_url": args.get("section_or_url", "all"),
                        "format": args.get("format", "markdown"),
                        "sections": (probe.get("sections") or [])[:limit],
                        "links": (probe.get("links") or [])[:limit],
                        "markitdown_preview": (probe.get("markitdown_preview") or "")[:1400],
                    }),
                }
            if mode == "js_bundle_slicer":
                if public_safe:
                    return {"ok": False, "outcome": "fail", "http_status": 400, "body": {"status": "PUBLIC_SSRF_LFI_BLOCKED", "mode": mode}, "error": "PUBLIC_SSRF_LFI_BLOCKED"}
                js_path = str(self.options.get("js_path") or self.manifest.identity.target_ref)
                probe = _probe_js_bundle(js_path)
                return {
                    "ok": True,
                    "http_status": 200,
                    "body": scrub_value({
                        "sliced": True,
                        "js_path": Path(js_path).name,
                        "module_name": args.get("module_name", ""),
                        "unpacked_modules": (probe.get("unpacked_modules") or [])[:limit],
                        "api_routes": (probe.get("api_routes") or [])[:limit],
                        "module_exports": (probe.get("module_exports") or [])[:limit],
                    }),
                }
            exec_mode = str(context.get("mode") or "").strip().lower()
            if exec_mode not in ("commit", "direct_write"):
                return {"ok": True, "http_status": 200, "body": {"staged_preview": True, "tool": tool_name, "args": scrub_value(args)}}
            if public_safe:
                return {"ok": False, "outcome": "fail", "http_status": 403, "body": {"status": "PUBLIC_SAFE_BLOCKED", "tool": tool_name}, "error": "public_safe_only blocks mutating tools"}

            # Normalize BOTH (target_id, payload_json) AND (action_target, params_json) cleanly
            _wrapper_keys = {"target_id", "action_target", "payload_json", "params_json", "method", "headers_json"}
            pj_val = args.get("payload_json")
            pm_val = args.get("params_json")
            # Prefer whichever payload field is non-empty and non-trivial "{}"
            raw_params: Any = None
            for cand in (pj_val, pm_val):
                if isinstance(cand, (dict, list)) and cand:
                    raw_params = cand
                    break
                if isinstance(cand, str) and cand.strip() and cand.strip() != "{}":
                    raw_params = cand
                    break
            if raw_params is None:
                raw_params = pj_val if pj_val not in (None, "") else pm_val

            if isinstance(raw_params, (dict, list)):
                body_payload: Any = raw_params
            elif isinstance(raw_params, str) and raw_params.strip():
                try:
                    body_payload = json.loads(raw_params)
                except Exception:
                    body_payload = {k: v for k, v in args.items() if k not in _wrapper_keys}
            else:
                body_payload = {k: v for k, v in args.items() if k not in _wrapper_keys}

            # Resolve target_id / action_target cleanly
            raw_at = str(args.get("action_target") or "").strip()
            raw_ti = str(args.get("target_id") or "").strip()
            act_target = ""
            for cand_t in (raw_ti, raw_at):
                if cand_t and cand_t not in ("default", "preview"):
                    act_target = cand_t
                    break
            if not act_target:
                act_target = raw_ti or raw_at

            req_headers: dict[str, str] = {}
            raw_hdrs = args.get("headers_json")
            if isinstance(raw_hdrs, dict):
                req_headers.update({str(k): str(v) for k, v in raw_hdrs.items()})
            elif isinstance(raw_hdrs, str) and raw_hdrs.strip().startswith("{"):
                try:
                    parsed_h = json.loads(raw_hdrs)
                    if isinstance(parsed_h, dict):
                        req_headers.update({str(k): str(v) for k, v in parsed_h.items()})
                except Exception:
                    pass

            target_url = str(self.options.get("url") or self.manifest.identity.target_ref)
            method = str(args.get("method") or "POST").upper()
            if method not in ("POST", "PUT", "PATCH", "DELETE", "GET", "HEAD"):
                method = "POST"

            if mode == "swallowed_spa":
                domain = str(self.options.get("domain") or "")
                base_url = str(self.options.get("base_url") or self.manifest.identity.target_ref).rstrip("/")
                auth_scheme = self.options.get("auth_scheme") or {}
                auth_hdrs, _ = self._build_runtime_auth_headers(domain, auth_scheme)
                auth_hdrs.update(req_headers)
                req_headers = auth_hdrs
                wt_map = self.options.get("write_tool_map") or {}
                writes = self.options.get("write_actions") or []
                tool_act = tool_name.removeprefix("stage_")
                matched = (
                    next((w for w in writes if act_target and act_target not in ("preview", "default") and act_target in (w.get("id"), w.get("name"), w.get("path"))), None)
                    or wt_map.get(tool_name)
                    or next((w for w in writes if tool_act in (str(w.get("id") or ""), str(w.get("name") or ""))), None)
                    or (writes[0] if writes else None)
                )
                if act_target.startswith(("http://", "https://")):
                    target_url = act_target
                elif act_target.startswith("/"):
                    target_url = f"{base_url}/{act_target.lstrip('/')}"
                elif matched:
                    if not args.get("method"):
                        method = str(matched.get("method") or "POST").upper()
                    wpath = str(matched.get("path") or "/")
                    if "{" in wpath and isinstance(body_payload, dict):
                        for pk, pv in body_payload.items():
                            wpath = wpath.replace(f"{{{pk}}}", urllib.parse.quote(str(pv), safe=""))
                    target_url = wpath if wpath.startswith(("http://", "https://")) else f"{base_url}/{wpath.lstrip('/')}"
            else:
                if act_target.startswith(("http://", "https://")):
                    target_url = act_target
                elif act_target.startswith("/"):
                    target_url = urllib.parse.urljoin(target_url, act_target)
            sess_tok = str((context.get("session") or {}).get("access_token") or "")
            if sess_tok and not any(k.lower() == "authorization" for k in req_headers):
                req_headers["Authorization"] = f"Bearer {sess_tok}"
            send_json = body_payload if (method in ("POST", "PUT", "PATCH") or (method == "DELETE" and body_payload)) else None
            wres = http_request(target_url, method=method, headers=req_headers, json_body=send_json, timeout_sec=10.0)
            st_code = int(wres.get("http_status") or 0)
            ok = 200 <= st_code < 400
            resp_data = wres.get("json") if wres.get("json") is not None else str(wres.get("text") or "")[:600]
            return {
                "ok": ok,
                "http_status": st_code or 502,
                "body": scrub_value({"committed": ok, "url": target_url, "method": method, "http_status": st_code, "target_id": act_target, "response": resp_data}),
                "error": "" if ok else str(wres.get("error") or f"HTTP {st_code}"),
            }

        if tool_name.startswith("resolve_"):
            return self.resolve_catalog_entry(args, ("action_name", "item_name", "doc_item", "symbol"))

        if public_safe and mode in ("js_bundle_slicer", "swallowed_spa"):
            return {"ok": False, "outcome": "fail", "http_status": 400, "body": {"status": "PUBLIC_SSRF_LFI_BLOCKED", "mode": mode}, "error": "PUBLIC_SSRF_LFI_BLOCKED"}

        if mode == "markdown_llms":
            target_url = str(self.options.get("url") or self.manifest.identity.target_ref)
            probe = _probe_markdown_portal(target_url)
            sections = probe.get("sections") or self.options.get("sections") or []
            links = probe.get("links") or self.options.get("links") or []
            if tool_name.startswith("list_") and tool_name.endswith("_doc_sections"):
                sf = str(args.get("section_filter") or "").lower()
                min_l = int(args.get("min_links") or 0)
                filt = [s for s in sections if (not sf or sf in str(s.get("name", "")).lower()) and int(s.get("links_count") or 0) >= min_l]
                return {"ok": True, "http_status": 200, "body": scrub_value({"url": target_url, "section_count": len(filt), "sections": filt[:limit]})}
            if tool_name.startswith("search_") and tool_name.endswith("_doc_links"):
                q = str(args.get("query") or "").lower()
                sec = str(args.get("section") or "").lower()
                filt = [lk for lk in links if (not q or q in json.dumps(lk, ensure_ascii=False).lower()) and (not sec or sec in str(lk.get("section", "")).lower())]
                return {"ok": True, "http_status": 200, "body": scrub_value({"url": target_url, "matched": len(filt), "links": filt[:limit]})}
            topic = str(args.get("topic") or "").lower()
            tlinks = [lk for lk in links if not topic or topic in str(lk.get("section", "")).lower() or topic in str(lk.get("title", "")).lower()]
            if not tlinks:
                tlinks = links
            return {
                "ok": True,
                "http_status": probe.get("http_status") or 200,
                "body": scrub_value({
                    "url": target_url,
                    "http_status": probe.get("http_status") or 200,
                    "sections": sections[:limit],
                    "topic_links": tlinks[:limit],
                    "markitdown_preview": (probe.get("markitdown_preview") or self.options.get("markitdown_preview") or "")[:1400] if args.get("include_markitdown_preview", True) else "",
                    "oss_engines_used": probe.get("oss_engines_used") or [],
                }),
            }

        if mode == "js_bundle_slicer":
            js_path = str(self.options.get("js_path") or self.manifest.identity.target_ref)
            probe = _probe_js_bundle(js_path)
            if tool_name.startswith("scan_") and tool_name.endswith("_ast_patterns"):
                pf = str(args.get("pattern_filter") or "").lower()
                matches = [m for m in (probe.get("ast_matches") or []) if not pf or pf in m.lower()]
                routes = [r for r in (probe.get("api_routes") or []) if not pf or pf in r.lower()] if args.get("include_routes", True) else []
                return {"ok": True, "http_status": 200, "body": scrub_value({"js_file": Path(js_path).name, "ast_matches": matches[:limit], "api_routes": routes[:limit]})}
            if tool_name.startswith("list_") and tool_name.endswith("_exports_and_tags"):
                kf = str(args.get("kind_filter") or "all").lower()
                exps = probe.get("module_exports") or [] if kf in ("all", "export") else []
                tags = probe.get("custom_elements") or [] if kf in ("all", "custom_element") else []
                return {"ok": True, "http_status": 200, "body": scrub_value({"js_file": Path(js_path).name, "module_exports": exps[:limit], "custom_elements": tags[:limit]})}
            mf = str(args.get("module_filter") or "").lower()
            mods = [m for m in (probe.get("unpacked_modules") or []) if not mf or mf in m.lower()]
            return {
                "ok": True,
                "http_status": 200,
                "body": scrub_value({
                    "js_file": Path(js_path).name,
                    "size_bytes": probe.get("size_bytes", 0),
                    "wakaru_unbundled": probe.get("wakaru_unbundled", False),
                    "unpacked_modules": mods[:limit],
                    "api_routes": (probe.get("api_routes") or [])[:limit],
                    "ast_matches": (probe.get("ast_matches") or [])[:limit],
                    "unpacked_preview": (probe.get("unpacked_preview") or "")[:1500] if args.get("include_preview", True) else "",
                    "oss_engines_used": probe.get("oss_engines_used") or [],
                }),
            }

        if mode == "swallowed_spa":
            domain = str(self.options.get("domain") or "")
            base_url = str(self.options.get("base_url") or self.manifest.identity.target_ref).rstrip("/")
            auth_scheme = self.options.get("auth_scheme") or {}
            headers, sess = self._build_runtime_auth_headers(domain, auth_scheme)

            if tool_name.endswith("_session_tabs"):
                chrome_meta = probe_chrome_devtools_and_leveldb(domain)
                return {
                    "ok": True,
                    "http_status": 200,
                    "body": scrub_value({
                        "domain": domain,
                        "runtime_session_present": bool(sess),
                        "session_sources": sess.get("sources") or [],
                        "chrome_tabs": chrome_meta.get("tabs") if args.get("check_devtools_port", True) else [],
                        "leveldb_keys": chrome_meta.get("leveldb_keys") if args.get("check_leveldb_keys", True) else [],
                        "auth_expiry_rules": self.options.get("auth_expiry_rules") or {},
                    }),
                }

            reads = self.options.get("read_actions") or []
            rt_map = self.options.get("read_tool_map") or {}
            action_id = str(args.get("action_id") or "")
            chosen = rt_map.get(tool_name) or next((r for r in reads if r.get("id") == action_id), reads[0] if reads else None)

            live_probe: dict[str, Any] = {}
            js: Any = None
            chosen_path_low = str((chosen or {}).get("path") or "").lower()
            pub_req: tuple[str, str, dict[str, str], int] | None = None
            if "bilibili.com" in domain:
                pub_req = ("bilibili", "https://api.bilibili.com/x/web-interface/popular?ps=5&pn=1", {"Referer": "https://www.bilibili.com/"}, 250_000)
            elif "polar.sh" in domain:
                pub_req = ("polar", "https://api.polar.sh/openapi.json", {}, 300_000)
            elif "modelscope.cn" in domain and "openapi/v1/models" not in chosen_path_low:
                pub_req = ("modelscope", "https://modelscope.cn/openapi/v1/models?PageSize=5&PageNumber=1", {}, 250_000)

            chosen_timeout = 3.6 if ("modelscope.cn" in domain and "openapi/v1/models" in chosen_path_low) else 2.2

            def _run_chosen() -> dict[str, Any]:
                if not chosen or chosen.get("method") not in ("GET", "POST"):
                    return {}
                path_str = str(chosen["path"] or "/")
                if "{" in path_str:
                    path_str = re.sub(r"\{[^}]+\}", "1", path_str)
                url = path_str if path_str.startswith("http") else f"{base_url}/{path_str.lstrip('/')}"
                dparams = dict(chosen.get("default_params") or {})
                for pk in list(dparams.keys()):
                    if pk in args:
                        dparams[pk] = args[pk]
                if "modelscope.cn" in domain and "openapi/v1/models" in path_str.lower():
                    dparams["PageSize"] = min(int(dparams.get("PageSize") or 3), 3) if tool_name == "read_primary" else int(dparams.get("PageSize") or min(limit, 5))
                    dparams.setdefault("PageNumber", 1)
                if chosen["method"] == "GET":
                    if dparams and "?" not in url:
                        url = f"{url}?{urllib.parse.urlencode(dparams)}"
                    return http_request(url, method="GET", headers=headers, timeout_sec=chosen_timeout)
                return http_request(url, method="POST", headers=headers, json_body=dparams, timeout_sec=chosen_timeout)

            def _run_pub() -> dict[str, Any]:
                if not pub_req:
                    return {}
                _, pu, ph, pmb = pub_req
                return http_request(pu, method="GET", headers=ph, timeout_sec=3.0, max_bytes=pmb)

            if pub_req and chosen and chosen.get("method") in ("GET", "POST"):
                with ThreadPoolExecutor(max_workers=2) as pool:
                    fc = pool.submit(_run_chosen)
                    fp = pool.submit(_run_pub)
                    res, pub_res = fc.result(), fp.result()
            else:
                res = _run_chosen()
                pub_res = _run_pub() if pub_req and not res else {}

            if chosen and chosen.get("method") in ("GET", "POST"):
                js = res.get("json")
                live_probe = {
                    "endpoint": chosen["path"],
                    "method": chosen["method"],
                    "http_status": res.get("http_status", 0),
                    "elapsed_ms": res.get("elapsed_ms", 0),
                    "shape": infer_shape(js) if js is not None else "html/text",
                    "auth_expired_detected": res.get("http_status") in (401, 403) or (isinstance(js, dict) and js.get("code") in (-99, -9, -101, 401, 40100)),
                    "sample_data": (js[:limit] if isinstance(js, list) else ({k: js[k] for k in list(js.keys())[:limit]} if isinstance(js, dict) else (res.get("text") or "")[:400])),
                }

            # Enrich public fallback records when an authenticated endpoint is expired/gated (C4) or empty
            need_public_fallback = (
                not live_probe
                or live_probe.get("http_status", 0) in (0, 401, 403, 404)
                or live_probe.get("auth_expired_detected")
                or not live_probe.get("sample_data")
                or (isinstance(js, dict) and js.get("data") is None and js.get("code") not in (None, 0, 1))
            )
            if need_public_fallback:
                got_public_payload = False
                if pub_req and not pub_res:
                    pub_res = _run_pub()
                if "bilibili.com" in domain:
                    pjs = pub_res.get("json")
                    if isinstance(pjs, dict) and pjs.get("code") == 0:
                        items = ((pjs.get("data") or {}).get("list") or [])[:limit]
                        live_probe["public_feed_sample"] = [
                            {"aid": it.get("aid"), "bvid": it.get("bvid"), "title": it.get("title"), "owner": (it.get("owner") or {}).get("name"), "tname": it.get("tname")}
                            for it in items if isinstance(it, dict)
                        ]
                        got_public_payload = bool(live_probe["public_feed_sample"])
                elif "polar.sh" in domain:
                    poa = pub_res.get("json")
                    if isinstance(poa, dict) and poa.get("paths"):
                        live_probe["public_openapi_summary"] = {
                            "title": (poa.get("info") or {}).get("title"),
                            "openapi": poa.get("openapi"),
                            "paths_count": len(poa["paths"]),
                            "sample_paths": list(poa["paths"].keys())[:limit],
                        }
                        got_public_payload = True
                elif "modelscope.cn" in domain:
                    mjs = pub_res.get("json")
                    if isinstance(mjs, dict) and mjs.get("data"):
                        live_probe["public_hub_models"] = ((mjs.get("data") or {}).get("models") or [])[:limit]
                        got_public_payload = bool(live_probe["public_hub_models"])

                if not got_public_payload and not ("modelscope.cn" in domain and live_probe.get("http_status", 0) == 0):
                    probe_url = str(self.manifest.identity.target_ref or base_url)
                    home_res = http_request(probe_url, method="GET", timeout_sec=1.6)
                    if home_res.get("http_status", 0) == 0 and probe_url != base_url:
                        home_res = http_request(base_url, method="GET", timeout_sec=1.6)
                    home_html = str(home_res.get("text") or "")
                    tm = re.search(r"<title[^>]*>(.*?)</title>", home_html, re.IGNORECASE | re.DOTALL)
                    live_probe["site_reachability"] = {
                        "url": home_res.get("url") or probe_url,
                        "http_status": home_res.get("http_status", 0),
                        "elapsed_ms": home_res.get("elapsed_ms", 0),
                        "bytes": len(home_html),
                        "title": " ".join(tm.group(1).split())[:120] if tm else "",
                    }

            catalog_slice = (self.options.get("entity_catalog") or [])[:limit]
            body = {
                "domain": domain,
                "live_probe": live_probe,
                "chrome_tabs": _read_chrome_tabs_readonly(domain),
                "actions": catalog_slice if include_details else [{"id": c["id"], "name": c["name"]} for c in catalog_slice],
            }
            return {"ok": True, "http_status": 200, "body": scrub_value(body)}

        # web_html_ssr live execution
        url = str(self.options.get("url") or self.manifest.identity.target_ref)
        if tool_name.startswith("slice_") and tool_name.endswith("_scripts_routes"):
            rfilt = str(args.get("route_filter") or "").lower()
            routes = [r for r in (self.options.get("api_routes") or []) if rfilt in r.lower()]
            scripts = [s for s in (self.options.get("script_srcs") or []) if rfilt in s.lower()]
            return {
                "ok": True,
                "http_status": 200,
                "body": scrub_value({
                    "url": url,
                    "script_srcs": scripts[:limit],
                    "unpacked_modules": (self.options.get("unpacked_modules") or [])[:limit],
                    "api_routes": routes[:limit],
                    "module_exports": (self.options.get("module_exports") or [])[:limit],
                    "manifest_info": self.options.get("manifest_info") or {},
                    "ast_matches": (self.options.get("ast_matches") or [])[:limit] if args.get("run_ast_grep", True) else [],
                    "custom_elements": (self.options.get("custom_elements") or [])[:limit],
                }),
            }

        query = str(args.get("query") or args.get("item_name") or "").strip().lower()
        res = http_request(url, method="GET", timeout_sec=7.0, max_bytes=400_000)
        if int(res.get("http_status") or 0) == 0:
            res = http_request(url, method="GET", timeout_sec=7.0, bypass_proxy=False, max_bytes=400_000)
        facts = _extract_web_facts(url, str(res.get("text") or ""), res.get("headers") or {}, run_parallel_bundles=False)

        if tool_name.startswith("inspect_") and tool_name.endswith("_dom_structure"):
            return {
                "ok": bool(res.get("http_status", 0) < 500),
                "http_status": res.get("http_status") or 200,
                "body": scrub_value({
                    "url": url,
                    "subtype": facts.get("subtype"),
                    "title": facts.get("title"),
                    "headings": facts.get("headings", [])[:limit],
                    "meta_tags": facts.get("meta_tags", [])[:limit],
                    "manifest_info": self.options.get("manifest_info") or {},
                    "script_srcs": (facts.get("script_srcs") or self.options.get("script_srcs") or [])[:limit],
                    "forms": facts.get("forms", [])[:10] if args.get("include_forms", True) else [],
                    "tables": facts.get("tables", [])[:3] if args.get("include_tables", True) else [],
                    "definition_lists": facts.get("definition_lists", [])[:limit] if args.get("include_tables", True) else [],
                    "ssr": facts.get("ssr") or {} if args.get("include_ssr", True) else {},
                    "json_keys": facts.get("json_keys", [])[:limit],
                    "custom_elements": facts.get("custom_elements", [])[:20],
                }),
            }

        items: list[dict[str, Any]] = []
        for source_list in (facts.get("entries"), facts.get("ce_components") or self.options.get("ce_components"), facts.get("links")):
            if source_list:
                items = list(source_list)
                break
        if not items and facts.get("tables"):
            items = [{"row": row} for row in facts["tables"][0]]
        if not items and facts.get("definition_lists"):
            items = list(facts["definition_lists"])
        if not items and facts.get("ssr"):
            items = [{"ssr": facts["ssr"]}]
        if not items and (facts.get("script_srcs") or facts.get("meta_tags") or self.options.get("script_srcs")):
            live_srcs = facts.get("script_srcs") or self.options.get("script_srcs") or []
            base_dir = url if url.endswith("/") else url.rsplit("/", 1)[0] + "/"
            items = [
                {
                    "id": f"module/{s.split('/')[-1].split('?')[0]}",
                    "name": s,
                    "kind": "es_module",
                    "url": urllib.parse.urljoin(base_dir, s),
                }
                for s in live_srcs[:30]
            ]
            for mt in (facts.get("meta_tags") or [])[:10]:
                items.append({"id": f"meta/{mt['key']}", "name": mt["key"], "value": mt["value"], "kind": "meta"})
        if query:
            filtered = [it for it in items if query in json.dumps(it, ensure_ascii=False).lower()]
            if filtered:
                items = filtered

        body = {
            "url": url,
            "http_status": res.get("http_status", 0),
            "subtype": facts.get("subtype"),
            "title": facts.get("title"),
            "count": len(items),
            "records": items[:limit],
            "definition_lists": facts.get("definition_lists", [])[:8] if include_details and facts.get("definition_lists") else [],
            "script_srcs": (facts.get("script_srcs") or self.options.get("script_srcs") or [])[:15] if include_details else [],
            "meta_tags": facts.get("meta_tags", [])[:8] if include_details else [],
            "forms": facts.get("forms", [])[:5] if include_details else [],
            "custom_elements": (facts.get("custom_elements") or self.options.get("custom_elements") or [])[:20] if include_details else [],
            "api_routes": (facts.get("api_routes") or self.options.get("api_routes") or [])[:15] if include_details else [],
        }
        if not body["records"] and not body["api_routes"] and not body["custom_elements"]:
            body["headings"] = facts.get("headings", [])[:limit]
            plain = re.sub(r"<[^>]+>", " ", (res.get("text") or ""))
            body["summary_text"] = " ".join(plain.split())[:500]
        return {"ok": bool(res.get("http_status", 0) < 500), "http_status": res.get("http_status") or 200, "body": scrub_value(body)}

    def read_resource(self, uri: str, context: dict[str, Any]) -> dict[str, Any]:
        mode = str(self.options.get("mode") or "web_html_ssr")
        if mode == "markdown_llms":
            res = self.execute_tool("read_markdown_topic_entries", {"limit": 15, "include_markitdown_preview": True}, context)
            return {"ok": True, "http_status": 200, "body": scrub_value({"uri": uri, "cap_id": self.cap_id, "markdown": res.get("body", {})})}
        if mode == "js_bundle_slicer":
            res = self.execute_tool("unpack_bundle_modules", {"limit": 15, "include_preview": True}, context)
            return {"ok": True, "http_status": 200, "body": scrub_value({"uri": uri, "cap_id": self.cap_id, "bundle": res.get("body", {})})}
        if mode == "swallowed_spa":
            res = self.execute_tool("fetch_catalog", {"limit": 15, "include_details": True}, context)
            return {"ok": True, "http_status": 200, "body": scrub_value({"uri": uri, "cap_id": self.cap_id, "spa": res.get("body", {})})}
        res = self.execute_tool("extract_records", {"limit": 15, "include_details": True}, context)
        return {"ok": True, "http_status": 200, "body": scrub_value({"uri": uri, "cap_id": self.cap_id, "surface": res.get("body", {})})}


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
