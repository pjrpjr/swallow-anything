# Sanitization Audit — v4.0.0 Public Sanitized Edition

Scope: every tracked file in this repository at the `v4.0.0` release commit.
Purpose: make the "sanitized" claim reproducible instead of asserted. Re-run the
commands below against any checkout and compare.

Audit date: `2026-12-07` · Baseline: `3.0.0` (45 tracked files)

---

## 1. Result summary

| Category | Findings before | Findings after | Action |
|---|---:|---:|---|
| Private project name (`reality-os-network` and variants) | 6 | **0** | renamed to `STORE_HOST_REPO` / `store_host_repo_*` |
| Live credentials (API keys, PATs, private keys, JWTs) | 0 | **0** | none needed |
| Private key material (64-hex) | 0 | **0** | one SHA-256 constant, verified non-credential |
| Absolute user home paths (`/Users/<name>/…`) | 0 | **0** | none needed |
| Real email addresses | 0 | **0** | none needed |
| Routable public IPs hardcoded | 0 | **0** | only RFC1918 / CGNAT / TEST-NET / link-local |
| Compiled binary blobs | 0 | **0** | `runtime/bin/umcp` is an ASCII Python script |

No credential, endpoint, customer identifier, or internal hostname is present in
this release.

## 2. Private project name

Baseline had six references to a private repository name in
`swallow_anything/judge_audit_harness.py` (symbol, two report keys, one message)
and `tests/test_cap_ir_and_projector.py` (symbol use).

```
grep -rn "reality-os\|reality_os\|REALITY_OS" --include="*.py" --include="*.md" --include="*.json" .
```

Result at `v4.0.0`: **no matches**. The derived path semantics are unchanged;
only the identifier is generic.

## 3. Credential patterns

```
grep -rnE "(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY|Bearer [A-Za-z0-9._-]{20,})" .
```

Two hits, both **intentional negative-test fixtures** that exist to prove the
secret scrubber works. They are synthetic and unusable:

| File | Line | Value | Verdict |
|---|---:|---|---|
| `tests/test_cap_ir_and_projector.py` | 195 | `Bearer xoxb-secret-token-value-1234567890` | fixture, not a token |
| `swallow_anything/judge_audit_harness.py` | 3035 | `Bearer live-secret-token-leak-987654321` | fixture, not a token |

No other match in the tree.

## 4. Private key material

```
grep -rnoE "\b[0-9a-f]{64}\b" . --include="*.py" --include="*.json" --include="*.md" --include="*.toml"
```

| File | Line | Value | Verdict |
|---|---:|---|---|
| `mcpifier/mcp_projector.py` | 55 | `c80396ab…1aa5f8d` | `EXPECTED_KERNEL_SHA256` — a pinned hash, not a key |
| `tests/test_cap_ir_and_projector.py` | 239 | `a1b2c3d4…e3f4a5b6c` | sequential pattern, obvious test data |

Neither is secp256k1-shaped key material from a real account.

## 5. Network identifiers

```
grep -rnoE "\b([0-9]{1,3}\.){3}[0-9]{1,3}\b" . --include="*.py" --include="*.json" --include="*.md"
```

Every hit is a non-routable or documentation range used by the SSRF/LFI denylist
and its tests: `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
`100.64.0.0/10` (CGNAT), `169.254.169.254` (cloud metadata), `198.18.0.0/15`
(benchmark range), `93.184.216.34` (RFC 5737 example). No production host.

## 6. Filesystem paths

```
grep -rnoE "/Users/[a-z0-9_-]+/[^ \"',)]*" . --include="*.py" --include="*.json" --include="*.md"
```

**No matches.** The codebase resolves home-relative and env-var paths at runtime
(`SWALLOW_STORE_V2_DIR`, `CAUSAL_STORE_V2_DIR`) instead of hardcoding them.

## 7. Email addresses

```
grep -rnoE "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}" . --include="*.py" --include="*.json" --include="*.md"
```

**No matches** outside documentation examples.

## 8. Binary assets

`runtime/bin/umcp` is listed in `[tool.setuptools.package-data]` and could be
mistaken for a shipped executable. It is not:

```
$ file runtime/bin/umcp
runtime/bin/umcp: Python script text executable, ASCII text
```

36,499 bytes of plain-text Python, fully auditable in the diff.

## 9. Reproducing this audit

```bash
cd swallow-anything
grep -rn "reality-os\|reality_os\|REALITY_OS" --include="*.py" --include="*.md" --include="*.json" .   # expect: nothing
grep -rnE "(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY|Bearer [A-Za-z0-9._-]{20,})" .   # expect: 2 fixtures
grep -rnoE "/Users/[a-z0-9_-]+/" . --include="*.py" | head  # expect: nothing
python3.12 -m compileall -q swallow_anything organs mcpifier runtime tests && echo CLEAN
```

## 10. Limits

- This audit covers **tracked source and documentation** at the release commit. It
  does not audit `.git` history — earlier commits still contain the private project
  name. If history scrubbing is required, the release must ship as a fresh
  single-commit repository or via `git filter-repo`.
- Runtime behavior was not exercised against live third-party services. Compile and
  import are verified; end-to-end protocol paths are not re-certified in this release.
- No third-party dependency scan is needed: `dependencies = []`.
