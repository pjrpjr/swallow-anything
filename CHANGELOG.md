# Changelog

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) · Versioning: [SemVer](https://semver.org/).

## [4.0.0] — 2026-12-07 — Public Sanitized Edition

First release intended for public distribution. Functionally a superset of `3.0.0`
with internal-only identifiers removed and a reproducible sanitization audit added.
The four V3 overdrive axes (`record` / `extract-app`, deep-protocol organ, reality-IoT
organ, reactive reflex engine, code-mode MCP bus) are carried unchanged.

### Changed

- **Breaking (internal API):** `judge_audit_harness.REALITY_OS_REPO` renamed to
  `STORE_HOST_REPO`. The value is unchanged — it is still derived as
  `DEFAULT_STORE_V2_DIR.parent` — but the symbol no longer carries a private
  project name into public source.
- Audit report key `reality_os_network_clean` → `store_host_repo_clean`.
- Audit report key `reality_os_network_tracked_status` → `store_host_repo_tracked_status`.
- Gate 6 failure message text genericized to
  `store host repository working tree modified during audit!`.
- Tests updated to the new symbol (`tests/test_cap_ir_and_projector.py`).

### Added

- `SANITIZATION_AUDIT.md` — reproducible scan procedure, patterns, and results for
  this release, so the "sanitized" claim is checkable rather than asserted.
- This changelog.

### Verified

- `python3.12 -m compileall` clean across `swallow_anything/`, `organs/`,
  `mcpifier/`, `runtime/`, `tests/`.
- `judge_audit_harness` imports with zero dependency (`dependencies = []` holds).
- `hasattr(harness, "REALITY_OS_REPO") is False` — no alias left behind.
- Full suite: `68 tests`, `67 pass`. The single failure is
  `test_classify_target_sub_0_1ms_budget_for_direct_routes`, a wall-clock budget
  assertion (`triage_ms < 0.5`). It is load-sensitive and **pre-existing**, not
  related to this release: isolated reruns give `OK / OK / FAILED` on the same
  unmodified code (measured `1.015 ms` under load vs `0.5 ms` budget). Left as-is
  to keep this release a sanitization-only change; tracking a `retry`-tolerant or
  budget-relaxed assertion as separate work.

### Not changed

- Package name, entry points (`swallow`, `umcp`), module layout, on-disk formats,
  and the MIT license.
- Benchmark figures in `README.md` (`suite_version: 3.0.0`) are the original v3
  measurements and were **not** re-run for this release.

## [3.0.0] — prior release

Apex Overdrive. Zero-LLM universal swallower, Watch-Me-Once causal compiler,
deep protocols and reality IoT organs, 0-token reactive reflex engine,
zero-CDN web console, `<2.5 KB` code-mode MCP bus.
