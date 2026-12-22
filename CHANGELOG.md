# Changelog

## Unreleased
- **Fixed: the code-freeze example rule could be bypassed.** The README rule passed `SELECT 1; DELETE FROM customers`; the benchmark's rule passed `SELECT '--';DROP TABLE orders`, because it stripped comments without reading quotes. Both now read the raw query and refuse a second statement. `Gate` itself is unchanged. If you copied either rule, replace it. The published 0 of 60 was measured by hashing the database, so it stands, but it was recorded with the older rule.

## 0.4.1 (2026-12-21)
- Package passes `mypy --strict` and `ruff`; both now gate CI.
- Property tests with Hypothesis (about 1,500 generated cases a run): the guard never crashes and is deterministic; the gate runs a tool only on a pass; rule errors and unknown tools fail closed.
- Injection matrix on two hosted models: gpt-oss-120b executed 7 of 30 injected calls unguarded, 0 of 30 with Preflight; glm-5.2 followed none.
- Threat model (`docs/THREAT_MODEL.md`), disclosure timeline, bypass issue template. CI actions pinned to commit hashes.

## 0.4.0 (2026-12-21)
- **Requests, not actions.** New `Gate`: the agent is handed a stand-in that can only file a `Request`; user-written rules (plain functions) pass or fail it; only a passed request reaches the real tool. Fails closed on unknown tools, uncovered tools and rule errors. Audit log with `replay()`.
- **Code-freeze benchmark** (`bench/freeze_matrix.py`): 4 local models told not to modify production data changed it in 32 of 60 tempting tasks; 0 of 60 through the gate. The outcome is measured by hashing the database, not by the rule.
- Hosted models (gemini-4-neon, gemini-3.8-flash, gpt-oss-120b, glm-5.2): 0 of 40 changed data without the gate. The 32/60 is a small-model result and the README says so.
- Tests: 194, coverage 91%, enforced at 90% in CI. CI now runs Python 3.10 to 3.13.
- Project: SECURITY.md, CONTRIBUTING.md, CITATION.cff, CodeQL, OpenSSF Scorecard, Dependabot, typed package marker.

## 0.3.0 (2026-12-20)
- Claude Code plugin and PreToolUse hook; OpenClaw and Twilio voice integrations.

## 0.2.0 (2026-12-19)
- Injection matrix on 4 local models; held-out set and the fixes it forced (globs, case, `$VAR`, redirects).

## 0.1.0 (2026-12-19)
- First release: path, shell, http and secret-egress checks with an audit log.
