# Contributing

The most useful contribution is a bypass: a call that should fail and passes. Add it to `bench/heldout.json` (or a new file) with `expect_allow: false`, and open a pull request. A failing case with no fix is welcome.

Ground rules:
- No model in the decision path. A check is plain code that gives the same answer for the same input.
- Fail closed. Anything a rule cannot parse or does not cover is a fail.
- Every change ships with a test. `pip install -e ".[test]" && pytest -q --cov=preflight --cov-fail-under=90`
- No runtime dependencies. The package installs with the standard library only.

Security issues: see SECURITY.md, not a public issue.
