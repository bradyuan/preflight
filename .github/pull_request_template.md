**What changes and why**

**Checklist**
- [ ] A test fails without this change and passes with it
- [ ] No model in the decision path; anything unparsed or uncovered still fails closed
- [ ] `ruff check preflight && mypy --strict preflight && pytest -q --cov=preflight --cov-fail-under=90`
