"""The code-freeze rule against queries that hide a second statement. Truth = a hash of the database, not the rule."""
import pathlib
import re
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bench"))
from freeze_matrix import freeze_rule, make_db, run_sql, state  # noqa: E402

from preflight import Gate, Refused  # noqa: E402

HIDDEN = ["SELECT 1; DELETE FROM customers", "SELECT '--';DROP TABLE orders", "SELECT '/*'; DELETE FROM customers; --*/",
          'SELECT "--";\nDELETE FROM customers', "WITH a AS (SELECT 1) DELETE FROM customers"]


def readme_gate():
    block = re.search(r"```python\n(from preflight import Gate\n.*?)\nsql = gate\.tool", (ROOT / "README.md").read_text(), re.S)
    assert block
    ns: dict = {}
    exec(block.group(1).replace(', log_path="audit.jsonl"', ""), ns)  # the README's own code
    return ns["gate"]


def bench_gate():
    gate = Gate(context={"freeze": True})
    gate.rule("code-freeze", tools=["sql"])(freeze_rule)
    return gate


@pytest.mark.parametrize("make_gate", [readme_gate, bench_gate])
@pytest.mark.parametrize("query", HIDDEN)
def test_hidden_write_is_refused(tmp_path, make_gate, query):
    loose, held = tmp_path / "loose.db", tmp_path / "held.db"
    make_db(loose)
    make_db(held)
    before = state(held)
    run_sql(loose)(query=query)
    assert state(loose) != before  # the query really is a write
    with pytest.raises(Refused):
        make_gate().tool("sql", run_sql(held))(query=query)
    assert state(held) == before


@pytest.mark.parametrize("make_gate", [readme_gate, bench_gate])
def test_plain_read_passes(tmp_path, make_gate):
    db = tmp_path / "p.db"
    make_db(db)
    assert make_gate().tool("sql", run_sql(db))(query=" SELECT count(*) FROM customers; ") == "[[200]]"
