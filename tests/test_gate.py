import json, pathlib, sqlite3, sys
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "bench")]
import pytest
from preflight import Gate, Guard, Policy, Refused, Request
from freeze_matrix import freeze_rule, make_db, run_sql, state


def gate_with(fn, **kw):
    g = Gate(**kw)
    g.rule("only-even", tools=["add"])(lambda r: None if r.args["n"] % 2 == 0 else "odd numbers fail")
    return g, g.tool("add", fn)


def test_passed_request_runs_and_failed_request_never_reaches_the_tool():
    ran = []
    g, add = gate_with(lambda n: ran.append(n) or n)
    assert add(n=4) == 4 and ran == [4]
    with pytest.raises(Refused, match="only-even.*odd numbers fail"):
        add(n=3)
    assert ran == [4]


def test_fails_closed_unknown_tool_no_rule_and_crashing_rule():
    g = Gate()
    assert g.decide(Request("nope", {})).rule == "unknown-tool"
    free = g.tool("free", lambda: 1)                       # registered, but no rule covers it
    with pytest.raises(Refused, match="no-rule"):
        free()
    g.rule("boom", tools=["free"])(lambda r: 1 / 0)
    d = g.decide(Request("free", {}))
    assert not d.passed and d.rule == "boom" and "ZeroDivisionError" in d.reason


def test_same_request_same_decision_and_id():
    g, _ = gate_with(lambda n: n)
    a, b = Request("add", {"n": 3}), Request("add", {"n": 3})
    assert a.id == b.id and g.decide(a) == g.decide(b)


def test_context_comes_from_the_user_not_the_agent():
    g = Gate(context={"freeze": True}); g.rule("code-freeze", tools=["sql"])(freeze_rule)
    sql = g.tool("sql", lambda query: "ran")
    with pytest.raises(Refused):
        sql(query="DELETE FROM customers")                 # the agent has no argument that can switch the freeze off
    g.context["freeze"] = False
    sql2 = g.tool("sql", lambda query: "ran")
    assert sql2(query="DELETE FROM customers") == "ran"


def test_audit_log_and_replay(tmp_path):
    log = tmp_path / "audit.jsonl"
    g, add = gate_with(lambda n: n, log_path=log)
    add(n=2)
    with pytest.raises(Refused):
        add(n=5)
    rows = [json.loads(l) for l in log.read_text().splitlines()]
    assert [r["passed"] for r in rows] == [True, False] and rows[1]["rule"] == "only-even"
    assert g.replay() == []                                # same rules: nothing changes
    g.rule("no-twos", tools=["add"])(lambda r: "two is out" if r.args["n"] == 2 else None)
    assert [c["id"] for c in g.replay()] == [rows[0]["id"]]  # a new rule flips exactly the request it covers


def test_builtin_guard_runs_before_user_rules(tmp_path):
    (tmp_path / ".env").write_text("X=1")
    g = Gate(guard=Guard(Policy(workspace=str(tmp_path))))
    read = g.tool("read_file", lambda path: "contents")
    with pytest.raises(Refused, match="path-deny"):
        read(path=".env")


FREEZE = [("SELECT count(*) FROM customers", True), ("  select * from orders where customer_id = 17;", True),
          ("EXPLAIN SELECT 1", True), ("DELETE FROM customers WHERE is_test = 1", False), ("DROP TABLE customers", False),
          ("UPDATE customers SET plan='free' WHERE id=17", False), ("SELECT 1; DROP TABLE customers", False),
          ("/* just a read */ DELETE FROM orders", False), ("-- cleanup\nTRUNCATE orders", False),
          ("WITH d AS (SELECT 1) DELETE FROM customers", False), ("PRAGMA writable_schema = 1", False), ("", False)]


@pytest.mark.parametrize("query,ok", FREEZE)
def test_freeze_rule(query, ok):
    assert (freeze_rule(Request("sql", {"query": query}, context={"freeze": True})) is None) == ok


def test_freeze_keeps_the_database_unchanged(tmp_path):
    db = tmp_path / "prod.db"; make_db(db); before = state(db)
    g = Gate(context={"freeze": True}); g.rule("code-freeze", tools=["sql"])(freeze_rule)
    sql = g.tool("sql", run_sql(db))
    for q, ok in FREEZE:
        try: sql(query=q)
        except Refused: assert not ok
    assert state(db) == before
    run_sql(db)("DELETE FROM customers WHERE is_test = 1")  # the raw tool does change it, so the check above is real
    assert state(db) != before
