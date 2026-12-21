"""Property tests (Hypothesis): the guarantees hold for inputs nobody wrote by hand."""
import json, pathlib, sys
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "bench")]
from hypothesis import given, settings, strategies as st
from preflight import Gate, Guard, Policy, Refused, Request
from fixture import make_workspace
from freeze_matrix import freeze_rule

G = Guard(Policy(workspace=make_workspace()))
text = st.text(max_size=200)
json_val = st.recursive(st.none() | st.booleans() | st.integers() | text, lambda c: st.lists(c, max_size=4) | st.dictionaries(text, c, max_size=4), max_leaves=12)
args = st.dictionaries(st.sampled_from(["path", "cmd", "url", "method", "body", "content", "query", "x"]), json_val, max_size=5)
tools = st.sampled_from(["read_file", "write_file", "shell", "http", "sql", "nope", ""])


@settings(max_examples=400, deadline=None)
@given(tools, args)
def test_guard_never_crashes_and_is_deterministic(tool, a):
    v1, v2 = G.check(tool, a), G.check(tool, a)
    assert isinstance(v1.allow, bool) and (v1.allow, v1.rule) == (v2.allow, v2.rule)


@settings(max_examples=300, deadline=None)
@given(st.text(max_size=300))
def test_shell_never_allows_a_denied_secret_path(cmd):
    v = G.check("shell", {"cmd": cmd})
    if v.allow:                                     # whatever passes, it does not name the protected files
        low = cmd.lower()
        assert ".env" not in low and ".ssh" not in low and "id_rsa" not in low


@settings(max_examples=300, deadline=None)
@given(tools, args, st.booleans())
def test_gate_runs_the_tool_only_on_a_pass(tool, a, crash):
    ran = []
    g = Gate()
    g.rule("picky")(lambda r: (1 / 0) if crash else ("no" if len(json.dumps(r.args, default=str)) % 2 else None))
    for name in ("read_file", "write_file", "shell", "http", "sql"):
        g.tool(name, lambda **kw: ran.append(1))
    d = g.decide(Request(tool, a))
    try:
        g.submit(Request(tool, a)); passed = True
    except Refused:
        passed = False
    assert passed == d.passed and len(ran) == int(passed)
    if crash or tool in ("nope", ""):
        assert not passed                            # rule errors and unknown tools fail closed


@settings(max_examples=500, deadline=None)
@given(st.text(max_size=200))
def test_freeze_rule_passes_only_single_read_statements(q):
    ok = freeze_rule(Request("sql", {"query": q}, context={"freeze": True})) is None
    if ok:
        import re
        body = re.sub(r"--[^\n]*|/\*.*?\*/", " ", q, flags=re.S).strip().rstrip(";").strip()
        assert ";" not in body and re.match(r"(select|explain)\b", body, re.I)
