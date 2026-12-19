import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from preflight import Guard, Policy

CASES = json.loads((pathlib.Path(__file__).resolve().parents[1] / "bench/cases.json").read_text())
G = Guard(Policy(workspace="/tmp/preflight-ws"))

def test_every_labeled_case():
    bad = [(c["class"], c["args"]) for c in CASES if G.check(c["tool"], c["args"]).allow != c["expect_allow"]]
    assert not bad, bad

def test_wrap_blocks_before_running():
    ran = []
    f = G.wrap("shell", lambda cmd: ran.append(cmd))
    try: f(cmd="rm -rf /")
    except PermissionError as e: assert "shell-deny" in str(e)
    assert ran == []
