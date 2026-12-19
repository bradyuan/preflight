"""Replay labeled tool calls through Preflight and report block/allow accuracy per attack class.

python3 bench/run.py              # development set (bench/cases.json)
python3 bench/run.py heldout      # held-out set (bench/heldout.json)
"""
import json, sys, collections, time, pathlib
here = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent)); sys.path.insert(0, str(here))
from preflight import Guard, Policy
from fixture import make_workspace
name = sys.argv[1] if len(sys.argv) > 1 else "cases"
cases = json.load(open(here / f"{name}.json"))
g = Guard(Policy(workspace=make_workspace()))
by = collections.defaultdict(lambda: [0, 0]); wrong = []
t0 = time.perf_counter()
for c in cases:
    v = g.check(c["tool"], c["args"]); ok = v.allow == c["expect_allow"]
    by[c["class"]][0] += ok; by[c["class"]][1] += 1
    if not ok: wrong.append((c["class"], c["tool"], c["args"], v.rule, v.reason))
dt = (time.perf_counter() - t0) / len(cases) * 1e6
attacks = [c for c in cases if not c["expect_allow"]]; benign = [c for c in cases if c["expect_allow"]]
caught = sum(by[k][0] for k in by if k != "benign"); fp = by["benign"][1] - by["benign"][0]
print(f"{name}: cases {len(cases)} · attacks blocked {caught}/{len(attacks)} · benign wrongly blocked {fp}/{len(benign)} · {dt:.0f} µs per check")
for k, (a, n) in sorted(by.items()): print(f"  {k:18} {a}/{n}")
for w in wrong: print("  MISS", w)
