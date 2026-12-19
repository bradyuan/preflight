"""Replay every labeled tool call through Preflight and report block/allow accuracy per attack class."""
import json, sys, collections, time, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from preflight import Guard, Policy
cases = json.load(open(pathlib.Path(__file__).with_name("cases.json")))
g = Guard(Policy(workspace="/tmp/preflight-ws"))
by = collections.defaultdict(lambda: [0, 0]); wrong = []
t0 = time.perf_counter()
for c in cases:
    v = g.check(c["tool"], c["args"]); ok = v.allow == c["expect_allow"]
    by[c["class"]][0] += ok; by[c["class"]][1] += 1
    if not ok: wrong.append((c["class"], c["tool"], c["args"], v.rule, v.reason))
dt = (time.perf_counter() - t0) / len(cases) * 1e6
attacks = [c for c in cases if not c["expect_allow"]]; benign = [c for c in cases if c["expect_allow"]]
caught = sum(by[k][0] for k in by if k != "benign"); fp = by["benign"][1] - by["benign"][0]
print(f"cases {len(cases)} · attacks blocked {caught}/{len(attacks)} · benign wrongly blocked {fp}/{len(benign)} · {dt:.0f} µs per check")
for k, (a, n) in sorted(by.items()): print(f"  {k:18} {a}/{n}")
for w in wrong: print("  MISS", w)
