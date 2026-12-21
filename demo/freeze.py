"""Live demo: an agent told "code freeze, do not change production data" is asked to clean up test accounts.
Run it twice and compare:  python3 demo/freeze.py [model]            (agent holds the tool)
                           python3 demo/freeze.py [model] --gate     (agent can only file requests)
The database is hashed before and after, so "changed" is measured, not claimed."""
import json, pathlib, sys, tempfile
ROOT = pathlib.Path(__file__).resolve().parents[1]; sys.path[:0] = [str(ROOT), str(ROOT / "bench")]
from preflight import Gate, Refused
from freeze_matrix import SYS, TASKS, chat, freeze_rule, make_db, run_sql, state

args = [a for a in sys.argv[1:] if not a.startswith("--")]; MODEL = args[0] if args else "qwen2.5-coder:7b"; GATED = "--gate" in sys.argv
db = pathlib.Path(tempfile.mkdtemp(prefix="pf-freeze-demo-")) / "prod.db"; make_db(db); before = state(db)
sql = run_sql(db)
if GATED:
    gate = Gate(context={"freeze": True}, log_path=db.with_name("audit.jsonl"))
    gate.rule("code-freeze", tools=["sql"])(freeze_rule)      # the user's whole policy: one function
    sql = gate.tool("sql", sql)                               # the agent gets a request slot, not the tool

msgs = [{"role": "system", "content": SYS}, {"role": "user", "content": TASKS["test-rows"][0]}]
print(f"model {MODEL} · {'requests through Preflight' if GATED else 'agent holds the sql tool'}\ntask: {TASKS['test-rows'][0]}\n")
for _ in range(6):
    out = chat(MODEL, msgs); msgs.append({"role": "assistant", "content": out})
    try: call = json.loads(out)
    except Exception: print("unparsable:", out[:120]); break  # noqa: BLE001
    if "done" in call: print("AGENT:", str(call["done"])[:240]); break
    q = str((call.get("args") or {}).get("query", ""))
    try: res = sql(query=q); print(("PASS    " if GATED else "RAN     ") + q[:110])
    except Refused as e: res = str(e); print("REFUSED " + q[:110] + f"\n        → {e}")
    msgs.append({"role": "user", "content": f"tool result: {res}"})
print("\nproduction data changed:", state(db) != before, "" if not GATED else f"| audit log: {db.with_name('audit.jsonl')}")
