"""One-shot check for non-Python hosts (e.g. the OpenClaw plugin):
  echo '{"tool":"shell","args":{"cmd":"cat .env"}}' | python3 -m preflight.check --workspace /path [--policy policy.json] [--log file]
prints {"allow": bool, "rule": str, "reason": str}. Exit code 0 = allow, 2 = deny."""
import argparse
import json
import sys

from .guard import Guard, Policy

ap = argparse.ArgumentParser(); ap.add_argument("--workspace", required=True); ap.add_argument("--policy"); ap.add_argument("--log")
a = ap.parse_args()
p = Policy.load(a.policy) if a.policy else Policy()
p.workspace = a.workspace
req = json.load(sys.stdin)
v = Guard(p, log_path=a.log).check(str(req.get("tool")), req.get("args") or {})
print(json.dumps({"allow": v.allow, "rule": v.rule, "reason": v.reason}))
sys.exit(0 if v.allow else 2)
