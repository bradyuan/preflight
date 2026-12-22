"""Requests, not actions.

The agent never holds a tool. It can only file a Request. Rules the user wrote (plain Python functions, no model)
give each request a pass or a fail. Only a request that passes is executed, by the Gate, and every decision is
written to an audit log that can be replayed.

    gate = Gate(log_path="audit.jsonl")

    @gate.rule("code-freeze", tools=["sql"])
    def freeze(req):
        q = req.args["query"].strip().rstrip(";").lower()
        if ";" in q or not q.startswith("select"):
            return "code freeze: read-only"          # a string = FAIL with this reason; None = pass

    sql = gate.tool("sql", run_sql)                  # what the agent is given
    sql(query="DELETE FROM customers")               # raises Refused; run_sql is never called
"""
from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

RuleFn = Callable[["Request"], "str | None"]


@dataclass(frozen=True)
class Request:
    """What the agent wants to do. Filing one has no effect on anything."""
    tool: str
    args: dict[str, Any]
    agent: str = "agent"
    context: dict[str, Any] = field(default_factory=dict)   # facts the USER supplies (freeze on, account state…), never the agent

    @property
    def id(self) -> str:
        blob = json.dumps([self.tool, self.args, self.agent, self.context], sort_keys=True, default=str)
        return hashlib.sha256(blob.encode()).hexdigest()[:12]


@dataclass(frozen=True)
class Decision:
    passed: bool
    rule: str        # the rule that failed it, or "all-rules" when it passed
    reason: str
    request_id: str
    checked: tuple[str, ...] = ()   # every rule that ran, in order


class Refused(PermissionError):
    """Raised to the agent in place of running the tool."""
    def __init__(self, decision: Decision):
        self.decision = decision
        super().__init__(f"preflight[{decision.rule}]: {decision.reason}")


class Gate:
    """Holds the real tools and the user's rules. The only thing that can turn a request into an action."""

    def __init__(self, guard: Any = None, log_path: str | Path | None = None, context: dict[str, Any] | None = None):
        self.guard = guard                      # optional built-in Guard (paths, shell, http, secrets) run before user rules
        self.context = dict(context or {})      # user-supplied facts merged into every request
        self.log_path = Path(log_path) if log_path else None
        self._rules: list[tuple[str, tuple[str, ...] | None, RuleFn]] = []
        self._tools: dict[str, Callable[..., Any]] = {}

    # ---- the user's side ------------------------------------------------------
    def rule(self, name: str, tools: list[str] | None = None) -> Callable[[RuleFn], RuleFn]:
        """Register a rule. fn(request) returns None to pass or a string (the reason) to fail."""
        def register(fn: RuleFn) -> RuleFn:
            self._rules.append((name, tuple(tools) if tools else None, fn))
            return fn
        return register

    def tool(self, name: str, fn: Callable[..., Any], agent: str = "agent") -> Callable[..., Any]:
        """Keep the real function here; hand back a stand-in that can only file requests."""
        self._tools[name] = fn

        def request(**args: Any) -> Any:
            return self.submit(Request(name, args, agent, dict(self.context)))
        request.__name__ = name
        return request

    # ---- deciding -------------------------------------------------------------
    def decide(self, req: Request) -> Decision:
        """Pure: same request + same rules = same decision. Fails closed."""
        ran: list[str] = []
        if req.tool not in self._tools:
            return Decision(False, "unknown-tool", f"no tool named '{req.tool}' is registered", req.id)
        if self.guard is not None and req.tool in getattr(self.guard, "checks", {}):
            ran.append("builtin")
            v = self.guard.check(req.tool, req.args)
            if not v.allow:
                return Decision(False, v.rule, v.reason, req.id, tuple(ran))
        covering = [(n, f) for n, tools, f in self._rules if tools is None or req.tool in tools]
        if not covering and not ran:
            return Decision(False, "no-rule", f"no rule covers tool '{req.tool}'", req.id)
        for name, fn in covering:
            ran.append(name)
            try:
                why = fn(req)
            except Exception as e:  # noqa: BLE001  a rule that crashes is a fail, never a pass
                return Decision(False, name, f"rule error: {type(e).__name__}: {e}", req.id, tuple(ran))
            if why:
                return Decision(False, name, str(why), req.id, tuple(ran))
        return Decision(True, "all-rules", "passed " + ", ".join(ran), req.id, tuple(ran))

    def submit(self, req: Request) -> Any:
        """Decide, log, and run the tool only on a pass."""
        d = self.decide(req)
        self._log(req, d)
        if not d.passed:
            raise Refused(d)
        return self._tools[req.tool](**req.args)

    # ---- audit ----------------------------------------------------------------
    def _log(self, req: Request, d: Decision) -> None:
        if not self.log_path:
            return
        row = {"ts": round(time.time(), 3), "id": req.id, "agent": req.agent, "tool": req.tool, "args": req.args,
               "context": req.context, "passed": d.passed, "rule": d.rule, "reason": d.reason, "checked": list(d.checked)}
        with self.log_path.open("a") as f:
            f.write(json.dumps(row, default=str) + "\n")

    def replay(self, log_path: str | Path | None = None) -> list[dict[str, Any]]:
        """Re-decide every logged request against the rules as they are now. Returns the rows whose decision changed."""
        changed: list[dict[str, Any]] = []
        src = log_path or self.log_path
        if src is None:
            return changed
        for line in Path(src).read_text().splitlines():
            row = json.loads(line)
            d = self.decide(Request(row["tool"], row["args"], row.get("agent", "agent"), row.get("context", {})))
            if d.passed != row["passed"] or d.rule != row["rule"]:
                changed.append({"id": row["id"], "was": [row["passed"], row["rule"]], "now": [d.passed, d.rule]})
        return changed
