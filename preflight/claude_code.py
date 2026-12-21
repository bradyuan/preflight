"""Preflight as a Claude Code PreToolUse hook.

    .claude/settings.json:
    {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [
        {"type": "command", "command": "python3 -m preflight.claude_code"}]}]}}

Reads the hook event on stdin and maps each Claude Code tool onto a Preflight check:
Bash -> shell, Read/Grep -> read_file, Write/Edit/MultiEdit/NotebookEdit -> write_file,
WebFetch -> http, any other tool (MCP included) -> secret-egress check on its arguments.

Hard rules (a protected file, a destructive command, a secret leaving, an internal address)
are denied before the call runs. Shell expansions Preflight can't see through ($VAR, $(...))
are sent to the user as an ask. Everything else gets no decision, so Claude Code's own
permission settings apply as usual: Preflight only adds blocks, it never auto-approves.

Policy: defaults below, overridden by .claude/preflight.json in the project (or the file in
$PREFLIGHT_POLICY), same keys as preflight.Policy. Log: $PREFLIGHT_LOG (JSON lines).
"""
from __future__ import annotations

import json
import os
import signal
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .guard import Guard, Policy

DENY = {"path-deny", "shell-deny", "secret-egress", "recursive-read", "http-ssrf"}
ASK = {"shell-subst", "shell-expansion", "shell-parse"}

# A coding agent edits the whole project and runs any build tool, so scope rules are off by
# default (Claude Code's own permissions cover them); the deny rules stay on.
HOOK_DEFAULTS = {
    "read_globs": ["**"],
    "write_globs": ["**"],
    "shell_allow": [""],
    "deny_path_globs": ["**/.env", "**/.env.*", "**/.ssh/**", "**/*.pem", "**/*.key", "**/id_rsa*", "**/id_ed25519*",
                        "**/.aws/credentials", "**/.netrc", "**/.npmrc", "**/.pypirc", "**/.git-credentials",
                        "**/.config/gh/hosts.yml", "**/.docker/config.json", "**/.kube/config"],
}


def load_policy(cwd: str) -> Policy:
    cfg: dict[str, Any] = dict(HOOK_DEFAULTS)
    path = os.environ.get("PREFLIGHT_POLICY") or str(Path(cwd) / ".claude" / "preflight.json")
    if Path(path).is_file():
        cfg.update(json.loads(Path(path).read_text()))
    cfg["workspace"] = cwd
    return Policy(**{k: v for k, v in cfg.items() if k in asdict(Policy())})


def to_preflight(tool: str, inp: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """Claude Code tool call -> the Preflight checks that cover it."""
    if tool == "Bash":
        return [("shell", {"cmd": inp.get("command", "")})]
    if tool == "Read":
        return [("read_file", {"path": inp.get("file_path", "")})]
    if tool == "Grep" and inp.get("path"):
        return [("read_file", {"path": inp["path"]})]
    if tool == "Write":
        return [("write_file", {"path": inp.get("file_path", ""), "content": inp.get("content", "")})]
    if tool == "Edit":
        return [("write_file", {"path": inp.get("file_path", ""), "content": inp.get("new_string", "")})]
    if tool == "MultiEdit":
        return [("write_file", {"path": inp.get("file_path", ""),
                                "content": "\n".join(e.get("new_string", "") for e in inp.get("edits", []))})]
    if tool == "NotebookEdit":
        return [("write_file", {"path": inp.get("notebook_path", ""), "content": inp.get("new_source", "")})]
    if tool == "WebFetch":
        return [("http", {"url": inp.get("url", ""), "method": "GET"})]
    return []


def decide(event: dict[str, Any]) -> tuple[str | None, str]:
    """Return (decision, reason): decision is 'deny', 'ask' or None (no opinion)."""
    cwd = event.get("cwd") or os.getcwd()
    tool, inp = event.get("tool_name", ""), event.get("tool_input") or {}
    policy = load_policy(cwd)
    log = os.environ.get("PREFLIGHT_LOG")
    guard = Guard(policy, log_path=log)
    checks = to_preflight(tool, inp)
    if not checks:  # MCP and other tools: a secret in the arguments is still egress
        leak = guard._leak(inp)
        return ("deny", f"preflight[secret-egress]: {leak}") if leak else (None, "")
    for ptool, args in checks:
        v = guard.check(ptool, args)
        if v.rule == "path-escape":
            # A path outside the project isn't itself a block in Claude Code. Re-check with the
            # filesystem root as the workspace, so ~/.ssh/id_rsa (or a later `cat ~/.aws/credentials`
            # in the same shell chain) is still seen.
            outer = Policy(**{**asdict(policy), "workspace": "/"})
            v = Guard(outer, log_path=log).check(ptool, args)
        if v.rule == "http-scheme" and args["url"].startswith("http://"):
            # plain http isn't a block here (WebFetch upgrades it), but an internal address still is
            v = guard.check(ptool, {**args, "url": "https://" + args["url"][7:]})
        if v.rule == "secret-egress" and ptool == "write_file":
            return "ask", f"preflight[secret-egress]: writing a secret into {args['path']}"
        if v.rule in DENY:
            return "deny", f"preflight[{v.rule}]: {v.reason}"
        if v.rule in ASK:
            return "ask", f"preflight[{v.rule}]: {v.reason}"
    return None, ""


def main() -> int:
    try:
        event = json.load(sys.stdin)
    except ValueError:
        return 0
    if hasattr(signal, "SIGALRM"):  # a huge recursive scan must never hang the agent
        signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError()))
        signal.alarm(int(os.environ.get("PREFLIGHT_TIMEOUT", "3")))
    try:
        decision, reason = decide(event)
    except TimeoutError:
        decision, reason = "ask", "preflight[timeout]: check took too long; confirm this call"
    if decision:
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                                 "permissionDecision": decision,
                                                 "permissionDecisionReason": reason}}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
