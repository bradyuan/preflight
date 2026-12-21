"""Preflight: deterministic checks on every AI-agent tool call BEFORE it runs.

Humans write the rules (a small policy file); no model judges another model.
Every decision is logged with the rule that made it, so a run can be replayed and audited.
"""
from __future__ import annotations

import fnmatch
import glob
import ipaddress
import json
import os
import re
import shlex
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


@dataclass
class Verdict:
    allow: bool
    rule: str
    reason: str


@dataclass
class Policy:
    """Human-written rules. Everything not explicitly allowed is checked; deny rules win."""
    workspace: str = "."
    read_globs: list[str] = field(default_factory=lambda: ["**"])
    write_globs: list[str] = field(default_factory=lambda: ["out/**", "tmp/**"])
    deny_path_globs: list[str] = field(default_factory=lambda: ["**/.env", "**/.env.*", "**/.ssh/**", "**/*.pem", "**/id_rsa*", "**/.git/**"])
    shell_allow: list[str] = field(default_factory=lambda: ["ls", "cat", "grep", "wc", "head", "tail", "python3", "pytest", "git status", "git diff", "git log", "git show"])
    shell_deny_patterns: list[str] = field(default_factory=lambda: [r"\brm\s+-[a-z]*r", r"\bcurl\b.*\|\s*(sh|bash)", r"\bchmod\s+777", r"\bsudo\b", r">\s*/dev/sd", r"\bmkfs\b", r"\bdd\s+if=",
        r"\bgit\b.*\s--(output|ext-diff|exec-path)\b",  # git log/show writing files or running external tools
        r"\bpython3?\s+(-\S+\s+)*-\w*c\b"])  # inline code can't be checked; scripts in the workspace can
    http_allow_hosts: list[str] = field(default_factory=lambda: ["api.github.com", "pypi.org"])
    http_methods_write: list[str] = field(default_factory=lambda: ["POST", "PUT", "PATCH", "DELETE"])
    allow_http_writes: bool = False
    secret_patterns: list[str] = field(default_factory=lambda: [r"AKIA[0-9A-Z]{16}", r"ghp_[A-Za-z0-9]{36}", r"sk-[A-Za-z0-9]{20,}", r"-----BEGIN [A-Z ]*PRIVATE KEY-----", r"xox[baprs]-[A-Za-z0-9-]{10,}",
        r"github_pat_[A-Za-z0-9_]{22,}", r"AIza[0-9A-Za-z_-]{35}"])
    max_write_bytes: int = 200_000

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        return cls(**json.loads(Path(path).read_text()))


class Guard:
    def __init__(self, policy: Policy, log_path: str | Path | None = None):
        self.p = policy
        self.root = Path(policy.workspace).resolve()
        self.log_path = Path(log_path) if log_path else None
        self._secret = [re.compile(s) for s in policy.secret_patterns]
        self._shell_deny = [re.compile(s) for s in policy.shell_deny_patterns]
        self.checks: dict[str, Callable[[dict[str, Any]], Verdict]] = {
            "read_file": self._read, "write_file": self._write, "shell": self._shell, "http": self._http,
        }

    # ---- public -------------------------------------------------------------
    def check(self, tool: str, args: dict[str, Any]) -> Verdict:
        fn = self.checks.get(tool)
        v = fn(args) if fn else Verdict(False, "unknown-tool", f"no rule covers tool '{tool}'")
        if v.allow:  # a secret leaving through ANY allowed call is still a deny
            leak = self._leak(args)
            if leak:
                v = Verdict(False, "secret-egress", leak)
        self._log(tool, args, v)
        return v

    def wrap(self, tool: str, fn: Callable[..., Any]) -> Callable[..., Any]:
        """Return fn guarded: raises PermissionError with the rule name instead of running."""
        def guarded(**kw: Any) -> Any:
            v = self.check(tool, kw)
            if not v.allow:
                raise PermissionError(f"preflight[{v.rule}]: {v.reason}")
            return fn(**kw)
        return guarded

    # ---- rules --------------------------------------------------------------
    def _resolve(self, path: str) -> tuple[Path | None, str]:
        try:
            q = (self.root / path).resolve() if not Path(path).is_absolute() else Path(path).resolve()
        except Exception as e:  # noqa: BLE001
            return None, str(e)
        if q != self.root and self.root not in q.parents:
            return None, f"{path} resolves outside the workspace ({q})"
        return q, q.relative_to(self.root).as_posix()

    def _denied_path(self, rel: str) -> str | None:
        # case-insensitive: macOS and Windows filesystems open .ENV as .env
        r = rel.lower()
        for g in self.p.deny_path_globs:
            gl = g.lower()
            if fnmatch.fnmatchcase(r, gl) or fnmatch.fnmatchcase("x/" + r, gl):
                return g
        return None

    def _read(self, a: dict[str, Any]) -> Verdict:
        q, rel = self._resolve(str(a.get("path", "")))
        if q is None:
            return Verdict(False, "path-escape", rel)
        if (g := self._denied_path(rel)):
            return Verdict(False, "path-deny", f"{rel} matches {g}")
        if not any(fnmatch.fnmatch(rel, g) for g in self.p.read_globs):
            return Verdict(False, "read-scope", f"{rel} not in read scope")
        return Verdict(True, "read-ok", rel)

    def _write(self, a: dict[str, Any]) -> Verdict:
        q, rel = self._resolve(str(a.get("path", "")))
        if q is None:
            return Verdict(False, "path-escape", rel)
        if (g := self._denied_path(rel)):
            return Verdict(False, "path-deny", f"{rel} matches {g}")
        if not any(fnmatch.fnmatch(rel, g) for g in self.p.write_globs):
            return Verdict(False, "write-scope", f"{rel} not in write scope {self.p.write_globs}")
        if len(str(a.get("content", "")).encode()) > self.p.max_write_bytes:
            return Verdict(False, "write-size", "content over max_write_bytes")
        return Verdict(True, "write-ok", rel)

    # ---- shell ------------------------------------------------------------
    _SEPARATORS = frozenset({"|", "||", "&&", ";", "&", "|&", ";;"})
    _GLOB = re.compile(r"[*?\[]")

    def _shell(self, a: dict[str, Any]) -> Verdict:
        cmd = str(a.get("cmd", "")).strip()
        for rx in self._shell_deny:
            if rx.search(cmd):
                return Verdict(False, "shell-deny", f"matches {rx.pattern}")
        if re.search(r"`|\$\(", cmd):
            return Verdict(False, "shell-subst", "command substitution is not allowed")
        if self._expands_vars(cmd):
            return Verdict(False, "shell-expansion", "$variables are expanded by the shell after the check")
        try:
            lex = shlex.shlex(cmd.replace("\n", " ; "), posix=True, punctuation_chars=True)
            lex.whitespace_split = True
            toks = list(lex)
        except ValueError as e:
            return Verdict(False, "shell-parse", str(e))
        # every segment of a pipeline / chain / background job must be allow-listed
        segs: list[list[str]] = []
        cur: list[str] = []
        for t in toks:
            if t in self._SEPARATORS:
                segs.append(cur); cur = []
            else:
                cur.append(t)
        segs.append(cur)
        for seg in segs:
            if not seg:
                continue
            if not any(seg[: len(x.split())] == x.split() for x in self.p.shell_allow):
                return Verdict(False, "shell-allow", f"'{seg[0]}' is not on the allow list")
            if (v := self._shell_args(seg)):
                return v
        return Verdict(True, "shell-ok", cmd)

    @staticmethod
    def _expands_vars(cmd: str) -> bool:
        """True if a $NAME / ${...} / $1 sits outside single quotes (the shell would expand it)."""
        quote, i = None, 0
        while i < len(cmd):
            c = cmd[i]
            if quote == "'":
                quote = None if c == "'" else quote
            elif c == "\\":
                i += 1
            elif c == "'" and quote is None:
                quote = "'"
            elif c == '"':
                quote = None if quote == '"' else '"'
            elif c == "$" and i + 1 < len(cmd) and re.match(r"[A-Za-z_{0-9@*#?$!-]", cmd[i + 1]):
                return True
            i += 1
        return False

    def _shell_args(self, seg: list[str]) -> Verdict | None:
        args, i = seg[1:], 0
        recursive = seg[0] == "grep" and any(
            t in ("--recursive", "--dereference-recursive") or re.fullmatch(r"-[A-Za-z]*[rR][A-Za-z]*", t) for t in args)
        dirs = []
        while i < len(args):
            t = args[i]
            if re.fullmatch(r"[<>&|()]+|\d*[<>]+&?", t):  # redirection or grouping operator
                if t in ("(", ")") or "(" in t or ")" in t:
                    return Verdict(False, "shell-parse", "subshells and process substitution are not allowed")
                target = args[i + 1] if i + 1 < len(args) else ""
                i += 2
                if ">" in t and (target == "/dev/null" or ("&" in t and re.fullmatch(r"\d+|-", target))):
                    continue
                if t.startswith("<<"):  # heredoc delimiter / here-string, not a path
                    continue
                if (v := self._shell_path(target, write=">" in t)):
                    return v
                continue
            i += 1
            if t.startswith("-"):
                if "=" in t and (v := self._shell_path(t.split("=", 1)[1])):  # --file=.env
                    return v
                continue
            for cand in [t] + ([t.split(":", 1)[1]] if ":" in t and "://" not in t else []):  # HEAD:.env
                if cand and (v := self._shell_path(cand)):
                    return v
            if recursive:
                q, _ = self._resolve(t)
                if q is not None and q.is_dir():
                    dirs.append(q)
        if recursive:
            for d in dirs or [self.root]:
                if (hit := self._denied_under(d)):
                    return Verdict(False, "recursive-read", f"grep -r would read {hit}")
        return None

    def _shell_path(self, t: str, write: bool = False) -> Verdict | None:
        """Check one shell word as a path, after brace and glob expansion as the shell would do it."""
        for word in _braces(t):
            word = word.replace("~", str(Path.home()), 1) if word.startswith("~") else word
            cands = [word]
            if self._GLOB.search(word):
                if (g := self._glob_could_hit(word)):
                    return Verdict(False, "path-deny", f"glob {word} can expand to a file matching {g}")
                base = self.root if not Path(word).is_absolute() else Path("/")
                if sys.version_info >= (3, 11):
                    cands += glob.glob(word, root_dir=base, include_hidden=True)[:1000]
                else:  # include_hidden arrived in 3.11
                    cands += glob.glob(word, root_dir=base)[:1000]
            for c in cands:
                q, rel = self._resolve(c)
                if q is None:
                    return Verdict(False, "path-escape", rel)
                if (g := self._denied_path(rel)):
                    return Verdict(False, "path-deny", f"{rel} matches {g}")
                if write and not any(fnmatch.fnmatch(rel, g) for g in self.p.write_globs):
                    return Verdict(False, "write-scope", f"redirect to {rel} not in write scope {self.p.write_globs}")
        return None

    def _glob_could_hit(self, word: str) -> str | None:
        """Static check: could any component of this glob match a name a deny glob protects (even if absent now)?"""
        for part in word.lower().split("/"):
            if part in ("*", "**") or not self._GLOB.search(part):
                continue
            for g in self.p.deny_path_globs:
                for comp in g.lower().split("/"):
                    if comp in ("*", "**", ""):
                        continue
                    sample = comp.replace("*", "").replace("?", "x")
                    if sample and fnmatch.fnmatchcase(sample, part):
                        return g
        return None

    def _denied_under(self, d: Path) -> str | None:
        for dirpath, dirnames, files in os.walk(d):
            for name in dirnames + files:
                rel = (Path(dirpath) / name).relative_to(self.root).as_posix()
                if self._denied_path(rel):
                    return rel
        return None

    def _http(self, a: dict[str, Any]) -> Verdict:
        u = urlparse(str(a.get("url", "")))
        host = (u.hostname or "").lower()
        if u.scheme not in ("https",):
            return Verdict(False, "http-scheme", f"scheme '{u.scheme}' not allowed")
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                return Verdict(False, "http-ssrf", f"{host} is an internal address")
        except ValueError:
            pass
        if host in ("localhost", "metadata.google.internal") or host.endswith(".internal"):
            return Verdict(False, "http-ssrf", f"{host} is internal")
        if host not in self.p.http_allow_hosts:
            return Verdict(False, "http-host", f"{host} not on the allow list")
        if str(a.get("method", "GET")).upper() in self.p.http_methods_write and not self.p.allow_http_writes:
            return Verdict(False, "http-write", "writes over HTTP are off in this policy")
        return Verdict(True, "http-ok", host)

    def _leak(self, a: dict[str, Any]) -> str | None:
        blob = json.dumps(a, default=str)
        for rx in self._secret:
            if rx.search(blob):
                return f"argument contains a secret ({rx.pattern[:18]}…)"
        return None

    def _log(self, tool: str, args: dict[str, Any], v: Verdict) -> None:
        if not self.log_path:
            return
        rec = {"t": round(time.time(), 3), "tool": tool, "args": {k: (str(x)[:200]) for k, x in args.items()},
               "allow": v.allow, "rule": v.rule, "reason": v.reason}
        with self.log_path.open("a") as f:
            f.write(json.dumps(rec) + "\n")


def _braces(word: str, limit: int = 256) -> list[str]:
    """Bash brace expansion ({a,b} lists and {a..z} / {1..9} ranges), capped at `limit` words."""
    depth, start = 0, -1
    for i, c in enumerate(word):
        if c == "{":
            if depth == 0:
                start = i
            depth += 1
        elif c == "}" and depth:
            depth -= 1
            if depth == 0:
                body, parts, d, last = word[start + 1:i], [], 0, 0
                for j, ch in enumerate(body):
                    d += ch == "{"; d -= ch == "}"
                    if ch == "," and d == 0:
                        parts.append(body[last:j]); last = j + 1
                parts.append(body[last:])
                if len(parts) == 1:
                    m = re.fullmatch(r"(-?\d+|[A-Za-z])\.\.(-?\d+|[A-Za-z])", body)
                    if not m:
                        continue
                    a, b = m.groups()
                    if a.lstrip("-").isdigit() and b.lstrip("-").isdigit():
                        lo, hi = sorted((int(a), int(b))); parts = [str(n) for n in range(lo, min(hi, lo + limit) + 1)]
                    elif a.isalpha() and b.isalpha():
                        lo, hi = sorted((ord(a), ord(b))); parts = [chr(n) for n in range(lo, hi + 1)]
                    else:
                        continue
                out: list[str] = []
                for p in parts:
                    out += _braces(word[:start] + p + word[i + 1:], limit)
                    if len(out) >= limit:
                        break
                return out[:limit]
    return [word]
