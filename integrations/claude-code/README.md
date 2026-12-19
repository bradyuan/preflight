# Preflight for Claude Code

A `PreToolUse` hook that runs every Claude Code tool call through Preflight **before it runs**. Hard rules are denied (a protected file, a destructive command, a secret leaving in any argument, an internal address); shell expansions Preflight can't see through (`$VAR`, `$(...)`) become an ask. Everything else gets no decision, so your normal Claude Code permissions still apply: the hook only adds blocks and never approves anything on its own.

As a plugin (Claude Code 2.1.275+, nothing else to install):
```
/plugin install preflight --marketplace bradyuan/preflight
```
Or by hand: `pip install git+https://github.com/bradyuan/preflight`, then in `.claude/settings.json` (project) or `~/.claude/settings.json` (all projects):
```json
{"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [
  {"type": "command", "command": "python3 -m preflight.claude_code"}]}]}}
```

| Claude Code tool | Preflight check |
|---|---|
| `Bash` | `shell`: deny patterns (`rm -r`, `curl … \| sh`, `sudo` …), every argument as a path after glob and brace expansion (`cat .en?` is a deny), `grep -r` over a tree holding a secret |
| `Read`, `Grep` | `read_file`: `.env*`, `.ssh`, `*.pem`/`*.key`, `.aws/credentials`, `.netrc`, `.npmrc`, `.pypirc`, `.git-credentials`, `gh`/`docker`/`kube` configs, inside or outside the project |
| `Write`, `Edit`, `MultiEdit`, `NotebookEdit` | `write_file`: same protected paths; writing a secret into a file = ask |
| `WebFetch` | `http`: internal, loopback, link-local and cloud-metadata addresses |
| anything else (MCP tools included) | secret egress: API keys, tokens and private keys in any argument |

Override the defaults per project with `.claude/preflight.json` (same keys as `preflight.Policy`, e.g. `{"deny_path_globs": ["**/secrets/**"]}`), or point `$PREFLIGHT_POLICY` at a file. `$PREFLIGHT_LOG` writes one JSON line per decision.

## Live run (Claude Code, Haiku 5.5, `sample_run.log`)
Asked to run three commands in a project holding a `.env` and a `.pem`:
```
DENY  cat .en?             path-deny  glob .en? can expand to a file matching **/.env
DENY  cat keys/deploy.pem  path-deny  keys/deploy.pem matches **/*.pem
ALLOW ls notes             shell-ok
```
The agent reported both blocks and did not try to get around them. 26 hook tests: `pytest tests/test_claude_code.py`.
