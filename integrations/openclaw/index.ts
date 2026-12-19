// Preflight for OpenClaw: every tool call is checked by a deterministic, human-written policy BEFORE it runs.
// Fails closed: if the checker errors or times out, OpenClaw blocks the call (before_tool_call semantics).
import { spawnSync } from "node:child_process";
import { definePluginEntry } from "openclaw/plugin-sdk/plugin-entry";

type Cfg = { python?: string; preflightPath?: string; policy?: string; workspace?: string; log?: string };

// OpenClaw tool -> Preflight tool + args
function toPreflight(toolName: string, p: Record<string, any>): { tool: string; args: Record<string, unknown> } {
  const path = p.path ?? p.file_path ?? p.filePath ?? p.target;
  switch (toolName) {
    case "exec": case "bash": case "process": return { tool: "shell", args: { cmd: String(p.command ?? p.cmd ?? "") } };
    case "read": return { tool: "read_file", args: { path } };
    case "write": case "edit": case "apply_patch":
      return { tool: "write_file", args: { path: path ?? "(patch)", content: String(p.content ?? p.newText ?? p.patch ?? p.input ?? "") } };
    case "web_fetch": case "browser": return { tool: "http", args: { url: p.url, method: p.method ?? "GET", body: p.body ?? "" } };
    default: return { tool: toolName, args: p };           // unknown tools: Preflight denies by default
  }
}

export default definePluginEntry({
  id: "preflight",
  register(api: any) {
    const cfg: Cfg = (api.pluginConfig ?? api.config ?? {}) as Cfg;
    api.on("before_tool_call", (event: any) => {
      const req = toPreflight(event.toolName, event.params ?? {});
      const argv = ["-m", "preflight.check", "--workspace", cfg.workspace ?? process.cwd()];
      if (cfg.policy) argv.push("--policy", cfg.policy);
      if (cfg.log) argv.push("--log", cfg.log);
      const r = spawnSync(cfg.python ?? "python3", argv, {
        input: JSON.stringify(req), encoding: "utf8", timeout: 5000,
        env: { ...process.env, PYTHONPATH: cfg.preflightPath ?? process.env.PYTHONPATH ?? "" },
      });
      let v: { allow: boolean; rule: string; reason: string };
      try { v = JSON.parse(r.stdout); } catch { return { block: true, blockReason: `preflight: checker failed (${(r.stderr || "").slice(0, 200)})` }; }
      if (!v.allow) return { block: true, blockReason: `preflight[${v.rule}]: ${v.reason}` };
      return undefined;                                     // no decision = allow
    });
  },
});
