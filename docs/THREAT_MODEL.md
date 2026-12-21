# Threat model

**What Preflight protects.** The side effects of an AI agent's tools: files, shell, network, databases, anything a tool can change or leak.

**Who the attacker is.** Anyone who can put text in front of the agent (a web page, an email, a ticket, a file, a user message) and the agent itself when it is wrong. The model is treated as untrusted: it may follow injected instructions, ignore its own, or invent a reason to act.

**The one guarantee.** A tool registered with a `Gate` runs only when every rule covering it returns a pass for that exact request. Rules are plain code, so the same request and rules give the same decision. Unknown tools, tools with no rule, and rules that raise all fail.

**What is trusted.** The rules and policy (the user wrote them), the process running the gate, and the real tool functions. If the agent can edit the rules, the policy file or the gate's process, the guarantee is gone; keep them outside the agent's write scope (the default policy denies writes outside `out/` and `tmp/`).

**What is out of scope.**
- A request that passes the rules and is still harmful. Preflight enforces the rules you wrote; it does not know what you forgot.
- What an allowed program does once it runs (`python3 script.py` is allowed; the script's behaviour is not inspected).
- Tools the agent reaches without going through the gate. Hand the agent only `gate.tool(...)` stand-ins.
- Content the agent says to a person. Preflight checks actions, not speech (the Twilio integration is a separate, narrower claim check).
- Denial of service: an agent can file refused requests forever.

**Known weak spots, measured.** The shell check is the hardest surface: its first held-out run blocked 13 of 32 attack variants before fixes (see README, Benchmark). Blunt rules over-refuse: in the code-freeze benchmark one model had read-only runs refused. Both are tracked as numbers to improve, not as solved.

**How to test a claim here.** Every guarantee above has a test: `tests/test_gate.py` (fail-closed, context from the user only, replay), `tests/test_properties.py` (Hypothesis: about 1,500 generated cases per run), `bench/` (labeled attacks and live model runs).
