# Security policy

Preflight is a security control, so a way around it is a vulnerability.

**In scope:** any tool call or request that Preflight passes when the policy or rule in force should have failed it (a bypass); a rule error that results in a pass (it must fail closed); secrets written to the audit log.

**Report privately:** use GitHub's "Report a vulnerability" button on the Security tab of this repository. Please include the policy, the exact call, and what ran. You will get an answer within 7 days.

**What happens next:** a confirmed bypass becomes a failing test first, then a fix, then a release note that credits you unless you ask otherwise. The held-out bypasses found so far are listed in the README under Benchmark.

Supported version: the latest release.
