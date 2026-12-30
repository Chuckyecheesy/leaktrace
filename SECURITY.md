# Security Policy

leaktrace exists to find and contain secret leaks, so we treat reports about
leaktrace itself with the same seriousness. Thank you for taking the time to
report responsibly.

## Supported versions

leaktrace is pre-1.0 (`0.1.x`). Security fixes land on `main` and are
released as a new `0.1.x` version; there is no separate maintenance branch
yet.

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |
| < 0.1   | No        |

## Reporting a vulnerability

**Do not open a public GitHub issue for a security vulnerability.**

Instead, use GitHub's private vulnerability reporting for this repository:
[Chuckyecheesy/leaktrace → Security → Report a vulnerability](https://github.com/Chuckyecheesy/leaktrace/security/advisories/new).
If that isn't available to you, open a regular issue asking a maintainer to
open a private channel — do not include any vulnerability details in that
issue.

Please include:

- The affected version/commit.
- Whether the issue could cause a **raw secret to be stored, logged, printed,
  or sent to a non-loopback host** — this is the highest-severity category
  for this project, since it violates the tool's core guarantee.
- Steps to reproduce, and if possible a minimal, synthetic (never real)
  secret value that demonstrates the issue.
- The impact as you see it (e.g., "the tool_guard masking bypass lets a
  real API key reach stdout unredacted").

We'll acknowledge reports within a few days and aim to provide a fix or
mitigation timeline once the report is triaged.

## Scope

In scope:

- Any path by which a raw secret value could end up in the SQLite database,
  WAL/SHM files, logs, CLI output, or error messages, instead of a SHA-256
  hash, n-gram hash, or `first4****last4` preview.
- Any path by which detection or masking could silently fail open (allow a
  tool call or leak a result it should have blocked or masked) instead of
  failing closed.
- Any way the live guard (`tool_guard.py`, `shell_guard/`, `mcp_proxy.py`,
  `agent-hook`, `mcp-guard`) could be bypassed by crafted tool arguments or
  shell commands.
- Any network call made during detection to a destination other than a
  loopback Ollama URL.
- Supply-chain issues in `pyproject.toml`/`uv.lock` dependencies.

Out of scope:

- Findings that require local code execution with the same privileges as
  leaktrace itself (leaktrace is a local-first CLI/hook; it does not assume
  a hostile local user).
- Missing detection coverage for a secret format not yet in `SPEC.md`
  (please file this as a normal feature request/issue instead).
- Denial of service against your own local tool invocation.

## Our commitment

Consistent with the project's own rules in `SPEC.md`, any fix for a
vulnerability in this tool will itself follow the "never store or print raw
secrets" rule and the offline-detection rule — a security fix that violates
those invariants will not be accepted.
