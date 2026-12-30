# Contributing to leaktrace

leaktrace is a local-first secret-leak guardrail and forensics tool. Its
contract-first process is strict by design: this is a security tool, and
undocumented behavior changes are a bigger risk here than in most projects.

## Before you write code

Read [`SPEC.md`](SPEC.md) first. It is the canonical design and implementation
contract for this project — `AGENTS.md`, `CLAUDE.md`, and
`.cursor/rules/leaktrace.mdc` all mirror it for different AI coding agents,
and this file follows it for humans too.

**Any change to the public contract — commands, flags, providers, exit
codes, or what may be stored/printed — starts in `SPEC.md`.** Once `SPEC.md`
is updated, propagate the change to `AGENTS.md`, `CLAUDE.md`,
`.cursor/rules/leaktrace.mdc`, and `README.md` (if user-facing) in the same
pull request. A PR that changes behavior without updating `SPEC.md` first
will be asked to do so before review.

Internal refactors that don't change the contract don't need a `SPEC.md`
update, but should still keep the module dependency order intact (see
"Architecture" below).

## Setup

Requires Python 3.11+ and [`uv`](https://docs.astral.sh/uv/). The system
Python on some machines is 3.9 and is not supported.

```sh
uv sync --extra dev
uv run leaktrace --help
```

## Running checks

```sh
uv run pytest                              # full suite
uv run pytest tests/test_memory_store.py -q  # a focused test file
uv run leaktrace --help                    # CLI smoke check
```

CI (`.github/workflows/ci.yml`) runs `uv sync --locked --extra dev` and
`uv run pytest` on Python 3.13 for every push and pull request. Your PR must
pass the same checks.

If you fix a failing test, fix the underlying cause — never weaken or skip
a test to make it pass.

## Hard rules

These are non-negotiable for any contribution, enforced by review and by
the test suite itself:

- **Never store or print raw secrets.** The database, logs, errors, CLI
  output, and docs may contain only SHA-256 hashes, domain-separated SHA-256
  n-gram hashes, and `first4****last4` previews (`****` for values of 8
  characters or fewer).
- **Detection stays offline.** The only network call allowed is to a
  loopback Ollama URL, and only after deterministic secrets are redacted.
  Tests must never require a live Ollama server or contact a remote host.
- **Tests use synthetic secrets only.** Never let a test read the real
  `~/.claude`, real `.env` files, or real credentials. Use `tmp_path` and an
  isolated `HOME`.
- **Git subprocess calls use argument lists, never `shell=True`.** Never
  commit, push, or rewrite history from code unless the user explicitly
  asked for it — destructive Git operations are forbidden.
- **No new runtime or dev dependencies** beyond what's already in
  `pyproject.toml` (`typer`, `rich`, `pydantic`, `httpx` at runtime; `pytest`,
  `pytest-asyncio` for dev) without a `SPEC.md` discussion first.
- **No new commands, flags, or providers outside `SPEC.md`.**

## Architecture

Module dependency order (don't introduce circular imports):

```
models → errors → config → detector, memory_store → semantic → forensics
       → indexers, stream_buffer, guard → shell_guard → tool_guard
       → mcp_proxy → git_scanner → cli
```

Shared finding assembly, lineage/file-access attachment, semantic-to-finding
conversion, and remediation text belong in `forensics.py`. `cli.py` should
only render findings, not compute them.

Preserve the public exit codes: `0` clean, `1` findings, `2`
usage/config/runtime error.

## Pull requests

- Keep PRs scoped to one change. If it touches the contract, include the
  `SPEC.md` diff in the same PR as the code.
- Add or update tests for any behavior change — new findings categories,
  new guard checks, new CLI output, etc.
- Describe what you tested and the exit codes/output you verified, the same
  way the project's own agent instructions require.

## Reporting security issues

Do not open a public issue for a security vulnerability. See
[`SECURITY.md`](SECURITY.md).
