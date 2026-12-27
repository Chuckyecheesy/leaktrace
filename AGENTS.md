# AGENTS.md — leaktrace v0.1

This file is the project instruction file for Freebuff, Codex, and compatible agents. Read `SPEC.md` before changing anything. `SPEC.md` is the canonical contract; if this file or any comment disagrees with it, follow `SPEC.md` and report the mismatch.

## What this project is

leaktrace is a local-first Stateful AI Guardrail and Leak Forensics tool in Python 3.11+. It has three layers:

1. `leaktrace.guard`: `@trace_guard` fingerprints secrets entering an AI call and blocks outbound leaks.
2. `leaktrace.indexers`: `.env` files and Claude Code transcripts seed provenance memory.
3. `leaktrace.cli`: Git, CI-range, and log scans add detection and forensic lineage.

The provenance memory is SQLite in WAL mode. It stores hashes, masked previews, and origin metadata only. Raw secrets never go to disk, logs, errors, or CLI output.

## Non-negotiable rules

- Never write raw secrets or unmasked secret substrings to SQLite, WAL/SHM files, logs, errors, exit messages, CLI output, docs, or test captures. Use only `sha256`, domain-separated n-gram hashes, and `first4****last4` previews (`****` for 8 characters or fewer).
- Detection is offline by default. The only allowed network call is to a loopback Ollama URL after deterministic secrets are redacted. Never send text to a remote service.
- Use synthetic secrets in tests. Never read the real `~/.claude`, real `.env` files, or real credentials in tests. Isolate `HOME` and config paths with `tmp_path`.
- Never use `shell=True` or interpolate untrusted text into shell commands. Pass Git arguments as lists.
- Never run destructive Git commands, rewrite history, commit, or push unless the user asks. Tests may push only to temporary bare repositories under `tmp_path`.
- Do not add runtime dependencies. Allowed runtime imports: standard library, `typer`, `rich`, `pydantic`, `httpx`. Dev-only: `pytest`, `pytest-asyncio`.
- Do not add commands, flags, or provider integrations that `SPEC.md` does not define. Ask before changing a locked v0.1 decision.

## Implementation status and approach

- Step 1 produced the spec and agent docs. Step 2 hardened `config.py`, `models.py`, `errors.py`, `detector.py`, and `memory_store.py`, and added their tests. Step 3 finished `semantic.py`, both indexers, `forensics.py`, `stream_buffer.py`, and `guard.py`, and added `tests/test_semantic.py`, `tests/test_indexers.py`, `tests/test_forensics.py`, and `tests/test_guard.py`.
- Step 4 added `git_scanner.py`, `cli.py`, `install-hooks`, `LICENSE`, the full `README.md`, and `tests/test_git_scanner.py` and `tests/test_cli.py` (including real temporary Git hook runs). All modules in `SPEC.md` Section 4 now exist. Implementation and verification status is tracked in `SPEC.md` Section 4; update it there and keep this file aligned. `__init__.py` loads `TraceGuard` and `trace_guard` lazily from `guard.py`; `import leaktrace` and both guard exports work.
- Read the relevant existing modules before editing. Preserve public names imported from `leaktrace` unless you update every caller and the spec.
- Follow the dependency order: `models` → `errors` → `config` → `detector`, `memory_store` → `semantic` → `forensics` → `indexers`, `stream_buffer`, `guard` → `git_scanner` → `cli`.
- Shared finding assembly, lineage and file-access attachment, semantic-to-finding conversion, and remediation live in `forensics.py`. `guard.py` and `git_scanner.py` call it; `cli.py` only renders findings.
- Update `SPEC.md` first if a contract must change. Keep `AGENTS.md`, `CLAUDE.md`, and `.cursor/rules/leaktrace.mdc` aligned, and update `README.md` when user-facing behavior changes.
- Do not edit `.git/` or `.freebuff/`. Hooks go into Git's hooks directory only through the `install-hooks` feature or tests in temporary repositories.

## Environment and checks

- Python 3.11+ only. The machine's system Python is 3.9.6 and is unsupported. Use `uv`.
- Install or refresh the environment: `uv sync --extra dev`.
- Run all tests: `uv run pytest`.
- Run a focused test while iterating: `uv run pytest tests/test_detector.py -q`.
- CLI sanity check: `uv run leaktrace --help`.
- The milestone is complete only when `uv run pytest` passes completely and the live CLI dry run in `SPEC.md` Section 13 has been run with synthetic secrets.
- Fix failing causes. Never skip, weaken, or delete a test to get a pass. Report exactly which checks ran and which did not.

## Security review checklist for every change

- Does any new path handle a raw secret? Keep it in memory and pass only hashes, masks, or counts onward.
- Could an exception, warning, validation error, subprocess error, or rich traceback echo input text? Remove that path.
- Could a crafted input bypass decode, URL, or n-gram budgets, or cause unbounded recursion or file reads? Add bounds and tests.
- Does a file read skip symlinks and enforce size limits where `SPEC.md` requires it?
- Does any test write test secrets to a captured log or committed fixture? Clean it up.
- Does the change preserve exit codes `0` clean, `1` findings, `2` error, and fail-closed `--strict` behavior?
