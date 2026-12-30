# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
once it reaches 1.0. Before 1.0, minor versions may include breaking changes.

## [Unreleased]

### Added

- `CONTRIBUTING.md` and `SECURITY.md`.
- PEP 561 `py.typed` marker for `leaktrace`.
- `project.urls` metadata in `pyproject.toml`.
- `CODE_OF_CONDUCT.md`, issue templates, and a pull request template.

## [0.1.0] - 2026-12-28

### Added

- Core detection: `detector.py`, `semantic.py` (optional local Ollama
  layer), `memory_store.py` zero-plaintext SQLite provenance store.
- `.env` and Claude Code indexers, `git_scanner.py` for staged/unpushed/CI
  Git ranges and log scanning.
- `cli.py` with `leaktrace init`, `install-hooks`, `audit`, and `scan`.
- Live agent tool guard: `tool_guard.py`, the `shell_guard/` package,
  `mcp_proxy.py`, `agent-hook`, and `mcp-guard`, including opt-in
  `--mask-results` hook/result masking, opt-in `--block-sensitive-reads`,
  and opt-in `--monitor` mode with local audit counts.
- Bounded lexical shell side-effect analysis (`SHELL_EXFILTRATION`
  findings) covering heredocs, `xargs`, `find -exec`, `eval`/`source`,
  loops, globs, and more, with fail-closed depth/length caps.
- `README.md`, `SPEC.md`, `AGENTS.md`, `CLAUDE.md`,
  `.cursor/rules/leaktrace.mdc`, and the GitHub Actions CI workflow.

[Unreleased]: https://github.com/Chuckyecheesy/leaktrace/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Chuckyecheesy/leaktrace/releases/tag/v0.1.0
