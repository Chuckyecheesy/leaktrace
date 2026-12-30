## Summary

<!-- What does this change do, and why? -->

## Contract impact

- [ ] This PR changes the public contract (commands, flags, providers, exit
      codes, or what may be stored/printed).
      If checked, `SPEC.md` is updated in this PR, and the change is
      propagated to `AGENTS.md`, `CLAUDE.md`, `.cursor/rules/leaktrace.mdc`,
      and `README.md` (if user-facing) — see
      [`CONTRIBUTING.md`](../CONTRIBUTING.md).
- [ ] This PR is an internal change only (no contract impact).

## Checks

- [ ] `uv run pytest` passes locally.
- [ ] `uv run leaktrace --help` still runs cleanly.
- [ ] New/changed behavior has test coverage.
- [ ] Tests use only synthetic secrets, `tmp_path`, and an isolated `HOME`
      (never real `~/.claude` or real `.env` files).
- [ ] No raw secret values can reach the database, logs, errors, or CLI
      output as a result of this change.

## Additional context

<!-- Anything a reviewer needs to know: design tradeoffs, follow-ups, etc. -->
