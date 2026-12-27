# leaktrace

Local-first Stateful AI Guardrail and Leak Forensics tool in Python 3.11+.

leaktrace fingerprints secrets entering AI calls, records where they existed
before they leaked, and scans staged Git changes, unpushed commits, CI ranges,
and logs. Its SQLite provenance memory stores hashes, masked previews, and
origin metadata only. Raw secrets are never written to the database, logs, or
CLI output.

**Status:** v0.1 is under implementation. The canonical contract is
[SPEC.md](SPEC.md).

## Development

```sh
uv sync --extra dev
uv run pytest
```

Full install, CLI, and guard documentation will be published with the v0.1
release.
