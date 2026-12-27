# leaktrace

Local-first Stateful AI Guardrail and Leak Forensics tool in Python 3.11+.

leaktrace fingerprints secrets entering AI calls, records where they existed
before they leaked, and scans staged Git changes, unpushed commits, CI ranges,
and logs. Its SQLite provenance memory stores hashes, masked previews, and
origin metadata only. Raw secrets are never written to the database, logs, or
CLI output.

**Status:** v0.1. The canonical contract is [SPEC.md](SPEC.md).

## Install

Requires Python 3.11+ and `uv` (the system Python on some machines is 3.9 and
is not supported).

```sh
uv sync --extra dev
uv run leaktrace --help
```

The console entry point is `leaktrace`. `python -m leaktrace` runs the same
app. To use Git hooks, keep the environment's `bin` directory on `PATH` (for
example with `source .venv/bin/activate` or `uv run`).

## Quick start

```sh
cd your-repo
leaktrace init                 # writes .leaktrace.toml, .leaktrace/, provenance DB, .gitignore entry
leaktrace install-hooks        # adds executable pre-commit and pre-push hooks
leaktrace scan --staged        # scan added lines in the index
leaktrace scan --unpushed      # scan added lines in commits not pushed to a remote
leaktrace scan --ci --range origin/main..HEAD
leaktrace scan --log ./logs    # scan one log file or a directory recursively
```

Exit codes:

| Code | Meaning |
|---|---|
| `0` | Scan completed; no findings. Warnings do not change this. |
| `1` | Scan completed; one or more deterministic, partial, exact, or semantic findings. |
| `2` | Usage error, invalid option or range, bad configuration, missing Git repository, unreadable/oversized/binary explicit log file, Git or memory failure, or strict Ollama failure. |

`scan` requires exactly one of `--staged`, `--unpushed`, `--ci --range
BASE..HEAD`, or `--log PATH`. Findings go to stdout as Rich panels. Warnings
and errors go to stderr. Output is plain-text friendly and honors `NO_COLOR`.

## Commands

### `leaktrace init`

Runs in the current directory and does not require Git. It creates
`.leaktrace.toml` from the built-in template when absent (an existing file is
never overwritten), ensures `.leaktrace/` exists with mode `0700`, initializes
the provenance database (WAL mode, `0600`), and adds `.leaktrace/` to
`.gitignore` once. Running it again is safe.

### `leaktrace install-hooks`

Installs `pre-commit` (`exec leaktrace scan --staged`) and `pre-push`
(`exec leaktrace scan --unpushed`) into the repository's hooks directory,
respecting worktrees and `core.hooksPath`. Hooks are executable shell scripts.
An existing hook without the `# leaktrace-managed: v0.1` marker is never
overwritten; installation refuses and changes neither file. The hooks are
fail-closed when `leaktrace` is not on `PATH`; a warning is printed when
`leaktrace` cannot be found during installation.

### `leaktrace scan`

Before detection, every scan runs the enabled local indexers in order:

1. **`.env` indexer** — fingerprints values from `.env` and `.env.*` files
   under the workspace root. Template files (`.example`, `.sample`, `.template`,
   `.dist`, `.defaults`) are skipped.
2. **Claude Code indexer** — reads local Claude Code transcripts under
   `~/.claude` (or `indexers.claude_dir`). The default `claude_scope = "repo"`
   limits indexing to sessions related to the current workspace. Sensitive
   file reads/writes (`Read`, `Write`, `Edit`, `MultiEdit`, `NotebookEdit`)
   are stored as metadata-only access events.

Scan modes:

- **`--staged`** scans added lines in `git diff --cached`. Works on an unborn
  branch. Removed lines and unchanged context are ignored.
- **`--unpushed`** scans added lines in non-merge commits reachable from `HEAD`
  that are not reachable from any remote-tracking ref. If no remote-tracking
  ref exists, all reachable non-merge commits are scanned and a warning is
  printed. A secret added in one unpushed commit stays reported even if a later
  commit deletes it. Merge commits are skipped in v0.1.
- **`--ci --range BASE..HEAD`** scans the net diff from
  `git merge-base BASE HEAD` to `HEAD`, so only changes introduced by the
  branch/PR are reported. A secret added and removed inside the range is not
  reported by this mode.
- **`--log PATH`** scans every physical line of one file or a directory tree.
  In directory mode, symlinks, binary files, special files, and files larger
  than `scanner.max_log_bytes` are skipped with a warning. An explicit file
  that is missing, oversized, binary, or unreadable is an error (exit 2).

### Findings

Each finding panel shows Secret Type, Masked Value, Destination (with the
12-character commit prefix for unpushed/CI findings), Match kind and
confidence, Origin Trace (with any linked file-access evidence), and
copy-safe Remediation Commands. leaktrace never executes remediation commands
and never rewrites Git history.

Origin trace line labels include `ENV_FILE` (dotenv file), `CLAUDE_CODE`
(Claude Code session), `RUNTIME_INPUT`, `RAG_DOC`, and `TOOL_CALL`.

## Runtime guard

```python
from collections.abc import AsyncIterator, Iterator

from leaktrace import trace_guard, LeakBlockedError
from leaktrace.models import SourceType


@trace_guard
def chat(messages: list[dict]) -> str:
    ...


@trace_guard(source_type=SourceType.RAG_DOC, session_id="rag-42")
def answer(question: str, docs: list[str]) -> str:
    ...


@trace_guard
def stream_tokens(prompt: str) -> Iterator[str]:
    yield ""


@trace_guard(stream_mode="window", holdback_chars=256)
async def token_stream(prompt: str) -> AsyncIterator[str]:
    yield ""
```

`@trace_guard` works bare or with keyword options, on sync and async
functions, methods, and sync/async generators. It extracts text from strings
and nested containers, including OpenAI/Anthropic-style message and tool-call
shapes and JSON-encoded tool arguments, without importing any provider SDK.

- **Inbound secrets** are fingerprinted under the guard's `source_type`
  (`RUNTIME_INPUT`, `RAG_DOC`, or `TOOL_CALL`) and allowed through. They are
  never blocked or redacted by default.
- **Outbound secrets** are blocked before the value is returned or yielded.
  Every deterministic finding blocks, whether or not provenance matches.
  `LeakBlockedError` lists only secret type, masked value, destination, and
  origin labels; it never includes raw values.
- **`.env` auto-indexing** runs once per guard binding when
  `indexers.env_enabled` is true. Claude transcripts are never auto-indexed by
  the guard.
- **Options:** `source_type`, `session_id` (max 128 characters),
  `ollama=None|True|False`, `strict=False`, `block_outbound=None`,
  `stream_mode="buffer"|"window"`, `holdback_chars=256` (`16..4096`), and
  `root`. Embedding/tests can inject `config`, `memory`, `detector`, and
  `semantic`.
- **`block_outbound=false`** skips outbound checks by design. Inbound
  fingerprinting and inbound prompt-injection checks still run. Do not use
  this as a default.

### Streaming limits

- **Buffer mode (default)** consumes the whole stream, scans the joined text,
  and raises before the first chunk if anything is found. It then yields the
  original chunks with their original boundaries. Split secrets cannot slip
  through.
- **Window mode (`stream_mode="window"`, opt-in)** scans the pending text
  before releasing anything beyond the `holdback_chars` tail. A secret that
  crosses a chunk boundary is caught when the full match fits inside the
  holdback window. **Known limitation:** if a secret is longer than
  `holdback_chars` and its start is released before its end arrives, a prefix
  can leave before detection. Window mode is not equivalent to buffer mode.
- Only `str` chunks are accepted. A non-`str` chunk raises `TypeError` naming
  the type only. Generator exceptions propagate unchanged.

## Optional local Ollama semantic layer

The default path is fully offline. The only optional network call goes to a
local Ollama server on the loopback interface (`localhost`, `127.0.0.1`,
`::1`, or another loopback IP). Remote URLs, userinfo, query strings, and
fragments are rejected. Requests ignore proxy environment variables, do not
follow redirects, and contain deterministically redacted text.

Enable it with `--ollama` for one scan, `LEAKTRACE_OLLAMA=true`, or
`[ollama].enabled = true` in `.leaktrace.toml`. Semantic categories are
`LEAKED_SYSTEM_PROMPT`, `CONFIDENTIAL_BUSINESS_LOGIC`, and `PROMPT_INJECTION`.

- Without `--strict`, an unavailable Ollama server falls back to
  deterministic-only scanning with a warning.
- With `--strict` and Ollama requested, an unavailable server fails closed with
  exit 2, even if deterministic findings were already collected.
- In the guard, inbound semantic analysis blocks only `PROMPT_INJECTION`.
  Outbound semantic findings also block. In strict mode, when a call has no
  non-whitespace inbound or outbound text, the guard still probes availability
  so it fails closed.

No test requires a live Ollama server.

## Configuration

`leaktrace init` writes `.leaktrace.toml`:

```toml
[detection]
entropy_threshold = 4.5
entropy_min_length = 24
generic_min_length = 8
enable_decoders = true
enable_url_inspector = true
max_decode_depth = 3
max_decodes = 64

[memory]
# db_path = ".leaktrace/provenance.db"   # empty or absent: auto-resolve below
ttl_days = 30
ngram_size = 8
min_partial_ngram_hits = 2

[ollama]
enabled = false
url = "http://localhost:11434"
model = "qwen2.5-coder:3b"
timeout_seconds = 20.0

[indexers]
env_enabled = true
claude_enabled = true
claude_scope = "repo"                     # "repo" or "all"
# claude_dir = "~/.claude"

[guard]
block_outbound = true
stream_mode = "buffer"                   # "buffer" or "window"
holdback_chars = 256                     # 16..4096, used only in window mode

[scanner]
max_log_bytes = 52428800
```

Precedence, highest first: CLI flags (`--ollama`, `--strict`), environment
overrides (`LEAKTRACE_OLLAMA`, `LEAKTRACE_OLLAMA_URL`, `LEAKTRACE_OLLAMA_MODEL`,
`LEAKTRACE_DB_PATH`, `LEAKTRACE_TTL_DAYS`, `LEAKTRACE_CLAUDE_DIR`,
`LEAKTRACE_CLAUDE_SCOPE`), the nearest `.leaktrace.toml` found upward from the
working directory, and built-in defaults. Invalid values exit 2 with a
`ConfigError` naming the field.

Database location: `memory.db_path` or `LEAKTRACE_DB_PATH` wins; otherwise
`<config_dir>/.leaktrace/provenance.db` when a config exists; otherwise
`<repo_root>/.leaktrace/provenance.db` when `.leaktrace/` exists; otherwise
`~/.leaktrace/provenance.db`.

## Detection coverage

Deterministic detection runs offline and covers OpenAI, Anthropic, AWS access
key ID and secret access key, GitHub classic and fine-grained tokens, Stripe,
Slack tokens and webhooks, PEM/PGP private keys (complete blocks and lone
headers), JWTs, generic password/secret/token assignments, high-entropy
tokens, Base64 and hex decoding (bounded depth and attempts), and URL
query/path inspection (including Markdown-image and HTML-image exfiltration).

## Security and limits

- **Zero-plaintext boundary.** SQLite tables, WAL/SHM sidecars, logs, warnings,
  errors, and CLI output contain no raw secret. The database stores SHA-256
  exact hashes, domain-separated SHA-256 n-gram hashes, and deliberate 8-character
  previews (first 4 and last 4, or `****`). It is not encrypted and can be read
  by the same user or anyone who obtains the file. Weak or guessable secrets
  can be brute-forced offline from their hashes. TTL expiry (default 30 days),
  `0700` state directories, and `0600` database files reduce exposure but do
  not remove this risk.
- **Local metadata.** File-access events store sensitive filenames and
  session/turn references, never file contents. They are metadata and never
  create findings by themselves.
- **leaktrace does not clean sources.** `.env` files, Claude Code transcripts,
  Git objects, CI artifacts, and logs remain plaintext under their own
  controls. leaktrace does not rotate credentials; rotate any exposed
  credential manually.
- **Known v0.1 limitations.** Inbound guard traffic is indexed and allowed.
  `block_outbound=false` bypasses outbound checks by design. Windowed
  streaming can release a prefix of a secret longer than the holdback.
  Unpushed mode skips merge commits. CI mode checks the net diff only. `.env`
  values shorter than 4 characters are not indexed, and short secrets below
  the n-gram run threshold have no partial lineage. The semantic layer is a
  probabilistic classifier, not a guarantee, and is disabled by default.
- **Resource bounds.** Decode depth/attempt budgets, URL-value budget,
  Base64 blob cap, env file size cap, Claude file size and file count caps,
  log size cap, and 12,000-character semantic blocks bound worst-case work.

## Development

```sh
uv sync --extra dev
uv run pytest
uv run leaktrace --help
```

`SPEC.md` is the canonical contract. `AGENTS.md`, `CLAUDE.md`, and
`.cursor/rules/leaktrace.mdc` point to it. Use only synthetic secrets in tests
and never read the real `~/.claude` or real `.env` files.

## License

MIT. See [LICENSE](LICENSE).
