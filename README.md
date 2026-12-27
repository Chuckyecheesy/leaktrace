# leaktrace

Local-first Stateful AI Guardrail and Leak Forensics tool in Python 3.11+.

leaktrace fingerprints secrets entering AI calls, records where they existed
before they leaked, guards live AI agent tool calls, and scans staged Git
changes, unpushed commits, CI ranges, and logs. Its SQLite provenance memory
stores hashes, masked previews, and origin metadata only. Raw secrets are never
written to the database, logs, or CLI output.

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
leaktrace agent-hook claude pre-tool-use   # Claude Code hook handler (JSON on stdin)
leaktrace mcp-guard -- <mcp-server-command> [args...]   # guarded MCP stdio proxy
leaktrace mcp-guard --mask-results -- <mcp-server-command> [args...]   # opt-in masked results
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

## Live agent tool guard

The live guard stops secrets read from sensitive files from leaving through
later shell, web, message, or MCP tool calls. It uses the same provenance
memory and masking rules as `@trace_guard` and never calls Ollama.

- **Tool arguments are outbound.** Before a tool runs, each extracted argument
  string is scanned for deterministic secrets and provenance matches (exact or
  partial); JSON-encoded objects and arrays are decoded and scanned too. Any
  finding blocks the call with masked findings only. Each field is scanned on
  its own, and partial matching needs a contiguous fragment at least as long
  as the configured n-gram size (9 by default). A known secret split into
  shorter fragments or spread across separate fields can evade partial
  matching. For a fixed list of exact local-file tool names (such as `Read`,
  `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `read_file`, `write_file`,
  `view_file`, and `get_file_contents`), path-named fields such as `file_path`,
  `path`, and `paths` are exempt from entropy findings only when the value is a
  single local path with no URL scheme or whitespace, so a long temporary path
  is not mistaken for a high-entropy secret. Path tokens are still checked for
  known signatures (including encoded known signatures inside path segments,
  for example a secret placed in a file name) and for exact or partial
  provenance matches. URL values in path fields, secret strings in
  path fields, and all fields of web or shell tools (including names such as
  `read_url` and `read_page`) are scanned with entropy enabled.
- **Tool results are inbound.** Results are never blocked. Detected secrets
  in results are stored as `TOOL_CALL` provenance (hashes and masks only), and
  sensitive file reads/writes (`Read`, `Write`, `Edit`, `MultiEdit`,
  `NotebookEdit`, and read/write-like MCP tools) add metadata-only file-access
  events. This lets a later tool call containing a copied or partial secret be
  blocked with lineage such as `TOOL_CALL tool:claude-code:Read:toolu_...`.

### Claude Code hooks

Add both hooks to `.claude/settings.json` (or your user settings). Keep
`leaktrace` on `PATH`, for example by activating the project virtual
environment:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          { "type": "command", "command": "leaktrace agent-hook claude pre-tool-use" }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "*",
        "hooks": [
          { "type": "command", "command": "leaktrace agent-hook claude post-tool-use" }
        ]
      }
    ]
  }
}
```

`pre-tool-use` exits 0 when clean and exits 2 with a safe stderr message when
it blocks; Claude Code treats exit 2 as a tool block. Errors also fail closed
with exit 2. `post-tool-use` exits 0 after indexing; malformed input or guard
failures exit 1 as a non-blocking error because the tool already ran. Stdout is
always empty. The hooks read the payload from stdin and never print or store
raw tool inputs or results. This revision does not write `.claude/settings.json`
automatically.

### MCP stdio proxy

Put `leaktrace mcp-guard --` in front of an MCP stdio server command:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "leaktrace",
      "args": ["mcp-guard", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/repo"]
    }
  }
}
```

- The child process runs without a shell with piped stdin/stdout and inherited
  stderr. Client `tools/call` arguments are checked before forwarding. A
  blocked call gets a JSON-RPC error response with code `-32001` and a safe
  masked message, and never reaches the server. A blocked notification is
  dropped.
- Allowed tool results are observed after the server responds and then
  forwarded. If observation fails, the result is replaced with a generic
  `-32603` error. Sensitive file reads/writes record access events and the
  detected secrets in results become `TOOL_CALL` provenance.
- `--mask-results` is opt-in and off by default; put it before `--`. With it,
  a server response's `result` or `error` payload is masked before forwarding;
  when a response matches a remembered tool call, provenance and access
  metadata are observed first. Detected secrets and provenance matches are
  replaced with masked previews. Nested objects, lists, mapping keys, and
  JSON-encoded strings (including escape-encoded secrets) are masked. Valid
  results are not blocked, and clean payloads are forwarded unchanged. If
  observation or masking fails, a result is nested deeper than 32 levels, a
  JSON-looking string exceeds 2,000,000 characters, or the server sends a
  malformed line, batch array, or mixed `result`/`error` response, the proxy
  fails closed with a generic `-32603` error and does not forward raw content.
- Other requests, notifications, and server-initiated messages pass through
  unchanged. Malformed JSON, invalid UTF-8, oversize lines, JSON scalars, and
  client batch arrays are rejected without forwarding. Lines are limited to
  10,000,000 bytes excluding the newline. Stdout carries only MCP protocol
  bytes; stderr belongs to the child and leaktrace never prints user-facing
text from the proxy.
- Exit status is the child's exit code (a signal termination maps to 1). A
  missing command or a child start failure exits 2 with a safe message.

Limits: the live guard blocks only secret values in tool-call arguments. It
does not redact or rewrite arguments, does not block reading sensitive files,
and depends on detector coverage for secrets returned from non-`.env` files.
Each argument string is scanned separately, so a known secret split into
fragments shorter than the n-gram size or across separate fields is not
matched partially. MCP result masking is opt-in, covers stdio server `result`
or `error` payloads, and relies on the same detector and provenance coverage;
short or unrecognised secrets below the n-gram threshold can pass. In mask
mode, malformed server lines, batch arrays, mixed `result`/`error` responses,
over-depth results, and over-cap JSON-looking strings fail closed. It does
not mask server-initiated notifications/requests or Claude Code hook tool
responses. Claude Code hooks need manual configuration and `leaktrace` on
`PATH`; `mcp-guard` covers stdio MCP servers only, not HTTP/SSE transports or
non-`tools/call` traffic, and rejects client batch arrays rather than
inspecting them.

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
- **Live agent tool guard.** Tool-call arguments are checked deterministically
  and against provenance memory before a hook allows the call or the MCP proxy
  forwards it. Local path metadata is exempted only for exact local-file tool
  names and single local-path tokens; URLs and other values in path-named
  fields are scanned. The guard does not inspect ordinary assistant text,
  direct network calls made by a tool after it starts, or tool calls sent
  outside the supported hook/MCP entry points. Tool results and `.env`
  auto-indexing can put secrets into provenance memory, but only as hashes,
  masks, and metadata. By default raw values remain in the agent/tool process
  memory and in whatever context the agent keeps. With `--mask-results`, the
  MCP proxy observes provenance first when a tool-call response matches, masks
  detected secrets in server result or error payloads before forwarding, and
  fails closed on malformed lines, batch arrays, mixed result/error responses,
  over-depth containers, over-cap JSON-looking strings, and masking or
  encoding errors. Detected raw values therefore do not enter the agent
  context through masked response payloads. Masking is off by default and is
  bounded by detector coverage and provenance n-gram matching;
  server-initiated requests/notifications, the child's stderr, and the
  agent's own logs are outside its scope. Hook fields are trusted for tool name,
  input, result, and cwd but never printed, and pre-tool-use errors fail
  closed. The MCP proxy supports stdio JSON-RPC `tools/call` only, keeps
  allowed call arguments briefly in process memory until the matching response
  arrives, and replaces results with a generic error if result observation or
  opt-in masking fails. Agent logs and MCP server stderr are outside
  leaktrace's control.
- **Known v0.1 limitations.** Inbound guard traffic is indexed and allowed.
  `block_outbound=false` bypasses outbound checks by design. Windowed
  streaming can release a prefix of a secret longer than the holdback.
  Unpushed mode skips merge commits. CI mode checks the net diff only. `.env`
  values shorter than 4 characters are not indexed, and short secrets below
  the n-gram run threshold have no partial lineage. The semantic layer is a
  probabilistic classifier, not a guarantee, and is disabled by default. The
  live tool guard blocks only secret values in tool-call arguments; it does
  not redact or rewrite arguments, does not block reading sensitive files,
  has no semantic layer, and depends on detector coverage for secrets returned
  from non-`.env` files. Opt-in MCP result masking is off by default, covers
  stdio server `result`/`error` payloads, and relies on the same detector and
  provenance coverage (short or unrecognised secrets below the n-gram
  threshold can pass). In mask mode, malformed server lines, batch arrays,
  mixed `result`/`error` responses, over-depth results, and over-cap
  JSON-looking strings fail closed. It does not mask server-initiated
  notifications/requests or Claude Code hook tool responses. Arguments are
  scanned per field, so a known secret split into fragments shorter than the
  n-gram size or across separate fields can evade partial matching. Claude
  Code hooks need manual configuration and `leaktrace` on `PATH`; `mcp-guard`
  covers stdio MCP servers only, not HTTP/SSE transports or non-`tools/call`
  traffic.
- **Resource bounds.** Decode depth/attempt budgets, URL-value budget,
  Base64 blob cap, env file size cap, Claude file size and file count caps,
  log size cap, 12,000-character semantic blocks, hook stdin cap (10,000,000
  characters), MCP line cap (10,000,000 bytes excluding newline), and tool
  extraction depth/JSON string caps bound worst-case work.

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
