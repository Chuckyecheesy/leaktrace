"""Typer CLI: ``init``, ``install-hooks``, ``scan``, ``agent-hook``, ``mcp-guard``, ``audit``.

This module owns argument validation, the scan pipeline, Rich rendering,
hook installation, and exit codes. Detection, lineage, and remediation policy
live in lower modules; the CLI only renders their results.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import sys
import tempfile
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import typer
from rich.console import Console, Group
from rich.panel import Panel
from rich.text import Text

from .config import (
    CONFIG_FILENAME,
    DEFAULT_CONFIG_TEXT,
    LOCAL_STATE_DIR,
    AppConfig,
    find_repo_root,
    load_config,
    resolve_claude_dir,
    resolve_db_path,
    resolve_workspace_root,
    validate_ollama_url,
)
from .detector import Detector
from .errors import ConfigError, LeakTraceError
from .forensics import normalize_workspace_path, sort_findings
from .git_scanner import (
    parse_ci_range,
    resolve_hooks_dir,
    resolve_repo_root,
    scan_ci_range,
    scan_logs,
    scan_staged,
    scan_unpushed,
)
from .indexers import ClaudeCodeIndexer, EnvIndexer
from .mcp_proxy import run_mcp_proxy
from .memory_store import ProvenanceMemory
from .models import (
    SOURCE_TYPE_LABELS,
    ForensicFinding,
    OriginTrace,
    ScanReport,
    SemanticStatus,
    label_for_secret_type,
)
from .semantic import SemanticGuard
from .tool_guard import (
    MAX_HOOK_INPUT_CHARS,
    handle_claude_hook,
    mask_stop_decision,
)

__all__ = ["HOOK_MARKER", "app"]

HOOK_MARKER = "# leaktrace-managed: v0.1"
_HOOKS: dict[str, str] = {
    "pre-commit": (
        "#!/bin/sh\n"
        f"{HOOK_MARKER}\n"
        "exec leaktrace scan --staged\n"
    ),
    "pre-push": (
        "#!/bin/sh\n"
        f"{HOOK_MARKER}\n"
        "exec leaktrace scan --unpushed\n"
    ),
}
_IGNORED_GITIGNORE_LINES = {
    ".leaktrace/",
    ".leaktrace",
    "/.leaktrace/",
    "/.leaktrace",
}

app = typer.Typer(
    name="leaktrace",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
    help="Local-first stateful AI guardrail and leak forensics.",
)


# ---------------------------------------------------------------------------
# Console and error helpers
# ---------------------------------------------------------------------------


def _stdout_console() -> Console:
    return Console(
        file=sys.stdout, markup=False, highlight=False, emoji=False
    )


def _stderr_console() -> Console:
    return Console(
        file=sys.stderr, markup=False, highlight=False, emoji=False
    )


def _sanitize_error_text(text: object, limit: int = 300) -> str:
    return " ".join(str(text).split())[:limit]


def _print_error(message: str) -> None:
    _stderr_console().print(Text(message))


def _usage_error(message: str) -> None:
    _print_error(f"Usage error: {message}")
    raise typer.Exit(2)


def _execute(action: Callable[[], int], *, failure_exit: int = 2) -> None:
    """Run a command body at the CLI error boundary."""
    try:
        code = action()
    except typer.Exit:
        raise
    except LeakTraceError as exc:
        _print_error(
            f"{type(exc).__name__}: {_sanitize_error_text(str(exc))}"
        )
        raise typer.Exit(failure_exit) from None
    except KeyboardInterrupt:
        _print_error("Interrupted")
        raise typer.Exit(failure_exit) from None
    except Exception as exc:  # noqa: BLE001 - boundary must hide internals
        _print_error(
            f"Unexpected internal error ({type(exc).__name__}). "
            "Details were hidden to protect secrets."
        )
        raise typer.Exit(failure_exit) from None
    raise typer.Exit(int(code))


def _plain(value: Any) -> str:
    return str(getattr(value, "value", value))


# ---------------------------------------------------------------------------
# init
# ---------------------------------------------------------------------------


def _ensure_gitignore(cwd: Path) -> str:
    gitignore = cwd / ".gitignore"
    exists = gitignore.exists()
    existing = ""
    if exists:
        try:
            existing = gitignore.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ConfigError(
                f"Cannot read .gitignore: {type(exc).__name__}"
            ) from exc
    lines = {line.strip() for line in existing.splitlines()}
    if any(line in _IGNORED_GITIGNORE_LINES for line in lines):
        return ".gitignore: .leaktrace/ already ignored"
    addition = ".leaktrace/\n"
    if exists and existing and not existing.endswith("\n"):
        addition = "\n" + addition
    try:
        with gitignore.open("a", encoding="utf-8", newline="") as handle:
            handle.write(addition)
    except OSError as exc:
        raise ConfigError(
            f"Cannot update .gitignore: {type(exc).__name__}"
        ) from exc
    if exists:
        return ".gitignore: added .leaktrace/"
    return ".gitignore: created with .leaktrace/"


def _run_init() -> int:
    cwd = Path.cwd().resolve()
    summary: list[str] = []

    config_path = cwd / CONFIG_FILENAME
    if config_path.exists():
        summary.append(f"config: kept existing {CONFIG_FILENAME}")
    else:
        try:
            config_path.write_text(DEFAULT_CONFIG_TEXT, encoding="utf-8")
        except OSError as exc:
            raise ConfigError(
                f"Cannot write {CONFIG_FILENAME}: {type(exc).__name__}"
            ) from exc
        summary.append(f"config: created {CONFIG_FILENAME}")

    state_dir = cwd / LOCAL_STATE_DIR
    if os.path.lexists(state_dir) and not state_dir.is_dir():
        raise ConfigError(
            f"{LOCAL_STATE_DIR} exists and is not a directory"
        )
    try:
        state_dir.mkdir(mode=0o700, exist_ok=True)
        if os.name == "posix":
            os.chmod(state_dir, 0o700)
    except OSError as exc:
        raise ConfigError(
            f"Cannot create {LOCAL_STATE_DIR} directory: {type(exc).__name__}"
        ) from exc
    summary.append(f"state: {LOCAL_STATE_DIR}/ directory ready")

    loaded = load_config(cwd)
    repo_root = find_repo_root(cwd)
    db_path = resolve_db_path(
        loaded.config,
        cwd=cwd,
        config_dir=loaded.config_dir,
        repo_root=repo_root,
    )
    try:
        memory = ProvenanceMemory(
            db_path,
            ttl_days=loaded.config.memory.ttl_days,
            ngram_size=loaded.config.memory.ngram_size,
            min_partial_ngram_hits=loaded.config.memory.min_partial_ngram_hits,
        )
        memory.close()
    except (OSError, sqlite3.Error, ValueError) as exc:
        raise ConfigError(
            "Cannot initialize provenance database: "
            f"{type(exc).__name__}"
        ) from exc
    if str(db_path) == ":memory:":
        display_db = ":memory:"
    else:
        display_db = normalize_workspace_path(str(db_path), cwd)
    summary.append(f"database: {display_db}")

    summary.append(_ensure_gitignore(cwd))

    console = _stdout_console()
    console.print(Text("leaktrace init"))
    for line in summary:
        console.print(Text(f"  {line}"))
    return 0


@app.command("init")
def init_command() -> None:
    """Create local config, state directory, database, and .gitignore entry."""
    _execute(_run_init)


# ---------------------------------------------------------------------------
# install-hooks
# ---------------------------------------------------------------------------


def _write_hook(path: Path, content: str) -> None:
    try:
        descriptor, temp_name = tempfile.mkstemp(
            prefix=f".{path.name}.", dir=str(path.parent)
        )
    except OSError as exc:
        raise LeakTraceError(
            f"Cannot install hook {path.name}: {type(exc).__name__}"
        ) from exc
    temp_path = Path(temp_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name == "posix":
            os.chmod(temp_path, 0o755)
        os.replace(temp_path, path)
    except OSError as exc:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise LeakTraceError(
            f"Cannot install hook {path.name}: {type(exc).__name__}"
        ) from exc


def _run_install_hooks() -> int:
    root = resolve_repo_root(Path.cwd())
    hooks_dir = resolve_hooks_dir(root)
    targets = [
        ("pre-commit", hooks_dir / "pre-commit"),
        ("pre-push", hooks_dir / "pre-push"),
    ]
    # Preflight both targets before writing either.
    for _, path in targets:
        if not os.path.lexists(path):
            continue
        display = normalize_workspace_path(str(path), root)
        if path.is_symlink() or not path.is_file():
            raise LeakTraceError(
                f"Refusing to overwrite unmanaged hook: {display} "
                "is not a regular file"
            )
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise LeakTraceError(
                f"Cannot read existing hook {display}: {type(exc).__name__}"
            ) from exc
        if HOOK_MARKER not in content.splitlines():
            raise LeakTraceError(
                f"Refusing to overwrite unmanaged hook: {display} "
                f"does not contain '{HOOK_MARKER}'"
            )
    try:
        hooks_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise LeakTraceError(
            f"Cannot create hooks directory: {type(exc).__name__}"
        ) from exc
    for name, path in targets:
        _write_hook(path, _HOOKS[name])
    console = _stdout_console()
    for _, path in targets:
        display = normalize_workspace_path(str(path), root)
        console.print(Text(f"Installed hook: {display}"))
    if shutil.which("leaktrace") is None:
        _print_error(
            "Warning: leaktrace is not on PATH; activate the project virtual "
            "environment or install the package so hooks can run."
        )
    return 0


@app.command("install-hooks")
def install_hooks_command() -> None:
    """Install leaktrace pre-commit and pre-push hooks for this repository."""
    _execute(_run_install_hooks)


# ---------------------------------------------------------------------------
# scan pipeline
# ---------------------------------------------------------------------------


def _index_env(
    workspace_root: Path,
    memory: ProvenanceMemory,
    detector: Detector,
    config: AppConfig,
) -> list[str]:
    try:
        stats = EnvIndexer(
            workspace_root,
            memory,
            detector=detector,
            ttl_days=config.memory.ttl_days,
        ).index()
    except (OSError, sqlite3.Error) as exc:
        raise LeakTraceError(
            f"Env indexer memory write failed: {type(exc).__name__}"
        ) from exc
    return list(stats.errors)


def _index_claude(
    workspace_root: Path,
    memory: ProvenanceMemory,
    detector: Detector,
    config: AppConfig,
) -> list[str]:
    try:
        stats = ClaudeCodeIndexer(
            memory,
            claude_dir=resolve_claude_dir(config),
            detector=detector,
            ttl_days=config.memory.ttl_days,
            scope=config.indexers.claude_scope,
            workspace_root=workspace_root,
        ).index()
    except (OSError, sqlite3.Error) as exc:
        raise LeakTraceError(
            f"Claude Code indexer memory write failed: {type(exc).__name__}"
        ) from exc
    return list(stats.errors)


def _semantic_label(
    status: SemanticStatus | None, requested: bool
) -> str:
    if not requested or status is None or not status.requested:
        return "disabled"
    if status.fallback:
        return "fallback"
    if status.used:
        return "enabled"
    return "requested"


def _validate_scan_options(
    *,
    staged: bool,
    unpushed: bool,
    ci: bool,
    range_spec: Optional[str],
    log: Optional[str],
) -> tuple[str, str] | None:
    selected = sum([bool(staged), bool(unpushed), bool(ci), log is not None])
    if selected != 1:
        _usage_error(
            "Select exactly one of --staged, --unpushed, --ci, or --log."
        )
    if range_spec is not None and not ci:
        _usage_error("--range can be used only with --ci.")
    if ci:
        if range_spec is None or not str(range_spec).strip():
            _usage_error("--ci requires --range BASE..HEAD.")
        return parse_ci_range(range_spec)
    if log is not None and not str(log).strip():
        _usage_error("--log requires a path.")
    return None


def _run_scan(
    *,
    staged: bool,
    unpushed: bool,
    ci: bool,
    range_spec: Optional[str],
    log: Optional[str],
    ollama: bool,
    strict: bool,
) -> int:
    ci_refs = _validate_scan_options(
        staged=staged,
        unpushed=unpushed,
        ci=ci,
        range_spec=range_spec,
        log=log,
    )

    cwd = Path.cwd()
    loaded = load_config(cwd)
    config = loaded.config
    ollama_requested = bool(ollama) or bool(config.ollama.enabled)
    if ollama_requested:
        validate_ollama_url(config.ollama.url)
    repo_root = find_repo_root(loaded.cwd)
    workspace_root = resolve_workspace_root(
        loaded.cwd, config_dir=loaded.config_dir, repo_root=repo_root
    )
    db_path = resolve_db_path(
        config,
        cwd=loaded.cwd,
        config_dir=loaded.config_dir,
        repo_root=repo_root,
    )
    detector = Detector(config.detection)
    semantic: SemanticGuard | None = None
    if ollama_requested:
        semantic = SemanticGuard(
            config.ollama,
            use_ollama=True,
            strict=bool(strict),
            sanitizer=detector.redact,
        )
    try:
        memory = ProvenanceMemory(
            db_path,
            ttl_days=config.memory.ttl_days,
            ngram_size=config.memory.ngram_size,
            min_partial_ngram_hits=config.memory.min_partial_ngram_hits,
        )
    except (OSError, sqlite3.Error, ValueError) as exc:
        raise LeakTraceError(
            f"Cannot open provenance database: {type(exc).__name__}"
        ) from exc

    warnings: list[str] = []
    target_repo = repo_root if repo_root is not None else loaded.cwd
    try:
        if config.indexers.env_enabled:
            warnings.extend(
                _index_env(workspace_root, memory, detector, config)
            )
        if config.indexers.claude_enabled:
            warnings.extend(
                _index_claude(workspace_root, memory, detector, config)
            )
        if staged:
            report = scan_staged(
                target_repo,
                detector,
                memory,
                config=config,
                semantic=semantic,
            )
        elif unpushed:
            report = scan_unpushed(
                target_repo,
                detector,
                memory,
                config=config,
                semantic=semantic,
            )
        elif ci:
            assert ci_refs is not None
            base_ref, head_ref = ci_refs
            report = scan_ci_range(
                target_repo,
                base_ref,
                head_ref,
                detector,
                memory,
                config=config,
                semantic=semantic,
            )
        else:
            assert log is not None
            report = scan_logs(
                log,
                workspace_root,
                detector,
                memory,
                config=config,
                semantic=semantic,
            )
    finally:
        memory.close()

    err_console = _stderr_console()
    for warning in [*warnings, *report.warnings]:
        err_console.print(Text(f"Warning: {warning}"))

    findings = sort_findings(report.findings)
    label = _semantic_label(report.semantic, ollama_requested)
    console = _stdout_console()
    if findings:
        _render_header(console, report, len(findings), label)
        for index, finding in enumerate(findings, start=1):
            _render_finding(console, finding, index, len(findings))
        return 1
    _render_clean(console, report, label)
    return 0


def _counts_text(report: ScanReport, label: str) -> str:
    parts = [
        f"mode={report.mode}",
        f"blocks={report.blocks_scanned}",
        f"files={report.files_scanned}",
    ]
    if report.mode in {"unpushed", "ci"}:
        parts.append(f"commits={report.commits_scanned}")
    parts.append(f"semantic={label}")
    return ", ".join(parts)


def _render_header(
    console: Console, report: ScanReport, count: int, label: str
) -> None:
    noun = "finding" if count == 1 else "findings"
    header = Text()
    header.append(f"leaktrace: {count} {noun} found")
    header.append(f" [{_counts_text(report, label)}]")
    console.print(header)


def _render_clean(console: Console, report: ScanReport, label: str) -> None:
    console.print(
        Text(
            "leaktrace: no leaks found "
            f"[{_counts_text(report, label)}]"
        )
    )


def _format_timestamp(value: datetime) -> str:
    try:
        return value.astimezone(timezone.utc).isoformat(timespec="seconds")
    except (ValueError, OSError):
        return str(value)


def _format_destination(finding: ForensicFinding) -> str:
    destination = f"{finding.destination_file}:{finding.destination_line}"
    if finding.destination_column > 1:
        destination += f":{finding.destination_column}"
    if finding.commit:
        destination += f" (commit {finding.commit[:12]})"
    return destination


def _origin_lines(origin: OriginTrace) -> list[Text]:
    code = _plain(origin.source_type)
    label = SOURCE_TYPE_LABELS.get(code, code)
    head = Text("  - ")
    head.append(f"{code} ({label})", style="bold")
    head.append(f" {origin.source_location}")
    if origin.session_id:
        head.append(f" [session {origin.session_id}]")
    lines = [
        head,
        Text(f"    First seen: {_format_timestamp(origin.first_seen)}"),
        Text(f"    Last seen: {_format_timestamp(origin.last_seen)}"),
        Text(f"    Expires: {_format_timestamp(origin.expires_at)}"),
    ]
    for evidence in origin.file_access:
        kind = _plain(evidence.event_kind)
        kind_label = {"read": "Read", "write": "Write"}.get(kind, kind.title())
        lines.append(
            Text(
                f"    File access: tool={evidence.tool_name} "
                f"kind={kind_label} path={evidence.file_path} "
                f"source={evidence.source_location}"
            )
        )
    return lines


def _render_finding(
    console: Console,
    finding: ForensicFinding,
    index: int,
    total: int,
) -> None:
    lines: list[Text] = []

    def add(label: str, value: str) -> None:
        line = Text()
        line.append(f"{label}: ", style="bold")
        line.append(value)
        lines.append(line)

    type_code = _plain(finding.secret_type)
    add(
        "Secret Type",
        f"{label_for_secret_type(type_code)} ({type_code})",
    )
    add("Masked Value", finding.masked_value)
    add("Destination", _format_destination(finding))
    add(
        "Match",
        f"{_plain(finding.match_kind)} (confidence {finding.confidence:.2f}, "
        f"detector={finding.detector})",
    )
    if finding.explanation:
        add("Explanation", finding.explanation)
    if finding.origins:
        lines.append(Text("Origin Trace:", style="bold"))
        for origin in finding.origins:
            lines.extend(_origin_lines(origin))
    else:
        add("Origin Trace", "No matching origin in Provenance Memory.")
    lines.append(Text("Remediation Commands:", style="bold"))
    for command in finding.remediation:
        lines.append(Text(f"  {command}"))
    panel = Panel(
        Group(*lines),
        title=Text(f"Finding {index}/{total}: {type_code}"),
        title_align="left",
        border_style="red",
    )
    console.print(panel)


@app.command("scan")
def scan_command(
    staged: bool = typer.Option(
        False, "--staged", help="Scan added lines in staged changes."
    ),
    unpushed: bool = typer.Option(
        False, "--unpushed", help="Scan added lines in unpushed commits."
    ),
    ci: bool = typer.Option(
        False, "--ci", help="Scan added lines introduced by a CI range."
    ),
    range_spec: Optional[str] = typer.Option(
        None,
        "--range",
        metavar="BASE..HEAD",
        help="Commit range for --ci.",
    ),
    log: Optional[str] = typer.Option(
        None,
        "--log",
        metavar="PATH",
        help="Scan one log file or a directory recursively.",
    ),
    ollama: bool = typer.Option(
        False,
        "--ollama",
        help="Enable the local Ollama semantic layer for this run.",
    ),
    strict: bool = typer.Option(
        False,
        "--strict",
        help="Fail closed when Ollama is requested but unavailable.",
    ),
) -> None:
    """Scan staged changes, unpushed commits, a CI range, or logs."""
    _execute(
        lambda: _run_scan(
            staged=staged,
            unpushed=unpushed,
            ci=ci,
            range_spec=range_spec,
            log=log,
            ollama=ollama,
            strict=strict,
        )
    )


# ---------------------------------------------------------------------------
# Live agent tool guard commands
# ---------------------------------------------------------------------------

_HOOK_AGENTS = {"claude"}
_HOOK_EVENTS = {"pre-tool-use", "post-tool-use"}


def _run_agent_hook(
    event: str,
    *,
    mask_results: bool = False,
    block_sensitive_reads: bool = False,
    monitor: bool = False,
) -> int:
    if mask_results:
        try:
            raw: str | None = sys.stdin.read(MAX_HOOK_INPUT_CHARS + 1)
        except Exception:
            raw = None
        if raw is None or len(raw) > MAX_HOOK_INPUT_CHARS:
            decision = mask_stop_decision()
        else:
            decision = handle_claude_hook(
                raw,
                event,
                mask_results=True,
                block_sensitive_reads=False,
            )
    else:
        try:
            raw = sys.stdin.read(MAX_HOOK_INPUT_CHARS + 1)
        except (OSError, UnicodeDecodeError) as exc:
            raise LeakTraceError(
                f"Cannot read hook input: {type(exc).__name__}"
            ) from exc
        if len(raw) > MAX_HOOK_INPUT_CHARS:
            raise LeakTraceError(
                f"Hook input exceeds {MAX_HOOK_INPUT_CHARS} characters"
            )
        decision = handle_claude_hook(
            raw,
            event,
            mask_results=False,
            block_sensitive_reads=block_sensitive_reads,
            monitor=monitor,
        )
    if decision is not None:
        try:
            sys.stdout.write(
                json.dumps(decision, ensure_ascii=False, separators=(",", ":"))
                + "\n"
            )
            sys.stdout.flush()
        except (OSError, UnicodeEncodeError) as exc:
            raise LeakTraceError(
                f"Cannot write hook output: {type(exc).__name__}"
            ) from exc
    return 0


@app.command("agent-hook")
def agent_hook_command(
    agent: str = typer.Argument(..., metavar="AGENT"),
    event: str = typer.Argument(..., metavar="EVENT"),
    mask_results: bool = typer.Option(
        False,
        "--mask-results",
        help="Mask detected secrets in a post-tool-use result before Claude sees it.",
    ),
    block_sensitive_reads: bool = typer.Option(
        False,
        "--block-sensitive-reads",
        help="Block pre-tool-use reads of sensitive local files.",
    ),
    monitor: bool = typer.Option(
        False,
        "--monitor",
        help="Record pre-tool-use would-be blocks without blocking the tool.",
    ),
) -> None:
    """Handle one Claude Code tool hook payload from stdin."""
    if agent not in _HOOK_AGENTS:
        _usage_error("agent-hook supports only the 'claude' agent.")
    if event not in _HOOK_EVENTS:
        _usage_error("event must be 'pre-tool-use' or 'post-tool-use'.")
    if mask_results and event != "post-tool-use":
        _usage_error("--mask-results can be used only with post-tool-use.")
    if block_sensitive_reads and event != "pre-tool-use":
        _usage_error(
            "--block-sensitive-reads can be used only with pre-tool-use."
        )
    if monitor and event != "pre-tool-use":
        _usage_error("--monitor can be used only with pre-tool-use.")
    failure_exit = 2 if event == "pre-tool-use" else 1
    _execute(
        lambda: _run_agent_hook(
            event,
            mask_results=mask_results,
            block_sensitive_reads=block_sensitive_reads,
            monitor=monitor,
        ),
        failure_exit=failure_exit,
    )


@app.command(
    "mcp-guard",
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
)
def mcp_guard_command(
    ctx: typer.Context,
    mask_results: bool = typer.Option(
        False,
        "--mask-results",
        help="Mask detected secrets in MCP tool results before forwarding.",
    ),
    block_sensitive_reads: bool = typer.Option(
        False,
        "--block-sensitive-reads",
        help="Block MCP read-like calls to sensitive local files.",
    ),
    monitor: bool = typer.Option(
        False,
        "--monitor",
        help="Record MCP would-be blocks without blocking the call.",
    ),
) -> None:
    """Run an MCP stdio server behind the live tool guard."""
    argv = list(ctx.args)
    if argv and argv[0] == (ctx.info_name or "mcp-guard"):
        argv = argv[1:]
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        _usage_error("mcp-guard requires a server command after --.")
    _execute(
        lambda: run_mcp_proxy(
            argv,
            mask_results=mask_results,
            block_sensitive_reads=block_sensitive_reads,
            monitor=monitor,
        )
    )


# ---------------------------------------------------------------------------
# audit
# ---------------------------------------------------------------------------


def _run_audit() -> int:
    cwd = Path.cwd()
    loaded = load_config(cwd)
    config = loaded.config
    repo_root = find_repo_root(loaded.cwd)
    db_path = resolve_db_path(
        config,
        cwd=loaded.cwd,
        config_dir=loaded.config_dir,
        repo_root=repo_root,
    )
    try:
        memory = ProvenanceMemory(
            db_path,
            ttl_days=config.memory.ttl_days,
            ngram_size=config.memory.ngram_size,
            min_partial_ngram_hits=config.memory.min_partial_ngram_hits,
        )
    except (OSError, sqlite3.Error, ValueError) as exc:
        raise LeakTraceError(
            f"Cannot open provenance database: {type(exc).__name__}"
        ) from exc
    try:
        rows = memory.list_monitor_counts()
    except (OSError, sqlite3.Error, ValueError) as exc:
        raise LeakTraceError(
            f"Cannot read monitor counts: {type(exc).__name__}"
        ) from exc
    finally:
        memory.close()
    console = _stdout_console()
    if not rows:
        console.print(Text("leaktrace: no monitor counts recorded"))
        return 0
    console.print(Text("leaktrace monitor counts"), soft_wrap=True)
    for row in rows:
        console.print(
            Text(
                f"tool={row.tool_name} category={row.category} "
                f"count={row.count} hash={row.finding_hash}"
            ),
            soft_wrap=True,
        )
    return 0


@app.command("audit")
def audit_command() -> None:
    """Show local monitor-mode counts by tool, category, and finding hash."""
    _execute(_run_audit)
