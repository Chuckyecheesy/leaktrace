"""Git, CI-range, and log scanning for leaktrace.

Pure helpers (unified-diff parsing, log enumeration/classification, log line
splitting, line-aligned semantic chunking) are separate from Git subprocess
calls so they can be tested without a Git repository. Git is always invoked
with an argument list, ``shell=False``, a fixed ``LC_ALL=C`` environment, and
no terminal prompts.
"""

from __future__ import annotations

import os
import re
import stat as stat_module
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .config import AppConfig
from .detector import Detector
from .errors import ScannerError, SemanticUnavailableError
from .forensics import (
    build_findings,
    normalize_workspace_path,
    semantic_findings_for_text,
    sort_findings,
)
from .memory_store import ProvenanceMemory
from .models import ForensicFinding, ScanReport, SemanticStatus
from .semantic import MAX_SEMANTIC_BLOCK_CHARS, split_semantic_blocks

__all__ = [
    "AddedLineUnit",
    "DIFF_FLAGS",
    "MAX_SEMANTIC_BLOCK_CHARS",
    "ParsedDiff",
    "collect_log_files",
    "parse_ci_range",
    "parse_unified_diff",
    "resolve_hooks_dir",
    "resolve_repo_root",
    "scan_ci_range",
    "scan_logs",
    "scan_staged",
    "scan_unpushed",
    "split_log_lines",
    "split_semantic_blocks",
]

DIFF_FLAGS: tuple[str, ...] = (
    "--unified=0",
    "--no-color",
    "--no-ext-diff",
    "--no-textconv",
    "--find-renames",
    "--src-prefix=a/",
    "--dst-prefix=b/",
)

_SHA_RE = re.compile(r"^[0-9a-f]{40,64}$")
_REF_FORBIDDEN_RE = re.compile(r"[\x00-\x20\x7f~^:?*\[\\]")
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_PROBE_TEXT = "leaktrace scan availability check"
_FALLBACK_PREFIX = "Ollama unavailable; deterministic scan only:"


# ---------------------------------------------------------------------------
# Pure helpers: unified diff parsing
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AddedLineUnit:
    """One contiguous run of added lines with its new-file line offset."""

    destination_file: str
    first_added_line: int
    added_text: str


@dataclass(frozen=True)
class ParsedDiff:
    """Added-line scan units parsed from a zero-context unified diff."""

    units: tuple[AddedLineUnit, ...] = ()

    @property
    def files(self) -> frozenset[str]:
        return frozenset(unit.destination_file for unit in self.units)


_GIT_ESCAPES = {
    "a": 7,
    "b": 8,
    "t": 9,
    "n": 10,
    "v": 11,
    "f": 12,
    "r": 13,
    '"': 34,
    "\\": 92,
}


def _unquote_git_path(text: str) -> str:
    """Decode Git's C-style quoted path string (without surrounding quotes)."""
    out = bytearray()
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char != "\\":
            out.extend(char.encode("utf-8"))
            index += 1
            continue
        index += 1
        if index >= length:
            out.extend(b"\\")
            break
        escape = text[index]
        if escape in _GIT_ESCAPES:
            out.append(_GIT_ESCAPES[escape])
            index += 1
        elif escape in "01234567":
            end = index
            while end < length and end < index + 3 and text[end] in "01234567":
                end += 1
            out.append(int(text[index:end], 8) & 0xFF)
            index = end
        else:
            out.extend(escape.encode("utf-8"))
            index += 1
    return out.decode("utf-8", errors="replace")


def _parse_destination_header(value: str) -> str | None:
    text = value
    if text.endswith("\t"):
        text = text[:-1]
    if text == "/dev/null":
        return None
    if len(text) >= 2 and text.startswith('"') and text.endswith('"'):
        text = _unquote_git_path(text[1:-1])
    if text.startswith("b/"):
        text = text[2:]
    if not text or text == "/dev/null":
        return None
    return text


def parse_unified_diff(diff_text: str) -> ParsedDiff:
    """Parse zero-context unified diff text into added-line scan units.

    File headers are recognized only outside a hunk body, so an added line
    whose content starts with ``++`` is never mistaken for a ``+++ `` header.
    """
    units: list[AddedLineUnit] = []
    destination: str | None = None
    in_hunk = False
    new_line = 0
    run_start = 0
    current: list[str] = []

    def flush() -> None:
        nonlocal current
        if current and destination is not None:
            units.append(
                AddedLineUnit(destination, run_start, "\n".join(current))
            )
        current = []

    def end_hunk() -> None:
        nonlocal in_hunk
        flush()
        in_hunk = False

    for line in diff_text.split("\n"):
        if in_hunk:
            if line.startswith("diff --git "):
                end_hunk()
                destination = None
                continue
            if line.startswith("@@ "):
                match = _HUNK_RE.match(line)
                if match:
                    end_hunk()
                    in_hunk = True
                    new_line = int(match.group(3))
                    continue
                end_hunk()
            elif line.startswith("+"):
                if not current:
                    run_start = new_line
                current.append(line[1:])
                new_line += 1
                continue
            elif line.startswith("-"):
                flush()
                continue
            elif line.startswith(" "):
                flush()
                new_line += 1
                continue
            elif line.startswith("\\"):
                continue
            else:
                end_hunk()
        if line.startswith("diff --git "):
            destination = None
            in_hunk = False
            continue
        if line.startswith("+++ "):
            destination = _parse_destination_header(line[4:])
            continue
        if line.startswith("@@ "):
            match = _HUNK_RE.match(line)
            if match:
                in_hunk = True
                new_line = int(match.group(3))
            continue
    end_hunk()
    return ParsedDiff(tuple(units))


def parse_ci_range(range_spec: str) -> tuple[str, str]:
    """Validate ``BASE..HEAD`` and return the two refs."""
    if (
        not isinstance(range_spec, str)
        or not range_spec
        or range_spec != range_spec.strip()
        or any(ch.isspace() or ch == "\x00" for ch in range_spec)
        or "..." in range_spec
    ):
        raise ScannerError("Invalid --range: expected BASE..HEAD")
    parts = range_spec.split("..")
    if len(parts) != 2:
        raise ScannerError("Invalid --range: expected BASE..HEAD")
    base, head = parts
    _validate_range_ref(base, "base")
    _validate_range_ref(head, "head")
    return base, head


def _validate_range_ref(ref: str, side: str) -> None:
    if (
        not isinstance(ref, str)
        or not ref
        or ref != ref.strip()
        or any(ch.isspace() or ch == "\x00" for ch in ref)
        or ref.startswith("-")
        or ".." in ref
    ):
        raise ScannerError(f"Invalid {side} ref in CI range")


# ---------------------------------------------------------------------------
# Pure helpers: log splitting and classification
# ---------------------------------------------------------------------------


def split_log_lines(text: str) -> list[str]:
    """Split log text into physical lines, removing one trailing ``\\r``."""
    if not text:
        return []
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [line[:-1] if line.endswith("\r") else line for line in lines]


def classify_log_bytes(data: bytes, max_bytes: int) -> str | None:
    """Return a skip reason for log bytes, or ``None`` when scannable."""
    if len(data) > max_bytes:
        return f"file exceeds {max_bytes} bytes"
    if b"\x00" in data[:8192]:
        return "binary file"
    return None


def _display_path(path: Path | str, workspace_root: Path | None) -> str:
    if workspace_root is None:
        return normalize_workspace_path(str(path))
    return normalize_workspace_path(str(path), workspace_root)


def collect_log_files(
    directory: Path | str,
    *,
    max_bytes: int,
    workspace_root: Path | str | None = None,
) -> tuple[list[tuple[Path, bytes]], list[str]]:
    """Walk a log directory without following symlinks.

    Returns ``(files, warnings)`` where ``files`` holds ``(path, bytes)`` for
    scannable text files. Unreadable regular files raise ``ScannerError``
    (fail closed); symlinks, binaries, oversized files, and special files are
    skipped with one warning each.
    """
    root = Path(directory)
    workspace = Path(workspace_root) if workspace_root is not None else None
    files: list[tuple[Path, bytes]] = []
    warnings: list[str] = []
    found_regular = False

    def walk(current: Path) -> None:
        nonlocal found_regular
        try:
            entries = sorted(os.scandir(current), key=lambda entry: entry.name)
        except OSError as exc:
            display = _display_path(current, workspace)
            raise ScannerError(
                f"{display}: cannot read directory ({type(exc).__name__})"
            ) from exc
        for entry in entries:
            entry_path = Path(entry.path)
            display = _display_path(entry_path, workspace)
            if entry.is_symlink():
                warnings.append(f"{display}: skipped symbolic link")
                continue
            try:
                if entry.is_dir(follow_symlinks=False):
                    if entry.name in {".git", ".leaktrace"}:
                        continue
                    walk(entry_path)
                    continue
                if not entry.is_file(follow_symlinks=False):
                    warnings.append(f"{display}: skipped special file")
                    continue
                found_regular = True
                size = entry.stat(follow_symlinks=False).st_size
            except OSError as exc:
                raise ScannerError(
                    f"{display}: cannot inspect ({type(exc).__name__})"
                ) from exc
            if size > max_bytes:
                warnings.append(
                    f"{display}: skipped oversized file (limit {max_bytes} bytes)"
                )
                continue
            try:
                with open(entry_path, "rb") as handle:
                    data = handle.read(max_bytes + 1)
            except OSError as exc:
                raise ScannerError(
                    f"{display}: unreadable file ({type(exc).__name__})"
                ) from exc
            reason = classify_log_bytes(data, max_bytes)
            if reason is not None:
                if reason == "binary file":
                    warnings.append(f"{display}: skipped binary file")
                else:
                    warnings.append(
                        f"{display}: skipped oversized file (limit {max_bytes} bytes)"
                    )
                continue
            files.append((entry_path, data))

    walk(root)
    if not found_regular and not warnings:
        warnings.append("No log files found")
    return files, warnings


# ---------------------------------------------------------------------------
# Git subprocess helpers
# ---------------------------------------------------------------------------


def _git_env() -> dict[str, str]:
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _git_command(args: list[str]) -> list[str]:
    return ["git", "--no-pager", "-c", "core.quotePath=false", *args]


def _run_git_raw(
    repo_root: Path | str, args: list[str], *, operation: str
) -> subprocess.CompletedProcess[bytes]:
    cwd = Path(repo_root)
    if not cwd.is_dir():
        raise ScannerError(f"{operation}: path does not exist")
    try:
        return subprocess.run(
            _git_command(args),
            cwd=str(repo_root),
            capture_output=True,
            env=_git_env(),
            shell=False,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ScannerError(f"{operation}: git executable not found") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise ScannerError(f"{operation}: {type(exc).__name__}") from exc


def _short_stderr(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace")
    return " ".join(text.split())[:160]


def _run_git_bytes(
    repo_root: Path | str, args: list[str], *, operation: str
) -> bytes:
    result = _run_git_raw(repo_root, args, operation=operation)
    if result.returncode != 0:
        message = f"{operation} failed with exit status {result.returncode}"
        detail = _short_stderr(result.stderr)
        if detail:
            message = f"{message}: {detail}"
        raise ScannerError(message)
    return result.stdout


def _decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def _check_sha(value: str, *, operation: str) -> str:
    if not _SHA_RE.fullmatch(value):
        raise ScannerError(f"{operation} returned an invalid commit ID")
    return value


def resolve_repo_root(start: Path | str | None = None) -> Path:
    """Return the Git work-tree root for ``start`` (default: cwd)."""
    base = Path(start if start is not None else Path.cwd()).expanduser()
    if not base.is_dir():
        raise ScannerError("Not a Git work tree: path does not exist")
    result = _run_git_raw(
        base, ["rev-parse", "--show-toplevel"], operation="git rev-parse --show-toplevel"
    )
    if result.returncode != 0:
        detail = _short_stderr(result.stderr)
        message = "Not a Git work tree"
        if detail:
            message = f"{message}: {detail}"
        raise ScannerError(message)
    text = _decode(result.stdout).strip()
    if not text:
        raise ScannerError("Not a Git work tree")
    try:
        return Path(text).expanduser().resolve()
    except OSError as exc:
        raise ScannerError(f"Cannot resolve repository root: {type(exc).__name__}") from exc


def resolve_hooks_dir(repo_root: Path | str) -> Path:
    """Resolve the hooks directory, respecting worktrees and ``core.hooksPath``."""
    root = Path(repo_root)
    output = _run_git_bytes(
        root,
        ["rev-parse", "--git-path", "hooks"],
        operation="git rev-parse --git-path hooks",
    )
    value = _decode(output).strip()
    if not value:
        raise ScannerError("git rev-parse --git-path hooks returned no path")
    path = Path(value)
    if not path.is_absolute():
        path = root / path
    try:
        return path.resolve()
    except OSError:
        return Path(os.path.normpath(str(path)))


def _is_safe_remote_ref(ref: str) -> bool:
    """Reject option-like or invalid Git refnames; accept Git's grammar."""
    if not ref.startswith("refs/"):
        return False
    if _REF_FORBIDDEN_RE.search(ref):
        return False
    if ".." in ref or "@{" in ref or "//" in ref:
        return False
    if ref.endswith(".") or ref.endswith("/") or ref.endswith(".lock"):
        return False
    return ref != "@"


def _resolve_ref_commit(root: Path, ref: str, *, side: str) -> str:
    result = _run_git_raw(
        root,
        ["rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
        operation=f"git rev-parse {side}",
    )
    if result.returncode != 0:
        raise ScannerError(f"Cannot resolve {side} ref to a commit")
    return _check_sha(_decode(result.stdout).strip(), operation=f"git rev-parse {side}")


def _head_sha(root: Path) -> str | None:
    result = _run_git_raw(
        root,
        ["rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
        operation="git rev-parse HEAD",
    )
    if result.returncode == 0:
        text = _decode(result.stdout).strip()
        if not text:
            return None
        return _check_sha(text, operation="git rev-parse HEAD")
    if result.returncode == 1:
        return None
    message = f"git rev-parse HEAD failed with exit status {result.returncode}"
    detail = _short_stderr(result.stderr)
    if detail:
        message = f"{message}: {detail}"
    raise ScannerError(message)


def _empty_tree_sha(root: Path) -> str:
    output = _run_git_bytes(
        root,
        ["hash-object", "-t", "tree", "/dev/null"],
        operation="git hash-object",
    )
    return _check_sha(_decode(output).strip(), operation="git hash-object")


# ---------------------------------------------------------------------------
# Semantic pass and report assembly
# ---------------------------------------------------------------------------


def _semantic_requested(semantic: object | None) -> bool:
    if semantic is None:
        return False
    if hasattr(semantic, "use_ollama") and not bool(getattr(semantic, "use_ollama")):
        return False
    return True


class _SemanticRunner:
    def __init__(self, semantic: object | None) -> None:
        self.semantic = semantic
        self.requested = _semantic_requested(semantic)
        self.strict = bool(getattr(semantic, "strict", False))
        self.status = SemanticStatus(requested=False)
        self.warnings: list[str] = []
        self._warned = False

    def scan(
        self,
        text: str,
        *,
        destination_file: str,
        first_line: int,
        mode: str,
        commit: str | None = None,
        range_spec: str | None = None,
        log_arg: str | None = None,
    ) -> list[ForensicFinding]:
        if not self.requested or not text:
            return []
        findings, status = semantic_findings_for_text(
            text,
            self.semantic,
            destination_file=destination_file,
            first_line=first_line,
            commit=commit,
            mode=mode,
            range_spec=range_spec,
            log_arg=log_arg,
            strict=self.strict,
        )
        self._record(status)
        return findings

    def _record(self, status: SemanticStatus) -> None:
        if not status.requested:
            return
        if self.strict and not status.used:
            raise SemanticUnavailableError(
                status.error or "Ollama semantic layer is unavailable"
            )
        self.status = status
        if status.fallback and not self._warned:
            self._warned = True
            error = " ".join(str(status.error or "unknown error").split())[:200]
            self.warnings.append(f"{_FALLBACK_PREFIX} {error}")

    def finish(self) -> SemanticStatus:
        if not self.requested:
            return SemanticStatus(requested=False)
        if not self.status.requested:
            result = self.semantic.analyze(_PROBE_TEXT)  # type: ignore[union-attr]
            self._record(result.status)
        if not self.status.requested:
            model = getattr(self.semantic, "model", None)
            self.status = SemanticStatus(
                requested=True, used=False, fallback=False, model=model
            )
        return self.status


class _Collector:
    def __init__(
        self,
        *,
        detector: Detector,
        memory: ProvenanceMemory,
        semantic: object | None,
        mode: str,
        range_spec: str | None = None,
        log_arg: str | None = None,
    ) -> None:
        self.detector = detector
        self.memory = memory
        self.mode = mode
        self.range_spec = range_spec
        self.log_arg = log_arg
        self.semantic = _SemanticRunner(semantic)
        self.findings: list[ForensicFinding] = []
        self.warnings: list[str] = []
        self.blocks_scanned = 0

    def scan_unit(
        self,
        text: str,
        *,
        destination_file: str,
        first_line: int,
        commit: str | None,
        workspace_root: Path,
    ) -> None:
        self.blocks_scanned += 1
        self.findings.extend(
            build_findings(
                text,
                detector=self.detector,
                memory=self.memory,
                destination_file=destination_file,
                first_line=first_line,
                commit=commit,
                mode=self.mode,
                range_spec=self.range_spec,
                log_arg=self.log_arg,
                workspace_root=workspace_root,
            )
        )
        self.findings.extend(
            self.semantic.scan(
                text,
                destination_file=destination_file,
                first_line=first_line,
                mode=self.mode,
                commit=commit,
                range_spec=self.range_spec,
                log_arg=self.log_arg,
            )
        )

    def finalize(
        self, *, commits_scanned: int, files_scanned: int
    ) -> ScanReport:
        status = self.semantic.finish()
        warnings = list(self.warnings) + list(self.semantic.warnings)
        return ScanReport(
            mode=self.mode,
            findings=sort_findings(self.findings),
            blocks_scanned=self.blocks_scanned,
            commits_scanned=commits_scanned,
            files_scanned=files_scanned,
            semantic=status,
            warnings=warnings,
        )


def _scan_parsed_diff(
    collector: _Collector,
    parsed: ParsedDiff,
    *,
    commit: str | None,
    workspace_root: Path,
) -> set[str]:
    files: set[str] = set()
    for unit in parsed.units:
        collector.scan_unit(
            unit.added_text,
            destination_file=unit.destination_file,
            first_line=unit.first_added_line,
            commit=commit,
            workspace_root=workspace_root,
        )
        files.add(unit.destination_file)
    return files


# ---------------------------------------------------------------------------
# Scan operations
# ---------------------------------------------------------------------------


def scan_staged(
    repo_root: Path | str,
    detector: Detector,
    memory: ProvenanceMemory,
    *,
    config: AppConfig | None = None,
    semantic: object | None = None,
) -> ScanReport:
    """Scan added lines in the staged diff (``git diff --cached``)."""
    _ = config
    root = resolve_repo_root(repo_root)
    output = _run_git_bytes(
        root,
        ["diff", "--cached", *DIFF_FLAGS],
        operation="git diff --cached",
    )
    parsed = parse_unified_diff(_decode(output))
    collector = _Collector(
        detector=detector, memory=memory, semantic=semantic, mode="staged"
    )
    files = _scan_parsed_diff(
        collector, parsed, commit=None, workspace_root=root
    )
    return collector.finalize(commits_scanned=0, files_scanned=len(files))


def scan_unpushed(
    repo_root: Path | str,
    detector: Detector,
    memory: ProvenanceMemory,
    *,
    config: AppConfig | None = None,
    semantic: object | None = None,
) -> ScanReport:
    """Scan added lines in commits reachable from HEAD but no remote ref."""
    _ = config
    root = resolve_repo_root(repo_root)
    collector = _Collector(
        detector=detector, memory=memory, semantic=semantic, mode="unpushed"
    )
    head = _head_sha(root)
    if head is None:
        collector.warnings.append("No commits to scan")
        return collector.finalize(commits_scanned=0, files_scanned=0)

    refs_output = _run_git_bytes(
        root,
        ["for-each-ref", "--format=%(refname)", "refs/remotes"],
        operation="git for-each-ref",
    )
    refs: list[str] = []
    for line in _decode(refs_output).splitlines():
        ref = line.strip()
        if not ref:
            continue
        if not _is_safe_remote_ref(ref):
            raise ScannerError("git for-each-ref returned an unsafe refname")
        refs.append(ref)
    if refs:
        rev_args = [
            "rev-list",
            "--reverse",
            "--topo-order",
            "--no-merges",
            head,
            "--not",
            *refs,
        ]
    else:
        collector.warnings.append(
            "No remote-tracking branch; scanning all reachable non-merge commits"
        )
        rev_args = [
            "rev-list",
            "--reverse",
            "--topo-order",
            "--no-merges",
            head,
        ]
    rev_output = _run_git_bytes(root, rev_args, operation="git rev-list")
    shas: list[str] = []
    for line in _decode(rev_output).splitlines():
        value = line.strip()
        if not value:
            continue
        shas.append(_check_sha(value, operation="git rev-list"))
    if not shas:
        collector.warnings.append("No commits to scan")
        return collector.finalize(commits_scanned=0, files_scanned=0)

    empty_tree: str | None = None
    files: set[str] = set()
    for sha in shas:
        parents_output = _run_git_bytes(
            root,
            ["rev-list", "--parents", "-n", "1", sha],
            operation="git rev-list --parents",
        )
        tokens = _decode(parents_output).split()
        if not tokens or tokens[0] != sha:
            raise ScannerError("git rev-list --parents returned unexpected output")
        if len(tokens) >= 2:
            parent = _check_sha(
                tokens[1], operation="git rev-list --parents"
            )
        else:
            if empty_tree is None:
                empty_tree = _empty_tree_sha(root)
            parent = empty_tree
        diff_output = _run_git_bytes(
            root,
            ["diff", parent, sha, *DIFF_FLAGS],
            operation="git diff",
        )
        parsed = parse_unified_diff(_decode(diff_output))
        files |= _scan_parsed_diff(
            collector, parsed, commit=sha, workspace_root=root
        )
    return collector.finalize(commits_scanned=len(shas), files_scanned=len(files))


def scan_ci_range(
    repo_root: Path | str,
    base: str,
    head: str,
    detector: Detector,
    memory: ProvenanceMemory,
    *,
    config: AppConfig | None = None,
    semantic: object | None = None,
) -> ScanReport:
    """Scan the net diff ``merge_base(base, head)..head`` of a CI range."""
    _ = config
    _validate_range_ref(base, "base")
    _validate_range_ref(head, "head")
    root = resolve_repo_root(repo_root)
    base_sha = _resolve_ref_commit(root, base, side="base")
    head_sha = _resolve_ref_commit(root, head, side="head")
    range_spec = f"{base}..{head}"
    collector = _Collector(
        detector=detector,
        memory=memory,
        semantic=semantic,
        mode="ci",
        range_spec=range_spec,
    )
    merge_base_result = _run_git_raw(
        root, ["merge-base", base_sha, head_sha], operation="git merge-base"
    )
    if merge_base_result.returncode != 0:
        raise ScannerError("No merge base for the requested CI range")
    merge_base = _check_sha(
        _decode(merge_base_result.stdout).strip(), operation="git merge-base"
    )
    count_output = _run_git_bytes(
        root,
        ["rev-list", "--count", f"{merge_base}..{head_sha}"],
        operation="git rev-list --count",
    )
    try:
        commits_scanned = int(_decode(count_output).strip())
    except ValueError as exc:
        raise ScannerError("git rev-list --count returned unexpected output") from exc
    diff_output = _run_git_bytes(
        root,
        ["diff", merge_base, head_sha, *DIFF_FLAGS],
        operation="git diff",
    )
    parsed = parse_unified_diff(_decode(diff_output))
    files = _scan_parsed_diff(
        collector, parsed, commit=head_sha, workspace_root=root
    )
    return collector.finalize(
        commits_scanned=commits_scanned, files_scanned=len(files)
    )


def _scan_log_bytes(
    collector: _Collector,
    data: bytes,
    *,
    display: str,
    workspace_root: Path,
) -> None:
    text = data.decode("utf-8", errors="replace")
    for line_number, line in enumerate(split_log_lines(text), start=1):
        collector.scan_unit(
            line,
            destination_file=display,
            first_line=line_number,
            commit=None,
            workspace_root=workspace_root,
        )


def scan_logs(
    path: Path | str,
    workspace_root: Path | str,
    detector: Detector,
    memory: ProvenanceMemory,
    *,
    config: AppConfig | None = None,
    semantic: object | None = None,
) -> ScanReport:
    """Scan one log file or a log directory recursively."""
    cfg = config or AppConfig()
    max_bytes = cfg.scanner.max_log_bytes
    ws = Path(workspace_root).expanduser().resolve()
    raw_path = str(path)
    collector = _Collector(
        detector=detector,
        memory=memory,
        semantic=semantic,
        mode="log",
        log_arg=raw_path,
    )
    expanded = Path(raw_path).expanduser()
    try:
        target = expanded.resolve(strict=True)
        target_stat = target.stat()
    except FileNotFoundError as exc:
        display = _display_path(expanded, ws)
        raise ScannerError(f"{display}: path does not exist") from exc
    except OSError as exc:
        display = _display_path(expanded, ws)
        raise ScannerError(
            f"{display}: cannot access path ({type(exc).__name__})"
        ) from exc
    display_target = _display_path(target, ws)
    if stat_module.S_ISDIR(target_stat.st_mode):
        files, warnings = collect_log_files(
            target, max_bytes=max_bytes, workspace_root=ws
        )
        collector.warnings.extend(warnings)
        for file_path, data in files:
            display = _display_path(file_path, ws)
            _scan_log_bytes(
                collector, data, display=display, workspace_root=ws
            )
        return collector.finalize(
            commits_scanned=0, files_scanned=len(files)
        )
    if not stat_module.S_ISREG(target_stat.st_mode):
        raise ScannerError(f"{display_target}: not a regular file")
    if target_stat.st_size > max_bytes:
        raise ScannerError(f"{display_target}: file exceeds {max_bytes} bytes")
    try:
        with open(target, "rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        raise ScannerError(
            f"{display_target}: unreadable file ({type(exc).__name__})"
        ) from exc
    if len(data) > max_bytes:
        raise ScannerError(f"{display_target}: file exceeds {max_bytes} bytes")
    if b"\x00" in data[:8192]:
        raise ScannerError(f"{display_target}: binary file")
    _scan_log_bytes(collector, data, display=display_target, workspace_root=ws)
    return collector.finalize(commits_scanned=0, files_scanned=1)
