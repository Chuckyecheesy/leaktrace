"""Safely index local Claude Code sessions and sensitive file-access events.

Only supported transcript files are read. Symlinks, hidden files, and
settings/credential files are never read. Missing directories are treated as
empty, and no file contents are stored in provenance memory.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from ..config import load_config, resolve_claude_dir, resolve_workspace_root
from ..detector import Detector
from ..forensics import sanitize_file_access_path
from ..memory_store import ProvenanceMemory, secret_sha256
from ..models import IndexStats, SourceType

__all__ = [
    "ClaudeCodeIndexer",
    "index_claude_sessions",
    "is_sensitive_path",
    "sanitize_session_key",
]

_MAX_FILE_BYTES = 10_000_000
_MAX_FILES = 2_000
_MAX_TEXT_DEPTH = 12
_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".defaults")
_SKIP_KEYS = {
    "sessionId",
    "session_id",
    "uuid",
    "parentUuid",
    "id",
    "tool_use_id",
    "timestamp",
    "cwd",
    "version",
    "gitBranch",
    "requestId",
    "userType",
    "type",
    "role",
    "model",
    "stop_reason",
    "stop_sequence",
    "usage",
    "isApiErrorMessage",
    "isSidechain",
    "slug",
    "isMeta",
    "isCompactSummary",
}
_CONTAINER_KEYS = ("messages", "events", "turns", "entries", "items", "conversation")
_SENSITIVE_BASENAMES = {
    ".npmrc",
    ".pypirc",
    ".netrc",
    "credentials",
    "credentials.json",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
    "id_rsa",
    "id_ed25519",
}
_SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx")
_WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}


def _plain(value: object) -> str:
    return str(getattr(value, "value", value))


def sanitize_session_key(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "_", (value or "").strip())
    cleaned = cleaned[:64]
    return cleaned or "unknown"


def _first_session_id(record: Any) -> str | None:
    if not isinstance(record, dict):
        return None
    for key in ("sessionId", "session_id"):
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return None


def _record_cwd(record: Any) -> str | None:
    if isinstance(record, dict):
        value = record.get("cwd")
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _extract_text(value: Any, *, depth: int = 0) -> Iterator[str]:
    if depth > _MAX_TEXT_DEPTH:
        return
    if isinstance(value, str):
        if value:
            yield value
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if key in _SKIP_KEYS:
                continue
            if isinstance(item, (str, dict, list, tuple)):
                yield from _extract_text(item, depth=depth + 1)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            if isinstance(item, (str, dict, list, tuple)):
                yield from _extract_text(item, depth=depth + 1)


def _extract_record_text(record: Any) -> str:
    return "\n".join(_extract_text(record))


def _find_hint_values(value: Any, *, depth: int = 0) -> Iterator[str]:
    if depth > _MAX_TEXT_DEPTH:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if key in ("cwd", "project") and isinstance(item, str) and item.strip():
                yield item
            elif isinstance(item, (dict, list, tuple)):
                yield from _find_hint_values(item, depth=depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            if isinstance(item, (dict, list, tuple)):
                yield from _find_hint_values(item, depth=depth + 1)


def _iter_tool_calls(
    value: Any, *, depth: int = 0, visited: set[int] | None = None
) -> Iterator[dict[str, Any]]:
    if visited is None:
        visited = set()
    if depth > _MAX_TEXT_DEPTH:
        return
    if isinstance(value, dict):
        ident = id(value)
        if ident in visited:
            return
        visited.add(ident)
        if (
            value.get("type") == "tool_use"
            and isinstance(value.get("name"), str)
            and isinstance(value.get("input"), dict)
        ):
            yield value
        for item in value.values():
            if isinstance(item, (dict, list, tuple)):
                yield from _iter_tool_calls(item, depth=depth + 1, visited=visited)
    elif isinstance(value, (list, tuple)):
        ident = id(value)
        if ident in visited:
            return
        visited.add(ident)
        for item in value:
            if isinstance(item, (dict, list, tuple)):
                yield from _iter_tool_calls(item, depth=depth + 1, visited=visited)


def _is_sensitive_basename(name: str) -> bool:
    lower = name.lower()
    if lower == ".env":
        return True
    if lower.startswith(".env."):
        return not any(lower.endswith(suffix) for suffix in _TEMPLATE_SUFFIXES)
    if lower in _SENSITIVE_BASENAMES:
        return True
    return any(lower.endswith(suffix) for suffix in _SENSITIVE_SUFFIXES)


def is_sensitive_path(path: Path) -> bool:
    if _is_sensitive_basename(path.name):
        return True
    posix = path.as_posix().lower()
    return posix.endswith("/.aws/credentials") or posix == ".aws/credentials"


def _json_units(payload: Any) -> list[Any]:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in _CONTAINER_KEYS:
            value = payload.get(key)
            if isinstance(value, list):
                return value
        return [payload]
    return [payload]


class ClaudeCodeIndexer:
    """Fingerprint secrets and sensitive file reads/writes in Claude Code logs."""

    def __init__(
        self,
        store: ProvenanceMemory,
        claude_dir: Path | str | None = None,
        detector: Detector | None = None,
        ttl_days: float | None = None,
        scope: str = "repo",
        workspace_root: Path | str | None = None,
        max_file_bytes: int = _MAX_FILE_BYTES,
        max_files: int = _MAX_FILES,
    ) -> None:
        if scope not in {"repo", "all"}:
            raise ValueError("scope must be 'repo' or 'all'")
        self.store = store
        loaded = None
        if claude_dir is None or workspace_root is None:
            loaded = load_config()
        if claude_dir is not None:
            self.claude_dir = Path(claude_dir).expanduser()
        else:
            assert loaded is not None
            self.claude_dir = resolve_claude_dir(loaded.config)
        if workspace_root is not None:
            raw_workspace = Path(workspace_root).expanduser()
        else:
            assert loaded is not None
            raw_workspace = resolve_workspace_root(
                cwd=loaded.cwd, config_dir=loaded.config_dir
            )
        self.workspace_root = raw_workspace.resolve()
        roots: list[Path] = []
        for candidate in (
            Path(os.path.abspath(os.path.normpath(str(raw_workspace)))),
            self.workspace_root,
            Path(os.path.realpath(str(raw_workspace))),
        ):
            if candidate not in roots:
                roots.append(candidate)
        self._workspace_roots = roots
        self.detector = detector or Detector()
        self.ttl_days = ttl_days
        self.scope = scope
        self.max_file_bytes = int(max_file_bytes)
        self.max_files = int(max_files)

    # -------------------------------------------------------------- discovery
    def iter_log_files(self) -> list[Path]:
        root = self.claude_dir
        try:
            if not root.is_dir():
                return []
        except OSError:
            return []
        found: list[Path] = []
        stack = [root]
        while stack:
            directory = stack.pop()
            try:
                entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
            except OSError:
                continue
            for entry in entries:
                try:
                    if entry.is_symlink():
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if not entry.name.startswith("."):
                            stack.append(Path(entry.path))
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                name = entry.name
                if name.startswith("."):
                    continue
                lowered = name.lower()
                if lowered.startswith("settings") or "credential" in lowered:
                    continue
                is_jsonl = lowered.endswith(".jsonl")
                is_session_json = lowered.endswith(".json") and (
                    lowered.startswith("session") or lowered.startswith("transcript")
                )
                if not (is_jsonl or is_session_json):
                    continue
                found.append(Path(entry.path))
        found.sort(key=lambda path: path.as_posix())
        return found[: self.max_files]

    # ------------------------------------------------------------------ index
    def index(self) -> IndexStats:
        stats = IndexStats()
        for path in self.iter_log_files():
            try:
                rel = path.relative_to(self.claude_dir).as_posix()
            except ValueError:
                rel = path.name
            try:
                if path.stat().st_size > self.max_file_bytes:
                    stats.errors.append(
                        f"{rel}: skipped (larger than {self.max_file_bytes} bytes)"
                    )
                    continue
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                stats.errors.append(f"{rel}: {type(exc).__name__}")
                continue
            stats.files_scanned += 1
            if path.suffix.lower() == ".jsonl":
                self._index_jsonl(path, content, stats)
            else:
                self._index_json(path, content, stats)
        return stats

    # ---------------------------------------------------------------- parsing
    def _index_jsonl(self, path: Path, content: str, stats: IndexStats) -> None:
        fallback_session = sanitize_session_key(path.stem)
        entries: list[tuple[int, Any, str | None]] = []
        for line_no, raw_line in enumerate(content.split("\n"), start=1):
            line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
            stripped = line.strip()
            if not stripped:
                continue
            try:
                record = json.loads(stripped)
            except (json.JSONDecodeError, ValueError, RecursionError):
                entries.append((line_no, None, stripped))
                continue
            entries.append((line_no, record, None))
        selected = self._select_units(path, entries, is_jsonl=True)
        for turn, record, raw_text in selected:
            self._process_unit(
                stats,
                record,
                raw_text,
                turn=turn,
                fallback_session=fallback_session,
                document_session=None,
                document_cwd=None,
            )

    def _index_json(self, path: Path, content: str, stats: IndexStats) -> None:
        fallback_session = sanitize_session_key(path.stem)
        try:
            payload = json.loads(content)
        except (json.JSONDecodeError, ValueError, RecursionError):
            entries: list[tuple[int, Any, str | None]] = [(1, None, content)]
            document_session = None
            document_cwd = None
        else:
            document_session = _first_session_id(payload)
            document_cwd = _record_cwd(payload)
            entries = [
                (index, event, None)
                for index, event in enumerate(_json_units(payload), start=1)
            ]
        selected = self._select_units(path, entries, is_jsonl=False)
        for turn, record, raw_text in selected:
            self._process_unit(
                stats,
                record,
                raw_text,
                turn=turn,
                fallback_session=fallback_session,
                document_session=document_session,
                document_cwd=document_cwd,
            )

    # ------------------------------------------------------------------ scope
    def _is_under_projects(self, path: Path) -> bool:
        try:
            parts = path.relative_to(self.claude_dir).parts[:-1]
        except ValueError:
            return False
        return "projects" in parts

    def _project_dir_name(self, path: Path) -> str | None:
        try:
            parts = path.relative_to(self.claude_dir).parts[:-1]
        except ValueError:
            return None
        for index, part in enumerate(parts):
            if part == "projects" and index + 1 < len(parts):
                return parts[index + 1]
        return None

    def _project_dir_matches(self, project_dir: str) -> bool:
        target = project_dir.strip()
        if not target:
            return False
        for root in self._workspace_roots:
            posix = root.as_posix()
            candidates = {
                posix.replace("/", "-"),
                re.sub(r"[^A-Za-z0-9]", "-", posix),
                re.sub(r"[^A-Za-z0-9-]", "-", posix),
            }
            if target in candidates:
                return True
        return False

    def _record_hints(self, record: Any) -> list[Path]:
        hints: list[Path] = []
        for text in _find_hint_values(record):
            raw = Path(text).expanduser()
            if raw.is_absolute():
                candidate = Path(os.path.normpath(str(raw)))
            else:
                candidate = Path(os.path.normpath(str(self.workspace_root / raw)))
            hints.append(candidate)
        return hints

    def _relative_to_workspace(self, candidate: Path) -> str | None:
        norm = Path(os.path.normpath(str(candidate)))
        try:
            real = Path(os.path.realpath(str(candidate)))
        except OSError:
            real = norm
        for root in self._workspace_roots:
            for variant in (norm, real):
                try:
                    if variant == root or variant.is_relative_to(root):
                        return variant.relative_to(root).as_posix()
                except ValueError:
                    continue
        return None

    def _hints_in_workspace(self, hints: list[Path]) -> bool:
        return any(self._relative_to_workspace(hint) is not None for hint in hints)

    def _select_units(
        self,
        path: Path,
        entries: list[tuple[int, Any, str | None]],
        *,
        is_jsonl: bool,
    ) -> list[tuple[int, Any, str | None]]:
        if self.scope == "all":
            return entries
        under_projects = self._is_under_projects(path)
        is_session_file = (not is_jsonl) or under_projects
        if is_session_file:
            all_hints: list[Path] = []
            for _turn, record, _raw in entries:
                if record is not None:
                    all_hints.extend(self._record_hints(record))
            if all_hints:
                return entries if self._hints_in_workspace(all_hints) else []
            project_dir = self._project_dir_name(path)
            if project_dir and self._project_dir_matches(project_dir):
                return entries
            return []
        annotated: list[tuple[tuple[int, Any, str | None], list[Path]]] = []
        any_hint = False
        for entry in entries:
            _turn, record, _raw = entry
            hints = self._record_hints(record) if record is not None else []
            if hints:
                any_hint = True
            annotated.append((entry, hints))
        if not any_hint:
            return []
        selected: list[tuple[int, Any, str | None]] = []
        for entry, hints in annotated:
            if hints and not self._hints_in_workspace(hints):
                continue
            selected.append(entry)
        return selected

    # --------------------------------------------------------------- process
    def _process_unit(
        self,
        stats: IndexStats,
        record: Any,
        raw_text: str | None,
        *,
        turn: int,
        fallback_session: str,
        document_session: str | None,
        document_cwd: str | None,
    ) -> None:
        stats.units_scanned += 1
        if record is None:
            session_key = sanitize_session_key(fallback_session)
            location = f"claude_session_{session_key}:turn_{turn}"
            if raw_text:
                self._index_text(raw_text, session_key, location, stats)
            return
        session_raw = _first_session_id(record) or document_session or fallback_session
        session_key = sanitize_session_key(session_raw)
        location = f"claude_session_{session_key}:turn_{turn}"
        text = _extract_record_text(record)
        if text:
            self._index_text(text, session_key, location, stats)
        seen: set[tuple[str, str, str]] = set()
        for file_path, tool_name, event_kind in self._access_events_for_record(
            record, fallback_cwd=document_cwd
        ):
            safe_path = sanitize_file_access_path(
                file_path, detector=self.detector
            )
            key = (safe_path, tool_name, event_kind)
            if key in seen:
                continue
            seen.add(key)
            self.store.record_file_access(
                safe_path,
                tool_name,
                event_kind,
                session_id=session_key,
                source_location=location,
                ttl_days=self.ttl_days,
            )
            stats.access_events_indexed += 1

    def _index_text(
        self, text: str, session_key: str, location: str, stats: IndexStats
    ) -> None:
        recorded: set[str] = set()
        for candidate in self.detector.detect(text):
            raw = candidate.raw
            sha = secret_sha256(raw)
            if sha in recorded:
                continue
            recorded.add(sha)
            self.store.record(
                raw,
                _plain(candidate.secret_type),
                SourceType.CLAUDE_CODE.value,
                location,
                session_id=session_key,
                ttl_days=self.ttl_days,
            )
            stats.secrets_indexed += 1

    def _resolve_tool_path(
        self, raw_path: str, cwd: str | None
    ) -> Path:
        raw = Path(raw_path).expanduser()
        if raw.is_absolute():
            return Path(os.path.normpath(str(raw)))
        base = self.workspace_root
        if cwd:
            cwd_path = Path(cwd).expanduser()
            if cwd_path.is_absolute():
                base = Path(os.path.normpath(str(cwd_path)))
            else:
                base = Path(os.path.normpath(str(self.workspace_root / cwd_path)))
        return Path(os.path.normpath(str(base / raw)))

    def _access_events_for_record(
        self, record: Any, *, fallback_cwd: str | None
    ) -> list[tuple[str, str, str]]:
        record_cwd = _record_cwd(record) or fallback_cwd
        events: list[tuple[str, str, str]] = []
        for call in _iter_tool_calls(record):
            tool_name = call["name"]
            if tool_name == "Read":
                event_kind = "read"
            elif tool_name in _WRITE_TOOLS:
                event_kind = "write"
            else:
                continue
            tool_input = call["input"]
            if tool_name == "NotebookEdit":
                raw_path = tool_input.get("notebook_path")
            else:
                raw_path = tool_input.get("file_path")
            if not isinstance(raw_path, str) or not raw_path.strip():
                continue
            candidate = self._resolve_tool_path(raw_path.strip(), record_cwd)
            if not is_sensitive_path(candidate):
                continue
            relative = self._relative_to_workspace(candidate)
            stored = relative if relative is not None else candidate.as_posix()
            events.append((stored, tool_name, event_kind))
        return events


def index_claude_sessions(
    store: ProvenanceMemory,
    claude_dir: Path | str | None = None,
    detector: Detector | None = None,
    ttl_days: float | None = None,
    scope: str = "repo",
    workspace_root: Path | str | None = None,
    max_file_bytes: int = _MAX_FILE_BYTES,
    max_files: int = _MAX_FILES,
) -> IndexStats:
    return ClaudeCodeIndexer(
        store,
        claude_dir=claude_dir,
        detector=detector,
        ttl_days=ttl_days,
        scope=scope,
        workspace_root=workspace_root,
        max_file_bytes=max_file_bytes,
        max_files=max_files,
    ).index()
