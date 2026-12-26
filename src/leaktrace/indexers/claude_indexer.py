"""Safely index local Claude Code session and history logs.

Only JSONL files and session/transcript JSON files are inspected. Symlinks and
credential/config files are never read. Missing directories are treated as empty.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterator

from ..detector import Detector
from ..memory_store import ProvenanceMemory
from ..models import IndexStats, SourceType

_MAX_FILE_BYTES = 10_000_000
_MAX_FILES = 2_000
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


def _sanitize_session_key(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "_", value.strip())
    return cleaned[:64] or "unknown"


def _extract_text(value: Any, *, depth: int = 0) -> Iterator[str]:
    if depth > 12:
        return
    if isinstance(value, str):
        if value:
            yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            if key in _SKIP_KEYS:
                continue
            if isinstance(item, (str, dict, list, tuple)):
                yield from _extract_text(item, depth=depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            if isinstance(item, (str, dict, list, tuple)):
                yield from _extract_text(item, depth=depth + 1)


def _event_session_id(value: Any) -> str | None:
    if not isinstance(value, dict):
        return None
    for key in ("sessionId", "session_id"):
        candidate = value.get(key)
        if isinstance(candidate, str) and candidate.strip():
            return candidate
    return None


class ClaudeCodeIndexer:
    """Fingerprint secrets that appear in local Claude Code transcripts."""

    def __init__(
        self,
        store: ProvenanceMemory,
        *,
        claude_dir: Path | str | None = None,
        detector: Detector | None = None,
        ttl_days: float | None = None,
        max_file_bytes: int = _MAX_FILE_BYTES,
        max_files: int = _MAX_FILES,
    ) -> None:
        self.store = store
        self.claude_dir = (
            Path(claude_dir).expanduser()
            if claude_dir is not None
            else (Path.home() / ".claude").expanduser()
        )
        self.detector = detector or Detector()
        self.ttl_days = ttl_days
        self.max_file_bytes = max_file_bytes
        self.max_files = max_files

    def iter_log_files(self) -> list[Path]:
        root = self.claude_dir
        if not root.is_dir():
            return []
        candidates: list[Path] = []
        patterns = ("*.jsonl", "session*.json", "transcript*.json")
        seen: set[Path] = set()
        for pattern in patterns:
            try:
                matches = sorted(root.rglob(pattern))
            except OSError:
                continue
            for path in matches:
                try:
                    if path in seen or path.is_symlink() or not path.is_file():
                        continue
                    seen.add(path)
                    candidates.append(path)
                except OSError:
                    continue
        return candidates[: self.max_files]

    def index(self) -> IndexStats:
        stats = IndexStats()
        for path in self.iter_log_files():
            try:
                if path.stat().st_size > self.max_file_bytes:
                    stats.errors.append(f"{path.name}: skipped (too large)")
                    continue
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                stats.errors.append(f"{path.name}: {type(exc).__name__}")
                continue
            stats.files_scanned += 1
            try:
                if path.suffix.lower() == ".jsonl":
                    self._index_jsonl(path, content, stats)
                else:
                    self._index_json(path, content, stats)
            except Exception as exc:  # Defensive: one malformed log must not stop scans.
                stats.errors.append(f"{path.name}: {type(exc).__name__}")
        return stats

    # ---------------------------------------------------------------- JSONL
    def _index_jsonl(self, path: Path, content: str, stats: IndexStats) -> None:
        fallback_session = _sanitize_session_key(path.stem)
        for line_no, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            stats.units_scanned += 1
            try:
                payload = json.loads(stripped)
            except json.JSONDecodeError:
                self._index_text(stripped, "unknown", fallback_session, line_no)
                continue
            session_key = _sanitize_session_key(_event_session_id(payload) or fallback_session)
            text = "\n".join(_extract_text(payload))
            if text:
                self._index_text(text, "unknown", session_key, line_no)

    # ----------------------------------------------------------------- JSON
    def _index_json(self, path: Path, content: str, stats: IndexStats) -> None:
        fallback_session = _sanitize_session_key(path.stem)
        try:
            payload = json.loads(content)
        except json.JSONDecodeError:
            stats.units_scanned += 1
            self._index_text(content, "unknown", fallback_session, 1)
            return
        session_key = _sanitize_session_key(_event_session_id(payload) or fallback_session)
        events: list[Any] | None = None
        if isinstance(payload, list):
            events = payload
        elif isinstance(payload, dict):
            for key in _CONTAINER_KEYS:
                value = payload.get(key)
                if isinstance(value, list):
                    events = value
                    break
            if events is None:
                events = [payload]
        if events is None:
            return
        for turn, event in enumerate(events, start=1):
            stats.units_scanned += 1
            turn_session = _sanitize_session_key(_event_session_id(event) or session_key)
            text = "\n".join(_extract_text(event))
            if text:
                self._index_text(text, "unknown", turn_session, turn)

    # ---------------------------------------------------------------- common
    def _index_text(self, text: str, _kind: str, session_key: str, turn: int) -> None:
        candidates = self.detector.detect(text)
        if not candidates:
            return
        location = f"claude_session_{session_key}:turn_{turn}"
        for candidate in candidates:
            self.store.record(
                candidate.raw,
                candidate.secret_type,
                SourceType.CLAUDE_CODE.value,
                location,
                session_id=session_key,
                ttl_days=self.ttl_days,
            )


def index_claude_sessions(
    store: ProvenanceMemory,
    *,
    claude_dir: Path | str | None = None,
    detector: Detector | None = None,
    ttl_days: float | None = None,
) -> IndexStats:
    return ClaudeCodeIndexer(
        store, claude_dir=claude_dir, detector=detector, ttl_days=ttl_days
    ).index()
