"""Live guard for AI agent tool calls.

Tool-call arguments are outbound: :meth:`ToolGuard.check_tool_call` raises
``LeakBlockedError`` on any deterministic or provenance finding before the tool
runs. Tool results are inbound: :meth:`ToolGuard.observe_tool_result` never
blocks, indexes detected secrets as ``TOOL_CALL`` provenance, and records
sensitive file-access metadata. Raw values stay in process memory; errors and
provenance memory contain only hashes, masks, labels, and metadata.
"""

from __future__ import annotations

import json
import os
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import (
    AppConfig,
    find_repo_root,
    load_config,
    resolve_db_path,
    resolve_workspace_root,
)
from .detector import Detector
from .errors import LeakBlockedError, LeakTraceError
from .forensics import (
    MAX_JSON_STRING_CHARS,
    MAX_VALUE_DEPTH,
    build_findings,
    normalize_workspace_path,
    select_partial_matches,
)
from .guard import extract_value_fields
from .indexers.claude_indexer import is_sensitive_path, sanitize_session_key
from .indexers.env_indexer import EnvIndexer
from .memory_store import ProvenanceMemory, secret_sha256
from .models import ForensicFinding, SourceType

__all__ = [
    "ClaudeHookEvent",
    "MAX_HOOK_INPUT_CHARS",
    "ToolGuard",
    "handle_claude_hook",
    "parse_claude_hook_input",
]

MAX_HOOK_INPUT_CHARS = 10_000_000
_MAX_SESSION_ID = 128
_MAX_LABEL_CHARS = 64
_MAX_TOOL_NAME_CHARS = 256
_SOURCE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_LABEL_BAD_RE = re.compile(r"[^A-Za-z0-9_.-]")
_BLOCKED_REASON = "Agent tool call blocked"
_PATH_KEYS = (
    "file_path",
    "notebook_path",
    "path",
    "paths",
    "file",
    "filename",
    "target_file",
)
_READ_TOOL_NAMES = frozenset(
    {
        "read",
        "read_file",
        "readfile",
        "read_text_file",
        "view",
        "view_file",
        "notebookread",
        "notebook_read",
        "get_file_contents",
        "get_file_content",
    }
)
_WRITE_TOOL_NAMES = frozenset(
    {
        "write",
        "write_file",
        "writefile",
        "edit",
        "edit_file",
        "multiedit",
        "multi_edit",
        "notebookedit",
        "notebook_edit",
        "delete_file",
        "move_file",
    }
)
_WRITE_PREFIXES = ("write_", "edit_", "create_file", "update_file", "delete_file", "move_file")
_LOCAL_FILE_TOOL_NAMES = _READ_TOOL_NAMES | _WRITE_TOOL_NAMES | {"create_file", "update_file"}
_PATH_FIELD_RE = re.compile(
    r'\["(?:' + "|".join(re.escape(key) for key in _PATH_KEYS) + r')"\]'
)
_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_PATH_SEPARATOR_RE = re.compile(r"[/\\]+")
_HOOK_EVENTS = {"pre-tool-use": "PreToolUse", "post-tool-use": "PostToolUse"}


def _plain(value: Any) -> str:
    return str(getattr(value, "value", value))


def _safe_label(value: str, fallback: str) -> str:
    cleaned = _LABEL_BAD_RE.sub("_", value.strip())
    cleaned = cleaned[:_MAX_LABEL_CHARS]
    return cleaned or fallback


def _validate_session_id(value: str | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("session_id must be a string or None")
    cleaned = value.strip()
    if not cleaned:
        return None
    if len(cleaned) > _MAX_SESSION_ID:
        raise ValueError(f"session_id must be at most {_MAX_SESSION_ID} characters")
    return cleaned


def _tool_action(tool_name: str) -> str | None:
    key = tool_name.strip().split("__")[-1].lower()
    if key in _READ_TOOL_NAMES or key.startswith("read_"):
        return "read"
    if key in _WRITE_TOOL_NAMES or key.startswith(_WRITE_PREFIXES):
        return "write"
    return None


def _is_local_file_tool(tool_name: str) -> bool:
    key = tool_name.strip().split("__")[-1].lower()
    return key in _LOCAL_FILE_TOOL_NAMES


def _is_local_path_metadata(text: str) -> bool:
    value = text.strip()
    if not value or any(char.isspace() for char in value):
        return False
    if value.startswith(("//", "\\\\")):
        return False
    if _WINDOWS_DRIVE_RE.match(value):
        return True
    if "://" in value or _URI_SCHEME_RE.match(value):
        return False
    return "/" in value or "\\" in value or value.startswith(("~", "."))


def _is_entropy_exempt_path_field(
    path: str, text: str, *, local_file_tool: bool
) -> bool:
    return (
        local_file_tool
        and bool(_PATH_FIELD_RE.search(path))
        and _is_local_path_metadata(text)
    )


def _path_segments(text: str) -> list[str]:
    return [segment for segment in _PATH_SEPARATOR_RE.split(text) if segment]


def _finding_key(finding: ForensicFinding) -> tuple[Any, ...]:
    return (
        finding.secret_type,
        finding.masked_value,
        _plain(finding.match_kind),
        finding.detector,
        tuple(
            (_plain(origin.source_type), origin.source_location, origin.session_id)
            for origin in finding.origins
        ),
    )


def _mask_text(
    text: str, *, detector: Detector, memory: ProvenanceMemory
) -> tuple[str, bool]:
    if not text:
        return text, False
    candidates = detector.detect(text)
    spans: list[tuple[int, int, str]] = [
        (candidate.start, candidate.end, candidate.masked_preview)
        for candidate in candidates
    ]
    accepted = [(candidate.start, candidate.end) for candidate in candidates]
    partials = select_partial_matches(
        memory.match_partial(text, exclude_spans=accepted),
        exclude_spans=accepted,
    )
    spans.extend(
        (partial.start, partial.end, partial.masked_preview)
        for partial in partials
    )
    if not spans:
        return text, False
    spans.sort(key=lambda item: (item[0], item[1]))
    parts: list[str] = []
    last = 0
    changed = False
    for start, end, mask in spans:
        if start < last or start < 0 or end > len(text) or end <= start:
            continue
        parts.append(text[last:start])
        parts.append(mask)
        last = end
        changed = True
    if not changed:
        return text, False
    parts.append(text[last:])
    return "".join(parts), True


def _mask_string(
    value: str, *, detector: Detector, memory: ProvenanceMemory, depth: int
) -> tuple[str, bool]:
    direct, direct_changed = _mask_text(value, detector=detector, memory=memory)
    stripped = value.lstrip()
    if not stripped or stripped[0] not in "{[":
        return direct, direct_changed
    if len(value) > MAX_JSON_STRING_CHARS:
        raise LeakTraceError("Cannot mask tool result")
    try:
        decoded = json.loads(value)
    except RecursionError as exc:
        raise LeakTraceError("Cannot mask tool result") from exc
    except (json.JSONDecodeError, ValueError):
        return direct, direct_changed
    if not isinstance(decoded, (dict, list)):
        return direct, direct_changed
    nested, nested_changed = _mask_result_value(
        decoded, detector=detector, memory=memory, depth=depth + 1
    )
    if not nested_changed:
        return direct, direct_changed
    try:
        return (
            json.dumps(nested, ensure_ascii=False, separators=(",", ":")),
            True,
        )
    except (TypeError, ValueError, RecursionError) as exc:
        raise LeakTraceError("Cannot mask tool result") from exc


def _mask_result_value(
    value: Any, *, detector: Detector, memory: ProvenanceMemory, depth: int
) -> tuple[Any, bool]:
    if depth > MAX_VALUE_DEPTH:
        raise LeakTraceError("Cannot mask tool result")
    if isinstance(value, str):
        return _mask_string(value, detector=detector, memory=memory, depth=depth)
    if isinstance(value, dict):
        changed = False
        items: list[tuple[Any, Any]] = []
        for key, item in value.items():
            if isinstance(key, str):
                masked_key, key_changed = _mask_string(
                    key, detector=detector, memory=memory, depth=depth
                )
            else:
                masked_key, key_changed = key, False
            masked_item, item_changed = _mask_result_value(
                item, detector=detector, memory=memory, depth=depth + 1
            )
            changed = changed or key_changed or item_changed
            items.append((masked_key, masked_item))
        if not changed:
            return value, False
        return dict(items), True
    if isinstance(value, (list, tuple)):
        changed = False
        items = []
        for item in value:
            masked_item, item_changed = _mask_result_value(
                item, detector=detector, memory=memory, depth=depth + 1
            )
            changed = changed or item_changed
            items.append(masked_item)
        if not changed:
            return value, False
        return (tuple(items) if isinstance(value, tuple) else items), True
    return value, False


def _iter_path_values(arguments: Any) -> list[str]:
    if not isinstance(arguments, dict):
        return []
    values: list[str] = []
    for key in _PATH_KEYS:
        raw = arguments.get(key)
        if isinstance(raw, str):
            values.append(raw)
        elif isinstance(raw, (list, tuple)):
            values.extend(item for item in raw if isinstance(item, str))
    return values


def _normalize_tool_path(
    raw_path: str, cwd: Any, workspace_root: Path
) -> tuple[str, bool]:
    text = raw_path.strip()
    if not text:
        return "", False
    try:
        path = Path(text).expanduser()
        if not path.is_absolute():
            base = workspace_root
            if cwd is not None:
                cwd_text = str(cwd).strip()
                if cwd_text:
                    cwd_path = Path(cwd_text).expanduser()
                    base = (
                        cwd_path
                        if cwd_path.is_absolute()
                        else workspace_root / cwd_path
                    )
            path = base / path
        normalized = Path(os.path.normpath(str(path)))
        stored = normalize_workspace_path(str(normalized), workspace_root)
    except (OSError, RuntimeError, ValueError):
        return "", False
    return stored, is_sensitive_path(normalized)


@dataclass
class _ResolvedToolGuard:
    config: AppConfig
    workspace_root: Path
    memory: ProvenanceMemory
    detector: Detector
    owns_memory: bool


class ToolGuard:
    """Stateful live guard for AI agent tool-call arguments and results."""

    def __init__(
        self,
        source: str = "agent",
        *,
        session_id: str | None = None,
        root: str | Path | None = None,
        config: AppConfig | None = None,
        memory: ProvenanceMemory | None = None,
        detector: Detector | None = None,
    ) -> None:
        if not isinstance(source, str) or not _SOURCE_RE.fullmatch(source):
            raise ValueError("source must match [A-Za-z0-9_.-]{1,64}")
        self.source = source
        self.session_id = _validate_session_id(session_id)
        self.root = Path(root).expanduser() if root is not None else None
        self._config = config
        self._memory = memory
        self._detector = detector
        self._lock = threading.RLock()
        self._resolved: _ResolvedToolGuard | None = None

    # -------------------------------------------------------------- resolution
    def prepare(self) -> None:
        """Resolve configuration, memory, detector, and env indexing eagerly."""
        self._ensure_resolved()

    def _ensure_resolved(self) -> _ResolvedToolGuard:
        if self._resolved is not None:
            return self._resolved
        with self._lock:
            if self._resolved is None:
                self._resolved = self._resolve()
            return self._resolved

    def _resolve(self) -> _ResolvedToolGuard:
        start = self.root if self.root is not None else Path.cwd()
        if self._config is not None:
            config = self._config
            cwd_path = Path(start).expanduser()
            if cwd_path.is_file():
                cwd_path = cwd_path.parent
            loaded_cwd = cwd_path.resolve()
            config_dir: Path | None = None
        else:
            loaded = load_config(start)
            config = loaded.config
            loaded_cwd = loaded.cwd
            config_dir = loaded.config_dir
        repo_root = find_repo_root(loaded_cwd)
        workspace_root = resolve_workspace_root(
            loaded_cwd, config_dir=config_dir, repo_root=repo_root
        )
        detector = self._detector or Detector(config.detection)
        owns_memory = self._memory is None
        if self._memory is not None:
            memory = self._memory
        else:
            db_path = resolve_db_path(
                config, cwd=loaded_cwd, config_dir=config_dir, repo_root=repo_root
            )
            memory = ProvenanceMemory(
                db_path,
                ttl_days=config.memory.ttl_days,
                ngram_size=config.memory.ngram_size,
                min_partial_ngram_hits=config.memory.min_partial_ngram_hits,
            )
        if config.indexers.env_enabled:
            EnvIndexer(workspace_root, memory, detector=detector).index()
        return _ResolvedToolGuard(
            config=config,
            workspace_root=workspace_root,
            memory=memory,
            detector=detector,
            owns_memory=owns_memory,
        )

    def close(self) -> None:
        """Close memory when this guard created it."""
        with self._lock:
            resolved = self._resolved
            self._resolved = None
            if resolved is not None and resolved.owns_memory:
                resolved.memory.close()

    def __enter__(self) -> "ToolGuard":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _effective_session(self, session_id: str | None) -> str | None:
        if session_id is not None:
            return _validate_session_id(session_id)
        return self.session_id

    # ------------------------------------------------------------------ checks
    def check_tool_call(
        self,
        tool_name: str,
        arguments: Any,
        *,
        session_id: str | None = None,
    ) -> None:
        """Block any deterministic or provenance finding in tool arguments."""
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise ValueError("tool_name must be a non-empty string")
        self._effective_session(session_id)
        resolved = self._ensure_resolved()
        safe_tool = _safe_label(tool_name, "tool")
        destination = f"tool:{self.source}:{safe_tool}"
        fields = extract_value_fields(arguments, "arguments") if arguments is not None else []
        local_file_tool = _is_local_file_tool(tool_name)
        findings: list[ForensicFinding] = []
        for path, text in fields:
            entropy_exempt = _is_entropy_exempt_path_field(
                path, text, local_file_tool=local_file_tool
            )

            def _assemble(
                source_text: str, include_entropy: bool
            ) -> list[ForensicFinding]:
                return build_findings(
                    source_text,
                    detector=resolved.detector,
                    memory=resolved.memory,
                    destination_file=destination,
                    fixed_destination=True,
                    destination_line=1,
                    destination_column=1,
                    context=f"tool:{path}",
                    mode="guard",
                    workspace_root=resolved.workspace_root,
                    include_entropy=include_entropy,
                )

            field_findings = _assemble(text, not entropy_exempt)
            if entropy_exempt:
                seen = {_finding_key(finding) for finding in field_findings}
                for segment in _path_segments(text):
                    for finding in _assemble(segment, include_entropy=False):
                        key = _finding_key(finding)
                        if key in seen:
                            continue
                        seen.add(key)
                        field_findings.append(finding)
            findings.extend(field_findings)
        if findings:
            raise LeakBlockedError(findings, reason=_BLOCKED_REASON)

    def observe_tool_result(
        self,
        tool_name: str,
        arguments: Any,
        result: Any,
        *,
        session_id: str | None = None,
        call_id: str | None = None,
        cwd: str | Path | None = None,
    ) -> None:
        """Index secrets in a tool result and record sensitive file access."""
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise ValueError("tool_name must be a non-empty string")
        if call_id is not None and not isinstance(call_id, str):
            raise ValueError("call_id must be a string or None")
        effective_session = self._effective_session(session_id)
        resolved = self._ensure_resolved()
        safe_tool = _safe_label(tool_name, "tool")
        location = f"tool:{self.source}:{safe_tool}"
        if call_id is not None:
            safe_call = _safe_label(call_id, "")
            if safe_call:
                location = f"{location}:{safe_call}"
        action = _tool_action(tool_name)
        if action is not None:
            seen_paths: set[str] = set()
            for raw_path in _iter_path_values(arguments):
                stored, sensitive = _normalize_tool_path(
                    raw_path, cwd, resolved.workspace_root
                )
                if not sensitive or not stored or stored in seen_paths:
                    continue
                seen_paths.add(stored)
                resolved.memory.record_file_access(
                    stored,
                    safe_tool,
                    action,
                    session_id=effective_session,
                    source_location=location,
                    ttl_days=resolved.config.memory.ttl_days,
                )
        fields = extract_value_fields(result, "result") if result is not None else []
        recorded: set[str] = set()
        for _path, text in fields:
            for candidate in resolved.detector.detect(text):
                raw = candidate.raw
                sha = secret_sha256(raw)
                if sha in recorded:
                    continue
                recorded.add(sha)
                resolved.memory.record(
                    raw,
                    _plain(candidate.secret_type),
                    SourceType.TOOL_CALL.value,
                    location,
                    session_id=effective_session,
                    ttl_days=resolved.config.memory.ttl_days,
                )

    def mask_tool_result(self, result: Any) -> tuple[Any, bool]:
        """Return ``(masked_result, changed)`` with detected secrets masked."""
        resolved = self._ensure_resolved()
        return _mask_result_value(
            result, detector=resolved.detector, memory=resolved.memory, depth=0
        )


# ------------------------------------------------------------- Claude hooks


@dataclass(frozen=True)
class ClaudeHookEvent:
    """Validated, sanitized fields from one Claude Code hook payload."""

    event: str
    tool_name: str
    tool_input: dict[str, Any]
    session_id: str | None = None
    tool_use_id: str | None = None
    cwd: str | None = None
    tool_response: Any = None


def _optional_string_field(payload: dict[str, Any], key: str) -> str | None:
    if key not in payload:
        return None
    value = payload[key]
    if not isinstance(value, str):
        raise LeakTraceError(f"Hook input {key} must be a string")
    return value


def _hook_cwd(value: str | None) -> str | None:
    if value is None or not value.strip():
        return None
    try:
        path = Path(value.strip()).expanduser()
        if not path.is_absolute():
            path = Path.cwd() / path
        if path.is_dir():
            return os.path.normpath(str(path))
    except (OSError, RuntimeError, ValueError):
        return None
    return None


def parse_claude_hook_input(raw: str, event: str) -> ClaudeHookEvent:
    """Parse and validate a Claude Code hook JSON payload safely."""
    if event not in _HOOK_EVENTS:
        raise ValueError("event must be 'pre-tool-use' or 'post-tool-use'")
    if not isinstance(raw, str) or len(raw) > MAX_HOOK_INPUT_CHARS:
        raise LeakTraceError(
            f"Hook input is missing or larger than {MAX_HOOK_INPUT_CHARS} characters"
        )
    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, ValueError, RecursionError):
        raise LeakTraceError("Invalid hook input JSON") from None
    if not isinstance(payload, dict):
        raise LeakTraceError("Hook input must be a JSON object")
    if "hook_event_name" in payload:
        actual_name = payload.get("hook_event_name")
        if not isinstance(actual_name, str) or actual_name != _HOOK_EVENTS[event]:
            raise LeakTraceError("Hook event name does not match command")
    tool_name = payload.get("tool_name")
    if not isinstance(tool_name, str) or not tool_name.strip():
        raise LeakTraceError("Hook input is missing tool_name")
    tool_name = tool_name.strip()
    if len(tool_name) > _MAX_TOOL_NAME_CHARS:
        raise LeakTraceError("Hook input tool_name is too long")
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        raise LeakTraceError("Hook input tool_input must be an object")
    raw_session = _optional_string_field(payload, "session_id")
    session_id = None
    if raw_session is not None and raw_session.strip():
        session_id = sanitize_session_key(raw_session)
    raw_tool_use_id = _optional_string_field(payload, "tool_use_id")
    tool_use_id = None
    if raw_tool_use_id is not None and raw_tool_use_id.strip():
        tool_use_id = raw_tool_use_id.strip()
    raw_cwd = _optional_string_field(payload, "cwd")
    return ClaudeHookEvent(
        event=event,
        tool_name=tool_name,
        tool_input=tool_input,
        session_id=session_id,
        tool_use_id=tool_use_id,
        cwd=_hook_cwd(raw_cwd),
        tool_response=payload.get("tool_response"),
    )


def handle_claude_hook(
    raw: str, event: str, *, guard: ToolGuard | None = None
) -> None:
    """Handle one Claude Code pre- or post-tool-use hook payload."""
    parsed = parse_claude_hook_input(raw, event)
    active_guard = guard if guard is not None else ToolGuard(source="claude-code", root=parsed.cwd)
    owned = guard is None
    try:
        if parsed.event == "pre-tool-use":
            active_guard.check_tool_call(
                parsed.tool_name, parsed.tool_input, session_id=parsed.session_id
            )
        else:
            active_guard.observe_tool_result(
                parsed.tool_name,
                parsed.tool_input,
                parsed.tool_response,
                session_id=parsed.session_id,
                call_id=parsed.tool_use_id,
                cwd=parsed.cwd,
            )
    finally:
        if owned:
            active_guard.close()
