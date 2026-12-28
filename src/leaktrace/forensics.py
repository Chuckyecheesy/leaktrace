"""Shared finding assembly, lineage, semantic conversion, and remediation."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
from collections.abc import Collection, Sequence
from pathlib import Path
from typing import Any

from .detector import Detector
from .errors import SemanticUnavailableError
from .memory_store import ProvenanceMemory, entry_to_origin, secret_sha256
from .models import (
    FileAccessRecord,
    ForensicFinding,
    MatchKind,
    OriginTrace,
    SemanticFinding,
    SemanticStatus,
)
from .semantic import (
    SEMANTIC_PROBE_TEXT,
    has_semantic_content,
    split_semantic_blocks,
)

__all__ = [
    "MAX_JSON_STRING_CHARS",
    "MAX_VALUE_DEPTH",
    "SEMANTIC_MASKED_VALUE",
    "attach_file_access",
    "build_findings",
    "env_origin_file_path",
    "finding_sort_key",
    "monitor_finding_hash",
    "normalize_workspace_path",
    "offset_to_position",
    "probe_semantic",
    "remediation_for",
    "sanitize_file_access_path",
    "select_partial_matches",
    "semantic_findings_for_text",
    "semantic_to_finding",
    "sort_findings",
]

SEMANTIC_MASKED_VALUE = "n/a (semantic)"
SEMANTIC_DEFAULT_EXPLANATION = "Semantic risk detected by local Ollama classifier."
MAX_VALUE_DEPTH = 32
MAX_JSON_STRING_CHARS = 2_000_000
_FIRST_NON_SEMANTIC = (
    "# Treat this as compromised: rotate or revoke the affected credential now."
)
_FIRST_SEMANTIC = (
    "# Remove the disclosed content and rotate any credentials it exposes."
)
_MODES = {"staged", "unpushed", "ci", "log", "guard"}


def _plain(value: Any) -> str:
    return str(getattr(value, "value", value))


def remediation_for(
    finding: ForensicFinding,
    mode: str,
    *,
    range_spec: str | None = None,
    log_arg: str | None = None,
) -> list[str]:
    """Return copy-safe remediation commands for one finding and scan mode."""
    if mode not in _MODES:
        raise ValueError(f"Unknown remediation mode: {mode}")
    if _plain(finding.match_kind) == MatchKind.SEMANTIC.value:
        first = _FIRST_SEMANTIC
    else:
        first = _FIRST_NON_SEMANTIC
    if mode == "guard":
        return [first]
    dest = shlex.quote(finding.destination_file)
    if mode == "staged":
        return [
            first,
            f"git restore --staged -- {dest}",
            f"# Remove the secret from {dest}, then:",
            f"git add -- {dest}",
            "leaktrace scan --staged",
        ]
    if mode == "unpushed":
        return [
            first,
            f"# Remove the secret from {dest} and rewrite the affected unpushed "
            "commits before pushing.",
            "leaktrace scan --unpushed",
        ]
    if mode == "ci":
        quoted_range = shlex.quote("" if range_spec is None else str(range_spec))
        return [
            first,
            f"# Remove the secret from {dest} and rewrite the affected branch "
            "commits before pushing.",
            f"leaktrace scan --ci --range {quoted_range}",
        ]
    quoted_log = shlex.quote("" if log_arg is None else str(log_arg))
    return [
        first,
        f"# Remove the secret from {dest} and rotate it.",
        f"leaktrace scan --log {quoted_log}",
    ]


def monitor_finding_hash(finding: ForensicFinding) -> str:
    """Return the safe domain-separated hash used for monitor counts."""
    payload = json.dumps(
        [
            _plain(finding.secret_type),
            finding.masked_value,
            finding.detector,
            _plain(finding.match_kind),
        ],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(
        ("lt-monitor-v1:" + payload).encode("utf-8")
    ).hexdigest()


def finding_sort_key(finding: ForensicFinding) -> tuple[Any, ...]:
    return (
        finding.destination_file,
        finding.destination_line,
        finding.destination_column,
        finding.commit or "",
        _plain(finding.secret_type),
        _plain(finding.match_kind),
    )


def sort_findings(findings: Sequence[ForensicFinding]) -> list[ForensicFinding]:
    """Stable report ordering from SPEC.md Section 10.2."""
    return sorted(findings, key=finding_sort_key)


def select_partial_matches(
    partials: Sequence[Any],
    *,
    exclude_spans: Sequence[tuple[int, int]] = (),
) -> list[Any]:
    """Select non-overlapping partial matches using the Section 10.2 rule."""
    blocked = list(exclude_spans)
    ranked = sorted(
        partials,
        key=lambda item: (-item.ngram_hits, -(item.end - item.start), item.start),
    )
    accepted: list[Any] = []
    for partial in ranked:
        if any(
            partial.start < end and partial.end > start for start, end in blocked
        ):
            continue
        blocked.append((partial.start, partial.end))
        accepted.append(partial)
    accepted.sort(key=lambda item: (item.start, item.end, item.secret_sha256))
    return accepted


def offset_to_position(text: str, offset: int, first_line: int = 1) -> tuple[int, int]:
    """Map a 0-based offset in ``text`` to a 1-based ``(line, column)``."""
    if offset < 0:
        offset = 0
    if offset > len(text):
        offset = len(text)
    line_index = text.count("\n", 0, offset)
    line_start = text.rfind("\n", 0, offset) + 1
    return max(1, first_line + line_index), max(1, offset - line_start + 1)


def normalize_workspace_path(
    path: str, workspace_root: Path | str | None = None
) -> str:
    """Return a workspace-relative POSIX path when inside, else absolute POSIX."""
    raw = Path(path)
    if workspace_root is not None:
        try:
            root = Path(os.path.normpath(str(Path(workspace_root))))
            candidate = raw if raw.is_absolute() else root / raw
            candidate = Path(os.path.normpath(str(candidate)))
            if candidate == root or candidate.is_relative_to(root):
                return candidate.relative_to(root).as_posix()
            return candidate.as_posix()
        except (OSError, ValueError):
            pass
    if raw.is_absolute():
        return raw.as_posix()
    return Path(os.path.normpath(str(raw))).as_posix()


def sanitize_file_access_path(file_path: str, *, detector: Detector) -> str:
    """Mask detected secrets in an access-event path before storage.

    Local path metadata is exempt from entropy findings, matching the live
    guard's path-token hardening. Known signatures, generic assignments,
    decoders, and URL inspection still mask spans.
    """
    if not file_path:
        return file_path
    spans: list[tuple[int, int, str]] = []
    for candidate in detector.detect(file_path, include_entropy=False):
        spans.append((candidate.start, candidate.end, candidate.masked_preview))
    for match in re.finditer(r"[^/\\]+", file_path):
        segment = match.group(0)
        for candidate in detector.detect(segment, include_entropy=False):
            start = match.start() + candidate.start
            end = match.start() + candidate.end
            spans.append((start, end, candidate.masked_preview))
    if not spans:
        return file_path
    spans.sort(key=lambda item: (item[0], item[1]))
    parts: list[str] = []
    last = 0
    changed = False
    for start, end, mask in spans:
        if start < last or start < 0 or end > len(file_path) or end <= start:
            continue
        parts.append(file_path[last:start])
        parts.append(mask)
        last = end
        changed = True
    if not changed:
        return file_path
    parts.append(file_path[last:])
    return "".join(parts)


def env_origin_file_path(source_location: str) -> str:
    """Extract the file path from ``<path>:<line>`` ENV_FILE locations."""
    text = source_location.strip()
    head, sep, tail = text.rpartition(":")
    if sep and tail.isdigit():
        return head
    return text


def attach_file_access(
    origins: Sequence[OriginTrace],
    memory: ProvenanceMemory | None,
    *,
    workspace_root: Path | str | None = None,
) -> list[OriginTrace]:
    """Deduplicate origins, sort oldest first, and attach file-access evidence."""
    ordered = sorted(origins, key=lambda origin: origin.first_seen)
    unique: list[OriginTrace] = []
    seen: set[tuple[str, str, str | None]] = set()
    for origin in ordered:
        key = (_plain(origin.source_type), origin.source_location, origin.session_id)
        if key in seen:
            continue
        seen.add(key)
        unique.append(origin)
    if memory is None:
        return [origin.model_copy(deep=True) for origin in unique]
    env_paths: list[str] = []
    for origin in unique:
        if _plain(origin.source_type) == "ENV_FILE":
            path = normalize_workspace_path(
                env_origin_file_path(origin.source_location), workspace_root
            )
            if path not in env_paths:
                env_paths.append(path)
    attached: list[OriginTrace] = []
    for origin in unique:
        source_type = _plain(origin.source_type)
        records: dict[int, FileAccessRecord] = {}

        def _add(found: Sequence[FileAccessRecord]) -> None:
            for record in found:
                records.setdefault(record.id, record)

        if source_type == "ENV_FILE":
            path = normalize_workspace_path(
                env_origin_file_path(origin.source_location), workspace_root
            )
            _add(memory.list_file_access_events(file_paths=[path]))
        elif source_type == "CLAUDE_CODE":
            if env_paths:
                _add(
                    memory.list_file_access_events(
                        file_paths=env_paths, session_id=origin.session_id or ""
                    )
                )
            _add(memory.list_file_access_events(source_location=origin.source_location))
        elif source_type == "TOOL_CALL":
            _add(memory.list_file_access_events(source_location=origin.source_location))
        evidence = [records[row_id].to_evidence() for row_id in sorted(records)]
        attached.append(origin.model_copy(update={"file_access": evidence}))
    return attached


def _candidate_context(candidate: Any) -> str | None:
    context = getattr(candidate, "context", None)
    encoding = getattr(candidate, "encoding", None)
    detector_name = getattr(candidate, "detector", "")
    if context in {"markdown_image", "html_image"}:
        return context
    if encoding and "url" in encoding:
        return encoding
    if detector_name == "url":
        return encoding or context or "url"
    return None


def build_findings(
    text: str,
    *,
    detector: Detector,
    memory: ProvenanceMemory | None,
    destination_file: str,
    first_line: int = 1,
    fixed_destination: bool = False,
    destination_line: int | None = None,
    destination_column: int = 1,
    context: str | None = None,
    commit: str | None = None,
    mode: str = "staged",
    range_spec: str | None = None,
    log_arg: str | None = None,
    workspace_root: Path | str | None = None,
    include_entropy: bool = True,
) -> list[ForensicFinding]:
    """Assemble exact, unmatched, and partial findings for one scan unit.

    Set ``include_entropy`` to false to skip entropy findings while still
    scanning signatures, generic assignments, decoders, URLs, and provenance.
    """
    if not text:
        return []

    def _dest(offset: int) -> tuple[int, int]:
        if fixed_destination:
            line = destination_line if destination_line is not None else first_line
            return max(1, int(line)), max(1, int(destination_column))
        return offset_to_position(text, offset, first_line)

    candidates = detector.detect(text, include_entropy=include_entropy)
    items: list[tuple[int, int, str, ForensicFinding]] = []
    for candidate in candidates:
        sha = secret_sha256(candidate.raw)
        entries = memory.lookup_exact_sha(sha) if memory is not None else []
        origins = (
            attach_file_access(
                [entry_to_origin(entry) for entry in entries],
                memory,
                workspace_root=workspace_root,
            )
            if entries
            else []
        )
        line, column = _dest(candidate.start)
        finding = ForensicFinding(
            secret_type=_plain(candidate.secret_type),
            masked_value=candidate.masked_preview,
            detector=str(candidate.detector),
            confidence=float(candidate.confidence),
            destination_file=destination_file,
            destination_line=line,
            destination_column=column,
            match_kind=MatchKind.EXACT if entries else MatchKind.UNMATCHED,
            origins=origins,
            remediation=[],
            explanation=None,
            commit=commit,
            context=context if context is not None else _candidate_context(candidate),
        )
        finding.remediation = remediation_for(
            finding, mode, range_spec=range_spec, log_arg=log_arg
        )
        items.append(
            (candidate.start, candidate.end, _plain(candidate.secret_type), finding)
        )

    if memory is not None:
        exclude = [(candidate.start, candidate.end) for candidate in candidates]
        partials = memory.match_partial(text, exclude_spans=exclude)
        for partial in select_partial_matches(partials, exclude_spans=exclude):
            origins = attach_file_access(
                [entry_to_origin(entry) for entry in partial.entries],
                memory,
                workspace_root=workspace_root,
            )
            line, column = _dest(partial.start)
            finding = ForensicFinding(
                secret_type=_plain(partial.secret_type),
                masked_value=partial.masked_preview,
                detector="memory",
                confidence=0.70,
                destination_file=destination_file,
                destination_line=line,
                destination_column=column,
                match_kind=MatchKind.PARTIAL,
                origins=origins,
                remediation=[],
                explanation=None,
                commit=commit,
                context=context,
            )
            finding.remediation = remediation_for(
                finding, mode, range_spec=range_spec, log_arg=log_arg
            )
            items.append((partial.start, partial.end, _plain(partial.secret_type), finding))

    items.sort(key=lambda item: (item[0], item[1], item[2]))
    return [item[3] for item in items]


def semantic_to_finding(
    semantic_finding: SemanticFinding,
    *,
    destination_file: str,
    destination_line: int,
    destination_column: int = 1,
    commit: str | None = None,
    context: str | None = None,
    mode: str = "staged",
    range_spec: str | None = None,
    log_arg: str | None = None,
) -> ForensicFinding:
    """Convert one semantic result into a safe forensic finding."""
    finding = ForensicFinding(
        secret_type=_plain(semantic_finding.secret_type),
        masked_value=SEMANTIC_MASKED_VALUE,
        detector="ollama",
        confidence=float(semantic_finding.confidence),
        destination_file=destination_file,
        destination_line=max(1, int(destination_line)),
        destination_column=max(1, int(destination_column)),
        match_kind=MatchKind.SEMANTIC,
        origins=[],
        remediation=[],
        explanation=semantic_finding.explanation or SEMANTIC_DEFAULT_EXPLANATION,
        commit=commit,
        context=context,
    )
    finding.remediation = remediation_for(
        finding, mode, range_spec=range_spec, log_arg=log_arg
    )
    return finding


def _raise_if_strict_fallback(status: SemanticStatus, strict: bool) -> None:
    if strict and status.requested and not status.used:
        raise SemanticUnavailableError(
            status.error or "Ollama semantic layer is unavailable"
        )


def probe_semantic(
    semantic: Any | None, *, strict: bool = False
) -> SemanticStatus:
    """Probe Ollama availability with a constant non-secret text."""
    if semantic is None:
        return SemanticStatus(requested=False)
    if hasattr(semantic, "use_ollama") and not bool(getattr(semantic, "use_ollama")):
        return SemanticStatus(requested=False)
    result = semantic.analyze(SEMANTIC_PROBE_TEXT)
    _raise_if_strict_fallback(result.status, strict)
    return result.status


def semantic_findings_for_text(
    text: str,
    semantic: Any | None,
    *,
    destination_file: str,
    first_line: int = 1,
    fixed_destination: bool = False,
    destination_line: int | None = None,
    destination_column: int = 1,
    commit: str | None = None,
    context: str | None = None,
    mode: str = "staged",
    range_spec: str | None = None,
    log_arg: str | None = None,
    categories: Collection[str] | None = None,
    strict: bool = False,
) -> tuple[list[ForensicFinding], SemanticStatus]:
    """Split text into blocks, analyze them, and convert semantic findings."""
    if semantic is None:
        return [], SemanticStatus(requested=False)
    if hasattr(semantic, "use_ollama") and not bool(getattr(semantic, "use_ollama")):
        return [], SemanticStatus(requested=False)
    blocks = [
        block
        for block in split_semantic_blocks(text)
        if has_semantic_content(block.text)
    ]
    if not blocks:
        return [], probe_semantic(semantic, strict=strict)
    findings: list[ForensicFinding] = []
    last_status = SemanticStatus(requested=False)
    for block in blocks:
        result = semantic.analyze(block.text)
        last_status = result.status
        _raise_if_strict_fallback(last_status, strict)
        if not result.status.requested:
            continue
        for semantic_finding in result.findings:
            if (
                categories is not None
                and _plain(semantic_finding.secret_type) not in categories
            ):
                continue
            if fixed_destination:
                dest_line = destination_line if destination_line is not None else first_line
                dest_col = destination_column
            else:
                dest_line = first_line + block.start_line
                dest_col = 1
            findings.append(
                semantic_to_finding(
                    semantic_finding,
                    destination_file=destination_file,
                    destination_line=dest_line,
                    destination_column=dest_col,
                    commit=commit,
                    context=context,
                    mode=mode,
                    range_spec=range_spec,
                    log_arg=log_arg,
                )
            )
    return findings, last_status
