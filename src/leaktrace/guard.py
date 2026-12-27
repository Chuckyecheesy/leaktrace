"""Runtime guard: ``TraceGuard`` and ``@trace_guard``.

The guard fingerprints inbound secrets and records their origins, blocks
outbound deterministic or semantic leaks, and implements buffer and window
stream modes. Raw secret values stay in process memory and never appear in
errors, logs, or provenance memory.
"""

from __future__ import annotations

import functools
import inspect
import json
import keyword
import threading
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .config import (
    AppConfig,
    find_repo_root,
    load_config,
    resolve_db_path,
    resolve_ollama_enabled,
    resolve_workspace_root,
    validate_ollama_url,
)
from .detector import Detector
from .errors import ConfigError, LeakBlockedError, SemanticUnavailableError
from .forensics import (
    MAX_JSON_STRING_CHARS,
    MAX_VALUE_DEPTH,
    build_findings,
    probe_semantic,
    semantic_findings_for_text,
)
from .indexers.env_indexer import EnvIndexer
from .memory_store import ProvenanceMemory, secret_sha256
from .models import ForensicFinding, SourceType
from .semantic import SemanticGuard, has_semantic_content
from .stream_buffer import (
    pass_through_async,
    pass_through_sync,
    run_buffered_async,
    run_buffered_sync,
    run_window_async,
    run_window_sync,
)

__all__ = ["LeakBlockedError", "TraceGuard", "trace_guard"]

_ALLOWED_SOURCE_TYPES = {
    SourceType.RUNTIME_INPUT.value,
    SourceType.RAG_DOC.value,
    SourceType.TOOL_CALL.value,
}
_MAX_SESSION_ID = 128
_OUTBOUND_REASON = "Outbound leak blocked"
_INBOUND_REASON = "Inbound prompt injection blocked"
_INJECTION_TYPE = "PROMPT_INJECTION"
_RESERVED_KEYWORD_PATHS = {"args", "kwargs", "return", "stream"}


def _plain(value: Any) -> str:
    return str(getattr(value, "value", value))


def _mapping_accessor(key: Any) -> str:
    if isinstance(key, str):
        return f"[{json.dumps(key, ensure_ascii=False)}]"
    return f"[{key}]"


def _keyword_base(name: Any) -> str:
    if (
        isinstance(name, str)
        and name.isidentifier()
        and not keyword.iskeyword(name)
        and name not in _RESERVED_KEYWORD_PATHS
    ):
        return name
    return f"kwargs[{json.dumps(str(name), ensure_ascii=False)}]"


def _walk_text(
    value: Any,
    path: str,
    *,
    depth: int,
    visited: set[int],
) -> Iterable[tuple[str, str]]:
    if depth > MAX_VALUE_DEPTH:
        return
    if isinstance(value, str):
        if value:
            yield path, value
            yield from _walk_json_string(value, path, depth=depth, visited=visited)
        return
    if isinstance(value, dict):
        ident = id(value)
        if ident in visited:
            return
        visited.add(ident)
        for key, item in value.items():
            if isinstance(item, (str, dict, list, tuple)):
                yield from _walk_text(
                    item,
                    path + _mapping_accessor(key),
                    depth=depth + 1,
                    visited=visited,
                )
        return
    if isinstance(value, (list, tuple)):
        ident = id(value)
        if ident in visited:
            return
        visited.add(ident)
        for index, item in enumerate(value):
            if isinstance(item, (str, dict, list, tuple)):
                yield from _walk_text(
                    item, f"{path}[{index}]", depth=depth + 1, visited=visited
                )
        return


def _walk_json_string(
    value: str, path: str, *, depth: int, visited: set[int]
) -> Iterable[tuple[str, str]]:
    if depth >= MAX_VALUE_DEPTH or len(value) > MAX_JSON_STRING_CHARS:
        return
    stripped = value.lstrip()
    if not stripped or stripped[0] not in "{[":
        return
    try:
        decoded = json.loads(value)
    except (json.JSONDecodeError, RecursionError, ValueError):
        return
    if not isinstance(decoded, (dict, list)):
        return
    yield from _walk_text(decoded, path + "<json>", depth=depth + 1, visited=visited)


def extract_argument_fields(
    args: Sequence[Any], kwargs: Mapping[str, Any]
) -> list[tuple[str, str]]:
    """Return deterministic ``(path, text)`` pairs for guarded call arguments."""
    fields: list[tuple[str, str]] = []
    for index, value in enumerate(args):
        fields.extend(_walk_text(value, f"args[{index}]", depth=0, visited=set()))
    for name, value in kwargs.items():
        fields.extend(_walk_text(value, _keyword_base(name), depth=0, visited=set()))
    return fields


def extract_return_fields(result: Any) -> list[tuple[str, str]]:
    """Return deterministic ``(path, text)`` pairs for a return value."""
    return list(_walk_text(result, "return", depth=0, visited=set()))


def extract_value_fields(value: Any, base_path: str = "value") -> list[tuple[str, str]]:
    """Return deterministic ``(path, text)`` pairs for an arbitrary guarded value."""
    return list(_walk_text(value, base_path, depth=0, visited=set()))


def _stable_function_name(func: Callable[..., Any]) -> str:
    module = getattr(func, "__module__", None) or "unknown"
    qualname = (
        getattr(func, "__qualname__", None)
        or getattr(func, "__name__", None)
        or "unknown"
    )
    return f"{module}.{qualname}"


def _function_destination(
    func: Callable[..., Any], workspace_root: Path
) -> tuple[str, int]:
    code = getattr(func, "__code__", None)
    line = int(getattr(code, "co_firstlineno", 1) or 1)
    filename = getattr(code, "co_filename", None)
    fallback = f"guard:{_stable_function_name(func)}"
    if isinstance(filename, str) and filename and not filename.startswith("<"):
        try:
            path = Path(filename)
            if not path.is_absolute():
                path = Path.cwd() / path
            resolved = path.resolve()
            root = Path(workspace_root).resolve()
            if resolved == root or resolved.is_relative_to(root):
                return resolved.relative_to(root).as_posix(), line
            return resolved.as_posix(), line
        except (OSError, ValueError):
            pass
    return fallback, line


def _validate_source_type(value: SourceType | str) -> str:
    raw = _plain(value) if isinstance(value, (SourceType, str)) else None
    if raw not in _ALLOWED_SOURCE_TYPES:
        raise ValueError("source_type must be RUNTIME_INPUT, RAG_DOC, or TOOL_CALL")
    return raw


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


def _validate_stream_mode(value: str | None) -> str | None:
    if value is None:
        return None
    if value not in {"buffer", "window"}:
        raise ValueError("stream_mode must be 'buffer' or 'window'")
    return value


def _validate_holdback(value: int | None) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("holdback_chars must be an integer between 16 and 4096")
    if value < 16 or value > 4096:
        raise ValueError("holdback_chars must be between 16 and 4096")
    return value


@dataclass
class _ResolvedGuard:
    config: AppConfig
    workspace_root: Path
    memory: ProvenanceMemory
    detector: Detector
    semantic: SemanticGuard | None
    ollama_requested: bool
    strict: bool
    block_outbound: bool
    stream_mode: str
    holdback_chars: int


class TraceGuard:
    """Reusable guard decorator with lazy per-binding resolution."""

    def __init__(
        self,
        source_type: SourceType | str = SourceType.RUNTIME_INPUT,
        *,
        session_id: str | None = None,
        ollama: bool | None = None,
        strict: bool = False,
        block_outbound: bool | None = None,
        stream_mode: str | None = None,
        holdback_chars: int | None = None,
        root: str | Path | None = None,
        config: AppConfig | None = None,
        memory: ProvenanceMemory | None = None,
        detector: Detector | None = None,
        semantic: SemanticGuard | None = None,
    ) -> None:
        self.source_type = _validate_source_type(source_type)
        self.session_id = _validate_session_id(session_id)
        self.ollama = None if ollama is None else bool(ollama)
        self.strict = bool(strict)
        self.block_outbound = None if block_outbound is None else bool(block_outbound)
        self.stream_mode = _validate_stream_mode(stream_mode)
        self.holdback_chars = _validate_holdback(holdback_chars)
        self.root = Path(root).expanduser() if root is not None else None
        self._config = config
        self._memory = memory
        self._detector = detector
        self._semantic = semantic
        self._lock = threading.RLock()
        self._resolved: _ResolvedGuard | None = None

    # -------------------------------------------------------------- resolution
    def _ensure_resolved(self) -> _ResolvedGuard:
        if self._resolved is not None:
            return self._resolved
        with self._lock:
            if self._resolved is None:
                self._resolved = self._resolve()
            return self._resolved

    def _resolve(self) -> _ResolvedGuard:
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
        ollama_requested = self._resolve_ollama_request(config)
        semantic: SemanticGuard | None
        if self._semantic is not None:
            semantic = self._semantic if ollama_requested else None
        elif ollama_requested:
            validate_ollama_url(config.ollama.url)
            semantic = SemanticGuard(
                config.ollama,
                use_ollama=True,
                strict=self.strict,
                sanitizer=detector.redact,
            )
        else:
            semantic = None
        block_outbound = (
            self.block_outbound
            if self.block_outbound is not None
            else config.guard.block_outbound
        )
        stream_mode = (
            self.stream_mode
            if self.stream_mode is not None
            else config.guard.stream_mode
        )
        holdback = (
            self.holdback_chars
            if self.holdback_chars is not None
            else config.guard.holdback_chars
        )
        if stream_mode not in {"buffer", "window"}:
            raise ConfigError("stream_mode must be 'buffer' or 'window'")
        if not 16 <= int(holdback) <= 4096:
            raise ConfigError("holdback_chars must be between 16 and 4096")
        return _ResolvedGuard(
            config=config,
            workspace_root=workspace_root,
            memory=memory,
            detector=detector,
            semantic=semantic,
            ollama_requested=ollama_requested,
            strict=self.strict,
            block_outbound=bool(block_outbound),
            stream_mode=stream_mode,
            holdback_chars=int(holdback),
        )

    def _resolve_ollama_request(self, config: AppConfig) -> bool:
        if self._semantic is not None:
            if self.ollama is False:
                return False
            if self.ollama is True:
                return True
            return bool(getattr(self._semantic, "use_ollama", True))
        return resolve_ollama_enabled(config, self.ollama)

    # ------------------------------------------------------------- decoration
    def __call__(self, func: Callable[..., Any]) -> Callable[..., Any]:
        if not callable(func):
            raise TypeError("trace_guard expects a callable function")
        if inspect.isasyncgenfunction(func):
            return self._wrap_async_generator(func)
        if inspect.iscoroutinefunction(func):
            return self._wrap_coroutine(func)
        if inspect.isgeneratorfunction(func):
            return self._wrap_generator(func)
        return self._wrap_sync(func)

    def _wrap_sync(self, func: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            resolved = self._ensure_resolved()
            fields = extract_argument_fields(args, kwargs)
            self._process_inbound(resolved, func, fields)
            result = func(*args, **kwargs)
            if resolved.block_outbound:
                self._process_outbound_result(resolved, func, result)
            return result

        return wrapper

    def _wrap_coroutine(self, func: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(func)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            resolved = self._ensure_resolved()
            fields = extract_argument_fields(args, kwargs)
            self._process_inbound(resolved, func, fields)
            result = await func(*args, **kwargs)
            if resolved.block_outbound:
                self._process_outbound_result(resolved, func, result)
            return result

        return wrapper

    def _stream_scanner(
        self,
        resolved: _ResolvedGuard,
        func: Callable[..., Any],
    ) -> Callable[[str], None]:
        destination_file, destination_line = _function_destination(
            func, resolved.workspace_root
        )

        def scan(text: str) -> None:
            fields = [("stream", text)] if text else []
            self._check_outbound_fields(
                resolved, fields, destination_file, destination_line
            )

        return scan

    def _wrap_generator(self, func: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any):
            resolved = self._ensure_resolved()
            fields = extract_argument_fields(args, kwargs)
            self._process_inbound(resolved, func, fields)
            chunks = func(*args, **kwargs)
            if not resolved.block_outbound:
                yield from pass_through_sync(chunks)
                return
            scan = self._stream_scanner(resolved, func)
            if resolved.stream_mode == "window":
                yield from run_window_sync(chunks, scan, resolved.holdback_chars)
            else:
                yield from run_buffered_sync(chunks, scan)

        return wrapper

    def _wrap_async_generator(self, func: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(func)
        async def wrapper(*args: Any, **kwargs: Any):
            resolved = self._ensure_resolved()
            fields = extract_argument_fields(args, kwargs)
            self._process_inbound(resolved, func, fields)
            chunks = func(*args, **kwargs)
            if not resolved.block_outbound:
                async for chunk in pass_through_async(chunks):
                    yield chunk
                return
            scan = self._stream_scanner(resolved, func)
            if resolved.stream_mode == "window":
                async for chunk in run_window_async(
                    chunks, scan, resolved.holdback_chars
                ):
                    yield chunk
            else:
                async for chunk in run_buffered_async(chunks, scan):
                    yield chunk

        return wrapper

    # ---------------------------------------------------------------- inbound
    def _process_inbound(
        self,
        resolved: _ResolvedGuard,
        func: Callable[..., Any],
        fields: Sequence[tuple[str, str]],
    ) -> None:
        stable_name = _stable_function_name(func)
        for path, text in fields:
            location = f"guard:{stable_name}:{path}"
            recorded: set[str] = set()
            for candidate in resolved.detector.detect(text):
                raw = candidate.raw
                sha = secret_sha256(raw)
                if sha in recorded:
                    continue
                recorded.add(sha)
                resolved.memory.record(
                    raw,
                    _plain(candidate.secret_type),
                    self.source_type,
                    location,
                    session_id=self.session_id,
                )
        if not resolved.ollama_requested or resolved.semantic is None:
            return
        destination_file, destination_line = _function_destination(
            func, resolved.workspace_root
        )
        findings: list[ForensicFinding] = []
        analyzed = False
        for path, text in fields:
            if not has_semantic_content(text):
                continue
            analyzed = True
            found, _status = semantic_findings_for_text(
                text,
                resolved.semantic,
                destination_file=destination_file,
                fixed_destination=True,
                destination_line=destination_line,
                destination_column=1,
                context=f"input:{path}",
                mode="guard",
                categories={_INJECTION_TYPE},
                strict=resolved.strict,
            )
            findings.extend(found)
        if not analyzed:
            self._verify_strict_semantic(resolved)
        if findings:
            raise LeakBlockedError(findings, reason=_INBOUND_REASON)

    # --------------------------------------------------------------- outbound
    def _process_outbound_result(
        self,
        resolved: _ResolvedGuard,
        func: Callable[..., Any],
        result: Any,
    ) -> None:
        fields = extract_return_fields(result)
        destination_file, destination_line = _function_destination(
            func, resolved.workspace_root
        )
        self._check_outbound_fields(resolved, fields, destination_file, destination_line)

    def _check_outbound_fields(
        self,
        resolved: _ResolvedGuard,
        fields: Sequence[tuple[str, str]],
        destination_file: str,
        destination_line: int,
    ) -> None:
        deterministic: list[ForensicFinding] = []
        for path, text in fields:
            deterministic.extend(
                build_findings(
                    text,
                    detector=resolved.detector,
                    memory=resolved.memory,
                    destination_file=destination_file,
                    fixed_destination=True,
                    destination_line=destination_line,
                    destination_column=1,
                    context=f"output:{path}",
                    mode="guard",
                    workspace_root=resolved.workspace_root,
                )
            )
        if deterministic:
            raise LeakBlockedError(deterministic, reason=_OUTBOUND_REASON)
        if not resolved.ollama_requested or resolved.semantic is None:
            return
        analyzable = [
            (path, text) for path, text in fields if has_semantic_content(text)
        ]
        if not analyzable:
            self._verify_strict_semantic(resolved)
            return
        semantic_findings: list[ForensicFinding] = []
        for path, text in analyzable:
            found, _status = semantic_findings_for_text(
                text,
                resolved.semantic,
                destination_file=destination_file,
                fixed_destination=True,
                destination_line=destination_line,
                destination_column=1,
                context=f"output:{path}",
                mode="guard",
                strict=resolved.strict,
            )
            semantic_findings.extend(found)
        if semantic_findings:
            raise LeakBlockedError(semantic_findings, reason=_OUTBOUND_REASON)

    def _verify_strict_semantic(self, resolved: _ResolvedGuard) -> None:
        """Fail closed in strict mode when there is no analyzable text."""
        if not resolved.strict or resolved.semantic is None:
            return
        status = probe_semantic(resolved.semantic, strict=True)
        if status.requested and not status.used:
            raise SemanticUnavailableError(
                status.error or "Ollama semantic layer is unavailable"
            )


def trace_guard(
    func: Callable[..., Any] | None = None,
    *,
    source_type: SourceType | str = SourceType.RUNTIME_INPUT,
    session_id: str | None = None,
    ollama: bool | None = None,
    strict: bool = False,
    block_outbound: bool | None = None,
    stream_mode: str | None = None,
    holdback_chars: int | None = None,
    root: str | Path | None = None,
    config: AppConfig | None = None,
    memory: ProvenanceMemory | None = None,
    detector: Detector | None = None,
    semantic: SemanticGuard | None = None,
) -> Any:
    """Decorator for guarded sync, async, generator, and async-generator calls."""
    guard = TraceGuard(
        source_type=source_type,
        session_id=session_id,
        ollama=ollama,
        strict=strict,
        block_outbound=block_outbound,
        stream_mode=stream_mode,
        holdback_chars=holdback_chars,
        root=root,
        config=config,
        memory=memory,
        detector=detector,
        semantic=semantic,
    )
    if func is None:
        return guard
    if not callable(func):
        raise TypeError("trace_guard expects a callable function")
    return guard(func)
