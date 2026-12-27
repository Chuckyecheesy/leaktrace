"""Chunk buffering and holdback control for guarded streams.

Buffer mode (the default) stores every chunk in memory, scans the complete
text, and only then yields the original chunks. Nothing is released before the
full output has been checked.

Window mode (``stream_mode="window"``) is opt-in and releases all but a
trailing window of ``holdback_chars`` characters after each chunk. It cannot
catch a secret that is longer than the holdback window and whose start leaves
before its end arrives. Window mode is not equivalent to buffer mode.
"""

from __future__ import annotations

from collections.abc import AsyncIterable, AsyncIterator, Callable, Iterable, Iterator
from typing import Any

__all__ = [
    "pass_through_async",
    "pass_through_sync",
    "require_text_chunk",
    "run_buffered_async",
    "run_buffered_sync",
    "run_window_async",
    "run_window_sync",
    "window_split",
]

ScanCallback = Callable[[str], None]


def require_text_chunk(chunk: Any) -> str:
    """Accept only ``str`` chunks; name only the type in the error."""
    if not isinstance(chunk, str):
        raise TypeError(f"Stream chunks must be str, got {type(chunk).__name__}")
    return chunk


def window_split(pending: str, holdback_chars: int) -> tuple[str, str]:
    """Return ``(safe_prefix, held_tail)`` for window mode."""
    safe_len = max(0, len(pending) - holdback_chars)
    return pending[:safe_len], pending[safe_len:]


def pass_through_sync(chunks: Iterable[Any]) -> Iterator[str]:
    """Yield validated chunks as they arrive with no buffering or scanning."""
    for chunk in chunks:
        yield require_text_chunk(chunk)


async def pass_through_async(chunks: AsyncIterable[Any]) -> AsyncIterator[str]:
    """Async variant of :func:`pass_through_sync`."""
    async for chunk in chunks:
        yield require_text_chunk(chunk)


def run_buffered_sync(chunks: Iterable[Any], scan: ScanCallback) -> Iterator[str]:
    """Buffer all chunks, scan the joined text, then yield original chunks."""
    collected: list[str] = []
    for chunk in chunks:
        collected.append(require_text_chunk(chunk))
    scan("".join(collected))
    for chunk in collected:
        yield chunk


async def run_buffered_async(
    chunks: AsyncIterable[Any], scan: ScanCallback
) -> AsyncIterator[str]:
    """Async variant of :func:`run_buffered_sync`."""
    collected: list[str] = []
    async for chunk in chunks:
        collected.append(require_text_chunk(chunk))
    scan("".join(collected))
    for chunk in collected:
        yield chunk


def run_window_sync(
    chunks: Iterable[Any], scan: ScanCallback, holdback_chars: int
) -> Iterator[str]:
    """Release safe prefixes while holding ``holdback_chars`` for re-scanning.

    See the module docstring for the holdback limitation.
    """
    pending = ""
    for chunk in chunks:
        pending += require_text_chunk(chunk)
        scan(pending)
        safe, pending = window_split(pending, holdback_chars)
        if safe:
            yield safe
    if pending:
        scan(pending)
        yield pending


async def run_window_async(
    chunks: AsyncIterable[Any], scan: ScanCallback, holdback_chars: int
) -> AsyncIterator[str]:
    """Async variant of :func:`run_window_sync`."""
    pending = ""
    async for chunk in chunks:
        pending += require_text_chunk(chunk)
        scan(pending)
        safe, pending = window_split(pending, holdback_chars)
        if safe:
            yield safe
    if pending:
        scan(pending)
        yield pending
