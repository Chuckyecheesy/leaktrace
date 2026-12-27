"""leaktrace: local-first stateful AI guardrail and leak forensics."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .config import AppConfig, load_config
from .detector import Detector
from .errors import LeakBlockedError
from .memory_store import ProvenanceMemory

__version__ = "0.1.0"

__all__ = [
    "AppConfig",
    "Detector",
    "LeakBlockedError",
    "ProvenanceMemory",
    "ToolGuard",
    "TraceGuard",
    "__version__",
    "load_config",
    "trace_guard",
]

if TYPE_CHECKING:  # pragma: no cover - typing only
    from .guard import TraceGuard, trace_guard
    from .tool_guard import ToolGuard


def __getattr__(name: str) -> Any:
    """Load guard exports lazily so lower layers stay importable before guard.py exists."""
    if name in {"TraceGuard", "trace_guard"}:
        from . import guard

        return getattr(guard, name)
    if name == "ToolGuard":
        from . import tool_guard

        return tool_guard.ToolGuard
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
