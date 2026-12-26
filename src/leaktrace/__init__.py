"""leaktrace: local-first stateful AI guardrail and leak forensics."""

from .config import AppConfig, load_config
from .detector import Detector
from .guard import LeakBlockedError, TraceGuard, trace_guard
from .memory_store import ProvenanceMemory

__version__ = "0.1.0"

__all__ = [
    "AppConfig",
    "Detector",
    "LeakBlockedError",
    "ProvenanceMemory",
    "TraceGuard",
    "__version__",
    "load_config",
    "trace_guard",
]
