"""Error types for leaktrace.

Messages in this module must never include raw secret values.
"""

from __future__ import annotations

from typing import Iterable

from .models import ForensicFinding


class LeakTraceError(Exception):
    """Base error for leaktrace."""


class ScannerError(LeakTraceError):
    """A git or log scan could not be completed."""


class SemanticUnavailableError(LeakTraceError):
    """The optional Ollama semantic layer is not reachable or returned bad data."""


class ConfigError(LeakTraceError):
    """The leaktrace configuration is invalid."""


class LeakBlockedError(LeakTraceError):
    """Raised by the guard when outbound text contains a leak."""

    def __init__(self, findings: Iterable[ForensicFinding] = (), reason: str | None = None):
        self.findings = list(findings)
        self.reason = reason
        if self.findings:
            parts = []
            for finding in self.findings:
                origin = ", ".join(
                    f"{item.source_type} {item.source_location}" for item in finding.origins
                )
                detail = (
                    f"{finding.secret_type} [{finding.masked_value}] at "
                    f"{finding.destination_file}:{finding.destination_line}"
                )
                if origin:
                    detail += f" (origin: {origin})"
                parts.append(detail)
            message = "Outbound leak blocked: " + "; ".join(parts)
        else:
            message = reason or "Outbound leak blocked"
        super().__init__(message)
