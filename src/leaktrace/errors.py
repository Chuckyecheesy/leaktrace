"""Error types for leaktrace.

Messages in this module must never include raw secret values.
"""

from __future__ import annotations

from collections.abc import Iterable

from .models import ForensicFinding

__all__ = [
    "ConfigError",
    "LeakBlockedError",
    "LeakTraceError",
    "ScannerError",
    "SemanticUnavailableError",
]


class LeakTraceError(Exception):
    """Base error for leaktrace."""


class ScannerError(LeakTraceError):
    """A git or log scan could not be completed."""


class SemanticUnavailableError(LeakTraceError):
    """The optional Ollama semantic layer is not reachable or returned bad data."""


class ConfigError(LeakTraceError):
    """The leaktrace configuration is invalid."""


class LeakBlockedError(LeakTraceError):
    """Raised by the guard when inbound prompt injection or outbound leaks occur.

    The message lists only safe finding fields: secret type, masked value,
    destination, and origin labels. Raw values and unredacted input never
    appear in the message, ``str(exc)``, or ``repr(exc)``.
    """

    def __init__(
        self,
        findings: Iterable[ForensicFinding] = (),
        reason: str | None = None,
    ) -> None:
        self.findings = list(findings)
        self.reason = reason
        if self.findings:
            parts: list[str] = []
            for finding in self.findings:
                labels: list[str] = []
                for origin in finding.origins:
                    label = f"{origin.source_type} {origin.source_location}"
                    if label not in labels:
                        labels.append(label)
                detail = (
                    f"{finding.secret_type} [{finding.masked_value}] at "
                    f"{finding.destination_file}:{finding.destination_line}"
                )
                if labels:
                    detail += f" (origin: {', '.join(labels)})"
                parts.append(detail)
            prefix = reason or "Outbound leak blocked"
            message = f"{prefix}: " + "; ".join(parts)
        else:
            message = reason or "Outbound leak blocked"
        super().__init__(message)
        self.message = message
