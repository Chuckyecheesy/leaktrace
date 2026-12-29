"""Bounded lexical shell side-effect analysis for live tool guards.

The analyzer works on shell command text only. It never opens referenced files,
resolves symlinks, executes commands, or stores raw values. It returns whether a
shell field is unsafe and builds safe findings for the live tool guard.

The package is split into focused modules: ``parsing`` holds quote-aware lexing,
heredocs, tokenization, and grammar; ``state`` holds bounded taint state and
variable tracking; ``paths`` holds path, glob, and brace matching; ``sinks``
holds network sink and output artifact policy; and ``analysis`` holds recursive
command analysis and the public risk entry points.
"""

from __future__ import annotations

import json
import re

from ..forensics import remediation_for
from ..models import ForensicFinding, MatchKind
from .analysis import (
    shell_command_reads_sensitive_file,
    shell_command_risks,
    shell_command_unsafe,
)

__all__ = [
    "is_shell_command_field",
    "is_shell_tool",
    "shell_command_reads_sensitive_file",
    "shell_command_risks",
    "shell_command_unsafe",
    "shell_exfiltration_finding",
]

_SHELL_TOOL_NAMES = frozenset(
    {
        "bash",
        "sh",
        "zsh",
        "dash",
        "ksh",
        "fish",
        "shell",
        "terminal",
        "run_shell",
        "run_command",
        "execute_command",
        "exec",
        "exec_command",
        "shell_command",
        "command",
        "run_bash",
        "run_terminal",
        "execute_bash",
        "execute_shell",
        "run_bash_command",
        "shell_exec",
        "run_terminal_command",
    }
)
_SHELL_CONTAINER_SEGMENTS = frozenset({"shell", "bash", "terminal"})
_SHELL_COMMAND_FIELD_RE = re.compile(
    r'\["(?:command|cmd|script|shell_command|commands|input)"\]'
)
_SHELL_ARGUMENT_ITEM_RE = re.compile(
    r"^arguments(?:<json>)?\[\d+\](?:<json>)?$"
)


def is_shell_tool(tool_name: str) -> bool:
    parts = [part.strip().lower() for part in tool_name.strip().split("__")]
    if not parts or not parts[-1]:
        return False
    if parts[-1] in _SHELL_TOOL_NAMES:
        return True
    return any(part in _SHELL_CONTAINER_SEGMENTS for part in parts[:-1])


def is_shell_command_field(path: str, text: str) -> bool:
    if _SHELL_COMMAND_FIELD_RE.search(path):
        return True
    if _SHELL_ARGUMENT_ITEM_RE.fullmatch(path):
        return True
    if path == "arguments":
        stripped = text.lstrip()
        if stripped.startswith(("{", "[")):
            try:
                decoded = json.loads(text)
            except (json.JSONDecodeError, ValueError, RecursionError):
                return True
            return not isinstance(decoded, (dict, list))
        return True
    return False


def shell_exfiltration_finding(destination: str, path: str) -> ForensicFinding:
    finding = ForensicFinding(
        secret_type="SHELL_EXFILTRATION",
        masked_value="n/a (shell side effect)",
        detector="shell_guard",
        confidence=0.9,
        destination_file=destination,
        destination_line=1,
        destination_column=1,
        match_kind=MatchKind.UNMATCHED,
        origins=[],
        remediation=[],
        explanation=None,
        commit=None,
        context=f"tool:{path}",
    )
    finding.remediation = remediation_for(finding, "guard")
    return finding
