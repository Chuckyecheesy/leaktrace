"""Bounded taint state, analysis models, and variable tracking."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .paths import (
    _has_shell_glob,
    _is_remote_shell_path,
    _is_stdin_shell_path,
    _normalize_shell_path,
    _shell_basename,
    _shell_path_text,
)

_SHELL_MAX_CHARS = 200_000
_SHELL_MAX_DEPTH = 8
_SHELL_MAX_SUBSTITUTIONS = 128
_SHELL_MAX_VARIABLE_CHARS = 4_096
_SHELL_MAX_EXPANDED_CHARS = 50_000
_SHELL_MAX_LOOP_ANALYSES = 64
_SHELL_ASSIGNMENT_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]*)$")
_SHELL_VARIABLE_RE = re.compile(
    r"\$([A-Za-z_][A-Za-z0-9_]*)|\$\{([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])?\}"
)


class _ShellParseError(Exception):
    """Raised when shell lexical analysis cannot safely inspect a command."""


@dataclass(frozen=True)
class _ShellWord:
    text: str
    tainted: bool = False


@dataclass(frozen=True)
class _ShellExpansion:
    placeholder: str
    raw: str
    inner: str
    output_tainted: bool
    process_out: bool = False


@dataclass(frozen=True)
class _ShellSpan:
    start: int
    end: int
    raw: str
    inner: str


@dataclass(frozen=True)
class _ShellHeredoc:
    body: str
    quoted: bool
    strip_tabs: bool = False


@dataclass
class _ShellLoopNode:
    kind: str
    header: list[str]
    condition: list[list[object]] | None
    body: list[list[object]]
    redirects: list[str]


@dataclass
class _ShellRedirects:
    argv: list[str]
    inputs: list[tuple[int, str]]
    outputs: list[tuple[int, str]]
    here_strings: list[tuple[int, str]]
    heredocs: list[tuple[int, str]]
    dup_inputs: list[tuple[int, int]]
    dup_outputs: list[tuple[int, int]]
    closes: list[int]


@dataclass
class _ShellState:
    variables: dict[str, str] = field(default_factory=dict)
    tainted_variables: set[str] = field(default_factory=set)
    tainted_files: set[str] = field(default_factory=set)
    budget: list[int] = field(default_factory=lambda: [_SHELL_MAX_SUBSTITUTIONS])
    sensitive_read: list[bool] = field(default_factory=lambda: [False])
    fds: dict[int, bool] = field(default_factory=dict)
    loop_budget: list[int] = field(
        default_factory=lambda: [_SHELL_MAX_LOOP_ANALYSES]
    )

    def child(self) -> "_ShellState":
        return _ShellState(
            dict(self.variables),
            set(self.tainted_variables),
            set(self.tainted_files),
            self.budget,
            self.sensitive_read,
            dict(self.fds),
            self.loop_budget,
        )

    def mark_sensitive_read(self) -> None:
        self.sensitive_read[0] = True

    def merge_tainted_files(self, child: "_ShellState") -> None:
        self.tainted_files.update(child.tainted_files)

    def merge_child(self, child: "_ShellState") -> None:
        self.tainted_files.update(child.tainted_files)
        if child.sensitive_read[0]:
            self.sensitive_read[0] = True

    def set_variable(self, name: str, value: str, *, tainted: bool) -> None:
        self.variables[name] = value[:_SHELL_MAX_VARIABLE_CHARS]
        if tainted:
            self.tainted_variables.add(name)
        else:
            self.tainted_variables.discard(name)


@dataclass
class _ShellAnalysis:
    unsafe: bool = False
    stdout_tainted: bool = False


@dataclass(frozen=True)
class _PreparedShell:
    normalized: str
    expansions: list[_ShellExpansion]
    unsafe: bool


class _ShellSyntaxError(Exception):
    """Raised when parsed shell structure is invalid."""


def _placeholder_tainted(raw: str, expansions: list[_ShellExpansion]) -> bool:
    return any(
        expansion.output_tainted and expansion.placeholder in raw
        for expansion in expansions
    )


def _restore_placeholders(text: str, expansions: list[_ShellExpansion]) -> str:
    restored = text
    for expansion in expansions:
        if expansion.placeholder in restored:
            restored = restored.replace(expansion.placeholder, expansion.raw)
    return restored


def _expand_shell_variables(raw: str, state: _ShellState) -> tuple[str, bool]:
    text = raw
    tainted = False
    for _ in range(4):
        if "$" not in text:
            break
        variable_tainted = False
        changed = False

        def _replace(match: re.Match[str]) -> str:
            nonlocal variable_tainted, changed
            name = match.group(1) or match.group(2)
            if name in state.tainted_variables:
                variable_tainted = True
            if name in state.variables:
                changed = True
                return state.variables[name]
            return match.group(0)

        expanded = _SHELL_VARIABLE_RE.sub(_replace, text)
        if variable_tainted:
            tainted = True
        if expanded == text:
            break
        text = expanded
        if len(text) > _SHELL_MAX_EXPANDED_CHARS:
            text = text[:_SHELL_MAX_EXPANDED_CHARS]
            break
        if not changed:
            break
    return text, tainted


def _make_shell_word(
    raw: str, state: _ShellState, expansions: list[_ShellExpansion]
) -> _ShellWord:
    tainted = _placeholder_tainted(raw, expansions)
    if "$" not in raw:
        return _ShellWord(raw, tainted)
    text, variable_tainted = _expand_shell_variables(raw, state)
    return _ShellWord(text, tainted or variable_tainted)


def _record_shell_assignment(
    match: re.Match[str], word: _ShellWord, state: _ShellState
) -> None:
    state.set_variable(match.group(1), match.group(2), tainted=word.tainted)


def _consume_leading_assignments(
    words: list[_ShellWord], state: _ShellState
) -> list[_ShellWord]:
    index = 0
    while index < len(words):
        match = _SHELL_ASSIGNMENT_RE.match(words[index].text)
        if match is None:
            break
        _record_shell_assignment(match, words[index], state)
        index += 1
    return words[index:]


def _prepare_shell_argv(
    raw_argv: list[str], state: _ShellState, expansions: list[_ShellExpansion]
) -> tuple[list[_ShellWord], bool]:
    words = [_make_shell_word(token, state, expansions) for token in raw_argv]
    words = _consume_leading_assignments(words, state)
    is_exec = False
    for _ in range(16):
        if not words:
            return [], is_exec
        if words[0].text in {"if", "then", "elif", "else", "!"}:
            words = words[1:]
            continue
        base = _shell_basename(words[0].text)
        if base == "export":
            for word in words[1:]:
                match = _SHELL_ASSIGNMENT_RE.match(word.text)
                if match is not None:
                    _record_shell_assignment(match, word, state)
            return [], is_exec
        if base == "env":
            index = 1
            while index < len(words):
                text = words[index].text
                if text == "--":
                    index += 1
                    break
                if text.startswith("-") and text != "-":
                    if text in {
                        "-u",
                        "-C",
                        "-S",
                        "--unset",
                        "--chdir",
                        "--split-string",
                    }:
                        index += 2
                    else:
                        index += 1
                    continue
                match = _SHELL_ASSIGNMENT_RE.match(text)
                if match is not None:
                    _record_shell_assignment(match, words[index], state)
                    index += 1
                    continue
                break
            words = _consume_leading_assignments(words[index:], state)
            if not words:
                return [_ShellWord("env")], is_exec
            continue
        if base == "timeout":
            value_options = {"-s", "--signal", "-k", "--kill-after"}
            index = 1
            while index < len(words):
                text = words[index].text
                if text == "--":
                    index += 1
                    break
                if text.startswith("-") and text != "-":
                    if text in value_options and index + 1 < len(words):
                        index += 2
                    else:
                        index += 1
                    continue
                break
            if index < len(words):
                index += 1
            words = _consume_leading_assignments(words[index:], state)
            if not words:
                return [], is_exec
            continue
        if base == "nice":
            index = 1
            while index < len(words):
                text = words[index].text
                if text == "--":
                    index += 1
                    break
                if text.startswith("-") and text != "-":
                    if (
                        text in {"-n", "--adjustment"}
                        and "=" not in text
                        and index + 1 < len(words)
                    ):
                        index += 2
                    else:
                        index += 1
                    continue
                break
            words = _consume_leading_assignments(words[index:], state)
            if not words:
                return [], is_exec
            continue
        if base == "busybox":
            index = 1
            while index < len(words):
                text = words[index].text
                if text == "--":
                    index += 1
                    break
                if text.startswith("-") and text != "-":
                    index += 1
                    continue
                break
            words = _consume_leading_assignments(words[index:], state)
            if not words:
                return [], is_exec
            continue
        if base == "sudo":
            value_options = {
                "-u",
                "-g",
                "-C",
                "-D",
                "-h",
                "-p",
                "-r",
                "-t",
                "-T",
                "-U",
                "--user",
                "--group",
                "--chdir",
                "--host",
                "--prompt",
                "--role",
                "--type",
                "--command-timeout",
                "--other-user",
            }
            index = 1
            while index < len(words):
                text = words[index].text
                if text == "--":
                    index += 1
                    break
                if text.startswith("-") and text != "-":
                    if text in value_options:
                        index += 2
                    else:
                        index += 1
                    continue
                match = _SHELL_ASSIGNMENT_RE.match(text)
                if match is not None:
                    _record_shell_assignment(match, words[index], state)
                    index += 1
                    continue
                break
            words = _consume_leading_assignments(words[index:], state)
            continue
        if base == "builtin":
            index = 1
            if index < len(words) and words[index].text == "--":
                index += 1
            words = _consume_leading_assignments(words[index:], state)
            if not words:
                return [], is_exec
            continue
        if base in {"command", "exec", "nohup", "time"}:
            if base == "exec":
                is_exec = True
            index = 1
            while index < len(words):
                text = words[index].text
                if text == "--":
                    index += 1
                    break
                if text.startswith("-") and text != "-":
                    if base == "command" and text in {"-v", "-V"}:
                        return [], is_exec
                    if base == "exec" and text == "-a":
                        index += 2
                        continue
                    if base == "time" and text in {
                        "-f",
                        "-o",
                        "--format",
                        "--output",
                    }:
                        index += 2
                        continue
                    index += 1
                    continue
                break
            words = _consume_leading_assignments(words[index:], state)
            continue
        break
    return words, is_exec


def _mark_shell_output_files(
    output_words: list[_ShellWord], state: _ShellState
) -> None:
    for word in output_words:
        text = word.text
        if not text or _is_remote_shell_path(text) or "://" in text:
            continue
        normalized = _normalize_shell_path(text)
        if normalized and normalized != "/dev/null":
            state.tainted_files.add(normalized)


def _mark_tainted_path(text: str, state: _ShellState) -> None:
    raw = _shell_path_text(text)
    if (
        not raw
        or _is_stdin_shell_path(raw)
        or _is_remote_shell_path(raw)
        or "://" in raw
        or _has_shell_glob(raw)
    ):
        return
    normalized = _normalize_shell_path(raw)
    if normalized and normalized != "/dev/null":
        state.tainted_files.add(normalized)


def _new_tainted_placeholder(
    state: _ShellState, expansions: list[_ShellExpansion], prefix: str
) -> str:
    token = prefix
    existing = {expansion.placeholder for expansion in expansions}
    while token in existing or token in state.tainted_files or token in state.variables:
        token += "_"
    expansions.append(_ShellExpansion(token, token, "", True, False))
    state.tainted_files.add(token)
    return token
