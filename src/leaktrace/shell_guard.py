"""Bounded lexical shell side-effect analysis for live tool guards.

The analyzer works on shell command text only. It never opens referenced files,
resolves symlinks, executes commands, or stores raw values. It returns whether a
shell field is unsafe and builds safe findings for the live tool guard.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .forensics import remediation_for
from .indexers.claude_indexer import is_sensitive_path
from .models import ForensicFinding, MatchKind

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
_SHELL_MAX_CHARS = 200_000
_SHELL_MAX_DEPTH = 8
_SHELL_MAX_SUBSTITUTIONS = 128
_SHELL_MAX_VARIABLE_CHARS = 4_096
_SHELL_MAX_EXPANDED_CHARS = 50_000
_SHELL_ASSIGNMENT_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]*)$")
_SHELL_VARIABLE_RE = re.compile(
    r"\$([A-Za-z_][A-Za-z0-9_]*)|\$\{([A-Za-z_][A-Za-z0-9_]*)\}"
)
_SHELL_INTERPRETERS = frozenset({"bash", "sh", "zsh", "dash", "ksh", "fish"})
_SHELL_READER_COMMANDS = frozenset(
    {
        "cat",
        "tac",
        "nl",
        "head",
        "tail",
        "less",
        "more",
        "most",
        "grep",
        "egrep",
        "fgrep",
        "rg",
        "ag",
        "ack",
        "sed",
        "awk",
        "gawk",
        "mawk",
        "nawk",
        "cut",
        "sort",
        "uniq",
        "tr",
        "fold",
        "paste",
        "rev",
        "column",
        "fmt",
        "od",
        "xxd",
        "hexdump",
        "strings",
        "base64",
        "base32",
        "dd",
        "zcat",
        "gzip",
        "gunzip",
        "bzcat",
        "bzip2",
        "xzcat",
        "xz",
        "unxz",
        "tar",
        "zip",
        "unzip",
        "7z",
        "jq",
        "yq",
        "openssl",
    }
)
_SHELL_COPY_COMMANDS = frozenset({"cp", "mv", "ln"})
_SHELL_STDIN_SINK_COMMANDS = frozenset({"nc", "ncat", "netcat", "telnet", "ssh"})
_SHELL_REDIRECT_OPS = frozenset(
    {"<", ">", ">>", "<>", "<<", "<<<", ">|", "&>", "&>>", ">&"
    }
)
_SHELL_STDIN_PATHS = frozenset(
    {"-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"}
)
_CURL_SHORT_ARG_LETTERS = frozenset(
    "AbcCdDeEFhHKmoPqrTuUwxXyYz"
)
_CURL_LONG_DATA_OPTIONS = frozenset(
    {"--data", "--data-ascii", "--data-binary", "--json"}
)
_CURL_LONG_FORM_OPTIONS = frozenset({"--form"})
_CURL_LONG_UPLOAD_OPTIONS = frozenset({"--upload-file"})
_CURL_LONG_ENCODE_OPTIONS = frozenset({"--data-urlencode", "--url-query"})
_CURL_LONG_CONFIG_OPTIONS = frozenset({"--config"})
_CURL_LONG_ARG_OPTIONS = frozenset(
    {
        "--abstract-unix-socket",
        "--alt-svc",
        "--aws-sigv4",
        "--cacert",
        "--capath",
        "--cert",
        "--cert-type",
        "--ciphers",
        "--connect-timeout",
        "--connect-to",
        "--continue-at",
        "--cookie",
        "--cookie-jar",
        "--crlfile",
        "--data-raw",
        "--delegation",
        "--dns-interface",
        "--dns-ipv4-addr",
        "--dns-ipv6-addr",
        "--dns-servers",
        "--doh-url",
        "--dump-header",
        "--ech",
        "--egd-file",
        "--engine",
        "--etag-save",
        "--expect100-timeout",
        "--form-string",
        "--ftp-account",
        "--ftp-alternative-to-user",
        "--ftp-method",
        "--ftp-port",
        "--happy-eyeballs-timeout-ms",
        "--header",
        "--hostpubmd5",
        "--hsts",
        "--interface",
        "--ipfs-gateway",
        "--keepalive-time",
        "--key",
        "--key-type",
        "--krb",
        "--libcurl",
        "--limit-rate",
        "--local-port",
        "--login-options",
        "--mail-auth",
        "--mail-from",
        "--mail-rcpt",
        "--max-filesize",
        "--max-redirs",
        "--max-time",
        "--netrc-file",
        "--noproxy",
        "--oauth2-bearer",
        "--output",
        "--output-dir",
        "--pass",
        "--pinnedpubkey",
        "--preproxy",
        "--proto",
        "--proto-default",
        "--proto-redir",
        "--proxy",
        "--proxy-cacert",
        "--proxy-capath",
        "--proxy-cert",
        "--proxy-cert-type",
        "--proxy-ciphers",
        "--proxy-crlfile",
        "--proxy-header",
        "--proxy-key",
        "--proxy-key-type",
        "--proxy-pass",
        "--proxy-pinnedpubkey",
        "--proxy-service-name",
        "--proxy-tls13-ciphers",
        "--proxy-tlsauthtype",
        "--proxy-tlspassword",
        "--proxy-tlsuser",
        "--proxy-user",
        "--proxy1.0",
        "--pubkey",
        "--quote",
        "--range",
        "--referer",
        "--request",
        "--request-target",
        "--resolve",
        "--retry",
        "--retry-delay",
        "--retry-max-time",
        "--sasl-authzid",
        "--service-name",
        "--socks4",
        "--socks4a",
        "--socks5",
        "--socks5-gssapi-service",
        "--socks5-hostname",
        "--speed-limit",
        "--speed-time",
        "--stderr",
        "--tls-max",
        "--tls13-ciphers",
        "--tlsauthtype",
        "--tlspassword",
        "--tlsuser",
        "--trace",
        "--trace-ascii",
        "--unix-socket",
        "--url",
        "--url-query",
        "--user",
        "--user-agent",
        "--variable",
        "--write-out",
    }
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


@dataclass
class _ShellState:
    variables: dict[str, str] = field(default_factory=dict)
    tainted_variables: set[str] = field(default_factory=set)
    tainted_files: set[str] = field(default_factory=set)
    budget: list[int] = field(default_factory=lambda: [_SHELL_MAX_SUBSTITUTIONS])
    sensitive_read: list[bool] = field(default_factory=lambda: [False])

    def child(self) -> "_ShellState":
        return _ShellState(
            dict(self.variables),
            set(self.tainted_variables),
            set(self.tainted_files),
            self.budget,
            self.sensitive_read,
        )


@dataclass
class _ShellAnalysis:
    unsafe: bool = False
    stdout_tainted: bool = False


@dataclass(frozen=True)
class _PreparedShell:
    normalized: str
    expansions: list[_ShellExpansion]
    unsafe: bool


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


def _read_shell_paren(text: str, open_index: int) -> tuple[int | None, str]:
    depth = 0
    index = open_index
    length = len(text)
    single = False
    double = False
    while index < length:
        char = text[index]
        if single:
            if char == "'":
                single = False
            index += 1
            continue
        if char == "\\":
            index += 2
            continue
        if char == "'" and not double:
            single = True
            index += 1
            continue
        if char == '"':
            double = not double
            index += 1
            continue
        if char == "`":
            end = index + 1
            while end < length:
                if text[end] == "\\":
                    end += 2
                    continue
                if text[end] == "`":
                    break
                end += 1
            if end >= length:
                return None, ""
            index = end + 1
            continue
        if char == "(":
            depth += 1
            index += 1
            continue
        if char == ")":
            depth -= 1
            if depth == 0:
                return index + 1, text[open_index + 1 : index]
            index += 1
            continue
        index += 1
    return None, ""


def _scan_shell_substitutions(text: str) -> list[_ShellSpan]:
    spans: list[_ShellSpan] = []
    index = 0
    length = len(text)
    single = False
    double = False
    while index < length:
        char = text[index]
        if single:
            if char == "'":
                single = False
            index += 1
            continue
        if char == "\\":
            index += 2
            continue
        if char == "'" and not double:
            single = True
            index += 1
            continue
        if char == '"':
            double = not double
            index += 1
            continue
        if char == "$" and index + 1 < length and text[index + 1] == "(":
            end, inner = _read_shell_paren(text, index + 1)
            if end is None:
                raise _ShellParseError
            spans.append(_ShellSpan(index, end, text[index:end], inner))
            if len(spans) > _SHELL_MAX_SUBSTITUTIONS:
                raise _ShellParseError
            index = end
            continue
        if not double and char in "<>" and index + 1 < length and text[index + 1] == "(":
            end, inner = _read_shell_paren(text, index + 1)
            if end is None:
                raise _ShellParseError
            spans.append(_ShellSpan(index, end, text[index:end], inner))
            if len(spans) > _SHELL_MAX_SUBSTITUTIONS:
                raise _ShellParseError
            index = end
            continue
        if char == "`":
            end = index + 1
            inner_chars: list[str] = []
            closed = False
            while end < length:
                current = text[end]
                if current == "\\" and end + 1 < length:
                    following = text[end + 1]
                    if following in {"$", "`", "\\", "\n"}:
                        inner_chars.append(following)
                    else:
                        inner_chars.append(current)
                        inner_chars.append(following)
                    end += 2
                    continue
                if current == "`":
                    closed = True
                    break
                inner_chars.append(current)
                end += 1
            if not closed:
                raise _ShellParseError
            spans.append(
                _ShellSpan(index, end + 1, text[index : end + 1], "".join(inner_chars))
            )
            if len(spans) > _SHELL_MAX_SUBSTITUTIONS:
                raise _ShellParseError
            index = end + 1
            continue
        index += 1
    if single or double:
        raise _ShellParseError
    return spans


def _normalize_shell_newlines(text: str) -> str:
    output: list[str] = []
    index = 0
    length = len(text)
    single = False
    double = False
    while index < length:
        char = text[index]
        if single:
            output.append(char)
            if char == "'":
                single = False
            index += 1
            continue
        if char == "\\":
            if index + 1 < length and text[index + 1] == "\n":
                index += 2
                continue
            output.append(char)
            if index + 1 < length:
                output.append(text[index + 1])
                index += 2
            else:
                index += 1
            continue
        if char == "'" and not double:
            single = True
            output.append(char)
            index += 1
            continue
        if char == '"':
            double = not double
            output.append(char)
            index += 1
            continue
        if char == "\n" and not double:
            output.append(";")
            index += 1
            continue
        output.append(char)
        index += 1
    return "".join(output)


class _ShellToken(str):
    quoted: bool

    def __new__(cls, value: str, *, quoted: bool = False) -> "_ShellToken":
        token = super().__new__(cls, value)
        token.quoted = quoted
        return token


def _token_quoted(token: str) -> bool:
    return bool(getattr(token, "quoted", False))


_SHELL_WHITESPACE = " \t\r\n"
_SHELL_WORD_BREAK_CHARS = _SHELL_WHITESPACE + "|&;<>()"
_SHELL_OPERATOR_CHARS = frozenset("|&;<>()")


def _tokenize_shell(text: str) -> list[str]:
    tokens: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char in _SHELL_WHITESPACE:
            index += 1
            continue
        if char in _SHELL_OPERATOR_CHARS:
            end = index + 1
            while end < length and text[end] in _SHELL_OPERATOR_CHARS:
                end += 1
            tokens.append(_ShellToken(text[index:end], quoted=False))
            index = end
            continue
        chars: list[str] = []
        quoted = False
        started = False
        while index < length:
            char = text[index]
            if char in _SHELL_WORD_BREAK_CHARS:
                break
            if char == "'":
                started = True
                quoted = True
                index += 1
                while index < length and text[index] != "'":
                    chars.append(text[index])
                    index += 1
                if index >= length:
                    raise _ShellParseError
                index += 1
                continue
            if char == '"':
                started = True
                quoted = True
                index += 1
                closed = False
                while index < length:
                    current = text[index]
                    if current == '"':
                        closed = True
                        index += 1
                        break
                    if current == "\\" and index + 1 < length:
                        following = text[index + 1]
                        if following in {'"', "\\", "$", "`", "\n"}:
                            if following != "\n":
                                chars.append(following)
                            index += 2
                            continue
                        chars.append(current)
                        index += 1
                        continue
                    chars.append(current)
                    index += 1
                if not closed:
                    raise _ShellParseError
                continue
            if char == "\\":
                started = True
                quoted = True
                index += 1
                if index < length:
                    if text[index] != "\n":
                        chars.append(text[index])
                    index += 1
                else:
                    chars.append("\\")
                continue
            chars.append(char)
            started = True
            index += 1
        if started:
            tokens.append(_ShellToken("".join(chars), quoted=quoted))
    return tokens


def _shell_path_text(text: str) -> str:
    return text.strip().strip("'\"")


def _normalize_shell_path(text: str) -> str:
    raw = _shell_path_text(text)
    if not raw:
        return ""
    normalized = os.path.normpath(raw.replace("\\", "/"))
    return "" if normalized in {"", "."} else normalized


def _is_dev_network_path(text: str) -> bool:
    raw = _shell_path_text(text).replace("\\", "/").lower()
    return raw.startswith("/dev/tcp/") or raw.startswith("/dev/udp/")


def _reader_arg_blocks(text: str, tainted_files: set[str]) -> bool:
    if _is_sensitive_or_tainted_shell_file(text, tainted_files):
        return True
    for prefix in ("if=", "-in=", "--in=", "--file=", "file=", "in="):
        if text.startswith(prefix) and _is_sensitive_or_tainted_shell_file(
            text[len(prefix) :], tainted_files
        ):
            return True
    return False


def _is_stdin_shell_path(text: str) -> bool:
    raw = _shell_path_text(text)
    if raw in _SHELL_STDIN_PATHS:
        return True
    return raw.replace("\\", "/") in _SHELL_STDIN_PATHS


def _is_sensitive_shell_path(text: str) -> bool:
    raw = _shell_path_text(text)
    if not raw or raw in _SHELL_STDIN_PATHS or "://" in raw or raw.endswith("/"):
        return False
    path = Path(raw.replace("\\", "/"))
    return is_sensitive_path(path)


def _is_sensitive_or_tainted_shell_file(text: str, tainted_files: set[str]) -> bool:
    if _is_sensitive_shell_path(text):
        return True
    if _is_stdin_shell_path(text):
        return False
    normalized = _normalize_shell_path(text)
    return bool(normalized) and normalized in tainted_files


def _is_remote_shell_path(text: str) -> bool:
    raw = _shell_path_text(text)
    if not raw or ":" not in raw:
        return False
    return not raw.startswith(("/", "./", "../"))


def _is_local_shell_path(text: str) -> bool:
    raw = _shell_path_text(text)
    if not raw or raw in _SHELL_STDIN_PATHS or "://" in raw or ":" in raw:
        return False
    return True


def _shell_basename(text: str) -> str:
    raw = text.strip().replace("\\", "/")
    if not raw:
        return ""
    return PurePosixPath(raw).name.lower()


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
    name = match.group(1)
    state.variables[name] = match.group(2)[:_SHELL_MAX_VARIABLE_CHARS]
    if word.tainted:
        state.tainted_variables.add(name)
    else:
        state.tainted_variables.discard(name)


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
) -> list[_ShellWord]:
    words = [_make_shell_word(token, state, expansions) for token in raw_argv]
    words = _consume_leading_assignments(words, state)
    for _ in range(16):
        if not words:
            return []
        base = _shell_basename(words[0].text)
        if base == "export":
            for word in words[1:]:
                match = _SHELL_ASSIGNMENT_RE.match(word.text)
                if match is not None:
                    _record_shell_assignment(match, word, state)
            return []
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
                return [_ShellWord("env")]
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
                return []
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
                return []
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
                return []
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
        if base in {"command", "exec", "nohup", "time"}:
            index = 1
            while index < len(words):
                text = words[index].text
                if text == "--":
                    index += 1
                    break
                if text.startswith("-") and text != "-":
                    if base == "command" and text in {"-v", "-V"}:
                        return []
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
    return words


def _parse_shell_redirects(
    tokens: list[str],
) -> tuple[list[str], list[str], list[str], list[str]] | None:
    argv: list[str] = []
    inputs: list[str] = []
    outputs: list[str] = []
    heres: list[str] = []
    index = 0
    length = len(tokens)
    while index < length:
        token = tokens[index]
        if (
            not _token_quoted(token)
            and token.isdigit()
            and index + 1 < length
            and not _token_quoted(tokens[index + 1])
            and tokens[index + 1] in _SHELL_REDIRECT_OPS
        ):
            index += 1
            token = tokens[index]
        if not _token_quoted(token) and token in _SHELL_REDIRECT_OPS:
            if index + 1 >= length:
                return None
            target = tokens[index + 1]
            if token in {"<", "<>"}:
                inputs.append(target)
            elif token == "<<<":
                heres.append(target)
            elif token == "<<":
                pass
            elif token in {">", ">>", ">|", "&>", "&>>"}:
                outputs.append(target)
            index += 2
            continue
        argv.append(token)
        index += 1
    return argv, inputs, outputs, heres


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


def _process_output_unsafe(
    output_words: list[_ShellWord],
    expansions: list[_ShellExpansion],
    state: _ShellState,
    depth: int,
    stdout_tainted: bool,
) -> bool:
    if not stdout_tainted or not output_words or not expansions:
        return False
    blob = " ".join(word.text for word in output_words)
    unsafe = False
    for expansion in expansions:
        if not expansion.process_out or expansion.placeholder not in blob:
            continue
        child = state.child()
        inside = _analyze_shell_text(expansion.inner, child, depth + 1, True)
        state.tainted_files.update(child.tainted_files)
        if inside.unsafe:
            unsafe = True
    return unsafe


def _shell_file_source_blocks(
    path: str, stdin_tainted: bool, tainted_files: set[str]
) -> bool:
    if _is_stdin_shell_path(path):
        return stdin_tainted
    return _is_sensitive_or_tainted_shell_file(path, tainted_files)


def _curl_data_blocks(
    value: str, stdin_tainted: bool, tainted_files: set[str]
) -> bool:
    if not value.startswith("@"):
        return False
    return _shell_file_source_blocks(value[1:], stdin_tainted, tainted_files)


def _curl_urlencode_blocks(
    value: str, stdin_tainted: bool, tainted_files: set[str]
) -> bool:
    if value.startswith("@"):
        return _shell_file_source_blocks(value[1:], stdin_tainted, tainted_files)
    equals = value.find("=")
    at = value.find("@")
    if at > 0 and (equals == -1 or at < equals):
        return _shell_file_source_blocks(value[at + 1 :], stdin_tainted, tainted_files)
    return False


def _curl_form_blocks(
    value: str, stdin_tainted: bool, tainted_files: set[str]
) -> bool:
    equals = value.find("=")
    content = value[equals + 1 :] if equals != -1 else value
    if not content.startswith(("@", "<")):
        return False
    rest = content[1:]
    filename_part = rest.split(";", 1)[0].strip()
    candidates: list[str] = []
    current: list[str] = []
    quote: str | None = None
    for char in filename_part:
        if quote is not None:
            current.append(char)
            if char == quote:
                quote = None
        elif char in {"'", '"'}:
            quote = char
            current.append(char)
        elif char == ",":
            candidates.append("".join(current))
            current = []
        else:
            current.append(char)
    candidates.append("".join(current))
    for candidate in candidates:
        filename = candidate.strip()
        if (
            len(filename) >= 2
            and filename[0] == filename[-1]
            and filename[0] in {"'", '"'}
        ):
            filename = filename[1:-1]
        if filename and _shell_file_source_blocks(
            filename, stdin_tainted, tainted_files
        ):
            return True
    return False


def _curl_value_blocks(
    option: str, value: str, stdin_tainted: bool, tainted_files: set[str]
) -> bool:
    if option in {
        "-d",
        "d",
        "--data",
        "--data-ascii",
        "--data-binary",
        "--json",
    }:
        return _curl_data_blocks(value, stdin_tainted, tainted_files)
    if option in {"-F", "F", "--form"}:
        return _curl_form_blocks(value, stdin_tainted, tainted_files)
    if option in {"-T", "T", "--upload-file", "-K", "K", "--config"}:
        return _shell_file_source_blocks(value, stdin_tainted, tainted_files)
    if option in _CURL_LONG_ENCODE_OPTIONS:
        return _curl_urlencode_blocks(value, stdin_tainted, tainted_files)
    return False


def _curl_blocks(
    words: list[_ShellWord], stdin_tainted: bool, tainted_files: set[str]
) -> bool:
    argument_words = words[1:]
    if any(word.tainted for word in argument_words):
        return True
    args = [word.text for word in argument_words]
    index = 0
    length = len(args)
    while index < length:
        token = args[index]
        if token == "--":
            break
        if token.startswith("--"):
            inline = "=" in token
            value: str | None = None
            if inline:
                option, value = token.split("=", 1)
            else:
                option = token
            if option in (
                _CURL_LONG_DATA_OPTIONS
                | _CURL_LONG_FORM_OPTIONS
                | _CURL_LONG_UPLOAD_OPTIONS
                | _CURL_LONG_ENCODE_OPTIONS
                | _CURL_LONG_CONFIG_OPTIONS
            ):
                if not inline:
                    if index + 1 >= length:
                        break
                    value = args[index + 1]
                    index += 1
                if value is not None and _curl_value_blocks(
                    option, value, stdin_tainted, tainted_files
                ):
                    return True
                index += 1
                continue
            if option in _CURL_LONG_ARG_OPTIONS and not inline:
                index += 2
                continue
            index += 1
            continue
        if token.startswith("-") and token != "-":
            consumed_next = False
            position = 1
            while position < len(token):
                letter = token[position]
                if letter in _CURL_SHORT_ARG_LETTERS:
                    inline_value = token[position + 1 :]
                    value = None
                    if inline_value:
                        value = inline_value
                    elif index + 1 < length:
                        value = args[index + 1]
                        consumed_next = True
                    if value is not None and _curl_value_blocks(
                        "-" + letter, value, stdin_tainted, tainted_files
                    ):
                        return True
                    break
                position += 1
            index += 2 if consumed_next else 1
            continue
        index += 1
    return False


def _wget_blocks(
    words: list[_ShellWord], stdin_tainted: bool, tainted_files: set[str]
) -> bool:
    argument_words = words[1:]
    if any(word.tainted for word in argument_words):
        return True
    args = [word.text for word in argument_words]
    index = 0
    while index < len(args):
        token = args[index]
        if token.startswith("--"):
            inline = "=" in token
            value: str | None = None
            if inline:
                option, value = token.split("=", 1)
            else:
                option = token
            if option in {"--post-file", "--body-file"}:
                if not inline:
                    if index + 1 >= len(args):
                        break
                    value = args[index + 1]
                    index += 1
                if value is not None and _shell_file_source_blocks(
                    value, stdin_tainted, tainted_files
                ):
                    return True
        index += 1
    return False


_SOCAT_NETWORK_PREFIXES = (
    "TCP:",
    "TCP4:",
    "TCP6:",
    "UDP:",
    "UDP4:",
    "UDP6:",
    "SSL:",
    "OPENSSL:",
    "SOCKS",
    "SCTP:",
    "DCCP:",
    "TCP-LISTEN:",
    "TCP4-LISTEN:",
    "TCP6-LISTEN:",
    "UDP-LISTEN:",
    "UDP4-LISTEN:",
    "UDP6-LISTEN:",
    "OPENSSL-LISTEN:",
    "SSL-LISTEN:",
)


def _socat_blocks(
    words: list[_ShellWord],
    stdin_tainted: bool,
    state: _ShellState,
    expansions: list[_ShellExpansion],
    depth: int,
) -> bool:
    if any(word.tainted for word in words[1:]):
        return True
    network = False
    stdin_address = False
    sensitive_file = False
    exec_commands: list[str] = []
    for word in words[1:]:
        text = word.text.strip()
        upper = text.upper()
        if upper.startswith(_SOCAT_NETWORK_PREFIXES):
            network = True
        if upper in {"-", "STDIN", "STDIO", "STDIN:"}:
            stdin_address = True
        for prefix in ("FILE:", "OPEN:", "GOPEN:"):
            if upper.startswith(prefix):
                path = text[len(prefix) :].split(",", 1)[0].strip()
                if _shell_file_source_blocks(
                    path, stdin_tainted, state.tainted_files
                ):
                    sensitive_file = True
        for prefix in ("EXEC:", "SYSTEM:", "SHELL:"):
            if upper.startswith(prefix):
                command = text[len(prefix) :].strip()
                if command:
                    exec_commands.append(command)
    if not network:
        return False
    if sensitive_file or (stdin_address and stdin_tainted):
        return True
    for command in exec_commands:
        child = state.child()
        inside = _analyze_shell_text(command, child, depth + 1, stdin_tainted)
        state.tainted_files.update(child.tainted_files)
        if inside.unsafe or inside.stdout_tainted:
            return True
    return False


def _scp_rsync_blocks(words: list[_ShellWord], tainted_files: set[str]) -> bool:
    remote = False
    local_operands: list[str] = []
    for word in words[1:]:
        text = word.text.strip()
        if word.tainted:
            return True
        if not text or text.startswith("-"):
            continue
        if _is_remote_shell_path(text):
            remote = True
            continue
        local_operands.append(text)
    if remote:
        return any(
            _is_sensitive_or_tainted_shell_file(text, tainted_files)
            for text in local_operands
        )
    if len(local_operands) >= 2:
        destination = local_operands[-1]
        sources = local_operands[:-1]
        if any(
            _is_sensitive_or_tainted_shell_file(text, tainted_files)
            for text in sources
        ) and _is_local_shell_path(destination):
            normalized = _normalize_shell_path(destination)
            if normalized and normalized != "/dev/null":
                tainted_files.add(normalized)
    return False


def _nested_shell_script(words: list[_ShellWord]) -> _ShellWord | None:
    if not words:
        return None
    index = 1
    while index < len(words):
        text = words[index].text
        if text == "--":
            return None
        if text.startswith("--"):
            index += 1
            continue
        if text.startswith(("-", "+")) and len(text) > 1:
            letters = text[1:]
            if "c" in letters:
                return words[index + 1] if index + 1 < len(words) else None
            if text in {"-o", "+o", "-O", "+O", "--rcfile", "--init-file"}:
                index += 2
                continue
            index += 1
            continue
        return None
    return None


def _analyze_simple_shell_command(
    raw_tokens: list[str],
    state: _ShellState,
    expansions: list[_ShellExpansion],
    groups: dict[str, list[str]],
    pipeline_tainted: bool,
    depth: int,
) -> tuple[bool, bool]:
    parsed = _parse_shell_redirects(raw_tokens)
    if parsed is None:
        return True, False
    raw_argv, raw_inputs, raw_outputs, raw_heres = parsed
    input_words = [
        _make_shell_word(token, state, expansions) for token in raw_inputs
    ]
    output_words = [
        _make_shell_word(token, state, expansions) for token in raw_outputs
    ]
    here_words = [
        _make_shell_word(token, state, expansions) for token in raw_heres
    ]
    words = _prepare_shell_argv(raw_argv, state, expansions)
    stdin_tainted = pipeline_tainted
    for word in input_words:
        if word.tainted or _is_sensitive_or_tainted_shell_file(
            word.text, state.tainted_files
        ):
            stdin_tainted = True
            state.sensitive_read[0] = True
    if any(word.tainted for word in here_words):
        stdin_tainted = True
    unsafe = False
    if stdin_tainted and expansions:
        token_blob = " ".join(
            raw_argv + raw_inputs + raw_outputs + raw_heres
        )
        retainted: set[str] = set()
        for expansion in expansions:
            if expansion.placeholder not in token_blob:
                continue
            child = state.child()
            inside = _analyze_shell_text(
                expansion.inner, child, depth + 1, True
            )
            state.tainted_files.update(child.tainted_files)
            if inside.unsafe:
                unsafe = True
            if inside.stdout_tainted:
                retainted.add(expansion.placeholder)
        if retainted:
            words = [
                _ShellWord(
                    word.text,
                    word.tainted
                    or any(placeholder in word.text for placeholder in retainted),
                )
                for word in words
            ]
    if not words:
        stdout_tainted = any(
            word.tainted
            or _is_sensitive_or_tainted_shell_file(word.text, state.tainted_files)
            for word in input_words
        )
        if stdout_tainted:
            _mark_shell_output_files(output_words, state)
        return unsafe, stdout_tainted

    name = _shell_basename(words[0].text)
    if words[0].text in groups:
        child = state.child()
        inner = _analyze_shell_tokens(
            groups[words[0].text],
            child,
            expansions,
            depth + 1,
            stdin_tainted,
            False,
        )
        state.tainted_files.update(child.tainted_files)
        if inner.unsafe:
            unsafe = True
        base_stdout = inner.stdout_tainted
        if base_stdout:
            if any(_is_dev_network_path(word.text) for word in output_words):
                unsafe = True
            if _process_output_unsafe(
                output_words, expansions, state, depth, True
            ):
                unsafe = True
            _mark_shell_output_files(output_words, state)
        return unsafe, base_stdout
    if name == "read":
        if stdin_tainted:
            for word in words[1:]:
                text = word.text
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", text):
                    state.variables[text] = ""
                    state.tainted_variables.add(text)
        return False, False
    if name == "source" or words[0].text == ".":
        for word in words[1:]:
            if word.text.startswith("-"):
                continue
            if word.tainted or _is_sensitive_or_tainted_shell_file(
                word.text, state.tainted_files
            ):
                state.sensitive_read[0] = True
                break
        return False, False
    if name in _SHELL_INTERPRETERS:
        script_word = _nested_shell_script(words)
        if script_word is not None:
            script_text = _restore_placeholders(script_word.text, expansions)
            child = state.child()
            inner = _analyze_shell_text(
                script_text, child, depth + 1, stdin_tainted
            )
            state.tainted_files.update(child.tainted_files)
            if inner.unsafe:
                unsafe = True
            if script_word.tainted and script_text == script_word.text:
                unsafe = True
            base_stdout = inner.stdout_tainted
            if base_stdout:
                _mark_shell_output_files(output_words, state)
            return unsafe, base_stdout

    base_stdout = False
    if name == "curl":
        if _curl_blocks(words, stdin_tainted, state.tainted_files):
            unsafe = True
    elif name == "wget":
        if _wget_blocks(words, stdin_tainted, state.tainted_files):
            unsafe = True
    elif name in _SHELL_STDIN_SINK_COMMANDS:
        if stdin_tainted or any(word.tainted for word in words[1:]):
            unsafe = True
    elif name == "socat":
        if _socat_blocks(words, stdin_tainted, state, expansions, depth):
            unsafe = True
    elif name in {"scp", "rsync"}:
        if _scp_rsync_blocks(words, state.tainted_files):
            unsafe = True
    elif name == "openssl" and any(word.text == "s_client" for word in words[1:]):
        if stdin_tainted or any(word.tainted for word in words[1:]):
            unsafe = True
    elif name in {"tee", "sponge"}:
        base_stdout = stdin_tainted
        if stdin_tainted:
            if _process_output_unsafe(
                words[1:], expansions, state, depth, True
            ):
                unsafe = True
            for word in words[1:]:
                text = word.text
                if _is_dev_network_path(text):
                    unsafe = True
                    continue
                if (
                    not text
                    or text.startswith("-")
                    or _is_remote_shell_path(text)
                    or "://" in text
                ):
                    continue
                normalized = _normalize_shell_path(text)
                if normalized and normalized != "/dev/null":
                    state.tainted_files.add(normalized)
    elif name in _SHELL_COPY_COMMANDS:
        operands = [
            word
            for word in words[1:]
            if word.text and not word.text.startswith("-")
        ]
        if len(operands) >= 2:
            destination = operands[-1]
            sources = operands[:-1]
            source_tainted = any(
                word.tainted
                or _is_sensitive_or_tainted_shell_file(word.text, state.tainted_files)
                for word in sources
            )
            if source_tainted:
                state.sensitive_read[0] = True
            if _is_dev_network_path(destination.text):
                if source_tainted:
                    unsafe = True
            elif source_tainted and _is_local_shell_path(destination.text):
                normalized = _normalize_shell_path(destination.text)
                if normalized and normalized != "/dev/null":
                    state.tainted_files.add(normalized)
    elif name in {"echo", "printf"}:
        base_stdout = any(word.tainted for word in words[1:])
    elif name in {"env", "printenv"}:
        names = [
            word.text
            for word in words[1:]
            if word.text and not word.text.startswith("-")
        ]
        if any(word.tainted for word in words[1:]):
            base_stdout = True
        elif names:
            base_stdout = any(item in state.tainted_variables for item in names)
        else:
            base_stdout = bool(state.tainted_variables)
    elif name in _SHELL_READER_COMMANDS:
        arg_tainted = any(word.tainted for word in words[1:])
        arg_sensitive = any(
            not word.tainted
            and _reader_arg_blocks(word.text, state.tainted_files)
            for word in words[1:]
        )
        if arg_tainted or arg_sensitive:
            state.sensitive_read[0] = True
        base_stdout = stdin_tainted or arg_tainted or arg_sensitive
    else:
        base_stdout = stdin_tainted or any(word.tainted for word in words[1:])
    if base_stdout:
        if any(_is_dev_network_path(word.text) for word in output_words):
            unsafe = True
        if _process_output_unsafe(
            output_words, expansions, state, depth, True
        ):
            unsafe = True
        _mark_shell_output_files(output_words, state)
    return unsafe, base_stdout


def _prepare_shell_text(
    text: str,
    state: _ShellState,
    depth: int,
    initial_stdin_tainted: bool = False,
) -> _PreparedShell:
    spans = _scan_shell_substitutions(text)
    if len(spans) > state.budget[0]:
        raise _ShellParseError
    state.budget[0] -= len(spans)
    prefix = "__LTSUB"
    while prefix in text:
        prefix += "_"
    pieces: list[str] = []
    expansions: list[_ShellExpansion] = []
    last = 0
    unsafe = False
    for index, span in enumerate(spans):
        placeholder = f"{prefix}{index}__"
        child = state.child()
        inner = _analyze_shell_text(
            span.inner, child, depth + 1, initial_stdin_tainted
        )
        state.tainted_files.update(child.tainted_files)
        if inner.unsafe:
            unsafe = True
        expansions.append(
            _ShellExpansion(
                placeholder,
                span.raw,
                span.inner,
                inner.stdout_tainted,
                span.raw.startswith(">("),
            )
        )
        pieces.append(text[last : span.start])
        pieces.append(placeholder)
        last = span.end
    pieces.append(text[last:])
    normalized = _normalize_shell_newlines("".join(pieces))
    return _PreparedShell(normalized, expansions, unsafe)


def _split_shell_pipelines(tokens: list[str]) -> list[list[list[str]]]:
    pipelines: list[list[list[str]]] = []
    pipeline: list[list[str]] = []
    command: list[str] = []
    for token in tokens:
        if _token_quoted(token):
            command.append(token)
            continue
        if token in {"(", ")"}:
            continue
        if token in {"|", "|&"}:
            if command:
                pipeline.append(command)
                command = []
            continue
        if token and all(char in ";|&" for char in token):
            if command:
                pipeline.append(command)
                command = []
            if pipeline:
                pipelines.append(pipeline)
                pipeline = []
            continue
        command.append(token)
    if command:
        pipeline.append(command)
    if pipeline:
        pipelines.append(pipeline)
    return pipelines


def _extract_shell_groups(
    tokens: list[str],
) -> tuple[list[str], dict[str, list[str]]]:
    prefix = "__LTGROUP"
    joined = " ".join(tokens)
    while prefix in joined:
        prefix += "_"
    groups: dict[str, list[str]] = {}
    result: list[str] = []
    index = 0
    length = len(tokens)
    while index < length:
        token = tokens[index]
        if not _token_quoted(token) and token in {"(", "{"}:
            opener = token
            closer = ")" if opener == "(" else "}"
            depth = 1
            end = index + 1
            inner: list[str] = []
            while end < length:
                current = tokens[end]
                if not _token_quoted(current) and current in {"(", "{"}:
                    depth += 1
                    inner.append(current)
                elif not _token_quoted(current) and current in {")", "}"}:
                    depth -= 1
                    if depth == 0:
                        if current != closer:
                            raise _ShellParseError
                        break
                    inner.append(current)
                else:
                    inner.append(current)
                end += 1
            if depth != 0 or end >= length:
                raise _ShellParseError
            name = f"{prefix}{len(groups)}__"
            groups[name] = inner
            result.append(name)
            index = end + 1
            continue
        if not _token_quoted(token) and token in {")", "}"}:
            raise _ShellParseError
        result.append(token)
        index += 1
    return result, groups


def _analyze_shell_tokens(
    tokens: list[str],
    state: _ShellState,
    expansions: list[_ShellExpansion],
    depth: int,
    initial_stdin_tainted: bool,
    initial_unsafe: bool,
) -> _ShellAnalysis:
    if depth > _SHELL_MAX_DEPTH:
        return _ShellAnalysis(unsafe=True)
    try:
        compressed, groups = _extract_shell_groups(tokens)
    except _ShellParseError:
        return _ShellAnalysis(unsafe=True)
    pipelines = _split_shell_pipelines(compressed)
    unsafe = initial_unsafe
    script_stdout_tainted = False
    for pipeline in pipelines:
        pipeline_tainted = initial_stdin_tainted
        for raw_command in pipeline:
            command_unsafe, pipeline_tainted = _analyze_simple_shell_command(
                raw_command,
                state,
                expansions,
                groups,
                pipeline_tainted,
                depth,
            )
            if command_unsafe:
                unsafe = True
        if pipeline_tainted:
            script_stdout_tainted = True
    return _ShellAnalysis(
        unsafe=unsafe,
        stdout_tainted=script_stdout_tainted,
    )


def _analyze_shell_text(
    text: str,
    state: _ShellState,
    depth: int,
    initial_stdin_tainted: bool = False,
) -> _ShellAnalysis:
    if depth > _SHELL_MAX_DEPTH or len(text) > _SHELL_MAX_CHARS:
        return _ShellAnalysis(unsafe=True)
    try:
        prepared = _prepare_shell_text(
            text, state, depth, initial_stdin_tainted
        )
        tokens = _tokenize_shell(prepared.normalized)
    except (_ShellParseError, ValueError, RecursionError):
        return _ShellAnalysis(unsafe=True)
    return _analyze_shell_tokens(
        tokens,
        state,
        prepared.expansions,
        depth,
        initial_stdin_tainted,
        prepared.unsafe,
    )


def shell_command_risks(text: str) -> tuple[bool, bool]:
    """Return ``(unsafe_exfiltration, sensitive_read)`` for shell text."""
    if not text.strip():
        return False, False
    state = _ShellState()
    try:
        analysis = _analyze_shell_text(text, state, 0)
    except (_ShellParseError, ValueError, RecursionError):
        return True, True
    return analysis.unsafe, state.sensitive_read[0]


def shell_command_unsafe(text: str) -> bool:
    return shell_command_risks(text)[0]


def shell_command_reads_sensitive_file(text: str) -> bool:
    return shell_command_risks(text)[1]
