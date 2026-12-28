"""Bounded lexical shell side-effect analysis for live tool guards.

The analyzer works on shell command text only. It never opens referenced files,
resolves symlinks, executes commands, or stores raw values. It returns whether a
shell field is unsafe and builds safe findings for the live tool guard.
"""

from __future__ import annotations

import fnmatch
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
_SHELL_MAX_LOOP_ANALYSES = 64
_SHELL_ASSIGNMENT_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]*)$")
_SHELL_VARIABLE_RE = re.compile(
    r"\$([A-Za-z_][A-Za-z0-9_]*)|\$\{([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])?\}"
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
    {"<", ">", ">>", "<>", "<<", "<<<", ">|", "&>", "&>>", ">&", "<&"}
)
_SHELL_GLOB_SENSITIVE_CANDIDATES = (
    ".env",
    ".env.local",
    ".env.production",
    ".env.dev",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "credentials",
    "credentials.json",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
    "id_rsa",
    "id_ed25519",
    "key.pem",
    "cert.pem",
    "private.key",
    "bundle.p12",
    "bundle.pfx",
    ".aws/credentials",
)
_SHELL_COMPRESSOR_SUFFIXES = {
    "gzip": ".gz",
    "bzip2": ".bz2",
    "xz": ".xz",
}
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


def _extract_shell_heredocs(
    text: str,
) -> tuple[str, dict[str, _ShellHeredoc]]:
    prefix = "__LTHD"
    while prefix in text:
        prefix += "_"
    heredocs: dict[str, _ShellHeredoc] = {}
    pending: list[tuple[str, str, bool, bool]] = []
    pieces: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == "\\":
            pieces.append(text[index : index + 2])
            index += 2
            continue
        if char == "'":
            end = index + 1
            while end < length and text[end] != "'":
                end += 1
            if end >= length:
                raise _ShellParseError
            pieces.append(text[index : end + 1])
            index = end + 1
            continue
        if char == '"':
            end = index + 1
            while end < length:
                if text[end] == "\\" and end + 1 < length:
                    end += 2
                    continue
                if text[end] == '"':
                    break
                end += 1
            if end >= length:
                raise _ShellParseError
            pieces.append(text[index : end + 1])
            index = end + 1
            continue
        if char == "`":
            end = index + 1
            while end < length:
                if text[end] == "\\" and end + 1 < length:
                    end += 2
                    continue
                if text[end] == "`":
                    break
                end += 1
            if end >= length:
                raise _ShellParseError
            pieces.append(text[index : end + 1])
            index = end + 1
            continue
        if char == "$" and index + 1 < length and text[index + 1] == "(":
            end, _inner = _read_shell_paren(text, index + 1)
            if end is None:
                raise _ShellParseError
            pieces.append(text[index:end])
            index = end
            continue
        if char in "<>" and index + 1 < length and text[index + 1] == "(":
            end, _inner = _read_shell_paren(text, index + 1)
            if end is None:
                raise _ShellParseError
            pieces.append(text[index:end])
            index = end
            continue
        if char == "<" and index + 1 < length and text[index + 1] == "<":
            if index + 2 < length and text[index + 2] == "<":
                pieces.append("<<<")
                index += 3
                continue
            cursor = index + 2
            strip_tabs = False
            if cursor < length and text[cursor] == "-":
                strip_tabs = True
                cursor += 1
            while cursor < length and text[cursor] in " \t":
                cursor += 1
            if cursor >= length:
                raise _ShellParseError
            delimiter_chars: list[str] = []
            quoted = False
            while cursor < length:
                current = text[cursor]
                if current in " \t\r\n|&;<>()":
                    break
                if current == "'":
                    quoted = True
                    cursor += 1
                    while cursor < length and text[cursor] != "'":
                        if text[cursor] == "\n":
                            raise _ShellParseError
                        delimiter_chars.append(text[cursor])
                        cursor += 1
                    if cursor >= length:
                        raise _ShellParseError
                    cursor += 1
                    continue
                if current == '"':
                    quoted = True
                    cursor += 1
                    while cursor < length and text[cursor] != '"':
                        if text[cursor] == "\\" and cursor + 1 < length:
                            following = text[cursor + 1]
                            if following in {'"', "\\", "$", "`", "\n"}:
                                if following != "\n":
                                    delimiter_chars.append(following)
                                cursor += 2
                                continue
                        if text[cursor] == "\n":
                            raise _ShellParseError
                        delimiter_chars.append(text[cursor])
                        cursor += 1
                    if cursor >= length:
                        raise _ShellParseError
                    cursor += 1
                    continue
                if current == "\\":
                    quoted = True
                    cursor += 1
                    if cursor >= length or text[cursor] == "\n":
                        raise _ShellParseError
                    delimiter_chars.append(text[cursor])
                    cursor += 1
                    continue
                if current in "$`":
                    raise _ShellParseError
                delimiter_chars.append(current)
                cursor += 1
            delimiter = "".join(delimiter_chars)
            if not delimiter:
                raise _ShellParseError
            placeholder = f"{prefix}{len(heredocs)}__"
            heredocs[placeholder] = _ShellHeredoc("", quoted, strip_tabs)
            pending.append((placeholder, delimiter, quoted, strip_tabs))
            pieces.append("<<" + placeholder)
            index = cursor
            continue
        if char == "\n":
            pieces.append("\n")
            index += 1
            if pending:
                for placeholder, delimiter, quoted, strip_tabs in pending:
                    body_lines: list[str] = []
                    found = False
                    while index < length:
                        line_end = text.find("\n", index)
                        if line_end == -1:
                            raw_line = text[index:]
                            index = length
                        else:
                            raw_line = text[index:line_end]
                            index = line_end + 1
                        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
                        compare = line.lstrip("\t") if strip_tabs else line
                        if compare == delimiter:
                            found = True
                            break
                        body_lines.append(compare if strip_tabs else line)
                    if not found:
                        raise _ShellParseError
                    heredocs[placeholder] = _ShellHeredoc(
                        "\n".join(body_lines), quoted, strip_tabs
                    )
                pending = []
            continue
        pieces.append(char)
        index += 1
    if pending:
        raise _ShellParseError
    return "".join(pieces), heredocs


def _scan_heredoc_substitutions(body: str) -> list[_ShellSpan]:
    spans: list[_ShellSpan] = []
    index = 0
    length = len(body)
    while index < length:
        char = body[index]
        if char == "\\":
            index += 2
            continue
        if char == "$" and index + 1 < length and body[index + 1] == "(":
            end, inner = _read_shell_paren(body, index + 1)
            if end is None:
                raise _ShellParseError
            spans.append(_ShellSpan(index, end, body[index:end], inner))
            index = end
            continue
        if char == "`":
            end = index + 1
            inner_chars: list[str] = []
            closed = False
            while end < length:
                current = body[end]
                if current == "\\" and end + 1 < length:
                    following = body[end + 1]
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
                _ShellSpan(index, end + 1, body[index : end + 1], "".join(inner_chars))
            )
            index = end + 1
            continue
        index += 1
    return spans


def _analyze_heredoc_expansions(
    heredoc: _ShellHeredoc,
    state: _ShellState,
    depth: int,
    initial_stdin_tainted: bool,
) -> tuple[bool, bool]:
    if depth > _SHELL_MAX_DEPTH or len(heredoc.body) > _SHELL_MAX_CHARS:
        return True, True
    if heredoc.quoted:
        return False, False
    try:
        spans = _scan_heredoc_substitutions(heredoc.body)
    except _ShellParseError:
        return True, True
    if len(spans) > state.budget[0]:
        return True, True
    state.budget[0] -= len(spans)
    unsafe = False
    tainted = False
    for match in _SHELL_VARIABLE_RE.finditer(heredoc.body):
        name = match.group(1) or match.group(2)
        if name in state.tainted_variables:
            tainted = True
    for span in spans:
        child = state.child()
        inner = _analyze_shell_text(
            span.inner, child, depth + 1, initial_stdin_tainted
        )
        state.tainted_files.update(child.tainted_files)
        if inner.unsafe:
            unsafe = True
        if inner.stdout_tainted:
            tainted = True
    return unsafe, tainted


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
    io_number: bool

    def __new__(
        cls, value: str, *, quoted: bool = False, io_number: bool = False
    ) -> "_ShellToken":
        token = super().__new__(cls, value)
        token.quoted = quoted
        token.io_number = io_number
        return token


def _token_quoted(token: str) -> bool:
    return bool(getattr(token, "quoted", False))


def _token_io_number(token: str) -> bool:
    return bool(getattr(token, "io_number", False))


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
        if char in "()":
            tokens.append(_ShellToken(char, quoted=False))
            index += 1
            continue
        if char in _SHELL_OPERATOR_CHARS:
            end = index + 1
            while (
                end < length
                and text[end] in _SHELL_OPERATOR_CHARS
                and text[end] not in "()"
            ):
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
            if char == "$" and index + 1 < length and text[index + 1] in {"'", '"'}:
                quote = text[index + 1]
                started = True
                index += 1
                if quote == '"':
                    # Locale double quotes: strip the marker and parse normally.
                    continue
                quoted = True
                index += 1
                closed = False
                while index < length:
                    current = text[index]
                    if current == "'":
                        closed = True
                        index += 1
                        break
                    if current == "\\" and index + 1 < length:
                        following = text[index + 1]
                        if following in "ntrabvf\\'\"?":
                            chars.append(
                                {
                                    "n": "\n",
                                    "t": "\t",
                                    "r": "\r",
                                    "a": "\a",
                                    "b": "\b",
                                    "f": "\f",
                                    "v": "\v",
                                }.get(following, following)
                            )
                            index += 2
                            continue
                        if following == "x":
                            digits = text[index + 2 : index + 4]
                            if len(digits) == 2 and all(
                                digit in "0123456789abcdefABCDEF"
                                for digit in digits
                            ):
                                chars.append(chr(int(digits, 16)))
                                index += 4
                                continue
                        if following in "01234567":
                            digits = ""
                            end_index = index + 1
                            while (
                                end_index < length
                                and len(digits) < 3
                                and text[end_index] in "01234567"
                            ):
                                digits += text[end_index]
                                end_index += 1
                            chars.append(chr(int(digits, 8)))
                            index = end_index
                            continue
                        chars.append("\\" + following)
                        index += 2
                        continue
                    chars.append(current)
                    index += 1
                if not closed:
                    raise _ShellParseError
                continue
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
            value = "".join(chars)
            is_io_number = (
                not quoted
                and bool(value)
                and value.isdigit()
                and index < length
                and text[index] in "<>"
            )
            tokens.append(
                _ShellToken(value, quoted=quoted, io_number=is_io_number)
            )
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


def _has_shell_glob(text: str) -> bool:
    raw = _shell_path_text(text).replace("\\", "/")
    return bool(raw) and any(char in raw for char in "*?[")


def _glob_matches_name(pattern: str, candidate: str) -> bool:
    if candidate.startswith(".") and not pattern.startswith("."):
        return False
    return fnmatch.fnmatchcase(candidate, pattern)


def _brace_replacements(inner: str) -> list[str] | None:
    if "," in inner:
        return inner.split(",")
    match = re.fullmatch(r"(-?\d+)\.\.(-?\d+)(?:\.\.(-?\d+))?", inner)
    if match is not None:
        start = int(match.group(1))
        end = int(match.group(2))
        step = int(match.group(3) or (1 if start <= end else -1))
        if step == 0:
            return None
        values: list[str] = []
        current = start
        while (step > 0 and current <= end) or (step < 0 and current >= end):
            values.append(str(current))
            if len(values) >= 64:
                break
            current += step
        return values
    return None


def _expand_shell_braces(text: str, limit: int = 64) -> list[str] | None:
    results = [text]
    changed = False
    for _ in range(8):
        next_results: list[str] = []
        local_changed = False
        for item in results:
            match = None
            for candidate in re.finditer(r"\{([^{}]*)\}", item):
                if _brace_replacements(candidate.group(1)) is not None:
                    match = candidate
                    break
            if match is None:
                next_results.append(item)
                continue
            replacements = _brace_replacements(match.group(1))
            assert replacements is not None
            local_changed = True
            for replacement in replacements:
                next_results.append(
                    item[: match.start()] + replacement + item[match.end() :]
                )
                if len(next_results) >= limit:
                    break
            if len(next_results) >= limit:
                break
        results = next_results
        changed = changed or local_changed
        if not local_changed or len(results) >= limit:
            break
    return results if changed else None


def _has_shell_brace_expansion(text: str) -> bool:
    return _expand_shell_braces(text) is not None


def _glob_to_shell_sample(pattern: str) -> str:
    output: list[str] = []
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == "*":
            output.append("x")
            index += 1
            continue
        if char == "?":
            output.append("x")
            index += 1
            continue
        if char == "[":
            end = pattern.find("]", index + 1)
            if end == -1:
                output.append(char)
                index += 1
                continue
            content = pattern[index + 1 : end]
            if content.startswith(("!", "^")) or not content:
                output.append("x")
            else:
                output.append(content[0])
            index = end + 1
            continue
        output.append(char)
        index += 1
    return "".join(output)


def _glob_pattern_matches_sensitive(
    pattern: str, *, ignore_case: bool = False
) -> bool:
    folded = pattern.lower() if ignore_case else pattern
    pattern_basename = folded.rsplit("/", 1)[-1]
    for candidate in _SHELL_GLOB_SENSITIVE_CANDIDATES:
        if not is_sensitive_path(PurePosixPath(candidate)):
            continue
        value = candidate.lower() if ignore_case else candidate
        candidate_basename = value.rsplit("/", 1)[-1]
        if fnmatch.fnmatchcase(value, folded):
            return True
        if fnmatch.fnmatchcase(candidate_basename, pattern_basename):
            return True
    sample = _glob_to_shell_sample(pattern)
    if sample != pattern:
        checked = sample.lower() if ignore_case else sample
        if is_sensitive_path(PurePosixPath(checked)):
            return True
    return False


def _shell_glob_matches_sensitive(text: str) -> bool:
    raw = _shell_path_text(text).replace("\\", "/")
    if raw.startswith("./"):
        raw = raw[2:]
    if not raw or "://" in raw:
        return False
    return _glob_pattern_matches_sensitive(raw)


def _shell_glob_matches_tainted(text: str, tainted_files: set[str]) -> bool:
    raw = _shell_path_text(text).replace("\\", "/")
    if not raw or not tainted_files:
        return False
    normalized_pattern = os.path.normpath(raw) if not raw.startswith("~") else raw
    for path in tainted_files:
        if fnmatch.fnmatchcase(path, raw):
            return True
        if fnmatch.fnmatchcase(path, normalized_pattern):
            return True
        if "/" not in raw and fnmatch.fnmatchcase(PurePosixPath(path).name, raw):
            return True
    return False


def _is_sensitive_shell_path(text: str) -> bool:
    raw = _shell_path_text(text)
    if not raw or raw in _SHELL_STDIN_PATHS or "://" in raw or raw.endswith("/"):
        return False
    brace_expansions = _expand_shell_braces(raw)
    if brace_expansions is not None:
        return any(_is_sensitive_shell_path(item) for item in brace_expansions)
    if _has_shell_glob(raw):
        return _shell_glob_matches_sensitive(raw)
    path = Path(raw.replace("\\", "/"))
    return is_sensitive_path(path)


def _is_sensitive_or_tainted_shell_file(text: str, tainted_files: set[str]) -> bool:
    raw = _shell_path_text(text)
    brace_expansions = _expand_shell_braces(raw)
    if brace_expansions is not None:
        return any(
            _is_sensitive_or_tainted_shell_file(item, tainted_files)
            for item in brace_expansions
        )
    if _has_shell_glob(raw):
        return _shell_glob_matches_sensitive(raw) or _shell_glob_matches_tainted(
            raw, tainted_files
        )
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


def _is_archive_directory_root(text: str) -> bool:
    raw = _shell_path_text(text)
    return raw in {".", "./", "..", "../", "/"} or raw.endswith("/")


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


def _parse_shell_redirects(tokens: list[str]) -> _ShellRedirects | None:
    argv: list[str] = []
    inputs: list[tuple[int, str]] = []
    outputs: list[tuple[int, str]] = []
    here_strings: list[tuple[int, str]] = []
    heredocs: list[tuple[int, str]] = []
    dup_inputs: list[tuple[int, int]] = []
    dup_outputs: list[tuple[int, int]] = []
    closes: list[int] = []
    index = 0
    length = len(tokens)
    while index < length:
        token = tokens[index]
        fd: int | None = None
        if (
            _token_io_number(token)
            and index + 1 < length
            and not _token_quoted(tokens[index + 1])
            and tokens[index + 1] in _SHELL_REDIRECT_OPS
        ):
            fd = int(token)
            index += 1
            token = tokens[index]
        if not _token_quoted(token) and token in _SHELL_REDIRECT_OPS:
            if index + 1 >= length:
                return None
            target = tokens[index + 1]
            if token in {"<", "<>"}:
                inputs.append((0 if fd is None else fd, target))
            elif token == "<<<":
                here_strings.append((0 if fd is None else fd, target))
            elif token == "<<":
                heredocs.append((0 if fd is None else fd, target))
            elif token == "<&":
                if (
                    not _token_quoted(target)
                    and target.isdigit()
                ):
                    dup_inputs.append((0 if fd is None else fd, int(target)))
                elif target == "-":
                    closes.append(0 if fd is None else fd)
                else:
                    return None
            elif token == ">&":
                if not _token_quoted(target) and target.isdigit():
                    dup_outputs.append((1 if fd is None else fd, int(target)))
                elif target == "-":
                    closes.append(1 if fd is None else fd)
                else:
                    outputs.append((1 if fd is None else fd, target))
            elif token in {">", ">>", ">|", "&>", "&>>"}:
                outputs.append((1 if fd is None else fd, target))
            else:
                return None
            index += 2
            continue
        argv.append(token)
        index += 1
    return _ShellRedirects(
        argv, inputs, outputs, here_strings, heredocs, dup_inputs, dup_outputs, closes
    )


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


def _nested_shell_script(
    words: list[_ShellWord],
) -> tuple[int, _ShellWord] | None:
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
                if index + 1 < len(words):
                    return index + 1, words[index + 1]
                return None
            if text in {"-o", "+o", "-O", "+O", "--rcfile", "--init-file"}:
                index += 2
                continue
            index += 1
            continue
        return None
    return None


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


def _prepare_redirect_effects(
    parsed: _ShellRedirects,
    state: _ShellState,
    expansions: list[_ShellExpansion],
    heredocs: dict[str, _ShellHeredoc],
    depth: int,
    pipeline_tainted: bool,
) -> tuple[
    dict[int, bool],
    list[_ShellWord],
    list[tuple[int, _ShellWord]],
    list[tuple[int, _ShellWord]],
    list[tuple[int, _ShellHeredoc, bool]],
    bool,
]:
    input_pairs = [
        (fd, _make_shell_word(token, state, expansions))
        for fd, token in parsed.inputs
    ]
    output_words = [
        _make_shell_word(token, state, expansions)
        for _fd, token in parsed.outputs
    ]
    here_pairs = [
        (fd, _make_shell_word(token, state, expansions))
        for fd, token in parsed.here_strings
    ]
    heredoc_pairs: list[tuple[int, _ShellHeredoc, bool]] = []
    redirect_unsafe = False
    for fd, placeholder in parsed.heredocs:
        heredoc = heredocs.get(placeholder)
        if heredoc is None:
            redirect_unsafe = True
            continue
        heredoc_unsafe, heredoc_tainted = _analyze_heredoc_expansions(
            heredoc, state, depth, pipeline_tainted
        )
        if heredoc_unsafe:
            redirect_unsafe = True
        heredoc_pairs.append((fd, heredoc, heredoc_tainted))
    local_fds = dict(state.fds)
    if pipeline_tainted:
        local_fds[0] = True
    for fd, word in input_pairs:
        tainted = word.tainted or _is_sensitive_or_tainted_shell_file(
            word.text, state.tainted_files
        )
        if tainted:
            state.sensitive_read[0] = True
        local_fds[fd] = tainted
    for fd, word in here_pairs:
        if word.tainted:
            local_fds[fd] = True
    for fd, _heredoc, heredoc_tainted in heredoc_pairs:
        if heredoc_tainted:
            local_fds[fd] = True
    for fd, source_fd in parsed.dup_inputs:
        local_fds[fd] = local_fds.get(source_fd, False)
    for fd in parsed.closes:
        local_fds[fd] = False
    for fd, tainted in local_fds.items():
        if tainted and fd > 0:
            state.tainted_files.add(f"/dev/fd/{fd}")
            state.tainted_files.add(f"/proc/self/fd/{fd}")
    return (
        local_fds,
        output_words,
        input_pairs,
        here_pairs,
        heredoc_pairs,
        redirect_unsafe,
    )


def _extract_static_shell_output(inner: str) -> str | None:
    if len(inner) > _SHELL_MAX_CHARS:
        return None
    try:
        tokens = _tokenize_shell(inner)
    except (_ShellParseError, ValueError, RecursionError):
        return None
    if not tokens:
        return None
    for token in tokens:
        if not _token_quoted(token) and token in _SHELL_OPERATOR_CHARS:
            return None
        if not _token_quoted(token) and any(ch in "|&;<>()" for ch in token):
            return None
    name = _shell_basename(str(tokens[0]))
    if name == "echo":
        parts = [str(token) for token in tokens[1:]]
        while parts and parts[0] in {"-n", "-e", "-E"}:
            parts = parts[1:]
        if any(any(ch in part for ch in ("$", "`")) for part in parts):
            return None
        return " ".join(parts)
    if name == "printf":
        if len(tokens) < 2 or len(tokens) > 2:
            return None
        fmt = str(tokens[1])
        if "%" in fmt or any(ch in fmt for ch in ("$", "`")):
            return None
        return fmt.replace("\\n", "\n").replace("\\t", "\t").replace("\\\\", "\\")
    return None


def _taint_shell_positionals(
    script: str, operands: list[_ShellWord], child: _ShellState
) -> str:
    tainted_positions = {
        position
        for position, word in enumerate(operands)
        if word.tainted
        or _is_sensitive_or_tainted_shell_file(word.text, child.tainted_files)
    }
    if not tainted_positions:
        return script
    prefix = "__LTPOS"
    while prefix in script or any(name.startswith(prefix) for name in child.variables):
        prefix += "_"
    for position in sorted(tainted_positions):
        variable = f"{prefix}{position}"
        value = f"__LTARG{position}__"
        while value in child.tainted_files or value in script:
            value += "_"
        child.variables[variable] = value
        child.tainted_variables.add(variable)
        child.tainted_files.add(value)
        script = re.sub(
            rf"\$(?:\{{{position}\}}|{position}(?![0-9]))",
            f"${{{variable}}}",
            script,
        )
    if any(position >= 1 for position in tainted_positions):
        variable = f"{prefix}ALL"
        child.variables[variable] = f"{prefix}VALUE"
        child.tainted_variables.add(variable)
        child.tainted_files.add(f"{prefix}VALUE")
        script = re.sub(
            r"\$(?:\{[@*]\}|[@*])", f"${{{variable}}}", script
        )
    return script


def _analyze_injected_shell_command(
    tokens: list[str],
    state: _ShellState,
    expansions: list[_ShellExpansion],
    groups: dict[str, list[str]],
    pipeline_tainted: bool,
    depth: int,
) -> tuple[bool, bool]:
    if depth > _SHELL_MAX_DEPTH:
        return True, False
    raw_tokens = [_ShellToken(token, quoted=True) for token in tokens]
    return _analyze_simple_shell_command(
        raw_tokens,
        state,
        expansions,
        groups,
        {},
        pipeline_tainted,
        depth,
    )


def _xargs_analyze(
    words: list[_ShellWord],
    stdin_tainted: bool,
    state: _ShellState,
    expansions: list[_ShellExpansion],
    groups: dict[str, list[str]],
    depth: int,
) -> tuple[bool, bool]:
    if depth >= _SHELL_MAX_DEPTH:
        return True, False
    args = words[1:]
    index = 0
    replace: str | None = None
    items_tainted = stdin_tainted
    while index < len(args):
        word = args[index]
        text = word.text
        if text == "--":
            index += 1
            break
        if text.startswith("--"):
            if "=" in text:
                option, value = text.split("=", 1)
                inline = True
            else:
                option, value = text, None
                inline = False
            if option == "--arg-file":
                if not inline:
                    if index + 1 >= len(args):
                        return True, False
                    index += 1
                    value = args[index].text
                if value is None or args[index].tainted or _is_sensitive_or_tainted_shell_file(
                    value, state.tainted_files
                ):
                    items_tainted = True
            elif option == "--replace":
                replace = value if inline and value else "{}"
            elif option in {
                "--max-args",
                "--max-procs",
                "--max-chars",
                "--max-lines",
                "--delimiter",
                "--eof",
                "--process-slot-var",
            } and not inline:
                if index + 1 >= len(args):
                    return True, False
                index += 1
            index += 1
            continue
        if text.startswith("-") and text != "-":
            if text == "-I":
                if index + 1 >= len(args):
                    return True, False
                index += 1
                if args[index].tainted:
                    return True, False
                replace = args[index].text or "{}"
            elif text == "-i":
                replace = "{}"
                if index + 1 < len(args) and args[index + 1].text == "{}":
                    index += 1
            elif text.startswith(("-I", "-i")):
                replace = text[2:] or "{}"
            elif text == "-a":
                if index + 1 >= len(args):
                    return True, False
                index += 1
                arg_file = args[index]
                if arg_file.tainted or _is_sensitive_or_tainted_shell_file(
                    arg_file.text, state.tainted_files
                ):
                    items_tainted = True
            elif text.startswith("-a") and len(text) > 2:
                if word.tainted or _is_sensitive_or_tainted_shell_file(
                    text[2:], state.tainted_files
                ):
                    items_tainted = True
            elif text in {"-d", "-E", "-L", "-l", "-n", "-P", "-s"}:
                if index + 1 >= len(args):
                    return True, False
                index += 1
            elif text.startswith(("-d", "-E", "-L", "-l", "-n", "-P", "-s")) and len(text) > 2:
                pass
            index += 1
            continue
        break
    target_words = args[index:]
    if any(word.tainted for word in target_words):
        return True, False
    if not target_words:
        target_words = [_ShellWord("echo")]
    child = state.child()
    item_token = (
        _new_tainted_placeholder(child, expansions, "__LTXARG")
        if items_tainted
        else "__LTXARGITEM__"
    )
    target_tokens: list[str] = []
    if replace is not None:
        for word in target_words:
            text = word.text
            if replace and replace in text:
                text = text.replace(replace, item_token)
            target_tokens.append(text)
    else:
        target_tokens = [word.text for word in target_words]
        if items_tainted:
            target_tokens.append(item_token)
    target_unsafe, target_stdout = _analyze_injected_shell_command(
        target_tokens, child, expansions, groups, False, depth + 1
    )
    state.tainted_files.update(child.tainted_files)
    state.sensitive_read[0] = state.sensitive_read[0] or child.sensitive_read[0]
    return target_unsafe, target_stdout


def _find_pattern_may_match(
    pattern_text: str,
    tainted_files: set[str],
    regex_mode: bool,
    ignore_case: bool = False,
) -> bool:
    pattern = _shell_path_text(pattern_text)
    if not pattern:
        return False
    if regex_mode:
        try:
            flags = re.IGNORECASE if ignore_case else 0
            for candidate in _SHELL_GLOB_SENSITIVE_CANDIDATES:
                if is_sensitive_path(PurePosixPath(candidate)) and re.search(
                    pattern, candidate, flags
                ):
                    return True
            return any(
                re.search(pattern, path, flags) for path in tainted_files
            )
        except re.error:
            return True
    if _glob_pattern_matches_sensitive(pattern, ignore_case=ignore_case):
        return True
    folded_pattern = pattern.lower() if ignore_case else pattern
    pattern_basename = folded_pattern.rsplit("/", 1)[-1]

    def _matches(candidate: str) -> bool:
        value = candidate.lower() if ignore_case else candidate
        return _glob_matches_name(folded_pattern, value) or _glob_matches_name(
            pattern_basename, value.rsplit("/", 1)[-1]
        )

    return any(_matches(path) for path in tainted_files)


def _find_analyze(
    words: list[_ShellWord],
    stdin_tainted: bool,
    state: _ShellState,
    expansions: list[_ShellExpansion],
    groups: dict[str, list[str]],
    depth: int,
) -> tuple[bool, bool]:
    if depth >= _SHELL_MAX_DEPTH:
        return True, False
    args = words[1:]
    index = 0
    while index < len(args):
        text = args[index].text
        if text == "--":
            index += 1
            break
        if text in {"-L", "-H", "-P"}:
            index += 1
            continue
        if text.startswith("-D"):
            if text == "-D":
                if index + 1 >= len(args):
                    return True, False
                index += 2
            else:
                index += 1
            continue
        if text.startswith("-O"):
            if text == "-O":
                if index + 1 >= len(args):
                    return True, False
                index += 2
            else:
                index += 1
            continue
        break
    roots: list[_ShellWord] = []
    while index < len(args):
        text = args[index].text
        if text.startswith("-") or text in {"!", "(", ")", ","}:
            break
        roots.append(args[index])
        index += 1
    found_tainted = any(
        word.tainted
        or _is_sensitive_or_tainted_shell_file(word.text, state.tainted_files)
        for word in roots
    )
    unsafe = False
    exec_stdout = False
    while index < len(args):
        word = args[index]
        text = word.text
        if text in {
            "-name",
            "-iname",
            "-path",
            "-ipath",
            "-wholename",
            "-iwholename",
            "-lname",
            "-ilname",
        }:
            if index + 1 >= len(args):
                return True, False
            pattern = args[index + 1]
            if pattern.tainted or _find_pattern_may_match(
                pattern.text,
                state.tainted_files,
                False,
                ignore_case=text.startswith("-i"),
            ):
                found_tainted = True
            index += 2
            continue
        if text in {"-regex", "-iregex"}:
            if index + 1 >= len(args):
                return True, False
            pattern = args[index + 1]
            if pattern.tainted or _find_pattern_may_match(
                pattern.text,
                state.tainted_files,
                True,
                ignore_case=text == "-iregex",
            ):
                found_tainted = True
            index += 2
            continue
        if text in {"-exec", "-execdir", "-ok", "-okdir"}:
            index += 1
            exec_words: list[_ShellWord] = []
            terminated = False
            while index < len(args):
                if args[index].text in {";", "+"}:
                    index += 1
                    terminated = True
                    break
                exec_words.append(args[index])
                index += 1
            if not terminated or not exec_words:
                return True, False
            child = state.child()
            token: str | None = None
            if found_tainted:
                token = _new_tainted_placeholder(child, expansions, "__LTFIND")
            target_tokens: list[str] = []
            for exec_word in exec_words:
                current = exec_word.text
                if token is not None and "{}" in current:
                    target_tokens.append(current.replace("{}", token))
                    continue
                if exec_word.tainted:
                    if token is None:
                        token = _new_tainted_placeholder(
                            child, expansions, "__LTFIND"
                        )
                    target_tokens.append(token)
                    continue
                target_tokens.append(current)
            target_unsafe, target_stdout = _analyze_injected_shell_command(
                target_tokens,
                child,
                expansions,
                groups,
                stdin_tainted,
                depth + 1,
            )
            state.tainted_files.update(child.tainted_files)
            state.sensitive_read[0] = state.sensitive_read[0] or child.sensitive_read[0]
            if target_unsafe:
                unsafe = True
            if target_stdout:
                exec_stdout = True
            continue
        index += 1
    return unsafe, found_tainted or exec_stdout


def _mark_encoder_output_files(
    name: str, words: list[_ShellWord], state: _ShellState
) -> None:
    args = [word.text for word in words[1:]]
    if name == "dd":
        for text in args:
            if text.startswith("of="):
                _mark_tainted_path(text[3:], state)
        return
    if name == "openssl":
        index = 0
        while index < len(args):
            text = args[index]
            if text in {"-out", "--out"}:
                if index + 1 < len(args):
                    _mark_tainted_path(args[index + 1], state)
                index += 2
                continue
            if text.startswith(("-out=", "--out=")):
                _mark_tainted_path(text.split("=", 1)[1], state)
            index += 1
        return
    if name in _SHELL_COMPRESSOR_SUFFIXES:
        suffix = _SHELL_COMPRESSOR_SUFFIXES[name]
        stdout_mode = False
        decompress = False
        operands: list[str] = []
        index = 0
        while index < len(args):
            text = args[index]
            if text == "--":
                operands.extend(args[index + 1 :])
                break
            if text.startswith("--"):
                option, equals, value = text.partition("=")
                if option == "--suffix":
                    if equals:
                        suffix = value
                    elif index + 1 < len(args):
                        index += 1
                        suffix = args[index]
                elif option in {"--decompress", "--uncompress"}:
                    decompress = True
                elif option in {
                    "--stdout",
                    "--to-stdout",
                    "--test",
                    "--list",
                }:
                    stdout_mode = True
            elif text.startswith("-") and len(text) > 1:
                letters = text[1:]
                position = 0
                while position < len(letters):
                    letter = letters[position]
                    if letter in {"c", "t", "l"}:
                        stdout_mode = True
                    elif letter == "d":
                        decompress = True
                    elif letter == "S":
                        rest = letters[position + 1 :]
                        if rest:
                            suffix = rest
                        elif index + 1 < len(args):
                            index += 1
                            suffix = args[index]
                        break
                    position += 1
            else:
                operands.append(text)
            index += 1
        if stdout_mode:
            return
        for operand in operands:
            if not operand or operand.startswith("-") or _is_stdin_shell_path(operand):
                continue
            if decompress:
                if operand.endswith(suffix) and len(operand) > len(suffix):
                    _mark_tainted_path(operand[: -len(suffix)], state)
            else:
                _mark_tainted_path(operand + suffix, state)
        return
    if name == "tar":
        create = False
        archive: str | None = None
        index = 0
        if (
            args
            and not args[0].startswith("-")
            and args[0].isalpha()
            and any(letter in "cru" for letter in args[0])
        ):
            old_style = args[0]
            index = 1
            position = 0
            while position < len(old_style):
                letter = old_style[position]
                if letter in "cru":
                    create = True
                if letter == "f":
                    rest = old_style[position + 1 :]
                    if rest:
                        archive = rest
                    elif index < len(args):
                        archive = args[index]
                        index += 1
                    break
                if letter in "bCFHIKLNTXg":
                    if position == len(old_style) - 1 and index < len(args):
                        index += 1
                    break
                position += 1
        while index < len(args):
            text = args[index]
            if text == "--":
                break
            if text.startswith("--"):
                option, equals, value = text.partition("=")
                if option in {"--create", "--append", "--update"}:
                    create = True
                elif option == "--file":
                    if equals:
                        archive = value
                    elif index + 1 < len(args):
                        index += 1
                        archive = args[index]
                elif option in {
                    "--directory",
                    "--exclude",
                    "--files-from",
                    "--transform",
                    "--owner",
                    "--group",
                    "--mode",
                } and not equals:
                    if index + 1 < len(args):
                        index += 1
            elif text.startswith("-") and len(text) > 1:
                letters = text[1:]
                position = 0
                while position < len(letters):
                    letter = letters[position]
                    if letter in "cru":
                        create = True
                    if letter == "f":
                        rest = letters[position + 1 :]
                        if rest:
                            archive = rest
                        elif index + 1 < len(args):
                            index += 1
                            archive = args[index]
                        break
                    if letter in "bCFHIKLNTXg":
                        rest = letters[position + 1 :]
                        if not rest and index + 1 < len(args):
                            index += 1
                        break
                    position += 1
            index += 1
        if create and archive and archive != "-":
            _mark_tainted_path(archive, state)
        return
    if name == "zip":
        archive: str | None = None
        index = 0
        zip_value_short = frozenset("bnPtxiO")
        zip_value_long = {
            "--password",
            "--exclude",
            "--include",
            "--temp-path",
            "--suffixes",
            "--test",
            "--output-file",
        }
        while index < len(args):
            text = args[index]
            if text == "--":
                if index + 1 < len(args):
                    archive = args[index + 1]
                break
            if text.startswith("--"):
                option, equals, _value = text.partition("=")
                if option in zip_value_long and not equals:
                    index += 2
                    continue
                index += 1
                continue
            if text.startswith("-") and text != "-":
                if text.startswith("-tt"):
                    index += 1 if len(text) > 3 else 2
                    continue
                if text.startswith("-t"):
                    index += 1 if len(text) > 2 else 2
                    continue
                letters = text[1:]
                consumed_next = False
                for position, letter in enumerate(letters):
                    if letter not in zip_value_short:
                        continue
                    rest = letters[position + 1 :]
                    if not rest:
                        index += 1
                        consumed_next = True
                    break
                index += 1 if consumed_next else 1
                continue
            if (
                archive is None
                and _has_shell_glob(text)
                and any(
                    not arg.startswith("-") and not _has_shell_glob(arg)
                    for arg in args[index + 1 :]
                )
            ):
                index += 1
                continue
            if archive is None:
                archive = text
                break
            index += 1
        if archive and archive != "-":
            _mark_tainted_path(archive, state)
        return
    if name == "7z":
        positionals: list[str] = []
        for text in args:
            if text.startswith("-") and text != "-":
                continue
            positionals.append(text)
            if len(positionals) >= 2:
                break
        if len(positionals) >= 2 and positionals[0].lower() in {"a", "u"}:
            _mark_tainted_path(positionals[1], state)
        return
    if name == "xxd":
        positionals: list[str] = []
        value_options = {
            "-c",
            "-g",
            "-l",
            "-s",
            "-o",
            "-n",
            "-cols",
            "-groupsize",
            "-len",
            "-seek",
            "-name",
        }
        index = 0
        while index < len(args):
            text = args[index]
            if text == "--":
                positionals.extend(args[index + 1 :])
                break
            if text in value_options:
                index += 2
                continue
            if text.startswith("-") and text != "-":
                index += 1
                continue
            positionals.append(text)
            index += 1
        if len(positionals) >= 2:
            _mark_tainted_path(positionals[1], state)


def _handle_stdout_redirects(
    output_words: list[_ShellWord],
    expansions: list[_ShellExpansion],
    state: _ShellState,
    depth: int,
    unsafe: bool,
) -> bool:
    if not output_words:
        return unsafe
    if any(_is_dev_network_path(word.text) for word in output_words):
        unsafe = True
    if _process_output_unsafe(output_words, expansions, state, depth, True):
        unsafe = True
    _mark_shell_output_files(output_words, state)
    return unsafe


def _analyze_source_words(
    words: list[_ShellWord],
    state: _ShellState,
    expansions: list[_ShellExpansion],
    heredoc_pairs: list[tuple[int, _ShellHeredoc, bool]],
    here_pairs: list[tuple[int, _ShellWord]],
    pipeline_tainted: bool,
    depth: int,
) -> tuple[bool, bool]:
    unsafe = False
    base_stdout = False
    operands = [
        word
        for word in words[1:]
        if word.text == "-" or not word.text.startswith("-")
    ]
    if not operands:
        return False, False
    for word in operands:
        process_handled = False
        for expansion in expansions:
            if expansion.placeholder not in word.text:
                continue
            if not expansion.raw.startswith(("<(", ">(")):
                continue
            process_handled = True
            if expansion.output_tainted:
                unsafe = True
            static_script = _extract_static_shell_output(expansion.inner)
            if static_script is None:
                unsafe = True
                continue
            analysis = _analyze_shell_text(
                static_script, state, depth + 1, pipeline_tainted
            )
            if analysis.unsafe:
                unsafe = True
            if analysis.stdout_tainted:
                base_stdout = True
            break
        if process_handled:
            continue
        if any(expansion.placeholder in word.text for expansion in expansions):
            unsafe = True
            continue
        if word.tainted:
            unsafe = True
            continue
        raw = _shell_path_text(word.text)
        if _is_stdin_shell_path(word.text) or raw == "-":
            analyzed = False
            for fd, heredoc, _heredoc_tainted in heredoc_pairs:
                if fd != 0:
                    continue
                if not heredoc.quoted:
                    try:
                        if _scan_heredoc_substitutions(heredoc.body):
                            unsafe = True
                    except _ShellParseError:
                        unsafe = True
                analysis = _analyze_shell_text(
                    heredoc.body, state, depth + 1, pipeline_tainted
                )
                if analysis.unsafe:
                    unsafe = True
                if analysis.stdout_tainted:
                    base_stdout = True
                analyzed = True
            for fd, here_word in here_pairs:
                if fd != 0:
                    continue
                if here_word.tainted or any(
                    expansion.placeholder in here_word.text
                    for expansion in expansions
                ):
                    unsafe = True
                else:
                    analysis = _analyze_shell_text(
                        here_word.text, state, depth + 1, pipeline_tainted
                    )
                    if analysis.unsafe:
                        unsafe = True
                    if analysis.stdout_tainted:
                        base_stdout = True
                analyzed = True
            if not analyzed:
                unsafe = True
            continue
        if _has_shell_glob(raw) or _has_shell_brace_expansion(raw):
            tainted_glob = _shell_glob_matches_tainted(raw, state.tainted_files)
            if _shell_glob_matches_sensitive(raw) or tainted_glob:
                state.sensitive_read[0] = True
            # A glob or brace expansion can select any file; do not execute it.
            unsafe = True
            continue
        if _is_sensitive_shell_path(word.text):
            state.sensitive_read[0] = True
            continue
        normalized = _normalize_shell_path(word.text)
        if normalized and normalized in state.tainted_files:
            state.sensitive_read[0] = True
            unsafe = True
    return unsafe, base_stdout


def _analyze_simple_shell_command(
    raw_tokens: list[str],
    state: _ShellState,
    expansions: list[_ShellExpansion],
    groups: dict[str, list[str]],
    heredocs: dict[str, _ShellHeredoc],
    pipeline_tainted: bool,
    depth: int,
) -> tuple[bool, bool]:
    if depth > _SHELL_MAX_DEPTH:
        return True, False
    parsed = _parse_shell_redirects(raw_tokens)
    if parsed is None:
        return True, False
    raw_argv = parsed.argv
    raw_inputs = [token for _fd, token in parsed.inputs]
    raw_outputs = [token for _fd, token in parsed.outputs]
    raw_heres = [token for _fd, token in parsed.here_strings]
    raw_heredocs = [token for _fd, token in parsed.heredocs]
    (
        local_fds,
        output_words,
        input_pairs,
        here_pairs,
        heredoc_pairs,
        redirect_unsafe,
    ) = _prepare_redirect_effects(
        parsed, state, expansions, heredocs, depth, pipeline_tainted
    )
    input_words = [word for _fd, word in input_pairs]
    words, is_exec = _prepare_shell_argv(raw_argv, state, expansions)
    if is_exec:
        state.fds = dict(local_fds)
    stdin_tainted = local_fds.get(0, False)
    unsafe = redirect_unsafe
    if stdin_tainted and expansions:
        token_blob = " ".join(
            raw_argv + raw_inputs + raw_outputs + raw_heres + raw_heredocs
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
        if is_exec:
            stdout_tainted = False
        else:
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
            heredocs,
            depth + 1,
            stdin_tainted,
            False,
        )
        state.tainted_files.update(child.tainted_files)
        if inner.unsafe:
            unsafe = True
        base_stdout = inner.stdout_tainted
        if base_stdout:
            unsafe = _handle_stdout_redirects(
                output_words, expansions, state, depth, unsafe
            )
        return unsafe, base_stdout
    if name in {"read", "mapfile", "readarray"}:
        target_fd = 0
        target_tainted = stdin_tainted
        index = 1
        array_name: str | None = None
        while index < len(words):
            text = words[index].text
            if text == "--":
                index += 1
                break
            if not text.startswith("-") or text == "-":
                break
            if text == "-u":
                if index + 1 >= len(words):
                    return True, False
                fd_text = words[index + 1].text
                if not fd_text.isdigit():
                    return True, False
                target_fd = int(fd_text)
                target_tainted = local_fds.get(target_fd, False)
                index += 2
                continue
            if text.startswith("-u") and len(text) > 2:
                fd_text = text[2:]
                if not fd_text.isdigit():
                    return True, False
                target_fd = int(fd_text)
                target_tainted = local_fds.get(target_fd, False)
                index += 1
                continue
            if name == "read" and text == "-a":
                if index + 1 >= len(words):
                    return True, False
                candidate = words[index + 1].text
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", candidate):
                    array_name = candidate
                index += 2
                continue
            value_options = (
                {"-a", "-d", "-i", "-n", "-N", "-p", "-t"}
                if name == "read"
                else {"-d", "-n", "-O", "-s", "-C", "-c"}
            )
            if text in value_options:
                if index + 1 >= len(words):
                    return True, False
                index += 2
                continue
            index += 1
        if target_tainted:
            names: list[str] = []
            if array_name is not None:
                names.append(array_name)
            for word in words[index:]:
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", word.text):
                    names.append(word.text)
            if name == "read" and not names:
                names.append("REPLY")
            if name in {"mapfile", "readarray"} and not names:
                names.append("MAPFILE")
            for variable in names:
                state.variables[variable] = ""
                state.tainted_variables.add(variable)
        return unsafe, False
    if name == "eval":
        if words[0].tainted or any(word.tainted for word in words[1:]):
            return True, False
        if any(
            expansion.placeholder in word.text
            for word in words[1:]
            for expansion in expansions
        ):
            return True, False
        script = " ".join(word.text for word in words[1:])
        if not script.strip():
            return unsafe, False
        analysis = _analyze_shell_text(script, state, depth + 1, stdin_tainted)
        if analysis.unsafe:
            unsafe = True
        base_stdout = analysis.stdout_tainted
        if base_stdout:
            unsafe = _handle_stdout_redirects(
                output_words, expansions, state, depth, unsafe
            )
        return unsafe, base_stdout
    if name == "source" or words[0].text == ".":
        source_unsafe, base_stdout = _analyze_source_words(
            words,
            state,
            expansions,
            heredoc_pairs,
            here_pairs,
            pipeline_tainted,
            depth,
        )
        if source_unsafe:
            unsafe = True
        if base_stdout:
            unsafe = _handle_stdout_redirects(
                output_words, expansions, state, depth, unsafe
            )
        return unsafe, base_stdout
    if name in _SHELL_INTERPRETERS:
        nested = _nested_shell_script(words)
        if nested is not None:
            script_index, script_word = nested
            script_text = _restore_placeholders(script_word.text, expansions)
            child = state.child()
            script_text = _taint_shell_positionals(
                script_text, words[script_index + 1 :], child
            )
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
                unsafe = _handle_stdout_redirects(
                    output_words, expansions, state, depth, unsafe
                )
            return unsafe, base_stdout
        script_heredocs = [
            heredoc for fd, heredoc, _tainted in heredoc_pairs if fd == 0
        ]
        if script_heredocs:
            child = state.child()
            base_stdout = False
            for heredoc in script_heredocs:
                if not heredoc.quoted:
                    try:
                        if _scan_heredoc_substitutions(heredoc.body):
                            unsafe = True
                    except _ShellParseError:
                        unsafe = True
                inner = _analyze_shell_text(
                    heredoc.body, child, depth + 1, pipeline_tainted
                )
                state.tainted_files.update(child.tainted_files)
                if inner.unsafe:
                    unsafe = True
                if inner.stdout_tainted:
                    base_stdout = True
            if base_stdout:
                unsafe = _handle_stdout_redirects(
                    output_words, expansions, state, depth, unsafe
                )
            return unsafe, base_stdout
        script_heres = [word for fd, word in here_pairs if fd == 0]
        if script_heres:
            child = state.child()
            base_stdout = False
            for here_word in script_heres:
                if here_word.tainted or any(
                    expansion.placeholder in here_word.text
                    for expansion in expansions
                ):
                    unsafe = True
                    continue
                inner = _analyze_shell_text(
                    here_word.text, child, depth + 1, pipeline_tainted
                )
                state.tainted_files.update(child.tainted_files)
                if inner.unsafe:
                    unsafe = True
                if inner.stdout_tainted:
                    base_stdout = True
            if base_stdout:
                unsafe = _handle_stdout_redirects(
                    output_words, expansions, state, depth, unsafe
                )
            return unsafe, base_stdout

    base_stdout = False
    if name == "xargs":
        xargs_unsafe, base_stdout = _xargs_analyze(
            words, stdin_tainted, state, expansions, groups, depth
        )
        if xargs_unsafe:
            unsafe = True
    elif name == "find":
        find_unsafe, base_stdout = _find_analyze(
            words, stdin_tainted, state, expansions, groups, depth
        )
        if find_unsafe:
            unsafe = True
    elif name == "curl":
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
        operands: list[_ShellWord] = []
        target_dir: _ShellWord | None = None
        index = 1
        while index < len(words):
            word = words[index]
            text = word.text
            if text == "--":
                operands.extend(words[index + 1 :])
                break
            if text in {"-t", "--target-directory"}:
                if index + 1 >= len(words):
                    return True, False
                target_dir = words[index + 1]
                index += 2
                continue
            if text.startswith("--target-directory="):
                target_dir = _ShellWord(text.split("=", 1)[1], word.tainted)
                index += 1
                continue
            if text.startswith("-t") and len(text) > 2 and not text.startswith("--"):
                target_dir = _ShellWord(text[2:], word.tainted)
                index += 1
                continue
            if text in {"-S", "--suffix"}:
                if index + 1 >= len(words):
                    return True, False
                index += 2
                continue
            if text.startswith("--suffix="):
                index += 1
                continue
            if text.startswith("-") and text != "-":
                index += 1
                continue
            operands.append(word)
            index += 1
        destination: _ShellWord | None = None
        sources: list[_ShellWord] = []
        if target_dir is not None:
            destination = target_dir
            sources = operands
        elif len(operands) >= 2:
            destination = operands[-1]
            sources = operands[:-1]
        if destination is not None and sources:
            tainted_sources = [
                word
                for word in sources
                if word.tainted
                or _is_sensitive_or_tainted_shell_file(word.text, state.tainted_files)
            ]
            source_tainted = bool(tainted_sources)
            if source_tainted:
                state.sensitive_read[0] = True
            if _is_dev_network_path(destination.text):
                if source_tainted:
                    unsafe = True
            elif source_tainted and _is_local_shell_path(destination.text):
                normalized = _normalize_shell_path(destination.text)
                if normalized and normalized != "/dev/null":
                    state.tainted_files.add(normalized)
                    for source in tainted_sources:
                        source_normalized = _normalize_shell_path(source.text)
                        source_name = source_normalized or _shell_path_text(
                            source.text
                        ).replace("\\", "/")
                        basename = PurePosixPath(source_name).name
                        if not basename or basename in {".", ".."}:
                            continue
                        if _has_shell_glob(basename):
                            continue
                        candidate = _normalize_shell_path(
                            os.path.join(normalized, basename)
                        )
                        if candidate and candidate != "/dev/null":
                            state.tainted_files.add(candidate)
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
        directory_archive = name in {"tar", "zip", "7z"} and any(
            not word.text.startswith("-")
            and _is_archive_directory_root(word.text)
            for word in words[1:]
        )
        base_stdout = (
            stdin_tainted or arg_tainted or arg_sensitive or directory_archive
        )
        if base_stdout:
            _mark_encoder_output_files(name, words, state)
    else:
        base_stdout = stdin_tainted or any(word.tainted for word in words[1:])
    if base_stdout:
        unsafe = _handle_stdout_redirects(
            output_words, expansions, state, depth, unsafe
        )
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


def _is_shell_pipe(token: str) -> bool:
    return not _token_quoted(token) and token in {"|", "|&"}


def _is_shell_separator(token: str) -> bool:
    return (
        not _token_quoted(token)
        and bool(token)
        and token not in {"|", "|&"}
        and all(char in ";|&" for char in token)
    )


def _is_shell_keyword(token: str, keyword: str) -> bool:
    return not _token_quoted(token) and token == keyword


def _parse_loop_redirects(
    tokens: list[str], index: int
) -> tuple[list[str], int]:
    redirects: list[str] = []
    while index < len(tokens):
        token = tokens[index]
        if (
            _is_shell_pipe(token)
            or _is_shell_separator(token)
            or _is_shell_keyword(token, "done")
        ):
            break
        redirects.append(token)
        index += 1
    if redirects:
        parsed = _parse_shell_redirects(redirects)
        if parsed is None or parsed.argv:
            raise _ShellSyntaxError
    return redirects, index


def _parse_shell_loop(
    tokens: list[str], index: int, loop_depth: int
) -> tuple[_ShellLoopNode, int]:
    if loop_depth >= _SHELL_MAX_DEPTH:
        raise _ShellSyntaxError
    keyword = tokens[index]
    index += 1
    if keyword == "for":
        header: list[str] = []
        while index < len(tokens):
            token = tokens[index]
            if _is_shell_separator(token):
                index += 1
                break
            if (
                _is_shell_pipe(token)
                or _is_shell_keyword(token, "do")
                or _is_shell_keyword(token, "done")
            ):
                raise _ShellSyntaxError
            header.append(token)
            index += 1
        else:
            raise _ShellSyntaxError
        while index < len(tokens) and _is_shell_separator(tokens[index]):
            index += 1
        if not header or index >= len(tokens) or not _is_shell_keyword(
            tokens[index], "do"
        ):
            raise _ShellSyntaxError
        index += 1
        body, index = _parse_shell_pipelines(
            tokens, index, stop_at_done=True, loop_depth=loop_depth + 1
        )
        if not body or index >= len(tokens) or not _is_shell_keyword(
            tokens[index], "done"
        ):
            raise _ShellSyntaxError
        index += 1
        redirects, index = _parse_loop_redirects(tokens, index)
        return _ShellLoopNode("for", header, None, body, redirects), index
    condition_tokens: list[str] = []
    found_do = False
    while index < len(tokens):
        token = tokens[index]
        if _is_shell_keyword(token, "done"):
            raise _ShellSyntaxError
        if _is_shell_keyword(token, "do"):
            if not condition_tokens or not (
                _is_shell_separator(condition_tokens[-1])
                or _is_shell_pipe(condition_tokens[-1])
            ):
                raise _ShellSyntaxError
            index += 1
            found_do = True
            break
        condition_tokens.append(token)
        index += 1
    if not found_do:
        raise _ShellSyntaxError
    condition, condition_end = _parse_shell_pipelines(
        condition_tokens, 0, stop_at_done=False, loop_depth=loop_depth + 1
    )
    if condition_end != len(condition_tokens) or not condition:
        raise _ShellSyntaxError
    body, index = _parse_shell_pipelines(
        tokens, index, stop_at_done=True, loop_depth=loop_depth + 1
    )
    if not body or index >= len(tokens) or not _is_shell_keyword(
        tokens[index], "done"
    ):
        raise _ShellSyntaxError
    index += 1
    redirects, index = _parse_loop_redirects(tokens, index)
    return _ShellLoopNode(keyword, [], condition, body, redirects), index


def _parse_shell_pipelines(
    tokens: list[str],
    start: int = 0,
    *,
    stop_at_done: bool = False,
    loop_depth: int = 0,
) -> tuple[list[list[object]], int]:
    pipelines: list[list[object]] = []
    pipeline: list[object] = []
    index = start
    length = len(tokens)
    while index < length:
        token = tokens[index]
        if not _token_quoted(token):
            if token in {"(", ")"}:
                index += 1
                continue
            if _is_shell_pipe(token):
                index += 1
                continue
            if _is_shell_separator(token):
                if pipeline:
                    pipelines.append(pipeline)
                    pipeline = []
                index += 1
                continue
            if token == "done":
                if not stop_at_done:
                    raise _ShellSyntaxError
                if pipeline:
                    pipelines.append(pipeline)
                return pipelines, index
            if token == "do":
                raise _ShellSyntaxError
            if token in {"for", "while", "until"}:
                node, index = _parse_shell_loop(tokens, index, loop_depth)
                pipeline.append(node)
                continue
        command: list[str] = []
        while index < length:
            current = tokens[index]
            if not _token_quoted(current):
                if _is_shell_pipe(current) or _is_shell_separator(current):
                    break
                if not command and current in {
                    "do",
                    "done",
                    "for",
                    "while",
                    "until",
                }:
                    break
            command.append(current)
            index += 1
        if not command:
            raise _ShellSyntaxError
        pipeline.append(command)
    if stop_at_done:
        raise _ShellSyntaxError
    if pipeline:
        pipelines.append(pipeline)
    return pipelines, index


def _analyze_loop_pipelines(
    pipelines: list[list[object]],
    state: _ShellState,
    expansions: list[_ShellExpansion],
    groups: dict[str, list[str]],
    heredocs: dict[str, _ShellHeredoc],
    depth: int,
    initial_stdin_tainted: bool,
    initial_unsafe: bool,
    local_fds: dict[int, bool],
) -> _ShellAnalysis:
    previous_fds = state.fds
    state.fds = dict(local_fds)
    try:
        return _analyze_parsed_pipelines(
            pipelines,
            state,
            expansions,
            groups,
            heredocs,
            depth,
            initial_stdin_tainted,
            initial_unsafe,
        )
    finally:
        state.fds = previous_fds


def _analyze_loop_node(
    node: _ShellLoopNode,
    pipeline_tainted: bool,
    state: _ShellState,
    expansions: list[_ShellExpansion],
    groups: dict[str, list[str]],
    heredocs: dict[str, _ShellHeredoc],
    depth: int,
) -> tuple[bool, bool]:
    if depth > _SHELL_MAX_DEPTH:
        return True, False
    parsed = _parse_shell_redirects(node.redirects) if node.redirects else _ShellRedirects([], [], [], [], [], [], [], [])
    if parsed is None or parsed.argv:
        return True, False
    (
        local_fds,
        output_words,
        _input_pairs,
        _here_pairs,
        _heredoc_pairs,
        redirect_unsafe,
    ) = _prepare_redirect_effects(
        parsed, state, expansions, heredocs, depth, pipeline_tainted
    )
    loop_stdin_tainted = local_fds.get(0, False)
    unsafe = redirect_unsafe
    loop_stdout_tainted = False
    if node.kind == "for":
        header = node.header
        if not header:
            return True, False
        variable = str(header[0])
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", variable):
            return True, False
        if len(header) == 1:
            raw_words: list[str] = []
            unknown_positional = True
        elif not _token_quoted(header[1]) and header[1] == "in":
            raw_words = header[2:]
            unknown_positional = False
        else:
            return True, False
        values: list[tuple[str, bool]] = []
        if unknown_positional:
            values.append(("", True))
        else:
            for token in raw_words:
                word = _make_shell_word(token, state, expansions)
                values.append((word.text, word.tainted))
        unique: list[tuple[str, bool]] = []
        seen_values: set[tuple[str, bool]] = set()
        for value in values:
            if value not in seen_values:
                seen_values.add(value)
                unique.append(value)
        if not unique:
            return unsafe, False
        for value_text, value_tainted in unique:
            if state.loop_budget[0] <= 0:
                unsafe = True
                break
            state.loop_budget[0] -= 1
            state.variables[variable] = value_text[:_SHELL_MAX_VARIABLE_CHARS]
            if value_tainted:
                state.tainted_variables.add(variable)
            else:
                state.tainted_variables.discard(variable)
            body_analysis = _analyze_loop_pipelines(
                node.body,
                state,
                expansions,
                groups,
                heredocs,
                depth + 1,
                loop_stdin_tainted,
                False,
                local_fds,
            )
            if body_analysis.unsafe:
                unsafe = True
            if body_analysis.stdout_tainted:
                loop_stdout_tainted = True
    else:
        if node.condition is None:
            return True, False
        if state.loop_budget[0] <= 0:
            return True, False
        state.loop_budget[0] -= 1
        condition_analysis = _analyze_loop_pipelines(
            node.condition,
            state,
            expansions,
            groups,
            heredocs,
            depth + 1,
            loop_stdin_tainted,
            False,
            local_fds,
        )
        if condition_analysis.unsafe:
            unsafe = True
        if condition_analysis.stdout_tainted:
            loop_stdout_tainted = True
        if state.loop_budget[0] <= 0:
            unsafe = True
            body_analysis = _ShellAnalysis(unsafe=True)
        else:
            state.loop_budget[0] -= 1
            body_analysis = _analyze_loop_pipelines(
                node.body,
                state,
                expansions,
                groups,
                heredocs,
                depth + 1,
                loop_stdin_tainted,
                False,
                local_fds,
            )
        if body_analysis.unsafe:
            unsafe = True
        if body_analysis.stdout_tainted:
            loop_stdout_tainted = True
    if loop_stdout_tainted:
        unsafe = _handle_stdout_redirects(
            output_words, expansions, state, depth, unsafe
        )
    return unsafe, loop_stdout_tainted


def _analyze_parsed_pipelines(
    pipelines: list[list[object]],
    state: _ShellState,
    expansions: list[_ShellExpansion],
    groups: dict[str, list[str]],
    heredocs: dict[str, _ShellHeredoc],
    depth: int,
    initial_stdin_tainted: bool,
    initial_unsafe: bool,
) -> _ShellAnalysis:
    unsafe = initial_unsafe
    script_stdout_tainted = False
    for pipeline in pipelines:
        pipeline_tainted = initial_stdin_tainted
        for command in pipeline:
            if isinstance(command, _ShellLoopNode):
                command_unsafe, pipeline_tainted = _analyze_loop_node(
                    command,
                    pipeline_tainted,
                    state,
                    expansions,
                    groups,
                    heredocs,
                    depth,
                )
            else:
                command_unsafe, pipeline_tainted = _analyze_simple_shell_command(
                    command,
                    state,
                    expansions,
                    groups,
                    heredocs,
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
    heredocs: dict[str, _ShellHeredoc],
    depth: int,
    initial_stdin_tainted: bool,
    initial_unsafe: bool,
) -> _ShellAnalysis:
    if depth > _SHELL_MAX_DEPTH:
        return _ShellAnalysis(unsafe=True)
    try:
        compressed, groups = _extract_shell_groups(tokens)
        pipelines, parse_end = _parse_shell_pipelines(compressed)
        if parse_end != len(compressed):
            raise _ShellSyntaxError
    except (_ShellParseError, _ShellSyntaxError, RecursionError):
        return _ShellAnalysis(unsafe=True)
    return _analyze_parsed_pipelines(
        pipelines,
        state,
        expansions,
        groups,
        heredocs,
        depth,
        initial_stdin_tainted,
        initial_unsafe,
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
        without_heredocs, heredocs = _extract_shell_heredocs(text)
        prepared = _prepare_shell_text(
            without_heredocs, state, depth, initial_stdin_tainted
        )
        tokens = _tokenize_shell(prepared.normalized)
    except (_ShellParseError, ValueError, RecursionError):
        return _ShellAnalysis(unsafe=True)
    return _analyze_shell_tokens(
        tokens,
        state,
        prepared.expansions,
        heredocs,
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
