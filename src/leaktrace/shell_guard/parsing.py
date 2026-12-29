"""Quote-aware shell lexing, heredocs, tokenization, and grammar parsing."""

from __future__ import annotations

from .paths import _shell_basename
from .state import (
    _SHELL_MAX_CHARS,
    _SHELL_MAX_DEPTH,
    _SHELL_MAX_SUBSTITUTIONS,
    _ShellHeredoc,
    _ShellLoopNode,
    _ShellParseError,
    _ShellRedirects,
    _ShellSpan,
    _ShellSyntaxError,
    _ShellWord,
)

_SHELL_REDIRECT_OPS = frozenset(
    {"<", ">", ">>", "<>", "<<", "<<<", ">|", "&>", "&>>", ">&", "<&"}
)

_SHELL_WHITESPACE = " \t\r\n"
_SHELL_WORD_BREAK_CHARS = _SHELL_WHITESPACE + "|&;<>()"
_SHELL_OPERATOR_CHARS = frozenset("|&;<>()")
_DOUBLE_QUOTE_ESCAPES = frozenset({'"', "\\", "$", "`", "\n"})
_ANSI_C_SIMPLE_ESCAPES = {
    "n": "\n",
    "t": "\t",
    "r": "\r",
    "a": "\a",
    "b": "\b",
    "f": "\f",
    "v": "\v",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "?": "?",
}


def _read_backtick(text: str, start: int) -> tuple[int, str] | None:
    """Read a backtick substitution starting at ``start``.

    Returns ``(end, inner)`` with ``end`` after the closing backtick, or
    ``None`` when the backtick is unterminated.
    """
    index = start + 1
    length = len(text)
    inner_chars: list[str] = []
    while index < length:
        current = text[index]
        if current == "\\" and index + 1 < length:
            following = text[index + 1]
            if following in {"$", "`", "\\", "\n"}:
                inner_chars.append(following)
            else:
                inner_chars.append(current)
                inner_chars.append(following)
            index += 2
            continue
        if current == "`":
            return index + 1, "".join(inner_chars)
        inner_chars.append(current)
        index += 1
    return None


def _skip_quoted_slice(text: str, start: int) -> int | None:
    """Return the index after a quoted slice at ``start``, or ``None``."""
    quote = text[start]
    index = start + 1
    length = len(text)
    if quote == "'":
        while index < length:
            if text[index] == "'":
                return index + 1
            index += 1
        return None
    while index < length:
        current = text[index]
        if current == "\\" and index + 1 < length:
            index += 2
            continue
        if current == quote:
            return index + 1
        index += 1
    return None


def _consume_double_quote_escape(
    text: str, index: int
) -> tuple[str, int] | None:
    """Consume one double-quoted backslash escape at ``index``.

    Returns ``(decoded, next_index)`` or ``None`` when the backslash does not
    start a recognized escape.
    """
    if index + 1 >= len(text):
        return None
    following = text[index + 1]
    if following not in _DOUBLE_QUOTE_ESCAPES:
        return None
    if following == "\n":
        return "", index + 2
    return following, index + 2


def _decode_ansi_c_escape(text: str, index: int) -> tuple[str, int]:
    """Decode one ANSI-C backslash escape at ``index``."""
    following = text[index + 1]
    if following in _ANSI_C_SIMPLE_ESCAPES:
        return _ANSI_C_SIMPLE_ESCAPES[following], index + 2
    if following == "x":
        digits = text[index + 2 : index + 4]
        if len(digits) == 2 and all(
            digit in "0123456789abcdefABCDEF" for digit in digits
        ):
            return chr(int(digits, 16)), index + 4
    if following in "01234567":
        digits = ""
        end_index = index + 1
        while (
            end_index < len(text)
            and len(digits) < 3
            and text[end_index] in "01234567"
        ):
            digits += text[end_index]
            end_index += 1
        return chr(int(digits, 8)), end_index
    return "\\" + following, index + 2


def _read_ansi_c_quoted(text: str, start: int) -> tuple[str, int] | None:
    """Decode an ANSI-C ``$'...'`` string starting at the ``$``.

    Returns ``(decoded, end_index)`` or ``None`` when unterminated.
    """
    index = start + 2
    length = len(text)
    chars: list[str] = []
    while index < length:
        current = text[index]
        if current == "'":
            return "".join(chars), index + 1
        if current == "\\" and index + 1 < length:
            decoded, index = _decode_ansi_c_escape(text, index)
            chars.append(decoded)
            continue
        chars.append(current)
        index += 1
    return None


def _paren_span(text: str, start: int) -> _ShellSpan | None:
    """Read a ``$()``, ``<()``, or ``>()`` substitution starting at ``start``."""
    end, inner = _read_shell_paren(text, start + 1)
    if end is None:
        return None
    return _ShellSpan(start, end, text[start:end], inner)


def _add_shell_span(spans: list[_ShellSpan], span: _ShellSpan) -> None:
    spans.append(span)
    if len(spans) > _SHELL_MAX_SUBSTITUTIONS:
        raise _ShellParseError


def _read_shell_paren(text: str, open_index: int) -> tuple[int | None, str]:
    depth = 0
    index = open_index
    length = len(text)
    double = False
    while index < length:
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == "'" and not double:
            end = _skip_quoted_slice(text, index)
            if end is None:
                return None, ""
            index = end
            continue
        if char == '"':
            double = not double
            index += 1
            continue
        if char == "`":
            backtick = _read_backtick(text, index)
            if backtick is None:
                return None, ""
            index = backtick[0]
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
    double = False
    while index < length:
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == "'" and not double:
            end = _skip_quoted_slice(text, index)
            if end is None:
                raise _ShellParseError
            index = end
            continue
        if char == '"':
            double = not double
            index += 1
            continue
        if char == "$" and index + 1 < length and text[index + 1] == "(":
            span = _paren_span(text, index)
            if span is None:
                raise _ShellParseError
            _add_shell_span(spans, span)
            index = span.end
            continue
        if not double and char in "<>" and index + 1 < length and text[index + 1] == "(":
            span = _paren_span(text, index)
            if span is None:
                raise _ShellParseError
            _add_shell_span(spans, span)
            index = span.end
            continue
        if char == "`":
            backtick = _read_backtick(text, index)
            if backtick is None:
                raise _ShellParseError
            end, inner = backtick
            _add_shell_span(spans, _ShellSpan(index, end, text[index:end], inner))
            index = end
            continue
        index += 1
    if double:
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
        if char in {"'", '"'}:
            end = _skip_quoted_slice(text, index)
            if end is None:
                raise _ShellParseError
            pieces.append(text[index:end])
            index = end
            continue
        if char == "`":
            backtick = _read_backtick(text, index)
            if backtick is None:
                raise _ShellParseError
            pieces.append(text[index : backtick[0]])
            index = backtick[0]
            continue
        if (
            index + 1 < length
            and text[index + 1] == "("
            and (char == "$" or char in "<>")
        ):
            span = _paren_span(text, index)
            if span is None:
                raise _ShellParseError
            pieces.append(span.raw)
            index = span.end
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
                            escaped = _consume_double_quote_escape(text, cursor)
                            if escaped is not None:
                                delimiter_chars.append(escaped[0])
                                cursor = escaped[1]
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
            span = _paren_span(body, index)
            if span is None:
                raise _ShellParseError
            spans.append(span)
            index = span.end
            continue
        if char == "`":
            backtick = _read_backtick(body, index)
            if backtick is None:
                raise _ShellParseError
            end, inner = backtick
            spans.append(_ShellSpan(index, end, body[index:end], inner))
            index = end
            continue
        index += 1
    return spans


def _normalize_shell_newlines(text: str) -> str:
    output: list[str] = []
    index = 0
    length = len(text)
    double = False
    while index < length:
        char = text[index]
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
            end = _skip_quoted_slice(text, index)
            if end is None:
                output.append(text[index:])
                break
            output.append(text[index:end])
            index = end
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
                if quote == '"':
                    # Locale double quotes: strip the marker and parse normally.
                    index += 1
                    continue
                quoted = True
                ansi = _read_ansi_c_quoted(text, index)
                if ansi is None:
                    raise _ShellParseError
                decoded, index = ansi
                chars.extend(decoded)
                continue
            if char == "'":
                started = True
                quoted = True
                end = _skip_quoted_slice(text, index)
                if end is None:
                    raise _ShellParseError
                chars.extend(text[index + 1 : end - 1])
                index = end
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
                        escaped = _consume_double_quote_escape(text, index)
                        if escaped is not None:
                            chars.append(escaped[0])
                            index = escaped[1]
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
