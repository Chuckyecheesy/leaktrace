"""Recursive command analysis and public risk entry points for the shell guard."""

from __future__ import annotations

import os
import re
from pathlib import PurePosixPath

from .parsing import (
    _ShellToken,
    _extract_shell_groups,
    _extract_shell_heredocs,
    _extract_static_shell_output,
    _nested_shell_script,
    _normalize_shell_newlines,
    _parse_shell_pipelines,
    _parse_shell_redirects,
    _scan_heredoc_substitutions,
    _scan_shell_substitutions,
    _token_quoted,
    _tokenize_shell,
)
from .paths import (
    _find_pattern_may_match,
    _has_shell_brace_expansion,
    _has_shell_glob,
    _is_archive_directory_root,
    _is_dev_network_path,
    _is_local_shell_path,
    _is_remote_shell_path,
    _is_sensitive_or_tainted_shell_file,
    _is_sensitive_shell_path,
    _is_stdin_shell_path,
    _normalize_shell_path,
    _reader_arg_blocks,
    _shell_basename,
    _shell_glob_matches_sensitive,
    _shell_glob_matches_tainted,
    _shell_path_text,
)
from .sinks import (
    _SHELL_STDIN_SINK_COMMANDS,
    _curl_blocks,
    _mark_encoder_output_files,
    _scp_rsync_blocks,
    _socat_blocks,
    _wget_blocks,
)
from .state import (
    _SHELL_MAX_CHARS,
    _SHELL_MAX_DEPTH,
    _SHELL_VARIABLE_RE,
    _ShellAnalysis,
    _ShellExpansion,
    _ShellHeredoc,
    _ShellLoopNode,
    _ShellParseError,
    _PreparedShell,
    _ShellRedirects,
    _ShellState,
    _ShellSyntaxError,
    _ShellWord,
    _make_shell_word,
    _mark_shell_output_files,
    _prepare_shell_argv,
    _new_tainted_placeholder,
    _restore_placeholders,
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
        state.merge_tainted_files(child)
        if inner.unsafe:
            unsafe = True
        if inner.stdout_tainted:
            tainted = True
    return unsafe, tainted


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
        state.merge_tainted_files(child)
        if inside.unsafe:
            unsafe = True
    return unsafe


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
            state.mark_sensitive_read()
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
        child.set_variable(variable, value, tainted=True)
        child.tainted_files.add(value)
        script = re.sub(
            rf"\$(?:\{{{position}\}}|{position}(?![0-9]))",
            f"${{{variable}}}",
            script,
        )
    if any(position >= 1 for position in tainted_positions):
        variable = f"{prefix}ALL"
        child.set_variable(variable, f"{prefix}VALUE", tainted=True)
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
    state.merge_child(child)
    return target_unsafe, target_stdout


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
            state.merge_tainted_files(child)
            state.sensitive_read[0] = state.sensitive_read[0] or child.sensitive_read[0]
            if target_unsafe:
                unsafe = True
            if target_stdout:
                exec_stdout = True
            continue
        index += 1
    return unsafe, found_tainted or exec_stdout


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
                state.mark_sensitive_read()
            # A glob or brace expansion can select any file; do not execute it.
            unsafe = True
            continue
        if _is_sensitive_shell_path(word.text):
            state.mark_sensitive_read()
            continue
        normalized = _normalize_shell_path(word.text)
        if normalized and normalized in state.tainted_files:
            state.mark_sensitive_read()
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
            state.merge_tainted_files(child)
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
        state.merge_tainted_files(child)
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
                state.set_variable(variable, "", tainted=True)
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
            state.merge_tainted_files(child)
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
                state.merge_tainted_files(child)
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
                state.merge_tainted_files(child)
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
        if _socat_blocks(words, stdin_tainted, state, depth, _analyze_shell_text):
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
                state.mark_sensitive_read()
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
            state.mark_sensitive_read()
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
        state.merge_tainted_files(child)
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
    parsed = (
        _parse_shell_redirects(node.redirects)
        if node.redirects
        else _ShellRedirects([], [], [], [], [], [], [], [])
    )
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
            state.set_variable(variable, value_text, tainted=value_tainted)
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
