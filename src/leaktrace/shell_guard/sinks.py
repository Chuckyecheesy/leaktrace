"""Network sink and output artifact policy for the shell guard."""

from __future__ import annotations

from collections.abc import Callable

from .paths import (
    _has_shell_glob,
    _is_local_shell_path,
    _is_remote_shell_path,
    _is_sensitive_or_tainted_shell_file,
    _is_stdin_shell_path,
    _normalize_shell_path,
)
from .state import (
    _ShellAnalysis,
    _ShellState,
    _ShellWord,
    _mark_tainted_path,
)

_SHELL_STDIN_SINK_COMMANDS = frozenset({"nc", "ncat", "netcat", "telnet", "ssh"})

_SHELL_COMPRESSOR_SUFFIXES = {
    "gzip": ".gz",
    "bzip2": ".bz2",
    "xz": ".xz",
}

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

_AnalyzeText = Callable[[str, _ShellState, int, bool], _ShellAnalysis]


def _socat_blocks(
    words: list[_ShellWord],
    stdin_tainted: bool,
    state: _ShellState,
    depth: int,
    analyze_text: _AnalyzeText,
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
        inside = analyze_text(command, child, depth + 1, stdin_tainted)
        state.merge_tainted_files(child)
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
