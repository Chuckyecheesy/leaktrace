"""Path normalization, sensitive-path rules, and glob/brace matching."""

from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path, PurePosixPath

from ..indexers.claude_indexer import is_sensitive_path

_SENSITIVE_GLOB_CANDIDATES = tuple(
    candidate
    for candidate in (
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
    if is_sensitive_path(PurePosixPath(candidate))
)

_SHELL_STDIN_PATHS = frozenset(
    {"-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"}
)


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


def _glob_matches_candidate(
    pattern: str,
    candidate: str,
    *,
    ignore_case: bool = False,
    name_only: bool = False,
    dot_guard: bool = False,
) -> bool:
    folded_pattern = pattern.lower() if ignore_case else pattern
    folded_candidate = candidate.lower() if ignore_case else candidate
    if name_only:
        folded_pattern = folded_pattern.rsplit("/", 1)[-1]
        folded_candidate = folded_candidate.rsplit("/", 1)[-1]
    if (
        dot_guard
        and folded_candidate.startswith(".")
        and not folded_pattern.startswith(".")
    ):
        return False
    return fnmatch.fnmatchcase(folded_candidate, folded_pattern)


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
    for candidate in _SENSITIVE_GLOB_CANDIDATES:
        if _glob_matches_candidate(
            pattern, candidate, ignore_case=ignore_case
        ) or _glob_matches_candidate(
            pattern, candidate, ignore_case=ignore_case, name_only=True
        ):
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
        if _glob_matches_candidate(raw, path):
            return True
        if _glob_matches_candidate(normalized_pattern, path):
            return True
        if "/" not in raw and _glob_matches_candidate(
            raw, PurePosixPath(path).name
        ):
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
            if any(
                re.search(pattern, candidate, flags)
                for candidate in _SENSITIVE_GLOB_CANDIDATES
            ):
                return True
            return any(
                re.search(pattern, path, flags) for path in tainted_files
            )
        except re.error:
            return True
    if _glob_pattern_matches_sensitive(pattern, ignore_case=ignore_case):
        return True
    return any(
        _glob_matches_candidate(
            pattern, path, ignore_case=ignore_case, dot_guard=True
        )
        or _glob_matches_candidate(
            pattern,
            path,
            ignore_case=ignore_case,
            name_only=True,
            dot_guard=True,
        )
        for path in tainted_files
    )
