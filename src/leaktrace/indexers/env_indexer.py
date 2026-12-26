"""Index ``.env*`` files into zero-plaintext provenance memory."""

from __future__ import annotations

import re
from pathlib import Path

from ..detector import Detector, is_placeholder
from ..memory_store import ProvenanceMemory, secret_sha256
from ..models import IndexStats, SecretType, SourceType

_MAX_ENV_FILE_BYTES = 2_000_000
_SKIP_DIRS = {
    ".git",
    ".leaktrace",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    "site-packages",
}
_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".defaults")
_ASSIGNMENT_RE = re.compile(
    r"^\s*(?:export\s+)?(?P<key>[A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(?P<rest>.*)$"
)
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|credential|signing|webhook|dsn|database_url|db_url|"
    r"connection[_-]?string|conn[_-]?str)"
)


def _unescape_double(value: str) -> str:
    replacements = {
        "\\n": "\n",
        "\\r": "\r",
        "\\t": "\t",
        '\\"': '"',
        "\\\\": "\\",
    }
    result: list[str] = []
    index = 0
    while index < len(value):
        pair = value[index : index + 2]
        if pair in replacements:
            result.append(replacements[pair])
            index += 2
        else:
            result.append(value[index])
            index += 1
    return "".join(result)


def parse_env_value(rest: str) -> str | None:
    """Extract the value from the right-hand side of a dotenv assignment."""
    text = rest.strip()
    if not text:
        return None
    if text[0] in {'"', "'"}:
        quote = text[0]
        index = 1
        chars: list[str] = []
        while index < len(text):
            char = text[index]
            if char == "\\" and quote == '"' and index + 1 < len(text):
                chars.append(char)
                chars.append(text[index + 1])
                index += 2
                continue
            if char == quote:
                inner = "".join(chars)
                return _unescape_double(inner) if quote == '"' else inner
            chars.append(char)
            index += 1
        # Unterminated quote: treat the rest as the value, without the quote.
        return "".join(chars)
    # Unquoted value: drop an inline comment introduced by whitespace + '#'.
    comment = re.search(r"\s+#", text)
    if comment:
        text = text[: comment.start()]
    return text.strip() or None


def _is_template_file(path: Path) -> bool:
    lowered = path.name.lower()
    if lowered == ".env":
        return False
    return any(lowered.endswith(suffix) for suffix in _TEMPLATE_SUFFIXES)


def _infer_secret_type(key: str, value: str) -> str:
    upper = key.upper()
    if "PRIVATE" in upper and "KEY" in upper:
        return SecretType.PRIVATE_KEY.value
    if "TOKEN" in upper:
        return SecretType.GENERIC_SECRET.value
    return SecretType.GENERIC_SECRET.value


class EnvIndexer:
    """Scan dotenv files under a workspace and fingerprint their values."""

    def __init__(
        self,
        root: Path | str,
        store: ProvenanceMemory,
        *,
        detector: Detector | None = None,
        ttl_days: float | None = None,
    ) -> None:
        self.root = Path(root).resolve()
        self.store = store
        self.detector = detector or Detector()
        self.ttl_days = ttl_days

    def iter_env_files(self) -> list[Path]:
        if not self.root.is_dir():
            return []
        files: list[Path] = []
        for path in sorted(self.root.rglob(".env*")):
            name = path.name
            if not (name == ".env" or name.startswith(".env.")):
                continue
            if _is_template_file(path):
                continue
            rel_parts = path.relative_to(self.root).parts[:-1]
            if any(part in _SKIP_DIRS for part in rel_parts):
                continue
            if path.is_symlink() or not path.is_file():
                continue
            files.append(path)
        return files

    def index(self) -> IndexStats:
        stats = IndexStats()
        for path in self.iter_env_files():
            stats.files_scanned += 1
            rel = path.relative_to(self.root).as_posix()
            try:
                if path.stat().st_size > _MAX_ENV_FILE_BYTES:
                    stats.errors.append(f"{rel}: skipped (larger than {_MAX_ENV_FILE_BYTES} bytes)")
                    continue
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                stats.errors.append(f"{rel}: {type(exc).__name__}")
                continue
            self._index_content(rel, content, stats)
        return stats

    def _index_content(self, rel: str, content: str, stats: IndexStats) -> None:
        for line_no, line in enumerate(content.splitlines(), start=1):
            match = _ASSIGNMENT_RE.match(line)
            if not match:
                continue
            key = match.group("key")
            value = parse_env_value(match.group("rest"))
            if value is None or len(value) < 4:
                continue
            location = f"{rel}:{line_no}"
            recorded_shas: set[str] = set()

            for candidate in self.detector.detect(line):
                raw = candidate.raw
                sha = secret_sha256(raw)
                if sha in recorded_shas:
                    continue
                recorded_shas.add(sha)
                self.store.record(
                    raw,
                    candidate.secret_type,
                    SourceType.ENV_FILE.value,
                    location,
                    ttl_days=self.ttl_days,
                )
                stats.secrets_indexed += 1

            if (
                _SENSITIVE_KEY_RE.search(key)
                and not is_placeholder(value)
                and not value.isdigit()
                and len(value) >= 4
            ):
                sha = secret_sha256(value)
                if sha not in recorded_shas:
                    self.store.record(
                        value,
                        _infer_secret_type(key, value),
                        SourceType.ENV_FILE.value,
                        location,
                        ttl_days=self.ttl_days,
                    )
                    stats.secrets_indexed += 1
                    recorded_shas.add(sha)


def index_env_files(
    root: Path | str,
    store: ProvenanceMemory,
    *,
    detector: Detector | None = None,
    ttl_days: float | None = None,
) -> IndexStats:
    return EnvIndexer(root, store, detector=detector, ttl_days=ttl_days).index()
