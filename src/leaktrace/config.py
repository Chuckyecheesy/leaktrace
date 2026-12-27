"""Configuration loading, defaults, environment overrides and path resolution."""

from __future__ import annotations

import ipaddress
import os
import subprocess
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
)

from .errors import ConfigError

__all__ = [
    "AppConfig",
    "CONFIG_FILENAME",
    "DB_FILENAME",
    "DEFAULT_CONFIG_TEXT",
    "DetectionSettings",
    "GuardSettings",
    "IndexerSettings",
    "LOCAL_STATE_DIR",
    "LoadedConfig",
    "MemorySettings",
    "OllamaSettings",
    "ScannerSettings",
    "find_repo_root",
    "load_config",
    "parse_config",
    "resolve_claude_dir",
    "resolve_db_path",
    "resolve_ollama_enabled",
    "resolve_workspace_root",
    "validate_ollama_config",
    "validate_ollama_url",
]

CONFIG_FILENAME = ".leaktrace.toml"
LOCAL_STATE_DIR = ".leaktrace"
DB_FILENAME = "provenance.db"

# This text is the `leaktrace init` template. It must stay identical to the
# TOML block in SPEC.md Section 5; tests enforce the match.
DEFAULT_CONFIG_TEXT = """[detection]
entropy_threshold = 4.5
entropy_min_length = 24
generic_min_length = 8
enable_decoders = true
enable_url_inspector = true
max_decode_depth = 3
max_decodes = 64

[memory]
# db_path = ".leaktrace/provenance.db"   # empty or absent: auto-resolve below
ttl_days = 30
ngram_size = 8
min_partial_ngram_hits = 2

[ollama]
enabled = false
url = "http://localhost:11434"
model = "qwen2.5-coder:3b"
timeout_seconds = 20.0

[indexers]
env_enabled = true
claude_enabled = true
claude_scope = "repo"                     # "repo" or "all"
# claude_dir = "~/.claude"

[guard]
block_outbound = true
stream_mode = "buffer"                   # "buffer" or "window"
holdback_chars = 256                     # 16..4096, used only in window mode

[scanner]
max_log_bytes = 52428800
"""


def _require_bool(value: Any) -> Any:
    if not isinstance(value, bool):
        raise ValueError("must be a boolean")
    return value


def _require_int(value: Any) -> Any:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("must be an integer")
    return value


def _require_number(value: Any) -> Any:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("must be a number")
    return float(value)


def _require_str(value: Any) -> Any:
    if not isinstance(value, str):
        raise ValueError("must be a string")
    return value


def _require_optional_str(value: Any) -> Any:
    if value is None or isinstance(value, str):
        return value
    raise ValueError("must be a string or null")


_StrictBool = Annotated[bool, BeforeValidator(_require_bool)]
_StrictInt = Annotated[int, BeforeValidator(_require_int)]
_StrictNumber = Annotated[float, BeforeValidator(_require_number)]
_StrictStr = Annotated[str, BeforeValidator(_require_str)]
_OptionalStr = Annotated[str | None, BeforeValidator(_require_optional_str)]
_ClaudeScope = Annotated[Literal["repo", "all"], BeforeValidator(_require_str)]
_StreamMode = Annotated[Literal["buffer", "window"], BeforeValidator(_require_str)]


class _Section(BaseModel):
    model_config = ConfigDict(extra="ignore")


class DetectionSettings(_Section):
    entropy_threshold: _StrictNumber = Field(
        default=4.5, gt=0.0, le=8.0, allow_inf_nan=False
    )
    entropy_min_length: _StrictInt = Field(default=24, ge=16)
    generic_min_length: _StrictInt = Field(default=8, ge=6)
    enable_decoders: _StrictBool = True
    enable_url_inspector: _StrictBool = True
    max_decode_depth: _StrictInt = Field(default=3, ge=0, le=8)
    max_decodes: _StrictInt = Field(default=64, ge=0, le=1000)


class MemorySettings(_Section):
    db_path: _OptionalStr = None
    ttl_days: _StrictNumber = Field(
        default=30.0, gt=0.0, allow_inf_nan=False
    )
    ngram_size: _StrictInt = Field(default=8, ge=6, le=32)
    min_partial_ngram_hits: _StrictInt = Field(default=2, ge=1, le=32)

    @field_validator("db_path", mode="before")
    @classmethod
    def _blank_db_path_is_absent(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            return None
        return value


class OllamaSettings(_Section):
    enabled: _StrictBool = False
    url: _StrictStr = "http://localhost:11434"
    model: _StrictStr = "qwen2.5-coder:3b"
    timeout_seconds: _StrictNumber = Field(
        default=20.0, gt=0.0, allow_inf_nan=False
    )


class IndexerSettings(_Section):
    env_enabled: _StrictBool = True
    claude_enabled: _StrictBool = True
    claude_scope: _ClaudeScope = "repo"
    claude_dir: _OptionalStr = None

    @field_validator("claude_dir", mode="before")
    @classmethod
    def _blank_claude_dir_is_absent(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            return None
        return value


class GuardSettings(_Section):
    block_outbound: _StrictBool = True
    stream_mode: _StreamMode = "buffer"
    holdback_chars: _StrictInt = Field(default=256, ge=16, le=4096)


class ScannerSettings(_Section):
    max_log_bytes: _StrictInt = Field(default=50 * 1024 * 1024, ge=1024)


class AppConfig(_Section):
    detection: DetectionSettings = Field(default_factory=DetectionSettings)
    memory: MemorySettings = Field(default_factory=MemorySettings)
    ollama: OllamaSettings = Field(default_factory=OllamaSettings)
    indexers: IndexerSettings = Field(default_factory=IndexerSettings)
    guard: GuardSettings = Field(default_factory=GuardSettings)
    scanner: ScannerSettings = Field(default_factory=ScannerSettings)


@dataclass(frozen=True)
class LoadedConfig:
    """Result of locating and loading configuration.

    ``cwd`` is the invocation directory (or guard root override).
    ``config_dir`` is the directory holding the nearest ``.leaktrace.toml``.
    """

    config: AppConfig
    path: Path | None
    cwd: Path
    config_dir: Path | None

    @property
    def root(self) -> Path:
        """The configuration directory when a config exists, else ``cwd``."""
        return self.config_dir or self.cwd


def _as_bool(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_text(env: Mapping[str, str], name: str) -> str | None:
    value = env.get(name)
    if value is None or not value.strip():
        return None
    return value.strip()


def _apply_env_overrides(
    config: AppConfig,
    environ: Mapping[str, str] | None = None,
) -> AppConfig:
    env = os.environ if environ is None else environ
    data = config.model_dump()
    if "LEAKTRACE_OLLAMA" in env:
        data["ollama"]["enabled"] = _as_bool(env["LEAKTRACE_OLLAMA"])
    ollama_url = _env_text(env, "LEAKTRACE_OLLAMA_URL")
    if ollama_url is not None:
        data["ollama"]["url"] = ollama_url
    ollama_model = _env_text(env, "LEAKTRACE_OLLAMA_MODEL")
    if ollama_model is not None:
        data["ollama"]["model"] = ollama_model
    db_path = _env_text(env, "LEAKTRACE_DB_PATH")
    if db_path is not None:
        data["memory"]["db_path"] = db_path
    ttl_raw = _env_text(env, "LEAKTRACE_TTL_DAYS")
    if ttl_raw is not None:
        try:
            data["memory"]["ttl_days"] = float(ttl_raw)
        except ValueError as exc:
            raise ConfigError("LEAKTRACE_TTL_DAYS must be a number") from exc
    claude_dir = _env_text(env, "LEAKTRACE_CLAUDE_DIR")
    if claude_dir is not None:
        data["indexers"]["claude_dir"] = claude_dir
    claude_scope = _env_text(env, "LEAKTRACE_CLAUDE_SCOPE")
    if claude_scope is not None:
        data["indexers"]["claude_scope"] = claude_scope
    try:
        return AppConfig.model_validate(data)
    except ValidationError as exc:
        first = exc.errors()[0]
        location = ".".join(str(part) for part in first.get("loc", ()))
        raise ConfigError(
            f"Invalid environment override at {location or 'root'}: {first['msg']}"
        ) from exc


def parse_config(data: dict[str, Any] | None = None) -> AppConfig:
    """Validate raw configuration data and raise ``ConfigError`` when invalid."""
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ConfigError("Invalid config: the top level must be a table")
    try:
        return AppConfig.model_validate(data)
    except ValidationError as exc:
        first = exc.errors()[0]
        location = ".".join(str(part) for part in first.get("loc", ()))
        raise ConfigError(
            f"Invalid config at {location or 'root'}: {first['msg']}"
        ) from exc


def load_config(
    start: Path | str | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> LoadedConfig:
    """Find the nearest ``.leaktrace.toml`` from ``start`` upward and apply env overrides."""
    raw_start = Path(start) if start is not None else Path.cwd()
    raw_start = raw_start.expanduser()
    if raw_start.is_file():
        raw_start = raw_start.parent
    cwd = raw_start.resolve()
    for directory in (cwd, *cwd.parents):
        candidate = directory / CONFIG_FILENAME
        if candidate.is_file():
            try:
                raw = tomllib.loads(candidate.read_text(encoding="utf-8"))
            except OSError as exc:
                raise ConfigError(
                    f"Cannot read {candidate.name}: {type(exc).__name__}"
                ) from exc
            except UnicodeDecodeError as exc:
                raise ConfigError(
                    f"Cannot decode {candidate.name}: {type(exc).__name__}"
                ) from exc
            except tomllib.TOMLDecodeError as exc:
                raise ConfigError(f"Invalid TOML in {candidate.name}: {exc}") from exc
            config = _apply_env_overrides(parse_config(raw), environ)
            return LoadedConfig(
                config=config, path=candidate, cwd=cwd, config_dir=directory
            )
    return LoadedConfig(
        config=_apply_env_overrides(AppConfig(), environ),
        path=None,
        cwd=cwd,
        config_dir=None,
    )


def find_repo_root(cwd: Path | str | None = None) -> Path | None:
    """Return the Git work-tree root for ``cwd``, or ``None`` when outside one."""
    directory = Path(cwd if cwd is not None else Path.cwd()).expanduser()
    if not directory.is_dir():
        return None
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        result = subprocess.run(
            [
                "git",
                "--no-pager",
                "-c",
                "core.quotePath=false",
                "-C",
                str(directory),
                "rev-parse",
                "--show-toplevel",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    output = result.stdout.strip()
    if not output:
        return None
    try:
        return Path(output).expanduser().resolve()
    except OSError:
        return None


def resolve_workspace_root(
    cwd: Path | str | None = None,
    *,
    config_dir: Path | str | None = None,
    repo_root: Path | str | None = None,
) -> Path:
    """Return ``repo_root`` when present, else ``config_dir``, else ``cwd``.

    When ``repo_root`` is not supplied it is detected from ``cwd`` with Git.
    """
    cwd_path = Path(cwd if cwd is not None else Path.cwd()).expanduser().resolve()
    if repo_root is not None:
        return Path(repo_root).expanduser().resolve()
    detected = find_repo_root(cwd_path)
    if detected is not None:
        return detected
    if config_dir is not None:
        return Path(config_dir).expanduser().resolve()
    return cwd_path


def resolve_db_path(
    config: AppConfig,
    *,
    cwd: Path | str | None = None,
    config_dir: Path | str | None = None,
    repo_root: Path | str | None = None,
    home: Path | str | None = None,
) -> Path:
    """Resolve the provenance DB path according to SPEC.md D-02.

    Priority: explicit ``memory.db_path``; then ``<config_dir>/.leaktrace`` when
    a config exists; then ``<repo_root>/.leaktrace`` when that state directory
    exists; otherwise ``~/.leaktrace/provenance.db``. When ``repo_root`` is not
    supplied it is detected from ``cwd`` with Git.
    """
    cwd_path = Path(cwd if cwd is not None else Path.cwd()).expanduser().resolve()
    config_path = (
        Path(config_dir).expanduser().resolve() if config_dir is not None else None
    )
    if repo_root is not None:
        repo_path: Path | None = Path(repo_root).expanduser().resolve()
    else:
        repo_path = find_repo_root(cwd_path)
    workspace = resolve_workspace_root(
        cwd_path, config_dir=config_path, repo_root=repo_path
    )
    configured = config.memory.db_path
    if configured:
        if configured.strip() == ":memory:":
            return Path(":memory:")
        path = Path(configured).expanduser()
        if path.is_absolute():
            return path
        base = config_path if config_path is not None else workspace
        return (base / path).resolve()
    if config_path is not None:
        return (config_path / LOCAL_STATE_DIR / DB_FILENAME).resolve()
    if repo_path is not None and (repo_path / LOCAL_STATE_DIR).is_dir():
        return (repo_path / LOCAL_STATE_DIR / DB_FILENAME).resolve()
    home_path = (
        Path(home).expanduser() if home is not None else Path.home().expanduser()
    )
    return (home_path / LOCAL_STATE_DIR / DB_FILENAME).resolve()


def resolve_claude_dir(
    config: AppConfig,
    *,
    home: Path | str | None = None,
) -> Path:
    """Resolve the Claude Code transcript directory (``indexers.claude_dir``)."""
    configured = config.indexers.claude_dir
    if configured:
        return Path(configured).expanduser()
    home_path = (
        Path(home).expanduser() if home is not None else Path.home().expanduser()
    )
    return home_path / ".claude"


_LOOPBACK_HOSTNAMES = frozenset({"localhost", "127.0.0.1", "::1"})


def _is_loopback_host(host: str) -> bool:
    normalized = host.strip().lower().rstrip(".")
    if normalized in _LOOPBACK_HOSTNAMES:
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def validate_ollama_url(url: str) -> str:
    """Validate that an Ollama base URL is a plain loopback HTTP(S) URL.

    Raises ``ConfigError`` without echoing the URL. Returns the stripped URL.
    """
    text = url.strip() if isinstance(url, str) else ""
    if not text or any(ch.isspace() for ch in text):
        raise ConfigError("ollama.url must be a loopback http(s) URL")
    try:
        parts = urlsplit(text)
        host = parts.hostname
        _ = parts.port  # raises ValueError for an invalid port
    except ValueError as exc:
        raise ConfigError("ollama.url is not a valid URL") from exc
    if parts.scheme.lower() not in {"http", "https"}:
        raise ConfigError("ollama.url must use http or https")
    if not host:
        raise ConfigError("ollama.url must include a host")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ConfigError("ollama.url must not include user information")
    if "?" in text or parts.query:
        raise ConfigError("ollama.url must not include a query string")
    if "#" in text or parts.fragment:
        raise ConfigError("ollama.url must not include a fragment")
    if not _is_loopback_host(host):
        raise ConfigError("ollama.url must point to a loopback address")
    return text


def resolve_ollama_enabled(config: AppConfig, override: bool | None = None) -> bool:
    """Resolve Ollama enablement: explicit override, then env/config, else false.

    Environment overrides are already merged into ``config.ollama.enabled`` by
    ``load_config``, so an explicit ``override`` has the highest priority.
    """
    if override is not None:
        return bool(override)
    return bool(config.ollama.enabled)


def validate_ollama_config(
    config: AppConfig, *, requested: bool | None = None
) -> None:
    """Raise ``ConfigError`` when Ollama is requested with a non-loopback URL."""
    enabled = resolve_ollama_enabled(config, requested)
    if enabled:
        validate_ollama_url(config.ollama.url)
