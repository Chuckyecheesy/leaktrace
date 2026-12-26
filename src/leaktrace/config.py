"""Configuration loading, defaults and path resolution."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .errors import ConfigError

CONFIG_FILENAME = ".leaktrace.toml"
LOCAL_STATE_DIR = ".leaktrace"
DB_FILENAME = "provenance.db"

DEFAULT_CONFIG_TEXT = """# leaktrace configuration (v0.1)
# Commit this file. The .leaktrace/ state directory stays local and ignored.

[detection]
entropy_threshold = 4.5
entropy_min_length = 24
generic_min_length = 8
enable_decoders = true
enable_url_inspector = true
max_decode_depth = 3
max_decodes = 64

[memory]
# db_path = ".leaktrace/provenance.db"  # empty = local if initialized, else ~/.leaktrace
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
# claude_dir = "~/.claude"

[guard]
block_outbound = true

[scanner]
max_log_bytes = 52428800
"""


class _Section(BaseModel):
    model_config = ConfigDict(extra="ignore")


class DetectionSettings(_Section):
    entropy_threshold: float = Field(default=4.5, gt=0.0, le=8.0)
    entropy_min_length: int = Field(default=24, ge=16)
    generic_min_length: int = Field(default=8, ge=6)
    enable_decoders: bool = True
    enable_url_inspector: bool = True
    max_decode_depth: int = Field(default=3, ge=0, le=8)
    max_decodes: int = Field(default=64, ge=0, le=1000)


class MemorySettings(_Section):
    db_path: str | None = None
    ttl_days: float = Field(default=30.0, gt=0.0)
    ngram_size: int = Field(default=8, ge=6, le=32)
    min_partial_ngram_hits: int = Field(default=2, ge=1, le=32)


class OllamaSettings(_Section):
    enabled: bool = False
    url: str = "http://localhost:11434"
    model: str = "qwen2.5-coder:3b"
    timeout_seconds: float = Field(default=20.0, gt=0.0, le=600.0)


class IndexerSettings(_Section):
    env_enabled: bool = True
    claude_enabled: bool = True
    claude_dir: str | None = None


class GuardSettings(_Section):
    block_outbound: bool = True


class ScannerSettings(_Section):
    max_log_bytes: int = Field(default=50 * 1024 * 1024, ge=1024)


class AppConfig(_Section):
    detection: DetectionSettings = Field(default_factory=DetectionSettings)
    memory: MemorySettings = Field(default_factory=MemorySettings)
    ollama: OllamaSettings = Field(default_factory=OllamaSettings)
    indexers: IndexerSettings = Field(default_factory=IndexerSettings)
    guard: GuardSettings = Field(default_factory=GuardSettings)
    scanner: ScannerSettings = Field(default_factory=ScannerSettings)


@dataclass(frozen=True)
class LoadedConfig:
    config: AppConfig
    path: Path | None
    root: Path


def _as_bool(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _apply_env_overrides(config: AppConfig, environ: dict[str, str] | None = None) -> AppConfig:
    env = os.environ if environ is None else environ
    data = config.model_dump()
    if "LEAKTRACE_OLLAMA" in env:
        data["ollama"]["enabled"] = _as_bool(env["LEAKTRACE_OLLAMA"])
    if env.get("LEAKTRACE_OLLAMA_URL"):
        data["ollama"]["url"] = env["LEAKTRACE_OLLAMA_URL"]
    if env.get("LEAKTRACE_OLLAMA_MODEL"):
        data["ollama"]["model"] = env["LEAKTRACE_OLLAMA_MODEL"]
    if env.get("LEAKTRACE_DB_PATH"):
        data["memory"]["db_path"] = env["LEAKTRACE_DB_PATH"]
    if env.get("LEAKTRACE_TTL_DAYS"):
        try:
            data["memory"]["ttl_days"] = float(env["LEAKTRACE_TTL_DAYS"])
        except ValueError as exc:
            raise ConfigError("LEAKTRACE_TTL_DAYS must be a number") from exc
    if env.get("LEAKTRACE_CLAUDE_DIR"):
        data["indexers"]["claude_dir"] = env["LEAKTRACE_CLAUDE_DIR"]
    try:
        return AppConfig.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"Invalid environment override: {exc.errors()[0]['msg']}") from exc


def parse_config(data: dict[str, Any] | None = None) -> AppConfig:
    try:
        return AppConfig.model_validate(data or {})
    except ValidationError as exc:
        first = exc.errors()[0]
        location = ".".join(str(part) for part in first.get("loc", ()))
        raise ConfigError(f"Invalid config at {location or 'root'}: {first['msg']}") from exc


def load_config(
    start: Path | str | None = None,
    *,
    environ: dict[str, str] | None = None,
) -> LoadedConfig:
    """Find the nearest .leaktrace.toml from ``start`` upward and apply env overrides."""
    cwd = Path(start or Path.cwd()).resolve()
    search = cwd if cwd.is_dir() else cwd.parent
    for directory in (search, *search.parents):
        candidate = directory / CONFIG_FILENAME
        if candidate.is_file():
            try:
                raw = tomllib.loads(candidate.read_text(encoding="utf-8"))
            except (OSError, tomllib.TOMLDecodeError) as exc:
                raise ConfigError(f"Cannot read {candidate.name}: {exc}") from exc
            config = _apply_env_overrides(parse_config(raw), environ)
            return LoadedConfig(config=config, path=candidate, root=directory)
    return LoadedConfig(config=_apply_env_overrides(parse_config(), environ), path=None, root=search)


def resolve_db_path(config: AppConfig, root: Path | str, *, workspace_root: Path | str | None = None) -> Path:
    """Resolve the provenance DB path.

    Priority: explicit ``memory.db_path``, then local ``.leaktrace/provenance.db``
    when the workspace has been initialized, otherwise ``~/.leaktrace/provenance.db``.
    """
    root_path = Path(root).expanduser()
    workspace = Path(workspace_root).expanduser() if workspace_root else root_path
    configured = config.memory.db_path
    if configured:
        path = Path(configured).expanduser()
        return path if path.is_absolute() else (root_path / path).resolve()
    has_local_state = (workspace / LOCAL_STATE_DIR).is_dir() or (root_path / LOCAL_STATE_DIR).is_dir()
    has_local_config = (workspace / CONFIG_FILENAME).is_file() or (root_path / CONFIG_FILENAME).is_file()
    if has_local_state or has_local_config:
        base = workspace if (workspace / LOCAL_STATE_DIR).is_dir() else root_path
        return (base / LOCAL_STATE_DIR / DB_FILENAME).resolve()
    return (Path.home() / LOCAL_STATE_DIR / DB_FILENAME).resolve()


def resolve_claude_dir(config: AppConfig) -> Path:
    configured = config.indexers.claude_dir
    if configured:
        return Path(configured).expanduser()
    return (Path.home() / ".claude").expanduser()
