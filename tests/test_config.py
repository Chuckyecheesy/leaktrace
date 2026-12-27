from __future__ import annotations

import os
import re
import subprocess
import tomllib
from pathlib import Path

import pytest

from leaktrace.config import (
    AppConfig,
    DEFAULT_CONFIG_TEXT,
    DetectionSettings,
    GuardSettings,
    IndexerSettings,
    MemorySettings,
    OllamaSettings,
    ScannerSettings,
    find_repo_root,
    load_config,
    parse_config,
    resolve_claude_dir,
    resolve_db_path,
    resolve_ollama_enabled,
    resolve_workspace_root,
    validate_ollama_config,
    validate_ollama_url,
)
from leaktrace.errors import ConfigError

PROJECT_ROOT = Path(__file__).resolve().parents[1]

SECTION_KEYS = {
    "detection": [
        "entropy_threshold",
        "entropy_min_length",
        "generic_min_length",
        "enable_decoders",
        "enable_url_inspector",
        "max_decode_depth",
        "max_decodes",
    ],
    "memory": ["db_path", "ttl_days", "ngram_size", "min_partial_ngram_hits"],
    "ollama": ["enabled", "url", "model", "timeout_seconds"],
    "indexers": ["env_enabled", "claude_enabled", "claude_scope", "claude_dir"],
    "guard": ["block_outbound", "stream_mode", "holdback_chars"],
    "scanner": ["max_log_bytes"],
}


# ---------------------------------------------------------------- defaults


def test_default_config_text_parses_to_default_app_config():
    parsed = parse_config(tomllib.loads(DEFAULT_CONFIG_TEXT))
    assert parsed == AppConfig()


def test_default_config_text_matches_spec_section_5_template():
    spec = (PROJECT_ROOT / "SPEC.md").read_text(encoding="utf-8")
    section = spec.split("## 5. Configuration contract", 1)[1].split("\n## 6.", 1)[0]
    match = re.search(r"```toml\n(.*?)```", section, re.S)
    assert match is not None
    assert DEFAULT_CONFIG_TEXT == match.group(1)


def test_default_config_text_contains_every_section_5_key():
    for section, keys in SECTION_KEYS.items():
        start = DEFAULT_CONFIG_TEXT.index(f"[{section}]")
        body = DEFAULT_CONFIG_TEXT[start:].split("\n[", 1)[0]
        for key in keys:
            pattern = rf"^\s*#?\s*{re.escape(key)}\s*="
            assert re.search(pattern, body, re.M), f"missing {section}.{key}"


def test_app_config_defaults_match_spec_values():
    config = AppConfig()
    assert config.detection == DetectionSettings(
        entropy_threshold=4.5,
        entropy_min_length=24,
        generic_min_length=8,
        enable_decoders=True,
        enable_url_inspector=True,
        max_decode_depth=3,
        max_decodes=64,
    )
    assert config.memory == MemorySettings(
        db_path=None, ttl_days=30, ngram_size=8, min_partial_ngram_hits=2
    )
    assert config.ollama == OllamaSettings(
        enabled=False,
        url="http://localhost:11434",
        model="qwen2.5-coder:3b",
        timeout_seconds=20.0,
    )
    assert config.indexers == IndexerSettings(
        env_enabled=True,
        claude_enabled=True,
        claude_scope="repo",
        claude_dir=None,
    )
    assert config.guard == GuardSettings(
        block_outbound=True, stream_mode="buffer", holdback_chars=256
    )
    assert config.scanner == ScannerSettings(max_log_bytes=52428800)


# -------------------------------------------------------------- validation


@pytest.mark.parametrize(
    "raw",
    [
        {"memory": {"ttl_days": 0}},
        {"memory": {"ttl_days": -1}},
        {"memory": {"ttl_days": "soon"}},
        {"memory": {"ttl_days": float("inf")}},
        {"memory": {"ngram_size": 5}},
        {"memory": {"ngram_size": 33}},
        {"memory": {"min_partial_ngram_hits": 0}},
        {"memory": {"min_partial_ngram_hits": 33}},
        {"detection": {"entropy_threshold": 0}},
        {"detection": {"entropy_threshold": 8.5}},
        {"detection": {"entropy_min_length": 15}},
        {"detection": {"generic_min_length": 5}},
        {"detection": {"max_decode_depth": -1}},
        {"detection": {"max_decode_depth": 9}},
        {"detection": {"max_decodes": -1}},
        {"detection": {"max_decodes": 1001}},
        {"detection": {"entropy_threshold": "high"}},
        {"detection": {"enable_decoders": "sometimes"}},
        {"ollama": {"timeout_seconds": 0}},
        {"ollama": {"timeout_seconds": -5}},
        {"guard": {"holdback_chars": 15}},
        {"guard": {"holdback_chars": 4097}},
        {"guard": {"stream_mode": "bogus"}},
        {"guard": {"block_outbound": "not-a-bool"}},
        {"indexers": {"claude_scope": "workspace"}},
        {"scanner": {"max_log_bytes": 1023}},
    ],
)
def test_invalid_config_values_raise_config_error(raw):
    with pytest.raises(ConfigError):
        parse_config(raw)


@pytest.mark.parametrize(
    "raw",
    [
        {"ollama": {"enabled": "false"}},
        {"ollama": {"enabled": "yes"}},
        {"ollama": {"enabled": 1}},
        {"detection": {"enable_decoders": 1}},
        {"detection": {"enable_url_inspector": "true"}},
        {"guard": {"block_outbound": "false"}},
        {"indexers": {"env_enabled": 0}},
        {"indexers": {"claude_enabled": "false"}},
        {"detection": {"entropy_threshold": "4.5"}},
        {"memory": {"ttl_days": "30"}},
        {"memory": {"ttl_days": True}},
        {"ollama": {"timeout_seconds": "20"}},
        {"ollama": {"timeout_seconds": False}},
        {"detection": {"max_decodes": 10.0}},
        {"detection": {"entropy_min_length": "24"}},
        {"memory": {"ngram_size": 8.0}},
        {"guard": {"holdback_chars": "256"}},
        {"scanner": {"max_log_bytes": 1024.0}},
        {"indexers": {"claude_scope": 1}},
        {"guard": {"stream_mode": 2}},
        {"ollama": {"url": 11434}},
        {"ollama": {"model": True}},
        {"memory": {"db_path": 123}},
        {"indexers": {"claude_dir": 123}},
    ],
)
def test_wrong_toml_types_raise_config_error(raw):
    with pytest.raises(ConfigError):
        parse_config(raw)


def test_integers_are_accepted_for_float_fields():
    config = parse_config(
        {
            "detection": {"entropy_threshold": 5},
            "memory": {"ttl_days": 30},
            "ollama": {"timeout_seconds": 20},
        }
    )
    assert config.detection.entropy_threshold == 5.0
    assert isinstance(config.detection.entropy_threshold, float)
    assert config.memory.ttl_days == 30.0
    assert config.ollama.timeout_seconds == 20.0


def test_invalid_config_error_names_the_field():
    with pytest.raises(ConfigError, match="guard.holdback_chars"):
        parse_config({"guard": {"holdback_chars": 1}})


def test_valid_boundary_values_are_accepted():
    config = parse_config(
        {
            "detection": {
                "entropy_threshold": 8.0,
                "entropy_min_length": 16,
                "generic_min_length": 6,
                "max_decode_depth": 0,
                "max_decodes": 0,
            },
            "memory": {
                "ttl_days": 0.5,
                "ngram_size": 6,
                "min_partial_ngram_hits": 1,
            },
            "ollama": {"timeout_seconds": 0.1},
            "indexers": {"claude_scope": "all"},
            "guard": {"stream_mode": "window", "holdback_chars": 16},
            "scanner": {"max_log_bytes": 1024},
        }
    )
    assert config.detection.max_decode_depth == 0
    assert config.memory.ngram_size == 6
    assert config.indexers.claude_scope == "all"
    assert config.guard.holdback_chars == 16
    assert parse_config(
        {"guard": {"holdback_chars": 4096}}
    ).guard.holdback_chars == 4096
    assert parse_config(
        {"detection": {"entropy_threshold": 0.1}}
    ).detection.entropy_threshold == 0.1
    assert parse_config({"memory": {"ngram_size": 32}}).memory.ngram_size == 32
    assert parse_config(
        {"memory": {"min_partial_ngram_hits": 32}}
    ).memory.min_partial_ngram_hits == 32
    assert parse_config({"detection": {"max_decodes": 1000}}).detection.max_decodes == 1000


def test_unknown_keys_are_ignored():
    config = parse_config(
        {
            "unknown_section": {"x": 1},
            "detection": {"mystery_key": "ignored", "max_decode_depth": 2},
            "guard": {"extra": True},
        }
    )
    assert config.detection.max_decode_depth == 2
    assert config.guard.block_outbound is True


def test_blank_optional_paths_are_treated_as_absent():
    config = parse_config(
        {"memory": {"db_path": "   "}, "indexers": {"claude_dir": ""}}
    )
    assert config.memory.db_path is None
    assert config.indexers.claude_dir is None


# --------------------------------------------------------- env overrides


def test_env_overrides_apply_without_a_config_file(tmp_path):
    loaded = load_config(
        tmp_path,
        environ={
            "LEAKTRACE_OLLAMA": "yes",
            "LEAKTRACE_OLLAMA_URL": "http://127.0.0.1:9999",
            "LEAKTRACE_OLLAMA_MODEL": "test-model",
            "LEAKTRACE_DB_PATH": "custom.db",
            "LEAKTRACE_TTL_DAYS": "7.5",
            "LEAKTRACE_CLAUDE_DIR": "/tmp/fake-claude",
            "LEAKTRACE_CLAUDE_SCOPE": "all",
        },
    )
    config = loaded.config
    assert loaded.path is None
    assert config.ollama.enabled is True
    assert config.ollama.url == "http://127.0.0.1:9999"
    assert config.ollama.model == "test-model"
    assert config.memory.db_path == "custom.db"
    assert config.memory.ttl_days == 7.5
    assert config.indexers.claude_dir == "/tmp/fake-claude"
    assert config.indexers.claude_scope == "all"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("1", True),
        ("true", True),
        ("TRUE", True),
        ("yes", True),
        ("on", True),
        ("  Yes  ", True),
        ("0", False),
        ("false", False),
        ("no", False),
        ("off", False),
        ("maybe", False),
        ("", False),
    ],
)
def test_env_boolean_override_parsing(tmp_path, value, expected):
    loaded = load_config(tmp_path, environ={"LEAKTRACE_OLLAMA": value})
    assert loaded.config.ollama.enabled is expected


def test_env_overrides_take_precedence_over_config_file(tmp_path):
    (tmp_path / ".leaktrace.toml").write_text(
        """
[ollama]
enabled = false
url = "http://localhost:11434"
model = "from-config"

[memory]
db_path = "from-config.db"
ttl_days = 10

[indexers]
claude_dir = "~/from-config-claude"
claude_scope = "repo"
""",
        encoding="utf-8",
    )
    from_config = load_config(tmp_path, environ={})
    assert from_config.config.ollama.enabled is False
    assert from_config.config.ollama.model == "from-config"
    assert from_config.config.memory.db_path == "from-config.db"
    assert from_config.config.memory.ttl_days == 10.0
    assert from_config.config.indexers.claude_scope == "repo"

    overridden = load_config(
        tmp_path,
        environ={
            "LEAKTRACE_OLLAMA": "true",
            "LEAKTRACE_OLLAMA_URL": "http://localhost:2222",
            "LEAKTRACE_OLLAMA_MODEL": "from-env",
            "LEAKTRACE_DB_PATH": "from-env.db",
            "LEAKTRACE_TTL_DAYS": "3",
            "LEAKTRACE_CLAUDE_DIR": "~/from-env-claude",
            "LEAKTRACE_CLAUDE_SCOPE": "all",
        },
    )
    config = overridden.config
    assert config.ollama.enabled is True
    assert config.ollama.url == "http://localhost:2222"
    assert config.ollama.model == "from-env"
    assert config.memory.db_path == "from-env.db"
    assert config.memory.ttl_days == 3.0
    assert config.indexers.claude_dir == "~/from-env-claude"
    assert config.indexers.claude_scope == "all"


def test_env_ollama_false_disables_config_enabled_layer(tmp_path):
    (tmp_path / ".leaktrace.toml").write_text(
        "[ollama]\nenabled = true\n", encoding="utf-8"
    )
    disabled = load_config(tmp_path, environ={"LEAKTRACE_OLLAMA": "false"})
    assert disabled.config.ollama.enabled is False
    assert resolve_ollama_enabled(disabled.config) is False
    assert resolve_ollama_enabled(disabled.config, True) is True

    enabled = load_config(tmp_path, environ={"LEAKTRACE_OLLAMA": "true"})
    assert enabled.config.ollama.enabled is True
    assert resolve_ollama_enabled(enabled.config) is True
    assert resolve_ollama_enabled(enabled.config, False) is False


@pytest.mark.parametrize(
    "environ",
    [
        {"LEAKTRACE_TTL_DAYS": "not-a-number"},
        {"LEAKTRACE_TTL_DAYS": "0"},
        {"LEAKTRACE_CLAUDE_SCOPE": "bogus"},
    ],
)
def test_invalid_env_overrides_raise_config_error(tmp_path, environ):
    with pytest.raises(ConfigError):
        load_config(tmp_path, environ=environ)


# ------------------------------------------------------ config file search


def test_load_config_finds_nearest_config_from_nested_directory(tmp_path):
    root = (tmp_path / "repo").resolve()
    inner = root / "pkg" / "sub"
    inner.mkdir(parents=True)
    (root / ".leaktrace.toml").write_text(
        "[memory]\nttl_days = 11\n", encoding="utf-8"
    )
    loaded = load_config(inner, environ={})
    assert loaded.path == root / ".leaktrace.toml"
    assert loaded.config_dir == root
    assert loaded.cwd == inner
    assert loaded.root == root
    assert loaded.config.memory.ttl_days == 11.0

    (root / "pkg" / ".leaktrace.toml").write_text(
        "[memory]\nttl_days = 22\n", encoding="utf-8"
    )
    nearest = load_config(inner, environ={})
    assert nearest.path == root / "pkg" / ".leaktrace.toml"
    assert nearest.config_dir == root / "pkg"
    assert nearest.config.memory.ttl_days == 22.0
    assert nearest.root == root / "pkg"


def test_load_config_without_config_uses_defaults(tmp_path):
    nested = (tmp_path / "plain" / "deep").resolve()
    nested.mkdir(parents=True)
    loaded = load_config(nested, environ={})
    assert loaded.path is None
    assert loaded.config_dir is None
    assert loaded.cwd == nested
    assert loaded.root == nested
    assert loaded.config == AppConfig()


def test_partial_config_file_merges_with_defaults(tmp_path):
    (tmp_path / ".leaktrace.toml").write_text(
        "[detection]\nmax_decode_depth = 1\n\n[unknown]\nvalue = 3\n",
        encoding="utf-8",
    )
    loaded = load_config(tmp_path, environ={})
    assert loaded.config.detection.max_decode_depth == 1
    assert loaded.config.detection.max_decodes == 64
    assert loaded.config.memory.ttl_days == 30.0
    assert loaded.config.guard.holdback_chars == 256


def test_invalid_config_file_raises_config_error(tmp_path):
    (tmp_path / ".leaktrace.toml").write_text(
        "[guard]\nholdback_chars = 2\n", encoding="utf-8"
    )
    with pytest.raises(ConfigError, match="guard.holdback_chars"):
        load_config(tmp_path, environ={})


def test_malformed_toml_raises_config_error(tmp_path):
    (tmp_path / ".leaktrace.toml").write_text("[guard\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="Invalid TOML"):
        load_config(tmp_path, environ={})


# ----------------------------------------------------------- path resolution


def test_find_repo_root_detects_git_worktree(tmp_path):
    repo = (tmp_path / "repo").resolve()
    nested = repo / "a" / "b"
    nested.mkdir(parents=True)
    env = dict(os.environ)
    env.update({"GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"})
    subprocess.run(
        ["git", "init", "-q", "-b", "main", str(repo)],
        check=True,
        env=env,
        capture_output=True,
    )
    assert find_repo_root(nested) == repo
    plain = tmp_path / "plain"
    plain.mkdir()
    assert find_repo_root(plain) is None
    assert find_repo_root(tmp_path / "does-not-exist") is None


def test_resolve_workspace_root_precedence(tmp_path):
    cwd = tmp_path / "cwd"
    config_dir = tmp_path / "config"
    repo_root = tmp_path / "repo"
    for directory in (cwd, config_dir, repo_root):
        directory.mkdir()
    assert resolve_workspace_root(cwd) == cwd.resolve()
    assert resolve_workspace_root(cwd, config_dir=config_dir) == config_dir.resolve()
    assert (
        resolve_workspace_root(cwd, config_dir=config_dir, repo_root=repo_root)
        == repo_root.resolve()
    )


def test_workspace_root_and_db_path_auto_detect_git_repository(tmp_path):
    repo = (tmp_path / "repo").resolve()
    nested = repo / "src" / "pkg"
    nested.mkdir(parents=True)
    env = dict(os.environ)
    env.update({"GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"})
    subprocess.run(
        ["git", "init", "-q", "-b", "main", str(repo)],
        check=True,
        env=env,
        capture_output=True,
    )
    assert resolve_workspace_root(nested) == repo
    assert resolve_workspace_root(nested, config_dir=tmp_path / "config") == repo

    relative = parse_config({"memory": {"db_path": "local.db"}})
    assert resolve_db_path(relative, cwd=nested, home=tmp_path / "home") == (
        repo / "local.db"
    ).resolve()

    (repo / ".leaktrace").mkdir()
    automatic = parse_config({})
    assert resolve_db_path(automatic, cwd=nested, home=tmp_path / "home") == (
        repo / ".leaktrace" / "provenance.db"
    ).resolve()


def test_resolve_db_path_explicit_relative_against_config_dir(tmp_path):
    repo = tmp_path / "repo"
    config_dir = repo / "service"
    nested = config_dir / "deep"
    nested.mkdir(parents=True)
    config = parse_config({"memory": {"db_path": "state/custom.db"}})
    path = resolve_db_path(
        config,
        cwd=nested,
        config_dir=config_dir,
        repo_root=repo,
        home=tmp_path / "home",
    )
    assert path == (config_dir / "state" / "custom.db").resolve()


def test_resolve_db_path_explicit_relative_without_config_uses_workspace_root(tmp_path):
    repo = tmp_path / "repo"
    nested = repo / "apps" / "api"
    nested.mkdir(parents=True)
    config = parse_config({"memory": {"db_path": "local.db"}})
    path = resolve_db_path(
        config, cwd=nested, config_dir=None, repo_root=repo, home=tmp_path / "home"
    )
    assert path == (repo / "local.db").resolve()


def test_resolve_db_path_explicit_absolute_is_used_as_given(tmp_path):
    absolute = tmp_path / "elsewhere" / "custom.db"
    config = parse_config({"memory": {"db_path": str(absolute)}})
    path = resolve_db_path(
        config,
        cwd=tmp_path,
        config_dir=tmp_path,
        repo_root=tmp_path,
        home=tmp_path / "home",
    )
    assert path == absolute


def test_resolve_db_path_expands_tilde_in_explicit_path(tmp_path):
    isolated_home = Path(os.environ["HOME"])
    config = parse_config({"memory": {"db_path": "~/secrets/provenance.db"}})
    path = resolve_db_path(
        config,
        cwd=tmp_path,
        config_dir=tmp_path,
        repo_root=tmp_path,
        home=tmp_path / "other-home",
    )
    assert path == isolated_home / "secrets" / "provenance.db"


def test_resolve_db_path_with_config_uses_config_dir_local_state(tmp_path):
    repo = tmp_path / "repo"
    config_dir = repo / "service"
    nested = config_dir / "src"
    nested.mkdir(parents=True)
    (repo / ".leaktrace").mkdir()
    (config_dir / ".leaktrace.toml").write_text("", encoding="utf-8")
    loaded = load_config(nested, environ={})
    path = resolve_db_path(
        loaded.config,
        cwd=loaded.cwd,
        config_dir=loaded.config_dir,
        repo_root=repo,
        home=tmp_path / "home",
    )
    assert path == (config_dir / ".leaktrace" / "provenance.db").resolve()


def test_resolve_db_path_without_config_uses_repo_local_state_when_present(tmp_path):
    repo = tmp_path / "repo"
    nested = repo / "src"
    nested.mkdir(parents=True)
    (repo / ".leaktrace").mkdir()
    config = parse_config({})
    path = resolve_db_path(
        config,
        cwd=nested,
        config_dir=None,
        repo_root=repo,
        home=tmp_path / "home",
    )
    assert path == (repo / ".leaktrace" / "provenance.db").resolve()


def test_resolve_db_path_falls_back_to_global_home(tmp_path):
    repo = tmp_path / "repo"
    nested = repo / "src"
    nested.mkdir(parents=True)
    home = tmp_path / "home"
    config = parse_config({})
    path = resolve_db_path(
        config,
        cwd=nested,
        config_dir=None,
        repo_root=repo,
        home=home,
    )
    assert path == (home / ".leaktrace" / "provenance.db").resolve()


def test_resolve_db_path_ignores_non_repo_state_directory_without_config(tmp_path):
    cwd = tmp_path / "plain"
    cwd.mkdir()
    (cwd / ".leaktrace").mkdir()
    home = tmp_path / "home"
    config = parse_config({})
    path = resolve_db_path(
        config, cwd=cwd, config_dir=None, repo_root=None, home=home
    )
    assert path == (home / ".leaktrace" / "provenance.db").resolve()


def test_resolve_db_path_env_override_wins_over_config(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    (project / ".leaktrace.toml").write_text(
        '[memory]\ndb_path = "from-config.db"\n', encoding="utf-8"
    )
    loaded = load_config(project, environ={"LEAKTRACE_DB_PATH": "from-env.db"})
    assert loaded.config.memory.db_path == "from-env.db"
    path = resolve_db_path(
        loaded.config,
        cwd=project,
        config_dir=loaded.config_dir,
        repo_root=None,
        home=tmp_path / "home",
    )
    assert path == (project / "from-env.db").resolve()


def test_resolve_db_path_treats_blank_configured_path_as_absent(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    (project / ".leaktrace.toml").write_text(
        '[memory]\ndb_path = "  "\n', encoding="utf-8"
    )
    loaded = load_config(project, environ={})
    assert loaded.config.memory.db_path is None
    path = resolve_db_path(
        loaded.config,
        cwd=project,
        config_dir=loaded.config_dir,
        repo_root=None,
        home=tmp_path / "home",
    )
    assert path == (project / ".leaktrace" / "provenance.db").resolve()


def test_resolve_claude_dir_default_configured_and_env(tmp_path):
    home = tmp_path / "home"
    assert resolve_claude_dir(AppConfig(), home=home) == home / ".claude"

    explicit = parse_config({"indexers": {"claude_dir": str(tmp_path / "abs")}})
    assert resolve_claude_dir(explicit, home=home) == tmp_path / "abs"

    configured = parse_config({"indexers": {"claude_dir": "~/alt-claude"}})
    assert resolve_claude_dir(configured) == Path.home() / "alt-claude"

    loaded = load_config(
        tmp_path, environ={"LEAKTRACE_CLAUDE_DIR": "~/env-claude"}
    )
    assert resolve_claude_dir(loaded.config) == Path.home() / "env-claude"

    blank = parse_config({"indexers": {"claude_dir": "   "}})
    assert blank.indexers.claude_dir is None
    assert resolve_claude_dir(blank, home=home) == home / ".claude"


# -------------------------------------------------------------- Ollama URL


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:11434",
        "http://localhost",
        "https://localhost:11434/",
        "http://127.0.0.1:11434",
        "http://127.0.0.2:11434",
        "http://[::1]:11434",
        "http://127.0.0.1:11434/prefix",
    ],
)
def test_validate_ollama_url_accepts_loopback(url):
    assert validate_ollama_url(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com:11434",
        "https://ollama.example.com",
        "http://0.0.0.0:11434",
        "http://localhost.evil.example:11434",
        "http://127.0.0.1.evil.example",
        "http://user:pass@localhost:11434",
        "http://user@localhost:11434",
        "http://localhost:11434/?x=1",
        "http://localhost:11434?x=1",
        "http://localhost:11434/#fragment",
        "http://localhost:11434#fragment",
        "ftp://localhost:11434",
        "localhost:11434",
        "http://",
        "http://localhost:notaport",
        "http://localhost:11434 bad",
        "",
    ],
)
def test_validate_ollama_url_rejects_non_loopback_and_unsafe_urls(url):
    with pytest.raises(ConfigError):
        validate_ollama_url(url)


def test_validate_ollama_config_rejects_non_loopback_only_when_requested():
    disabled = parse_config(
        {"ollama": {"enabled": False, "url": "http://example.com:11434"}}
    )
    validate_ollama_config(disabled)
    with pytest.raises(ConfigError):
        validate_ollama_config(disabled, requested=True)

    enabled = parse_config(
        {"ollama": {"enabled": True, "url": "http://example.com:11434"}}
    )
    with pytest.raises(ConfigError):
        validate_ollama_config(enabled)

    valid = parse_config(
        {"ollama": {"enabled": True, "url": "http://127.0.0.1:11434"}}
    )
    validate_ollama_config(valid)


def test_resolve_ollama_enabled_precedence():
    enabled = parse_config({"ollama": {"enabled": True}})
    assert resolve_ollama_enabled(enabled) is True
    assert resolve_ollama_enabled(enabled, False) is False

    disabled = parse_config({"ollama": {"enabled": False}})
    assert resolve_ollama_enabled(disabled) is False
    assert resolve_ollama_enabled(disabled, True) is True


def test_resolve_db_path_accepts_memory_database(tmp_path):
    config = AppConfig(memory=MemorySettings(db_path=":memory:"))
    assert resolve_db_path(config, cwd=tmp_path) == Path(":memory:")
    env_config = load_config(tmp_path, environ={"LEAKTRACE_DB_PATH": ":memory:"}).config
    assert resolve_db_path(env_config, cwd=tmp_path) == Path(":memory:")
