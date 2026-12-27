from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import leaktrace.memory_store as memory_module
from leaktrace.indexers import (
    ClaudeCodeIndexer,
    EnvIndexer,
    index_claude_sessions,
    index_env_files,
)
from leaktrace.indexers.env_indexer import parse_env_value
from leaktrace.memory_store import ProvenanceMemory

KEY = "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2"
KEY2 = "sk-proj-" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6"

needs_posix = pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks/modes")


def _key(tag: str) -> str:
    return "sk-proj-" + (tag * 24)[:24]


class _Clock:
    def __init__(self, start: datetime) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs) -> None:
        self.now = self.now + timedelta(**kwargs)


@pytest.fixture
def clock(monkeypatch):
    c = _Clock(datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc))
    monkeypatch.setattr(memory_module, "utc_now", c)
    return c


@pytest.fixture
def memory():
    store = ProvenanceMemory(":memory:")
    yield store
    store.close()


def _encoded(path: Path) -> str:
    return str(path).replace("/", "-")


def _write_jsonl(path: Path, records: list) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = []
    for record in records:
        lines.append(record if isinstance(record, str) else json.dumps(record))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _write_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


# ----------------------------------------------------------------- env indexer


def test_parse_env_value_quotes_escapes_and_comments():
    assert parse_env_value(r'"a\nb\tc\"d\\e"') == 'a\nb\tc"d\\e'
    assert parse_env_value("'a\\nb'") == "a\\nb"
    assert parse_env_value("abc # comment") == "abc"
    assert parse_env_value("abc#def12") == "abc#def12"
    assert parse_env_value('"unterminated') == "unterminated"
    assert parse_env_value("   ") is None


def test_env_indexing_lines_values_and_types(tmp_path, memory):
    env = tmp_path / ".env"
    env.write_text(
        "\n".join(
            [
                "# comment",
                f"OPENAI_API_KEY={KEY}",
                'export DB_PASSWORD="super-secret-value-1234"',
                "EMPTY=",
                "SHORT=abc",
                "API_TOKEN=abc",
                "API_TOKEN_NUM=123456",
                "API_TOKEN_PLACEHOLDER=changeme",
                "API_TOKEN_OK=abcd",
                "TLS_PRIVATE_KEY=ab12",
                'API_TOKEN_DQ="ab12\\tcd"',
                "API_TOKEN_SQ='ab12\\ncd'",
                'API_TOKEN_UN="unterminated',
                "API_TOKEN_INLINE = value123456 # trailing comment",
                "API_TOKEN_HASH = abc#def12",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    stats = index_env_files(tmp_path, memory)
    assert stats.files_scanned == 1
    assert stats.units_scanned == 14
    assert stats.errors == []
    assert stats.secrets_indexed == memory.count()
    assert memory.count() == 9

    def origin(value: str):
        entries = memory.lookup_exact(value)
        assert len(entries) == 1, value
        return entries[0]

    assert (origin(KEY).source_type, origin(KEY).source_location) == ("ENV_FILE", ".env:2")
    assert origin(KEY).secret_type == "OPENAI_API_KEY"
    assert origin("super-secret-value-1234").source_location == ".env:3"
    assert origin("super-secret-value-1234").secret_type == "GENERIC_SECRET"
    for skipped in ("abc", "123456", "changeme"):
        assert memory.lookup_exact(skipped) == []
    assert (origin("abcd").source_location, origin("abcd").secret_type) == (
        ".env:9",
        "GENERIC_SECRET",
    )
    assert (origin("ab12").source_location, origin("ab12").secret_type) == (
        ".env:10",
        "PRIVATE_KEY",
    )
    assert origin("ab12\tcd").source_location == ".env:11"
    assert origin("ab12\\ncd").source_location == ".env:12"
    assert origin("unterminated").source_location == ".env:13"
    assert origin("value123456").source_location == ".env:14"
    assert origin("abc#def12").source_location == ".env:15"


def test_env_nested_templates_skipped_dirs_and_symlinks(tmp_path, memory):
    def write(rel: str, value: str) -> Path:
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"API_TOKEN={value}\n", encoding="utf-8")
        return path

    write("apps/api/.env", "nestedvalue123")
    write(".env.local", "localvalue123")
    write(".env.example", "examplevalue123")
    write(".env.sample", "samplevalue123")
    write(".env.dist", "distvalue123")
    write(".env.production.example", "prodexample123")
    for directory in (".venv", "node_modules", ".git", "env", "build", ".leaktrace"):
        write(f"{directory}/.env", "skipmevalue123")
    real_env = write("real/.env", "realvalue123")
    symlink_files = False
    try:
        (tmp_path / "linkdir").symlink_to(tmp_path / "real", target_is_directory=True)
        (tmp_path / "real" / ".env.sym").symlink_to(real_env)
        symlink_files = True
    except (OSError, NotImplementedError):
        pass

    stats = EnvIndexer(tmp_path, memory).index()
    assert stats.files_scanned == 3
    assert stats.errors == []
    relative = [p.relative_to(tmp_path).as_posix() for p in EnvIndexer(tmp_path, memory).iter_env_files()]
    expected = [".env.local", "apps/api/.env", "real/.env"]
    assert relative == expected
    assert memory.lookup_exact("nestedvalue123")[0].source_location == "apps/api/.env:1"
    assert memory.lookup_exact("localvalue123")[0].source_location == ".env.local:1"
    assert len(memory.lookup_exact("realvalue123")) == 1
    for skipped in (
        "examplevalue123", "samplevalue123", "distvalue123",
        "prodexample123", "skipmevalue123",
    ):
        assert memory.lookup_exact(skipped) == []
    if symlink_files:
        assert all(
            "linkdir" not in entry.source_location
            for entry in memory.list_entries()
        )


@needs_posix
def test_env_size_limit_and_unreadable_error(tmp_path, memory):
    big = tmp_path / ".env.big"
    big.write_bytes(b"API_TOKEN=" + b"a" * 2_000_000)
    stats = EnvIndexer(tmp_path, memory).index()
    assert stats.files_scanned == 0
    assert stats.units_scanned == 0
    assert len(stats.errors) == 1
    assert ".env.big" in stats.errors[0]
    assert "larger" in stats.errors[0]
    assert "aaaa" not in stats.errors[0]

    perm_dir = tmp_path / "perm"
    perm_dir.mkdir()
    locked = perm_dir / ".env.locked"
    locked.write_text(f"API_TOKEN={KEY}\n", encoding="utf-8")
    locked.chmod(0o000)
    try:
        stats = index_env_files(perm_dir, memory)
    finally:
        locked.chmod(0o644)
    assert stats.files_scanned == 0
    assert stats.errors and ".env.locked" in stats.errors[0]
    assert "PermissionError" in stats.errors[0]
    assert memory.lookup_exact(KEY) == []


def test_env_idempotent_reindex(tmp_path, memory):
    (tmp_path / ".env").write_text(
        f"OPENAI_API_KEY={KEY}\nAPI_TOKEN=value123456\n", encoding="utf-8"
    )
    first = index_env_files(tmp_path, memory)
    count_after_first = memory.count()
    assert count_after_first == 2
    second = index_env_files(tmp_path, memory)
    assert second.secrets_indexed == first.secrets_indexed
    assert memory.count() == count_after_first
    assert len(memory.lookup_exact(KEY)) == 1
    assert len(memory.lookup_exact("value123456")) == 1


# -------------------------------------------------------------- claude indexer


def test_claude_missing_directory_returns_empty_stats(tmp_path, memory):
    ws = tmp_path / "ws"
    ws.mkdir()
    stats = index_claude_sessions(
        memory, claude_dir=tmp_path / "missing", workspace_root=ws
    )
    assert stats.files_scanned == 0
    assert stats.units_scanned == 0
    assert stats.secrets_indexed == 0
    assert stats.access_events_indexed == 0
    assert stats.errors == []


def test_claude_jsonl_sessions_turns_malformed_line_and_access_events(tmp_path, memory):
    ws = tmp_path / "ws"
    ws.mkdir()
    claude = tmp_path / "claude"
    project = claude / "projects" / _encoded(ws)
    long_session = "a" * 80
    records = [
        {
            "sessionId": "abc/123",
            "cwd": str(ws),
            "message": {"role": "user", "content": f"please keep {KEY}"},
        },
        '{"broken": "' + KEY2,
        {
            "sessionId": "abc/123",
            "cwd": str(ws),
            "message": {
                "content": [
                    {"type": "tool_use", "name": "Read", "input": {"file_path": ".env"}},
                    {"type": "tool_use", "name": "Read", "input": {"file_path": "README.md"}},
                    {
                        "type": "tool_use",
                        "name": "Write",
                        "input": {
                            "file_path": "config/prod.pem",
                            "content": f"SECRET={KEY}",
                        },
                    },
                    {"type": "tool_use", "name": "Bash", "input": {"file_path": ".env"}},
                    {"type": "tool_use", "name": "Edit", "input": {"file_path": ".env.example"}},
                ]
            },
        },
        {
            "sessionId": long_session,
            "cwd": str(ws),
            "message": f"another {KEY}",
        },
    ]
    _write_jsonl(project / "session-1.jsonl", records)
    stats = ClaudeCodeIndexer(memory, claude_dir=claude, workspace_root=ws).index()
    assert stats.files_scanned == 1
    assert stats.units_scanned == 4
    assert stats.access_events_indexed == 2
    assert stats.errors == []

    key_locations = {(e.session_id, e.source_location) for e in memory.lookup_exact(KEY)}
    assert key_locations == {
        ("abc_123", "claude_session_abc_123:turn_1"),
        ("abc_123", "claude_session_abc_123:turn_3"),
        (long_session[:64], f"claude_session_{long_session[:64]}:turn_4"),
    }
    assert all(e.source_type == "CLAUDE_CODE" for e in memory.lookup_exact(KEY))

    malformed = memory.lookup_exact(KEY2)
    assert len(malformed) == 1
    assert malformed[0].session_id == "session-1"
    assert malformed[0].source_location == "claude_session_session-1:turn_2"

    events = memory.list_file_access_events()
    assert [(e.file_path, e.tool_name, e.event_kind) for e in events] == [
        (".env", "Read", "read"),
        ("config/prod.pem", "Write", "write"),
    ]
    assert all(e.session_id == "abc_123" for e in events)
    assert all(e.source_location == "claude_session_abc_123:turn_3" for e in events)


def test_claude_json_formats_and_malformed_json_file(tmp_path, memory):
    ws = tmp_path / "ws"
    ws.mkdir()
    claude = tmp_path / "claude"
    project = claude / "projects" / _encoded(ws)
    _write_json(
        project / "session-2.json",
        {
            "sessionId": "json-sess",
            "cwd": str(ws),
            "messages": [
                {"content": f"secret {KEY}"},
                {
                    "content": [
                        {
                            "type": "tool_use",
                            "name": "Edit",
                            "input": {"file_path": ".env"},
                        }
                    ]
                },
            ],
        },
    )
    _write_json(
        project / "transcript-list.json",
        [{"sessionId": "list-sess", "cwd": str(ws), "content": f"k {KEY2}"}],
    )
    _write_json(
        project / "session-single.json",
        {"sessionId": "single-sess", "cwd": str(ws), "content": f"k {_key('C')}"},
    )
    (project / "transcript-bad.json").write_text(
        '{"broken": ' + _key("D") + " oops", encoding="utf-8"
    )
    stats = ClaudeCodeIndexer(memory, claude_dir=claude, workspace_root=ws).index()
    assert stats.files_scanned == 4
    assert stats.units_scanned == 5
    assert stats.errors == []

    assert memory.lookup_exact(KEY)[0].source_location == "claude_session_json-sess:turn_1"
    assert memory.lookup_exact(KEY2)[0].source_location == "claude_session_list-sess:turn_1"
    single = memory.lookup_exact(_key("C"))
    assert single[0].source_location == "claude_session_single-sess:turn_1"
    bad = memory.lookup_exact(_key("D"))
    assert bad[0].source_location == "claude_session_transcript-bad:turn_1"
    events = memory.list_file_access_events()
    assert len(events) == 1
    assert (events[0].file_path, events[0].tool_name, events[0].event_kind) == (
        ".env", "Edit", "write"
    )
    assert events[0].session_id == "json-sess"
    assert events[0].source_location == "claude_session_json-sess:turn_2"


def test_claude_repo_scope_filters_other_workspaces_and_unknown_hints(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    claude = tmp_path / "claude"
    projects = claude / "projects"
    inside = projects / _encoded(ws) / "inside.jsonl"
    _write_jsonl(
        inside,
        [
            {"sessionId": "in", "cwd": str(ws), "message": f"a {_key('A')}"},
            {"sessionId": "in", "cwd": str(other), "message": f"b {_key('F')}"},
        ],
    )
    _write_jsonl(
        projects / _encoded(other) / "other.jsonl",
        [{"sessionId": "out", "cwd": str(other), "message": f"c {_key('B')}"}],
    )
    _write_jsonl(
        projects / _encoded(other) / "unknown.jsonl",
        [{"sessionId": "unk", "message": f"d {_key('C')}"}],
    )
    _write_jsonl(
        projects / _encoded(ws) / "nohint.jsonl",
        [{"sessionId": "nh", "message": f"e {_key('G')}"}],
    )
    _write_jsonl(
        claude / "history.jsonl",
        [
            {"cwd": str(ws), "message": f"in {_key('H')}"},
            {"cwd": str(other), "message": f"out {_key('I')}"},
            {"message": f"marker {_key('J')}"},
        ],
    )
    _write_jsonl(
        claude / "empty-history.jsonl",
        [{"message": f"empty {_key('K')}"}],
    )

    repo_memory = ProvenanceMemory(":memory:")
    try:
        stats = ClaudeCodeIndexer(
            repo_memory, claude_dir=claude, workspace_root=ws, scope="repo"
        ).index()
        assert stats.files_scanned == 6
        assert stats.units_scanned == 5
        for tag in ("A", "F", "G", "H", "J"):
            assert repo_memory.lookup_exact(_key(tag)), tag
        for tag in ("B", "C", "I", "K"):
            assert repo_memory.lookup_exact(_key(tag)) == [], tag
    finally:
        repo_memory.close()

    all_memory = ProvenanceMemory(":memory:")
    try:
        stats = ClaudeCodeIndexer(
            all_memory, claude_dir=claude, workspace_root=ws, scope="all"
        ).index()
        assert stats.files_scanned == 6
        assert stats.units_scanned == 9
        for tag in ("A", "B", "C", "F", "G", "H", "I", "J", "K"):
            assert all_memory.lookup_exact(_key(tag)), tag
    finally:
        all_memory.close()


@needs_posix
def test_claude_skips_hidden_credentials_and_symlinks(tmp_path, memory):
    ws = tmp_path / "ws"
    ws.mkdir()
    claude = tmp_path / "claude"
    project = claude / "projects" / _encoded(ws)
    project.mkdir(parents=True)
    _write_json(
        project / "transcript-credentials.json",
        {"sessionId": "x", "cwd": str(ws), "message": _key("A")},
    )
    (claude / ".hidden.jsonl").write_text(
        json.dumps({"cwd": str(ws), "message": _key("B")}) + "\n", encoding="utf-8"
    )
    _write_jsonl(
        project / "settings-backup.jsonl",
        [{"sessionId": "settings", "cwd": str(ws), "message": _key("F")}],
    )
    hidden_dir = project / ".hidden_dir"
    hidden_dir.mkdir()
    _write_jsonl(
        hidden_dir / "session-hid.jsonl",
        [{"sessionId": "hid", "cwd": str(ws), "message": _key("E")}],
    )
    outside = tmp_path / "outside"
    outside.mkdir()
    _write_jsonl(
        outside / "session-out.jsonl",
        [{"sessionId": "sym", "cwd": str(ws), "message": _key("C")}],
    )
    (project / "link.jsonl").symlink_to(outside / "session-out.jsonl")
    linked_dir = claude / "linked"
    linked_dir.symlink_to(outside, target_is_directory=True)
    _write_jsonl(
        project / "session-ok.jsonl",
        [{"sessionId": "ok", "cwd": str(ws), "message": _key("D")}],
    )

    stats = ClaudeCodeIndexer(memory, claude_dir=claude, workspace_root=ws).index()
    assert stats.files_scanned == 1
    assert memory.lookup_exact(_key("D"))
    for tag in ("A", "B", "C", "E", "F"):
        assert memory.lookup_exact(_key(tag)) == [], tag


def test_claude_size_limit_and_max_files(tmp_path, memory):
    ws = tmp_path / "ws"
    ws.mkdir()
    claude = tmp_path / "claude"
    project = claude / "projects" / _encoded(ws)
    big = project / "session-big.jsonl"
    _write_jsonl(big, [{"sessionId": "big", "cwd": str(ws), "message": _key("A")}])
    stats = ClaudeCodeIndexer(
        memory, claude_dir=claude, workspace_root=ws, max_file_bytes=10
    ).index()
    assert stats.files_scanned == 0
    assert len(stats.errors) == 1
    assert "session-big.jsonl" in stats.errors[0]
    assert "larger" in stats.errors[0]
    assert memory.lookup_exact(_key("A")) == []

    claude2 = tmp_path / "claude2"
    project2 = claude2 / "projects" / _encoded(ws)
    for tag in ("B", "C", "D"):
        _write_json(
            project2 / f"session-{tag.lower()}.json",
            {"sessionId": tag, "cwd": str(ws), "message": _key(tag)},
        )
    memory2 = ProvenanceMemory(":memory:")
    try:
        stats = ClaudeCodeIndexer(
            memory2, claude_dir=claude2, workspace_root=ws, max_files=2
        ).index()
        assert stats.files_scanned == 2
        assert memory2.lookup_exact(_key("B"))
        assert memory2.lookup_exact(_key("C"))
        assert memory2.lookup_exact(_key("D")) == []
    finally:
        memory2.close()


def test_claude_tool_variants_outside_paths_and_ttl(tmp_path, memory, clock):
    ws = tmp_path / "ws"
    ws.mkdir()
    outside = tmp_path / "outside"
    claude = tmp_path / "claude"
    project = claude / "projects" / _encoded(ws)
    outside_key = outside / "id_rsa"
    aws_credentials = outside / ".aws" / "credentials"
    record = {
        "sessionId": "tools",
        "message": {
            "content": [
                {"type": "tool_use", "name": "Read", "input": {"file_path": ".env"}},
                {"type": "tool_use", "name": "Read", "input": {"file_path": str(outside_key)}},
                {
                    "type": "tool_use",
                    "name": "NotebookEdit",
                    "input": {"notebook_path": "config/deploy.key"},
                },
                {"type": "tool_use", "name": "MultiEdit", "input": {"file_path": ".npmrc"}},
                {
                    "type": "tool_use",
                    "name": "Write",
                    "input": {"file_path": "../outside/.aws/credentials"},
                },
                {"type": "tool_use", "name": "Read", "input": {"file_path": "README.md"}},
                {"type": "tool_use", "name": "Read", "input": {"file_path": "notes.pem.example"}},
                {"type": "tool_use", "name": "Write", "input": {"notebook_path": ".env"}},
            ]
        },
    }
    _write_jsonl(project / "session-tools.jsonl", [record])
    stats = ClaudeCodeIndexer(
        memory, claude_dir=claude, workspace_root=ws, ttl_days=1
    ).index()
    assert stats.access_events_indexed == 5
    events = memory.list_file_access_events()
    summary = {(e.file_path, e.tool_name, e.event_kind) for e in events}
    assert summary == {
        (".env", "Read", "read"),
        (outside_key.as_posix(), "Read", "read"),
        ("config/deploy.key", "NotebookEdit", "write"),
        (".npmrc", "MultiEdit", "write"),
        (aws_credentials.as_posix(), "Write", "write"),
    }
    assert all(e.session_id == "tools" for e in events)

    clock.advance(days=2)
    assert memory.list_file_access_events() == []
    assert len(memory.list_file_access_events(include_expired=True)) == 5


def test_claude_extraction_skips_metadata_keys(tmp_path, memory):
    ws = tmp_path / "ws"
    ws.mkdir()
    claude = tmp_path / "claude"
    project = claude / "projects" / _encoded(ws)
    _write_json(
        project / "session-meta.json",
        {
            "sessionId": "meta",
            "cwd": str(ws),
            "version": KEY,
            "uuid": KEY2,
            "message": f"contains {_key('M')}",
        },
    )
    stats = ClaudeCodeIndexer(memory, claude_dir=claude, workspace_root=ws).index()
    assert stats.secrets_indexed == 1
    assert memory.lookup_exact(KEY) == []
    assert memory.lookup_exact(KEY2) == []
    entry = memory.lookup_exact(_key("M"))[0]
    assert entry.source_location == "claude_session_meta:turn_1"


def test_claude_invalid_scope_rejected(memory):
    with pytest.raises(ValueError):
        ClaudeCodeIndexer(memory, scope="bogus")
