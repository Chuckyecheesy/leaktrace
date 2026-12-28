from __future__ import annotations

import hashlib
import os
import sqlite3
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import leaktrace.memory_store as memory_module
from leaktrace.memory_store import (
    PartialProvenanceMatch,
    ProvenanceMemory,
    ngram_hashes,
    secret_sha256,
)
from leaktrace.models import (
    FileAccessEvidence,
    FileAccessRecord,
    MonitorCount,
    OriginTrace,
    ProvenanceEntry,
    SecretType,
    SourceType,
)

# 48-character synthetic value; first4 = Zt9Q, last4 = a7Bc.
SECRET = "Zt9Qw3Er8Ty2Ui7Op4As6Df1Gh5Jk0LmNp2Rs5Tu8VwXa7Bc"
SECRET_TWO = "Ab3Cd6Ef9Gh2Ij5Kl8Mn1Op4Qr7St0Uv3Wx6Yz9Bc2De5Fg8Hi"
MASKED = SECRET[:4] + "****" + SECRET[-4:]

needs_posix = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions only")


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


# --------------------------------------------------------- hashing helpers


def test_secret_sha256_and_ngram_hashes_follow_spec_formula():
    value = "abcdefghij"
    assert secret_sha256(value) == hashlib.sha256(value.encode("utf-8")).hexdigest()

    expected = []
    for index in range(len(value) - 8 + 1):
        window = value[index : index + 8]
        digest = hashlib.sha256(
            f"lt-ngram-v1:8:{window}".encode("utf-8")
        ).hexdigest()
        if digest not in expected:
            expected.append(digest)
    assert ngram_hashes(value, 8) == expected
    assert len(expected) == 3

    repeated = hashlib.sha256(b"lt-ngram-v1:8:aaaaaaaa").hexdigest()
    assert ngram_hashes("aaaaaaaaa", 8) == [repeated]
    assert ngram_hashes("short", 8) == []
    assert ngram_hashes("", 8) == []
    # Domain separation: n-gram digests differ from exact digests.
    assert hashlib.sha256(b"aaaaaaaa").hexdigest() not in expected


# ------------------------------------------------------------ record / WAL


def test_file_database_uses_wal_and_records_safe_entry(tmp_path, clock):
    db_path = tmp_path / "state" / "provenance.db"
    memory = ProvenanceMemory(db_path, ttl_days=30, ngram_size=8)
    try:
        assert memory.journal_mode() == "wal"
        assert db_path.is_file()
        entry = memory.record(
            SECRET,
            "GENERIC_SECRET",
            SourceType.ENV_FILE.value,
            ".env:4",
            session_id=None,
            ttl_days=7,
        )
        assert isinstance(entry, ProvenanceEntry)
        assert entry.secret_sha256 == secret_sha256(SECRET)
        assert entry.ngram_hashes == ngram_hashes(SECRET, 8)
        assert entry.masked_preview == MASKED
        assert entry.secret_type == "GENERIC_SECRET"
        assert entry.source_type == "ENV_FILE"
        assert entry.source_location == ".env:4"
        assert entry.session_id is None
        assert entry.created_at == clock.now
        assert entry.last_seen_at == clock.now
        assert entry.expires_at == clock.now + timedelta(days=7)
        serialized = entry.model_dump_json()
        assert SECRET not in serialized
        assert SECRET not in repr(entry)
        assert [item.id for item in memory.lookup_exact(SECRET)] == [entry.id]
        assert memory.count() == 1
    finally:
        memory.close()


def test_record_accepts_enum_values(tmp_path):
    memory = ProvenanceMemory(tmp_path / "db.sqlite")
    try:
        entry = memory.record(
            SECRET,
            SecretType.GENERIC_SECRET,
            SourceType.RUNTIME_INPUT,
            "guard:app.chat:args[0]",
            session_id="session-1",
        )
        assert entry.secret_type == "GENERIC_SECRET"
        assert entry.source_type == "RUNTIME_INPUT"
        assert entry.session_id == "session-1"
    finally:
        memory.close()


def test_record_upsert_preserves_created_at_and_refreshes_fields(tmp_path, clock):
    memory = ProvenanceMemory(tmp_path / "db.sqlite", ttl_days=30)
    try:
        first = memory.record(SECRET, "GENERIC_SECRET", "ENV_FILE", ".env:1")
        clock.advance(days=2)
        second = memory.record(
            SECRET, "GITHUB_TOKEN", "ENV_FILE", ".env:1", ttl_days=5
        )
        assert second.id == first.id
        assert second.created_at == first.created_at
        assert second.last_seen_at == clock.now
        assert second.expires_at == clock.now + timedelta(days=5)
        assert second.secret_type == "GITHUB_TOKEN"
        assert second.ngram_hashes == first.ngram_hashes
        assert second.masked_preview == first.masked_preview
        entries = memory.lookup_exact(SECRET)
        assert len(entries) == 1
        assert memory.count() == 1
        conn = sqlite3.connect(memory.db_path)
        try:
            ngram_rows = conn.execute("SELECT COUNT(*) FROM ngram_index").fetchone()[0]
        finally:
            conn.close()
        assert ngram_rows == len(set(ngram_hashes(SECRET, 8)))
    finally:
        memory.close()


def test_expired_entries_are_hidden_and_hard_deleted(tmp_path, clock):
    memory = ProvenanceMemory(tmp_path / "db.sqlite", ttl_days=1)
    try:
        entry = memory.record(SECRET, "GENERIC_SECRET", "ENV_FILE", ".env:1")
        clock.advance(days=1, seconds=1)
        assert memory.lookup_exact(SECRET) == []
        assert memory.origins_for_secret(SECRET) == []
        assert memory.count() == 0
        assert memory.match_partial(SECRET) == []
        assert memory.list_entries() == []
        expired = memory.lookup_exact_sha(entry.secret_sha256, include_expired=True)
        assert [item.id for item in expired] == [entry.id]
        assert [item.id for item in memory.list_entries(include_expired=True)] == [
            entry.id
        ]
        assert memory.purge_expired() == 1
        assert memory.lookup_exact_sha(entry.secret_sha256, include_expired=True) == []
        conn = sqlite3.connect(memory.db_path)
        try:
            assert conn.execute("SELECT COUNT(*) FROM ngram_index").fetchone()[0] == 0
            assert conn.execute("SELECT COUNT(*) FROM fingerprints").fetchone()[0] == 0
        finally:
            conn.close()

        # A write also purges expired rows.
        old = memory.record(
            SECRET_TWO, "GENERIC_SECRET", "ENV_FILE", ".env:2", ttl_days=1
        )
        clock.advance(days=2)
        new = memory.record(SECRET, "GENERIC_SECRET", "ENV_FILE", ".env:3")
        assert memory.lookup_exact_sha(old.secret_sha256, include_expired=True) == []
        assert memory.lookup_exact(SECRET) == [new]
    finally:
        memory.close()


def test_record_validation_errors_never_echo_raw_values(tmp_path):
    memory = ProvenanceMemory(tmp_path / "db.sqlite")
    try:
        with pytest.raises(ValueError) as info:
            memory.record("", "GENERIC_SECRET", "ENV_FILE", ".env:1")
        assert SECRET not in str(info.value)
        for bad_ttl in (0, -5, float("nan"), float("inf")):
            with pytest.raises(ValueError) as info:
                memory.record(
                    SECRET,
                    "GENERIC_SECRET",
                    "ENV_FILE",
                    ".env:1",
                    ttl_days=bad_ttl,
                )
            assert SECRET not in str(info.value)
        with pytest.raises(ValueError):
            memory.record(SECRET, "GENERIC_SECRET", "ENV_FILE", "")
        assert memory.count() == 0
    finally:
        memory.close()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"ttl_days": 0},
        {"ttl_days": -1},
        {"ttl_days": float("nan")},
        {"ngram_size": 5},
        {"ngram_size": 33},
        {"min_partial_ngram_hits": 0},
        {"min_partial_ngram_hits": 33},
        {"busy_timeout_ms": -1},
    ],
)
def test_constructor_rejects_invalid_settings(tmp_path, kwargs):
    with pytest.raises(ValueError):
        ProvenanceMemory(tmp_path / "db.sqlite", **kwargs)


def test_exact_lookup_returns_origins_oldest_first(tmp_path, clock):
    memory = ProvenanceMemory(tmp_path / "db.sqlite")
    try:
        locations = ["apps/api/.env:4", ".env:2", "guard:app.chat:args[0]"]
        ids = []
        for location in locations:
            clock.advance(seconds=1)
            source = "ENV_FILE" if ".env" in location else "RUNTIME_INPUT"
            entry = memory.record(
                SECRET,
                "GENERIC_SECRET",
                source,
                location,
                session_id="s1" if source == "RUNTIME_INPUT" else None,
            )
            ids.append(entry.id)
        entries = memory.lookup_exact_sha(secret_sha256(SECRET))
        assert [entry.id for entry in entries] == sorted(ids) == ids
        assert [entry.source_location for entry in entries] == locations
        origins = memory.origins_for_secret(SECRET)
        assert [origin.source_location for origin in origins] == locations
        assert all(isinstance(origin, OriginTrace) for origin in origins)
        assert all(origin.file_access == [] for origin in origins)
        assert [origin.session_id for origin in origins] == [None, None, "s1"]
    finally:
        memory.close()


# --------------------------------------------------------- partial lookup


def test_partial_match_requires_nine_contiguous_characters(tmp_path):
    memory = ProvenanceMemory(
        tmp_path / "db.sqlite", ngram_size=8, min_partial_ngram_hits=2
    )
    try:
        memory.record(SECRET, "GENERIC_SECRET", "ENV_FILE", ".env:5")
        assert memory.match_partial(SECRET[10:18]) == []
        matches = memory.match_partial("xx" + SECRET[10:19] + "yy")
        assert len(matches) == 1
        match = matches[0]
        assert isinstance(match, PartialProvenanceMatch)
        assert (match.start, match.end) == (2, 11)
        assert match.ngram_hits == 2
        assert match.secret_sha256 == secret_sha256(SECRET)
        assert match.secret_type == "GENERIC_SECRET"
        assert match.masked_preview == MASKED
        assert [entry.source_location for entry in match.entries] == [".env:5"]
        assert [origin.source_location for origin in match.origins] == [".env:5"]
        assert len(memory.match_partial(SECRET[10:20])) == 1
        assert memory.match_partial(SECRET[10:19], min_hits=3) == []
        assert len(memory.match_partial(SECRET[10:20], min_hits=3)) == 1
        assert memory.match_partial("") == []
        assert memory.match_partial("short") == []
    finally:
        memory.close()


def test_partial_match_ignores_non_consecutive_ngrams(tmp_path):
    memory = ProvenanceMemory(tmp_path / "db.sqlite")
    try:
        memory.record(SECRET, "GENERIC_SECRET", "ENV_FILE", ".env:5")
        text = SECRET[:8] + "!!!!" + SECRET[-8:]
        assert memory.match_partial(text) == []
    finally:
        memory.close()


def test_partial_match_returns_all_active_origins(tmp_path, clock):
    memory = ProvenanceMemory(tmp_path / "db.sqlite")
    try:
        memory.record(SECRET, "GENERIC_SECRET", "ENV_FILE", ".env:1")
        clock.advance(seconds=1)
        memory.record(SECRET, "GITHUB_TOKEN", "ENV_FILE", ".env:9")
        clock.advance(seconds=1)
        memory.record(
            SECRET,
            "GENERIC_SECRET",
            "CLAUDE_CODE",
            "claude_session_s1:turn_2",
            session_id="s1",
        )
        matches = memory.match_partial(SECRET[10:19])
        assert len(matches) == 1
        match = matches[0]
        assert match.secret_type == "GENERIC_SECRET"
        assert [entry.source_location for entry in match.entries] == [
            ".env:1",
            ".env:9",
            "claude_session_s1:turn_2",
        ]
        assert [origin.session_id for origin in match.origins] == [None, None, "s1"]
    finally:
        memory.close()


def test_partial_match_respects_exclude_spans(tmp_path):
    memory = ProvenanceMemory(tmp_path / "db.sqlite")
    try:
        memory.record(SECRET, "GENERIC_SECRET", "ENV_FILE", ".env:5")
        text = "xx" + SECRET[10:19] + "yy"  # span 2..11
        assert memory.match_partial(text, exclude_spans=[(0, 12)]) == []
        assert memory.match_partial(text, exclude_spans=[(2, 3)]) == []
        assert len(memory.match_partial(text, exclude_spans=[(11, 20)])) == 1
        assert len(memory.match_partial(text, exclude_spans=[(0, 2)])) == 1
    finally:
        memory.close()


def test_partial_match_min_hits_default_comes_from_constructor(tmp_path):
    memory = ProvenanceMemory(tmp_path / "db.sqlite", min_partial_ngram_hits=3)
    try:
        memory.record(SECRET, "GENERIC_SECRET", "ENV_FILE", ".env:5")
        assert memory.match_partial(SECRET[10:19]) == []
        assert len(memory.match_partial(SECRET[10:20])) == 1
        assert len(memory.match_partial(SECRET[10:19], min_hits=2)) == 1
    finally:
        memory.close()


def test_partial_match_spans_are_sorted(tmp_path):
    memory = ProvenanceMemory(tmp_path / "db.sqlite")
    try:
        memory.record(SECRET, "GENERIC_SECRET", "ENV_FILE", ".env:5")
        memory.record(SECRET_TWO, "GENERIC_SECRET", "ENV_FILE", ".env:6")
        text = SECRET[10:19] + "---" + SECRET_TWO[10:19]
        matches = memory.match_partial(text)
        assert [(m.start, m.end) for m in matches] == sorted(
            (m.start, m.end) for m in matches
        )
        assert [m.secret_sha256 for m in matches] == [
            secret_sha256(SECRET),
            secret_sha256(SECRET_TWO),
        ]
    finally:
        memory.close()


def test_ngram_size_metadata_is_fixed_by_first_client(tmp_path):
    db = tmp_path / "db.sqlite"
    first = ProvenanceMemory(db, ngram_size=8)
    try:
        first.record(SECRET, "GENERIC_SECRET", "ENV_FILE", ".env:1")
        conn = sqlite3.connect(db)
        try:
            stored = conn.execute(
                "SELECT value FROM metadata WHERE key = 'ngram_size'"
            ).fetchone()[0]
        finally:
            conn.close()
        assert stored == "8"
    finally:
        first.close()

    second = ProvenanceMemory(db, ngram_size=12)
    try:
        assert second.ngram_size == 8
        assert len(second.match_partial(SECRET[10:19])) == 1
        entry = second.record(SECRET, "GENERIC_SECRET", "ENV_FILE", ".env:2")
        assert entry.ngram_hashes == ngram_hashes(SECRET, 8)
    finally:
        second.close()

    other = ProvenanceMemory(tmp_path / "other.sqlite", ngram_size=10)
    try:
        entry10 = other.record(SECRET, "GENERIC_SECRET", "ENV_FILE", ".env:1")
        assert entry10.ngram_hashes == ngram_hashes(SECRET, 10)
        assert other.match_partial(SECRET[10:18]) == []
        assert other.match_partial(SECRET[10:20]) == []  # 10 chars -> one hit
        assert len(other.match_partial(SECRET[10:21])) == 1  # 11 chars -> two hits
    finally:
        other.close()


def test_subsecond_precision_is_preserved_for_timestamps_and_expiry(tmp_path, clock):
    start = datetime(2026, 1, 1, 12, 0, 0, 900000, tzinfo=timezone.utc)
    clock.now = start
    ttl = 1 / 86400  # one second
    memory = ProvenanceMemory(tmp_path / "db.sqlite")
    try:
        entry = memory.record(
            SECRET, "GENERIC_SECRET", "ENV_FILE", ".env:1", ttl_days=ttl
        )
        assert entry.created_at == start
        assert entry.last_seen_at == start
        assert entry.expires_at == start + timedelta(days=ttl)
        clock.now = start + timedelta(milliseconds=600)
        assert memory.lookup_exact(SECRET) == [entry]
        clock.now = start + timedelta(milliseconds=1100)
        assert memory.lookup_exact(SECRET) == []
    finally:
        memory.close()


def test_in_memory_database_supports_record_and_partial_lookup():
    memory = ProvenanceMemory(":memory:")
    try:
        entry = memory.record(
            SECRET, "GENERIC_SECRET", "RUNTIME_INPUT", "guard:app.chat:args[0]"
        )
        assert memory.lookup_exact(SECRET) == [entry]
        assert len(memory.match_partial(SECRET[10:20])) == 1
        assert memory.purge_expired() == 0
        memory.checkpoint()
    finally:
        memory.close()


# ------------------------------------------------------------ file access


def test_record_file_access_upsert_exposure_and_filters(tmp_path, clock):
    memory = ProvenanceMemory(tmp_path / "db.sqlite", ttl_days=30)
    try:
        first = memory.record_file_access(
            ".env", "Read", "read", "s1", "claude_session_s1:turn_1", ttl_days=10
        )
        assert isinstance(first, FileAccessEvidence)
        assert first.file_path == ".env"
        assert first.tool_name == "Read"
        assert first.event_kind == "read"
        assert first.session_id == "s1"
        assert first.source_location == "claude_session_s1:turn_1"
        assert first.occurred_at == clock.now

        clock.advance(days=2)
        second = memory.record_file_access(
            ".env", "Read", "read", "s1", "claude_session_s1:turn_1", ttl_days=5
        )
        assert second.occurred_at == first.occurred_at
        records = memory.list_file_access_events()
        assert len(records) == 1
        record = records[0]
        assert isinstance(record, FileAccessRecord)
        assert record.occurred_at == first.occurred_at
        assert record.last_seen_at == clock.now
        assert record.expires_at == clock.now + timedelta(days=5)
        assert memory.count() == 0

        memory.record_file_access(
            ".env", "Write", "write", "s1", "claude_session_s1:turn_1"
        )
        memory.record_file_access(
            ".env", "Read", "read", None, "claude_session_unknown:turn_2"
        )
        memory.record_file_access(
            "config/prod.pem", "Read", "read", "s1", "claude_session_s1:turn_3"
        )
        assert len(memory.list_file_access_events()) == 4

        no_session = memory.list_file_access_events(session_id="")
        assert [item.source_location for item in no_session] == [
            "claude_session_unknown:turn_2"
        ]
        assert no_session[0].session_id is None

        by_location = memory.list_file_access_events(
            source_location="claude_session_s1:turn_1"
        )
        assert [
            (item.tool_name, item.event_kind) for item in by_location
        ] == [("Read", "read"), ("Write", "write")]
        assert [
            item.tool_name
            for item in memory.list_file_access_events(file_paths=[".env"])
        ] == ["Read", "Write", "Read"]
        assert [
            (item.tool_name, item.event_kind)
            for item in memory.list_file_access_events(
                file_paths=[".env"],
                session_id="s1",
                source_location="claude_session_s1:turn_1",
            )
        ] == [("Read", "read"), ("Write", "write")]
        assert memory.list_file_access_events(file_paths=[]) == []
        assert memory.list_file_access_events(file_paths=[".missing"]) == []
    finally:
        memory.close()


def test_list_file_access_events_matches_any_of_several_paths(tmp_path):
    memory = ProvenanceMemory(tmp_path / "db.sqlite")
    try:
        memory.record_file_access(".env", "Read", "read", "s1", "loc:1")
        memory.record_file_access("config/prod.pem", "Write", "write", "s1", "loc:2")
        memory.record_file_access("secrets.json", "Read", "read", "s1", "loc:3")
        records = memory.list_file_access_events(
            file_paths=[".env", "config/prod.pem"]
        )
        assert [r.file_path for r in records] == [".env", "config/prod.pem"]
        assert [r.source_location for r in records] == ["loc:1", "loc:2"]
    finally:
        memory.close()


def test_file_access_expiry_filtering_and_purge(tmp_path, clock):
    memory = ProvenanceMemory(tmp_path / "db.sqlite", ttl_days=1)
    try:
        memory.record_file_access(".env", "Read", "read", "s1", "loc:1")
        clock.advance(days=2)
        assert memory.list_file_access_events() == []
        expired = memory.list_file_access_events(include_expired=True)
        assert len(expired) == 1
        assert [item.source_location for item in expired] == ["loc:1"]
        assert memory.purge_expired() == 1
        assert memory.list_file_access_events(include_expired=True) == []

        # A fingerprint write also purges expired access events.
        memory.record_file_access(".env", "Read", "read", "s1", "loc:2", ttl_days=1)
        clock.advance(days=2)
        memory.record(SECRET, "GENERIC_SECRET", "ENV_FILE", ".env:2")
        assert memory.list_file_access_events(include_expired=True) == []
    finally:
        memory.close()


def test_record_file_access_validates_inputs(tmp_path):
    memory = ProvenanceMemory(tmp_path / "db.sqlite")
    try:
        with pytest.raises(ValueError):
            memory.record_file_access(".env", "Read", "delete", "s1", "loc")
        with pytest.raises(ValueError):
            memory.record_file_access("", "Read", "read", "s1", "loc")
        with pytest.raises(ValueError):
            memory.record_file_access(".env", "", "read", "s1", "loc")
        with pytest.raises(ValueError):
            memory.record_file_access(".env", "Read", "read", "s1", "loc", ttl_days=0)
        assert memory.list_file_access_events(include_expired=True) == []
    finally:
        memory.close()


# ----------------------------------------------------- permissions / privacy


@needs_posix
def test_posix_permissions_on_created_state_dir_db_and_sidecars(tmp_path):
    state = tmp_path / "state"
    db = state / "provenance.db"
    memory = ProvenanceMemory(db)
    keeper = sqlite3.connect(str(db))
    try:
        keeper.execute("SELECT COUNT(*) FROM fingerprints").fetchone()
        assert stat.S_IMODE(state.stat().st_mode) == 0o700
        assert stat.S_IMODE(db.stat().st_mode) == 0o600
        memory.record(SECRET, "GENERIC_SECRET", "ENV_FILE", ".env:1")
        assert stat.S_IMODE(db.stat().st_mode) == 0o600
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{db}{suffix}")
            assert sidecar.exists(), suffix
            assert stat.S_IMODE(sidecar.stat().st_mode) == 0o600
        memory.checkpoint()
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{db}{suffix}")
            if sidecar.exists():
                assert stat.S_IMODE(sidecar.stat().st_mode) == 0o600
        assert stat.S_IMODE(db.stat().st_mode) == 0o600
    finally:
        keeper.close()
        memory.close()


@needs_posix
def test_existing_parent_directory_permissions_are_not_changed(tmp_path):
    parent = tmp_path / "user-state"
    parent.mkdir()
    os.chmod(parent, 0o755)
    memory = ProvenanceMemory(parent / "provenance.db")
    try:
        assert stat.S_IMODE(parent.stat().st_mode) == 0o755
        assert stat.S_IMODE((parent / "provenance.db").stat().st_mode) == 0o600
    finally:
        memory.close()


def test_zero_plaintext_in_database_wal_shm_and_reprs(tmp_path, clock):
    state = tmp_path / "state"
    db = state / "provenance.db"
    memory = ProvenanceMemory(db)
    keeper = sqlite3.connect(str(db))
    try:
        keeper.execute("SELECT COUNT(*) FROM fingerprints").fetchone()
        entry = memory.record(SECRET, "GENERIC_SECRET", "ENV_FILE", ".env:7")
        memory.record_file_access(
            ".env", "Read", "read", "s1", "claude_session_s1:turn_1"
        )
        matches = memory.match_partial(SECRET[8:30])
        assert matches
        memory.checkpoint()

        assert db.exists()
        # The keeper connection keeps WAL/SHM sidecars alive in WAL mode.
        wal = Path(f"{db}-wal")
        shm = Path(f"{db}-shm")
        assert wal.exists()
        assert shm.exists()
        artifacts = [db, wal, shm]

        middle = SECRET[12:40]
        assert len(middle) >= 8
        assert middle not in MASKED
        needles = [SECRET.encode(), middle.encode(), SECRET[16:32].encode()]
        for artifact in artifacts:
            data = artifact.read_bytes()
            for needle in needles:
                assert needle not in data, artifact.name

        texts = [
            repr(entry),
            str(entry),
            entry.model_dump_json(),
            repr(matches[0]),
            str(matches[0]),
            repr(memory),
            str(memory),
            repr(memory.list_file_access_events()),
            repr(memory.list_entries()),
        ]
        for text in texts:
            assert SECRET not in text
            assert middle not in text

        with pytest.raises(ValueError) as info:
            memory.record(SECRET, "GENERIC_SECRET", "ENV_FILE", ".env:1", ttl_days=-1)
        assert SECRET not in str(info.value)
        with pytest.raises(ValueError) as info:
            memory.record_file_access(".env", "Read", "bogus", "s1", "loc")
        assert SECRET not in str(info.value)
    finally:
        keeper.close()
        memory.close()


# ------------------------------------------------------------ monitor counts

def test_monitor_counts_increment_sort_persist_and_survive_expiry(tmp_path, clock):
    db = tmp_path / "db.sqlite"
    memory = ProvenanceMemory(db, ttl_days=1)
    hash_a = "a" * 64
    hash_b = "b" * 64
    try:
        first = memory.record_monitor_finding("Bash", "SHELL_EXFILTRATION", hash_b)
        assert isinstance(first, MonitorCount)
        assert first.model_dump() == {
            "tool_name": "Bash",
            "category": "SHELL_EXFILTRATION",
            "finding_hash": hash_b,
            "count": 1,
        }
        second = memory.record_monitor_finding(
            "Bash", "SHELL_EXFILTRATION", hash_b, amount=4
        )
        assert second.count == 5
        memory.record_monitor_finding("Read", "OPENAI_API_KEY", hash_a)
        memory.record_monitor_finding("Bash", "OPENAI_API_KEY", hash_a)
        rows = memory.list_monitor_counts()
        assert [
            (row.tool_name, row.category, row.finding_hash, row.count)
            for row in rows
        ] == [
            ("Bash", "OPENAI_API_KEY", hash_a, 1),
            ("Bash", "SHELL_EXFILTRATION", hash_b, 5),
            ("Read", "OPENAI_API_KEY", hash_a, 1),
        ]
        assert memory.count() == 0
        assert memory.list_file_access_events(include_expired=True) == []
        clock.advance(days=5)
        assert memory.purge_expired() == 0
        assert memory.list_monitor_counts() == rows
        memory.checkpoint()
    finally:
        memory.close()
    reopened = ProvenanceMemory(db)
    try:
        assert reopened.list_monitor_counts() == rows
    finally:
        reopened.close()


def test_monitor_counts_validate_inputs_without_echoing(tmp_path):
    memory = ProvenanceMemory(tmp_path / "db.sqlite")
    good_hash = "0" * 64
    invalid = [
        ("bad tool " + SECRET, "CATEGORY", good_hash, 1),
        ("Bash", "bad/category " + SECRET, good_hash, 1),
        ("Bash", "CATEGORY", "0" * 63, 1),
        ("Bash", "CATEGORY", "G" * 64, 1),
        ("Bash", "CATEGORY", good_hash, 0),
        ("Bash", "CATEGORY", good_hash, -1),
        ("Bash", "CATEGORY", good_hash, True),
        ("Bash", "CATEGORY", good_hash, 1.5),
    ]
    try:
        for tool_name, category, finding_hash, amount in invalid:
            with pytest.raises(ValueError) as info:
                memory.record_monitor_finding(
                    tool_name, category, finding_hash, amount
                )
            text = str(info.value)
            assert SECRET not in text
            assert good_hash not in text
        assert memory.list_monitor_counts() == []
    finally:
        memory.close()


def test_monitor_batch_counts_and_atomic_rollback(tmp_path):
    memory = ProvenanceMemory(tmp_path / "db.sqlite")
    hash_a = "a" * 64
    hash_b = "b" * 64
    hash_c = "c" * 64
    hash_d = "d" * 64
    try:
        rows = memory.record_monitor_findings(
            "Bash", [("B_CAT", hash_b), ("A_CAT", hash_a)]
        )
        assert [
            (row.tool_name, row.category, row.finding_hash, row.count)
            for row in rows
        ] == [
            ("Bash", "A_CAT", hash_a, 1),
            ("Bash", "B_CAT", hash_b, 1),
        ]
        incremented = memory.record_monitor_findings("Bash", [("A_CAT", hash_a)])
        assert [(row.category, row.count) for row in incremented] == [("A_CAT", 2)]

        # Invalid entries reject the whole batch before any write.
        with pytest.raises(ValueError) as info:
            memory.record_monitor_findings(
                "Bash", [("C_CAT", hash_c), ("bad category", hash_d)]
            )
        assert hash_c not in str(info.value)
        assert len(memory.list_monitor_counts()) == 2

        # A database failure on a later write rolls back earlier writes.
        conn = sqlite3.connect(memory.db_path)
        try:
            conn.execute(
                """
                CREATE TRIGGER fail_monitor_bad
                BEFORE INSERT ON monitor_counts
                WHEN NEW.category = 'BAD'
                BEGIN
                    SELECT RAISE(ABORT, 'boom');
                END
                """
            )
            conn.commit()
        finally:
            conn.close()
        with pytest.raises(sqlite3.IntegrityError):
            memory.record_monitor_findings(
                "Bash", [("C_CAT", hash_c), ("BAD", hash_d)]
            )
        remaining = memory.list_monitor_counts()
        assert len(remaining) == 2
        assert all(row.category != "C_CAT" for row in remaining)
        assert all(row.category != "BAD" for row in remaining)
    finally:
        memory.close()
