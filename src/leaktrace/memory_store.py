"""Zero-plaintext provenance memory backed by SQLite (WAL mode).

Only hashes, an intentional masked preview, file-access metadata, and origin
metadata are stored. Raw secret values never reach SQL statements, logs, or
returned models.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, Sequence

from .models import (
    FileAccessEvidence,
    FileAccessRecord,
    MonitorCount,
    OriginTrace,
    ProvenanceEntry,
    mask_secret,
)

__all__ = [
    "PartialProvenanceMatch",
    "ProvenanceMemory",
    "entry_to_origin",
    "ngram_hashes",
    "secret_sha256",
    "utc_now",
]

_IS_POSIX = os.name == "posix"
_VALID_EVENT_KINDS = ("read", "write")
_SAFE_MONITOR_LABEL_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_MONITOR_HASH_RE = re.compile(r"^[0-9a-f]{64}$")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS fingerprints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    secret_sha256 TEXT NOT NULL,
    ngram_hashes TEXT NOT NULL,
    masked_preview TEXT NOT NULL,
    secret_type TEXT NOT NULL,
    source_type TEXT NOT NULL,
    source_location TEXT NOT NULL,
    session_id TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    UNIQUE(secret_sha256, source_type, source_location, session_id)
);
CREATE INDEX IF NOT EXISTS idx_fingerprints_sha ON fingerprints(secret_sha256);
CREATE INDEX IF NOT EXISTS idx_fingerprints_expires ON fingerprints(expires_at);

CREATE TABLE IF NOT EXISTS ngram_index (
    ngram_hash TEXT NOT NULL,
    fingerprint_id INTEGER NOT NULL REFERENCES fingerprints(id) ON DELETE CASCADE,
    PRIMARY KEY (ngram_hash, fingerprint_id)
);
CREATE INDEX IF NOT EXISTS idx_ngram_hash ON ngram_index(ngram_hash);

CREATE TABLE IF NOT EXISTS file_access_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_path TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    event_kind TEXT NOT NULL CHECK (event_kind IN ('read', 'write')),
    session_id TEXT NOT NULL DEFAULT '',
    source_location TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    UNIQUE(file_path, tool_name, event_kind, session_id, source_location)
);
CREATE INDEX IF NOT EXISTS idx_access_session ON file_access_events(session_id);
CREATE INDEX IF NOT EXISTS idx_access_path ON file_access_events(file_path);
CREATE INDEX IF NOT EXISTS idx_access_expires ON file_access_events(expires_at);

CREATE TABLE IF NOT EXISTS monitor_counts (
    tool_name TEXT NOT NULL,
    category TEXT NOT NULL,
    finding_hash TEXT NOT NULL,
    "count" INTEGER NOT NULL CHECK ("count" > 0),
    PRIMARY KEY (tool_name, category, finding_hash)
);

CREATE TABLE IF NOT EXISTS metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _dt(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _json_safe(value: object) -> object:
    if hasattr(value, "value"):
        return getattr(value, "value")
    return value


def _validate_monitor_label(value: str, name: str) -> str:
    if not isinstance(value, str) or not _SAFE_MONITOR_LABEL_RE.fullmatch(value):
        raise ValueError(f"{name} must be a safe label")
    return value


def _validate_monitor_hash(finding_hash: str) -> str:
    if not isinstance(finding_hash, str) or not _MONITOR_HASH_RE.fullmatch(
        finding_hash
    ):
        raise ValueError("finding_hash must be 64 lowercase hex characters")
    return finding_hash


def _validate_monitor_amount(amount: int) -> int:
    if isinstance(amount, bool) or not isinstance(amount, int) or amount <= 0:
        raise ValueError("amount must be a positive integer")
    return amount


def secret_sha256(value: str) -> str:
    """Return the exact-match key: unkeyed lowercase SHA-256 hex of UTF-8 bytes."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def ngram_hashes(value: str, n: int = 8) -> list[str]:
    """Hash every sliding n-gram with domain-separated SHA-256.

    Only digests of n-grams are persisted, so substring matching works without
    storing any plaintext. Duplicates are removed in first-seen order.
    """
    if n <= 0 or len(value) < n:
        return []
    seen: set[str] = set()
    hashes: list[str] = []
    for index in range(0, len(value) - n + 1):
        window = value[index : index + n]
        digest = hashlib.sha256(
            f"lt-ngram-v1:{n}:{window}".encode("utf-8")
        ).hexdigest()
        if digest not in seen:
            seen.add(digest)
            hashes.append(digest)
    return hashes


def _secure_mode(path: Path, mode: int) -> None:
    if not _IS_POSIX:
        return
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _ensure_parent_dirs(parent: Path) -> None:
    """Create missing parent directories with mode 0700.

    Only directories this call creates are chmodded; existing user-supplied
    directories keep their permissions.
    """
    missing: list[Path] = []
    current = parent
    while not current.exists():
        missing.append(current)
        if current.parent == current:
            break
        current = current.parent
    for directory in reversed(missing):
        directory.mkdir(mode=0o700, exist_ok=True)
        _secure_mode(directory, 0o700)


@dataclass(frozen=True)
class PartialProvenanceMatch:
    secret_sha256: str
    secret_type: str
    masked_preview: str
    start: int
    end: int
    ngram_hits: int
    entries: tuple[ProvenanceEntry, ...]

    @property
    def origins(self) -> list[OriginTrace]:
        return [entry_to_origin(entry) for entry in self.entries]


def entry_to_origin(entry: ProvenanceEntry) -> OriginTrace:
    return OriginTrace(
        source_type=entry.source_type,
        source_location=entry.source_location,
        session_id=entry.session_id,
        masked_preview=entry.masked_preview,
        first_seen=entry.created_at,
        last_seen=entry.last_seen_at,
        expires_at=entry.expires_at,
    )


class ProvenanceMemory:
    """SQLite provenance store. Safe for concurrent processes via WAL."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        ttl_days: float = 30.0,
        ngram_size: int = 8,
        min_partial_ngram_hits: int = 2,
        busy_timeout_ms: int = 5000,
    ) -> None:
        ttl = float(ttl_days)
        if not math.isfinite(ttl) or ttl <= 0:
            raise ValueError("ttl_days must be a positive number")
        if int(ngram_size) < 6 or int(ngram_size) > 32:
            raise ValueError("ngram_size must be between 6 and 32")
        hits = int(min_partial_ngram_hits)
        if hits < 1 or hits > 32:
            raise ValueError("min_partial_ngram_hits must be between 1 and 32")
        if int(busy_timeout_ms) < 0:
            raise ValueError("busy_timeout_ms must not be negative")
        raw_path = str(db_path)
        self._is_memory = raw_path == ":memory:"
        if self._is_memory:
            self.db_path = raw_path
            self._db_file: Path | None = None
        else:
            self.db_path = str(Path(raw_path).expanduser())
            self._db_file = Path(self.db_path)
        self.ttl_days = ttl
        self.ngram_size = int(ngram_size)
        self.min_partial_ngram_hits = hits
        self._busy_timeout_ms = int(busy_timeout_ms)
        self._memory_conn: sqlite3.Connection | None = None
        self._lock = threading.RLock()
        if self._db_file is not None:
            _ensure_parent_dirs(self._db_file.parent)
        self._initialize()

    def __repr__(self) -> str:
        return (
            f"ProvenanceMemory(db_path={self.db_path!r}, ttl_days={self.ttl_days!r}, "
            f"ngram_size={self.ngram_size!r})"
        )

    # ------------------------------------------------------------------ setup
    def _connect(self) -> sqlite3.Connection:
        if self._is_memory:
            if self._memory_conn is None:
                self._memory_conn = self._new_connection()
            return self._memory_conn
        return self._new_connection()

    def _new_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self.db_path,
            timeout=self._busy_timeout_ms / 1000.0,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute(f"PRAGMA busy_timeout = {self._busy_timeout_ms}")
        conn.execute("PRAGMA synchronous = NORMAL")
        return conn

    def _secure_files(self) -> None:
        if self._is_memory or not _IS_POSIX:
            return
        for candidate in (
            Path(self.db_path),
            Path(f"{self.db_path}-wal"),
            Path(f"{self.db_path}-shm"),
        ):
            if candidate.exists():
                _secure_mode(candidate, 0o600)

    def _initialize(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                if not self._is_memory:
                    conn.execute("PRAGMA journal_mode = WAL")
                conn.executescript(_SCHEMA)
                conn.execute(
                    "INSERT OR IGNORE INTO metadata(key, value) VALUES ('ngram_size', ?)",
                    (str(self.ngram_size),),
                )
                conn.commit()
                stored = conn.execute(
                    "SELECT value FROM metadata WHERE key = 'ngram_size'"
                ).fetchone()
                if stored is not None:
                    stored_size = int(stored["value"])
                    if stored_size > 0:
                        self.ngram_size = stored_size
            finally:
                if not self._is_memory:
                    conn.close()
            self._secure_files()

    def close(self) -> None:
        with self._lock:
            if self._memory_conn is not None:
                self._memory_conn.close()
                self._memory_conn = None

    def __enter__(self) -> "ProvenanceMemory":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ------------------------------------------------------------------ writes
    def _resolve_ttl(self, ttl_days: float | None) -> float:
        ttl = self.ttl_days if ttl_days is None else float(ttl_days)
        if not math.isfinite(ttl) or ttl <= 0:
            raise ValueError("ttl_days must be a positive number")
        return ttl

    def record(
        self,
        raw_value: str,
        secret_type: str,
        source_type: str,
        source_location: str,
        session_id: str | None = None,
        ttl_days: float | None = None,
    ) -> ProvenanceEntry:
        """Record an origin fingerprint without persisting ``raw_value``."""
        if not isinstance(raw_value, str) or not raw_value:
            raise ValueError("raw_value must be a non-empty string")
        if not source_location:
            raise ValueError("source_location must be a non-empty string")
        secret_type_value = str(_json_safe(secret_type))
        source_type_value = str(_json_safe(source_type))
        if not secret_type_value or not source_type_value:
            raise ValueError("secret_type and source_type are required")
        ttl = self._resolve_ttl(ttl_days)
        masked = mask_secret(raw_value)
        sha = secret_sha256(raw_value)
        hashes = ngram_hashes(raw_value, self.ngram_size)
        hashes_json = json.dumps(hashes, separators=(",", ":"))
        session_key = "" if session_id is None else str(session_id)
        now = utc_now()
        expires = now + timedelta(days=ttl)
        now_iso, exp_iso = _iso(now), _iso(expires)

        with self._lock:
            conn = self._connect()
            try:
                self._purge_with_conn(conn, now_iso)
                conn.execute(
                    """
                    INSERT INTO fingerprints (
                        secret_sha256, ngram_hashes, masked_preview, secret_type,
                        source_type, source_location, session_id,
                        created_at, last_seen_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(secret_sha256, source_type, source_location, session_id)
                    DO UPDATE SET
                        ngram_hashes = excluded.ngram_hashes,
                        masked_preview = excluded.masked_preview,
                        secret_type = excluded.secret_type,
                        last_seen_at = excluded.last_seen_at,
                        expires_at = excluded.expires_at
                    """,
                    (
                        sha,
                        hashes_json,
                        masked,
                        secret_type_value,
                        source_type_value,
                        source_location,
                        session_key,
                        now_iso,
                        now_iso,
                        exp_iso,
                    ),
                )
                row = conn.execute(
                    """
                    SELECT id FROM fingerprints
                    WHERE secret_sha256 = ? AND source_type = ?
                      AND source_location = ? AND session_id = ?
                    """,
                    (sha, source_type_value, source_location, session_key),
                ).fetchone()
                if row is None:
                    raise RuntimeError("Failed to persist provenance fingerprint")
                fingerprint_id = int(row["id"])
                conn.execute(
                    "DELETE FROM ngram_index WHERE fingerprint_id = ?",
                    (fingerprint_id,),
                )
                if hashes:
                    conn.executemany(
                        "INSERT OR IGNORE INTO ngram_index(ngram_hash, fingerprint_id) "
                        "VALUES (?, ?)",
                        [(digest, fingerprint_id) for digest in hashes],
                    )
                entry = self._get_by_id(conn, fingerprint_id)
                conn.commit()
                self._secure_files()
                return entry
            except Exception:
                conn.rollback()
                raise
            finally:
                if not self._is_memory:
                    conn.close()

    def record_many(self, items: Iterable[dict]) -> list[ProvenanceEntry]:
        return [self.record(**item) for item in items]

    def record_file_access(
        self,
        file_path: str,
        tool_name: str,
        event_kind: str,
        session_id: str | None = None,
        source_location: str = "",
        ttl_days: float | None = None,
    ) -> FileAccessEvidence:
        """Record a sensitive file read/write event (metadata only, no contents)."""
        if not isinstance(file_path, str) or not file_path:
            raise ValueError("file_path must be a non-empty string")
        if not isinstance(tool_name, str) or not tool_name:
            raise ValueError("tool_name must be a non-empty string")
        if event_kind not in _VALID_EVENT_KINDS:
            raise ValueError("event_kind must be 'read' or 'write'")
        if not isinstance(source_location, str):
            raise ValueError("source_location must be a string")
        ttl = self._resolve_ttl(ttl_days)
        session_key = "" if session_id is None else str(session_id)
        now = utc_now()
        expires = now + timedelta(days=ttl)
        now_iso, exp_iso = _iso(now), _iso(expires)

        with self._lock:
            conn = self._connect()
            try:
                self._purge_with_conn(conn, now_iso)
                conn.execute(
                    """
                    INSERT INTO file_access_events (
                        file_path, tool_name, event_kind, session_id,
                        source_location, created_at, last_seen_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(file_path, tool_name, event_kind, session_id, source_location)
                    DO UPDATE SET
                        last_seen_at = excluded.last_seen_at,
                        expires_at = excluded.expires_at
                    """,
                    (
                        file_path,
                        tool_name,
                        event_kind,
                        session_key,
                        source_location,
                        now_iso,
                        now_iso,
                        exp_iso,
                    ),
                )
                row = conn.execute(
                    """
                    SELECT * FROM file_access_events
                    WHERE file_path = ? AND tool_name = ? AND event_kind = ?
                      AND session_id = ? AND source_location = ?
                    """,
                    (file_path, tool_name, event_kind, session_key, source_location),
                ).fetchone()
                if row is None:
                    raise RuntimeError("Failed to persist file-access event")
                evidence = self._row_to_access_record(row).to_evidence()
                conn.commit()
                self._secure_files()
                return evidence
            except Exception:
                conn.rollback()
                raise
            finally:
                if not self._is_memory:
                    conn.close()

    def record_monitor_finding(
        self,
        tool_name: str,
        category: str,
        finding_hash: str,
        amount: int = 1,
    ) -> MonitorCount:
        """Increment one monitor count using only safe labels and a hex hash."""
        _validate_monitor_label(tool_name, "tool_name")
        _validate_monitor_label(category, "category")
        _validate_monitor_hash(finding_hash)
        _validate_monitor_amount(amount)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO monitor_counts (tool_name, category, finding_hash, "count")
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(tool_name, category, finding_hash)
                    DO UPDATE SET "count" = monitor_counts."count" + excluded."count"
                    """,
                    (tool_name, category, finding_hash, amount),
                )
                row = conn.execute(
                    """
                    SELECT tool_name, category, finding_hash, "count"
                    FROM monitor_counts
                    WHERE tool_name = ? AND category = ? AND finding_hash = ?
                    """,
                    (tool_name, category, finding_hash),
                ).fetchone()
                if row is None:
                    raise RuntimeError("Failed to persist monitor count")
                result = MonitorCount(
                    tool_name=row["tool_name"],
                    category=row["category"],
                    finding_hash=row["finding_hash"],
                    count=int(row["count"]),
                )
                conn.commit()
                self._secure_files()
                return result
            except Exception:
                conn.rollback()
                raise
            finally:
                if not self._is_memory:
                    conn.close()

    def record_monitor_findings(
        self,
        tool_name: str,
        pairs: Iterable[tuple[str, str]],
    ) -> list[MonitorCount]:
        """Increment several monitor rows for one call in one transaction."""
        _validate_monitor_label(tool_name, "tool_name")
        normalized: list[tuple[str, str]] = []
        for pair in pairs:
            if not isinstance(pair, (tuple, list)) or len(pair) != 2:
                raise ValueError("monitor entries must be (category, finding_hash) pairs")
            category, finding_hash = pair
            normalized.append(
                (
                    _validate_monitor_label(category, "category"),
                    _validate_monitor_hash(finding_hash),
                )
            )
        if not normalized:
            return []
        wanted = set(normalized)
        with self._lock:
            conn = self._connect()
            try:
                for category, finding_hash in normalized:
                    conn.execute(
                        """
                        INSERT INTO monitor_counts (tool_name, category, finding_hash, "count")
                        VALUES (?, ?, ?, 1)
                        ON CONFLICT(tool_name, category, finding_hash)
                        DO UPDATE SET "count" = monitor_counts."count" + 1
                        """,
                        (tool_name, category, finding_hash),
                    )
                rows = conn.execute(
                    """
                    SELECT tool_name, category, finding_hash, "count"
                    FROM monitor_counts
                    WHERE tool_name = ?
                    """,
                    (tool_name,),
                ).fetchall()
                results = [
                    MonitorCount(
                        tool_name=row["tool_name"],
                        category=row["category"],
                        finding_hash=row["finding_hash"],
                        count=int(row["count"]),
                    )
                    for row in rows
                    if (row["category"], row["finding_hash"]) in wanted
                ]
                results.sort(key=lambda item: (item.category, item.finding_hash))
                conn.commit()
                self._secure_files()
                return results
            except Exception:
                conn.rollback()
                raise
            finally:
                if not self._is_memory:
                    conn.close()

    def list_monitor_counts(self) -> list[MonitorCount]:
        """Return monitor counts ordered by tool, category, and finding hash."""
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT tool_name, category, finding_hash, "count"
                    FROM monitor_counts
                    ORDER BY tool_name, category, finding_hash
                    """
                ).fetchall()
                return [
                    MonitorCount(
                        tool_name=row["tool_name"],
                        category=row["category"],
                        finding_hash=row["finding_hash"],
                        count=int(row["count"]),
                    )
                    for row in rows
                ]
            finally:
                if not self._is_memory:
                    conn.close()

    # ------------------------------------------------------------------- reads
    def _get_by_id(self, conn: sqlite3.Connection, entry_id: int) -> ProvenanceEntry:
        row = conn.execute(
            "SELECT * FROM fingerprints WHERE id = ?", (entry_id,)
        ).fetchone()
        if row is None:
            raise KeyError(entry_id)
        return self._row_to_entry(row)

    @staticmethod
    def _row_to_entry(
        row: sqlite3.Row, *, load_ngram_hashes: bool = True
    ) -> ProvenanceEntry:
        hashes: list[str] = []
        if load_ngram_hashes:
            try:
                parsed = json.loads(row["ngram_hashes"] or "[]")
                if isinstance(parsed, list):
                    hashes = [str(item) for item in parsed]
            except json.JSONDecodeError:
                hashes = []
        return ProvenanceEntry(
            id=int(row["id"]),
            secret_sha256=row["secret_sha256"],
            ngram_hashes=hashes,
            masked_preview=row["masked_preview"],
            secret_type=row["secret_type"],
            source_type=row["source_type"],
            source_location=row["source_location"],
            session_id=row["session_id"] or None,
            created_at=_dt(row["created_at"]),
            last_seen_at=_dt(row["last_seen_at"]),
            expires_at=_dt(row["expires_at"]),
        )

    @staticmethod
    def _row_to_access_record(row: sqlite3.Row) -> FileAccessRecord:
        return FileAccessRecord(
            id=int(row["id"]),
            file_path=row["file_path"],
            tool_name=row["tool_name"],
            event_kind=row["event_kind"],
            session_id=row["session_id"] or None,
            source_location=row["source_location"],
            occurred_at=_dt(row["created_at"]),
            last_seen_at=_dt(row["last_seen_at"]),
            expires_at=_dt(row["expires_at"]),
        )

    def lookup_exact_sha(
        self, sha: str, include_expired: bool = False
    ) -> list[ProvenanceEntry]:
        now = _iso(utc_now())
        with self._lock:
            conn = self._connect()
            try:
                if include_expired:
                    rows = conn.execute(
                        "SELECT * FROM fingerprints WHERE secret_sha256 = ? ORDER BY id",
                        (sha,),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM fingerprints WHERE secret_sha256 = ? "
                        "AND expires_at > ? ORDER BY id",
                        (sha, now),
                    ).fetchall()
                return [self._row_to_entry(row) for row in rows]
            finally:
                if not self._is_memory:
                    conn.close()

    def lookup_exact(self, raw_value: str) -> list[ProvenanceEntry]:
        return self.lookup_exact_sha(secret_sha256(raw_value))

    def origins_for_secret(self, raw_value: str) -> list[OriginTrace]:
        return [entry_to_origin(entry) for entry in self.lookup_exact(raw_value)]

    def list_file_access_events(
        self,
        *,
        file_paths: Sequence[str] | None = None,
        session_id: str | None = None,
        source_location: str | None = None,
        include_expired: bool = False,
    ) -> list[FileAccessRecord]:
        """Return stored file-access events ordered by id.

        Filters combine with AND. ``session_id=None`` means no session filter;
        pass ``session_id=""`` to select events without a session.
        """
        clauses: list[str] = []
        params: list[object] = []
        if file_paths is not None:
            paths = list(file_paths)
            if not paths:
                return []
            clauses.append(
                "file_path IN (" + ", ".join("?" for _ in paths) + ")"
            )
            params.extend(paths)
        if session_id is not None:
            clauses.append("session_id = ?")
            params.append(session_id or "")
        if source_location is not None:
            clauses.append("source_location = ?")
            params.append(source_location)
        if not include_expired:
            clauses.append("expires_at > ?")
            params.append(_iso(utc_now()))
        sql = "SELECT * FROM file_access_events"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id"
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(sql, params).fetchall()
                return [self._row_to_access_record(row) for row in rows]
            finally:
                if not self._is_memory:
                    conn.close()

    def match_partial(
        self,
        text: str,
        min_hits: int | None = None,
        exclude_spans: Sequence[tuple[int, int]] = (),
    ) -> list[PartialProvenanceMatch]:
        """Find text spans that contain consecutive n-grams of indexed secrets."""
        n = self.ngram_size
        required = (
            self.min_partial_ngram_hits if min_hits is None else int(min_hits)
        )
        if required < 1:
            required = 1
        if len(text) < n:
            return []
        now = _iso(utc_now())
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT n.ngram_hash AS ngram_hash,
                           n.fingerprint_id AS fingerprint_id,
                           f.*
                    FROM ngram_index AS n
                    JOIN fingerprints AS f ON f.id = n.fingerprint_id
                    WHERE f.expires_at > ?
                    """,
                    (now,),
                ).fetchall()
            finally:
                if not self._is_memory:
                    conn.close()
        if not rows:
            return []

        hash_to_ids: dict[str, set[int]] = {}
        entries_by_id: dict[int, ProvenanceEntry] = {}
        for row in rows:
            digest = str(row["ngram_hash"])
            fid = int(row["fingerprint_id"])
            hash_to_ids.setdefault(digest, set()).add(fid)
            if fid not in entries_by_id:
                entries_by_id[fid] = self._row_to_entry(
                    row, load_ngram_hashes=False
                )

        entries_by_sha: dict[str, list[ProvenanceEntry]] = {}
        for fid in sorted(entries_by_id):
            entry = entries_by_id[fid]
            entries_by_sha.setdefault(entry.secret_sha256, []).append(entry)
        for entries in entries_by_sha.values():
            entries.sort(key=lambda item: item.id)

        hits_by_sha: dict[str, set[int]] = {}
        for start in range(0, len(text) - n + 1):
            window = text[start : start + n]
            digest = hashlib.sha256(
                f"lt-ngram-v1:{n}:{window}".encode("utf-8")
            ).hexdigest()
            ids = hash_to_ids.get(digest)
            if not ids:
                continue
            for fid in ids:
                sha = entries_by_id[fid].secret_sha256
                hits_by_sha.setdefault(sha, set()).add(start)

        candidates: list[PartialProvenanceMatch] = []
        for sha, start_set in hits_by_sha.items():
            starts = sorted(start_set)
            runs: list[tuple[int, int]] = []
            run_start = run_last = starts[0]
            for position in starts[1:]:
                if position == run_last + 1:
                    run_last = position
                else:
                    runs.append((run_start, run_last))
                    run_start = run_last = position
            runs.append((run_start, run_last))
            entries = tuple(entries_by_sha[sha])
            oldest = entries[0]
            sha_matches: list[PartialProvenanceMatch] = []
            for first, last in runs:
                hits = last - first + 1
                if hits < required:
                    continue
                start, end = first, last + n
                if self._span_excluded(start, end, exclude_spans):
                    continue
                sha_matches.append(
                    PartialProvenanceMatch(
                        secret_sha256=sha,
                        secret_type=oldest.secret_type,
                        masked_preview=oldest.masked_preview,
                        start=start,
                        end=end,
                        ngram_hits=hits,
                        entries=entries,
                    )
                )
            # Overlapping matches for the same secret: keep the strongest one.
            sha_matches.sort(
                key=lambda item: (-item.ngram_hits, -(item.end - item.start), item.start)
            )
            accepted_sha: list[PartialProvenanceMatch] = []
            for match in sha_matches:
                if any(
                    match.start < other.end and match.end > other.start
                    for other in accepted_sha
                ):
                    continue
                accepted_sha.append(match)
            candidates.extend(accepted_sha)
        candidates.sort(key=lambda item: (item.start, item.end, item.secret_sha256))
        return candidates

    @staticmethod
    def _span_excluded(
        start: int, end: int, spans: Sequence[tuple[int, int]]
    ) -> bool:
        for ex_start, ex_end in spans:
            if start < ex_end and end > ex_start:
                return True
        return False

    def count(self, *, include_expired: bool = False) -> int:
        now = _iso(utc_now())
        with self._lock:
            conn = self._connect()
            try:
                if include_expired:
                    row = conn.execute(
                        "SELECT COUNT(*) AS n FROM fingerprints"
                    ).fetchone()
                else:
                    row = conn.execute(
                        "SELECT COUNT(*) AS n FROM fingerprints WHERE expires_at > ?",
                        (now,),
                    ).fetchone()
                return int(row["n"])
            finally:
                if not self._is_memory:
                    conn.close()

    def list_entries(self, *, include_expired: bool = False) -> list[ProvenanceEntry]:
        now = _iso(utc_now())
        with self._lock:
            conn = self._connect()
            try:
                if include_expired:
                    rows = conn.execute(
                        "SELECT * FROM fingerprints ORDER BY id"
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM fingerprints WHERE expires_at > ? ORDER BY id",
                        (now,),
                    ).fetchall()
                return [self._row_to_entry(row) for row in rows]
            finally:
                if not self._is_memory:
                    conn.close()

    def purge_expired(self) -> int:
        """Hard-delete expired fingerprints, n-gram rows, and access events.

        Returns the total number of deleted fingerprint and access-event rows.
        """
        with self._lock:
            conn = self._connect()
            try:
                deleted = self._purge_with_conn(conn, _iso(utc_now()))
                conn.commit()
                self._secure_files()
                return deleted
            except Exception:
                conn.rollback()
                raise
            finally:
                if not self._is_memory:
                    conn.close()

    def _purge_with_conn(self, conn: sqlite3.Connection, now_iso: str) -> int:
        fp_count = int(
            conn.execute(
                "SELECT COUNT(*) AS n FROM fingerprints WHERE expires_at <= ?",
                (now_iso,),
            ).fetchone()["n"]
        )
        event_count = int(
            conn.execute(
                "SELECT COUNT(*) AS n FROM file_access_events WHERE expires_at <= ?",
                (now_iso,),
            ).fetchone()["n"]
        )
        if fp_count:
            conn.execute(
                "DELETE FROM ngram_index WHERE fingerprint_id IN "
                "(SELECT id FROM fingerprints WHERE expires_at <= ?)",
                (now_iso,),
            )
            conn.execute(
                "DELETE FROM fingerprints WHERE expires_at <= ?", (now_iso,)
            )
        if event_count:
            conn.execute(
                "DELETE FROM file_access_events WHERE expires_at <= ?", (now_iso,)
            )
        return fp_count + event_count

    def checkpoint(self) -> None:
        """Flush WAL frames to the primary database file when supported."""
        if self._is_memory:
            return
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                self._secure_files()
            finally:
                conn.close()

    def journal_mode(self) -> str:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("PRAGMA journal_mode").fetchone()
                return str(row[0])
            finally:
                if not self._is_memory:
                    conn.close()
