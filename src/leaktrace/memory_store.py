"""Zero-plaintext provenance memory backed by SQLite (WAL mode).

Only hashes, an intentional masked preview and origin metadata are stored.
Raw secret values never reach SQL statements or log output.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, Sequence

from .models import MatchKind, OriginTrace, ProvenanceEntry, SourceType, mask_secret


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds")


def _dt(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _json_safe(value: object) -> object:
    if hasattr(value, "value"):
        return getattr(value, "value")
    return value


def secret_sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def ngram_hashes(value: str, n: int = 8) -> list[str]:
    """Hash every sliding n-gram with SHA-256.

    Only digests of n-grams are persisted, so substring matching works without
    storing any plaintext.
    """
    if n <= 0 or len(value) < n:
        return []
    seen: set[str] = set()
    hashes: list[str] = []
    for index in range(0, len(value) - n + 1):
        window = value[index : index + n]
        digest = hashlib.sha256(f"lt-ngram-v1:{n}:{window}".encode("utf-8")).hexdigest()
        if digest not in seen:
            seen.add(digest)
            hashes.append(digest)
    return hashes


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
        busy_timeout_ms: int = 5000,
    ) -> None:
        if ttl_days <= 0:
            raise ValueError("ttl_days must be positive")
        if ngram_size < 6:
            raise ValueError("ngram_size must be at least 6")
        self.db_path = str(db_path)
        self.ttl_days = float(ttl_days)
        self.ngram_size = int(ngram_size)
        self._busy_timeout_ms = int(busy_timeout_ms)
        self._is_memory = self.db_path == ":memory:"
        self._memory_conn: sqlite3.Connection | None = None
        self._lock = threading.RLock()
        if not self._is_memory:
            Path(self.db_path).expanduser().parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    # ------------------------------------------------------------------ setup
    def _connect(self) -> sqlite3.Connection:
        if self._is_memory:
            if self._memory_conn is None:
                self._memory_conn = self._new_connection()
            return self._memory_conn
        return self._new_connection()

    def _new_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=self._busy_timeout_ms / 1000.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute(f"PRAGMA busy_timeout = {self._busy_timeout_ms}")
        conn.execute("PRAGMA synchronous = NORMAL")
        return conn

    def _initialize(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                if not self._is_memory:
                    conn.execute("PRAGMA journal_mode = WAL")
                conn.executescript(
                    """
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
                    CREATE INDEX IF NOT EXISTS idx_fingerprints_sha
                        ON fingerprints(secret_sha256);
                    CREATE INDEX IF NOT EXISTS idx_fingerprints_expires
                        ON fingerprints(expires_at);
                    CREATE TABLE IF NOT EXISTS ngram_index (
                        ngram_hash TEXT NOT NULL,
                        fingerprint_id INTEGER NOT NULL
                            REFERENCES fingerprints(id) ON DELETE CASCADE,
                        PRIMARY KEY (ngram_hash, fingerprint_id)
                    );
                    CREATE INDEX IF NOT EXISTS idx_ngram_hash
                        ON ngram_index(ngram_hash);
                    CREATE TABLE IF NOT EXISTS metadata (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    );
                    """
                )
                conn.execute(
                    "INSERT OR IGNORE INTO metadata(key, value) VALUES ('ngram_size', ?)",
                    (str(self.ngram_size),),
                )
                stored = conn.execute(
                    "SELECT value FROM metadata WHERE key = 'ngram_size'"
                ).fetchone()
                if stored is not None:
                    self.ngram_size = int(stored["value"])
                if not self._is_memory:
                    conn.commit()
            finally:
                if not self._is_memory:
                    conn.close()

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
    def record(
        self,
        raw_value: str,
        secret_type: str | SourceType,
        source_type: str | SourceType,
        source_location: str,
        *,
        session_id: str | None = None,
        ttl_days: float | None = None,
    ) -> ProvenanceEntry:
        """Record an origin fingerprint without persisting ``raw_value``."""
        if not raw_value:
            raise ValueError("raw_value must not be empty")
        secret_type_value = str(_json_safe(secret_type))
        source_type_value = str(_json_safe(source_type))
        masked = mask_secret(raw_value)
        sha = secret_sha256(raw_value)
        hashes = ngram_hashes(raw_value, self.ngram_size)
        hashes_json = json.dumps(hashes, separators=(",", ":"))
        session_key = session_id or ""
        now = utc_now()
        ttl = self.ttl_days if ttl_days is None else float(ttl_days)
        if ttl <= 0:
            raise ValueError("ttl_days must be positive")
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
                fingerprint_id = int(row["id"])
                conn.execute("DELETE FROM ngram_index WHERE fingerprint_id = ?", (fingerprint_id,))
                if hashes:
                    conn.executemany(
                        "INSERT OR IGNORE INTO ngram_index(ngram_hash, fingerprint_id) VALUES (?, ?)",
                        [(digest, fingerprint_id) for digest in hashes],
                    )
                if not self._is_memory:
                    conn.commit()
                return self._get_by_id(conn, fingerprint_id)
            except Exception:
                if not self._is_memory:
                    conn.rollback()
                raise
            finally:
                if not self._is_memory:
                    conn.close()

    def record_many(self, items: Iterable[dict]) -> list[ProvenanceEntry]:
        return [self.record(**item) for item in items]

    # ------------------------------------------------------------------- reads
    def _get_by_id(self, conn: sqlite3.Connection, entry_id: int) -> ProvenanceEntry:
        row = conn.execute("SELECT * FROM fingerprints WHERE id = ?", (entry_id,)).fetchone()
        if row is None:
            raise KeyError(entry_id)
        return self._row_to_entry(row)

    @staticmethod
    def _row_to_entry(row: sqlite3.Row) -> ProvenanceEntry:
        try:
            hashes = json.loads(row["ngram_hashes"] or "[]")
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

    def lookup_exact_sha(self, sha: str, *, include_expired: bool = False) -> list[ProvenanceEntry]:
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
                        "SELECT * FROM fingerprints WHERE secret_sha256 = ? AND expires_at > ? ORDER BY id",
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

    def match_partial(
        self,
        text: str,
        *,
        min_hits: int | None = None,
        exclude_spans: Sequence[tuple[int, int]] = (),
    ) -> list[PartialProvenanceMatch]:
        """Find text spans that contain consecutive n-grams of indexed secrets."""
        n = self.ngram_size
        required = max(1, int(min_hits if min_hits is not None else 2))
        if len(text) < n:
            return []
        now = _iso(utc_now())
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT n.ngram_hash, n.fingerprint_id, f.*
                    FROM ngram_index n
                    JOIN fingerprints f ON f.id = n.fingerprint_id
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
            digest = row["ngram_hash"]
            fid = int(row["fingerprint_id"])
            hash_to_ids.setdefault(digest, set()).add(fid)
            if fid not in entries_by_id:
                entry = self._row_to_entry(row)
                entry.ngram_hashes = []
                entries_by_id[fid] = entry

        # Collect text n-gram hashes once.
        text_hashes = [
            hashlib.sha256(f"lt-ngram-v1:{n}:{text[i : i + n]}".encode("utf-8")).hexdigest()
            for i in range(0, len(text) - n + 1)
        ]
        hits_by_sha: dict[str, list[tuple[int, int]]] = {}
        for start, digest in enumerate(text_hashes):
            ids = hash_to_ids.get(digest)
            if not ids:
                continue
            for fid in ids:
                entry = entries_by_id[fid]
                hits_by_sha.setdefault(entry.secret_sha256, []).append((start, fid))

        matches: list[PartialProvenanceMatch] = []
        for sha, hits in hits_by_sha.items():
            hits.sort()
            run_start = 0
            for idx in range(1, len(hits) + 1):
                if idx == len(hits) or hits[idx][0] != hits[idx - 1][0] + 1:
                    run = hits[run_start:idx]
                    if len(run) >= required:
                        start = run[0][0]
                        end = run[-1][0] + n
                        if not self._span_excluded(start, end, exclude_spans):
                            fids = sorted({fid for _, fid in run})
                            entries = tuple(entries_by_id[fid] for fid in fids)
                            key = (start, end, sha)
                            if not any(
                                m.secret_sha256 == key[2]
                                and not (end <= m.start or start >= m.end)
                                for m in matches
                            ):
                                matches.append(
                                    PartialProvenanceMatch(
                                        secret_sha256=sha,
                                        secret_type=entries[0].secret_type,
                                        masked_preview=entries[0].masked_preview,
                                        start=start,
                                        end=end,
                                        ngram_hits=len(run),
                                        entries=entries,
                                    )
                                )
                    run_start = idx
        matches.sort(key=lambda item: (item.start, item.end, item.secret_sha256))
        return matches

    @staticmethod
    def _span_excluded(start: int, end: int, spans: Sequence[tuple[int, int]]) -> bool:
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
                    row = conn.execute("SELECT COUNT(*) AS n FROM fingerprints").fetchone()
                else:
                    row = conn.execute(
                        "SELECT COUNT(*) AS n FROM fingerprints WHERE expires_at > ?", (now,)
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
                    rows = conn.execute("SELECT * FROM fingerprints ORDER BY id").fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM fingerprints WHERE expires_at > ? ORDER BY id", (now,)
                    ).fetchall()
                return [self._row_to_entry(row) for row in rows]
            finally:
                if not self._is_memory:
                    conn.close()

    def purge_expired(self) -> int:
        with self._lock:
            conn = self._connect()
            try:
                deleted = self._purge_with_conn(conn, _iso(utc_now()))
                if not self._is_memory:
                    conn.commit()
                return deleted
            finally:
                if not self._is_memory:
                    conn.close()

    def _purge_with_conn(self, conn: sqlite3.Connection, now_iso: str) -> int:
        rows = conn.execute(
            "SELECT id FROM fingerprints WHERE expires_at <= ?", (now_iso,)
        ).fetchall()
        if not rows:
            return 0
        ids = [int(row["id"]) for row in rows]
        placeholders = ",".join("?" for _ in ids)
        conn.execute(f"DELETE FROM ngram_index WHERE fingerprint_id IN ({placeholders})", ids)
        conn.execute(f"DELETE FROM fingerprints WHERE id IN ({placeholders})", ids)
        return len(ids)

    def checkpoint(self) -> None:
        """Flush WAL frames to the primary database file when supported."""
        if self._is_memory:
            return
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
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
