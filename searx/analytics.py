# SPDX-License-Identifier: AGPL-3.0-or-later
"""Privacy-preserving administrator analytics for SearXNG.

Search requests only enqueue a small in-memory record.  A dedicated worker
thread performs query masking, HMAC grouping, SQLite writes and rollup
maintenance.  The search request thread never waits for SQLite or retention
work.
"""

from __future__ import annotations

import atexit
import csv
import hashlib
import hmac
import io
import os
import queue
import re
import sqlite3
import threading
import time
import tempfile
import unicodedata
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from collections.abc import Iterable, Iterator, Mapping, Sequence
from typing import Any

from searx import get_setting, logger

log = logger.getChild("analytics")

RETENTION_DAYS_DEFAULT = 30
MAX_PAGE_SIZE = 100

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,18}\d(?!\d)")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d[\d\s().-]{7,}\d)(?!\d)")
_WHITESPACE_RE = re.compile(r"\s+")


@dataclass(slots=True)
class EngineObservation:
    """One engine invocation observed while handling a search."""

    engine: str
    duration_ms: float | None = None
    http_duration_ms: float | None = None
    success: bool = True
    error_type: str | None = None
    result_count: int = 0


@dataclass(slots=True)
class SearchRecord:
    """Raw in-memory search observation.

    The query is intentionally passed only through the queue.  The writer
    converts it to a masked label and an HMAC grouping key before persistence.
    """

    query: str
    status: str = "success"
    occurred_at_ms: int = field(default_factory=lambda: int(time.time() * 1000))
    duration_ms: float = 0.0
    output_format: str = "html"
    language: str = ""
    categories: str = ""
    page: int = 1
    http_status: int = 200
    error_type: str | None = None
    result_count: int = 0
    engines: list[EngineObservation] = field(default_factory=list)


@dataclass(frozen=True)
class AnalyticsConfig:
    """Configuration for the asynchronous analytics store."""

    enabled: bool = True
    db_path: str = ""
    retention_days: int = RETENTION_DAYS_DEFAULT
    queue_size: int = 10_000
    batch_size: int = 100
    flush_interval: float = 0.25
    admin_token: str = ""
    digest_key: str = ""

    @classmethod
    def from_settings(cls) -> "AnalyticsConfig":
        db_path = get_setting("analytics.db_path", "") or ""
        if not db_path:
            data_dir = Path(os.environ.get("SEARXNG_DATA_PATH", "/var/cache/searxng"))
            if data_dir.is_dir() and os.access(data_dir, os.W_OK):
                db_path = str(data_dir / "searxng_analytics.db")
            else:
                db_path = str(Path(tempfile.gettempdir()) / "searxng_analytics.db")

        digest_key = get_setting("analytics.digest_key", "") or get_setting("server.secret_key", "")
        return cls(
            enabled=bool(get_setting("analytics.enabled", True)),
            db_path=db_path,
            retention_days=int(get_setting("analytics.retention_days", RETENTION_DAYS_DEFAULT)),
            queue_size=int(get_setting("analytics.queue_size", 10_000)),
            batch_size=int(get_setting("analytics.batch_size", 100)),
            flush_interval=float(get_setting("analytics.flush_interval_seconds", 0.25)),
            admin_token=str(get_setting("analytics.admin_token", "") or ""),
            digest_key=str(digest_key or "searxng-analytics"),
        )


def normalize_query(query: str | None) -> str:
    if query is None:
        return ""
    text = unicodedata.normalize("NFKC", str(query)).strip()
    return _WHITESPACE_RE.sub(" ", text)


def mask_query(query: str | None) -> str:
    """Return a non-reversible-looking display label for a query.

    The first and last character of each whitespace-delimited token are kept
    when useful; all other characters are replaced.  Common contact and card
    patterns are replaced as a whole.  This is display masking only; the
    database additionally stores an HMAC group key instead of the query.
    """

    text = normalize_query(query)
    if not text:
        return ""

    text = _EMAIL_RE.sub("[email]", text)
    text = _CARD_RE.sub("[card-number]", text)
    text = _PHONE_RE.sub("[phone-number]", text)

    masked_tokens: list[str] = []
    for token in text.split(" "):
        if token in {"[email]", "[card-number]", "[phone-number]"}:
            masked_tokens.append(token)
            continue
        chars = list(token)
        length = len(chars)
        if length == 0:
            continue
        if length == 1:
            masked_tokens.append("•")
        elif length == 2:
            masked_tokens.append(chars[0] + "*")
        else:
            middle = "*" * min(length - 2, 10)
            masked_tokens.append(chars[0] + middle + chars[-1])
    return " ".join(masked_tokens)


def query_digest(query: str | None, key: str) -> str:
    """Return a keyed hash used only to aggregate identical normalized queries."""

    normalized = normalize_query(query)
    secret = ("searxng-analytics-query-v1:" + key).encode("utf-8")
    return hmac.new(secret, normalized.encode("utf-8"), hashlib.sha256).hexdigest()


def parse_date_range(
    start: str | None, end: str | None, retention_days: int = RETENTION_DAYS_DEFAULT
) -> tuple[date, date]:
    today = datetime.now(timezone.utc).date()
    default_start = today - timedelta(days=max(0, retention_days - 1))

    try:
        start_date = date.fromisoformat(start) if start else default_start
        end_date = date.fromisoformat(end) if end else today
    except (TypeError, ValueError) as exc:
        raise ValueError("Dates must use YYYY-MM-DD format") from exc

    if start_date > end_date:
        raise ValueError("Start date must not be after end date")
    return start_date, end_date


def day_bounds_ms(start_date: date, end_date: date) -> tuple[int, int]:
    start_dt = datetime.combine(start_date, datetime.min.time(), tzinfo=timezone.utc)
    end_dt = datetime.combine(end_date + timedelta(days=1), datetime.min.time(), tzinfo=timezone.utc)
    return int(start_dt.timestamp() * 1000), int(end_dt.timestamp() * 1000)


class _FlushMarker:  # pylint: disable=too-few-public-methods
    """Internal queue item used to wait for a batch to be written."""

    __slots__ = ("event",)

    def __init__(self) -> None:
        self.event = threading.Event()


class _StopMarker:  # pylint: disable=too-few-public-methods
    """Internal queue item requesting the writer thread to stop."""

    __slots__ = ()


class AnalyticsService:
    """Asynchronous SQLite analytics collector and read model."""

    DDL_SEARCH = """
CREATE TABLE IF NOT EXISTS analytics_search_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at_ms INTEGER NOT NULL,
    day TEXT NOT NULL,
    query_masked TEXT NOT NULL,
    query_digest TEXT NOT NULL,
    query_length INTEGER NOT NULL DEFAULT 0,
    token_count INTEGER NOT NULL DEFAULT 0,
    language TEXT NOT NULL DEFAULT '',
    categories TEXT NOT NULL DEFAULT '',
    output_format TEXT NOT NULL DEFAULT 'html',
    page INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    http_status INTEGER NOT NULL DEFAULT 200,
    error_type TEXT,
    result_count INTEGER NOT NULL DEFAULT 0,
    duration_ms REAL NOT NULL DEFAULT 0
)
"""

    DDL_ENGINE = """
CREATE TABLE IF NOT EXISTS analytics_engine_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    search_event_id INTEGER NOT NULL,
    occurred_at_ms INTEGER NOT NULL,
    day TEXT NOT NULL,
    engine TEXT NOT NULL,
    duration_ms REAL,
    http_duration_ms REAL,
    success INTEGER NOT NULL,
    error_type TEXT,
    result_count INTEGER NOT NULL DEFAULT 0
)
"""

    DDL_DAILY_SEARCH = """
CREATE TABLE IF NOT EXISTS analytics_daily_search (
    day TEXT PRIMARY KEY,
    total_queries INTEGER NOT NULL DEFAULT 0,
    successful_queries INTEGER NOT NULL DEFAULT 0,
    failed_queries INTEGER NOT NULL DEFAULT 0,
    duration_total_ms REAL NOT NULL DEFAULT 0,
    duration_max_ms REAL NOT NULL DEFAULT 0,
    result_count INTEGER NOT NULL DEFAULT 0,
    engine_calls INTEGER NOT NULL DEFAULT 0,
    engine_failures INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL DEFAULT 0
)
"""

    DDL_DAILY_ENGINE = """
CREATE TABLE IF NOT EXISTS analytics_daily_engine (
    day TEXT NOT NULL,
    engine TEXT NOT NULL,
    call_count INTEGER NOT NULL DEFAULT 0,
    success_count INTEGER NOT NULL DEFAULT 0,
    failure_count INTEGER NOT NULL DEFAULT 0,
    duration_total_ms REAL NOT NULL DEFAULT 0,
    duration_max_ms REAL NOT NULL DEFAULT 0,
    http_duration_total_ms REAL NOT NULL DEFAULT 0,
    result_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, engine)
)
"""

    INDEXES = (
        "CREATE INDEX IF NOT EXISTS idx_analytics_search_day ON analytics_search_events(day)",
        "CREATE INDEX IF NOT EXISTS idx_analytics_search_time ON analytics_search_events(occurred_at_ms)",
        "CREATE INDEX IF NOT EXISTS idx_analytics_search_digest ON analytics_search_events(query_digest)",
        "CREATE INDEX IF NOT EXISTS idx_analytics_engine_day_engine ON analytics_engine_events(day, engine)",
        "CREATE INDEX IF NOT EXISTS idx_analytics_engine_search ON analytics_engine_events(search_event_id)",
        "CREATE INDEX IF NOT EXISTS idx_analytics_engine_time ON analytics_engine_events(occurred_at_ms)",
    )

    def __init__(self, config: AnalyticsConfig | None = None) -> None:
        self.config = config or AnalyticsConfig.from_settings()
        self._queue: queue.Queue[SearchRecord | _FlushMarker | _StopMarker] = queue.Queue(
            maxsize=max(100, self.config.queue_size)
        )
        self._thread: threading.Thread | None = None
        self._worker_conn: sqlite3.Connection | None = None
        self._last_maintenance = 0.0
        self._dropped_records = 0
        self._started = False
        self._start_lock = threading.Lock()

    def start(self) -> None:
        if not self.config.enabled or self._started:
            return
        with self._start_lock:
            if self._started:
                return
            self._started = True
            self._thread = threading.Thread(
                target=self._worker_loop,
                name="searxng-analytics-writer",
                daemon=True,
            )
            self._thread.start()
            atexit.register(self.shutdown)

    def record_search(
        self,
        query: str | None,
        engines: Sequence[EngineObservation | Mapping[str, Any]] | None = None,
        **fields: Any,
    ) -> None:
        """Enqueue one search observation without performing database I/O."""
        if not self.config.enabled:
            return
        self.start()
        observations: list[EngineObservation] = []
        for engine in engines or ():
            if isinstance(engine, EngineObservation):
                observations.append(engine)
            else:
                observations.append(EngineObservation(**engine))
        record = SearchRecord(query=query or "", engines=observations, **fields)
        try:
            self._queue.put_nowait(record)
        except queue.Full:
            self._dropped_records += 1
            if self._dropped_records == 1 or self._dropped_records % 1000 == 0:
                log.warning("analytics queue is full; dropped %s search records", self._dropped_records)
        except Exception:  # pylint: disable=broad-except
            log.exception("failed to enqueue analytics record")

    def flush(self, timeout: float = 2.0) -> bool:
        marker = _FlushMarker()
        try:
            self._queue.put(marker, timeout=timeout)
        except queue.Full:
            return False
        return marker.event.wait(timeout)

    def shutdown(self, timeout: float = 2.0) -> None:
        if not self._started:
            return
        try:
            self._queue.put_nowait(_StopMarker())
        except queue.Full:
            pass
        if self._thread is not None:
            self._thread.join(timeout=timeout)
        self._started = False

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self.config.enabled,
            "db_path": self.config.db_path,
            "retention_days": self.config.retention_days,
            "queue_depth": self._queue.qsize(),
            "dropped_records": self._dropped_records,
            "writer_running": bool(self._thread and self._thread.is_alive()),
        }

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.config.db_path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        """Yield a read/write connection and always close it."""

        conn = self._connect()
        try:
            yield conn
            conn.commit()
        except BaseException:  # pylint: disable=broad-except
            conn.rollback()
            raise
        finally:
            conn.close()

    def ensure_schema(self) -> None:
        with self._connection() as conn:
            self._create_schema(conn)

    def _create_schema(self, conn: sqlite3.Connection) -> None:
        conn.execute(self.DDL_SEARCH)
        conn.execute(self.DDL_ENGINE)
        conn.execute(self.DDL_DAILY_SEARCH)
        conn.execute(self.DDL_DAILY_ENGINE)
        for index_sql in self.INDEXES:
            conn.execute(index_sql)

    def _worker_loop(self) -> None:  # pylint: disable=too-many-branches
        try:
            conn = sqlite3.connect(self.config.db_path, timeout=5.0, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA temp_store=MEMORY")
            conn.execute("PRAGMA busy_timeout=5000")
            self._create_schema(conn)
            self._worker_conn = conn
            self._run_maintenance(conn, force=True)

            while True:
                try:
                    item = self._queue.get(timeout=max(0.05, self.config.flush_interval))
                except queue.Empty:
                    self._run_maintenance(conn)
                    continue

                batch: list[SearchRecord] = []
                markers: list[threading.Event] = []
                stop = False

                if isinstance(item, SearchRecord):
                    batch.append(item)
                elif isinstance(item, _FlushMarker):
                    markers.append(item.event)
                elif isinstance(item, _StopMarker):
                    stop = True

                while len(batch) < self.config.batch_size:
                    try:
                        next_item = self._queue.get_nowait()
                    except queue.Empty:
                        break
                    if isinstance(next_item, SearchRecord):
                        batch.append(next_item)
                    elif isinstance(next_item, _FlushMarker):
                        markers.append(next_item.event)
                    elif isinstance(next_item, _StopMarker):
                        stop = True

                if batch:
                    try:
                        self._write_batch(conn, batch)
                    except Exception:  # pylint: disable=broad-except
                        log.exception("failed to write %s analytics records", len(batch))

                for event in markers:
                    event.set()
                self._run_maintenance(conn)
                if stop:
                    break
        except Exception:  # pylint: disable=broad-except
            log.exception("analytics writer stopped unexpectedly")
        finally:
            if self._worker_conn is not None:
                self._worker_conn.close()
                self._worker_conn = None

    def _write_batch(self, conn: sqlite3.Connection, batch: Sequence[SearchRecord]) -> None:
        updated_at_ms = int(time.time() * 1000)
        with conn:
            for record in batch:
                day = datetime.fromtimestamp(record.occurred_at_ms / 1000, tz=timezone.utc).date().isoformat()
                masked = mask_query(record.query)
                digest = query_digest(record.query, self.config.digest_key)
                normalized = normalize_query(record.query)

                cursor = conn.execute(
                    """
INSERT INTO analytics_search_events (
    occurred_at_ms, day, query_masked, query_digest, query_length, token_count,
    language, categories, output_format, page, status, http_status, error_type,
    result_count, duration_ms
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
""",
                    (
                        record.occurred_at_ms,
                        day,
                        masked,
                        digest,
                        len(normalized),
                        len(normalized.split()) if normalized else 0,
                        record.language[:32],
                        record.categories[:255],
                        record.output_format[:16],
                        max(1, record.page),
                        record.status[:16],
                        record.http_status,
                        (record.error_type or "")[:128] or None,
                        max(0, record.result_count),
                        max(0.0, float(record.duration_ms)),
                    ),
                )
                assert cursor.lastrowid is not None
                search_event_id = int(cursor.lastrowid)

                engine_calls = len(record.engines)
                engine_failures = sum(1 for engine in record.engines if not engine.success)
                successful_query = 1 if record.status == "success" else 0
                failed_query = 0 if record.status == "success" else 1

                conn.execute(
                    """
INSERT INTO analytics_daily_search (
    day, total_queries, successful_queries, failed_queries, duration_total_ms,
    duration_max_ms, result_count, engine_calls, engine_failures, updated_at_ms
) VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(day) DO UPDATE SET
    total_queries = total_queries + excluded.total_queries,
    successful_queries = successful_queries + excluded.successful_queries,
    failed_queries = failed_queries + excluded.failed_queries,
    duration_total_ms = duration_total_ms + excluded.duration_total_ms,
    duration_max_ms = MAX(duration_max_ms, excluded.duration_max_ms),
    result_count = result_count + excluded.result_count,
    engine_calls = engine_calls + excluded.engine_calls,
    engine_failures = engine_failures + excluded.engine_failures,
    updated_at_ms = excluded.updated_at_ms
""",
                    (
                        day,
                        successful_query,
                        failed_query,
                        max(0.0, float(record.duration_ms)),
                        max(0.0, float(record.duration_ms)),
                        max(0, record.result_count),
                        engine_calls,
                        engine_failures,
                        updated_at_ms,
                    ),
                )

                for engine in record.engines:
                    duration_ms = None if engine.duration_ms is None else max(0.0, float(engine.duration_ms))
                    http_duration_ms = (
                        None if engine.http_duration_ms is None else max(0.0, float(engine.http_duration_ms))
                    )
                    success = 1 if engine.success else 0
                    failure = 0 if engine.success else 1
                    conn.execute(
                        """
INSERT INTO analytics_engine_events (
    search_event_id, occurred_at_ms, day, engine, duration_ms, http_duration_ms,
    success, error_type, result_count
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
""",
                        (
                            search_event_id,
                            record.occurred_at_ms,
                            day,
                            engine.engine[:128],
                            duration_ms,
                            http_duration_ms,
                            success,
                            (engine.error_type or "")[:128] or None,
                            max(0, engine.result_count),
                        ),
                    )
                    conn.execute(
                        """
INSERT INTO analytics_daily_engine (
    day, engine, call_count, success_count, failure_count, duration_total_ms,
    duration_max_ms, http_duration_total_ms, result_count
) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?)
ON CONFLICT(day, engine) DO UPDATE SET
    call_count = call_count + excluded.call_count,
    success_count = success_count + excluded.success_count,
    failure_count = failure_count + excluded.failure_count,
    duration_total_ms = duration_total_ms + excluded.duration_total_ms,
    duration_max_ms = MAX(duration_max_ms, excluded.duration_max_ms),
    http_duration_total_ms = http_duration_total_ms + excluded.http_duration_total_ms,
    result_count = result_count + excluded.result_count
""",
                        (
                            day,
                            engine.engine[:128],
                            success,
                            failure,
                            duration_ms or 0.0,
                            duration_ms or 0.0,
                            http_duration_ms or 0.0,
                            max(0, engine.result_count),
                        ),
                    )

    def _run_maintenance(self, conn: sqlite3.Connection, force: bool = False) -> None:
        now = time.time()
        if not force and now - self._last_maintenance < 3600:
            return
        self._last_maintenance = now
        today_utc = datetime.fromtimestamp(now, tz=timezone.utc).date()
        cutoff_date = today_utc - timedelta(days=max(1, self.config.retention_days - 1))
        cutoff_ms = int(datetime.combine(cutoff_date, datetime.min.time(), tzinfo=timezone.utc).timestamp() * 1000)
        cutoff_day = cutoff_date.isoformat()
        with conn:
            conn.execute("DELETE FROM analytics_engine_events WHERE occurred_at_ms < ?", (cutoff_ms,))
            conn.execute("DELETE FROM analytics_search_events WHERE occurred_at_ms < ?", (cutoff_ms,))
            conn.execute("DELETE FROM analytics_daily_engine WHERE day < ?", (cutoff_day,))
            conn.execute("DELETE FROM analytics_daily_search WHERE day < ?", (cutoff_day,))

    def purge_expired(self) -> None:
        """Run retention deletion immediately from an administrative/test path."""
        self.ensure_schema()
        with self._connection() as conn:
            self._run_maintenance(conn, force=True)

    def daily_summary(self, start_date: date, end_date: date) -> dict[str, Any]:
        self.ensure_schema()
        with self._connection() as conn:
            rows = conn.execute(
                """
SELECT day, total_queries, successful_queries, failed_queries,
       ROUND(duration_total_ms / NULLIF(total_queries, 0), 3) AS avg_search_duration_ms,
       ROUND(duration_max_ms, 3) AS max_search_duration_ms,
       result_count, engine_calls, engine_failures
FROM analytics_daily_search
WHERE day BETWEEN ? AND ?
ORDER BY day DESC
""",
                (start_date.isoformat(), end_date.isoformat()),
            ).fetchall()
            totals = conn.execute(
                """
SELECT COALESCE(SUM(total_queries), 0) AS total_queries,
       COALESCE(SUM(successful_queries), 0) AS successful_queries,
       COALESCE(SUM(failed_queries), 0) AS failed_queries,
       COALESCE(SUM(engine_calls), 0) AS engine_calls,
       COALESCE(SUM(engine_failures), 0) AS engine_failures,
       COALESCE(SUM(result_count), 0) AS result_count,
       COALESCE(AVG(duration_total_ms / NULLIF(total_queries, 0)), 0) AS avg_daily_search_ms
FROM analytics_daily_search
WHERE day BETWEEN ? AND ?
""",
                (start_date.isoformat(), end_date.isoformat()),
            ).fetchone()
        return {
            "rows": [dict(row) for row in rows],
            "totals": dict(totals) if totals else {},
        }

    def engine_daily(
        self,
        start_date: date,
        end_date: date,
        engine: str | None = None,
        sort: str = "avg_response_ms",
        limit: int = 5_000,
    ) -> list[dict[str, Any]]:
        self.ensure_schema()
        order_by = {
            "avg_response_ms": "avg_response_ms DESC, call_count DESC, engine ASC, day DESC",
            "call_count": "call_count DESC, avg_response_ms DESC, engine ASC, day DESC",
            "failure_count": "failure_count DESC, failure_rate DESC, call_count DESC, engine ASC, day DESC",
            "day": "day DESC, engine ASC",
        }.get(sort, "avg_response_ms DESC, call_count DESC, engine ASC, day DESC")
        sql = """
SELECT day, engine, call_count, success_count, failure_count,
       ROUND(duration_total_ms / NULLIF(call_count, 0), 3) AS avg_response_ms,
       ROUND(duration_max_ms, 3) AS max_response_ms,
       ROUND(http_duration_total_ms / NULLIF(call_count, 0), 3) AS avg_http_ms,
       ROUND(100.0 * failure_count / NULLIF(call_count, 0), 2) AS failure_rate,
       result_count
FROM analytics_daily_engine
WHERE day BETWEEN ? AND ?
"""
        params: list[Any] = [start_date.isoformat(), end_date.isoformat()]
        if engine:
            sql += " AND engine = ?"
            params.append(engine)
        sql += f" ORDER BY {order_by} LIMIT ?"
        params.append(max(1, min(limit, 20_000)))
        with self._connection() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(row) for row in rows]

    def engine_summary(
        self,
        start_date: date,
        end_date: date,
        sort: str = "avg_response_ms",
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        self.ensure_schema()
        order_by = {
            "avg_response_ms": "avg_response_ms DESC, call_count DESC, engine ASC",
            "call_count": "call_count DESC, avg_response_ms DESC, engine ASC",
            "failure_count": "failure_count DESC, failure_rate DESC, call_count DESC, engine ASC",
        }.get(sort, "avg_response_ms DESC, call_count DESC, engine ASC")
        sql = f"""
SELECT engine,
       SUM(call_count) AS call_count,
       SUM(success_count) AS success_count,
       SUM(failure_count) AS failure_count,
       ROUND(SUM(duration_total_ms) / NULLIF(SUM(call_count), 0), 3) AS avg_response_ms,
       ROUND(MAX(duration_max_ms), 3) AS max_response_ms,
       ROUND(SUM(http_duration_total_ms) / NULLIF(SUM(call_count), 0), 3) AS avg_http_ms,
       ROUND(100.0 * SUM(failure_count) / NULLIF(SUM(call_count), 0), 2) AS failure_rate,
       SUM(result_count) AS result_count
FROM analytics_daily_engine
WHERE day BETWEEN ? AND ?
GROUP BY engine
ORDER BY {order_by}
LIMIT ?
"""
        with self._connection() as conn:
            rows = conn.execute(
                sql, (start_date.isoformat(), end_date.isoformat(), max(1, min(limit, 1000)))
            ).fetchall()
        return [dict(row) for row in rows]

    def top_queries(self, start_date: date, end_date: date, limit: int = 20) -> list[dict[str, Any]]:
        self.ensure_schema()
        with self._connection() as conn:
            rows = conn.execute(
                """
SELECT query_masked,
       COUNT(*) AS query_count,
       MAX(occurred_at_ms) AS last_seen_ms,
       MIN(occurred_at_ms) AS first_seen_ms,
       ROUND(AVG(duration_ms), 3) AS avg_search_duration_ms
FROM analytics_search_events
WHERE day BETWEEN ? AND ?
GROUP BY query_digest, query_masked
ORDER BY query_count DESC, last_seen_ms DESC
LIMIT ?
""",
                (start_date.isoformat(), end_date.isoformat(), max(1, min(limit, 200))),
            ).fetchall()
        result = [dict(row) for row in rows]
        for row in result:
            row["last_seen_utc"] = ms_to_iso(row.pop("last_seen_ms", 0))
            row["first_seen_utc"] = ms_to_iso(row.pop("first_seen_ms", 0))
        return result

    def search_logs(
        self,
        start_ms: int,
        end_ms: int,
        page: int = 1,
        page_size: int = 50,
        engine: str | None = None,
        status: str | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        self.ensure_schema()
        page = max(1, page)
        page_size = max(1, min(page_size, MAX_PAGE_SIZE))
        where = ["s.occurred_at_ms >= ?", "s.occurred_at_ms < ?"]
        params: list[Any] = [start_ms, end_ms]
        if engine:
            where.append(
                "EXISTS (SELECT 1 FROM analytics_engine_events e WHERE e.search_event_id = s.id AND e.engine = ?)"
            )
            params.append(engine)
        if status in {"success", "error"}:
            where.append("s.status = ?")
            params.append(status)
        where_sql = " AND ".join(where)

        with self._connection() as conn:
            total = int(
                conn.execute(f"SELECT COUNT(*) FROM analytics_search_events s WHERE {where_sql}", params).fetchone()[0]
            )
            rows = conn.execute(
                f"""
SELECT s.id, s.occurred_at_ms, s.day, s.query_masked, s.query_length, s.token_count,
       s.language, s.categories, s.output_format, s.page, s.status, s.http_status,
       s.error_type, s.result_count, s.duration_ms,
       (SELECT COUNT(*) FROM analytics_engine_events e WHERE e.search_event_id = s.id) AS engine_count,
       (SELECT COUNT(*)
          FROM analytics_engine_events e
         WHERE e.search_event_id = s.id
           AND e.success = 0) AS failed_engine_count
FROM analytics_search_events s
WHERE {where_sql}
ORDER BY s.occurred_at_ms DESC, s.id DESC
LIMIT ? OFFSET ?
""",
                [*params, page_size, (page - 1) * page_size],
            ).fetchall()

        items: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["timestamp_utc"] = ms_to_iso(item.pop("occurred_at_ms"))
            item["duration_ms"] = round(float(item.get("duration_ms") or 0.0), 3)
            items.append(item)
        return items, total

    def engine_names(self) -> list[str]:
        self.ensure_schema()
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT DISTINCT engine FROM analytics_daily_engine ORDER BY engine ASC LIMIT 1000"
            ).fetchall()
        return [row[0] for row in rows]

    def iter_search_logs(
        self,
        start_ms: int,
        end_ms: int,
        engine: str | None = None,
        status: str | None = None,
    ) -> Iterable[dict[str, Any]]:
        """Yield log rows for streaming CSV export without loading all rows."""

        self.ensure_schema()
        where = ["s.occurred_at_ms >= ?", "s.occurred_at_ms < ?"]
        params: list[Any] = [start_ms, end_ms]
        if engine:
            where.append(
                "EXISTS (SELECT 1 FROM analytics_engine_events e WHERE e.search_event_id = s.id AND e.engine = ?)"
            )
            params.append(engine)
        if status in {"success", "error"}:
            where.append("s.status = ?")
            params.append(status)
        where_sql = " AND ".join(where)

        conn = self._connect()
        try:
            cursor = conn.execute(
                f"""
SELECT s.id, s.occurred_at_ms, s.day, s.query_masked, s.query_length, s.token_count,
       s.language, s.categories, s.output_format, s.page, s.status, s.http_status,
       s.error_type, s.result_count, s.duration_ms,
       (SELECT COUNT(*) FROM analytics_engine_events e WHERE e.search_event_id = s.id) AS engine_count,
       (SELECT COUNT(*)
          FROM analytics_engine_events e
         WHERE e.search_event_id = s.id
           AND e.success = 0) AS failed_engine_count
FROM analytics_search_events s
WHERE {where_sql}
ORDER BY s.occurred_at_ms DESC, s.id DESC
""",
                params,
            )
            for row in cursor:
                item = dict(row)
                item["timestamp_utc"] = ms_to_iso(item.pop("occurred_at_ms"))
                item["duration_ms"] = round(float(item.get("duration_ms") or 0.0), 3)
                yield item
        finally:
            conn.close()


def ms_to_iso(value_ms: int | float | None) -> str:
    if not value_ms:
        return ""
    return datetime.fromtimestamp(float(value_ms) / 1000, tz=timezone.utc).isoformat(timespec="seconds")


def csv_response(
    rows: Iterable[dict[str, Any]], columns: Sequence[tuple[str, str]], filename: str
) -> tuple[bytes, str]:
    """Build a UTF-8 CSV with an Excel-friendly BOM."""

    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow([label for _, label in columns])
    for row in rows:
        writer.writerow([csv_value(row.get(key, "")) for key, _ in columns])
    return ("\ufeff" + buffer.getvalue()).encode("utf-8"), f'attachment; filename="{filename}"'


def csv_stream(
    rows: Iterable[dict[str, Any]], columns: Sequence[tuple[str, str]], filename: str
) -> tuple[Iterable[str], str]:
    """Create a chunked CSV response generator for large log exports."""

    def generate() -> Iterable[str]:
        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer, lineterminator="\r\n")
        writer.writerow([label for _, label in columns])
        yield "\ufeff" + buffer.getvalue()
        buffer.seek(0)
        buffer.truncate(0)

        for row in rows:
            writer.writerow([csv_value(row.get(key, "")) for key, _ in columns])
            yield buffer.getvalue()
            buffer.seek(0)
            buffer.truncate(0)

    return generate(), f'attachment; filename="{filename}"'


def csv_value(value: Any) -> Any:
    if value is None:
        return ""
    if isinstance(value, str) and value[:1] in {"=", "+", "-", "@", "\t", "\r"}:
        # Prevent spreadsheet formula execution for values derived from queries.
        return "'" + value
    if isinstance(value, float):
        return f"{value:.3f}".rstrip("0").rstrip(".")
    return value


_service: AnalyticsService | None = None
_service_lock = threading.Lock()


def get_analytics() -> AnalyticsService:
    global _service  # pylint: disable=global-statement
    if _service is None:
        with _service_lock:
            if _service is None:
                _service = AnalyticsService()
    return _service


def set_analytics(service: AnalyticsService | None) -> AnalyticsService | None:
    """Replace the process-wide service (used by tests and embedders)."""
    global _service  # pylint: disable=global-statement
    with _service_lock:
        if _service is not None and service is not _service:
            _service.shutdown()
        _service = service
    return _service
