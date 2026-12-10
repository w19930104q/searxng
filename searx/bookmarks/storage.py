# SPDX-License-Identifier: AGPL-3.0-or-later
"""SQLite storage for user accounts and bookmarks.

The storage is split into two tables:

- ``accounts``  : login name and salted password hash
- ``bookmarks`` : a snapshot of a saved search result (link, title and the
  summary at the time the bookmark was created) together with a free text note

The bookmark stores its own copy of title and summary, so later changes of the
source site do not affect what the user saved.

Concurrency
-----------
The database runs in WAL journal mode and every write is committed in its own
short transaction (``INSERT ... ON CONFLICT DO NOTHING`` / ``DELETE``), so
concurrent bookmark and unbookmark requests from the same or different users
are serialized by SQLite and no operation is silently lost.
"""

from __future__ import annotations

import datetime
import os
import tempfile
import typing as t

from searx import logger
from searx import sqlitedb

log = logger.getChild("bookmarks")

# hard limits, independent of the configurable page size
MAX_PAGE_SIZE = 200
MAX_NOTE_LEN = 2000
MAX_TITLE_LEN = 500
MAX_CONTENT_LEN = 4000
MAX_URL_LEN = 4000
MAX_SITE_LEN = 255


class BookmarkError(Exception):
    """Base class of errors raised by the bookmark storage."""


class BookmarkLimitReached(BookmarkError):
    """Raised when a user already owns the maximum number of bookmarks."""


def default_db_url() -> str:
    """Default location of the bookmark database."""
    return os.path.join(tempfile.gettempdir(), "sxng_bookmarks.db")


def _truncate(value: t.Any, max_len: int) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    value = value.strip()
    if len(value) > max_len:
        value = value[:max_len]
    return value


class BookmarkDB(sqlitedb.SQLiteAppl):
    """SQLite database holding accounts and bookmarks."""

    DB_SCHEMA = 1

    DDL_ACCOUNTS = """\
CREATE TABLE IF NOT EXISTS accounts (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  username     TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  salt         TEXT NOT NULL,
  created_at   INTEGER NOT NULL DEFAULT (strftime('%s', 'now')))"""

    DDL_BOOKMARKS = """\
CREATE TABLE IF NOT EXISTS bookmarks (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id      INTEGER NOT NULL,
  url          TEXT NOT NULL,
  title        TEXT NOT NULL DEFAULT '',
  content      TEXT NOT NULL DEFAULT '',
  site         TEXT NOT NULL DEFAULT '',
  note         TEXT NOT NULL DEFAULT '',
  created_at   INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
  updated_at   INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
  UNIQUE (user_id, url),
  FOREIGN KEY (user_id) REFERENCES accounts (id) ON DELETE CASCADE)"""

    # list browsing: newest first, served straight from this covering index
    DDL_IDX_BOOKMARKS_USER_TIME = """\
CREATE INDEX IF NOT EXISTS idx_bookmarks_user_time
  ON bookmarks (user_id, created_at DESC, id DESC)"""

    # "browse by site"
    DDL_IDX_BOOKMARKS_USER_SITE = """\
CREATE INDEX IF NOT EXISTS idx_bookmarks_user_site
  ON bookmarks (user_id, site, created_at DESC)"""

    DDL_CREATE_TABLES = {
        "accounts": DDL_ACCOUNTS,
        "bookmarks": DDL_BOOKMARKS,
    }

    DDL_CREATE_INDEXES = (
        DDL_IDX_BOOKMARKS_USER_TIME,
        DDL_IDX_BOOKMARKS_USER_SITE,
    )

    def create_schema(self, conn):
        super().create_schema(conn)
        with conn:
            for statement in self.DDL_CREATE_INDEXES:
                conn.execute(statement)

    def __init__(self, db_url: str):
        super().__init__(db_url or default_db_url())
        # foreign keys are a per-connection setting, enable them on the
        # thread-local connection used by this application
        self.DB.execute("PRAGMA foreign_keys = ON")

    # ------------------------------------------------------------------ accounts

    def create_account(self, username: str, password_hash: str, salt: str) -> int:
        """Create an account and return its id.

        Raises :py:class:`sqlite3.IntegrityError` if the name is taken.
        """
        username = username.strip()
        with self.DB:
            cur = self.DB.execute(
                "INSERT INTO accounts (username, password_hash, salt) VALUES (?, ?, ?)",
                (username, password_hash, salt),
            )
            assert cur.lastrowid is not None
            return cur.lastrowid

    def get_account(self, username: str) -> dict[str, t.Any] | None:
        row = self.DB.execute(
            "SELECT id, username, password_hash, salt FROM accounts WHERE username = ?",
            (username.strip(),),
        ).fetchone()
        if row is None:
            return None
        return {
            "id": row[0],
            "username": row[1],
            "password_hash": row[2],
            "salt": row[3],
        }

    def get_account_by_id(self, user_id: int) -> dict[str, t.Any] | None:
        row = self.DB.execute(
            "SELECT id, username, password_hash, salt FROM accounts WHERE id = ?",
            (user_id,),
        ).fetchone()
        if row is None:
            return None
        return {
            "id": row[0],
            "username": row[1],
            "password_hash": row[2],
            "salt": row[3],
        }

    # ----------------------------------------------------------------- bookmarks

    def count_bookmarks(self, user_id: int) -> int:
        row = self.DB.execute("SELECT count(*) FROM bookmarks WHERE user_id = ?", (user_id,)).fetchone()
        return int(row[0])

    def bookmarked_urls(self, user_id: int, urls: list[str]) -> set[str]:
        """Return the subset of ``urls`` the user already saved."""
        if not urls:
            return set()
        placeholders = ",".join("?" for _ in urls)
        rows = self.DB.execute(
            f"SELECT url FROM bookmarks WHERE user_id = ? AND url IN ({placeholders})",
            (user_id, *urls),
        ).fetchall()
        return {row[0] for row in rows}

    def bookmarks_for_urls(self, user_id: int, urls: list[str]) -> dict[str, dict[str, t.Any]]:
        """Map each saved URL to a compact ``{"id", "url"}`` bookmark row."""
        if not urls:
            return {}
        placeholders = ",".join("?" for _ in urls)
        rows = self.DB.execute(
            f"SELECT id, url FROM bookmarks WHERE user_id = ? AND url IN ({placeholders})",
            (user_id, *urls),
        ).fetchall()
        return {row[1]: {"id": row[0], "url": row[1]} for row in rows}

    def delete_by_url(self, user_id: int, url: str) -> bool:
        """Remove the user's bookmark for ``url``, returns ``True`` on success."""
        with self.DB:
            cur = self.DB.execute(
                "DELETE FROM bookmarks WHERE user_id = ? AND url = ?",
                (user_id, url),
            )
            return cur.rowcount > 0

    def add_bookmark(
        self,
        user_id: int,
        url: str,
        title: str,
        content: str,
        site: str,
        note: str = "",
        max_per_user: int = 10000,
    ) -> bool:
        """Save a result snapshot.

        Returns ``True`` when a new row was inserted and ``False`` when the URL
        was already bookmarked (the existing snapshot is kept untouched).
        """
        url = _truncate(url, MAX_URL_LEN)
        if not url:
            raise BookmarkError("a bookmark requires a result URL")
        title = _truncate(title, MAX_TITLE_LEN)
        content = _truncate(content, MAX_CONTENT_LEN)
        site = _truncate(site, MAX_SITE_LEN)
        note = _truncate(note, MAX_NOTE_LEN)

        with self.DB:
            # the count and the insert run in one transaction, so concurrent
            # inserts cannot both pass the limit check
            count = self.count_bookmarks(user_id)
            if count >= max_per_user:
                raise BookmarkLimitReached(f"limit of {max_per_user} bookmarks reached")
            cur = self.DB.execute(
                """
                INSERT INTO bookmarks (user_id, url, title, content, site, note)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id, url) DO NOTHING
                """,
                (user_id, url, title, content, site, note),
            )
            return cur.rowcount > 0

    def update_note(self, user_id: int, bookmark_id: int, note: str) -> bool:
        """Replace the note of one of the user's bookmarks."""
        note = _truncate(note, MAX_NOTE_LEN)
        with self.DB:
            cur = self.DB.execute(
                """
                UPDATE bookmarks
                   SET note = ?, updated_at = strftime('%s', 'now')
                 WHERE id = ? AND user_id = ?
                """,
                (note, bookmark_id, user_id),
            )
            return cur.rowcount > 0

    def delete_bookmark(self, user_id: int, bookmark_id: int) -> bool:
        """Remove one of the user's bookmarks, returns ``True`` on success."""
        with self.DB:
            cur = self.DB.execute(
                "DELETE FROM bookmarks WHERE id = ? AND user_id = ?",
                (bookmark_id, user_id),
            )
            return cur.rowcount > 0

    @staticmethod
    def _row_to_dict(row: tuple[t.Any, ...]) -> dict[str, t.Any]:
        return {
            "id": row[0],
            "url": row[1],
            "title": row[2],
            "content": row[3],
            "site": row[4],
            "note": row[5],
            "created_at": row[6],
            "updated_at": row[7],
        }

    _SELECT_COLUMNS = "id, url, title, content, site, note, created_at, updated_at"

    def get_bookmark(self, user_id: int, bookmark_id: int) -> dict[str, t.Any] | None:
        row = self.DB.execute(
            f"SELECT {self._SELECT_COLUMNS} FROM bookmarks" " WHERE id = ? AND user_id = ?",
            (bookmark_id, user_id),
        ).fetchone()
        return None if row is None else self._row_to_dict(row)

    def list_bookmarks(
        self,
        user_id: int,
        *,
        sort: str = "time",
        site: str | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> tuple[list[dict[str, t.Any]], int]:
        """Return one page of bookmarks and the total number of bookmarks.

        ``sort`` is ``"time"`` (newest first) or ``"site"`` (grouped by site,
        newest first within each site).  ``site`` optionally filters to one
        host.
        """
        page = max(1, page)
        page_size = min(MAX_PAGE_SIZE, max(1, page_size))

        where = ["user_id = ?"]
        params: list[t.Any] = [user_id]
        if site:
            where.append("site = ?")
            params.append(site)
        where_sql = " WHERE " + " AND ".join(where)

        total = int(self.DB.execute(f"SELECT count(*) FROM bookmarks{where_sql}", params).fetchone()[0])

        order = "site ASC, created_at DESC, id DESC" if sort == "site" else "created_at DESC, id DESC"
        offset = (page - 1) * page_size
        rows = self.DB.execute(
            f"SELECT {self._SELECT_COLUMNS} FROM bookmarks{where_sql}" f" ORDER BY {order} LIMIT ? OFFSET ?",
            (*params, page_size, offset),
        ).fetchall()
        return [self._row_to_dict(row) for row in rows], total

    def list_sites(self, user_id: int) -> list[dict[str, t.Any]]:
        """All sites the user has bookmarks on, with bookmark counts."""
        rows = self.DB.execute(
            """
            SELECT site, count(*) AS bookmark_count, max(created_at) AS last_used
              FROM bookmarks
             WHERE user_id = ? AND site != ''
             GROUP BY site
             ORDER BY last_used DESC, site ASC
            """,
            (user_id,),
        ).fetchall()
        return [{"site": row[0], "count": int(row[1]), "last_used": row[2]} for row in rows]


def format_timestamp(unix_seconds: int | None) -> str:
    """Render a unix timestamp (seconds) as an ISO 8601 string in UTC."""
    if not unix_seconds:
        return ""
    return (
        datetime.datetime.fromtimestamp(int(unix_seconds), tz=datetime.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
