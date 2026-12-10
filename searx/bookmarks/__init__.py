# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bookmark ("save search result") feature.

The feature is disabled by default and can be switched on with the
``bookmarks.enabled`` setting.  When enabled, logged in users can save
individual search results (a snapshot of the link, title and summary), add a
note and browse their bookmarks by time or site.
"""

from __future__ import annotations

from searx import get_setting
from searx import logger

from .storage import BookmarkDB, BookmarkError, BookmarkLimitReached, format_timestamp

log = logger.getChild("bookmarks")

_DB: BookmarkDB | None = None

__all__ = [
    "is_enabled",
    "get_db",
    "reset",
    "BookmarkDB",
    "BookmarkError",
    "BookmarkLimitReached",
    "format_timestamp",
]


def is_enabled() -> bool:
    """Whether the bookmark feature is switched on in the settings."""
    return bool(get_setting("bookmarks.enabled", False))


def get_db() -> BookmarkDB:
    """Thread-safe lazy singleton of the bookmark database.

    The SQLite schema is created on first connect (see
    :py:class:`searx.sqlitedb.SQLiteAppl`), so there is nothing to initialize
    while the feature is disabled.
    """
    global _DB  # pylint: disable=global-statement
    if _DB is None:
        _DB = BookmarkDB(get_setting("bookmarks.db_url", ""))
    return _DB


def reset() -> None:
    """Drop the cached database handle (used by the test-suite)."""
    global _DB  # pylint: disable=global-statement
    _DB = None
