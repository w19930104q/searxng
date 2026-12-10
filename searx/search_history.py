# SPDX-License-Identifier: AGPL-3.0-or-later
"""Per-user search history stored in SQLite.

The history keeps only the search terms needed to revisit a previous query and
the time metadata used to order them.  It intentionally does not store IP
addresses, user agents, referrers, session tokens or other request metadata.

Local account passwords are derived with PBKDF2-HMAC-SHA256.  The Flask signed
session contains only the opaque internal user id.
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import hmac
import os
import secrets
import sqlite3
import tempfile
import threading
import time
import unicodedata
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable

from flask import Blueprint, g, jsonify, make_response, redirect, request, session, url_for
from flask_babel import gettext as _

from searx import get_setting, logger

LOGGER = logger.getChild("search_history")

bp = Blueprint("search_history", __name__, url_prefix="/search-history")

SESSION_USER_ID_KEY = "sxng_search_history_user_id"
DEFAULT_LIST_LIMIT = 5000
MAX_LIST_LIMIT = 10000
MAX_QUERY_LENGTH = 2048
PBKDF2_ITERATIONS = 200_000


@bp.after_request
def add_private_cache_headers(response: Any) -> Any:
    # Search history is personal data and must not be stored by shared caches
    # or the browser's back/forward cache.
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return response


class SearchHistoryError(ValueError):
    """Base class for search history validation errors."""


class DuplicateUserError(SearchHistoryError):
    """A user with the same normalized username already exists."""


def normalize_query(query: Any, max_length: int = MAX_QUERY_LENGTH) -> str:
    """Return the stored form of a search query.

    Unicode normalization and whitespace collapsing make repeated submissions
    of the same term map to one history entry.  The visible query remains the
    user's text; no content-based filtering or profiling is performed here.
    """

    if not isinstance(query, str):
        return ""
    normalized = unicodedata.normalize("NFKC", query).strip()
    normalized = " ".join(normalized.split())
    return normalized[:max_length]


def escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().lower() in {"1", "true", "yes", "on", "y"}


def hash_password(password: str, salt: bytes | None = None, iterations: int = PBKDF2_ITERATIONS) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, iterations_text, salt_hex, digest_hex = encoded.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iterations_text)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def resolve_db_path() -> str:
    env_path = os.environ.get("SEARXNG_SEARCH_HISTORY_DB", "").strip()
    if env_path:
        return env_path

    try:
        configured_path = str(get_setting("search_history.db_path", "") or "").strip()
    except KeyError:
        configured_path = ""
    if configured_path:
        return configured_path

    data_dir = (
        os.environ.get("SEARXNG_DATA_PATH")
        or os.environ.get("SEARXNG_DATA_DIR")
        or os.environ.get("__SEARXNG_DATA_PATH")
    )
    if data_dir:
        return str(Path(data_dir) / "search_history.db")

    settings_path = os.environ.get("SEARXNG_SETTINGS_PATH", "").strip()
    if settings_path:
        settings_parent = Path(settings_path).parent
        if settings_parent.is_dir():
            return str(settings_parent / "search_history.db")

    return str(Path(tempfile.gettempdir()) / "searxng_search_history.db")


def feature_enabled() -> bool:
    try:
        return as_bool(get_setting("search_history.enabled", True), True)
    except Exception:  # pylint: disable=broad-except
        LOGGER.exception("cannot read search history feature setting")
        return True


class SearchHistoryStore:
    """SQLite-backed users, recording preferences and search entries."""

    DDL = """
    CREATE TABLE IF NOT EXISTS history_users (
        id TEXT PRIMARY KEY,
        username TEXT NOT NULL UNIQUE COLLATE NOCASE,
        password_hash TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        last_login_at INTEGER
    );

    CREATE TABLE IF NOT EXISTS history_user_settings (
        user_id TEXT PRIMARY KEY REFERENCES history_users(id) ON DELETE CASCADE,
        recording_enabled INTEGER NOT NULL DEFAULT 1,
        updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS search_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id TEXT NOT NULL REFERENCES history_users(id) ON DELETE CASCADE,
        query TEXT NOT NULL,
        query_normalized TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL,
        search_count INTEGER NOT NULL DEFAULT 1,
        UNIQUE(user_id, query_normalized)
    );

    CREATE INDEX IF NOT EXISTS idx_search_history_user_recent
        ON search_history(user_id, last_seen_at DESC, id DESC);

    CREATE INDEX IF NOT EXISTS idx_search_history_user_query
        ON search_history(user_id, query_normalized);
    """

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._lock = threading.RLock()

        if db_path != ":memory:":
            Path(db_path).expanduser().parent.mkdir(parents=True, exist_ok=True)

        self._conn = sqlite3.connect(
            db_path,
            timeout=5.0,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA synchronous = NORMAL")
        try:
            self._conn.execute("PRAGMA journal_mode = WAL")
        except sqlite3.OperationalError:
            # A read-only or unusual filesystem can still use the database.
            pass
        self._conn.executescript(self.DDL)
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _user_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        return {
            "id": row["id"],
            "username": row["username"],
            "created_at": row["created_at"],
            "last_login_at": row["last_login_at"],
        }

    @staticmethod
    def _entry_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "query": row["query"],
            "created_at": row["created_at"],
            "last_seen_at": row["last_seen_at"],
            "search_count": row["search_count"],
        }

    def create_user(self, username: str, password: str) -> dict[str, Any]:
        username = str(username or "").strip()
        if not username or len(username) > 64:
            raise SearchHistoryError("A username between 1 and 64 characters is required")
        if not isinstance(password, str) or not password or len(password) > 128:
            raise SearchHistoryError("A password between 1 and 128 characters is required")

        user_id = secrets.token_hex(16)
        now = int(time.time())
        encoded_password = hash_password(password)

        with self._lock:
            try:
                self._conn.execute(
                    "INSERT INTO history_users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)",
                    (user_id, username, encoded_password, now),
                )
                self._conn.execute(
                    """
                    INSERT INTO history_user_settings
                        (user_id, recording_enabled, updated_at)
                    VALUES (?, 1, ?)
                    """,
                    (user_id, now),
                )
                self._conn.commit()
            except sqlite3.IntegrityError as exc:
                self._conn.rollback()
                raise DuplicateUserError(f"User {username!r} already exists") from exc

        user = self.get_user(user_id)
        assert user is not None
        return user

    def get_user(self, user_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT id, username, created_at, last_login_at FROM history_users WHERE id = ?",
                (user_id,),
            ).fetchone()
        return self._user_dict(row)

    def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT id, username, created_at, last_login_at FROM history_users "
                "WHERE username COLLATE NOCASE = ?",
                (str(username or "").strip(),),
            ).fetchone()
        return self._user_dict(row)

    def authenticate(self, username: str, password: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT id, username, password_hash FROM history_users WHERE username COLLATE NOCASE = ?",
                (str(username or "").strip(),),
            ).fetchone()
            if row is None or not verify_password(password, row["password_hash"]):
                return None
            now = int(time.time())
            self._conn.execute("UPDATE history_users SET last_login_at = ? WHERE id = ?", (now, row["id"]))
            self._conn.commit()

        user = self.get_user(row["id"])
        assert user is not None
        return user

    def get_settings(self, user_id: str) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT recording_enabled, updated_at FROM history_user_settings WHERE user_id = ?",
                (user_id,),
            ).fetchone()
        if row is None:
            return {"recording_enabled": True, "updated_at": 0}
        return {"recording_enabled": bool(row["recording_enabled"]), "updated_at": row["updated_at"]}

    def is_recording_enabled(self, user_id: str) -> bool:
        return self.get_settings(user_id)["recording_enabled"]

    def set_recording(self, user_id: str, enabled: bool, clear_history: bool = False) -> dict[str, Any]:
        now = int(time.time())
        deleted = 0
        with self._lock:
            self._conn.execute(
                "INSERT INTO history_user_settings (user_id, recording_enabled, updated_at) "
                "VALUES (?, ?, ?) "
                "ON CONFLICT(user_id) DO UPDATE SET "
                "recording_enabled = excluded.recording_enabled, updated_at = excluded.updated_at",
                (user_id, 1 if enabled else 0, now),
            )
            if not enabled and clear_history:
                cursor = self._conn.execute("DELETE FROM search_history WHERE user_id = ?", (user_id,))
                deleted = cursor.rowcount
            self._conn.commit()
        return {"recording_enabled": enabled, "cleared": deleted, "updated_at": now}

    def record_query(self, user_id: str, query: Any, max_length: int = MAX_QUERY_LENGTH) -> dict[str, Any] | None:
        normalized = normalize_query(query, max_length)
        if not normalized:
            return None
        now = int(time.time())
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO search_history
                    (user_id, query, query_normalized, created_at, last_seen_at, search_count)
                VALUES (?, ?, ?, ?, ?, 1)
                ON CONFLICT(user_id, query_normalized) DO UPDATE SET
                    query = excluded.query,
                    last_seen_at = excluded.last_seen_at,
                    search_count = search_history.search_count + 1
                """,
                (user_id, normalized, normalized, now, now),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT id, query, created_at, last_seen_at, search_count "
                "FROM search_history WHERE user_id = ? AND query_normalized = ?",
                (user_id, normalized),
            ).fetchone()
        assert row is not None
        return self._entry_dict(row)

    def list_entries(
        self,
        user_id: str,
        limit: int = DEFAULT_LIST_LIMIT,
        offset: int = 0,
        query: str | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        try:
            limit = max(1, min(int(limit), MAX_LIST_LIMIT))
            offset = max(0, int(offset))
        except (TypeError, ValueError) as exc:
            raise SearchHistoryError("limit and offset must be integers") from exc

        where = ["user_id = ?"]
        params: list[Any] = [user_id]
        term = normalize_query(query or "", max_length=256)
        if term:
            like = f"%{escape_like(term)}%"
            where.append("(query LIKE ? ESCAPE '\\' OR query_normalized LIKE ? ESCAPE '\\')")
            params.extend([like, like])

        where_sql = " WHERE " + " AND ".join(where)
        with self._lock:
            total = self._conn.execute(f"SELECT COUNT(*) AS count FROM search_history{where_sql}", params).fetchone()[
                "count"
            ]
            rows = self._conn.execute(
                f"SELECT id, query, created_at, last_seen_at, search_count "
                f"FROM search_history{where_sql} "
                "ORDER BY last_seen_at DESC, id DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        return [self._entry_dict(row) for row in rows], int(total)

    def delete_entry(self, user_id: str, entry_id: int) -> bool:
        with self._lock:
            cursor = self._conn.execute(
                "DELETE FROM search_history WHERE id = ? AND user_id = ?",
                (entry_id, user_id),
            )
            self._conn.commit()
            return cursor.rowcount > 0

    def clear_entries(self, user_id: str) -> int:
        with self._lock:
            cursor = self._conn.execute("DELETE FROM search_history WHERE user_id = ?", (user_id,))
            self._conn.commit()
            return int(cursor.rowcount)

    def table_columns(self, table_name: str) -> list[str]:
        with self._lock:
            rows = self._conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        return [row["name"] for row in rows]


_store: SearchHistoryStore | None = None
_store_lock = threading.Lock()
_render_page: Callable[..., Any] | None = None


def set_renderer(renderer: Callable[..., Any]) -> None:
    """Inject SearXNG's themed ``render`` function from :mod:`searx.webapp`."""

    global _render_page  # pylint: disable=global-statement
    _render_page = renderer


def configure_store(db_path: str | None = None) -> SearchHistoryStore:
    """Replace the process-wide store.  Primarily useful for tests."""

    global _store  # pylint: disable=global-statement
    with _store_lock:
        if _store is not None:
            _store.close()
        _store = SearchHistoryStore(db_path or resolve_db_path())
        return _store


def get_store() -> SearchHistoryStore:
    global _store  # pylint: disable=global-statement
    if _store is None:
        with _store_lock:
            if _store is None:
                _store = SearchHistoryStore(resolve_db_path())
    return _store


def reset_store() -> None:
    global _store  # pylint: disable=global-statement
    with _store_lock:
        if _store is not None:
            _store.close()
        _store = None


def register(app: Any) -> None:
    app.register_blueprint(bp)
    app.config.setdefault("SESSION_COOKIE_HTTPONLY", True)
    app.config.setdefault("SESSION_COOKIE_SAMESITE", "Lax")
    try:
        session_days = int(get_setting("search_history.session_days", 30))
    except (KeyError, TypeError, ValueError):
        session_days = 30
    app.config.setdefault("PERMANENT_SESSION_LIFETIME", timedelta(days=max(1, session_days)))


def current_user() -> dict[str, Any] | None:
    user_id = session.get(SESSION_USER_ID_KEY)
    if not user_id:
        return None
    return get_store().get_user(str(user_id))


def login_user(user: dict[str, Any]) -> None:
    session.clear()
    session.permanent = True
    session[SESSION_USER_ID_KEY] = user["id"]


def logout_user() -> None:
    session.clear()


def safe_next_url(target: str | None) -> str | None:
    if not target:
        return None
    if target.startswith("/") and not target.startswith("//") and not target.startswith("/\\"):
        return target
    return None


def wants_json() -> bool:
    return (
        request.is_json
        or request.headers.get("X-Requested-With", "").lower() == "xmlhttprequest"
        or "application/json" in request.headers.get("Accept", "").lower()
    )


def request_payload() -> dict[str, Any]:
    if request.is_json:
        data = request.get_json(silent=True)
        return data if isinstance(data, dict) else {}
    return {key: request.form.get(key) for key in request.form.keys()}


def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(view)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        user = current_user()
        if user is None:
            if wants_json() or request.path.startswith(f"{bp.url_prefix}/api/"):
                return jsonify({"error": "authentication_required"}), 401
            target = request.path
            if request.query_string:
                target += "?" + request.query_string.decode("ascii", errors="ignore")
            return redirect(url_for("search_history.login", next=target))
        g.history_user = user
        return view(*args, **kwargs)

    return wrapped


def render_history_template(template_name: str, **kwargs: Any) -> Any:
    if _render_page is None:
        raise RuntimeError("search history renderer has not been configured")
    return _render_page(template_name, **kwargs)


def record_current_query(raw_query: Any) -> dict[str, Any] | None:
    """Record a search from the active request when history is enabled."""

    if not feature_enabled():
        return None
    user = current_user()
    if user is None:
        return None
    store = get_store()
    if not store.is_recording_enabled(user["id"]):
        return None
    return store.record_query(user["id"], raw_query)


def _entry_view(entry: dict[str, Any]) -> dict[str, Any]:
    created_at = int(entry["created_at"])
    last_seen_at = int(entry["last_seen_at"])
    return {
        **entry,
        "created_at_iso": datetime.fromtimestamp(created_at).isoformat(timespec="seconds"),
        "last_seen_at_iso": datetime.fromtimestamp(last_seen_at).isoformat(timespec="seconds"),
        "last_seen_text": datetime.fromtimestamp(last_seen_at).strftime("%Y-%m-%d %H:%M"),
    }


@bp.route("/login", methods=["GET", "POST"])
def login() -> Any:
    next_url = safe_next_url(request.args.get("next") or request.form.get("next"))
    if request.method == "GET":
        if current_user() is not None:
            return redirect(next_url or url_for("search_history.page"))
        return render_history_template(
            "search_history_login.html",
            next_url=next_url or "",
            login_error="",
        )

    payload = request_payload()
    username = str(payload.get("username", "")).strip()
    password = str(payload.get("password", ""))
    user = get_store().authenticate(username, password)
    if user is None:
        LOGGER.info("failed search-history login attempt")
        error = _("Invalid username or password.")
        if wants_json():
            return jsonify({"error": "invalid_credentials"}), 401
        response = make_response(
            render_history_template(
                "search_history_login.html",
                next_url=next_url or "",
                login_error=error,
                username=username,
            ),
            401,
        )
        return response

    login_user(user)
    if wants_json():
        return jsonify({"ok": True, "user": {"username": user["username"]}})
    return redirect(next_url or url_for("search_history.page"))


@bp.post("/logout")
def logout() -> Any:
    logout_user()
    if wants_json():
        return jsonify({"ok": True})
    return redirect(url_for("index"))


@bp.get("")
@login_required
def page() -> Any:
    if not feature_enabled():
        return make_response("Search history is disabled.", 404)

    user = g.history_user
    try:
        default_limit = int(get_setting("search_history.list_limit", DEFAULT_LIST_LIMIT))
    except (KeyError, TypeError, ValueError):
        default_limit = DEFAULT_LIST_LIMIT
    try:
        limit = int(request.args.get("limit", default_limit))
    except (TypeError, ValueError):
        limit = default_limit
    query_filter = request.args.get("q", "").strip() or None

    entries, total = get_store().list_entries(user["id"], limit=limit, query=query_filter)
    entries = [_entry_view(entry) for entry in entries]
    settings = get_store().get_settings(user["id"])

    return render_history_template(
        "search_history.html",
        history_user=user,
        entries=entries,
        history_total=total,
        history_limit=limit,
        history_filter=query_filter or "",
        recording_enabled=settings["recording_enabled"],
        history_notice=request.args.get("notice", ""),
        history_i18n={
            "deleteFailed": _("Could not delete the entry. Please try again."),
            "clearFailed": _("Could not clear history. Please try again."),
            "settingsFailed": _("Could not update recording settings. Please try again."),
            "deleted": _("History entry deleted."),
            "cleared": _("All search history cleared."),
            "recordingOn": _("Recording is on. New searches will be added here."),
            "recordingOff": _("Recording is off. New searches will not be saved."),
            "clearAllTitle": _("Clear all search history?"),
            "clearAllMessage": _("This will permanently delete {count} saved entries for this account."),
            "clearAllConfirm": _("Clear all"),
            "disableTitle": _("Turn off search history?"),
            "disableMessage": _("New searches will not be saved. Choose what to do with the existing history."),
            "disableConfirm": _("Turn off"),
            "emptyTitle": _("No search history yet"),
            "emptyTitleCleared": _("No search history"),
            "emptyMessage": _("Run a search while signed in and it will appear here."),
            "startSearch": _("Start searching"),
        },
    )


@bp.get("/api/entries")
@login_required
def api_entries() -> Any:
    user = g.history_user
    try:
        limit = int(request.args.get("limit", DEFAULT_LIST_LIMIT))
        offset = int(request.args.get("offset", 0))
    except (TypeError, ValueError):
        return jsonify({"error": "invalid_pagination"}), 400

    entries, total = get_store().list_entries(
        user["id"],
        limit=limit,
        offset=offset,
        query=request.args.get("q"),
    )
    settings = get_store().get_settings(user["id"])
    return jsonify(
        {
            "items": [_entry_view(entry) for entry in entries],
            "total": total,
            "limit": max(1, min(limit, MAX_LIST_LIMIT)),
            "offset": max(0, offset),
            "recording_enabled": settings["recording_enabled"],
        }
    )


@bp.delete("/api/entries/<int:entry_id>")
@login_required
def api_delete_entry(entry_id: int) -> Any:
    deleted = get_store().delete_entry(g.history_user["id"], entry_id)
    if not deleted:
        return jsonify({"error": "entry_not_found"}), 404
    return jsonify({"ok": True, "id": entry_id})


@bp.post("/api/clear")
@login_required
def api_clear() -> Any:
    deleted = get_store().clear_entries(g.history_user["id"])
    return jsonify({"ok": True, "deleted": deleted})


@bp.route("/api/settings", methods=["PUT", "POST"])
@login_required
def api_settings() -> Any:
    payload = request_payload()
    if "enabled" not in payload:
        return jsonify({"error": "enabled_required"}), 400
    enabled = as_bool(payload.get("enabled"), True)
    clear_history = as_bool(payload.get("clear_history"), False) and not enabled
    result = get_store().set_recording(g.history_user["id"], enabled, clear_history)
    return jsonify({"ok": True, "settings": result})


@bp.post("/entries/<int:entry_id>/delete")
@login_required
def form_delete_entry(entry_id: int) -> Any:
    get_store().delete_entry(g.history_user["id"], entry_id)
    return redirect(url_for("search_history.page", notice="deleted"))


@bp.post("/clear")
@login_required
def form_clear() -> Any:
    get_store().clear_entries(g.history_user["id"])
    return redirect(url_for("search_history.page", notice="cleared"))


@bp.post("/settings")
@login_required
def form_settings() -> Any:
    payload = request_payload()
    enabled = as_bool(payload.get("enabled"), True)
    clear_history = as_bool(payload.get("clear_history"), False) and not enabled
    get_store().set_recording(g.history_user["id"], enabled, clear_history)
    return redirect(url_for("search_history.page", notice="settings_updated"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage SearXNG search-history users")
    parser.add_argument("--db", help="SQLite database path (defaults to the configured path)")
    subparsers = parser.add_subparsers(dest="command", required=True)

    create_user_parser = subparsers.add_parser("create-user", help="Create a login user")
    create_user_parser.add_argument("--username", required=True)
    create_user_parser.add_argument("--password", required=True)

    args = parser.parse_args(argv)
    store = configure_store(args.db)
    try:
        user = store.create_user(args.username, args.password)
    except DuplicateUserError as exc:
        LOGGER.error("%s", exc)
        return 1
    LOGGER.info("created search-history user %s", user["id"])
    print(user["id"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
