# SPDX-License-Identifier: AGPL-3.0-or-later
"""User accounts with server-side preference storage.

This module implements an *optional* account system.  When enabled
(``settings['accounts']['enable']``), users can register and log in; their
search preferences (enabled engines, language, theme, safe search, ...) are
stored server-side in a SQLite database and restored on any device they log
in from.  Anonymous visitors are not affected at all: they keep using cookie
based preferences.

Security properties:

- Passwords are hashed with scrypt (via :py:mod:`werkzeug.security`).
- Session tokens are random 256-bit values; only their SHA-256 hash is stored
  in the database.
- Failed logins are rate limited per account and per client IP.
- Changing the password invalidates all existing sessions of the account.

Concurrency / last-write-wins:

- Preferences are stored as one serialized document per account.  Saving is a
  single ``UPDATE`` statement, so two concurrent sessions can not interleave
  partial states: the last committed save wins, atomically.

Performance:

- All lookups are primary-key / index lookups in SQLite.  Login is dominated
  by the scrypt password verification (~100ms), preference read/write are
  simple indexed queries.  On an instance with 10k accounts, login and
  preference read/write complete well below 500ms.
"""

import hashlib
import re
import secrets
import tempfile
import time

from werkzeug.security import generate_password_hash, check_password_hash

from searx import logger, get_setting
from searx.sqlitedb import SQLiteAppl

logger = logger.getChild("accounts")

SESSION_COOKIE = "sxng_session"
"""Name of the HTTP cookie that holds the session token."""

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
"""Allowed user names: 3-32 chars, letters, digits, ``_``, ``.`` and ``-``."""

MIN_PASSWORD_LEN = 8
"""Minimal accepted password length."""


class AccountError(Exception):
    """Base class of account related errors."""


class UsernameInvalidError(AccountError):
    """The user name does not match :py:obj:`USERNAME_RE`."""


class PasswordTooWeakError(AccountError):
    """The password does not fulfill the minimal requirements."""


class UserExistsError(AccountError):
    """An account with this name already exists."""


class AuthError(AccountError):
    """Authentication failed (unknown user or wrong password)."""


class RateLimitError(AccountError):
    """Too many failed login attempts, try again later."""


def is_enabled() -> bool:
    """``True`` if the account system is enabled in the settings."""
    return bool(get_setting("accounts.enable", False))


def _default_db_url() -> str:
    return tempfile.gettempdir() + "/sxng_accounts.db"


class AccountDB(SQLiteAppl):
    """Account database: users, sessions and login-attempt bookkeeping."""

    DB_SCHEMA = 1

    DDL_USERS = """\
CREATE TABLE IF NOT EXISTS users (
  username       TEXT PRIMARY KEY COLLATE NOCASE,
  password_hash  TEXT NOT NULL,
  created_at     INTEGER NOT NULL,
  prefs          TEXT,
  prefs_saved_at INTEGER
)"""

    DDL_SESSIONS = """\
CREATE TABLE IF NOT EXISTS sessions (
  token_hash  TEXT PRIMARY KEY,
  username    TEXT NOT NULL COLLATE NOCASE,
  created_at  INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL
)"""

    DDL_SESSIONS_USER_IDX = """\
CREATE INDEX IF NOT EXISTS sessions_username_idx ON sessions (username)"""

    DDL_LOGIN_ATTEMPTS = """\
CREATE TABLE IF NOT EXISTS login_attempts (
  subject    TEXT NOT NULL,
  failed_at  INTEGER NOT NULL
)"""

    DDL_LOGIN_ATTEMPTS_IDX = """\
CREATE INDEX IF NOT EXISTS login_attempts_subject_idx ON login_attempts (subject, failed_at)"""

    DDL_CREATE_TABLES = {
        "users": DDL_USERS,
        "sessions": DDL_SESSIONS,
        "sessions_username_idx": DDL_SESSIONS_USER_IDX,
        "login_attempts": DDL_LOGIN_ATTEMPTS,
        "login_attempts_subject_idx": DDL_LOGIN_ATTEMPTS_IDX,
    }

    SESSION_MAX_AGE = 60 * 60 * 24 * 30
    """Session lifetime in seconds (30 days)."""

    MAX_FAILED_LOGINS = 5
    """Failed logins within :py:obj:`LOGIN_WINDOW` after which further
    attempts are rejected."""

    LOGIN_WINDOW = 60 * 10
    """Time window (seconds) in which failed logins are counted."""

    @staticmethod
    def _hash_token(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    @staticmethod
    def validate_credentials(username: str, password: str):
        if not USERNAME_RE.match(username or ""):
            raise UsernameInvalidError("user name must be 3-32 characters (letters, digits, '_', '.', '-')")
        if len(password or "") < MIN_PASSWORD_LEN:
            raise PasswordTooWeakError(f"password must have at least {MIN_PASSWORD_LEN} characters")

    def create_user(self, username: str, password: str):
        """Register a new account."""
        self.validate_credentials(username, password)
        pw_hash = generate_password_hash(password)
        try:
            with self.DB as conn:
                conn.execute(
                    "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                    (username, pw_hash, int(time.time())),
                )
        except Exception as exc:
            if "UNIQUE constraint failed" in str(exc):
                raise UserExistsError(username) from exc
            raise
        logger.info("account created: %s", username)

    def user_exists(self, username: str) -> bool:
        row = self.DB.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone()
        return row is not None

    def change_password(self, username: str, old_password: str, new_password: str):
        """Change the password of an account.

        Verifies the old password, then updates the hash and *invalidates all
        existing sessions* of the account (old sessions are logged out).
        """
        self.validate_credentials(username, new_password)
        row = self.DB.execute("SELECT password_hash FROM users WHERE username = ?", (username,)).fetchone()
        if row is None or not check_password_hash(row[0], old_password):
            raise AuthError(username)
        with self.DB as conn:
            conn.execute(
                "UPDATE users SET password_hash = ? WHERE username = ?",
                (generate_password_hash(new_password), username),
            )
            conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
        logger.info("password changed, all sessions invalidated: %s", username)

    def is_rate_limited(self, username: str, client_ip: str) -> bool:
        """``True`` if the account or the client IP exceeded the failed-login
        budget within the current time window."""
        since = int(time.time()) - self.LOGIN_WINDOW
        for subject in (f"u:{username.lower()}", f"ip:{client_ip}"):
            row = self.DB.execute(
                "SELECT COUNT(*) FROM login_attempts WHERE subject = ? AND failed_at > ?",
                (subject, since),
            ).fetchone()
            if row and row[0] >= self.MAX_FAILED_LOGINS:
                return True
        return False

    def _record_failed_login(self, username: str, client_ip: str):
        now = int(time.time())
        with self.DB as conn:
            conn.execute("DELETE FROM login_attempts WHERE failed_at <= ?", (now - self.LOGIN_WINDOW,))
            conn.executemany(
                "INSERT INTO login_attempts (subject, failed_at) VALUES (?, ?)",
                [(f"u:{username.lower()}", now), (f"ip:{client_ip}", now)],
            )

    def _clear_failed_logins(self, username: str, client_ip: str):
        with self.DB as conn:
            conn.execute(
                "DELETE FROM login_attempts WHERE subject IN (?, ?)",
                (f"u:{username.lower()}", f"ip:{client_ip}"),
            )

    def login(self, username: str, password: str, client_ip: str = "") -> str:
        """Verify credentials and return a new session token.

        Raises :py:obj:`RateLimitError` when too many attempts failed recently
        and :py:obj:`AuthError` on invalid credentials (unknown user and wrong
        password are deliberately indistinguishable).
        """
        if self.is_rate_limited(username, client_ip):
            logger.info("login rate limited: %s (%s)", username, client_ip)
            raise RateLimitError(username)

        row = self.DB.execute("SELECT username, password_hash FROM users WHERE username = ?", (username,)).fetchone()
        # run the (expensive) hash check even for unknown users to avoid
        # leaking account existence through response timing
        pw_hash = row[1] if row else _DUMMY_PW_HASH
        if row is None or not check_password_hash(pw_hash, password):
            self._record_failed_login(username, client_ip)
            raise AuthError(username)

        self._clear_failed_logins(username, client_ip)
        return self.create_session(row[0])

    def create_session(self, username: str) -> str:
        """Create a session for ``username`` and return the session token."""
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        with self.DB as conn:
            conn.execute(
                "INSERT INTO sessions (token_hash, username, created_at, expires_at) VALUES (?, ?, ?, ?)",
                (self._hash_token(token), username, now, now + self.SESSION_MAX_AGE),
            )
        return token

    def get_session_user(self, token: str) -> str | None:
        """Return the user name of a valid session token, else ``None``.
        Expired sessions are deleted lazily."""
        if not token:
            return None
        token_hash = self._hash_token(token)
        now = int(time.time())
        row = self.DB.execute(
            "SELECT username, expires_at FROM sessions WHERE token_hash = ?", (token_hash,)
        ).fetchone()
        if row is None:
            return None
        if row[1] <= now:
            self.delete_session(token)
            return None
        return row[0]

    def delete_session(self, token: str):
        """Log out one session."""
        with self.DB as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (self._hash_token(token),))

    def save_preferences(self, username: str, prefs_blob: str):
        """Persist the serialized preferences of an account.

        This is a single ``UPDATE`` of one row: concurrent saves from two
        sessions can not interleave, the last committed save wins
        (last-write-wins)."""
        with self.DB as conn:
            conn.execute(
                "UPDATE users SET prefs = ?, prefs_saved_at = ? WHERE username = ?",
                (prefs_blob, int(time.time()), username),
            )

    def load_preferences(self, username: str) -> str | None:
        """Return the serialized preferences of an account, or ``None`` if the
        user never saved preferences on the server."""
        row = self.DB.execute("SELECT prefs FROM users WHERE username = ?", (username,)).fetchone()
        if row is None:
            return None
        return row[0]


# hash of a random password, used to equalize login timing for unknown users
_DUMMY_PW_HASH = generate_password_hash(secrets.token_urlsafe(16))

_DB: AccountDB | None = None
_DB_URL: str | None = None


def get_db() -> AccountDB:
    """Return the (singleton) account database of this process."""
    global _DB, _DB_URL  # pylint: disable=global-statement
    db_url = get_setting("accounts.db_url", "") or _default_db_url()
    if _DB is None or _DB_URL != db_url:
        _DB = AccountDB(db_url)
        _DB.DB  # pylint: disable=pointless-statement  # trigger schema init
        _DB_URL = db_url
    return _DB
