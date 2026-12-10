# SPDX-License-Identifier: AGPL-3.0-or-later
"""Account creation, password verification and login session handling.

SearXNG itself is deliberately account-less, so the bookmark feature brings a
small, self-contained account system:

- passwords are stored as salted PBKDF2-HMAC-SHA256 hashes (never in clear)
- after a successful login the browser receives an opaque, HMAC signed session
  token in a cookie; the token only carries the account id and an expiry
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import sqlite3
import time
import typing as t

from searx import get_setting

SESSION_COOKIE_NAME = "sxng_bookmark_session"
SESSION_TTL_SECONDS = 60 * 60 * 24 * 30  # 30 days
USERNAME_MIN_LEN = 3
USERNAME_MAX_LEN = 64
PASSWORD_MIN_LEN = 8
PASSWORD_MAX_LEN = 256
PBKDF2_ITERATIONS = 200_000


class AuthError(ValueError):
    """Raised on invalid credentials or malformed input."""


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def validate_username(username: str) -> str:
    if not isinstance(username, str):
        raise AuthError("username must be a string")
    username = username.strip()
    if not USERNAME_MIN_LEN <= len(username) <= USERNAME_MAX_LEN:
        raise AuthError(f"username must be {USERNAME_MIN_LEN}-{USERNAME_MAX_LEN} characters long")
    if any(ch.isspace() for ch in username):
        raise AuthError("username must not contain whitespace")
    return username


def validate_password(password: str) -> str:
    if not isinstance(password, str):
        raise AuthError("password must be a string")
    if not PASSWORD_MIN_LEN <= len(password) <= PASSWORD_MAX_LEN:
        raise AuthError(f"password must be {PASSWORD_MIN_LEN}-{PASSWORD_MAX_LEN} characters long")
    return password


def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    """Return ``(password_hash, salt)`` as url-safe base64 strings."""
    if salt is None:
        salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return _b64encode(digest), _b64encode(salt)


def verify_password(password: str, password_hash: str, salt: str) -> bool:
    try:
        salt_bytes = _b64decode(salt)
        expected = _b64decode(password_hash)
    except (ValueError, TypeError):
        return False
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, PBKDF2_ITERATIONS)
    return hmac.compare_digest(digest, expected)


def _secret() -> bytes:
    return get_setting("server.secret_key").encode("utf-8")


def issue_session(user_id: int, now: int | None = None) -> str:
    """Build a signed session token for ``user_id``."""
    issued = int(time.time()) if now is None else now
    payload = f"{user_id}.{issued + SESSION_TTL_SECONDS}"
    signature = hmac.new(_secret(), payload.encode("ascii"), hashlib.sha256).digest()
    return payload + "." + _b64encode(signature)


def parse_session(token: str | None, now: int | None = None) -> int | None:
    """Return the account id embedded in a valid token, otherwise ``None``."""
    if not token:
        return None
    try:
        user_id_text, expiry_text, signature_text = token.rsplit(".", 2)
        user_id = int(user_id_text)
        expiry = int(expiry_text)
        expected_signature = _b64encode(
            hmac.new(
                _secret(),
                f"{user_id}.{expiry}".encode("ascii"),
                hashlib.sha256,
            ).digest()
        )
    except (ValueError, TypeError):
        return None
    if not hmac.compare_digest(signature_text, expected_signature):
        return None
    current = int(time.time()) if now is None else now
    if current > expiry:
        return None
    return user_id


def register(bookmark_db, username: str, password: str) -> dict[str, t.Any]:
    """Validate input, create the account and return its row."""
    username = validate_username(username)
    password = validate_password(password)
    password_hash, salt = hash_password(password)
    try:
        bookmark_db.create_account(username, password_hash, salt)
    except sqlite3.IntegrityError as exc:
        raise AuthError("this username is already taken") from exc
    account = bookmark_db.get_account(username)
    assert account is not None
    return account


def authenticate(bookmark_db, username: str, password: str) -> dict[str, t.Any]:
    """Verify credentials and return the account row.

    Raises :py:class:`AuthError` when the account does not exist or the
    password does not match.
    """
    username = validate_username(username)
    account = bookmark_db.get_account(username)
    if account is None or not verify_password(password, account["password_hash"], account["salt"]):
        # same message in both cases so the endpoint cannot be used to probe
        # which usernames exist
        raise AuthError("invalid username or password")
    return account
