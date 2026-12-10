# SPDX-License-Identifier: AGPL-3.0-or-later
"""HTTP endpoints of the bookmark feature.

HTML pages
----------

- ``/bookmarks``            : login / register form and the bookmark list
- ``/bookmarks/login``      : create a session
- ``/bookmarks/logout``     : drop the session
- ``/bookmarks/register``   : create an account

JSON API (used by the JavaScript on the result page)
----------------------------------------------------

- ``GET    /bookmarks/api/list``            : one page of the user's bookmarks
- ``GET    /bookmarks/api/sites``           : sites and bookmark counts
- ``GET    /bookmarks/api/state?urls=...``  : which of the given URLs are saved
- ``POST   /bookmarks/api/add``             : save a result snapshot
- ``POST   /bookmarks/api/<id>/note``       : replace the note
- ``DELETE /bookmarks/api/<id>``            : remove a bookmark
"""

from __future__ import annotations

import urllib.parse

import typing as t

import werkzeug
import flask
from flask import Blueprint
from flask_babel import gettext

from searx import get_setting
from searx.extended_types import sxng_request

from . import get_db
from . import auth
from .storage import MAX_PAGE_SIZE, BookmarkError, BookmarkLimitReached, format_timestamp


def get_enabled() -> bool:
    """Local wrapper so the guard reads the (possibly patched) setting."""
    return bool(get_setting("bookmarks.enabled", False))


bp = Blueprint("bookmarks", __name__, url_prefix="/bookmarks")


@bp.before_app_request
def _guard_disabled():
    """Return 404 for every bookmark route while the feature is switched off.

    The blueprint may already be registered (for example in tests that toggle
    the setting at run time), so the switch has to be checked per request.
    """
    if sxng_request.blueprint == bp.name and not get_enabled():
        flask.abort(404)


def _render(template_name: str, **kwargs):
    # deferred import: searx.webapp imports this module when registering the
    # blueprint, so importing it at module load time would be circular
    # pylint: disable=import-outside-toplevel
    from searx.webapp import render as sxng_render

    return sxng_render(template_name, **kwargs)


def _json_error(message: str, status: int):
    return flask.jsonify({"error": message}), status


def current_user() -> dict[str, t.Any] | None:
    """Resolve the logged in account from the session cookie."""
    token = sxng_request.cookies.get(auth.SESSION_COOKIE_NAME)
    user_id = auth.parse_session(token)
    if user_id is None:
        return None
    return get_db().get_account_by_id(user_id)


def require_user() -> dict[str, t.Any] | tuple[flask.Response, int]:
    """User for an API call, or a 401 response the caller can return."""
    user = current_user()
    if user is None:
        return _json_error(gettext("Please sign in to use bookmarks."), 401)
    return user


def _bookmark_json(row: dict[str, t.Any]) -> dict[str, t.Any]:
    return {
        "id": row["id"],
        "url": row["url"],
        "title": row["title"],
        "content": row["content"],
        "site": row["site"],
        "note": row["note"],
        "created_at": format_timestamp(row["created_at"]),
        "updated_at": format_timestamp(row["updated_at"]),
    }


def _set_session_cookie(response: werkzeug.Response, user_id: int) -> None:
    response.set_cookie(
        auth.SESSION_COOKIE_NAME,
        auth.issue_session(user_id),
        max_age=auth.SESSION_TTL_SECONDS,
        httponly=True,
        samesite="Lax",
        secure=bool(sxng_request.is_secure),
    )


# ----------------------------------------------------------------------- pages


@bp.route("/", methods=["GET"])
@bp.route("", methods=["GET"])
def page():
    """Render the login/register page or the bookmark list."""
    user = current_user()
    if user is None:
        return _render(
            "bookmarks/login.html",
            bookmarks_enabled=True,
            login_error=sxng_request.args.get("login_error"),
        )

    sort = sxng_request.args.get("sort", "time")
    if sort not in ("time", "site"):
        sort = "time"
    site = sxng_request.args.get("site") or None
    try:
        page_no = max(1, int(sxng_request.args.get("page", 1)))
    except (TypeError, ValueError):
        page_no = 1
    page_size = int(get_setting("bookmarks.page_size"))

    db = get_db()
    bookmarks, total = db.list_bookmarks(user["id"], sort=sort, site=site, page=page_no, page_size=page_size)
    sites = db.list_sites(user["id"])

    return _render(
        "bookmarks/list.html",
        bookmarks_enabled=True,
        username=user["username"],
        bookmarks=[_bookmark_json(row) for row in bookmarks],
        sites=sites,
        sort=sort,
        active_site=site or "",
        page=page_no,
        page_size=page_size,
        total=total,
        total_pages=max(1, (total + page_size - 1) // page_size),
    )


@bp.route("/register", methods=["POST"])
def register():
    try:
        account = auth.register(
            get_db(),
            sxng_request.form.get("username", ""),
            sxng_request.form.get("password", ""),
        )
    except auth.AuthError as exc:
        return (
            _render(
                "bookmarks/login.html",
                bookmarks_enabled=True,
                login_error=str(exc),
            ),
            400,
        )

    response = flask.redirect(flask.url_for("bookmarks.page"), 303)
    _set_session_cookie(response, account["id"])
    return response


@bp.route("/login", methods=["POST"])
def login():
    try:
        account = auth.authenticate(
            get_db(),
            sxng_request.form.get("username", ""),
            sxng_request.form.get("password", ""),
        )
    except auth.AuthError as exc:
        return (
            _render(
                "bookmarks/login.html",
                bookmarks_enabled=True,
                login_error=str(exc),
            ),
            401,
        )

    response = flask.redirect(flask.url_for("bookmarks.page"), 303)
    _set_session_cookie(response, account["id"])
    return response


@bp.route("/logout", methods=["POST"])
def logout():
    response = flask.redirect(flask.url_for("bookmarks.page"), 303)
    response.delete_cookie(auth.SESSION_COOKIE_NAME)
    return response


# --------------------------------------------------------------------- JSON API


@bp.route("/api/state", methods=["GET"])
def api_state():
    user = require_user()
    if not isinstance(user, dict):
        return user
    raw_urls = sxng_request.args.getlist("urls")
    # a single ?urls=a&urls=b or one comma separated value are both supported
    if len(raw_urls) == 1 and "," in raw_urls[0]:
        raw_urls = raw_urls[0].split(",")
    urls = [u.strip() for u in raw_urls if u.strip()][:MAX_PAGE_SIZE]
    saved = get_db().bookmarks_for_urls(user["id"], urls)
    return flask.jsonify({"bookmarked": saved})


@bp.route("/api/list", methods=["GET"])
def api_list():
    user = require_user()
    if not isinstance(user, dict):
        return user

    sort = sxng_request.args.get("sort", "time")
    if sort not in ("time", "site"):
        sort = "time"
    site = sxng_request.args.get("site") or None
    try:
        page_no = max(1, int(sxng_request.args.get("page", 1)))
    except (TypeError, ValueError):
        page_no = 1
    try:
        page_size = int(sxng_request.args.get("page_size") or get_setting("bookmarks.page_size"))
    except (TypeError, ValueError):
        page_size = int(get_setting("bookmarks.page_size"))

    rows, total = get_db().list_bookmarks(user["id"], sort=sort, site=site, page=page_no, page_size=page_size)
    return flask.jsonify(
        {
            "bookmarks": [_bookmark_json(row) for row in rows],
            "total": total,
            "page": page_no,
            "sort": sort,
            "site": site or "",
        }
    )


@bp.route("/api/sites", methods=["GET"])
def api_sites():
    user = require_user()
    if not isinstance(user, dict):
        return user
    return flask.jsonify({"sites": get_db().list_sites(user["id"])})


@bp.route("/api/add", methods=["POST"])
def api_add():
    user = require_user()
    if not isinstance(user, dict):
        return user

    data = sxng_request.get_json(silent=True) or sxng_request.form
    url = (data.get("url") or "").strip()
    if not url:
        return _json_error(gettext("A result URL is required."), 400)
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return _json_error(gettext("Only http(s) result links can be bookmarked."), 400)

    try:
        created = get_db().add_bookmark(
            user["id"],
            url=url,
            title=data.get("title", ""),
            content=data.get("content", ""),
            site=parsed.netloc,
            note=data.get("note", ""),
            max_per_user=int(get_setting("bookmarks.max_per_user")),
        )
    except BookmarkLimitReached as exc:
        return _json_error(str(exc), 409)
    except BookmarkError as exc:
        return _json_error(str(exc), 400)

    status = 201 if created else 200
    return flask.jsonify({"saved": True, "created": created}), status


@bp.route("/api/<int:bookmark_id>/note", methods=["POST"])
def api_note(bookmark_id: int):
    user = require_user()
    if not isinstance(user, dict):
        return user

    data = sxng_request.get_json(silent=True) or sxng_request.form
    updated = get_db().update_note(user["id"], bookmark_id, data.get("note", ""))
    if not updated:
        return _json_error(gettext("Bookmark not found."), 404)
    row = get_db().get_bookmark(user["id"], bookmark_id)
    assert row is not None
    return flask.jsonify(_bookmark_json(row))


@bp.route("/api/<int:bookmark_id>", methods=["DELETE"])
def api_delete(bookmark_id: int):
    user = require_user()
    if not isinstance(user, dict):
        return user
    removed = get_db().delete_bookmark(user["id"], bookmark_id)
    if not removed:
        return _json_error(gettext("Bookmark not found."), 404)
    return flask.jsonify({"saved": False, "id": bookmark_id})


@bp.route("/api/remove", methods=["POST"])
def api_remove_by_url():
    """Remove a bookmark identified by its result URL (used on the result
    page, where only the URL is known)."""
    user = require_user()
    if not isinstance(user, dict):
        return user
    data = sxng_request.get_json(silent=True) or sxng_request.form
    url = (data.get("url") or "").strip()
    if not url:
        return _json_error(gettext("A result URL is required."), 400)
    removed = get_db().delete_by_url(user["id"], url)
    if not removed:
        return _json_error(gettext("Bookmark not found."), 404)
    return flask.jsonify({"saved": False, "url": url})
