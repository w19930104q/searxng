.. _settings bookmarks:

==============
``bookmarks:``
==============

The bookmark feature lets signed in users save individual search results.  A
bookmark stores a **snapshot** of the result link, title and summary at the
time it is saved, together with a free text note; later changes on the source
site never modify an already saved summary.  Accounts and bookmarks are stored
in a local SQLite database.

The feature is disabled by default.  To enable it, add a ``bookmarks`` section
to your ``settings.yml`` (or use the environment variables below) and restart
the instance.

``enabled`` : ``$SEARXNG_BOOKMARKS_ENABLED``
  ``true`` switches the feature on: it registers the ``/bookmarks`` pages, the
  JSON API and the save button on each search result.  The default is
  ``false``.

``db_url`` : ``$SEARXNG_BOOKMARKS_DB``
  Path of the SQLite database file.  When empty, a database named
  ``sxng_bookmarks.db`` is created in the operating system's temporary
  directory.  For persistent bookmarks point this at a permanent location, for
  example ``/var/lib/searxng/bookmarks.db``.

``max_per_user``
  Maximum number of bookmarks a single account can save.  When the limit is
  reached, the API answers with HTTP ``409``.  The default is ``10000``.

``page_size``
  Number of bookmarks returned per page of the bookmark list.  The default is
  ``50``.

Example
=======

.. code:: yaml

   bookmarks:
     enabled: true
     db_url: /var/lib/searxng/bookmarks.db
     max_per_user: 10000
     page_size: 50

Data model and performance
==========================

The database uses WAL journal mode.  The bookmark list is read through a
covering index on ``(user_id, created_at)`` and the "browse by site" view
through an index on ``(user_id, site, created_at)``, so paging through 10.000
bookmarks stays in the low millisecond range.  Every insert, note update and
delete runs in its own short transaction; SQLite serializes the concurrent
writes, which means parallel bookmark and unbookmark requests cannot silently
overwrite each other.

Security
========

Passwords are never stored in clear text: each account keeps a random per-user
salt and a PBKDF2-HMAC-SHA256 hash (200.000 iterations).  After signing in,
the browser receives an opaque, HMAC-signed session cookie (HTTP only,
``SameSite=Lax``) that only carries the account id and an expiry; no password
material is ever sent back to the browser.
