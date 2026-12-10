.. _admin analytics:

Administrator analytics
======================

SearXNG includes an administrator dashboard at ``/admin/analytics`` for daily
query volume, engine call counts, average and maximum engine latency, engine
failures, anonymized frequent query groups and time-ranged query logs.  The
data is stored in a local SQLite database and can be exported as CSV.

The dashboard is intended for instance administrators.  It does not store the
raw query text, IP addresses, cookies or user identifiers.  Query terms are
masked before they enter the queue; the database stores a display mask, query
length/token count and a keyed HMAC grouping value used to count identical
normalized queries.

Configuration
-------------

Add an ``analytics`` section to ``settings.yml``::

    analytics:
      enabled: true
      # Empty selects /var/cache/searxng/searxng_analytics.db when that directory
      # is writable, otherwise /tmp/searxng_analytics.db.
      db_path: ""
      retention_days: 30
      queue_size: 10000
      batch_size: 100
      flush_interval_seconds: 0.25
      # If empty, server.secret_key is used as the administrator password.
      admin_token: "change-me-to-a-long-random-token"
      # HMAC key for query grouping. Empty uses server.secret_key.
      digest_key: ""

``db_path`` can also be set with ``SEARXNG_ANALYTICS_DB``.  In container
deployments, place the database on the mounted data volume so the analytics
history survives container recreation.

Authentication
--------------

All ``/admin/analytics*`` routes require the configured token.  The token can
be supplied as an HTTP Basic password (the username is ignored), as a Bearer
token, in the ``X-Admin-Token`` header, or as ``?admin_token=...`` for direct
CSV download links.  Use HTTPS or restrict the route at the reverse proxy
when the instance is publicly reachable.

Pages and exports
-----------------

The HTML page supports ``start`` and ``end`` dates in ``YYYY-MM-DD`` format
(UTC, inclusive), an engine filter and a request-status filter.

The machine-readable endpoints are:

- ``/admin/analytics/api/summary?start=...&end=...``
- ``/admin/analytics/api/logs?start=...&end=...&page=1&page_size=50``
- ``/admin/analytics/daily.csv``
- ``/admin/analytics/engines.csv``
- ``/admin/analytics/top-queries.csv``
- ``/admin/analytics/logs.csv``

The CSV files include a UTF-8 BOM so spreadsheet applications recognize the
encoding.  The log export streams rows from SQLite and respects the same date,
engine and status filters as the page.

Retention and performance
-------------------------

Raw search events, engine events and daily rollups older than
``retention_days`` (default 30) are deleted by the writer maintenance loop.
Daily and daily-engine tables are updated in the same batch transaction as the
raw events.

Search worker threads only construct a small in-memory record and call
``Queue.put_nowait``.  A dedicated daemon thread batches records and performs
all SQLite writes and retention maintenance.  If the bounded queue is full,
new records are dropped and counted in the dashboard status instead of blocking
a search.  The analytics failure path is caught and logged and never changes
the search response.

With multiple Granian workers, each worker runs its own writer thread and uses
the same SQLite database in WAL mode.  For high-traffic installations, place
the SQLite file on a local fast disk, keep the default batch settings, and
export CSV files from a read-only administrative workflow.
