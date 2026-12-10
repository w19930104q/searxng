.. _settings accounts:

=============
``accounts:``
=============

.. code:: yaml

   accounts:
     enable: false
     db_url: ""

User accounts are **disabled by default**.  When enabled, visitors can
register and sign in.  The search preferences of signed in users (enabled
engines, language, theme, safe search, ...) are stored server-side and
restored on any device the user signs in from.  Anonymous visitors are not
affected and keep using cookie based preferences.

``enable`` : ``$SEARXNG_ACCOUNTS_ENABLE``
  Enable user accounts (registration, sign in, server-side preferences).

``db_url`` : ``$SEARXNG_ACCOUNTS_DB_URL``
  Path of the SQLite database in which accounts, sessions and the server-side
  preferences are stored.  Defaults to ``sxng_accounts.db`` in the system's
  temporary directory -- set an explicit path (e.g.
  ``/etc/searxng/accounts.db``) to keep accounts persistent.

Security notes:

- Passwords are hashed with scrypt, session tokens are stored as SHA-256
  hashes only.
- Failed sign-in attempts are rate limited per account and per client IP
  (5 attempts within 10 minutes).
- Changing the password invalidates all existing sessions of the account.
- When two sessions save preferences concurrently, the last save wins.
