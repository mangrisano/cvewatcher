# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [3.8.0] - 2026-12-29

An inventory by project: import each product's SBOM into its own project, and see which
products a vulnerability affects.

### Upgrading

1. Back up the database.
2. Run `python -m cvewatcher.migrate`. It applies `inventory 0009` and
   `0010`.
3. To use projects, import the current SBOM of every product into its own project.
   Do it for all of them: until then, a package imported earlier that two products
   share is known to be used only by the one already imported, and is archived if
   that one drops it.

### Added

- **Projects**: import a product's SBOM into a project, from the dashboard or with
  `POST /assets/import-sbom?project=NAME`, and the next import updates it. Packages
  no project uses any more are archived: no longer scanned, their vulnerabilities
  resolved, their history kept. Assets added by hand are never archived. An import
  without a project works as before.
- **Projects page**: the vulnerabilities of each product, its assets and which other
  projects share them, and the median time its vulnerabilities took to be resolved.
- Vulnerabilities can be filtered by project, in the dashboard, in `GET /findings` and
  in its export (`project_id`). Each one says which projects it affects.
- **Archived assets** can be listed and restored (`POST /assets/{id}/restore`).
- **Alerts and digests name the projects** that use the vulnerable asset.
- **`check.py --project NAME --update`** updates the project after the check, for the
  pipeline of a release. Its token also needs `assets:write`; without the options the
  command stores nothing, as before.
- `GET`, `POST /projects` and `GET`, `PATCH`, `DELETE /projects/{id}`.
- `GET /assets/` says which projects use each asset; `?archived=true` lists the
  archived ones.

### Changed

- The answer of `POST /assets/import-sbom` also has `imported_into`, `restored`,
  `removed` and `archived`.
- The CSV export of vulnerabilities has a last column, `projects`.

## [3.7.0] - 2026-12-23

Instance admins are told when a service stops, and chat alerts survive a service that
does not answer.

### Upgrading

1. Back up the database.
2. Run `python -m cvewatcher.migrate`. It applies `inventory 0008`.

### Added

- **Instance admins get an email when a service stops** (the background worker, the
  periodic scan, NVD, OSV.dev or CISA KEV), and one when it works again. It needs SMTP.

### Fixed

- **An alert on Slack, Teams, Discord or Telegram was lost if the service did not
  answer at that moment.** It is now queued and retried for about a day, as emails
  are. A channel removed meanwhile gets nothing; a webhook that no longer exists is
  not retried.

## [3.6.0] - 2026-12-22

Two-step sign-in can be required for everyone. There is no migration: replace the
image of every service.

### Added

- **`REQUIRE_TWO_FACTOR`** (off by default): nobody uses the dashboard before turning
  on two-step sign-in, accounts that already exist included. API tokens keep working.
- Instance admins can reset the two-step sign-in of who lost the phone and the
  recovery codes. The user is signed out everywhere and told by email.

### Changed

- Accounts that only use Google or another provider set up two-step sign-in right
  after signing in; they no longer need a password first.

## [3.5.0] - 2026-12-22

Service status for instance admins, and alerts that survive a mail server down.

### Upgrading

1. Back up the database.
2. Run `python -m cvewatcher.migrate`. It applies `inventory 0007`.

### Added

- **Service status** in _Administration_, and `GET /admin/status`: the background
  worker, the periodic scan, NVD, OSV.dev, CISA KEV and email. No users' data.

### Fixed

- **An alert or digest by email was lost if the mail server did not answer at that
  moment.** It is now queued, as account emails are, and retried for about a day.

## [3.4.0] - 2026-12-22

Two-step sign-in with an authenticator app, required for instance admins.

### Upgrading

1. Back up the database.
2. Run `python -m cvewatcher.migrate`. It applies `accounts 0010`.
3. **Instance admins have no admin rights until they turn on two-step sign-in**, in
   the user menu. They stay admins meanwhile.

### Added

- **Two-step sign-in** for every account: a code from an authenticator app after
  the password or single sign-on, with 10 recovery codes. Resetting the password by
  email does not turn it off.
- `/user/two-factor` and `second_factor` in `POST /auth/login`, which answers `428`
  when a code is needed. Accounts without two-step sign-in sign in as before.

### Changed

- Adding or removing an instance admin takes the password and a code from the
  authenticator app, no longer one sent by email. The emailed code is only for who
  becomes an admin through `ADMIN_EMAILS`.

## [3.3.1] - 2026-12-22

Alerts and digests by email are sent again. There is no migration: replace the
image of every service, the worker included. With email set up, the alerts of the
next scans and the digest, if enabled, will start to arrive.

### Changed

- The email about a change of instance admins says _You are now an instance admin_
  to whom it is about, and tells who made the change.

### Fixed

- **Vulnerability alerts and digests by email were never sent** by the background
  worker since 3.0: its jobs did not have the mailer. Chat channels worked.

### Security

- Delivered emails are deleted from the database within about an hour, and those
  that could not be delivered after a week: their text has codes and links.

## [3.3.0] - 2026-12-22

Safer instance admins, who see nothing of who uses the service, and logs without
users' data.

### Upgrading

1. Back up the database.
2. Run `python -m cvewatcher.migrate`. It applies `accounts 0009`.
3. If you relied on the alerts of every team in the log, or on `NOTIFY_EMAIL_TO`,
   set the channels of each team instead: see _Removed_.
4. Old logs may still have users' addresses and software: delete them.

### Security

- **Nobody becomes an instance admin by signing up.** The first account, and
  whoever signed up with an address in `ADMIN_EMAILS`, became one without proving
  anything. Now the account named there confirms with its password and a one-time
  code emailed to it; so does an admin who adds or removes another. Every change is
  emailed to every admin.
  **Upgrading**: admins chosen in the dashboard stay. Those only in `ADMIN_EMAILS`
  choose _Become instance admin_ in the user menu.
- **The log no longer has users' data.** By default every alert was written there
  with the address, software and vulnerabilities of its owner. Log lines now have
  internal ids only, and the Compose file limits their size.
- **Instance admins no longer see who uses CVE Watcher**: neither the accounts, nor
  others' events in `GET /audit`.
- **Single sign-on could open an account to who had signed up with someone else's
  address.** With registration open, email and single sign-on set up, a sign-up
  never confirmed kept its password once the real owner signed in through the
  provider, and that password then worked. It is now removed, as are the
  account's sessions and API tokens; the owner sets a new one with _Forgot
  password?_.
- Tests now ask for another team's data by its id on every route, new ones
  included, as another team, an API token and an instance admin.

### Changed

- A closed instance no longer lets the first account sign up: set
  `REGISTRATION_ENABLED=true`, or `ADMIN_EMAILS` with SMTP.
- `/admin/users` is replaced by `GET` and `POST /admin/admins` and
  `POST /admin/admins/{user_id}/remove`.

### Removed

- The channels that received every team's alerts: `NOTIFY_CONSOLE`,
  `NOTIFY_WEBHOOK_URL`, `NOTIFY_SLACK_WEBHOOK_URL`, `NOTIFY_EMAIL_TO`, and the
  addresses in `ADMIN_EMAILS`. Each team has its own.

### Fixed

- **The dashboard updates by itself when a new asset's scan ends.** The overview,
  opened in the seconds before, kept the old numbers until the next visit. It now
  says that a scan is under way, as the assets page does instead of _None_.
  `GET /assets` has `last_scanned_at`, empty again after an asset is re-identified.

## [3.2.0] - 2026-12-22

Instance admins managed in the dashboard, and an easier choice of team.

### Upgrading

1. Back up the database.
2. Run `python -m cvewatcher.migrate`. It applies `accounts 0008`, which makes
   the oldest account an instance admin: check who that is in _Administration_.

### Added

- **Administration page.** Instance admins see the accounts and choose who else
  is an admin; the user menu says _Instance admin_. The first account created
  is one, on an existing install the oldest. One is always left, and changes
  are in the audit log. `ADMIN_EMAILS` still works, and the dashboard cannot
  remove those admins; only they receive every team's alerts by email. Also
  `GET /admin/users` and `PATCH /admin/users/{id}`; `GET /user` has `admin`.
  Migration `accounts 0008`.
- **Choose a team after signing in**, the first time you have more than one.
  Then you start from the last one used, on any device and after signing out.
  Also `PUT /user/last-team`; `GET /teams` has `last_team_id`.

### Changed

- The team menu is always in the sidebar, with your role in each team and _New
  team_, which was in the user menu.
- Switching team no longer reloads the dashboard: you stay on the same page, which
  changes in one step.
- Deleting an account is refused while it is the only instance admin and others
  have an account.

## [3.1.0] - 2026-12-22

Shared teams, with roles, and API tokens with fine permissions.

### Upgrading

1. Back up the database: assets, findings and history move to teams.
2. Run `python -m cvewatcher.migrate`. It applies `accounts 0004` to `0007`,
   `inventory 0006` and `audit 0002`.
3. Scripts that create tokens must change: `POST /user/tokens` takes
   `permissions` instead of `scope`. Existing tokens keep working.

### Added

- **Shared teams.** Create a team and invite people by email, with a link that
  lasts 7 days and works once, for that address only. Owners do everything,
  admins manage members and invitations, editors change assets, scan and
  triage, viewers only read. A team always has an owner. An emailed invitation
  also lets a new person sign up when registration is closed; without SMTP the
  link is given to who invites, and then it does not. Requests name their team
  with the `X-Team` header; without it they are about the personal team. New
  routes under `/teams`, and `POST /invitations/accept`. Migration
  `accounts 0005`.
- **Teams in the dashboard.** _New team_ in the user menu; a team selector and a
  _Team_ page with members, roles, invitations and every API token of the team,
  which owners and admins can revoke. Who may only read is not offered what
  they cannot do.
- **Chat channels of a team**, set by its owners and admins, besides what each
  member chose. Migration `accounts 0007`.
- **API tokens with fine permissions.** A token works in one team and does only
  what you tick: check an SBOM, read, triage, change assets, start scans. It
  never does more than its creator's role allows now, and leaving the team
  revokes it. `POST /user/tokens` takes `permissions` and `team_id` instead of
  `scope`. Migration `accounts 0006` keeps the existing tokens, in the personal
  team, with what their scope allowed.
- **Who did it.** In a shared team the history names who changed an asset or
  triaged a finding; `GET /changes` has it as `by`. Alerts and the digest go to
  every member, each with their own preferences.

### Changed

- `GET /audit` shows the events of the team, whoever did them, and those of
  your own account.
- Deleting an account is refused while it is the only owner of a team that has
  other members. What it did in shared teams stays, without its email.
- **Assets belong to a team.** Every account has a personal team, and its
  assets, findings and history move there: nothing looks different to who works
  alone. Migrations `accounts 0004`, `inventory 0006` and `audit 0002`; back up
  the database first. Assets left by accounts that no longer exist are deleted.

## [3.0.0] - 2026-12-22

Rebuilt on Hinoki. Upgrading from 2.x needs a migration: see _Upgrading_.

### Upgrading

1. Upgrade to 2.14.x and start it once (Alembic head `b4c5d6e7f8a9`).
2. Back up the database.
3. Run `python -m cvewatcher.migrate` with 3.0. It converts the 2.14 schema
   in place, and refuses any other 2.x revision without changing anything.

### Added

- **CI check.** `check.py`, served at `/static/ci/check.py`, sends a project's
  SBOM and fails the build if a package has a known vulnerability of the chosen
  severity or above, naming the version that fixes it. A read-only API token is
  enough, nothing is stored, and what you marked as accepted risk or false
  positive is left out. If OSV.dev or the server does not answer the result is
  an error, never a pass. Also `POST /check/sbom`.
- **API tokens** for scripts and CI, in the user menu: read-only or read and
  write, valid for up to a year, revoked at any time. They work on assets and
  vulnerabilities only, not on the account, and never have admin rights. A
  password reset revokes them. Migration `accounts 0003` adds the table; also
  `GET`, `POST` and `DELETE /user/tokens`.
- **What changed** in the overview: the last 7 days in a few lines per day. A
  scan's new vulnerabilities are one line per asset, with how many are
  critical; triage decisions show their note. Also `GET /changes`.
- **History**, opened from _What changed_: every change by day, filtered by
  vulnerabilities, triage or assets. A line that sums up several events opens
  to list them.
- **Recent sign-ins** in the user menu: sign-ins, failed attempts and password
  changes of your account, with the IP address. `GET /audit` takes a
  `category` (`account`, `settings`, `asset`, `finding`).
- **Show password.** Every password field has a button that shows what you
  typed; it is hidden again when the form is sent or closed.
- **The version that fixes a vulnerability.** Each finding lists the versions
  that fix it, nearest upgrade first, in the finding panel ("Fixed in"), the
  API and the exports (`fixed_versions`). They come from OSV.dev for assets
  with an ecosystem, matched to the exact package and distribution release,
  and from NVD's version ranges for the others; fixes of branches older than
  the asset's version are left out. Migration `inventory 0005` adds the
  column; the next scan fills it. The CSV export has a new column before
  `publish_date`.
- **Audit log.** Who did what, and when: sign-ins (failed ones too), password
  changes, alert settings, assets, and every finding detected, escalated,
  resolved, found again or triaged. Each event is stored in the same
  transaction as the change. `GET /audit` lists your account's events, and
  every account's for admins (`ADMIN_EMAILS`), with filters and pages. Events
  are deleted after `AUDIT_RETENTION_DAYS` (default 365, `0` keeps them) and
  with their account. Migration `audit 0001` adds the table; the log starts
  empty.
- **History in the finding panel**: what scans and people did to the finding,
  with the notes written at each step. Also `GET
  /findings/{asset_id}/{cve_id}/history`.
- **The running version is shown** at the foot of the dashboard's sidebar,
  and `GET /health` returns it as `version` beside `status`.
- **Finding detail panel** in the dashboard. A click on a vulnerability row
  opens a side panel showing the severity, CVSS, EPSS, KEV, the asset, the
  dates, why the finding matched, the full summary, and links to the CVE
  record, NVD, OSV and the CISA KEV catalog. The panel changes the status
  and edits the triage notes, with Undo. Previous and next move through the
  current page. Rows that have notes show an icon.
- **Status change on several vulnerabilities.** The vulnerability list has a
  checkbox per row, plus one that selects the whole page; Shift+click selects
  a range. A bar then sets one status on every row selected, with Undo.
- **Export with the list's filters.** CSV and JSON contain every
  vulnerability the current search, severity, status, suppressed toggle and
  asset match, all pages, in the list's order. `GET /findings/export` takes
  the same filter and order parameters as `GET /findings` (`q`, `severity`,
  `status`, `asset_id`, `sort`, `order`); without them it exports as before.
- **The dashboard's URL follows the view**: `#/overview`, `#/assets` or
  `#/findings?…` with the vulnerability list's search, severity, status,
  suppressed toggle, asset, sort and page. Back and forward move between
  views and filters, a reload keeps them, and a copied link opens the same
  list. Typing a search replaces the entry rather than adding one per pause;
  invalid values in a hand-edited URL are dropped.
- **From an asset to its vulnerabilities.** The asset list shows each
  asset's active vulnerabilities (worst severity, count, KEV); a click opens
  the vulnerability list filtered on that asset, shown as a chip that clears
  it. The detail panel links to the other vulnerabilities of the same asset.
- `GET /findings?asset_id=` limits the findings, and their counts, to one
  asset. `GET /assets/exposure` returns, per asset with active findings,
  their count, how many are in KEV and the worst severity.
- `POST /findings/status` sets one triage status on up to 500 findings
  (`{"status": ..., "findings": [{"asset_id": ..., "cve_id": ...}]}`) in one
  transaction, keeping their notes. If any asset is missing or belongs to
  someone else, the answer is 404 and nothing changes.
- `/findings`, `/assets/{id}/vulnerabilities` and `/cves/{id}/vulnerabilities`
  return each finding's triage `notes`. 2.x stored them but did not return
  them.

### Changed

- **Framework.** FastAPI, SQLAlchemy, Alembic, APScheduler, uvicorn, httpx,
  joserfc and pydantic-settings are replaced by Hinoki (`hinoki-api`), with
  its Rust server, ORM, SQL migrations, jobs, email queue, HTTP clients and
  JWT/Argon2 crypto. The package is `cvewatcher` (was `app`).
- **Processes.** The web server (`hinoki serve`) no longer migrates the
  database or runs the scheduler. Migrations run once per deployment
  (`python -m cvewatcher.migrate`: `hinoki migrations apply`, plus the reason
  when a migration fails). Scans of new assets and the monitoring and
  digest cycles run in the job worker (`python -m cvewatcher.worker`). Account
  emails are queued in the database and sent by the mail worker
  (`python -m cvewatcher.mailworker`: `hinoki mail worker`, exiting cleanly
  without SMTP), so a slow SMTP relay no longer delays the answer. Compose
  always starts the mail worker. Both workers poll their queue every 2 seconds
  when idle, not Hinoki's 0.25.
- **Settings** are `CVEWATCHER_<NAME>` (`CVEWATCHER_DATABASE__URL`,
  `CVEWATCHER_LOGGING__LEVEL`, `CVEWATCHER_SERVER__TRUSTED_PROXIES`, ...).
  The 2.x names are still read, with a warning that lists them.
  `OIDC_PROVIDERS__*` keep their names.
- **Passwords** are hashed with Argon2id; 2.x PBKDF2 hashes still sign in and
  are upgraded at the next sign-in. 2.x tokens stay valid.
- **API.**
  - `DELETE /user` is now `POST /user/delete`, with the same body. Hinoki
    reads no request body on `DELETE`, so the confirmation could not arrive.
  - Every date carries a UTC offset (`...+00:00`). 2.x used the database
    session's offset, or none for CVE publish/modify dates.
  - 422 answers list every problem, without `input`/`ctx`, and their `msg`
    has no `Value error, ` prefix. A `loc` for a query parameter reads
    `["query", "query", "<name>"]`.
  - A rejected token answers `Invalid credentials.` with
    `WWW-Authenticate: Bearer`.
  - Static files are sent with an ETag (a reload answers `304`); HTML pages
    keep `Cache-Control: no-cache`.
  - `/x` and `/x/` still redirect to the declared spelling with `307`, as
    FastAPI did.
- **`GET /health` checks the database too.** It answers 503 (`Database
  unavailable`) when the database fails or does not answer within 3 seconds;
  it used to answer 200 as long as the web server ran. A probe that restarts
  the container on a failed `/health` now also does so when only the database
  is down.
- **Emails are stored lowercased.** Accounts are still found whatever the
  case typed, now with a plain lookup instead of `LOWER(email)` in SQL; the
  models refuse an email with capitals. Migrations `accounts 0002` and
  `inventory 0003` lowercase the emails, and the asset owners, a 2.x database
  may hold with capitals. Those users' open sessions end: they sign in again.
- **The vulnerability list sorts on stored keys.** CVEs keep a severity rank,
  a KEV flag, score and EPSS ranks and a "has publish date" flag, and assets
  a lowercased name, all set on every save; the list, its counts and the
  exposure by asset now come from the ORM instead of hand-written SQL. The
  order and the results are unchanged on SQLite and PostgreSQL. Migration
  `inventory 0004` adds the columns and fills them for existing rows.
- **Findings are resolved, not deleted.** A finding that a complete scan no
  longer sees, or an untriaged one when the asset's name or version changes,
  gets a `resolved_at` time instead of being deleted, whatever its status. If
  it comes back it is reopened with its first `first_seen`; an untriaged one
  is alerted again as new, as before. Lists, counts, digests and metrics are
  unchanged; `GET /cves/recent` leaves out CVEs whose findings are all
  resolved. Migration `inventory 0002` adds the column and marks as resolved
  the findings that were already hidden, at the asset's last complete scan.
- **The dashboard's sidebar follows the theme.** It was dark in both; in the
  light theme it is now white, with darker cyans for the logo and the active
  item so that they keep 4.5:1. The active item also has a bar on its left
  edge. The dark theme looks as before, apart from that bar.
- **`make dev` also starts the mail worker**, so the sign-up confirmation and
  password-reset emails are sent during development instead of waiting in the
  outbox. Stopping the server (Ctrl-C) stops the worker too. `make
  mail-worker` still runs it on its own.

### Security

- **HSTS.** With an `https://` `PUBLIC_URL`, answers sent over HTTPS tell
  browsers to use only HTTPS for that host for a year.
  `CVEWATCHER_SECURITY__HSTS_SECONDS` changes the duration, `0` turns it off.
  Behind a proxy it needs `CVEWATCHER_SERVER__TRUSTED_PROXIES`.
- **Signed images.** The release workflow signs the published images with
  cosign and attaches their SBOM and build provenance; the README says how to
  check them.
- **`SECURITY.md`** says how to report a vulnerability privately, and
  Dependabot proposes updates of the Python packages, the GitHub Actions and
  the base images every week.
- **The landing page has the dashboard's Content-Security-Policy.** It no
  longer loads Tailwind from cdn.tailwindcss.com or Font Awesome from
  cdnjs: its CSS is built once (`make landing-css`, Tailwind 3.4.17, into
  `static/css/landing.css`), its icons are inline SVG (Font Awesome Free 6.0.0,
  CC BY 4.0, credited in the page) and its script is `static/js/landing.js`.
  The "Sign in" and "Try Interactive API Docs" buttons, which navigated from
  inline `onclick` handlers, are links. The page looks the same.

### Fixed

- **A pre-release no longer becomes `latest`.** A tag such as `v3.0.0-rc.1`
  publishes only the image `3.0.0-rc.1` and a GitHub pre-release; a stable one
  also moves `3.0`, `3` (new, already used in the README) and `latest`. A tag
  that is not the application's version is refused before anything is built.
- **Uneven colours when changing theme.** Buttons, menu items and cards faded
  to the new theme's colours after the rest of the page had changed. The whole
  page now changes at once; hover effects keep their transitions.
- **Horizontal scrollbars.** The overview scrolled sideways at every window
  width: a hidden tooltip at the right edge widened the page. Tooltips now
  open away from the window's edge, and nothing hidden widens the page. The
  vulnerability list fits from 1280px up: its summary column takes the room
  left and ends in an ellipsis, and an asset's name no longer breaks at its
  hyphen. Narrower, only the tables scroll. Scrollbars are thin and follow
  the theme.
- **A status change cleared the triage notes.** A `PATCH` without `notes`,
  as sent by the dashboard's status select, saved them as empty. Notes left
  out are now kept, and `"notes": null` clears them.
- **The landing page promised what the app does not do.** "Compliance
  Reports" (audit-ready reports for compliance frameworks) is now "Triage &
  Export"; "Enterprise Security" no longer claims HTTPS enforcement, which is
  left to the reverse proxy, and lists what is built in; "Cloud Ready" no
  longer says it scales "from startup to enterprise".

## [2.14.1] - 2026-10-02

### Fixed

- An OSV.dev advisory that covers several CVEs now gives one finding per CVE
  instead of only the first: a Red Hat advisory (RHSA) often lists many
  (openssl on RHEL 9: 75 CVEs instead of 16). Distro records of any
  distribution (Debian, Ubuntu, Alpine, Red Hat, …) are read from `upstream`.

## [2.14.0] - 2026-10-02

### Added

- The asset **Ecosystem** field is free text with suggestions, so Linux
  distributions work too (`Debian:13`, `Ubuntu:24.04:LTS`, `Alpine:v3.22`).
  `GET /assets/ecosystems` lists the OSV.dev ecosystem names.
- Findings table: numbered pages to jump directly to any page.
- Findings show the asset's ecosystem next to its name (and the API and CSV
  export carry `asset_ecosystem`), so the same package followed in two
  ecosystems can be told apart. The findings search also matches the
  ecosystem (e.g. `debian:13`).

### Changed

- The ecosystem name is validated against OSV.dev's list (case-insensitive,
  stored with OSV's spelling: `debian:13` becomes `Debian:13`); an unknown
  name is rejected with 422. The release after `:` is not checked.
- Malformed asset versions are rejected with 422: repeated or adjacent
  separators (`..`, `.-`, `-.`, `--`), a leading or trailing `.`/`-`, or
  spaces. Debian's rules accept `6.12..110-1` and rank it above every
  `6.12.x`, so such a typo silently hid every fixed CVE.

### Fixed

- Findings table: changing page, filter or search while a Rescan runs no
  longer gets overwritten by the scan's answer for the old page; the table
  is re-read once the scan ends, and the scanning notice stays until then.
  The dashboard's JS/CSS cache-busting versions are bumped so browsers load
  the new code.
- Findings table: when the results shrink below the page being viewed (e.g.
  page 4 of 200, then 60 left after a scan), it moves to the last page that
  exists instead of saying "No vulnerabilities match".
- Deleting an asset while it is being scanned no longer fails the whole scan
  (Rescan answered 500 and the other assets' results were lost): that asset
  is skipped, the others are stored normally.
- The same package can be followed in two ecosystems (e.g. `debug 4.3.4` on
  PyPI and npm): an asset is a duplicate only if name, version **and**
  ecosystem match, on create, edit and SBOM import.
- A failed OSV.dev query (network error, rejected ecosystem) no longer looks
  like "no vulnerabilities": the scan reports an error and keeps the
  findings it already had.
- **Distro packages via OSV** (e.g. ecosystem `Debian:13`, package `linux`):
  OSV results are now read across all pages (up to 10) instead of the first
  one only, so a Debian kernel no longer misses about half of its CVEs.
  Debian advisories (`DEBIAN-CVE-…`) are stored under their CVE id, read
  from OSV's `upstream` field.
- CVE ids up to 64 characters are accepted (were 20): a longer advisory id
  made the whole scan fail to save on PostgreSQL. Migration `b4c5d6e7f8a9`.

## [2.13.0] - 2026-09-30

### Added

- **Several single sign-on providers at once**: each provider is configured
  with `OIDC_PROVIDERS__<ID>__<SETTING>` variables (e.g.
  `OIDC_PROVIDERS__GOOGLE__ISSUER`), gets its own button with an icon on the
  login page, and has its own `ALLOWED_DOMAINS` and `AUTO_CREATE`. Adding a
  provider needs no code change. One account can be linked to several
  providers. Icons ship for Google and Keycloak.

### Changed

- `GET /auth/registration-status` returns `oidc` as a list of
  `{id, name, icon}` (empty when single sign-on is off) instead of one name.
  The single-provider `OIDC_*` variables keep working, as provider `default`.

### Fixed

- **Sign in with Google**: Google's ID tokens may name the issuer as
  `accounts.google.com`, without `https://`; they are no longer refused.

## [2.12.0] - 2026-09-30

### Added

- **Single sign-on through OpenID Connect**: with `OIDC_ISSUER`,
  `OIDC_CLIENT_ID` and `PUBLIC_URL` set, the login page offers _Sign in with …_
  for any standard provider (Keycloak, Entra ID, Google, Okta, …). It uses the
  authorization code flow with PKCE, requires a verified email, links the
  account with the same address or creates one (`OIDC_AUTO_CREATE`,
  `OIDC_ALLOWED_DOMAINS`), and keeps password sign-in working. Accounts
  without a password confirm deletion with their email. A Keycloak for local
  testing starts with `docker compose --profile oidc up -d`.

## [2.11.0] - 2026-09-30

### Added

- **Delete your account**: a _Delete account_ item in the user menu
  (`DELETE /user` with the current password) removes the account with its
  assets, findings, notification settings and pending links, and ends every
  session. The shared CVE catalogue and other users' data are untouched.
- **Email confirmation for new accounts**: with SMTP and `PUBLIC_URL` set, a
  sign-up stays inactive until the emailed link is opened (valid 24 hours);
  the login page explains why and can send a new link
  (`POST /auth/verify-email`, `POST /auth/resend-verification`). Existing
  accounts are unaffected, and so is every account when email is off.

### Changed

- **SQLAlchemy 2.1 and psycopg 3**: the database layer moves to SQLAlchemy
  2.1, and the PostgreSQL driver from `psycopg2` to `psycopg` (version 3),
  which SQLAlchemy 2.1 uses by default. Existing `postgresql://` URLs keep
  working; an explicit `postgresql+psycopg2://` URL is switched to psycopg 3
  automatically.
- Dependency updates: FastAPI 0.142, Uvicorn 0.54, Alembic 1.20,
  pydantic-settings 2.15.

### Fixed

- **Database work no longer holds up other requests**: 17 endpoints (assets,
  findings export, notifications, refresh/logout, metrics, …) ran their
  synchronous database queries on the event loop, so a slow one — like a large
  export — stalled every other request. They now run in worker threads.

## [2.10.1] - 2026-09-30

### Fixed

- **A sign-in froze the whole app for a moment**: hashing the password
  (600,000 PBKDF2 rounds) on login and registration ran on the event loop,
  holding every other request until it finished. It now runs in a worker
  thread.

## [2.10.0] - 2026-09-30

### Added

- **Change your password from the app**: a new _Change password_ item in the
  user menu (`POST /user/password`). It asks for the current password, signs
  out every other session, keeps the current one signed in, and emails the
  owner when SMTP is configured. Wrong current passwords are rate-limited.
- **Forgot password**: with SMTP and the new `PUBLIC_URL` setting, the login
  page offers _Forgot password?_ (`POST /auth/forgot-password`,
  `POST /auth/reset-password`). The emailed link is valid for 30 minutes and
  works once; only its hash is stored, the answer never reveals whether an
  account exists, and a reset signs out every session.

### Security

- **Sessions end when the password changes**: tokens now carry a session
  version, so a password change (or a reset with `utils/reset_password.py`)
  invalidates every token issued before it. Tokens of a deleted account are
  rejected at once instead of working until they expire.

## [2.9.1] - 2026-09-30

### Fixed

- **A finding could be announced twice**: a manual scan started while another
  scan of the same asset was running (for example right after an SBOM import)
  could report the same finding as new again. Scans of one asset now run one
  at a time, and a scan whose results cannot be stored sends no alerts.
- **The SBOM section of the README** still said the import does not scan.

### Security

- **Per-user limit on live lookups**: manual scans and `GET /cves/search` query
  NVD on every call, so a single user could exhaust NVD's rate limit for the
  whole instance. Each user now gets `LIVE_LOOKUPS_PER_HOUR` of them (default
  30), after which they get **429** with `Retry-After`.

### Changed

- **`GET /assets/{id}/vulnerabilities`, `GET /cves/vulnerabilities` and
  `GET /assets/monitoring/report` read the stored findings**, like the
  dashboard: they answer instantly, match the dashboard, and work while NVD is
  down (they no longer return 503).
- **The overview counts assets on the server** instead of downloading every
  asset; `GET /findings` returns `total_assets`.

## [2.9.0] - 2026-09-30

### Changed

- **Findings are read from the database**: scans store every finding with its
  score, KEV and EPSS, and the dashboard, `/findings` and the export read them
  back instead of querying NVD and OSV.dev on every page load. Pages load fast
  with thousands of findings and keep working while NVD is down. A full scan
  removes findings that no longer apply (triaged ones keep their status in case
  they return); a scan where a source did not answer removes nothing.
- **`GET /findings` is paginated**: it returns the counts plus one page
  (`limit`, default 100, max 500; `offset`), with `severity`, `status`, `q`,
  `sort` and `order` parameters, `matched`, `last_scan` and
  `unscanned_assets`. `refresh=true` now scans your assets before reading.
  API clients that expected every finding in one response must page.

### Added

- **Assets are scanned as soon as they are added**, imported from an SBOM or
  change name, version, CPE or ecosystem, in the background
  (`SCAN_NEW_ASSETS`, default on).
- **Paged vulnerability table**: 50 rows per page, with filters, search and
  sorting done by the server, and the time of the last scan.

## [2.8.0] - 2026-09-30

### Added

- **SBOM import**: `POST /assets/import-sbom` and an "Import SBOM" button in the
  dashboard create one asset per package listed in a CycloneDX or SPDX JSON
  SBOM. The ecosystem comes from each package URL (purl), so OSV.dev matching
  works right away. Packages already tracked are skipped, and the response says
  what was skipped and why. Limits: 5 MB and 2000 components per file.

### Security

- **Stronger password hashing**: passwords are hashed with PBKDF2-HMAC-SHA256
  at 600,000 iterations (OWASP's current minimum) instead of 100,000, and the
  stored hash now records its iteration count. Existing hashes keep working and
  are upgraded the next time each user logs in; nobody has to reset a password.
- **Login no longer reveals which emails are registered**: an unknown email
  now takes as long as a wrong password, since it runs the same password hash.

### Fixed

- **Login did nothing after an upgrade**: the browser could reuse a cached
  dashboard page from an older release, whose buttons the new security policy
  blocks. HTML pages are now sent with `Cache-Control: no-cache`, so the
  browser always checks for the current version.
- **The dashboard showed at most 50 assets**: it now loads every page of the
  asset list, and `GET /assets/` has a stable order so paging never repeats or
  skips assets created at the same moment.
- **NVD rate limiting was retried instantly**: NVD answers "429 Too Many
  Requests" with `Retry-After: 0`, so all three retries failed at once and
  assets lost their NVD results. Retries now wait at least the backoff (6 s,
  12 s, …), and a `Retry-After` given as a date no longer breaks the request.

### Changed

- **Packages are matched on OSV.dev only, unless they have a CPE**: an asset
  with an ecosystem and no CPE no longer guesses a CPE on NVD. OSV.dev already
  covers these packages, and the extra NVD requests made a large SBOM hit NVD's
  rate limit (5 requests every 30 s without an API key). Set a CPE on the asset
  to query NVD as well.

## [2.7.1] - 2026-09-30

### Security

- **Chat webhooks and bot tokens are encrypted at rest**: they were stored in
  plain text, so a leaked database or backup let anyone post to the users'
  Slack, Teams, Discord or Telegram channels. They are now encrypted with
  Fernet using `SECRETS_ENCRYPTION_KEY`, or a key derived from
  `JWT_SECRET_KEY` when it is not set; the upgrade encrypts the existing
  values. Keep the key out of database backups. Changing it makes the stored
  secrets unreadable: they read as not configured and must be entered again.

## [2.7.0] - 2026-09-30

### Added

- **Per-user alerts**: each user now gets the alerts on their own assets, by
  email to their account address (whenever SMTP is configured) and optionally
  on their own Slack, Microsoft Teams or Discord webhook, or Telegram bot.
  Users choose the
  minimum severity (default High), whether KEV findings always alert and
  whether to hear about escalations, from _Notifications_ in the user menu or
  via `GET/PUT /user/notifications`; `POST /user/notifications/test` sends a
  test alert. Webhook URLs must belong to the chosen service; webhook URLs and
  bot tokens are never returned by the API.
- **Escalation alerts**: a known finding raises an alert when it enters the
  CISA KEV catalog or when its severity rises (e.g. an unscored CVE rated
  Critical days later). The first scan after upgrading records the current
  state without alerting.

### Changed

- The admin email feed now also goes to every address in `ADMIN_EMAILS`, not
  only to `NOTIFY_EMAIL_TO`. Admins still receive every alert on the
  `NOTIFY_*` channels.
- Manual scans (`/assets/{id}/monitor`, `/assets/monitoring/scan-all`) now
  send alerts. They record new findings as seen, so until now the scheduler
  never alerted on findings a manual scan found first.
- Notifiers report whether delivery succeeded, and a webhook answering with an
  HTTP error is logged as a failure. Webhook URLs are no longer written to the
  logs.

### Fixed

- **Unreadable form errors in the dashboard**: a rejected login, registration
  or asset form showed "[object Object]" when the server listed validation
  errors (e.g. a password without an uppercase letter). The messages are now
  shown.
- **Login applied the password rules**: a password shorter than 8 characters
  got "Password must be at least 8 characters long" instead of "Invalid
  credentials", which revealed the policy and skipped the failed-login counter.
  It is now an ordinary wrong password (401, rate-limited).

## [2.6.2] - 2026-09-30

### Security

- **Possible stored XSS in the dashboard**: the severity of a finding and the
  triage-status chips were inserted into the page without escaping, and OSV
  severities outside the known bands were stored as-is. A crafted advisory
  could run script in the dashboard and read the tokens kept in the browser.
  The dashboard now escapes these values, and OSV severities other than
  CRITICAL/HIGH/MEDIUM/LOW fall back to the band of the CVSS score.
- **Security headers**: every response now carries `X-Content-Type-Options`,
  `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer`. Every response
  except the landing page and the API docs also carries a
  `Content-Security-Policy` that allows scripts only from the app itself. The
  dashboard's inline event handlers moved into `app.js` so they still work
  under it.

## [2.6.1] - 2026-09-29

### Security

- **Admin rights through a differently-cased email**: `ADMIN_EMAILS` is
  compared case-insensitively, but registration and login compared emails
  exactly, so `ADMIN@example.com` could register next to `admin@example.com`
  and be treated as an admin. Emails now identify an account regardless of
  case: a case variant of an existing email can't register, new emails are
  stored lowercased, and logging in with any casing gets a token for the
  stored email. Existing accounts are unchanged.
- **Logout could revoke another user's refresh token**: a refresh token passed
  to `/auth/logout` is now revoked only if it belongs to the caller.

### Changed

- The Compose `db` service no longer publishes port 5432 on the host, so the
  stack starts even when a local PostgreSQL already uses it. The app reaches
  the database over the Compose network; to inspect it, use
  `docker exec -it cvewatcher_db psql -U <user> <database>`.

## [2.6.0] - 2026-09-29

### Security

- **Refresh tokens are now rotated**: `/auth/refresh` revokes the refresh
  token it receives and returns a new `refresh_token` next to the access token.
  Previously the same refresh token could mint access tokens for its whole
  7-day lifetime, even if stolen. API clients must store the new token; the
  dashboard does, and a tab that loses the race with another tab reuses the
  pair that tab stored instead of logging out.
- **`/cves/recent` exposed other users' findings**: it listed the shared
  `cves` table, which the monitoring of every user's assets fills, so anyone
  could infer which CVEs affect other tenants. It now returns only CVEs linked
  to the caller's own assets.
- **Any user could trigger `/cves/fetch-recent`**, a bulk NVD download (up to
  30 days, thousands of CVEs) written to the shared table. It is now limited
  to the emails listed in the new `ADMIN_EMAILS` setting (empty by default,
  i.e. nobody).
- **Docker image hardening**: a `.dockerignore` keeps `.env` (JWT secret, SMTP
  password), `.venv`, `.git` and local databases out of locally built images
  (a local build used to copy `.env` into the image); the app runs as an
  unprivileged `cvewatcher` user instead of root; compilers live only in a
  build stage, so the image drops from ~850 MB to ~480 MB. The compose file
  binds Postgres to `127.0.0.1` instead of every interface.

## [2.5.0] - 2026-09-29

### Changed

- **Configuration is validated at startup**: every environment variable is now
  declared once, with its type and default, in `app/config.py`
  (`pydantic-settings`, new dependency). A malformed value such as
  `MONITOR_ENABLED=maybe`, `NVD_MAX_CONCURRENCY=0` or a non-numeric interval
  now stops the app with a clear error instead of being silently read as
  `false`/ignored. Empty variables still mean "use the default".

### Fixed

- **`GET /assets/monitoring/report` listed unrelated CVEs**: it ran its own
  NVD keyword search with no relevance or version filtering, ignored CPEs and
  OSV, and returned HTTP 200 with an `error` field when something failed. It
  now uses the same engine as `/findings` (CPE-aware, version-filtered, all
  sources, KEV/EPSS and triage status on each entry), keeps one entry per CVE,
  and fails with a proper 503/500. Entries carry `relevance_reason` instead of
  `matched_query`.
- **`days` was ignored for OSV advisories**: OSV has no date filter, so
  `/findings?days=N`, `/assets/{id}/vulnerabilities?days=N` and the monitoring
  report returned every OSV advisory ever published for the package (e.g. 63
  instead of 8 for django 3.2.0 over 120 days). OSV findings are now filtered
  on their publication date whenever a window is requested.

## [2.4.0] - 2026-09-29

### Added

- **Per-IP login limit** (`LOGIN_IP_MAX_ATTEMPTS`, default 30 failures per
  `LOGIN_WINDOW_SECONDS`) on top of the per email+IP one, so a single source
  can no longer try one password against thousands of accounts. A successful
  login does not reset it.
- **Reverse-proxy note**: README and `.env.example` document
  `FORWARDED_ALLOW_IPS`, without which every client behind a proxy shares the
  proxy's IP and therefore one rate limit.

### Security

- **Refresh tokens were accepted as access tokens**: any endpoint took a
  7-day refresh token as a bearer token. Access tokens now carry
  `type: "access"` and anything else is rejected (tokens issued before this
  change, which have no `type`, stay valid until they expire).
- **`JWT_SECRET_KEY` must now be at least 32 bytes** (RFC 7518 §3.2); a
  shorter secret stops the app at startup. Check your `.env` before upgrading.
- **`PATCH /assets/{id}/vulnerabilities/{cve_id}` accepted any string**, which
  was stored in the shared `cves` table and shown to every user by
  `/cves/recent`. The id must now look like a CVE or OSV id (max 20 chars).
- **A Redis outage could let revoked tokens through**: a worker that could not
  reach Redis at startup silently used the database blocklist forever, which
  does not see revocations stored in Redis. With `REDIS_URL` set, Redis is now
  the only backend: when it is unreachable authenticated requests get 503
  (fail closed), and the client reconnects on its own once it is back.

### Fixed

- **The app crashed on startup when `DATABASE_URL` was unset**: the engine
  defaulted to SQLite but `init_schema()` took the Alembic path with no URL.
  It now follows the engine's dialect and passes the same URL to Alembic
  (with `%` escaped, so URL-encoded passwords work).
- **Findings without a severity (e.g. OSV advisories without CVSS) crashed**
  the severity filter (HTTP 500) and the scheduled monitoring cycle; the
  failed cycle had already stored the CVEs, so their notifications were lost.
- **`days` above 120 silently returned no vulnerabilities**: NVD rejects
  wider date windows with a 404, which was read as "no results". `days` is now
  capped at 120 (422 above) on `/findings`, `/findings/export`,
  `/assets/{id}/vulnerabilities` and `/assets/monitoring/report`.
- **`PATCH /assets/{id}` cleared every field not sent** and allowed
  duplicates. It is now a partial update (`null`/empty clears an optional
  field) and rejects a name/version already used by another asset.
- **Changing an asset's name, version, CPE or ecosystem kept the old
  findings**, so digests and metrics still reported CVEs of the previous
  version. Untriaged (`open`) findings are now dropped on such a change and
  the next monitoring cycle re-links those that still apply; triaged ones keep
  their status and notes.
- **A slow NVD froze the whole server**: `/cves/fetch-recent` and
  `/cves/search` called NVD synchronously (retries included, with
  `time.sleep`) inside `async` routes, blocking the event loop for every user;
  the other lookups held a threadpool thread per waiting request, which also
  serves authentication. All outbound HTTP (NVD, OSV, CISA KEV, FIRST EPSS,
  webhook/Slack notifiers) is now async; SMTP runs in a worker thread.
- **CVEs not yet scored by NVD were reported as LOW (score 0.0)**, hiding
  freshly published critical issues. They now have no severity/score and show
  as `UNKNOWN`.
- **NVD results were silently capped at 2000**: CPE lookups and
  `/cves/fetch-recent` read only the first page (e.g. `linux_kernel` has over
  19,000 CVEs). They now follow `totalResults` up to 20 pages, pausing 6s
  between pages without an API key, and log a warning if still truncated.
- **The login/registration rate limiter leaked memory**: every lookup created
  a key that was never removed (50,000 logins with distinct emails left 50,000
  entries). Lookups no longer create keys, empty keys are dropped and expired
  ones are swept periodically.
- **The database token blocklist was never pruned** (`purge_expired_tokens`
  had no caller), and two simultaneous logouts of the same token could fail
  with a 500. Expired rows are now removed on every revocation and a duplicate
  revocation is ignored.
- **Auto-running Alembic migrations was silently killing app logging**:
  `alembic/env.py` calls `fileConfig()` when the Alembic `Config` has a config
  file attached, and `fileConfig()` defaults to `disable_existing_loggers=True`
  — disabling every logger not declared in `alembic.ini` (i.e. everything but
  `root`/`sqlalchemy`/`alembic`), including `app.main` and, critically,
  `uvicorn.access`. Since 2.3.1 runs migrations in-process on startup, this
  meant HTTP access logs (and any `app.*` log call) silently stopped appearing
  after the first request, with no error. `init_schema()` now builds the
  Alembic `Config` without a config file (setting `script_location` directly)
  so `fileConfig()` never runs.

## [2.3.1] - 2026-08-05

### Fixed

- **Alembic migrations now run automatically on startup against Postgres**
  (`app/database/init_schema`), instead of relying on a commented-out
  `RUN alembic upgrade head` in the Dockerfile that never executed. Upgrading
  an existing deployment to a version that changes the schema no longer
  requires manually running migrations — they apply on the next restart.
  SQLite (used for local/dev/test runs) is unaffected: Alembic's migrations
  use Postgres-specific types, so it keeps using `create_all()`.

## [2.3.0] - 2026-08-05

### Added

- **Registration gating & rate limiting**: sign-up is closed by default once the
  first account exists (`REGISTRATION_ENABLED` opts back in), and
  `POST /auth/register` is now rate-limited per IP (`REGISTER_MAX_ATTEMPTS`,
  `REGISTER_WINDOW_SECONDS`). `GET /auth/registration-status` lets the UI hide
  the sign-up option when it's closed. The dashboard login card can toggle
  between sign-in and registration.
- **Silent session refresh**: the dashboard now exchanges the stored refresh
  token via `POST /auth/refresh` on a 401 instead of forcing a re-login, with
  concurrent requests sharing a single in-flight refresh. Logout revokes both
  the access and refresh tokens.
- **Rebranded public landing page**: the marketing page at `/` now uses the
  project's actual logo mark/wordmark (matching the dashboard sidebar) instead
  of a generic icon, and its color palette (hero gradient, buttons, links) is
  aligned with the app's navy/cyan brand instead of a generic blue/purple
  theme.

## [2.2.0] - 2026-08-05

### Added

- **OSV.dev findings now carry severity and score**: the CVSS vector returned by
  OSV.dev is parsed (via the `cvss` library) into a numeric base score and a
  severity band, so OSV findings are no longer scoreless/`UNKNOWN` when a vector
  is available. When the same CVE appears more than once across sources, the
  merge keeps the record that carries severity/score.
- **Redesigned dashboard**: a new single-page UI (sidebar with Overview /
  Assets / Vulnerabilities sections, dark & light themes, user menu) served at
  `/dashboard` from static assets under `app/static`. It surfaces the security
  posture (findings by severity/status, KEV), full asset management with an
  **ecosystem** field (enables OSV.dev), and a global **Vulnerabilities** table
  with inline **triage status** (persisted via `PATCH`), severity/KEV/EPSS
  badges, text search, sortable columns, filtering, **force rescan** (cache
  bypass) and CSV/JSON export.

## [2.1.0] - 2026-08-05

### Added

- **Finding triage**: mark a per-asset CVE finding as `open`, `acknowledged`,
  `fixed`, `false_positive` or `accepted_risk` (with optional notes) via
  `PATCH /assets/{asset_id}/vulnerabilities/{cve_id}`. Every finding now carries
  its `status`, persisted in the `asset_cves` association.
- **Global findings view**: `GET /findings` returns a cross-asset summary
  (total, KEV count, counts by severity and by status) plus the findings; and
  `GET /findings/export?format=csv|json` downloads them. Suppressed findings
  (`fixed` / `false_positive` / `accepted_risk`) are hidden unless
  `include_suppressed=true`.
- **OSV.dev as a secondary source**: an asset can declare an `ecosystem` (PyPI,
  npm, Go, Maven, …); when set, OSV.dev is queried alongside NVD and merged,
  greatly improving coverage for language-package dependencies.
- **Prometheus metrics** at `GET /metrics` — aggregate assets and findings by
  severity and triage status (no live NVD calls).
- **Scheduled email digest** (`DIGEST_ENABLED`, `DIGEST_INTERVAL_MINUTES`): a
  periodic per-user summary of active findings, emailed to each user.

## [2.0.0] - 2026-08-05

### Changed

- **BREAKING:** `GET /assets/{id}/vulnerabilities` now defaults `days` to `0`
  (all time) instead of `30`, matching `GET /cves/vulnerabilities` and the
  documented behaviour; the old default silently hid CVEs older than 30 days.
- Unified the vulnerability finding schema: `GET /cves/vulnerabilities` and
  `GET /assets/{id}/vulnerabilities` now return the same typed
  `VulnerabilityResponse` (adds `cve_url`, `modified_date`, `relevance_reason`),
  and the asset endpoint declares a response model so it appears in the OpenAPI
  schema.
- CVE links now point to `https://www.cve.org/CVERecord?id=...` instead of the
  legacy MITRE cgi-bin URL.

### Added

- `days` is now validated (`>= 0`) on `GET /assets/{id}/vulnerabilities`.

## [1.0.0] - 2026-08-05

### Changed

- **BREAKING:** the minimum supported Python is now 3.13 (dropped 3.12). Docker
  images are built on `python:3.13-slim` and CI runs on 3.13 only.

## [0.7.0] - 2026-08-05

### Added

- **Threat-intelligence enrichment** for every finding: a `kev` boolean from the
  CISA Known Exploited Vulnerabilities catalog (actively exploited in the wild)
  and an `epss` exploit-probability score from FIRST.org. Both feeds are cached
  in-process and best-effort — a network failure degrades gracefully. KEV
  findings are ranked first, then by severity, then by EPSS. Disable with
  `ENRICH_ENABLED=false`.
- **Slack notifier** (`NOTIFY_SLACK_WEBHOOK_URL`) posting a formatted message to
  an incoming webhook.
- **Email notifier** (`NOTIFY_EMAIL_*`) sending findings over SMTP.
- Web dashboard now shows **KEV** and **EPSS** columns for each finding.

### Changed

- `GET /cves/vulnerabilities` now uses the same precise, CPE-aware,
  version-filtered and KEV/EPSS-enriched matching engine as
  `GET /assets/{id}/vulnerabilities`, instead of the old keyword-only search
  (which was capped at 100 results and did no version filtering). Its response
  now includes `kev` and `epss`.
- **Faster lookups**: when an asset resolves to several vendor CPEs, the NVD
  searches now run concurrently instead of sequentially, and NVD search results
  are cached in-process for a short TTL (`NVD_CACHE_TTL_SECONDS`, default 600s)
  so repeated identical queries (e.g. re-opening an asset or changing the
  dashboard severity filter) no longer re-hit the API. Scheduled background
  monitoring bypasses the read cache so newly published CVEs are never missed.
- Added database indexes on `assets.user_email` (used by every asset query) and
  `cves.publish_date` (used to order `/cves/recent`), avoiding full scans.
- `GET /cves/vulnerabilities` now looks up a user's assets concurrently instead
  of one at a time. A per-request semaphore bounds total NVD concurrency
  (`NVD_MAX_CONCURRENCY`, default 3 without an API key and 10 with one) so the
  fan-out across assets and CPEs never bursts past NVD's rate limit.

### Fixed

- Periodic monitoring no longer scans the entire `cves` table for every asset:
  the "already seen" lookup is restricted to the CVEs just found, so a scan cost
  no longer grows with the total number of stored CVEs.
- Assets without a version now resolve correctly: NVD's exact `cpeName` filter
  returns 404 for a wildcard version, so versionless CPEs are queried with
  `virtualMatchString` instead.
- An NVD `404` is treated as "no results" rather than a service outage, so a
  lookup no longer misreports as HTTP 503 ("NVD unavailable").

### Removed

- Dead, unused `scan_for_new_cves_since` service method, which also queried
  assets across all users without per-user scoping.

### Security

- API error responses no longer echo internal exception details to the client;
  the exception is logged server-side and a generic message is returned.
- Fixed a cross-tenant data leak: `GET /cves/recent` could expose other users'
  email addresses and asset names, which the periodic monitor had stored inside
  the shared `cves.affected_products` column. Per-asset CVE links now live in a
  dedicated `asset_cves` association table, the shared CVE rows no longer carry
  tenant data, and a migration backfills the association and scrubs the existing
  rows. The endpoint also filters out any legacy tracking entries defensively.
