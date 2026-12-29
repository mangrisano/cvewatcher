<div align="center">

<img src="https://raw.githubusercontent.com/mangrisano/cvewatcher/main/docs/logo.svg" alt="CVE Watcher" width="440">

[![CI](https://github.com/mangrisano/cvewatcher/actions/workflows/ci.yml/badge.svg)](https://github.com/mangrisano/cvewatcher/actions/workflows/ci.yml)
[![Performance](https://github.com/mangrisano/cvewatcher/actions/workflows/performance.yml/badge.svg)](https://github.com/mangrisano/cvewatcher/actions/workflows/performance.yml)
[![Container](https://img.shields.io/badge/ghcr.io-cvewatcher-2496ED?logo=docker&logoColor=white)](https://github.com/mangrisano/cvewatcher/pkgs/container/cvewatcher)
[![Docker Pulls](https://img.shields.io/docker/pulls/micheleangrisano/cvewatcher?logo=docker&logoColor=white&color=2496ED)](https://hub.docker.com/r/micheleangrisano/cvewatcher)
[![Python](https://img.shields.io/badge/python-3-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Hinoki](https://img.shields.io/badge/Hinoki-0.1-2E7D32)](https://pypi.org/project/hinoki-api/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Asset inventory · NVD + OSV.dev matching · CPE auto-resolution · KEV/EPSS · Finding triage · Background monitoring · Web dashboard · Dockerized**

[Quick start](#quick-start) · [Features](#features) · [How matching works](#how-vulnerability-matching-works) · [Dashboard](#web-dashboard) · [Auth](#authentication--access-control) · [API](#api-endpoints) · [Deployment](#deployment) · [Issues](https://github.com/mangrisano/cvewatcher/issues)

<img src="https://raw.githubusercontent.com/mangrisano/cvewatcher/main/docs/demo.gif" alt="CVE Watcher demo: two-step sign-in, SBOM import, vulnerabilities with KEV, EPSS and the version that fixes them, triage, history, API tokens, the CI check failing then passing, service status, light and dark themes" width="820">

</div>

> **Tell it what software you run. Learn which CVEs actually affect it.**
> CVE Watcher keeps an inventory of your assets and matches each one against the
> NIST NVD — precisely by CPE, automatically by product name, or by keyword as a
> last resort. Self-hosted, JWT-secured, with a no-build web dashboard and a
> clean JSON API.

CVE Watcher is a self-hostable Python service that turns the list of software
you run into an always-current view of the vulnerabilities affecting it. You
register assets (a name and a version is enough), and it queries the NIST NVD
(and OSV.dev for language ecosystems) on demand or on a schedule, then
deduplicates and ranks findings by severity.

```bash
# add an asset — just a name and a version — and list its CVEs
# (full walk-through in the End-to-End Example below)
curl -s "$BASE/assets/$ASSET/vulnerabilities" -H "Authorization: Bearer $TOKEN" | python3 -m json.tool
# → 2 vulnerabilities  (CVE-2023-44487 HIGH 7.5 · CVE-2025-23419 MEDIUM 4.3)
```

## Features

- **Asset inventory** — track software with name, version, optional CPE, **ecosystem** and description, owned by a team or by you alone.
- **Teams** — share assets, triage and history with owners, admins, editors and viewers; invite by email.
- **Two-step sign-in** — a code from an authenticator app, with recovery codes; optional, or required for everyone.
- **Service status** — instance admins see whether scans, CVE sources and emails work, and nothing about who uses them.
- **SBOM import** — upload a **CycloneDX** or **SPDX** JSON SBOM to create one asset per package in one go, each with its OSV.dev ecosystem taken from the package URL (purl).
- **Projects** — import each product's SBOM into its own project: the next import updates it, and packages no project uses any more are archived with their history.
- **CI check** — one command fails a build when its SBOM has vulnerabilities at or above the severity you choose, minus those you accepted; on a release it also updates the project.
- **Precise CVE matching** — NVD `cpeName` lookups evaluate version ranges server-side (no keyword 100-result cap).
- **Automatic CPE resolution** — derive a CPE from a product name via the NVD CPE dictionary.
- **Keyword fallback** — free-text NVD search with local product/version filtering to cut the noise.
- **OSV.dev for packages** — assets that declare an ecosystem (PyPI, npm, Go, Maven, …) are matched on OSV.dev, plus NVD when they also carry a CPE; CVSS vectors are parsed into a base score and severity band.
- **Exploitation intelligence** — every finding is flagged with **CISA KEV**
  (actively exploited in the wild) and scored with **FIRST.org EPSS** (exploit
  probability), and results are ranked KEV-first.
- **Finding triage** — mark each finding `open` / `acknowledged` / `fixed` / `false_positive` / `accepted_risk`; suppressed states are hidden by default.
- **Global findings view** — a cross-asset summary and table (`/findings`) with severity/status counts and **CSV/JSON export**.
- **Search, filters & sorting** — filter by severity, status, project and time window; search by CVE or asset; sort every column.
- **Background monitoring** — opt-in scheduler that rescans assets and alerts on new CVEs, plus an optional **per-user email digest**.
- **Prometheus metrics** — aggregate assets and findings exposed at `/metrics`.
- **Web dashboard** — redesigned single-page UI (vanilla JS + hand-written CSS, **no build step, no CDN**) with Overview / Assets / Vulnerabilities sections and light/dark themes.
- **Secure JSON API** — JWT auth, per-user isolation, OpenAPI docs at `/docs` and `/redoc`.
- **Accounts & single sign-on** — email confirmation, password change and reset by email, account deletion, and sign-in through any number of **OpenID Connect** providers (Google, Keycloak, Entra ID, …), one button each.
- **Self-hosted** — PostgreSQL + SQL migrations, shipped as a Docker image on GHCR and Docker Hub.

## Requirements

- [Docker](https://docs.docker.com/get-docker/) and Docker Compose (recommended), **or**
- Python >= 3.13 and a PostgreSQL database for a local run

## Quick start

```bash
git clone https://github.com/mangrisano/cvewatcher.git
cd cvewatcher
cp .env.example .env
# in .env: REGISTRATION_ENABLED=true lets you sign up (it is off by default)
docker compose -f docker/docker-compose.yml up --build
```

Then open:

- API — http://localhost:8000
- Interactive docs (Swagger UI) — http://localhost:8000/docs
- Web dashboard — http://localhost:8000/dashboard

## Web Dashboard

A self-contained single-page dashboard is served at
[`/dashboard`](http://localhost:8000/dashboard). It needs **no build step and no
CDN** (vanilla JavaScript + hand-written CSS), keeps the JWT in `localStorage`,
and has **light and dark** themes (toggle in the user menu). It is organised into
these sections:

- **Overview** — your security posture at a glance: total findings, KEV
  (actively exploited) count, Critical + High count and asset count, plus
  breakdowns by severity and by triage status. **What changed** sums up the last
  7 days: new and resolved vulnerabilities, triage decisions, assets.
- **Assets** — full inventory management: add / edit / delete assets (with an
  optional **ecosystem** to enable OSV.dev), **import an SBOM**, into a
  project or not, and filter by name or project. _Archived_ lists what no project
  uses any more, to look at or restore.
- **Projects** — your products, with the vulnerabilities that affect each one. A
  project's page shows its assets, which other projects share them, and how long
  its vulnerabilities took to be resolved.
- **Vulnerabilities** — a cross-asset table of every finding, each with a linked
  CVE id, colour-coded **severity** badge, CVSS **score**, **KEV** badge, **EPSS**
  probability and an inline **triage status** selector. You can search by CVE or
  asset, filter by severity, status or project, toggle suppressed findings, sort any column,
  page through the results (50 per page), **export** to CSV/JSON, and **Rescan**
  to scan all your assets now.
- **History** (from _What changed_ in the overview) — every change, a few lines
  per day: vulnerabilities found and resolved, triage decisions with their
  notes, assets. A line that sums up several opens to list them.

- **Team** — members and roles, invitations, the team's chat channels and API
  tokens. It appears in a shared team: create one from the team menu at the top of
  the sidebar (_New team_), or accept an invitation.

The dashboard reads findings **from the database**, as stored by the last scan,
so it stays fast with thousands of findings and keeps working when NVD or
OSV.dev are down. A new, imported or re-identified asset is scanned in the
background right away; the Vulnerabilities page shows when the last scan ran.

If the NIST NVD service cannot be reached, the dashboard surfaces the error
rather than an empty list — an empty result only means NVD reported no matching
CVEs.

The login card can toggle to a registration form, but **public sign-up is
closed by default**: set `REGISTRATION_ENABLED=true` to open it (see
[Authentication & Access Control](#authentication--access-control)). When
single sign-on is configured, the card also shows one _Sign in with …_ button
per provider. The user menu offers _API tokens_, _Recent sign-ins_ (with failed attempts and password
changes), _Change password_ (accounts with a password)
and _Delete account_. Sessions
refresh themselves silently in the background using the refresh token, so you
stay signed in without re-entering credentials until the refresh token itself
expires (`JWT_REFRESH_TOKEN_EXPIRE_DAYS`). Refresh tokens are single-use: each
refresh returns a new one, so a stolen token stops working as soon as the real
user refreshes.

## Authentication & Access Control

| Variable                          | Default   | Description                                                                                              |
| --------------------------------- | --------- | -------------------------------------------------------------------------------------------------------- |
| `REGISTRATION_ENABLED`            | `false`   | Allow anyone to sign up                                                                                  |
| `REQUIRE_TWO_FACTOR`              | `false`   | Everyone must turn on two-step sign-in to use the dashboard                                              |
| `REGISTER_MAX_ATTEMPTS`           | `5`       | Max `/auth/register` attempts per IP within the window                                                   |
| `REGISTER_WINDOW_SECONDS`         | `3600`    | Rate-limit window (seconds) for registration attempts                                                    |
| `LOGIN_MAX_ATTEMPTS`              | `5`       | Max failed `/auth/login` attempts per email+IP within the window                                         |
| `LOGIN_IP_MAX_ATTEMPTS`           | `30`      | Max failed `/auth/login` attempts per IP (any account) within the window                                 |
| `LOGIN_WINDOW_SECONDS`            | `300`     | Rate-limit window (seconds) for failed login attempts                                                    |
| `JWT_ACCESS_TOKEN_EXPIRE_MINUTES` | `30`      | Access token lifetime; the dashboard refreshes it silently on expiry                                     |
| `JWT_REFRESH_TOKEN_EXPIRE_DAYS`   | `7`       | Refresh token lifetime; expiry forces a real re-login                                                    |
| `PUBLIC_URL`                      | _(unset)_ | Base URL users reach the app at (e.g. `https://cvewatcher.example.com`); enables password reset by email |

Sign-ups are gated by `REGISTRATION_ENABLED`. With it off, an account needs an
emailed invitation to a team, or an address in `ADMIN_EMAILS` (where email is set
up). `GET /auth/registration-status` says what is open.

**Whoever uses CVE Watcher** needs nothing from who runs the server: they sign up,
create teams, invite people and set their own alerts, all in the browser.

**Instance admins** are for who runs the server. They choose the other admins in
the dashboard's _Administration_ page and import recent CVEs. They do not see who
else has an account, others' events, or teams they do not belong to.

To become the first one, with SMTP set up:

1. put your address in `ADMIN_EMAILS` and restart;
2. sign up, or sign in, with it: this alone gives no rights;
3. choose _Become instance admin_ in the user menu, and enter your password and the
   one-time code emailed to you (it works once, for 10 minutes and 5 attempts);
4. turn on [two-step sign-in](#two-step-sign-in): an admin has no rights without it.

Adding or removing an admin asks for your password and a code from your
authenticator app. Every change is emailed to every admin, and one is always left.
If they are all locked out, put another address in `ADMIN_EMAILS`. Take an address out of it before removing that admin, or they can
come back.

<a id="two-step-sign-in"></a>
**Two-step sign-in**: anyone can turn it on in the user menu, with an
authenticator app (Google Authenticator, Microsoft Authenticator, 1Password…). From
then on, signing in takes a code from the app after the password, or after single
sign-on. A code works once; after 5 wrong ones the account accepts none for 15
minutes. Turning it on signs out every other session.

- You get 10 recovery codes, each good for one sign-in without the phone. Keep them
  elsewhere: they are shown once.
- Resetting the password by email does **not** turn it off, so the mailbox alone
  never opens the account.
- Who lost both the phone and the recovery codes asks an instance admin, who resets
  it in _Administration_ after checking who is asking. The password is still needed,
  the user is told by email, and an admin cannot be reset.
- With `REQUIRE_TWO_FACTOR=true` everyone must turn it on: until then the dashboard
  only lets them set it up or sign out (the API also lets them delete the account).
- The server encrypts the app's secret with `SECRETS_ENCRYPTION_KEY`, or with a key
  made from `JWT_SECRET_KEY` if it is not set. If that changes, the apps stop
  working and only recovery codes sign in.
- API tokens are not affected.

The same page has the **service status**: whether the background worker runs, when
the last periodic scan finished, whether NVD, OSV.dev and CISA KEV answer, and
whether emails leave. It has only times and counts, never whose assets or addresses.

With SMTP set, the admins also get **an email when one of them stops**, and another
when it works again: the worker after 5 minutes of silence, the periodic scan after
an hour late or failed, a source when it still does not answer an hour or more after
the first failure. While the worker is down only that is told, since the rest depends
on it. The web server does the check, so it cannot tell that itself, the mail worker
or the mail server is down: watch those from outside.

**What the server's log has**: starts, scans and errors, with internal ids. Never
passwords, codes, tokens, or users' addresses, software and vulnerabilities. The
Compose file keeps 30 MB of it per service, and turns off the line per request
that `hinoki dev` writes, which would show IP addresses and searches.

**Forgot password**: when SMTP (`NOTIFY_EMAIL_HOST` …) and `PUBLIC_URL` are
both set, the login card shows _Forgot password?_. The user gets an email with
a link valid for 30 minutes; it works once, a newer request voids it, and only
a hash of it is stored. Setting a new password signs out every session. The
link is built from `PUBLIC_URL`, never from the request's `Host` header, so a
forged request cannot point it at another site. Without email, an admin resets
a password with `utils/reset_password.py`.

**Email confirmation**: with the same settings, a new sign-up stays inactive
until its owner opens the link emailed to them (valid 24 hours). Signing in
before that returns `403` (only after a correct password, so it never reveals
which addresses have accounts) and the login card offers a new link. Accounts
that existed before this feature, and all accounts when email is not
configured, are active as usual; resetting the password also confirms the
address.

**Single sign-on (OpenID Connect)**: the login card shows one _Sign in with …_
button per configured provider. Any standard provider works (Google, Keycloak,
Microsoft Entra ID, Okta, Authentik, …). Each one is a set of variables named
`OIDC_PROVIDERS__<ID>__<SETTING>`, where `<ID>` is a name you choose (letters,
digits and `_`); adding a provider needs no code change. `PUBLIC_URL` must be
set, and every provider must have `PUBLIC_URL/auth/oidc/callback` registered as
a redirect URI.

| Setting           | Default                 | Description                                                                                       |
| ----------------- | ----------------------- | ------------------------------------------------------------------------------------------------- |
| `ISSUER`          | _(required)_            | Issuer URL of the provider; must equal the `iss` of its tokens                                    |
| `CLIENT_ID`       | _(required)_            | Client ID registered at the provider                                                              |
| `CLIENT_SECRET`   | _(unset)_               | Client secret; leave empty for a public client (PKCE is always used)                              |
| `DISCOVERY_URL`   | _(issuer)_              | Where the app itself fetches the discovery document, when it reaches the provider at another host |
| `NAME`            | _(the id, capitalised)_ | Name on the login button                                                                          |
| `ICON`            | _(the id)_              | Icon from `cvewatcher/static/img/providers/<ICON>.svg`; no file, no icon                                 |
| `SCOPES`          | `openid email profile`  | Scopes requested                                                                                  |
| `AUTO_CREATE`     | `true`                  | Create an account on first sign-in; `false` only lets in addresses that already have one          |
| `ALLOWED_DOMAINS` | _(any)_                 | Comma-separated email domains allowed to sign in                                                  |

```bash
PUBLIC_URL=https://cvewatcher.example.com
OIDC_PROVIDERS__GOOGLE__ISSUER=https://accounts.google.com
OIDC_PROVIDERS__GOOGLE__CLIENT_ID=1234-abc.apps.googleusercontent.com
OIDC_PROVIDERS__GOOGLE__CLIENT_SECRET=...
OIDC_PROVIDERS__GOOGLE__ALLOWED_DOMAINS=example.com
OIDC_PROVIDERS__CORP__ISSUER=https://sso.example.com/realms/corp
OIDC_PROVIDERS__CORP__CLIENT_ID=cvewatcher
OIDC_PROVIDERS__CORP__CLIENT_SECRET=...
OIDC_PROVIDERS__CORP__NAME=Company SSO
OIDC_PROVIDERS__CORP__ICON=keycloak
```

Icons ship for `google` and `keycloak`; for another provider, drop its SVG in
`cvewatcher/static/img/providers/`. The single-provider variables of 2.12.0
(`OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `OIDC_DISCOVERY_URL`,
`OIDC_PROVIDER_NAME`, `OIDC_SCOPES`, `OIDC_AUTO_CREATE`,
`OIDC_ALLOWED_DOMAINS`) still work, as a provider with the id `default`.

The app uses the authorization code flow with PKCE, `state` and `nonce`, and
accepts only ID tokens signed with an asymmetric key published by the
provider. A person is recognised by the provider's issuer and subject; on the
first sign-in with a provider, the account with the same email is linked, or
created (registration gating does not apply: the provider decides who gets
in). One account can be linked to several providers, but to one identity per
provider. The provider must vouch for the address (`email_verified`),
otherwise the sign-in is refused. Accounts created this way have no password:
they cannot change one, and confirm deletion by typing their email. Local
passwords keep working next to SSO.

With a public provider such as **Google**, anyone with an account there could
sign in and get an account here: set its `ALLOWED_DOMAINS` or
`AUTO_CREATE=false`.

To try it locally, `docker compose --profile oidc up -d` (from `docker/`)
starts a Keycloak at <http://localhost:8081> (admin console: `admin`/`admin`)
with a `cvewatcher` realm and two users: `alice`/`alice-password` (verified
email) and `mallory`/`mallory-password` (unverified, refused). Configure the
app with:

```bash
PUBLIC_URL=http://localhost:8000
OIDC_PROVIDERS__KEYCLOAK__ISSUER=http://localhost:8081/realms/cvewatcher
OIDC_PROVIDERS__KEYCLOAK__DISCOVERY_URL=http://keycloak:8080/realms/cvewatcher/.well-known/openid-configuration
OIDC_PROVIDERS__KEYCLOAK__CLIENT_ID=cvewatcher
OIDC_PROVIDERS__KEYCLOAK__CLIENT_SECRET=cvewatcher-dev-secret
```

The browser reaches Keycloak at `localhost:8081`, the app container at
`keycloak:8080`: `DISCOVERY_URL` covers the second, while tokens keep the
public issuer. This realm is for development only.

**Behind a reverse proxy** (nginx, traefik, …) rate limits are keyed on the
client IP, so the server must trust the proxy's `X-Forwarded-For`: set
`CVEWATCHER_SERVER__TRUSTED_PROXIES` to the proxy's IPs or subnets, comma
separated (e.g. the Docker network). Otherwise every client appears as the
proxy and shares one limit. Do not trust every address unless port 8000 is
reachable only through the proxy: anyone reaching it directly could forge the
header and bypass the limits. (2.x's `FORWARDED_ALLOW_IPS` is still read.)

## How Vulnerability Matching Works

CVE Watcher matches an asset to CVEs in three ways, chosen automatically:

1. **CPE lookup** — if the asset has a CPE 2.3 id, the query is delegated to
   NVD's `cpeName` filter, which evaluates version ranges server-side. Partial
   CPEs are padded to the full 13-component form.
2. **Automatic CPE resolution** — with no CPE, the product name is looked up in
   NVD's CPE dictionary (applications, operating systems and hardware),
   following `deprecatedBy` links. A candidate matches only on an exact
   (separator-insensitive) `product` or `vendor+product`, so `Apache HTTP
Server` resolves to `apache:http_server` while `nginx` never pulls in
   `nginx_proxy_manager`. The asset version is injected and the lookup from
   step 1 runs for each resolved pair.
3. **Keyword search** — last resort when the name can't be resolved: an NVD
   keyword search filtered locally by product identity and version range,
   falling back to the CVE summary when a CVE carries no CPE data.

> **OSV.dev covers assets that declare an `ecosystem`** (PyPI, npm, Go, Maven,
> …), the domain NVD/CPE matches poorly. Such an asset is looked up on OSV.dev
> only, unless you also give it a CPE: then NVD is queried too, and the results
> are merged and deduplicated by CVE. This keeps a large SBOM import from
> exhausting NVD's rate limit. CVSS vectors are parsed into a base score and
> severity band.

> **You usually only need a name and a version** — a CPE is an optional
> precision lever. Provide one when the name you track differs from the
> canonical token (e.g. `IIS` is
> `cpe:2.3:a:microsoft:internet_information_services`); look it up in the
> [NVD CPE dictionary](https://nvd.nist.gov/products/cpe/search).

## Background Monitoring & Notifications

The application can periodically scan every registered asset against the NIST NVD
and alert on newly discovered vulnerabilities. It is **opt-in** and configured via
environment variables (see `.env.example`):

| Variable                   | Default   | Description                                     |
| -------------------------- | --------- | ----------------------------------------------- |
| `MONITOR_ENABLED`          | `false`   | Enable the background scheduler                 |
| `MONITOR_INTERVAL_MINUTES` | `360`     | Minutes between scans                           |
| `SCAN_NEW_ASSETS`          | `true`    | Scan an asset as soon as it is added or changed |
| `ENRICH_ENABLED`           | `true`    | Add CISA KEV flag + FIRST.org EPSS score        |
| `DIGEST_ENABLED`           | `false`   | Email each user a periodic digest of findings   |
| `DIGEST_INTERVAL_MINUTES`  | `1440`    | Minutes between digest emails                   |
| `NOTIFY_EMAIL_HOST` …      | _(unset)_ | SMTP relay for all emails (see `.env.example`)  |

When enabled, a scan runs at startup and then on the configured interval. An
alert is raised when a CVE is first found on an asset, and when a known one
**enters the CISA KEV catalog** or **its severity rises** (NVD often publishes
CVEs unscored and rates them days later). Each alert includes the KEV flag, the
EPSS score and the projects that use the asset. Manual scans (`/assets/{id}/monitor`, `/assets/monitoring/scan-all`)
raise the same alerts. Scans of the same asset never overlap, so a finding is
announced once even if a manual scan starts while another is running.

Manual scans and `GET /cves/search` query NVD live, so each user gets
`LIVE_LOOKUPS_PER_HOUR` of them (default 30); past that they answer **429**
with `Retry-After`. Reading stored findings is never limited.

Alerts go only to the asset's team, never to who runs the server:

- **Each member** of the asset's team receives its alerts, by email to their
  account address (always on when SMTP is configured) and optionally on their
  own Slack, Microsoft Teams or Discord webhook, or Telegram bot. In the
  dashboard (user menu →
  _Notifications_) each user picks the minimum severity (default **High**),
  whether KEV findings always alert, and whether to be told about escalations.
  Findings marked _fixed_ or _false positive_ never alert; _accepted risk_ ones
  only alert when they enter KEV.
- **Shared teams** can have their own Slack, Microsoft Teams, Discord or
  Telegram channel (_Team_ → _Chat channels_), set by an owner or admin.

Alerts and digests are queued: if the mail server or the chat service does not
answer, they are retried for about a day.

Independently, `DIGEST_ENABLED` emails each user a periodic digest of the
active findings of their teams, with the projects each one affects.

## API Endpoints

### Authentication

- `GET /auth/registration-status` - Check whether public sign-up is currently open (`open`), whether password reset by email is available (`password_reset`) and the single sign-on providers (`oidc`: a list of `{id, name, icon}`, empty when off)
- `POST /auth/register` - Register new user (subject to registration gating and rate limiting)
- `POST /auth/login` - User login (rate-limited per email+IP). With two-step sign-in on it answers `428`: send it again with `second_factor`, a code from the app or a recovery code
- `POST /auth/refresh` - Exchange a refresh token for a new access token **and a new refresh token** (the one sent is revoked: store the new one)
- `POST /auth/logout` - Logout user (revokes access and refresh tokens)
- `POST /auth/forgot-password` - Email a reset link to `email`; the answer is the same whether or not the account exists (3 per address and 10 per IP per hour)
- `POST /auth/reset-password` - Set `new_password` with the `token` from the link; signs out every session
- `POST /auth/verify-email` - Confirm a new account with the `token` from the emailed link
- `POST /auth/resend-verification` - Email a new confirmation link to `email` (same generic answer and limits as `forgot-password`)
- `GET /auth/oidc/login?provider=<id>` - Start single sign-on: redirects to that provider (`provider` may be left out when only one is configured)
- `GET /auth/oidc/callback` - Where the provider sends the user back; redirects to the dashboard with a one-time code valid 60 seconds
- `POST /auth/oidc/exchange` - Trade that `code` for an access and refresh token pair (works once)

### API Tokens

For scripts and CI, create a token in the dashboard (user menu → _API tokens_)
and send it as any other bearer token:

```bash
curl -H "Authorization: Bearer cvw_..." "$BASE/findings?severity=CRITICAL"
```

A token works in one team, without the `X-Team` header, and does only what its
permissions say, as long as your own role in that team allows it. Leaving the
team revokes it.

| Permission        | Allows                                                    |
| ----------------- | --------------------------------------------------------- |
| `sbom:check`      | The CI check, `POST /check/sbom`                          |
| `findings:read`   | Reading assets, vulnerabilities and their history         |
| `findings:triage` | Changing the status and notes of vulnerabilities          |
| `assets:write`    | Adding, importing, changing and deleting assets           |
| `scan:run`        | Starting scans                                            |

- `GET /user/tokens` - Your tokens: name, team, permissions, expiry, last use; never the token itself
- `POST /user/tokens` - Create one: `name`, `permissions` (a list, at least one), `team_id` (your personal team if left out), `expires_in_days` (1–365, default 90). `token` is in this answer only; the server keeps its hash
- `DELETE /user/tokens/{id}` - Revoke it, at once

A token works on assets, vulnerabilities, CVEs, `/changes` and `/audit`, for its
owner's data. With `read` it changes nothing and starts no scan of your
assets; it can [check an SBOM](#failing-a-build-on-vulnerabilities). It never
manages the account (password, notifications, tokens) and has no admin rights,
even if its owner is an admin. A password **reset** by email revokes every token
of the account; a password change keeps them.

### Teams

Every account has a personal team, never shared. Create others and invite
people to them; each asset, finding and event belongs to one team.

| Role   | Reads | Changes assets, scans, triages | Members, invitations, channels | Deletes the team |
| ------ | ----- | ------------------------------ | ------------------------------ | ---------------- |
| Owner  | yes   | yes                            | yes                            | yes              |
| Admin  | yes   | yes                            | yes, except owners             | no               |
| Editor | yes   | yes                            | no                             | no               |
| Viewer | yes   | no                             | no                             | no               |

Requests about assets, findings and history are about your personal team, or
the one named by the `X-Team: <team id>` header.

An invitation link works once, for that address only, for 7 days. With email
configured (`NOTIFY_EMAIL_*` and `PUBLIC_URL`) it is mailed, and lets a new
person **sign up even when registration is closed**. Without, the link is given
to whoever invites and works for existing accounts only, or while registration
is open.

- `GET /teams`, `POST /teams` (`name`) - Your teams, with your role and permissions; create one
- `PATCH /teams/{id}` (`name`), `DELETE /teams/{id}` - Rename; delete with all its data
- `GET /teams/{id}/members` - Who is in it
- `PATCH /teams/{id}/members/{user_id}` (`role`), `DELETE …` - Change a role; remove someone, or leave. A team always keeps an owner
- `GET /teams/{id}/invitations`, `POST …` (`email`, `role`), `DELETE …/{invitation_id}` - Pending invitations; invite; revoke
- `POST /invitations/accept` (`token`) - Join, signed in with the invited address
- `GET /teams/{id}/tokens`, `DELETE …/{token_id}` - Every member's API tokens for the team; revoke one
- `GET /teams/{id}/notifications`, `PUT …`, `POST …/test` - The team's chat channels, as `/user/notifications`

### Asset Management

- `POST /assets/` - Create new asset
- `POST /assets/import-sbom` - Create assets from a CycloneDX or SPDX JSON SBOM (max 5 MB, 2000 components); `?project=NAME` makes them [what the project uses](#keeping-a-project-up-to-date)
- `GET /assets/` - List the assets, with the projects that use each; `?archived=true` for the archived ones, `?project_id=` for one project's
- `POST /assets/{asset_id}/restore` - Track an archived asset again
- `GET /assets/{asset_id}` - Get specific asset details
- `PATCH /assets/{asset_id}` - Update asset information
- `DELETE /assets/{asset_id}` - Remove asset
- `GET /projects`, `POST /projects` - List the projects with their assets and active vulnerabilities, or create one
- `GET /projects/{project_id}` - One project, with the median time its vulnerabilities took to be resolved
- `PATCH /projects/{project_id}`, `DELETE /projects/{project_id}` - Rename or delete a project; deleting it archives the assets only it used

### CI Check

- `POST /check/sbom?fail_on=high` - Look up every package of a CycloneDX or SPDX JSON SBOM on OSV.dev, without storing anything. `fail_on` is `critical`, `high` (default), `medium` or `low`; `passed` in the answer is the verdict. `503` if OSV.dev does not answer. Counts towards `LIVE_LOOKUPS_PER_HOUR`

### CVE Monitoring

- `GET /assets/{asset_id}/vulnerabilities` - The asset's findings from its last scan
- `PATCH /assets/{asset_id}/vulnerabilities/{cve_id}` - Set a finding's triage status
- `GET /assets/{asset_id}/monitor` - Monitor single asset for CVEs
- `POST /assets/monitoring/scan-all` - Scan all user assets
- `GET /assets/monitoring/report` - Report of recent CVEs from the last scans

### Findings

- `GET /findings` - Cross-asset findings from the last scan: counts plus one page (`limit` ≤ 500, `offset`), filtered by `severity`, `status`, `project_id`, `q`, `days`, sorted by `sort`/`order`; `?refresh=true` scans first
- `GET /findings/export` - Export findings as CSV or JSON (`?format=csv|json`)

Each finding has `fixed_versions`: the versions that fix it, nearest upgrade
first, as published by OSV.dev (assets with an ecosystem) or NVD (the others);
empty when none is known.


- `GET /findings/{asset_id}/{cve_id}/history` - When a finding was first seen and resolved, and its latest 200 events

### Audit Log

- `GET /audit` - Who did what and when, newest first: `limit` ≤ 200, `offset`, filtered by `action` or `category` (`account`, `settings`, `team`, `asset`, `finding`), `asset_id`, `cve_id`, `since`, `until` (times with an offset). You see the team's events and your own account's (`team_only=true` for the former alone), instance admins included; `user=<email>` narrows them to one member

- `GET /changes` - What changed in your assets and findings, by day, newest first: `days` ≤ 31 (default 7), `tz` (IANA time zone, default `UTC`), `kind` (`vulnerabilities`, `triage`, `assets`, `team`), `before` (a date; the answer's `older` is the next page's). Events are counted per asset; more than three lines of a kind in a day become one

Recorded: sign-ins (failed ones too), sign-outs, password changes and resets,
alert settings (which ones changed, never their values), assets added, changed
and removed, and each finding detected, escalated, resolved, found again or
triaged. An event is stored in the same transaction as the change it describes.
Account events carry the client's IP address. Events are deleted after
`AUDIT_RETENTION_DAYS` (default 365, `0` keeps them forever) by a daily job in
the job worker, and with the account when it is deleted.

### CVE Data

- `POST /admin/two-factor/reset` - Turn off two-step sign-in for who lost the phone: `email`, `password`, `code`. The answer does not say whether the account exists (instance admins only)
- `GET /admin/status` - Whether the worker, the periodic scan, the CVE sources and email work: `state` is `ok`, `problem`, `off` or `unknown` (instance admins only)
- `GET /cves/fetch-recent` - Fetch and store recent CVEs from NIST NVD (instance admins only)
- `GET /cves/recent` - List stored CVEs that affect your assets
- `GET /cves/search` - Search CVEs by product (and optional version)
- `GET /cves/vulnerabilities` - All findings across your assets, from the last scans

### User & Health

- `GET /user` - Get the current user's profile, including `has_password` and `sso` (linked to a single sign-on provider)
- `POST /user/delete` - Delete your account with its assets, findings and settings: `{"password": "..."}`, or `{"confirm_email": "..."}` for an account without a password (single sign-on). Wrong confirmations are rate-limited; the owner gets an email when SMTP is configured
- `POST /user/password` - Change your password: `current_password` + `new_password`. Signs out every other session and returns a fresh token pair for this one; the owner gets an email when SMTP is configured. Wrong current passwords are rate-limited (5 per 15 minutes)
- `GET /user/two-factor` - Whether two-step sign-in is on, and how many recovery codes are left
- `POST /user/two-factor` - Start setting it up: `password`, plus `code` to replace the app in use. Returns `secret` and `qr`, good for 15 minutes
- `POST /user/two-factor/confirm` - Turn it on with a `code` from the app. Returns the recovery codes and a fresh token pair; every other session is signed out
- `POST /user/two-factor/recovery-codes`, `POST /user/two-factor/disable` - New recovery codes, or turn it off: `password` + `code`. It cannot be turned off by instance admins, or where `REQUIRE_TWO_FACTOR` is on
- `GET /user/notifications` - Your alert settings (webhook URLs and bot tokens are never returned, only whether they are set)
- `PUT /user/notifications` - Update them: `min_severity`, `always_kev`, `escalations`, `slack_webhook_url`, `teams_webhook_url`, `discord_webhook_url`, `telegram_bot_token` + `telegram_chat_id` (only the fields sent change; `""` removes a channel; each URL must be an HTTPS webhook of that service)
- `POST /user/notifications/test` - Send a test alert to your channels (5 per hour)
- `GET /health` - Service health check: 200 with the running version, or 503 when the database does not answer within 3 seconds
- `GET /metrics` - Prometheus metrics (aggregate assets & findings)

### Web UI

- `GET /dashboard` - Single-page web dashboard (assets & vulnerabilities)

## Technology Stack

- **Backend**: [Hinoki](https://pypi.org/project/hinoki-api/) (Python, with its Rust server)
- **Database**: PostgreSQL (or SQLite) with the Hinoki ORM
- **Authentication**: JWT (Hinoki crypto, HS256); passwords hashed with Argon2id; single sign-on through OpenID Connect (authorization code + PKCE)
- **Migrations**: plain SQL files applied with `python -m cvewatcher.migrate` (`hinoki migrations apply`, plus the reason when one fails)
- **Background work**: Hinoki jobs (scans, monitoring and digest cycles) and a durable email queue, each in its own worker process
- **Container**: Docker & Docker Compose
- **External data**: NIST NVD & OSV.dev, enriched with CISA KEV and FIRST.org EPSS (CVSS parsed with `cvss`)
- **Frontend**: single-page dashboard in vanilla JS + hand-written CSS (no build step, no CDN)

## Deployment

CVE Watcher ships as a Docker image and a Compose stack. One image runs every
process:

| Process | Command | What it does |
| --- | --- | --- |
| migrations | `python -m cvewatcher.migrate` | Once per deployment, before the rest starts |
| web | `hinoki serve` (the image's default) | The API and the dashboard |
| job worker | `python -m cvewatcher.worker` | Scans of new assets, the monitoring and the digest cycles, the audit log's daily clean-up |
| mail worker | `python -m cvewatcher.mailworker` | Password reset, verification and account emails (exits at once without SMTP) |

Both workers check their queue every 2 seconds when idle (Hinoki's default is
0.25); pass `--poll-interval` to change it.

The web server no longer applies migrations or runs the scheduler at startup.

### Docker Compose

The Compose file lives in `docker/`, so pass it with `-f` (or `cd docker`
first). It reads configuration from `.env` in the repo root — copy
`.env.example` to `.env` before the first run.

```bash
docker compose -f docker/docker-compose.yml up --build -d   # migrate, then start app + workers + database
docker compose -f docker/docker-compose.yml logs -f app     # follow the application logs
docker compose -f docker/docker-compose.yml down            # stop and remove the stack
```

The mail worker always starts; without SMTP it exits at once, as there is
nothing to deliver. Add `--profile oidc` to `up` to also start a development
Keycloak for trying
single sign-on (see
[Authentication & Access Control](#authentication--access-control)).

### Prebuilt image

Every tagged release publishes the image to **GHCR** and **Docker Hub**. Point
your own Compose file or `docker run` at it instead of building locally:

```bash
docker pull ghcr.io/mangrisano/cvewatcher:latest          # GitHub Container Registry
docker pull micheleangrisano/cvewatcher:latest           # Docker Hub
```

`latest`, `3` and `3.0` are always stable versions. A pre-release has only its
own tag, such as `3.0.0-rc.1`.

Provide the database URL and secrets through environment variables (see
`.env.example`); never ship the defaults to production. Run the migrations
with the new image before starting it:

```bash
docker run --rm --env-file .env ghcr.io/mangrisano/cvewatcher:3 python -m cvewatcher.migrate
```

### Verifying the image

Releases after 2.14.1 are signed by this repository's release workflow with
[cosign](https://docs.sigstore.dev/) (version 3), without a long-lived key.
Check that an image really comes from here before running it:

```bash
cosign verify ghcr.io/mangrisano/cvewatcher:latest \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/mangrisano/cvewatcher/\.github/workflows/release\.yml@refs/tags/v'
```

Each image also carries its SBOM (SPDX) and its build provenance:

```bash
docker buildx imagetools inspect ghcr.io/mangrisano/cvewatcher:latest --format '{{ json .SBOM.SPDX }}' > cvewatcher.spdx.json
docker buildx imagetools inspect ghcr.io/mangrisano/cvewatcher:latest --format '{{ json .Provenance.SLSA }}'
```

### HTTPS

Put a reverse proxy that terminates TLS in front of the web server, and set:

- `PUBLIC_URL` to the `https://` address. Browsers are then told to use only
  HTTPS for that host for a year (`Strict-Transport-Security`).
  `CVEWATCHER_SECURITY__HSTS_SECONDS` changes the duration; `0` turns the
  header off.
- `CVEWATCHER_SERVER__TRUSTED_PROXIES` to the proxy's address, so the server
  believes its `X-Forwarded-Proto`. The header is sent only on requests that
  arrived over HTTPS; without this setting it is never sent behind a proxy.

A browser that has seen the header refuses plain HTTP for that host until it
expires, and turning the setting off does not undo it. If you are only trying
HTTPS out, start with a short duration such as `300`.

### Upgrading from 2.x

3.0 replaces FastAPI, SQLAlchemy and Alembic with Hinoki. The database is
converted in place by the first `python -m cvewatcher.migrate`:

1. Upgrade to **2.14.x** first and let it start once, so Alembic has applied
   every 2.x migration (3.0 refuses any other schema).
2. **Back up the database.**
3. Run `python -m cvewatcher.migrate` with the 3.0 image, then start the web
   server, the job worker and (with SMTP) the mail worker.

If step 3 answers `0001-initial failed and was rolled back: this is a CVE
Watcher 2.x database older than 2.14`, nothing was changed: go back to step 1.
(`hinoki migrations apply` does the same work but prints only "failed and was
rolled back", without the reason.)

- **Compose:** the project is now named `cvewatcher`, so 3.0 starts on a new,
  empty volume (`cvewatcher_pgdata`); 2.x data stays in `docker_pgdata`. Restore
  the backup of step 2 into the new database before step 3.
- **SQLite:** a 2.x SQLite file cannot be converted; start with a new one.
- **Going back:** 2.x does not start on a converted database; restore the backup.

Sessions, stored passwords and the encrypted webhooks keep working: tokens of
2.x stay valid, and 2.x password hashes are upgraded to Argon2id at the next
sign-in. API changes: `DELETE /user` is now `POST /user/delete`, every date
carries a UTC offset, and 422 answers list every problem. See the
[CHANGELOG](CHANGELOG.md).

## End-to-End Example (curl)

A complete flow from zero to a list of CVEs, using only the API. The same thing
can be done click-by-click in the [dashboard](http://localhost:8000/dashboard).

```bash
BASE=http://localhost:8000

# 1. Register a user
curl -s -X POST "$BASE/auth/register" \
  -H "Content-Type: application/json" \
  -d '{"username":"ciso","email":"ciso@example.com","password":"Password123"}'

# 2. Log in and capture the JWT access token
TOKEN=$(curl -s -X POST "$BASE/auth/login" \
  -H "Content-Type: application/json" \
  -d '{"email":"ciso@example.com","password":"Password123"}' \
  | python3 -c "import sys,json;print(json.load(sys.stdin)['access_token'])")

# 3. Add an asset — just a name and a version, no CPE needed
ASSET=$(curl -s -X POST "$BASE/assets/" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"nginx","version":"1.24.0","description":"edge reverse proxy"}' \
  | python3 -c "import sys,json;print(json.load(sys.stdin)['id'])")

# 4. Ask for its vulnerabilities (all time, any severity)
curl -s "$BASE/assets/$ASSET/vulnerabilities" \
  -H "Authorization: Bearer $TOKEN" | python3 -m json.tool
```

You can narrow the result with query parameters:

```bash
# Only HIGH severity, published in the last 365 days
curl -s "$BASE/assets/$ASSET/vulnerabilities?severity=HIGH&days=365" \
  -H "Authorization: Bearer $TOKEN" | python3 -m json.tool
```

| Query parameter | Values                                 | Meaning                                                          |
| --------------- | -------------------------------------- | ---------------------------------------------------------------- |
| `severity`      | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` | Keep only findings at that severity                              |
| `days`          | integer (e.g. `30`, `90`, `365`)       | Only CVEs published in the last N days; omit or `0` for all time |

> If NVD is unreachable the endpoint returns **HTTP 503** rather than an empty
> list, so an empty `vulnerabilities` array always means "no known CVEs", never
> "the lookup failed".

### Importing an SBOM

Instead of adding packages one by one, generate an SBOM with a tool such as
[Syft](https://github.com/anchore/syft) and import it:

```bash
syft dir:. -o cyclonedx-json > sbom.json

curl -s -X POST "$BASE/assets/import-sbom" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  --data-binary @sbom.json | python3 -m json.tool
```

Each component with a package URL of a supported type (`pypi`, `npm`, `golang`,
`maven`, `cargo`, `gem`, `nuget`, `composer`, `pub`, `hex`) becomes an asset
with the matching ecosystem. The response lists what was skipped: packages you
already track (same name and version), names or versions too long to store, and
components without a supported purl. The new assets are scanned in the
background right after the import (see `SCAN_NEW_ASSETS`).

### Keeping a project up to date

An import like the one above only adds. To follow a product from one release to
the next, name its **project** (created if missing), in the dashboard's import
dialog or with `project`:

```bash
curl -s -X POST "$BASE/assets/import-sbom?project=Customer%20portal" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  --data-binary @sbom.json | python3 -m json.tool
```

The SBOM's packages become all that the project uses:

- A package several projects use is one asset, scanned once, with one triage
  status.
- A package the SBOM no longer lists leaves the project. If no other project uses
  it, it is **archived**: not scanned nor listed any more, its vulnerabilities
  resolved, its history and triage kept. It comes back as it was if a later
  import, or you, add it again.
- An asset you added yourself, or imported without a project, is never archived.
- An SBOM without any supported package is refused, so the wrong file does not
  empty a project.

A project's page measures the **time to resolve** over the last 12 months: from when
the project was first exposed (the vulnerability was found, or the project started to
use the package, whichever came last) to when it no longer was. It tells apart what
ended because the project updated or dropped the package from what a scan of the same
package no longer finds. False positives are left out, and marking a finding as
_fixed_ does not end it: importing the SBOM without that version does.

### Failing a build on vulnerabilities

Your server offers a small command, `check.py` (Python 3.9+, no dependencies),
that sends the project's SBOM and fails the build if a package has a known
vulnerability of the chosen severity or above. Create an API token
that can only _Check an SBOM_ (`sbom:check`) and store it as a secret of your CI.

```bash
export CVEWATCHER_URL=https://cvw.example.com CVEWATCHER_TOKEN=cvw_...
curl -fsSO "$CVEWATCHER_URL/static/ci/check.py"
python3 check.py sbom.json --fail-on high
```

GitHub Actions, with `CVEWATCHER_TOKEN` among the repository's secrets:

```yaml
- uses: actions/checkout@v7
- uses: anchore/sbom-action@v0
  with:
    format: cyclonedx-json
    output-file: sbom.json
- run: |
    curl -fsSO "$CVEWATCHER_URL/static/ci/check.py"
    python3 check.py sbom.json --fail-on high
  env:
    CVEWATCHER_URL: https://cvw.example.com
    CVEWATCHER_TOKEN: ${{ secrets.CVEWATCHER_TOKEN }}
```

GitLab CI, with `CVEWATCHER_URL` and a masked `CVEWATCHER_TOKEN` among the
project's variables, and an earlier job that leaves `sbom.json` as an artifact:

```yaml
vulnerabilities:
  image: python:3.13-slim
  script:
    - python3 -c "import os, urllib.request as r; r.urlretrieve(os.environ['CVEWATCHER_URL'] + '/static/ci/check.py', 'check.py')"
    - python3 check.py sbom.json --fail-on high
```

| Exit code | Meaning                                                                       |
| --------- | ----------------------------------------------------------------------------- |
| `0`       | Nothing at or above the severity                                              |
| `1`       | Vulnerabilities found: each with its package and the nearest version that fixes it |
| `2`       | Not checked, or project not updated: server or OSV.dev down, token expired or without the permission, unreadable SBOM |

- Nothing is stored: a build adds no assets, unless it [updates its project](#updating-the-project-from-ci).
- What you marked as _accepted risk_ or _false positive_ on an asset with the
  same name, version and ecosystem does not fail the build. _Fixed_ is not
  taken into account: the build still ships that version.
- A package known to be malicious always fails; a vulnerability without a
  published severity is counted but does not fail.
- Packages without a version or of an unsupported type (such as Debian's) are
  listed as not checked. If none can be checked, the exit code is `2`.
- Each check counts as one live lookup (`LIVE_LOOKUPS_PER_HOUR`, 30 by default
  per account).

### Updating the project from CI

With `--project NAME --update` the same command also makes the SBOM's packages
[the ones the project uses](#keeping-a-project-up-to-date), creating it if missing:

```bash
python3 check.py sbom.json --fail-on high --project "Customer portal" --update
```

- **Do it only where you release from**, such as the main branch: from every
  branch, a trial would replace what the real product uses.
- **Use another token**, with _Check an SBOM_ and _Add, change and delete assets_
  (`sbom:check` and `assets:write`), and keep it away from the other branches. The
  one that only checks stays read-only.
- The project is updated even if the check finds vulnerabilities, or if OSV.dev is
  down: what was released is what the project uses. The exit code still tells.

GitHub Actions, in place of the last step above. Put `CVEWATCHER_UPDATE_TOKEN` in an
[environment](https://docs.github.com/actions/deployment/targeting-different-environments/using-environments-for-deployment)
that only the main branch may use:

```yaml
- if: github.ref != 'refs/heads/main'
  run: |
    curl -fsSO "$CVEWATCHER_URL/static/ci/check.py"
    python3 check.py sbom.json --fail-on high
  env:
    CVEWATCHER_URL: https://cvw.example.com
    CVEWATCHER_TOKEN: ${{ secrets.CVEWATCHER_TOKEN }}
- if: github.ref == 'refs/heads/main'
  run: |
    curl -fsSO "$CVEWATCHER_URL/static/ci/check.py"
    python3 check.py sbom.json --fail-on high --project "Customer portal" --update
  env:
    CVEWATCHER_URL: https://cvw.example.com
    CVEWATCHER_TOKEN: ${{ secrets.CVEWATCHER_UPDATE_TOKEN }}
```

GitLab CI, with `CVEWATCHER_UPDATE_TOKEN` as a masked and **protected** variable, and
the `vulnerabilities` job above limited to the other branches:

```yaml
update-project:
  image: python:3.13-slim
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  variables:
    CVEWATCHER_TOKEN: $CVEWATCHER_UPDATE_TOKEN
  script:
    - python3 -c "import os, urllib.request as r; r.urlretrieve(os.environ['CVEWATCHER_URL'] + '/static/ci/check.py', 'check.py')"
    - python3 check.py sbom.json --fail-on high --project "Customer portal" --update
```

## Development

```bash
uv sync                                        # install dependencies into .venv
uv run python -m cvewatcher.migrate            # create or upgrade the database
uv run hinoki dev                              # run the server with reload
uv run ruff check cvewatcher tests             # lint
uv run ruff format --check cvewatcher tests    # formatting check
uv run mypy                                    # type check
uv run hinoki check                            # project rules (access, limits, ...)
uv run pytest -q                               # run the test suite (SQLite)
HINOKI_TEST_DATABASE_URL=postgresql://... uv run pytest -q   # ... and PostgreSQL
```

The test suite mocks the NIST NVD client, so it never touches the network.

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add some amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## Security

Found a vulnerability in CVE Watcher? Report it privately, as described in
[SECURITY.md](SECURITY.md).

## Support

If CVE Watcher is useful to you, the best ways to support it are:

- Star the repo to help others discover it
- [Open an issue](https://github.com/mangrisano/cvewatcher/issues) for bugs or ideas
- Send a pull request
- Share it with others who track software vulnerabilities

## License

This project is licensed under the [MIT License](LICENSE).

---
