# Operations guide

## Deploy with Docker Compose

```bash
cp .env.example .env        # set SECURESCAN_SECRET_KEY and POSTGRES_PASSWORD
docker compose up -d --build
curl -fsS localhost:8000/readyz
```

The image is a three-stage build (Node → wheels → slim Python runtime), runs as a non-root user (`uid 10001`), has a
`HEALTHCHECK` on `/readyz`, and the compose service runs with a **read-only root filesystem**, `tmpfs /tmp`, all
capabilities dropped and `no-new-privileges`. The entrypoint applies migrations (`alembic upgrade head`, with retries
while the database starts) and refuses to start without a secret key.

First account: open the UI and register - the first user becomes the administrator. Then set
`SECURESCAN_REGISTRATION_OPEN=false` if the instance should not accept further sign-ups.

### Without Docker

```bash
pip install ".[server,postgres]"
export SECURESCAN_ENVIRONMENT=production SECURESCAN_SECRET_KEY=… SECURESCAN_DATABASE_URL=postgresql+psycopg://…
export SECURESCAN_AUTO_CREATE_SCHEMA=false SECURESCAN_WEB_DIST=/path/to/web/dist
alembic upgrade head
uvicorn securescan_server.main:app_factory --factory --host 0.0.0.0 --port 8000 --proxy-headers
```

## Configuration reference

All settings are environment variables prefixed `SECURESCAN_` (a `.env` file is also read).

| Variable | Default | Description |
|---|---|---|
| `ENVIRONMENT` | `development` | `development`, `production` or `test`. Production enforces the secret-key rule, secure cookies by default, HSTS, and disables the API docs |
| `SECRET_KEY` | *(dev: generated)* | JWT signing key. **Required in production, ≥ 32 characters** |
| `DATABASE_URL` | `sqlite:///./data/securescan.db` | any SQLAlchemy URL; use `postgresql+psycopg://…` in production |
| `AUTO_CREATE_SCHEMA` | `true` | create tables on start-up (development). Set `false` in production and use Alembic |
| `DATA_DIR` | `./data` | uploaded/extracted sources live in `<DATA_DIR>/sources/<scan-id>` |
| `OIDC_ISSUER` / `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | – | OpenID Connect single sign-on is on when issuer and client id are set (see [Single sign-on](#single-sign-on-openid-connect)) |
| `OIDC_SCOPES` / `OIDC_BUTTON_LABEL` | `openid email profile` / `Sign in with SSO` | requested scopes; text of the sign-in button |
| `OIDC_ALLOWED_EMAIL_DOMAINS` | – (any) | comma-separated; e.g. `example.com` |
| `OIDC_AUTO_CREATE_USERS` / `OIDC_LINK_EXISTING_ACCOUNTS` | `true` / `true` | create an account on first sign-in; attach SSO to a password account with the same *verified* e-mail |
| `OIDC_ADMIN_EMAILS` | – | comma-separated; promoted to admin at sign-in (never demoted) |
| `PASSWORD_LOGIN_ENABLED` | `true` | `false`: password sign-in and registration refuse; SSO is the only way in |
| `OIDC_ALLOW_INSECURE_HTTP` | `false` | allow an `http://` provider (development only) |
| `ACCESS_TOKEN_MINUTES` / `REFRESH_TOKEN_DAYS` | `30` / `7` | token lifetimes |
| `REGISTRATION_OPEN` | `true` | allow sign-ups (the very first account is always allowed) |
| `COOKIE_SECURE` | production: `true` | `Secure` flag of the refresh cookie |
| `LOGIN_RATE_LIMIT` / `LOGIN_RATE_WINDOW_SECONDS` | `10` / `60` | attempts per window, per client IP and e-mail |
| `CORS_ORIGINS` | `http://localhost:5173,…` | comma-separated allow-list |
| `TRUSTED_PROXIES` | `false` | honour `X-Forwarded-For` for rate limiting (only behind a proxy you control) |
| `SCAN_MODE` | `subprocess` | `subprocess` (production) or `inline` (tests) |
| `SCAN_WORKERS` / `SCAN_TIMEOUT_SECONDS` | `2` / `300` | parallel scans (per process) / per-scan wall-clock limit |
| `SCAN_EXECUTOR` | `local` | `local`: this process runs scans (one replica). `external`: the API only enqueues and `securescan-worker` processes run them |
| `SCAN_LEASE_SECONDS` / `SCAN_MAX_ATTEMPTS` | `60` / `2` | a running scan whose worker stops renewing its lease is requeued; after this many starts it is failed |
| `WORKER_POLL_SECONDS` / `WORKER_GRACE_SECONDS` / `WORKER_METRICS_PORT` | `1` / `30` / `0` | queue polling interval; how long a stopping worker lets scans finish before handing them back; Prometheus port of a worker (0 = off) |
| `RATE_LIMIT_BACKEND` | `memory` | `memory` (one process), `database` (shared, nothing extra to run) or `redis` |
| `REDIS_URL` / `RATE_LIMIT_FAIL_OPEN` | – / `true` | `redis://host:6379/0`; if the shared store is down, allow (true) or refuse (false) requests |
| `MAX_UPLOAD_MB` / `MAX_EXTRACTED_MB` / `MAX_ARCHIVE_FILES` | `25` / `200` / `10000` | upload limits |
| `GIT_ENABLED` | `true` | allow connecting repositories (needs `git` on the server; the container image includes it) |
| `GIT_ALLOWED_HOSTS` | – (any public host) | comma-separated allow-list, e.g. `github.com,gitlab.com` - **recommended in production** |
| `GIT_TIMEOUT_SECONDS` | `120` | wall-clock limit of one clone |
| `GIT_ALLOW_PRIVATE_HOSTS` / `GIT_ALLOW_INSECURE_HTTP` / `GIT_ALLOW_LOCAL_PATHS` | `false` | unlock loopback/private targets, `http://`, and `file://`/absolute paths (self-hosted Git servers, tests, mirrors) - each weakens the SSRF controls |
| `QUOTA_MAX_PROJECTS` / `QUOTA_MAX_SCANS_PER_DAY` | `100` / `500` | per account (the project owner): projects owned and scans per sliding 24 hours; `0` = unlimited; platform admins are exempt |
| `MAX_ACTIVE_SCANS_PER_PROJECT` | `5` | queued + running scans per project; further requests and webhooks get `429` |
| `WEBHOOK_RATE_LIMIT` / `WEBHOOK_RATE_WINDOW_SECONDS` | `30` / `60` | deliveries per window per project |
| `PUBLIC_BASE_URL` | – | e.g. `https://securescan.example.com`; used to show the full webhook URL |
| `NOTIFY_ENABLED` | `true` | switch alert delivery off for the whole server |
| `NOTIFY_ALLOWED_HOSTS` | – (any public host) | comma-separated allow-list for webhook targets, e.g. `hooks.slack.com` - **recommended in production** |
| `NOTIFY_ALLOW_PRIVATE_HOSTS` / `NOTIFY_ALLOW_INSECURE_HTTP` | `false` | allow loopback/private targets (an internal chat server) and `http://`; each weakens the SSRF controls |
| `NOTIFY_TIMEOUT_SECONDS` / `NOTIFY_RETRY_DELAY_SECONDS` | `10` / `2` | per request; one retry after a network error or HTTP 5xx |
| `NOTIFY_MAX_PER_HOUR` / `NOTIFY_MAX_CHANNELS_PER_PROJECT` | `20` / `10` | deliveries per channel per hour (more are logged as skipped); channels per project |
| `SMTP_HOST` / `SMTP_PORT` / `SMTP_USERNAME` / `SMTP_PASSWORD` / `SMTP_STARTTLS` / `SMTP_FROM` | – / `587` / – / – / `true` / `securescan@localhost` | e-mail alerts; with no host, e-mail channels cannot be created. Port 465 uses implicit TLS |
| `SOURCE_RETENTION_DAYS` | `30` | sources older than this are deleted at start-up (the code viewer then says so) |
| `AI_PROVIDER` | `offline` | `offline` or `anthropic` |
| `ANTHROPIC_API_KEY` / `ANTHROPIC_MODEL` | – / `claude-opus-5-5` | credentials and model for the AI provider |
| `AI_TIMEOUT_SECONDS` | `45` | per-request timeout |
| `WEB_DIST` | – | directory with the built SPA (the container sets it) |
| `LOG_LEVEL` / `LOG_JSON` | `INFO` / `true` | log verbosity and JSON format |
| `METRICS_ENABLED` / `METRICS_TOKEN` | `true` / – | `/metrics` switch; optional bearer token |

## AI assistance

* **offline** (default) works without network or credentials: explanations from the rule knowledge base and the actual
  trace, plus a few *mechanical* auto-fixes (`yaml.load → safe_load`, `md5 → sha256`, drop `verify=False`, …).
* **anthropic** uses the official `anthropic` SDK with structured (JSON-schema) output. Set
  `SECURESCAN_AI_PROVIDER=anthropic` and `ANTHROPIC_API_KEY`. It is used only for projects whose owner enabled
  *Allow remote AI assistance*. Code excerpts are redacted for credentials first. The model defaults to
  `claude-opus-5-5`; override with `SECURESCAN_ANTHROPIC_MODEL`.
* Any suggested fix can be **verified**: the server applies it in memory, re-scans the project and reports whether the
  finding disappeared without introducing new ones (`POST /findings/{id}/verify-fix`).

## Observability

**Logs** - one JSON object per line (`ts, level, logger, msg, request_id, method, path, status, duration_ms`). The
`request_id` equals the `X-Request-ID` response header, so a user-reported id leads straight to the log lines.

**Metrics** (`/metrics`, Prometheus text format):

| Metric | Type | Labels |
|---|---|---|
| `securescan_http_requests_total` | counter | `method, route, status` (route templates, so cardinality is bounded) |
| `securescan_http_request_seconds` | histogram | `method, route` |
| `securescan_scans_total` / `securescan_scan_seconds` | counter / histogram | `status` |
| `securescan_logins_total` | counter | `outcome` |
| `securescan_ai_requests_total` | counter | `provider, outcome` |

A ready-made stack: `docker compose -f docker-compose.yml -f docker/monitoring/compose.monitoring.yml up` starts
Prometheus and Grafana with a provisioned *SecureScan* dashboard (request rate/latency, scan throughput and
duration, failed logins, AI usage). Suggested alerts: `5xx` rate > 1 %, scan failure ratio > 10 %, `readyz` failing,
failed logins spike.

## Backup and restore

* **Database**: `pg_dump` (the schema is managed by Alembic).
* **Sources** (`/data/sources`) are reproducible from the original uploads and may be excluded; without them the UI
  code viewer and fix verification are unavailable for the affected scans.
* Restore: restore the dump, run `alembic upgrade head`, start the app.

## Upgrades

`alembic upgrade head` runs automatically in the container entrypoint. Migrations are tested to match the ORM models
(`tests/server/test_migrations.py`). Roll back one revision with `alembic downgrade -1`.

## Single sign-on (OpenID Connect)

SecureScan can delegate sign-in to any OpenID Connect provider (Okta, Microsoft Entra ID, Google, Keycloak, Auth0, ...)
using the authorization-code flow with PKCE.

1. Register a **confidential web application** with your provider. Redirect URI:
   `https://<your host>/api/auth/oidc/callback` (it must match `SECURESCAN_PUBLIC_BASE_URL` + that path exactly).
   Scopes: `openid email profile`. Note the client id and secret.
2. Configure the server:

```
SECURESCAN_PUBLIC_BASE_URL=https://securescan.example.com
SECURESCAN_OIDC_ISSUER=https://login.example.com          # the URL that serves /.well-known/openid-configuration
SECURESCAN_OIDC_CLIENT_ID=...
SECURESCAN_OIDC_CLIENT_SECRET=...
SECURESCAN_OIDC_ALLOWED_EMAIL_DOMAINS=example.com          # recommended
SECURESCAN_OIDC_BUTTON_LABEL="Sign in with Example"
```

Issuer examples: Google `https://accounts.google.com`; Entra ID `https://login.microsoftonline.com/<tenant-id>/v2.0`;
Keycloak `https://<host>/realms/<realm>`; Okta `https://<org>.okta.com`. In production the server refuses to start with
SSO enabled and no `PUBLIC_BASE_URL`, or with a non-https issuer.

How accounts work: a person is identified by the provider's stable subject (`sub`), **not** by e-mail, so an address change at
the provider does not create a second account. The first sign-in creates an account (an ordinary user; the very first
account on a server becomes admin) unless `OIDC_AUTO_CREATE_USERS=false`, in which case an account must exist already. If a
**password account with the same verified e-mail** exists it is linked, **its password is discarded and its sessions are
revoked** (someone else may have registered that address with a password of their own); set
`OIDC_LINK_EXISTING_ACCOUNTS=false` to refuse instead. The provider must report `email_verified: true`.

To make SSO mandatory set `SECURESCAN_PASSWORD_LOGIN_ENABLED=false`: password login and registration then return `403`, and the
sign-in page shows only the SSO button. Keep at least one SSO user in `OIDC_ADMIN_EMAILS` (or let the first SSO user become
admin) so someone can administer the server.

When a sign-in fails the user sees a short reason (for example "your e-mail domain is not allowed"); the details, which never
contain tokens or secrets, are in the server log under `securescan.sso`. Sign-outs are local: the SecureScan session ends, the
session at the provider does not.

## Teams and quotas

Share a project from **Settings → Members** (or the `/members` API) by the e-mail address of an existing account and a role
(viewer, developer, maintainer; see the table in [api.md](api.md#roles)). Access changes take effect on the next request, and
members can leave a project themselves. The project's alerts still go to the owner's address. Quotas are enforced per owner;
`GET /api/quota` shows the current usage.

## Git repositories and webhooks

In the project page API (`PUT /api/projects/{id}/repository`) connect a repository; the response contains the
webhook secret exactly once. On GitHub add a webhook with payload URL `https://<host>/api/webhooks/<project id>`,
content type `application/json`, that secret, and the *push* event. On GitLab use the same URL, the secret as the *Secret
token* and the *Push events* trigger. A push to the configured branch (or the default branch when none is set) queues a
scan, labelled `branch@abc1234 (push)`; repeated deliveries of one commit are scanned once.

**Private repositories** need an access token (`token` in the same request, or the *Access token* field on the project page): a
GitHub fine-grained token with read access to *Contents* (and *Commit statuses: write* for the next paragraph), or a GitLab
token with `read_repository` (and `api` for statuses). It is stored encrypted, never shown again, and used only for the clone.
Git 2.31 or newer is required on the server for authenticated clones.

**Commit statuses.** With `report_status` on (and a token), every repository scan posts a status named `securescan` to the
scanned commit: `pending` once the commit is known, then `success` or `failure` - failure means *new* findings (compared with
the previous full scan) at or above `status_fail_on` (`low` / `medium` / `high` / `critical`, default `high`) - or `error` when
the scan could not run. The first scan is a baseline and never fails. A pull request shows the status of its head commit, so
pushing the branch is enough; mark `securescan` as a required check in the branch protection rules to gate merging. The link
on the status goes to the scan when `PUBLIC_BASE_URL` is set. A refused status (wrong token, missing permission) appears in
the scan's diagnostics and never changes the scan itself. GitHub Enterprise and self-hosted GitLab work out of the box
(the API is derived from the repository URL); `STATUS_API_BASE` overrides it.

| Variable | Default | Meaning |
|---|---|---|
| `STATUS_ENABLED` | `true` | switch the whole feature off for the server |
| `STATUS_API_BASE` | empty | API base URL instead of the one derived from the repository URL |
| `STATUS_ALLOW_PRIVATE_HOSTS` / `STATUS_ALLOW_INSECURE_HTTP` | `false` | for a Git host on a private network or without TLS (each weakens the SSRF controls) |
| `STATUS_TIMEOUT_SECONDS` | `10` | per request |

Behind a reverse proxy, make sure the proxy forwards the raw request body unchanged - the signature covers its exact bytes.

## Alerts

A project can have up to ten channels (project **Settings → Alerts**, or the `/notifications` API):

| Channel | Delivery |
|---|---|
| **Slack** | a message to an incoming-webhook URL (Mattermost and other Slack-compatible endpoints work too) |
| **Webhook** | JSON `POST` with `X-SecureScan-Event`, `X-SecureScan-Delivery` and `X-SecureScan-Signature: sha256=<HMAC of the body with the channel's secret>` |
| **E-mail** | to the project owner's account address only (never to arbitrary recipients), through the server's SMTP settings |

Triggers per channel: **new findings** at or above a chosen severity (issues the previous full scan did not have and nobody has
triaged away), **grade drops**, **scan fails**. The first full scan of a project is a baseline and sends nothing. Alerts
fire for uploads and Git scans alike. Each channel has a **Test** button and a log of its last 50 deliveries (status, HTTP
code, a short error - never the response body); a channel that exceeds `NOTIFY_MAX_PER_HOUR` logs the rest as skipped.

Verify a webhook in your receiver by recomputing `HMAC-SHA256(secret, raw body)` and comparing in constant time.

## Scaling and limits

By default one process does everything: it serves the API and runs `SCAN_WORKERS` scans at a time. A 300k-LOC project
analyses in roughly 25 s on one core, so scan throughput is bounded by CPU. To go beyond one machine, or to run several API
replicas for availability, split the roles:

```
API replicas (any number)     SECURESCAN_SCAN_EXECUTOR=external   SECURESCAN_RATE_LIMIT_BACKEND=redis|database
Scan workers (any number)     securescan-worker                   (same database, same sources directory)
```

**What the replicas must share**

| Shared thing | Why | How |
|---|---|---|
| the **database** | it *is* the work queue, and holds all state | PostgreSQL (SQLite cannot be shared between hosts) |
| the **sources directory** (`DATA_DIR/sources`) | the API writes uploaded code there, workers read it, the code viewer reads it | a volume that every API and worker container mounts (NFS, EFS, a named volume on one host). Git scans clone *inside the worker*, but the viewer still needs the files |
| the **rate-limit store** | otherwise each replica counts separately and a limit is `N x` as generous | `RATE_LIMIT_BACKEND=database` needs nothing extra (one small upsert per limited request); `redis` is faster and keeps that traffic off the database |

**How the queue works.** A scan is a row with status `queued`. A worker *claims* it with one conditional `UPDATE` (exactly
one wins, on SQLite and PostgreSQL alike), which also gives it a **lease** that a heartbeat renews every third of
`SCAN_LEASE_SECONDS`. If the worker dies, the lease runs out and any worker's reaper puts the scan back in the queue - up to
`SCAN_MAX_ATTEMPTS` starts, then it is marked failed (and the alert channels hear about it). A worker that was only
*presumed* dead (a long pause) can come back, but it can no longer write results for a scan someone else has taken. Cancelling
sets a flag in the database that the running worker notices at its next heartbeat, so it works from any replica.

**Running workers.** `securescan-worker` (or `python -m securescan_server.worker_main`); `--exit-when-idle` drains the queue
once and exits. On SIGTERM a worker stops taking scans, lets the running ones finish for `WORKER_GRACE_SECONDS`, then hands
what is left back to the queue - give the container a stop grace period a little longer than that. With Docker Compose:

```
SECURESCAN_SCAN_EXECUTOR=external SECURESCAN_RATE_LIMIT_BACKEND=redis SECURESCAN_REDIS_URL=redis://redis:6379/0 \
  docker compose --profile scale up --scale worker=3
```

(the compose file publishes one API port; to run several API replicas put them behind your load balancer or use an orchestrator).
Only the API container applies migrations; workers set `SECURESCAN_SKIP_MIGRATIONS=1`.

**Watching it.** `/metrics` on any API replica reports `securescan_queue_depth`, `securescan_queue_oldest_seconds` and
`securescan_scans_running` from the database; alert when the oldest queued scan keeps getting older (no workers, or too few).
Workers can expose their own metrics with `WORKER_METRICS_PORT`.

**Limits of this design.** One shared database is still a single point of failure; claims scan the queue oldest-first with no
per-project fairness (one project can fill the queue - `MAX_ACTIVE_SCANS_PER_PROJECT` and the quotas bound that); rate limits
fail open if their store is down (set `RATE_LIMIT_FAIL_OPEN=false` to fail closed); the database limiter supports SQLite and
PostgreSQL only.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Container exits immediately with code 64 | `SECURESCAN_SECRET_KEY` is missing |
| "waiting for the database" in the log | PostgreSQL is not reachable / wrong `DATABASE_URL` |
| Login works but the session is lost on reload | `COOKIE_SECURE=true` over plain HTTP (the browser drops the cookie) |
| Scan stays `failed` with "time limit" | raise `SCAN_TIMEOUT_SECONDS` or exclude generated code (`exclude` in the project settings) |
| Many `could not be analysed` diagnostics | Python 2 code or files with syntax errors are skipped, not fatal |
| AI buttons return 503 | provider unreachable/rate-limited; the message says which |
| 429 on login | rate limit hit (`Retry-After` header) |
