# REST API

Base path `/api`. The machine-readable contract is [`openapi.json`](openapi.json) (also served at `/api/docs` outside
production). All bodies are JSON except the scan upload (`multipart/form-data`) and exports.

## Conventions

* **Auth**: `Authorization: Bearer <access token>`. Obtain it from `/auth/login` or `/auth/register`; renew it with
  `/auth/refresh` (httpOnly cookie + `X-Requested-With: securescan`).
* **Errors** always look like

  ```json
  {"error": {"code": "validation_error", "message": "request validation failed", "request_id": "…",
             "fields": [{"field": "email", "message": "invalid e-mail address"}]}}
  ```

  `code` ∈ `unauthorized, forbidden, not_found, conflict, payload_too_large, unprocessable, validation_error,
  rate_limited, unavailable, internal_error`. Submitted values are never echoed back in validation errors.
* **Ownership**: resources of other users are indistinguishable from missing ones (`404`). Admins can see all projects.
* **Correlation**: every response carries `X-Request-ID` (a valid client-supplied one is honoured).
* **Rate limits**: auth endpoints (per client IP + e-mail), playground (30/min), AI (20/min), verify (10/min). `429`
  responses include `Retry-After`.
* **Pagination**: `limit` (≤ 200) and `offset`; list responses are `{items, total, limit, offset}`.

## Endpoints

| Method & path | Purpose |
|---|---|
| `POST /auth/register` | create an account (the very first account becomes admin); returns a token pair |
| `POST /auth/login` | sign in |
| `GET /auth/config` | public: whether password sign-in / registration are on, and the single sign-on button (`sso.enabled`, `label`, `login_url`) |
| `GET /auth/oidc/login?return_to=/path` | start single sign-on: `302` to the identity provider (sets the short-lived `ss_oidc` state cookie); only a relative `return_to` is honoured |
| `GET /auth/oidc/callback` | where the provider sends the browser back: verifies state and the ID token, then `302` to `return_to` with the normal refresh cookie set - or to `/login?sso_error=<code>` |
| `POST /auth/refresh` | rotate the refresh cookie, return a new access token |
| `POST /auth/logout` | revoke the refresh token |
| `GET /auth/me` | current user |
| `GET /projects` · `POST /projects` | list (with latest scan, grade, active counts) · create |
| `GET/PATCH/DELETE /projects/{id}` | read · update (name, description, AI opt-in, scan settings) · delete with all data |
| `GET /projects/{id}/scans` | scan history |
| `POST /projects/{id}/scans` | upload a ZIP (`file`, optional `label`, `audit`) → `202` + scan in `queued` state |
| `PUT/GET/DELETE /projects/{id}/repository` | connect a Git repository (`{url, branch?, token?, report_status?, status_fail_on?}`; `https` only, validated) · read it · disconnect. The first `PUT` returns the webhook secret **once**. `token` is write-only (omitted: keep, `""`: remove); the response says only `has_token` |
| `POST /projects/{id}/repository/webhook-secret` | rotate the webhook secret (returned once) |
| `POST /projects/{id}/scans/repository` | clone the repository (shallow) and scan it: `{branch?, audit?}` → `202`; `409` if none is connected, `429` when the project already has too many active scans |
| `POST /webhooks/{project_id}` | **no bearer token**: GitHub (`X-Hub-Signature-256`, HMAC-SHA256 of the body) or GitLab (`X-Gitlab-Token`) push events. A push to the configured branch (or the repository's default branch) queues a scan; `ping` answers `pong`; other events, branches, tags, branch deletions and already-scanned commits are acknowledged and ignored |
| `GET/POST /projects/{id}/notifications` | list alert channels (and whether e-mail is available) · add one: `{kind: slack\|webhook\|email, target, name, triggers[], min_severity}`. A webhook's signing `secret` is returned once; a URL is never returned, only its host |
| `PATCH/DELETE /notifications/{id}` | change name, target, triggers, minimum severity, `enabled` · remove |
| `POST /notifications/{id}/test` | send a test message now and return the delivery result (10 per minute per user) |
| `POST /notifications/{id}/secret` · `GET /notifications/{id}/deliveries` | rotate a webhook's signing secret · the last 50 delivery attempts |
| `GET/POST /projects/{id}/members` | list the team (owner first, plus the caller's `your_role`) · add an existing account by e-mail with a role `viewer\|developer\|maintainer` (maintainer; 30 per hour) |
| `PATCH/DELETE /projects/{id}/members/{user_id}` | change a role · remove a member (maintainer); anyone can remove themselves to leave |
| `GET /quota` | the caller's usage against the project and scan quotas (`limit` 0 = unlimited) |
| `GET /projects/{id}/fixed` | findings that disappeared, with first-seen/fixed timestamps |
| `GET /scans/{id}` | status, stats, severity counts, grade, new/fixed deltas, diagnostics |
| `POST /scans/{id}/cancel` · `DELETE /scans/{id}` | cancel a running scan · delete a finished one |
| `GET /scans/{id}/findings` | filter & search: `severity[]`, `status[]`, `rule[]`, `category`, `file`, `q`, `new_only`, `sort=priority\|severity\|file\|rule` |
| `GET /scans/{id}/files` | files with active findings and counts (file tree) |
| `GET /scans/{id}/source?path=` | source of a scanned file with finding annotations (path-validated) |
| `GET /scans/{id}/export?format=sarif\|json\|csv` | download results (CSV cells are formula-injection safe) |
| `GET /findings/{id}` | full detail: trace, priority factors, triage history, AI explanation |
| `POST /findings/{id}/triage` | `{status: open\|confirmed\|false_positive\|accepted_risk\|fixed, note}` |
| `POST /findings/{id}/explain` | AI explanation + suggested fix (cached; `{"regenerate": true}` to refresh) |
| `POST /findings/{id}/verify-fix` | apply the suggested fix in memory and re-scan the project |
| `GET /rules`, `GET /rules/{id\|name}` | rule catalogue |
| `POST /playground/scan` | scan a snippet without persisting anything |
| `GET /dashboard` | aggregate posture across the user's projects |
| `GET /healthz`, `GET /readyz`, `GET /metrics` | liveness, readiness (checks the DB), Prometheus metrics (optional bearer token) |

## Roles

Every project has one **owner** (its creator) and any number of **members**. A request needs a minimum role on the project; a
caller with *no* access gets `404` (a project's existence is not revealed), a member whose role is too low gets `403` with
the role that is needed. Platform admins act as owners everywhere.

| Role | Can |
|---|---|
| **viewer** | read the project, scans, findings, data flow, source and exports; see the team |
| **developer** | + upload ZIPs, scan the repository, cancel scans, triage findings, AI explanations and fix verification |
| **maintainer** | + project settings, repository and webhook, alert channels, members, delete scans |
| **owner** | + delete the project (only the creator; ownership cannot be granted or transferred yet) |

Quotas (`QUOTA_MAX_PROJECTS`, `QUOTA_MAX_SCANS_PER_DAY`) are charged to the project **owner**: `403` when an account owns too
many projects, `429` with `Retry-After` when a project owner's projects reached the daily scan limit (collaborators' scans
and webhook-triggered scans count too).

## Upload limits

| Limit | Default | Setting |
|---|---|---|
| Archive size | 25 MB | `SECURESCAN_MAX_UPLOAD_MB` |
| Extracted size | 200 MB | `SECURESCAN_MAX_EXTRACTED_MB` |
| Analysable files | 10 000 | `SECURESCAN_MAX_ARCHIVE_FILES` |
| Scan wall-clock | 300 s | `SECURESCAN_SCAN_TIMEOUT_SECONDS` |

Only `.py` files and OpenAPI/Swagger specs are extracted; everything else in the archive is ignored.

## Example

```bash
TOKEN=$(curl -s localhost:8000/api/auth/login -H 'Content-Type: application/json' \
        -d '{"email":"me@example.com","password":"…"}' | jq -r .access_token)

PID=$(curl -s localhost:8000/api/projects -H "Authorization: Bearer $TOKEN" \
        -H 'Content-Type: application/json' -d '{"name":"payments"}' | jq -r .id)

SCAN=$(curl -s localhost:8000/api/projects/$PID/scans -H "Authorization: Bearer $TOKEN" \
        -F file=@repo.zip -F label=main | jq -r .id)

# poll until status == completed, then download SARIF
curl -s localhost:8000/api/scans/$SCAN -H "Authorization: Bearer $TOKEN" | jq .status
curl -sOJ "localhost:8000/api/scans/$SCAN/export?format=sarif" -H "Authorization: Bearer $TOKEN"
```
