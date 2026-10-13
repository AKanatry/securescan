# Security model

SecureScan analyses *untrusted* source code on behalf of authenticated users, so the platform is itself a security
product that must be secure. This document lists the assets, trust boundaries, threats and the controls that mitigate
them, with the tests that pin each control down.

## Assets and trust boundaries

| Asset | Why it matters |
|---|---|
| Uploaded source code (and findings derived from it) | customers' intellectual property; may contain secrets |
| Credentials / tokens (passwords, JWT secret, AI key) | account takeover; spend on the AI provider |
| Server availability and host integrity | scans run on the server |
| Triage decisions / audit trail | integrity of the security record |

```
 browser ──HTTPS──▶ API ──▶ DB                 untrusted: every upload, every request field, the
                     │                                      contents of every analysed file, AI output
                     ├──▶ scan subprocess ─▶ sources dir    trusted: server config, the rule YAML shipped
                     └──▶ AI provider (optional, opt-in)               with the package
```

## Threats and controls

| # | Threat | Control | Test |
|---|---|---|---|
| 1 | **Zip slip / path traversal in an archive** (`../x`, absolute, `C:\`, backslash tricks) | every entry normalised and re-checked against the resolved extraction root; offending archives are rejected | `test_security.py::TestUploadHardening::test_zip_slip_is_rejected` |
| 2 | **Zip bomb / disk exhaustion** | limits enforced on the *streamed* bytes (not on the sizes the archive declares), per-entry compression-ratio cap, entry-count cap, only `.py`/OpenAPI files are written | `…test_decompression_bomb_is_stopped`, `…test_only_analysable_files_are_extracted` |
| 3 | **Symlink entries** pointing outside the tree | symlink entries are skipped; source reads refuse symlinks | `…test_symlink_entries_are_skipped` |
| 4 | **Hostile source code** (deep nesting, huge literals, endless loops in analysis, NUL bytes, Python 2) | code is only parsed, never executed; the engine runs in a child process with a wall-clock limit (+ memory limit on POSIX); `RecursionError`/syntax errors become diagnostics, one function's failure never aborts the scan | `test_scan_timeout_marks_scan_failed`, `test_syntax_error_files_do_not_fail_the_scan` |
| 5 | **Broken access control** (horizontal/IDOR and vertical privilege escalation) | every project/scan/finding/channel lookup goes through one function (`project_access`) that checks membership **and** the role the action needs; no access is `404`, too low a role is `403`; nothing grants ownership, and a maintainer cannot change or remove the owner; tested across every endpoint for every role | `TestTenantIsolation`, `test_members.py::TestRoleMatrix` |
| 6 | **Credential stuffing / brute force** | scrypt hashing; per-(IP, e-mail) sliding-window limiter; identical errors and equalised timing for unknown accounts | `test_bad_credentials_are_indistinguishable`, `test_login_rate_limit` |
| 7 | **Token theft / replay** | 30-min access tokens held only in memory; refresh tokens `httpOnly`, `SameSite=Strict`, rotated, server-side revocable; replay of a rotated token revokes the family; token *type* is verified (an access token is not a refresh token) | `test_refresh_rotation_and_csrf_header`, `test_access_token_cannot_be_used_as_refresh_and_vice_versa` |
| 8 | **CSRF** | bearer tokens are not ambient credentials; the only cookie-authenticated endpoints require a non-simple header | `…csrf_header` |
| 9 | **XSS in the UI** | React text nodes everywhere; code is tokenised and rendered as text; no `dangerouslySetInnerHTML`; strict CSP (`script-src 'self'`, no inline scripts); `X-Frame-Options: DENY` | `components.test.tsx` (labels and code are not parsed as HTML), CSP verified in e2e |
| 10 | **CSV formula injection** in exports | cells starting with `= + - @` are prefixed | `routes/scans.py::_csv_safe` |
| 11 | **Secrets leaking from scanned code** | reports and snippets carry *masked* values; AI prompts are redacted (`ai/redact.py`) before leaving the server | `TestRedaction` |
| 12 | **Prompt injection via analysed code** | the model is told that `<untrusted_code>` is data; its output is schema-constrained, length-clamped, and a proposed fix must lie inside the shown window; **no output is ever executed**, and a fix is only called *verified* if the deterministic engine agrees | `TestExplanationValidation`, `TestAnthropicProvider` |
| 13 | **Data exfiltration to the AI provider** | the remote provider is used only if the server is configured for it **and** the project opted in; the built-in provider needs no network | `test_ai_requires_project_opt_in_for_remote_providers` |
| 14 | **Misconfiguration in production** | the server refuses to start without a ≥ 32-char `SECURESCAN_SECRET_KEY`; docs/OpenAPI disabled; HSTS; secure cookies; CORS allow-list | `TestSettings` |
| 15 | **Information disclosure through errors** | uniform error envelope; unhandled exceptions are logged with a request id and returned as a generic `500`; validation errors never echo input | `test_invalid_email_rejected_without_echoing_input` |
| 16 | **Dependency / supply-chain risk** | few direct dependencies; Dependabot; `pip-audit` and `npm audit` in CI; non-root, read-only-rootfs container with all capabilities dropped | `ci.yml`, `docker-compose.yml` |
| 17 | **Race conditions in state changes** | session exit runs *before* the response is sent (`scope="function"`), covered by a real-socket test; triage updates and audit events share a transaction | `test_real_server.py` |
| 27 | **Account enumeration through invitations** | adding a member reveals whether an e-mail has an active account, so it needs the maintainer role and is limited to 30 per hour per user | `test_inviting_is_rate_limited` |
| 28 | **Quota evasion / resource exhaustion by one tenant** | project and daily-scan quotas are charged to the *owner* (members cannot add capacity), also for webhook- and repository-triggered scans; `429` carries `Retry-After`; a cap on active scans per project and on members | `TestQuotas` |
| 29 | **Forged or replayed single sign-on logins** | authorization-code flow with PKCE (S256), a `state` bound to the browser by a signed `HttpOnly` cookie (`SameSite=Lax`, 10 minutes, cleared after use) and a `nonce` bound to the ID token; the ID token's signature is verified against the provider's JWKS with an **allow-list of asymmetric algorithms** (no `none`, no HMAC: no algorithm confusion), `iss`, `aud` (and `azp` when there are several) and `exp`/`iat` are enforced; discovery must name the configured issuer (mix-up); the JWKS is cached and an unknown key id triggers at most one refetch a minute | `test_sso.py` (mutation-checked: disabling any one of the checks fails a test) |
| 30 | **Account takeover through SSO linking** ("pre-hijacking") | identities are matched by `(issuer, subject)`; linking to an existing account needs `email_verified` and **discards that account's password and revokes its sessions**, so a password chosen by someone who never proved they own the address stops working; an address already linked to another identity is refused; deactivated accounts and (re-checked at each sign-in) disallowed domains cannot sign in; SSO-only accounts have an unusable password hash | `TestLinkingExistingAccounts`, `TestAccountRules` |
| 31 | **Open redirect via the post-login path** | `return_to` must be a path on this site (no `//`, no backslash, no scheme, no control characters, bounded length); it travels inside the signed state cookie | `TestReturnTo` |
| 32 | **Two workers (or a returning "dead" worker) corrupting a scan** | claims, requeues and results are conditional updates keyed on the worker id and status, so exactly one owner can write; a worker that lost its lease discards its result; the number of attempts is bounded | `test_workers.py` (mutation-checked) |
| 33 | **Rate limits bypassed by running several replicas, or by a store failure** | a shared limiter (database or Redis) with atomic counters; keys are shortened to fit the column, because over-long attacker-controlled keys (the e-mail of a login attempt) would otherwise fail the insert and, failing open, skip the limit; `RATE_LIMIT_FAIL_OPEN=false` fails closed | `test_ratelimit.py` (mutation-checked) |
| 18 | **Metrics exposure** | optional bearer token for `/metrics` | `test_metrics_endpoint_can_be_protected_with_a_token` |
| 23 | **SSRF through an alert webhook URL** | same rules as repository URLs (https only, no credentials, canonical IPs, public addresses only, optional allow-list), and the request is **pinned to the addresses that were just validated** - the connection goes to that IP while TLS still checks the host name - so DNS rebinding between check and send cannot redirect it; redirects are never followed; responses are size-capped and never stored | `test_notifications.py::TestNetguard`, `TestChannelApi`, `TestDeliveryDiscipline` |
| 24 | **The server as a spam relay / harassment tool** | e-mail goes only to the project owner's own address (a recipient in the request is ignored); per-channel hourly cap; channel cap per project; the test endpoint is rate-limited | `TestEmail`, `test_hourly_cap_skips_and_records_it` |
| 25 | **Injection through message content** (finding titles, project names are attacker-influenced) | Slack text is escaped (`& < >`) so a title cannot ping `@channel` or forge links; e-mail subjects are collapsed to one line (no header injection); webhook bodies are JSON | `TestRendering` |
| 26 | **Secret exposure through the API** | a Slack/webhook URL often carries a token, so only its host is ever returned; a signing secret is shown once and can be rotated | `test_crud_and_masking`, `TestSigning` |
| 19 | **SSRF through the repository URL** (cloud metadata, loopback, internal services) | `https` only, no embedded credentials; the host must resolve **only** to public addresses (checked when it is configured and again before every clone, IPv4-mapped IPv6 included); optional host allow-list; redirects disabled in git | `test_repository.py::TestUrlValidation` |
| 20 | **Argument / command injection into `git`** (`--upload-pack=…`, `-oProxyCommand=…`) | no shell; URL and branch validated by a strict grammar and passed after `--`/`--branch`; a branch from a webhook payload is validated again; scrubbed environment (no system/user git config, no prompts) | `TestUrlValidation`, `TestBranch`, `TestFetch::test_invalid_branch_never_reaches_git` |
| 21 | **Hostile repository content** (hooks, symlinks, submodules, huge trees) | shallow clone with `core.symlinks=false`, no submodules, no tags; hooks are never installed by a clone and nothing in the clone is executed; only analysable files are copied out, no symlinks, under the upload's count/size limits; the clone is deleted; hard timeout, killable on cancel | `TestFetch` |
| 29 | **Leaking a repository token** (process list, logs, URLs, redirects, error messages, API responses, other hosts) | it is sent to `git` only as `GIT_CONFIG_*` environment variables holding an `http.<scheme>://<host>/.extraHeader` scoped to the validated host - never in the URL or the command line, not on disk; redirects are refused; git's messages are scrubbed of it; the API returns only `has_token`; it is sealed with a key derived from the server secret; a stored token that cannot be decrypted fails the scan with an explanation instead of falling back to anonymous access | `test_statuses.py::TestAuthenticatedClone`, `TestRepositoryApi`, `TestSecretBox` |
| 30 | **The commit-status call as an SSRF / token-exfiltration channel** | the API base is derived from the repository URL (github.com, GitHub Enterprise `/api/v3`, GitLab `/api/v4`) or set by the operator, and goes through the same `netguard` as alerts: public addresses only unless allowed, connection pinned to the validated address, no redirects, size-capped response; the token goes only to that host; refusals are shown as "the token was rejected / may not write commit statuses", never with the token | `TestReporting` |
| 22 | **Forged or replayed webhooks** | HMAC-SHA256 / shared-token verified in constant time **before** the payload is parsed; secret per project (random, rotatable, cleared on disconnect); body capped at 1 MB; per-project rate limit; commits already scanned are not queued again; a cap on active scans per project | `TestWebhook` |

## What the platform does *not* protect against

* A malicious **administrator** (admins can read every project).
* A malicious **maintainer** of a project: they can read it, change its settings and alerts (including pointing alerts and the
  repository at other allowed hosts) and remove other members. Grant maintainer only to people you trust with the project.
* Project ownership cannot be transferred. Single sign-on has no provider-initiated logout or group/role mapping: access to
  projects is still managed inside SecureScan, and deprovisioning a person at the provider does not end an existing
  SecureScan session (refresh tokens last `REFRESH_TOKEN_DAYS`; deactivate the account to cut it immediately).
* Compromise of the host or database.
* The scan sandbox is process isolation with timeouts, **not** a container/VM boundary. Parsing untrusted Python is
  safe by construction (nothing is executed), but if you analyse hostile code at scale, run workers in a dedicated,
  network-less container.
* **DNS rebinding between the URL check and git's own lookup.** The check narrows the window but cannot close it; for
  strict environments set `SECURESCAN_GIT_ALLOWED_HOSTS` (and/or an egress proxy/firewall rule for the workers).
* **Workers are trusted as much as the API**: they share the database credentials and the sources directory, and they run the
  engine on uploaded code (parsing only; scans execute in a child process with a time limit). Isolate worker hosts from the
  network as far as the Git integration allows, or run them with `SECURESCAN_GIT_ENABLED=false`.
* Alert delivery is best effort: a down receiver loses the message after one retry (the failure is logged and shown on the
  channel). The generic webhook's signing secret, like the Git webhook secret, is stored in clear text in the database.
* Repository **access tokens** (private repositories, commit statuses) are encrypted at rest with a key derived from
  `SECURESCAN_SECRET_KEY` (Fernet: AES + HMAC, random IV) and are never returned by the API, not even as ciphertext; a database
  dump alone does not reveal them, but a dump together with the secret key does, and rotating the secret key makes stored
  tokens unreadable (they must be entered again; scans then fail with a message saying so). Give the token the least
  privilege that works: read access to the repository's code, plus *Commit statuses: write* if statuses are reported. The
  per-project **webhook secret** is still stored in clear text (verifying an HMAC needs the raw value), so treat the database
  as sensitive; it is shown to the owner once and is revoked by rotating or disconnecting.
* Denial of service by many large concurrent uploads is mitigated by size limits and a bounded worker pool, not by
  per-tenant quotas (a roadmap item).

## Hardening checklist for production

- [ ] `SECURESCAN_ENVIRONMENT=production` with a random `SECURESCAN_SECRET_KEY` (≥ 32 chars)
- [ ] Terminate TLS in front (set `SECURESCAN_COOKIE_SECURE=true`, `SECURESCAN_TRUSTED_PROXIES=true` only if the proxy sets `X-Forwarded-For`)
- [ ] `SECURESCAN_CORS_ORIGINS` limited to your UI origin(s)
- [ ] `SECURESCAN_REGISTRATION_OPEN=false` after creating the admin (or front the service with SSO)
- [ ] `SECURESCAN_METRICS_TOKEN` set (or `/metrics` blocked at the proxy)
- [ ] `SECURESCAN_NOTIFY_ALLOWED_HOSTS` set to your chat/incident hosts (e.g. `hooks.slack.com`)
- [ ] `SECURESCAN_GIT_ALLOWED_HOSTS` set to the Git hosts you use (e.g. `github.com`), `PUBLIC_BASE_URL` set
- [ ] PostgreSQL with a dedicated least-privilege role; backups for DB and `/data`
- [ ] Regular image rebuilds (Dependabot PRs) and a log pipeline on the JSON logs

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md).
