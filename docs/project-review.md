# Project review and audit resolution

This document tracks the findings from the initial project review and full security/reliability audit, along with their resolutions.

## Resolved high-priority issues

### 1. Keep unresolved findings open when a rescan cannot analyze their file — **Resolved**

- **Root cause:** `src/securescan_server/service.py` previously marked any finding absent from a later scan as `fixed` without checking whether its file (or any file in its cross-file taint trace) had failed to parse or been skipped, or whether a global analysis abort occurred.
- **Fix:**
  - Added `incomplete_analysis()` in `src/securescan_server/service.py` to identify skipped/unparsed files and global analysis aborts (ignoring post-scan commit-status notes).
  - Updated `ingest_result()` to inspect full diagnostics before truncation, preserve unresolved active findings whose source or trace files could not be analyzed, mark findings in cleanly analyzed files as fixed, avoid false "new" markers when an unparsed file later parses cleanly, and preserve accurate `from_status` values (e.g. `confirmed` -> `fixed`) in `TriageEvent`.
  - Exposed `incomplete: bool` on `ScanDetail` (`src/securescan_server/schemas.py`, `src/securescan_server/routes/scans.py`) and surfaced incomplete-analysis warnings in the scan page (`web/src/api/types.ts`, `web/src/pages/ScanPage.tsx`).
- **Regression tests:** `tests/server/test_regressions.py::TestIncompleteRescanLifecycle`.

### 2. Apply the active-scan limit to ZIP uploads with concurrent-safe admission — **Resolved**

- **Root cause:** `src/securescan_server/routes/projects.py` checked the daily scan quota but bypassed `max_active_scans_per_project`, and concurrent submissions across upload and repository paths were not serialized against the limit.
- **Fix:**
  - Centralized `check_active_scan_limit()`, `check_scan_admission()`, and serialized `admit_scan()` in `src/securescan_server/quota.py` (using deterministic row locks on PostgreSQL and serialized write-lock acquisition on SQLite).
  - Enforced the active-scan limit in `create_scan()` (`src/securescan_server/routes/projects.py`) **before** streaming or extracting uploads, extracted into temporary storage, and moved sources into `sources_dir/<scan_id>` atomically inside `admit_scan()` before commit.
  - Shared `admit_scan()` with `queue_git_scan()` (`src/securescan_server/routes/repository.py`) for both manual repository scans and push webhooks.
- **Regression tests:** `tests/server/test_regressions.py::TestScanAdmissionLimits` (including concurrent mixed upload/repository submissions and concurrent daily quota checks).

### 3. Share the generated development key with credential encryption — **Resolved**

- **Root cause:** `Settings.ensure_secret()` in `src/securescan_server/config.py` returned the generated `.dev_secret` key without assigning it back to `self.secret_key`, and `worker_main.py` did not call `ensure_secret()` on startup. As a result, sealing/unsealing repository access tokens failed in development mode when `SECURESCAN_SECRET_KEY` was unset.
- **Fix:**
  - Updated `Settings.ensure_secret()` to persist and assign the resolved key onto `self.secret_key` (with exclusive file creation to avoid startup races and `0o600` permissions on POSIX).
  - Resolved `settings.ensure_secret()` early during startup in `src/securescan_server/main.py` (before allocating DB/executor resources) and `src/securescan_server/worker_main.py`, and ensured `routes/repository.py`, `worker.py`, and `statuses.py` all read via `ensure_secret()`. Production continues to require an explicit key of at least 32 characters.
- **Regression tests:** `tests/server/test_regressions.py::TestGeneratedDevSecretSharing` (covers private repository setup, server restart key reuse, and external worker/status reporter decryption).

## Additional audit and quality fixes

- **GitLab token scrubbing (`src/securescan_server/gitsource.py`):** `_scrub()` now scrubs both GitHub (`x-access-token:<token>`) and GitLab (`oauth2:<token>`) Base64 Basic-auth headers in addition to the raw token.
- **CSV export formula hardening (`src/securescan_server/routes/scans.py`):** Applied `_csv_safe()` to finding `file` and `title` columns as well as `message` to prevent spreadsheet formula injection from untrusted repository filenames.
- **Input validation & race hygiene (`src/securescan_server/schemas.py`, `src/securescan_server/routes/auth.py`):** Rejected whitespace-only project names on `PATCH /api/projects/{id}` and mapped concurrent duplicate-email `IntegrityError` on `/api/auth/register` cleanly to HTTP 409.
- **Frontend production dependencies (`web/package-lock.json`):** Applied non-breaking `npm audit fix` to remediate two high-severity `react-router` advisories (`npm audit --omit=dev` now reports 0 vulnerabilities).
- **Windows Bash test probing & SQLite connection cleanup (`src/securescan_server/main.py`, `worker.py`, `notify.py`, `statuses.py`, `tests/engine/test_action.py`, `tests/server/test_workers.py`, `tests/server/test_migrations.py`, `tests/server/test_sso.py`):** Verified candidate `bash` executables before running GitHub Action script tests (falling back to Git Bash on Windows and skipping cleanly only when no working bash exists), drained background executor/notifier/reporter pools before `db.dispose()` on shutdown, and disposed test SQLAlchemy engines to eliminate all SQLite `ResourceWarning`s.
- **Documentation (`README.md`):** Fixed the malformed `\n` line break in the single-container Docker example command.
