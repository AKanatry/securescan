# GitHub Action

SecureScan ships as a GitHub Action that reviews a pull request the way a colleague would: inline annotations on the
lines that matter, a summary on the run page, and a check that fails only for problems **the change introduces**.

```yaml
# .github/workflows/securescan.yml
name: SecureScan
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  securescan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0            # lets the action diff against the pull request's base commit
      - uses: OWNER/securescan@v0.1.0   # replace OWNER with the account that hosts this repository
        with:
          fail-on: high
```

That is the whole setup: no token, no secrets, no `pip install`. The engine ships inside the action, so the version of
the analysis always matches the ref you pinned.

## What you get

**Inline annotations.** Each finding appears on its line in the *Files changed* tab and in the checks list, titled with
the rule (`SS001 SQL injection`), with the message, where the untrusted input enters, and how to fix it. Critical and
high are errors, medium is a warning, low and info are notices.

**A job summary.** The run page shows the verdict, counts by severity, a table of findings with links to the exact
lines, and how many entry points the project exposes.

**Diff-aware gating.** On a pull request, the whole project is still analysed (taint analysis needs it), but a finding
is *in scope* only when it, **or any step of its data-flow trace**, sits on a line the pull request added or modified.
So a pull request that introduces a new untrusted source feeding an old, unchanged sink is flagged, while a legacy
codebase with existing findings does not fail every unrelated pull request. Findings outside the change are counted in
the summary ("12 pre-existing finding(s) … not counted") but never block.

On `push` and other events there is no base to compare with, so every finding in the project counts.

**Outputs** for later steps: `findings`, `blocking`, `total`, `pre-existing`, `diff-aware`, `sarif`.

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | Directory to scan, relative to the repository root. |
| `fail-on` | `high` | Fail when an in-scope finding is at or above this severity (`info` … `critical`). |
| `diff` | `auto` | `auto` judges only the pull request's changes; `false` reports the whole project. |
| `min-severity` | | Hide findings below this severity. |
| `min-confidence` | | Hide findings below this confidence. |
| `audit` | `false` | Include low-confidence, speculative findings. |
| `config` | | Path to a `.securescan.yml` (default: discovered in `path`). |
| `baseline` | | Baseline file of accepted findings to ignore. |
| `exclude` | | Globs to exclude, one per line. |
| `disable` | | Rule ids or names to disable, one per line. |
| `max-annotations` | `10` | Annotations per level. GitHub renders at most 10 per level and step. |
| `upload-sarif` | `false` | Also upload the full report to code scanning (see below). |
| `python-version` | `3.12` | Python used to run the analysis. The scanned code is never executed. |

```yaml
- uses: OWNER/securescan@v0.1.0
  with:
    path: backend
    fail-on: medium
    exclude: |
      **/migrations/**
      **/generated/**
    disable: |
      SS034
```

## Code scanning (optional)

Annotations are capped by GitHub (10 per level per step), so a large change may have more findings than annotations;
the summary says how many were omitted. To browse everything, with data-flow paths, in the **Security** tab:

```yaml
permissions:
  contents: read
  security-events: write        # required by upload-sarif
steps:
  - uses: actions/checkout@v4
    with: { fetch-depth: 0 }
  - uses: OWNER/securescan@v0.1.0
    with:
      upload-sarif: "true"
```

The uploaded report always contains **every** finding in the project, not just the in-scope ones; code scanning does
its own pull-request comparison. Code scanning on private repositories needs GitHub Advanced Security. The report is
uploaded even when the gate fails.

## Behaviour worth knowing

- **Shallow checkouts.** `actions/checkout` fetches one commit by default. The action first tries to fetch the base
  commit itself; if that fails it prints a `::warning` and falls back to reporting every finding, so a misconfigured
  workflow degrades to the stricter behaviour rather than silently passing. Use `fetch-depth: 0` to avoid this.
- **Forks.** Pull requests from forks get a read-only token. This action needs no write permission for annotations or
  the summary, so it works on forks (SARIF upload does not).
- **`pull_request_target`.** Avoid checking out untrusted pull-request code there. SecureScan only parses source and
  never executes it, but the rest of the workflow might.
- **Inputs are not interpolated into shell.** They reach the script through environment variables only, so a branch
  name or input value such as `$(rm -rf ~)` is data, not code. A test enforces this for every `run:` step.
- **Paths.** Annotation paths are made repository-relative from `path`, so scanning `backend` annotates
  `backend/app/views.py`.

## Running the same thing locally

The action is a thin wrapper over a CLI subcommand, so you can reproduce a run:

```bash
securescan ci backend --diff-base origin/main --fail-on high --sarif-out out.sarif
```

Outside GitHub Actions the annotation lines print to stdout, and the summary and outputs are written only when
`GITHUB_STEP_SUMMARY` and `GITHUB_OUTPUT` are set.

## Testing

`tests/engine/test_ci.py` covers diff parsing, trace-aware scoping, annotation escaping and caps, and complete runs
against real temporary git repositories (including a shallow base, a hostile `--diff-base` value, and a subdirectory
scan). `tests/engine/test_action.py` validates `action.yml` and executes its real `Scan` script under bash with the
inputs resolved from the file. The repository's own CI also runs the action (`uses: ./`) on `src` and checks that it
fails on the vulnerable benchmark corpus. What has not been exercised is GitHub's own rendering of the annotations;
the workflow-command syntax follows GitHub's documented format.
