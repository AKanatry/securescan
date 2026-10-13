# Using the SecureScan CLI

```bash
pip install -e .                                  # or: pip install securescan
securescan scan PATH [PATH ...] [options]
securescan rules                                  # the rule catalogue
securescan explain SS001                          # one rule: description, CWE, fix
```

## Options

| Option | Meaning |
|---|---|
| `-f text\|json\|sarif` | report format (default `text`) |
| `-o FILE` | write the report to a file (no colour codes) |
| `-c FILE` | configuration file (default: `.securescan.yml` in the first scan root) |
| `--fail-on LEVEL` | exit with status 1 if a finding at or above `info\|low\|medium\|high\|critical` exists (default `high`) |
| `--min-severity`, `--min-confidence` | hide findings below a threshold |
| `--exclude GLOB` | exclude paths (repeatable; `**` supported) |
| `--disable RULE` | disable a rule by id or name (repeatable) |
| `--rules FILE` | additional taint rules (YAML, repeatable) - see [analysis.md](analysis.md#10-extending-the-model) |
| `--audit` | also report speculative findings (see below) |
| `--baseline FILE` / `--write-baseline FILE` | ignore previously accepted findings / record the current ones |
| `--no-trace` | omit data-flow traces from the text report |

Exit status: `0` clean (below `--fail-on`), `1` findings at/above the threshold, `2` usage or configuration error.

## Reading a finding

```
 CRITICAL  OS command injection  SS002 CWE-78 confidence:high
  app/views.py:23:5
  Untrusted input: `flask.request.args` (http) reaches `os.system` without being sanitised for os command injection
  > os.system("ping -c1 " + host)
  data flow:
    1. app/views.py:22  Untrusted input: `flask.request.args` (http)
    2. app/views.py:23  Reaches `os.system` (command-injection)
  fix: Avoid the shell: pass an argument list to subprocess without shell=True, ...
```

The data flow lists every hop: the source, assignments, calls into other functions (the vulnerable line may be in a
different file), returns, sanitizers it passed through (for *other* classes), and the sink.

### Confidence

| Level | Meaning |
|---|---|
| high | exact-name sink reached from a concrete source |
| medium | sink matched by name only (unknown receiver type), or the flow crossed a sanitizer for another class |
| low | speculative: only shown with `--audit` |

### `--audit`

Default mode reports flows that start at a *known* source. `--audit` additionally reports:

* parameters of never-called functions that reach a sink (`low` confidence, tag `audit`),
* the hygiene rules **SS026** (`shell=True` with a dynamic command) and **SS027** (SQL built by string formatting),
* location-type flows from local sources (CLI arguments, environment variables).

Use it for security reviews of libraries and internal tools, where "caller must validate this" is a finding.

## Configuration file

`.securescan.yml` in the project root (all keys optional):

```yaml
exclude: ["tests/**", "**/migrations/**", "docs/**"]
exclude_dirs: [vendor]            # added to the built-in list (.git, venv, node_modules, __pycache__, ...)
exclude_tests: false              # skip test_*.py, *_test.py, *.test.js, *.spec.ts, tests/**, conftest.py
disable_rules: [SS033, weak-hash] # ids or names
min_severity: low                 # info | low | medium | high | critical
min_confidence: low               # low | medium | high
severity_overrides: {SS020: low}  # re-grade a rule for this project
custom_rules: [security/rules.yml]
max_file_size_kb: 1024
max_files: 20000
audit: false
baseline: .securescan-baseline.json
```

Unknown keys are rejected so typos do not silently disable a check.

## Suppressing findings

```python
os.system(cmd)            # securescan: ignore[SS002]     one rule
os.system(cmd)            # securescan: ignore            everything on this line
os.system(cmd)            # nosec                         Bandit-compatible
# securescan: ignore[command-injection]
os.system(cmd)            # a comment on its own line applies to the next code line
```

JavaScript and TypeScript use the same forms with `//` or `/* */` comments:

```js
exec(cmd);                // securescan: ignore[SS002]
exec(cmd);                /* nosec */
```

Baselines accept *existing* findings so only new ones fail the build:

```bash
securescan scan . --write-baseline .securescan-baseline.json     # once, then commit the file
securescan scan . --baseline .securescan-baseline.json --fail-on high
```

Findings are identified by a **fingerprint** (rule + file + normalised code), so unrelated edits that only shift line
numbers do not resurrect baselined findings.

## CI integration

For pull requests use the GitHub Action ([github-action.md](github-action.md)): inline annotations, a job summary and a
check that fails only for what the change introduces (`securescan ci --diff-base <ref>`).

Plain CLI with code-scanning upload:

```yaml
- uses: actions/checkout@v4
- uses: actions/setup-python@v5
  with: { python-version: "3.13" }
- run: pip install securescan
- run: securescan scan . -f sarif -o securescan.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: securescan.sarif }
```

The SARIF output includes `codeFlows`, so GitHub (and most IDEs) render the source→sink path, plus
`partialFingerprints` for stable alert tracking and `security-severity` for severity filtering.

## As a library

```python
from securescan import Config, Scanner

result = Scanner(Config.from_dict({"min_confidence": "medium"})).scan_paths(["src"])
for f in result.findings:
    print(f.rule_id, f.location.file, f.location.line, f.message)
    for step in f.traces[0].steps if f.traces else []:
        print("   ", step.kind, step.location.line, step.message)
```

`Scanner.scan_source(code, "name.py")` scans a string, `scan_sources({"a.py": ..., "b.py": ...})` a virtual project
(this is what the test-suite uses).
