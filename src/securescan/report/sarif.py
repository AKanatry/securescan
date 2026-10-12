"""SARIF 2.1.0 output, including code flows so IDEs/GitHub can render the taint path."""

from __future__ import annotations

from typing import Any

from securescan import __version__
from securescan.model import Finding, Location, ScanResult, Severity
from securescan.rules.catalog import all_rules

_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
          Severity.LOW: "note", Severity.INFO: "note"}
_SECURITY_SEVERITY = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5",
                      Severity.LOW: "3.0", Severity.INFO: "1.0"}


def _region(loc: Location) -> dict[str, int]:
    r = {"startLine": max(loc.line, 1), "startColumn": loc.col + 1}
    if loc.end_line:
        r["endLine"] = loc.end_line
    if loc.end_col:
        r["endColumn"] = loc.end_col + 1
    return r


def _phys(loc: Location) -> dict[str, Any]:
    return {"artifactLocation": {"uri": loc.file, "uriBaseId": "%SRCROOT%"}, "region": _region(loc)}


def _result(f: Finding) -> dict[str, Any]:
    res: dict[str, Any] = {
        "ruleId": f.rule_id,
        "level": _LEVEL[f.severity],
        "message": {"text": f.message},
        "locations": [{"physicalLocation": _phys(f.location)}],
        "partialFingerprints": {"securescan/v1": f.fingerprint},
        "properties": {
            "confidence": f.confidence.label, "severity": f.severity.label, "cwe": f.cwe, "owasp": f.owasp,
            "category": f.category, "tags": f.tags,
            "security-severity": _SECURITY_SEVERITY[f.severity],
        },
    }
    if f.traces:
        res["codeFlows"] = [
            {"threadFlows": [{"locations": [
                {"location": {"physicalLocation": _phys(s.location), "message": {"text": f"[{s.kind}] {s.message}"}}}
                for s in t.steps]}]}
            for t in f.traces
        ]
    return res


def to_sarif(result: ScanResult) -> dict[str, Any]:
    rules = [{
        "id": r.id,
        "name": r.name,
        "shortDescription": {"text": r.title},
        "fullDescription": {"text": r.description},
        "help": {"text": r.remediation},
        "defaultConfiguration": {"level": _LEVEL[Severity.parse(r.severity)]},
        "properties": {"tags": ["security", f"external/cwe/cwe-{r.cwe}"] if r.cwe else ["security"],
                       "security-severity": _SECURITY_SEVERITY[Severity.parse(r.severity)]},
    } for r in all_rules()]
    notifications = [
        {"level": "error" if d.level == "error" else "warning", "message": {"text": d.message},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": d.file}}}] if d.file else []}
        for d in result.diagnostics
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "SecureScan", "version": __version__,
                                "informationUri": "https://github.com/securescan/securescan", "rules": rules}},
            "results": [_result(f) for f in result.findings],
            "invocations": [{"executionSuccessful": True, "toolExecutionNotifications": notifications}],
        }],
    }
