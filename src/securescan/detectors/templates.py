"""Pattern findings in template files (the data-flow side lives in the taint engine)."""

from __future__ import annotations

from collections.abc import Callable

from securescan.analysis.templates import TemplateIndex
from securescan.model import Confidence, Finding, Location, Severity
from securescan.rules.catalog import get_rule

Emit = Callable[[Finding], None]


def detect_template_patterns(index: TemplateIndex, emit: Emit, audit: bool) -> None:
    """SS044: ``|safe`` / ``autoescape off`` on a variable. Reported in audit mode only: most uses are intentional, and
    the ones that matter are found with a data-flow trace when the view passes tainted data in."""
    if not audit:
        return
    rule = get_rule("template-unescaped-output")
    for info in index.by_path.values():
        for out in info.outputs:
            if out.plain:
                continue
            f = Finding(
                rule_id=rule.id, rule_name=rule.name, title=rule.title, category=rule.category, cwe=rule.cwe,
                owasp=rule.owasp, severity=Severity.parse(rule.severity), confidence=Confidence.LOW,
                message=f"`{', '.join(out.roots)}` is written without escaping ({out.reason}); make sure no view puts "
                        f"untrusted data in it",
                location=Location(info.path, out.line, out.col), snippet=out.snippet,
                remediation=rule.remediation, tags=["template", "audit"],
            )
            f.compute_fingerprint()
            emit(f)
