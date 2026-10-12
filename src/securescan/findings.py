"""Turns raw taint hits into user-facing findings, and post-processes the finding list."""

from __future__ import annotations

from securescan.analysis.project import Project
from securescan.analysis.taint import Hit, ParamSink, TaintEngine
from securescan.model import Confidence, Finding, Location, Severity, Trace, TraceStep
from securescan.rules.catalog import get_rule

MAX_EXTRA_TRACES = 3
_CATEGORY_RANK = {"taint": 0, "pattern": 1, "secret": 2}


def _dedupe_steps(steps: list[TraceStep]) -> list[TraceStep]:
    out: list[TraceStep] = []
    for s in steps:
        if out and out[-1].kind == s.kind and out[-1].location == s.location and out[-1].message == s.message:
            continue
        # `x = request.args[...]` yields a source step and a "flows into x" step for the very same statement
        if (out and s.kind == "assign" and out[-1].kind in {"source", "assign"}
                and out[-1].location.file == s.location.file and out[-1].location.line == s.location.line):
            continue
        out.append(s)
    return out


def _confidence(hit: Hit) -> Confidence:
    base = Confidence.parse(hit.confidence)
    # a flow that has already been partially sanitised (for *other* classes) is slightly less certain
    if any(s.kind == "sanitizer" for s in hit.fact.trace) and base > Confidence.MEDIUM:
        return Confidence.MEDIUM
    return base


def _severity(rule_severity: str, hit: Hit) -> Severity:
    sev = Severity.parse(rule_severity)
    if hit.fact.trust == "local":
        sev = sev.lowered()  # needs local access to feed the input (CLI args, env)
    return sev


# Classes where the attacker must be a *remote* party: a local user (CLI arguments, environment) already controls
# the machine, so e.g. "the CLI opens the path the user typed" is not a vulnerability.
LOCAL_IRRELEVANT = frozenset({"path-traversal", "ssrf", "open-redirect", "xss", "ssti", "xxe", "redos"})


def hits_to_findings(hits: list[Hit], audit: bool = False) -> list[Finding]:
    """One finding per (rule, sink location); alternative sources become additional traces."""
    groups: dict[tuple, list[Hit]] = {}
    for h in hits:
        if not audit and h.fact.trust == "local" and h.vuln in LOCAL_IRRELEVANT:
            continue
        key = (h.vuln, h.location.file, h.location.line, h.location.col)
        groups.setdefault(key, []).append(h)
    out: list[Finding] = []
    for group in groups.values():
        group.sort(key=lambda h: (-_conf_rank(h), len(h.fact.trace), h.fact.site))
        primary = group[0]
        rule = get_rule(primary.vuln)
        traces: list[Trace] = []
        seen_sites: set = set()
        for h in group:
            if h.fact.site in seen_sites:
                continue
            seen_sites.add(h.fact.site)
            steps = _dedupe_steps([*h.fact.trace, h.sink_step])
            traces.append(Trace(h.fact.kind or "unknown", steps))
            if len(traces) > MAX_EXTRA_TRACES:
                break
        src_msg = primary.fact.trace[0].message if primary.fact.trace else "untrusted input"
        tags = [f"source:{primary.fact.kind or 'unknown'}"]
        if any(s.kind == "call" for s in primary.fact.trace):
            tags.append("interprocedural")
        message = f"{src_msg} reaches `{primary.sink_name}` without being sanitised for {rule.title.lower()}"
        f = Finding(
            rule_id=rule.id, rule_name=rule.name, title=rule.title, category="taint", cwe=rule.cwe,
            owasp=rule.owasp, severity=_severity(rule.severity, primary), confidence=_confidence(primary),
            message=message, location=primary.location, snippet=primary.snippet, remediation=rule.remediation,
            traces=traces, tags=tags,
        )
        f.compute_fingerprint()
        out.append(f)
    return out


def _conf_rank(h: Hit) -> int:
    return int(Confidence.parse(h.confidence)) + (1 if h.fact.trust == "remote" else 0)


def unresolved_param_findings(engine: TaintEngine, project: Project) -> list[Finding]:
    """Audit mode: parameters of never-called functions that reach a sink are reported at low confidence."""
    out: list[Finding] = []
    callers = engine.ctx.callers
    by_key = {f.key: f for f in project.all_functions()}
    for key, res in engine.results.items():
        fn = by_key.get(key)
        if fn is None or fn.handler is not None or callers.get(key) or fn.is_module_body:
            continue
        if fn.name.startswith("_"):
            continue
        for ps in res.summary.param_sinks.values():
            if fn.self_name and ps.param == 0:
                continue  # `self`/`cls` is not caller-supplied data
            out.append(_param_sink_finding(fn, ps))
    return out


def _param_sink_finding(fn, ps: ParamSink) -> Finding:
    rule = get_rule(ps.vuln)
    pname = fn.params[ps.param].name if ps.param < len(fn.params) else "?"
    loc = Location(fn.module.path, fn.line, 0)
    start = TraceStep("source", loc, f"Parameter `{pname}` of `{fn.qual}()` (unvalidated caller input)",
                      fn.module.line_text(fn.line).strip())
    f = Finding(
        rule_id=rule.id, rule_name=rule.name, title=rule.title, category="taint", cwe=rule.cwe, owasp=rule.owasp,
        severity=Severity.parse(rule.severity).lowered(), confidence=Confidence.LOW,
        message=f"Parameter `{pname}` of `{fn.qual}()` reaches `{ps.sink_name}`; callers must validate it",
        location=ps.location, snippet=ps.snippet, remediation=rule.remediation,
        traces=[Trace("parameter", _dedupe_steps([start, *ps.trace]))], tags=["source:parameter", "audit"],
    )
    f.compute_fingerprint()
    return f


def postprocess(findings: list[Finding]) -> list[Finding]:
    """Deduplicate and resolve overlap between taint, pattern and secret findings."""
    # same rule + same location -> keep the first
    unique: dict[tuple, Finding] = {}
    for f in findings:
        # secrets are identified per line (a name-based and a value-based detector may both fire on one assignment)
        col = 0 if f.category == "secret" else f.location.col
        key = (f.rule_id, f.location.file, f.location.line, col)
        cur = unique.get(key)
        if cur is None or (f.category == "taint" and cur.category != "taint"):
            unique[key] = f
    # one secret per line: a provider token / private key is more specific than a credential-looking name
    specific = {(f.location.file, f.location.line) for f in unique.values() if f.rule_id in {"SS041", "SS042"}}
    unique = {k: f for k, f in unique.items()
              if not (f.rule_id == "SS040" and (f.location.file, f.location.line) in specific)}
    # a pattern finding is redundant when a taint finding on the same line covers the same CWE
    taint_cover = {(f.location.file, f.location.line, f.cwe) for f in unique.values() if f.category == "taint"}
    result = [
        f for f in unique.values()
        if f.category == "taint" or (f.location.file, f.location.line, f.cwe) not in taint_cover
    ]
    result.sort(key=lambda f: (-int(f.severity), -int(f.confidence), _CATEGORY_RANK.get(f.category, 9),
                               f.location.file, f.location.line, f.rule_id))
    return result
