"""Attack-surface inventory: the HTTP entry points of a project and which findings are reachable from each.

An entry point is a function the framework calls with attacker-controlled input (a routed view, a class-based view
method, an OpenAPI ``operationId`` handler...). A finding is attributed to the entry point that contains the *source*
step of its primary data-flow trace, so the inventory answers "which endpoints can an attacker use to reach a bug?".
"""

from __future__ import annotations

from typing import Any

from securescan.analysis.project import Project
from securescan.model import Finding
from securescan.rules.spec import TaintSpec

_SKIP_PARAMS = frozenset({"self", "cls", "request", "req"})


def build_entry_points(project: Project, spec: TaintSpec, findings: list[Finding]) -> list[dict[str, Any]]:
    safe_ann = spec.handlers.safe_annotations
    request_ann = frozenset().union(*spec.handlers.request_annotations.values()) if spec.handlers.request_annotations \
        else frozenset()
    entries: list[dict[str, Any]] = []
    by_file: dict[str, list[dict[str, Any]]] = {}
    for fn in project.all_functions():
        h = fn.handler
        node = fn.node
        if h is None or node is None:
            continue
        params = []
        for p in fn.params:
            if p.name in _SKIP_PARAMS or p.injected or p.annotation in request_ann or p.kind == "vararg":
                continue
            conv = h.path_params.get(p.name)
            validated = conv in {"int", "float", "uuid", "bool"} or (
                p.annotation is not None and p.annotation.split(".")[-1] in safe_ann)
            params.append({"name": p.name, "validated": bool(validated)})
        entry = {
            "id": fn.key,
            "kind": h.kind,
            "name": fn.qual,
            "file": fn.module.path,
            "line": node.lineno,
            "end_line": getattr(node, "end_lineno", node.lineno) or node.lineno,
            "route": h.route,
            "methods": h.methods,
            "auth": "required" if h.auth else "unknown",  # never "public": middleware is not modelled
            "auth_via": h.auth or None,
            "params": params,
            "findings": [],
            "severity": None,
        }
        entries.append(entry)
        by_file.setdefault(fn.module.path, []).append(entry)

    for f in findings:
        if not f.traces or not f.traces[0].steps:
            continue
        src = f.traces[0].steps[0].location
        for entry in by_file.get(src.file, ()):
            if entry["line"] <= src.line <= entry["end_line"]:
                entry["findings"].append(f.fingerprint)
                if entry["severity"] is None or f.severity.value > _RANK[entry["severity"]]:
                    entry["severity"] = f.severity.label
                break

    entries.sort(key=lambda e: (-(_RANK[e["severity"]] if e["severity"] else -1), e["file"], e["line"]))
    return entries


_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
