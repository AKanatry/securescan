"""OpenAPI / Swagger (connexion, apispec-first frameworks) entry-point discovery.

Many Python services bind handlers through a specification file instead of decorators::

    paths:
      /users/{username}:
        get:
          operationId: api_views.users.get_by_username      # <- dotted path of the handler
          parameters:
            - {name: username, in: path, schema: {type: string}}

Such handlers receive attacker-controlled parameters, so they must be treated like routed views.
Parameters whose declared schema is numeric/boolean are validated by the framework before the handler
runs and are therefore treated as sanitised.
"""

from __future__ import annotations

import json
import re
from typing import Any

import yaml

from securescan.analysis.project import Project
from securescan.analysis.scope import FuncInfo, HandlerInfo, _auth_evidence

SPEC_FILENAME = re.compile(r"(openapi|swagger)[^/]*\.(ya?ml|json)$", re.I)
_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
_VALIDATED_TYPES = {"integer", "number", "boolean"}


def looks_like_spec_file(path: str) -> bool:
    return bool(SPEC_FILENAME.search(path))


def parse_spec(text: str) -> dict[str, Any] | None:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        try:
            data = json.loads(text)
        except ValueError:
            return None
    if isinstance(data, dict) and ("openapi" in data or "swagger" in data) and isinstance(data.get("paths"), dict):
        return data
    return None


def _resolve_ref(doc: dict[str, Any], ref: str) -> dict[str, Any]:
    node: Any = doc
    for part in ref.lstrip("#/").split("/"):
        node = node.get(part, {}) if isinstance(node, dict) else {}
    return node if isinstance(node, dict) else {}


def _deref(doc: dict[str, Any], obj: Any) -> dict[str, Any]:
    for _ in range(4):
        if isinstance(obj, dict) and "$ref" in obj and isinstance(obj["$ref"], str):
            obj = _resolve_ref(doc, obj["$ref"])
        else:
            break
    return obj if isinstance(obj, dict) else {}


def _param_type(doc: dict[str, Any], param: dict[str, Any]) -> str | None:
    schema = _deref(doc, param.get("schema") or {})
    return schema.get("type") or param.get("type")


def operations(doc: dict[str, Any]) -> list[tuple[str, dict[str, str | None], str, str]]:
    """Return ``(operationId, {param_name: declared_type}, path, METHOD)`` for every operation in the spec."""
    out: list[tuple[str, dict[str, str | None], str, str]] = []
    for api_path, path_item in doc.get("paths", {}).items():
        path_item = _deref(doc, path_item)
        shared = [_deref(doc, p) for p in path_item.get("parameters", []) or []]
        controller = path_item.get("x-openapi-router-controller") or path_item.get("x-swagger-router-controller")
        for method, op in path_item.items():
            if method not in _METHODS or not isinstance(op, dict):
                continue
            op_id = op.get("operationId")
            if not op_id:
                continue
            ctrl = op.get("x-openapi-router-controller") or op.get("x-swagger-router-controller") or controller
            if ctrl and "." not in str(op_id):
                op_id = f"{ctrl}.{op_id}"
            params: dict[str, str | None] = {}
            for p in [*shared, *[_deref(doc, x) for x in op.get("parameters", []) or []]]:
                if isinstance(p, dict) and p.get("name"):
                    name = re.sub(r"\W", "_", str(p["name"]))
                    params[name] = _param_type(doc, p)
            out.append((str(op_id), params, str(api_path), method.upper()))
    return out


def security_evidence(doc: dict[str, Any]) -> dict[tuple[str, str], str]:
    """``{(path, METHOD): "OpenAPI <schemes>"}`` for operations that declare a security requirement.

    An operation-level ``security`` overrides the document-level one; an empty list (explicitly public) yields nothing.
    """

    def schemes(requirements: Any) -> str:
        names = sorted({str(n) for r in requirements or [] if isinstance(r, dict) for n in r})
        return f"OpenAPI {', '.join(names)}" if names else ""

    default = schemes(doc.get("security"))
    out: dict[tuple[str, str], str] = {}
    for api_path, path_item in doc.get("paths", {}).items():
        path_item = _deref(doc, path_item)
        for method, op in path_item.items():
            if method not in _METHODS or not isinstance(op, dict):
                continue
            evidence = schemes(op["security"]) if "security" in op else default
            if evidence:
                out[(str(api_path), method.upper())] = evidence
    return out


def apply_specs(project: Project, specs: list[dict[str, Any]]) -> int:
    """Mark functions referenced by operationIds as HTTP handlers. Returns the number of handlers bound."""
    bound = 0
    for doc in specs:
        secured = security_evidence(doc)
        for op_id, params, api_path, http_method in operations(doc):
            target = project.lookup_qualified(op_id)
            if not isinstance(target, FuncInfo):
                # connexion also accepts "module:function"
                target = project.lookup_qualified(op_id.replace(":", "."))
            if not isinstance(target, FuncInfo):
                continue
            conv = {n: ("int" if t in _VALIDATED_TYPES else None) for n, t in params.items()}
            evidence = secured.get((api_path, http_method)) or _auth_evidence(target)
            if target.handler is None:
                target.handler = HandlerInfo(kind="openapi", path_params=conv, route=api_path, methods=[http_method],
                                             auth=evidence)
            else:
                target.handler.auth = target.handler.auth or evidence
                target.handler.path_params.update(conv)
                target.handler.route = target.handler.route or api_path
                if http_method not in target.handler.methods:
                    target.handler.methods.append(http_method)
            bound += 1
    return bound
