"""Loads the declarative taint specification (sources, sinks, sanitizers, types, handlers)."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any, Generic, TypeVar

import yaml

T = TypeVar("T")

ALL = "*"  # wildcard in a ``sanitized`` set: neutralises every vulnerability class


class SpecError(ValueError):
    pass


class NameMatcher(Generic[T]):
    """Maps qualified call/attribute names to spec entries.

    Supported patterns: ``a.b.c`` (exact), ``a.b.*`` (prefix) and ``*.b.c`` (suffix, any receiver).
    Lookup cost is O(depth of the queried name), independent of the number of patterns.
    """

    EXACT, PREFIX, SUFFIX = "exact", "prefix", "suffix"

    def __init__(self) -> None:
        self._exact: dict[str, list[T]] = {}
        self._prefix: dict[str, list[T]] = {}
        self._suffix: dict[str, list[T]] = {}
        self._cache: dict[str, tuple[tuple[T, str], ...]] = {}

    def add(self, pattern: str, item: T) -> None:
        if pattern.startswith("*."):
            self._suffix.setdefault(pattern[2:], []).append(item)
        elif pattern.endswith(".*"):
            self._prefix.setdefault(pattern[:-2], []).append(item)
        else:
            self._exact.setdefault(pattern, []).append(item)
        self._cache.clear()

    def match(self, name: str) -> tuple[tuple[T, str], ...]:
        cached = self._cache.get(name)
        if cached is not None:
            return cached
        out: list[tuple[T, str]] = []
        for item in self._exact.get(name, ()):
            out.append((item, self.EXACT))
        if self._prefix:
            probe = name
            while probe:
                for item in self._prefix.get(probe, ()):
                    out.append((item, self.PREFIX))
                dot = probe.rfind(".")
                if dot < 0:
                    break
                probe = probe[:dot]
        if self._suffix:
            parts = name.split(".")
            if len(parts) > 1:  # a bare name has no receiver, so ``*.x`` cannot apply
                # "x.y.z" -> try "z", "y.z", "x.y.z"
                for i in range(len(parts) - 1, -1, -1):
                    for item in self._suffix.get(".".join(parts[i:]), ()):
                        out.append((item, self.SUFFIX))
        result = tuple(out)
        self._cache[name] = result
        return result

    def __bool__(self) -> bool:
        return bool(self._exact or self._prefix or self._suffix)


@dataclass(frozen=True, slots=True)
class SourceSpec:
    id: str
    kind: str  # http | cli | env | network
    trust: str  # remote | local


@dataclass(frozen=True, slots=True)
class SinkSpec:
    vuln: str
    args: tuple[int, ...] = ()
    kwargs: tuple[str, ...] = ()
    receiver: bool = False
    when: str | None = None
    confidence: str = "high"


@dataclass(frozen=True, slots=True)
class SanitizerSpec:
    classes: frozenset[str]


@dataclass(slots=True)
class HandlerSpec:
    route_decorator_attrs: frozenset[str] = frozenset()
    decorators: frozenset[str] = frozenset()
    base_classes: frozenset[str] = frozenset()
    method_names: frozenset[str] = frozenset()
    safe_annotations: frozenset[str] = frozenset()
    request_annotations: dict[str, frozenset[str]] = field(default_factory=dict)


@dataclass(slots=True)
class TaintSpec:
    sources: NameMatcher[SourceSpec] = field(default_factory=NameMatcher)
    sinks: NameMatcher[SinkSpec] = field(default_factory=NameMatcher)
    sanitizers: NameMatcher[SanitizerSpec] = field(default_factory=NameMatcher)
    neutral: NameMatcher[bool] = field(default_factory=NameMatcher)
    propagators: NameMatcher[bool] = field(default_factory=NameMatcher)
    propagator_methods: frozenset[str] = frozenset()
    types: dict[str, str] = field(default_factory=dict)
    mutators: frozenset[str] = frozenset()
    neutral_methods: frozenset[str] = frozenset()
    query_builder_methods: frozenset[str] = frozenset()
    handlers: HandlerSpec = field(default_factory=HandlerSpec)
    languages: dict[str, TaintSpec] = field(default_factory=dict)  # specs of the other languages, by module language

    def for_language(self, language: str) -> TaintSpec:
        """The rules that apply to modules of ``language``: names such as ``fetch`` or ``filter`` mean different
        things in Python and JavaScript, so the two sets are kept apart."""
        return self.languages.get(language, self)

    def merge(self, raw: dict[str, Any]) -> None:
        for s in raw.get("sources", []) or []:
            spec = SourceSpec(id=s["id"], kind=s.get("kind", "http"), trust=s.get("trust", "remote"))
            for n in s.get("names", []) or []:
                self.sources.add(n, spec)
        for s in raw.get("sinks", []) or []:
            if "vuln" not in s:
                raise SpecError(f"sink entry missing 'vuln': {s}")
            sink_spec = SinkSpec(
                vuln=s["vuln"],
                args=tuple(int(a) for a in s.get("args", []) or []),
                kwargs=tuple(s.get("kwargs", []) or []),
                receiver=bool(s.get("receiver", False)),
                when=s.get("when"),
                confidence=s.get("confidence", "high"),
            )
            for n in s.get("names", []) or []:
                self.sinks.add(n, sink_spec)
        for s in raw.get("sanitizers", []) or []:
            classes = frozenset(s.get("classes", []) or [])
            if not classes:
                raise SpecError(f"sanitizer entry without classes: {s}")
            spec_s = SanitizerSpec(classes)
            for n in s.get("names", []) or []:
                self.sanitizers.add(n, spec_s)
        for n in raw.get("neutral", []) or []:
            self.neutral.add(n, True)
        for n in raw.get("propagators", []) or []:
            self.propagators.add(n, True)
        self.propagator_methods = self.propagator_methods | frozenset(raw.get("propagator_methods", []) or [])
        self.types.update(raw.get("types", {}) or {})
        self.mutators = self.mutators | frozenset(raw.get("mutators", []) or [])
        self.neutral_methods = self.neutral_methods | frozenset(raw.get("neutral_methods", []) or [])
        self.query_builder_methods = self.query_builder_methods | frozenset(raw.get("query_builder_methods", []) or [])
        h = raw.get("handlers")
        if h:
            hs = self.handlers
            hs.route_decorator_attrs |= frozenset(h.get("route_decorator_attrs", []))
            hs.decorators |= frozenset(h.get("decorators", []))
            hs.base_classes |= frozenset(h.get("base_classes", []))
            hs.method_names |= frozenset(h.get("method_names", []))
            hs.safe_annotations |= frozenset(h.get("safe_annotations", []))
            for fw, names in (h.get("request_annotations", {}) or {}).items():
                hs.request_annotations[fw] = hs.request_annotations.get(fw, frozenset()) | frozenset(names)


BUILTIN_SPECS = {"python": "python_taint.yml", "javascript": "javascript_taint.yml"}


@lru_cache(maxsize=1)
def _builtin_raws() -> dict[str, dict[str, Any]]:
    out = {}
    for language, name in BUILTIN_SPECS.items():
        data = yaml.safe_load(resources.files("securescan.rules").joinpath(f"data/{name}").read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise SpecError(f"{name} must contain a mapping")
        out[language] = data
    return out


def load_spec(extra_files: tuple[str, ...] | list[str] = ()) -> TaintSpec:
    """Build a fresh TaintSpec: built-in rules plus optional user-supplied YAML files."""
    raws = _builtin_raws()
    spec = TaintSpec()
    spec.merge(raws["python"])
    for language, raw in raws.items():
        if language != "python":
            other = TaintSpec()
            other.merge(raw)
            spec.languages[language] = other
    for path in extra_files:
        try:
            data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise SpecError(f"cannot load custom rules {path}: {exc}") from exc
        if not isinstance(data, dict):
            raise SpecError(f"custom rules {path} must contain a mapping")
        for each in (spec, *spec.languages.values()):  # custom rules use qualified names: they apply to every language
            each.merge(data)
    return spec
