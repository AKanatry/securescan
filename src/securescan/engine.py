"""Scan orchestration: file discovery -> parsing -> symbol tables -> detectors -> taint analysis -> findings."""

from __future__ import annotations

import ast
import os
import sys
import time
import warnings
from collections.abc import Iterable
from pathlib import Path

from securescan.analysis.openapi import apply_specs, looks_like_spec_file, parse_spec
from securescan.analysis.project import Project
from securescan.analysis.scope import ModuleInfo, collect_module
from securescan.analysis.surface import build_entry_points
from securescan.analysis.taint import TaintEngine
from securescan.analysis.templates import is_template_name, parse_template
from securescan.config import Config, glob_to_regex, is_test_path
from securescan.detectors.patterns import detect_patterns
from securescan.detectors.secrets import detect_secrets
from securescan.detectors.templates import detect_template_patterns
from securescan.findings import hits_to_findings, postprocess, unresolved_param_findings
from securescan.frontends import FrontendError, default_export, is_js_file, js_module_name, parse_js
from securescan.model import Confidence, Diagnostic, Finding, ScanResult, ScanStats, Severity
from securescan.rules.catalog import RULES, RULES_BY_NAME
from securescan.rules.spec import TaintSpec, load_spec
from securescan.suppress import (
    Suppressions,
    is_suppressed,
    load_baseline,
    parse_comment_suppressions,
    parse_suppressions,
    parse_template_suppressions,
)

_MIN_RECURSION = 6000


def discover_files(paths: Iterable[str | Path], config: Config) -> tuple[list[tuple[str, Path]], list[Diagnostic]]:
    """Return ``(relative posix path, absolute path)`` pairs for every Python file, template and API spec to scan."""
    diags: list[Diagnostic] = []
    out: list[tuple[str, Path]] = []
    excludes = [glob_to_regex(p) for p in config.exclude]
    seen: set[Path] = set()

    def excluded(rel: str) -> bool:
        if config.exclude_tests and is_test_path(rel):
            return True
        return any(rx.match(rel) for rx in excludes)

    for raw in paths:
        p = Path(raw)
        if p.is_file():
            if _wanted(p.name):
                rp = p.resolve()
                if rp not in seen:
                    seen.add(rp)
                    out.append((p.name, rp))
            continue
        if not p.is_dir():
            diags.append(Diagnostic(str(p), "error", "path does not exist"))
            continue
        root = p.resolve()
        for dirpath, dirnames, filenames in os.walk(root, followlinks=config.follow_symlinks):
            dirnames[:] = sorted(d for d in dirnames if d not in config.exclude_dirs and not d.endswith(".egg-info"))
            for fname in sorted(filenames):
                if not _wanted(fname):
                    continue
                full = Path(dirpath) / fname
                rel = full.relative_to(root).as_posix()
                if excluded(rel):
                    continue
                if full.is_symlink() and not config.follow_symlinks:
                    continue
                rf = full.resolve()
                if rf in seen:
                    continue
                seen.add(rf)
                out.append((rel, full))
                if len(out) >= config.max_files:
                    diags.append(Diagnostic(str(root), "warning", f"file limit ({config.max_files}) reached"))
                    return out, diags
    return out, diags


def _wanted(name: str) -> bool:
    return name.endswith(".py") or is_js_file(name) or is_template_name(name) or looks_like_spec_file(name)


def module_name_for(rel: str) -> tuple[str, bool]:
    parts = rel[:-3].split("/") if rel.endswith(".py") else rel.split("/")
    is_init = parts[-1] == "__init__"
    if is_init:
        parts = parts[:-1]
    return ".".join(p for p in parts if p) or "__main__", is_init


def decode_source(data: bytes) -> str:
    for enc in ("utf-8-sig", "utf-16") if data[:2] in (b"\xff\xfe", b"\xfe\xff") else ("utf-8-sig",):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1", errors="replace")


class Scanner:
    def __init__(self, config: Config | None = None, spec: TaintSpec | None = None) -> None:
        self.config = config or Config()
        self.spec = spec or load_spec(self.config.custom_rules)
        if sys.getrecursionlimit() < _MIN_RECURSION:
            sys.setrecursionlimit(_MIN_RECURSION)

    # ----------------------------------------------------------------------------- public API
    def scan_paths(self, paths: Iterable[str | Path]) -> ScanResult:
        t0 = time.perf_counter()
        files, diags = discover_files(paths, self.config)
        sources: dict[str, str] = {}
        skipped = 0
        limit = self.config.max_file_size_kb * 1024
        for rel, full in files:
            try:
                if full.stat().st_size > limit:
                    diags.append(Diagnostic(rel, "warning", f"skipped: larger than {self.config.max_file_size_kb} KiB"))
                    skipped += 1
                    continue
                sources[rel] = decode_source(full.read_bytes())
            except OSError as exc:
                diags.append(Diagnostic(rel, "error", f"cannot read file: {exc.strerror or exc}"))
                skipped += 1
        read_ms = (time.perf_counter() - t0) * 1000
        result = self._scan(sources, diags)
        result.stats.files_skipped += skipped
        result.stats.phase_ms["discover+read"] = read_ms
        result.stats.duration_ms = (time.perf_counter() - t0) * 1000
        return result

    def scan_source(self, source: str, filename: str = "snippet.py") -> ScanResult:
        return self.scan_sources({filename: source})

    def scan_sources(self, files: dict[str, str]) -> ScanResult:
        t0 = time.perf_counter()
        result = self._scan(files, [])
        result.stats.duration_ms = (time.perf_counter() - t0) * 1000
        return result

    # ----------------------------------------------------------------------------- pipeline
    def _scan(self, sources: dict[str, str], diags: list[Diagnostic]) -> ScanResult:
        stats = ScanStats()
        phases = stats.phase_ms
        t = time.perf_counter()

        # 1. parse
        project = Project(self.spec)
        modules: list[ModuleInfo] = []
        suppressions: dict[str, Suppressions] = {}
        used_names: set[str] = set()
        spec_docs: list[dict] = []
        for rel, src in sources.items():
            if is_template_name(rel):
                info = parse_template(rel, src)
                if info is not None:
                    project.templates.add(info)
                    suppressions[rel] = parse_template_suppressions(src)
                    stats.templates_scanned += 1
                continue
            if is_js_file(rel):
                try:
                    js_tree = parse_js(rel, src)
                except FrontendError as exc:
                    diags.append(Diagnostic(rel, "warning", f"{exc} (skipped)"))
                    stats.files_skipped += 1
                    continue
                name, is_init = js_module_name(rel)
                if name in used_names:
                    name = f"{name}@{len(used_names)}"
                used_names.add(name)
                m = ModuleInfo(name=name, path=rel, tree=js_tree, lines=src.splitlines(), is_package_init=is_init,
                               language="javascript")
                m.default_export = default_export(js_tree)
                collect_module(m, self.spec)
                project.add_module(m)
                modules.append(m)
                suppressions[rel] = parse_comment_suppressions(src)
                stats.files_scanned += 1
                stats.lines_of_code += len(m.lines)
                continue
            if looks_like_spec_file(rel) and not rel.endswith(".py"):
                doc = parse_spec(src)
                if doc is not None:
                    spec_docs.append(doc)
                continue
            tree = self._parse(rel, src, diags)
            if tree is None:
                stats.files_skipped += 1
                continue
            name, is_init = module_name_for(rel)
            if name in used_names:  # a.py and a/__init__.py, or duplicate scan roots
                name = f"{name}@{len(used_names)}"
            used_names.add(name)
            m = ModuleInfo(name=name, path=rel, tree=tree, lines=src.splitlines(), is_package_init=is_init)
            collect_module(m, self.spec)
            project.add_module(m)
            modules.append(m)
            suppressions[rel] = parse_suppressions(src)
            stats.files_scanned += 1
            stats.lines_of_code += len(m.lines)
        project.finalize()
        if spec_docs:
            apply_specs(project, spec_docs)
        phases["parse+index"] = (time.perf_counter() - t) * 1000

        findings: list[Finding] = []
        emit = findings.append

        # 2. pattern + secret detectors
        t = time.perf_counter()
        try:
            detect_patterns(project, emit, self.config.audit)
        except RecursionError:
            diags.append(Diagnostic("", "warning", "pattern detectors aborted: expression nesting too deep"))
        detect_secrets(modules, emit)
        detect_template_patterns(project.templates, emit, self.config.audit)
        phases["detectors"] = (time.perf_counter() - t) * 1000

        # 3. taint analysis
        t = time.perf_counter()
        engine = TaintEngine(project, self.spec)
        engine.run()
        stats.functions_analyzed = len(engine.results)
        stats.taint_iterations = engine.ctx.iterations
        findings.extend(hits_to_findings(engine.all_hits(), self.config.audit))
        if self.config.audit:
            findings.extend(unresolved_param_findings(engine, project))
        for key, msg in engine.errors:
            diags.append(Diagnostic(key.split(":")[0], "warning", f"{key}: {msg}"))
        phases["taint"] = (time.perf_counter() - t) * 1000

        # 4. filter, suppress, dedupe
        t = time.perf_counter()
        findings, suppressed = self._apply_policy(postprocess(findings), suppressions)
        phases["postprocess"] = (time.perf_counter() - t) * 1000
        entry_points = build_entry_points(project, self.spec, findings)
        return ScanResult(findings=findings, diagnostics=diags, stats=stats, suppressed=suppressed,
                          entry_points=entry_points)

    def _parse(self, rel: str, src: str, diags: list[Diagnostic]) -> ast.Module | None:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                return ast.parse(src, filename=rel)
        except SyntaxError as exc:
            diags.append(Diagnostic(rel, "warning", f"syntax error at line {exc.lineno}: {exc.msg} (skipped)"))
        except (ValueError, RecursionError, MemoryError) as exc:
            diags.append(Diagnostic(rel, "warning", f"cannot parse: {type(exc).__name__}: {exc} (skipped)"))
        return None

    def _apply_policy(self, findings: list[Finding], suppressions: dict[str, Suppressions]) -> tuple[list[Finding], int]:
        cfg = self.config
        disabled = set()
        for key in cfg.disable_rules:
            rule = RULES.get(key) or RULES_BY_NAME.get(key)
            if rule:
                disabled.add(rule.id)
        overrides = {}
        for key, sev in cfg.severity_overrides.items():
            rule = RULES.get(key) or RULES_BY_NAME.get(key)
            if rule:
                overrides[rule.id] = sev
        baseline = load_baseline(cfg.baseline) if cfg.baseline else set()
        kept: list[Finding] = []
        suppressed = 0
        for f in findings:
            if f.rule_id in disabled:
                continue
            if f.rule_id in overrides:
                f.severity = overrides[f.rule_id]
            if f.severity < cfg.min_severity or f.confidence < cfg.min_confidence:
                continue
            if f.confidence < Confidence.MEDIUM and not cfg.audit and f.category != "secret" and "audit" in f.tags:
                continue
            if is_test_path(f.location.file):
                f.tags.append("test-code")
            if is_suppressed(f, suppressions.get(f.location.file, {})):
                suppressed += 1
                continue
            if f.fingerprint in baseline:
                suppressed += 1
                continue
            kept.append(f)
        return kept, suppressed


def scan_source(source: str, filename: str = "snippet.py", config: Config | None = None) -> ScanResult:
    """Convenience wrapper used heavily by the tests."""
    return Scanner(config).scan_source(source, filename)


__all__ = ["Scanner", "Severity", "discover_files", "scan_source"]
