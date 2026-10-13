"""Scanner configuration (``.securescan.yml``)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from securescan.model import Confidence, Severity

DEFAULT_EXCLUDE_DIRS = frozenset({
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__", "site-packages", ".tox", ".nox",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", "build", "dist", ".eggs", ".idea", ".vscode",
})
CONFIG_FILENAMES = (".securescan.yml", ".securescan.yaml", "securescan.yml")


class ConfigError(ValueError):
    pass


@dataclass(slots=True)
class Config:
    exclude: list[str] = field(default_factory=list)  # glob patterns relative to the scan root
    exclude_dirs: frozenset[str] = DEFAULT_EXCLUDE_DIRS
    exclude_tests: bool = False
    disable_rules: set[str] = field(default_factory=set)  # rule ids or slugs
    min_severity: Severity = Severity.INFO
    min_confidence: Confidence = Confidence.LOW
    severity_overrides: dict[str, Severity] = field(default_factory=dict)
    custom_rules: list[str] = field(default_factory=list)
    max_file_size_kb: int = 1024
    max_files: int = 20000
    audit: bool = False  # also report low-confidence, speculative findings
    follow_symlinks: bool = False
    baseline: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Config:
        if not isinstance(data, dict):
            raise ConfigError("configuration must be a mapping")
        known = {
            "exclude", "exclude_dirs", "exclude_tests", "disable_rules", "min_severity", "min_confidence",
            "severity_overrides", "custom_rules", "max_file_size_kb", "max_files", "audit", "follow_symlinks",
            "baseline",
        }
        unknown = set(data) - known
        if unknown:
            raise ConfigError(f"unknown configuration keys: {', '.join(sorted(unknown))}")
        cfg = cls()
        try:
            if "exclude" in data:
                cfg.exclude = [str(x) for x in data["exclude"] or []]
            if "exclude_dirs" in data:
                cfg.exclude_dirs = DEFAULT_EXCLUDE_DIRS | frozenset(str(x) for x in data["exclude_dirs"] or [])
            cfg.exclude_tests = bool(data.get("exclude_tests", False))
            cfg.disable_rules = {str(x) for x in data.get("disable_rules", []) or []}
            if "min_severity" in data:
                cfg.min_severity = Severity.parse(data["min_severity"])
            if "min_confidence" in data:
                cfg.min_confidence = Confidence.parse(data["min_confidence"])
            cfg.severity_overrides = {str(k): Severity.parse(v)
                                      for k, v in (data.get("severity_overrides", {}) or {}).items()}
            cfg.custom_rules = [str(x) for x in data.get("custom_rules", []) or []]
            cfg.max_file_size_kb = int(data.get("max_file_size_kb", cfg.max_file_size_kb))
            cfg.max_files = int(data.get("max_files", cfg.max_files))
            cfg.audit = bool(data.get("audit", False))
            cfg.follow_symlinks = bool(data.get("follow_symlinks", False))
            cfg.baseline = data.get("baseline")
        except (ValueError, TypeError) as exc:
            raise ConfigError(str(exc)) from exc
        return cfg

    @classmethod
    def load(cls, path: str | Path) -> Config:
        try:
            data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError) as exc:
            raise ConfigError(f"cannot read {path}: {exc}") from exc
        return cls.from_dict(data)

    @classmethod
    def discover(cls, root: str | Path) -> Config:
        root = Path(root)
        base = root if root.is_dir() else root.parent
        for name in CONFIG_FILENAMES:
            candidate = base / name
            if candidate.is_file():
                return cls.load(candidate)
        return cls()


def glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Translate a path glob (supporting ``**``) into a compiled regular expression."""
    i, n = 0, len(pattern)
    out: list[str] = []
    while i < n:
        c = pattern[i]
        if c == "*":
            if pattern[i:i + 2] == "**":
                i += 2
                if pattern[i:i + 1] == "/":
                    i += 1
                    out.append("(?:.*/)?")
                else:
                    out.append(".*")
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(c))
        i += 1
    return re.compile("^" + "".join(out) + "$")


_JS_TEST_NAME = re.compile(r"\.(test|spec|stories)\.[cm]?[jt]sx?$", re.I)


def is_test_path(rel: str) -> bool:
    parts = rel.split("/")
    name = parts[-1]
    return (
        any(p in {"tests", "test", "testing"} for p in parts[:-1])
        or name.startswith("test_")
        or name.endswith("_test.py")
        or name == "conftest.py"
        or any(p in {"__tests__", "__mocks__", "cypress", "e2e"} for p in parts[:-1])
        or bool(_JS_TEST_NAME.search(name))
    )
