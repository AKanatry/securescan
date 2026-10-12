"""Shared helpers for engine tests."""

from __future__ import annotations

import textwrap

from securescan import Config, Scanner
from securescan.model import Finding, ScanResult

FLASK_HEAD = "from flask import Flask, request\napp = Flask(__name__)\n"


def scan(src: str, filename: str = "app.py", **cfg) -> ScanResult:
    config = Config(**cfg) if cfg else Config()
    return Scanner(config).scan_source(textwrap.dedent(src), filename)


def scan_project(files: dict[str, str], **cfg) -> ScanResult:
    config = Config(**cfg) if cfg else Config()
    return Scanner(config).scan_sources({k: textwrap.dedent(v) for k, v in files.items()})


def rule_ids(src: str, **cfg) -> set[str]:
    return {f.rule_id for f in scan(src, **cfg).findings}


def findings(src: str, rule: str | None = None, **cfg) -> list[Finding]:
    res = scan(src, **cfg).findings
    return [f for f in res if rule is None or f.rule_id == rule or f.rule_name == rule]


def flask(body: str) -> str:
    """Wrap a body in a Flask module header (body is dedented by the caller via textwrap)."""
    return FLASK_HEAD + textwrap.dedent(body)
