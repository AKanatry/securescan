"""The speed-ups must not change what is found: the secret prefilter and the statement-only import walk."""

from __future__ import annotations

import ast
import textwrap

import pytest

from securescan.analysis.scope import ModuleInfo, collect_imports
from securescan.detectors.secrets import _PROVIDER_PATTERNS, _PROVIDER_PREFILTER
from tests.engine.helpers import scan

# one example per provider pattern, built so the secret never appears literally in this file
SAMPLES = {
    "AWS access key ID": "AK" + "IA" + "ABCDEFGHIJKLMNOP",
    "GitHub token": "gh" + "p_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "GitHub fine-grained token": "github" + "_pat_" + "a1B2c3D4e5F6g7H8i9J0k1",
    "Slack token": "xo" + "xb-" + "1234567890-abcdefghij",
    "Stripe live key": "sk" + "_live_" + "a1B2c3D4e5F6g7H8i9J0",
    "Google API key": "AI" + "za" + "A" * 35,
    "SendGrid API key": "S" + "G." + "a" * 22 + "." + "b" * 43,
    "npm token": "np" + "m_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "Stripe webhook secret": "whs" + "ec_" + "a1B2c3D4e5F6g7H8i9J0k1L2",
    "Anthropic API key": "sk" + "-ant-" + "a1B2c3D4e5F6g7H8i9J0k1",
    "OpenAI API key": "s" + "k-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8S9T0",
    "JSON Web Token": "ey" + "J" + "a" * 12 + ".ey" + "J" + "b" * 12 + "." + "c" * 12,
}


@pytest.mark.parametrize("label,pattern", _PROVIDER_PATTERNS, ids=[label for label, _ in _PROVIDER_PATTERNS])
def test_prefilter_never_skips_a_line_a_provider_pattern_matches(label, pattern):
    line = f'KEY = "{SAMPLES[label]}"'
    assert pattern.search(line), "the sample must be a real match"
    assert _PROVIDER_PREFILTER.search(line)


def test_every_provider_pattern_has_a_sample():
    assert {label for label, _ in _PROVIDER_PATTERNS} == set(SAMPLES)


def test_provider_token_is_still_reported_end_to_end():
    res = scan(f'KEY = "{SAMPLES["GitHub token"]}"\n')
    assert [f.rule_id for f in res.findings] == ["SS042"]


def test_credentials_in_a_url_are_still_reported():
    res = scan('DSN = "postgres://admin:s3cr3tPass@db.internal/app"\n')
    assert "SS040" in {f.rule_id for f in res.findings}


def module_imports(src: str) -> dict[str, str]:
    tree = ast.parse(textwrap.dedent(src))
    m = ModuleInfo(name="m", path="m.py", tree=tree, lines=[])
    collect_imports(m)
    return m.imports


def test_imports_are_found_at_every_nesting_level():
    imports = module_imports("""
        import os
        from a import b
        class C:
            import json
            def m(self):
                from c import d as dd
                if True:
                    import re
                try:
                    import yaml
                except ImportError:
                    from e import f
                for _ in []:
                    with open("x"):
                        import csv
        def outer():
            def inner():
                import sys
        match 1:
            case 1:
                import abc
    """)
    assert set(imports) == {"os", "b", "json", "dd", "re", "yaml", "f", "csv", "sys", "abc"}


def test_later_import_wins_like_before():
    # the shallow import is seen first, the nested one afterwards (breadth-first, as ast.walk did)
    imports = module_imports("""
        from x import name
        def f():
            from y import name
    """)
    assert imports["name"] == "y.name"
