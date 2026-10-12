"""Secret redaction applied to any code before it leaves the server."""

from __future__ import annotations

import re

from securescan.detectors.secrets import _PRIVATE_KEY, _PROVIDER_PATTERNS, _URL_CREDS

_ASSIGNED = re.compile(
    r"""(?ix)
    (?P<pre>\b[\w.]*(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|private[_-]?key|credential)[\w.]*
      \s*[:=]\s*[rbuf]*)
    (?P<q>["'])(?P<val>[^"'\n]{4,})(?P=q)""")
REDACTED = "<REDACTED>"


def redact(text: str) -> str:
    """Replace credentials and token-shaped strings with a placeholder (lossy by design)."""
    out = _PRIVATE_KEY.sub("-----BEGIN PRIVATE KEY----- " + REDACTED, text)
    for _label, pat in _PROVIDER_PATTERNS:
        out = pat.sub(REDACTED, out)
    out = _URL_CREDS.sub(lambda m: m.group(0).replace(m.group(2), REDACTED), out)
    out = _ASSIGNED.sub(lambda m: f"{m.group('pre')}{m.group('q')}{REDACTED}{m.group('q')}", out)
    return out
