"""Hardened ZIP extraction for untrusted uploads.

Defences: zip-slip (absolute paths, ``..`` components, drive letters, backslash tricks), symlink entries,
zip bombs (limits are enforced on *actual* bytes streamed, not on the sizes the archive claims), entry
count limits, and a suffix allow-list so only analysable files ever touch the disk.
"""

from __future__ import annotations

import posixpath
import re
import stat
import zipfile
from pathlib import Path

from securescan.analysis.openapi import looks_like_spec_file
from securescan.analysis.templates import is_template_name
from securescan.config import DEFAULT_EXCLUDE_DIRS
from securescan.frontends import is_js_file

_CHUNK = 64 * 1024
_MAX_RATIO = 1000  # compressed -> uncompressed, per entry
_MAX_NAME = 512


class ArchiveError(ValueError):
    """The upload is not an acceptable archive (reported to the user as HTTP 422)."""


def _normalise(name: str) -> str | None:
    """Return a safe relative POSIX path or None for entries that must be skipped. Raises on traversal."""
    if "\x00" in name or len(name) > _MAX_NAME:
        raise ArchiveError("archive contains an invalid file name")
    n = name.replace("\\", "/")
    if re.match(r"^[A-Za-z]:", n) or n.startswith("/"):
        raise ArchiveError(f"absolute path in archive: {name[:80]!r}")
    parts = [p for p in n.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise ArchiveError(f"path traversal in archive: {name[:80]!r}")
    if not parts:
        return None
    return posixpath.join(*parts)


def wanted(rel: str) -> bool:
    parts = rel.split("/")
    if any(p in DEFAULT_EXCLUDE_DIRS or p.endswith(".egg-info") for p in parts[:-1]):
        return False
    name = parts[-1]
    return name.endswith(".py") or is_js_file(name) or is_template_name(name) or looks_like_spec_file(name)


def extract_zip(archive: Path, dest: Path, *, max_files: int, max_total_bytes: int) -> int:
    """Extract analysable files from ``archive`` into ``dest``. Returns the number of files written."""
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    written = 0
    total = 0
    try:
        zf = zipfile.ZipFile(archive)
    except (zipfile.BadZipFile, OSError) as exc:
        raise ArchiveError("the upload is not a valid ZIP archive") from exc
    with zf:
        infos = zf.infolist()
        if len(infos) > max_files * 5:
            raise ArchiveError(f"archive has too many entries ({len(infos)})")
        for info in infos:
            if info.is_dir():
                continue
            rel = _normalise(info.filename)
            if rel is None:
                continue
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                continue  # never materialise symlinks
            if info.flag_bits & 0x1:
                raise ArchiveError("encrypted archives are not supported")
            if not wanted(rel):
                continue
            if info.file_size and info.compress_size and info.file_size / max(info.compress_size, 1) > _MAX_RATIO:
                raise ArchiveError(f"suspicious compression ratio for {rel[:80]!r}")
            if written >= max_files:
                raise ArchiveError(f"archive contains more than {max_files} analysable files")
            target = (root / rel).resolve()
            try:
                target.relative_to(root)
            except ValueError as exc:
                raise ArchiveError(f"path traversal in archive: {rel[:80]!r}") from exc
            target.parent.mkdir(parents=True, exist_ok=True)
            size = 0
            with zf.open(info) as src, open(target, "wb") as out:
                while chunk := src.read(_CHUNK):
                    size += len(chunk)
                    total += len(chunk)
                    if total > max_total_bytes:
                        raise ArchiveError("extracted size exceeds the configured limit")
                    out.write(chunk)
            written += 1
    if written == 0:
        raise ArchiveError("the archive contains no Python files")
    return written
