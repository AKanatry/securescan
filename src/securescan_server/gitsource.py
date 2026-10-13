"""Fetching source code from a Git remote for scanning.

The remote URL is attacker-influenced (any user who may create a project can set it), so every step is defensive:

* URL: ``https`` only (``http``/``file`` are opt-in settings), no embedded credentials, no whitespace or control
  characters, and the host must resolve **only to public addresses** (loopback, private, link-local - including the
  cloud metadata address - and other non-global ranges are refused), optionally restricted to an allow-list of hosts.
  The check runs when the repository is configured and again right before every clone.
* Branch: a conservative character set that cannot start with ``-`` or contain ``..``.
* ``git`` runs without a shell, with ``--`` before the URL, a scrubbed environment (no prompts, no system or user
  configuration), only the protocol that was validated, redirects off, no submodules, no symlinks, no tags, depth 1,
  a hard timeout, and it can be killed when the scan is cancelled.
* Only analysable files are copied out of the clone (no ``.git``, no symlinks), under the same count and size limits as
  ZIP uploads. The clone itself is deleted.

DNS can change between the check and git's own lookup, so for strict environments use ``git_allowed_hosts`` or an egress
proxy as well.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import socket
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit

from securescan_server.archive import wanted
from securescan_server.config import Settings

_BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/\-]{0,99}$")
_BAD_URL_CHARS = re.compile(r"[\s\x00-\x1f\x7f\\'\"`<>{}|^]")
_MAX_URL = 500
_COPY_CHUNK = 256 * 1024
# 127.1, 0x7f.0.0.1, 2130706433, 0177.0.0.1: spellings of an IPv4 address that some resolvers expand and others do not
_NUMERIC_HOST = re.compile(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*", re.I)


class RepositoryError(ValueError):
    """The repository cannot be used (reported to the user; never contains secrets)."""


def validate_branch(name: str) -> str:
    name = name.strip()
    if not _BRANCH.match(name) or ".." in name or "//" in name or name.endswith(("/", ".lock", ".")):
        raise RepositoryError("branch names may contain letters, digits and . _ - / only")
    return name


def _public_addresses(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        raise RepositoryError("the repository host cannot be resolved") from None
    return sorted({str(i[4][0]) for i in infos})


def _is_public(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global


def validate_repo_url(url: str, settings: Settings) -> str:
    """Return the normalised URL or raise :class:`RepositoryError`."""
    url = url.strip()
    if not url or len(url) > _MAX_URL:
        raise RepositoryError("enter the repository URL")
    if re.search(r"[\x00-\x1f\x7f]", url) or url.startswith("-"):
        raise RepositoryError("the repository URL contains characters that are not allowed")
    if settings.git_allow_local_paths and (url.startswith("file://") or os.path.isabs(url)):
        path = Path(url[7:] if url.startswith("file://") else url)
        if not (path / ".git").exists() and not (path / "HEAD").exists():
            raise RepositoryError("the local path is not a Git repository")
        return str(path)
    if _BAD_URL_CHARS.search(url):
        raise RepositoryError("the repository URL contains characters that are not allowed")
    parts = urlsplit(url)
    allowed = {"https"} | ({"http"} if settings.git_allow_insecure_http else set())
    if parts.scheme not in allowed:
        raise RepositoryError("only https:// repository URLs are supported" if not settings.git_allow_insecure_http
                              else "only https:// and http:// repository URLs are supported")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise RepositoryError("do not put credentials in the URL")
    if parts.fragment or not parts.hostname:
        raise RepositoryError("the repository URL is not valid")
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        raise RepositoryError("the repository URL has an invalid port") from None
    host = parts.hostname.lower().rstrip(".")
    if _NUMERIC_HOST.fullmatch(host):
        try:
            ipaddress.ip_address(host)
        except ValueError:
            raise RepositoryError("write IP addresses in their canonical form (for example 203.0.113.7)") from None
    if settings.git_allowed_hosts and host not in {h.lower() for h in settings.git_allowed_hosts}:
        raise RepositoryError(f"repositories on {host} are not allowed on this server")
    if not settings.git_allow_private_hosts:
        addresses = _public_addresses(host, port)
        if not addresses or not all(_is_public(a) for a in addresses):
            raise RepositoryError("the repository host does not resolve to a public address")
    return url


def _git_env(home: Path) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(home),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ALLOW_PROTOCOL": "https:http:file",  # the -c protocol.* switches below narrow this further
        "LC_ALL": "C",
    }
    for key in ("SystemRoot", "SYSTEMROOT", "TEMP", "TMP"):  # Windows needs these to run at all
        if key in os.environ:
            env[key] = os.environ[key]
    return env


def _protocol_args(url: str, settings: Settings) -> list[str]:
    scheme = urlsplit(url).scheme
    args = ["-c", "protocol.allow=never"]
    if scheme in {"https", "http"}:
        args += ["-c", f"protocol.{scheme}.allow=always"]
    else:  # a validated local path (settings.git_allow_local_paths)
        args += ["-c", "protocol.file.allow=always"]
    return args


def _run(cmd: list[str], env: dict[str, str], timeout: int, on_proc: Callable[[subprocess.Popen[bytes]], None] | None,
         cwd: Path | None = None) -> tuple[int, str]:
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=env, cwd=cwd)
    if on_proc is not None:
        on_proc(proc)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise RepositoryError(f"fetching the repository took longer than {timeout} s") from None
    text = (out + b"\n" + err).decode("utf-8", "replace")
    return proc.returncode, text


def _friendly(stderr: str) -> str:
    low = stderr.lower()
    if "remote branch" in low and "not found" in low:
        return "the branch was not found in the repository"
    if "not found" in low or "does not exist" in low or "repository not found" in low:
        return "the repository was not found (or it is private: only public repositories are supported)"
    if "authentication" in low or "could not read username" in low or "terminal prompts disabled" in low:
        return "the repository requires authentication (only public repositories are supported)"
    if "could not resolve host" in low:
        return "the repository host cannot be resolved"
    if "redirect" in low:
        return "the repository URL redirects elsewhere; use its canonical URL"
    return "git could not fetch the repository"


def _copy_wanted(clone: Path, dest: Path, max_files: int, max_total_bytes: int) -> int:
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    written = 0
    total = 0
    for dirpath, dirnames, filenames in os.walk(clone, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for name in sorted(filenames):
            src = Path(dirpath) / name
            rel = src.relative_to(clone).as_posix()
            if src.is_symlink() or not wanted(rel):
                continue
            if written >= max_files:
                raise RepositoryError(f"the repository contains more than {max_files} analysable files")
            target = (root / rel).resolve()
            try:
                target.relative_to(root)
            except ValueError:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with open(src, "rb") as fin, open(target, "wb") as fout:
                while chunk := fin.read(_COPY_CHUNK):
                    total += len(chunk)
                    if total > max_total_bytes:
                        raise RepositoryError("the repository exceeds the configured size limit")
                    fout.write(chunk)
            written += 1
    if written == 0:
        raise RepositoryError("the repository contains no Python files")
    return written


def fetch_repository(url: str, branch: str | None, dest: Path, settings: Settings, *,
                     on_proc: Callable[[subprocess.Popen[bytes]], None] | None = None) -> tuple[str, str]:
    """Clone ``url`` (shallow) and copy its analysable files into ``dest``. Returns ``(commit sha, branch)``."""
    if not settings.git_enabled:
        raise RepositoryError("Git repositories are disabled on this server")
    url = validate_repo_url(url, settings)  # again: DNS and settings may have changed since it was configured
    branch = validate_branch(branch) if branch else None
    if shutil.which("git") is None:
        raise RepositoryError("git is not installed on the server")
    timeout = max(5, settings.git_timeout_seconds)
    with tempfile.TemporaryDirectory(prefix="ss-git-") as tmp:
        work = Path(tmp)
        clone = work / "repo"
        env = _git_env(work)
        cmd = ["git", *_protocol_args(url, settings),
               "-c", "core.symlinks=false", "-c", "http.followRedirects=false", "-c", "advice.detachedHead=false",
               "clone", "--depth", "1", "--single-branch", "--no-tags", "--no-recurse-submodules"]
        if branch:
            cmd += ["--branch", branch]
        cmd += ["--", url, str(clone)]
        code, text = _run(cmd, env, timeout, on_proc)
        if code != 0:
            raise RepositoryError(_friendly(text))
        git_dir = clone / ".git"
        _, sha = _run(["git", f"--git-dir={git_dir}", "rev-parse", "HEAD"], env, 30, None)
        _, head = _run(["git", f"--git-dir={git_dir}", "rev-parse", "--abbrev-ref", "HEAD"], env, 30, None)
        sha, head = sha.strip().splitlines()[0] if sha.strip() else "", head.strip().splitlines()[0] if head.strip() else ""
        if not re.fullmatch(r"[0-9a-f]{40,64}", sha):
            raise RepositoryError("git did not report a commit")
        _copy_wanted(clone, dest, settings.max_archive_files, settings.max_extracted_mb * 1024 * 1024)
        return sha, branch or (head if head and head != "HEAD" else "")
