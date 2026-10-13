"""Outbound-request safety for URLs that users control (Git remotes, notification webhooks).

* ``resolve_target`` validates a URL and resolves its host: ``https`` only (``http`` is an opt-in), no embedded
  credentials, no whitespace/control characters, canonical IP literals only, an optional host allow-list, and the host
  must resolve **only to public addresses** (loopback, private, link-local - the cloud metadata address included - and
  other non-global ranges are refused).
* ``post`` sends a request **to the addresses that were just validated**: it connects to the resolved IP and performs the
  TLS handshake with the real host name (certificate and SNI checks stay on), so DNS cannot change between the check and
  the connection. Redirects are never followed and responses are size-capped.
"""

from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

_BAD_URL_CHARS = re.compile(r"[\s\x00-\x1f\x7f\\'\"`<>{}|^]")
# 127.1, 0x7f.0.0.1, 2130706433, 0177.0.0.1: spellings of an IPv4 address that some resolvers expand and others do not
_NUMERIC_HOST = re.compile(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*", re.I)
MAX_RESPONSE_BYTES = 64 * 1024


class UnsafeUrl(ValueError):
    """The URL cannot be used (the message is safe to show to the user)."""


@dataclass(frozen=True, slots=True)
class Target:
    url: str
    scheme: str
    host: str
    port: int
    path: str  # path and query, as sent on the request line
    addresses: tuple[str, ...]  # what the host resolved to (all of them public unless private hosts were allowed)

    @property
    def host_header(self) -> str:
        default = 443 if self.scheme == "https" else 80
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port == default else f"{host}:{self.port}"


def is_public(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global


def resolve_addresses(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        raise UnsafeUrl("the host cannot be resolved") from None
    return sorted({str(i[4][0]) for i in infos})


def resolve_target(url: str, *, noun: str = "URL", allow_http: bool = False, allow_private: bool = False,
                   allowed_hosts: Iterable[str] = (), max_length: int = 500) -> Target:
    url = url.strip()
    if not url or len(url) > max_length:
        raise UnsafeUrl(f"enter the {noun}")
    if _BAD_URL_CHARS.search(url) or url.startswith("-"):
        raise UnsafeUrl(f"the {noun} contains characters that are not allowed")
    parts = urlsplit(url)
    schemes = {"https"} | ({"http"} if allow_http else set())
    if parts.scheme not in schemes:
        raise UnsafeUrl(f"only https:// {noun}s are supported" if not allow_http
                        else f"only https:// and http:// {noun}s are supported")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise UnsafeUrl("do not put credentials in the URL")
    if parts.fragment or not parts.hostname:
        raise UnsafeUrl(f"the {noun} is not valid")
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        raise UnsafeUrl(f"the {noun} has an invalid port") from None
    host = parts.hostname.lower().rstrip(".")
    if _NUMERIC_HOST.fullmatch(host):
        try:
            ipaddress.ip_address(host)
        except ValueError:
            raise UnsafeUrl("write IP addresses in their canonical form (for example 203.0.113.7)") from None
    allowed = {h.lower() for h in allowed_hosts}
    if allowed and host not in allowed:
        raise UnsafeUrl(f"{noun}s on {host} are not allowed on this server")
    addresses = resolve_addresses(host, port)
    if not allow_private and (not addresses or not all(is_public(a) for a in addresses)):
        raise UnsafeUrl("the host does not resolve to a public address")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return Target(url, parts.scheme, host, port, path, tuple(addresses))


class _PinnedConnection(http.client.HTTPConnection):
    """Connects to an already validated address; for https the handshake still uses the host name."""

    def __init__(self, target: Target, timeout: float) -> None:
        super().__init__(target.host, target.port, timeout=timeout)
        self._target = target

    def connect(self) -> None:
        last: OSError | None = None
        for address in self._target.addresses:
            try:
                sock = socket.create_connection((address, self._target.port), self.timeout)
            except OSError as exc:
                last = exc
                continue
            if self._target.scheme == "https":
                try:
                    sock = ssl.create_default_context().wrap_socket(sock, server_hostname=self._target.host)
                except (ssl.SSLError, OSError):
                    sock.close()
                    raise
            self.sock = sock
            return
        raise last or OSError("no address to connect to")


def post(target: Target, body: bytes, headers: dict[str, str], timeout: float) -> tuple[int, str]:
    """POST ``body`` and return ``(status, first bytes of the response)``. Raises ``OSError`` on network failure."""
    conn = _PinnedConnection(target, timeout)
    try:
        conn.request("POST", target.path, body=body, headers={"Host": target.host_header, **headers})
        response = conn.getresponse()
        text = response.read(MAX_RESPONSE_BYTES).decode("utf-8", "replace")
        return response.status, text
    except http.client.HTTPException as exc:
        raise OSError(f"invalid HTTP response: {type(exc).__name__}") from None
    finally:
        conn.close()
