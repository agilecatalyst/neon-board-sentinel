"""Hard security guardrails: SSRF protection (OWASP A10), OS process denylist, and field hygiene."""

from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlparse

PROTECTED_PROCESS_NAMES = frozenset(
    {
        "kernel_task",
        "launchd",
        "windowserver",
        "loginwindow",
        "opendirectoryd",
        "syslogd",
        "configd",
        "coreaudiod",
        "mds",
        "mds_stores",
        "securityd",
        "trustd",
        "endpointsecurityd",
        "systemd",
        "init",
        "sshd",
    }
)

_BLOCKED_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
    }
)

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")


def is_protected_process(pid: int | None, process_name: str | None) -> bool:
    """Immutable denylist ensuring OS-critical processes can never be targeted by response actions."""
    if pid is not None and pid <= 1:
        return True
    name = (process_name or "").strip().lower()
    return name in PROTECTED_PROCESS_NAMES


def sanitize_telemetry_text(value: str | None, *, max_len: int = 512) -> str:
    """Strip control/bidi-smuggling characters and enforce a strict length ceiling."""
    if not value:
        return ""
    cleaned = _CONTROL_CHARS_RE.sub(" ", str(value))
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def validate_endpoint_url(raw_url: str) -> str:
    """Validate local or remote HTTP(S) URLs against SSRF vectors (OWASP A10)."""
    url = (raw_url or "").strip()
    if not url or len(url) > 512:
        raise ValueError("Endpoint URL must be between 1 and 512 characters.")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only http:// and https:// URLs are allowed.")
    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials in URL are not allowed.")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("URL must include a hostname.")
    if host in _BLOCKED_HOSTS or host.endswith(".metadata.google.internal"):
        raise ValueError("Cloud metadata hosts are blocked (SSRF protection).")

    def _check_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
        if ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast:
            raise ValueError("Link-local, unspecified, or multicast addresses are blocked.")

    try:
        _check_ip(ipaddress.ip_address(host))
    except ValueError as ip_err:
        if "blocked" in str(ip_err):
            raise
        try:
            for info in socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM):
                _check_ip(ipaddress.ip_address(info[4][0]))
        except socket.gaierror:
            pass

    return url.rstrip("/")
