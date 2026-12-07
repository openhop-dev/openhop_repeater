"""Resolve a local MCP connection URL, never a router's public/NAT address.

A UDP connect asks the kernel which local source address it would use for an
outbound route. No packet is sent, no DNS is consulted and no remote service is
required. Detection belongs to startup, not the pure desired-state parser.
"""

import ipaddress
import socket
from dataclasses import replace
from itertools import islice

from .config import MCPSettings, _url, lan_peer


def _route_source(family):
    destination = "2001:db8::1" if family == socket.AF_INET6 else "192.0.2.1"
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.settimeout(0.25)
            probe.connect((destination, 9))
            return probe.getsockname()[0]
    except OSError:
        return None


def _lan_address(host, cidrs):
    try:
        return lan_peer(host, cidrs) and not ipaddress.ip_address(host).is_loopback
    except (TypeError, ValueError):
        return False


def _interface_source(family, cidrs):
    import psutil

    try:
        stats = psutil.net_if_stats()
        candidates = set()
        for name, addresses in islice(psutil.net_if_addrs().items(), 64):
            if name not in stats or not stats[name].isup:
                continue
            for address in islice(addresses, 64):
                if address.family == family and _lan_address(address.address, cidrs):
                    candidates.add(address.address)
        # Without an outbound route, do not guess between unrelated networks.
        return next(iter(candidates)) if len(candidates) == 1 else None
    except (OSError, ValueError):
        return None


def resolve_settings(settings: MCPSettings) -> MCPSettings:
    """Keep the configured override blank while freezing the effective origin."""
    if not settings.enabled or settings.public_url:
        return settings
    host = settings.host
    # Recognition only: replace a wildcard with a validated LAN connection URL.
    if host in ("0.0.0.0", "::"):  # nosec B104
        family = socket.AF_INET6 if host == "::" else socket.AF_INET
        host = _route_source(family)
        if not _lan_address(host, settings.additional_lan_cidrs):
            host = _interface_source(family, settings.additional_lan_cidrs)
        if not host:
            host = "::1" if family == socket.AF_INET6 else "127.0.0.1"
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        pass  # An explicit validated bind hostname is also an explicit LAN name.
    authority = f"[{host}]" if ":" in host else host
    if settings.port != 80:
        authority += f":{settings.port}"
    _, origin, _ = _url(f"http://{authority}{settings.path}", "public_url", path=settings.path)
    return replace(settings, origin=origin)
