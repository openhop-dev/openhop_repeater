"""Pure optional MCP settings. Importing this module never loads the MCP SDK."""

import ipaddress
import re
from dataclasses import dataclass, field, fields
from urllib.parse import urlsplit


class ConfigError(ValueError):
    """A safe field/rule diagnostic; never includes operator-supplied values."""

    def __init__(self, message: str, code: str = "invalid_mcp_config"):
        self.code = code
        super().__init__(message)


@dataclass(frozen=True)
class MCPAuthSettings:
    mode: str = "token"
    access_token_minutes: int = 15
    refresh_token_days: int = 30
    authorization_code_seconds: int = 120
    allow_dynamic_registration: bool = True


@dataclass(frozen=True)
class MCPPermissions:
    monitoring: bool = True


@dataclass(frozen=True)
class MCPLimits:
    max_concurrent_calls: int = 4
    max_pending_calls: int = 4
    request_timeout_seconds: int = 15
    oauth_request_timeout_seconds: int = 8
    max_concurrent_auth_requests: int = 4
    max_pending_authorizations: int = 64
    max_registered_clients: int = 128
    max_active_grants: int = 128
    max_rows: int = 200
    max_history_hours: int = 168
    max_request_bytes: int = 65536
    max_response_bytes: int = 65536


@dataclass(frozen=True)
class MCPSettings:
    enabled: bool = False
    host: str = "0.0.0.0"
    port: int = 8001
    path: str = "/mcp"
    public_url: str = ""
    issuer: str = ""
    allow_insecure_loopback: bool = False
    allowed_origins: tuple[str, ...] = ()
    # Canonical string CIDRs; no DNS lookups are performed.
    trusted_proxy_cidrs: tuple[str, ...] = ()
    additional_lan_cidrs: tuple[str, ...] = ()
    auth: MCPAuthSettings = field(default_factory=MCPAuthSettings)
    permissions: MCPPermissions = field(default_factory=MCPPermissions)
    limits: MCPLimits = field(default_factory=MCPLimits)


_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_PATH = re.compile(r"/(?:[A-Za-z0-9._~-]+/)*[A-Za-z0-9._~-]+", re.ASCII)
_RESERVED = ("/authorize", "/consent", "/token", "/register", "/revoke", "/.well-known", "/health")

# Explicit ranges stay consistent across supported Python ipaddress versions.
LAN_CIDRS = (
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
    "100.64.0.0/10",
)


def lan_peer(peer, additional_cidrs=()):
    """Admit an actual socket IP, never a forwarded identity or DNS lookup."""
    try:
        if not isinstance(peer, str) or "%" in peer:
            return False
        address = ipaddress.ip_address(peer)
        address = getattr(address, "ipv4_mapped", None) or address
        return not (address.is_unspecified or address.is_multicast) and any(
            address in ipaddress.ip_network(cidr) for cidr in (*LAN_CIDRS, *additional_cidrs)
        )
    except ValueError:
        return False


def _token_host(host, cidrs, field):
    try:
        ipaddress.ip_address(host)
    except ValueError:
        # Canonical hostnames identify a resource, not peer authority: actual
        # socket admission still applies regardless of a DNS resolution.
        return
    if not lan_peer(host, cidrs):
        raise _invalid(field, "requires a local/LAN address in token mode")


def _invalid(field: str, rule: str = "is invalid") -> ConfigError:
    return ConfigError(f"mcp.{field} {rule}", "invalid_mcp_" + field.replace(".", "_"))


def _boolean(value, name: str) -> bool:
    if type(value) is not bool:
        raise _invalid(name, "must be a boolean")
    return value


def _integer(value, name: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise _invalid(name, f"must be an integer between {minimum} and {maximum}")
    return value


def _host(value, name: str) -> str:
    if type(value) is not str or not value or len(value) > 253 or "%" in value:
        raise _invalid(name, "must be a valid IP literal or hostname")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    lowered = value.lower()
    if not all(_HOST_LABEL.fullmatch(label) for label in lowered.split(".")) or re.fullmatch(
        r"[0-9.]+", lowered
    ):
        raise _invalid(name, "must be a valid IP literal or hostname")
    return lowered


def _literal_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _path(value) -> str:
    if (
        type(value) is not str
        or len(value) > 1024
        or not _PATH.fullmatch(value)
        or any(segment in (".", "..") for segment in value.split("/"))
    ):
        raise _invalid("path", "must be a canonical absolute nonempty resource path")
    if any(value == route or value.startswith(route + "/") for route in _RESERVED):
        raise _invalid("path", "collides with a reserved OAuth route")
    return value


def _url(value, name: str, *, path: str = "") -> tuple[str, str, str]:
    """Return canonical URL, origin and hostname, rejecting normalization."""
    if (
        type(value) is not str
        or not value
        or len(value) > 2048
        or any(ord(char) <= 32 or ord(char) >= 127 for char in value)
        or "\\" in value
    ):
        raise _invalid(name, "must be a canonical absolute HTTP(S) URL")
    try:
        parts = urlsplit(value)
        if (
            parts.scheme not in ("https", "http")
            or not parts.hostname
            or "@" in parts.netloc
            or parts.query
            or parts.fragment
            or parts.path != path
        ):
            raise _invalid(name, "must be a canonical absolute HTTP(S) URL with the exact path")
        host = _host(parts.hostname, name)
        port = parts.port
    except (ValueError, UnicodeError):
        raise _invalid(name, "must be a canonical absolute HTTP(S) URL") from None
    if port is not None:
        _integer(port, name, 1, 65535)
    authority = f"[{host}]" if ":" in host else host
    if port is not None and port != (443 if parts.scheme == "https" else 80):
        authority += f":{port}"
    origin = f"{parts.scheme}://{authority}"
    canonical = origin + path
    if value != canonical:
        raise _invalid(name, "must already be canonical; normalization is not accepted")
    return canonical, origin, host


def _list(value, name: str) -> list:
    if type(value) is not list or len(value) > 64:
        raise _invalid(name, "must be a list of at most 64 entries")
    return value


def _origins(
    root: dict, insecure: bool, host: str, *, token=False, lan_cidrs=()
) -> tuple[str, ...]:
    origins = []
    for entry in _list(root.get("allowed_origins", []), "allowed_origins"):
        canonical, _, origin_host = _url(entry, "allowed_origins")
        if token:
            _token_host(origin_host, lan_cidrs, "allowed_origins")
            if canonical not in origins:
                origins.append(canonical)
            continue
        if not canonical.startswith("https://") and not (
            insecure and _literal_loopback(host) and _literal_loopback(origin_host)
        ):
            raise _invalid(
                "allowed_origins", "requires HTTPS except explicitly allowed literal loopback"
            )
        if canonical not in origins:
            origins.append(canonical)
    return tuple(origins)


def _proxy_cidrs(root: dict, name="trusted_proxy_cidrs") -> tuple[str, ...]:
    cidrs = []
    for entry in _list(root.get(name, []), name):
        if type(entry) is not str or len(entry) > 64 or "/" not in entry or "%" in entry:
            raise _invalid(name, "must contain valid CIDR networks")
        try:
            network = str(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            raise _invalid(name, "must contain valid CIDR networks") from None
        if name == "additional_lan_cidrs":
            parsed = ipaddress.ip_network(network)
            if (
                parsed.prefixlen < (8 if parsed.version == 4 else 16)
                or parsed.network_address.is_unspecified
                or parsed.network_address.is_multicast
            ):
                raise _invalid(name, "requires specific LAN prefixes, not public-wide ranges")
        if network not in cidrs:
            cidrs.append(network)
    return tuple(cidrs)


def _check_web_listener(config: dict, host: str, port: int) -> None:
    # Match existing HTTP listener defaults, without DNS/network access. Unknown
    # hostname overlap is rejected conservatively instead of resolving at parse time.
    http = config.get("http")
    http = http if isinstance(http, dict) else {}
    enabled = http.get("enabled", True)
    if isinstance(enabled, str):
        enabled = enabled.strip().lower() in ("1", "true", "yes", "on")
    if enabled is False or enabled == 0:
        return
    try:
        http_port = int(http.get("port", 8000))
    except (TypeError, ValueError, OverflowError):
        http_port = 8000
    if http_port != port:
        return
    http_host = http.get("host")
    if not http_host:
        # The existing web listener defaults to a wildcard. This is collision
        # detection only; the optional MCP service never chooses that default.
        raise _invalid("port", "collides with the enabled web listener")
    try:
        http_host = _host(http_host, "host")
    except ConfigError:
        raise _invalid("port", "may collide with the enabled web listener") from None
    try:
        web_address = ipaddress.ip_address(http_host)
        mcp_address = ipaddress.ip_address(host)
    except ValueError:
        raise _invalid("port", "may collide with the enabled web listener") from None
    if web_address == mcp_address or web_address.is_unspecified or mcp_address.is_unspecified:
        raise _invalid("port", "collides with the enabled web listener")


# Hard ceilings are independent of the configurable per-request defaults.
_LIMIT_BOUNDS = {
    "max_concurrent_calls": (1, 32),
    "max_pending_calls": (0, 128),
    "request_timeout_seconds": (1, 120),
    "oauth_request_timeout_seconds": (1, 60),
    "max_concurrent_auth_requests": (1, 32),
    "max_pending_authorizations": (1, 1024),
    "max_registered_clients": (1, 4096),
    "max_active_grants": (1, 4096),
    "max_rows": (1, 200),
    "max_history_hours": (1, 168),
    "max_request_bytes": (1024, 1048576),
    "max_response_bytes": (1024, 1048576),
}
_AUTH_BOUNDS = {
    "access_token_minutes": (1, 60),
    "refresh_token_days": (1, 90),
    "authorization_code_seconds": (1, 300),
}


def _mapping(value, name: str, allowed: set[str]) -> dict:
    if type(value) is not dict:
        raise _invalid(name, "must be a mapping")
    if set(value) - allowed:
        raise _invalid(name, "contains unsupported settings")
    return value


def _auth(root: dict) -> MCPAuthSettings:
    value = _mapping(root.get("auth", {}), "auth", {f.name for f in fields(MCPAuthSettings)})
    mode = value.get("mode", "token")
    if type(mode) is not str or mode not in ("token", "oauth"):
        raise _invalid("auth.mode", "must be token or oauth")
    kwargs = {
        name: _integer(value.get(name, getattr(MCPAuthSettings(), name)), "auth." + name, *bounds)
        for name, bounds in _AUTH_BOUNDS.items()
    }
    return MCPAuthSettings(
        mode=mode,
        allow_dynamic_registration=_boolean(
            value.get("allow_dynamic_registration", True), "auth.allow_dynamic_registration"
        ),
        **kwargs,
    )


def _limits(root: dict) -> MCPLimits:
    value = _mapping(root.get("limits", {}), "limits", set(_LIMIT_BOUNDS))
    defaults = MCPLimits()
    return MCPLimits(
        **{
            name: _integer(value.get(name, getattr(defaults, name)), "limits." + name, *bounds)
            for name, bounds in _LIMIT_BOUNDS.items()
        }
    )


def parse_settings(config: dict) -> MCPSettings:
    """Read an isolated normalized snapshot, without mutating desired state."""
    if type(config) is not dict:
        raise ConfigError("Configuration must be a mapping", "invalid_config_root")
    if "mcp" not in config:
        return MCPSettings()
    root = config["mcp"]
    if type(root) is not dict:
        raise ConfigError("mcp must be a mapping", "invalid_mcp_root")
    enabled = root.get("enabled", False)
    if type(enabled) is not bool:
        raise ConfigError("mcp.enabled must be a boolean", "invalid_mcp_enabled")
    if not enabled:
        return MCPSettings()
    _mapping(root, "config", {f.name for f in fields(MCPSettings)} - {"issuer"})
    auth = _auth(root)
    permissions = _mapping(root.get("permissions", {}), "permissions", {"monitoring"})
    permissions = MCPPermissions(
        _boolean(permissions.get("monitoring", True), "permissions.monitoring")
    )
    limits = _limits(root)
    token = auth.mode == "token"
    host = _host(root.get("host", "0.0.0.0" if token else "127.0.0.1"), "host")
    port = _integer(root.get("port", 8001), "port", 1, 65535)
    path = _path(root.get("path", "/mcp"))
    public_url, issuer, public_host = _url(root.get("public_url", ""), "public_url", path=path)
    insecure = _boolean(root.get("allow_insecure_loopback", False), "allow_insecure_loopback")
    if insecure and (
        not public_url.startswith("http://")
        or not _literal_loopback(host)
        or not _literal_loopback(public_host)
    ):
        raise _invalid(
            "allow_insecure_loopback", "requires an HTTP literal-loopback bind/public profile"
        )
    lan_cidrs = _proxy_cidrs(root, "additional_lan_cidrs")
    if token:
        _token_host(public_host, lan_cidrs, "public_url")
        if host not in ("0.0.0.0", "::"):
            _token_host(host, lan_cidrs, "host")
    elif not public_url.startswith("https://"):
        if not insecure or not _literal_loopback(host) or not _literal_loopback(public_host):
            raise _invalid(
                "public_url", "requires HTTPS except explicitly allowed literal loopback"
            )
    origins = _origins(root, insecure, host, token=token, lan_cidrs=lan_cidrs)
    cidrs = _proxy_cidrs(root)
    if insecure and cidrs:
        raise _invalid("trusted_proxy_cidrs", "cannot be combined with insecure loopback mode")
    _check_web_listener(config, host, port)
    return MCPSettings(
        enabled=True,
        host=host,
        port=port,
        path=path,
        public_url=public_url,
        issuer=issuer,
        allow_insecure_loopback=insecure,
        allowed_origins=origins,
        trusted_proxy_cidrs=cidrs,
        additional_lan_cidrs=lan_cidrs,
        auth=auth,
        permissions=permissions,
        limits=limits,
    )
