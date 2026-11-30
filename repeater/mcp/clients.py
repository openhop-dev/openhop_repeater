"""Public OAuth client metadata, exact redirects and bounded HTTPS CIMD retrieval."""

import asyncio
import ipaddress
import json
import re
import ssl
import sys
import time
from collections import OrderedDict
from urllib.parse import urlsplit


class ClientError(Exception):
    def __init__(self, code="invalid_client_metadata"):
        self.code = code
        super().__init__(code)


def redirect_matches(registered, selected):
    """Only an HTTP literal-loopback callback's port may vary."""
    try:
        _redirect(registered)
        _redirect(selected)
        if registered == selected:
            return True
        a, b = urlsplit(registered), urlsplit(selected)
        a_host = a.netloc.rsplit(":", 1)[0] if a.port is not None else a.netloc
        b_host = b.netloc.rsplit(":", 1)[0] if b.port is not None else b.netloc
        return (
            a.scheme == b.scheme == "http"
            and a.hostname == b.hostname
            and a_host == b_host
            and registered.split("://", 1)[0] == selected.split("://", 1)[0]
            and a.hostname in ("localhost", "127.0.0.1", "::1")
            and a.path == b.path
            and a.query == b.query
            and not a.fragment
            and not b.fragment
            and not a.username
            and not b.username
            and not a.password
            and not b.password
            and 1 <= (b.port or 80) <= 65535
        )
    except (ValueError, TypeError, ClientError):
        return False


def _redirect(uri):
    if (
        type(uri) is not str
        or not 1 <= len(uri) <= 2048
        or "\\" in uri
        or any(ord(c) <= 32 or ord(c) >= 127 for c in uri)
        or "#" in uri
    ):
        raise ClientError()
    try:
        p = urlsplit(uri)
        if (
            p.scheme not in ("http", "https")
            or not p.hostname
            or p.username
            or p.password
            or not p.path.startswith("/")
            or not 1 <= (p.port or 80) <= 65535
        ):
            raise ClientError()
        if p.scheme == "http" and p.hostname not in ("localhost", "127.0.0.1", "::1"):
            raise ClientError()
    except (ValueError, UnicodeError):
        raise ClientError() from None
    return uri


def validate_metadata(metadata, client_id=None):
    if type(metadata) is not dict or metadata.get("token_endpoint_auth_method") != "none":
        raise ClientError()
    if any(key in metadata for key in ("client_secret", "client_assertion", "jwks", "jwks_uri")):
        raise ClientError()
    if client_id is not None and metadata.get("client_id") != client_id:
        raise ClientError()
    redirects = metadata.get("redirect_uris")
    if type(redirects) is not list or not 1 <= len(redirects) <= 16:
        raise ClientError()
    redirects = [_redirect(uri) for uri in redirects]
    if len(set(redirects)) != len(redirects):
        raise ClientError()
    grants = metadata.get("grant_types", ["authorization_code"])
    response_types = metadata.get("response_types", ["code"])
    if (
        type(grants) is not list
        or not grants
        or len(grants) > 2
        or any(x not in ("authorization_code", "refresh_token") for x in grants)
        or "authorization_code" not in grants
        or len(set(grants)) != len(grants)
        or response_types != ["code"]
    ):
        raise ClientError()
    scope = metadata.get("scope", "openhop:read offline_access")
    if (
        type(scope) is not str
        or len(scope) > 256
        or set(scope.split()) - {"openhop:read", "offline_access"}
    ):
        raise ClientError()
    name = metadata.get("client_name", "Unnamed public client")
    if type(name) is not str or not 1 <= len(name) <= 128:
        raise ClientError()
    return {
        "client_name": name,
        "redirect_uris": redirects,
        "grant_types": grants,
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "scope": scope,
    }


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ClientError()
        result[key] = value
    return result


_DNS_SCRIPT = "import socket,json,sys; print(json.dumps(sorted({x[4][0] for x in socket.getaddrinfo(sys.argv[1],443,type=socket.SOCK_STREAM)})))"


class CIMDFetcher:
    """No redirects, proxies or DNS rebinding; TLS connects to validated IPs.

    The isolated resolver process is killable: an OS resolver cannot strand a
    non-daemon Python thread past the request/shutdown deadline.
    """

    def __init__(self, *, resolver=None, fetch=None, max_entries=128, ttl=300):
        self.resolver = resolver or self._resolve
        self.fetch = fetch or self._https
        self.max_entries = max_entries
        self.ttl = ttl
        self.cache = OrderedDict()

    @staticmethod
    async def _resolve(host):
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-I",
            "-c",
            _DNS_SCRIPT,
            host,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            data = await asyncio.wait_for(process.stdout.read(4097), 2)
            await asyncio.wait_for(process.wait(), 0.5)
            if process.returncode != 0 or len(data) > 4096:
                raise ClientError()
            return json.loads(data)
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()

    @staticmethod
    async def _https(url, addresses):
        p = urlsplit(url)
        reader, writer = await asyncio.open_connection(
            addresses[0],
            p.port or 443,
            ssl=ssl.create_default_context(),
            server_hostname=p.hostname,
            limit=16384,
        )
        try:
            target = p.path + (("?" + p.query) if p.query else "")
            writer.write(
                (
                    f"GET {target} HTTP/1.1\r\nHost: {p.netloc}\r\n"
                    "Accept: application/json\r\nConnection: close\r\n\r\n"
                ).encode("ascii")
            )
            await writer.drain()
            header = await reader.readuntil(b"\r\n\r\n")
            if len(header) > 16384:
                raise ClientError()
            rows = header.decode("iso-8859-1").split("\r\n")
            if not re.fullmatch(r"HTTP/1\.[01] 200(?: .*)?", rows[0]):
                raise ClientError()
            headers = {}
            for row in rows[1:]:
                if not row:
                    continue
                key, value = row.split(":", 1)
                key = key.lower()
                if key in headers:
                    raise ClientError()
                headers[key] = value.strip()
            if (
                headers.get("content-type", "").split(";", 1)[0].strip().lower()
                != "application/json"
                or headers.get("content-encoding", "identity") != "identity"
            ):
                raise ClientError()
            length, transfer = headers.get("content-length"), headers.get("transfer-encoding")
            if length and transfer:
                raise ClientError()
            if transfer:
                if transfer.lower() != "chunked":
                    raise ClientError()
                body = bytearray()
                while True:
                    line = await reader.readline()
                    if len(line) > 64:
                        raise ClientError()
                    size = int(line.strip(), 16)
                    if size == 0:
                        if await reader.readline() != b"\r\n":
                            raise ClientError()
                        return bytes(body)
                    if size < 0 or len(body) + size > 65536:
                        raise ClientError()
                    body.extend(await reader.readexactly(size))
                    if await reader.readexactly(2) != b"\r\n":
                        raise ClientError()
            if length:
                size = int(length)
                if not 1 <= size <= 65536:
                    raise ClientError()
                return await reader.readexactly(size)
            data = await reader.read(65537)
            if not data or len(data) > 65536:
                raise ClientError()
            # Connection-close framing: consume through EOF, not a partial TCP read.
            while len(data) <= 65536:
                more = await reader.read(65537 - len(data))
                if not more:
                    return data
                data += more
            raise ClientError()
        finally:
            writer.close()
            await writer.wait_closed()

    async def get(self, client_id):
        try:
            p = urlsplit(client_id)
            if (
                type(client_id) is not str
                or len(client_id) > 2048
                or p.scheme != "https"
                or not p.hostname
                or not p.path
                or p.fragment
                or p.username
                or p.password
                or "\\" in client_id
                or any(ord(c) <= 32 or ord(c) >= 127 for c in client_id)
                or not 1 <= (p.port or 443) <= 65535
            ):
                raise ClientError()
            now = time.monotonic()
            cached = self.cache.get(client_id)
            if cached and cached[0] > now:
                self.cache.move_to_end(client_id)
                return dict(cached[1])
            for key in list(self.cache):
                if self.cache[key][0] <= now:
                    del self.cache[key]
            # Never evict valid entries to make attacker-controlled metadata fit.
            if len(self.cache) >= self.max_entries:
                raise ClientError("temporarily_unavailable")
            addresses = await self.resolver(p.hostname)
            if not addresses or len(addresses) > 32:
                raise ClientError()
            for address in addresses:
                ip = ipaddress.ip_address(address)
                mapped = getattr(ip, "ipv4_mapped", None)
                if (
                    not ip.is_global
                    or ip.is_multicast
                    or (mapped is not None and not mapped.is_global)
                ):
                    raise ClientError()
            body = await self.fetch(client_id, addresses)
            if not isinstance(body, bytes) or len(body) > 65536:
                raise ClientError()
            document = json.loads(body, object_pairs_hook=_unique_object)
            metadata = validate_metadata(document, client_id)
            self.cache[client_id] = (now + self.ttl, metadata)
            return dict(metadata)
        except asyncio.CancelledError:
            raise
        except ClientError:
            raise
        except Exception:
            raise ClientError() from None
