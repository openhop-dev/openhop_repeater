"""CIMD is a generic public-client protocol, not a client-name exception."""

import json

import pytest
from repeater.mcp.clients import CIMDFetcher, ClientError, redirect_matches, validate_metadata

URL = "https://public.example/client.json"


def document(**changes):
    return dict(
        {
            "client_id": URL,
            "client_name": "Synthetic public client",
            "redirect_uris": ["http://localhost:27890/callback?client_id=exact"],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        },
        **changes,
    )


@pytest.mark.parametrize(
    "selected,allowed",
    [
        ("http://localhost:48391/callback?client_id=exact", True),
        ("http://127.0.0.1:27890/callback?client_id=exact", False),
        ("http://localhost.evil.example:27890/callback?client_id=exact", False),
        ("http://localhost:27890/other?client_id=exact", False),
        ("http://localhost:27890/callback?client_id=other", False),
        ("http://localhost:27890/callback?client_id=exact#fragment", False),
        (" http://localhost:48391/callback?client_id=exact", False),
        ("http://local\nhost:48391/callback?client_id=exact", False),
        ("HTTP://localhost:48391/callback?client_id=exact", False),
        ("http://LOCALHOST:48391/callback?client_id=exact", False),
    ],
)
def test_only_loopback_port_may_change(selected, allowed):
    assert redirect_matches(document()["redirect_uris"][0], selected) is allowed
    assert not redirect_matches(
        "https://example.com:443/callback", "https://example.com:8443/callback"
    )


@pytest.mark.asyncio
async def test_cimd_validated_pinned_and_cached_without_name_special_case():
    calls = []

    async def resolve(host):
        calls.append(("resolve", host))
        return ["1.1.1.1"]

    async def fetch(url, addresses):
        calls.append(("fetch", tuple(addresses)))
        return json.dumps(document()).encode()

    fetcher = CIMDFetcher(resolver=resolve, fetch=fetch, max_entries=1)
    assert (await fetcher.get(URL))["token_endpoint_auth_method"] == "none"
    assert (await fetcher.get(URL))["client_name"] == "Synthetic public client"
    assert len(calls) == 2
    with pytest.raises(ClientError):
        await fetcher.get("https://another.example/client.json")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "addresses",
    [
        ["127.0.0.1"],
        ["10.0.0.1"],
        ["::1"],
        ["169.254.169.254"],
        ["1.1.1.1", "192.168.1.1"],
        ["::ffff:127.0.0.1"],
        ["ff02::1"],
        ["ff0e::1"],
    ],
)
async def test_cimd_private_mixed_mapped_multicast_dns_never_fetched(addresses):
    fetched = []

    async def resolve(host):
        return addresses

    async def fetch(*args):
        fetched.append(args)
        return json.dumps(document()).encode()

    with pytest.raises(ClientError):
        await CIMDFetcher(resolver=resolve, fetch=fetch).get(URL)
    assert fetched == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [
        {"client_id": "https://other.example/client.json"},
        {"token_endpoint_auth_method": "client_secret_post"},
        {"token_endpoint_auth_method": None},
        {"redirect_uris": ["http://192.168.1.1/callback"]},
    ],
)
async def test_cimd_identity_and_public_method_required(change):
    async def resolve(host):
        return ["1.1.1.1"]

    async def fetch(*args):
        return json.dumps(document(**change)).encode()

    with pytest.raises(ClientError):
        await CIMDFetcher(resolver=resolve, fetch=fetch).get(URL)


@pytest.mark.asyncio
async def test_cimd_size_and_duplicate_security_metadata_rejected():
    async def resolve(host):
        return ["1.1.1.1"]

    for body in (
        b" " * 65537,
        b'{"token_endpoint_auth_method":"none","token_endpoint_auth_method":"client_secret_post"}',
    ):

        async def fetch(*args):
            return body

        with pytest.raises(ClientError):
            await CIMDFetcher(resolver=resolve, fetch=fetch).get(URL)


@pytest.mark.parametrize("method", [None, "client_secret_post", "private_key_jwt", "unknown"])
def test_dcr_omitted_confidential_unknown_rejected(method):
    body = document()
    if method is None:
        del body["token_endpoint_auth_method"]
    else:
        body["token_endpoint_auth_method"] = method
    with pytest.raises(ClientError):
        validate_metadata(body)
