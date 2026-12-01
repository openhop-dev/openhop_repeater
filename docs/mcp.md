# Optional MCP monitoring and controls

**Candidate status:** unreleased feature branch, not a published release. The
[prior acceptance record](mcp-client-acceptance.md) describes an earlier read-only
snapshot. It is historical evidence, not acceptance of the new token-access
choice or write tools. Current backend tests, packaged UI, installed clients and
deployment must be accepted separately.

openHop Repeater exposes bounded monitoring/settings reads and explicit
write-scoped controls over **Streamable HTTP**, using the official Python MCP SDK. The listener is part of the native
daemon lifecycle but separate from the CherryPy web/API listener. It is disabled
by default. Installing the extra does not enable it, open a port, or configure a
proxy. There is no stdio server or legacy SSE endpoint.

Choose token access at creation: **Read-only** (UI default) grants `openhop:read`;
**Read-write** grants `openhop:read openhop:write`. Read-write also authorizes
allowlisted public settings, RF configuration saves, duty cycle, direct/flood
adverts and repeater restart. It is not unrestricted administration: no tool
exposes credential/private-key management, arbitrary commands/HTTP, full-config
mutation, package installation, sensor polling or packet bodies.

A read-only token cannot invoke known write-tool names, and unauthorized writes
are omitted from discovery. Optional OAuth remains read-only. Enabling MCP does
not itself change repeater mode or stop ordinary RF traffic. Use the repeater's
own monitor/no-TX/null-radio settings for isolated tests.

## Normal setup: YAML opt-in, then a dedicated agent token

Use the **existing repeater**, not another server on the agent machine. The native
implementation is under [`repeater/mcp/`](../repeater/mcp/README.md) in this
repository. It needs no Core change for client connection. The normal profile is
`auth.mode: token`, direct **HTTP on a trusted LAN**, usually port **8001** and
path **`/mcp`**. No proxy, TLS certificate, domain, external identity provider,
public ingress or mandatory SSH tunnel is needed.

1. Manually opt in through the authoritative `config.yaml`: set `mcp.enabled`
   to `true`, select token mode and set the advertised URL to the repeater's
   private address. For example, update these values in its existing MCP section:

   ```yaml
   mcp:
     enabled: true
     public_url: "http://192.168.1.50:8001/mcp"
     auth:
       mode: token
   ```

   The private address is illustrative; use the repeater's actual LAN address.
2. Restart Repeater. Like GPS, the **Configuration → Access → MCP** tab is hidden
   when the loaded `mcp.enabled` flag is false or absent. There is no WebUI enable
   toggle, and a saved tab or direct URL does not bypass this visibility gate.
3. Log into the existing local administrator WebUI and open that MCP tab. Check
   the **effective** listener is running in token mode. Opted-in startup failures
   remain visible for diagnosis, but do not permit token creation. Saving later
   listener settings is not a restart; apply any required restart before onboarding.
4. Create a separate named token for each agent. Select **Read-only** unless that
   agent needs the explicit controls; select **Read-write** deliberately for those
   capabilities. There is no separate global writes-enable switch. The expiry defaults to **365
   days**, with an integer choice of **1–365 days**. Creation is available only
   when the effective MCP listener is running in token mode and desired settings
   match it (`restart_required: false`).
5. Copy the URL separately from the **one-time token**. Put the token through the
   agent's supported secret-entry facility into its credential store or process
   environment as `OPENHOP_MCP_TOKEN`. Never put the literal token in YAML,
   source, URLs, shell arguments, chat, logs or a copyable setup prompt.
6. Copy the [secret-free agent setup prompt](mcp-agent-setup.md#copyable-agent-setup-prompt).
   Require an actual successful `get_repeater_status` invocation. A discovered
   tool list or connected indicator alone is not acceptance.

Tokens are stored as hashes, shown in full only once, expire, and can be revoked
independently. The list/settings views do not return the secret or its hash.
If a token is lost or exposed, revoke its ID and create a replacement; it cannot
be recovered from the list. Disabling MCP hides its tab, but the owner listing
and revocation API remains available for recovery; neither operation enables a
listener. Disabling MCP stops access
but is not a substitute for revoking unwanted tokens. A token retains its
explicit access choice; list metadata includes required `access` and its actual
`scope` string. Privileges cannot be changed implicitly: revoke and issue a new
token if the access choice changes. Tokens do not authorize Web/API or credential
administration and are separate from OAuth grants, Web JWTs and web/API credentials.

**HTTP is unencrypted, including its Authorization header and returned data.**
Read-only scope does not prevent credential interception. Use only a trusted
LAN, restrict the interface/firewall where appropriate, and never forward the
port from the WAN. The default token-mode bind is `0.0.0.0`; this is a listen
address, not the client URL or permission for arbitrary Internet peers. Admission
checks the actual socket peer against the LAN policy, not `X-Forwarded-For` or
another caller-supplied header. A LAN-address proxy or port-forwarder can hide a
remote caller behind a LAN peer, so that check does not make WAN forwarding safe.
A specific private bind and network restrictions are appropriate on multi-homed
hosts. Token mode is a dedicated bearer-token profile, **not standard OAuth over
plain LAN HTTP**. The optional OAuth profile below keeps its stricter transport
rules.

The default socket-peer ranges are loopback, RFC1918 IPv4, IPv6 ULA and
CGNAT (`100.64.0.0/10`) private overlays. `additional_lan_cidrs: []` can admit
specific additional LAN prefixes, such as a routed IPv6 LAN prefix. It accepts
at most 64 IPv4 `/8`–`/32` or IPv6 `/16`–`/128` networks and rejects
unspecified/multicast or public-wide ranges. This does not identify an original
caller behind a LAN-address forwarder and is not a WAN publishing mechanism.

The agent/tool runtime must be able to reach the LAN URL. Its model backend can
still be cloud-hosted; this does not require a cloud-hosted MCP connector.
Hosted SaaS connectors without LAN reachability are not the target of this setup.

### WebUI delivery and management API boundary

The management UI source belongs to the standalone **RepeaterUI** repository,
but normal backend packages/images still ship the built `repeater/web/html` UI.
A UI-source change or merge alone does not deliver these controls. A matching
built UI must be included and verified separately; see
[frontend packaging](frontend-packaging.md). The combined local candidate wheel
passed earlier packaged-UI acceptance; that does not accept the new access
choice/controls, publish or deploy them, or refresh generated assets automatically.

These routes belong to the existing local web/API listener, not port 8001:

| Route | Operator purpose |
| --- | --- |
| `GET /api/mcp/settings` | Read safe desired settings, effective listener state and whether restart is required |
| `POST /api/mcp/settings` | Save validated configuration through the configuration manager; saved does not mean effective |
| `GET /api/mcp/tokens` | List nonsecret token metadata/IDs, including while disabled |
| `POST /api/mcp/create_token` | Body `{"name":"local-agent","expires_days":365,"access":"read_only"}`; `access` is required, exactly `read_only` or `read_write`; returns one-time `{"token":...,"token_info":...}` only after the running/matching token-mode checks |
| `POST /api/mcp/revoke_token` | Body `{"id":"TOKEN_ID"}`; revoke one token, including while disabled |

All management routes require the administrator's **Web JWT in the request
header**. An MCP agent token, OAuth grant or web API key is not a management
credential. Do not give the agent an administrator password or Web JWT to connect
MCP. Keep the create response out of logs, captures and reusable examples; the
ordinary list/settings responses contain no bearer token. The one-time secret
is deliberately separate from the reusable URL/setup prompt.

## Install and enable independently

Python **3.10 or newer** remains required. The optional extra pins `mcp==2.3.0`
and `uvicorn==0.54.0`; it does not request `uvicorn[standard]`, uvloop or additional
Rust/accelerator extras. Transitive SDK dependencies may still require native
wheels or a working build toolchain. Base installs do not depend on the MCP SDK.

In the intended application virtual environment, from the source checkout:

```sh
python -m pip install '.[mcp]'
# Contributors exercising enabled MCP tests:
python -m pip install -e '.[dev,mcp]'
```

Normal native installs/upgrades include the MCP extra so enabling the documented
configuration does not require a separate dependency installation:

```sh
sudo bash ./manage.sh install
# On an existing installation:
sudo bash ./manage.sh upgrade
```

These are **installation/service-changing operator commands**, not diagnostic
probes. Both local checkouts and Git sources use `hardware,mcp` by default.
For an explicitly SDK-free installation variant, set `OPENHOP_INSTALL_MCP=0` to
retain `hardware` only; that choice cannot enable MCP without installing its
extra. The switch does not uninstall an already installed SDK or disable the
runtime listener. Base Python package installs without `[mcp]` remain SDK-free.

Standard Docker builds also include the extra, but do not enable the listener:

```sh
docker build -f dockerfile -t openhop-repeater:mcp .
```

`INSTALL_MCP=1` is the default and installs `.[rrd,mcp]`; explicitly building with
`--build-arg INSTALL_MCP=0` retains an SDK-free `.[rrd]` variant.
Neither build adds a published port, Compose ingress, device access or a runtime
MCP setting. An operator must separately enable MCP in the mounted authoritative
configuration and arrange direct, trusted-LAN reachability. A container's
`127.0.0.1` is the container itself, not the LAN host. Use an appropriate private
bind/network and restrict any container port mapping to the trusted LAN. Do not
publish it to the WAN or add a proxy as a normal setup requirement. Keep the
existing persistent storage mount and service-account ownership. Container port
mapping, peer-address preservation and LAN admission still need acceptance on
the selected deployment network.

### Platform boundaries

Do not assume the optional dependency closure is installable on every platform
that runs the base repeater. ARM64 CPython 3.10 binary dependency download has
been checked, but download is not execution or hardware acceptance. ARMv7 wheel
availability remains unclassified; a failed cross-platform download is not proof
that ARMv7 is fundamentally unsupported. Buildroot's fixed dependency list,
`--no-deps`/binary-only installation path, and bare Debian package dependency
metadata (which still permits Python >=3.9) have not been adapted/accepted for
this extra. They are explicit gaps, not working MCP installation methods. Do not
raise the project's Python floor or substitute another framework to mask them.
Native installer/system tests and an actual Docker image build are also separate
acceptance gates.

## Authoritative configuration and restart

The local WebUI is the normal configuration path. For manual administration,
edit your existing `config.yaml`, not the repository example. Keep a private
backup, preserve service ownership, and restart after validation. All MCP listener,
authentication and limit settings are **restart-only**. A file edit or successful
WebUI/API save is not a live reload; a subsequent save can overwrite an edit that
the process has not loaded. Check desired settings, `restart_required` and the
effective listener separately. The management API does not restart the service.

For embedded/isolated instances or externally managed plugin services, set
`services.plugin_manager.enabled: false` in the same YAML before startup. This
prevents host plugin-manager provisioning/startup; its default `true` preserves
normal packaged-install behavior. It is a manual startup policy, not an MCP tool
or a remotely callable service-management operation.

The example below stays **disabled** and leads with the normal token profile.
`public_url` is an **advertised agent URL**, not a request for public hosting.
Replace its illustrative private address with your own LAN IP or LAN-resolvable
name before enabling; never use the wildcard bind address as the client URL.
The parser's `public_url` default is empty, so enabled configuration must supply
one. Other values below are the shared defaults; OAuth-specific settings do not
set the lifetime of a WebUI-issued token. `issuer` is derived from the URL's
**root origin** for OAuth and must not be added as a setting.

```yaml
mcp:
  enabled: false
  host: "0.0.0.0"
  port: 8001
  path: /mcp
  public_url: "http://192.168.1.50:8001/mcp"
  allow_insecure_loopback: false
  allowed_origins: []
  trusted_proxy_cidrs: []
  additional_lan_cidrs: []
  auth:
    mode: token
    # Optional OAuth settings, not the agent-token expiry:
    access_token_minutes: 15
    refresh_token_days: 30
    authorization_code_seconds: 120
    allow_dynamic_registration: true
  permissions:
    monitoring: true
  limits:
    max_concurrent_calls: 4
    max_pending_calls: 4
    request_timeout_seconds: 15
    oauth_request_timeout_seconds: 8
    max_concurrent_auth_requests: 4
    max_pending_authorizations: 64
    max_registered_clients: 128
    max_active_grants: 128
    max_rows: 200
    max_history_hours: 168
    max_request_bytes: 65536
    max_response_bytes: 65536
```

Enabled settings reject unsupported keys, strings standing in for booleans or
integers, unsafe URLs and listener collisions. The resource path must be canonical,
nonempty and absolute, without trailing slash or dot segments; the `/authorize`,
`/consent`, `/token`, `/register`, `/revoke`, `/.well-known` and `/health` subtrees
are reserved. `public_url` must exactly include `path`, with no userinfo, query or
fragment. Noncanonical spellings, including an explicit default HTTPS port, are
rejected rather than silently normalized. Hostnames/IPs and CIDRs are validated
without DNS lookups. Origin/CIDR lists have at most 64 entries. Inactive fields
are bypassed when `enabled: false`; disabling remains possible even with an old
invalid inactive value.

Integer settings have these inclusive parser ranges:

| Setting under `mcp` | Range |
| --- | --- |
| `port` | 1–65535 |
| `auth.access_token_minutes` | 1–60 |
| `auth.refresh_token_days` | 1–90 |
| `auth.authorization_code_seconds` | 1–300 |
| `limits.max_concurrent_calls`, `limits.max_concurrent_auth_requests` | 1–32 |
| `limits.max_pending_calls` | 0–128 |
| `limits.request_timeout_seconds` | 1–120 |
| `limits.oauth_request_timeout_seconds` | 1–60 |
| `limits.max_pending_authorizations` | 1–1024 |
| `limits.max_registered_clients`, `limits.max_active_grants` | 1–4096 |
| `limits.max_rows` | 1–200; hard release ceiling |
| `limits.max_history_hours` | 1–168; query duration, not promised retention |
| `limits.max_request_bytes`, `limits.max_response_bytes` | 1024–1048576 |

`POST /api/config_import` accepts `{"config":{"mcp":{...}}}` using authenticated
**web API** credentials, even during initial setup. A request containing MCP is
never covered by the legacy unauthenticated first-run restore exception. Sections
merge shallowly: supplied nested `auth`, `permissions` or `limits` mappings replace
those mappings, with omitted fields then taking parser defaults. Enabled MCP is
validated before persistence; failures return safe field/rule diagnostics and
`error_code`, not the submitted value. A successful MCP import reports `saved`
and `restart_required: true`; it does not rebind the running listener or perform
a restart merely because `restart_after` was supplied. The CherryPy OpenAPI
contract describes this config/statistics seam, not the separate OAuth routes.

## Optional OAuth profile

Select **`auth.mode: oauth` explicitly** only for the browser authorization flow.
It is separate from WebUI-issued LAN tokens: those tokens do not become OAuth
grants when you change mode. The OAuth-only material below is not a prerequisite
for normal LAN-token setup. Its transport remains HTTPS, apart from the explicit
isolated literal-loopback test exception. Do not enable that exception to make
OAuth work over a private LAN address.

For an already provisioned optional HTTPS deployment, the essential settings are:

```yaml
mcp:
  enabled: true
  host: "127.0.0.1"
  port: 8001
  path: /mcp
  public_url: "https://mcp.example.net/mcp"
  allow_insecure_loopback: false
  trusted_proxy_cidrs: ["127.0.0.1/32"]
  auth:
    mode: oauth
```

This is a configuration illustration, not a provisioned domain, proxy or
deployment. It does not authorize public ingress. Adapt the trusted peer to the
actual TLS-terminating proxy and apply the strict rules below.

### TLS, origin and reverse proxy (OAuth only)

Use a dedicated HTTPS origin, for example `https://mcp.example.net/mcp`. Its issuer
is `https://mcp.example.net`, **not** `https://mcp.example.net/mcp`. Route all of the
following paths to the MCP ASGI listener, preserving their paths and methods:

| Path (default resource path) | Purpose |
| --- | --- |
| `/mcp` | Authenticated Streamable HTTP JSON-RPC POST |
| `/.well-known/oauth-protected-resource/mcp` | Resource metadata; follows a configured custom resource path |
| `/.well-known/oauth-protected-resource` | Root metadata alias |
| `/.well-known/oauth-authorization-server` | Root-issuer discovery |
| `/authorize` | Begin authorization |
| `/consent` | Browser login, approval/denial, CSRF-bound transaction |
| `/token` | Authorization-code exchange and refresh |
| `/register` | Public dynamic registration, only if enabled |
| `/revoke` | Token revocation |
| `/health` | Minimal listener liveness; not authenticated tool acceptance |

Do not send discovery or consent through a web SPA fallback, rewrite to a
subpath issuer, redirect POST bodies, or proxy only `/mcp`. No OAuth protocol
routes are mounted in CherryPy. MCP transport uses POST with JSON responses and
stateless HTTP; authenticated non-POST resource requests return 405, rather than
opening a long-lived SSE session.

The listener requires the **actual ASGI request scheme** to be HTTPS, unless the
explicit loopback test exception applies. Merely putting `https` in `public_url`
is insufficient. The embedded Uvicorn server disables implicit forwarded-header
processing. For a TLS-terminating proxy, configure only its immediate socket-peer
CIDR in `trusted_proxy_cidrs`. The proxy must strip caller-supplied `Forwarded`
and `X-Forwarded-*` headers, then set one correlated triple:

* `X-Forwarded-For`: one literal client IP, not a comma-separated chain;
* `X-Forwarded-Proto`: exactly `https`;
* `X-Forwarded-Host`: exactly the public URL authority.

Preserve `Host` as that same public authority. Partial/conflicting triples,
`Forwarded` mixed with that triple, duplicate security headers and an incorrect
Host are rejected. Untrusted peers cannot turn plaintext into trusted HTTPS by
supplying headers. Restrict upstream access at the network boundary; do not trust
an entire LAN merely to make forwarding work. The built-in listener does not
configure certificates itself; this **optional OAuth HTTPS deployment** needs a
stripping TLS proxy with upstream reachability restricted to that proxy. The
normal direct-LAN token profile does not require one.

Browser `Origin` must exactly equal the public origin or an explicit
`allowed_origins` entry; no wildcard matching. Consent POST requires the public
origin itself. Headerless native clients are allowed. CORS does not allow browser
credential cookies cross-origin; it is not a substitute for OAuth. OAuth routes
apply no-store and browser security headers. Keep credentials, consent transaction
URLs, codes and tokens out of proxy access logs and debugging captures.

For **local isolated tests only**, HTTP can be enabled with:

```yaml
mcp:
  enabled: true
  host: "127.0.0.1"
  port: 8001
  path: /mcp
  public_url: "http://127.0.0.1:8001/mcp"
  allow_insecure_loopback: true
  trusted_proxy_cidrs: []
  auth:
    mode: oauth
```

The flag is valid only with this HTTP profile; it must be false for HTTPS.
Both bind/public hosts must be literal loopback addresses (for example
`127.0.0.1` or `::1`), never the hostname `localhost`; trusted proxies cannot be
combined with this mode. An IPv6 URL uses brackets. This exception is not LAN
plaintext OAuth support and does not authorize publishing an HTTP port. The
separate LAN-token profile above does not use this exception.

### Authorization and client identity (OAuth only)

Only OAuth public clients are accepted. Both dynamic registration (DCR) and
HTTPS Client ID Metadata Documents (CIMD) must explicitly declare
`token_endpoint_auth_method: "none"`; confidential-client secrets/assertions are
rejected. CIMD client IDs are HTTPS metadata URLs whose `client_id` matches the
URL. Retrieval is bounded and DNS/IP-pinned, rejects private/reserved destinations,
redirects and proxy-environment routing, and verifies TLS. Disabling DCR removes
`/register` and its advertised registration endpoint; eligible CIMD clients remain
possible. Client metadata is identification, not proof the client is trusted.
Review the displayed client name and callback before approval.

The browser consent page uses the same current local administrator credential
predicate and bounded login throttle as web local login. It requires an explicit
login and approval/denial, a transaction cookie and CSRF binding; it does not
accept a web JWT, web API key, pre-existing web session, anonymous mode or static
bearer token as MCP authentication. There is no fallback if a local administrator
credential is unavailable. OIDC web login is not an alternative MCP consent login.

Authorization binds the client, selected full redirect URI, S256 PKCE challenge,
resource, issuer and state; code exchange repeats those bindings. Native HTTP
callbacks permit **port variation only** for the same exact `localhost`,
`127.0.0.1` or `::1` host, scheme, path and query. Those hosts are not interchangeable.
The chosen full URI, including its actual port, is bound to the code. An HTTPS
cloud callback is a different exact URI; a Claude cloud connector callback is not
a native Claude Code loopback callback. Register each actual client callback,
not a guessed generic URL. A loopback callback browser must run on the client
host or use that client's documented remote-login flow.

`openhop:read` grants the read-only tools; OAuth cannot request or obtain `openhop:write`. If `offline_access` was requested, the
operator may leave **Allow background access** unchecked and approve access-only
authorization. Refresh issuance also requires the client's refresh grant type.
Refresh tokens rotate; reuse revokes the family, including current access. The
family has an absolute expiry rather than extending indefinitely on refresh.
Revocation, credential change/removal and store validation are rechecked at tool
admission, including after a worker queue wait. Changing the current local admin
credential invalidates the previous MCP credential epoch, including a changed
in-memory legacy credential after a failed save. Rotating only the web JWT secret
does **not** rotate the MCP epoch. Never restore the old credential just to revive
an old grant.

## Read-only tools

Read calls have structured output (also represented in MCP text content):

```json
{
  "source": {"public_key": null, "name": null},
  "generated_at": "2026-01-01T00:00:00Z",
  "observed_at": null,
  "data_source": "runtime-cache",
  "availability": "available",
  "truncated": false,
  "data": {}
}
```

This is a **shape example**, not a recorded observation. `source` identifies this
repeater's public key/name, nullable when unknown; never combine nodes merely by
name. `generated_at` is the captured call time; `observed_at` is the latest valid
selected observation, or null, not a freshness promise. `data_source` is
`runtime-cache` or `sqlite`; `availability` is `available` or `unavailable`.
An available empty cache/window is different from a disabled/missing subsystem.
Operational failure of configured storage is a safe MCP tool error, not a
successful unavailable/empty-history result.
`truncated: true` means rows, nested values, traversal or byte budgets limited the
result. Cache tools additionally report `selection_complete` in `data` when
applicable; an incomplete traversal is not a globally complete top-N selection.

There are no additional tool parameters, arbitrary SQL or generic REST adapters.
Integers must be JSON integers, not strings or booleans. For row-taking tools,
`limit` defaults to `min(50, max_rows)`, must be positive and at most configured
`max_rows`, whose hard release ceiling is 200. Oversized results
may be shortened again to reserve space for MCP text/structured duplication.
No cursor/offset or complete-export guarantee is provided.

### `get_repeater_status()`

No parameters. Returns cached `mode` (`forward`, `monitor`, `no_tx`), uptime,
available scalar RX/forwarded/dropped/flood/direct/duplicate counters, bounded
lifetime airtime totals, version and `radio_state` (`ok`, `disabled`, `degraded`,
`unknown`). `observed_at` is null: these are current cached counters, not a newly
measured radio sample. An `ok` state is not proof of RF reception or delivery.

### `get_repeater_settings()`

No parameters. Returns allowlisted public `repeater` settings, persistent
`duty_cycle`, `default_radio_id`, and `radios` entries containing `id` and
allowlisted RF `settings`. Numbers describe configured values (including existing
per-radio inheritance), not proof that hardware adopted a pending change. IDs
are checked against the running Fabric/default map; unknown, duplicate or
mismatched mappings fail rather than selecting another radio silently. No
hardware poll, transport address, token, password, key or full config is returned.
Read this before changing settings. Like all tools, monitoring permission is
required even for a write-scoped token.

### `get_sensor_readings(names=null, limit=50)`

`names` is null or a list of exact nonempty sensor names (each at most 128
characters; list length at most `min(max_rows, 1000)`). Null selects all cached
names; an empty list selects none. Output `data.readings` retains cache order
and the original per-reading timestamps. Each reading uses the fixed top-level
allowlist `name`, `type`, `ok`, `timestamp`, `data`, `metrics`, `units`. Nested data
is detached, depth/entry/string bounded and filtered for credential/config/URL
and raw error text. This does not make arbitrary sensor plugins safe to publish:
audit plugin measurements for sensitive content before granting access. The
call never constructs/polls sensors, fetches device APIs or installs dependencies.
No readings means no recorded samples, not healthy sensors with zero values.

### `get_neighbor_links(active_within_seconds=90, limit=50)`

`active_within_seconds` is a finite number in **0–604800**, inclusive. It labels
recency, not a filter: inactive rows remain eligible. Output `data.links` is ordered
by `(last_seen, path_hash_size, peer_hash)` descending within the bounded inspected
set. Rows include peer hash/width, first/last seen, age, active flag, sample and
duplicate counts, last/EWMA RSSI/SNR/score, best/worst score where finite, and up
to 16 per-radio observations in retained radio order. At most 4096 source links
are inspected. Active means `age_seconds <= active_within_seconds`, **not**
reachability, a bidirectional link, or permission/trust. No ping, advert, discovery
request, prune/expiry mutation or radio I/O occurs.

### `query_packets(start_time=null, end_time=null, packet_type=null, route=null, limit=50)`

Times are timezone-aware RFC3339 strings (`Z` or numeric offset); naive times,
leap seconds, future bounds, empty/reversed windows and durations exceeding
`max_history_hours` are rejected. Fractions are normalized to microseconds.
`end_time` defaults to the call's captured now; `start_time` defaults to one hour
before the effective end. A partially specified window uses those same defaults.
The interval is **half-open `[start_time, end_time)`**, inclusive start and exclusive
end. This bounds duration, not the age of the start or storage retention.

`packet_type` is null or integer **0–15**, the stored wire type, not a name string;
all four-bit values are accepted without inferring a decoded body. `route` is null
or integer **0–3**: **0 Transport Flood, 1 Flood, 2 Direct, 3 Transport Direct**.
Null omits that filter. Rows are newest first, **timestamp DESC, id DESC**, so
same-time duplicate observations retain distinct SQLite row IDs. No deduplication
by hash occurs.

Output `data` contains `packets` and the effective RFC3339 `window`. Packet rows
contain only `id`, numeric UNIX `timestamp`, `type`, `route`, `length`, `rssi`,
`snr`, `score`, `transmitted`, `is_duplicate`, `payload_length`, bounded
`packet_hash`, `rx_radio_id`, `tx_radio_id`, and a fixed/sanitized `drop_reason`.
No payload, raw packet hex, decrypted text or decoded body is read/returned.
A recorded local transmit is not remote receipt, and duplicate rows are not
necessarily independent messages. These are historical observations, not live RF
acceptance or proof of loss.

### `get_traffic_summary(hours=null)`

`hours` is null or one of **1, 6, 24, 48, 168**, additionally restricted to values
not exceeding configured `max_history_hours`. Null selects the largest supported
value at or below 24 hours (normally 24). Output includes effective `hours`, the
same half-open `window`, `totals` (`record_count`, `local_tx_recorded_count`,
`not_transmitted_count`, `duplicate_count`), and bounded `packet_types`,
`not_transmitted_reasons`, `radios` breakdowns. A fresh coherent SQLite read
transaction covers all aggregates; cached legacy traffic summaries are not used.
Breakdowns sort by count descending, then type ascending, reason ascending, or
RX ID/TX ID/transmitted ascending respectively. Aggregate totals cover the full
window even when a breakdown is truncated. Counts include duplicate records.
`not_transmitted_count` is **not proven packet loss**; drop reasons report local
recorded decisions, not end-to-end delivery or radio health.

## Explicit write tools

These tools require **both** read/write scopes from a token created with
`access: "read_write"`. Their SDK annotations are not an authorization mechanism:
server-side guards reject direct calls from read-only/OAuth clients and recheck
persisted revocation/expiry after the worker queue and ConfigManager lock waits,
before the domain handoff. Disabling MCP or monitoring permission denies all
tools; no global write-enable knob is introduced.

- `set_repeater_mode(mode)`: exact `forward`, `monitor` or `no_tx`; persists via
  ConfigManager and invokes its existing live-update callbacks.
- `update_repeater_settings(settings)`: a nonempty object allowing only
  `node_name`, `owner_info`, `latitude`, `longitude`, `max_flood_hops`,
  `send_advert_interval_hours`, `advert_interval_minutes` and
  `direct_advert_interval_hours`. Node name must be nonblank, at most **31 UTF-8
  bytes**, with no Unicode controls. Owner info is at most **1024 UTF-8 bytes**;
  newline is allowed, other controls are not. Latitude is −90–90; longitude
  −180–180; hops is integer 0–64. Flood advert interval is integer 0 (off) or
  3–168 hours; local interval is 0 or 1–10080 minutes; direct interval is 0 or
  1–168 hours. No security/admin fields are accepted.
- `update_radio_settings(settings, radio_id=null)`: a nonempty typed RF object
  allowing only integer `frequency` (**100000000–1000000000 Hz**), `bandwidth`
  (**7800, 10400, 15600, 20800, 31250, 41700, 62500, 125000, 250000, 500000 Hz**),
  `spreading_factor` (**5–12**), `coding_rate` (**5–8**), and `tx_power`
  (**2–30 dBm**). These are application bounds, not assurance that every board
  or local regulation permits every value. Omitted/null radio ID selects the
  current default; a named ID must match exactly. Empty/unknown/ambiguous IDs
  never fall back. Default saves synchronize its configured entry/top-level RF
  defaults while preserving other radios' inherited settings. RF writes are
  deliberately **restart-only**: saved=true, applied=false, restart_required=true.
  The existing live RF path cannot confirm every power/Fabric hardware variant;
  a successful or queued retune must not be reported as confirmed application.
  No transport, GPIO, modem credential, board type or arbitrary hardware setting
  can be changed by this tool.
- `set_duty_cycle(settings)`: a nonempty object allowing boolean
  `enforcement_enabled` and/or finite numeric `max_airtime_percent` (**0.1–100**).
  Stores the existing `duty_cycle.max_airtime_per_minute` value as integer
  milliseconds per minute and invokes the existing budget-refresh path.
  Disabling enforcement may violate local regulations.
- `send_advert(mode)`: explicitly choose `direct` or `flood`. Uses the daemon's
  existing advert/send callback and respects `no_tx`. `accepted` is local send
  acceptance, **never remote delivery**. No generic message/packet passthrough.
- `restart_repeater()`: uses the existing `service_utils` scheduler. `scheduled`
  means scheduling was accepted, **not that restart completed**. Legacy or
  interrupted/timeout results without confirmed scheduling report `unknown`.

Unknown fields, explicit null patch values, booleans used as numbers, nonfinite
values and invalid types/bounds reject before any save/callback. Patches are
validated in full before persistence, never applied field-by-field in advance.
Failed saves retain previous memory/disk state and do not run live callbacks.
Tool output uses `status` (`applied`, `saved`, `accepted`, `scheduled`, `failed`,
`unknown`), `saved`, `applied`, `restart_required`, `scheduled` and safe `error_code`.
Null means not applicable or unconfirmed, not false. A saved but unsuccessful live
apply reports `saved` with `applied: null` and `restart_required: true`; settings
may be partially effective until restart. Domain rejection/save/scheduler failure
is a structured `failed` outcome, not necessarily a protocol-level tool error.

Timeout, disconnect or cancellation after domain handoff can leave an **unknown
outcome** even if a save or send finishes later. The existing bounded worker keeps
ownership until the underlying operation actually finishes. No automatic retries
are made. Inspect safe settings/service status first; never blindly retry an
advert or restart. Admission/revocation cannot undo a handoff already accepted by
the normal send/configuration/service subsystem.

### Admission and failures

The defaults admit four concurrent tool workers (reads and writes share them) plus four pending calls,
with a 15-second total request deadline. OAuth has its own four-request bound and
8-second deadline; persistent client/pending/grant quotas are independent. Request
and response bodies are each bounded to 65536 bytes by default. Sensor traversal
also has entry/depth/string budgets; a byte cap alone is not the only bound.
Cancelled/timed-out callers do not release a worker admission slot until its
underlying worker really finishes. SQLite work observes cancellation/deadlines;
MCP does not block the daemon event loop with synchronous storage work.

Tool failures expose safe codes such as `invalid_arguments`, `forbidden`,
`overloaded`, `timeout`, `cancelled`, `unavailable` or `response_too_large`, not
internal exception text or submitted arguments. HTTP admission can return 413,
429 or 503. Bound retries for reads; do not automatically retry uncertain writes.
OAuth metadata and an HTTP 200 liveness response in the optional OAuth profile do
not prove a tool is authorized. The direct token profile exposes the MCP resource,
not OAuth discovery, consent or `/health` routes.

## Private durable state and recovery

State lives at **`<storage.storage_dir>/mcp/`** (or the existing legacy/default
storage selection), not a directory named `mcp-oauth`. Relative storage paths
resolve against the config directory. The LAN-token authority uses the private
**`agent-tokens.sqlite3`, `agent-tokens.json`, `agent-tokens.key` and
`agent-tokens.lock` files at that same root**, separate from OAuth grants. It has
no old-token-schema migration or access fallback. It stores token hashes and nonsecret metadata, never a recoverable token.
Tokens are bound to the advertised resource URL; changing that URL requires new
matching tokens. Current local administrator credential changes/removal invalidate
the token authority as well; rotating only a Web JWT secret is not token rotation.
Use the WebUI's named-token list/revoke controls, including while disabled.

Keep private state directories mode **0700**, owned by the service account, and
their files mode **0600**. The optional **OAuth authority** at the MCP state root
uses these existing files:

* `oauth.sqlite3`: versioned opaque token/grant/client records;
* `initialized.json`: durable initialization/epoch anchor;
* `epoch.key`: private epoch verification key;
* `store.lock`: stable lock inode, never replaced by normal startup or reset.

The store uses SQLite rollback journals; a journal can exist during writes or
crash recovery. Back up the entire private directory with the service stopped,
including any journal, and restore the database, marker and key **together** from
one consistent snapshot. Do not copy only the database, merge stores, hand-edit
token records, substitute WAL files or expose backup contents in diagnostics.
Keep the directory, parents and backups private. Loss/corruption/mismatched state
fails closed rather than silently treating an initialized installation as new.
Deleting **all** initialization anchors is indistinguishable from first use;
protect the directory and backups against deletion as well as reading.

### Optional OAuth grant administration CLI

The following CLI manages **OAuth grants**, not WebUI-issued agent tokens. Run it
as the service account, using its interpreter and the
actual config path (the examples use `python` for that interpreter):

```sh
python -m repeater.mcp.grants --config /path/to/config.yaml list
python -m repeater.mcp.grants --config /path/to/config.yaml revoke GRANT_ID
python -m repeater.mcp.grants --config /path/to/config.yaml revoke-all
# Destructive recovery only: stop the service first, then explicitly confirm.
python -m repeater.mcp.grants --config /path/to/config.yaml reset --confirm
```

`list` returns safe grant metadata/IDs, not usable tokens. `revoke` and `revoke-all`
operate on existing state and can invalidate connected clients; reauthorization
is then required. The CLI reads only storage selection with a bounded YAML read;
it does not call the full config loader, generate identities, bootstrap services,
open sockets or construct a radio. Missing state is an error, not a request to
initialize a fresh store. List is read-only; admin mutation uses an existing-file
store. Reset is the explicit destructive exception, requires exclusive stopped
ownership, and retains the stable lock inode. Avoid resetting when revocation or
a stopped-service consistent restore is sufficient.

## Service health and troubleshooting

The existing authenticated web statistics JSON includes MCP `state`, `reason`,
`effective_endpoint` and `capability_groups`. The endpoint is the running
listener's validated public resource URL, not an unapplied desired URL; it is
null while disabled/starting/failed/stopping/stopped. Monitoring appears in the
groups only while effective permission/admission is enabled. No credentials are
included.

| State | Safe reason / interpretation |
| --- | --- |
| `disabled` | `disabled`: no optional SDK import, listener or MCP state initialization |
| `starting` | `starting`: enabled startup in progress |
| `running` | `ready`: listener ready; not proof of a valid token/grant or fresh observations |
| `stopping` | `stopping`: admission closed; owned listener/workers are draining |
| `failed` | `invalid_config`, `missing_dependency`, `bind_failed`, `auth_state_unavailable`, `startup_failed`, `startup_cancelled`, `listener_failed`, `listener_stopped` |
| `stopped` | `stopped`: owned listener/workers/store closed |

Failure is isolated from the ordinary web/radio service. Repair desired settings,
dependencies, the bind conflict or private state, then restart; do not expect a
configuration save alone to restart a failed listener. Repeated liveness probes
are not a repair for an epoch mismatch. A disabled listener has no socket; token
mode also has no `/health` route when running. Use effective WebUI/settings state
and a real authenticated status-tool call. Confirm shutdown releases the listener
before starting another process against the same storage. Never diagnose by printing
config files, authorization URLs, cookies, token databases or raw request bodies.

## Connect clients

For normal LAN tokens, use the self-contained
[agent setup prompt and environment-backed client examples](mcp-agent-setup.md).
Do not run an OAuth login for token mode. No active operator client profile was
changed. The installed Hermes native client executed all five tools in an isolated
home; Codex/Claude native LAN-token tool calls remain pending. See the exact
[client acceptance record](mcp-client-acceptance.md).

### Optional OAuth clients (operator action still required)

The following syntax was checked against current official documentation; it is
**not a claim these installed clients have completed authorization against this
server**. Replace `mcp.example.net` with your explicitly provisioned HTTPS origin.
No public ingress or client-profile installation is implied by this feature.

#### Hermes Agent (OAuth)

```sh
hermes mcp add openhop --url https://mcp.example.net/mcp --auth oauth
hermes mcp login openhop
hermes mcp test openhop
hermes mcp list
```

Complete the browser approval with the current local repeater administrator
credential; choose whether to allow background access. Hermes can identify itself
with CIMD or fall back to DCR; do not add a static Authorization header or a web
JWT. Then use `/reload-mcp` where supported, or a new session, and verify the
read-only server tools are actually loaded. Saved configuration, a standalone connection
test and tools available to the running agent are distinct checks.

#### Codex CLI (OAuth)

```sh
codex mcp add openhop --url https://mcp.example.net/mcp
codex mcp login openhop
codex mcp list
```

Use the exact callback selected by your installed Codex version, and keep resource
and issuer validation enabled. Its documented remote/no-browser login procedure
is separate from making a loopback callback public. Do not use a bearer-token
environment variable as an OAuth substitute.

#### Claude Code / Claude cloud connectors (OAuth)

```sh
claude mcp add --transport http openhop https://mcp.example.net/mcp
claude mcp get openhop
claude mcp list
```

Authenticate through `/mcp` in an interactive Claude Code session. The locally
checked Claude Code 2.1.5 CLI has no `claude mcp login` subcommand. Hosted
Claude connectors are a **different deployment**: their cloud workers need
reachable HTTPS discovery/resource/authorization paths and their exact HTTPS
callback registration, not Claude Code's local callback. Configure them only when
public ingress has been separately authorized and provisioned. Do not add a
client secret: this server accepts explicit public `none` clients only. Compatibility
with an SDK fixture is not installed Claude/hosted-connector acceptance.

Official references:

* [Hermes MCP](https://hermes-agent.nousresearch.com/docs/user-guide/features/mcp/)
  and [CLI reference](https://hermes-agent.nousresearch.com/docs/reference/cli-commands/#hermes-mcp)
* [Codex MCP](https://developers.openai.com/codex/mcp/)
* [Claude Code MCP](https://code.claude.com/docs/en/mcp)

### Acceptance boundary

The LAN-token access/control changes require new acceptance of configuration,
transport, credential management, least-privilege denial and onboarding. Earlier accepted OAuth test/source/artifact receipts remain historical
evidence only; they are **not acceptance of the changed LAN profile**. Runtime,
actual LAN admission, native status-tool execution, restart/revocation and the
matching built WebUI must be verified against the final reconciled candidate.

Isolated SDK/HTTP tests, synthetic SQLite observations, real daemon lifecycle
checks and package/schema tests establish their respective server contracts.
They do not establish installed Hermes/Codex/Claude browser approval, hosted
connector access, real reverse-proxy/public TLS ingress, installer system behavior,
ARMv7/Buildroot execution, or RF operation. Those operator/client/platform checks
remain pending until performed on explicitly authorized targets. Verify source
identity in every result, denial without the applicable token/grant, all read
tools, scoped-control denial/execution, revocation/restart behavior, private
durable state and shutdown separately.
For optional OAuth, also verify initial browser approval and the background-access
choice; neither is a requirement of the normal LAN-token profile.
