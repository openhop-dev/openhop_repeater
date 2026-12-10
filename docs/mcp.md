# Optional MCP monitoring and controls

**Status:** unreleased feature branch, off by default. The
[prior acceptance record](mcp-client-acceptance.md) describes an earlier snapshot,
not acceptance of every current client, package or deployment.

MCP runs inside the existing Repeater daemon on a separate **Streamable HTTP**
listener. There is no separate server to install on an agent, no stdio/legacy
SSE transport, and no OAuth mode. Agents authenticate with individually named
bearer tokens created by the owner in the WebUI.

## Enable manually

After a normal WebUI upgrade, set the following in the authoritative
`config.yaml`, then restart Repeater:

```yaml
mcp:
  enabled: true
```

The default listener is `0.0.0.0:8001/mcp`. Its connection URL is detected at
startup from the local outbound-route source address, without sending a probe
packet, querying GitHub or depending on a public-IP service. A router's public
NAT address is not a LAN destination. Without a usable outbound route, a single
unambiguous up LAN interface is used; otherwise detection falls back to loopback.
Multi-network, VPN or container deployments can override the address if needed.

In **MCP → Edit**, change only **Bind address** and **Connection URL**. Leave the
connection URL empty for automatic detection. Saving requires an explicit
Repeater restart; it never live-rebinds the listener or enables MCP. Other
advanced settings remain in YAML. `0.0.0.0` is a bind address, never an agent
destination. A URL override must be canonical, without credentials, query,
fragment or a path different from `path`; it does **not** imply internet hosting.

Normal native installations/upgrades include MCP prerequisites, including the
first upgrade made by an older WebUI updater requesting the native `hardware`
extra. On startup, missing MCP configuration defaults are added safely with
`enabled: false`; explicit operator values are preserved. Docker images include
MCP by default and merge missing example keys at startup. A custom SDK-free
installation must install the documented `mcp` extra before enabling it.
Installed prerequisites do not enable MCP. Disabled configuration imports no MCP
SDK, creates no listener and initializes no token authority.

Like GPS, **Configuration → Access → MCP** is hidden unless the loaded YAML has
actual boolean `mcp.enabled: true`. There is no WebUI enable toggle. Only the
optional connection overrides are editable. An opted-in listener that fails remains visible so its status
can be diagnosed. YAML changes require restart; saved configuration is not proof
that the running listener adopted it.

### Docker Compose

The default image installs the MCP SDK and the shipped Compose file publishes
TCP port `8001` alongside the WebUI on `8000`. Publishing the port does **not**
enable MCP: the listener and tab stay off until the manual YAML opt-in.
Upgrade or rebuild the image first; a new port mapping cannot add MCP to an old
image. See [Docker image updates](../README.md#image-updates-and-persistent-plugins).

For the default bridge network, edit the persistent `config.yaml` before creating
agent tokens:

```yaml
mcp:
  enabled: true
  host: 0.0.0.0
  public_url: http://192.168.1.50:8001/mcp
```

`192.168.1.50` is illustrative: replace it with the **Docker host's trusted-LAN
address**, not the container's bridge address. Automatic detection inside a
container can advertise its container-only address. Keep the bind address as
`0.0.0.0` **inside** the container; the Docker host's LAN address is not a local
container interface. The same URL override is available through **MCP → Edit →
Connection URL**. Changing an existing explicit URL or switching from automatic
to an override requires replacement tokens.

Apply the updated Compose port mapping and reload YAML by recreating only the
Repeater container, keeping its config/data volumes:

```bash
docker compose up -d --force-recreate openhop-repeater
```

For a local source build, keep the build override instead of switching back to
the published image:

```bash
docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build --force-recreate openhop-repeater
```

A plain `docker compose restart` reloads YAML but cannot add a published port.
If you publish a different **host** port, use that port in `public_url`; if you
change `mcp.port` inside the container, also update the mapping's container port.
Keep the published port restricted to a trusted LAN/interface or host firewall,
never forward it from the WAN, and remember that HTTP does not encrypt tokens.
Custom images built with `INSTALL_MCP=0` must be rebuilt with `INSTALL_MCP=1`
before enabling MCP; that SDK-free build option remains supported.

## Create and revoke agent tokens

1. Log into the owner's WebUI and open MCP.
2. Confirm the effective listener is running at the expected URL without a
   pending configuration restart.
3. Enter an agent name, select **Read-only** (default) or **Read/write**, and
   select a lifetime of **1–365 days** (default **365**).
4. Store the one-time raw token through the agent's supported credential store
   or its tool runtime's `OPENHOP_MCP_TOKEN` environment variable. Copy the token
   separately from the secret-free setup prompt. Never put it in chat, source,
   YAML, URLs, shell arguments or diagnostic output.
5. Require an actual harmless `get_repeater_status` call using that credential.
   Tool discovery or a connected indicator alone does not verify execution.

Names, access, scopes, creation/expiry and last-use metadata remain visible;
the raw secret cannot be retrieved again. Each token is independently revocable.
Revoke an exposed, lost or retired agent's token and issue a replacement rather
than trying another authentication system. Existing agent tokens are not
implicitly revoked merely because MCP is disabled. The hidden panel and the
owner's SDK-free list/revoke recovery API are distinct boundaries.

If issuance times out or its result cannot be verified, **do not automatically
retry**. Refresh metadata and revoke the uncertain entry before issuing another.
The UI confirms revocation with a fresh metadata readback rather than trusting
only a mutation response.

See [the secret-free agent setup prompt and client examples](mcp-agent-setup.md).
The agent's **tool runtime** must reach the LAN; a cloud model backend is fine
when its tools run locally. A hosted connector without LAN access is not the
target. Do not publish the listener to work around client reachability.

## Permissions and transport

| Token type | Scope | Authority |
|---|---|---|
| Read-only | `openhop:read` | Bounded monitoring, saved/loaded inspection and non-mutating topology preview |
| Read/write | `openhop:read openhop:write` | Those reads plus explicit configuration/control tools |

The server omits write tools from Read-only discovery and rejects direct calls
to their names. Expiry, revocation, desired enablement and monitoring permission
are rechecked after queued admission before domain handoff. Neither token type
can administer tokens, owner credentials, arbitrary REST endpoints, shell
commands, plugins, package installs, full configuration or private keys.
Web JWTs/API keys and MCP agent tokens are separate authentication namespaces.
Changing the local administrator credential invalidates agent-token authority.
Every committed password change (WebUI, CLI, setup or configuration import)
replaces `repeater.security.credential_epoch`, a device-local marker that is
never exported or imported. Web JWTs and agent tokens are bound to the password
and that marker, so existing sessions and tokens stop working at once and are
not revived by changing back to an earlier password, even while MCP is disabled.
Login and refresh recheck the verified credential state under the configuration
writer lock before issuing a JWT; a request overtaken by a password change must
log in again. WebUI and CLI password changes keep the candidate private until
persistence succeeds, so a failed save leaves the old credential and sessions intact.
MCP token creation, revocation and connection-settings changes also reverify the
actual owner Web JWT while holding that writer lock through the mutation. A
request authenticated before a concurrent password change cannot commit using
its cached owner classification after the credentials have changed.
Automatic-mode tokens are tied to the local authority and MCP path, not its
current DHCP address. They survive a newly detected IP after restart. Explicit
URL overrides retain exact resource binding: changing an override or switching
between an override and automatic mode does not rebind existing tokens; issue
replacement tokens for the new resource and revoke the old ones.

**HTTP does not encrypt bearer headers or results.** Use a trusted LAN only;
never forward this port from the WAN. Local/private/CGNAT actual socket peers
are admitted; public peers cannot impersonate a LAN client using forwarded
headers. `additional_lan_cidrs` permits specific additional local prefixes, not
an unrestricted public-network exemption. Host and Origin checks remain active.
No proxy, certificate, public domain or external identity provider is required.
Optional `allowed_origins` entries control browser-origin access; non-browser
clients do not need an Origin header. Agent results may still be shared with
its model provider; that is a separate client data-sharing decision.

## Read tools

- `get_repeater_status`: allowlisted cached identity, counters and radio state.
- `get_repeater_settings`: allowlisted public configuration and current radio IDs.
- `get_radio_configuration`: fresh saved versus loaded radio/default/fabric
  definitions, opaque revision and server-side TCP credential-source references.
- `preview_radio_changes`: validate a complete bounded typed radio/fabric edit
  without saving, hardware I/O, restart or transmission.
- `get_radio_diagnostics`: loaded endpoint caches and bounded physical-egress
  history, with explicit unknown readiness/freshness and local-only outcomes.
  Physical sends are recorded separately only on multi-radio nodes. Earlier
  records for still-loaded radio IDs remain visible after a topology change.
  Counts describe recorded rows, not all sends. Use `get_traffic_summary` for station-level local TX.
- `get_radio_capabilities`: loaded backend identity, supported configuration
  fields, restart requirements, application input bounds, driver-declared limits
  and cached device feature advertisements, without probing hardware. Hardware
  support does not grant MCP write authority.
- `get_sensor_readings`: cached readings, optional names and a bounded row limit;
  no active polling or package installation.
- `get_neighbor_links`: observed link samples with bounded recency/row limits;
  recency is not proof of reachability.
- `query_packets`: metadata only, not packet bodies or decrypted content; optional
  aware RFC3339 half-open time bounds, exact stored `packet_hash` (case-sensitive),
  packet type, route and row limit. When `truncated` is true, repeat the returned
  `data.window` bounds and the same filters, setting `before` to the last visible
  row's `{timestamp, id}`. Both bounds are required for continuation. If even one
  packet cannot fit the response budget, the tool returns `response_too_large`.
- `get_traffic_summary`: coherent observed traffic aggregates for a supported
  rolling hour window (`1`, `6`, `24`, `48`, `168`) or an explicit half-open
  RFC3339 `start_time` and `end_time` pair. Optional `bucket_seconds` groups the
  same counts from the window start, oldest first, omitting empty buckets.
  Choose a width that fits the configured row limit.

Hard monitoring ceilings are **200 rows** and **168 hours**; configuration may
lower them. Envelopes identify source, generation/observation time, data source,
availability and truncation. Empty or unavailable observations are not fresh RF
evidence. Local transmission counters do not prove remote delivery.

## Explicit write tools

Only Read/write tokens can use these tools. Read `get_repeater_settings` first,
then use the advertised strict schema rather than guessing field names:

| Tool | Arguments and outcome |
|---|---|
| `set_repeater_mode` | `forward`, `monitor` or `no_tx`; reports persistence and effective application separately |
| `update_repeater_settings` | Nonempty allowlisted node/location/hop/advert settings patch; no credentials or arbitrary config fields |
| `update_radio_settings` | RF frequency/bandwidth in Hz, SF/CR/power in dBm, optional current radio ID; **restart-required**, not live retuning |
| `set_duty_cycle` | Enforcement and/or permitted airtime percentage; respect local regulations |
| `send_advert` | One `direct` or `flood` advert through the normal send path; local acceptance is not delivery |
| `restart_repeater` | Existing restart scheduler; scheduled is not completed restart |
| `apply_radio_changes` | Bounded typed radio add/remove/rename/RF/default/fabric batch and current `expected_revision`; saves for restart without changing live routing |

Write results distinguish `applied`, `saved`, `accepted`, `scheduled`, `failed`
and `unknown`, with separate saved/applied/restart/scheduled fields. A timeout
or disconnect after handoff can leave the outcome **unknown** while owned work
continues. Never automatically retry an uncertain disruptive action. Enabling
MCP does not itself change the repeater's radio mode or stop ordinary RF traffic.

For the full inspect → preview → save → authorized restart → fresh verification
workflow, credential reuse, pending-editor conflicts and diagnostic limits, read
[Native MCP radio management](mcp-radio-management.md). `restore_loaded` discards
pending radio-owned settings; it is not a historical backup/restore facility.

## Owner API and configuration

The existing Web API exposes owner-header-JWT-only management:

- `GET /api/mcp/settings`: safe desired settings and effective runtime status.
- `POST /api/mcp/settings`: only `host` and `public_url`, both required. Saves
  connection overrides for an already enabled installation; returns separately
  confirmed `data.saved` and effective `runtime.restart_required`. Rejects
  enablement, authentication-mode and unrelated settings fields.
- `GET /api/mcp/tokens`: metadata only, never raw credentials or hashes.
- `GET /api/mcp/activity`: bounded newest-first MCP request history (reads,
  controls, protocol and rejected traffic) with
  optional `limit` and exclusive `before_id` pagination; existing history can be
  read while the listener is disabled. See [Agent activity history](mcp-activity.md).
- `POST /api/mcp/create_token`: explicit `name`, `access` and optional
  `expires_days`; returns the new raw token once with no-store headers.
- `POST /api/mcp/revoke_token`: revoke by metadata `id`.

Query JWTs, generic API keys and agent bearers do not authorize these owner
operations. Owner list/revoke use existing-only store handles while MCP is off;
a missing initialized database is an error, not a fresh empty authority.

An API key cannot become an owner session. `POST /auth/refresh` only extends an
existing Web JWT. The same header-JWT owner session is required to export a
backup with `include_secrets=true`, to import a configuration that adds or
changes `mcp` or replaces the admin password or JWT secret, and to run the web
CLI `password` command; other callers receive HTTP 403 with
`error_code: owner_session_required`. Redacted exports and imports that leave
those values unchanged keep working with an API key. First-run setup may restore
a backup whose `mcp` section only repeats the disabled defaults: the section is
ignored and the local one kept. An enabled or customized `mcp` section is still
refused until an owner is logged in.

Optional YAML `permissions.monitoring` defaults true and gates MCP tool admission,
including controls. Write scope is still required independently. Limits include
`max_concurrent_calls`, `max_pending_calls`, `request_timeout_seconds`,
`auth_request_timeout_seconds`, `max_concurrent_auth_requests`, `max_agent_tokens`,
`max_rows`, `max_history_hours`, `max_request_bytes` and `max_response_bytes`.
See [the canonical configuration example](../config.yaml.example) and OpenAPI
for defaults/bounds. There is no `mcp.auth` selector or OAuth client/grant schema.

`401 invalid_token` means the token was checked and refused. When the check
itself could not be made (busy workers or token storage), the answer is a
retryable `503 temporarily_unavailable`; a client should keep its token.

`tools/list` is about 22 KiB for a read-only token and 40 KiB for a read/write
token. When one page would exceed `max_response_bytes`, the list is returned in
pages with the standard MCP `nextCursor`; clients must follow it to see every
tool. The largest single definition is about 9 KiB, so a smaller limit still
answers `503 response_too_large` for that page.

Browser clients on an allowed origin may send `Authorization`, `Content-Type`,
`MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name`; a preflight naming any
other request header is refused.

Token hashes and private store anchors live in `storage.storage_dir/mcp`, outside
YAML. Preserve the complete authority with its ownership/modes when backing up;
copying only a database or recreating lost keys is not a credential recovery.
The optional service owns its socket, worker lanes and storage through bounded
startup/shutdown, retaining late cleanup until actual workers settle.
