# openHop Repeater MCP

The native MCP implementation lives **in this folder of the existing Repeater
repository**. It runs as part of the Repeater daemon, with a separate Streamable
HTTP listener. There is **no separate MCP repository or service to install on the
agent machine**, and connecting an agent does not require a Core change.

**Status:** unreleased feature-branch candidate, **off by default**. The
[prior acceptance record](../../docs/mcp-client-acceptance.md) describes an earlier
read-only snapshot, not acceptance of the new access choice/control tools.
Packaged UI, installed-client and deployment acceptance of those changes are
separate from backend source tests; earlier evidence remains historical.

## Start here

- [Operator setup and configuration](../../docs/mcp.md)
- [Docker port publishing and bridge-network Connection URL](../../docs/mcp.md#docker-compose)
- [Secret-free copyable agent prompt and client examples](../../docs/mcp-agent-setup.md#copyable-agent-setup-prompt)
- [Acceptance status](../../docs/mcp-client-acceptance.md)
- [Radio management, pending configuration and diagnostics](../../docs/mcp-radio-management.md)
- [Owner-visible agent activity history](../../docs/mcp-activity.md)
- [Canonical configuration example](../../config.yaml.example)

For normal setup, upgrade through the WebUI, manually set `mcp.enabled: true`
in `config.yaml`, then restart Repeater. The listener defaults to all IPv4
interfaces on port `8001` with path `/mcp`, and detects the local LAN connection
URL automatically. No installation-specific IP belongs in the example defaults.
Like GPS, the MCP tab is
hidden while the YAML opt-in is false or absent; the WebUI has no enable toggle.
The page's **Edit** button offers only bind-address and connection-URL overrides;
leave the URL blank for automatic detection and restart after saving changes.
Then open **Configuration → Access → MCP** in the existing administrator WebUI,
check the effective listener is running and desired settings match, and create a
named token. Select **Read-only** (default, `openhop:read`) or **Read/write**
(`openhop:read openhop:write`) at creation; access cannot be upgraded implicitly.
Creation is disabled until the running/matching listener checks pass. The token expires after your
selected **1–365 days** (default **365**); the full secret is shown **once**.
The tab is hidden when MCP is disabled. Existing credentials are not implicitly
revoked; the owner list/revoke API remains available for recovery while disabled.

Copy the advertised URL, for example `http://192.168.1.50:8001/mcp`, separately
from the token. That address is illustrative; use your own repeater's private
address. Put the token in the agent's supported credential store or runtime
environment as `OPENHOP_MCP_TOKEN`, never in the URL, YAML, source, shell arguments,
logs or chat. Copy the **secret-free prompt**, then require an actual
`get_repeater_status` invocation. Discovery alone does not prove tool execution.

`public_url` means the URL advertised to the agent, **not public hosting**. The
normal profile is direct trusted-LAN **HTTP**, usually port `8001` and path
`/mcp`, with actual socket-peer LAN admission. HTTP does not encrypt its
Authorization header or results. Do not forward the port from the WAN. No proxy,
TLS certificate, domain, external identity provider or mandatory SSH tunnel is
needed.

The agent/tool runtime must be LAN-reachable; its model backend may still be
cloud-hosted. A hosted SaaS connector without access to the LAN is not the target.
Do not install another server or publish the repeater to solve that mismatch.

The controls' source lives in the standalone **RepeaterUI** repository, but the
backend distribution still ships built UI assets. A UI-source merge alone does
not deliver those controls; matching built assets and acceptance are separate.

## Scoped tools

Both access choices can use these read-only tools:

- `get_repeater_status`
- `get_repeater_settings` (allowlisted configuration and current radio IDs)
- `get_radio_configuration` (fresh saved versus loaded definition, revision and safe connection references)
- `preview_radio_changes` (non-mutating validation of bounded typed radio/fabric edits)
- `get_radio_diagnostics` (loaded-radio caches and bounded local physical-egress history)
- `get_radio_capabilities` (backend/configuration constraints and cached hardware features, not active probes or extra write authority)
- `get_sensor_readings`
- `get_neighbor_links`
- `query_packets`
- `get_traffic_summary`

Monitoring reads have hard ceilings of **200 rows** and **168 hours**. Read/write
tokens additionally discover and can call `set_repeater_mode`,
`update_repeater_settings`, `update_radio_settings`, `set_duty_cycle`,
`send_advert`, `restart_repeater` and `apply_radio_changes`. The latter saves a
complete validated radio/fabric batch using the current preview revision, without
changing live routing or restarting. Read-only clients cannot invoke these
names directly: scope is checked server-side and persisted revocation/expiry is
rechecked after queued admission, before domain handoff. RF saves are
restart-required; adverts report local acceptance, not delivery, and restarts
report scheduling, not completion. Never automatically retry uncertain writes.

Tokens are independently revocable, stored as hashes and separate from Web JWTs and web/API credentials. No tool administers credentials, full
configuration, plugins, arbitrary HTTP or shell commands. Enabling MCP does not
change the repeater's ordinary radio mode or prove RF reception/delivery. See the
[exact control arguments and outcomes](../../docs/mcp.md#explicit-write-tools).
