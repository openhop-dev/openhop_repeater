# openHop Repeater MCP

The native MCP implementation lives **in this folder of the existing Repeater
repository**. It runs as part of the Repeater daemon, with a separate Streamable
HTTP listener. There is **no separate MCP repository or service to install on the
agent machine**, and connecting an agent does not require a Core change.

**Status:** unreleased feature-branch candidate, not a published release. The feature is
**off by default**. Direct-LAN token, packaged WebUI and installed Hermes native
client acceptance passed; see the [exact evidence and remaining client/platform
and quality boundaries](../../docs/mcp-client-acceptance.md). Codex/Claude native
LAN tool calls remain untested. Earlier OAuth results are historical.

## Start here

- [Operator setup, configuration and optional OAuth](../../docs/mcp.md)
- [Secret-free copyable agent prompt and client examples](../../docs/mcp-agent-setup.md#copyable-agent-setup-prompt)
- [Current acceptance gaps and historical OAuth evidence](../../docs/mcp-client-acceptance.md)
- [Canonical configuration example](../../config.yaml.example)

For normal setup, manually set `mcp.enabled: true`, **token** mode and the correct
LAN `public_url` in `config.yaml`, then restart Repeater. Like GPS, the MCP tab is
hidden while the YAML opt-in is false or absent; the WebUI has no enable toggle.
Then open **Configuration → Access → MCP** in the existing administrator WebUI,
check the effective listener is running and desired settings match, and create a
named token. Creation is disabled until the running/matching token-mode checks
pass. The token expires after your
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
needed. Explicit OAuth mode remains optional and retains its stricter transport
requirements; dedicated LAN tokens are not OAuth over plaintext HTTP.

The agent/tool runtime must be LAN-reachable; its model backend may still be
cloud-hosted. A hosted SaaS connector without access to the LAN is not the target.
Do not install another server or publish the repeater to solve that mismatch.

The controls' source lives in the standalone **RepeaterUI** repository, but the
backend distribution still ships built UI assets. A UI-source merge alone does
not deliver those controls; matching built assets and acceptance are separate.

## Read-only surface

Exactly five tools are exposed:

- `get_repeater_status`
- `get_sensor_readings`
- `get_neighbor_links`
- `query_packets`
- `get_traffic_summary`

They read bounded cached/stored observations, with hard ceilings of **200 rows**
and **168 hours**. Tokens are independently revocable, stored as hashes and
separate from OAuth grants, Web JWTs and web/API credentials. They cannot
administer the web/API, change configuration, send RF, start another service or
run shell commands. Enabling this read-only interface does not change the
repeater's ordinary radio mode or prove RF reception/delivery.
