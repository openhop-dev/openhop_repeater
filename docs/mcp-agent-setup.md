# Connect an agent to the existing LAN MCP listener

This guide describes the unreleased LAN-token feature branch, not a published
release. The [prior acceptance record](mcp-client-acceptance.md) describes the
earlier read-only snapshot; it is not acceptance of the new token-access choice
or write tools. Current packaged-UI, installed-client and deployment checks must
be performed separately.

The server already belongs to **openHop Repeater**, under `repeater/mcp/` in the
existing Repeater repository. Do not install a second repeater, clone a separate
MCP project, start a helper server or change Core just to connect a client.

## Prepare the repeater and credential

1. Upgrade through the WebUI, then manually set `mcp.enabled: true` in the
   repeater's `config.yaml`. Normal upgrades provide the disabled defaults and
   MCP prerequisites. The LAN connection URL is detected automatically;
   no IP address needs to be entered for normal setup.
2. Restart Repeater, then log into its local administrator WebUI and open
   **Configuration → Access → MCP**. Like GPS, this tab is hidden when MCP is
   disabled or absent; there is no WebUI enable toggle.
   Check the effective listener is running and
   `restart_required` is false; saved settings alone are not effective settings.
3. Create a named token for this agent. Choose **Read-only** (default) unless the
   agent needs explicit control tools; select **Read/write** deliberately for
   those capabilities. Expiry defaults to **365 days**, with
   choices of **1–365 days**. The full token is shown **once**, separately from
   the reusable URL and setup prompt. List/settings views cannot recover it.
4. Copy the **MCP URL**. Through the agent's supported secret-entry facility,
   put the token in its credential store or the environment of its tool runtime
   as **`OPENHOP_MCP_TOKEN`**. Do not paste it into chat, a shell command, a URL,
   YAML, source control or diagnostic output. Do not ask the agent to print the
   environment to confirm that the credential is present.
5. Replace only the example URL in the prompt below, then copy the prompt.

The default MCP port/path are `8001` and `/mcp`, separate from the existing web
UI/API, normally on port `8000`. For example, `http://192.168.1.50:8001/mcp` is
an **illustrative private address**, not a running demo. Use the URL shown by
your own repeater; `0.0.0.0` is a bind address, never the client destination.
`public_url` means the advertised agent URL, **not public hosting**.
Leave it blank for automatic detection. For a multi-network/VPN/container setup,
the MCP page's **Edit** button permits an explicit bind address or connection URL;
save and restart to apply. Detection uses a local route lookup, not GitHub's view
of the router's public IP. A network without a usable route or unambiguous LAN
interface falls back to loopback and needs an explicit override for remote use.

**HTTP does not encrypt the bearer header or results.** Use only a trusted LAN
and never forward this port from the WAN. LAN socket-peer admission and token
scope do not make an untrusted network safe. No TLS certificate, proxy, public
domain, external identity provider or SSH tunnel is a normal prerequisite. Only dedicated bearer tokens are supported.

The **agent/tool runtime** must reach the LAN. Its model backend may be in the
cloud while the tools run locally; that is compatible with this setup. A hosted
SaaS connector whose workers cannot reach your LAN is not the target. Do not
publish the repeater to solve that mismatch. Monitoring results may be sent to
the model provider by the client; review that data-sharing choice separately from
LAN transport and never send the credential as model content.

The management UI source is in the standalone RepeaterUI repository, but backend
packages/images still ship built UI assets. A UI-source change alone does not
deliver the controls. Earlier packaged-UI acceptance does not establish delivery
of the changed token-access UI. See the [operator guide](mcp.md)
for configuration and state details.

## Copyable agent setup prompt

This prompt is self-contained and contains **no token**. Replace the example LAN
URL only; do not add a literal secret. It does not depend on fetching unpublished
documentation or source from GitHub.

```text
Connect this agent to my EXISTING openHop Repeater MCP listener:

  URL: http://192.168.1.50:8001/mcp
  Transport: MCP Streamable HTTP (not stdio or the legacy SSE endpoint)
  Authentication: dedicated MCP agent token with owner-selected read-only or read-write access
  Credential source: OPENHOP_MCP_TOKEN in the local tool runtime environment,
                     or the agent's supported native secret store
  Request header: Authorization: Bearer *** read securely at runtime]

Configure the existing client's HTTP connection, preserving unrelated client
settings. Use the client's supported environment/secret-store reference for the
Authorization header; do not expand the credential into a shell argument or a
public configuration file. Do not read it into model-visible tool output. Never
echo or store the literal secret in chat, argv, logs, source, URLs or a copyable
prompt. If the credential is missing, ask me to supply it through the client's
supported secure secret-entry mechanism, NOT through chat. If this client cannot
handle the credential safely or its tool runtime cannot reach the LAN, stop and
report that limitation without changing the server's exposure.

This server is already part of the existing Repeater installation. Do NOT
install/start another repeater or MCP server, create another repository/service,
require OAuth/HTTPS/a proxy/a tunnel, use my administrator password/Web JWT/web
API credentials as the MCP token, publish or forward ports, change Core, change
radio settings, send RF, or restart/reconfigure the repeater during onboarding. Plain HTTP is an
intentional trusted-LAN profile; it is not OAuth over plaintext HTTP. A cloud
model backend is fine if the agent/tool runtime is local and LAN-reachable.

Use this client's native tool discovery and the running server's advertised
schemas; do not assume a fixed catalogue or invent operations. During connection
setup, make only one bounded harmless discovered read. Read-only credentials
cannot write; a selected but unissued token type does not establish actual
authority. Later writes require both an explicit operator request and an actual
openhop:write grant. Do not call a write or send radio traffic to test setup.

For later requested topology changes, inspect saved desired state separately
from the loaded radio/fabric definition and keep the opaque current revision.
Use advertised non-mutating preview to review exact IDs/default/routing, changed
fields, references and restart requirements before saving the same batch with
the unchanged expected revision. Stale changes must fail, not overwrite another
editor. Stored TCP-radio credentials may be reused only through supported
server-side references; never retrieve their values or substitute HTTP Basic
sensor passwords. If required inspection/preview is absent, report the gap and
request a separately authorized alternative rather than silently using shell,
raw YAML or owner APIs. This does not prohibit separately authorized recovery
or simple advertised controls that do not require a topology preview.

After any requested write, read back fresh state and distinguish saved, applied,
restart-required and unknown. Never automatically retry after an uncertain
write, timeout or disconnect. A scheduled restart is not a completed restart.
Only after an authorized restart, reconnect and inspect the same radio IDs,
default/fabric settings and RF definitions against desired state. Configuration
snapshots and cached diagnostics are not independent hardware readback; local
physical-send success is not remote delivery. No tool manages credentials, full
configuration, arbitrary REST requests or shell commands.

Verify the connection with an ACTUAL harmless discovered read, such as
get_repeater_status when advertised. Tool discovery, a saved entry, a login, or a connected indicator is
not enough. Report whether that invocation succeeded and a small nonsecret
summary of the returned repeater identity/status/availability; if unavailable,
say so rather than inventing observations. Do not dump household/device data.
Do not claim RF reception or delivery from status alone. Other reads remain
bounded to at most 200 rows and 168 hours; do not attempt an unbounded export.
If setup or the tool call fails, report the failing stage and safe error only,
with no credential, headers, raw request bodies or debug capture.
```

## Environment-backed client examples

These are **operator configuration examples**, not commands run by this guide or
proof of a completed connection. Have the secret available to the actual client
process first. A desktop app, container or background gateway may not inherit
an interactive shell's environment; use that runtime's supported secret facility.
Never substitute a literal token into either example. Preserve other MCP entries.

### Codex CLI

The installed `codex mcp add --help` confirms `--url` for Streamable HTTP and
`--bearer-token-env-var` for an environment-backed bearer token. The current
[official Codex MCP documentation](https://developers.openai.com/codex/mcp/)
also documents `bearer_token_env_var` in an HTTP server entry.

```sh
codex mcp add openhop --url http://192.168.1.50:8001/mcp \
  --bearer-token-env-var OPENHOP_MCP_TOKEN
```

This command writes a client entry containing the **variable name**, not its
value. An equivalent TOML entry in the client's configuration is:

```toml
[mcp_servers.openhop]
url = "http://192.168.1.50:8001/mcp"
bearer_token_env_var = "OPENHOP_MCP_TOKEN"
```

Choose one configuration method, then use the prompt in the actual agent session.
Do **not** run `codex mcp login` for this token profile; that is the separate
OAuth flow. A configured variable name without a runtime value is not a working
credential. Actual native status-tool verification against this changed profile
remains pending.

### Claude Code

The current [official Claude Code MCP documentation](https://code.claude.com/docs/en/mcp#environment-variable-expansion-in-mcp-json)
documents `${VAR}` expansion inside `.mcp.json` header values. An HTTP entry can
therefore reference the environment without embedding a token:

```json
{
  "mcpServers": {
    "openhop": {
      "type": "http",
      "url": "http://192.168.1.50:8001/mcp",
      "headers": {
        "Authorization": "Bearer ${OPENHOP_MCP_TOKEN}"
      }
    }
  }
}
```

Merge only the relevant entry into an appropriate client configuration. A
project `.mcp.json` may be shared; it must retain the **literal variable
reference**, never the expanded secret. Keep even a secret-free LAN address
private if your project policy requires it. Do not use a shell-expanded
`--header "Authorization: Bearer $OPENH...OKEN"`: that would place the token
in process arguments. Do not supply a literal-token fallback for a missing
variable. Let Claude Code resolve the value inside the client process.

The installed `claude mcp add --help` confirms the `http` transport, but its header
flag is not a safe way to pass an expanded secret in argv. After loading the
entry, inspect connection state through the client's `/mcp` interface and use
the prompt to require the actual status-tool call. Connection health is not
that call, and current official configuration syntax is not native-client
acceptance of this LAN-token candidate.

### Other local agents, including Hermes

Use a supported **remote Streamable HTTP** entry whose bearer header is sourced
from a native secret store or environment reference. Check the installed client's
current documentation before choosing its configuration syntax; clients differ
in environment expansion and supported secret-entry mechanisms. The
[official Hermes MCP guide](https://hermes-agent.nousresearch.com/docs/user-guide/features/mcp/)
is the reference for Hermes. Do not substitute an OAuth login, literal token in
argv, new local server or tunnel merely because another client's syntax differs.
The self-contained prompt above defines the required connection and verification.

## Revoke, replace and troubleshoot

- **Wrong URL or no connection:** confirm the actual tool runtime can reach the
  private IP/name and port. Check effective listener state after the ordinary
  operator-controlled restart. Do not turn on WAN forwarding or weaken a client
  globally to bypass a reachability problem.
- **Token creation unavailable:** verify effective MCP is running,
  saved desired settings match, and no restart remains required. A successful
  settings save alone is insufficient.
- **Unauthorized/expired/revoked:** use the WebUI to create a replacement through
  secure entry. Never try a Web JWT, administrator password, API key or OAuth
  grant as a substitute. An advertised URL or local administrator credential
  change may require replacement tokens.
- **Lost/exposed token or retired agent:** revoke that token by its metadata ID
  in the WebUI; list/revoke remain available even when MCP is disabled. Stored
  hashes cannot recover the secret. A separate token per agent makes revocation
  independent.
- **Status returned:** record the actual result and source identity without
  dumping secrets or unrelated measurements. An unavailable subsystem or empty
  history is not fresh RF evidence. Do not mark other clients, all reads or controls,
  expiry, restart, packaging or UI acceptance complete from this one call.
