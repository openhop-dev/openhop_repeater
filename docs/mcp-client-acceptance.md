# MCP acceptance record

## Feature-branch rebase verification

Verification date: **2026-11-30 UTC**. The prior LAN-token/WebUI source snapshot
was checked byte-for-byte against its retained manifests before being committed.
The backend feature was then rebased onto upstream `dev`
`371cafe3fc930b06fb2f0f0802c7ef7ba44344de`; its patch was unchanged by the rebase.
The UI upstream base remained `631472f56800a92179d3e72fefd1a0e948e48311`.
This is an **unreleased feature branch**, not an upstream release.

- Full backend suites on CPython **3.10.20** and **3.12.3** each completed with
  **4,116 passed, 22 subtests passed**, no failures/errors/skips.
- SDK-free configuration/disabled/owner/token-store lanes passed **350 tests**
  on each interpreter. Ruff check/format and strict OpenAPI checks passed.
- The first parallel 3.10 run hit an existing 200 ms wall-clock assertion in
  `test_tx_lock.py` at 297 ms. That file and the selected-radio send path were
  unchanged by MCP. All 17 focused lock tests and the complete serial 3.10
  rerun passed without changing production code or relaxing the assertion.
- Current exact source/artifact inventories and any target-canary deployment
  receipts are retained privately. Earlier installed-image/browser/native-client
  results below remain bound to their original snapshot; they are not a claim
  that those acceptance runs were repeated after this rebase.

## Historical LAN-token/WebUI verification

Verification date: **2026-11-26 UTC**. The then-uncommitted local candidate added the
agreed direct trusted-LAN HTTP profile (`auth.mode: token`) and local WebUI-issued,
independently revocable agent tokens. It remains **off by default**. These are
changed-profile results, not relabelled historical OAuth evidence. At that point there had been
no publication, new server/repository, public ingress or deployment of this
LAN/WebUI candidate to an operator's repeater.

| Current gate | Observed result |
| --- | --- |
| Full backend regression suites | CPython **3.10.20** and **3.12.3** each: **4,079 passed, 22 subtests passed**, zero failures/errors/skips |
| SDK-free configuration/disabled/owner/token-store lanes | Both interpreters: **350 passed** each |
| Complete UI regression suite and type checking | **54 files / 554 tests passed**, exit 0 with no unhandled errors; `vue-tsc --build` passed |
| Actual installed-daemon LAN/token acceptance | **404 assertions / 11 groups**, **5 daemon starts**, **20 successful** and **7 invalid-argument** tool calls; synthetic null-radio/no-TX fixtures |
| Actual LAN admission | A real non-LAN socket peer received **403** despite spoofed forwarded headers; trusted private-LAN clients succeeded |
| Independent credentials and persistence | Two owner-issued tokens called all five tools; revoking the first denied its existing client with **401**, while the second survived a real process restart and called all five again |
| Read-only and credential separation | Agent credentials denied ordinary web/API/owner mutations; Web JWT/API credentials denied MCP; configuration bytes and synthetic packet records unchanged by tool reads |
| Effective state and owner management | Save-versus-effective state, restart gating, monitoring/enablement denial, disabled list/revoke, resource binding and private state verified against real daemon/API |
| Packaged production WebUI | **14 groups**, **1 successful GUI issuance**, **9 inspected screenshots**, no page errors; actual backend, no API fixtures; normal GUI restart and insecure nonloopback HTTP copy/paste exercised |
| Installed Hermes native client | Actual installed `MCPServerTask` discovered and executed **all five tools**, including `get_repeater_status`, with an isolated home, **zero inference calls** and no active Hermes configuration change |
| Fresh wheel and installed-image parity | **194 package files** matched in both fresh interpreter lanes and the installed image, including the matching production UI; no missing/different/extra files or runtime source mount |
| OAuth configuration preservation | Omitted-host OAuth GET → unchanged POST → real persistence retains `127.0.0.1`; explicit OAuth wildcard and token defaults preserved; independently rechecked |

Token lifetime bounds and expired-token denial were tested deterministically;
the one-day minimum lifetime was **not waited out live**. One supplied extra
argument was ignored by the SDK and is recorded separately, not counted among
rejected invalid calls. An inherited chart test's late jsdom callback was fixed
by test-only auto-unmount cleanup; chart/runtime source was unchanged. All owned
lab containers and networks were subsequently stopped and removed, with clean
exit and PID/socket release recorded privately.

### Exact local artifact and provenance

- Backend base: `98444069ee49d21aff1e2a4d67a53ae7c53fecaa`, local branch
  `feat/mcp-oauth`; UI base: `631472f56800a92179d3e72fefd1a0e948e48311`,
  local branch `feat/mcp-lan-webui`. At verification both contained uncommitted changes;
  these base commits are **not** claimed as the complete tested source.
- Frozen build input: **425 backend source files / 278 UI source files** and
  **78 production UI assets**. Final acceptance-document updates and one UI
  test-cleanup change are recorded separately; application/package bytes did not
  change. Generated UI was assembled only in disposable package staging, not
  copied over the backend checkout's existing static distribution.
- Wheel: `openhop_repeater-0.0.0+mcp.lan.local-py3-none-any.whl`;
  SHA256 `1af1010d1a468bc8176f5a024343c76a96edf84b561b129bcedb5a283b0d81a5`.
- Installed-wheel fixture image:
  `sha256:7dd05f726d42bdae7a7ffb03af6e4070636441ca04e4697e5a53593d28483221`.
  This reused a recorded dependency image; it is **not** acceptance of a new
  standard Dockerfile build. Fresh wheel lanes pinned Core to
  `63f9d305a7de79b3356123c07fe7d2f8d3f1e448`; SDK `2.3.0`, Uvicorn `0.54.0`.
- Complete private source/archive/package manifests, commands, receipts, hashes,
  static-analysis dispositions and cleanup evidence are retained under
  `<private-run-dir>`. Raw state, credentials and logs are not contribution files.

### Remaining client/platform and quality boundaries

Codex/Claude configuration examples and help were checked, but **native LAN-token
tool invocation in those clients remains untested**. Hermes native-client proof
is not tool loading into the active owner's agent session. Hosted SaaS connectors
without LAN access are outside this local-first target, not a reason to add public
ingress, a proxy or a tunnel. A cloud model with a LAN-reachable local agent fits
the target. ARM/Buildroot/bare-Debian and physical RF acceptance are not established
by these x86-64 synthetic runs.

Ruff check/format, strict OpenAPI and the other non-pytest pre-commit hooks passed.
**The complete pre-commit gate is not green:** Bandit still reports three B104
findings for the intentional LAN wildcard defaults/comparison and one B110 for
the fail-closed credential-revision catch. These were reviewed and documented,
not globally suppressed. UI check-only ESLint also retains six unchanged baseline
`no-explicit-any` findings in `src/utils/api.ts`; new-path lint/type checks passed.
The earlier OAuth results below remain historical and retain their own scope.

See the [operator guide](mcp.md) and [secret-free agent setup guide](mcp-agent-setup.md).

## Historical OAuth candidate verification

The remainder records the earlier OAuth candidate's local synthetic verification,
before the LAN-token correction, not an “all clients supported/tested”
claim or a production deployment. The implementation is optional and disabled by
default. See [MCP operator documentation](mcp.md) for installation, configuration,
security boundaries and recovery.

### Historical verified environment and evidence

Verification date: 2026-11-26 (UTC).

- Dedicated Linux x86-64 VM worktree; actual CPython 3.10.20 and 3.12.3.
- Official `mcp==2.3.0`, `uvicorn==0.54.0`; resolved Core revision
  `63f9d305a7de79b3356123c07fe7d2f8d3f1e448` in the project and fresh wheel lanes.
- Actual `python -m repeater.main` with private synthetic configuration/state,
  explicit YAML null radio, `no_tx`, disabled adverts/outbound integrations,
  disabled sensor package installation and disabled host plugin-service bootstrap.
- Separate high loopback web/MCP listeners and a project-local HTTPS proxy/cert.
  No global trust, public ingress, production configuration, devices or RF.
- Actual installed Debian-based amd64 Docker instance: CPython 3.12.16,
  unprivileged UID 1000, network `none`, read-only root filesystem, no published
  ports/device mounts. OAuth and all five tools passed; installed source matched
  the frozen verification manifest.

Complete private commands, exit codes, source manifests, package hashes and
sanitized result records are retained under `<private-run-dir>`. Credentials,
authorization URLs, cookies, token caches and raw logs must not be copied into
this repository or a public issue. Test setup/import/harness failures are not
behavioral RED evidence. Each verification phase binds its exact source and
artifact manifest; earlier candidate results do not establish later byte parity.

### Historical OAuth client matrix

| Surface | Version / protocol evidence | Authentication actually exercised | Discovery / actual harmless read | Acceptance boundary |
| --- | --- | --- | --- | --- |
| Official Python SDK fixture | 2.3.0; modern discovery with 2026-07-28 support and initialization-era requests | Real server DCR and public CIMD, browser transaction cookie/CSRF/Origin, explicit approve/deny, S256 PKCE, code redemption and offline access | Two concurrent independent clients discovered exactly five tools and called all five with structured/source-bound results over real HTTP and private HTTPS | Server/SDK verification, not a named host's native browser integration |
| Installed Hermes native MCPServerTask / OAuth provider | Installed implementation; version not recorded; exact negotiated wire version not recorded | Real issued CIMD grant was seeded by the lab browser harness; the installed native provider performed refresh rotation | Discovered five tools and executed a real repeater-status read in isolated HOME | Native provider/reconnect/read accepted; initial native browser authorization and active-agent/gateway tool loading remain untested |
| Codex CLI | 0.147.0; MCP tool protocol negotiation not established by the login command | Native public DCR and login completed in the explicitly allowed literal-loopback HTTP profile; real callback returned 200 with matching issuer response | Native tool invocation remains pending; login is not counted as a tool call | Private-CA HTTPS discovery/request failed and is not accepted; the underlying TLS/proxy cause was not proven |
| Claude Code | 2.1.5; exact negotiated wire version not recorded | A legitimately issued OAuth access token was supplied through an environment-expanded bearer header in a disposable client home | Native connection health reported connected; a native tool call was not exercised | Initial interactive OAuth, refresh and native read remain pending; no static-bearer server authentication mode was added |
| Claude hosted connector | Not exercised | Owner consent/reachable trusted HTTPS required | Not exercised | Separate surface from Claude Code; no public ingress was authorized |
| Other hosted clients / ChatGPT | Not exercised | Owner consent/reachable trusted HTTPS required | Not exercised | No support claim from SDK compatibility alone |

The probes made no inference calls through another provider/model and changed no
active client profiles. The actual Claude Code 2.1.5 CLI has no `mcp login`
subcommand: authentication is through `/mcp` in an interactive Claude Code
session. Do not present native connection health, saved configuration or an OAuth
login as proof of tool execution.

### Historical callback and issuer binding

The actual public Hermes CIMD document was retrieved using the production
DNS/IP-pinned TLS fetcher and retained as a private, nonsecret fixture:

- Client ID: `https://nousresearch.github.io/hermes-agent/docs/oauth/client-metadata.json`
- Retrieved: 2026-11-26T08:19:52Z.
- SHA256: `1b037cafa2d19a1c0b3214395d7fab8149ebc06caf4ab103c09fb4a1b0aa63a3`.
- 841 bytes; ten registered loopback callbacks; explicit public auth method `none`.

All ten actual callback entries passed port-only matching checks and negative
host/path/query variation checks. `localhost`, `127.0.0.1` and `::1` are distinct
registered hosts, not interchangeable aliases. Code exchange binds the complete
selected URI, including its actual port. The HTTP authorization/code tests proved
that a wrong resource/PKCE/redirect cannot consume a code before a valid exchange.

The SDK browser harness exercised a plain `/callback` URI; native Codex exercised
its registered `/callback/<id>` path and matching issuer response. Path IDs were
preserved rather than normalized away. The client's internal choice of an
issuer-bound versus legacy fallback mode was not independently forced/proven;
these observed URI shapes must not be overstated as that separate client gate.

### Historical server and lifecycle gates completed locally

- Missing/wrong bearer, web JWT/API-key into MCP, and MCP bearer/API-key into web
  were denied. Each credential type also had a positive control on its own
  interface. The generated web API key was revoked and read back unusable while
  the MCP positive control continued to work.
- Explicit public DCR/CIMD and form-encoded no-secret code/refresh/revocation,
  resource/issuer/PKCE binding, explicit consent/offline selection, refresh
  rotation/reuse-family revocation, credential epochs and local grant controls.
  Store race/rollback/anchor/permission/reset/restore/cancellation cases used real
  private SQLite files and worker/process boundaries in the regression suite.
- Real restart preserved and reused grants. Live owner CLI revoke plus readback
  caused 401 for the revoked bearer; a fresh grant subsequently worked.
- Actual invalid optional config, occupied MCP port and corrupt OAuth state left
  the ordinary daemon/web alive. Actual HTTP-disabled Python 3.10 operation did
  not initialize the web JWT key. Actual SDK-free Python 3.10 disabled operation
  retained web access and created no MCP listener/state.
- Real streaming overload returned 503; an unfinished body hit its bounded
  deadline; an oversized advertised body was rejected 413 before upload;
  disconnect returned admission capacity; health remained available.
- Tool reads did not write packet rows/configuration. Historical packet fixtures
  were explicitly synthetic, never RF. Live sensor/link caches were genuinely
  empty; nonempty synthetic projection cases separately exercised the actual
  narrow manager/cache readers. No freshness or physical reception was invented.
- Real SIGTERM shutdown exited cleanly, with owned processes/threads and listening
  sockets released. No test instance or labelled container was left running.

Independent review additionally exercised and corrected validated browser
preflight/error CORS, callback-bound OAuth errors, strict HTTP-only loopback
exceptions, the agreed 200-row/168-hour ceilings, operational SQL tool errors,
stop-during-startup and late-resource ownership. Authenticated stats distinguish
the effective endpoint/capability groups from unapplied desired configuration.
The parent repeated real VM OAuth/tools/restart/revocation/disabled/failure and
shutdown checks after these corrections, with all owned processes stopped.

Exact final full-suite counts, SDK-free results, pinned hook/linter outputs and
wheel/container parity are recorded with the final source/artifact manifest in
the private handoff. Earlier verification hit timing-sensitive radio-wait and
sensor-read fixtures; successful quiet reruns did not alter those thresholds.
Retain failed and setup-only receipts separately from accepted final runs.

### Outstanding OAuth/platform acceptance from that run

- Local server acceptance is distinct from the incomplete named-client/platform
  release matrix below. No project commit, push, PR or release was made.
- Complete the pending native client browser/tool flows above on explicitly
  authorized profiles, and repeat expiry/reconnect/revocation with those actual
  hosts. Do not load production credentials to manufacture a test pass.
- Hosted clients require separately authorized reachable HTTPS/public ingress
  and owner consent. No such ingress was provisioned by this implementation.
- ARM64 dependency-wheel download is feasibility only, not execution. ARMv7
  remains unclassified/unverified. Buildroot's fixed-dependency/binary-only path
  and bare Debian dependency metadata are not accepted MCP distributions yet.
- Native system installer/systemd provisioning and real radio/modem/RF behavior
  were not exercised. Native VM and amd64 Docker proof do not establish them.

That OAuth candidate had local server verification and a deliberately partial
named-client matrix. It was not acceptance of every client/platform, and it is
not acceptance of the current LAN-token/WebUI correction.
