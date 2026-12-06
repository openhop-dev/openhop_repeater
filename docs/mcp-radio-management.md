# Native MCP radio management

This is an **unreleased `feat/mcp` feature**, not a claim that an installed
repeater already has these tools. Discover the running server's actual tools
and schemas first. The listener, manual YAML enablement and named Read-only /
Read/write tokens are described in [MCP setup](mcp.md).

## Inspect, preview, save, verify

1. Call `get_radio_configuration`. Its `saved` section is read afresh from the
   authoritative configuration file. Its `loaded` section describes the daemon's
   loaded configuration snapshot, **not independent RF/hardware readback**.
   `loaded_basis` states that boundary. The opaque `revision` identifies the
   current file for this running daemon; do not edit, decode or persist it as a
   reusable credential.
2. Build a bounded `operations` array using the advertised schema. Call
   `preview_radio_changes` with the complete intended batch. Read-only tokens can
   inspect and preview. Preview does not save, publish settings to live routing,
   open a modem/device, retune, transmit or restart.
3. Review the resulting complete public configuration, exact IDs, default,
   fabric behavior and `restart_required`. Get explicit operator approval for
   the intended changes and any later disruptive restart. A successful preview
   validates supported configuration relationships; it does not prove wiring,
   modem authentication, device ownership or RF compatibility.
4. With an actual Read/write grant, call `apply_radio_changes` using **the same
   operations** and the preview's unchanged `expected_revision`. Apply rereads
   the file and validates again. A stale revision returns
   `configuration_changed` without applying the batch. A batch is saved as one
   transaction, not one file write per operation.
5. Perform a fresh `get_radio_configuration` read. A successful save is
   **restart-only**: the daemon's running radio/fabric definition is not silently
   replaced. Existing native `update_radio_settings` follows the same
   restart-only persistence boundary.
6. Only when the operator authorizes it, use the advertised `restart_repeater`.
   `scheduled: true` means a restart request was scheduled, not that the new
   process started successfully. Reconnect and freshly inspect the saved versus
   loaded IDs, default, fabric and RF definitions; check status and diagnostics
   separately. Never send an advert merely to establish setup success.

The loaded basis observes the daemon's configuration under the shared lock,
including owner edits made before native staging, then remains fixed during the
native pending interval. Legacy owner publication is still configuration
evidence, not proof every driver applied it. Neither a snapshot nor a green
status badge is an RF register readback. Use separately authorized device checks
when actual hardware confirmation is required; do not silently fall back to
shell or owner APIs.

## Supported operations

Each action has a closed, action-specific schema. Unknown fields and credential
values are not accepted. Use literal IDs returned by inspection: names are
case-sensitive and must not be trimmed, renumbered or guessed.

| Action | Required input and behavior |
|---|---|
| `add` | New `id`, supported `radio_type`, and the matching bounded hardware/transport settings. RF fields inherit existing defaults when omitted; SX1262 requires a complete effective RF definition, including `preamble_length`. A new TCP radio never implicitly inherits another modem's token. |
| `remove` | Existing `id`. Removing the final radio is refused; it must not silently reactivate a hidden legacy hardware definition. If removing the default, select another default in the same batch. |
| `rename` | Existing `id` and `new_id`. Updates the entry's ID aliases and configured default references. Historical packet/egress IDs are **not rewritten**. |
| `update` | Existing `id` and a nonempty `radio` RF patch. Updates the selected radio; default-radio changes retain the legacy RF view without changing another radio through inheritance. |
| `set_default` | Existing `id`. Changes which configured radio is the default. |
| `configure_fabric` | Nonempty `settings` containing supported `tx_mode`, `repeat_on_ingress` and/or `origin_tx`. The complete final layout must satisfy factory fan-out restrictions. |
| `restore_loaded` | Sole operation in its batch. Discards pending radio-owned settings by restoring the loaded definition on disk, retaining unrelated saved settings. |

A batch contains at most **16 operations**, and configuration inspection/edits
admit at most **32 radios**. Duplicate IDs, conflicting `id` / `radio_id` aliases,
unknown defaults, duplicate configured endpoints and invalid whole-fabric
combinations fail before persistence. Numeric SPI/CH341 selectors use the
factory's accepted decimal/hex and selector-alias interpretation. This is not a
physical ownership probe: different configured aliases or hostnames can still
refer to the same real device.

`restore_loaded` is **not a filesystem backup, historical rollback or service
recovery operation**. After a restart, the newly loaded definition becomes the
current snapshot. Protected backups, historical restoration, package management
and arbitrary commands remain owner operations, not MCP tools.

## Reuse a stored TCP modem connection without exporting its token

`get_radio_configuration.data.connections` lists supported existing TCP-radio
sources, including reusable saved TCP defaults. Each entry contains an opaque
`ref`, public endpoint metadata and `credential_present`; it never contains the
credential value. For an `add` operation with `radio_type: modem_tcp`, select a
freshly discovered `connection_ref` instead of retrieving a token.

The server carries that stored connection internally and binds reuse to its
validated host and TCP port. Changing the destination with the same reference
returns `credential_endpoint_mismatch`. Missing, stale or incompatible references
return `invalid_connection_reference`. References are process-local and can
change after credential rotation or restart; rediscover them rather than
constructing a value. Selecting a stored source does not establish that its
credential is currently accepted by the device.

HTTP Basic passwords in `openhop_modem` **sensor** definitions are separate
credentials. They are not automatically radio TCP tokens and are never offered
as interchangeable sources. New secrets cannot be installed through these
operations; use the owner interface and secure input when a new credential is
needed.

## Pending changes and concurrent editors

An unrelated ConfigManager save preserves pending radio settings on disk while
leaving the running radio/fabric definition alone. Other radio-owned manager
edits, the owner RF/CAD editors, front-end mutation endpoint and radio-bearing
configuration imports refuse conflicting work while a native change is pending.
The owner endpoints return HTTP **409** with
`error_code: pending_radio_configuration`. Finish the controlled restart or use
`restore_loaded` before starting another radio edit. Native mode/duty controls
and unrelated settings remain available.

Persistence reuses ConfigManager's atomic writer, preserving existing ownership,
mode, supported xattrs/ACLs and intentional symlink targets. YAML serialization
can change formatting and discard comments. The shared lock covers cooperating
writers **inside this process**; it is not a cross-process filesystem
compare-and-swap. Manual file editors must coordinate with the daemon. Revision
checks and full owned-field readback detect stale/superseded results but cannot
promise exclusion of arbitrary external writers.

Write results keep `saved`, `applied`, `restart_required`, `scheduled`, status
and error separate. In particular, `status: unknown`, `saved: true`,
`error_code: save_unconfirmed` means persistence happened but confirmation failed.
**Never automatically retry.** Read fresh state first; a response timeout or
connection loss after handoff can also leave the outcome unknown.

## Bounded per-radio diagnostics

`get_radio_diagnostics` accepts an optional exact `radio_id`, aware RFC3339
`start_time` / `end_time`, and a bounded `limit`. Omitted bounds use the normal
monitoring window. The configured history/response limits still apply; selection
is additionally capped at **64 radio rows**. The time window is half-open
`[start,end)` and preserves fractional seconds.

- IDs/default come from the loaded dispatcher Fabric map, with explicitly
  labelled boot-metadata fallback. Pending desired IDs do not retarget reads.
- Runtime observations are allowlisted cached scalar fields only. No fresh
  modem/sensor commands or hardware property getters are used. Missing fields,
  AUTH readiness and unrecorded observation times remain `null`/unknown.
  A stored TCP socket object is not proof of a connected or authenticated modem.
- Noise-floor values accepted by the existing sampler now carry a detached
  sample value, observation time and monotonic age. Failed polls keep the last
  accepted value **and its old time**; legacy scalar-only caches remain
  time-unknown. This marks sampler acceptance, not an independent on-device
  measurement or proof of link readiness. The MCP read never initiates a poll.
- Cached connection state includes fixed reasons such as `reconnecting`,
  `transport_closed`, `link_degraded` and `initialization_incomplete`, with an
  explicit evidence basis. These are current cache projections, **not a last
  error log**. TCP authentication and connection-transition times remain unknown:
  current Core does not retain authoritative evidence for them. USB/KISS/native
  SPI authentication is labelled not applicable, not authenticated.
- Raw exception strings, logs, tokens and arbitrary driver fields are not
  exported. Cached degraded/CRC state is not a recent-error history.
- Physical-egress history uses a read-only, cancellable SQLite transaction and
  at most **10,000 matching records**. It counts local attempts, successes,
  failures and unknown outcomes, plus the last recorded local outcome/time.
  Truncation changes `counts_scope` to `latest-bounded-rows` and
  `counts_complete` to false; these are not full-window totals.
- Unattributed legacy rows and retired IDs are not guessed onto a current radio.
  Older/single-radio paths may have no physical-egress records at all; absence
  of records is not proof that no transmission occurred.
- Existing storage can encode missing LBT metadata as zero. Nonzero stored
  attempts/backoff/busy values are reported as lower bounds; zero/missing
  observations are counted as ambiguous rather than proof of no contention.

A successful local send is **not remote receipt**. RF reception, forwarding,
physical egress and remote delivery are distinct evidence layers.

## Loaded per-radio capabilities

Use `get_radio_capabilities` before proposing backend-specific edits. It accepts
an optional exact loaded `radio_id` and bounded `limit`; selection is capped at
64 rows and the normal response-byte budget still applies. It never constructs
a driver, opens a device, performs a handshake, queries a modem or changes RF.
Pending desired configuration cannot replace the loaded implementation's identity.

- `rf_settings.fields` describes configuration the recognized loaded backend
  implements; `configuration_only_fields` identifies accepted settings it does
  not currently apply. For example, native SX1262 and modern KISS do not apply
  the supplied sync word. The legacy serial KISS command does include sync word
  but does not apply preamble length or transmit power. Saving RF remains
  restart-required; this tool does not add live retuning.
- `legacy_update_fields` is the older MCP update tool's accepted field set,
  **not** a hardware-application guarantee. `add_definition_fields` describes
  allowed new-radio definition keys; changing an existing connection/hardware
  definition requires explicit replacement, not a hidden transport edit.
- `configuration_limits` and its `limits_basis` describe MCP input validation,
  not a hardware frequency range, radiated power, regional approval or proof
  that a device will accept the setting. A driver-declared chip power ceiling
  is separately named `hardware_limits.driver_max_tx_power_dbm`; external PA
  output and unsupported device limits stay unknown.
- `device_features` projects only recognized drivers' stored advertisement bits
  for AGC interval, FEM gain and boosted RX gain. `supported`, `not_advertised`,
  `not_implemented` and `unknown` are distinct. A retained bit is not current-link
  evidence; its observation time remains unknown when no producer retained one.
  An AGC input range is the implementation's encoding range, not a verified
  device capability. `mcp_write_exposed: false` means this discovery has **not**
  introduced a control operation for that feature.

Unknown/Null drivers never inherit working capability claims from desired YAML
or similarly named attributes. Read-only tokens may use this discovery without
obtaining any new write authority.

Owner-visible control outcomes are described in [Agent activity history](mcp-activity.md).
