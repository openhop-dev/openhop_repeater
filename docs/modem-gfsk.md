# GFSK packet leases and radio selection

This is an experimental extension to radio lease protocol 2. Each lease owns one radio.
Repeater keeps its configured USB serial handle or TCP socket. It does not expose
credentials, an address, a serial port, raw commands or the session cookie.
Only the selected mesh endpoint pauses by default. The caller owns all application framing,
target selection, ACK matching, retry decisions and update policy.

## Prerequisites

- For a `modem_usb` or `modem_tcp` endpoint (standalone or in a fabric),
  use matching Core with `open_gfsk_rx()` and `open_gfsk_duplex()` on that
  driver. Installing Repeater alone with an older Core is not enough.
- Firmware with the matching GFSK extension (RF capability `0x10` RX, `0x30`
  RX and TX). The default is **3, 915 MHz**. Use suitable RF hardware,
  antenna/load and authorized power, frequency and airtime. The bench firmware
  chooses the power; there is no host power, frequency or CAD override here.
- A running managed `gdfu.updater` holder. Use the same `X-API-Key` principal
  throughout; never pass the modem token. A JWT alone cannot acquire a modem
  session. TX requires host-configured LoRa and a mode permitting local TX
  (`monitor` or `forward`, never `no_tx`). TCP duplex requires a modem token;
  USB uses Repeater's configured, open serial port and device permissions.

## Upgrading an existing dev installation

Repeater `1.1.6.dev206` can be installed alongside a pre-GFSK Core. Both the
older Core and the initial GFSK merge reported `1.1.5.dev7`, so pip could
resolve the new commit but keep the old files. Fresh installs can differ
from upgrades even when the displayed versions match.

If you see `RF Fabric stack does not support per-radio reservations`, check
Core in **Repeater's own Python environment**, not the plugin's virtualenv.
On the dev channel, update Repeater with Core `1.1.5.dev8` or later, then
verify support before borrowing a radio:

```sh
python -c 'from openhop_core.hardware.gfsk import ModemGfskSession; from openhop_core.rf_fabric.fabric import RFFabric; print(RFFabric.reserve_radio, RFFabric.return_radio)'
```

If the import or attribute check fails, updating the plugin or renaming radios
will not supply the missing Core functionality. If it passes, check that the
running service uses that environment and that the loaded Fabric endpoints
match the configured radio IDs.

## Choose the transport

| `radio_type` | Integration |
| --- | --- |
| `modem_usb` | Brokered packet calls below. No port opening, serial settings or TCP token in the plugin. |
| `modem_tcp` | Same packet calls; Repeater keeps the authenticated connection. |
| `sx1262`, `sx1262_ch341` | Native handover: omit `gfsk_tx`; use the native SPI or CH341 driver after acquisition. Close the chip and adapter before release. |
| KISS or disabled radio | No matching single-owner GFSK transport. Do not bypass the lease. |

`modem_usb` speaks the openHop binary modem protocol. An SX1262 connected
through a CH341 USB-to-SPI bridge is **not** a serial modem. Select the path
from the returned `radio_type`, not a USB product name or device filename.

The transport does not imply radio firmware support. RX-only firmware may
allow discovery but refuse duplex. A serial disconnect retires the lease's
connection generation; never replay a command or resume a transfer on a
reopened handle. Release, wait for a healthy radio and acquire a new lease.
The modem may need to expire the old USB session first.

## Radio selector for a plugin

Read `GET /api/radio_lease` using the same principal as the acquisition.
Check `success`, `data.protocol_version == 2`, `data.supported` and `data.state == "idle"`.

- **Legacy standalone radio:** `requires_radio_id` is absent. Keep the old
  flow, omit `radio_id` and use the top-level `radio_type` and `hardware`.
- **RF Fabric / `radios:`:** `requires_radio_id` is true. While idle the
  top-level `radio_type` is `fabric`, not a driver. Populate the picker from
  `data.radios`, using the literal `radio_id` as the value. Show `radio_type`,
  configured LoRa `frequency_hz` (may be null), and `is_default`. Disable
  entries with `supported: false` and show `reason`. No token, serial path or
  modem host is needed. This list describes the running stack, not pending edits.
  Even a one-entry fabric needs its ID; select that ID automatically if desired.
- Modem rows include `gfsk_rx_capable` and `gfsk_tx_capable` (cached, null
  until known) and `gfsk_tx_allowed` (host policy and API availability).
  A null flag is not proof of incompatibility. Do not enable TX on a known
  RX-only entry or when TX is forbidden. Acquisition checks the actual link.
  Native entries use direct handover; omit `gfsk_tx` even for native TX.

Example request for a duplex modem in a fabric:

```json
{"protocol_version":2,"holder":"gdfu.updater","ttl_s":120,"confirm_mesh_suspend":true,"radio_id":"bench","pause_all":false,"gfsk_tx":true}
```

The server accepts one lease at a time. Missing, invalid or unknown selectors
are rejected (`radio_id_required`, `invalid_radio_id`, `unknown_radio`); it
never falls back to the default. Pass `pause_all: true` for a full mesh pause.
This suspends **mesh RX delivery and TX**, not power to the other receivers.
The effective `pause_all` is always true for a one-member fabric. With a
selective pause, peers keep their existing routes. Warn before borrowing a
default radio or a bridge leg: traffic selecting it is not redirected or queued
by the fabric for later replay. Configuration writes remain serialized.

Verify the acquired `data.radio_id`, `data.radio_type`, `data.hardware`,
`data.pause_all` and, for a duplex modem, `data.gfsk_tx` before starting work.
A successful renewal repeats the selection. Only send `radio_id` on acquisition;
all subsequent operations use the owner-bound `lease_id`. To switch endpoints,
finish and release before reacquiring. On `restore_failed`, wait for recovery;
never open a replacement connection or fall back to a different radio.

For `sx1262_ch341` use a dedicated adapter with an explicit serial number or
USB bus/address in multi-radio configurations. Shared bridges are not lent.
For a multi-chip modem, each ID must correspond to an independently addressable
endpoint with the required firmware support. This API does not add a selector
to a primary-only USB protocol or enable extra modem firmware targets.

## Busy on acquisition

The host retries **only** a one-byte `ERR_CHANNEL_BUSY` (`0x0E`) response to
modem ENTER. It allows at most five attempts on the same session, with waits
of 100, 200, 400 and 800 ms and a two-second window for starting attempts.
This is not the total HTTP timeout: handback and verification can take longer.
Other refusals, malformed replies and missing confirmations are not retried.
No application packet, START or GFSK transmit is automatically replayed.

A confirmed refusal has no session to EXIT. Core reads idle status and the
saved LoRa configuration before allowing reuse. A lost or conflicting response
is different: the host must reconcile possible ownership before resuming.

- `409 radio_busy`: when the modem reports RX busy, the message confirms mesh
  restoration. Let the operator retry discovery later. Do not change credentials
  or immediately loop on acquire. The modem may also report busy when an IRQ
  read is unreliable; this response is not proof of on-air traffic.
- `409 lease_cancelled`: the pending acquisition was withdrawn. Check status.
- `503 restore_failed`: handback is not confirmed. Leave the checkpoint and
  recovery to Repeater. Never start an independent modem connection.

## Calls

All paths below are under `/api/radio_lease`. Send JSON. Success envelopes
are `{"success":true,"data":{...}}`. On failure, inspect HTTP status,
`error_code` and `error`. Never log request bodies, payloads or lease identifiers.

1. **GET** `/api/radio_lease`: require `supported`, `protocol_version: 2`,
   `state: "idle"` and a `modem_usb` or `modem_tcp` endpoint for this path.
   Read `hardware` at the top level for standalone or on the chosen `radios[]`
   entry for Fabric. Idle `gfsk_rx` is `{"preset":3,"frequency_hz":915000000}`.
   `gfsk_presets` lists pairs in that same format supported by the host, not
   guaranteed by firmware. Older Core supports only 3. On modem acquisition
   only, set integer `gfsk_preset`: **1** = 433175000 Hz, **2** = 864100000 Hz,
   **3** = 915000000 Hz (default if omitted). Check the selected ID and Hz in
   top-level `hardware.gfsk_rx` on grant, renewal and active status. A rejected
   preset never falls back. Release and reacquire to change presets.
   `gfsk_tx_allowed` describes host policy, **not** negotiated hardware support.
2. **POST** `/acquire` with explicit mesh suspension confirmation:

   ```json
   {"holder":"gdfu.updater","protocol_version":2,"ttl_s":120,"confirm_mesh_suspend":true,"gfsk_tx":true,"gfsk_preset":3}
   ```

   Omit `gfsk_tx` for RX only. It must be a boolean. Require `data.gfsk_tx`
   to be true before sending; older hosts may ignore extra fields. Hold the
   returned `data.lease_id` in private state. Neither polling nor renewal can
   upgrade an RX lease. To change modes, release first.
3. **POST** `/gfsk_rx` with `{"lease_id":"<lease>"}`. An empty poll normally
   takes 200 ms and returns `{"packet":null}`. A packet is returned as
   `{"packet":"0102","rssi":-41.5}` (opaque hex and RssiSync in dBm).
   The modem resumes RX locally before reporting TX completion. The Core FIFO
   also accepts packets arriving before the HTTP caller receives its TX result.
   Drain it promptly; it holds 32 events, then discards newer arrivals.
4. **POST** `/gfsk_tx` with `{"lease_id":"<lease>","tag":1,"packet":"0102"}`.
   Send 1–255 bytes as an even-length hex string with no spaces. The tag is
   local to this lease, not sent on air. Start at 1; advance strictly for
   **every** attempt, including busy results. Do not wrap past 65535. With
   one TX in flight, concurrent TX is rejected. Core waits at least 100 ms
   after the prior completion before the next send. Allow for a pending RX
   poll, modem renewal and local pacing in the HTTP timeout (e.g. 10 seconds).

   ```json
   {"success":true,"data":{"tag":1,"status":0,"rearm_us":700}}
   ```

   **Check both the echoed tag and status**, not just `success`. This is an
   illustrative local result, not a remote ACK. `rearm_us` measures TX_DONE
   interrupt to checked RX state; `null` means no timing was available.

   | Status | Meaning / action |
   | --- | --- |
   | 0 | Local TX and RX rearm confirmed. Read and validate any remote ACK separately. |
   | 3, 14 | Radio or channel busy. No automatic retry; use a fresh tag if appropriate. |
   | 4, 16 | TX timeout or radio fault. Stop and release. Outcome may be ambiguous. |

   HTTP 400 means malformed input; 403 means wrong owner or TX denied;
   404 means no matching lease; 409 includes `lease_busy`, `lease_expired`
   and `gfsk_tag_reused`. On 503, transport loss, cancellation, a missing or
   malformed reply, **do not blindly replay**. Reconcile and release. A reused
   tag is rejected, not a cache of the original result.
5. **POST** `/renew` with `{"lease_id":"<lease>","ttl_s":120}` every 30 s.
   The outer lease and modem timer are independent. During discovery/transfer
   keep polling `/gfsk_rx` even when idle: Core renews the 30 s device timer
   on RX/TX after 10 s. Only `/renew` extends the Repeater deadline.
6. Stop issuing requests, then **POST** `/release` with
   `{"lease_id":"<lease>","radio_closed":true}`. Verify idle and healthy
   `radio_status` before revoking a temporary key. If the caller loses a
   response, check status with the same principal before deciding what to do.
   Release, expiry and shutdown fence new sends. A frame already on air cannot
   be recalled. Native checkpoint recovery and managed-holder checks still apply.

Do not use a firmware START command as a discovery probe. A real target may
start erasing before answering. Discovery only needs RX and a beacon source.
