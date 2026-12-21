# Observer polling

Observer polling lets a repeater with an existing MQTT uplink check a direct neighbour's battery or status. **It is off by default. Enabling it permits radio transmissions.** Normal packet uploads, the observer's own status, and its ability to answer incoming telemetry requests are separate features.

## Set up

Sign in as the owner, open **Configuration → Observer → Edit Settings** and turn on **Observer Polling** below **Neighbour Publishing**. You can also select the polling broker with the switch below **Publish Neighbours** in its broker editor. These controls share one broker selection, not a list of destinations. Neighbour publishing and polling are independent.

In **Observer Status**, the **poll** badge marks the connected broker selected by the running poller. It stays visible between scheduled polls. The **nbrs** badge is separate. Editing a draft or previewing a preset does not move the live badge.

### Optional polling presets

In **Broker Settings**, add a broker **From Template** or use a matching enabled broker already configured on the repeater. If several brokers support polling, choose one under **Polling preset (optional)**. Check the coordinator URL and select **Use [network] for polling** to fill the draft. Adding a broker or previewing a preset never enables polling.

| Network | MQTT broker | Coordinator |
| --- | --- | --- |
| MeshMapper | `mqtt.meshmapper.net` | `https://analyzer.meshmapper.net/` |
| Meshat.se | `meshcore-mqtt.meshat.se` | `https://beacon.meshat.se` |
| MeshCore.CA | `mqtt1.meshcore.ca` or `mqtt2.meshcore.ca` | `https://live.meshcore.ca` |

Review the draft, add authorized targets or separately opt in to coordinator requests, then choose **Save Settings**. **Cancel** discards the draft. Changing the coordinator, including typing a new URL, clears GPS and community requests in the draft. Opt in again only if you want to share with that destination. Only one broker is selected, even if both primary and backup are configured.

To add support for another network, verify its HTTPS `GET /api/guest-polling/policy` advertises `reading_format: telemetry` and the preset's MQTT hosts in `mqtt_hosts`. Set `polling_url` alongside `website` in its bundled `repeater/presets/*.yaml` file, not inside `brokers`. Use the base URL without `/api`. No frontend network list or runtime discovery is needed. In `config.yaml`, a broker preset alone still configures MQTT only; polling requires its own explicit `mqtt_brokers.polling` settings.

### Manual setup

Choose one of these modes:

- **Local**: leave the analyzer URL empty, select an existing enabled MC2MQTT broker and add authorized repeaters by full 64-character public key. No coordinator connection is made. Local targets use passwordless guest access; this feature does not try lists of passwords.
- **Coordinated**: enter the HTTPS base URL of a compatible analyzer, without `/api`. Either select an existing broker or let the analyzer's `mqtt_hosts` choose the first matching enabled MC2MQTT session. To accept user requests from that analyzer, opt in separately. No manually configured target is required for that role. The analyzer may require approval of the observer's **repeater** public key.

Leave **Radio** on **All Radios (Auto)** (the default) or choose a specific radio. Auto uses one radio per target, **not** one poll per radio. The recent polls list shows which radio was selected for each attempt.

Set a combined limit from 1 to 8. Configured targets have priority; requested targets use the remaining seats. Keep GPS publishing off unless you have explicit permission to share location. Use **Save Settings**. Polling-only changes apply immediately unless a broker or IATA change is waiting for a restart. If you defer that restart, enabling polling later still waits for the new connection. **Cancel** discards the draft.

For a YAML-only install, add `polling` under the **existing** `mqtt_brokers` in `config.yaml` and restart the daemon. Here is a disabled example; replace the broker name with an exact match and add an authorized target before enabling:

```yaml
mqtt_brokers:
  # Keep your existing brokers and neighbors here.
  polling:
    enabled: false
    broker: "Regional MQTT"
    radio: ""  # Auto, or a specific radio ID
    url: ""
    requests: false
    gps: false
    interval_minutes: 60
    status_hours: 6
    limit: 1
    targets: []
```

See `config.yaml.example` for all defaults. Do not use the ESP32 firmware's `set poll.*` commands on openHop.

The first start creates a private device polling identity in `observer-polling/device.json` under the storage directory. Back up this file privately with the node. It also carries the tag counter and access stops. It is not part of a configuration-only export. The public polling key shown in the panel is different from the repeater's ordinary public key. Never give this polling identity administrative access. If privileged access is detected, polling stops for that target; correct permissions on the target before clearing its stop. The service does not edit another repeater's ACL.

## What to expect

- A radio must have heard a verified direct **repeater advert** from that target within the past day. At activation the service reverifies up to 512 recent raw advert frames split across the loaded radios. A map location, an old neighbour flag, a relayed advert or an advert heard only by another radio is not enough. Missing evidence means waiting for a new direct advert, not sending a discovery broadcast.
- **All Radios (Auto)** considers usable links separately for each target. It favours more recent adverts in one-hour bands, then stronger SNR, giving the last successful link a 3 dB preference. After a miss, it prefers an alternative at the next scheduled poll if one is available. Login, return path, request and reply stay on one radio. Losing it mid-poll never causes a second transmission on another radio in that attempt. The interval and slot limit are shared across radios.
- **Named radio** restricts polling to that radio while it remains registered, including during a temporary outage. Removing it from the loaded radio stack switches polling to Auto and shows a notice. Its saved ID is preserved: adding the same ID back restores the selection. Save **All Radios (Auto)** to clear it permanently. If no eligible radio remains, polling waits. Radio configuration changes that require a restart take effect after restart.
- Polls are serialized and spaced at least a minute apart. The default target interval is one hour; the local minimum is one hour without a coordinator. An analyzer can specify a different floor (never below 30 minutes). This implementation is conservative: it waits at least a full interval between scheduled attempts instead of using quick retries. Status is requested first and then at the configured period; intervening polls request telemetry.
- The coordinator returns policy and assignments over HTTPS. The first poll waits for a claim and a subsequent owners refresh or the startup hold. Refreshes are paced at ten minutes. No valid policy, blocked/paused observer, unsupported format, no matching broker or unavailable radio means no new polls. An observer without approval can still have no assignments. A server-selected target still needs direct evidence. An observer will not poll in `no_tx` mode.
- The observer publishes to **one existing session**, never to every broker. Expect `meshcore/<IATA>/<OBSERVER>/polling` (signed claims in coordinated mode), `pollkey` (retained, signed by both identities), and `telemetry` (signed v2 readings). The subscriber must receive those topics, and the observer broker account must be allowed to publish them. The analyzer needs no MQTT downlink. A successful local queue handoff does not prove delivery; check subscriber receipt, then analyzer acceptance and the reading timestamp.
- Requested password envelopes are authenticated against the observer, target and version. They are not saved to YAML or returned by the API. A malformed envelope never triggers a fallback login. The owner panel shows up to 32 recent attempts in memory, including available local measurements. These are radio results, not delivery receipts. For requested targets a reset waits for a fresh coordinator assignment; two consecutive unanswered logins latch a credential version. A passwordless success does not re-enable that version. Disabling polling cancels the worker and discards assignments and unsent readings. A packet already handed to a radio or MQTT library cannot be recalled. Retained public bindings are not deleted by disabling polling.

## Reading a missed poll

**Login timed out** means no valid login reply arrived in time. It does not prove the password was wrong. **No data reply** means the poll timed out without a reading. **Send failed** means openHop could not confirm the send. Check the selected radio in **Recent polls** before changing access settings.

These misses count toward the normal schedule. The signed claim reports `no_reply` for an unanswered guest login, even after repeated misses. Two unanswered logins with the same supplied password version put that version on hold (`login_failed` in the claim). The hold survives unrelated live edits, such as changing the slot limit, and a later guest success. A new version or a dropped assignment clears the hold. An admin response still stops polling immediately.

## Protocol boundaries

This targets the local and HTTPS `reading_format: telemetry` profiles of [agessaman's observer specification](https://github.com/agessaman/MeshCore/blob/08a9300b473a6dde0b5fe4af02beb000a9edc691/POLLING_PROTOCOL.md) and [signed claims](https://github.com/agessaman/MeshCore/blob/08a9300b473a6dde0b5fe4af02beb000a9edc691/POLLING_CLAIMS_SPEC.md). It does not upload private keys, fetch shared keys, use the legacy `battery` profile, permit one-hop targets, or switch to autonomous polling on coordinator failure. This is not a claim of parity with every firmware command or legacy mode.

Owner WebUI session endpoints are `GET /api/observer_polling`, `POST /api/update_mqtt_config` (include `polling: {revision, settings}` for an owner change) and `POST /api/observer_polling_reset` (key and revision). Refresh rather than retry a conflicting or unconfirmed save. The generated OpenAPI schema documents the exact fields. Keep settings/operator control on the trusted management network.
