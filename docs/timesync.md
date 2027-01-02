# Time source for meshcore-timesync

Nodes running [meshcore-timesync](https://github.com/drmessano/meshcore-timesync) can set their
clocks from this repeater over LoRa. It is off by default, and it never sets the host clock.

## Turn it on

In `config.yaml`:

```yaml
timesync:
  enabled: true
  interval_minutes: 60  # 10-120
```

or from the mesh CLI: `set timesync on`, `set timesync.interval 60`.

Then, on each node that should follow this repeater (it must hear it directly):

```
set timesync.trust <this repeater's public key>
```

A room server has its own public key; trust that one to follow the room server.

## What happens

While the host clock is synchronised, the adverts of the repeater and its room servers carry the
time source flag (stratum 1), and each sends a zero-hop advert at once and then every
`interval_minutes`. Without a synchronised clock the flag is left off and nodes ignore the time.

Check with `timesync` on the mesh CLI:

```
TimeSync: on, host clock: synced
Stratum: 1, interval: 60m
```

## Finding other sources

`timesync.heard` on the mesh CLI lists the nodes this repeater hears directly that offer time:
the start of the public key, the stratum and how long ago, from the last 24 hours (6 at most).

```
1A2B3C4D5E6F7081 s1 5m
```

The repeater only gives time and never sets its clock from these nodes, so it has no trust list.

"Synchronised" is what the Linux kernel reports. systemd-timesyncd and ntpd set it. chrony does
when `rtcsync` is in `chrony.conf`, as it is by default on Debian and Raspberry Pi OS.
