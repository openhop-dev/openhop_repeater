# ECO-WORTHY Bluetooth battery sensor

`ecoworthy_ble` reads the AA21/AA22 BLE telemetry protocol directly through
optional `bleak`. No HTTP bridge, paired phone, or external daemon is required.

## Verified hardware and limits

Tested on Raspberry Pi 4 / Debian 13 with an ECO-WORTHY portable **12.8 V 20 Ah
LiFePO4**, four-cell battery advertising an `ECOxxxx` name. This is not a generic
ECO-WORTHY driver: the brand uses different BMS protocols and layouts. The initial
implementation deliberately requires the tested 20 Ah capacity, four cells, the
26-byte battery-info payload and 48-byte cell payload. Other models fail closed.

Reported values: BMS state of charge (%), remaining/rated capacity (Ah), battery
voltage (V), four cell voltages (V), and cell spread (mV). SOC is reported by the
BMS, not estimated from voltage or guaranteed calibrated. Current, temperature
and MOSFET state are omitted because their offsets/behavior have not been
validated on this model. In particular, the tested BMS reported zero current
while a separate charger measured charging.

Protocol reference: <https://github.com/ericbarch/ecoworthy-bms-exporter>.
Its reference device is a different battery; this driver's layout checks and
fixtures use captures from the tested 20 Ah unit. The BLE protocol is unofficial.

## Setup

1. Enable the Linux Bluetooth adapter/BlueZ service. Verify the openHop service
   user can access it; do not run the repeater as root to bypass permissions.
2. Install `bleak` in openHop's Python environment, or explicitly enable its
   per-sensor optional dependency installation. No global dependency is added.
3. Scan for the battery and configure its actual MAC address. No automatic
   selection by a shared brand/name prefix is performed.
4. Disconnect phone apps and other readers from this battery. Only one reader
   should own its BLE connection. This sensor does not pair, trust or configure it.
5. Save the definition and restart openHop to load it, then check Monitoring →
   Sensors. A failed read is unavailable, not 0% battery.

```yaml
sensors:
  enabled: true
  definitions:
    - type: ecoworthy_ble
      name: battery-bms
      enabled: true
      auto_install_packages: false
      settings:
        address: "AA:BB:CC:DD:EE:FF"  # replace with your battery
        read_timeout_seconds: 8.0    # 2–15; entire connection/read transaction
```

Each poll opens a BLE connection, subscribes, requests both fresh frames and
releases the connection. There is no persistent background worker to leak when
SensorManager reloads or the one-shot sensor API is used. Reads run synchronously
in the existing sensor polling thread; a slow connection can delay subsequent
sensors up to the configured deadline plus up to six seconds of BLE cleanup. Avoid very short polling
intervals; 30 seconds is a reasonable initial global sensor poll interval if the
installation's other sensors permit it. A subsequent poll retries after failure.

Only these fixed read requests can be sent:

- `AA 21 00 21 00` — battery information
- `AA 22 00 22 00` — cell voltages

The module cannot send charging-profile changes, MOSFET switching, resets or
arbitrary user commands. It validates checksums and lengths, handles fragmented
and coalesced notifications, checks capacity/SOC ranges and pack/cell agreement,
and returns no cached/partial data after a timeout or disconnect.
