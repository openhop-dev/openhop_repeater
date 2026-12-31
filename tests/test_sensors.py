import importlib.util
import json
import sys
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from repeater.sensors import SensorBase, SensorManager, SensorRegistry
from repeater.sensors import bme280 as bme280_module
from repeater.sensors import bme680 as bme680_module
from repeater.sensors import ens210 as ens210_module
from repeater.sensors import ina219 as ina219_module
from repeater.sensors import lafvin_ups_3s as lafvin_ups_3s_module
from repeater.sensors import shtc3 as shtc3_module
from repeater.sensors import waveshare_ups_d as waveshare_ups_d_module
from repeater.sensors import waveshare_ups_e as waveshare_ups_e_module
from repeater.sensors.bme280 import BME280Sensor
from repeater.sensors.bme680 import BME680Sensor
from repeater.sensors.ens210 import ENS210Sensor
from repeater.sensors.ina219 import INA219Sensor
from repeater.sensors.lafvin_ups_3s import LafvinUps3sSensor
from repeater.sensors.pymc_modem import PymcModemSensor
from repeater.sensors.shtc3 import SHTC3Sensor
from repeater.sensors.waveshare_ups_d import WaveshareUpsDSensor
from repeater.sensors.waveshare_ups_e import WaveshareUpsESensor


class _TestRegistry(SensorRegistry):
    _factories = {}


class _DummySensor(SensorBase):
    sensor_type = "dummy"

    def _read(self):
        return {"value": self.settings.get("value", 0)}


class _FailingSensor(SensorBase):
    sensor_type = "failing"

    def _read(self):
        raise RuntimeError("boom")


_TestRegistry.register("dummy", _DummySensor)
_TestRegistry.register("failing", _FailingSensor)


def _install_fake_smbus2(monkeypatch, bus_class, *, i2c_msg=None):
    module = types.ModuleType("smbus2")
    setattr(module, "SMBus", bus_class)
    if i2c_msg is not None:
        setattr(module, "i2c_msg", i2c_msg)
    monkeypatch.setitem(sys.modules, "smbus2", module)
    monkeypatch.setattr(SensorBase, "ensure_python_modules", lambda self, modules: True)
    return module


def _swap_word(value):
    return ((value & 0xFF) << 8) | ((value >> 8) & 0xFF)


def _load_hardware_stats_sensor_module(monkeypatch):
    fake_data_acquisition = types.ModuleType("repeater.data_acquisition")
    fake_data_acquisition.__path__ = []
    fake_hardware_stats = types.ModuleType("repeater.data_acquisition.hardware_stats")
    setattr(fake_hardware_stats, "HardwareStatsCollector", MagicMock)

    monkeypatch.setitem(sys.modules, "repeater.data_acquisition", fake_data_acquisition)
    monkeypatch.setitem(
        sys.modules, "repeater.data_acquisition.hardware_stats", fake_hardware_stats
    )

    module_name = "repeater.sensors._hardware_stats_test"
    module_path = Path(__file__).resolve().parents[1] / "repeater" / "sensors" / "hardware_stats.py"
    spec = importlib.util.spec_from_file_location(module_name, module_path)
    assert spec is not None and spec.loader is not None

    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, module_name, module)
    spec.loader.exec_module(module)
    return module


def test_sensor_manager_summary_reflects_sensor_config():
    config = {
        "sensors": {
            "enabled": True,
            "poll_interval_seconds": 12,
            "auto_install_packages": True,
            "definitions": [
                {"name": "demo", "type": "dummy", "settings": {"value": 7}},
                {"name": "skip-me"},
                "not-a-dict",
            ],
        }
    }

    with patch.object(SensorManager, "_load_sensor_module", return_value=None):
        manager = SensorManager(config, registry=_TestRegistry)

    definitions = manager._get_sensor_definitions()
    summary = manager.get_summary()

    assert definitions[0]["auto_install_packages"] is True
    assert summary["enabled"] is True
    assert summary["poll_interval_seconds"] == 12.0
    assert summary["configured"] == 2
    assert summary["loaded"] == 1


def test_pymc_modem_sensor_defaults_to_sixty_second_poll_interval():
    sensor = PymcModemSensor("modem", {"settings": {"host": "192.168.0.205"}})

    assert sensor.poll_interval_seconds == 60.0


def test_sensor_manager_uses_sensor_specific_poll_interval():
    sensor = _DummySensor("demo", {"settings": {"value": 7}})
    setattr(sensor, "poll_interval_seconds", 60.0)

    assert SensorManager._sensor_poll_interval(sensor, 10.0) == 60.0


def test_sensor_manager_loads_and_reads_sensors_without_stopping_on_failure():
    config = {
        "sensors": {
            "enabled": True,
            "definitions": [
                {"name": "good", "type": "dummy", "settings": {"value": 11}},
                {"name": "bad", "type": "failing"},
                {"name": "skipped", "type": "missing", "enabled": True},
            ],
        }
    }

    with patch.object(SensorManager, "_load_sensor_module", return_value=None):
        manager = SensorManager(config, registry=_TestRegistry)

    summary = manager.get_summary()
    assert summary["configured"] == 3
    assert summary["loaded"] == 2

    readings = manager.read_all()
    assert len(readings) == 2
    assert readings[0]["ok"] is True
    assert readings[0]["data"]["value"] == 11
    assert readings[1]["ok"] is False
    assert readings[1]["error"].startswith("RuntimeError:")


def test_hardware_stats_sensor_reads_from_collector(monkeypatch):
    hardware_stats_module = _load_hardware_stats_sensor_module(monkeypatch)
    collector = MagicMock()
    collector.get_stats.return_value = {"cpu": {"usage_percent": 42.0}}

    with patch.object(hardware_stats_module, "HardwareStatsCollector", return_value=collector):
        reading = hardware_stats_module.HardwareStatsSensor("host").read()

    assert reading["ok"] is True
    assert reading["data"] == {"cpu": {"usage_percent": 42.0}}


def test_hardware_stats_collector_reads_os_kernel_and_arch(tmp_path, monkeypatch):
    import repeater.data_acquisition.hardware_stats as hardware_stats_module

    os_release = tmp_path / "os-release"
    os_release.write_text('NAME="Debian GNU/Linux"\nPRETTY_NAME="Debian GNU/Linux 12"\n')
    monkeypatch.setattr(hardware_stats_module.platform, "release", lambda: "6.8.0-test")
    monkeypatch.setattr(hardware_stats_module.platform, "machine", lambda: "aarch64")

    info = hardware_stats_module.HardwareStatsCollector._get_system_info(str(os_release))

    assert info == {
        "os": "Debian GNU/Linux 12",
        "kernel": "6.8.0-test",
        "arch": "aarch64",
    }


def test_pymc_modem_sensor_reads_modem_stats(monkeypatch):
    class _Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, size=-1):
            return json.dumps(
                {
                    "battery_voltage_mv": 4112,
                    "battery_voltage_v": 4.112,
                    "gps": {
                        "fix": {"valid": True, "quality": 1},
                        "position": {
                            "latitude": 42.360082,
                            "longitude": -71.05888,
                            "altitude_m": 12.5,
                        },
                        "satellites": {"used_count": 9, "in_view_count": 14},
                        "time": {"datetime_utc": "2026-06-14T18:25:30+00:00"},
                    },
                }
            ).encode()

    captured = {}

    def _urlopen(request, timeout=None):
        captured["url"] = request.full_url
        # Include headers sent only on the original request, not on redirects.
        captured["auth"] = request.get_header("Authorization")
        captured["timeout"] = timeout
        return _Response()

    import repeater.sensors.pymc_modem as pymc_modem_module

    monkeypatch.setattr(pymc_modem_module.urllib.request, "urlopen", _urlopen)

    reading = PymcModemSensor(
        "modem",
        {
            "settings": {
                "host": "192.168.0.205",
                "password": "secret-token",
                "timeout_seconds": 3.5,
            }
        },
    ).read()

    assert reading["ok"] is True
    assert captured["url"] == "http://192.168.0.205/api/stats"
    assert captured["auth"].startswith("Basic ")
    assert captured["timeout"] == 3.5
    assert reading["data"]["source"] == "openhop_modem"
    assert reading["data"]["latitude"] == 42.360082
    assert reading["data"]["longitude"] == -71.05888
    assert reading["data"]["altitude_m"] == 12.5
    assert reading["data"]["fix_valid"] is True
    assert reading["data"]["fix_quality"] == 1
    assert reading["data"]["satellites_used"] == 9
    assert reading["data"]["satellites_in_view"] == 14
    assert reading["data"]["datetime_utc"] == "2026-06-14T18:25:30+00:00"
    assert reading["data"]["battery_voltage_mv"] == 4112
    assert reading["data"]["battery_percent"] == 93


def test_pymc_modem_sensor_accepts_stats_without_gps_coordinates(monkeypatch):
    class _Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, size=-1):
            return json.dumps(
                {
                    "battery_voltage_mv": 3681,
                    "battery_voltage_v": 3.681,
                    "solar_charge_rate_percent_per_hour": 9.568,
                    "gps": {"enabled": True, "seen": False, "fix": {"valid": False}},
                }
            ).encode("utf-8")

    import repeater.sensors.pymc_modem as pymc_modem_module

    monkeypatch.setattr(
        pymc_modem_module.urllib.request,
        "urlopen",
        lambda *_args, **_kwargs: _Response(),
    )

    reading = PymcModemSensor(
        "modem",
        {"settings": {"base_url": "http://pymc-modem.local"}},
    ).read()

    assert reading["ok"] is True
    assert reading["data"]["source"] == "openhop_modem"
    assert reading["data"]["battery_voltage_mv"] == 3681
    assert reading["data"]["battery_voltage_v"] == 3.681
    assert reading["data"]["battery_percent"] == 37
    assert reading["data"]["solar_charge_rate_percent_per_hour"] == 9.568
    assert reading["data"]["gps_enabled"] is True
    assert reading["data"]["gps_seen"] is False
    assert reading["data"]["fix_valid"] is False
    assert reading["data"].get("latitude") is None
    assert reading["data"].get("longitude") is None


def test_ina219_sensor_reads_voltage_current_and_power(monkeypatch):
    class _Bus:
        def __init__(self, bus_number):
            self.bus_number = bus_number

        def write_word_data(self, addr, register, value):
            return None

        def read_word_data(self, addr, register):
            values = {
                ina219_module._REG_BUS_VOLTAGE: 0x5DC0,
                ina219_module._REG_SHUNT_VOLTAGE: 1234,
                ina219_module._REG_CURRENT: 1000,
                ina219_module._REG_POWER: 500,
            }
            return _swap_word(values[register])

        def close(self):
            return None

    _install_fake_smbus2(monkeypatch, _Bus)

    reading = INA219Sensor("power_monitor").read()

    assert reading["ok"] is True
    assert reading["data"]["bus_voltage_v"] == 12.0
    assert reading["data"]["shunt_voltage_v"] == 0.01234
    assert reading["data"]["current_ma"] == pytest.approx(61.04, abs=0.01)
    assert reading["data"]["power_mw"] == pytest.approx(610.35, abs=0.01)


def test_shtc3_sensor_reads_temperature_and_humidity(monkeypatch):
    class _Msg:
        def __init__(self, addr, payload, *, is_read=False):
            self.addr = addr
            self.payload = list(payload)
            self.is_read = is_read

        def __iter__(self):
            return iter(self.payload)

    class _I2CMsg:
        @staticmethod
        def write(addr, payload):
            return _Msg(addr, payload)

        @staticmethod
        def read(addr, length):
            return _Msg(addr, [0] * length, is_read=True)

    class _Bus:
        def __init__(self, bus_number):
            self.bus_number = bus_number

        def i2c_rdwr(self, msg):
            if getattr(msg, "is_read", False):
                msg.payload[:] = [0x66, 0x66, 0x00, 0x80, 0x00, 0x00]

        def close(self):
            return None

    _install_fake_smbus2(monkeypatch, _Bus, i2c_msg=_I2CMsg)
    monkeypatch.setattr(shtc3_module.time, "sleep", lambda *_args, **_kwargs: None)

    reading = SHTC3Sensor("ambient").read()

    assert reading["ok"] is True
    assert reading["data"] == {
        "temperature_c": 25.0,
        "temperature_f": 77.0,
        "humidity_pct": 50.0,
    }


def test_ens210_sensor_reads_temperature_and_humidity(monkeypatch):
    class _Bus:
        def __init__(self, bus_number):
            self.bus_number = bus_number

        def write_byte_data(self, addr, register, value):
            return None

        def read_i2c_block_data(self, addr, register, length):
            if register == ens210_module._REG_T_VAL:
                return [0x4A, 0x49, 0x01]
            if register == ens210_module._REG_H_VAL:
                return [0x00, 0x6E, 0x01]
            raise AssertionError(f"unexpected register: {register}")

        def close(self):
            return None

    _install_fake_smbus2(monkeypatch, _Bus)
    monkeypatch.setattr(ens210_module.time, "sleep", lambda *_args, **_kwargs: None)

    reading = ENS210Sensor("ambient").read()

    assert reading["ok"] is True
    assert reading["data"] == {
        "temperature_c": 20.01,
        "humidity_pct": 55.0,
    }


# Calibration block and one forced-mode measurement captured from a real BME280
# (chip id 0x60) indoors at ~32 degC / 1021 hPa / 38 %RH.
_BME280_CALIB_LOW = list(bytes.fromhex("B26FDE673200B38E9CD6D00B58178C00F9FFB42DE8D18813004B"))
_BME280_CALIB_HIGH = list(bytes.fromhex("6901001422031E"))
_BME280_DATA = list(bytes.fromhex("5860008870006BE2"))


def _make_fake_bme280_bus(chip_id=0x60, measuring_reads=0):
    class _Bus:
        def __init__(self, bus_number):
            self.bus_number = bus_number
            self._remaining_measuring = measuring_reads

        def read_byte_data(self, addr, register):
            if register == bme280_module._REG_ID:
                return chip_id
            if register == bme280_module._REG_STATUS:
                if self._remaining_measuring > 0:
                    self._remaining_measuring -= 1
                    return bme280_module._STATUS_MEASURING
                return 0x00
            raise AssertionError(f"unexpected register: {register}")

        def write_byte_data(self, addr, register, value):
            return None

        def read_i2c_block_data(self, addr, register, length):
            if register == bme280_module._REG_CALIB_LOW:
                return list(_BME280_CALIB_LOW)
            if register == bme280_module._REG_CALIB_HIGH:
                return list(_BME280_CALIB_HIGH)
            if register == bme280_module._REG_DATA:
                return list(_BME280_DATA)
            raise AssertionError(f"unexpected register: {register}")

        def close(self):
            return None

    return _Bus


def test_bme280_sensor_reads_temperature_pressure_and_humidity(monkeypatch):
    _install_fake_smbus2(monkeypatch, _make_fake_bme280_bus(measuring_reads=2))
    monkeypatch.setattr(bme280_module.time, "sleep", lambda *_args, **_kwargs: None)

    reading = BME280Sensor("ambient").read()

    assert reading["ok"] is True
    assert reading["data"] == {
        "temperature_c": 32.13,
        "humidity_pct": 38.38,
        "pressure_hpa": 1021.46,
    }


def test_bme280_sensor_rejects_wrong_chip_id(monkeypatch):
    _install_fake_smbus2(monkeypatch, _make_fake_bme280_bus(chip_id=0x58))

    sensor = BME280Sensor("ambient")

    assert sensor.available is False
    reading = sensor.read()
    assert reading["ok"] is False
    assert "not available" in reading["error"]


def test_bme280_sensor_read_times_out_when_measurement_never_completes(monkeypatch):
    _install_fake_smbus2(monkeypatch, _make_fake_bme280_bus(measuring_reads=10**6))
    monkeypatch.setattr(bme280_module.time, "sleep", lambda *_args, **_kwargs: None)

    reading = BME280Sensor("ambient", {"settings": {"read_timeout_seconds": 0.05}}).read()

    assert reading["ok"] is False
    assert "timed out" in reading["error"]


def test_waveshare_ups_d_sensor_reads_battery_state(monkeypatch):
    class _Bus:
        def __init__(self, bus_number):
            self.bus_number = bus_number

        def write_i2c_block_data(self, addr, register, data):
            return None

        def read_i2c_block_data(self, addr, register, length):
            values = {
                waveshare_ups_d_module._REG_BUS: [0x1F, 0x40],
                waveshare_ups_d_module._REG_SHUNT: [0x00, 0x64],
                waveshare_ups_d_module._REG_CURRENT: [0xFC, 0x18],
                waveshare_ups_d_module._REG_POWER: [0x00, 0x64],
            }
            return values[register]

        def close(self):
            return None

    _install_fake_smbus2(monkeypatch, _Bus)
    monkeypatch.setattr(waveshare_ups_d_module.time, "sleep", lambda *_args, **_kwargs: None)

    reading = WaveshareUpsDSensor("battery").read()

    assert reading["ok"] is True
    assert reading["data"]["bus_voltage_v"] == 4.0
    assert reading["data"]["battery_percent"] == 85
    assert reading["data"]["charge_state"] == "charging"
    assert reading["data"]["current_ma"] == pytest.approx(-152.4, abs=0.1)
    assert reading["data"]["power_mw"] == pytest.approx(304.8, abs=0.1)


def test_waveshare_ups_e_sensor_reads_pack_state(monkeypatch):
    class _Bus:
        def __init__(self, bus_number):
            self.bus_number = bus_number

        def read_i2c_block_data(self, addr, register, length):
            values = {
                waveshare_ups_e_module._REG_STATUS: [waveshare_ups_e_module._FLAG_CHARGING],
                waveshare_ups_e_module._REG_VBUS: [0xA0, 0x0F, 0x2C, 0x01, 0x58, 0x1B],
                waveshare_ups_e_module._REG_BATT: [
                    0x80,
                    0x3E,
                    0xFA,
                    0x00,
                    0x4E,
                    0x00,
                    0x98,
                    0x08,
                    0x2D,
                    0x00,
                    0x5A,
                    0x00,
                ],
                waveshare_ups_e_module._REG_CELLS: [0x80, 0x0C, 0x6C, 0x0C, 0x1C, 0x0C, 0x76, 0x0C],
            }
            return values[register]

        def close(self):
            return None

    _install_fake_smbus2(monkeypatch, _Bus)

    reading = WaveshareUpsESensor("battery").read()

    assert reading["ok"] is True
    assert reading["data"]["charge_state"] == "charging"
    assert reading["data"]["battery_voltage_mv"] == 16000
    assert reading["data"]["battery_percent"] == 78
    assert reading["data"]["remaining_capacity_mah"] == 2200
    assert reading["data"]["cell_voltages_mv"] == [3200, 3180, 3100, 3190]
    assert reading["data"]["low_cell_warning"] is True
    assert reading["data"]["time_to_full_min"] == 90
    assert "time_to_empty_min" not in reading["data"]


def test_waveshare_ups_e_sensor_reads_discharge_current_as_signed_16_bit(monkeypatch):
    class _Bus:
        def __init__(self, bus_number):
            self.bus_number = bus_number

        def read_i2c_block_data(self, addr, register, length):
            values = {
                waveshare_ups_e_module._REG_STATUS: [0x00],
                waveshare_ups_e_module._REG_VBUS: [0x00] * 6,
                # Battery current 0xFFFF is -1 mA (registers 0x22-0x23, signed 16-bit).
                waveshare_ups_e_module._REG_BATT: [
                    0x80,
                    0x3E,
                    0xFF,
                    0xFF,
                    0x4E,
                    0x00,
                    0x98,
                    0x08,
                    0x2D,
                    0x00,
                    0x5A,
                    0x00,
                ],
                waveshare_ups_e_module._REG_CELLS: [0x80, 0x0C, 0x6C, 0x0C, 0x1C, 0x0C, 0x76, 0x0C],
            }
            return values[register]

        def close(self):
            return None

    _install_fake_smbus2(monkeypatch, _Bus)

    reading = WaveshareUpsESensor("battery").read()

    assert reading["ok"] is True
    assert reading["data"]["battery_current_ma"] == -1
    assert reading["data"]["time_to_empty_min"] == 45
    assert "time_to_full_min" not in reading["data"]


def test_lafvin_pack_voltage_to_percent_piecewise_bounds():
    assert lafvin_ups_3s_module._pack_voltage_to_percent(12.6) == 100
    assert lafvin_ups_3s_module._pack_voltage_to_percent(12.0) == 85
    assert lafvin_ups_3s_module._pack_voltage_to_percent(11.4) == 60
    assert lafvin_ups_3s_module._pack_voltage_to_percent(11.1) == 39
    assert lafvin_ups_3s_module._pack_voltage_to_percent(10.5) == 15
    assert lafvin_ups_3s_module._pack_voltage_to_percent(9.0) == 0
    assert lafvin_ups_3s_module._pack_voltage_to_percent(8.5) == 0


def test_lafvin_sensor_handles_missing_dependency(monkeypatch):
    monkeypatch.setattr(
        SensorBase,
        "ensure_python_modules",
        lambda self, modules: False,
    )

    sensor = LafvinUps3sSensor("battery")
    reading = sensor.read()

    assert sensor.available is False
    assert reading["ok"] is False
    assert "not available" in reading["error"]


def test_lafvin_sensor_reads_pack_state(monkeypatch):
    class _Bus:
        def __init__(self, bus_number):
            self.bus_number = bus_number

        def write_i2c_block_data(self, addr, register, data):
            return None

        def read_i2c_block_data(self, addr, register, length):
            values = {
                lafvin_ups_3s_module._REG_BUS: [0x1F, 0x40],
                lafvin_ups_3s_module._REG_SHUNT: [0x00, 0x64],
                lafvin_ups_3s_module._REG_CURRENT: [0xFC, 0x18],
                lafvin_ups_3s_module._REG_POWER: [0x00, 0x64],
            }
            return values[register]

        def close(self):
            return None

    _install_fake_smbus2(monkeypatch, _Bus)
    monkeypatch.setattr(lafvin_ups_3s_module.time, "sleep", lambda *_args, **_kwargs: None)

    reading = LafvinUps3sSensor("battery").read()

    assert reading["ok"] is True
    assert reading["data"]["bus_voltage_v"] == 4.0
    assert reading["data"]["battery_percent"] == 0
    assert reading["data"]["charge_state"] == "charging"
    assert reading["data"]["current_ma"] == pytest.approx(-152.6, abs=0.2)
    assert reading["data"]["power_mw"] == pytest.approx(305.2, abs=0.2)


def test_lafvin_sensor_read_wraps_bus_failures(monkeypatch):
    class _BrokenBus:
        def __init__(self, bus_number):
            self.bus_number = bus_number

        def write_i2c_block_data(self, addr, register, data):
            return None

        def read_i2c_block_data(self, addr, register, length):
            raise RuntimeError("i2c broken")

        def close(self):
            return None

    _install_fake_smbus2(monkeypatch, _BrokenBus)
    monkeypatch.setattr(lafvin_ups_3s_module.time, "sleep", lambda *_args, **_kwargs: None)

    reading = LafvinUps3sSensor("battery").read()
    assert reading["ok"] is False
    assert "LAFVIN UPS 3S read failed" in reading["error"]


# Calibration and one measurement captured from a real BME680 (chip id 0x61) on a
# Raspberry Pi 5 HAT indoors at ~21.8 degC / 1008 hPa / 40 %RH, gas heater stable.
_BME680_COEFF1 = list(bytes.fromhex("0005680300DE8C42D75800D71A9BFF211E0000E7F91EF41E93"))
_BME680_COEFF2 = list(bytes.fromhex("3E5A34002D14789CC166F4C2D112CB00"))
_BME680_HEAT = {0x00: 0x2D, 0x02: 0x16, 0x04: 0xF3}
_BME680_FIELD0 = list(bytes.fromhex("00005659C077870054878000007A79"))


def _make_fake_bme680_bus(chip_id=0x61, measuring_reads=0, field0=None, writes=None, variant_id=0):
    data = list(field0 or _BME680_FIELD0)

    class _Bus:
        def __init__(self, bus_number):
            self.bus_number = bus_number
            self._remaining_measuring = measuring_reads

        def read_byte_data(self, addr, register):
            if register == bme680_module._REG_ID:
                return chip_id
            if register == 0xF0:
                return variant_id
            if register in _BME680_HEAT:
                return _BME680_HEAT[register]
            if register == bme680_module._REG_FIELD0:
                if self._remaining_measuring > 0:
                    self._remaining_measuring -= 1
                    return 0x20  # measuring, no new data yet
                return bme680_module._NEW_DATA
            raise AssertionError(f"unexpected register: {register}")

        def write_byte_data(self, addr, register, value):
            if writes is not None:
                writes.append((register, value))

        def read_i2c_block_data(self, addr, register, length):
            if register == bme680_module._REG_COEFF1:
                return list(_BME680_COEFF1)
            if register == bme680_module._REG_COEFF2:
                return list(_BME680_COEFF2)
            if register == bme680_module._REG_FIELD0:
                return list(data)
            raise AssertionError(f"unexpected register: {register}")

        def close(self):
            return None

    return _Bus


def test_bme680_sensor_reads_temperature_pressure_humidity_and_gas(monkeypatch):
    writes = []
    _install_fake_smbus2(monkeypatch, _make_fake_bme680_bus(measuring_reads=3, writes=writes))
    monkeypatch.setattr(bme680_module.time, "sleep", lambda *_args, **_kwargs: None)

    reading = BME680Sensor("env").read()

    assert reading["ok"] is True
    assert reading["data"] == {
        "temperature_c": 21.81,
        "humidity_pct": 40.13,
        "pressure_hpa": 1007.97,
        "gas_resistance_ohm": 15899,
    }
    # Heater profile 0 is programmed and the forced measurement is triggered last.
    assert bme680_module._REG_RES_HEAT_0 in [register for register, _ in writes]
    assert (bme680_module._REG_CTRL_GAS_1, 0x10) in writes
    assert writes[-1][0] == bme680_module._REG_CTRL_MEAS
    assert writes[-1][1] & 0x03 == bme680_module._MODE_FORCED


def test_bme680_sensor_accepts_text_settings_from_web_form(monkeypatch):
    _install_fake_smbus2(monkeypatch, _make_fake_bme680_bus())

    sensor = BME680Sensor(
        "env", {"settings": {"i2c_address": "0x77", "bus_number": "1", "gas": "0"}}
    )

    assert sensor.i2c_address == 0x77
    assert sensor.bus_number == 1
    assert sensor.gas is False


def test_bme680_sensor_without_gas_turns_heater_off(monkeypatch):
    writes = []
    _install_fake_smbus2(monkeypatch, _make_fake_bme680_bus(writes=writes))
    monkeypatch.setattr(bme680_module.time, "sleep", lambda *_args, **_kwargs: None)

    reading = BME680Sensor("env", {"settings": {"gas": False}}).read()

    assert reading["ok"] is True
    assert "gas_resistance_ohm" not in reading["data"]
    assert (bme680_module._REG_CTRL_GAS_0, 0x08) in writes


@pytest.mark.parametrize("target,expected_code", [(320, 108), (400, 128), (1000, 128)])
def test_bme680_caps_heater_target_before_calibration(monkeypatch, target, expected_code):
    writes = []
    _install_fake_smbus2(monkeypatch, _make_fake_bme680_bus(writes=writes))
    monkeypatch.setattr(bme680_module.time, "sleep", lambda *_args, **_kwargs: None)

    reading = BME680Sensor("env", {"settings": {"heater_temp_c": target}}).read()

    assert reading["ok"] is True
    # Bosch calc_res_heat for this calibration at 25C ambient gives 108/128.
    assert (bme680_module._REG_RES_HEAT_0, expected_code) in writes


@pytest.mark.parametrize("variant_id", [1, 2], ids=["bme688", "unknown-variant"])
def test_bme680_unsupported_gas_variant_keeps_environment_readings(monkeypatch, caplog, variant_id):
    writes = []
    field0 = list(_BME680_FIELD0)
    field0[14] = 0  # High-gas variants keep their gas-valid bits elsewhere.
    _install_fake_smbus2(
        monkeypatch, _make_fake_bme680_bus(variant_id=variant_id, field0=field0, writes=writes)
    )
    monkeypatch.setattr(bme680_module.time, "sleep", lambda *_args, **_kwargs: None)

    reading = BME680Sensor("env").read()

    assert reading["ok"] is True
    assert reading["data"] == {
        "temperature_c": 21.81,
        "humidity_pct": 40.13,
        "pressure_hpa": 1007.97,
    }
    assert (bme680_module._REG_CTRL_GAS_1, 0x00) in writes
    assert (bme680_module._REG_CTRL_GAS_0, 0x08) in writes
    assert bme680_module._REG_RES_HEAT_0 not in [register for register, _ in writes]
    assert "gas" in caplog.text.lower() and "disabled" in caplog.text.lower()


def test_bme680_sensor_omits_gas_when_heater_not_stable(monkeypatch):
    field0 = list(_BME680_FIELD0)
    field0[14] &= ~bme680_module._HEAT_STAB
    _install_fake_smbus2(monkeypatch, _make_fake_bme680_bus(field0=field0))
    monkeypatch.setattr(bme680_module.time, "sleep", lambda *_args, **_kwargs: None)

    reading = BME680Sensor("env").read()

    assert reading["ok"] is True
    assert "gas_resistance_ohm" not in reading["data"]
    assert reading["data"]["pressure_hpa"] == 1007.97


def test_bme680_sensor_rejects_bme280_chip_id(monkeypatch):
    _install_fake_smbus2(monkeypatch, _make_fake_bme680_bus(chip_id=0x60))

    sensor = BME680Sensor("env")

    assert sensor.available is False
    reading = sensor.read()
    assert reading["ok"] is False
    assert "not available" in reading["error"]


def test_bme680_sensor_read_times_out_when_measurement_never_completes(monkeypatch):
    _install_fake_smbus2(monkeypatch, _make_fake_bme680_bus(measuring_reads=10**6))
    monkeypatch.setattr(bme680_module.time, "sleep", lambda *_args, **_kwargs: None)

    reading = BME680Sensor("env", {"settings": {"read_timeout_seconds": 0.05, "gas": False}}).read()

    assert reading["ok"] is False
    assert "timed out" in reading["error"]


def test_bme680_heater_and_wait_codes():
    calibration = bme680_module.parse_calibration(
        _BME680_COEFF1, _BME680_COEFF2, _BME680_HEAT[0x00], _BME680_HEAT[0x02], _BME680_HEAT[0x04]
    )
    assert calibration["range_sw_err"] == -1
    assert 0 < bme680_module.heater_code(calibration, 320, 25) < 256
    assert bme680_module.wait_code(150) == 0x65  # 37 x 4 ms
    assert bme680_module.wait_code(40) == 40


@pytest.mark.parametrize(
    "sensor_class",
    [
        BME280Sensor,
        ENS210Sensor,
        INA219Sensor,
        LafvinUps3sSensor,
        SHTC3Sensor,
        WaveshareUpsDSensor,
        WaveshareUpsESensor,
    ],
)
def test_i2c_sensor_schema_defaults_build_the_sensor_its_code_defaults_build(
    monkeypatch, sensor_class
):
    monkeypatch.setattr(SensorBase, "ensure_python_modules", lambda self, modules: False)
    defaults = {s["key"]: s["default"] for s in sensor_class._settings_schema}

    from_schema = sensor_class("sensor", {"settings": defaults})
    from_code = sensor_class("sensor")

    assert from_schema.i2c_address == from_code.i2c_address
    assert from_schema.bus_number == from_code.bus_number


@pytest.fixture
def sgp40_module(monkeypatch):
    # Import registration and any test factories stay in a temporary registry.
    monkeypatch.setattr(SensorRegistry, "_factories", dict(SensorRegistry._factories))
    from repeater.sensors import sgp40 as module

    SensorRegistry.register("sgp40", module.SGP40Sensor)
    monkeypatch.setattr(SensorBase, "ensure_python_modules", lambda self, modules: True)
    clock = [0.0]

    def sleep(seconds):
        clock[0] += seconds

    monkeypatch.setattr(
        module, "time", types.SimpleNamespace(monotonic=lambda: clock[0], sleep=sleep)
    )
    return module


def _make_sgp40_response(raw_value, sgp40_module):
    """Build a valid 3-byte SGP40 response [MSB, LSB, CRC8]."""
    data = [(raw_value >> 8) & 0xFF, raw_value & 0xFF]
    return data + [sgp40_module._crc8(data)]


def _install_fake_sgp40_deps(monkeypatch, sgp40_module, raw_value=31500, bad_crc=False):
    """Stub both dependencies, capturing commands without opening hardware."""
    writes = []

    class _Msg:
        def __init__(self, addr, payload, *, is_read=False):
            self.addr = addr
            self.payload = list(payload)
            self.is_read = is_read

        def __iter__(self):
            return iter(self.payload)

    class _I2CMsg:
        @staticmethod
        def write(addr, data):
            return _Msg(addr, data)

        @staticmethod
        def read(addr, length):
            assert length == 3
            return _Msg(addr, [0] * length, is_read=True)

    class _Bus:
        def __init__(self, bus_number):
            assert bus_number == 1

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def i2c_rdwr(self, msg):
            assert msg.addr == 0x59
            if msg.is_read:
                msg.payload[:] = _make_sgp40_response(raw_value, sgp40_module)
                if bad_crc:
                    msg.payload[2] ^= 0xFF
            else:
                writes.append(list(msg.payload))

    _install_fake_smbus2(monkeypatch, _Bus, i2c_msg=_I2CMsg)
    fake_algo_pkg = types.ModuleType("sensirion_gas_index_algorithm")
    fake_algo_pkg.__path__ = []
    fake_voc_mod = types.ModuleType("sensirion_gas_index_algorithm.voc_algorithm")

    class _VocAlgorithm:
        def __init__(self, sampling_interval=10.0):
            assert sampling_interval == 10.0

        def process(self, sraw):
            assert sraw == raw_value
            return 100 if sraw > 0 else 0

    fake_voc_mod.VocAlgorithm = _VocAlgorithm
    fake_algo_pkg.voc_algorithm = fake_voc_mod
    monkeypatch.setitem(sys.modules, "sensirion_gas_index_algorithm", fake_algo_pkg)
    monkeypatch.setitem(sys.modules, "sensirion_gas_index_algorithm.voc_algorithm", fake_voc_mod)
    return writes


def test_sgp40_loads_and_reads_with_fallback(monkeypatch, sgp40_module):
    writes = _install_fake_sgp40_deps(monkeypatch, sgp40_module, raw_value=31650)
    config = {
        "sensors": {
            "enabled": True,
            "definitions": [
                {
                    "name": "air-quality",
                    "type": "sgp40",
                    "settings": {"i2c_address": "0x59", "bus_number": 1},
                }
            ],
        }
    }
    manager = SensorManager(config)
    readings = manager.read_all()

    assert len(manager.sensors) == 1
    assert len(readings) == 1
    assert readings[0]["ok"] is True
    assert readings[0]["data"] == {
        "gas_raw": 31650,
        "voc_index": 100,
        "comp_source": "fallback",
        "comp_temperature_c": 22.0,
        "comp_humidity_pct": 50.0,
    }
    assert writes[0][:2] == [0x26, 0x0F]
    assert writes[0][2:4] == [0x80, 0x00]  # 50% fallback humidity


def test_sgp40_reports_configured_fallback_values(monkeypatch, sgp40_module):
    _install_fake_sgp40_deps(monkeypatch, sgp40_module)
    sensor = sgp40_module.SGP40Sensor(
        "air-quality", {"settings": {"temperature_c": 18.5, "humidity_pct": 42.0}}
    )
    result = sensor.read()
    assert result["ok"] is True
    assert result["data"]["comp_source"] == "fallback"
    assert result["data"]["comp_temperature_c"] == 18.5
    assert result["data"]["comp_humidity_pct"] == 42.0


def test_sgp40_uses_sibling_ambient_sensor_compensation(monkeypatch, sgp40_module):
    writes = _install_fake_sgp40_deps(monkeypatch, sgp40_module, raw_value=31700)
    config = {
        "sensors": {
            "enabled": True,
            "definitions": [
                {
                    "name": "air-quality",
                    "type": "sgp40",
                    "settings": {"read_timeout_seconds": 0.1},
                }
            ],
        }
    }
    manager = SensorManager(config)
    with manager._readings_lock:
        manager._latest_readings = [
            {
                "name": "BME680",
                "type": "bme680",
                "ok": True,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "data": {"temperature_c": 23.4, "humidity_pct": 47.8},
            }
        ]
    readings = manager.read_all()
    assert len(readings) == 1
    assert readings[0]["ok"] is True
    assert readings[0]["data"] == {
        "gas_raw": 31700,
        "voc_index": 100,
        "comp_source": "bme680",
        "comp_temperature_c": 23.4,
        "comp_humidity_pct": 47.8,
    }
    humidity_ticks = round(47.8 * 65535 / 100)
    temperature_ticks = round((23.4 + 45) * 65535 / 175)
    assert writes[0][2:4] == [humidity_ticks >> 8, humidity_ticks & 0xFF]
    assert writes[0][5:7] == [temperature_ticks >> 8, temperature_ticks & 0xFF]
    assert writes[0][4] == sgp40_module._crc8(writes[0][2:4])
    assert writes[0][7] == sgp40_module._crc8(writes[0][5:7])


def test_sgp40_crc_error_returns_ok_false(monkeypatch, sgp40_module):
    writes = _install_fake_sgp40_deps(monkeypatch, sgp40_module, raw_value=31650, bad_crc=True)
    sensor = sgp40_module.SGP40Sensor(
        name="air-quality", config={"settings": {"read_timeout_seconds": 0.05}}
    )
    result = sensor.read()

    assert result["ok"] is False
    assert "CRC mismatch" in result["error"]
    assert len(writes) == 1


def test_sgp40_missing_dependencies_reports_unavailable(monkeypatch, sgp40_module):
    monkeypatch.setattr(SensorBase, "ensure_python_modules", lambda self, modules: False)
    sensor = sgp40_module.SGP40Sensor("air-quality")

    assert sensor.available is False
    result = sensor.read()
    assert result["ok"] is False
    assert "not available" in result["error"]


def _ambient_reading(*, temperature=23.4, humidity=47.8, age=0, name="ambient"):
    return {
        "name": name,
        "ok": True,
        "timestamp": (datetime.now(timezone.utc) - timedelta(seconds=age)).isoformat(),
        "data": {"temperature_c": temperature, "humidity_pct": humidity},
    }


def test_sgp40_provider_absent_and_scheduler(monkeypatch, sgp40_module):
    monkeypatch.setattr(SensorBase, "ensure_python_modules", lambda self, modules: False)
    sensor = sgp40_module.SGP40Sensor("air-quality")
    assert sensor._get_ambient_compensation() == (22.0, 50.0, "fallback")
    assert SensorManager._sensor_poll_interval(sensor, 30.0) == 10.0
    assert sgp40_module._crc8([0xBE, 0xEF]) == 0x92


@pytest.mark.parametrize(
    "changes",
    [
        {"temperature": True},
        {"temperature": float("nan")},
        {"temperature": float("inf")},
        {"temperature": -46},
        {"temperature": 131},
        {"temperature": "23"},
        {"humidity": False},
        {"humidity": float("nan")},
        {"humidity": -1},
        {"humidity": 101},
        {"age": 61},
        {"age": -10},
    ],
)
def test_sgp40_invalid_or_stale_compensation(monkeypatch, sgp40_module, changes):
    monkeypatch.setattr(SensorBase, "ensure_python_modules", lambda self, modules: False)
    sensor = sgp40_module.SGP40Sensor("air-quality")
    sensor.set_readings_provider(lambda: [_ambient_reading(**changes)])
    assert sensor._get_ambient_compensation() == (22.0, 50.0, "fallback")


@pytest.mark.parametrize("timestamp", [None, "invalid", "2026-01-01T12:00:00"])
def test_sgp40_invalid_timestamp(monkeypatch, sgp40_module, timestamp):
    monkeypatch.setattr(SensorBase, "ensure_python_modules", lambda self, modules: False)
    sensor = sgp40_module.SGP40Sensor("air-quality")
    reading = _ambient_reading()
    reading["timestamp"] = timestamp
    sensor.set_readings_provider(lambda: [reading])
    assert sensor._get_ambient_compensation()[2] == "fallback"


def test_sgp40_failed_reading_and_provider_error(monkeypatch, sgp40_module):
    monkeypatch.setattr(SensorBase, "ensure_python_modules", lambda self, modules: False)
    sensor = sgp40_module.SGP40Sensor("air-quality")
    reading = _ambient_reading()
    reading["ok"] = False
    sensor.set_readings_provider(lambda: [reading, {"ok": True}])
    assert sensor._get_ambient_compensation()[2] == "fallback"

    def broken_provider():
        raise RuntimeError("provider failed")

    sensor.set_readings_provider(broken_provider)
    with pytest.raises(RuntimeError, match="provider failed"):
        sensor._get_ambient_compensation()


def test_sgp40_malformed_sibling_candidates(monkeypatch, sgp40_module):
    monkeypatch.setattr(SensorBase, "ensure_python_modules", lambda self, modules: False)
    sensor = sgp40_module.SGP40Sensor("air-quality")
    monkeypatch.setattr(sensor, "get_sibling_readings", lambda: [None, [], {"ok": True}])
    assert sensor._get_ambient_compensation()[2] == "fallback"


def test_sgp40_utc_z_timestamp(monkeypatch, sgp40_module):
    monkeypatch.setattr(SensorBase, "ensure_python_modules", lambda self, modules: False)
    sensor = sgp40_module.SGP40Sensor("air-quality")
    reading = _ambient_reading()
    reading["timestamp"] = reading["timestamp"].replace("+00:00", "Z")
    sensor.set_readings_provider(lambda: [reading])
    assert sensor._get_ambient_compensation() == (23.4, 47.8, "ambient")


def test_sgp40_latest_candidate_and_name_tie(monkeypatch, sgp40_module):
    monkeypatch.setattr(SensorBase, "ensure_python_modules", lambda self, modules: False)
    sensor = sgp40_module.SGP40Sensor("air-quality")
    latest = _ambient_reading(name="z", temperature=25)
    tied = {**latest, "name": "a"}
    older = _ambient_reading(name="older", age=30)
    for readings in ([older, latest, tied], [tied, latest, older]):
        sensor.set_readings_provider(lambda: readings)
        assert sensor._get_ambient_compensation() == (25.0, 47.8, "z")


@pytest.mark.parametrize(
    "key,value",
    [
        ("sampling_interval_seconds", 0.9),
        ("sampling_interval_seconds", 10.1),
        ("sampling_interval_seconds", float("nan")),
        ("read_timeout_seconds", 0),
        ("read_timeout_seconds", 5.1),
        ("read_timeout_seconds", float("inf")),
        ("temperature_c", -46),
        ("temperature_c", 131),
        ("humidity_pct", -1),
        ("humidity_pct", 101),
        ("humidity_pct", True),
        ("compensation_max_age_seconds", 0),
        ("compensation_max_age_seconds", float("nan")),
        ("i2c_address", "0x58"),
        ("i2c_address", True),
        ("bus_number", True),
        ("bus_number", -1),
        ("bus_number", 1.5),
        ("bus_number", "1.5"),
        ("bus_number", float("inf")),
    ],
)
def test_sgp40_config_rejected_before_dependencies(monkeypatch, sgp40_module, key, value):
    dependency_check = MagicMock(side_effect=AssertionError("dependencies must not be checked"))
    monkeypatch.setattr(SensorBase, "ensure_python_modules", dependency_check)
    with pytest.raises(ValueError, match=key):
        sgp40_module.SGP40Sensor("air-quality", {"settings": {key: value}})
    dependency_check.assert_not_called()


@pytest.mark.parametrize("interval,temperature,humidity,bus", [(1, -45, 0, 0), (10, 130, 100, "1")])
def test_sgp40_config_boundaries(monkeypatch, sgp40_module, interval, temperature, humidity, bus):
    monkeypatch.setattr(SensorBase, "ensure_python_modules", lambda self, modules: False)
    sensor = sgp40_module.SGP40Sensor(
        "air-quality",
        {
            "settings": {
                "sampling_interval_seconds": interval,
                "temperature_c": temperature,
                "humidity_pct": humidity,
                "bus_number": bus,
                "read_timeout_seconds": 5,
            }
        },
    )
    assert sensor.poll_interval_seconds == interval
    assert sensor.default_temperature == temperature
    assert sensor.default_humidity == humidity
    assert sensor.bus_number == int(bus)


def test_sgp40_manager_ownership_cache_and_lifecycle(monkeypatch, sgp40_module):
    _install_fake_sgp40_deps(monkeypatch, sgp40_module)
    config = {"sensors": {"definitions": [{"type": "sgp40", "name": "air-quality"}]}}
    first, second = SensorManager(config), SensorManager(config)
    for manager, temperature in ((first, 20), (second, 30)):
        with manager._readings_lock:
            manager._latest_readings = [
                _ambient_reading(temperature=temperature),
                _ambient_reading(name="air-quality", temperature=100),
            ]
        assert manager.sensors[0]._get_ambient_compensation() == (temperature, 47.8, "ambient")
        cached = manager.get_cached_readings()
        cached[0]["data"]["temperature_c"] = 99
        cached[0]["name"] = "changed"
        cached.clear()
        assert manager.get_cached_readings()[0]["data"]["temperature_c"] == temperature
        assert manager.get_cached_readings()[0]["name"] == "ambient"
    first.reload()
    assert first.get_cached_readings() == []
    second.stop()
    assert second.get_cached_readings() == []


def test_sgp40_bus_init_failure_reports_unavailable(monkeypatch, sgp40_module):
    _install_fake_sgp40_deps(monkeypatch, sgp40_module)

    class _BrokenBus:
        def __init__(self, bus_number):
            raise OSError("test bus unavailable")

    monkeypatch.setattr(sys.modules["smbus2"], "SMBus", _BrokenBus)
    sensor = sgp40_module.SGP40Sensor("air-quality")

    assert sensor.available is False
    result = sensor.read()
    assert result["ok"] is False
    assert "not available" in result["error"]
