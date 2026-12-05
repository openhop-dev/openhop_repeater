"""CPU usage must be an average between calls, not a short window that measures the request itself."""

from unittest.mock import patch

from repeater.data_acquisition import hardware_stats
from repeater.data_acquisition.hardware_stats import HardwareStatsCollector


def test_cpu_usage_never_uses_a_blocking_window():
    with patch.object(hardware_stats.psutil, "cpu_percent", return_value=3.0) as cpu:
        collector = HardwareStatsCollector()
        collector._cpu_last_time -= 10
        assert collector._cpu_usage_percent() == 3.0
    for call in cpu.call_args_list:
        assert call.kwargs.get("interval", call.args[0] if call.args else None) is None


def test_close_calls_reuse_the_last_value():
    with patch.object(hardware_stats.psutil, "cpu_percent", side_effect=[0.0, 4.0, 99.0]):
        collector = HardwareStatsCollector()
        collector._cpu_last_time -= 10
        assert collector._cpu_usage_percent() == 4.0
        assert collector._cpu_usage_percent() == 4.0  # too close: not measured again


def test_get_stats_reports_the_averaged_value():
    with patch.object(hardware_stats.psutil, "cpu_percent", side_effect=[0.0, 2.5]):
        collector = HardwareStatsCollector()
        collector._cpu_last_time -= 10
        stats = collector.get_stats()
    assert stats["cpu"]["usage_percent"] == 2.5
