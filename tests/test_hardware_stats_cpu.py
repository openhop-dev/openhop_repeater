"""CPU usage must be an average between calls, not a short window that measures the request itself.

And "between calls" means between two calls of the collector, whichever threads made
them: the web server answers on several worker threads, and psutil.cpu_percent(interval=None)
keeps a baseline per thread.
"""

import threading
from collections import namedtuple
from unittest.mock import patch

from repeater.data_acquisition import hardware_stats
from repeater.data_acquisition.hardware_stats import HardwareStatsCollector

Times = namedtuple("Times", "user nice system idle iowait irq softirq steal guest guest_nice")


class _Cpu:
    """CPU counters the test moves: so many seconds, so much of them busy."""

    def __init__(self):
        self.busy = 0.0
        self.idle = 0.0

    def run(self, seconds, busy_percent):
        self.busy += seconds * busy_percent / 100.0
        self.idle += seconds * (100.0 - busy_percent) / 100.0

    def times(self):
        return Times(self.busy, 0.0, 0.0, self.idle, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)


class _Worker:
    """A request thread that stays alive between requests, as a web server's do."""

    def __init__(self):
        self._ask = threading.Event()
        self._done = threading.Event()
        self._work = None
        self.result = None
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            self._ask.wait()
            self._ask.clear()
            self.result = self._work()
            self._done.set()

    def call(self, work):
        self._work = work
        self._done.clear()
        self._ask.set()
        assert self._done.wait(5)
        return self.result


def _aged(collector, seconds=10):
    collector._cpu_last_time -= seconds


def test_the_average_is_since_the_previous_call_whichever_thread_asks():
    """Two persistent workers: one that asked long ago must not report its own long average."""
    cpu = _Cpu()
    with patch.object(hardware_stats.psutil, "cpu_times", side_effect=cpu.times):
        collector = HardwareStatsCollector()
        first, second = _Worker(), _Worker()

        cpu.run(60, 80)  # a busy minute
        _aged(collector)
        assert first.call(collector._cpu_usage_percent) == 80.0

        cpu.run(60, 80)  # another, seen by the second worker only
        _aged(collector)
        assert second.call(collector._cpu_usage_percent) == 80.0

        cpu.run(60, 10)  # then a quiet minute
        _aged(collector)
        # The first worker last asked two minutes ago: a per-thread baseline would
        # average the busy minute in and say 45 %.
        assert first.call(collector._cpu_usage_percent) == 10.0


def test_cpu_usage_never_uses_a_blocking_window_nor_psutils_per_thread_baseline():
    cpu = _Cpu()
    with (
        patch.object(hardware_stats.psutil, "cpu_times", side_effect=cpu.times),
        patch.object(hardware_stats.psutil, "cpu_percent", side_effect=AssertionError) as percent,
    ):
        collector = HardwareStatsCollector()
        cpu.run(10, 3)
        _aged(collector)
        assert collector._cpu_usage_percent() == 3.0
    assert not percent.called


def test_close_calls_reuse_the_last_value():
    cpu = _Cpu()
    with patch.object(hardware_stats.psutil, "cpu_times", side_effect=cpu.times):
        collector = HardwareStatsCollector()
        cpu.run(10, 4)
        _aged(collector)
        assert collector._cpu_usage_percent() == 4.0
        cpu.run(0.2, 99)
        assert collector._cpu_usage_percent() == 4.0  # too close: not measured again


def test_counters_that_did_not_move_keep_the_last_value():
    cpu = _Cpu()
    with patch.object(hardware_stats.psutil, "cpu_times", side_effect=cpu.times):
        collector = HardwareStatsCollector()
        cpu.run(10, 25)
        _aged(collector)
        assert collector._cpu_usage_percent() == 25.0
        _aged(collector)
        assert collector._cpu_usage_percent() == 25.0  # nothing new to average


def test_time_waiting_for_io_is_not_work_and_guest_time_is_counted_once():
    samples = iter(
        [
            Times(0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            # 10 s: 2 of user (1 of them guest), 6 idle, 2 waiting for I/O.
            Times(2, 0, 0, 6, 2, 0, 0, 0, 1, 0),
        ]
    )
    with patch.object(hardware_stats.psutil, "cpu_times", side_effect=lambda: next(samples)):
        collector = HardwareStatsCollector()
        _aged(collector)
        assert collector._cpu_usage_percent() == 20.0


def test_get_stats_reports_the_averaged_value():
    cpu = _Cpu()
    with patch.object(hardware_stats.psutil, "cpu_times", side_effect=cpu.times):
        collector = HardwareStatsCollector()
        cpu.run(10, 2.5)
        _aged(collector)
        stats = collector.get_stats()
    assert stats["cpu"]["usage_percent"] == 2.5
