"""
Hardware statistics collection using psutil.
KISS - Keep It Simple Stupid approach.
"""

try:
    import psutil

    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False
    psutil = None

import logging
import platform
import threading
import time

logger = logging.getLogger("HardwareStats")


class HardwareStatsCollector:
    def __init__(self):

        self.start_time = time.time()
        # CPU usage is averaged between two calls (see _cpu_usage_percent), from a
        # baseline this collector owns: psutil.cpu_percent(interval=None) keeps one
        # per calling thread, and web requests come on several worker threads.
        self._cpu_lock = threading.Lock()
        self._cpu_last_time = 0.0
        self._cpu_last_value = 0.0
        self._cpu_baseline = None  # (busy, total) CPU seconds at the last measure
        if PSUTIL_AVAILABLE:
            try:
                self._cpu_baseline = self._cpu_counters()
                self._cpu_last_time = time.monotonic()
            except Exception as exc:
                # No baseline yet: the first measure sets it and reports 0.
                logger.debug("CPU counters not read at start: %s", exc)

    # Minimum span, in seconds, for a CPU usage average to be meaningful.
    CPU_MIN_SPAN = 1.0

    @staticmethod
    def _cpu_counters():
        """``(busy, total)`` CPU seconds since boot, all cores together, as psutil counts them."""
        times = psutil.cpu_times()
        # On Linux, guest time is already inside user and nice.
        total = sum(times) - getattr(times, "guest", 0.0) - getattr(times, "guest_nice", 0.0)
        # Waiting for I/O is not work.
        busy = total - times.idle - getattr(times, "iowait", 0.0)
        return busy, total

    def _cpu_usage_percent(self):
        """System CPU usage averaged since the previous call, whichever thread made it.

        A short blocking window (``cpu_percent(interval=0.1)``) measures mostly the
        work of the request itself: the dashboard asks for the stats and the process
        list at the same time, and on a small 4-core board that work alone fills the
        window (about 25 %, one core, on an idle Pi Zero 2 W). Averaging between two
        calls gives the real load. Calls closer than CPU_MIN_SPAN reuse the last value.

        ``psutil.cpu_percent(interval=None)`` would not do: its baseline is per
        thread, so a request served by a worker that last asked a minute ago gets
        the average of that minute, not of the time since the previous request.
        """
        with self._cpu_lock:
            now = time.monotonic()
            if self._cpu_baseline is not None and now - self._cpu_last_time < self.CPU_MIN_SPAN:
                return self._cpu_last_value
            busy, total = self._cpu_counters()
            previous = self._cpu_baseline
            self._cpu_baseline = (busy, total)
            self._cpu_last_time = now
            if previous is not None:
                span = total - previous[1]
                # Counters that did not move (or went back) say nothing new.
                if span > 0:
                    percent = 100.0 * (busy - previous[0]) / span
                    self._cpu_last_value = round(max(0.0, min(100.0, percent)), 1)
            return self._cpu_last_value

    def get_stats(self):

        if not PSUTIL_AVAILABLE:
            logger.error("psutil not available - cannot collect hardware stats")
            return {"error": "psutil library not available - cannot collect hardware statistics"}

        try:
            # Get current timestamp
            now = time.time()

            # CPU stats
            cpu_percent = self._cpu_usage_percent()
            cpu_count = psutil.cpu_count()
            cpu_freq = psutil.cpu_freq()

            # Memory stats
            memory = psutil.virtual_memory()

            # Disk stats
            disk = psutil.disk_usage("/")

            # Network stats (total across all interfaces)
            net_io = psutil.net_io_counters()

            # Load average (Unix only)
            load_avg = None
            try:
                load_avg = psutil.getloadavg()
            except (AttributeError, OSError):
                # Not available on all systems - use zeros
                load_avg = (0.0, 0.0, 0.0)

            # System boot time
            boot_time = psutil.boot_time()
            system_uptime = now - boot_time
            system_info = self._get_system_info()

            # Temperature (if available)
            temperatures = {}
            try:
                temps = psutil.sensors_temperatures()
                for name, entries in temps.items():
                    for i, entry in enumerate(entries):
                        temp_name = f"{name}_{i}" if len(entries) > 1 else name
                        temperatures[temp_name] = entry.current
            except (AttributeError, OSError):
                # Temperature sensors not available
                pass

            # Format data structure to match Vue component expectations
            stats = {
                "cpu": {
                    "usage_percent": cpu_percent,
                    "count": cpu_count,
                    "frequency": cpu_freq.current if cpu_freq else 0,
                    "load_avg": {"1min": load_avg[0], "5min": load_avg[1], "15min": load_avg[2]},
                },
                "memory": {
                    "total": memory.total,
                    "available": memory.available,
                    "used": memory.used,
                    "usage_percent": memory.percent,
                },
                "disk": {
                    "total": disk.total,
                    "used": disk.used,
                    "free": disk.free,
                    "usage_percent": round((disk.used / disk.total) * 100, 1),
                },
                "network": {
                    "bytes_sent": net_io.bytes_sent,
                    "bytes_recv": net_io.bytes_recv,
                    "packets_sent": net_io.packets_sent,
                    "packets_recv": net_io.packets_recv,
                },
                "system": {
                    "uptime": system_uptime,
                    "boot_time": boot_time,
                    "os": system_info["os"],
                    "kernel": system_info["kernel"],
                    "arch": system_info["arch"],
                },
            }

            # Add temperatures if available
            if temperatures:
                stats["temperatures"] = temperatures

            return stats

        except Exception as e:
            logger.error(f"Error collecting hardware stats: {e}")
            return {"error": str(e)}

    @staticmethod
    def _get_system_info(os_release_path="/etc/os-release"):
        os_name = None
        try:
            with open(os_release_path, "r", encoding="utf-8") as f:
                for line in f:
                    key, sep, value = line.partition("=")
                    if sep and key == "PRETTY_NAME":
                        os_name = value.strip().strip('"')
                        break
        except OSError:
            os_name = None

        return {
            "os": os_name or platform.system(),
            "kernel": platform.release(),
            "arch": platform.machine(),
        }

    def get_processes_summary(self, limit=10):
        """
        Get top processes by CPU and memory usage.
        Returns a dictionary with process information in the format expected by the UI.
        """
        if not PSUTIL_AVAILABLE:
            logger.error("psutil not available - cannot collect process stats")
            return {
                "processes": [],
                "total_processes": 0,
                "error": "psutil library not available - cannot collect process statistics",
            }

        try:
            processes = []

            # Get all processes
            for proc in psutil.process_iter(
                ["pid", "name", "cpu_percent", "memory_percent", "memory_info"]
            ):
                try:
                    pinfo = proc.info
                    # Calculate memory in MB
                    memory_mb = 0
                    if pinfo["memory_info"]:
                        memory_mb = pinfo["memory_info"].rss / 1024 / 1024  # RSS in MB

                    process_data = {
                        "pid": pinfo["pid"],
                        "name": pinfo["name"] or "Unknown",
                        "cpu_percent": pinfo["cpu_percent"] or 0.0,
                        "memory_percent": pinfo["memory_percent"] or 0.0,
                        "memory_mb": round(memory_mb, 1),
                    }
                    processes.append(process_data)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass

            # Sort by CPU usage and get top processes
            top_processes = sorted(processes, key=lambda x: x["cpu_percent"], reverse=True)[:limit]

            return {"processes": top_processes, "total_processes": len(processes)}

        except Exception as e:
            logger.error(f"Error collecting process stats: {e}")
            return {"processes": [], "total_processes": 0, "error": str(e)}
