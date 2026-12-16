"""Crash checkpoint: fence an old borrower before startup opens its radio."""

import json
import os
import re
import stat
import tempfile

from repeater.config import resolve_storage_dir


def stop_managed_holder(config, config_path, holder):
    from repeater.plugins.ipc import PluginIPCClient
    from repeater.plugins.storage import resolve_plugin_socket_path

    root = resolve_storage_dir(config, config_path=config_path)
    client = PluginIPCClient(resolve_plugin_socket_path(config, storage_dir=root))
    client.stop(holder)
    status = client.status(holder)
    return status.get("pid") is None and str(status.get("state")).upper() in (
        "STOPPED",
        "DISABLED",
        "FAILED",
    )


class RadioLeaseStore:
    def __init__(self, config, config_path):
        self.path = resolve_storage_dir(config, config_path=config_path) / "radio-lease.json"

    def read(self):
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > 4096:
                raise ValueError("Invalid radio lease checkpoint")
            data = json.load(stream)
        if (
            type(data) is not dict
            or set(data) != {"holder", "lease_id", "owner"}
            or type(data["holder"]) is not str
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}", data["holder"])
            or type(data["lease_id"]) is not str
            or not re.fullmatch(r"[0-9a-f]{32}", data["lease_id"])
            or data["owner"] is not None
            and type(data["owner"]) is not list
        ):
            raise ValueError("Invalid radio lease checkpoint")
        return data

    def write(self, holder, lease_id, owner):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=".radio-lease-", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump({"holder": holder, "lease_id": lease_id, "owner": owner}, stream)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
            self._sync_directory()
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def clear(self):
        try:
            self.path.unlink()
        except FileNotFoundError:
            return
        self._sync_directory()

    def _sync_directory(self):
        fd = os.open(self.path.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def recover(self, stop_holder):
        record = self.read()
        if record is not None:
            if stop_holder(record["holder"]) is not True:
                raise RuntimeError("Previous radio borrower has not confirmed stopping")
            self.clear()
