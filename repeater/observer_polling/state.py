"""The polling identity and safety stops live outside exported configuration."""

import json
import os
import secrets
import stat
import tempfile
import time
from pathlib import Path

from openhop_core.protocol.identity import LocalIdentity
from .settings import target_id


class State:
    def __init__(self, storage, occupied):
        directory = Path(storage) / "observer-polling"
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = directory / "device.json"
        if directory.is_symlink() or (os.name != "nt" and directory.stat().st_mode & 0o077):
            raise PermissionError("Polling directory must be private")
        if self.path.is_symlink():
            raise PermissionError("Unsafe polling identity")
        if self.path.exists():
            info = self.path.stat()
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_size > 32768
                or info.st_nlink != 1
                or (os.name != "nt" and info.st_mode & 0o077)
            ):
                raise PermissionError("Unsafe polling identity")
            raw = json.loads(self.path.read_bytes())
            self.seed = bytes.fromhex(raw["seed"])
            self.counter = raw["counter"]
            self.stopped = [target_id(v) for v in raw["stopped"]]
            if (
                len(self.seed) != 32
                or type(self.counter) is not int
                or not 0 <= self.counter < 2**32
            ):
                raise ValueError("Invalid polling identity")
            self.device = LocalIdentity(seed=self.seed)
            if occupied(self.device.get_public_key()[0]):
                raise ValueError("Conflicting local identity")
        else:
            self.counter = 0
            self.stopped = []
            for _ in range(256):
                self.seed = secrets.token_bytes(32)
                self.device = LocalIdentity(seed=self.seed)
                if not occupied(self.device.get_public_key()[0]):
                    break
            else:
                raise ValueError("No free local identity prefix")
            self._save()

    def _save(self):
        data = dict(seed=self.seed.hex(), counter=self.counter, stopped=self.stopped)
        with tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False) as f:
            tmp = Path(f.name)
            try:
                f.write(json.dumps(data).encode())
                f.flush()
                os.fsync(f.fileno())
                f.close()
                os.replace(tmp, self.path)
                if hasattr(os, "O_DIRECTORY"):
                    fd = os.open(self.path.parent, os.O_DIRECTORY)
                    try:
                        os.fsync(fd)
                    finally:
                        os.close(fd)
            finally:
                f.close()
                tmp.unlink(missing_ok=True)

    def next_tag(self, now=None):
        self.counter = max(int(time.time() if now is None else now), self.counter + 1)
        if self.counter >= 2**32:
            raise ValueError("Polling clock exhausted")
        self._save()
        return self.counter

    def stop(self, key):
        if key not in self.stopped:
            self.stopped.append(target_id(key))
        self._save()

    def reset(self, key):
        previous = self.stopped[:]
        self.stopped.remove(target_id(key))
        try:
            self._save()
        except OSError:
            self.stopped = previous
            raise
