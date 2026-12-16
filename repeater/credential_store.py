"""Opt-in password conversion and crash-safe, optional file-backed credentials.

A separate store has a committed revision selected by config.yaml. Staging a
new revision cannot rotate credentials until that config reference is durable.
"""

import copy
import logging
import os
import secrets
import stat
import tempfile
from itertools import combinations
from pathlib import Path
from repeater.file_permissions import copy_file_acl, private_file_acl

import yaml

from repeater.passwords import (
    hash_password,
    is_password_hash,
    password_matches,
    validate_password,
    passwords_conflict,
    is_default_admin,
)

PASSWORD_KEYS = ("admin_password", "guest_password", "ro_password")
REVISION = "credentials_revision"
logger = logging.getLogger(__name__)


class PasswordStorageError(ValueError):
    """Only a safe code/field path may cross the diagnostics boundary."""

    def __init__(self, code, path="repeater.security"):
        self.code, self.path = code, path
        super().__init__(f"Password storage: {code} ({path}); previous settings remain unchanged")


def security(config):
    return config.get("repeater", {}).get("security", {}) or {}


def password_sections(config):
    section = config.get("repeater", {}).get("security")
    if isinstance(section, dict):
        yield "repeater.security", section
    for index, room in enumerate(config.get("identities", {}).get("room_servers") or []):
        if isinstance(room, dict) and isinstance(room.get("settings"), dict):
            yield f"identities.room_servers[{index}].settings", room["settings"]


def _room_key(room):
    from openhop_core.protocol import LocalIdentity

    try:
        value = room["identity_key"]
        seed = bytes.fromhex(value) if isinstance(value, str) else bytes(value)
        return LocalIdentity(seed=seed).get_public_key().hex()
    except (KeyError, TypeError, ValueError):
        raise PasswordStorageError("room_identity_required", "identities.room_servers") from None


def _bundle(config):
    rooms = {}
    for room in config.get("identities", {}).get("room_servers") or []:
        settings = room.get("settings", {})
        values = {k: copy.deepcopy(settings[k]) for k in PASSWORD_KEYS if k in settings}
        if values:
            key = _room_key(room)
            if key in rooms:
                raise PasswordStorageError("duplicate_room_identity", "identities.room_servers")
            rooms[key] = values
    return {
        "repeater": {
            k: copy.deepcopy(security(config)[k]) for k in PASSWORD_KEYS if k in security(config)
        },
        "rooms": rooms,
    }


def _file_path(config, config_path):
    value = security(config).get("credentials_file")
    if not value:
        return None
    if type(value) is not str:
        raise PasswordStorageError("invalid_credentials_file", "repeater.security.credentials_file")
    path = Path(value)
    if not path.is_absolute():
        path = Path(config_path).absolute().parent / path
    # Unlike legacy config symlinks, a new credentials source must be explicit.
    if path.is_symlink() or path.resolve() == Path(config_path).resolve():
        raise PasswordStorageError("unsafe_credentials_file", "repeater.security.credentials_file")
    return path


def _read_store(path):
    try:
        # O_NOFOLLOW also closes the symlink race between checking and opening.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "r", encoding="utf-8") as source:
            info = os.fstat(source.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_mode & 0o077
                or not private_file_acl(source.fileno())
            ):
                raise PasswordStorageError(
                    "unsafe_credentials_permissions", "repeater.security.credentials_file"
                )
            data = yaml.safe_load(source)
        if (
            type(data) is not dict
            or type(data.get("version")) is not int
            or data.get("version") != 1
            or type(data.get("generations")) is not dict
            or not 1 <= len(data["generations"]) <= 2
        ):
            raise PasswordStorageError(
                "invalid_credentials_file", "repeater.security.credentials_file"
            )
        return data
    except FileNotFoundError:
        return None
    except PasswordStorageError:
        raise
    except (OSError, ValueError, yaml.YAMLError):
        raise PasswordStorageError(
            "credentials_read_failed", "repeater.security.credentials_file"
        ) from None


def _put_bundle(config, bundle):
    if (
        type(bundle) is not dict
        or set(bundle) != {"repeater", "rooms"}
        or type(bundle["rooms"]) is not dict
    ):
        raise PasswordStorageError("invalid_credentials_file", "repeater.security.credentials_file")
    targets = [(security(config), bundle["repeater"])]
    used = set()
    for room in config.get("identities", {}).get("room_servers") or []:
        key = _room_key(room)
        if key in bundle["rooms"]:
            targets.append((room.setdefault("settings", {}), bundle["rooms"][key]))
            used.add(key)
    # Removing a room is allowed; retained store entries never bind by name.
    for target, values in targets:
        if type(values) is not dict or not set(values) <= set(PASSWORD_KEYS):
            raise PasswordStorageError(
                "invalid_credentials_file", "repeater.security.credentials_file"
            )
        for key, value in values.items():
            if key in target and target[key] != value:
                inline = target[key]
                if not (type(inline) is str and password_matches(inline, value)):
                    raise PasswordStorageError(
                        "conflicting_credentials", "repeater.security.credentials_file"
                    )
            target[key] = copy.deepcopy(value)


def load_credentials(config, config_path):
    path = _file_path(config, config_path)
    if path is None:
        return
    data = _read_store(path)
    revision = security(config).get(REVISION)
    if data is None:
        if revision:
            raise PasswordStorageError("credentials_missing", "repeater.security.credentials_file")
        return
    generations = data["generations"]
    if revision is None and len(generations) == 1:
        # A crash during initial relocation: inline values must agree before
        # the sole staged revision may be reused.
        revision = next(iter(generations))
    if type(revision) is not str or revision not in generations:
        raise PasswordStorageError(
            "credentials_revision_missing", "repeater.security.credentials_file"
        )
    _put_bundle(config, generations[revision])


def saved_credentials(config_path):
    try:
        with open(config_path, encoding="utf-8") as source:
            config = yaml.safe_load(source) or {}
        load_credentials(config, config_path)
        return config
    except FileNotFoundError:
        return {}


def validate_password_fields(config, previous=None):
    """Cheap preflight, shared by persistence and the config validation API."""
    old = dict(password_sections(previous or {}))
    enabled = security(config).get("hash_passwords", False)
    if type(enabled) is not bool:
        raise PasswordStorageError("invalid_hashing_flag", "repeater.security.hash_passwords")
    for path, section in password_sections(config):
        for key in PASSWORD_KEYS:
            value = section.get(key)
            if value is not None and type(value) not in (str, dict):
                raise PasswordStorageError("invalid_password", f"{path}.{key}")
            if (
                key == "admin_password"
                and enabled
                and type(value) is str
                and value
                and not value.strip()
            ):
                raise PasswordStorageError("blank_admin_password", f"{path}.{key}")
            if type(value) is dict:
                if not is_password_hash(value):
                    raise PasswordStorageError("invalid_hash", f"{path}.{key}")
            elif enabled or value != old.get(path, {}).get(key):
                try:
                    validate_password(value, f"{path}.{key}")
                except ValueError:
                    raise PasswordStorageError("invalid_password", f"{path}.{key}") from None


def prepare_credentials(config, config_path):
    """Validate the entire candidate before hashing or touching either file."""
    try:
        saved = saved_credentials(config_path)
    except (OSError, yaml.YAMLError):
        if security(config).get("hash_passwords") or security(config).get("credentials_file"):
            raise PasswordStorageError("credentials_read_failed") from None
        # Preserve legacy recovery from unreadable YAML; epoch stamping treats
        # unknown previous authority as a rotation, never a credential match.
        saved = {}
    old = dict(password_sections(saved))
    if security(config).get("credentials_file"):
        # Raw config-only saves (sensors, JWT setup) must not clear file-owned
        # credentials which were intentionally absent from config.yaml.
        old_rooms = {
            _room_key(room): room.get("settings", {})
            for room in saved.get("identities", {}).get("room_servers") or []
        }
        for path, section in password_sections(config):
            previous = old.get(path, {})
            if path != "repeater.security":
                index = int(path.split("[")[1].split("]")[0])
                room = config["identities"]["room_servers"][index]
                previous = old_rooms.get(_room_key(room), {})
            for key in PASSWORD_KEYS:
                if key not in section and key in previous:
                    section[key] = copy.deepcopy(previous[key])
        committed_revision = security(saved).get(REVISION)
        if committed_revision:
            security(config)[REVISION] = committed_revision
        else:
            security(config).pop(REVISION, None)
    enabled = security(config).get("hash_passwords", False)
    if type(enabled) is not bool:
        raise PasswordStorageError("invalid_hashing_flag", "repeater.security.hash_passwords")
    from openhop_core.node.handlers.login_server import LoginServerHandler

    hashed = any(
        is_password_hash(section.get(key))
        for _, section in password_sections(config)
        for key in PASSWORD_KEYS
    )
    if (enabled or hashed) and not getattr(LoginServerHandler, "SUPPORTS_ASYNC_AUTH", False):
        raise PasswordStorageError("core_upgrade_required")
    old_source = security(saved).get("credentials_file")
    if old_source and old_source != security(config).get("credentials_file"):
        raise PasswordStorageError(
            "credential_source_change_requires_restart", "repeater.security.credentials_file"
        )
    validate_password_fields(config, saved)
    for path, section in password_sections(config):
        if enabled or any(section.get(key) != old.get(path, {}).get(key) for key in PASSWORD_KEYS):
            for first, second in combinations(PASSWORD_KEYS, 2):
                if passwords_conflict(section.get(first), section.get(second)):
                    raise PasswordStorageError("password_conflict", f"{path}.{second}")
    for _, section in password_sections(config):
        for key in PASSWORD_KEYS:
            value = section.get(key)
            if enabled and value and not is_password_hash(value):
                section[key] = hash_password(value)
    # Warm this bounded setup check before publishing, never on a polling loop.
    is_default_admin(security(config).get("admin_password"))
    return _stage_store(config, config_path)


def prepare_startup(config, config_path):
    """Preflight the raw persisted document before runtime keys/radios exist."""
    from openhop_core.node.handlers.login_server import LoginServerHandler
    from repeater.config_manager import ConfigManager
    from repeater.password_diagnostics import password_storage_status

    raw = copy.deepcopy(config)
    candidate = copy.deepcopy(config)
    load_credentials(candidate, config_path)
    hashed = any(
        is_password_hash(section.get(key))
        for _, section in password_sections(candidate)
        for key in PASSWORD_KEYS
    )
    if (security(candidate).get("hash_passwords") is True or hashed) and not getattr(
        LoginServerHandler, "SUPPORTS_ASYNC_AUTH", False
    ):
        raise PasswordStorageError("core_upgrade_required")
    from repeater.passwords import PasswordBusy, PasswordHashError

    try:
        staged = prepare_credentials(candidate, config_path)
    except (PasswordBusy, PasswordHashError):
        raise PasswordStorageError("hashing_failed") from None
    if disk_config(candidate) != raw or staged is not None:
        if not ConfigManager(config_path, candidate)._persist_config(
            candidate, credential_migration=True
        ):
            error = password_storage_status(candidate)["error"] or {
                "code": "config_write_failed",
                "path": "repeater.security",
            }
            raise PasswordStorageError(error["code"], error["path"])
    config.clear()
    config.update(candidate)
    if security(config).get("hash_passwords") is not True:
        logger.warning(
            "Password hashing is disabled; set repeater.security.hash_passwords: true to protect stored login passwords"
        )


def _stage_store(config, config_path):
    path = _file_path(config, config_path)
    if path is None:
        return None
    bundle = _bundle(config)
    data = _read_store(path)
    generations = data["generations"] if data else {}
    revision = security(config).get(REVISION)
    if revision in generations and generations[revision] == bundle:
        return None
    new_revision = secrets.token_hex(16)
    staged = {new_revision: bundle}
    if revision in generations:
        previous = copy.deepcopy(generations[revision])
        if security(config).get("hash_passwords") is True:
            # A staged rollback revision must not retain plaintext after opt-in.
            # Its password still works if the config commit is interrupted.
            for section in [previous["repeater"], *previous["rooms"].values()]:
                for key, value in section.items():
                    if value and not is_password_hash(value):
                        try:
                            section[key] = hash_password(value)
                        except ValueError:
                            raise PasswordStorageError(
                                "invalid_password", "repeater.security.credentials_file"
                            ) from None
        staged[revision] = previous
    config["repeater"]["security"][REVISION] = new_revision
    try:
        owner = Path(config_path).stat()
    except FileNotFoundError:
        owner = None
    return path, {"version": 1, "generations": staged}, owner


def write_store(staged):
    if staged is None:
        return
    path, data, config_owner = staged
    temporary = None
    try:
        previous = path.stat() if path.exists() else (config_owner if os.geteuid() == 0 else None)
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, prefix=".passwords-", delete=False
        ) as target:
            temporary = target.name
            copy_file_acl(None, target.fileno())
            if previous is not None:
                current = os.fstat(target.fileno())
                if (current.st_uid, current.st_gid) != (previous.st_uid, previous.st_gid):
                    os.fchown(target.fileno(), previous.st_uid, previous.st_gid)
            os.fchmod(target.fileno(), 0o600)
            yaml.safe_dump(data, target, sort_keys=False)
            target.flush()
            os.fsync(target.fileno())
        if path.is_symlink():
            raise OSError("credentials target changed")
        os.replace(temporary, path)
        temporary = None
        sync_directory(path.parent)
    except OSError:
        raise PasswordStorageError(
            "credentials_write_failed", "repeater.security.credentials_file"
        ) from None
    finally:
        if temporary is not None:
            os.unlink(temporary)


def sync_directory(directory):
    import errno

    fd = os.open(directory, os.O_RDONLY)
    try:
        try:
            os.fsync(fd)
        except OSError as exc:
            if exc.errno not in (errno.EINVAL, errno.ENOTSUP):
                raise
    finally:
        os.close(fd)


def disk_config(effective):
    data = copy.deepcopy(effective)
    if security(data).get("credentials_file"):
        for _, section in password_sections(data):
            for key in PASSWORD_KEYS:
                section.pop(key, None)
    return data


def publish_credentials(live, committed):
    sections = dict(password_sections(committed))
    for path, section in password_sections(live):
        saved = sections.get(path, {})
        for key in (*PASSWORD_KEYS, REVISION):
            if key in saved:
                section[key] = copy.deepcopy(saved[key])
