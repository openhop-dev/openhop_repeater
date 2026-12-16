"""Owner-initiated password migration with a non-secret, repeatable preflight."""

import os
import stat
import tempfile

from repeater.authentication import CREDENTIAL_EPOCH_KEY
from repeater.config_manager import _CONFIG_WRITE_LOCK
from repeater.credential_store import (
    PASSWORD_KEYS,
    PasswordStorageError,
    _file_path,
    password_sections,
    prepare_credentials,
    saved_credentials,
    security,
)
from repeater.file_permissions import copy_file_acl
from repeater.password_diagnostics import password_storage_status
from repeater.passwords import is_password_hash


def _credentials(config):
    return {
        path: {key: section.get(key) for key in PASSWORD_KEYS}
        for path, section in password_sections(config)
    }


def _room_layout(config):
    return [
        (room.get("name"), room.get("identity_key"))
        for room in config.get("identities", {}).get("room_servers") or []
    ]


def _probe(path, private=False):
    """Exercise replacement permissions without writing credentials or config."""
    path = os.path.realpath(path)
    directory = os.path.dirname(path)
    previous = os.stat(path) if os.path.exists(path) else None
    temporary = target = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=directory, prefix=".password-check-", delete=False
        ) as f:
            temporary = f.name
            copy_file_acl(None, f.fileno())
            f.write(b"OpenHop non-secret storage check\n")
            f.flush()
            if previous is not None:
                current = os.fstat(f.fileno())
                if (current.st_uid, current.st_gid) != (previous.st_uid, previous.st_gid):
                    os.fchown(f.fileno(), previous.st_uid, previous.st_gid)
                os.fchmod(f.fileno(), 0o600 if private else stat.S_IMODE(previous.st_mode))
                if not private:
                    if all(
                        hasattr(os, name)
                        for name in ("listxattr", "getxattr", "setxattr", "removexattr")
                    ):
                        attributes = os.listxattr(path)
                        for name in os.listxattr(f.fileno()):
                            if name not in attributes:
                                os.removexattr(f.fileno(), name)
                        for name in attributes:
                            os.setxattr(f.fileno(), name, os.getxattr(path, name))
                    copy_file_acl(path, f.fileno())
            os.fsync(f.fileno())
        # Reserve a second unique path; never replace an existing user file.
        fd, target = tempfile.mkstemp(dir=directory, prefix=".password-check-")
        os.close(fd)
        os.replace(temporary, target)
        temporary = None
    finally:
        for leftover in (temporary, target):
            if leftover is not None:
                os.unlink(leftover)


def _live_ready(manager):
    if manager.daemon is None:
        return True
    helper = getattr(manager.daemon, "login_helper", None)
    root = getattr(helper, "_repeater_acl", None)
    if root is None or getattr(root, "detached", True):
        return False
    registered = getattr(helper, "acls_by_name", {})
    for room in manager.config.get("identities", {}).get("room_servers") or []:
        acl = registered.get(room.get("name"))
        if acl is not None and (acl is root or getattr(acl, "detached", True)):
            return False
    return callable(getattr(helper, "refresh_repeater_security", None)) and callable(
        getattr(helper, "refresh_room_security", None)
    )


def _prepare(manager):
    result = {
        "enabled": security(manager.config).get("hash_passwords") is True,
        "can_enable": False,
        "credentials": [],
        "checks": [],
        "errors": [],
        "warnings": ["plaintext_backups", "older_versions", "sign_in_again"],
    }
    candidate = None
    check = "configuration"
    try:
        candidate = saved_credentials(manager.config_path)
        if not candidate or not isinstance(candidate, dict):
            raise PasswordStorageError("credentials_read_failed")
        for path, section in password_sections(candidate):
            for key in PASSWORD_KEYS:
                value = section.get(key)
                result["credentials"].append(
                    {
                        "path": f"{path}.{key}",
                        "limit": 15,
                        "kind": "hashed"
                        if is_password_hash(value)
                        else "plaintext"
                        if type(value) is str and value
                        else "empty"
                        if value is None or value == ""
                        else "invalid",
                        "utf8_bytes": len(value.encode("utf-8")) if type(value) is str else None,
                    }
                )
        result["checks"].append({"code": check, "passed": True})
        check = "current_credentials"
        if (
            _credentials(candidate) != _credentials(manager.config)
            or _room_layout(candidate) != _room_layout(manager.config)
            or any(
                security(candidate).get(key) != security(manager.config).get(key)
                for key in (CREDENTIAL_EPOCH_KEY, "credentials_file")
            )
            or security(candidate).get("hash_passwords", False)
            != security(manager.config).get("hash_passwords", False)
        ):
            raise PasswordStorageError("configuration_changed")
        result["checks"].append({"code": check, "passed": True})
        check = "passwords_and_core"
        candidate.setdefault("repeater", {}).setdefault("security", {})["hash_passwords"] = True
        prepare_credentials(candidate, manager.config_path)
        result["checks"].append({"code": check, "passed": True})
        check = "live_authentication"
        if not _live_ready(manager):
            raise PasswordStorageError("live_authentication_unavailable")
        result["checks"].append({"code": check, "passed": True})
        check = "writable_storage"
        _probe(manager.config_path)
        external = _file_path(candidate, manager.config_path)
        if external is not None:
            _probe(external, private=True)
        result["checks"].append({"code": check, "passed": True})
        result["can_enable"] = not result["enabled"]
    except Exception as exc:
        error = (
            exc
            if isinstance(exc, PasswordStorageError)
            else PasswordStorageError(
                "storage_check_failed" if check == "writable_storage" else "preflight_failed"
            )
        )
        result["checks"].append({"code": check, "passed": False})
        result["errors"].append({"code": error.code, "path": error.path, "limit": 15})
    return result, candidate


def preflight_password_storage(manager):
    with _CONFIG_WRITE_LOCK:
        result, _ = _prepare(manager)
        return result


def enable_password_storage(manager):
    with _CONFIG_WRITE_LOCK:
        result, candidate = _prepare(manager)
        if not result["can_enable"]:
            return False, result
        if not manager._persist_config(candidate, credential_migration=True):
            result["can_enable"] = False
            result["errors"].append(
                password_storage_status(manager.config)["error"]
                or {"code": "config_write_failed", "path": "repeater.security", "limit": 15}
            )
            return False, result
        manager._publish_credential_epoch(candidate)
        security(manager.config)["hash_passwords"] = True
        daemon_config = getattr(manager.daemon, "config", None)
        if isinstance(daemon_config, dict) and daemon_config is not manager.config:
            from repeater.credential_store import publish_credentials

            publish_credentials(daemon_config, candidate)
            section = daemon_config.setdefault("repeater", {}).setdefault("security", {})
            section["hash_passwords"] = True
            section[CREDENTIAL_EPOCH_KEY] = security(candidate)[CREDENTIAL_EPOCH_KEY]
        refreshed = manager.refresh_repeater_security() is not False
        helper = getattr(manager.daemon, "login_helper", None)
        # Only registered room ACLs need refreshing; disabled rooms have none.
        registered = getattr(helper, "acls_by_name", {})
        for room in candidate.get("identities", {}).get("room_servers") or []:
            if room.get("name") in registered:
                refreshed = manager.refresh_room_security(room["name"]) is True and refreshed
        result.update(
            enabled=True, can_enable=False, sign_in_required=True, restart_required=not refreshed
        )
        return True, result
