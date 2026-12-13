"""Small, explicitly non-secret password storage diagnostics."""

import threading
from collections import OrderedDict

from repeater.credential_store import password_sections, security
from repeater.passwords import is_password_hash

_ERRORS = OrderedDict()
_LOCK = threading.Lock()


def set_storage_error(config, error):
    with _LOCK:
        _ERRORS[id(config)] = (config, {"code": error.code, "path": error.path, "limit": 15})
        _ERRORS.move_to_end(id(config))
        while len(_ERRORS) > 16:
            _ERRORS.popitem(last=False)


def clear_storage_error(config):
    with _LOCK:
        _ERRORS.pop(id(config), None)


def password_storage_status(config):
    enabled = security(config).get("hash_passwords") is True
    active = enabled and all(
        not v or is_password_hash(v)
        for _, section in password_sections(config)
        for k, v in section.items()
        if k in ("admin_password", "guest_password", "ro_password")
    )
    with _LOCK:
        item = _ERRORS.get(id(config))
        error = dict(item[1]) if item is not None and item[0] is config else None
    return {"enabled": enabled, "active": active, "error": error}
