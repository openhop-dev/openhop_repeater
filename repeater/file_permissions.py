"""Darwin ACL protection, separate from POSIX modes and Linux xattrs."""

import ctypes
import errno
import os
import sys
from contextlib import contextmanager
from functools import lru_cache

_ACL_TYPE_EXTENDED = 0x100  # sys/acl.h


@lru_cache(maxsize=1)
def _libc():
    library = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    for name, arguments, result in (
        ("acl_get_fd_np", [ctypes.c_int, ctypes.c_int], ctypes.c_void_p),
        ("acl_set_fd_np", [ctypes.c_int, ctypes.c_void_p, ctypes.c_int], ctypes.c_int),
        ("acl_init", [ctypes.c_int], ctypes.c_void_p),
        ("acl_free", [ctypes.c_void_p], ctypes.c_int),
        (
            "acl_get_entry",
            [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)],
            ctypes.c_int,
        ),
    ):
        function = getattr(library, name)
        function.argtypes, function.restype = arguments, result
    return library


def _error():
    code = ctypes.get_errno() or errno.EIO
    return OSError(code, "Could not preserve private file permissions")


@contextmanager
def _acl(descriptor=None):
    library = _libc()
    value = (
        library.acl_get_fd_np(descriptor, _ACL_TYPE_EXTENDED) if descriptor is not None else None
    )
    if not value:
        if descriptor is not None and ctypes.get_errno() != errno.ENOENT:
            raise _error()
        value = library.acl_init(0)
    if not value:
        raise _error()
    try:
        yield library, value
    finally:
        library.acl_free(value)


def copy_file_acl(source, target_descriptor):
    """Copy the exact existing ACL, or remove inherited ACLs on a new private file."""
    if sys.platform != "darwin":
        return
    source_descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW) if source else None
    try:
        with _acl(source_descriptor) as (library, value):
            if library.acl_set_fd_np(target_descriptor, value, _ACL_TYPE_EXTENDED) != 0:
                raise _error()
    finally:
        if source_descriptor is not None:
            os.close(source_descriptor)


def private_file_acl(descriptor):
    """A password-only file must have no extended grants, even with mode 0600."""
    if sys.platform != "darwin":
        return True
    with _acl(descriptor) as (library, value):
        entry = ctypes.c_void_p()
        if library.acl_get_entry(value, 0, ctypes.byref(entry)) == 0:
            return False
        if ctypes.get_errno() != errno.EINVAL:
            raise _error()
        return True
