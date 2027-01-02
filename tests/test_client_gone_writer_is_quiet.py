"""A browser that drops its connection must not leave a traceback in the journal.

cheroot keeps the bytes it could not send in its socket writer. Once the socket
is closed and the writer collected, the finalizer's close() fails with "Bad file
descriptor"; from Python 3.13 on that is reported through sys.unraisablehook as
"Exception ignored in: <function IOBase.__del__>". The filter recognised the
case by the words "cheroot" and "makefile" in the reported object, which names
neither: on a node in service the traceback came once per dropped connection.
"""

import _pyio
import gc
import socket
import sys
from types import SimpleNamespace

import pytest
from cheroot.makefile import MakeFile

from repeater.web import http_server


@pytest.fixture
def reported(monkeypatch):
    """Install the filter over a recorder: what reaches the journal is listed."""
    seen = []
    monkeypatch.setattr(sys, "unraisablehook", sys.unraisablehook)
    monkeypatch.setattr(http_server, "_ORIGINAL_UNRAISABLEHOOK", seen.append)
    monkeypatch.setattr(http_server, "_CHEROOT_UNRAISABLE_HOOK_INSTALLED", False)
    http_server._install_cheroot_bad_fd_unraisable_filter()
    return seen


def _writer_left_with_unsent_bytes():
    """A response cut short by the client: the writer, and its closed socket."""
    ours, theirs = socket.socketpair()
    writer = MakeFile(ours, "wb")
    theirs.close()
    with pytest.raises(OSError):
        writer.write(b"x" * 400_000)
    ours.close()
    return writer


def _as_python_reports_it(writer):
    """The finalizer's failure, as sys.unraisablehook receives it."""
    with pytest.raises(OSError) as caught:
        writer.flush()
    return SimpleNamespace(
        exc_type=caught.type,
        exc_value=caught.value,
        exc_traceback=caught.value.__traceback__,
        err_msg=None,
        object=_pyio.IOBase.__del__,
    )


def test_the_unsent_bytes_of_a_client_that_left_are_not_reported(reported):
    writer = _writer_left_with_unsent_bytes()
    try:
        sys.unraisablehook(_as_python_reports_it(writer))
    finally:
        writer._write_buf.clear()  # nothing left for the real finalizer
    assert reported == []


@pytest.mark.skipif(sys.version_info < (3, 13), reason="older Pythons do not report it")
def test_collecting_such_a_writer_prints_nothing(reported):
    writer = _writer_left_with_unsent_bytes()
    del writer
    gc.collect()
    assert reported == []


@pytest.mark.skipif(sys.version_info < (3, 13), reason="older Pythons do not report it")
def test_python_does_report_it_when_nothing_filters(monkeypatch):
    # The case is real: without the filter, the journal gets it.
    seen = []
    monkeypatch.setattr(sys, "unraisablehook", seen.append)
    writer = _writer_left_with_unsent_bytes()
    del writer
    gc.collect()
    assert len(seen) == 1
    assert isinstance(seen[0].exc_value, OSError) and seen[0].exc_value.errno == 9
    # Neither the object nor the message names cheroot: only the traceback does.
    assert not http_server._looks_like_cheroot_makefile_context(seen[0])
    assert http_server._raised_in_cheroot_makefile(seen[0])


def test_the_same_error_from_elsewhere_is_still_reported(reported):
    ours, theirs = socket.socketpair()
    theirs.close()
    ours.close()
    with pytest.raises(OSError) as caught:
        ours.send(b"x")  # Bad file descriptor, but not cheroot's writer
    assert caught.value.errno == 9
    unraisable = SimpleNamespace(
        exc_type=caught.type,
        exc_value=caught.value,
        exc_traceback=caught.value.__traceback__,
        err_msg=None,
        object=_pyio.IOBase.__del__,
    )
    sys.unraisablehook(unraisable)
    assert reported == [unraisable]


def test_another_failure_of_the_writer_is_still_reported(reported):
    ours, theirs = socket.socketpair()
    writer = MakeFile(ours, "wb")
    try:
        with pytest.raises(TypeError) as caught:
            writer.write("text")  # raised in cheroot's writer, and not a closed socket
        unraisable = SimpleNamespace(
            exc_type=caught.type,
            exc_value=caught.value,
            exc_traceback=caught.value.__traceback__,
            err_msg=None,
            object=_pyio.IOBase.__del__,
        )
        sys.unraisablehook(unraisable)
        assert reported == [unraisable]
    finally:
        writer.close()
        theirs.close()
