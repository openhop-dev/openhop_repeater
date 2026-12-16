import pytest

from repeater.radio_lease_store import RadioLeaseStore


def test_restart_confirms_borrower_stopped_before_clearing_checkpoint(tmp_path):
    store = RadioLeaseStore(
        {"storage": {"storage_dir": str(tmp_path)}}, str(tmp_path / "config.yaml")
    )
    store.write("gdfu.updater", "1" * 32, ("api_token", 7))
    assert store.path.stat().st_mode & 0o777 == 0o600
    order = []
    store.recover(lambda holder: order.append(holder) or True)
    assert order == ["gdfu.updater"] and store.read() is None


def test_restart_with_unconfirmed_stop_keeps_checkpoint_and_refuses_open(tmp_path):
    store = RadioLeaseStore(
        {"storage": {"storage_dir": str(tmp_path)}}, str(tmp_path / "config.yaml")
    )
    store.write("gdfu.updater", "1" * 32, ("api_token", 7))
    with pytest.raises(RuntimeError):
        store.recover(lambda holder: False)
    assert store.read()["holder"] == "gdfu.updater"


def test_checkpoint_rejects_symlink_and_corrupt_records(tmp_path):
    store = RadioLeaseStore(
        {"storage": {"storage_dir": str(tmp_path)}}, str(tmp_path / "config.yaml")
    )
    other = tmp_path / "other"
    other.write_text("{}")
    store.path.symlink_to(other)
    with pytest.raises((OSError, ValueError)):
        store.read()
    store.path.unlink()
    store.path.write_text("{broken")
    with pytest.raises(ValueError):
        store.read()
