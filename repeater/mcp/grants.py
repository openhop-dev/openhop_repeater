"""Local grant management, independent of daemon/configuration bootstrap.

Run as the service account. Back up oauth.sqlite3, initialized.json and epoch.key
as one stopped-service snapshot; never restore only a database or only a key.
Reset requires the service to be stopped and preserves the stable lock inode.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

import yaml

from .store import OAuthStore, StoreError


def store_directory(config_path: Path) -> Path:
    """Read only storage selection, without load_config or identity-key generation."""
    path = Path(config_path).expanduser().resolve()
    try:
        if path.stat().st_size > 1048576:
            raise StoreError("config_invalid")
        with path.open(encoding="utf-8") as source:
            config = yaml.safe_load(source)
        if not isinstance(config, dict):
            raise StoreError("config_invalid")
        storage = config.get("storage", {})
        if not isinstance(storage, dict):
            raise StoreError("config_invalid")
        value = (
            storage.get("storage_dir") or config.get("storage_dir") or "/var/lib/openhop_repeater"
        )
        if not isinstance(value, str) or not value.strip():
            raise StoreError("config_invalid")
        directory = Path(value).expanduser()
        if not directory.is_absolute():
            directory = (path.parent / directory).resolve()
        return directory / "mcp"
    except StoreError:
        raise
    except (OSError, ValueError, TypeError, yaml.YAMLError):
        raise StoreError("config_invalid") from None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Inspect/revoke local MCP OAuth grants")
    parser.add_argument(
        "--config",
        default=os.getenv(
            "OPENHOP_REPEATER_CONFIG",
            os.getenv("PYMC_REPEATER_CONFIG", "/etc/openhop_repeater/config.yaml"),
        ),
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list")
    revoke = commands.add_parser("revoke")
    revoke.add_argument("grant_id")
    commands.add_parser("revoke-all")
    reset = commands.add_parser("reset", help="Destructive recovery; stop the service first")
    reset.add_argument("--confirm", action="store_true", help="Confirm deleting all OAuth state")
    args = parser.parse_args(argv)
    store = None
    try:
        directory = store_directory(Path(args.config))
        if args.command == "reset":
            OAuthStore.reset(directory, confirm=args.confirm)
            result = {"reset": True}
        else:
            store = OAuthStore.open_existing(directory, readonly=args.command == "list")
            if args.command == "list":
                result = store.list_grants()
            elif args.command == "revoke":
                result = {"revoked": store.revoke_grant(args.grant_id)}
            else:
                result = {"revoked": store.revoke_all()}
        print(json.dumps(result, ensure_ascii=True, sort_keys=True))
        return 0
    except StoreError as error:
        print("OAuth store: " + error.code, file=sys.stderr)
        return 1
    finally:
        if store is not None:
            store.close()


if __name__ == "__main__":
    raise SystemExit(main())
