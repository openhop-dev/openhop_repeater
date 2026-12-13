# Password storage

New installation templates and first-run setup enable Argon2id password storage. Existing installations retain their current storage until an operator explicitly opts in; ordinary management updates preserve this choice:

```yaml
repeater:
  security:
    hash_passwords: true
    # Optional: keep login credentials outside config.yaml.
    # Relative paths resolve beside config.yaml.
    # credentials_file: passwords.yaml
```

Restart after editing the host configuration. Before starting radios or normal web/MCP services, OpenHop validates every login password and converts non-empty values. The password does not change: MeshCore clients continue sending the same plaintext password through the existing encrypted login protocol. Empty/unset guest and read-only settings retain their existing behavior. Valid existing hashes stay unchanged on ordinary saves and restart.

The limit is **15 UTF-8 bytes**, including the administrator password used by the web dashboard and MCP. ASCII uses one byte per character; accented characters may need more. NUL is not allowed. Invalid non-text credential values are rejected even in legacy mode. An administrator password consisting only of whitespace must be replaced or explicitly cleared before migration; hashing cannot complete first-run setup. Oversized new values are rejected rather than truncated. If an old value is too long, reset it to a compliant value before enabling hashing. A failed preflight writes nothing and does not turn hashing off. New web administrator passwords still require at least eight characters.

A runtime save that fails validation or persistence keeps the previous credentials active. The dashboard shows a persistent error with the affected field. Disabled hashing produces a startup log warning and an amber dashboard banner.

## Enable from the dashboard

Use **Review and enable hashing** in the password-storage warning. A current administrator Web login is required; API keys and query-string tokens cannot use this operation. The dialog checks every locally verified repeater and room password, Core compatibility, saved-versus-running credentials, live authentication readiness and actual storage replacement permissions. Only field paths and UTF-8 byte counts are displayed. The preview does not change credentials or configuration; temporary storage probes contain no secrets and are removed.

Fix any failed checks before continuing. The server repeats the full preflight when **Enable hashing** is pressed, under the configuration write lock. A failed check or unsuccessful config commit does not enable hashing. Successful conversion refreshes live authentication without restarting radios and requires signing in again with the same password. If a live authentication refresh unexpectedly fails after the files have committed, the dialog explicitly requests a service restart rather than claiming conversion was rolled back.

Before enabling, acknowledge responsibility for removing or replacing older plaintext backups of config.yaml and any separate password file, including downloaded, shared, offline and cloud copies. OpenHop cannot verify or delete these copies. Converting the current files does not protect previous backups. Retain only secure, compatible backups; older releases cannot read the new hashes.

If secure password startup is impossible, OpenHop serves a **restricted error page** at its configured HTTP address instead of starting the repeater. It has no login, operational APIs, application data, configuration editing or radio activity. Repair the host configuration locally and restart. With HTTP disabled, the process exits after logging the safe error.

## Separate credentials file

Set `credentials_file` to opt in. OpenHop creates a versioned YAML store with mode `0600`; an existing store must also be a regular private file without extended ACL grants. Symlink targets and using config.yaml itself as the credentials file are rejected. Keep the service account able to read this file. Changing an established credential source is a host configuration/restart operation.

The main config selects a committed revision of that store. A new credential revision is written and synced before its config reference commits, so an interrupted save cannot activate a different password or discard the only valid credential. At most two revisions are kept. Opt-in conversion removes plaintext from retained revisions as well. On an interrupted representation conversion, the old password remains valid; existing sessions may need to sign in again.

Room credentials bind to each room's full public identity, so renaming a room cannot select another room's password. Normal config saves and config exports omit file-owned login credentials. Back up the separate file securely alongside the config; an exported config alone is not a complete credential backup. Do not edit revision pointers manually or mix unrelated inline/file credentials.

## Algorithm and compatibility

OpenHop uses `argon2-cffi` with Argon2id v19: 19 MiB memory, two iterations, one lane, independent random 16-byte salts and 32-byte output. Only this supported encoded profile is accepted; imported verifiers cannot request arbitrary resources. Memory-hard checks share one memory slot; radio checks use one admitted worker without an unbounded work queue, and recheck authority before granting a login. The local `pymc-cli` prompts securely for an administrator password when plaintext lookup is unavailable; it never sends a stored verifier as a password. CLI password readback reports `(set)` or `(unset)` when hashed; hashes are not usable login passwords.

A matching OpenHop Core with awaitable server-login callback support must be installed before enabling hashing. Repeater refuses unsafe activation with an older Core. Existing plaintext-only installations remain compatible.

Hashing is one-way. Setting the flag to false does not recover plaintext or rewrite existing hashes. Newly supplied passwords in explicitly disabled mode are stored in plaintext. Older OpenHop versions cannot read the hash records: rollback needs a compatible backup or a local password reset. Existing backups may still contain plaintext; this feature does not delete them. Password changes continue invalidating old web sessions and MCP agent tokens, including changing a password back to an earlier value.

This covers passwords verified locally: repeater admin/guest/read-only and hosted room passwords. Outgoing MQTT, GPS, modem and plugin credentials must retain their original values for the remote service. Identity keys, JWT signing keys and API tokens have separate security/storage contracts and are not password-hashed by this feature.

References: [OWASP password storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html), [argon2-cffi documentation](https://argon2-cffi.readthedocs.io/en/stable/).
