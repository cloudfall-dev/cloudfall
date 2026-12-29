### Fixed

- `cloudfall secrets input backup-target-ssh-key --owner <id> --value-from-file <path>` stores a backup target's multi-line OpenSSH private key: it is checked to be one OpenSSH private key without a passphrase, refused with `secrets_value_invalid` otherwise, and kept base64-encoded on one line as `SSH_PRIVATE_KEY`; every other secret is stored as typed (#912)
