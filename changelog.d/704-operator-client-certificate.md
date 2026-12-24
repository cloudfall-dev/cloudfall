### Added

- `cloudfall logging operator-certificate` issues the management host's key and a client certificate signed by the logging stack's project CA, writes them with the CA certificate under `pki/operator/` (the key `0600`), and answers with the paths `operator run` and `operator watch` take as `--gateway-ca`, `--gateway-cert` and `--gateway-key`, never key material; an existing key is kept unless `--replace` (#704)
