### Fixed

- `cloudfall audit` checks that each certificate is signed by a CA in the CA file that should trust it, as S-011 says, instead of reading any certificate with the right names as compliant: ClickHouse, RabbitMQ and Elasticsearch certificates against the CA file beside them, the logging gateway's against every collector's CA file, and each logging collector's against the backend's client CA file. A certificate that CA file does not sign is drift naming its issuer; `inspect` now records the certificates of each certificate's CA file (`caPath` and `ca`), never a key in it (#798)

### Changed

- An observation taken before this change carries no CA file evidence, so `cloudfall audit` reads its certificate checks `unknown` until `inspect` runs again (#798)
