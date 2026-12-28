### Fixed

- `cloudfall logging deploy --yes` no longer reports success while a gateway whose certificate was provided by hand would refuse the collector certificates it just signed: when that gateway's client CA file does not hold the project CA, or is absent, the deploy stops before copying any file, with `error.context.code` `logging_gateway_client_ca_untrusted`, naming the server, the file, the project CA's subject and SHA-256 fingerprint, and the command that prints it; the client CA file itself is never written (#797)
