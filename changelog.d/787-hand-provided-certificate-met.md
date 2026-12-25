### Fixed

- `logging deploy --yes` reports a certificate provided by hand and signed by the operator's own CA as `met`, not `foreign`, when it is for the requirement's names and usage, has more than 30 days left, and is for the key the host holds; one that fails any of these stays `foreign`, and either way the file is kept. A certificate is now checked against the key of the host's signing request, so a project-CA certificate for a key the host no longer holds reads `will-renew` and is signed again (#787)
