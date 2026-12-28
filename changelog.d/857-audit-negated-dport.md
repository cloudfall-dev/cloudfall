### Fixed

- `cloudfall audit` no longer reads a negated single-port nftables rule such as `tcp dport != 22 accept` as that port accepted from anywhere; any operator other than `==` on a single `dport` now shows as drift, as it already did for a port set and a source (#857)
