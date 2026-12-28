### Fixed

- `cloudfall audit` reports drift for an accept rule in the managed input chain that matches no port and no source, such as `meta l4proto tcp accept`, `ip protocol tcp accept`, `ct state new accept` or `iifname "eth0" accept`; only the loopback, conntrack and ICMP accept rules the firewall role renders by itself are treated as opening no port, so such a host no longer reads COMPLIANT (#890)
