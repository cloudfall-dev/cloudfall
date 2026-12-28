### Fixed

- An accept rule in the managed nftables input chain that the audit can't map to a declared endpoint, such as `tcp dport 8000-8100 accept`, `tcp dport @web accept`, an accept with a source and no port, or a bare `accept`, now reads as firewall drift instead of being skipped, so the host no longer reads COMPLIANT with ports open the declaration never names; the loopback, conntrack and ICMP rules the firewall role renders stay compliant (#872)
