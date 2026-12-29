### Fixed

- The `hostsFile` description in the observed-server schema, spec S-011 and the plan's gateway-name docstring now say what each `managedEntries` entry holds: for a name a marked line pins, the address the resolver may use, read from every uncommented line naming it in any case, marked or not (the pin's address when all agree, else the first that differs), instead of only the DNS provider's own marked lines (#867)
