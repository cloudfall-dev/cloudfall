### Fixed

- The plan without `--yes` (`logging deploy`, `requirements show`) gives the logging gateway's DNS name the state `met` or `will-create` from each collector's last observation, instead of always `unchecked`: `cloudfall observe` now records the `/etc/hosts` lines the DNS provider wrote, as the optional `hostsFile` of an observation (S-011-2) (#795)
