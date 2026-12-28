### Fixed

- The alert for a failed backup or restore-drill unit now carries only the failed run's journal lines when systemd names its invocation (`MONITOR_INVOCATION_ID`, systemd 250+), instead of the unit's last 20 lines, which could include earlier successful runs; older systemd keeps the unit's last lines (#916)
