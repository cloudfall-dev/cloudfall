### Fixed

- The logging service guide did not say what a restart of the backend's Prometheus does while a server is down: its section on the host alert (`cloudfall_host_down`) now says that an outage longer than Alertmanager's hold of the alert (at a collection interval of 60, more than about one to two minutes) shows the host alert as recovered and then firing again, what the stack's own receivers and the operator are told then, and that the server's other alerts are not silenced in between (#712)
