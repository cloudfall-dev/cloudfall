### Changed

- CI holds two claims of spec 030 it only stated before: the receivers bridge's tests run again with the program on Python 3.11, the oldest it supports, and a test fails unless the program's interpreter reports that version; and `promtool` 2.53.3 (the Prometheus Debian 13 ships, checked by its SHA-256) is installed so the host alert's `promtool test rules` runs, failing rather than skipping when CI sets `CLOUDFALL_REQUIRE_PROMTOOL`. The receivers test project now copies the example's `crm-payment-declined.yaml` instead of writing its own (#711)
