### Fixed

- `cloudfall logging deploy` refuses a host's signing-request report that is not UTF-8, not valid JSON, too deeply nested to decode, or not a JSON object with `logging_certificate_request_missing`, naming the file, instead of stopping with a traceback (#859)
