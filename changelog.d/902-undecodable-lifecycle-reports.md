### Fixed

- A domain reading from `domains observe`, a receipt from `backup run` or `backup verify`, or a data copy's preflight findings that holds invalid JSON, invalid UTF-8, an overlong integer or nesting past the recursion limit now ends the command with its own error, naming the file and not its content, instead of a Python traceback; so does a backup receipt that decodes but isn't a backup receipt (#902)
