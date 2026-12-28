### Fixed

- A declared `service.command` argument with a variable inside a word (`127.0.0.1:$PORT`) is written into `ExecStart=` braced (`127.0.0.1:${PORT}`), so systemd expands it as an imported Render start command already did; a whole-argument `$NAME`, a braced `${NAME}` and `$$` (a literal `$`, so `$$NAME` stays `$NAME`) are written as before. `cloudfall inventory show` shows the braced form (#869)
