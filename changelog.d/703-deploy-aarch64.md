### Fixed

- `cloudfall deploy` deploys to `aarch64` Debian hosts as well as `x86_64` ones: the deploy role installs uv 0.12.10 from the archive of the host's architecture and checks it against that archive's published SHA-256, and still refuses a host of any other architecture, naming the supported ones. The role's `cloudfall_deploy_uv_sha256` and `cloudfall_deploy_uv_url` variables give way to `cloudfall_deploy_uv_archives` (each architecture's archive name and SHA-256) and `cloudfall_deploy_uv_release_url`; an `x86_64` deploy downloads and checks the same archive as before (#703)
