### Fixed

- A run that creates or grows a storage volume no longer fails on a host without `e2fsprogs`, such as a minimal Debian 13 image: the volumes role installs `e2fsprogs` with apt before its first `lvcreate`, only when the run has a volume to create or grow, so `mkfs.ext4` and the `resize2fs` that `lvextend --resizefs` runs are there and the first run no longer leaves a volume without a filesystem. A volume an earlier failed run left that way is still refused (`volume_refused`) with its hand steps (#707)
