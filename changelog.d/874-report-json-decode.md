### Fixed

- A volume report or a MariaDB replication report a host wrote that is not UTF-8, not JSON, holds an integer past Python's digit limit, or nests too deep is now refused with the reader's own message naming the file, instead of ending the command with a traceback; LVM output in a volume report that is not JSON is refused naming its field (#874)
