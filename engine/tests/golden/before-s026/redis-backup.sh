#!/usr/bin/env bash
# Managed by Cloudfall. Local changes will be overwritten.
set -euo pipefail

# Each declared value is one literal shell word (#807).
backup_directory=/var/backups/cloudfall/redis-cache
port=6379
retention_days=7
timestamp="$(date --utc +%Y%m%dT%H%M%SZ)"

redis-cli -p "${port}" --rdb "${backup_directory}/redis-${timestamp}.rdb" \
  > /dev/null

find "${backup_directory}" -name 'redis-*.rdb' -type f \
  -mtime "+${retention_days}" -delete
