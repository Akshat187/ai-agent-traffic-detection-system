#!/bin/sh
# SentinelTrace container entrypoint: volume ownership fix + privilege drop.
#
# Railway (and similar platforms) mount persistent volumes owned by root.
# The image normally runs as the non-root "appuser" (Dockerfile USER), so
# the app cannot write WS_DB_SPOOL_DIR=/data/ws-spool on the volume and the
# WebSocket WAL spool silently degrades to ephemeral temp storage
# (/readyz: spool degraded, not durable across redeploys).
#
# Safe pattern (Railway's documented remedy, without running the server
# as root):
#   1. Start the container as root ONLY via RAILWAY_RUN_UID=0.
#   2. This entrypoint chowns ONLY the configured spool/backup dirs.
#   3. It then execs the real command as appuser via setpriv, so the
#      server process itself never holds root privileges.
#
# When the container already starts as appuser (local Docker, compose),
# the chown/drop steps are skipped and the command runs unchanged.
set -eu

APP_USER="${SENTINELTRACE_APP_USER:-appuser}"

if [ "$(id -u)" != "0" ]; then
    exec "$@"
fi

# Root bootstrap: claim only narrow, explicitly configured data dirs.
APP_UID="$(id -u "$APP_USER")"
APP_GID="$(id -g "$APP_USER")"
for dir in "${WS_DB_SPOOL_DIR:-}" "${BACKUP_DIR:-}"; do
    [ -n "$dir" ] || continue
    case "$dir" in
        /*/*)
            # Absolute path with at least two components (e.g. /data/spool).
            mkdir -p "$dir"
            chown -R "$APP_UID:$APP_GID" "$dir"
            ;;
        *)
            # Refuse to chown /, /data itself, relative paths, etc.
            echo "entrypoint: refusing to chown unsafe path: $dir" >&2
            ;;
    esac
done

# Drop root permanently and replace PID 1 with the real command.
# Fail closed: if setpriv is unavailable we must not silently serve as root.
if ! command -v setpriv >/dev/null 2>&1; then
    echo "entrypoint: setpriv not found; refusing to run server as root" >&2
    exit 1
fi
exec setpriv --reuid="$APP_UID" --regid="$APP_GID" --clear-groups "$@"
