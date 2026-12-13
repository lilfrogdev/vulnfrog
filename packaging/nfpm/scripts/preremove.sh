#!/bin/sh
set -eu

case "${1:-}" in
    remove|purge|0)
        if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
            systemctl disable --now vulnfrog-server 2>/dev/null || true
        fi
        ;;
esac
