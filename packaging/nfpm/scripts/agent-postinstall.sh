#!/bin/sh
set -eu

mkdir -p /etc/vulnfrog
chmod 0750 /etc/vulnfrog
install -d -m 0750 -o root -g root /var/lib/vulnfrog-agent
if [ -f /etc/vulnfrog/server.yaml ] && getent group vulnfrog >/dev/null 2>&1; then
    chown root:vulnfrog /etc/vulnfrog
fi

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload 2>/dev/null || true
    if systemctl is-active --quiet vulnfrog-agent; then
        systemctl try-restart vulnfrog-agent || true
    fi
fi
