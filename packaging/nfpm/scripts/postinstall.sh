#!/bin/sh
set -eu

getent group vulnfrog >/dev/null 2>&1 || groupadd --system vulnfrog
if ! getent passwd vulnfrog >/dev/null 2>&1; then
    shell=/usr/sbin/nologin
    [ -x "$shell" ] || shell=/sbin/nologin
    useradd --system --gid vulnfrog --home-dir /var/lib/vulnfrog --no-create-home --shell "$shell" vulnfrog
fi

install -d -m 0750 -o vulnfrog -g vulnfrog /var/lib/vulnfrog /var/lib/vulnfrog/agent-bin
install -d -m 0750 -o root -g vulnfrog /etc/vulnfrog
if [ -f /etc/vulnfrog/server.yaml ]; then
    chown root:vulnfrog /etc/vulnfrog/server.yaml
    chmod 0640 /etc/vulnfrog/server.yaml
fi

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload 2>/dev/null || true
    if systemctl is-active --quiet vulnfrog-server; then
        systemctl try-restart vulnfrog-server || true
    fi
fi
