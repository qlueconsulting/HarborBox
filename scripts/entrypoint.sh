#!/usr/bin/env bash
set -euo pipefail

mkdir -p /run/sshd /data/ssh_host_keys /data/generated/supervisor /data/generated/env /data/logs /home
chmod 0755 /run/sshd

if [ ! -f /data/ssh_host_keys/ssh_host_ed25519_key ]; then
  ssh-keygen -t ed25519 -f /data/ssh_host_keys/ssh_host_ed25519_key -N "" >/dev/null
fi
if [ ! -f /data/ssh_host_keys/ssh_host_rsa_key ]; then
  ssh-keygen -t rsa -b 4096 -f /data/ssh_host_keys/ssh_host_rsa_key -N "" >/dev/null
fi
if [ ! -f /data/ssh_host_keys/ssh_host_ecdsa_key ]; then
  ssh-keygen -t ecdsa -f /data/ssh_host_keys/ssh_host_ecdsa_key -N "" >/dev/null
fi
chmod 0600 /data/ssh_host_keys/ssh_host_*_key

PYTHONPATH=/opt/harborbox /opt/harborbox/.venv/bin/python -m harborbox.bootstrap

exec /usr/bin/supervisord -n -c /etc/supervisor/supervisord.conf
