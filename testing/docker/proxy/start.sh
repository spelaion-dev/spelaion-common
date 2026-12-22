#!/bin/sh
# Starts the test proxies (see the Dockerfile).
set -eu
tinyproxy -d -c /etc/tinyproxy/tinyproxy.conf &
tinyproxy -d -c /etc/tinyproxy/tinyproxy-open.conf &
sockd -f /etc/sockd-open.conf -p /run/sockd-open.pid &

# SOCKS4 and SOCKS4a (and SOCKS5) without authentication on 1082, which Dante does not offer
# (it has no SOCKS4a): OpenSSH's own dynamic forward through the target, so a name is
# resolved, and a connection made, on the target's side. The key gets a private copy, which
# ssh wants (./keys is mounted 0777 on Windows). Restarted if the target goes away.
install -m 600 /keys/id_ed25519 /tmp/id_ed25519
(
  while true; do
    ssh -N -D 0.0.0.0:1082 -i /tmp/id_ed25519 -o BatchMode=yes \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o ExitOnForwardFailure=yes -o ServerAliveInterval=5 spelaion@target || true
    sleep 1
  done
) &

exec sockd -f /etc/sockd.conf -p /run/sockd.pid
