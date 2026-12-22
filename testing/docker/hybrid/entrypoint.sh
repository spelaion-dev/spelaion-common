#!/bin/sh
# The hybrid server (ADR-029): one OpenSSH 10.6 with three listeners, each with the host keys a
# test needs, all from ./keys/hostkeys/hybrid (mounted at /keys):
#   22    only the post-quantum hybrid key, ssh-mldsa44-ed25519 (and its certificate)
#   2222  the hybrid key and a classical ed25519 one, as `ssh-keygen -A` leaves a server
#   2223  only the classical ed25519 key: the same server after its hybrid key was removed,
#         or an attacker who hides it
set -eu
dir=/keys/hostkeys/hybrid
# Private copies: sshd refuses a host key others can read (on Windows every mounted file is 0777).
for type in mldsa44_ed25519 ed25519; do
  install -m 600 "$dir/ssh_host_${type}_key" "/etc/ssh/ssh_host_${type}_key"
  install -m 644 "$dir/ssh_host_${type}_key.pub" "/etc/ssh/ssh_host_${type}_key.pub"
done
install -m 644 "$dir/ssh_host_mldsa44_ed25519_key-cert.pub" \
  /etc/ssh/ssh_host_mldsa44_ed25519_key-cert.pub

hybrid='HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key
HostCertificate /etc/ssh/ssh_host_mldsa44_ed25519_key-cert.pub'
classical='HostKey /etc/ssh/ssh_host_ed25519_key'
listener() { # port, host key lines
  config="/etc/ssh/sshd_config_$1"
  { cat /etc/spelaion/sshd_hybrid.conf; echo "Port $1"; echo "PidFile /run/sshd-$1.pid"; echo "$2"; } > "$config"
  /usr/sbin/sshd -t -f "$config"
}
listener 22 "$hybrid"
listener 2222 "$classical
$hybrid"
listener 2223 "$classical"

/usr/sbin/sshd -f /etc/ssh/sshd_config_2222
/usr/sbin/sshd -f /etc/ssh/sshd_config_2223
exec /usr/sbin/sshd -D -e -f /etc/ssh/sshd_config_22
