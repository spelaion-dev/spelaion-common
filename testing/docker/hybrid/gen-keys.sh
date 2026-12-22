#!/bin/sh
# Makes the hybrid server's host keys into ./keys/hostkeys/hybrid, if they are missing. Run by
# the `hybrid-keys` service of compose.yaml after the `keys` service (../gen-keys.sh), inside
# this folder's image, whose ssh-keygen (OpenSSH 10.6) makes ssh-mldsa44-ed25519 keys.
#
# Test values, not secrets: ./keys is ignored by git, and no private key is ever committed.
#   hostkeys/hybrid/ssh_host_mldsa44_ed25519_key   the post-quantum hybrid host key
#   hostkeys/hybrid/ssh_host_ed25519_key           the same server's classical host key
#   hostkeys/hybrid/ssh_host_mldsa44_ed25519_key-cert.pub
#                       the hybrid key's host certificate, signed by ../gen-keys.sh's host_ca,
#                       a classical (ed25519) authority, for the names hybrid, 127.0.0.1 and
#                       localhost; sshd shows it only to a client that asks for certificates
# The tests write their own known_hosts from these .pub files: no line of keys/known_hosts
# names the hybrid server, so nothing else that reads that file meets a hybrid line.
set -eu
cd /work/keys
mkdir -p hostkeys/hybrid
for type in mldsa44-ed25519 ed25519; do
  key="hostkeys/hybrid/ssh_host_$(echo "$type" | tr - _)_key"
  [ -f "$key" ] || ssh-keygen -q -t "$type" -N "" -C hybrid -f "$key"
done
cert=hostkeys/hybrid/ssh_host_mldsa44_ed25519_key-cert.pub
if [ ! -f "$cert" ]; then
  # ssh-keygen refuses an authority others can read (a mounted Windows folder keeps every file
  # readable): it signs with a private copy.
  ca=$(mktemp)
  cp host_ca "$ca"
  chmod 600 "$ca"
  ssh-keygen -q -s "$ca" -h -I hybrid -n hybrid,127.0.0.1,localhost -V always:forever \
    hostkeys/hybrid/ssh_host_mldsa44_ed25519_key.pub
  rm -f "$ca"
fi
# As ../gen-keys.sh leaves its files: the folder's owner's, private keys readable only by them
# (or by everyone, when the folder seems to be root's).
owner=$(stat -c %u:%g /work)
chown -R "$owner" hostkeys/hybrid
if [ "$owner" = "0:0" ]; then mode=644; else mode=600; fi
find hostkeys/hybrid -type f ! -name '*.pub' -exec chmod "$mode" {} +
echo "hybrid host keys ready in testing/docker/keys/hostkeys/hybrid"
