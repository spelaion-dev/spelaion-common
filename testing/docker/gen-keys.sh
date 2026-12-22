#!/bin/sh
# Generates the test keys into ./keys. Run by the `keys` service of compose.yaml on every `up`
# (inside the container, where this folder is /work); it makes only what is missing.
#
# Test values, not secrets: ./keys is ignored by git, and no private key is ever committed.
#   id_ed25519          the client's key, without a passphrase
#   id_ed25519_pass     with the passphrase "spelaion-test"
#   id_rsa              RSA 3072 without a passphrase (the rsa-sha2 path)
#   id_agent            for tests that load it into an agent and never read it from disk
#   id_ecdsa            ECDSA P-256 without a passphrase
#   id_rsa_pem, id_rsa_pkcs8, id_ecdsa_pem, id_ecdsa_pkcs8
#                       id_rsa and id_ecdsa again in older formats: PKCS#1 and PKCS#8 with the
#                       passphrase "spelaion-test", SEC1 and PKCS#8 without one
#   authorized_keys     what every SSH server accepts for the user "spelaion": the five above,
#                       and the public halves of the transport's PuTTY test keys (committed with
#                       their tests, mounted at /ppk)
#   hostkeys/<server>/  each SSH server's ed25519 host key, kept across containers; bastion1
#                       also has an ECDSA P-256 and an RSA one
#   known_hosts         those host keys under the names and ports a test uses to reach them
#   user_ca, id_cert, id_cert-cert.pub
#                       a user certificate authority the targets trust, and a key that logs in
#                       only with its certificate from it (id_cert is in no authorized_keys)
#   host_ca             the authority that signs target's host certificate (host_ca.pub is what
#                       a `@cert-authority` line trusts); no known_hosts line here names it
#   hostkeys/target/ssh_host_ed25519_key-cert.pub
#                       target's host certificate, for the names target, 127.0.0.1 and
#                       localhost; sshd shows it only to a client that asks for certificates
#
# PORTS (compose.yaml passes SPELAION_TESTENV_PORTS, "242" by default) is the first three digits
# of the host's ports, which known_hosts names the servers by: [127.0.0.1]:24221 by default.
set -eu
p=${PORTS:-242}
case $p in
  [1-6][0-9][0-9]) [ "$p" -le 654 ] || { echo "PORTS (SPELAION_TESTENV_PORTS) is at most 654; it is $p" >&2; exit 1; } ;;
  *) echo "PORTS (SPELAION_TESTENV_PORTS) must be three digits, such as 242; it is '$p'" >&2; exit 1 ;;
esac
cd /work
mkdir -p keys/hostkeys
cd keys

client_key() { # file, passphrase, comment, [type args...]
  file=$1 pass=$2 comment=$3
  shift 3
  [ -f "$file" ] || ssh-keygen -q "$@" -N "$pass" -C "$comment" -f "$file"
}
client_key id_ed25519 "" spelaion-test -t ed25519
client_key id_ed25519_pass spelaion-test spelaion-test-pass -t ed25519
client_key id_rsa "" spelaion-test-rsa -t rsa -b 3072
client_key id_agent "" spelaion-test-agent -t ed25519
client_key id_ecdsa "" spelaion-test-ecdsa -t ecdsa -b 256
# The same keys in the older formats a person may still have: copies rewritten by ssh-keygen,
# so they log in with the key they copy (its .pub is the original's).
other_format() { # copy, original, format (PEM or PKCS8), passphrase
  [ -f "$1" ] && return 0
  # Rewritten in the container's own /tmp, where it can be made private (ssh-keygen refuses a
  # key others can read, and a mounted Windows folder keeps every file readable), then copied.
  tmp=$(mktemp)
  cp "$2" "$tmp"
  chmod 600 "$tmp"
  ssh-keygen -q -p -m "$3" -P "" -N "$4" -f "$tmp" > /dev/null
  cp "$tmp" "$1"
  rm -f "$tmp"
}
other_format id_rsa_pem id_rsa PEM spelaion-test        # PKCS#1, AES-128-CBC
other_format id_rsa_pkcs8 id_rsa PKCS8 spelaion-test    # encrypted PKCS#8
other_format id_ecdsa_pem id_ecdsa PEM ""               # SEC1, not encrypted
other_format id_ecdsa_pkcs8 id_ecdsa PKCS8 ""           # PKCS#8, not encrypted
# The PuTTY keys' private halves are fixtures of crates/spelaion-transport/tests: only their
# public halves are read here, and they are committed with them.
cat id_ed25519.pub id_ed25519_pass.pub id_rsa.pub id_agent.pub id_ecdsa.pub \
  /ppk/ppk_rsa.pub /ppk/ppk_ed25519.pub > authorized_keys

: > known_hosts.new
host_key() { # server, key types ("ed25519", "ecdsa", "rsa"), names it is reached by...
  server=$1 types=$2
  shift 2
  mkdir -p "hostkeys/$server"
  for type in $types; do
    key="hostkeys/$server/ssh_host_${type}_key"
    case $type in
      ecdsa) bits="-b 256" ;;
      rsa) bits="-b 3072" ;;
      *) bits="" ;;
    esac
    # shellcheck disable=SC2086 # $bits is empty or two words
    [ -f "$key" ] || ssh-keygen -q -t "$type" $bits -N "" -C "$server" -f "$key"
    for name in "$@"; do
      echo "$name $(cut -d' ' -f1,2 "$key.pub")" >> known_hosts.new
    done
  done
}
# bastion1 has three types of host key, as an ordinary server does; ed25519 stays the one a
# client that asks with the default order is shown (the server never chooses).
host_key bastion1 "ed25519 ecdsa rsa" "[127.0.0.1]:${p}21"
host_key bastion2 ed25519 bastion2 "[bastion2]:2200" "[bastion2]:2201" \
  "[bastion2]:2210" "[bastion2]:2211" "[bastion2]:2212" "[bastion2]:2213" \
  "[bastion2]:2214" "[bastion2]:2215" "[bastion2]:2216" "[bastion2]:2217"
host_key target ed25519 target "[127.0.0.1]:${p}22" "[127.0.0.1]:${p}25" "[127.0.0.1]:${p}26"
host_key target-nosftp ed25519 target-nosftp "[127.0.0.1]:${p}23"
mv known_hosts.new known_hosts

# A user certificate authority, which the targets trust (TrustedUserCAKeys), and a client key
# that logs in only with its certificate from it: id_cert is in no authorized_keys.
[ -f user_ca ] || ssh-keygen -q -t ed25519 -N "" -C spelaion-test-user-ca -f user_ca
client_key id_cert "" spelaion-test-cert -t ed25519
[ -f id_cert-cert.pub ] || ssh-keygen -q -s user_ca -I spelaion-test-cert -n spelaion \
  -V always:forever id_cert.pub

# A host certificate authority and target's certificate from it, valid with no end date.
[ -f host_ca ] || ssh-keygen -q -t ed25519 -N "" -C spelaion-test-host-ca -f host_ca
cert=hostkeys/target/ssh_host_ed25519_key-cert.pub
[ -f "$cert" ] || ssh-keygen -q -s host_ca -h -I target -n target,127.0.0.1,localhost \
  -V always:forever hostkeys/target/ssh_host_ed25519_key.pub

# The files belong to whoever owns this folder, not to the container's root, so the tests can
# read them; private keys are then readable only by that owner, as OpenSSH's client wants.
# When the folder seems to be root's (Docker Desktop's mounts of Windows folders, which WSL then
# sees as root's), every file stays readable by everyone instead: these are test keys.
owner=$(stat -c %u:%g /work)
chown -R "$owner" /work/keys
if [ "$owner" = "0:0" ]; then mode=644; else mode=600; fi
find . -type f ! -name '*.pub' ! -name authorized_keys ! -name known_hosts -exec chmod "$mode" {} +
echo "test keys ready in testing/docker/keys"
