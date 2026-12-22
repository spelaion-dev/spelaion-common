#!/bin/sh
# Starts the server ROLE names: bastion, target, target-nosftp, telnet or knock. OLD_MACS=1
# gives a bastion the old server's listeners on 2200 and 2201 as well.
set -eu

ssh_server() { # sshd_config to use
  # The host keys come from ./keys, mounted at /keys, whose permissions sshd would refuse (on
  # Windows every mounted file is 0777): each gets a private copy. The config names the ed25519
  # one; any other type the server has in ./keys (bastion1's ECDSA and RSA) is added after it.
  dir="/keys/hostkeys/${HOSTKEY:?HOSTKEY names the server in ./keys/hostkeys}"
  cp "/etc/spelaion/$1" /etc/ssh/sshd_config
  for type in ed25519 ecdsa rsa; do
    key="$dir/ssh_host_${type}_key"
    [ -f "$key" ] || continue
    install -m 600 "$key" "/etc/ssh/ssh_host_${type}_key"
    install -m 644 "$key.pub" "/etc/ssh/ssh_host_${type}_key.pub"
    [ "$type" = ed25519 ] || echo "HostKey /etc/ssh/ssh_host_${type}_key" >> /etc/ssh/sshd_config
    # A host certificate beside the key (target's): shown only to a client that asks for one.
    if [ -f "$key-cert.pub" ]; then
      install -m 644 "$key-cert.pub" "/etc/ssh/ssh_host_${type}_key-cert.pub"
      echo "HostCertificate /etc/ssh/ssh_host_${type}_key-cert.pub" >> /etc/ssh/sshd_config
    fi
  done
}

# Two more sshd listeners shaped like an old server (SpelaionDB's SDB-562 and ADR-097), with no
# AEAD cipher, so a MAC must be agreed: 2200 offers only hmac-sha1 and hmac-md5 (a client that
# still has hmac-sha1 reaches it), 2201 only hmac-md5 (refused, naming both sides' MACs).
old_mac_listeners() {
  /usr/sbin/sshd -p 2200 -o PidFile=/run/sshd-2200.pid \
    -o Ciphers=aes128-ctr,aes192-ctr,aes256-ctr -o MACs=hmac-sha1,hmac-md5
  /usr/sbin/sshd -p 2201 -o PidFile=/run/sshd-2201.pid \
    -o Ciphers=aes128-ctr,aes192-ctr,aes256-ctr -o MACs=hmac-md5
}

# Listeners shaped like old equipment that speaks only legacy algorithms (ADR-019, SSH-130):
# 2210 offers only the legacy key exchanges and only the legacy ciphers; 2211 to 2213 one
# legacy key exchange each (with the modern ciphers); 2214 to 2217 one legacy cipher each (with
# the modern key exchanges). A client reaches them only with its legacy switch on.
legacy_listeners() {
  legacy_kex=diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1,diffie-hellman-group1-sha1
  legacy_ciphers=aes256-cbc,aes192-cbc,aes128-cbc,3des-cbc
  /usr/sbin/sshd -p 2210 -o PidFile=/run/sshd-2210.pid \
    -o KexAlgorithms="$legacy_kex" -o Ciphers="$legacy_ciphers"
  port=2211
  for kex in diffie-hellman-group14-sha1 diffie-hellman-group-exchange-sha1 \
    diffie-hellman-group1-sha1; do
    /usr/sbin/sshd -p "$port" -o PidFile="/run/sshd-$port.pid" -o KexAlgorithms="$kex"
    port=$((port + 1))
  done
  for cipher in aes256-cbc aes192-cbc aes128-cbc 3des-cbc; do
    /usr/sbin/sshd -p "$port" -o PidFile="/run/sshd-$port.pid" -o Ciphers="$cipher"
    port=$((port + 1))
  done
}

case "${ROLE:-}" in
  bastion)
    ssh_server sshd_bastion.conf
    if [ "${OLD_MACS:-}" = 1 ]; then old_mac_listeners; fi
    if [ "${LEGACY:-}" = 1 ]; then legacy_listeners; fi
    ;;
  target)
    ssh_server sshd_target.conf
    # What a forward reaches: an echo service that only listens on the target's loopback.
    socat TCP-LISTEN:7777,bind=127.0.0.1,fork,reuseaddr EXEC:cat &
    # The same server allowing one session per connection, on 2222: a second shell, SFTP
    # channel or command on a connection is refused (ADR-021).
    /usr/sbin/sshd -p 2222 -o PidFile=/run/sshd-2222.pid -o MaxSessions=1
    # The same server offering one key exchange each (AUTH-10): 2230 only the post-quantum
    # sntrup761x25519-sha512, as OpenSSH 9.0 to 9.8 have it and no ML-KEM; 2231 only the
    # classical curve25519-sha256, as a server with no post-quantum exchange at all.
    /usr/sbin/sshd -p 2230 -o PidFile=/run/sshd-2230.pid -o KexAlgorithms=sntrup761x25519-sha512
    /usr/sbin/sshd -p 2231 -o PidFile=/run/sshd-2231.pid -o KexAlgorithms=curve25519-sha256
    ;;
  target-nosftp)
    ssh_server sshd_target.conf
    sed -i '/^Subsystem/d' /etc/ssh/sshd_config
    socat TCP-LISTEN:7777,bind=127.0.0.1,fork,reuseaddr EXEC:cat &
    ;;
  telnet)
    exec telnetd -F -p 23 -l /bin/login
    ;;
  knock)
    # A host that opens its SSH port only after a knock sequence (ROUTE-7): sshd listens on
    # its own loopback, and port 22 is a gate (gate.sh) that lets a connection through only
    # after 24241/tcp, 24242/udp and 24243/tcp, in that order. A knock opens one connection.
    ssh_server sshd_target.conf
    : > /tmp/knocks
    socat TCP-LISTEN:24241,fork,reuseaddr EXEC:'/bin/sh /etc/spelaion/knock.sh 1' &
    socat UDP-RECVFROM:24242,fork EXEC:'/bin/sh /etc/spelaion/knock.sh 2' &
    socat TCP-LISTEN:24243,fork,reuseaddr EXEC:'/bin/sh /etc/spelaion/knock.sh 3' &
    socat TCP-LISTEN:22,fork,reuseaddr EXEC:'/bin/sh /etc/spelaion/gate.sh' &
    # Every connection reaches sshd from 127.0.0.1, through the gate: one source address for
    # every test, so OpenSSH 9.8's per-source penalties are off here.
    exec /usr/sbin/sshd -D -e -p 2222 -o ListenAddress=127.0.0.1 -o PerSourcePenalties=no
    ;;
  *)
    echo "ROLE must be bastion, target, target-nosftp, telnet or knock, not '${ROLE:-}'" >&2
    exit 64
    ;;
esac

exec /usr/sbin/sshd -D -e
