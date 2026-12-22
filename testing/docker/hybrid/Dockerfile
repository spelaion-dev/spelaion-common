# OpenSSH 10.6 with a post-quantum hybrid host key, ssh-mldsa44-ed25519 (ADR-029, SSH-218).
# Alpine 3.25 is the first release whose OpenSSH has it (10.6p2); the other servers stay on
# alpine:3.22 (OpenSSH 10.0), so what they show does not change. The `hybrid-keys` service also
# uses this image, for an ssh-keygen that makes such a key.
FROM alpine:3.25

RUN apk add --no-cache openssh-server openssh-keygen \
 && adduser -D -s /bin/sh spelaion \
 # A password only so the account is not locked: sshd refuses a locked account, and this
 # server takes keys only.
 && echo 'spelaion:spelaion-test' | chpasswd \
 # No host keys in the image: they come from ./keys (gen-keys.sh beside this file).
 && rm -f /etc/ssh/ssh_host_*

COPY sshd_hybrid.conf entrypoint.sh gen-keys.sh /etc/spelaion/

EXPOSE 22 2222 2223
CMD ["/bin/sh", "/etc/spelaion/entrypoint.sh"]
