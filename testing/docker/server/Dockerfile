# Every server of the test environment but the proxies: the bastions, the targets and the
# Telnet server, chosen at startup by ROLE (see entrypoint.sh). The `keys` service also uses it,
# for ssh-keygen. Built after the SSH-2 spike's images (spikes/ssh-hops/docker).
FROM alpine:3.22

# vim and htop: the full-screen programs the core's copy of the screen is tested with.
# openssh-client-default: scp, whose server end the SCP fallback speaks to (SSH-57).
# xauth and xset: X11 forwarding (SSH-72), sshd's cookie for each session and a client to try it.
# openssl: the `keys` service's TLS certificates for dockerhost's daemon (SSH-98).
# bash and zsh: the shells the follow-the-terminal snippet is added for (SSH-279).
RUN apk add --no-cache openssh-server openssh-keygen openssh-sftp-server busybox-extras socat \
    vim htop sudo openssh-client-default xauth xset fish tcsh openssl bash zsh \
 && adduser -D -s /bin/sh spelaion \
 # The target's password; the bastions refuse passwords. Also the Telnet login.
 && echo 'spelaion:spelaion-test' | chpasswd \
 # A team's group: the target's /srv/team is its shared folder, setgid, on a filesystem of its
 # own (compose.yaml), where an upload is staged and renamed (SSH-255).
 && addgroup -g 4242 team && addgroup spelaion team \
 # Browsing files as another user (SSH-59): "spelaion" may start the SFTP program as root with
 # no password, "spelaion-sudo" (the same keys, the same password) only with its password;
 # neither may run anything else through sudo. root's own file is what neither reads as itself.
 && adduser -D -s /bin/sh spelaion-sudo \
 && echo 'spelaion-sudo:spelaion-test' | chpasswd \
 # "spelaion-cached" is "spelaion-sudo" whose sudo remembers a password for every channel and
 # login (timestamp_type=global; by default it is per terminal or parent process): where sudo
 # needs no password, the app must not write one, which would reach the SFTP program (SSH-225).
 && adduser -D -s /bin/sh spelaion-cached \
 && echo 'spelaion-cached:spelaion-test' | chpasswd \
 && printf '%s\n' 'spelaion ALL=(root) NOPASSWD: /usr/lib/ssh/sftp-server' \
      'spelaion-sudo ALL=(root) /usr/lib/ssh/sftp-server' \
      'Defaults:spelaion-cached timestamp_type=global' \
      'spelaion-cached ALL=(root) /usr/lib/ssh/sftp-server' > /etc/sudoers.d/sftp \
 && chmod 0440 /etc/sudoers.d/sftp \
 && echo secret > /root/secret.txt && chmod 600 /root/secret.txt && chmod 700 /root \
 # Logins whose shell is not a POSIX one (ADR-022, SSH-168), with the same keys: fish ends a
 # single-quoted word at a backslash and a quote, and tcsh replaces a "!" inside one. The app
 # sends neither of them a quoted path or a script.
 && adduser -D -s "$(command -v fish)" spelaion-fish \
 && adduser -D -s "$(command -v tcsh)" spelaion-tcsh \
 && echo 'spelaion-fish:spelaion-test' | chpasswd \
 && echo 'spelaion-tcsh:spelaion-test' | chpasswd \
 # The follow-the-terminal snippet added to a startup file over the file channel (SSH-279), one
 # login per shell so that what one test writes reaches no other: spelaion-bash (~/.bashrc,
 # read through ~/.bash_profile as Debian's and Red Hat's skeletons do), spelaion-zsh
 # (~/.zshrc) and spelaion-ash (BusyBox ash, ~/.profile) for the core's tests, and
 # spelaion-follow (ash) for the app's smoke test. Each starts with no startup file of its own.
 && adduser -D -s /bin/bash spelaion-bash \
 && printf '%s\n' '[ -f ~/.bashrc ] && . ~/.bashrc' > /home/spelaion-bash/.bash_profile \
 && chown spelaion-bash:spelaion-bash /home/spelaion-bash/.bash_profile \
 && adduser -D -s /bin/zsh spelaion-zsh \
 && adduser -D -s /bin/sh spelaion-ash \
 && adduser -D -s /bin/sh spelaion-follow \
 && for user in spelaion-bash spelaion-zsh spelaion-ash spelaion-follow; do \
      echo "$user:spelaion-test" | chpasswd; done \
 && mkdir -p /etc/ssh/authorized_keys \
 # No host keys in the image: each server gets its own from ./keys (gen-keys.sh).
 && rm -f /etc/ssh/ssh_host_*

COPY sshd_bastion.conf sshd_target.conf entrypoint.sh knock.sh gate.sh /etc/spelaion/

EXPOSE 22 23 2200 2201 24241 24242/udp 24243
CMD ["/bin/sh", "/etc/spelaion/entrypoint.sh"]
