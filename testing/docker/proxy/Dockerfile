# The test proxies: SOCKS5 (Dante) on 1080 and HTTP CONNECT (tinyproxy) on 3128, both with
# the user "proxyuser" and the password "proxy-pass"; and the same two without authentication
# on 1081 and 3129; and SOCKS4/SOCKS4a without authentication on 1082 (OpenSSH's dynamic forward
# through the target, start.sh). After SpelaionDB's testing/docker/proxy.
FROM alpine:3.22

RUN apk add --no-cache dante-server tinyproxy openssh-client \
 # Dante checks SOCKS usernames and passwords against the system's.
 && adduser -D -H -s /sbin/nologin proxyuser \
 && echo 'proxyuser:proxy-pass' | chpasswd

COPY sockd.conf sockd-open.conf /etc/
COPY tinyproxy.conf tinyproxy-open.conf /etc/tinyproxy/
COPY start.sh /usr/local/bin/start-proxies

EXPOSE 1080 1081 1082 3128 3129
CMD ["/bin/sh", "/usr/local/bin/start-proxies"]
