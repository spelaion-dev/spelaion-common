#!/bin/sh
# The knock host's port 22 (ROLE=knock), one run per connection: lets it through to sshd when
# the last three knocks were 1, 2 and 3 in that order, the last of them less than 30 s ago, and
# forgets them, so the next connection needs the sequence again. Any other connection is closed
# before sshd sees it.
last=$(tail -n 3 /tmp/knocks 2>/dev/null)
order=$(echo "$last" | awk '{ printf "%s ", $1 }')
when=$(echo "$last" | tail -n 1 | awk '{ print $2 }')
if [ "$order" = "1 2 3 " ] && [ $(( $(date +%s) - ${when:-0} )) -le 30 ]; then
  : > /tmp/knocks
  exec socat STDIO TCP:127.0.0.1:2222
fi
exit 0
