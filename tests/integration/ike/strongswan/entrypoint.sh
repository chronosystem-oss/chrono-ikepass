#!/bin/sh
# Runs charon in the foreground (logs on stderr) and loads /etc/swanctl once vici is up.
set -eu
/usr/libexec/strongswan/charon &
pid=$!
i=0
while [ ! -S /run/strongswan/charon.vici ] && [ $i -lt 100 ]; do
    sleep 0.1
    i=$((i + 1))
done
swanctl --load-all --noprompt
wait $pid
