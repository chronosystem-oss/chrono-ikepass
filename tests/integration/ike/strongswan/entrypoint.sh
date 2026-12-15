#!/bin/sh
#
# chrono-ikepass
# entrypoint.sh
#
# Created by Kimiharu Miyakoshi on 2026/11/18.
# Copyright © 2003-2026 Chronosystem Co., Ltd.
# SPDX-License-Identifier: MIT OR Apache-2.0
#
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
