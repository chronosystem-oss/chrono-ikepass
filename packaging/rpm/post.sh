#
# chrono-ikepass
# post.sh
#
# Created by Kimiharu Miyakoshi on 2026/11/18.
# Copyright © 2003-2026 Chronosystem Co., Ltd.
# SPDX-License-Identifier: MIT OR Apache-2.0
#

systemd-sysusers /usr/lib/sysusers.d/ikepass.conf || :
getent passwd ikepass >/dev/null || useradd --system --user-group --home-dir /var/lib/ikepass \
    --no-create-home --shell /usr/sbin/nologin ikepass || :
chgrp ikepass /etc/ikepass /etc/ikepass/config.toml || :
chmod 0750 /etc/ikepass || :
chmod 0640 /etc/ikepass/config.toml || :
install -d -m 0700 -o ikepass -g ikepass /var/lib/ikepass || :
systemctl daemon-reload >/dev/null 2>&1 || :
if [ "$1" -ge 2 ]; then
    systemctl try-restart ikepass >/dev/null 2>&1 || :
fi
