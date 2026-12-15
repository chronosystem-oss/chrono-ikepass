#
# chrono-ikepass
# preun.sh
#
# Created by Kimiharu Miyakoshi on 2026/11/18.
# Copyright © 2003-2026 Chronosystem Co., Ltd.
# SPDX-License-Identifier: MIT OR Apache-2.0
#

if [ "$1" -eq 0 ]; then
    systemctl --no-reload disable --now ikepass >/dev/null 2>&1 || :
fi
