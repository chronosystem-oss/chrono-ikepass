#
# chrono-ikepass
# postun.sh
#
# Created by Kimiharu Miyakoshi on 2026/11/18.
# Copyright © 2003-2026 Chronosystem Co., Ltd.
# SPDX-License-Identifier: MIT OR Apache-2.0
#

# The database and the keys are kept (see packaging/debian/postrm).
systemctl daemon-reload >/dev/null 2>&1 || :
