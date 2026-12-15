#!/usr/bin/env python3
#
# chrono-ikepass
# android_vpn.py
#
# Created by Kimiharu Miyakoshi on 2026/11/18.
# Copyright © 2003-2026 Chronosystem Co., Ltd.
# SPDX-License-Identifier: MIT OR Apache-2.0
#
"""Drive Android's built-in IKEv2 VPN client through Settings over adb (no app, no root).

Android has no supported command to add a VPN profile, so this taps through Settings the way a
user does (docs/design.md §7.4), reading the screen with `uiautomator dump`. It is used for the
emulator runs in docs/real-device-tests.md and is not part of `cargo test`.

Values come from the environment so nothing about a deployment is stored here:

  ANDROID_SERIAL        adb device (e.g. emulator-5554)
  IKEPASS_VPN_NAME      profile name                          [default: ikepass-test]
  IKEPASS_SERVER        server address (vpn.server_address)
  IKEPASS_LOGIN         login name (IPSec identifier and username)
  IKEPASS_SECRET        device secret (never printed)
  IKEPASS_DEVICE_JSON   instead of the three above: a file holding the JSON printed by
                        `ikepass admin device issue`

Commands:
  add            create the profile (replaces one with the same name)
  connect        connect and wait until the VPN network is up (exit 1 if it does not come up)
  disconnect     disconnect
  state          print `connected` / `disconnected` and the VPN interface address
  wait-down [s]  wait until the VPN is down (DAE), exit 1 on timeout
  ping HOST      ping through whatever routing is active (3 packets)
  fields         print the field labels of the add dialog in screen order (version differences)
  delete         forget the profile
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

SETTINGS = "com.android.settings"
TYPE_LABEL = "IKEv2/IPSec MSCHAPv2"


def adb(*args: str, check: bool = True, secret: bool = False) -> str:
    cmd = ["adb"]
    if os.environ.get("ANDROID_SERIAL"):
        cmd += ["-s", os.environ["ANDROID_SERIAL"]]
    r = subprocess.run(cmd + list(args), capture_output=True, text=True)
    if check and r.returncode != 0:
        shown = "adb shell <redacted>" if secret else " ".join(args)
        raise SystemExit(f"{shown}: exit {r.returncode}: {r.stderr.strip()}")
    return r.stdout


def sh(command: str, check: bool = True, secret: bool = False) -> str:
    return adb("shell", command, check=check, secret=secret)


def values() -> tuple[str, str, str]:
    path = os.environ.get("IKEPASS_DEVICE_JSON")
    if path:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        return d["server_address"], d["login_name"], d["secret"]
    try:
        return os.environ["IKEPASS_SERVER"], os.environ["IKEPASS_LOGIN"], os.environ["IKEPASS_SECRET"]
    except KeyError as e:
        raise SystemExit(f"set {e.args[0]} or IKEPASS_DEVICE_JSON")


def name() -> str:
    return os.environ.get("IKEPASS_VPN_NAME", "ikepass-test")


class Node:
    def __init__(self, e: ET.Element):
        self.e = e
        self.text = e.get("text", "")
        self.desc = e.get("content-desc", "")
        self.rid = e.get("resource-id", "")
        self.cls = e.get("class", "")
        m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", e.get("bounds", "[0,0][0,0]"))
        x1, y1, x2, y2 = (int(v) for v in m.groups()) if m else (0, 0, 0, 0)
        self.box = (x1, y1, x2, y2)
        self.center = ((x1 + x2) // 2, (y1 + y2) // 2)

    def __repr__(self) -> str:
        return f"<{self.cls.rsplit('.', 1)[-1]} id={self.rid} text={self.text!r} desc={self.desc!r}>"


def screen() -> list[Node]:
    for _ in range(5):
        out = sh("uiautomator dump /sdcard/ikp-ui.xml >/dev/null 2>&1; cat /sdcard/ikp-ui.xml", check=False)
        start = out.find("<?xml")
        if start >= 0:
            try:
                root = ET.fromstring(out[start:])
                return [Node(e) for e in root.iter("node")]
            except ET.ParseError:
                pass
        time.sleep(1)
    raise SystemExit("uiautomator dump failed")


def find(nodes: list[Node], *, rid: str | None = None, text: str | None = None, desc: str | None = None) -> Node | None:
    for n in nodes:
        if rid and not n.rid.endswith(rid):
            continue
        if text is not None and n.text != text:
            continue
        if desc is not None and n.desc != desc:
            continue
        return n
    return None


def wait_for(timeout: float = 15, **kw) -> Node:
    end = time.time() + timeout
    while time.time() < end:
        n = find(screen(), **kw)
        if n:
            return n
        time.sleep(0.5)
    raise SystemExit(f"not on screen: {kw}")


def tap(n: Node) -> None:
    sh(f"input tap {n.center[0]} {n.center[1]}")
    time.sleep(0.6)


def type_into(rid: str, value: str, secret: bool = False) -> None:
    """Tap an empty field of a new profile and type `value` (`input text` needs spaces as %s)."""
    tap(scroll_to(rid=rid))
    escaped = value.replace(" ", "%s")
    sh(f"input text '{escaped}'", secret=secret)
    time.sleep(0.3)


def scroll_to(**kw) -> Node:
    for _ in range(8):
        nodes = screen()
        n = find(nodes, **kw)
        if n and n.box[3] > n.box[1]:
            return n
        swipe_up(nodes)
    raise SystemExit(f"cannot scroll to {kw}")


def swipe_up(nodes: list[Node]) -> None:
    """Scroll the dialog body (it shrinks while the keyboard is up)."""
    body = find(nodes, rid="id/custom") or find(nodes, rid="android:id/content")
    x1, y1, x2, y2 = body.box if body else (0, 600, 1080, 1800)
    x = (x1 + x2) // 2
    sh(f"input swipe {x} {y1 + (y2 - y1) * 3 // 4} {x} {y1 + (y2 - y1) // 4} 300")
    time.sleep(0.5)


def open_vpn_settings() -> None:
    sh("am start -W -a android.settings.VPN_SETTINGS >/dev/null")
    time.sleep(1.5)


def profile_node(nodes: list[Node]) -> Node | None:
    return find(nodes, text=name())


def add_dialog() -> None:
    open_vpn_settings()
    nodes = screen()
    if profile_node(nodes):
        delete()
        open_vpn_settings()
        nodes = screen()
    add = find(nodes, rid="vpn_create") or find(nodes, desc="Add VPN") or find(nodes, desc="VPN を追加")
    if not add:
        raise SystemExit("no Add VPN button")
    tap(add)
    wait_for(rid="id/name")


def choose_type() -> None:
    """Android 15+ lists only the IKEv2 types and preselects MSCHAPv2; 13/14 may not."""
    nodes = screen()
    spinner = scroll_to(rid="id/type")
    current = [n for n in nodes if n.rid == "android:id/text1" and spinner.box[1] <= n.center[1] <= spinner.box[3]]
    if current and current[0].text == TYPE_LABEL:
        return
    tap(spinner)
    tap(wait_for(text=TYPE_LABEL))


def cmd_fields() -> None:
    add_dialog()
    choose_type()
    seen: list[str] = []
    for _ in range(6):
        for n in screen():
            label = n.text
            if n.cls.endswith("TextView") and label and label not in seen and not n.rid.endswith(("name", "server")):
                seen.append(label)
        swipe_up(screen())
    print("\n".join(seen))
    sh("input keyevent KEYCODE_BACK")
    sh("input keyevent KEYCODE_BACK")


def cmd_add() -> None:
    server, login, secret = values()
    add_dialog()
    type_into("id/name", name())
    choose_type()
    type_into("id/server", server)
    type_into("id/ipsec_identifier", login)
    type_into("id/username", login)
    type_into("id/password", secret, secret=True)
    sh("input keyevent KEYCODE_BACK")  # hide the keyboard
    save = find(screen(), rid="android:id/button1")
    if not save:
        raise SystemExit("no Save button")
    tap(save)
    time.sleep(1)
    if not profile_node(screen()):
        raise SystemExit("profile not in the list after saving")
    print(f"added {name()}")


def vpn_iface() -> tuple[str, str] | None:
    out = sh("ip -o -4 addr show", check=False)
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[1].startswith(("ipsec", "tun")):
            return parts[1], parts[3]
    return None


def cmd_state() -> int:
    v = vpn_iface()
    if v:
        print(f"connected {v[0]} {v[1]}")
        return 0
    print("disconnected")
    return 1


def cmd_connect(timeout: float = 40) -> int:
    open_vpn_settings()
    tap(wait_for(text=name()))
    nodes = screen()
    btn = find(nodes, rid="android:id/button1")
    if btn and btn.text.lower() in ("connect", "接続"):
        tap(btn)
    end = time.time() + timeout
    while time.time() < end:
        if vpn_iface():
            return cmd_state()
        time.sleep(1)
    print("disconnected (timeout)")
    return 1


def cmd_disconnect() -> int:
    open_vpn_settings()
    tap(wait_for(text=name()))
    btn = find(screen(), rid="android:id/button1")
    if btn and btn.text.lower() in ("disconnect", "切断"):
        tap(btn)
    time.sleep(2)
    sh("input keyevent KEYCODE_BACK", check=False)
    return 0 if not vpn_iface() else 1


def cmd_wait_down(timeout: float) -> int:
    end = time.time() + timeout
    while time.time() < end:
        if not vpn_iface():
            print("disconnected")
            return 0
        time.sleep(1)
    print("still connected")
    return 1


def delete() -> None:
    open_vpn_settings()
    n = profile_node(screen())
    if not n:
        return
    # The gear next to the entry opens the edit dialog with Forget.
    gear = None
    for c in screen():
        if c.rid.endswith("settings_button") and abs(c.center[1] - n.center[1]) < 80:
            gear = c
    tap(gear or n)
    forget = wait_for(rid="android:id/button3")
    tap(forget)
    time.sleep(1)
    confirm = find(screen(), rid="android:id/button1")
    if confirm and confirm.text.lower() in ("forget", "削除"):
        tap(confirm)


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    c = argv[0]
    if c == "add":
        cmd_add()
        return 0
    if c == "connect":
        return cmd_connect()
    if c == "disconnect":
        return cmd_disconnect()
    if c == "state":
        return cmd_state()
    if c == "wait-down":
        return cmd_wait_down(float(argv[1]) if len(argv) > 1 else 60)
    if c == "ping":
        r = subprocess.run(
            ["adb"] + (["-s", os.environ["ANDROID_SERIAL"]] if os.environ.get("ANDROID_SERIAL") else [])
            + ["shell", f"ping -c 3 -W 3 {argv[1]}"],
            text=True,
        )
        return r.returncode
    if c == "fields":
        cmd_fields()
        return 0
    if c == "delete":
        delete()
        print(f"deleted {name()}")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
