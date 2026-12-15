# Using the VPN with Chrono IKEPass

This guide is for the people who connect. Your organisation runs ikepass at an address such
as `https://vpn.example.com`; the VPN name you see is the one your administrator chose
(here "Example VPN"). The pages are in English or Japanese (switch at the bottom of each page).

## How it works

```mermaid
flowchart LR
  A[1. Add the device once<br/>browser + sign-in] --> B[2. Install the settings<br/>profile / script / copy]
  B --> C[3. Approve the device<br/>when you start work]
  C --> D[4. Connect<br/>from the system VPN menu]
  D -- approval ends after some hours --> C
```

| Term | Meaning |
|---|---|
| Device | One phone, tablet or computer. Each has its own login name such as `alice+k7mq@vpn.example.com` and its own password |
| Approval | Permission for one device to connect for a few hours (9 by default). Approving a phone does not approve your laptop |
| Credential | The device's login name and password. Valid for months (180 days by default); renew before it ends |

You never type your organisation password into the VPN. The VPN password is a random value that
ikepass creates for the device and shows only once.

## 1. Add a device

Do this **on the device you want to connect** (the profile or script is for that device).

1. Open `https://vpn.example.com` and click **Sign in**. Sign in with your organisation account
   (you may be asked for MFA even if you were signed in already)
2. Click **Add a device**, give it a name ("Work laptop") and choose its operating system
3. Click **Create credentials**. The next page is shown **only once** and only for 10 minutes. Do
   not reload it or close it before you finish the steps for your system below

If you see "Your account is not in a group that may use the VPN", ask your administrator. If you
see "You have reached the device limit", revoke a device you no longer use first.

Right after adding a device you receive an email "[Example VPN] New VPN device: <name>". If you did not add it,
open the link in that email and revoke the device.

## 2. Install the settings

### iPhone and iPad (iOS / iPadOS 18 or later)

1. Open the page in **Safari** on the iPhone or iPad itself and tap **Download profile**; allow the download
2. Open **Settings**. Tap **Profile Downloaded** near the top (or General → VPN & Device
   Management), tap **Install** and enter the device passcode. The profile is marked "Not Signed";
   that is expected
3. Connect in **Settings → VPN**. The password is stored in the profile; you are not asked for it

### Mac (macOS 15 or later)

1. Click **Download profile**
2. Open **System Settings → General → Device Management**, double-click the downloaded profile and click **Install**
3. Delete the downloaded `.mobileconfig` file; it contains the password
4. Connect in **System Settings → VPN** (or the menu bar VPN icon)

### Windows 10 and 11

1. Click **Download install script**. The file is saved as `ikepass-<your name>.ps1` in Downloads
2. Open **Windows PowerShell** from the Start menu as your normal user (not "Run as administrator")
3. Copy the command shown on the page (it starts with `powershell -ExecutionPolicy Bypass -File`)
   and run it. It allows only this one script to run and does not change system settings
4. The script creates the VPN connection "Example VPN" for your user and connects once to store the
   password. It prints whether the password was saved
5. Delete the downloaded script; it contains the password
6. Connect from the network icon in the taskbar or **Settings → Network & internet → VPN**

If the script says the password could not be saved (for example because the device is not
approved yet), connect once by hand: enter the login name and password shown on the page and tick
**Remember my sign-in info**. Some organisations configure the script without the password; then
the page tells you to paste the password at the first connection.

### Android 13 or later

1. Open the page in the browser **on the Android device**
2. Open **Settings → Network & internet → VPN → +** (the menu path differs slightly between
   manufacturers)
3. Fill in the fields in the order the page shows. Use each **Copy** button and paste:

| Field in Settings | Value |
|---|---|
| Name | Example VPN |
| Type | IKEv2/IPSec MSCHAPv2 (choose it) |
| Server address | `vpn.example.com` (exactly; Android uses it to verify the server) |
| IPSec identifier | your login name |
| IPSec CA certificate | leave **(don't verify server)**: for IKEv2 this means "use Android's built-in certificate authorities"; the server is still verified |
| IPSec server certificate | leave **(received from server)** |
| Username | your login name. Android 16 labels it "Username (optional)": fill it in anyway |
| Password | the password (hidden; Copy works without showing it). Android 16 labels it "Password (optional)": fill it in anyway |

4. Tap **Save**, then tap the new VPN to connect
5. Clear the clipboard if your keyboard keeps a clipboard history

## 3. Approve the device

A device connects only while it is approved. When you start working:

1. Open `https://vpn.example.com/devices` in any browser (it does not have to be the device itself)
2. Click **Approve** next to the device. If you have not signed in recently, a page says you need to
   sign in again first: click **Sign in again**, sign in, and you are back on the page with a note
   asking you to click **Approve** once more. **Renew credentials** works the same way
3. The page shows "Approved. The device can connect now." and **Approved until** with the end time

When the approval ends, the device is disconnected (at the latest a few minutes later) and cannot reconnect
until you approve it again. A connection that is already up keeps its end time when you approve
again; reconnecting picks up the new end time (most systems do this by themselves).

Your administrator may require their own approval for new devices; the status then shows
**Awaiting administrator** and you get an email once it is allowed.

## 4. Connect

Use the system's VPN menu as with any VPN. While connected, all or part of your traffic goes
through your organisation's network (your administrator decides which).

## 5. Renew, rename, revoke

| Task | Where |
|---|---|
| Renew a credential (email reminders 14 and 3 days before it ends) | Devices → device → **Renew credentials** → install the new settings on that device. The new profile replaces the old one on iPhone, iPad, Mac and Windows; on Android edit or delete the old VPN entry. The old login stops working after the new one connects (or after 7 days) |
| Rename | Devices → device → **Rename** |
| Stop a device connecting now | Devices → **Cancel approval and disconnect** (on the list or the device page). The device stays; approve it again to reconnect |
| A device is lost or replaced | Devices → device → **Revoke** (cannot be undone). Then remove the VPN from the device if you still have it |
| Several devices lost, or you suspect misuse | Devices → **Revoke all devices** from another browser, and tell your administrator |

## 6. When something goes wrong

| What you see | What to do |
|---|---|
| The VPN fails right away with an authentication error | The device is probably not approved, or the approval ended: approve it (section 3). If it still fails, the profile may be from an old credential: renew |
| iPhone / Mac: "The VPN server did not respond" | Check the internet connection; try another network (some guest Wi-Fi blocks VPN) |
| Windows: an error about the server certificate (for example 13801) | The server certificate was not accepted; tell your administrator. Other authentication errors: approve the device first |
| Android: you mistyped a field | Edit the VPN entry; the values are on the page only once, so if you closed it, renew the credential |
| The setup page says the link was already used or expired | Each page works once for 10 minutes. Go to Devices and renew the credential to get a new one |
| You get an email about a device you did not add | Open the link in the email and revoke it, then tell your administrator |
