# ikepass user interface (English). Every key must also exist in locales/ja/ikepass.ftl;
# `cargo test i18n` checks both catalogues against each other and against the templates.

## Layout

app-title = VPN device approval
sign-out = Sign out
language = Language
back-to-devices = Back to your devices

## Start page

index-title = VPN device approval
index-message = Sign in with your organisation account to register this device for VPN access.
sign-in = Sign in

## Device list and detail

devices = Your devices
new-device = Add a device
no-devices = No devices yet.
col-name = Name
col-os = OS
col-status = Status
col-login = Login name
col-expires = Credential expires
col-approval = Approved until
details = Details
limit-reached = You have reached the device limit. Revoke a device to add another.
no-class = Your account is not in a group that may use the VPN. Ask your administrator.
rename = Rename
revoke = Revoke
revoke-confirm = Revoking disconnects the device and cannot be undone.
revoke-all = Revoke all devices
revoke-all-hint = Lost a device? Revoke everything and add your devices again.
rotate = Renew credentials
rotate-hint = Creates a new login for this device. The old one stops working after the new one connects.
created = Created
replaces = Replaces
none = -
approve = Approve
extend-approval = Approve again
approve-hint = Approving lets this device connect for the next hours. You will be asked to sign in again. A connection that is already up keeps its current end time.
revoke-approval = End approval and disconnect
not-approved = Not approved
remaining = left: { $time }
duration-hm = { $h }h { $m }m
duration-m = { $m }m
duration-lt1m = <1m

status-active = Active
status-pending_admin = Awaiting administrator
status-revoked = Revoked
status-expired = Expired
status-unknown = Unknown

os-ios = iPhone (iOS)
os-ipados = iPad (iPadOS)
os-macos = Mac (macOS)
os-windows = Windows
os-android = Android
os-other = Other

## Issuance

issue-title = Add a device
issue-intro = Open this page on the device you want to connect. The password is shown only once.
label = Device name
os = Operating system
os-hint = Choose the system of the device that will connect. The next page shows how to set it up.
issue-submit = Create credentials

## Pickup (shown once)

pickup-title = Your VPN credentials
pickup-once = This page is shown only once. Do not reload it. Finish the steps below now.
steps-title = Steps
values-title = Connection values
server = Server
remote-id = Remote ID
login-name = Login name
secret = Password
show = Show
copy = Copy
copied = Copied
download-profile = Download profile
download-script = Download install script
manual-hint = Enter these values in the built-in IKEv2 VPN settings (EAP-MSCHAPv2).
secret-hint = The password is hidden. Copy works without showing it.

steps-ios-1 = Open this page in Safari on the iPhone or iPad itself and tap “{ download-profile }”. Allow the download.
steps-ios-2 = Open Settings. Tap “Profile Downloaded” near the top (or General → VPN & Device Management) and tap Install. Enter the device passcode.
steps-ios-3 = Connect in Settings → VPN. The password is already saved in the profile.
steps-ios-4 = Renewing later? Installing the new profile replaces this one.

steps-macos-1 = Click “{ download-profile }”.
steps-macos-2 = Open System Settings → General → Device Management (macOS 15 and later) or Privacy & Security → Profiles (macOS 13 and 14). Double-click the downloaded profile and click Install.
steps-macos-3 = Delete the downloaded .mobileconfig file. It contains the password.
steps-macos-4 = Connect in System Settings → VPN.

steps-windows-1 = Click “{ download-script }”. The file is saved as { $file }.
steps-windows-2 = Open Windows PowerShell from the Start menu as your normal user (not as administrator).
steps-windows-3 = Run the command below. It allows only this one script to run; the system policy is not changed.
steps-windows-4 = The script creates the VPN connection “{ $name }” for your user and connects once to save the password.
steps-windows-5 = Delete the downloaded script. It contains the password.
steps-windows-6 = Connect from the network icon in the taskbar or Settings → Network & internet → VPN.
windows-command = Command
windows-fallback = If the script says the password could not be saved, enter the login name and password below when you connect for the first time and tick “Remember my sign-in info”.

steps-other-1 = Enter the values below in the IKEv2 VPN settings of your device. Use EAP-MSCHAPv2 (user name and password) and verify the server certificate against the system's certificate authorities.

## Android copy screen (design §7.4). Field names are the ones Android's Settings app shows
## (AOSP Settings, Android 13 to 16). Manufacturers may word them differently.

android-intro = Open Settings → Network & internet → VPN → + (Add VPN) and fill in the fields in this order. Copy each value with its button and paste it.
android-col-field = Field in Settings
android-col-value = Value
android-field-name = Name
android-field-type = Type
android-field-server = Server address
android-field-identifier = IPSec identifier
android-field-ca = IPSec CA certificate
android-field-server-cert = IPSec server certificate
android-field-username = Username
android-field-password = Password
android-value-ca = (don’t verify server)
android-value-server-cert = (received from server)
android-select = Select
android-keep-default = Leave as is
android-note-type = Android 13 and 14 list old types (PPTP, L2TP) only for profiles that already use them. Android 15 and later offer only IKEv2 types.
android-note-server = Android uses the server address to identify the server, so type it exactly.
android-note-ca = For IKEv2 this setting means “use the certificate authorities built into Android”. The server certificate is still verified (it is issued by a public authority such as Let’s Encrypt).
android-note-save = Tap Save, then tap the new VPN to connect.
android-note-vendor = Samsung and other manufacturers may name or order the fields slightly differently.

## Language switch

lang-ja = 日本語
lang-en = English

## Error pages

error-code = Error code
correlation = Reference
try-again = Continue

error-auth-required-title = Sign-in required
error-auth-required-message = Please sign in to continue.
error-fresh-auth-required-title = Re-authentication required
error-fresh-auth-required-message = This action needs a recent sign-in. Sign in again and retry.
error-forbidden-title = Not allowed
error-forbidden-message = You are not allowed to do this.
error-csrf-title = Request rejected
error-csrf-message = The request could not be verified. Reload the page and try again.
error-device-not-found-title = Device not found
error-device-not-found-message = The device does not exist.
error-device-limit-title = Device limit reached
error-device-limit-message = Revoke a device before adding another.
error-device-not-active-title = Device not active
error-device-not-active-message = The device is revoked, expired or awaiting approval.
error-token-used-title = Already used
error-token-used-message = This link has already been used. Credentials are shown only once.
error-token-expired-title = Link expired
error-token-expired-message = This link has expired. Add the device again.
error-idempotency-conflict-title = Conflicting request
error-idempotency-conflict-message = This form was already submitted with other values.
error-rate-limited-title = Too many requests
error-rate-limited-message = Please wait a moment and try again.
error-internal-title = Something went wrong
error-internal-message = An internal error occurred.
error-bad-request-title = Invalid input
error-bad-request-message = Please check the form and try again.
error-no-vpn-class-title = No VPN access
error-no-vpn-class-message = Your account is not in a group that may use the VPN. Ask your administrator.
error-login-name-unavailable-title = Login name unavailable
error-login-name-unavailable-message = A VPN login name could not be assigned to your account. Ask your administrator.
error-unavailable-title = Temporarily unavailable
error-unavailable-message = Sign-in is not available right now.

## Profile texts (inside the generated files)

profile-description = VPN settings for { $login }. Installing a renewed profile replaces this one.
ps1-not-windows = This script must run in Windows PowerShell on Windows 10 or 11.
ps1-creating = Creating the VPN connection for the current user...
ps1-saving = Connecting once to save the password...
ps1-saved = The password was saved.
ps1-not-saved = The connection was created, but connecting failed, so the password may not be saved. Is this device approved? Approve it and run the script again, or enter the password when you first connect.
ps1-done = Done. Delete this script file now; it contains the password.
