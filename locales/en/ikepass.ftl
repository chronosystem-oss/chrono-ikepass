# ikepass user interface (English). Every key must also exist in locales/ja/ikepass.ftl;
# `cargo test i18n` checks both catalogues against each other and against the templates.

## Layout

app-title = VPN device approval
sign-out = Sign out
language = Language
back-to-devices = Back to your devices
skip-to-content = Skip to content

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
device-open = Details
details = Details
limit-reached = You have reached the device limit. Revoke a device to add another.
notice-disconnect-soon = The VPN will be disconnected in a few seconds.
# Notices at the top of a page after an action (?notice=, src/http/notice.rs).
notice-approved = Approved. The device can connect now.
notice-approval-revoked = Approval cancelled. The device's connection is being closed.
notice-renamed = Renamed.
notice-revoked = Device revoked.
notice-revoked-all = All devices revoked.
notice-admin-allowed = Device allowed.
notice-admin-rejected = Device rejected.
notice-admin-revoked = Device revoked.
notice-admin-disconnected = Disconnect requested.
notice-reauth = You signed in again. Nothing has changed yet: press "{ $action }" once more.
notice-issued = Credentials created. Set up the device with the steps below.
notice-rotated = Credentials renewed. Set up the device again with the steps below. The old login stops working after the new one connects.
# A button that needs a recent sign-in (templates/reauth.html).
reauth-title = Sign in again first
reauth-message = For your security, "{ $action }" needs a recent sign-in. Sign in again; you come back to the page you were on and press "{ $action }" once more.
reauth-continue = Sign in again
reauth-cancel = Back
reauth-why = Nothing has been changed yet. You sign in on your organisation's sign-in page.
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
revoke-approval = Cancel approval and disconnect
revoke-approval-hint = Cancelling the approval disconnects the device now. The device and its credentials stay, so you can approve it again to reconnect. If you no longer use the device or lost it, use Revoke below instead; revoking cannot be undone.
approved = Approved
approve-needed = Approve the device before connecting.
section-approval = Connection approval
section-device = Device details
section-revoke = Revoke this device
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
android-note-optional = Android 16 labels this field “(optional)”. Fill it in anyway: the connection fails without it.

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

## Notification emails (plain text). Variables: name (VPN name), login, label, user, at,
## until, reason, nas, result, kinds, days, station, link, url. Never put secrets here.

mail-footer = Sent by { $name } ({ $url }). Do not reply to this message.
mail-device_issued-subject = [{ $name }] New VPN device: { $label }
mail-device_issued-body =
    A VPN device was added to your account.

    Device: { $label }
    Login name: { $login }
    Time: { $at }

    If this was not you, sign in and revoke the device here (opening the link alone changes nothing):
    { $link }
mail-pending_admin-subject = [{ $name }] Device awaiting administrator approval: { $label }
mail-pending_admin-body =
    The device { $label } ({ $login }) of { $user } was added at { $at } and waits for an administrator to allow it.
    It cannot connect until then.

    { $link }
mail-device_allowed-subject = [{ $name }] Device allowed: { $label }
mail-device_allowed-body =
    An administrator allowed your device { $label } ({ $login }) at { $at }.
    Approve it on the device page to connect:
    { $link }
mail-device_revoked-subject = [{ $name }] Device revoked: { $label }
mail-device_revoked-body =
    The device { $label } ({ $login }) was revoked at { $at } (reason: { $reason }). It can no longer connect.

    { $link }
mail-approval_created-subject = [{ $name }] Device approved: { $label }
mail-approval_created-body =
    Your device { $label } ({ $login }) was approved at { $at } until { $until }.

    { $link }
mail-credential_expiring-subject = [{ $name }] Credentials expire in { $days } days: { $label }
mail-credential_expiring-body =
    The credentials of your device { $label } ({ $login }) expire on { $until }.
    Renew them on the device page before then:
    { $link }
mail-flag_raised-subject = [{ $name }] Unusual connection: { $login }
mail-flag_raised-body =
    { $login } connected from { $station } through { $nas } at { $at }, and it differs from where the device was approved ({ $kinds }).
    This is only a warning; the connection was not blocked.

    { $link }
mail-dae_failed-subject = [{ $name }] Disconnect failed: { $login }
mail-dae_failed-body =
    The disconnect request for { $login } to { $nas } failed at { $at } (result: { $result }, reason: { $reason }).
    The session may still be connected. Check the gateway.

    { $link }

## Issuance check (link in the issuance email)

review-title = Was this you?
review-intro = A VPN device was added to your account. Check the details below.
review-not-me = If you did not add this device, revoke it now. It is disconnected at once.
review-already-inactive = This device is no longer active. Nothing else to do.
review-looks-fine = It was me: open the device page

## Admin pages

admin-link = Administration
admin-devices = All devices
admin-sessions = Connected sessions
admin-audit = Audit log
admin-policy = Configuration
admin-own-devices = My devices
admin-search = Search
admin-any = Any
admin-filter = Filter
admin-filters-toggle = Filters
admin-no-results = Nothing found.
admin-next-page = Next page
admin-older = Older entries
admin-col-user = User
admin-col-last-connect = Last connected
admin-col-nas = Gateway
admin-col-address = Address
admin-col-started = Connected since
admin-col-flags = Flags
admin-col-time = Time
admin-col-action = Action
admin-col-actor = Actor
admin-col-target = Target
admin-col-result = Result
admin-col-ip = IP address
admin-col-details = Details
admin-from = From
admin-to = To
admin-csv = Download CSV
admin-allow = Allow
admin-reject = Reject
admin-history = History
admin-open-sessions = { $n } connected
admin-pending-note = { $n } device(s) on this page await your approval.
admin-revoke-hint = Revoking disconnects the device and cannot be undone. The owner is notified.
admin-no-sessions = No device is connected.
admin-disconnect = Disconnect
admin-disconnecting = Disconnecting…
admin-disconnect-hint = Disconnecting ends the session only; the device may connect again while it is approved. Revoke the device to keep it out.
admin-policy-hint = The configuration in effect, read only. Change it in the configuration file and restart. Secrets are not part of the configuration; only the names of their environment variables are shown.

audit-result-ok = OK
audit-result-fail = Failed
audit-result-reject = Refused
audit-device = Device
audit-reason = Reason
audit-client = Client address
audit-class = Class
audit-raw = All details (JSON)
audit-repeated = Same rejection ×{ $count } ({ $from } – { $to })
admin-revoked = Revoked
audit-action-login = Signed in
audit-action-logout = Signed out
audit-action-login-denied = Sign-in refused
audit-action-device-issue = Device added
audit-action-device-download = Settings downloaded
audit-action-device-allow = Device allowed by an administrator
audit-action-device-revoke = Device revoked
audit-action-device-rename = Device renamed
audit-action-device-expire = Device credential expired
audit-action-approval-create = Device approved
audit-action-approval-revoke = Approval cancelled
audit-action-radius-accept = VPN connection accepted
audit-action-radius-reject = VPN connection refused
audit-action-session-start = VPN session started
audit-action-session-stop = VPN session ended
audit-action-session-disconnect = Session disconnected by an administrator
audit-action-dae-send = Disconnect request to the gateway
audit-action-flag-raise = Warning raised
audit-action-admin-audit_export = Audit log exported
audit-action-admin-token_create = API token created
audit-action-admin-token_revoke = API token revoked
audit-action-notify-give_up = Notification given up
audit-action-system-reload = Files reloaded
audit-action-keys-reseal = Device secrets re-encrypted

error-session-not-found-title = Session not found
error-session-not-found-message = The session does not exist or has already ended.
error-account-not-allowed-title = Account not allowed
error-account-not-allowed-message = This account may not use this VPN. Sign in with your organisation account, or ask your administrator.
error-not-found-title = Page not found
error-not-found-message = There is no such page. Go back to your devices.

## Windows script without the password ([vpn] windows_embed_secret = false)

steps-windows-nosecret-4 = The script creates the VPN connection “{ $name }” for your user. It does not contain your password.
steps-windows-nosecret-5 = Connect from the network icon in the taskbar or Settings → Network & internet → VPN. When Windows asks, enter the login name and paste the password below, and tick “Remember my sign-in info”.
steps-windows-nosecret-6 = Keep this page open until the first connection works: the password is shown only once.
windows-paste = Enter these values at the first connection. The password is not in the script.
ps1-paste = The connection was created without the password. Connect from the network icon in the taskbar; when asked, enter this login name and paste the password from the pickup page, and tick “Remember my sign-in info”:
ps1-done-nosecret = Done. This script contains no password.
