# ikepass の利用者画面 (日本語)。キーは locales/en/ikepass.ftl と同じものを全部そろえる。
# `cargo test i18n` が 2 つの表とテンプレートを突き合わせる。

## 共通

app-title = VPN 端末の承認
sign-out = ログアウト
language = 言語
back-to-devices = 端末の一覧へ戻る

## 最初の画面

index-title = VPN 端末の承認
index-message = 組織のアカウントでログインし この端末の VPN 接続を登録します。
sign-in = ログイン

## 端末の一覧と詳細

devices = あなたの端末
new-device = 端末を追加
no-devices = 端末はまだありません。
col-name = 名前
col-os = OS
col-status = 状態
col-login = ログイン名
col-expires = 資格情報の期限
col-approval = 承認の終わり
details = 詳細
limit-reached = 端末の上限に達しています。追加するには どれかを失効してください。
no-class = あなたのアカウントは VPN を使えるグループに入っていません。管理者に問い合わせてください。
rename = 名前を変える
revoke = 失効
revoke-confirm = 失効すると接続は切れ 元に戻せません。
revoke-all = すべての端末を失効
revoke-all-hint = 端末をなくしたときは すべて失効してから 端末を追加し直してください。
rotate = 資格情報を更新
rotate-hint = この端末に新しいログイン名を作ります。古いものは 新しいもので接続した後に使えなくなります。
created = 作成
replaces = 置き換え元
none = -
approve = 承認
extend-approval = もう一度承認
approve-hint = 承認すると この端末はこれから数時間 接続できます。もう一度ログインを求められます。接続中のものは 今の終わりの時刻のままです。
revoke-approval = 承認を終えて切断
not-approved = 未承認
remaining = 残り { $time }
duration-hm = { $h } 時間 { $m } 分
duration-m = { $m } 分
duration-lt1m = 1 分未満

status-active = 有効
status-pending_admin = 管理者の許可待ち
status-revoked = 失効
status-expired = 期限切れ
status-unknown = 不明

os-ios = iPhone (iOS)
os-ipados = iPad (iPadOS)
os-macos = Mac (macOS)
os-windows = Windows
os-android = Android
os-other = その他

## 発行

issue-title = 端末を追加
issue-intro = 接続したい端末でこの画面を開いてください。パスワードは 1 回だけ表示します。
label = 端末の名前
os = OS
os-hint = 接続する端末の OS を選んでください。次の画面に設定の手順を出します。
issue-submit = 資格情報を作る

## 受け取り (1 回だけ)

pickup-title = VPN の資格情報
pickup-once = この画面は 1 回だけ表示します。再読み込みしないでください。下の手順を今すぐ済ませてください。
steps-title = 手順
values-title = 接続の値
server = サーバー
remote-id = リモート ID
login-name = ログイン名
secret = パスワード
show = 表示
copy = コピー
copied = コピーしました
download-profile = プロファイルをダウンロード
download-script = 設定スクリプトをダウンロード
manual-hint = OS 標準の IKEv2 VPN の設定 (EAP-MSCHAPv2) に 次の値を入れてください。
secret-hint = パスワードは伏せてあります。伏せたままでもコピーできます。

steps-ios-1 = iPhone / iPad 自身の Safari でこの画面を開き「{ download-profile }」を押します。ダウンロードを許可します。
steps-ios-2 = 設定アプリを開き 上の「プロファイルがダウンロードされました」(または 一般 → VPN とデバイス管理) から インストールを押します。パスコードを入れます。
steps-ios-3 = 設定 → VPN で接続します。パスワードはプロファイルに入っています。
steps-ios-4 = 後で更新したときは 新しいプロファイルを入れると これと置き換わります。

steps-macos-1 = 「{ download-profile }」を押します。
steps-macos-2 = システム設定 → 一般 → デバイス管理 (macOS 15 以降) または プライバシーとセキュリティ → プロファイル (macOS 13・14) を開き ダウンロードしたプロファイルをダブルクリックして インストールを押します。
steps-macos-3 = ダウンロードした .mobileconfig のファイルを削除します。パスワードが入っています。
steps-macos-4 = システム設定 → VPN で接続します。

steps-windows-1 = 「{ download-script }」を押します。ファイル名は { $file } です。
steps-windows-2 = スタート メニューから Windows PowerShell を ふだんの利用者のまま (管理者ではなく) 開きます。
steps-windows-3 = 下のコマンドを実行します。このスクリプト 1 つだけの実行を許すもので PC の設定は変えません。
steps-windows-4 = スクリプトは あなたの利用者用に VPN 接続「{ $name }」を作り パスワードを保存するため 1 回接続します。
steps-windows-5 = ダウンロードしたスクリプトを削除します。パスワードが入っています。
steps-windows-6 = タスク バーのネットワークのアイコン または 設定 → ネットワークとインターネット → VPN から接続します。
windows-command = コマンド
windows-fallback = スクリプトが「パスワードを保存できなかった」と表示したときは 最初の接続で 下のログイン名とパスワードを入れ「サインイン情報を保存する」にチェックを付けてください。

steps-other-1 = 端末の IKEv2 VPN の設定に 下の値を入れてください。認証は EAP-MSCHAPv2 (ユーザー名とパスワード)。サーバー証明書は OS が信頼する認証局で検証します。

## Android のコピー画面 (設計 §7.4)。欄の名前は Android の設定アプリ (AOSP・Android 13〜16) の表示。
## メーカーによって言い回しが違うことがある。

android-intro = 設定 → ネットワークとインターネット → VPN → + (VPN を追加) を開き 次の順に欄を埋めます。値は横のボタンでコピーして貼り付けます。
android-col-field = 設定アプリの欄
android-col-value = 値
android-field-name = 名前
android-field-type = タイプ
android-field-server = サーバー アドレス
android-field-identifier = IPSec ID
android-field-ca = IPSec CA 証明書
android-field-server-cert = IPSecサーバー証明書
android-field-username = ユーザー名
android-field-password = パスワード
android-value-ca = （サーバーを確認しない）
android-value-server-cert = （サーバーから受信）
android-select = 選ぶ
android-keep-default = そのまま
android-note-type = Android 13・14 は 古い種類 (PPTP・L2TP) を すでにその種類を使っている設定にだけ出します。Android 15 以降は IKEv2 の種類だけです。
android-note-server = Android はサーバー アドレスでサーバーを確かめるので そのまま正確に入れてください。
android-note-ca = IKEv2 ではこの選択は「Android に入っている認証局を使う」という意味です。サーバー証明書は検証されます (Let’s Encrypt などの公的な認証局が発行)。
android-note-save = 保存を押し 作った VPN を押すと接続します。
android-note-vendor = Samsung などのメーカーでは 欄の名前や順序が少し違うことがあります。

## 言語の切り替え

lang-ja = 日本語
lang-en = English

## エラー画面

error-code = エラー コード
correlation = 問い合わせ番号
try-again = 続ける

error-auth-required-title = ログインが必要です
error-auth-required-message = 続けるにはログインしてください。
error-fresh-auth-required-title = もう一度ログインが必要です
error-fresh-auth-required-message = この操作には直前のログインが必要です。ログインし直してから もう一度試してください。
error-forbidden-title = 許可されていません
error-forbidden-message = この操作は許可されていません。
error-csrf-title = 要求を受け付けられません
error-csrf-message = 要求を確かめられませんでした。画面を読み込み直して もう一度試してください。
error-device-not-found-title = 端末が見つかりません
error-device-not-found-message = その端末はありません。
error-device-limit-title = 端末の上限です
error-device-limit-message = 追加する前に どれかの端末を失効してください。
error-device-not-active-title = 端末が有効ではありません
error-device-not-active-message = 端末は失効・期限切れ・許可待ちのどれかです。
error-token-used-title = 使用済みです
error-token-used-message = このリンクは使用済みです。資格情報は 1 回だけ表示します。
error-token-expired-title = リンクの期限切れ
error-token-expired-message = このリンクは期限が切れています。端末を追加し直してください。
error-idempotency-conflict-title = 要求が食い違っています
error-idempotency-conflict-message = このフォームは別の値で送信済みです。
error-rate-limited-title = 要求が多すぎます
error-rate-limited-message = 少し待ってから もう一度試してください。
error-internal-title = 問題が起きました
error-internal-message = 内部でエラーが起きました。
error-bad-request-title = 入力が正しくありません
error-bad-request-message = フォームを確かめて もう一度試してください。
error-no-vpn-class-title = VPN を使えません
error-no-vpn-class-message = あなたのアカウントは VPN を使えるグループに入っていません。管理者に問い合わせてください。
error-login-name-unavailable-title = ログイン名を割り当てられません
error-login-name-unavailable-message = あなたのアカウントに VPN のログイン名を割り当てられませんでした。管理者に問い合わせてください。
error-unavailable-title = 一時的に使えません
error-unavailable-message = 今はログインできません。

## プロファイルの中の文言 (生成するファイルに入る)

profile-description = { $login } の VPN の設定。更新したプロファイルを入れると これと置き換わります。
ps1-not-windows = このスクリプトは Windows 10 / 11 の Windows PowerShell で実行してください。
ps1-creating = 現在の利用者の VPN 接続を作っています...
ps1-saving = パスワードを保存するため 1 回接続しています...
ps1-saved = パスワードを保存しました。
ps1-not-saved = 接続は作りましたが 接続に失敗したため パスワードを保存できていない可能性があります。この端末は承認済みですか。承認してからもう一度スクリプトを実行するか 最初の接続でパスワードを入れてください。
ps1-done = 完了しました。このスクリプトのファイルを今すぐ削除してください。パスワードが入っています。
