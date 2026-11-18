# ikepass の利用者画面 (日本語)。キーは locales/en/ikepass.ftl と同じものを全部そろえる。
# `cargo test i18n` が 2 つの表とテンプレートを突き合わせる。

## 共通

app-title = VPN 端末の承認
sign-out = ログアウト
language = 言語
back-to-devices = 端末の一覧へ戻る
skip-to-content = 本文へ移動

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
device-open = 詳細
details = 詳細
limit-reached = 端末の上限に達しています。追加するには どれかを失効してください。
notice-disconnect-soon = 数秒後に VPN を切断します。
# 操作の後 画面の上に出す知らせ (?notice=、src/http/notice.rs)。
notice-approved = 承認しました。この端末は今から接続できます。
notice-approval-revoked = 承認を取り消しました。この端末の接続を切ります。
notice-renamed = 名前を変えました。
notice-revoked = 端末を失効しました。
notice-revoked-all = すべての端末を失効しました。
notice-admin-allowed = 端末を許可しました。
notice-admin-rejected = 端末を拒否しました。
notice-admin-revoked = 端末を失効しました。
notice-admin-disconnected = 切断を要求しました。
notice-reauth = もう一度ログインしました。まだ何も変えていません。もう一度「{ $action }」を押してください。
notice-issued = 資格情報を作りました。下の手順で端末に設定してください。
notice-rotated = 資格情報を更新しました。下の手順で端末に設定し直してください。古いものは 新しいもので接続した後に使えなくなります。
# 直前のログインが要るボタン (templates/reauth.html)。
reauth-title = この操作の前にもう一度ログインが必要です
reauth-message = 安全のため「{ $action }」の前に もう一度ログインしてください。ログインの後 元の画面に戻るので もう一度「{ $action }」を押してください。
reauth-continue = ログインし直す
reauth-cancel = 戻る
reauth-why = まだ何も変えていません。ログインは組織のログイン画面で行います。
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
revoke-approval = 承認を取り消して切断
revoke-approval-hint = 承認を取り消すと 今の接続をすぐに切ります。端末と資格情報は残るので もう一度承認すれば また接続できます。端末を使わなくなったときや なくしたときは 下の「失効」を使います。失効は元に戻せません。
approved = 承認中
approve-needed = 接続する前に承認してください。
section-approval = 接続の承認
section-device = 端末の情報
section-revoke = 端末の失効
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
android-note-optional = Android 16 では「Username (optional)」「Password (optional)」と出ますが 必ず入れてください。空のままではつながりません。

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

## 通知メール (プレーンテキスト)。変数: name (VPN の名前)・login・label・user・at・until・
## reason・nas・result・kinds・days・station・link・url。秘密を入れない。

mail-footer = { $name } ({ $url }) から送信しました。このメールには返信しないでください。
mail-device_issued-subject = [{ $name }] 新しい VPN 端末: { $label }
mail-device_issued-body =
    あなたのアカウントに VPN の端末が追加されました。

    端末: { $label }
    ログイン名: { $login }
    日時: { $at }

    心当たりがなければ 次の画面にログインして端末を失効してください (リンクを開くだけでは何も変わりません)。
    { $link }
mail-pending_admin-subject = [{ $name }] 管理者の許可待ちの端末: { $label }
mail-pending_admin-body =
    { $user } の端末 { $label } ({ $login }) が { $at } に追加され 管理者の許可を待っています。
    許可されるまで接続できません。

    { $link }
mail-device_allowed-subject = [{ $name }] 端末が許可されました: { $label }
mail-device_allowed-body =
    管理者が { $at } にあなたの端末 { $label } ({ $login }) を許可しました。
    接続するには端末の画面で承認してください。
    { $link }
mail-device_revoked-subject = [{ $name }] 端末を失効しました: { $label }
mail-device_revoked-body =
    端末 { $label } ({ $login }) を { $at } に失効しました (理由: { $reason })。この端末はもう接続できません。

    { $link }
mail-approval_created-subject = [{ $name }] 端末を承認しました: { $label }
mail-approval_created-body =
    あなたの端末 { $label } ({ $login }) を { $at } に承認しました。期限は { $until } です。

    { $link }
mail-credential_expiring-subject = [{ $name }] 資格情報の期限まであと { $days } 日: { $label }
mail-credential_expiring-body =
    あなたの端末 { $label } ({ $login }) の資格情報は { $until } に期限が切れます。
    それまでに端末の画面で更新してください。
    { $link }
mail-flag_raised-subject = [{ $name }] いつもと違う接続: { $login }
mail-flag_raised-body =
    { $login } が { $at } に { $nas } へ { $station } から接続し 承認した場所と違いました ({ $kinds })。
    警告だけで 接続は止めていません。

    { $link }
mail-dae_failed-subject = [{ $name }] 切断に失敗しました: { $login }
mail-dae_failed-body =
    { $login } の { $nas } への切断要求が { $at } に失敗しました (結果: { $result }・理由: { $reason })。
    セッションが残っているかもしれません。ゲートウェイを確認してください。

    { $link }

## 発行の確認 (発行の通知メールのリンク)

review-title = あなたの操作ですか
review-intro = あなたのアカウントに VPN の端末が追加されました。内容を確かめてください。
review-not-me = この端末に心当たりがなければ すぐに失効してください。接続中でも切断されます。
review-already-inactive = この端末はもう使えません。これ以上の操作は要りません。
review-looks-fine = 自分の操作です: 端末の画面を開く

## 管理画面

admin-link = 管理
admin-devices = 全端末
admin-sessions = 接続中のセッション
admin-audit = 監査ログ
admin-policy = 設定
admin-own-devices = 自分の端末
admin-search = 検索
admin-any = すべて
admin-filter = 絞り込む
admin-filters-toggle = 絞り込み
admin-no-results = 見つかりません。
admin-next-page = 次のページ
admin-older = 古い記録
admin-col-user = 利用者
admin-col-last-connect = 最後の接続
admin-col-nas = ゲートウェイ
admin-col-address = アドレス
admin-col-started = 接続の開始
admin-col-flags = 警告
admin-col-time = 日時
admin-col-action = 操作
admin-col-actor = 実行者
admin-col-target = 対象
admin-col-result = 結果
admin-col-ip = IP アドレス
admin-col-details = 詳細
admin-from = 開始日
admin-to = 終了日
admin-csv = CSV をダウンロード
admin-allow = 許可
admin-reject = 却下
admin-history = 履歴
admin-open-sessions = 接続中 { $n }
admin-pending-note = このページに あなたの許可を待つ端末が { $n } 台あります。
admin-revoke-hint = 失効すると端末は切断され 元に戻せません。持ち主に通知します。
admin-no-sessions = 接続中の端末はありません。
admin-disconnect = 切断
admin-disconnecting = 切断中…
admin-disconnect-hint = 切断はセッションを終えるだけです。承認が残っていれば端末はまた接続できます。止めるには端末を失効してください。
admin-policy-hint = 有効な設定です (読み取り専用)。変更は設定ファイルを直して再起動します。秘密は設定に含まれず 環境変数の名前だけを表示します。

audit-result-ok = 成功
audit-result-fail = 失敗
audit-result-reject = 拒否
audit-device = 端末
audit-reason = 理由
audit-client = 接続元
audit-class = クラス
audit-raw = すべての詳細 (JSON)
audit-repeated = 同じ拒否 ×{ $count }（{ $from }〜{ $to }）
admin-revoked = 失効
audit-action-login = サインイン
audit-action-logout = サインアウト
audit-action-login-denied = サインインを拒否
audit-action-device-issue = 端末を追加
audit-action-device-download = 設定をダウンロード
audit-action-device-allow = 管理者が端末を許可
audit-action-device-revoke = 端末を失効
audit-action-device-rename = 端末の名前を変更
audit-action-device-expire = 資格情報の期限切れ
audit-action-approval-create = 端末を承認
audit-action-approval-revoke = 承認を取り消し
audit-action-radius-accept = VPN 接続を許可
audit-action-radius-reject = VPN 接続を拒否
audit-action-session-start = VPN の接続を開始
audit-action-session-stop = VPN の接続を終了
audit-action-session-disconnect = 管理者がセッションを切断
audit-action-dae-send = ゲートウェイへの切断の要求
audit-action-flag-raise = 警告
audit-action-admin-audit_export = 監査ログを書き出し
audit-action-admin-token_create = API トークンを作成
audit-action-admin-token_revoke = API トークンを失効
audit-action-notify-give_up = 通知を断念
audit-action-system-reload = ファイルを読み直し
audit-action-keys-reseal = 端末の秘密を暗号化し直し

error-session-not-found-title = セッションが見つかりません
error-session-not-found-message = セッションが無いか すでに終わっています。
error-account-not-allowed-title = このアカウントは使えません
error-account-not-allowed-message = このアカウントではこの VPN を使えません。組織のアカウントでログインし直すか 管理者に問い合わせてください。
error-not-found-title = ページが見つかりません
error-not-found-message = そのページはありません。端末の一覧へ戻ってください。

## パスワードを入れない Windows のスクリプト ([vpn] windows_embed_secret = false)

steps-windows-nosecret-4 = スクリプトは あなたの利用者用に VPN 接続「{ $name }」を作ります。パスワードは入っていません。
steps-windows-nosecret-5 = タスク バーのネットワークのアイコン または 設定 → ネットワークとインターネット → VPN から接続します。聞かれたら 下のログイン名を入れてパスワードを貼り付け「サインイン情報を保存する」にチェックを付けます。
steps-windows-nosecret-6 = 最初の接続ができるまで このページを閉じないでください。パスワードは 1 回しか表示しません。
windows-paste = 最初の接続で次の値を入れます。パスワードはスクリプトに入っていません。
ps1-paste = パスワードを入れずに接続を作りました。タスク バーのネットワークのアイコンから接続し 聞かれたら次のログイン名を入れて 受け取り画面のパスワードを貼り付け「サインイン情報を保存する」にチェックを付けてください:
ps1-done-nosecret = 完了しました。このスクリプトにパスワードは入っていません。
