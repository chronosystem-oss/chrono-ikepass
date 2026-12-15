# 開発メモ

各段階 (M0〜M5) で決めたこと・設計書からの差・先送りした項目。設計の正本は design.md。

## M0

### 構成

| 項目 | 決定 | 理由 |
|---|---|---|
| crate | 単一 crate (lib + bin) | M0 の規模では workspace の分割に利点がない。結合テストは lib を直接使う |
| 非同期 | tokio | |
| HTTP | axum 0.8 + axum-server 0.9 | axum-server で平文と rustls の両方を同じ形で起動し Handle で段階停止できる |
| TLS | rustls 0.23 (ring)・TLS 1.2 / 1.3 | aws-lc-rs は C / cmake のビルドが要り musl 静的リンクが重い。OpenSSL は deny.toml で禁止 |
| DB | sqlx 0.9 + SQLite 同梱 (`sqlite-bundled`) | `load-extension` を入れないため `sqlite` ではなく `sqlite-bundled` を選んだ |
| 設定 | figment 0.10 (TOML) + 自前の環境変数の上書き | 環境変数を `EnvMap` で渡し テストでプロセスの環境を書き換えない (edition 2024 で set_var は unsafe) |
| 環境変数の型 | スカラーは文字列のまま渡し `extract_lossy` で数値・真偽に直す。`[a, b]` は配列 | `12345` を文字列の項目にも入れられるようにするため。副作用で TOML の `"9"` も数値として通る |
| テンプレート | askama 0.16 | |
| メトリクス | metrics 0.24 + metrics-exporter-prometheus 0.18 (HTTP 機能なし) | 公開は自前の metrics リスナー |
| 乱数 | getrandom 0.4 を直接 | 棄却法は自前で数行。rand は不要 |
| AEAD / ハッシュ | aes-gcm 0.11・md4 0.11・sha2 0.11 | |
| 秘密 | secrecy 0.10・zeroize 1.9 | |
| systemd | sd-notify 0.5 | `Type=notify` に READY=1 / STOPPING=1 を送る |
| MSRV | 1.100 | 2026-12 に 1.95 から引き上げ。toolchain は rust-toolchain.toml で 1.100.1 |

### データの形

| 項目 | 決定 | 理由 |
|---|---|---|
| ID | UUIDv7 を 16 byte の BLOB | 時刻順で並び 索引が小さい。PostgreSQL では uuid 型に対応させる |
| 時刻 | INTEGER の Unix ミリ秒 (UTC) | SQLite の TEXT 時刻は書式揺れで並びが崩れる。PostgreSQL の BIGINT にそのまま移せる |
| JSON | TEXT に JSON (`groups`・`amr`・`details`・`flags` など) | |
| マイグレーション | migrations/sqlite/ | PostgreSQL 用は migrations/postgres/ を別に置く想定 |
| audit_log の主キー | `seq INTEGER AUTOINCREMENT` (設計の `id`) | ハッシュ連鎖の順序を一意に決めるため |
| audit_log の更新 | トリガで UPDATE を禁止。DELETE は保持期間の掃除のため許す | |
| 状態・OS | CHECK 制約で列挙値に限る | |
| 追加した列・表 | `devices.suffix`・`approvals.vpn_class`・`download_tokens.payload_ct / payload_nonce / key_id / created_at`・`outbox.recipient`・`idempotency_keys.request_sha256`・`health_probe` | 接尾辞の一意性 (利用者内)・承認時の Class の記録・受け取り画面まで秘密を暗号化して保つ場所・冪等キーの内容の照合・/readyz の書き込み確認 |
| 列名 | `idempotency_keys.key` → `idem_key` | `key` は SQL で予約語になりやすい |

### 設計書との差

| 項目 | 設計書 | M0 | 理由 |
|---|---|---|---|
| AES-GCM の AAD | `device_id \|\| login_name \|\| key_id` | 各可変長部分の前に 2 byte の長さを付ける | 単純な連結は `ab`+`c` と `a`+`bc` を区別できない |
| `[tls]` | 例に mode なし | `mode = "rustls" \| "proxy"`・`trusted_proxies` を追加 | 依頼の範囲。proxy は trusted_proxies 必須・0.0.0.0/0 は不可 |
| `[internal_tls]` | 常にある | 省略可。省略時は平文で ループバック以外は設定エラー | 内部 API を誤って平文で公開しない |
| `[crypto]` | key_file | `keys_env` (環境変数 `id=base64:...,id2=...`) も可 | 設計 §5.3 の「環境変数」の置き場 |
| `[oidc]` | 必須 | M0 では省略可 | M1 まで使わない。/readyz は not_configured と出し 準備の判定に含めない |
| `[radius]` | token_env | `username` (既定 freeradius) を追加 | rlm_rest の Basic のユーザー名も照合する |
| `[log]` | なし | `format = text \| json`・`level` を追加 | RUST_LOG があればそちらが勝つ |
| `[retention]` | audit・sessions | devices・approvals も追加 | 設計 §5.5 の表に合わせた |
| `server.shutdown_grace_secs` | なし | 追加 (既定 10) | 段階停止の待ち時間 |
| `storage` | url | `auto_migrate`・`busy_timeout_ms`・`max_connections` を追加 | auto_migrate = false で未適用なら起動しない |
| notify の既定 | §6.1 の例 | §8.6 の表の既定 | 例は設定例・表が既定と読んだ (推測) |
| systemd | §6.2 | `RestartPreventExitStatus=78`・`UMask=0077`・`CapabilityBoundingSet`・`TimeoutStopSec` を追加 | 設定不正 (終了コード 78) で再起動を繰り返さない |
| 鍵ファイルの権限 | 0400 | other に権限があれば起動しない・group に権限があれば警告 | |

### 検証の範囲 (config check / 起動時)

- 不明なキーは全セクションで拒否 (環境変数の上書きも同じ)
- エラーはまとめて全部出す。`config check` は TLS の証明書と鍵も読み込む
- 範囲: approval_hours 1..=24・credential_days 1..=730・rotation_grace_days 0..=90 かつ credential_days 未満・max_devices_per_user 1..=20・max_age 0..=86400・retention 1..=3650
- public_url は https・パスなし (`__Host-` cookie のため)
- 3 つのリスナーのポートの衝突
- class_map: Class は `[A-Za-z0-9:._-]{1,64}`・同じ idp_group の重複は不可
- nas: name / nas_identifier の重複不可・dae_address は具体的なアドレスとポート
- 秘密の最小長: RADIUS トークン 32・DAE 16・Webhook 16 文字
- 警告で止めないもの: metrics がループバック以外・class_map と default_class が両方空・SMTP 未設定

### ログと秘密

- HTTP のログとメトリクスは経路の型 (`/p/{token}` の形) だけを使い 生の URI を出さない
- 秘密を持つ型 (`DeviceSecret`・`NtHash`・`Keyring`・`Secrets`・`EnvMap`) の Debug は値を出さない。テストで確認
- メトリクスのラベルに利用者名・IP を入れない

### 先送り

| 項目 | 時期 |
|---|---|
| OIDC discovery と /readyz への反映 | M1 |
| 内部 API の本体 (authorize / post-auth / accounting) | M2 |
| SIGHUP での証明書の再読込 (§6.4) | M1 以降 |
| レート制限・CSRF・セッション cookie | M1 |
| fluent による i18n (M0 は仮の文字列表) | M4 |
| sqlx のオフラインのクエリ検査 (`query!`) | クエリを書き始める M1。M0 は `query()` のみ |
| PostgreSQL | 後続 (N-14) |
| aarch64 musl の CI・コンテナのビルドと公開 | M6 |
| `ikepass keys rotate`・`audit verify`・`admin token create` | M5 |

### 既知の注意

- RUSTSEC-2026-0459 (SQLite < 3.54 の -wal 細工): sqlx-sqlite 0.9.0 が libsqlite3-sys < 0.38 に固定しており 修正版に上げられない。ikepass は自分の DB しか開かないため deny.toml で理由付きで除外した。sqlx が上げたら外す
- RUSTSEC-2026-0374 (basic-toml の保守終了): askama_derive のビルド時だけの依存。同様に除外
- Prometheus の recorder はプロセスで 1 つ。同じプロセスで複数のサーバーを起動するテストは同じ recorder を共有する
- /readyz は公開リスナーにあり DB に書くため 結果を 1 秒キャッシュする

## M1

OIDC ログイン・セッション・端末の発行・受け取り・.mobileconfig。

### 決めたこと

| 項目 | 決定 | 理由 |
|---|---|---|
| OIDC の実装 | openidconnect を使わず reqwest + ring で自前 (src/oidc) | openidconnect 4 は reqwest 0.12・oauth2・chrono・rsa を引く。rsa には修正版の無い RUSTSEC-2023-0071 があり deny.toml の除外が要る。jsonwebtoken 10 も rust_crypto なら rsa・aws_lc_rs なら C と cmake が要る。ring は rustls 経由で既に入っており RS / PS / ES / EdDSA の検証に足りる |
| HTTP クライアント | reqwest 0.13 `rustls-no-provider` + ring を既定の provider に入れる (`tls::install_default_provider`) | OpenSSL も aws-lc-rs も入れない。サーバー検証は rustls-platform-verifier (OS の信頼ストア) |
| 私設 CA の IdP | `oidc.ca_file` を追加。指定するとその CA だけを信頼 | 社内の Keycloak など。試験のモック IdP もこれを使う |
| 署名の方式 | RS256/384/512・PS256/384/512・ES256/384・EdDSA のみ。`none` と HS* は拒否。`crit` 付きと typ が JWT 以外も拒否 | クライアント秘密を署名鍵として信頼しない (RFC 8725 §3.1) |
| JWKS | 起動時と 1 時間ごとに取得。未知の kid で 1 回だけ取り直す (前の取得から 30 秒以上)。取り直しに失敗しても前の写しを保つ | 鍵の入れ替えに追従しつつ 未知の kid で IdP を叩かせない |
| 時刻の許容 | 60 秒 (exp・iat・nbf・auth_time) | |
| 発行時の再認証 | `issuance_max_age_secs = 0` は prompt=login を送り auth_time ≥ 要求時刻 − 60 秒 を確かめる。正の値は max_age を送り auth_time を確かめる。どちらも auth_time の無い ID トークンは拒否 | IdP が prompt を無視して古い SSO を返した場合を見つける |
| acr | `policy.acr_values` があれば発行の要求に acr_values を付け acr が一覧に入るか確かめる | 設計 §2.4 |
| acr だけの再認証 | `policy.reauth = "acr_values"` は max_age 0 でも prompt=login を送らず acr_values だけを送る。確かめる中身は prompt=login と同じ (auth_time ≥ 要求時刻 − 60 秒・acr が一覧に入る)。acr_values が空なら config check で誤り | Keycloak の LoA の条件 (Max Age 0) は 2 段目だけをやり直し auth_time を新しくする。SSO のまま返す IdP は auth_time か acr で落ちる |
| step-up の有効時間 | 10 分 (`web_sessions.fresh_until`) | 再認証の直後だけ発行・更新できる |
| セッション | DB の行 (`web_sessions`)。cookie はランダム 256 bit で DB には SHA-256 だけ。絶対 8 時間・無操作 1 時間。ログインのたびに新しい ID | threat-model A8 は「セッションは DB」 |
| cookie | `__Host-ikepass-session` と `__Host-ikepass-flow`。Path=/・Secure・HttpOnly・SameSite=Lax | 設計 §4.3 |
| state | flow の cookie と query の一致 + `oidc_flows` は SHA-256 で引き 1 回で消す・10 分 | ログイン CSRF と再送の防止 |
| PKCE の verifier と nonce | `oidc_flows` に平文 (10 分・使えば消す) | 認可コードが無ければ使えない。暗号化の手間に見合わない |
| CSRF | セッションごとの同期トークン + Origin が来たら public_url と一致 + Sec-Fetch-Site が来たら same-origin / none | Origin を送らない古いクライアントはトークンだけで判定 |
| レート制限 | プロセス内の固定窓 (src/http/ratelimit.rs)。login と callback は IP ごと 20/分・発行と更新は利用者ごと 5/時・受け取りは IP ごと 10/分 | governor と tower_governor は依存が増える割に使う機能が少ない。複数台では台ごとに数える |
| 受け取り | 画面の表示とプロファイルのダウンロードがそれぞれ 1 回。画面で used_at を付け プロファイルで payload を消す。プロファイルの無い OS は画面で消す。期限切れの payload は 60 秒ごとの掃除で消す | iPhone は画面を開いてからプロファイルを落とすので 2 段が要る |
| 受け取り URL | セッションに束縛。別のブラウザ・ログインし直した後は 403 | 設計 §2.4 |
| AES-GCM の用途の分離 | 受け取りの payload と冪等の応答は AAD の末尾に用途 (`download` / `idempotency`) を長さ付きで足す。NT ハッシュは M0 の形のまま | 別の列の暗号文を入れ替えて開けないようにする |
| 冪等 | `idempotency_keys.response` に受け取りトークンを AES-GCM で封じて保存し 同じキーには同じ URL を返す | 設計 §4.7。平文のトークンを DB に置かない |
| 監査の連鎖 | hash = SHA-256(prev_hash ‖ 正規形)。正規形は ts と各欄に長さ (と NULL の印) を付ける。直前の hash は `BEGIN IMMEDIATE` の中で読む。検査は `audit::verify` | M0 は表だけで書き込みの実装は無かった。CLI の `audit verify` は M5 |
| 書き込みのトランザクション | 状態を変える処理は `BEGIN IMMEDIATE` | 連鎖の分岐と SQLite の書き込みの昇格の失敗を避ける |
| 発行時の承認 | `issue_grants_approval` なら発行と同じトランザクションで approvals に行を作る (`approval.create` を監査)。auth_time はミリ秒 | 設計 §2.4。M2 の authorize を試せる |
| 管理者承認 | `require_admin_approval` なら `pending_admin` で発行し 承認は作らず `pending_admin` の通知も積む | 許可の画面は M5 |
| グループ | `groups_claim` は完全一致のクレーム名を先に 無ければドット区切りの経路 (`realm_access.roles`)。ID トークンに無ければ UserInfo (sub の一致を確かめる) | URL 形のクレーム名はドットを含む |
| login_base | 新しい利用者は `username_claim`・無ければ email の @ の前。他の利用者と衝突したら拒否 (`E_LOGIN_NAME_UNAVAILABLE`)。既存の利用者の値は変えない | N-7 は管理者の上書き。端末のログイン名を勝手に変えない |
| email | `email_verified = false` なら保存しない | 通知の宛先にしない |
| 管理者 | `admin_groups` との一致をセッションに記録するだけ | 管理画面は M5 |
| 通知 | outbox に積むだけ。本人は email があり `notify_user_on` に含むとき。管理者のメールと Webhook は `notify_admin_on` のとき | 送信は M5 |
| プロファイルの UUID | SHA-256(固定の接頭辞 ‖ device_id ‖ 枠) から UUIDv8。PayloadIdentifier は `<vpn.domain の逆順>.<device_id の 32 桁>` | 同じ端末で再生成しても同じ値になり 入れ直しで上書きされる |
| mobileconfig | plist crate で XML を書く。署名しない (N-10) | エスケープを任せる |
| UI | askama のサーバー描画。JS はコピー ボタンの /static/app.js だけ (htmx は入れない)。CSP に `object-src 'none'` を足した | JS が無くても全操作ができる |
| 文言 | `http::i18n::ui()` の表から。M1 は英語だけ (トップ画面だけ ja / en) | テンプレートを変えずに M4 で差し替える |
| エラー | HTML の画面。Accept が JSON なら problem+json (`type` = `<public_url>/errors/<code>`) | 設計 §4.5 |
| SIGHUP | public と internal の TLS の証明書と鍵を読み直す (`TlsReloader`)。読めなかったリスナーは前の証明書のまま | 設計 §6.4。axum-server の `reload_from_config` |
| 掃除 | 60 秒ごとに 期限切れの oidc_flows・web_sessions・受け取りの payload・1 日過ぎた download_tokens・idempotency_keys を消す | 設計 §5.5 |
| query! | 引き続き `query()` | sqlx-cli の prepare と CI の整備が要る。結合試験で SQL を通している |

### 設計書との差

| 項目 | 設計書 | M1 | 理由 |
|---|---|---|---|
| §2.2・§9 OIDC の crate | openidconnect | reqwest + ring で自前 | 上の表 |
| §9 レート制限 | governor (tower_governor) | 自前の固定窓 | 上の表 |
| §4.3 経路 | rename なし | `POST /devices/{id}/rename` を追加 | 依頼の範囲 |
| §4.3 セッション | 8 時間 | 絶対 8 時間 + 無操作 1 時間 | 置き去りの端末 |
| §4.5 エラーコード | 12 個 | `E_BAD_REQUEST` 400・`E_NO_VPN_CLASS` 403・`E_LOGIN_NAME_UNAVAILABLE` 409・`E_UNAVAILABLE` 503 を追加。state の不一致は `E_CSRF` | 入力の誤り・Class なし・ログイン名の衝突・IdP 停止を区別する |
| §2.4 受け取りは 1 回限り | 1 回 | 画面とプロファイルがそれぞれ 1 回 | 上の表 |
| §6.1 `[oidc]` | ca_file なし | `ca_file` を追加 | 私設 CA の IdP |
| §6.1 `[vpn]` | on_demand などの鍵なし (§7.2 は「設定で選べる」) | `on_demand`・`include_all_networks` (既定 false)。on_demand は OnDemandRules = [Connect] | §7.2 |
| §7.2 PayloadIdentifier | 例は `com.example.vpn.0190a1b2` (8 桁) | device_id の 32 桁 | UUIDv7 の先頭 8 桁は時刻で 約 49 日の間 同じ値になる。同じ識別子のプロファイルは上書きされるため 別の端末のプロファイルを消す |
| §5.1 テーブル | 記載なし | `web_sessions`・`oidc_flows` (0002) | セッションと進行中のログイン |
| §2.9 更新 | 旧端末は新端末の初回接続か猶予で失効 | 新端末の発行 (`replaces_device_id`) まで。更新では上限から旧端末を除く | 初回接続は M2・猶予のスケジューラは M3 |
| §2.8 失効 | DAE を送る | 失効は DB と監査と通知まで。`dae::on_device_revoked` は記録だけ | M3 |
| `[oidc]` | 必須 | M0 と同じく省略可。省略時はログインを 503 (`E_UNAVAILABLE`) にし /readyz は not_configured | 内部 API だけを試す構成のため |

design.md は直していない (誤りとまでは言えない例示の差は上の表に置いた)。

### 先送り

| 項目 | 時期 |
|---|---|
| 承認 (`/devices/{id}/approve`)・Session-Timeout・DAE の送信 | M3 |
| 更新の旧端末の自動失効 (初回接続・猶予) | M2 / M3 |
| 内部 API の本体 | M2 |
| Windows の .ps1・Android のコピー画面 (`profile::Format` に足す)・fluent による i18n | M4 |
| 更新のときに PayloadIdentifier を引き継ぎ 旧プロファイルを上書きする | M4 |
| 通知の送信・管理画面・`audit verify` などの CLI | M5 |
| IdP 側のログアウト (end_session_endpoint) | 後続 |
| discovery の `id_token_signing_alg_values_supported` との突合 | 後続 (今は固定の許可一覧) |
| 複数台でのレート制限の共有 | 必要になったら |
| GeoIP (監査の country / asn は null) | 後続 |
| sqlx の `query!` | 後続 |

### 試験

| 種類 | 数 | 内容 |
|---|---|---|
| 単体 (src) | 98 | 上の各部。JWT の署名と alg・claims の検証・PKCE (RFC 7636 付録 B)・連鎖・Class の対応・cookie・CSRF・mobileconfig の insta スナップショットと plist としての読み直し・Debug の伏せ字 |
| 結合 tests/m1.rs | 19 | TLS のモック IdP (RS256 の試験鍵 tests/fixtures・ES256 への鍵の入れ替え)。正常系・state / nonce / aud / iss / exp / none / HS256 / 未知の kid・JWKS の取り直し 1 回・グループ → Class と UserInfo・CSRF・レート制限・セッションの期限・端末の上限・冪等・受け取りの 1 回と期限と束縛・失効の監査・連鎖の検査 |
| 結合 tests/server.rs | 7 | M0 の 6 件 + SIGHUP の再読込 (証明書の差し替えと 壊れたファイルで前の証明書が残ること) |

### 新しい crate

| crate | 版 | 用途 |
|---|---|---|
| reqwest | 0.13.5 (`rustls-no-provider`・`json`・`form`) | IdP への HTTP。M0 は dev のみ |
| ring | 0.17.14 | JWS の検証。rustls 経由で既に入っていた |
| plist | 1.10.4 (既定の機能なし) | mobileconfig |
| uuid | 機能 `v8`・`serde` を追加 | プロファイルの UUID・Path の UUID |
| insta | 1.49.0 (dev) | スナップショット |

- cargo deny: advisories / bans / licenses / sources とも ok。重複の警告は tower-http (reqwest の 0.6 と 0.7) が増えた
- rustls-platform-verifier は Linux では rustls-native-certs で /etc/ssl/certs を読む。distroless static に CA の束があるかは未確認 (推測: ある)。無ければ `oidc.ca_file`

## M2

rlm_rest の内部 API (authorize・post-auth・post-auth-reject・accounting) と RADIUS の結合試験。

### 決めたこと

| 項目 | 決定 | 理由 |
|---|---|---|
| 置き場 | 判断は src/radius/ (attrs・nas・memo・geo)。HTTP は src/http/internal.rs | HTTP と DB の判断を分けて単体で試せるようにする |
| 本文の解析 | UTF-8 として不正なバイトは置き換えてから JSON として読む。属性名は大小を区別しない。`{"type","value":[...]}` の他に裸の値と配列も受ける | 3.2.10 の実物は octets (EAP-Message・Message-Authenticator) を生のバイトで送る。厳密に読むと毎回 400 になる |
| User-Name | 小文字にして照合 | ログイン名は小文字だけで作る。MSCHAPv2 の計算は端末が送った名前で FreeRADIUS が行うので影響しない |
| authorize | 読むだけ (DB に書かない)。拒否は 401・不明な利用者だけ 404。本文なし | 1 接続で 3 回呼ばれる (3.2.10 で確認)。404 は rlm_rest の notfound で 監査の理由を分けられる |
| 時間の均し | 拒否のたびに起動時に作った囮の値を AES-GCM で 1 回開く。DB の問い合わせは全経路で同じ 1 回 | 成功と同じく 1 回の復号をして 不明・失効・成功の応答時間の差を小さくする |
| post-auth | `BEGIN IMMEDIATE` の中で authorize と同じ照合をやり直す。Session-Timeout = min(承認の終わり, 資格情報の期限) − 今 (秒・切り捨て)。60 秒未満は拒否。Class は承認の行の vpn_class (無ければ拒否 `no_class`)。Acct-Interim-Interval は `radius.acct_interim_secs` (既定 300) | 設計 §4.2。受け入れのときだけ first_connect_at / last_connect_at と radius.accept を書く |
| 拒否の記録 | radius.reject は post-auth-reject だけが書く。authorize / post-auth の理由はプロセス内に 30 秒覚えて引き継ぐ。無ければ `authentication_failed` | 1 回の拒否に監査 1 行。秘密の誤りは authorize では分からず FreeRADIUS が mschap で判定する |
| 失敗の警告 | 同じログイン名の拒否が 10 分で 10 回に達したら警告ログ。ロックアウトしない | 設計 §4.6。覚える数は 1 万件まで |
| NAS の照合 | `[[nas]]` があれば NAS-Identifier が一致し `nas_ip_address` を書いた項目は NAS-IP-Address も一致。無ければ全て受け付け 起動時に警告 | FreeRADIUS の共有秘密で NAS は認証済み。ikepass 側は誤った NAS 名での記録を防ぐ多重化 |
| sessions.nas_id | 設定の `[[nas]].name` | NAS-Identifier の生の値ではなく 設定の名前で DAE の送り先と結び付ける |
| accounting | (NAS, Acct-Session-Id) ごとの状態で冪等。Start の重複は無視。Start の無い Interim / Stop は Acct-Session-Time から行を作る。Stop の後の Interim / Stop は無視。Accounting-On / Off はその NAS の開いたセッションを閉じる | 設計 §4.7 の「重複を吸収」を状態で行う |
| accounting の時刻 | 受け取った時刻 − Acct-Delay-Time。Event-Timestamp は使わない | rlm_rest は date を FreeRADIUS の時間帯の文字列で送る (`Nov 18 2026 11:06:40 UTC`)。時間帯に依存して読みたくない |
| accounting の無視 | 設定に無い NAS・不明な利用者・Acct-Session-Id の無いもの・別の端末の Acct-Session-Id・対応しない種別は 204 を返して記録しない | 4xx / 5xx は NAS が再送し続ける。メトリクスの result で見分ける |
| 不一致の検知 | `GeoLookup` trait。既定は何も返さない `NoGeo`。`geo.enabled` かつ lookup があるときだけ 承認の行の国・ASN (無ければ承認時の IP を引く) と Calling-Station-Id を比べ 違えば sessions.flags・flag.raise・outbox (FlagRaised)・`ikepass_flags_total` | 設計 §8.4。MMDB の読み込みは未実装で `geo.enabled = true` でも起動時に警告して検知しない |
| 更新の旧端末 | 新端末の post-auth で受け入れたとき 旧端末を `system` として失効 (`revoke_reason = rotated`・NT ハッシュ削除・本人への通知を outbox に積む)。DAE は `dae::on_device_revoked` (記録だけ) | 秘密が確かめられた後に失効させる。authorize の時点では秘密を確かめていない |
| 失効の主体 | `devices::revoke_as` と `Revoker::{User, System}` を追加。`revoke` は User のまま | 回転の自動失効と M3 / M5 の管理者の失効で使う |
| エラー | DB・暗号の失敗は 500 (本文なし)。本文が JSON のオブジェクトでないものは 400。64 KiB を超える本文は 413 | rlm_rest は 5xx を fail・他の 4xx を invalid にし どちらも Reject |
| メトリクス | §8.1 の authorize / postauth の result は ok と理由。`ikepass_radius_rejects_total{reason}`・`ikepass_radius_accounting_total{status,result}` を追加。`ikepass_radius_request_seconds{endpoint}`・`ikepass_sessions_active{nas}` (accounting で記録したときに数え直す) | ラベルに利用者名と IP を入れない (試験で確認) |
| 承認 | M1 の発行時の承認 (`issue_grants_approval`) をそのまま使う。承認の画面・API は作らない | M3 の範囲。試験は DB に直接行を入れる (tests/support/seed.rs) |

### 設計書との差

design.md を直したもの (§3 は実物の FreeRADIUS 3.2.10 で誤りを確かめた)。

| 項目 | 設計書 (M1 まで) | M2 (design.md も修正) | 理由 |
|---|---|---|---|
| §3.1 CA の指定 | `ca_file` | `ca_info_file` | rlm_rest の `ca_file` は CURLOPT_ISSUERCERT。信頼の起点にならず 私設 CA の証明書で `60 - SSL peer certificate ... was not OK` になった |
| §3.1 ikepass_reject の tls | 1 行に `{ ... }` | 複数行 | `項目 }` を同じ行に書くと設定の読み込みで `Parse error ... unexpected token "}"` |
| §3.1 ikepass_reject の pool | 無し | `start = 0 / min = 0 / max = 32` | 既定の start は起動時に接続し ikepass が止まっていると FreeRADIUS が起動しない |
| §3.1 HTTP 状態の対応 | 要実機試験 | 実測の表。post-auth の 401 は invalid | rlm_rest の post-auth の表に 401 は無い。結果はどちらも Access-Reject |
| §3.3 authenticate | `eap` だけ | `Auth-Type MS-CHAP { mschap }` を追加 | 無いと `Failed to find 'Auth-Type MS-CHAP' section` で eap モジュールが読み込めず起動しない |
| §2.6 post-auth の拒否 | 要実機試験 | Access-Reject になることを確認 | 結合試験の「承認の残り 60 秒未満」 |
| §2.9 旧端末の失効の契機 | 図は Accounting Start・文は初回接続成功 | post-auth で受け入れたとき | 秘密を確かめた後。accounting を切った NAS でも動く |
| §4.2 拒否の応答 | 401 / 404 | 404 は不明な利用者だけ。本文の誤りは 400・大き過ぎは 413。accounting は無視するものも 204 | 上の表 |
| §6.1 `[radius]` | token_env | `acct_interim_secs` (既定 300・60..=3600) | Acct-Interim-Interval の値 |
| §6.1 `[[nas]]` | nas_identifier | `nas_ip_address` (任意) | 依頼の「NAS-Identifier / NAS-IP-Address で照合」 |
| §6.3 FreeRADIUS | 3.2.7 (仮)・`/etc/raddb` | 3.2.10・`/etc/freeradius` (Ubuntu 版) | 着手時の最新。公式の Ubuntu 版イメージの置き場 |
| §8.1 メトリクス | 9 個 | `ikepass_radius_rejects_total`・`ikepass_radius_accounting_total` を追加 | post-auth-reject と accounting の結果 |

design.md を直していないもの。

| 項目 | 設計書 | M2 | 理由 |
|---|---|---|---|
| §4.7 accounting の重複 | Acct-Session-Id + Acct-Status-Type + Event-Timestamp | (NAS, Acct-Session-Id) の状態 | 上の表。結果は同じ |
| §8.3 radius.reject | 拒否のたび | post-auth-reject が 1 回の拒否に 1 行 | authorize は 1 接続で 3 回呼ばれ 読むだけにしたい |

### 先送り

| 項目 | 時期 |
|---|---|
| IKE の結合試験 (strongSwan のサーバーとクライアント・Class でのプールの選択・AUTH_LIFETIME・DAE) | M3 (DAE と一緒に) |
| 承認の画面と API・Session-Timeout の延長・DAE の送信 | M3 |
| 期限切れの端末の掃除 (status を expired にして NT ハッシュを消す)・Interim の途絶 (interval × 3) でセッションを閉じる | M3 (スケジューラ)。今は authorize / post-auth が期限で拒否するだけ |
| `ikepass_devices`・`ikepass_approvals_active` のゲージ | M5 |
| flag の通知の送信 | M5 (今は outbox に積むだけ) |
| GeoIP の MMDB (`[geo]`・N-9) | 後続 |
| FreeRADIUS の rlm_cache (5 秒) | 後続 |
| post-auth で拒否したときの Access-Reject の中の EAP-Success を EAP-Failure に置き換えるか | IKE の結合試験の結果で決める (下の既知の注意) |
| 結合試験の CI | M6 |

### 既知の注意

- post-auth で拒否すると EAP はもう完了しているため Access-Reject の EAP-Message が EAP-Success (code 3) のままになる。MS-MPPE の鍵は attr_filter.access_reject で消える。eapol_test は Access-Reject として失敗にした。strongSwan も RADIUS の種別で判定するはず (推測・IKE の結合試験で確認する)
- `radiusd -X` は展開後の Basic のパスワード (内部 API のトークン) を出力する。結合試験のログ (target/it-radius/freeradius.log) にも出るので試験用の値しか使わない
- 存在しないログイン名での IKE の試行も radius.reject を 1 行ずつ書く。監査ログの増加の上限は NAS 側の IKE の制限に頼る (threat-model §5)。必要なら集約を後続で考える
- 結合試験は Docker Desktop (macOS) で確かめた。Linux では ikepass の internal を 0.0.0.0:18443 で待ち受け `host-gateway` で届かせる形にしてあるが未確認 (推測: 動く)

### 試験

| 種類 | 数 | 内容 |
|---|---|---|
| 単体 (src) | 113 (M1 から +15) | 本文の解析 (3.2.10 で取った実物の本文・生のバイト・裸の値・長さ)・NAS の照合・理由の引き継ぎと上限・GeoIP の差・端末の判定・Acct-Status-Type・`[radius]` / `[[nas]]` の設定・Debug の伏せ字 |
| 結合 tests/m2.rs | 14 | internal の router に rlm_rest の形の本文を流す。NT ハッシュの値・拒否 7 種と 404・NAS・Basic と 503・400 / 413・Session-Timeout / Class / Interim と上限・60 秒未満と Class なし・拒否の理由の監査・回転の自動失効・accounting の重複 / 抜け / Accounting-On / 無視・GeoIP の flag・DB と暗号の失敗で 500・応答時間の粗い比較・メトリクスに利用者名と IP が無いこと・監査の連鎖 |
| 結合 tests/it_radius.rs | 1 (`#[ignore]`) | 下の結合試験 |

### RADIUS の結合試験

```sh
scripts/it-radius.sh                  # イメージを作り 試験を流し コンテナとネットワークを消す
IKEPASS_IT_KEEP=1 scripts/it-radius.sh  # 失敗の調査用にコンテナを残す (後で docker compose -f tests/integration/radius/compose.yaml down)
```

```mermaid
flowchart LR
  T[cargo test --ignored<br/>ikepass を同じプロセスで起動<br/>DB に端末を直接入れる] -->|TLS 18443| F
  subgraph docker compose
    F[FreeRADIUS 3.2.10<br/>contrib/freeradius そのまま]
    E[eapol_test 2.12<br/>FreeRADIUS と同じネットワーク名前空間]
  end
  E -->|127.0.0.1:1812 EAP-MSCHAPv2| F
  F -->|host.docker.internal:18443| T
```

- ikepass はホストで動かす。DB に端末と承認を直接入れて試せ (tests/support/seed.rs)、Linux 向けのビルドをコンテナでしない分 速い。FreeRADIUS からは本番と同じく TLS (`[internal_tls]`・試験用の CA) と Basic で届く
- eapol_test は FreeRADIUS のネットワーク名前空間を共有し clients.conf の 127.0.0.1 のまま。strongSwan が同じホストにいる形と同じ
- EAP の方式は PEAP ではなく EAP-MSCHAPv2 そのもの。strongSwan の eap-radius が端末の EAP をそのまま中継する形
- FreeRADIUS のイメージは contrib/freeradius の 5 つのファイルをそのまま入れ 試験のために connect_uri と clients.conf の秘密だけを sed で変える
- 各ケースの eapol_test のログと FreeRADIUS の -X の出力は target/it-radius/ に残る
- 使うイメージ: `freeradius/freeradius-server:3.2.10` (公式)・`debian:trixie-slim` (eapol_test のビルド)。作るイメージ: `ikepass-it-freeradius:3.2.10`・`ikepass-it-eapol:2.12` (wpa_supplicant 2.12 を sha256 で確かめてビルド)

| ケース | 期待 | 結果 |
|---|---|---|
| 承認済みの端末・正しい秘密 | Accept・Session-Timeout 約 32400・Class vg:staff・Acct-Interim-Interval 300・MPPE の鍵が一致 | PASS |
| 秘密の誤り | Reject・理由 authentication_failed | PASS |
| 失効した端末 | Reject・理由 revoked | PASS |
| 承認の期限切れ | Reject・理由 no_approval | PASS |
| 不明な利用者 | Reject・理由 unknown | PASS |
| 資格情報の期限切れ | Reject・理由 expired | PASS |
| 承認の残り 60 秒未満 (MSCHAPv2 は通り post-auth が 401) | Reject・理由 approval_too_short | PASS |
| 更新した新端末の初回接続 | Accept・Class vg:contractor・旧端末が失効し旧端末は Reject | PASS |
| accounting の Start・同じ Start・Interim・Stop (radclient) | 4 回とも Accounting-Response・セッション 1 行が User-Request で閉じる | PASS |
| ikepass が準備前 (503) | Reject | PASS |
| ikepass が停止 | Reject・accounting は応答なし | PASS |

### 新しい crate

なし (`hex`・`rcgen` は既存)。cargo deny は advisories / bans / licenses / sources とも ok。

## M3

承認・Session-Timeout・DAE (RFC 5176)・スケジューラ・IKE の結合試験。

### 決めたこと

| 項目 | 決定 | 理由 |
|---|---|---|
| 承認の API | `POST /devices/{id}/approve` と `POST /devices/{id}/approval/revoke`。どちらも CSRF。承認は 30 / 時 / 利用者 | 設計 §2.5・§4.6 |
| 承認の再認証 | step-up の purpose に `approve` を追加 (`/login?purpose=approve&next=/devices/{id}`)。`approval_max_age_secs = 0` は prompt=login・正は max_age。`acr_values` は発行と共通。有効は 10 分 | M1 の発行の仕組みをそのまま使う |
| 戻った後 | 端末の画面に戻り もう一度「承認」を押す | GET で状態を変えない。自動で承認する画面は作らない |
| 発行の step-up と承認 | 発行の再認証が承認の再認証と同じかより厳しければ 承認にも使える (`approvals::issuance_covers_approval`) | 発行直後に承認を求め直さないため。緩い設定で承認の要件をすり抜けさせない |
| `issue_grants_approval` | 上の条件を満たすときだけ発行と同じトランザクションで承認を作る。満たさない設定は起動時に警告 | 設計 §2.4 の「発行直後に承認」と §2.5 の「承認は再認証の後」を両立させる |
| 承認の期限 | `min(now + approval_hours, 資格情報の期限)`。再承認は新しい行。Class は承認時の利用者の Class | 設計 §2.5 |
| 承認の取り消し | 生きている承認をすべて `revoked_at`。端末は active のまま。開いたセッションに DAE。0 件なら何もしない (冪等) | 設計 §2.8 |
| DAE の実装 | 自前 (src/dae)。md-5 0.11 + hmac 0.13 (RustCrypto)。Request Authenticator は RFC 5176 §3.5・Message-Authenticator は先に計算 (FreeRADIUS・strongSwan と同じ順) | 設計 §9 |
| DAE の属性 | User-Name・Acct-Session-Id・Event-Timestamp・Message-Authenticator | 設計 §2.8。strongSwan は User-Name (EAP の ID) で IKE_SA を探す |
| 送り先 | accounting で開いているセッションごと。NAS は `sessions.nas_id` (= `[[nas]].name`) | Acct-Session-Id と NAS はセッションにしか無い |
| キュー | `dae_requests` (0003)。状態の変更と同じトランザクションで積み コミット後に worker を起こす。worker は 30 秒ごとにも見る。終わっていない行は再起動後に送る | HTTP の応答を待たせない・再起動で失わない (outbox と同じ形) |
| 再送 | 同じバイト列を 0・1・3・7 秒に送り 11 秒で打ち切り (待ち 1・2・4・4 秒) | 設計の「3 回再送 (1s / 2s / 4s)」。最後の再送の待ちは 4 秒で止めた |
| NAK | Error-Cause 503 (Session-Context-Not-Found) は終わりとし セッションを閉じる (`NAS-Session-Not-Found`)。他の NAK は無応答と同じく再送 | 503 は「もう居ない」で目的は果たされている。再送は設計どおり |
| 応答の検証 | 接続済みの UDP ソケット (送り先以外の応答は届かない)・Identifier・Response Authenticator・Message-Authenticator (あれば)。検証できない応答は捨てて待ち続ける | strongSwan は応答に Message-Authenticator を付けない |
| 結果 | 監査 `dae.send`・`ikepass_dae_total` (result は ack / nak / timeout / error)・ACK と 503 以外は outbox に `dae_failed` | 設計 §2.8・§8.6 |
| スケジューラ | 1 つの周期 (`[scheduler] interval_secs`、既定 60 秒)。期限切れの端末 → 更新の猶予 → 期限後のセッションへの DAE → Interim の途絶 → 保持期間 → 短命な行の掃除 → ゲージ | 設計 §2.7・§2.9・§5.5。M1 の 60 秒の掃除はこれに入れた |
| 期限切れの端末 | `expired` にして NT ハッシュと受け取りの payload を消す。監査 `device.expire` | M2 の先送り。設計 §5.3 |
| 期限後の DAE | 承認 / 資格情報が終わってから `expiry_grace_secs` (既定 120 秒) 後に 1 回。保留中・ACK 済みは送らない。失敗は 10 分後に再び | 設計 §2.7 の猶予 120 秒。失効の直後に届いた Accounting Start も拾う |
| Interim の途絶 | `COALESCE(last_interim_at, started_at)` から `acct_interim_secs × 3` で閉じる (`Interim-Timeout`)。監査 `session.stop` (reason `interim_timeout`) | 設計 §2.7 |
| 更新の猶予 | 新端末の発行から `rotation_grace_days` で旧端末を失効 (`rotation_grace`・DAE)。新端末が失効済みなら更新は取りやめとみなし旧端末は残す | 設計 §2.9 |
| 保持期間 | sessions は `stopped_at`・approvals は `expires_at`・devices は `revoked_at` か `expires_at` (revoked / expired のみ)・audit は `ts`。端末を消すときは子の行と `replaces_device_id` の参照を先に消す | 設計 §5.5。連鎖の検査は残った最古の行から (M1 の `audit::verify`) |
| ゲージ | `ikepass_devices{status}`・`ikepass_approvals_active` をスケジューラで更新 | M2 で M5 に先送りしたが 同じ周期で数えられるので入れた |
| 再認証の連鎖 | post-auth は 1 つのログイン名の受け入れを 60 秒に 10 回までにし 超えたら `reauth_loop` で拒否 (プロセス内) | IKE の結合試験で見つけた (下の既知の注意) |
| `[[nas]]` (S-3) | 1 つも無ければ設定エラー (終了コード 78)。`nas::identify` も空の一覧では全て拒否 | PO の決定。DAE の送り先が無い構成と 任意の NAS を受け付ける構成を作らせない |
| UI | 一覧と詳細に 承認の終わりと残り (`8h 12m`)・「承認」/「もう一度承認」・詳細に「承認を終えて切断」 | 依頼の範囲 |
| 複数台 | 1 台を前提。複数台だと各台のスケジューラが同じ切断を積む (害は重複の送信だけ) | 調停 (DB のリースなど) は後続 |

### 設計書との差

design.md を直したもの。

| 項目 | 設計書 (M2 まで) | M3 (design.md も修正) | 理由 |
|---|---|---|---|
| §2.4 `issue_grants_approval` | 発行直後に承認も作るかの設定 | 発行の再認証が承認と同じかより厳しいときだけ | 上の表 |
| §2.5 承認の流れ | GET /devices で再認証 | POST が再認証へ転送し 戻って押し直す。発行の step-up も条件付きで使える | 実装の形 |
| §2.7 AUTH_LIFETIME | strongSwan は Session-Timeout を認証寿命に使う | 送るのは Session-Timeout − over_time。Session-Timeout < over_time だと 0 を送り IKE_SA は over_time まで残る。再認証の連鎖と post-auth の上限。スケジューラの中身 | strongSwan 6.0.1 で確かめた |
| §2.8 DAE | 3 回再送 | キュー・送り先・最後の待ち 4 秒・NAK 503 の扱い・結果の残し方 | 実装の形 |
| §2.9 更新の猶予 | 猶予で失効 | `rotation_grace`。取りやめた更新は旧端末を残す | 新端末を失効させた利用者の旧端末を消さない |
| §3.3 post-auth の拒否 | strongSwan は RADIUS の種別で判断する前提 (要 IKE 結合試験) | strongSwan 6.0.1 は IKE_SA を作らないことを確認 | IKE の結合試験 |
| §3.5 eap-radius.conf | nas_identifier なし | `nas_identifier = gw1` | 無いと strongSwan は `strongSwan` を送り NAS の照合で拒否される |
| §3.6 swanctl.conf | over_time なし・切り替えは要実機試験 | `over_time = 30s`・切り替えを確認 (`switching to peer config`) | 既定の 24 分では短い Session-Timeout が効かない |
| §4.2 NAS の照合 | `[[nas]]` が無ければ全 NAS を受け付け 警告 | 1 つ以上必須 (S-3) | PO の決定 |
| §4.6 レート制限 | 承認 30 / 時 | 加えて post-auth の受け入れ 10 / 60 秒 / ログイン名 | 再認証の連鎖 |
| §5.1 テーブル | dae_requests なし | 追加 | キュー |
| §5.5 保持期間 | dae_requests なし | sessions と同じ | |
| §6.1 設定 | `[scheduler]` なし・`[[nas]]` 任意 | `[scheduler] interval_secs / expiry_grace_secs`・`[[nas]]` 必須 | 周期と猶予を設定にした (試験で短くするためでもある) |
| §8.1 メトリクス | `ikepass_dae_total` は ack / nak / timeout | `error` を追加。`ikepass_scheduler_runs_total`・`ikepass_scheduler_actions_total` を追加 | 送れなかった場合 (NAS が設定から消えた・ソケットの失敗) を分ける |
| §8.3 監査 | dae.send は nas と結果 | 結果・Error-Cause・送った数・理由・acct_session_id。`device.expire` を追加 | |
| §10.3 結合 (IKE) | 道具だけ | `scripts/it-ike.sh` | |

design.md を直していないもの。

| 項目 | 設計書 | M3 | 理由 |
|---|---|---|---|
| §2.8 失効の後の DAE | 失効と同時に送る | 失効の時点で開いているセッションにだけ送る。失効の後に届いた Accounting Start はスケジューラが猶予の後に送る | 端末側が承認なしに接続を保つ経路は無く (post-auth が拒否) 取りこぼしは Accounting と失効が競合したときだけ |
| §4.7 冪等 | approve は状態に対して冪等 | approve は押すたびに新しい行 (設計 §2.5 の「再承認は新しい行」に従う)。取り消しは冪等 | §2.5 と §4.7 のどちらかを選ぶ必要があり §2.5 を取った |

### 先送り

| 項目 | 時期 |
|---|---|
| CoA での Session-Timeout の延長 (再承認を接続中のセッションに反映) | 後続 (設計 §10.1) |
| 管理者による失効・セッションの一覧と切断 (§8.5) | M5 (DAE はこの仕組みをそのまま使える) |
| `dae_failed` などの通知の送信 | M5 (outbox に積むまで) |
| 資格情報の期限 14 日前 / 3 日前の案内 | M5 (通知と一緒に) |
| 複数台でのスケジューラの調停 | 必要になったら |
| AUTH_LIFETIME への各 OS の応じ方・DAE の後の端末の挙動 | M6 (実機試験) |
| 再認証の上限 (10 回 / 60 秒) の見直し | M6 (実機の再認証の間隔を見てから) |
| `ikepass audit verify` などの CLI | M5 |

### 試験

| 種類 | 数 | 内容 |
|---|---|---|
| 単体 (src) | 132 (M2 から +19) | DAE: Python で独立に計算したベクタ・radclient 3.2.10 が送ったバイト列と一致・改ざんの検出・ACK / NAK の往復と偽の応答・再送の間隔 (tokio の時間を止めて 0 / 1 / 3 / 7 秒)・3 回目の ACK・NAK 503 と他の NAK・UDP の実ソケット・Debug の伏せ字。承認: 発行の step-up が承認に効く条件・セッションの判定。スケジューラ: 切断の起点と理由。設定: `[[nas]]` 必須・`[scheduler]`。UI: 残り時間の表示。memo: 受け入れの上限 |
| 結合 tests/m3.rs | 13 | モック IdP: 承認の再認証 (転送・prompt=login・戻り先・古い auth_time の拒否)・max_age と acr・発行の承認の条件・資格情報への切り詰め・CSRF / 他人の端末 / 不明 / 失効済み・承認のレート制限・取り消しと冪等と DAE の投入・失効 / 全失効の DAE の投入。偽の NAS (UDP): ACK / NAK 503 / 無応答 (4 回・同じバイト列)・再起動後の送信。スケジューラ: 期限切れ・更新の猶予と取りやめ・猶予 120 秒と保留中 / 失敗後 10 分 / ACK 済み・承認の取り消しからの猶予・Interim の途絶・保持期間と連鎖の検査。内部 API: 再認証の連鎖の拒否 |
| 結合 tests/server.rs | 8 (+1) | `[[nas]]` の無い設定で `config check` と `serve` が終了コード 78 |
| 結合 tests/it_ike.rs | 1 (`#[ignore]`) | 下の IKE の結合試験 |
| 既存 | m1 19・m2 14・it_radius 1 | そのまま通る (m1 の設定に `[[nas]]` を足した) |

### IKE の結合試験

```sh
scripts/it-ike.sh                    # イメージを作り 試験を流し コンテナとネットワークを消す (約 2 分)
IKEPASS_IT_KEEP=1 scripts/it-ike.sh  # 調査用にコンテナを残す
# 後片付け: IKEPASS_IT_WORK=$PWD/target/it-ike IKEPASS_IT_RADIUS_TOKEN=x docker compose -f tests/integration/ike/compose.yaml down
```

### ブラウザの E2E

```sh
scripts/e2e-browser.sh                    # WebKit と Chromium (約 1.5 分・Docker と Node と *.localtest.me の DNS が要る)
IKEPASS_E2E_KEEP=1 scripts/e2e-browser.sh # nginx・IdP・ikepass を残す
```

手順と結果のファイルは tests/e2e-browser/README.md。

```mermaid
flowchart LR
  T[cargo test --ignored<br/>ikepass を同じプロセスで起動<br/>DB に端末を直接入れる]
  subgraph docker compose
    C[client<br/>strongSwan 6.0.6<br/>eap-mschapv2]
    subgraph gw の名前空間
      G[gw<br/>strongSwan 6.0.6<br/>eap-radius・DAE・プール]
      F[FreeRADIUS 3.2.10<br/>contrib/freeradius]
    end
  end
  C -->|IKEv2 UDP 500/4500| G
  G -->|127.0.0.1:1812/1813| F
  F -->|host.docker.internal:18443 TLS| T
  T -->|DAE UDP 127.0.0.1:13799 → gw:3799| G
```

- gw は contrib/strongswan の eap-radius.conf と swanctl.conf をそのまま使い 秘密と DAE の listen (0.0.0.0) だけを試験の値に変える。FreeRADIUS は gw のネットワーク名前空間を共有し clients.conf の 127.0.0.1 のまま (同じホストの形)
- IPsec はカーネル (XFRM・kernel-netlink)。Docker Desktop (macOS・LinuxKit 7.0.14) で CHILD_SA まで張れた。kernel-libipsec は不要だった。コンテナには NET_ADMIN を付ける
- 使うイメージ: `almalinux:10`。作るイメージ: `ikepass-it-strongswan:6.0.6` (EPEL の strongswan 6.0.6-1.el10_3 を版で固定。EPEL が更新すると古い版は取れなくなるので Dockerfile の `STRONGSWAN_RPM` を上げる)。2026-12-05 に Debian trixie の 6.0.1 から替えた。6.0.1 は ML-KEM を持たず Apple 26 の提案 (`ke1_mlkem768`) を試せないため・`ikepass-it-freeradius:3.2.10` (271 MB・RADIUS の試験と共用)
- ログは target/it-ike/ (gw.log・client.log・freeradius.log・接続ごとの initiate-*.log・radclient の照合)

| ケース | 期待 | 結果 |
|---|---|---|
| 接続・Class でプールを選ぶ | vg:staff は 10.64.10.x・vg:contractor は 10.64.20.x (rw-contractor への切り替え) | PASS (10.64.10.1 / 10.64.20.1・switching を確認) |
| strongSwan からの Accounting-Start | Framed-IP-Address 付きのセッション | PASS |
| 接続中に承認を取り消す (DAE) | Disconnect-ACK・クライアントの IKE_SA が消える・Accounting-Stop | PASS (ack・1 回・Stop は User-Request) |
| 接続中に端末を失効 (DAE) | Disconnect-ACK・IKE_SA が消える・再接続は拒否 | PASS |
| Session-Timeout → AUTH_LIFETIME・遅い再認証は拒否 | ゲートウェイは 99 秒を受け クライアントへ 69 秒を送る。再認証 (残り 40 秒) は approval_too_short | PASS (69 秒で切れた: 再認証に失敗したクライアントが自分で消した) |
| 再認証の連鎖 (クライアントの余裕 24 分 > AUTH_LIFETIME) | 受け入れは 11 回以下で `reauth_loop`・承認の終わりで切れる | PASS (受け入れ 10 回・99 秒で消えた) |
| post-auth の拒否 (EAP-Success 入りの Access-Reject) | IKE_SA なし・approval_too_short | PASS |
| DAE の符号化を radclient 3.2.10 と照合 | radclient の Disconnect-Request が ikepass の出力と同じバイト列・radclient が ikepass の ACK を受け付ける | PASS |
| ikepass の停止 | 接続できない | PASS |

### 既知の注意

- 再認証の連鎖: 最初の試行では swanctl の over_time を書かず (既定 24 分)、99 秒の Session-Timeout でゲートウェイが AUTH_LIFETIME 0 を送り クライアントが 6 秒で 428 回再認証した。最後の IKE_SA は `maximum IKE_SA lifetime 1439s` で 24 分残り Session-Timeout が効かなかった。contrib の `over_time = 30s` と post-auth の上限で直した。上限が無いと 余裕の長いクライアントは承認の終わりの (余裕 + 30 秒) の間 再認証を繰り返す
- post-auth の上限はプロセス内で数える。複数台では台ごとに数える
- strongSwan の DAE は送信元を制限しない。DAE の秘密と 3799 を管理網 / ループバックに閉じることで守る (threat-model B5)
- 結合試験は Docker Desktop (macOS) で確かめた。Linux では ikepass の internal を 0.0.0.0:18443 で待ち受け `host-gateway` で届かせる形 (RADIUS の試験と同じ・未確認)

### 新しい crate

| crate | 版 | 用途 |
|---|---|---|
| md-5 | 0.11.0 | DAE の Authenticator (MD5) |
| hmac | 0.13.0 | DAE の Message-Authenticator (HMAC-MD5) |
| tokio (dev) | 機能 `test-util` | 再送の間隔の試験で時間を止める |

- cargo deny: advisories / bans / licenses / sources とも ok。新しい除外なし

## M4

Windows のスクリプト・Android のコピー画面・OS 別の受け取り画面・Fluent による ja / en・更新でのプロファイルの置き換え。

### 決めたこと

| 項目 | 決定 | 理由 |
|---|---|---|
| i18n の crate | fluent-bundle 0.16 + fluent-syntax 0.12。.ftl (locales/{ja,en}/ikepass.ftl) を include_str! で埋め込み 起動時に 1 回読む | fluent-templates は使う機能 (ディレクトリの読み込み・マクロ) に対して依存が多い。公式の bundle で足りる |
| 文言の引き方 | テンプレートは `t.get("key")`・変数のある文言は `t.fmt("key", &[..])`。変数の無い文言は起動時に整形して表に持つ | テンプレートの変更を小さく 実行時の整形を減らす |
| 双方向の分離記号 | 使わない (`set_use_isolating(false)`) | HTML とプロファイルに見えない文字を入れない。askama がエスケープする |
| キーの欠け | 未知のキーはキーの文字列を返し warn。試験で 両言語のキーの一致・変数の一致・全メッセージの整形・テンプレートと Rust が使うキーの存在・動的なキー (エラー・状態・OS) を確かめる | 実行時に落とさず 試験で止める |
| 言語の決め方 | cookie `__Host-ikepass-lang` → Accept-Language → `server.default_locale` | 明示の切り替えを優先 |
| 切り替え | 見出しの横のボタン (`POST /lang`、lang と next)。next は既存の `safe_return_path` か `/`。CSRF トークンは取らず Origin / Sec-Fetch-Site だけ | ログイン前の画面にも置くため。変わるのは表示の好みだけ |
| 受け取り画面の切り替え | 出さない | 再読み込みで 1 回限りの URL を使い切る |
| エラー画面 | 中間層 (`error::negotiate`) が要求の言語で作り直す。problem+json の title は英語 | IntoResponse は要求を見られない。JSON はプログラム向け |
| OS の選択 | 発行フォームをラジオ ボタンに (User-Agent で初期選択)。値は M0 からの 6 種 | 受け取り画面の手順が OS で変わることを先に示す |
| 受け取り画面 | OS 別の手順 (iOS / iPadOS・macOS・Windows・Android・その他)。値の欄は全 OS で伏せ字 (`<details>`) + コピー | 設計 §7.4 の伏せ字を他の OS にも |
| Windows のスクリプト | `profile::windows`。動的な値は先頭の単一引用符のリテラルだけ・引用符 (`' ‘ ’ ‚ ‛`) を二重・制御文字は拒否・経路は CIDR として読み直す・EAP の XML は固定。UTF-8 BOM・CRLF | 設計 §7.3 (M4 で書き直した) |
| 実行の方法 | `powershell -ExecutionPolicy Bypass -File "$HOME\Downloads\<名前>.ps1"` を画面にコピー ボタン付きで出す | 設計どおり。署名は証明書が要る |
| 資格情報の保存 | 設計どおり rasdial で 1 回接続。失敗 (承認なし・届かない) なら接続は作ったまま「承認して再実行 か 初回に貼り付け」を出す | rasdial の保存が効くかは要実機試験 |
| 分割トンネル | `[vpn] windows_split_routes` (CIDR の配列)。空ならフルトンネル | Windows は traffic selector で経路を作らない |
| 間違ったパスの profile | `/p/{t}/install.ps1` を iPhone の端末で開いても その端末の形式 (mobileconfig) を返す | 1 回限りの payload を誤ったパスで捨てさせない |
| Android の欄 | `profile::android::fields`。名前・順序は AOSP Settings (`vpn_dialog.xml`・`strings.xml`、main と android13/14/15-release) の表示 | 設計 §7.4 の表は推測だった (下の差) |
| サーバーの ID | `server_address` と `remote_identifier` が違えば起動時に警告 | Android はサーバー アドレスを ID に使う |
| 設定の検査 | `server_address`・`remote_identifier` は DNS 名か IP の文字だけ・`display_name` は 64 文字以下で制御文字なし | プロファイルに入る値を入口でも絞る (生成側でもエスケープする) |
| 更新の識別子 | `devices.profile_id` (0004)。発行は NULL (= 自分の id)、更新は旧端末の `COALESCE(profile_id, id)` を写す。PayloadIdentifier はこれ・PayloadUUID は端末ごと | replaces_device_id を辿る形は保持期間で旧端末の行が消えると切れる |
| プロファイルの文言 | mobileconfig に PayloadDescription (利用者の言語)・ps1 の案内 (利用者の言語)。接続名 (PayloadDisplayName・UserDefinedName・Windows の接続名) は設定の `display_name` のまま | 接続名は組織が決める名前で 言語で変えると Windows の再実行で別の接続になる |
| 提案の突き合わせ | `profile::proposals` に各 OS の組を strongSwan の書き方でも持ち contrib の swanctl.conf と単体試験で照合。IKE 結合試験でクライアントの提案をその組だけにして接続 | 設計 §7.1 |
| pwsh の試験 | 生成した ps1 (通常・日本語・悪意のある値) を PowerShell の構文解析器で読み 変数の値と呼ぶコマンドの一覧を確かめる。`pwsh` が無いか動かなければ飛ばす。`IKEPASS_PWSH` で別の pwsh を指せる | この Mac の Homebrew の pwsh 7.6.6 は起動時に落ちる (System.Runtime.Numerics の読み込み)。公式コンテナ `mcr.microsoft.com/powershell` (7.4.2) を包む script を `IKEPASS_PWSH` に渡して通した |

### 設計書との差

design.md を直したもの。

| 項目 | 設計書 (M3 まで) | M4 (design.md も修正) | 理由 |
|---|---|---|---|
| §1.4 UI | ja / en | 言語の決め方を追記 | 実装の形 |
| §2.4 発行 | OS 別の受け取り画面 | 発行フォームで OS を選ぶことを明記 | |
| §2.9 更新 | 新しいプロファイル | 置き換わる仕組み (Apple は PayloadIdentifier・Windows は同じ接続名・Android は手で) | M1 の先送り |
| §4.3 経路 | /lang なし | `POST /lang`・言語の決め方・受け取り画面に切り替えを出さない理由 | |
| §5.1 テーブル | profile_id なし | `devices.profile_id` | 上の表 |
| §6.1 設定 | windows_split_routes なし | 追加 | 分割トンネル |
| §7.1 暗号の組 | 共通方針だけ | OS ごとの組の表。Android は IKE に ECP が無く CBC + MODP-2048 で一致 | AOSP VpnIkev2Utils |
| §7.2 mobileconfig | PayloadIdentifier は端末ごと | 更新の鎖の最初の端末から・PayloadDescription | M1 の先送り |
| §7.3 Windows | New-EapConfiguration・バッククォートの継続行・分割トンネルなし | 固定の EAP の XML・splatting・分割トンネル・rasdial の失敗時の案内・エスケープの規則・文字コードの理由・Content-Type | 生成の安全と読みやすさ |
| §7.4 Android | 欄「IPSec サーバー証明書 / サーバー ID」に FQDN をコピー・CA は「システム証明書を使用」 | サーバー ID の欄は無い (サーバー アドレスが ID)・CA は「(サーバーを確認しない)」のまま (IKEv2 ではシステムの CA で検証)・サーバー証明書は「(サーバーから受信)」のまま・AOSP の日英の表示・13〜16 の差 | AOSP の実物を読んだ |
| §7.5 参照 | | AOSP の 2 つ・PowerShell の文字コード | |
| §9 crate | fluent-templates | fluent-bundle + fluent-syntax | 上の表 |
| §10.3 試験 | ps1 のスナップショット | Android の欄・文言の網羅・pwsh の構文解析・IKE 結合試験の OS 別の提案 | |

threat-model.md も直した: P5 (Android の CA の欄の意味と ID)・R14 を追加 (ps1 の秘密がスクリプト ブロックのログと rasdial の引数に残りうる)。

design.md を直していないもの。

| 項目 | 設計書 | M4 | 理由 |
|---|---|---|---|
| §7.3 GCM の IKE | 要実機試験 | 試していない (IKE は CBC のまま) | Windows の実機が要る (M6) |
| §7.4 コピーの後 | 画面で消去を案内 (threat-model R9) | 案内していない | Android はクリップボードの消去を Web から確実にはできない。文言は M6 で実機の挙動を見て決める |

### 先送り

| 項目 | 時期 |
|---|---|
| 秘密を入れない ps1 (初回の接続で貼り付け) を選べるようにする (R14) | 要望が出てから |
| rasdial で保存した資格情報が次回に使われるか・`+` を含む ID・GCM の IKE・非管理者での Set-VpnConnectionIPsecConfiguration | M6 (Windows 実機) |
| iOS / macOS で同じ PayloadIdentifier の未署名のプロファイルが「置き換え」になるか | M6 (実機) |
| Android の欄の名前 (Samsung など)・システム CA で Let's Encrypt の証明書が通るか・提案の一致 | M6 (実機) |
| strongSwan Android アプリの .sswan | 後続 (設計 §7.4) |
| Android の IKE の GCM (gateway に aes256gcm16-prfsha256-modp2048 か curve25519 を足すか) | M6 で実機の提案を見て |
| 管理画面の文言の翻訳 | M5 (画面と一緒に) |
| 通知のメールの文言 | M5 |
| PowerShell の署名 | 後続 |

### 試験

| 種類 | 数 | 内容 |
|---|---|---|
| 単体 (src) | 153 (M3 から +21) | i18n: 交渉・cookie 優先・ftl の構文・両言語のキーと変数の一致・全メッセージの整形・テンプレートとコードのキー・動的なキー・時間の表示。ps1: 引用・英語 / 日本語 + 分割トンネルのスナップショット・悪意のある値のスナップショット・BOM と CRLF・pwsh の構文解析。Android: 日英のスナップショット・AOSP の表示との一致。mobileconfig: 更新で識別子を引き継ぐ (スナップショット)・説明の言語。提案と contrib の照合。設定: 値の文字・経路・Android の警告。受け取り: OS 別の手順のキー・コマンド |
| 結合 tests/m4.rs | 5 | Windows の受け取り画面とスクリプト (ヘッダー・BOM・中身・1 回限り・監査)・Android の欄の順と伏せ字と payload の消去・発行フォームの OS・言語 (Accept-Language・cookie・エラー画面・problem+json・open redirect・他サイトからの POST・日本語の ps1)・2 回の更新で PayloadIdentifier が変わらない |
| 結合 tests/it_ike.rs | 1 (`#[ignore]`・ケース +3) | クライアントの提案を Windows / Android / Apple の組だけにして接続 (IKE と ESP の算法を確認) |
| 既存 | m1 19・m2 14・m3 13・server 8・it_radius 1 | m1 の「プロファイルの無い OS」を windows から android に変えた。試験の client は既定で Accept-Language: en を送る |

- scripts/it-radius.sh 2 回 (16 秒台)・scripts/it-ike.sh 2 回 (110 秒) とも全ケース PASS。追加の 3 ケースは IKE が Windows / Android で AES_CBC-256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/MODP_2048・Apple で AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_384、ESP はどれも AES_GCM_16-256。時間を測るケースより前に置き 終わったら `swanctl --terminate` で消す (他のケースの待ち時間に関わらない)
- pwsh の構文解析は既定の `cargo test` では この Mac の pwsh が壊れているため飛ぶ。`IKEPASS_PWSH=<公式コンテナを包む script>` で 3 件とも通した (PowerShell 7.4.2)。Windows PowerShell 5.1 そのもので読んだわけではない (BOM の扱いは M6 の実機で確かめる)

### 新しい crate

| crate | 版 | 用途 |
|---|---|---|
| fluent-bundle | 0.16.0 | 文言の整形 |
| fluent-syntax | 0.12.0 | ftl のメッセージの一覧 (試験と起動時) |
| unic-langid | 0.9.6 | 言語の ID |

- 推移で intl-memoizer・intl_pluralrules・type-map・self_cell・fluent-langneg が入る (MIT OR Apache-2.0)
- cargo deny: advisories / bans / licenses / sources とも ok。新しい除外なし

## M5

管理画面・管理 API・通知の送信・監査の CLI と出力・GeoIP (MMDB)・メトリクスの網羅・Windows のスクリプトで秘密を入れない形 (S-4)。

### 決めたこと

| 項目 | 決定 | 理由 |
|---|---|---|
| 管理者の判定 | ログイン時の `admin_groups` との一致 (M1 からセッションに記録) をそのまま使う。管理の全経路は `AdminAuthed` で 非管理者は 403・未ログインは GET がログインへ・POST が 401 | IdP に毎回問い合わせない。グループから外れても最長 8 時間 (セッションの絶対期限) は管理者のまま |
| 管理者の再認証 | 求めない | 設計に無い。失効は取り消せないが 業務妨害の対策は監査と持ち主への通知 (threat-model §5)。必要なら後続で step-up の purpose を足す |
| 管理の操作 | 許可 (pending_admin → active・承認は作らない)・却下 (pending のみ → revoked `admin_reject`)・失効 (`admin`)・セッションの切断 (DAE `admin_disconnect`)。どれも状態に対して冪等 | 設計 §2.3・§4.7・§8.5。却下の経路は §4.4 に無かったので足した |
| 失効の主体 | `Revoker::{Admin, Api}` を追加。`revoked_by` は `admin:<user id>` / `api:<token id>`・監査の actor_type は admin / api | 誰の操作か監査と端末の行の両方に残す |
| 管理 API | `/api/v1/*` を public に置き Bearer だけで認証 (cookie を見ない)。scope は devices:read / devices:revoke / audit:read。`since` は監査の seq | seq は連鎖の順序で一意。時刻だと同じミリ秒の行で取りこぼす |
| トークン | `ikp_` + 256 bit の base64url。DB には SHA-256 だけ。作成時に 1 回だけ stdout へ (説明は stderr)。期限は任意。最終利用は 60 秒ごとに更新 | 設計 §4.4。stdout に値だけを出すとスクリプトで受けやすい |
| CLI | `admin token create / list / revoke`・`audit verify`・`audit export`。設定は `load_raw` で読み DB だけを開く (秘密の環境変数は要らない)。マイグレーション未適用なら止まる | 管理者のシェルに環境ファイルが無くても使える |
| `audit verify` | 連鎖 (最初の不一致の seq) に加え devices / approvals と `device.issue` / `approval.create` を突き合わせる (監査の最古の行より新しい行だけ)。問題は終了コード 1・実行できないときは 2 | threat-model §4 の「承認行を監査と突合 (`audit verify`)」 |
| 監査の出力 | `[audit] export = none / stdout / syslog`。2 秒ごとに `audit_export` の seq の次から JSON Lines。syslog は `/dev/log` へ BSD 形式 (`syslog(3)` と同じ)。書けなければ seq を進めず次回 (syslog は接続し直す) | DB の外へ確実に出す。トランザクションの中で書くとロールバックした行が出る |
| 通知の送信 | outbox を 5 秒ごとに読み 1 回 32 行を並行に送る。成功で `sent_at`・失敗で `next_attempt_at = 今 + 30 秒 × 2^(n−1)` (最大 1 時間)・`created_at + retry_hours` を越えるなら `dead_at` + 監査 `notify.give_up` + `ikepass_notify_dropped_total` | 24 時間で 30 回。最初の 1 時間に 8 回 |
| 恒久的な失敗 | SMTP の 5xx (宛先の誤りなど)・宛先の形の誤り・設定から消えた Webhook・SMTP 未設定は 1 回で断念 | 再送しても直らない |
| SMTP | lettre 0.11 (`tokio1-rustls`・`ring`・`rustls-platform-verifier`。既定の native-tls を外す)。STARTTLS 必須 (`Tls::Required`) か SMTPS (`Tls::Wrapper`)。`notify.ca_file` があればその CA だけを信頼。接続は 1 通ごと (pool なし) | rustls だけ。OIDC と同じく OS の信頼ストアで検証 |
| メールの形 | プレーンテキスト・UTF-8。件名と本文は Fluent (`mail-<event>-subject/body`)。差し込むのは決まった項目だけで 制御文字は空白にする。Message-ID は行ごとに固定 | 秘密が payload に紛れても出ない (試験で確認)。ヘッダーへの改行の注入を防ぐ |
| 通知の言語 | ログインのたびに画面の言語 (cookie → Accept-Language → 既定) を `users.locale` に記録し 本人宛ての行に写す。管理者宛ては `server.default_locale` | 設計 §1.4 の言語の決め方をそのまま使う |
| Webhook | Standard Webhooks。`webhook-id = msg_<行の ID>` (再送でも同じ)・`webhook-timestamp` は送った時刻・本文は `{type, timestamp, data}`。`whsec_` で始まる秘密は残りを base64 (padding は任意) として鍵に・それ以外は文字列のバイト。redirect は追わない。2xx 以外は再送 | 参照ライブラリの試験ベクタ 2 つ (文字列と 256 byte) で一致を確認 |
| Webhook の宛先の表示 | ログ・監査・管理画面の設定表示では host (設定表示は origin) まで | URL の経路にトークンを持つサービスが多い |
| 発行の確認の画面 | `GET /devices/{id}/review`。発行の通知のリンク先。見るだけで 失効はボタン (POST + CSRF)。他人の端末は 404 | 設計 §8.6 の「リンク単体では失効しない」 |
| 期限の案内 | スケジューラの段 6。14 日前と 3 日前を各 1 回 (`devices.remind14_at` / `remind3_at`)。資格情報がその日数以下の端末と 更新で置き換え中の旧端末は送らない。14 日の窓を逃したら 3 日だけ | 設計 §2.9 |
| 新しいイベント | `device_allowed` (管理者の許可を本人へ・既定 ON) | 許可されたことを本人が知る手段が他に無い |
| GeoIP | `Mmdb` (maxminddb 0.33)。country は `country.iso_code`・ASN は `autonomous_system_number` を `AS<n>`。起動時に読めなければ起動しない・SIGHUP で読み直し 失敗は前の DB のまま。承認と発行のときにブラウザの国と ASN を記録 | M2 の判定 (承認の行の値 → 無ければ承認時の IP を引く) はそのまま |
| SIGHUP | TLS と GeoIP を読み直し 監査 `system.reload` を書く。設定ファイルは読み直さない | `admin.config_reload` は設定の読み直しが無いので書かない |
| メトリクス | 既知のラベルの値を起動時に 0 で登録。`ikepass_notify_sent_total`・`ikepass_notify_dropped_total`・`ikepass_admin_actions_total`・`ikepass_api_requests_total`・`ikepass_audit_export_total`・`ikepass_geo_loaded` を追加。`ikepass_notify_failures_total` は失敗した送信の回数 | 一度も起きていない counter が /metrics に無いと監視の式が書きにくい |
| CSV | UTF-8 BOM・CRLF・RFC 4180 の引用。`= + - @` タブ CR で始まるセルに `'` を前置 (OWASP CSV Injection)。最大 1 万行。出力は監査 `admin.audit_export` | Excel で日本語が化けない・式として実行させない |
| 設定の表示 | `Config` に Serialize を付け JSON → null を落として TOML で表示。Webhook の URL は origin まで | 秘密は設定に無い (環境変数の名前だけ) |
| S-4 (PO の決定) | `[vpn] windows_embed_secret` (既定 true)。false なら `$secret` も rasdial の接続も無いスクリプトにし 受け取り画面の手順を「最初の接続で貼り付け」に替える | `windows_split_routes` と同じ `[vpn]` の Windows の項目に並べた |

### 設計書との差

design.md を直したもの。

| 項目 | 設計書 (M4 まで) | M5 (design.md も修正) | 理由 |
|---|---|---|---|
| §2.2 スケジューラ・通知 | 通知の再送は M5・lettre | 期限の案内を追加・lettre (rustls) | 実装 |
| §2.9 期限の案内 | 14 日前と 3 日前 | 各 1 回・送らない端末の条件 | 上の表 |
| §4.3 経路 | review なし | `GET /devices/{id}/review` | 発行の通知のリンク先 |
| §4.4 管理 | 9 経路 | reject・セッションの切断・audit.csv を追加。scope・`since` の意味・トークンの形・管理者の判定と再認証なし・監査と通知 | 上の表 |
| §4.5 エラーコード | | `E_SESSION_NOT_FOUND` 404 | 管理画面の切断 |
| §4.6 レート制限 | | 管理 API 120 / 分 / トークン | |
| §5.1 テーブル | | `audit_export`・`users.locale`・`devices.remind14_at / remind3_at`・`outbox.locale` (0005) | |
| §5.5 保持期間 | outbox なし | 送信済み・断念から 30 日 | |
| §6.1 設定 | | `[notify] retry_hours / ca_file`・`smtp.username / timeout_secs`・`webhook.events`・`[audit]`・`[vpn] windows_embed_secret`。SIGHUP で読み直すもの | |
| §7.3 Windows | 秘密を入れる形だけ | `windows_embed_secret = false` の形 | S-4 |
| §8.1 メトリクス | 13 個 | 6 個を追加・0 での登録・ゲージの更新の契機 | 上の表 |
| §8.3 監査 | admin.config_reload | 書かない (設定の読み直しが無い)。`session.disconnect`・`admin.audit_export`・`admin.token_create / revoke`・`notify.give_up`・`system.reload` を追加。`audit verify` の突合と終了コード・JSON Lines の出し方 | |
| §8.4 不一致 | MMDB (N-9) | 使う項目・読み直し・承認と発行での記録 | |
| §8.5 管理機能 | CSV 出力 | CSV インジェクションの対策・設定の表示で隠すもの | |
| §8.6 通知 | 7 種 | `device_allowed` を追加・イベント名と送り先の設定・言語・Webhook の形と鍵・再送の時刻表と断念 | |
| §9 crate | lettre・maxminddb | 版と機能 | |
| §10.3 試験 | | API (M5) の行 | |

threat-model.md も直した: R14 (秘密を入れない形を選べる)。

design.md を直していないもの。

| 項目 | 設計書 | M5 | 理由 |
|---|---|---|---|
| §4.7 冪等 | `Idempotency-Key` は POST /devices | 管理 API の revoke は状態に対して冪等で キーは受けない | §4.7 の「revoke は状態に対して冪等」 |
| §8.6 再送の時刻表 | 指数バックオフで 24 時間 | 30 秒から倍々・最大 1 時間 | 設計は間隔を決めていない (§8.6 に書き足した) |

### 先送り

| 項目 | 時期 |
|---|---|
| 管理者の操作の再認証 (step-up) | 要望が出てから |
| 管理画面で承認の取り消し (端末を残して切断し再接続させない) | 要望が出てから (今は切断か失効) |
| 管理 API での監査の読み出しの監査 (`admin.audit_export` は画面の CSV だけ) | 必要なら |
| 通知の送信の複数台での調停 (2 台で同じ行を送りうる) | スケジューラと一緒に |
| 管理者向けの通知の集約 (flag が続くとき) | 実運用の量を見て |
| メールの HTML・DKIM | 後続 (DKIM は送信側の MTA の仕事) |
| GeoIP の DB の自動更新 | 運用 (geoipupdate などで置き換えて SIGHUP) |
| 監査の擬名化 | 後続 (threat-model §7) |
| Windows で秘密を入れない形の実機の確かめ (資格情報の保存の画面) | M6 |

### 試験

| 種類 | 数 | 内容 |
|---|---|---|
| 単体 (src) | 169 (M4 から +16) | Webhook の署名 (Standard Webhooks の試験ベクタ 2 つ)・`whsec_` の鍵・Debug と host で秘密を隠す・再送の時刻表 (24 時間で 30 回)・全イベントの文面 (両言語・payload の他の値が出ない)・時刻の書式・CSV のセル (式の文字・引用)・日付・LIKE のエスケープ・トークン名・MMDB の読み (試験で作った DB)・イベント名の往復・syslog の形・Windows の秘密なしのスナップショットと pwsh の構文解析 (4 件目)・受け取り画面の手順 |
| 結合 tests/m5.rs | 14 | 管理の全経路の認可 (未ログイン・非管理者 403・CSRF つきでも 403・利用者側の IDOR)・許可 / 却下 / 失効 / 切断と冪等と監査と通知・検索のエスケープ・監査の画面と CSV (式のセル)・設定の表示に秘密と Webhook の経路が出ない・管理 API (401 と WWW-Authenticate・scope・冪等な失効・since の続き・失効と期限切れのトークン・保存は SHA-256 だけ)・レート制限・CLI (トークンの作成と一覧と失効・`audit verify` の突合と改ざんの seq・`audit export`)・SMTP (STARTTLS と SMTPS・AUTH・日本語の件名と本文・確認のリンク・秘密が無い) と Webhook (署名の検証)・再送の時刻表どおりの 30 回と断念と監査・恒久的な失敗・期限の案内 (各 1 回・対象外の端末・窓を逃した場合)・MMDB での承認の国と ASN と flag と SIGHUP の失敗・JSON Lines の出力 (失敗で進まない・syslog)・/metrics の名前とラベル・DAE の失敗を管理者へ |
| 既存 | m1 19・m2 14・m3 13・m4 5・server 8 | そのまま通る。試験の設定に `[notify.smtp]` を足した (SMTP が無いとメールを積まなくなったため)。m2 の geo の試験は空の MMDB を作って使う (存在しないパスは起動で止まるようになった) |

- 再送の時刻表は `process_due(now)` に時刻を渡して進めた。tokio の時間を止める形は使っていない: 時刻は DB の `next_attempt_at` と比べるため 壁時計を差し替える必要があり sqlx の待ち (タイマー) も時間を止めると進んでしまう
- SMTP はプロセス内の偽のサーバー (tests/support/smtp.rs。rcgen の自己署名・tokio-rustls・AUTH PLAIN / LOGIN・451 と 550)。Webhook も TLS の偽の受信 (tests/support/hook.rs)。mailpit などのコンテナは使っていない
- MMDB は試験の中で書く (tests/support/mmdb.rs。IPv4・24 bit のレコード)。MaxMind の試験用 DB は使っていない (crate に同梱されておらず 取り込むと出典の管理が要る)
- pwsh の構文解析は `IKEPASS_PWSH` に公式コンテナ (`mcr.microsoft.com/powershell`) を包む script を渡して 4 件とも通した

### 新しい crate

| crate | 版 | 用途 |
|---|---|---|
| lettre | 0.11.24 (既定の機能なし・`smtp-transport`・`builder`・`tokio1-rustls`・`ring`・`rustls-platform-verifier`) | SMTP (STARTTLS / SMTPS)・メールの組み立て |
| maxminddb | 0.33.0 (ISC・既定の機能なし) | GeoIP の MMDB |
| tokio (dev) | 機能 `io-util` を追加 | 試験の SMTP サーバー |

- 推移で quoted_printable (0BSD)・email-encoding・mime・httpdate・fastrand・socket2・ipnetwork・memchr が入る
- cargo deny: advisories / bans / licenses / sources とも ok。deny.toml の licenses に `0BSD` を足した (quoted_printable。条件の無い許諾で MIT OR Apache-2.0 の配布と両立する)。重複の警告は main と同じ 18 件 (増えていない)
- OpenSSL・native-tls・aws-lc-rs は依存に無い (`cargo tree -i` で確認)
- scripts/it-radius.sh 2 回 (16〜17 秒)・scripts/it-ike.sh 2 回 (110 秒) とも全ケース PASS。M5 で結合試験の中身は変えていない

## M6

パッケージ・配布・CI・運用と利用者の文書・公開前の硬化。PO の決定 S-5 と S-6。

### 決めたこと

| 項目 | 決定 | 理由 |
|---|---|---|
| S-5 (PO の決定) | 管理者の取り消せない操作 (失効・却下・切断) にも再認証 (step-up) を求めない。M5 のまま | 業務妨害の対策は監査と持ち主への通知。step-up は要望が出てから purpose を足す |
| S-6 (PO の決定) | 管理者のセッションは絶対 1 時間。`[session] admin_absolute_secs` (既定 3600・300..=604800・`absolute_secs` 以下)。利用者は絶対 8 時間 (`absolute_secs`)・無操作 1 時間 (`idle_secs`) のまま設定に出した | 管理者の判定はログイン時だけ (IdP に毎回聞かない)。グループから外した人が 1 時間以内に管理者でなくなる |
| セッションの寿命 | ログイン時の `is_admin` で寿命を決めて `expires_at` と cookie の Max-Age に入れる。無操作の判定と掃除も `idle_secs` を使う | 定数 `SESSION_ABSOLUTE_MS` / `SESSION_IDLE_MS` を設定に置き換えた |
| release の profile | `lto = "fat"`・`codegen-units = 1`・`strip = "symbols"`・`panic = "unwind"` | 設計に panic の指定は無かった。abort は 1 つの要求の bug で全接続を落とす。tokio と hyper は task の panic を閉じ込める |
| 静的バイナリ | cargo-zigbuild (x86_64 / aarch64 の musl)。手元は Docker のイメージ `ghcr.io/rust-cross/cargo-zigbuild` に 1.99.1 を入れて作った。CI は taiki-e/install-action と pip の ziglang | Mac から両方作れる。ring と同梱の SQLite の C も zig cc で通る |
| コンテナ | `rust:1.99.1-alpine` でビルド (musl が既定で静的) → `gcr.io/distroless/static-debian13:nonroot`。65532:65532・`VOLUME /var/lib/ikepass`・`IKEPASS_CONFIG`・`CMD ["serve"]`・OCI のラベル・HEALTHCHECK。13.5 MB | debian12 から 13 へ。CA 証明書と tzdata を含む |
| HEALTHCHECK | `ikepass healthcheck` (設定の `metrics_listen` へ HTTP/1.1 で GET /healthz・ワイルドカードはループバックへ)。metrics のリスナーに /healthz を足した | distroless に curl が無い。public は TLS のことがあり 証明書の検証が要る |
| ログの色 | stderr が端末のときだけ ANSI の色 | journald とコンテナのログにエスケープが混じっていた |
| systemd | ExecReload (SIGHUP)・StateDirectory・Protect* / Restrict* 一式・`SystemCallFilter=~@privileged @resources`・LimitNOFILE。PrivateUsers は付けない | Fedora 44 の systemd 259 のコンテナで起動・reload・`systemd-analyze security` 1.4 (OK) を確認 |
| パッケージ | cargo-deb / cargo-generate-rpm のメタデータ。利用者は systemd-sysusers (無ければ useradd)。設定は conffile / `noreplace`。有効化も起動もしない。鍵・env・DB は消さない。deb は `Depends: passwd`・rpm は自動の依存を切る (静的バイナリ) | Debian trixie (arm64 / amd64) と Fedora 44 で導入・再導入・削除を確認 |
| 鍵の更新 | `ikepass keys status` (表と鍵ごとの行数)・`ikepass keys rotate` (端末の NT ハッシュを primary で暗号化し直す・1 つのトランザクション・監査 `keys.reseal`)。受け取りの payload と冪等の応答は期限で消えるのを待つ。設定と鍵だけを読む (`config::load_keyring`) | 鍵リングは複数の鍵を持てたが 暗号化し直す道具が無かった。設計の `--to <id>` は primary と同じことなので付けない |
| cargo audit | `.cargo/audit.toml` に deny.toml と同じ 2 件の例外 | CI で両方を流す |
| CI | fmt・clippy・test (stable と 1.100)・deny・audit・musl 2 種のビルドと x86_64 の起動・コンテナのビルドとスモーク・it-radius・it-ike (xfrm の modprobe)。release は tag で archive・deb・rpm・CycloneDX・SHA256SUMS・任意で cosign keyless・ghcr の multi-arch イメージ (provenance と SBOM)・draft のリリース | actionlint 1.7.7 (Docker) で両方を検査 |
| 結合試験の Linux 対応 | 変更なし。compose に `host.docker.internal:host-gateway` があり 試験は Linux で 0.0.0.0 に bind する (M2 から)。IKE は kernel-netlink なので CI でモジュールを読み込む | 手元は Docker Desktop だけで確認。Linux の runner は CI で初めて走る |
| 文書 | 運用者と利用者向けは英語 (docs/install.md・operations.md・user-guide.md・real-device-tests.md・README・SECURITY・CONTRIBUTING・CHANGELOG)。設計・脅威・開発メモは日本語のまま | OSS の読み手 |
| Prometheus | contrib/prometheus/ikepass-alerts.yml (13 規則)。promtool 3.5.0 で検査 | 運用の文書から参照 |

### 硬化の点検

threat-model §4.2 の対策をコードと試験で確かめた。

| 脅威 | 実装 | 試験 |
|---|---|---|
| CSRF | 同期トークン (定数時間比較)・Origin / Sec-Fetch-Site・SameSite=Lax | session.rs の単体・m1 |
| IDOR | 所有者か管理者の検査 | m1・m5 (他人の端末は 404・非管理者は 403) |
| 受け取り画面 | 1 回限り・10 分・セッションに束縛・no-store・Referrer-Policy same-origin | m1・m6 (no-store とヘッダー) |
| internal のなりすまし | TLS 無しはループバック以外を設定エラー・Basic を SHA-256 の上で定数時間比較・任意で mTLS | config の単体・m2・server |
| NT ハッシュの範囲 | active・期限内・承認ありの端末だけ | m2・it-radius |
| BlastRADIUS | contrib の clients.conf で `require_message_authenticator = yes` | it-radius (FreeRADIUS 3.2.10) |
| 偽の Disconnect | DAE はループバック (contrib)・Message-Authenticator・応答の Authenticator の検証 | dae の単体・properties (1 bit の改ざん)・it-ike |
| 監査の改ざん | ハッシュ連鎖・外部出力・`audit verify` | m5 |
| 画面の埋め込み等 | CSP・HSTS・nosniff・Referrer-Policy same-origin・X-Frame-Options を public の全応答に | m6 (エラー・転送・静的ファイル・API を含む 17 の応答) |
| cookie | `__Host-`・Secure・HttpOnly・SameSite=Lax・Path=/・Domain なし (session・flow・lang の 3 つ) | m6 |
| 入力の解析 | rlm_rest の本文・DAE の応答 | properties (proptest 512 回ずつ) |
| 依存 | cargo deny (advisories / bans / licenses / sources ok・重複の警告 18 件は M5 と同じ)・cargo audit (例外 2 件のみ) | CI |

見つけた穴と扱い。

| 項目 | 扱い |
|---|---|
| FreeRADIUS の `-X` / `-CX` が内部トークンを平文で出す (3.2.10 の it-radius のログで確認) | install.md と operations.md で警告・入れ替えの手順。threat-model §4.2 に追記 |
| ikepass はメールのドメイン (`hd`) を見ない。誰でもログインできる IdP の設定と `default_class` で組織外の人が発行できる | install.md §5.3 で Google は Internal 必須と明記。threat-model R15。ドメインの許可の一覧は S-7 で入れた |
| 接続を伴わない authorize の急増の警告 (threat-model P4 の後続) | 未実装のまま。拒否の急増は Prometheus の規則 `IkepassRejectSpike` で拾う |
| internal と metrics のリスナーにセキュリティ ヘッダーが無い | ブラウザ向けではないので付けない |
| `network_mode: host` のコンテナは非 root で 443 に bind できない (`cap_add: [NET_BIND_SERVICE]` でも) | 文書で 4443 + リバースプロキシか nftables の redirect にした (確認済み)。設計 §6.3 の例を直した |

### 設計書との差

design.md を直したもの。

| 項目 | 設計書 (M5 まで) | M6 (design.md も修正) | 理由 |
|---|---|---|---|
| §1.4 配布 | 静的バイナリ・コンテナ・RPM | deb を追加・x86_64 / aarch64 | 実装 |
| §4.3 セッション | 8 時間 | 絶対 8 時間・無操作 1 時間・管理者は絶対 1 時間 (`[session]`) | S-6 |
| §4.4 管理者 | グループから外れても最長 8 時間・再認証なし (v0.1) | 1 時間以内に効く・再認証なしは S-5 の決定 | S-5・S-6 |
| §5.3 鍵 | `crypto.keys`・`keys rotate --to <id>` が全行を暗号化し直す | `key_file` / `keys_env`・`keys rotate` は端末の NT ハッシュだけ・`keys status`・手順 | 実装 (受け取りと冪等の行は短命) |
| §6.1 設定 | | `[session]` | S-6 |
| §6.2 systemd | M0 のユニット | 硬化したユニット全文・PrivateUsers を付けない理由・sysusers | 上の表 |
| §6.3 コンテナ | distroless static (debian12)・FreeRADIUS は host | debian13・HEALTHCHECK・読み取り専用・cap_drop・ホストのネットワークでの 443 の扱い・keys_env | 上の表 |
| §6.4 TLS | HSTS・CSP `default-src 'self'`・Referrer-Policy same-origin・受け取りは no-store | 実際に付けるヘッダー全部 (CSP の全指令・nosniff・X-Frame-Options)・proxy でも HSTS | 実装に合わせた |
| §8.2 ヘルス | | metrics の /healthz・`ikepass healthcheck` | 上の表 |
| §8.3 監査 | | `keys.reseal` | 上の表 |
| §9 crate | | zigbuild・release の profile・proptest (試験だけ)・audit の例外 | 上の表 |
| §10.3 試験 | | 性質・API (M6)・配布の行 | 上の表 |

threat-model.md も直した: §4.2 に 3 行 (ヘッダー・管理者の権限の残留・FreeRADIUS の `-X`)・P3 に S-5・§9 に R15。

### 先送り

| 項目 | 時期 |
|---|---|
| 実機試験 (docs/real-device-tests.md) | PO |
| ドメイン (メール / `hd`) の許可の一覧 | S-7 で対応 |
| 管理者の操作の step-up | 要望が出てから (S-5) |
| GitHub Actions の実行 (CI と release は actionlint までで 実際には走らせていない) | 公開の後 |
| aarch64 の .deb / .rpm を実機の arm64 Linux で systemd から起動 (Docker の Debian / Fedora で導入までは確認) | 公開の前に任意 |
| release の署名 (cosign keyless) を有効にするか (`vars.SIGN_RELEASE`) | PO |
| ghcr の OWNER・リポジトリの URL (`Cargo.toml repository`・文書の `OWNER`) | 公開時 |
| ACME の内蔵・PostgreSQL・SCIM | 後続 (§10.1) |

### 試験

| 種類 | 数 | 内容 |
|---|---|---|
| 単体 (src) | 171 (M5 から +2) | `[session]` の既定と範囲と大小・管理者の寿命の計算 |
| 結合 tests/m6.rs | 5 | 管理者のセッションが 1 時間で切れ グループを外して入り直すと 403・寿命の設定 (900 / 7200 / 無操作 600)・public の全経路のヘッダーと no-store・cookie 3 つの属性・`keys rotate` (鍵が欠ければ何も変えず終了コード 2・2 件を暗号化し直す・k2 だけで開ける・2 回目は 0 件・監査 1 行・`audit verify` が通る) |
| 性質 tests/properties.rs | 8 | 上の表 (proptest・各 512 回) |
| 既存 | m1 19・m2 14・m3 13・m4 5・m5 14・server 8 | そのまま通る。m1 の無操作の試験は定数の代わりに設定の値を使う |
| 結合の script | it-radius 2 回 (24 / 17 秒)・it-ike 2 回 (114 / 111 秒) | 全ケース PASS。中身は変えていない |
| MSRV | 1.95.0 (`rust:1.95-slim` で `cargo test --locked`) | 全件 PASS (単体 171・m1〜m6・properties・server) |
| 配布 | 静的バイナリ (alpine の amd64 / arm64 で version・config check・migrate)・コンテナ (scripts/container-smoke.sh: 読み取り専用・cap_drop ALL・no-new-privileges で healthy・/healthz のヘッダー・/readyz は oidc not_configured で ready・SIGTERM で終了コード 0)・host のネットワーク (4443 で起動・443 は Permission denied)・systemd 259・deb (Debian trixie arm64 / amd64)・rpm (Fedora 44 aarch64) | Docker |

### 新しい crate と道具

| 名前 | 版 | 用途 |
|---|---|---|
| proptest (dev) | 1.12.0 (既定の機能なし・`std`) | 性質の試験。推移で rand_xorshift・unarray |
| cargo-zigbuild (Docker のイメージ) | イメージの latest (zig 0.16.0) に Rust 1.99.1 | 静的バイナリ |
| cargo-deb / cargo-generate-rpm / cargo-cyclonedx | 3.8.0 / 0.21.1 / 0.5.10 (Docker の volume `ikepass-cargo-tools` に入れた) | パッケージと SBOM |
| actionlint / promtool / shellcheck | 1.7.7 / Prometheus 3.5.0 / stable (どれも Docker) | 検査 |

- cargo deny: advisories / bans / licenses / sources とも ok。例外は増やしていない
- OpenSSL・native-tls は依存に無いまま

## S-7

ログインの制限 (threat-model R15)。PO の決定で v0.1 に入れた。

### 決めたこと

| 項目 | 決定 | 理由 |
|---|---|---|
| 設定 | `[oidc] allowed_email_domains` (既定 空)・`allow_unverified_email` (既定 false)・`[oidc.required_claims]` (名前 → 値の一覧。文字列 1 つも可) | `[oidc]` の流儀に合わせた。`hd` や `tid` を個別の設定にせず汎用の `required_claims` 1 つにした (40 行ほどで済んだ) |
| ドメインの一致 | `email` の最後の `@` の後ろを ASCII の小文字にして完全一致。`.example.com` は下位ドメインだけ (自身は含まない・両方なら 2 つ書く)。それ以外の接尾辞の一致はしない | `badexample.com` や `example.com.evil.test` を通さない。`.` の意味は cookie の Domain と同じ感覚 |
| 設定の値 | 小文字の DNS 名 (`is_valid_domain`)・先頭の `.` は 1 つだけ。IDN は punycode | 大文字を受けて黙って小文字にするより 間違いに気付かせる |
| email_verified | true か文字列 `"true"` だけ。無いものは false。`allow_unverified_email` で緩める | Google と Keycloak と Okta は送る。Entra ID は既定で送らない |
| 出所 | email と email_verified は同じ出所 (ID トークン、無ければ UserInfo)。クレームも ID トークン → UserInfo。groups と同じ後戻り。UserInfo の失敗は無い扱いで拒否 | ID トークンの email と UserInfo の email_verified を混ぜない |
| 拒否 | 利用者の upsert とセッションの前。監査 `login.denied` (result `fail`。管理画面の絞り込みが ok / fail だけなので) の details は reason (`email_domain` / `required_claim`)・cause (`missing` / `unverified` / `not_allowed`)・ドメインかクレーム名・sub・purpose。メトリクス `ikepass_login_denied_total{reason}` (2 値を 0 で登録)。画面は `E_ACCOUNT_NOT_ALLOWED` (403・ja / en)・再試行のリンク | アドレス全体は監査にもラベルにも入れない。組織外の人の行を users に残さない |
| 一覧が空で `default_class` あり | 起動と `config check` で警告 (R15 を指す)。失敗にはしない | IdP 側で制限している既存の構成を止めない。`required_claims` があれば警告しない |
| 既存の端末 | RADIUS の authorize / post-auth は email を見ない (変えない)。今の承認の終わりまで使え 次の承認のログインで止まる。発行と承認の step-up は毎回 /oidc/callback を通るので すり抜けは無い | 設計どおり RADIUS を IdP の情報から切り離す。すぐ止めるのは管理画面の失効 |
| 保存する email | ID トークンに無く UserInfo にあれば UserInfo のものを保存するようになった。`email_verified` が明示的に false のときは保存しない (従来どおり) | 通知の宛先。同じ出所の規則に揃えた |

### 試験

| 種類 | 数 | 内容 |
|---|---|---|
| 単体 oidc::allow | 7 | 空の一覧・完全一致と大文字・接尾辞を通さない・最後の `@`・下位ドメイン・email 無し / 未検証と切り替え・email_verified の値・required_claims (文字列・配列・真偽値)・監査の details にアドレスが無い |
| 単体 config | 2 | 既定値・文字列 1 つと配列・不正な値 6 種・空の値・`allow_unverified_email` だけの警告・R15 の警告の有無 (default_class / 一覧 / required_claims) |
| 結合 tests/s7.rs | 10 | 許可と大文字・別ドメインで users と web_sessions が 0 件・監査の行・下位ドメイン・email 無し・未検証 (false / 無し)・切り替え・UserInfo への後戻りと同じ出所・ID トークン優先・required_claims (ID トークン / UserInfo)・ja / en の画面とメトリクス・承認と発行の step-up も拒否 |
| 既存 | 単体 171 → 180・m1〜m6・server・properties | 全件 PASS |

結合の script (it-radius / it-ike) は RADIUS の経路を変えていないので流していない。

## v0.1 の状態

| 範囲 (§10.1 の v0.1) | 状態 |
|---|---|
| OIDC ログインと再認証・端末の発行 / 承認 / 失効 / 更新・3 種の配布形式 | 実装・試験済み (実機は未) |
| ログインの制限 (メールのドメイン・必須のクレーム。S-7) | 実装・試験済み (実際の Google / Entra ID では未確認) |
| rlm_rest 連携・Session-Timeout・DAE・Class 別プール | 実装・FreeRADIUS 3.2.10 と strongSwan 6.0.1 で結合試験済み (2026-12-05 から 6.0.6 で ML-KEM-768 の組も) |
| 通知・管理画面と API・監査・GeoIP・メトリクス | 実装・試験済み |
| パッケージ (静的バイナリ・コンテナ・deb・rpm)・systemd・CI・release | 作成・手元で確認 (GitHub Actions は未実行) |
| 文書 (導入・運用・利用者・実機試験) | 作成 |

公開の前に PO がすること。

| 項目 | 内容 |
|---|---|
| 実機試験 | docs/real-device-tests.md の試験環境を作り 表を埋める。結果で design §2.7 / §7・threat-model R10 / R13 を直す |
| 著作権者 | LICENSE-MIT・deb の copyright・イメージの vendor は「The ikepass Authors」のまま。変えるなら公開の前に |
| SECURITY.md の連絡先 | TODO を埋める (GitHub の private vulnerability reporting など) |
| 公開先 | リポジトリの OWNER と URL (`Cargo.toml repository`・文書の `OWNER`・ghcr のイメージ名)。名前 (N-1) |
| release の署名 | cosign keyless を使うなら `vars.SIGN_RELEASE = true` |
| 最初の CI | 公開した後に ci と release (tag の前に workflow_dispatch) を 1 回流し Linux の runner での it-ike を確かめる |

## 実機で見つけた誤り (v0.1 試験)

| 項目 | 内容 |
|---|---|
| Referrer-Policy | `no-referrer` を返していたため iOS 18.7 の Safari が端末の発行の POST に `Origin: null` を付け CSRF の照合で 403 になった。Fetch 仕様では no-referrer のとき GET / HEAD 以外は同じサイトでも Origin を null にする。`same-origin` に変えた。外へは参照元を送らないので受け取りの URL が漏れない点は同じ。試験は Origin を付けない要求だったので見つからなかった。`tests/m6.rs` に回帰の試験を足した |
| meta referrer | 95e6f31 の後も同じ 403 (E_CSRF) が続いた。base.html と index.html に `<meta name="referrer" content="no-referrer">` が残っていて 画面の方針はヘッダーより meta が優先されるため POST の Origin は null のままだった。本物の WebKit 27.2 と Chromium 158 で再現し (scripts/e2e-browser.sh) どちらも `Origin: null`・`Sec-Fetch-Site: same-origin`・Referer なしを送っていた。meta を消した。修正後は両方とも `Origin: https://vpn.localtest.me:8443` を送り発行から .mobileconfig の取得まで通る。m6 のヘッダーの試験に 画面が meta referrer を持たないことを足し 発行の試験は meta も見て実効の方針を決める |
| null の Origin | 方針がどこかでまた no-referrer に戻っても止まらないように `Origin: null` は `Sec-Fetch-Site: same-origin` のときだけ通す。Sec-Fetch-Site は画面のスクリプトから変えられない。同期トークンは必ず照合する。Sec-Fetch-Site が無い・cross-site・same-site・none の null は従来どおり 403 (session.rs の単体・m6) |
| 拒否のログ | CSRF の拒否は何も残さず 実機の 403 の理由が分からなかった。E_CSRF・E_FORBIDDEN・E_NO_VPN_CLASS・E_ACCOUNT_NOT_ALLOWED を info で `request refused` として code・method・経路のテンプレート・落ちた検査を書く。CSRF は origin_mismatch / sec_fetch_site / token_missing / token_mismatch と受け取った Origin と Sec-Fetch-Site (表示できる ASCII で 80 文字まで)。トークン・cookie・秘密は書かない。e2e-browser で偽のトークンの行が出てトークンの値が出ないことを確かめる |
| 古いタブの state_mismatch | 先に開いたサインインのタブを後から進めると 別のタブの /login が flow の cookie を上書きしているので state が合わず 403 だった。想定内の動き (ログイン CSRF の防止) だが利用者には行き止まりになる。callback が state の flow を見つけたら code を使わずに消し 同じ目的と戻り先で /login からやり直す。やり直しは 1 回だけ (0006 で `oidc_flows.restarted`)。cookie を保てないブラウザは 2 度目に 403 になり往復しない。他人の state を踏まされても その人のサインインが始まるだけで code は交換しない。flow が無い state は従来どおり 403。m1 と e2e-browser (両エンジン) で確認 |
| 自分のトンネルの切断 | VPN でつないだ iPhone の Safari で「承認を取り消して切断」を押すと Disconnect-Request が約 1 ms で出て strongSwan が IKE_SA を消し 要求自体がそのトンネルを通っていたので 303 と次の画面が届かず「ページを開けません」になった。端末の失効・すべて失効・管理者の失効と切断も同じ。要求の送信元 (client_ip.rs の解決済みの値) が閉じるセッションの Framed-IP-Address と同じなら そのセッションだけ `dae_requests.next_attempt_at` を `[radius] dae_in_tunnel_delay_secs` (既定 3 秒) 先にし 画面に「数秒後に VPN を切断します。」を出す。worker は最も早い期限まで寝る (前は起こされるか 30 秒ごと)。試験の要求はトンネルの外の IP から送っていたので見つからなかった。m3・m5 に トンネルの中と外・信頼しないプロキシの X-Forwarded-For・0 秒・再起動の後の送信を足した |
| WebKit の download 属性 | Playwright の WebKit は `<a download>` の .mobileconfig のリンクを押しても要求を出さなかった (Chromium は取得する)。e2e は WebKit だけ リンクを遷移として開いて取得する。iOS の Safari が download 属性付きのプロファイルをどう扱うか (設定 App への案内か ファイル App への保存か) は実機で確かめる |
| 直前のログインが要る POST | iPhone の Safari で端末の画面の「資格情報を更新」を押しても画面が変わらず何も出なかった。nginx には POST の 303 と GET /login の 303 があり IdP には届いていない。セッションが発行の目的で新しくないので POST → 303 /login?purpose=issue → 303 IdP と転送していたが CSP の `form-action 'self'` はフォームの送信に続く転送にも掛かる (CSP Level 3)。e2e (scripts/e2e-browser.sh の fresh-auth) で 承認と更新の両方を WebKit 27.2 と Chromium で再現した。WebKit は `Refused to load https://idp…/auth?… because it does not appear in the form-action directive`・Chromium は `Sending form data to '…/approve' violates … "form-action 'self'". The request has been blocked.` をコンソールに出し 画面は元のまま。承認 (M3 で「ログインへ転送して押し直す」と決めた流れ) も同じ。発行の POST は前から 401 のエラー画面のリンクで転送はしていなかった (同じ画面にそろえた)。試験は転送の Location を見るだけで ブラウザで IdP まで進めていなかったので見つからなかった |
| 直し方の選択 | A: 転送をやめ 401 の画面に `/login` へのリンクを置く。B: discovery の認可エンドポイントのオリジンを form-action に足す。A にした。form-action を自分のオリジンに保てる (IdP の画面を経由した送信先の差し替えを広げない)・IdP が別のホストに転送しても効く (B は転送先のオリジンも全部列挙が要る)・何が起きるのかを利用者に説明できる・GET の遷移は form-action の対象外。戻った後は操作を GET で再実行せず 画面に「もう一度〇〇を押してください」を出して押し直してもらう (状態を変える操作を GET で動かさない)。B は要らなかった |
| 操作の後の知らせ | 操作が通っても画面に何も出ず 押せたのか分からなかった。`?notice=` を一般化した。cookie の署名付きの知らせも考えたが URL の code は許可した一覧の言語ファイルの文に変えるだけで 文字を映さないので十分で 状態を持たずに済む。app.js が表示の後にアドレスから消すので再読み込みで繰り返さない (JS が無ければ残るだけ)。自動で消すのはやめた (読み終える前に消える。WCAG 2.2.1)。m1・m3・m5・theme の試験と e2e の fresh-auth で確かめる |
| e2e の範囲 | 利用者と管理者の画面の正常と異常を両エンジンで通す (tests/e2e-browser/README.md の表の 26 場面)。PO が試験役にならないため。場面ごとに新しいブラウザ・日本語・別の送信元 (試験の nginx だけ `X-E2E-Client` を `X-Forwarded-For` に渡す) にした。/login の 20 回/分の制限を場面ごとに持てるので 1 分待ちが要らない。異常は画面の状態コード・`E_` の code・日本語の見出しと本文 と sqlite3 で DB と監査の行を見る。設定 b (管理者の許可・上限 2・Windows のスクリプトにパスワードなし) で ikepass を起動し直して流す。全部通ったら `target/e2e-browser.pass` に scripts/e2e-stamp.sh の UI のファイルの tree hash を書く |
| 未知の経路 | 本文の無い 404 を返していた。`E_NOT_FOUND` のエラー画面 (ja / en) にした |
| e2e の 30 秒の待ち切れ | 2 つの原因があった。(1) Docker Desktop は host.docker.internal と host-gateway に IPv6 の住所も付ける。nginx は両方を順に使い ikepass は 127.0.0.1 だけで待つので IPv6 への接続が失敗するか止まった (nginx.log に `connect() to [fdc4:…::254]:18580 failed` と 499)。上流を IPv4 の住所に固定した。(2) IPv4 でも新しい接続が時々応答されず connect が待ち切れた (nginx の `upstream timed out while connecting`・504)。起動し直した直後にも途中にもあり 2 秒 x 3 回続いて 504 になった回もある。Docker Desktop が host への接続を中継する所の挙動で 要求ごとに接続を作る (keepalive なし) ほど起きる。試験の nginx に上流の keepalive を入れ 新しい接続をほとんど作らないようにした。加えて同じ上流を 3 つ並べ connect の失敗と待ち切れだけ次へ回す (要求が届いた後は送り直さない)。場面ごとのやり直しはしない |
| 同じ拒否の監査 | 承認を取り消した iPhone が数秒ごとに IKE をやり直し (iOS が自分で再接続する) 1 回ごとに post-auth-reject が `radius.reject` を 1 行書くので 数分で同じ login_name・理由 (no_approval)・NAS の行が何十も並んだ。監査は連鎖なので後から消せない。同じ鍵の拒否を `[radius] reject_audit_window_secs` (既定 60 秒) の窓ごとに 1 行にし 数を `repeated`・`first_at`・`last_at` に残す (design §8.3)。書くのは 窓の後の次の拒否・スケジューラの周回・正常な停止。メトリクスは毎回数える。鍵は 1 万までで いっぱいなら毎回書く (落とさない)。試験は 1 回の拒否か 名前ごとに 1 回ずつで 同じ端末が繰り返す形を流していなかったので見つからなかった。coalesce.rs の単体・m2・server (停止での書き出し) に足した |


## UI (UI-1)

画面の作り直しと見た目の差し替え。PO の決定 UI-1。

### 決めたこと

| 項目 | 決定 | 理由 |
|---|---|---|
| CSS | shadcn/ui の見た目を手書きの static/app.css 1 つで再現 (約 260 行・14 KB)。Tailwind は使わない | 実行時もビルド時も道具が要らない。CSP `default-src 'self'` のまま |
| 色の名前 | shadcn と同じ CSS 変数 (`--primary`・`--muted-foreground`・`--ring` など) と `--canvas`・`--success`・`--warning` | shadcn を使うサイトのトークンをそのまま theme.css に写せる |
| 色の混合 | `color-mix(in srgb, ...)`。oklch で混ぜない | 無彩色 (`oklch(1 0 0)`) の色相 0 と混ざって 緑や黄の背景が桃色になった |
| 端末の一覧 | 表をやめてカード。状態のバッジ・承認の残り時間を大きく・一覧から承認 / 取り消し | スマートフォンが主。詳細の画面まで行かずに承認できる |
| 一覧からの POST | `next=/devices` のときだけ一覧へ戻る。それ以外は従来どおり端末の画面 | 開いたリダイレクトを作らない |
| ラベル | 「承認を終えて切断」→「承認を取り消して切断」(en Cancel approval and disconnect)。詳細に失効との違いの説明 | 失効と区別が付かなかった |
| `[ui] theme_dir` | 起動時に読み込んでメモリから配る。直下の通常のファイル・決まった拡張子だけ。symlink・下位のディレクトリ・他の拡張子は警告して飛ばす | 要求でファイルシステムを触らない。経路の操作を考えなくてよい |
| SVG | 専用の CSP (`default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox`)。`<img>` でだけ使う | ロゴの SVG は中の `<style>` で色を付けることが多い。画面の CSP をそのまま返すと色が消える。スクリプトは止める |
| キャッシュ | app.css / app.js / theme のファイルは `?v=<SHA-256 の先頭 16 桁>` で参照。theme は ETag と 304 | 版を変えたときに古い CSS が残らない |
| 名前 | `product_name` は見出しと `<title>`。最初の画面は名前だけ | 会社の他のサービスと名前を合わせる |

### 試験

| 試験 | 中身 |
|---|---|
| tests/theme.rs | /theme/ の型・ヘッダー・SVG の CSP・ETag と 304・経路の操作 / symlink / 下位のディレクトリ / 他の拡張子が 404・画面の link の順序と名前・テーマ無し・`config check` (無いディレクトリ・相対パス・大きすぎるファイル・名前の制御文字・未知のキー)・一覧からの承認と取り消しの戻り先 |
| theme.rs の単体 | 名前の規則・スキャン・大きさと UTF-8 |
| m4 | Android の欄の順序 (表から番号付きの一覧に変えた) |
| scripts/e2e-browser.sh | 機能の試験の後に スクリーンショット (webkit 390x844・chromium 1400x900・明暗・テーマ無しとサンプル) を target/e2e-screens/ へ。撮るたびに ikepass を起動し直す (IP ごとのログインの制限) |

- 撮影は `reducedMotion: "reduce"`。色の切り替えのトランジションの途中が写っていた

## 時間帯 (UI-2)

画面とメールの時刻を設定の時間帯で出す。PO の決定 UI-2。

### 決めたこと

| 項目 | 決定 | 理由 |
|---|---|---|
| 設定 | `[ui] time_zone` (IANA 名)。既定 `UTC` | 既存の設置の表示を変えない |
| crate | jiff 1.0 (`default-features = false`・`std` と `tzdb-bundle-always`)。Unlicense OR MIT | 保守が活発。tz database を同梱し musl の静的な binary がホストの tzdata を読まない。chrono-tz は chrono と phf が増える |
| 名前の検査 | 同梱の database にある名前だけ。POSIX の TZ 文字列・`+09:00` は不可。設定の読み込みで失敗 (`config check` も同じ) | 誤記が起動後に UTC に落ちて気付かれないのを防ぐ |
| 書式 | `2026-11-19 00:40 JST` (`%Y-%m-%d %H:%M %Z`)。言語によらず同じ | UTC の既存の形と同じ並び。略号の無い時間帯は `+04` のように出る |
| 監査の日付の絞り込み | その時間帯の 0 時から翌日の 0 時。+24 時間にしない | 夏時間の日は 23 / 25 時間 |
| 列の見出し | 「日時 (UTC)」→「日時」 | 各セルに時間帯が付く |
| 変えないもの | 監査の CSV・`/api/v1/audit`・Webhook・syslog / stdout・CLI は UTC の RFC 3339。`/api/v1/devices` は Unix ミリ秒 | 機械が読む |
| 残り時間 | そのまま (`残り 8 時間 12 分`) | 時間帯に依らない |

### 試験

| 試験 | 中身 |
|---|---|
| timezone.rs の単体 | UTC と Asia/Tokyo (0 時をまたいで日付が変わる)・America/New_York の EST と EDT・不正な名前・日の始まり・TOML から読む |
| admin.rs の単体 | 監査の絞り込みの範囲 (UTC と New York の夏時間の始まりの日が 23 時間) |
| render.rs の単体 | メールの時刻が Asia/Tokyo で JST |
| tests/theme.rs | 端末の一覧が UTC と JST で出る・`config check` が `Asia/Tokio` と `+09:00` を拒む |

## 管理画面のスマートフォン表示 (UI-3)

管理画面を iPhone の幅で見て直した。PO の決定 UI-3。

### 決めたこと

| 項目 | 決定 | 理由 |
|---|---|---|
| 狭い画面 (40rem 未満) | 監査ログ・全端末・セッションは表をやめてカード。表とカードを両方出し CSS で片方を隠す | 8 列の表は横に流すと読めない。JS は要らない (CSP `default-src 'self'`) |
| 監査のカード | 1 行目に時刻と結果のバッジ・2 行目に操作の言葉 (コードは小さく薄く)・主な詳細を見出しと値で・JSON は `<details>` に畳む | 時刻と結果で目で追える。ログイン名と UUID は `word-break: break-all` |
| 監査の結果の色 | 成功 緑・失敗 赤 (`badge-fail`)・拒否 黄 | 拒否は RADIUS の通常の出来事で 失敗 (処理の不具合) と分ける |
| 操作の言葉 | `audit-action-<action の . を ->` を ftl に持つ。無い操作はコードだけ | 新しい操作を足しても画面は壊れない |
| 結果の絞り込み | `reject` を選べるように | RADIUS の拒否だけを見たい |
| 絞り込みの欄 | 狭い画面では縦に並べ 幅いっぱい。開始日と終了日は横に 2 つ。ボタンは 1 つで幅いっぱい | 1 画面目を欄で埋めない |
| select | `appearance: none` と 2 つのグラデーションの矢印 | iOS Safari は select の高さを変えない。CSP で data: の画像は使えない |
| デスクトップの監査の表 | 操作の列に最小幅・実行者と対象の UUID は 2 行に折る | 1 文字ずつ縦に折れていた |
| ページ送り | 「古い記録」「次のページ」をボタンに。狭い画面では幅いっぱい・高さ 3rem | 指で押せる |

### 試験

| 試験 | 中身 |
|---|---|
| scripts/e2e-browser.sh | 利用者の画面の後に 全端末・セッション・監査ログ (詳細を開いたものも)・設定 を撮る。撮る前に内部の口へ RADIUS の許可・accounting の開始・拒否 (長いログイン名・未知のゲートウェイ・既知の端末) を送り 一覧から承認を取り消して DAE の失敗 (`dae.send` の fail) を作る。`IKEPASS_E2E_TIME_ZONE` で時間帯 |

## 運用者の CLI (CLI-1)

ブラウザを使わずにホストで試験用の端末を発行する。Android エミュレーターでの端末試験のために足した。

### 決めたこと

| 項目 | 決定 | 理由 |
|---|---|---|
| 発行の中身 | `devices::insert` を Web の `issue` と共有する (検査・台数の上限・NT ハッシュの封印・`device.issue` の監査)。受け取りの URL と冪等性の記録は作らない | 秘密は CLI の標準出力に 1 回だけ出す。受け取りの画面は要らない |
| 承認 | `--approve-hours` があるときだけ `approvals::approve_for` で作る。1〜`approval_hours`。`require_admin_approval` のときは断る | 発行時の自動承認 (`issue_grants_approval`) は再認証が前提で CLI には当たらない |
| 利用者 | ログイン名で探し 居れば使う (グループとクラスを書き換える)。居なければ `iss = urn:ikepass:cli`・`sub = ログイン名`・`last_login_at = NULL` で作る | IdP の利用者を乗っ取らない。CLI の利用者は Web にログインできない |
| 実行者 | 監査の `actor_type = cli`・`actor_id` は `SUDO_USER` (無ければ `USER` / `LOGNAME`)。失効は `Revoker::Cli`・reason `cli` | `sudo -u ikepass` で動かしても人が分かる |
| `audit_log` の CHECK | 0007 で表を作り直して `cli` を足す。seq・hash はそのまま・AUTOINCREMENT の値も引き継ぐ | SQLite は CHECK を変えられない。鎖は表に依存しない |
| DAE | 待ち行列に積むだけ。動いているサーバーの DAE の worker が次の巡回 (30 秒以内) で送る | 別の処理から worker を起こす口は無い。試験の用途なら 30 秒で足りる |
| 出力 | issue は JSON 1 行 (stdout)・案内は stderr。list は表か `--json` | スクリプトから使う |

### 試験

| 試験 | 中身 |
|---|---|
| tests/cli_device.rs | 発行 → rlm_rest の authorize が出力の秘密の NT ハッシュを返す → 監査が `cli`・秘密を含まない・`audit verify` が通る → 一覧 → 承認の取り消しで拒否 → 失効で拒否 → 同じ利用者で 2 台目。断る場合 (クラス無し・時間の超過・OS・台数の上限・未知の端末と利用者・`require_admin_approval`) と IdP の利用者の再利用 |
| storage の単体試験 | 0006 の DB に監査の行を入れ 最後の行を消してから 0007 を流し 行・hash・次の seq・追記専用の trigger が残る |
