# 開発メモ

各段階 (M0・M1) で決めたこと・設計書からの差・先送りした項目。設計の正本は design.md。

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
| MSRV | 1.95 | 依存の最大 (sqlx 0.9 は 1.94)。開発は 1.99 |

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
