# 開発メモ (M0)

M0 (骨組み) で決めたこと・設計書からの差・先送りした項目。設計の正本は design.md。

## 構成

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

## データの形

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

## 設計書との差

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

## 検証の範囲 (config check / 起動時)

- 不明なキーは全セクションで拒否 (環境変数の上書きも同じ)
- エラーはまとめて全部出す。`config check` は TLS の証明書と鍵も読み込む
- 範囲: approval_hours 1..=24・credential_days 1..=730・rotation_grace_days 0..=90 かつ credential_days 未満・max_devices_per_user 1..=20・max_age 0..=86400・retention 1..=3650
- public_url は https・パスなし (`__Host-` cookie のため)
- 3 つのリスナーのポートの衝突
- class_map: Class は `[A-Za-z0-9:._-]{1,64}`・同じ idp_group の重複は不可
- nas: name / nas_identifier の重複不可・dae_address は具体的なアドレスとポート
- 秘密の最小長: RADIUS トークン 32・DAE 16・Webhook 16 文字
- 警告で止めないもの: metrics がループバック以外・class_map と default_class が両方空・SMTP 未設定

## ログと秘密

- HTTP のログとメトリクスは経路の型 (`/p/{token}` の形) だけを使い 生の URI を出さない
- 秘密を持つ型 (`DeviceSecret`・`NtHash`・`Keyring`・`Secrets`・`EnvMap`) の Debug は値を出さない。テストで確認
- メトリクスのラベルに利用者名・IP を入れない

## 先送り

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

## 既知の注意

- RUSTSEC-2026-0459 (SQLite < 3.54 の -wal 細工): sqlx-sqlite 0.9.0 が libsqlite3-sys < 0.38 に固定しており 修正版に上げられない。ikepass は自分の DB しか開かないため deny.toml で理由付きで除外した。sqlx が上げたら外す
- RUSTSEC-2026-0374 (basic-toml の保守終了): askama_derive のビルド時だけの依存。同様に除外
- Prometheus の recorder はプロセスで 1 つ。同じプロセスで複数のサーバーを起動するテストは同じ recorder を共有する
- /readyz は公開リスナーにあり DB に書くため 結果を 1 秒キャッシュする
