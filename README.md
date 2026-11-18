# ikepass

M4 (Windows のスクリプト・Android のコピー画面・ja / en の切り替え) の段階。公開の前。設計は docs/design.md・脅威の分析は docs/threat-model.md・既存の調査は docs/prior-art.md・各段階で決めたことと先送りは docs/dev-notes.md。

## 開発

必要なもの: Rust 1.95 以上 (stable)。C コンパイラ (同梱の SQLite と ring のビルドに使う)。OpenSSL は使わない。

```sh
cargo build                                   # ビルド
cargo test                                    # 単体 + 結合 (一時ディレクトリの SQLite と空きポートで起動)
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo deny check                              # cargo-deny が入っていれば。設定は deny.toml
scripts/it-radius.sh                          # RADIUS の結合試験 (Docker が要る。cargo test だけでは動かない)
scripts/it-ike.sh                             # IKE の結合試験 (strongSwan 2 台 + FreeRADIUS。約 2 分)
```

手元で動かす。

```sh
cp examples/config.example.toml ./config.toml   # 値を手元向けに直す (tls.mode = "proxy" なら証明書は要らない)
printf 'k1 = "base64:%s"\n' "$(head -c32 /dev/urandom | base64)" > keys.toml && chmod 400 keys.toml
export IKEPASS_RADIUS_TOKEN="$(head -c32 /dev/urandom | base64)"
export IKEPASS_DAE_SECRET_GW1="$(head -c24 /dev/urandom | base64)"   # [[nas]] は 1 つ以上必須
export IKEPASS_OIDC_CLIENT_SECRET='...'          # [oidc] を使うとき。IdP の redirect URI は <public_url>/oidc/callback

cargo run -- config check --config ./config.toml   # 不正なら終了コード 78
cargo run -- migrate --config ./config.toml
cargo run -- serve --config ./config.toml          # SIGINT / SIGTERM で停止・SIGHUP で TLS 証明書を読み直す
cargo run -- gen-secret --count 3                  # 端末の秘密の形式の確認用
```

| リスナー | 既定 | M4 の中身 |
|---|---|---|
| public | 0.0.0.0:443 | `/` (ja / en)・`/login`・`/oidc/callback`・`/logout`・`/devices` 一式 (承認・承認の取り消しを含む)・`/p/{token}` 受け取り (OS 別の手順・`profile.mobileconfig`・`install.ps1`・Android のコピー画面)・`POST /lang` (ja / en の切り替え)・`/healthz`・`/readyz` |
| internal | 127.0.0.1:8443 | `/internal/v1/radius/{authorize,post-auth,post-auth-reject,accounting}`・`/healthz`。HTTP Basic (`radius.username` + `radius.token_env` の値) 必須。準備前は 503 |
| metrics | 127.0.0.1:9464 | `/metrics` (Prometheus) |

- 設定ファイルは `--config`・`IKEPASS_CONFIG`・`/etc/ikepass/config.toml` の順で決まる
- 個々の値は `IKEPASS__POLICY__APPROVAL_HOURS=12` の形で上書きできる
- 秘密は設定ファイルに書かず `*_env` が指す環境変数に置く
- 配置用の雛形: packaging/ikepass.service (systemd)・Dockerfile (distroless static)・contrib/freeradius/ (FreeRADIUS 3.2 の設定)・contrib/strongswan/ (strongSwan の eap-radius と swanctl)
- 背景の処理: DAE の送信 (RFC 5176) と 60 秒ごとのスケジューラ (期限切れ・更新の猶予・期限後の切断・Interim の途絶・保持期間)

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
