# Chrono IKEPass 設計書 (初版)

- 状態: 草案 v0.1
- 名称: 製品名は Chrono IKEPass。crate・バイナリ・systemd unit・設定の path・パッケージ名は `ikepass` のまま (N-1)
- ライセンス: MIT OR Apache-2.0 (2026-11-17 決定)。公開は自社で安定してから。それまでリポジトリは非公開
- 表記: 推測 = 一次資料で裏付けていない判断。要実機試験 = 実機で確かめるまで確定しない項目
- 例示: ドメインは example.com (RFC 2606)、IP は RFC 5737 (192.0.2.0/24 ほか) と RFC 1918

## 1. 目的・対象

### 1.1 目的

- MDM の無い中小組織が OS 標準の IKEv2 クライアントで安全に VPN を使えるようにする
- 利用者はブラウザで既存の OIDC IdP にログインし 端末ごとに期限付きで VPN 利用を承認する
- MFA は IdP の責務。ikepass は IdP の認証結果 (auth_time / acr / amr) を検証して使う
- VPN ゲートウェイ (NAS) からは FreeRADIUS 経由で「承認が生きている端末だけ認証が通る」ように見える

### 1.2 対象

| 項目 | 想定 |
|---|---|
| 組織規模 | 数十〜数百人 |
| IdP | OIDC 準拠なら何でも (Keycloak / Microsoft Entra ID / Google) |
| 端末 | iOS / iPadOS / macOS / Windows 10・11 / Android 11 以上 |
| NAS | EAP-MSCHAPv2 を RADIUS に中継できる IKEv2 ゲートウェイ。最初の検証は strongSwan |
| 運用者 | Linux を 1 台運用できる程度。MDM・PKI の運用は前提にしない |

### 1.3 非目標

- IdP ではない。パスワード・MFA・利用者台帳を持たない
- VPN サーバーではない。IKE / ESP / 経路制御 / パケットフィルタは NAS の仕事
- P2P / メッシュ VPN (WireGuard 系・Tailscale 型) ではない
- MDM ではない。端末の健全性 (OS 版・暗号化・画面ロック) は判定しない
- v0.1 では RADIUS サーバーを自作しない (FreeRADIUS を使う)

### 1.4 確定した方針

| 項目 | 決定 |
|---|---|
| 端末認証 | IKEv2 + EAP-MSCHAPv2。端末ごとの資格情報 |
| サーバー認証 | 公的 CA のサーバー証明書。PSK・クライアント証明書は使わない |
| 承認単位 | 端末ごと。既定 9 時間 (設定可) |
| 資格情報の期限 | 既定 180 日 (設定可) |
| RADIUS 連携 | FreeRADIUS rlm_rest から ikepass の HTTP API を呼ぶ |
| authorize の返却 | control:NT-Password (16 byte の NT ハッシュ)。Cleartext-Password は返さない |
| 切断 | Session-Timeout + RFC 5176 Disconnect-Request (DAE) |
| 権限分離 | IdP グループ → RADIUS Class → NAS がグループ別アドレスプールを割当 |
| IP 束縛 | しない。不一致は記録と警告だけ |
| 保存先 | SQLite 既定。PostgreSQL は後続 |
| UI | サーバー描画 HTML (axum + askama + htmx)。Node のビルド無し。ja / en (Fluent。言語は cookie → Accept-Language → `default_locale`) |
| 配布 | 単一静的バイナリ (x86_64 / aarch64 musl)・コンテナイメージ・RPM・deb (M6)。設定は TOML + 環境変数 |

## 2. アーキテクチャ

### 2.1 構成図

```mermaid
flowchart LR
  subgraph Device[端末]
    B[ブラウザ]
    C[OS 標準 IKEv2 クライアント]
  end
  IdP[(OIDC IdP)]
  subgraph GW[VPN ゲートウェイ]
    NAS[strongSwan<br/>eap-radius]
  end
  subgraph Ctl[制御ホスト]
    FR[FreeRADIUS 3.2<br/>rlm_eap / rlm_mschap / rlm_rest]
    VG[ikepass<br/>Rust 単一バイナリ]
    DB[(SQLite / PostgreSQL)]
  end
  N[メール / Webhook]

  B -- HTTPS 443 --> VG
  VG -- OIDC 認可コード + PKCE --> IdP
  C -- IKEv2 UDP 500/4500 --> NAS
  NAS -- RADIUS 1812/1813 --> FR
  FR -- HTTPS 内部 API --> VG
  VG -- DAE UDP 3799 --> NAS
  VG --> DB
  VG --> N
```

### 2.2 構成要素

| 要素 | 役割 | 実装 |
|---|---|---|
| Web UI | ログイン・端末発行・承認・失効・管理 | axum + askama + htmx |
| OIDC RP | IdP との認可コードフロー + PKCE | openidconnect crate |
| 内部 RADIUS API | rlm_rest からの authorize / post-auth / accounting | axum。別リスナー |
| 資格情報サービス | 秘密生成・NT ハッシュ計算・暗号化保存 | md4 + aes-gcm |
| 承認サービス | 承認の作成・延長・失効・期限計算 | 自前 |
| DAE クライアント | RFC 5176 Disconnect-Request 送信 | 自前の最小実装 |
| スケジューラ | 期限切れ検出・DAE の投入・Interim の途絶・保持期間の掃除・期限 14 日前 / 3 日前の案内 | tokio タスク (§2.7) |
| 通知 | メール (SMTP) と Webhook。outbox から送り 失敗は 24 時間再送 (§8.6) | lettre (rustls) / reqwest |
| 監査 | 追記型ログ + ハッシュ連鎖 | 自前 |
| 観測 | /metrics /healthz /readyz | metrics + Prometheus exporter |

### 2.3 状態遷移 (端末)

```mermaid
stateDiagram-v2
  [*] --> pending_admin: 管理者承認が必須の設定
  [*] --> active: 発行
  pending_admin --> active: 管理者が許可
  pending_admin --> revoked: 管理者が却下
  active --> revoked: 利用者 / 管理者が失効
  active --> expired: 資格情報の期限
  revoked --> [*]
  expired --> [*]
```

- 承認 (approval) は端末とは別の行。active の端末に対して期限付きで存在する
- 接続可否 = 端末が active かつ 資格情報が期限内 かつ 生きた承認がある

### 2.4 端末の発行

```mermaid
sequenceDiagram
  autonumber
  actor U as 利用者 (対象端末のブラウザ)
  participant VG as ikepass
  participant IdP as OIDC IdP
  participant N as 通知
  U->>VG: GET /devices/new
  VG->>IdP: 認可要求 (prompt=login または max_age, acr_values 任意, PKCE)
  IdP-->>U: MFA
  U->>VG: /oidc/callback?code=...
  VG->>IdP: トークン交換
  VG->>VG: ID トークン検証 (iss/aud/exp/nonce/auth_time/acr)
  VG->>VG: ログインの制限 (allowed_email_domains / required_claims。S-7)
  U->>VG: POST /devices (端末名, OS, Idempotency-Key)
  VG->>VG: 接尾辞 4 文字・秘密 24 文字を生成 / NT ハッシュを暗号化して保存
  VG->>N: 即時通知 (本人。設定で管理者にも)
  VG-->>U: OS 別の受け取り画面 (1 回限り・10 分)
  Note over U,VG: iOS/macOS は .mobileconfig、Windows は .ps1、Android はコピー画面 (発行フォームで OS を選ぶ)
```

- 秘密は発行時に 1 回だけ表示・埋め込み。以後サーバーにも平文は残らない
- 受け取り URL は利用者のセッション cookie に束縛。URL だけ漏れても使えない
- ログインの制限 (S-7): `[oidc] allowed_email_domains` が空でなければ 検証済みの `email` のドメインが一覧に無いログインを拒否する。`required_claims` は指定したクレームの値を求める。ID トークンに無ければ UserInfo を見る。拒否では利用者もセッションも作らず `E_ACCOUNT_NOT_ALLOWED` を返す。発行と承認の再認証も同じ経路を通る (§4.3)
- 発行直後に承認も作るかは設定 (`issue_grants_approval`、既定 true)。発行の再認証が承認の再認証と同じかより厳しいとき (発行が prompt=login、または発行の max_age ≤ 承認の max_age) だけ承認を作る。緩いときは承認なしで発行し 起動時に警告する (M3)

### 2.5 承認

```mermaid
sequenceDiagram
  autonumber
  actor U as 利用者 (任意のブラウザ)
  participant VG as ikepass
  participant IdP as OIDC IdP
  U->>VG: GET /devices
  VG->>IdP: 認可要求 (approval.max_age_secs により prompt=login / max_age)
  IdP-->>VG: code → ID トークン
  VG->>VG: auth_time が新しいか検証。acr が要件を満たすか検証
  U->>VG: POST /devices/{id}/approve
  VG->>VG: approvals に行を追加 (expires_at = min(now + 9h, 資格情報の期限))
  VG-->>U: 承認済み。期限を表示
```

- 承認は端末を選んで行う。携帯で承認しても PC は承認されない
- 再認証の流れ (M3): 直近 10 分の step-up が無ければ POST /devices/{id}/approve は `/login?purpose=approve&next=/devices/{id}?notice=reauth-approve` へのリンクを置いた画面を 401 で返す (転送は CSP form-action で止まる。§4.3)。IdP から戻った後にもう一度承認を押す (GET で状態を変えない)。発行の step-up も上の条件で承認に使える
- 承認できるのは active で資格情報が期限内の端末だけ (それ以外は E_DEVICE_NOT_ACTIVE)。Class はその時点の利用者の Class (無ければ E_NO_VPN_CLASS)。`approval.create` を監査に残す
- 承認中に再承認すると新しい期限の行を作る。既存セッションの Session-Timeout は延びず 期限で切れて再接続時に新しい期限が付く (CoA での延長は後続。要実機試験)。strongSwan のクライアントは AUTH_LIFETIME の前に再認証するので 再承認していれば新しい期限で続く (M3 の IKE 結合試験)

### 2.6 接続 (EAP-MSCHAPv2 over IKEv2)

```mermaid
sequenceDiagram
  autonumber
  participant C as 端末
  participant NAS as strongSwan
  participant FR as FreeRADIUS
  participant VG as ikepass
  C->>NAS: IKE_SA_INIT
  C->>NAS: IKE_AUTH (IDi, AUTH なし = EAP 要求)
  NAS-->>C: IDr + サーバー証明書 + EAP-Request/Identity
  C->>NAS: EAP-Response/Identity (alice+k7mq@vpn.example.com)
  NAS->>FR: Access-Request (User-Name, EAP-Message)
  FR->>VG: POST /internal/v1/radius/authorize
  VG-->>FR: 200 {"control:NT-Password": "0x..."} または 401
  FR-->>NAS: Access-Challenge (MSCHAPv2 Challenge)
  NAS-->>C: EAP-Request/MSCHAPv2
  C->>NAS: EAP-Response/MSCHAPv2 (NT-Response)
  NAS->>FR: Access-Request
  FR->>VG: authorize (毎回呼ぶ)
  FR->>FR: rlm_mschap が NT-Password で検証
  FR-->>NAS: Access-Challenge (Success Request)
  C->>NAS: Success ACK
  NAS->>FR: Access-Request
  FR->>VG: authorize
  FR->>FR: eap 完了 → post-auth
  FR->>VG: POST /internal/v1/radius/post-auth
  VG-->>FR: {"reply:Session-Timeout": 31200, "reply:Class": "vg:staff"}
  FR-->>NAS: Access-Accept (MS-MPPE 鍵, Session-Timeout, Class)
  NAS->>NAS: Class でグループ別の接続設定とプールを選ぶ
  NAS-->>C: IKE_AUTH 完了 (CP で内部 IP)
  NAS->>FR: Accounting-Request Start
  FR->>VG: POST /internal/v1/radius/accounting
```

- authorize で返すのは control:NT-Password だけ。reply 属性を authorize で積むと Access-Challenge にも載るため Session-Timeout / Class は post-auth で返す
- post-auth は Accept 直前に期限を計算し直す。承認がその間に切れていれば 401 を返し Reject にする (FreeRADIUS 3.2.10 で Access-Reject になることを確認。§3.1 の表)
- Cleartext-Password を返さない理由: NT ハッシュで足り 可逆な秘密を保存しなくて済む
- authorize は EAP の往復ごとに呼ばれる (1 接続 3 回)。読むだけで冪等。重ければ FreeRADIUS の rlm_cache で短期 (5 秒) キャッシュ (後続)

### 2.7 期限切れ

```mermaid
sequenceDiagram
  participant NAS as strongSwan
  participant VG as ikepass
  participant C as 端末
  Note over NAS: Session-Timeout を IKE の認証寿命に設定 (RFC 4478 AUTH_LIFETIME)
  NAS-->>C: AUTH_LIFETIME 通知
  C->>NAS: 再認証 (EAP をやり直す) → 承認切れなら Reject
  Note over VG: 防御の二重化
  VG->>VG: スケジューラが期限切れのセッションを検出 (猶予 120 秒)
  VG->>NAS: Disconnect-Request (User-Name, Acct-Session-Id)
  NAS-->>VG: Disconnect-ACK / NAK
```

- strongSwan は Session-Timeout を認証寿命に使い 再認証が無ければ IKE_SA を削除する (公式: eap-radius プラグイン)。各 OS が AUTH_LIFETIME にどう応じるか: 要実機試験
- strongSwan 6.0.1 で確認 (M3): ゲートウェイはクライアントへ AUTH_LIFETIME = Session-Timeout − `over_time` を送り Session-Timeout で IKE_SA を消す。ただし Session-Timeout < `over_time` だと AUTH_LIFETIME 0 を送り IKE_SA は `over_time` (既定 24 分) まで残る。§3.6 で `over_time = 30s` にする
- 再認証の連鎖: クライアントの再認証の余裕が受け取った AUTH_LIFETIME より長いと すぐ再認証し 新しい Session-Timeout でまた繰り返す (strongSwan のクライアントで 6 秒に 428 回)。post-auth は 1 つのログイン名に 60 秒で 10 回を超える受け入れを `reauth_loop` で拒否する。拒否された再認証の後も今の IKE_SA は Session-Timeout (= 承認の終わり) まで残る
- Accounting Stop が来ないセッションは Acct-Interim の途絶 (interval × 3) で閉じたとみなす (`terminate_cause = Interim-Timeout`)
- スケジューラ (M3): 1 回の周期 (`scheduler.interval_secs`、既定 60 秒) で 資格情報の期限切れ (`expired` にして NT ハッシュを消す)・更新の猶予・期限後のセッションへの DAE・Interim の途絶・保持期間の削除・短命な行の掃除を行う。各段は冪等。1 台で動かす前提 (複数台は同じ切断を重ねて送る。調停は後続)
- 期限後の DAE は 承認・資格情報が終わってから `scheduler.expiry_grace_secs` (既定 120 秒) 後に 開いたセッションごとに 1 回送る。ACK なら再送しない。失敗は 10 分後にもう一度。失効の直後に Accounting Start が届いた取りこぼしもこれで拾う

### 2.8 失効と DAE

```mermaid
sequenceDiagram
  actor A as 利用者 / 管理者
  participant VG as ikepass
  participant NAS as strongSwan
  participant N as 通知
  A->>VG: POST /devices/{id}/revoke
  VG->>VG: 端末 revoked / 承認すべて revoked / NT ハッシュ削除 (crypto-shred)
  VG->>NAS: Disconnect-Request (User-Name, Acct-Session-Id, Event-Timestamp, Message-Authenticator)
  NAS-->>VG: Disconnect-ACK
  VG->>N: 失効の通知
```

- 承認の取り消しだけ (`POST /devices/{id}/approval/revoke`) も同じく DAE を送る。端末は active のまま
- NAK・無応答は 3 回再送 (1s / 2s / 4s)。失敗は監査とメトリクスに残し 管理画面で警告
- 実装 (M3): 送る先は accounting で開いているセッション (sessions) ごと。Acct-Session-Id はそのセッションの値・送り先と秘密はセッションの NAS (`[[nas]]` の `dae_address` と `dae_secret_env`)
- 失効・承認の取り消し・更新の旧端末の失効・スケジューラは 状態の変更と同じトランザクションで `dae_requests` に積み コミット後に送信の担当 (worker) を起こす。HTTP の応答は送信を待たない。再起動で終わっていない行は送り直す
- 再送は同じバイト列 (同じ Identifier と Authenticator)。最後の再送の後 4 秒待って打ち切る (最長 11 秒)。ACK と Error-Cause 503 (Session-Context-Not-Found) の NAK で終わる。503 はセッションを閉じる (`NAS-Session-Not-Found`)。他の NAK は無応答と同じく再送する
- 自分のトンネルの中から押した場合: 利用者の承認の取り消し・端末の失効・すべて失効と 管理者の失効・切断で 要求の送信元 (`tls.mode = "proxy"` では信頼するプロキシからの X-Forwarded-For だけを使う解決済みの値) が閉じるセッションの Framed-IP-Address と一致すれば そのセッションの Disconnect-Request だけ `[radius] dae_in_tunnel_delay_secs` (既定 3 秒・0..=30・0 で無効) 遅らせる。303 の応答と次の画面がトンネルを通り終えるため。同じ操作の他のセッションは遅らせない。`dae_requests.next_attempt_at` を先に進めるだけで worker は最も早い期限まで寝て起きる。再起動でも行に残るので期限を守る。画面には「数秒後に VPN を切断します。」(`?notice=disconnect-soon`) を出す。更新とスケジューラは利用者の操作ではないので遅らせない
- 結果は監査 `dae.send` とメトリクス `ikepass_dae_total{result}`。ACK と 503 以外は管理者への通知 (`dae_failed`) を outbox に積む
- strongSwan 6.0.1 で確認 (M3): Disconnect-ACK の後 IKE_SA が消え Accounting Stop (User-Request) が届く。応答に Message-Authenticator は付かない (付いていれば検証する)

### 2.9 資格情報の更新

- 1 つのログイン名に同時に有効な NT ハッシュは 1 つだけ (MSCHAPv2 はどちらの秘密か判別できない)
- 更新 = 新しい端末を発行 (新しい接尾辞) し `replaces_device_id` で旧端末に紐付ける
- 旧端末は新端末の初回接続成功 (post-auth で受け入れたとき) で失効。来なければ猶予 (既定 7 日) で失効 (スケジューラ・`revoke_reason = rotation_grace`)。新端末が失効済みなら更新は取りやめとみなし 旧端末を残す
- 期限 14 日前と 3 日前にメールで案内 (M5: スケジューラが各 1 回。`devices.remind14_at` / `remind3_at`。資格情報の長さがその日数以下の端末と 更新で置き換え中の旧端末には送らない。14 日の窓を逃した端末は 3 日の案内だけ)
- 新しいプロファイルは古いものと置き換わる (M4)。iOS / macOS は最初の端末の PayloadIdentifier を引き継ぐ (`devices.profile_id`。§7.2)。Windows は同じ接続名をスクリプトが消して作り直す (§7.3)。Android は手で古い VPN を消すか上書きする

```mermaid
sequenceDiagram
  actor U as 利用者
  participant VG as ikepass
  U->>VG: POST /devices/{old}/rotate (fresh MFA)
  VG->>VG: 新端末 (replaces_device_id = old) を発行
  VG-->>U: 新しいプロファイル
  Note over VG: 新端末の post-auth で受け入れたら旧端末を revoke + DAE
```

## 3. FreeRADIUS と strongSwan の設定

前提: FreeRADIUS 3.2 系 (BlastRADIUS CVE-2024-3596 対策の入った 3.2.5 以上)。v4 は対象外。

### 3.1 mods-available/ikepass (rlm_rest)

```text
rest ikepass {
    tls {
        ca_info_file = ${certdir}/ikepass-ca.pem
        check_cert = yes
        check_cert_cn = yes
        # mTLS にする場合
        # certificate_file = ${certdir}/radius-client.pem
        # private_key_file = ${certdir}/radius-client.key
    }
    connect_uri = "https://127.0.0.1:8443"

    authorize {
        uri = "${..connect_uri}/internal/v1/radius/authorize"
        method = 'post'
        body = 'json'
        auth = 'basic'
        username = "freeradius"
        password = "$ENV{IKEPASS_RADIUS_TOKEN}"
        require_auth = yes
        tls = ${..tls}
        timeout = 2
    }
    post-auth {
        uri = "${..connect_uri}/internal/v1/radius/post-auth"
        method = 'post'
        body = 'json'
        auth = 'basic'
        username = "freeradius"
        password = "$ENV{IKEPASS_RADIUS_TOKEN}"
        require_auth = yes
        tls = ${..tls}
        timeout = 2
    }
    accounting {
        uri = "${..connect_uri}/internal/v1/radius/accounting"
        method = 'post'
        body = 'json'
        auth = 'basic'
        username = "freeradius"
        password = "$ENV{IKEPASS_RADIUS_TOKEN}"
        require_auth = yes
        tls = ${..tls}
        timeout = 2
    }
    pool {
        start = 0
        min = 0
        max = 32
    }
}

# Reject 時の記録用。uri だけ違う別インスタンス
rest ikepass_reject {
    tls {
        ca_info_file = ${certdir}/ikepass-ca.pem
        check_cert = yes
        check_cert_cn = yes
    }
    connect_uri = "https://127.0.0.1:8443"
    post-auth {
        uri = "${..connect_uri}/internal/v1/radius/post-auth-reject"
        method = 'post'
        body = 'json'
        auth = 'basic'
        username = "freeradius"
        password = "$ENV{IKEPASS_RADIUS_TOKEN}"
        require_auth = yes
        tls = ${..tls}
        timeout = 2
    }
    pool {
        start = 0
        min = 0
        max = 32
    }
}
```

- `$ENV{...}` は FreeRADIUS 3 の設定での環境変数展開。トークンを設定ファイルに直書きしない
- rlm_rest の JSON 応答は `"list:Attribute": "value"` または `{"value":..., "op":":="}`
- `ca_info_file` は信頼する CA の束 (CURLOPT_CAINFO)。`ca_file` は CURLOPT_ISSUERCERT で 発行元の追加の照合にしかならず 私設 CA では検証に失敗する (3.2.10 で確認)
- `pool { start = 0 }` は 2 つのインスタンスとも要る。既定の start は 起動時に接続できないと FreeRADIUS が起動しない
- HTTP 状態の扱い (rlm_rest 3.2.10 で確認)

| 節 | 2xx + 本文 | 204 | 401 | 404 | 他の 4xx | 5xx・接続失敗・TLS 失敗 |
|---|---|---|---|---|---|---|
| authorize | updated | ok | reject (本文なしで可) | notfound | invalid | fail |
| post-auth | updated | ok | invalid | invalid | invalid | fail |
| accounting | updated | ok | invalid | invalid | invalid | fail |

- post-auth の 401 は reject ではなく invalid になる。どちらも既定の動作は return で Post-Auth-Type REJECT に進み Access-Reject になる
- 送られる JSON の実際の形 (3.2.10): 列挙の整数は名前 (`"Start"`)・他の整数は数値・date は `"Nov 18 2026 11:06:40 UTC"` の文字列・octets は生のバイト列 (UTF-8 とは限らない)
- `radiusd -X` の出力には展開後の Basic のパスワード (トークン) が出る。本番でデバッグ出力を集めない

### 3.2 mods-available/eap と mschap

```text
eap {
    default_eap_type = mschapv2
    timer_expire = 60
    ignore_unknown_eap_types = no
    max_sessions = ${max_requests}
    mschapv2 {
        send_error = no
    }
    # md5 / gtc / tls / ttls / peap は定義しない
}

mschap {
    use_mppe = yes
    require_encryption = yes
    require_strong = yes
    # ntlm_auth は使わない。control:NT-Password で検証する
}
```

### 3.3 sites-available/ikepass

```text
server ikepass {
    listen {
        type = auth
        ipaddr = 127.0.0.1
        port = 1812
    }
    listen {
        type = acct
        ipaddr = 127.0.0.1
        port = 1813
    }

    authorize {
        filter_username
        ikepass
        if (!ok && !updated) {
            reject
        }
        eap {
            ok = return
        }
    }

    authenticate {
        eap
        Auth-Type MS-CHAP {
            mschap
        }
    }

    post-auth {
        ikepass
        if (!ok && !updated) {
            reject
        }
        Post-Auth-Type REJECT {
            ikepass_reject
            attr_filter.access_reject
            eap
            remove_reply_message_if_eap
        }
    }

    preacct {
        acct_unique
    }
    accounting {
        ikepass
    }
}
```

- `Auth-Type MS-CHAP { mschap }` は必須。rlm_eap_mschapv2 はこの節に MSCHAPv2 の検証を渡す。無いと eap モジュールの読み込みで起動しない (3.2.10 で確認)
- MSCHAPv2 に通った後で post-auth が拒否した場合も Access-Reject になり MS-MPPE の鍵は attr_filter で消える。ただし EAP は完了済みのため Access-Reject の中の EAP-Message は EAP-Success のまま。strongSwan 6.0.1 は RADIUS の種別で判断し IKE_SA を作らない (M3 の IKE 結合試験で確認)
- 配布用の設定は contrib/freeradius/ にある

### 3.4 clients.conf

```text
client strongswan {
    ipaddr = 127.0.0.1
    secret = "<32 文字以上のランダム>"
    require_message_authenticator = yes
    limit_proxy_state = yes
    nas_type = other
}
```

- NAS と FreeRADIUS が別ホストなら RADIUS を管理網に閉じるか RadSec (RFC 6614)

### 3.5 strongSwan: strongswan.d/charon/eap-radius.conf

```text
eap-radius {
    load = yes
    class_group = yes
    accounting = yes
    accounting_interval = 300
    eap_start = no
    nas_identifier = gw1          # ikepass の [[nas]].nas_identifier と同じ
    servers {
        r1 {
            address = 127.0.0.1
            auth_port = 1812
            acct_port = 1813
            secret = "<clients.conf と同じ>"
        }
    }
    dae {
        enable = yes
        listen = 127.0.0.1
        port = 3799
        secret = "<DAE 専用のランダム>"
    }
}
```

- `class_group = yes`: RADIUS Class を接続のグループとして扱い swanctl の `remote.groups` で照合できる
- DAE の Disconnect-Request は User-Name で IKE_SA を特定する。ログイン名が端末ごとに一意なので端末単位で切れる
- `nas_identifier` を書かないと strongSwan は `strongSwan` を送り ikepass の NAS 照合で拒否される
- 配布用の設定は contrib/strongswan/ にある (eap-radius.conf と swanctl.conf)

### 3.6 strongSwan: swanctl.conf (グループ別プール)

```text
connections {
    rw-staff {
        version = 2
        local_addrs = %any
        pools = pool-staff
        proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem768-ke1_none, aes256gcm16-prfsha256-ecp256, aes256-sha256-ecp256, aes256-sha256-modp2048
        unique = replace
        over_time = 30s
        send_certreq = no
        dpd_delay = 60s
        local {
            auth = pubkey
            certs = vpn.example.com.pem
            id = vpn.example.com
        }
        remote {
            auth = eap-radius
            eap_id = %any
            groups = vg:staff
        }
        children {
            rw-staff {
                local_ts = 0.0.0.0/0
                esp_proposals = aes256gcm16-ecp256-ke1_mlkem768-ke1_none, aes256gcm16, aes256-sha256-modp2048, aes256-sha256
                rekey_time = 1h
                dpd_action = clear
            }
        }
    }
    # rw-contractor: rw-staff を全項目複製し 次の 2 つだけ変える
    #   pools = pool-contractor
    #   remote { groups = vg:contractor }
    # swanctl.conf に継承の書式は無いので 生成スクリプトか手で複製する
}

pools {
    pool-staff {
        addrs = 10.64.10.0/24
        dns = 10.64.0.53
    }
    pool-contractor {
        addrs = 10.64.20.0/24
        dns = 10.64.0.53
    }
}
```

- 接続設定はまず先頭の rw-staff が選ばれ EAP 後の groups 照合で合わなければ別の設定へ切り替える (strongSwan 6.0.1 で確認: `switching to peer config 'rw-contractor'`。vg:contractor に 10.64.20.x が割り当たる)
- `over_time = 30s` は ikepass の最短の Session-Timeout (60 秒) より短くする。既定 (rekey_time の 10% = 24 分) のままだと 24 分未満の Session-Timeout は即時の再認証になり IKE_SA も 24 分残る (§2.7)
- 失敗時の代替案: 1 接続 + `pools = radius` で Framed-IP-Address を ikepass が払い出す (後続)
- Framed-Pool を strongSwan が解釈するかは未確認 (推測: 解釈しない)。v0.1 は Class を使う
- プールごとのフィルタ (nftables など) は NAS 側の運用。ikepass は関与しない

### 3.7 参照

| 対象 | 資料 |
|---|---|
| rlm_rest | https://github.com/FreeRADIUS/freeradius-server/blob/v3.2.x/raddb/mods-available/rest |
| rlm_mschap | https://github.com/FreeRADIUS/freeradius-server/blob/v3.2.x/raddb/mods-available/mschap |
| rlm_eap | https://github.com/FreeRADIUS/freeradius-server/blob/v3.2.x/raddb/mods-available/eap |
| BlastRADIUS | https://www.freeradius.org/security/ (CVE-2024-3596) |
| strongSwan eap-radius | https://docs.strongswan.org/docs/latest/plugins/eap-radius.html |
| swanctl.conf | https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html |
| strongSwan proposals | https://docs.strongswan.org/docs/latest/config/proposals.html |
| IKEv2 | RFC 7296 (§2.16 EAP) |
| IKEv2 再認証 | RFC 4478 |
| RADIUS | RFC 2865 / RFC 2866 (accounting) / RFC 3579 (EAP) / RFC 2548 (MS-MPPE) |
| DAE | RFC 5176 |
| RadSec | RFC 6614 |
| MSCHAPv2 | RFC 2759 |

## 4. HTTP API

### 4.1 リスナー

| リスナー | 既定 | 用途 | 認証 |
|---|---|---|---|
| public | 0.0.0.0:443 | 利用者・管理者 UI、/healthz | OIDC セッション cookie |
| internal | 127.0.0.1:8443 | rlm_rest 用 | HTTP Basic (共有トークン) + 任意で mTLS |
| metrics | 127.0.0.1:9464 | /metrics | 無し (ローカル限定) |

- internal を public と同じポートに載せない。誤って公開しないため
- 共有トークンは 32 byte 以上のランダム。比較は定数時間

### 4.2 内部 API (rlm_rest)

リクエスト本文は rlm_rest の `body = 'json'` の形 (FreeRADIUS が決める)。

```json
{
  "User-Name": { "type": "string", "value": ["alice+k7mq@vpn.example.com"] },
  "NAS-IP-Address": { "type": "ipaddr", "value": ["192.0.2.10"] },
  "NAS-Identifier": { "type": "string", "value": ["gw1"] },
  "Calling-Station-Id": { "type": "string", "value": ["198.51.100.23"] },
  "Called-Station-Id": { "type": "string", "value": ["192.0.2.10"] }
}
```

| メソッドとパス | 成功 | 拒否 | 本文 (成功時) |
|---|---|---|---|
| POST /internal/v1/radius/authorize | 200 | 401 (失効・期限切れ・承認無し)、404 (不明) | `{"control:NT-Password": "0x<32 桁 hex>"}` |
| POST /internal/v1/radius/post-auth | 200 | 401 | `{"reply:Session-Timeout": 31200, "reply:Class": "vg:staff", "reply:Acct-Interim-Interval": 300}` |
| POST /internal/v1/radius/post-auth-reject | 204 | - | 無し (radius.reject を記録) |
| POST /internal/v1/radius/accounting | 204 | - | 無し |

- authorize の拒否は 401。不明な利用者だけ 404 (rlm_rest の notfound)。どちらも本文なし
- 本文が JSON のオブジェクトでなければ 400。64 KiB を超える本文は 413
- 拒否の理由は authorize / post-auth から post-auth-reject へプロセス内で 30 秒だけ引き継ぎ 1 回の radius.reject に載せる。引き継ぐ理由が無ければ authentication_failed (秘密の誤りなど)
- accounting は 設定に無い NAS・不明な利用者・Acct-Session-Id の無いものも 204 を返して記録しない (NAS に再送させない)
- NAS の照合: `[[nas]]` が 1 つ以上あれば NAS-Identifier が `nas_identifier` と一致し `nas_ip_address` を書いた項目なら NAS-IP-Address も一致すること。`[[nas]]` は 1 つ以上必須 (S-3・M3)。無ければ設定エラーで起動しない (終了コード 78)

- 拒否の理由は RADIUS 側に返さない。監査ログにだけ残す
- Session-Timeout = 承認の残り秒数。60 秒未満なら拒否
- Class は IdP グループの対応表で決める単一値 (5.4)
- 内部 API のエラーは 5xx。FreeRADIUS は fail → Reject (fail-closed)

### 4.3 利用者 UI

| メソッドとパス | 内容 |
|---|---|
| GET / | 端末一覧へ転送 |
| GET /login, GET /oidc/callback, POST /logout | OIDC |
| GET /devices | 自分の端末と承認の状態 |
| GET /devices/new | 発行フォーム |
| POST /devices | 発行 (Idempotency-Key 必須) |
| GET /devices/{id} | 詳細・接続履歴 |
| POST /devices/{id}/approve | 承認 |
| POST /devices/{id}/approval/revoke | 承認の取り消し + DAE |
| POST /devices/{id}/revoke | 端末の失効 + DAE |
| POST /devices/{id}/rotate | 資格情報の更新 |
| POST /devices/revoke-all | 全端末の失効 (紛失時) |
| GET /p/{token} | 受け取り画面 (1 回限り) |
| GET /p/{token}/profile.mobileconfig | iOS / macOS |
| GET /p/{token}/install.ps1 | Windows |
| POST /lang | 表示言語の cookie (`__Host-ikepass-lang`) を設定して `next` へ戻る (M4) |
| GET /devices/{id}/review | 発行の通知の「心当たりがなければ失効」のリンク先 (M5)。開くだけでは何も変えず 失効はボタン (POST + CSRF) |

- 状態変更はすべて POST + CSRF トークン (同期トークン方式) + Origin 検査。`Origin: null` は `Sec-Fetch-Site: same-origin` のときだけ通す (no-referrer の画面からの自分自身への POST。トークンは必ず照合する)
- 直前のログインが要る POST (発行 `POST /devices`・承認・資格情報の更新) をその目的で新しくないセッションから受けたら 転送しない。401 で「この操作の前にもう一度ログインが必要です」の画面を返し `/login?purpose=<issue|approve>&next=<戻り先>?notice=reauth-<操作>` へのリンク (GET の遷移) と戻るリンクを置く。CSP の `form-action 'self'` はフォームの送信に続く転送にも掛かるので (CSP Level 3。Safari と Chrome) POST → 303 /login → 303 IdP の連鎖は IdP のオリジンで黙って止まる。ログインの後は元の画面に戻り「もう一度〇〇を押してください」を出す。操作は GET で再実行しない (押し直す)。端末は持ち主のものか先に確かめる (他人のものは 404)。JSON を求める要求には従来どおり problem+json `E_FRESH_AUTH_REQUIRED`
- 操作の後の知らせ: 転送先に `?notice=<code>[,<code>]` (4 個まで) を付け 画面の上に `alert-success` (切断の予告は `alert-warning`) と `role="status"` で出す。表示するのは src/http/notice.rs の一覧にある code の言語ファイルの文だけで URL の文字は画面に出さない。JS は要らない。app.js は表示の後にアドレスから `notice` を消す (再読み込みで再表示しない)。受け取り画面は URL に頼らず 発行か更新 (`replaces_device_id`) かで出し分ける

| code | 出す画面 | 契機 |
|---|---|---|
| approved / approval-revoked | 端末の画面か一覧 (`next`) | 承認・承認の取り消し |
| renamed | 端末の画面 | 名前の変更 |
| revoked / revoked-all | 一覧 | 失効・すべて失効 (失効したものが無ければ出さない) |
| reauth-approve / reauth-rotate / reauth-issue | 元の画面 | 直前のログインの画面から戻った |
| admin-allowed / admin-rejected / admin-revoked | 管理の端末 | 許可・拒否・失効 |
| admin-disconnected | 管理のセッション | 切断 |
| disconnect-soon | 上のどれか | 自分のトンネルの切断を遅らせた (§2.8) |
| issued / rotated | 受け取り画面 | URL では指定できない |

- /oidc/callback の state が flow の cookie と合わないか flow が期限切れのとき その state の flow がこのサーバーにあれば code を使わずに同じ目的と戻り先で /login からやり直す (1 回だけ。やり直した flow は `restarted` で印を付け 2 度目は 403)。古いサインインのタブを後から進めた場合に当たる。flow が無ければ 403
- 403 (E_CSRF・E_FORBIDDEN・E_NO_VPN_CLASS・E_ACCOUNT_NOT_ALLOWED) は info で `request refused` を残す: code・method・経路のテンプレート・落ちた検査 (origin_mismatch / sec_fetch_site / token_missing / token_mismatch と受け取った Origin と Sec-Fetch-Site・state_mismatch など)。トークン・cookie・秘密は書かない
- ログインの制限 (S-7・threat-model R15)。/oidc/callback で ID トークンの検証の後 利用者とセッションを作る前に判定する

| 設定 (`[oidc]`) | 判定 |
|---|---|
| `allowed_email_domains` (既定 空 = 制限なし) | `email` の最後の `@` の後ろを小文字にして一覧と完全一致。`.example.com` は下位ドメインだけ (`example.com` 自身は含まない)。それ以外の接尾辞の一致はしない |
| `allow_unverified_email` (既定 false) | false なら `email_verified` が true (文字列 `"true"` も可) のときだけ通す。無いものは false 扱い。Entra ID は既定で送らない |
| `required_claims` (既定 空) | `名前 = "値"` か `名前 = ["値", ...]`。クレームの値 (配列ならどれか 1 つ) が一致すること。Google の `hd`・Entra ID の `tid` など |

- email と email_verified は同じ出所 (ID トークン、無ければ UserInfo) から取る。クレームも ID トークン、無ければ UserInfo。UserInfo の失敗は「無い」扱い (拒否側に倒す)
- 拒否: 監査 `login.denied` (result fail)・`ikepass_login_denied_total{reason}`・エラー画面 `E_ACCOUNT_NOT_ALLOWED` (403・ja / en)。監査とメトリクスにメールアドレス全体は入れない (ドメインかクレーム名だけ)
- RADIUS の authorize / post-auth は email を見ない (変えない)。一覧から外れた人の既存の端末は今の承認の終わりまで使え 次の承認のログインで止まる。すぐ止めるなら管理画面で失効する
- cookie は `__Host-` 接頭辞・Secure・HttpOnly・SameSite=Lax。セッションは絶対 8 時間・無操作 1 時間・管理者のセッションは絶対 1 時間 (`[session]`。S-6・M6)
- htmx は部分更新だけに使い JS 無しでも主要操作が成立する (v0.1 は htmx を使っていない。スクリプトは同一オリジンの app.js 1 つでコピーのボタンと 知らせの `?notice=` をアドレスから消すことだけ)
- 画面は shadcn/ui の見た目に寄せた手書きの CSS 1 つ (static/app.css・ビルド無し・バイナリに埋め込み)。色は CSS 変数 (`--primary` など shadcn と同じ名前)・明暗は `prefers-color-scheme`・スマートフォンを先に作る。端末の一覧に承認の状態と残りの時間を出し 一覧から「承認」/「もう一度承認」/「承認を取り消して切断」を押せる (POST に `next=/devices` を付けると一覧へ戻る。それ以外の値は端末の画面へ)
- 見た目の差し替え (`[ui]`)。`theme_dir` の theme.css を app.css の後に読み込み ロゴ (logo.svg / .png・暗い色用の logo-dark)・favicon を出す。`product_name` と `logo_alt` で名前を変える

| 経路 | 内容 |
|---|---|
| GET /static/app.css・/static/app.js | 埋め込み。画面からは `?v=<SHA-256 の先頭>` を付けて参照。`max-age=3600` |
| GET /theme/{name} | `theme_dir` のファイル。起動時にメモリへ読み 要求ではファイルを開かない (経路の操作で他のファイルに届かない)。直下の通常のファイルで 名前が英数字と `._-`・拡張子が css / svg / png / ico / woff2 のものだけ (他は警告して飛ばす)。1 ファイル 1 MiB・64 個・計 8 MiB まで (超えたら設定のエラー)。拡張子の Content-Type・nosniff・`max-age=86400`・ETag (If-None-Match で 304)・CORP same-origin。SVG は CSP `default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox` でスクリプトを止める。無い名前は 404 |

- 言語: cookie `__Host-ikepass-lang` → Accept-Language → `server.default_locale`。切り替えは各画面の見出しの横 (受け取り画面には出さない: 再読み込みすると 1 回限りの URL を使い切る)。`POST /lang` は表示の好みだけを変えるので CSRF トークンは取らず Origin / Sec-Fetch-Site だけを見る。エラー画面も同じ言語。problem+json の title は英語のまま (プログラム向け)

### 4.4 管理 UI と管理 API

| メソッドとパス | 内容 |
|---|---|
| GET /admin/devices | 全端末 (検索 `q`・状態 `status`・100 件ずつ。許可待ちを先頭) |
| POST /admin/devices/{id}/allow | 管理者承認 (pending_admin → active)。承認は作らない (本人が再認証して承認する) |
| POST /admin/devices/{id}/reject | 却下 (pending_admin → revoked・`revoke_reason = admin_reject`) (M5) |
| POST /admin/devices/{id}/revoke | 失効 + DAE (`revoke_reason = admin`) |
| GET /admin/sessions | 接続中のセッション |
| POST /admin/sessions/{id}/disconnect | そのセッションに DAE (M5)。承認は残るので端末は再接続できる。締め出すには失効 |
| GET /admin/audit | 監査ログ (操作・実行者・対象・結果・期間で絞り込み・200 件ずつ) |
| GET /admin/audit.csv | 同じ絞り込みの CSV (最大 1 万行。M5) |
| GET /admin/policy | 有効な設定の表示 (読み取り専用。変更は設定ファイル) |
| GET /api/v1/devices | JSON。Bearer トークン (scope `devices:read`) |
| POST /api/v1/devices/{id}/revoke | JSON。Bearer トークン (scope `devices:revoke`)。状態に対して冪等で `changed` が今回変えたかを示す |
| GET /api/v1/audit?since= | JSON。Bearer トークン (scope `audit:read`)。`since` は監査の seq (その次から古い順)・応答の `next` が次の `since` |

- 管理者 = IdP グループ (`admin_groups`) の所属者。ログイン時の判定をセッションに記録する (グループから外れても そのセッションの間は管理者のまま)。管理者のセッションは絶対 1 時間 (`[session] admin_absolute_secs`。S-6・M6) なので外したグループは 1 時間以内に効く。管理者でない利用者は管理の全経路で 403
- 管理画面の状態変更は利用者の画面と同じく POST + CSRF + Origin。管理者の操作 (失効などの取り消せない操作を含む) に再認証 (step-up) は求めない (S-5・PO の決定)
- 管理 API のトークンは CLI (`ikepass admin token create --name ... [--scope ...] [--expires-days N]`) で発行し SHA-256 だけを保存。値 (`ikp_` + 256 bit の base64url) は作成時に 1 回だけ表示。`list` / `revoke` も CLI。CLI は DB だけを開く
- 運用者の CLI (`ikepass admin device issue --user ... --groups ... --os ... [--approve-hours N]`) は試験用の端末と緊急の作業のためのもの。Web と同じ検査 (class_map・台数の上限・require_admin_approval) で発行し ログイン名・秘密・サーバー アドレス・リモート ID を JSON で標準出力に 1 回だけ出す。利用者が居なければ `iss = urn:ikepass:cli` で作る (IdP の利用者ではないので Web にはログインできない)。同じログイン名の利用者が居ればそれを使い グループとクラスを書き換える (IdP の利用者は次のログインで戻る)。`--approve-hours` は 1〜`approval_hours`。`ikepass admin device revoke <id>` (reason `cli`)・`ikepass admin approval revoke <device-id>`・`ikepass admin device list --user` も同じ。DAE は DB の待ち行列に積み 動いているサーバーが 30 秒以内に送る。監査は実行者の種類 `cli`・ID は運用者のログイン名 (`SUDO_USER`・無ければ `USER`)。秘密が要るので データ鍵を読める `ikepass` 利用者で動かす
- 管理 API は cookie を見ない (CSRF 不要)。エラーは常に problem+json。レート制限はトークンごと 120 / 分 (§4.6)
- 管理者の操作は監査に管理者 (API はトークンの ID) を実行者として残し 端末の持ち主に通知する (threat-model §5)

### 4.5 エラー形式

RFC 9457 (problem+json)。UI では同じコードを翻訳文で表示する。

```json
{
  "type": "https://vpn.example.com/errors/fresh-auth-required",
  "title": "Re-authentication required",
  "status": 401,
  "code": "E_FRESH_AUTH_REQUIRED"
}
```

| code | HTTP | 意味 |
|---|---|---|
| E_AUTH_REQUIRED | 401 | 未ログイン |
| E_FRESH_AUTH_REQUIRED | 401 | auth_time が古い / acr 不足 |
| E_FORBIDDEN | 403 | 他人の端末・管理権限なし |
| E_CSRF | 403 | CSRF / Origin 不一致・callback の state 不一致 (やり直せないとき) |
| E_DEVICE_NOT_FOUND | 404 | 端末なし |
| E_DEVICE_LIMIT | 409 | 1 人あたりの端末上限 |
| E_DEVICE_NOT_ACTIVE | 409 | 失効・期限切れ・管理者承認待ち |
| E_TOKEN_USED | 410 | 受け取り URL は使用済み |
| E_TOKEN_EXPIRED | 410 | 受け取り URL の期限切れ |
| E_IDEMPOTENCY_CONFLICT | 422 | 同じキーで異なる内容 |
| E_RATE_LIMITED | 429 | Retry-After 付き |
| E_INTERNAL | 500 | 内部エラー (相関 ID を表示) |
| E_SESSION_NOT_FOUND | 404 | 管理画面の切断でセッションが無いか終わっている (M5) |
| E_ACCOUNT_NOT_ALLOWED | 403 | `allowed_email_domains` / `required_claims` でログインを拒否 (S-7) |
| E_NOT_FOUND | 404 | 無い経路。前は本文の無い 404 だった |

### 4.6 レート制限

| 対象 | 既定 | 単位 |
|---|---|---|
| /login, /oidc/callback | 20 / 分 | 送信元 IP |
| POST /devices | 5 / 時 | 利用者 |
| POST /devices/{id}/approve | 30 / 時 | 利用者 |
| 内部 post-auth の受け入れ | 60 秒に 10 回まで。超えたら `reauth_loop` で拒否 (M3) | ログイン名 |
| GET /p/{token} | 10 / 分 | 送信元 IP |
| 管理 API | 120 / 分 | トークン (無効なトークンは送信元 IP) (M5) |
| 内部 authorize の失敗 | 制限しない。同一ログイン名 10 回 / 10 分で警告 | ログイン名 |

- RADIUS 側でロックアウトしない。秘密は約 119 bit で総当たりは成立せず ロックアウトは DoS の道具になるため

### 4.7 冪等性

- POST /devices は `Idempotency-Key` ヘッダー (フォームでは hidden の値) 必須。24 時間保持。同じキーには同じ結果 (受け取り URL) を返す (draft-ietf-httpapi-idempotency-key-header を参考)
- approve / revoke / allow は状態に対して冪等。二重送信しても結果は同じ
- 内部 API は読み取り (authorize) か 追記で重複を Acct-Session-Id + Acct-Status-Type + Event-Timestamp で吸収 (accounting)

## 5. データモデル

### 5.1 テーブル

```mermaid
erDiagram
  users ||--o{ devices : owns
  devices ||--o{ approvals : has
  devices ||--o{ sessions : has
  devices ||--o{ download_tokens : has
  devices ||--o| devices : replaces
  users {
    uuid id PK
    text iss
    text sub
    text login_base
    text email
    text display_name
    json groups
    text vpn_class
    ts last_login_at
  }
  devices {
    uuid id PK
    uuid user_id FK
    text login_name UK
    text label
    text os
    text status
    blob nt_hash_ct
    blob nt_hash_nonce
    text key_id
    ts created_at
    ts expires_at
    ts revoked_at
    text revoked_by
    text revoke_reason
    uuid replaces_device_id
    uuid profile_id
    ts first_connect_at
    ts last_connect_at
  }
  approvals {
    uuid id PK
    uuid device_id FK
    ts created_at
    ts expires_at
    ts revoked_at
    ts auth_time
    text acr
    json amr
    text ip
    text country
    text asn
  }
  sessions {
    uuid id PK
    uuid device_id FK
    text nas_id
    text acct_session_id
    text framed_ip
    text calling_station
    ts started_at
    ts last_interim_at
    ts stopped_at
    text terminate_cause
    text flags
  }
  download_tokens {
    bytes token_sha256 PK
    uuid device_id FK
    text session_id
    ts expires_at
    ts used_at
  }
```

他に `audit_log` (id, ts, actor_type, actor_id, action, target, result, ip, details, prev_hash, hash)、`outbox` (通知の再送キュー。channel・event・recipient・locale・payload・attempts・next_attempt_at・last_error・sent_at・dead_at)、`idempotency_keys`、`admin_tokens` (name・token_sha256・scopes・expires_at・last_used_at・revoked_at)、`dae_requests` (DAE の送信キュー。session_id・device_id・nas_id・user_name・acct_session_id・reason・next_attempt_at (これより前は送らない)・attempts・done_at・result・error_cause。M3)、`audit_export` (JSON Lines の出力済みの seq。M5)。

M5 で足した列: `users.locale` (最後にログインしたときの画面の言語。通知の言語)・`devices.remind14_at` / `remind3_at` (期限の案内を送った時刻)・`outbox.locale`。

- ID は UUIDv7 (RFC 9562)
- `users.login_base` は IdP の `preferred_username` (なければ email の @ の前) を `[a-z0-9._-]` に正規化した値。衝突時は管理者が設定で上書き (N-7)
- `devices.login_name` = `<login_base>+<4 文字>@<vpn_domain>` 例 `alice+k7mq@vpn.example.com`

### 5.2 秘密の形式

| 項目 | 値 |
|---|---|
| 文字集合 | `abcdefghjkmnpqrstuvwxyz23456789` (31 文字。0 o 1 l i を除く) |
| 長さ | 24 文字 + 区切り 5 個 = 29 文字 |
| 表示 | `k7mq-x3ta-...` 4 文字ごとにハイフン |
| エントロピー | 24 × log2(31) ≒ 118.9 bit |
| 生成 | OS の CSPRNG (getrandom)。剰余の偏りを避けて棄却法 |
| 接尾辞 | 同じ文字集合の 4 文字。利用者内で一意 |

- 決定: ハイフンは秘密の一部に含める
  - MSCHAPv2 はチャレンジ応答なので サーバー側で入力のゆれ (ハイフン有無) を正規化できない
  - 見たとおりに入力・コピーすれば通る形が誤操作が最も少ない
  - コピーボタンもハイフン込みの文字列をコピーする
- NIST SP 800-63B は利用者が選ぶ記憶秘密を前提に塩付きの遅いハッシュを求める。本方式は MSCHAPv2 の都合で塩なしの NT ハッシュになる。ランダム 119 bit の秘密と保存時暗号化で補う (逸脱として threat-model に記録)

### 5.3 暗号化と鍵

- NT ハッシュ = MD4(UTF-16LE(秘密)) (RFC 2759 §8.3 NtPasswordHash)
- 保存: AES-256-GCM。nonce 96 bit ランダム。AAD = `device_id || login_name || key_id`
- 鍵の置き場: 鍵ファイル (`crypto.key_file`・0400) か 環境変数 (`crypto.keys_env`)。KMS は鍵ファイルを外部で復号して置く形で対応 (v0.1)
- 鍵リング: `primary` で新規暗号化。旧鍵は復号だけに使う
- 鍵の更新 (M6): 新しい鍵を足して `primary` にし再起動 → `ikepass keys rotate` が端末の NT ハッシュのうち `primary` 以外の鍵の行を 1 つのトランザクションで暗号化し直す (監査 `keys.reseal`。1 行でも開けなければ何も変えず終了コード 2)。受け取りの payload (10 分) と冪等の応答 (24 時間) は暗号化し直さず期限で消える。`ikepass keys status` で旧鍵の行が 0 になったら旧鍵を外す
- NT ハッシュ・秘密・トークン・cookie は `secrecy` 型で扱い Debug / ログに出ない。使用後 zeroize
- 失効・期限切れでは NT ハッシュの列を即時削除 (行と監査は残す)

### 5.4 グループ → Class

```toml
[[class_map]]
idp_group = "vpn-admins"
class = "vg:admin"

[[class_map]]
idp_group = "staff"
class = "vg:staff"

[[class_map]]
idp_group = "contractors"
class = "vg:contractor"
```

- 上から順に評価し最初に一致したもの 1 つ。どれにも合わなければ `default_class` (未設定なら端末発行を拒否)
- グループはログイン・承認の時点の ID トークン (または UserInfo) の `groups` 系クレームで更新。承認の行にも記録

### 5.5 保持期間

| データ | 既定 | 備考 |
|---|---|---|
| NT ハッシュ | 失効・期限切れで即削除 | |
| 端末の行 | 失効後 400 日 | |
| approvals | 400 日 | |
| sessions | 90 日 | |
| audit_log | 400 日 | 外部 (syslog / Webhook) へも流せる |
| download_tokens | 使用・期限後 1 日 | |
| dae_requests | sessions と同じ | 終わった行。セッションを消すときは一緒に消す |
| idempotency_keys | 24 時間 | |
| outbox | 送信済み・断念から 30 日 | 管理者が送信の結果を確かめるため (M5) |

## 6. 設定と配置

### 6.1 設定ファイル (/etc/ikepass/config.toml)

```toml
[server]
public_listen = "0.0.0.0:443"
internal_listen = "127.0.0.1:8443"
metrics_listen = "127.0.0.1:9464"
public_url = "https://vpn.example.com"
default_locale = "ja"

[tls]
cert_file = "/etc/ikepass/tls/fullchain.pem"
key_file = "/etc/ikepass/tls/privkey.pem"
# リバースプロキシ配下なら mode = "proxy" と trusted_proxies

[internal_tls]
cert_file = "/etc/ikepass/tls/internal.pem"
key_file = "/etc/ikepass/tls/internal.key"
client_ca_file = ""  # 空なら mTLS なし

[storage]
url = "sqlite:///var/lib/ikepass/ikepass.db"

[crypto]
primary = "k2026a"
key_file = "/etc/ikepass/keys.toml"  # { k2026a = "base64:..." }

[oidc]
issuer = "https://idp.example.com/realms/example"
client_id = "ikepass"
client_secret_env = "IKEPASS_OIDC_CLIENT_SECRET"
scopes = ["openid", "email", "profile", "groups"]
groups_claim = "groups"
username_claim = "preferred_username"
admin_groups = ["vpn-admins"]
allowed_email_domains = ["example.com"]  # 空 = 制限なし。".example.com" は下位ドメイン (S-7・§4.3)
# allow_unverified_email = false         # true = email_verified が無い / false でも通す
# [oidc.required_claims]                 # 例 hd = "example.com" (Google)・tid = "<tenant id>" (Entra ID)

[vpn]
domain = "vpn.example.com"
server_address = "vpn.example.com"
remote_identifier = "vpn.example.com"
display_name = "Example VPN"
# on_demand = false / include_all_networks = false (Apple)
# windows_split_routes = []    # 空 = Windows はフルトンネル。書くと分割トンネルでこの経路だけ (例 ["192.0.2.0/24"])
# windows_embed_secret = true  # false = .ps1 に秘密を入れず 最初の接続で貼り付ける (§7.3・threat-model R14)

[policy]
approval_hours = 9
credential_days = 180
rotation_grace_days = 7
max_devices_per_user = 5
issue_grants_approval = true
require_admin_approval = false
issuance_max_age_secs = 0      # 0 = prompt=login
approval_max_age_secs = 0
acr_values = []                # 例 ["phr"] / IdP 依存
reauth = "prompt_login"        # "acr_values" = prompt=login を送らず acr_values だけで IdP の step-up に任せる
default_class = ""

[radius]
token_env = "IKEPASS_RADIUS_TOKEN"
acct_interim_secs = 300        # Access-Accept の Acct-Interim-Interval
dae_in_tunnel_delay_secs = 3   # 自分のトンネルを切る操作の DAE を遅らせる秒数 (0..=30・0 = 遅らせない・§2.8)
reject_audit_window_secs = 60  # 同じ radius.reject をまとめる秒数 (0..=3600・0 = 毎回 1 行・§8.3)

[[nas]]                        # 1 つ以上必須 (S-3)
name = "gw1"
nas_identifier = "gw1"
nas_ip_address = "127.0.0.1"   # 任意。書けば NAS-IP-Address も照合
dae_address = "127.0.0.1:3799"
dae_secret_env = "IKEPASS_DAE_SECRET_GW1"

[notify]
notify_user_on = ["device_issued", "device_revoked", "credential_expiring"]
notify_admin_on = ["device_issued"]
admin_emails = ["vpn-admin@example.com"]
# retry_hours = 24             # 再送する時間 (1..=168)
# ca_file = ""                 # SMTP と Webhook でこの CA だけを信頼 (私設 CA)

[notify.smtp]
host = "smtp.example.com"
port = 587
starttls = true                # false = SMTPS (暗黙の TLS)
from = "ikepass@example.com"
username = "ikepass@example.com"
password_env = "IKEPASS_SMTP_PASSWORD"

[[notify.webhook]]
url = "https://hooks.example.com/vpn"
secret_env = "IKEPASS_WEBHOOK_SECRET"   # whsec_<base64> (Standard Webhooks) か 16 文字以上の文字列
# events = ["device_issued"]   # 省略時は notify_admin_on

[geo]
enabled = false
country_mmdb = "/var/lib/ikepass/geo/country.mmdb"
asn_mmdb = "/var/lib/ikepass/geo/asn.mmdb"

[audit]
export = "none"                # none / stdout / syslog (JSON Lines。M5)
syslog_socket = "/dev/log"
syslog_facility = "authpriv"

[retention]
audit_days = 400
sessions_days = 90

[scheduler]
interval_secs = 60             # 周期 (1..=3600)
expiry_grace_secs = 120        # 期限後の DAE までの猶予 (0..=3600)

[session]                      # ブラウザのセッション (M6)
absolute_secs = 28800          # 絶対 8 時間
admin_absolute_secs = 3600     # 管理者は絶対 1 時間 (S-6)。absolute_secs 以下
idle_secs = 3600               # 無操作 1 時間

[ui]                           # 画面の見た目 (任意。§4.3)
theme_dir = "/etc/ikepass/theme"   # /theme/ で配る。theme.css・logo.svg・favicon.ico など
product_name = "Example VPN"   # 見出しと <title>。既定は i18n の app-title
logo_alt = "Example Corp"      # ロゴの代替テキスト。既定は product_name
time_zone = "Asia/Tokyo"       # 画面とメールの時刻の時間帯 (IANA 名)。既定は UTC
```

- 環境変数は `IKEPASS__POLICY__APPROVAL_HOURS=12` の形で上書き (区切り `__`)
- 秘密は `*_env` で環境変数名を指す。設定ファイルに直書きしない
- 起動時に設定を検証し 不正なら起動しない (`ikepass config check`)
- `policy.default_class` があり `oidc.allowed_email_domains` と `required_claims` が両方とも空なら警告する (R15)。IdP 側で制限している既存の構成を止めないため失敗にはしない (S-7)
- notify の既定は §8.6 の表 (上の例は設定の例)。SMTP を設定しないとメールは積まない
- SIGHUP で読み直すのは TLS の証明書と GeoIP の MMDB だけ。設定ファイルの変更は再起動で反映する
- `ui.time_zone` (UI-2): 画面 (承認の終わり・資格情報の期限・作成日時・管理の表・監査ログ) とメールの時刻を `2026-11-19 00:40 JST` の形で出す。言語によらず同じ形。tz database は jiff の同梱のもの (ホストの tzdata を読まない)。未知の名前・POSIX の TZ 文字列・`+09:00` は `config check` で失敗。監査ログの日付の絞り込みもこの時間帯の 0 時から翌日の 0 時 (夏時間の日は 23 / 25 時間)。機械が読む出力は変えない: 監査の CSV・`/api/v1/audit`・Webhook・監査の syslog / stdout・CLI は UTC の RFC 3339、`/api/v1/devices` の `*_at` は Unix ミリ秒

### 6.2 systemd

packaging/ikepass.service (M6 で硬化)。`systemd-analyze security` の評価は 1.4 (OK)。

```ini
[Unit]
Description=ikepass (per-device IKEv2 VPN approval via OIDC)
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
ExecStart=/usr/bin/ikepass serve --config /etc/ikepass/config.toml
ExecReload=/bin/kill -HUP $MAINPID
EnvironmentFile=/etc/ikepass/env
User=ikepass
Group=ikepass
StateDirectory=ikepass
StateDirectoryMode=0700
UMask=0077
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictNamespaces=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
Restart=on-failure
RestartSec=2
RestartPreventExitStatus=78
TimeoutStopSec=30
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

- `PrivateUsers=` は付けない: 利用者の名前空間の中の CAP_NET_BIND_SERVICE では ホストのネットワーク名前空間の 443 に bind できない
- `ReadWritePaths=/var/lib/ikepass` は `StateDirectory=` に置き換えた (無ければ ikepass の所有・0700 で作る)
- 利用者は systemd-sysusers (packaging/ikepass.sysusers) で作る。パッケージは有効化も起動もしない (設定・鍵・秘密を先に置くため)
- systemd 259 (Fedora 44) のコンテナで起動・SIGHUP・`systemd-analyze security` を確認 (M6)

### 6.3 コンテナ

```yaml
services:
  ikepass:
    image: ghcr.io/OWNER/ikepass:0.1.0
    network_mode: host             # FreeRADIUS と strongSwan がホストの 127.0.0.1 で届く。public_listen = "0.0.0.0:4443" (下の注)
    volumes:
      - ./config/config.toml:/etc/ikepass/config.toml:ro
      - ./config/tls:/etc/ikepass/tls:ro
      - data:/var/lib/ikepass
    env_file: ./env
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
  freeradius:
    image: freeradius/freeradius-server:3.2.10
    network_mode: host
    volumes:
      # Ubuntu 版のイメージは /etc/freeradius (alpine 版は /etc/raddb)
      - ./raddb/mods-enabled/ikepass:/etc/freeradius/mods-enabled/ikepass:ro
      - ./raddb/sites-enabled/ikepass:/etc/freeradius/sites-enabled/ikepass:ro
volumes:
  data: {}
```

- イメージ (M6): `gcr.io/distroless/static-debian13:nonroot` に musl の静的バイナリ。利用者 65532:65532・`ENTRYPOINT ["/usr/bin/ikepass"]`・`CMD ["serve"]`・`IKEPASS_CONFIG=/etc/ikepass/config.toml`・`VOLUME /var/lib/ikepass`・`HEALTHCHECK` は `ikepass healthcheck`・OCI のラベル。約 14 MB。OWNER と版は公開時に決める
- 読み取り専用の root・`cap_drop: ALL` のまま bridge のネットワークなら 443 に bind できる (Docker はコンテナの名前空間の `net.ipv4.ip_unprivileged_port_start` を 0 にする。`scripts/container-smoke.sh` で確認)。`network_mode: host` ではホストの値が効き `cap_add: [NET_BIND_SERVICE]` でも非 root は 443 に bind できない (M6 で確認)。`public_listen` を 4443 にして (8443 は内部のリスナー) リバースプロキシか nftables の redirect で 443 を渡す
- 鍵はコンテナでは `crypto.keys_env` が扱いやすい (ホストのファイルを 65532 が読める必要が無い)
- ikepass・FreeRADIUS・strongSwan を同じネットワーク名前空間 (ホスト) に置き 内部のリスナー (127.0.0.1:8443) と DAE (127.0.0.1:3799) をループバックで使う。ikepass だけを bridge に置くなら 内部のリスナーを `[internal_tls]` (mTLS 推奨) で管理網に出す
- FreeRADIUS イメージの版は着手時の最新安定版に合わせる (M2 の結合試験は 3.2.10)
- 上の 2 つのファイルの他に mods-available/eap・mschap の差し替えと mods-enabled のリンクが要る (contrib/freeradius/ と tests/integration/radius/freeradius/Dockerfile)

### 6.4 TLS

- public: 公的 CA (ACME) の証明書。ikepass 自身の ACME は後続。v0.1 は certbot 等の出力ファイルを読む + SIGHUP で再読込
- TLS 1.2 / 1.3 のみ (RFC 9325)。rustls の既定スイート
- IKE のサーバー証明書と Web の証明書は同じ FQDN で共用してよい。NAS 側の更新は NAS の運用
- public の全応答に HSTS (`max-age=31536000`)・CSP `default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`・`X-Content-Type-Options: nosniff`・`Referrer-Policy: same-origin` (no-referrer だとブラウザは同じサイトへの POST でも `Origin: null` を送り CSRF の照合で 403 になる。Fetch 仕様・iOS 18.7 の Safari で確認。画面に `<meta name="referrer">` を置かない: ヘッダーより優先される)・`X-Frame-Options: DENY`。画面と受け取りは `Cache-Control: no-store`。エラー・転送・静的ファイルを含む全経路を試験で確認 (tests/m6.rs)
- HSTS は `mode = "proxy"` でも付ける (利用者から見た URL は常に https。`public_url` は https 必須)

## 7. プロファイル生成

### 7.1 暗号の組 (共通方針)

| 用途 | 第 1 候補 | 互換用 | 根拠 |
|---|---|---|---|
| IKE 暗号 | AES-256-GCM | AES-256-CBC + HMAC-SHA2-256 | Windows の IKE で GCM が使えるか: 要実機試験 |
| IKE PRF / 整合性 | SHA2-384 / SHA2-256 | SHA2-256 | |
| IKE DH | ECP-384 (20) / ECP-256 (19) | MODP-2048 (14) | |
| ESP | AES-256-GCM | AES-256-CBC + SHA2-256 | |
| PFS | ECP-256 (19) | MODP-2048 (14) | |
| 寿命 | IKE 8h / Child 1h | | |
| 追加の鍵交換 (RFC 9370 ADDKE1) | ML-KEM-768 (36) | なし (`ke1_none`) | iOS / macOS 26 から。古い OS・Windows・Android は従来の鍵交換だけで一致する |

- strongSwan の proposals は 3.6 に全候補を並べて どの OS の組でも一致するようにする
- 3DES・SHA1・MODP-1024 は入れない (Windows の既定はこれらなので 7.3 で上書き必須)

OS ごとに一致する組 (M4。`profile::proposals` と単体試験・IKE 結合試験で contrib の swanctl.conf と突き合わせる)。

| OS | IKE (strongSwan の書き方) | ESP | 根拠 |
|---|---|---|---|
| iOS / macOS 26 以降 | aes256gcm16-prfsha384-ecp384-ke1_mlkem768 | aes256gcm16-ecp256-ke1_mlkem768 | §7.2 のプロファイルの `PostQuantumKeyExchangeMethods` = [36]・`AllowPostQuantumKeyExchangeFallback` = 1 |
| iOS / macOS 25 以前 | aes256gcm16-prfsha384-ecp384 | aes256gcm16-ecp256 | 同じプロファイル。PQ のキーは読み飛ばされる |
| Windows | aes256-sha256-modp2048 | aes256gcm16-ecp256 | §7.3 のスクリプト |
| Android | aes256-sha256-modp2048 | aes256gcm16 (最初の CHILD_SA は DH なし) | Android の提案は固定。IKE の DH は MODP 2048〜4096 と Curve25519 だけで ECP が無い (AOSP VpnIkev2Utils)。GCM の IKE は 3.6 に一致する組が無い |

### 7.2 iOS / iPadOS / macOS (.mobileconfig)

- 端末の Safari で受け取り画面を開き ダウンロード → 設定アプリでインストール
- Content-Type: `application/x-apple-aspen-config`
- v0.1 は署名しない (「未署名」と表示される)。サーバー証明書での署名は後続 (N-10)

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadVersion</key><integer>1</integer>
  <key>PayloadIdentifier</key><string>com.example.vpn.0190a1b2</string>
  <key>PayloadUUID</key><string>(UUID)</string>
  <key>PayloadDisplayName</key><string>Example VPN (alice+k7mq)</string>
  <key>PayloadRemovalDisallowed</key><false/>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key><string>com.apple.vpn.managed</string>
      <key>PayloadVersion</key><integer>1</integer>
      <key>PayloadIdentifier</key><string>com.example.vpn.0190a1b2.vpn</string>
      <key>PayloadUUID</key><string>(UUID)</string>
      <key>UserDefinedName</key><string>Example VPN</string>
      <key>VPNType</key><string>IKEv2</string>
      <key>IKEv2</key>
      <dict>
        <key>RemoteAddress</key><string>vpn.example.com</string>
        <key>RemoteIdentifier</key><string>vpn.example.com</string>
        <key>LocalIdentifier</key><string>alice+k7mq@vpn.example.com</string>
        <key>AuthenticationMethod</key><string>None</string>
        <key>ExtendedAuthEnabled</key><integer>1</integer>
        <key>AuthName</key><string>alice+k7mq@vpn.example.com</string>
        <key>AuthPassword</key><string>k7mq-x3ta-....</string>
        <key>EnablePFS</key><integer>1</integer>
        <key>DeadPeerDetectionRate</key><string>Medium</string>
        <key>DisableMOBIKE</key><integer>0</integer>
        <key>EnableCertificateRevocationCheck</key><integer>0</integer>
        <key>IKESecurityAssociationParameters</key>
        <dict>
          <key>EncryptionAlgorithm</key><string>AES-256-GCM</string>
          <key>IntegrityAlgorithm</key><string>SHA2-384</string>
          <key>DiffieHellmanGroup</key><integer>20</integer>
          <key>LifeTimeInMinutes</key><integer>480</integer>
        </dict>
        <key>ChildSecurityAssociationParameters</key>
        <dict>
          <key>EncryptionAlgorithm</key><string>AES-256-GCM</string>
          <key>IntegrityAlgorithm</key><string>SHA2-256</string>
          <key>DiffieHellmanGroup</key><integer>19</integer>
          <key>LifeTimeInMinutes</key><integer>60</integer>
        </dict>
      </dict>
      <key>IPv4</key>
      <dict><key>OverridePrimary</key><integer>0</integer></dict>
    </dict>
  </array>
</dict>
</plist>
```

| キー | 決定 | 理由 |
|---|---|---|
| AuthenticationMethod | None + ExtendedAuthEnabled 1 | EAP のみで端末証明書を使わない |
| RemoteIdentifier | サーバー証明書の SAN と同じ FQDN | サーバー検証の要 |
| ServerCertificateIssuerCommonName | 入れない | 公的 CA の中間証明書は入れ替わり 固定すると切れる (N-11) |
| OnDemandEnabled | 既定 0 | 承認切れで繰り返し失敗するため。設定で選べる |
| IncludeAllNetworks | 既定 0 | フルトンネルは組織の方針 (設定で選べる) |
| AuthPassword | 埋め込む | 入力をなくす目的。端末内のキーチェーンに入る |

- IKEv2 の Integrity は GCM のとき無視される想定 (推測)。Apple の値の組み合わせ: 要実機試験
- PayloadIdentifier は更新の鎖の最初の端末から作る (`<vpn.domain の逆順>.<最初の device_id の 32 桁>`・`devices.profile_id`)。Apple は同じ PayloadIdentifier のプロファイルを入れると置き換える (Apple の Configuration Profile の仕様。手動インストールで「置き換え」になるかは要実機試験 M6)。PayloadUUID は端末ごとに変える
- PayloadDescription に利用者の言語で説明を入れる。PayloadDisplayName と UserDefinedName は設定の `display_name` のまま (組織が決める名前)

### 7.3 Windows (PowerShell・管理者権限なし)

- 受け取り画面で install.ps1 をダウンロードして実行 (`powershell -ExecutionPolicy Bypass -File "$HOME\Downloads\ikepass-alice-k7mq.ps1"`。画面にコピー ボタン付きで出す)
- `-ExecutionPolicy Bypass` はそのプロセスだけに効き PC の設定を変えない。インターネットから落としたファイルの確認 (Zone.Identifier) も出ない。署名したスクリプトはコード署名の証明書が要るので v0.1 ではしない
- 現在の利用者の接続として作るので管理者権限は不要 (`-AllUserConnection` を付けない)
- Content-Type は `application/octet-stream`・`Content-Disposition: attachment`・名前は端末ごとに一意 (`ikepass-<ログイン名の @ の前>.ps1`)

生成するスクリプトの形 (M4。スナップショット試験 `src/profile/snapshots/*windows*`)。

```powershell
$ErrorActionPreference = 'Stop'
$name   = 'Example VPN'                       # 動的な値は先頭で 1 回だけ単一引用符のリテラルに入れる
$server = 'vpn.example.com'
$user   = 'alice+k7mq@vpn.example.com'
$secret = 'k7mq-x3ta-....'
$splitRoutes = @()                            # [vpn] windows_split_routes
$msgDone = '完了しました。...'                # 案内の文言 (利用者の言語)

$eapXml = [xml]@'
<EapHostConfig ...> EAP 型 26 (MSCHAPv2)・UseWinLogonCredentials = false </EapHostConfig>
'@

if (Get-VpnConnection -Name $name -ErrorAction SilentlyContinue) {
    rasdial $name /disconnect | Out-Null
    Remove-VpnConnection -Name $name -Force
}
$params = @{ Name = $name; ServerAddress = $server; TunnelType = 'Ikev2'
             AuthenticationMethod = 'Eap'; EapConfigXmlStream = $eapXml
             EncryptionLevel = 'Required'; RememberCredential = $true
             SplitTunneling = ($splitRoutes.Count -gt 0); Force = $true }
Add-VpnConnection @params

Set-VpnConnectionIPsecConfiguration -ConnectionName $name `
  -EncryptionMethod AES256 -IntegrityCheckMethod SHA256 -DHGroup Group14 `
  -CipherTransformConstants GCMAES256 -AuthenticationTransformConstants GCMAES256 `
  -PfsGroup ECP256 -Force
foreach ($route in $splitRoutes) { Add-VpnConnectionRoute -ConnectionName $name -DestinationPrefix $route }

# 資格情報を保存させるため 1 回接続する
rasdial $name $user $secret | Out-Null
$saved = $LASTEXITCODE -eq 0
rasdial $name /disconnect | Out-Null
Remove-Variable secret
# $saved で「保存した」/「保存できなかった (承認してから再実行 か 初回に貼り付け)」を表示
```

- IKE は Windows との互換を優先して AES256 + SHA256 + MODP-2048 (Group14)。GCM の IKE: 要実機試験
- EAP の設定は New-EapConfiguration ではなく XML を固定で埋め込む (M4)。中身を読んで確かめられ OS の版で既定が変わらない
- rasdial で資格情報が保存され 次回から入力不要になるか: 要実機試験 (失敗時は初回だけ画面で貼り付け。受け取り画面にログイン名とパスワードも出す)
- 承認がまだ無い (管理者の許可待ちなど) と rasdial は失敗する。スクリプトは接続を作ったうえで「承認してから再実行」を案内する
- ログイン名の `+` と `@` を Windows がそのまま EAP の Identity に使うか: 要実機試験
- 分割トンネル: Windows はゲートウェイの traffic selector で経路を作らない。`[vpn] windows_split_routes` が空ならフルトンネル (`SplitTunneling = $false`)・書けば分割トンネルで その経路だけ `Add-VpnConnectionRoute`。Apple と Android はゲートウェイの traffic selector に従う
- 文字コード: UTF-8 BOM 付き・改行 CRLF。Windows PowerShell 5.1 は BOM の無いスクリプトを ANSI コード ページで読み 日本語の案内と接続名が化ける。PowerShell 7 はどちらも読める
- エスケープ: 動的な値 (接続名・サーバー・ログイン名・秘密・経路・案内の文言) は単一引用符のリテラルだけに入れ 引用符 (`'` と PowerShell が同じに扱う `‘ ’ ‚ ‛`) を二重にする。改行などの制御文字を含む値は生成を拒否する。経路は CIDR として読み直した値だけを書く。コメントに動的な値を書かない。単体試験で悪意のある値を入れ PowerShell の構文解析器で変数の値とコマンドの一覧が変わらないことを確かめる
- 秘密がスクリプトに入るので受け取り画面で「実行後に削除」を案内し ダウンロード名を一意にする。GPO でスクリプト ブロックのログが有効なら本文がイベント ログに残る (threat-model R14)
- 秘密を入れない形 (S-4・M5): `[vpn] windows_embed_secret = false` で スクリプトは `$secret` を持たず rasdial の接続もしない。接続を作り「最初の接続でログイン名を入れ 受け取り画面のパスワードを貼り付け『サインイン情報を保存する』に印」を表示してログイン名を出す。受け取り画面の手順もそれに合わせ パスワードはコピー ボタン付きで表示する (伏せ字・1 回限りは同じ)。既定は true (埋め込む・M4 までと同じ)

### 7.4 Android (コピー & 貼り付け)

- Android 11 以上の標準 VPN「IKEv2/IPSec MSCHAPv2」を使う
- 端末自身のブラウザで受け取り画面を開き 各値の横のコピーボタン → 設定アプリへ貼り付け
- 画面は設定アプリの入力欄と同じ順に並べ 欄の名前は Android の表示そのもの (AOSP Settings の `vpn_dialog.xml` と `strings.xml`。画面の言語に合わせて日本語 / 英語)

| 設定アプリの欄 (ja / en) | 表示する値 | 操作 |
|---|---|---|
| 名前 / Name | Example VPN | コピー |
| タイプ / Type | IKEv2/IPSec MSCHAPv2 | 選ぶ |
| サーバー アドレス / Server address | vpn.example.com | コピー。Android はこれをサーバーの IKE ID に使う |
| IPSec ID / IPSec identifier | alice+k7mq@vpn.example.com | コピー |
| IPSec CA 証明書 / IPSec CA certificate | （サーバーを確認しない） / (don’t verify server) | そのまま |
| IPSecサーバー証明書 / IPSec server certificate | （サーバーから受信） / (received from server) | そのまま |
| ユーザー名 / Username | alice+k7mq@vpn.example.com | コピー |
| パスワード / Password | k7mq-x3ta-.... | コピー (伏せ字) |

- サーバー ID の欄は無い (M4 で訂正)。Android はサーバー アドレスをそのまま相手の ID にする (AOSP VpnIkev2Utils)。`vpn.server_address` と `remote_identifier` が違う設定は起動時に警告する
- 「IPSec CA 証明書」の既定「(サーバーを確認しない)」は IKEv2 では CA を固定しないという意味で OS の信頼する CA で検証する (AOSP Ikev2VpnProfile・IkeSessionParams: CA が無ければシステムの信頼ストア)。Let's Encrypt などの公的 CA の証明書はそのまま通る想定。画面で意味を説明する
- 版の差: Android 13・14 の種類の一覧は古い種類 (PPTP・L2TP・IPSec Xauth) を すでにその種類を使っている設定にだけ出す。Android 15 以降は IKEv2 の 3 種類だけ。欄の名前と順序は 13〜16 で同じ (AOSP の各版の文字列で確認)
- 詳細オプション (プロキシ) は使わない
- サーバーの証明書は RSA にする。Android の標準の IKEv2 (AOSP の IKE ライブラリ) は IKE_AUTH の署名 (RFC 7427) で RSA しか解釈せず ECDSA の証明書だと「Unrecognized ASN.1 objects for Signature algorithm and Hash」で落ちる (2026-11 エミュレーターの 14・16 で確認)。certbot の既定は ECDSA なので `--key-type rsa`
- 版の差 (2026-11 エミュレーターで確認): 欄の順序は 13・14・16 で同じ。新しい端末の種類の一覧は 3 版とも IKEv2 の 3 種類だけで 既定が IKEv2/IPSec MSCHAPv2。16 は欄の名前が入力欄の中の表示に変わり 英語 UI で `Name*`・`Server address*`・`IPSec identifier*` (必須)・`Username (optional)`・`Password (optional)` と出る (日本語 UI は未確認)。EAP には両方が要るので 画面で「任意と出ても入れる」と案内する。パスワードの欄に表示のボタンがある
- コピーは Clipboard API (`navigator.clipboard.writeText`)。押したら「コピーしました」を 2 秒表示
- 秘密の欄は既定で伏せ字。`<details>` の「表示」で開く (JS 無しで動く)。コピーは伏せたままできる。伏せ字は他の OS の受け取り画面でも同じ
- 端末メーカーごとに欄の名前が違う: 要実機試験 (Pixel / Samsung)
- 設定アプリを開くボタンは置かない (Web から VPN 設定画面へ確実に飛ぶ手段は無い。推測)
- 後続: strongSwan Android アプリ用 .sswan プロファイル (ファイル取り込みで入力ゼロ)

### 7.5 参照

| 対象 | 資料 |
|---|---|
| Apple VPN ペイロード | https://developer.apple.com/documentation/devicemanagement/vpn |
| Apple IKEv2 キー | https://developer.apple.com/documentation/devicemanagement/vpn/ikev2 |
| Add-VpnConnection | https://learn.microsoft.com/powershell/module/vpnclient/add-vpnconnection |
| Set-VpnConnectionIPsecConfiguration | https://learn.microsoft.com/powershell/module/vpnclient/set-vpnconnectionipsecconfiguration |
| New-EapConfiguration | https://learn.microsoft.com/powershell/module/vpnclient/new-eapconfiguration |
| Android Ikev2VpnProfile | https://developer.android.com/reference/android/net/Ikev2VpnProfile |
| Android の設定画面の欄 (AOSP) | https://android.googlesource.com/platform/packages/apps/Settings/+/refs/heads/main/res/layout/vpn_dialog.xml |
| Android の IKEv2 の提案 (AOSP) | https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/services/core/java/com/android/server/connectivity/VpnIkev2Utils.java |
| Windows PowerShell のスクリプトの文字コード | https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_character_encoding |
| strongSwan Android プロファイル | https://docs.strongswan.org/docs/latest/os/androidVpnClientProfiles.html |

## 8. 観測・監査・管理・通知

### 8.1 メトリクス (Prometheus)

| 名前 | 種類 | ラベル |
|---|---|---|
| ikepass_radius_authorize_total | counter | result (ok / no_approval / revoked / expired / unknown) |
| ikepass_radius_postauth_total | counter | result |
| ikepass_radius_request_seconds | histogram | endpoint |
| ikepass_dae_total | counter | result (ack / nak / timeout / error) |
| ikepass_devices | gauge | status |
| ikepass_approvals_active | gauge | |
| ikepass_sessions_active | gauge | nas |
| ikepass_flags_total | counter | kind (country_change / asn_change) |
| ikepass_radius_rejects_total | counter | reason |
| ikepass_radius_accounting_total | counter | status, result |
| ikepass_notify_failures_total | counter | channel (失敗した送信の回数) |
| ikepass_notify_sent_total | counter | channel (M5) |
| ikepass_notify_dropped_total | counter | channel (再送の期限切れ・恒久的な失敗で断念。M5) |
| ikepass_admin_actions_total | counter | action (device_allow / device_reject / device_revoke / session_disconnect / audit_export), via (ui / api) (M5) |
| ikepass_api_requests_total | counter | result (ok / unauthorized / forbidden / rate_limited / error) (M5) |
| ikepass_audit_export_total | counter | result (ok / error) (M5) |
| ikepass_geo_loaded | gauge | (M5。MMDB を読めていれば 1) |
| ikepass_login_denied_total | counter | reason (email_domain / required_claim) (S-7) |
| ikepass_scheduler_runs_total | counter | result (ok / error) |
| ikepass_scheduler_actions_total | counter | action (device_expired / rotation_revoked / dae_queued / session_closed / purged / reminder_queued) |

- ラベルに利用者名・IP を入れない (濃度とプライバシー)
- 既知のラベルの値は起動時に 0 で登録する (一度も起きていない counter も最初から見える。M5)
- ゲージ: devices と approvals_active はスケジューラの周期で・sessions_active は accounting とスケジューラで数え直す

### 8.2 ヘルス

- /healthz: プロセス生存。public と metrics のリスナーの両方 (M6)。`ikepass healthcheck` は metrics の /healthz を叩く (distroless のコンテナの HEALTHCHECK 用)
- /readyz: DB 書き込み可・鍵が読める・OIDC の discovery 取得済み
- 内部 API は readyz が偽なら 503 (FreeRADIUS は fail → Reject)

### 8.3 監査ログ

| action | 記録する値 |
|---|---|
| login | sub, auth_time, acr, amr, ip, ua |
| login.denied | ログインの制限での拒否 (result fail)。reason (email_domain / required_claim), cause (missing / unverified / not_allowed), email のドメインかクレーム名, sub, purpose, ip。アドレス全体は残さない (S-7) |
| device.issue | device_id, login_name, os, ip, country, asn |
| device.download | device_id, 形式 (page / profile), ip |
| device.allow / device.revoke | actor (利用者 / admin:<id> / api:<id> / cli:<運用者> / system), reason (user / revoke_all / rotated / rotation_grace / admin / admin_reject / cli) |
| approval.create / approval.revoke | device_id, expires_at, auth_time, acr |
| radius.accept / radius.reject | login_name, nas, calling_station, 理由 (内部のみ) |
| session.start / session.stop | acct_session_id, framed_ip, terminate_cause |
| dae.send | nas, 結果 (ack / nak / timeout / error), Error-Cause, 送った数, 理由, acct_session_id |
| device.expire | device_id, login_name (スケジューラ) |
| flag.raise | 種類 (承認時と接続時の国・ASN の差など) |
| session.disconnect | 管理者の切断。session_id, nas, acct_session_id (M5) |
| admin.audit_export | 管理画面の CSV。絞り込み・行数 (M5) |
| admin.token_create / admin.token_revoke | 名前・scope・期限 (CLI。値は残さない) (M5) |
| notify.give_up | 通知の断念。event, channel, 宛先 (Webhook は host だけ), 回数, 理由 (M5) |
| system.reload | SIGHUP で読み直したもの (TLS・geo) と失敗 (M5) |
| keys.reseal | `ikepass keys rotate` で暗号化し直した端末の数・新しい primary・元の鍵ごとの数 (M6) |

- 各行に `prev_hash` と `hash = SHA-256(prev_hash || 行)`。`ikepass audit verify` で改ざん検出
- `audit verify` (M5): 残っている最古の行から連鎖を確かめ 最初の不一致の seq を出す。続けて 監査の最古の行より新しい devices と approvals に それを作った `device.issue` / `approval.create` の行があるかを突き合わせる (DB に直接足した承認を見つける)。問題があれば終了コード 1・DB が開けないなどは 2
- 書き出し先: DB + 任意で JSON Lines を stdout / syslog (`[audit] export`)。出力済みの seq を `audit_export` に残し 再起動後に続きから出す (少なくとも 1 回。初回は既存の最新の行の次から)。syslog は `/dev/log` へ `syslog(3)` と同じ形 (`<PRI>Mmm dd hh:mm:ss ikepass[pid]: JSON`)。`ikepass audit export --since <seq>` でも出せる
- 設定ファイルの読み直しは無い (再起動) ので `admin.config_reload` は書かない
- `radius.reject` のまとめ: 同じ (login_name, 理由, NAS) の拒否は `[radius] reject_audit_window_secs` (既定 60 秒・0..=3600・0 で毎回 1 行) の窓ごとに 1 行にする。承認を取り消された iPhone が数秒ごとに IKE をやり直し 同じ行が何十も並んだため。最初の拒否はそのまま書き 窓を開く。窓の中の同じ拒否は数えるだけ。窓の後の同じ拒否 か スケジューラの周回が数のある終わった窓を見つけたとき か 正常な停止 (SIGTERM) で 1 行を書く。その行の details に `repeated` (その行が表す試行の数)・`first_at`・`last_at` (Unix ms)。calling_station は最後の試行。どの行も `repeated` (無ければ 1) を足すと試行の数で `ikepass_radius_rejects_total` と合う。スケジューラが書いた鍵は窓を開き直すので 続けて試す端末は窓ごとに約 1 行。未知のログイン名 (理由 unknown) も試した名前で同じようにまとめる
- まとめる鍵は 1 万まで。いっぱいのとき 窓の過ぎた数の無い鍵を捨て それでも空かなければ新しい鍵は追わずに毎回 1 行を書く (落とさない・warn のログを 1 回)。`audit.coalesce_overflow` のような行は作らない (どの試行が抜けたか分からなくなるため)
- 数はプロセスのメモリにある。異常終了 (kill -9・電源断) では書く前の数が失われる (行は最初の 1 行が残る)。複数のインスタンスはそれぞれでまとめる (後の課題。スケジューラと同じ)
- 管理画面の監査は結果の列 (スマートフォンはカード) に「同じ拒否 ×12（20:05:13〜20:06:10）」・CSV は最後の列 `repeated`

### 8.4 不一致の検知 (IP 束縛の代わり)

- 比べる値: 承認時のブラウザの IP と 接続時の Calling-Station-Id
- iCloud Private Relay・CGNAT・携帯回線で IP は一致しないのが普通。IP 単体では警告しない
- geo 有効時のみ 国・ASN の差で flag。遮断はしない
- GeoIP の取得元は差し替え可能な trait (`GeoLookup`)。既定は MMDB ファイル (N-9)
- MMDB (M5): `geo.country_mmdb` の `country.iso_code` と `geo.asn_mmdb` の `autonomous_system_number` (`AS<番号>` で記録)。GeoLite2 と DB-IP Lite の Country / ASN の形。起動時に読めなければ起動しない。SIGHUP で読み直し 失敗したら前の DB を使い続ける
- 承認と発行のときにブラウザの IP の国・ASN を承認の行と `device.issue` に記録し accounting Start の Calling-Station-Id と比べる。違えば `sessions.flags`・`flag.raise`・`ikepass_flags_total{kind}`・通知 `flag_raised`

### 8.5 管理機能 (v0.1)

- 全端末の一覧・検索・失効
- 接続中セッションの一覧と切断 (DAE)
- 管理者承認待ちの一覧と許可 / 却下 (`require_admin_approval = true` のとき)
- 監査ログの閲覧と CSV 出力。CSV は UTF-8 (BOM 付き)・RFC 4180。`=` `+` `-` `@` タブ CR で始まるセルは先頭に `'` を付ける (CSV インジェクション)
- 方針は設定ファイルで変更。画面は表示だけ。秘密は設定に無く (環境変数の名前だけ) Webhook の URL は origin まで (経路にトークンを含むことがあるため)

### 8.6 通知

| イベント | 本人 | 管理者 | 既定 |
|---|---|---|---|
| 端末の発行 | ○ | 任意 | 本人 ON |
| 管理者承認待ち | ○ | ○ | ON |
| 管理者が許可 (M5) | ○ | - | ON |
| 承認 | 任意 | - | OFF |
| 失効 | ○ | 任意 | 本人 ON |
| 期限 14 日前 / 3 日前 | ○ | - | ON |
| flag | 任意 | ○ | 管理者 ON |
| DAE 失敗 | - | ○ | ON |

- イベント名 (設定): device_issued・pending_admin・device_allowed・approval_created・device_revoked・credential_expiring・flag_raised・dae_failed。本人は `notify_user_on`・管理者のメールは `notify_admin_on`・Webhook は `[[notify.webhook]] events` (省略時は `notify_admin_on`)。dae_failed を本人に送る設定は設定エラー
- 発行の通知に「心当たりがなければ失効」のリンク (ログイン後の確認画面 `/devices/{id}/review` へ。リンク単体では失効しない)
- 管理者向けのメールのリンクは管理画面の端末一覧 (ログイン名で絞り込み)
- メール: SMTP (STARTTLS / SMTPS)。lettre を rustls で使う (OpenSSL / native-tls なし)。プレーンテキスト。本人宛ては最後にログインしたときの言語・管理者宛ては `server.default_locale`。Message-ID は outbox の行ごとに固定 (再送で同じ)
- Webhook: JSON を POST。署名は Standard Webhooks 形式 (`webhook-id` / `webhook-timestamp` / `webhook-signature` = HMAC-SHA256)。本文は `{"type", "timestamp", "data"}`。`webhook-id` は `msg_<行の ID>` で再送でも同じ・`webhook-timestamp` は送った時刻。秘密が `whsec_` で始まれば残りを base64 として鍵にし (仕様どおり) それ以外は文字列のバイトを鍵にする。参照ライブラリの試験ベクタで確認。転送 (redirect) は追わない。2xx 以外は失敗
- 送信は outbox 経由。失敗は指数バックオフ (30 秒から倍々・最大 1 時間おき) で 24 時間 (`notify.retry_hours`) 再送し 断念したら `dead_at`・`ikepass_notify_dropped_total`・監査 `notify.give_up`。宛先の誤り (SMTP の 5xx) などの恒久的な失敗は 1 回で断念
- 通知に秘密 (端末の秘密・受け取り URL・トークン) を入れない。文面は決まった項目だけを差し込む

## 9. Rust の crate

| 用途 | crate | 状況 (着手時に再確認) |
|---|---|---|
| 非同期実行 | tokio | 活発 |
| HTTP | axum / tower / tower-http | 活発 (tokio-rs) |
| TLS | rustls / tokio-rustls / axum-server | 活発。OpenSSL に依存しない |
| テンプレート | askama | 活発 (askama-rs に移管済み。推測) |
| DB | sqlx (sqlite / postgres) | 活発。オフラインのクエリ検査を CI で使う |
| OIDC | openidconnect | 活発 |
| AEAD | aes-gcm (RustCrypto) | 活発 |
| NT ハッシュ | md4 (RustCrypto) | 保守されている。MD4 は MSCHAPv2 互換のためだけに使う |
| DAE | md-5 + hmac (RustCrypto) で自前実装 | RFC 5176 の Disconnect に限れば数百行 |
| 秘密の扱い | secrecy / zeroize | 活発 |
| 乱数 | rand + getrandom | 活発 |
| plist | plist | 保守されている |
| 設定 | figment (TOML + 環境変数) | 更新頻度は低め (推測)。代替 config |
| ログ | tracing / tracing-subscriber | 活発 |
| メトリクス | metrics / metrics-exporter-prometheus | 活発 |
| メール | lettre 0.11 (`tokio1-rustls`・`ring`・`rustls-platform-verifier`。既定の native-tls は外す) | 活発 |
| Webhook | reqwest (rustls) | 活発 |
| i18n | fluent-bundle + fluent-syntax (M4) | Project Fluent の公式実装。fluent-templates は使わず .ftl を include_str! で埋め込む |
| レート制限 | governor (tower_governor) | 保守されている |
| GeoIP | maxminddb 0.33 (ISC) | 保守されている |
| CLI | clap | 活発 |
| 時刻 | time | 活発 |
| ID | uuid (v7) | 活発 |

- argon2 は使わない。保存する秘密は NT ハッシュ (MSCHAPv2 の都合) とランダム 256 bit のトークン (SHA-256 で十分) だけ
- RADIUS の crate (radius 等) は保守状況が不明 (推測) で必要なのは DAE の送信だけ。自前の最小実装にして RFC 5176 の試験ベクタと strongSwan で確かめる
- 静的バイナリ: `x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl`。SQLite は bundled
- `cargo deny` (ライセンス・脆弱性) と `cargo audit` を CI に入れる (M6。例外は deny.toml と .cargo/audit.toml で同じ)
- 静的バイナリは cargo-zigbuild で作る (M6。CI と Docker のどちらでも)。release の profile は `lto = "fat"`・`codegen-units = 1`・`strip = "symbols"`・`panic = "unwind"` (1 つの要求の panic はその task だけを終わらせ 他の接続を止めない)
- 試験だけ: proptest (rlm_rest の本文と DAE のパケットの性質の試験。M6)

### 9.1 ID トークンの ML-DSA-65 署名

IdP が ID トークンの署名を ML-DSA-65 (FIPS 204) に移しつつある。JOSE の形は RFC 9964 (JWK `kty` = `AKP`・`alg` = `ML-DSA-65`・公開鍵は `pub` の base64url。JWS の `alg` = `ML-DSA-65`・署名は JWS の署名入力に対する生の ML-DSA-65 署名で context は空)。

crate の選定 (2026-12 時点の crates.io)

| 観点 | aws-lc-rs 1.19 (採用) | RustCrypto ml-dsa 0.1.2 |
|---|---|---|
| 成熟度 | AWS-LC の ML-DSA は FIPS 140-3 の検証範囲。rustls の既定のプロバイダ | 1.0 前・独立した監査なし。2025-12 に分解処理の timing の脆弱性 (RUSTSEC-2025-0144) |
| 相互運用 | aws-lc-rs で署名する OP と同じ実装 | 別実装 |
| ビルド | aws-lc-sys が C をビルドする。cc と C コンパイラで足り cmake・Go・Perl は要らない (非 FIPS)。macOS では cc で通ることを確認 (2026-12-07)。alpine の Docker (rust:1.99.1-alpine・musl の静的リンク) でも cc で通り distroless の上で動く。alpine の上で ML-DSA を含む jwt の単体試験 16 件も通った (2026-12-07)。cargo-zigbuild (ghcr.io/rust-cross/cargo-zigbuild・Rust 1.99.1) でも x86_64 と aarch64 の musl の静的バイナリが通り 両方 distroless の上で動いた (2026-12-07・15.0 MB と 13.2 MB)。ビルド時間と静的バイナリが増える | 純 Rust で影響が小さい |
| ライセンス | ISC AND (Apache-2.0 OR ISC) と aws-lc-sys の MIT・BSD-3-Clause 等。deny.toml の許可の内 | Apache-2.0 OR MIT |

- 検証だけに使う。既存の RS*/PS*/ES*/EdDSA は ring のまま。aws-lc-rs は ML-DSA-65 の検証にだけ使う
- 規則: `kty` が `AKP` の鍵は `alg` = `ML-DSA-65` を必ず持つ (無い・違う鍵は使わない)。`pub` は 1952 byte・署名は 3309 byte。どれか外れたら拒否
- `ML-DSA-65` の見出しは AKP の鍵だけで検証する。RSA・EC・OKP の鍵とは組まない。逆も同じ
- `ML-DSA-44` / `ML-DSA-87` など他の `alg` は従来どおり `AlgNotAllowed`。`none` と `HS*` は引き続き拒否
- 受け入れる alg の一覧は `id_token_algs` (任意) で絞れる。空なら ikepass が対応する非対称の alg を全部受ける。鍵の選択は従来どおり `kid` (無ければ合う鍵が 1 つのときだけ)

## 10. 範囲・工程・試験

### 10.1 範囲

| 機能 | v0.1 | 後続 |
|---|---|---|
| OIDC ログイン (prompt=login / max_age / acr) | ○ | |
| 端末の発行・承認・失効・更新 | ○ | |
| .mobileconfig / .ps1 / Android コピー画面 | ○ | .sswan・署名付き mobileconfig |
| rlm_rest 連携 (authorize / post-auth / accounting) | ○ | |
| Session-Timeout + DAE | ○ | CoA での延長 |
| Class によるグループ別プール | ○ | Framed-IP-Address の払い出し |
| 通知 (メール / Webhook) | ○ | |
| 管理画面 (一覧・失効・監査) | ○ | |
| 管理者承認ワークフロー | 設定での ON/OFF のみ | 承認者の割当・期限・理由入力 |
| SQLite | ○ | |
| PostgreSQL | | ○ |
| passkey での step-up (ikepass 側 WebAuthn) | | ○ |
| RADIUS サーバーの内蔵 | | ○ |
| EAP-TLS 用の証明書発行 | | ○ |
| ACME 内蔵 | | ○ |
| SCIM / IdP の無効化への追従 | | ○ |

### 10.2 工程 (1 人で開発した場合の推測)

```mermaid
gantt
  dateFormat  YYYY-MM-DD
  axisFormat  %m/%d
  section v0.1
  M0 骨組み・設定・DB・CI           :m0, 2026-12-01, 1w
  M1 OIDC・端末発行・mobileconfig   :m1, after m0, 2w
  M2 rlm_rest API・結合試験環境     :m2, after m1, 2w
  M3 承認・Session-Timeout・DAE      :m3, after m2, 1w
  M4 Windows・Android・i18n         :m4, after m3, 1w
  M5 管理画面・通知・監査・metrics  :m5, after m4, 1w
  M6 パッケージ・実機試験・文書     :m6, after m5, 2w
```

- 合計 約 10 週。実機試験の結果次第で M6 が延びる (推測)

### 10.3 試験

| 層 | 内容 | 道具 |
|---|---|---|
| 単体 | 秘密の生成 (文字集合・偏り)、NT ハッシュ (RFC 2759 §9.2 の例 "clientPass" → 44EBBA8D5312B8D611474411F56989AE)、AES-GCM の往復と AAD 不一致の失敗、期限計算、Class 対応 | cargo test |
| 単体 | DAE パケットの組み立てと Authenticator 計算 | 固定ベクタ + radclient との突き合わせ |
| 単体 | mobileconfig / ps1 / Android の欄の生成結果のスナップショット。ps1 は悪意のある値を入れて PowerShell の構文解析器で確かめる (`pwsh` があるとき) | insta |
| 単体 | 文言: 全キーが ja と en の両方にある・変数がそろう・テンプレートとコードが使うキーがある | cargo test |
| API | OIDC をモック IdP (Keycloak コンテナ) で通す。CSRF・レート制限・冪等性 | reqwest + testcontainers |
| 結合 (RADIUS) | FreeRADIUS + ikepass。EAP-MSCHAPv2 を eapol_test で流し Accept / Reject / Session-Timeout / Class を確認 (`scripts/it-radius.sh`) | wpa_supplicant の eapol_test |
| 結合 (IKE) | strongSwan (サーバー) + strongSwan (クライアント・eap-mschapv2) + FreeRADIUS + ikepass をコンテナで。接続・プール割当・Session-Timeout 後の再認証・DAE 切断・各 OS のプロファイルの提案だけでの接続 (`scripts/it-ike.sh`) | docker compose |
| API (M5) | 管理画面と管理 API の認可 (非管理者は全経路 403)・CSV インジェクション・通知 (同じプロセスの SMTP サーバーで STARTTLS / SMTPS と AUTH・TLS の Webhook 受信で署名)・再送の時刻表と断念・期限の案内・MMDB での flag (試験で小さな MMDB を作る)・`audit verify` の改ざん検出・メトリクスの名前とラベル | cargo test (tests/m5.rs) |
| 性質 (M6) | rlm_rest の本文の解析 (任意のバイト列で panic しない・値は 253 byte 以下・オブジェクト以外は拒否)・DAE (組み立てと検証の往復・応答の 1 bit の改ざんを検出・任意のバイト列を受け入れない) | proptest (tests/properties.rs) |
| API (M6) | 管理者のセッションの寿命 (S-6)・public の全応答のセキュリティ ヘッダーと no-store・cookie の属性・`keys rotate` | cargo test (tests/m6.rs) |
| ログインの制限 (S-7) | 許可するドメイン・下位ドメイン・大文字・email 無し・email_verified (false / 無し と切り替え)・UserInfo への後戻り・required_claims・監査の行・メトリクス・ja / en の画面・設定の検証と警告 | cargo test (tests/s7.rs・oidc::allow・config) |
| ブラウザ (E2E) | 本物の WebKit と Chromium (Playwright) で nginx (TLS・HTTP/2・X-Forwarded-*) 越しに サインイン・端末の追加 (iOS)・受け取り・.mobileconfig の取得。古いサインインのタブの再開・偽のトークンの 403 と拒否のログ。POST の Origin / Sec-Fetch-Site を記録 | scripts/e2e-browser.sh (Docker と Node) |
| 配布 (M6) | 静的バイナリの起動 (alpine の x86_64 / aarch64)・コンテナを読み取り専用・非 root・権限なしで起動し /healthz と /readyz と HEALTHCHECK と SIGTERM の停止・systemd のユニットを systemd の上で起動・deb と rpm の導入と削除 | scripts/container-smoke.sh・Docker |
| 障害 | ikepass 停止・DB 読み取り専用・鍵なし → Reject (fail-closed) を確認 | 同上 |
| 実機 | 下の表 | 手動 + 手順書 |

実機の組み合わせ (要実機試験)。

| OS | 版 | 確認項目 |
|---|---|---|
| iOS / iPadOS | 18・26 | インストール、接続、AUTH_LIFETIME での再認証、DAE 後の挙動、Wi-Fi ↔ 携帯の切替 (MOBIKE)、Private Relay 下 |
| macOS | 15・26 | 同上 + スリープ復帰 |
| Windows | 11 24H2 / 25H2・10 22H2 | ps1 の非管理者実行、資格情報の保存、提案の一致、`+` を含む ID |
| Android | 13・14・15・16 (Pixel / Samsung) | 欄名、システム CA、提案の一致、コピーの操作 |

## 11. 未決事項 (PO の判断が要るもの)

| ID | 問い | 案 |
|---|---|---|
| N-1 | 名称 | ikepass のまま / 別名 |
| N-2 | ライセンスと公開時期 | 決定: MIT OR Apache-2.0・公開は自社で安定してから |
| N-3 | 承認の既定時間 | 9 時間 / グループごとに変える |
| N-4 | 発行・承認時の再認証の既定 | 毎回 prompt=login / max_age 10 分 |
| N-5 | 新しい端末の管理者承認の既定 | OFF / ON |
| N-6 | 1 人あたりの端末上限 | 5 / 3 / 無制限 |
| N-7 | ログイン名の元にするクレーム | preferred_username / email の @ 前 / 管理者が割当 |
| N-8 | 非常時の入口 (threat-model §6) | 証明書認証の管理者接続 / 静的 RADIUS 利用者 / 帯域外のみ |
| N-9 | GeoIP の既定の取得元 | MaxMind GeoLite2 (利用規約あり) / DB-IP Lite (CC BY) / 同梱しない |
| N-10 | mobileconfig の署名 | v0.1 は未署名 / v0.1 から署名 |
| N-11 | サーバー証明書の固定 | ID (FQDN) のみ / 発行元 CN も固定 |
| N-12 | 承認のたびに本人へ通知するか | しない / する |
| N-13 | 新しい端末の待機時間 (発行から N 分は接続不可・本人が通知で取り消せる) | 入れない / 既定 0 分で設定可 |
| N-14 | PostgreSQL の優先度 | v0.2 / 要望が出てから |
