# Chrono IKEPass 脅威モデル (初版)

- 対象: design.md v0.1 の構成
- 手法: STRIDE (S なりすまし / T 改ざん / R 否認 / I 情報漏えい / D サービス拒否 / E 権限昇格)
- 表記: 推測 = 一次資料で裏付けていない判断。要実機試験 = 実機で確かめるまで確定しない項目
- 例示は example.com と RFC 5737 / RFC 1918 のみ

## 1. 信頼境界

```mermaid
flowchart LR
  subgraph Internet["インターネット (信頼しない)"]
    ATK[攻撃者]
    DEV[利用者の端末]
  end
  IdP[(OIDC IdP<br/>信頼する。MFA の責務)]
  subgraph DMZ[公開面]
    WEB[ikepass public :443]
    NAS[strongSwan :500/4500]
  end
  subgraph Mgmt["管理網 / ループバック"]
    FR[FreeRADIUS]
    INT[ikepass internal :8443]
    DAE[NAS DAE :3799]
    DB[(DB + 鍵ファイル)]
  end
  DEV -->|TLS| WEB
  DEV -->|IKEv2| NAS
  ATK -.->|TLS| WEB
  ATK -.->|IKEv2| NAS
  WEB --> IdP
  NAS -->|RADIUS| FR
  FR -->|HTTPS + Basic / mTLS| INT
  INT --> DB
  INT -->|RFC 5176| DAE
```

| 境界 | 越えるもの | 保護 |
|---|---|---|
| B1 端末 ↔ public | OIDC のコード・cookie・秘密の受け取り | TLS 1.2+・HSTS・CSRF・cookie 属性 |
| B2 端末 ↔ NAS | EAP-MSCHAPv2 | IKEv2 の暗号化 + サーバー証明書の検証 |
| B3 NAS ↔ FreeRADIUS | EAP・MSK | 共有秘密 + Message-Authenticator 必須・ループバック or 管理網 |
| B4 FreeRADIUS ↔ internal | NT ハッシュ | TLS + Basic (+ mTLS)・ループバック |
| B5 ikepass ↔ NAS (DAE) | 切断要求 | DAE 専用の共有秘密・管理網 |
| B6 ikepass ↔ IdP | ID トークン | TLS・PKCE・nonce・state |

## 2. 資産

| ID | 資産 | 価値 | 置き場 |
|---|---|---|---|
| A1 | NT ハッシュ | MSCHAPv2 ではパスワードと同等。漏れれば承認中の端末になりすませる | DB (AES-256-GCM)・FreeRADIUS のメモリ (一時) |
| A2 | 端末の秘密 (平文) | A1 の元 | 発行時の応答・端末のキーチェーン / 資格情報ストア |
| A3 | 承認 (approvals) | 接続可否を決める | DB |
| A4 | 暗号鍵 (crypto.keys) | A1 をすべて復号できる | 鍵ファイル / 環境変数 |
| A5 | 内部 API トークン | 承認中の端末の A1 を取得できる | FreeRADIUS 設定・ikepass の環境変数 |
| A6 | DAE の共有秘密 | 任意の端末を切断できる | ikepass・NAS |
| A7 | RADIUS の共有秘密 | NAS へのなりすまし・応答の偽造 | NAS・FreeRADIUS |
| A8 | OIDC のトークンと Web セッション | 利用者として発行・承認できる | 認可コードは一時。ID トークンは検証後に破棄。セッションは DB |
| A9 | 受け取り URL のトークン | A2 を 1 回だけ取得できる | DB (SHA-256)・利用者のブラウザ |
| A10 | 監査ログ | 事後の追跡 | DB (+ 外部転送) |
| A11 | 個人データ (氏名・メール・IP・位置) | プライバシー | DB・ログ |

- ikepass は access token / refresh token を保存しない

## 3. 攻撃者

| ID | 攻撃者 | 能力 | 持たないもの |
|---|---|---|---|
| T1 | 遠隔の攻撃者 | インターネットから public と NAS に到達 | 利用者の IdP 資格情報 |
| T2 | 中継型フィッシング (AitM) | 偽サイトで IdP のログインと MFA を中継し セッションを奪う | フィッシング耐性のある認証器 (passkey) は中継できない |
| T3 | 端末の窃盗犯 | 承認済みかもしれない端末を物理的に持つ | IdP の MFA |
| T4 | 悪意ある内部者 | 利用者 / 管理者 / サーバー運用者のいずれか | 権限に応じて異なる |
| T5 | NAS / FreeRADIUS の侵害 | そのホストで任意のコード実行 | ikepass の DB と鍵 (別ホストの場合) |
| T6 | 経路上の攻撃者 | 公衆 Wi-Fi など。偽の VPN サーバー・偽の Web | 正規 FQDN の証明書 |

## 4. STRIDE

### 4.1 構成要素ごと

| 要素 | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| public (Web UI) | セッション奪取 (T2) | CSRF | 発行の否認 | 秘密の受け取り画面の漏えい | ログイン連打 | 他人の端末操作 (IDOR) |
| internal API | FreeRADIUS へのなりすまし | 応答の改ざん | - | A1 の取得 | 大量 authorize | - |
| FreeRADIUS | NAS へのなりすまし (A7) | Access-Accept 偽造 (BlastRADIUS) | - | A1 がメモリに載る | ikepass 停止で全拒否 | - |
| NAS (strongSwan) | 偽 VPN サーバー (T6) | - | - | EAP の中身が NAS で復号される | IKE の大量要求 | 他グループのプールを得る |
| DAE | 偽の Disconnect | - | - | - | 全員切断 | - |
| DB / 鍵 | - | 承認の行を直接追加 | 監査の改ざん | A1・A4 の窃取 | 破損 | - |
| 端末 | 窃盗 (T3) | - | - | 秘密の抽出 | - | - |

### 4.2 対策の対応

| 脅威 | 対策 | 状態 |
|---|---|---|
| CSRF | 同期トークン + Origin 検査 + SameSite=Lax | v0.1 |
| IDOR | すべての端末操作で所有者 or 管理者を検査。ID は UUIDv7 だが推測困難性に頼らない | v0.1 |
| 受け取り画面の漏えい | 1 回限り・10 分・ログイン中のセッションに束縛・no-store・Referrer-Policy same-origin | v0.1 |
| internal のなりすまし | ループバック待受 + Basic トークン (定数時間比較) + 任意で mTLS | v0.1 |
| A1 の取得範囲 | authorize は「active かつ期限内かつ承認が生きている」端末にしか NT ハッシュを返さない | v0.1 |
| BlastRADIUS (CVE-2024-3596) | FreeRADIUS 3.2.5 以上・`require_message_authenticator = yes`・ループバック / 管理網 | v0.1 |
| 偽 VPN サーバー | プロファイルに RemoteIdentifier (FQDN) を固定。公的 CA の検証。CAA と CT 監視を推奨 | v0.1 (CT 監視は運用) |
| 偽の Disconnect | DAE は管理網 / ループバックのみ・専用の長い秘密・Message-Authenticator | v0.1 |
| グループの昇格 | Class は ikepass が IdP グループから決める。端末側の申告は使わない | v0.1 |
| 監査の改ざん | ハッシュ連鎖 + 外部転送 | v0.1 |
| 承認の直接追加 (DB 改ざん) | 承認行に auth_time / acr を記録し 監査の行と突合 (`audit verify`) | v0.1 は検出のみ |
| 画面の埋め込み・型の誤認・参照元の漏えい | public の全応答に CSP (`frame-ancestors 'none'` ほか)・HSTS・nosniff・Referrer-Policy same-origin・X-Frame-Options。画面と受け取りは no-store (tests/m6.rs で全経路を確認) | v0.1 (M6) |
| 管理者の権限の残留 | 管理者のセッションは絶対 1 時間 (S-6)。グループから外せば 1 時間以内に管理者でなくなる | v0.1 (M6) |
| 内部トークンの漏えい (FreeRADIUS の `-X` / `-CX`) | 出力に `password = "<トークン>"` が出る (3.2.10 で確認)。文書で警告し 漏れたら入れ替え (docs/operations.md §5.2) | 運用 |

## 5. 攻撃の経路

### P1 中継型フィッシング → 端末の発行

```mermaid
sequenceDiagram
  actor V as 利用者
  participant P as 偽サイト (AitM)
  participant IdP as IdP
  participant VG as ikepass
  V->>P: 偽リンクを開く
  P->>IdP: ログイン + MFA を中継 (prompt=login も中継される)
  IdP-->>P: セッション
  P->>VG: 攻撃者のブラウザで端末を発行
  VG-->>P: 攻撃者の端末用のプロファイル
  VG->>V: 即時通知 「新しい端末が発行されました」
  Note over P,VG: 攻撃者は承認が生きている間 (既定で発行時の 9 時間) 接続できる
```

| 対策 | 効果 | 既定 |
|---|---|---|
| 発行の即時通知 (本人・任意で管理者) | 気付けば失効 → DAE で即切断 | ON |
| 管理者承認 (`require_admin_approval`) | 管理者が許可するまで接続不可 | OFF (N-5) |
| prompt=login / max_age | 既存の SSO セッションの流用を防ぐ。中継そのものは防げない | ON |
| acr_values でフィッシング耐性のある認証 (passkey / WebAuthn) を要求 | 中継を原理的に防ぐ (オリジン束縛) | IdP 依存。推奨 |
| 1 人あたりの端末上限 | 大量発行の抑止 | 5 |
| 国・ASN の flag | 発行・接続の位置の不一致を管理者へ | geo 有効時 |
| 新しい端末の待機時間 (案) | 通知を見て取り消す時間を作る | 未決 (N-13) |
| 承認のたびの再認証 | 攻撃者は毎日フィッシングをやり直す必要 | ON |

- 最も効くのは IdP 側で passkey を必須にし acr で検証すること。ikepass 単体では中継を止められない

### P2 承認済みの端末の盗難

| 段階 | 状況 | 対策 |
|---|---|---|
| 承認が生きている | 盗難から最大 9 時間 接続できる | 本人が別の端末から「全端末を失効」→ DAE。管理者も失効可 |
| 承認が切れた後 | 再承認には IdP の MFA が必要 | 承認は端末単位なので他端末での承認は流用されない |
| 秘密を抜いて別機で使う | Windows の資格情報ストア・キーチェーンから抽出 | 承認が要るのは同じ。失効で無効化 |
| IdP の SSO が端末のブラウザに残る | 盗難端末で承認を試みる | 承認時の prompt=login (既定) で MFA を再要求 |

- 端末の画面ロックと暗号化は OS / 組織の方針 (非目標)

### P3 悪意ある内部者

| 立場 | できること | 対策 | 残る危険 |
|---|---|---|---|
| 一般利用者 | 自分の端末の範囲だけ | 所有者検査・Class は IdP が決める | - |
| ikepass 管理者 (UI) | 他人の端末の失効・許可 | 監査ログ・管理者操作の通知。操作に再認証は求めない (S-5・PO の決定) | 失効による業務妨害 |
| サーバー運用者 (root) | DB と鍵を読み 承認行を偽造して他人として接続 | 鍵を別ファイル・別権限。監査のハッシュ連鎖と外部転送 | root には防げない (残存) |
| IdP 管理者 | 利用者を作ってグループを付ける | IdP の監査 | IdP の信頼が前提 |

### P4 NAS / FreeRADIUS の侵害

- FreeRADIUS が侵害されると内部 API トークンで任意のログイン名を問い合わせられる
  - 返るのは承認が生きている端末の NT ハッシュだけ。それでも承認中の端末にはなりすませる
  - authorize の呼び出しを監視し 接続を伴わない authorize の急増を警告 (後続)
- NAS が侵害されると EAP-MSCHAPv2 の中身 (チャレンジと応答) が見える。MSCHAPv2 を解いて NT ハッシュを得られる (§7)
  - NAS が侵害された時点で VPN 自体が信頼できない。NT ハッシュの漏えいは 9 時間と 180 日の期限に縛られる
- 対策: NAS・FreeRADIUS・ikepass を同じホストまたは管理網に置く。ホストの硬化と更新は運用

### P5 偽の VPN サーバー (T6)

- 利用者が公衆 Wi-Fi で偽の IKEv2 応答者に繋がる
- 端末がサーバー証明書の ID を確かめれば EAP は始まらない (RFC 7296 §2.16: EAP を使う場合 応答者は証明書で認証する)
- 確かめない設定では MSCHAPv2 を取られる。Android の標準 VPN の IKEv2 は「IPSec CA 証明書」が既定の「(サーバーを確認しない)」でも OS の信頼する CA で検証し サーバーの ID はサーバー アドレスそのもの (AOSP の Ikev2VpnProfile・VpnIkev2Utils。M4 で確認)。検証を外す選択肢は IKEv2 には無い (推測: メーカー独自の画面は要実機試験)
- 対策: プロファイルで ID を固定 (Apple / Windows)。Android はコピー画面でサーバー アドレスを正確に入れることと CA の欄をそのままにすることを明示。誤設定は検出できない (残存)

### P6 サービス拒否

| 対象 | 方法 | 対策 |
|---|---|---|
| public | ログイン・発行の連打 | レート制限・リバースプロキシ |
| RADIUS | 存在しない利用者の大量 EAP | NAS 側の IKE の制限 (cookie・半開 SA 制限)。ikepass はロックアウトしない |
| 特定利用者 | パスワードの誤りを繰り返しロックさせる | ロックアウトしない。警告だけ |
| DAE | 偽の Disconnect | 管理網・秘密・Message-Authenticator |
| ikepass 停止 | 落とす・DB を壊す | fail-closed (§6)・systemd の再起動・バックアップ |

## 6. fail-closed と非常時の入口

- ikepass・DB・鍵のいずれかが使えないと FreeRADIUS は fail → Access-Reject。新規の接続はできない
- 既存のセッションは NAS 上で Session-Timeout まで続く (最大 9 時間)
- 非常時の入口は文書で定め v0.1 では実装しない (N-8)

| 案 | 内容 | 長所 | 短所 |
|---|---|---|---|
| E1 証明書認証の管理者接続 | strongSwan に RADIUS を通らない別接続 (クライアント証明書・管理者 2〜3 名) | ikepass に依存しない | 管理者端末だけ PKI が要る |
| E2 FreeRADIUS の静的利用者 | `files` に長いランダムの管理者用秘密。既定は無効。有効化は手作業 | 追加の道具が要らない | 無期限の資格情報が残る。承認の仕組みを迂回する |
| E3 帯域外のみ | コンソール・管理網の踏み台・クラウドのシリアル | 攻撃面が増えない | 復旧に現地 / 別経路が要る |

- 推奨は E1 + E3 (推測)。E2 を採るなら秘密を封筒で保管し 使用後に必ず入れ替え 監査に記録
- 非常時の入口の利用は IdP と ikepass の監査とは別の記録 (NAS のログ) で追う

## 7. IKEv2 の中の EAP-MSCHAPv2

| 論点 | 内容 | 出典 |
|---|---|---|
| MSCHAPv2 の強度 | 応答は NT ハッシュを鍵にした DES 3 回。56 bit の探索 1 回で NT ハッシュを復元できる | RFC 2759・M. Marlinspike, D. Hulton "Divide and Conquer: Cracking MS-CHAPv2 with a 100% success rate" (2012) |
| Microsoft の勧告 | 素の MS-CHAPv2 を使わず 暗号化トンネル内でのみ使う | Microsoft Security Advisory 2743314 |
| IKEv2 での保護 | EAP は IKE_AUTH の暗号化ペイロード内。応答者は先に証明書で認証される | RFC 7296 §2.16 |
| 残る条件 | 端末が応答者の ID と証明書を確かめること | §5 P5 |
| 復元されるもの | 秘密ではなく NT ハッシュ。MSCHAPv2 にはそれで足りる | |
| 影響の上限 | 承認が生きている間だけ・その端末のログイン名だけ・180 日で無効 | design.md §2 |
| NIST SP 800-63B との差 | 検証者は塩付きの遅いハッシュで保存すべきとされるが MSCHAPv2 の都合で塩なし NT ハッシュ。ランダム 119 bit + 保存時暗号化 + 期限で補う | NIST SP 800-63B-4 |
| 先の道 | EAP-TLS (端末証明書) か RADIUS 内蔵後の別 EAP 方式で MSCHAPv2 を外す | design.md §10 |

- 秘密はランダム 119 bit なので 辞書攻撃や総当たりで秘密そのものは得られない。NT ハッシュからの逆算も現実的でない
- NT ハッシュは Windows ドメインの資格情報と無関係 (VPN 専用)。pass-the-hash の横展開は起きない

## 8. ログとプライバシー

| 項目 | 方針 |
|---|---|
| 記録しない | 秘密・NT ハッシュ・受け取りトークン・cookie・認可コード・ID トークン・RADIUS / DAE の共有秘密 |
| 型で防ぐ | secrecy 型で Debug / Display を伏せる。tracing の項目に入れない |
| 記録する個人データ | sub・メール・表示名・IP・User-Agent・国・ASN |
| 保持 | 監査 400 日・セッション 90 日 (設定可) |
| メトリクス | 利用者名・IP をラベルにしない |
| 利用者への開示 | 本人は自分の端末・承認・接続履歴を画面で見られる |
| 削除 | 利用者の削除で端末は失効・NT ハッシュ削除。監査は保持期間まで残す (擬名化は後続) |
| 位置 | geo は既定 OFF。有効化は組織の判断 |

## 9. 残存リスク

| ID | リスク | 起きやすさ | 影響 | 残す理由 / 受け入れ条件 |
|---|---|---|---|---|
| R1 | AitM フィッシングで端末を発行され 承認の期限まで接続される | 中 | 高 | IdP で passkey + acr を要求すれば低。通知・管理者承認で短縮 |
| R2 | 承認中の端末の盗難で最大 9 時間接続される | 低 | 中 | 本人・管理者の即時失効と DAE。承認時間を短くすれば縮む |
| R3 | 端末がサーバーを検証しない誤設定で MSCHAPv2 を取られる | 低 | 中 | Apple / Windows はプロファイルで固定。Android の手入力が残る |
| R4 | 塩なし NT ハッシュ (800-63B からの逸脱) | - | 中 | MSCHAPv2 の制約。ランダム 119 bit と暗号化で補う |
| R5 | サーバー運用者 (root) による偽造 | 低 | 高 | root は防げない。監査の外部転送で事後に追う |
| R6 | FreeRADIUS 侵害で承認中の端末の NT ハッシュが漏れる | 低 | 中 | 同居・管理網・期限で範囲を絞る |
| R7 | ikepass 停止で新規の VPN が全滅 (fail-closed) | 中 | 中 | 意図した挙動。非常時の入口 (§6) と再起動で対処 |
| R8 | IdP で無効化しても承認の期限まで接続が続く | 中 | 中 | v0.1 は IdP を問い合わせない。SCIM / 管理者失効で対処 (後続) |
| R9 | Android のコピーで秘密がクリップボードに残る | 中 | 低 | Android 10 以降は背景アプリのクリップボード読み取りを制限 (推測: 機種差あり)。画面で消去を案内 |
| R10 | 端末が AUTH_LIFETIME / DAE に応じず期限後も残る | 低 | 中 | NAS が IKE_SA を削除する。strongSwan 6.0.1 のゲートウェイは Session-Timeout と DAE で消すことを確認 (M3。`over_time` を Session-Timeout より短くした場合)。各 OS の端末は要実機試験。ikepass も期限の 120 秒後に DAE を送る |
| R11 | 受け取った .ps1 / .mobileconfig が端末に残り秘密が読める | 中 | 低 | 承認が無ければ使えない。削除を案内 |
| R14 | .ps1 の秘密が Windows の記録に残る: スクリプト ブロックのログ (GPO で有効なら イベント 4104 に本文)・`rasdial` の引数 (同じ利用者のプロセスから見える) | 低 | 低 | 承認が無ければ使えない。記録は組織の管理者の範囲。気になる組織は `[vpn] windows_embed_secret = false` (S-4・M5) で秘密をスクリプトに入れず 最初の接続で受け取り画面から貼り付ける (スクリプトと rasdial の引数に残らない。代わりに利用者の操作が 1 つ増える)。既定は埋め込む |
| R12 | 公的 CA の誤発行で正規 FQDN の証明書を取られる | 極低 | 高 | CAA と CT 監視 (運用) |
| R15 | 誰でもログインできる IdP の設定 (Google の OAuth 同意画面が External など) と `default_class` の組み合わせで 組織外のアカウントが端末を発行できる | 低 | 高 | 軽減 (S-7): `[oidc] allowed_email_domains` (検証済みの email のドメインの完全一致・`.` 始まりは下位ドメイン) と `required_claims` (Google の `hd`・Entra ID の `tid` など) で ログインそのものを拒否する。利用者もセッションも作らず `login.denied` を記録。一覧が空で `default_class` があると起動時に警告 (既存の IdP 側の制限に頼る構成を止めないため失敗にはしない)。RADIUS は email を見ないので 既存の端末は今の承認の終わりまで使え 次の承認のログインで止まる。残る危険: 一覧を空のまま IdP 側も開いている構成・IdP が email を検証せず `allow_unverified_email` を入れた構成 (docs/install.md §5) |
| R13 | 再認証の余裕が長い端末が承認の終わり近くで再認証を繰り返し FreeRADIUS と ikepass に負荷をかけ 監査を膨らませる | 中 | 低 | post-auth が 1 つのログイン名に 60 秒で 10 回を超える受け入れを拒否 (M3)。数値は実機の結果で見直す |

## 10. 参照

| 対象 | 資料 |
|---|---|
| IKEv2 | RFC 7296 |
| MSCHAPv2 | RFC 2759 |
| RADIUS / EAP | RFC 2865・RFC 3579 |
| DAE / CoA | RFC 5176 |
| BlastRADIUS | https://www.blastradius.fail/ ・ CVE-2024-3596 |
| OpenID Connect (prompt / max_age / acr_values / auth_time) | https://openid.net/specs/openid-connect-core-1_0.html |
| OAuth 2.0 セキュリティ BCP | RFC 9700 |
| PKCE | RFC 7636 |
| デジタル認証 | NIST SP 800-63B-4 https://pages.nist.gov/800-63-4/sp800-63b.html |
| MS-CHAPv2 勧告 | Microsoft Security Advisory 2743314 |
| strongSwan eap-radius | https://docs.strongswan.org/docs/latest/plugins/eap-radius.html |
| TLS の推奨 | RFC 9325 |
