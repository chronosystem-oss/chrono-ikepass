# 先行事例の調査 (prior art)

調査日 2026-11-17。GitHub の活動日は `gh api repos/<repo>` の `pushed_at` (最終 push) を見た値。

## 構想の要素

| 記号 | 要素 |
|---|---|
| A | ブラウザで任意の OIDC IdP (Keycloak・Entra ID・Google) にログインし MFA を通して VPN を承認 |
| B | OS 標準の IKEv2 クライアント (iOS・macOS・Windows・Android) で接続。専用アプリなし |
| C | 端末ごとの EAP-MSCHAPv2 資格情報を発行 |
| D | FreeRADIUS (rlm_rest) が「その端末の承認は生きているか」をサービスに問い合わせる |
| E | 承認は端末ごと・期限付き |
| F | .mobileconfig・PowerShell などのプロファイル生成 |
| G | 期限切れ・取り消しで RADIUS DAE/CoA により切断 |

## 候補一覧

近さ: 完全 = A〜G をほぼ満たす / 部分 = 2〜4 要素 / 別物 = 発想は近いが方式が違う

### OIDC と RADIUS をつなぐもの

| 名前 | 何をするか | ライセンス | 活動 | 近さ | 欠けているもの |
|---|---|---|---|---|---|
| holoplot/radioauth (RadiOauth) | Web で OAuth/OIDC にログインするとランダムなパスワードを発行。RADIUS 認証時にパスワードと「IdP のトークン (refresh token) がまだ有効か」を両方確かめる。MSCHAPv2 対応 | MIT | 最終 push 2025-02-25・43 stars | 部分 (A・C の一部・D・E の一部) 最も発想が近い | 利用者単位で端末単位でない・期限は IdP トークン次第で独自の承認期限なし・EAP なし (MS-CHAP 属性のみ)・プロファイル生成なし・CoA なし・活動ほぼ停止 |
| okzk/oidc-radius | RADIUS の要求を受けて OpenID CIBA (バックチャネル認証) で IdP に承認を求め Accept/Reject を返す | MIT | 最終 push 2022-09-30・12 stars | 別物 (毎回 IdP に問い合わせ) | CIBA 対応 IdP が必要 (Google・Entra は非対応の見込み・推測)・PAP 前提・端末・期限・プロファイル・CoA なし |
| jpmacd/entrarad | FreeRADIUS rest モジュールから Entra ID の ROPC でパスワード検証 | MIT | 最終 push 2025-11-28・0 stars | 別物 | MFA を条件付きアクセスから除外する前提・PAP のみ |
| vzakharchenko/keycloak-radius-plugin | Keycloak の中に RADIUS サーバーを埋め込む。PAP・CHAP・MSCHAPv2・RadSec・OTP (パスワードに連結)・CoA/Disconnect・バックチャネルログアウトで切断 | Apache-2.0 | 最終 push 2026-11-16・258 stars | 部分 (D・G に近い) | Keycloak 専用 (Entra・Google を直接使えない)・ブラウザでの事前承認の仕組みなし・端末単位の資格情報なし・EAP の記載なし・プロファイル生成なし |
| vzakharchenko/l2tp-ipsec-radius-docker | L2TP/IPsec + RADIUS + Keycloak の構成例 | GPL-3.0 | 最終 push 2021-05-24 | 部分 | L2TP・承認と期限なし |

出典
- https://github.com/holoplot/radioauth (README と `cmd/radioauth/radius-server.go`・`main.go` を読んで確認)
- https://github.com/okzk/oidc-radius
- https://github.com/jpmacd/entrarad
- https://github.com/vzakharchenko/keycloak-radius-plugin ・ https://vzakharchenko.github.io/keycloak-radius-plugin
- https://github.com/vzakharchenko/l2tp-ipsec-radius-docker

### IdP 自身が RADIUS を持つもの

| 名前 | 何をするか | ライセンス | 活動 | 近さ | 欠けているもの |
|---|---|---|---|---|---|
| authentik RADIUS provider (outpost) | IdP の flow で RADIUS 認証。パスワード系は PAP のみ。EAP-TLS は 2025.10 からの enterprise 機能。MFA はパスワードに `;123456` で連結 | GitHub 表示 NOASSERTION (コアと enterprise で別) | 最終 push 2026-11-17・26k stars | 部分 | MSCHAPv2 非対応なので Windows・iOS 標準 IKEv2 の EAP-MSCHAPv2 が使えない・認証要求だけで CoA なし・外部 IdP に寄せる構成ではない |
| Kanidm | 利用者ごとに RADIUS 専用の秘密を発行 (アカウントあたり 1 つ)・グループで RADIUS 利用を制限・FreeRADIUS 連携のコンテナ | MPL-2.0 | 最終 push 2026-11-17 | 部分 (C の利用者版) | 端末単位でない・期限付き承認なし・Kanidm 自身が IdP (外部 OIDC 前提でない)・プロファイル生成なし |
| privacyIDEA / eduMFA / LinOTP | MFA サーバー。FreeRADIUS プラグインで RADIUS に OTP・チャレンジ応答・push | AGPL-3.0 | いずれも 2026-11 に push | 部分 | push は RADIUS の待ち時間に収める必要があり不安定と報告・承認を事前に済ませる方式ではない・端末・プロファイルなし |
| multiOTP | OTP サーバー。RADIUS・push (2025 に追加) | LGPL-3.0 | 最終 push 2026-11-03 | 部分 | 同上 |

出典
- https://docs.goauthentik.io/add-secure-apps/providers/radius/ ・ https://goauthentik.io/blog/2025-07-30-implementing-eap-via%20radius/
- https://kanidm.github.io/kanidm/stable/integrations/radius.html
- https://community.privacyidea.org/t/push-notification-authentication-for-radius-2fa-request-rd-gateway/1207 ・ https://community.privacyidea.org/t/openvpn-and-privacyidea-push-token/1311
- https://github.com/eduMFA/eduMFA ・ https://github.com/LinOTP/LinOTP
- https://en.wikipedia.org/wiki/MultiOTP ・ https://github.com/multiOTP/multiotp

### 商用・クラウドの RADIUS + MFA

| 名前 | 何をするか | 種別 | 近さ | 欠けているもの |
|---|---|---|---|---|
| Microsoft Entra MFA NPS 拡張 | NPS (RADIUS) から Entra MFA を呼ぶ。MSCHAPv2 では電話と Authenticator の push のみ。番号照合が入ってから Windows VPN では registry で push に戻す回避が要る | 商用 (Entra P1 等) | 部分 | 接続のたびに push (事前承認でない)・Windows Server が必要・端末単位なし |
| Entra 条件付きアクセス + Always On VPN | 承認後に 1 時間の短命証明書を発行し VPN は証明書で認証 | 商用 (P1 以上・Intune 管理が前提) | 発想は完全に同じ (承認 → 短命資格情報) | MDM (Intune) 必須・Windows 中心。対象の「MDM なし」と真逆 |
| Duo Authentication Proxy | RADIUS の前段で Duo push。IKEv2 + MSCHAPv2 は 5.0.0 で動くようになったと報告 | 商用 | 部分 | 接続ごとの push・Duo 専用 |
| JumpCloud Cloud RADIUS | EAP-MSCHAPv2 等で push MFA・証明書 RADIUS | 商用 SaaS | 部分 | 接続ごとの push・証明書には MFA が掛からない・JumpCloud が IdP |
| Token2 TOTPRadius VPN Portal | RADIUS アプライアンスに Azure AD OAuth2/SSO の VPN 用画面 | 商用 (5 人まで無料) | 部分 (仕組みは公開資料で不明) | 2026-10 に portal の PHP 脆弱性 2 件・期限や端末単位の記載なし |

出典
- https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-nps-extension-vpn ・ https://forum.netgate.com/post/1172800
- https://directaccess.richardhicks.com/tag/entra-conditional-access/
- https://duo.com/docs/radius ・ https://community.cisco.com/t5/protecting-applications/is-duo-compatible-with-watchguard-ikev2-vpn-using-mschapv2/m-p/4885439
- https://jumpcloud.com/support/authenticate-to-radius-with-mfa ・ https://jumpcloud.com/support/radius-protocol-support
- https://www.token2.com/pages/token2-totpradius-virtual-appliance

### VPN 製品側で SSO を持つもの (専用クライアントが前提)

| 名前 | 何をするか | ライセンス | 活動 | 近さ | 欠けているもの |
|---|---|---|---|---|---|
| Firezone 0.7 (legacy) | Web portal に OIDC でログインし WireGuard 設定を端末ごとに発行・定期再認証の期限 | Apache-2.0 | 2024-01-31 で EOL | 発想は近い (A・E・F の WireGuard 版) | WireGuard アプリが必要・終了済み。1.x は専用クライアントのみ |
| defguard | WireGuard + 自前 IdP + 外部 OIDC + 場所ごとの MFA | AGPL-3.0 + enterprise | 最終 push 2026-11-17 | 部分 | 外部 OIDC は enterprise・WireGuard と専用クライアント |
| NetBird・Headscale (Tailscale) | OIDC ログインの WireGuard メッシュ | BSD-3 等 | 活発 | 別物 | P2P メッシュ・専用クライアント (対象が避けたいもの) |
| OpenVPN Access Server | SAML ログインで接続 | 商用 | 活発 | 部分 | OpenVPN Connect か新しい OpenVPN クライアントが必要 |
| Pritunl | SSO 付き VPN サーバー | 独自 (有償で SSO) | 最終 push 2026-11-13 | 部分 | クライアントは OpenVPN/WireGuard。IPsec は拠点間のみ |
| FortiGate IKEv2 SAML | IKEv2 で SAML 認証 | 商用 | 活発 | 部分 | 独自拡張で FortiClient 7.2.4 以降が必要 |
| Teleport・Pomerium | ID 連携のアクセスプロキシ | AGPL-3.0・Apache-2.0 | 活発 | 別物 | L3 VPN ではない |

出典
- https://firezone.dev/docs/user-guides/client-instructions ・ https://discourse.firez.one/t/is-it-still-possible-to-use-the-generic-wireguard-client/730 ・ https://oneuptime.com/blog/post/2026-03-02-how-to-configure-firezone-vpn-on-ubuntu/view
- https://defguard.net/pricing ・ https://defguard.net/blog/defguard-2-1-release
- https://github.com/netbirdio/netbird ・ https://github.com/juanfont/headscale
- https://openvpn.net/as-docs/v3/saml.html ・ https://blog.openvpn.net/access-server-211-supports-saml/
- https://pritunl.com/ ・ https://docs.pritunl.com/kb/vpn/sso/connection-authentication
- https://docs.fortinet.com/document/fortigate/latest/administration-guide/951346/saml-based-authentication-for-forticlient-remote-access-dialup-ipsec-vpn-clients
- https://github.com/gravitational/teleport ・ https://github.com/pomerium/pomerium

### NAC・キャプティブポータル・プロファイル生成

| 名前 | 何をするか | ライセンス | 活動 | 近さ | 欠けているもの |
|---|---|---|---|---|---|
| PacketFence | NAC。キャプティブポータル (OAuth2 ログインも可) で端末を登録し RADIUS で VLAN 等を決める | GPL-2.0 | 最終 push 2026-11-17 | 部分 (A・E を LAN/Wi-Fi で実現) | 有線・無線の NAC が主で IKEv2 VPN の資格情報発行やプロファイル生成は無い・重い |
| hwdsl2/setup-ipsec-vpn (`ikev2.sh`) | IKEv2 サーバー構築と端末ごとの証明書 (.p12) 発行・追加・取り消し・有効期間 (月) | 独自表示 | 最終 push 2026-11-17・29k stars | 部分 (F・端末単位) | SSO・MFA・承認期限なし。証明書方式 |
| trailofbits/algo | IKEv2/WireGuard サーバー構築と Apple プロファイル生成 | AGPL-3.0 | 最終 push 2026-11-13 | 部分 (F) | 個人用途・SSO なし |
| j0rsa/radius-ikev2 | strongSwan の eap-radius 構成 (JumpCloud 前提) | 記載なし | 最終 push 2022-05-03 | 部分 (B・D の土台) | 承認・期限・発行なし |

出典
- https://github.com/inverse-inc/packetfence/blob/devel/docs/installation/enabling_the_captive_portal.asciidoc ・ https://packetfence.org/bugs/view.php?id=1551
- https://github.com/hwdsl2/setup-ipsec-vpn ・ https://github.com/kangwenhang/setup-ipsec-vpn/blob/master/docs/ikev2-howto.md
- https://github.com/trailofbits/algo
- https://github.com/j0rsa/radius-ikev2
- strongSwan の eap-radius: https://docs.strongswan.org/docs/5.9/interop/windowsEapServerConf.html

## 要素ごとの充足

| 候補 | A | B | C | D | E | F | G |
|---|---|---|---|---|---|---|---|
| RadiOauth | ○ | △ | △ 利用者単位 | ○ 内蔵 | △ IdP トークン依存 | × | × |
| keycloak-radius-plugin | △ Keycloak のみ | △ | △ 利用者単位 | ○ 内蔵 | × | × | ○ |
| authentik RADIUS | △ | × MSCHAPv2 なし | × | ○ 内蔵 | × | × | × |
| Kanidm | × | ○ | △ 利用者単位 | ○ | × | × | × |
| Entra CA + Always On VPN | ○ | ○ Windows | ○ 短命証明書 | ○ NPS | ○ 1 時間 | ○ Intune | × |
| Firezone 0.7 | ○ | × WireGuard | ○ 端末単位 | - | ○ | ○ | △ |
| PacketFence | ○ | × | × | ○ | ○ 登録期限 | × | ○ |
| hwdsl2 ikev2.sh | × | ○ | ○ 証明書 | × | △ 月単位 | ○ | × |

## 結論

| 問い | 答え |
|---|---|
| ほぼ同じことをする OSS はあるか | 見つからなかった。A〜G を揃えるものは無い |
| 最も近いもの | 発想は RadiOauth (Web ログイン → 発行パスワード → RADIUS 時に承認の有効性を確認)。ただし利用者単位・期限なし・プロファイルなし・CoA なし・2025-02 以降ほぼ停止。規模も小さく contribute 先には弱い |
| 同じ発想の商用 | Entra 条件付きアクセス + Always On VPN (承認後に短命の資格情報)。Intune が前提で MDM なしの会社には使えない |
| 部品として使えるもの | FreeRADIUS (rlm_rest・EAP-MSCHAPv2・DAE)・strongSwan eap-radius・keycloak-radius-plugin の CoA 実装は参考になる |

本当に新しい部分 (推測を含む)

| 新しい点 | 既存との差 |
|---|---|
| 承認を接続時の push から切り離し「ブラウザで事前に承認・期限まで有効」にする | NPS 拡張・Duo・privacyIDEA は接続ごとに push で RADIUS の待ち時間に縛られる |
| 端末ごとの EAP-MSCHAPv2 資格情報と承認期限を結ぶ | Kanidm・RadiOauth・keycloak-plugin は利用者単位 |
| 任意の OIDC IdP の MFA をそのまま使い IdP を作らない | authentik・Kanidm・defguard は自分が IdP |
| 標準 IKEv2 用のプロファイル生成 (.mobileconfig・PowerShell `Add-VpnConnection`) と承認を 1 画面で | hwdsl2・algo は生成だけで SSO なし |
| 期限切れ・取り消しで DAE/CoA 切断 | RadiOauth・authentik には無い |
| MDM なしで Entra CA 相当 | Entra CA は Intune 必須 |

## 判断

| 案 | 評価 |
|---|---|
| 作る (build) | 妥当。A〜G を揃える OSS が無い |
| 貢献 (contribute) | keycloak-radius-plugin は Keycloak 依存で「任意の IdP」に反する。RadiOauth は停止気味。主軸にはしない |
| 方向転換 (pivot) | 不要。ただし WireGuard 版は Firezone 0.7 が過去に同じ場所を通り 1.x で専用クライアントへ移った。標準クライアントに固定する理由 (アプリ配布なし・MDM なし) を README の先頭に書く |

位置づけの案
- 「MDM の無い会社のための Entra 条件付きアクセス相当を OS 標準 IKEv2 で」
- 「ブラウザで承認・端末ごと・期限付きの RADIUS 承認ゲート」。VPN サーバーではなく strongSwan・RTX・FortiGate など既存の IKEv2/RADIUS 機器の前に置く部品として出す

## 名前

| 名前 | crates.io | GitHub リポジトリ名 | 判定 |
|---|---|---|---|
| vpn-gate | 空き | 517 件 | 避ける。筑波大学の公開 VPN 中継 VPN Gate (vpngate.net) と同名で検索でも負ける。crate `vpngate` は使用中 |
| ikepass | 空き | 0 件 | 候補 |
| ikegate | 空き | 0 件 | 候補 |
| ikelatch | 空き | 0 件 | 候補 |
| radlatch | 空き | 0 件 | 候補 |
| approvpn | 空き | 0 件 | 候補 |
| tunnelpass | 空き | 0 件 | 候補 |
| radgate | 空き | 1 件 (小規模) | 可 |
| radius-sso | 空き | 4 件 | 避ける |

確認方法: crates.io API (`/api/v1/crates/<name>` が 404 なら空き)・GitHub 検索 `<name> in:name`。商標とドメインは未確認。Web 検索で ikepass・ikegate・approvpn という VPN 製品は見つからなかった。

出典
- https://www.vpngate.net/en/about_overview.aspx
- https://crates.io/crates/vpngate

名前は ikepass に決めた (2026-11-17)。
