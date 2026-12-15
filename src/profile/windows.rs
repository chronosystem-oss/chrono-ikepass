/*
 * chrono-ikepass
 * windows.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Windows PowerShell script that creates a per-user `IKEv2` connection (design §7.3).
//!
//! - Run without administrator rights: `Add-VpnConnection` without `-AllUserConnection`
//!   creates the connection in the current user's phonebook.
//! - Delivered as `.ps1` and run with `powershell -ExecutionPolicy Bypass -File ...`.
//!   `Bypass` applies to that one process only; it also skips the "downloaded from the
//!   internet" prompt. A signed script would need a code-signing certificate (not in v0.1).
//! - UTF-8 with a byte order mark and CRLF line ends: Windows PowerShell 5.1 reads a script
//!   without a BOM in the ANSI code page, which garbles Japanese messages and non-ASCII
//!   connection names. PowerShell 7 reads both.
//! - Every value from configuration or the device is assigned once, at the top, as a
//!   single-quoted literal ([`ps_quote`]); the rest of the script only uses the variables.
//!   Comments contain no dynamic text.
//! - The password is saved by connecting once with `rasdial` (design §7.3; whether Windows
//!   keeps it for later connections is to be tested on devices, M6). With
//!   `[vpn] windows_embed_secret = false` (S-4, threat-model R14) the script carries no
//!   password: it creates the connection and tells the user to paste the password from the
//!   pickup page at the first connection.

use zeroize::Zeroizing;

use super::{Input, ProfileError, Rendered, file_stem, proposals as p};

pub const CONTENT_TYPE: &str = "application/octet-stream";
const BOM: &str = "\u{feff}";

/// The EAP-MSCHAPv2 method configuration (`EapHostConfig`, EAP type 26) without Windows
/// logon credentials. Fixed text: no dynamic values.
const EAP_XML: &str = r#"<EapHostConfig xmlns="http://www.microsoft.com/provisioning/EapHostConfig">
  <EapMethod>
    <Type xmlns="http://www.microsoft.com/provisioning/EapCommon">26</Type>
    <VendorId xmlns="http://www.microsoft.com/provisioning/EapCommon">0</VendorId>
    <VendorType xmlns="http://www.microsoft.com/provisioning/EapCommon">0</VendorType>
    <AuthorId xmlns="http://www.microsoft.com/provisioning/EapCommon">0</AuthorId>
  </EapMethod>
  <Config xmlns="http://www.microsoft.com/provisioning/EapHostConfig">
    <Eap xmlns="http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1">
      <Type>26</Type>
      <EapType xmlns="http://www.microsoft.com/provisioning/MsChapV2ConnectionPropertiesV1">
        <UseWinLogonCredentials>false</UseWinLogonCredentials>
      </EapType>
    </Eap>
  </Config>
</EapHostConfig>"#;

/// PowerShell treats these as single quotes too (`‘ ’ ‚ ‛`).
fn is_single_quote(c: char) -> bool {
    matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}')
}

/// A single-quoted PowerShell string literal. Inside one, only a quote character is special
/// and is escaped by doubling. Line breaks and other control characters are refused rather
/// than escaped (a literal newline would still be safe, but no legitimate value has one).
pub fn ps_quote(s: &str) -> Result<String, ProfileError> {
    if s.chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return Err(ProfileError("control character in a PowerShell value".into()));
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if is_single_quote(c) {
            out.push(c);
        }
        out.push(c);
    }
    out.push('\'');
    Ok(out)
}

pub fn filename(login_name: &str) -> String {
    format!("{}.ps1", file_stem(login_name))
}

pub(super) fn render(input: &Input<'_>) -> Result<Rendered, ProfileError> {
    let vpn = input.vpn;
    let t = input.t;
    let mut routes = Vec::with_capacity(vpn.windows_split_routes.len());
    for r in &vpn.windows_split_routes {
        let net: ipnet::IpNet = r
            .parse()
            .map_err(|_| ProfileError(format!("invalid windows_split_routes entry {r:?}")))?;
        routes.push(ps_quote(&net.to_string())?);
    }
    let routes = format!("@({})", routes.join(", "));

    let q = ps_quote;
    let embed = vpn.windows_embed_secret;
    let mut lines: Vec<String> = vec![
        "# ikepass: IKEv2 VPN connection for the current Windows user.".into(),
        "# Run in Windows PowerShell (not as administrator):".into(),
        "#   powershell -ExecutionPolicy Bypass -File <this file>".into(),
        if embed {
            "# This file contains the device password. Delete it after running it.".into()
        } else {
            "# This file contains no password; it is entered at the first connection.".into()
        },
        "$ErrorActionPreference = 'Stop'".into(),
        String::new(),
        format!("$name   = {}", q(&vpn.display_name)?),
        format!("$server = {}", q(&vpn.server_address)?),
        format!("$user   = {}", q(input.login_name)?),
    ];
    if embed {
        lines.push(format!("$secret = {}", q(input.secret)?));
    }
    lines.extend([
        format!("$splitRoutes = {routes}"),
        String::new(),
        format!("$msgNotWindows = {}", q(t.get("ps1-not-windows"))?),
        format!("$msgCreating   = {}", q(t.get("ps1-creating"))?),
    ]);
    if embed {
        lines.extend([
            format!("$msgSaving     = {}", q(t.get("ps1-saving"))?),
            format!("$msgSaved      = {}", q(t.get("ps1-saved"))?),
            format!("$msgNotSaved   = {}", q(t.get("ps1-not-saved"))?),
            format!("$msgDone       = {}", q(t.get("ps1-done"))?),
        ]);
    } else {
        lines.extend([
            format!("$msgPaste      = {}", q(t.get("ps1-paste"))?),
            format!("$msgDone       = {}", q(t.get("ps1-done-nosecret"))?),
        ]);
    }
    lines.extend([
        String::new(),
        "if (-not (Get-Command Add-VpnConnection -ErrorAction SilentlyContinue)) {".into(),
        "    Write-Host $msgNotWindows -ForegroundColor Red".into(),
        "    exit 1".into(),
        "}".into(),
        String::new(),
        "# EAP-MSCHAPv2 without the Windows logon credentials.".into(),
        "$eapXml = [xml]@'".into(),
    ]);
    lines.extend(EAP_XML.lines().map(str::to_owned));
    lines.extend([
        "'@".to_owned(),
        String::new(),
        "Write-Host $msgCreating".into(),
        "# Re-running (or a renewed device) replaces the connection of the same name.".into(),
        "if (Get-VpnConnection -Name $name -ErrorAction SilentlyContinue) {".into(),
        "    rasdial $name /disconnect | Out-Null".into(),
        "    Remove-VpnConnection -Name $name -Force".into(),
        "}".into(),
        String::new(),
        "$split = $splitRoutes.Count -gt 0".into(),
        "$params = @{".into(),
        "    Name                 = $name".into(),
        "    ServerAddress        = $server".into(),
        "    TunnelType           = 'Ikev2'".into(),
        "    AuthenticationMethod = 'Eap'".into(),
        "    EapConfigXmlStream   = $eapXml".into(),
        "    EncryptionLevel      = 'Required'".into(),
        "    RememberCredential   = $true".into(),
        "    SplitTunneling       = $split".into(),
        "    Force                = $true".into(),
        "}".into(),
        "Add-VpnConnection @params".into(),
        String::new(),
        "# Design 7.1: replaces the Windows defaults (3DES, SHA-1, MODP-1024).".into(),
        "$ipsec = @{".into(),
        "    ConnectionName                   = $name".into(),
        format!(
            "    EncryptionMethod                 = '{}'",
            p::WINDOWS_ENCRYPTION_METHOD
        ),
        format!(
            "    IntegrityCheckMethod             = '{}'",
            p::WINDOWS_INTEGRITY_CHECK_METHOD
        ),
        format!("    DHGroup                          = '{}'", p::WINDOWS_DH_GROUP),
        format!(
            "    CipherTransformConstants         = '{}'",
            p::WINDOWS_CIPHER_TRANSFORM
        ),
        format!(
            "    AuthenticationTransformConstants = '{}'",
            p::WINDOWS_AUTH_TRANSFORM
        ),
        format!(
            "    PfsGroup                         = '{}'",
            p::WINDOWS_PFS_GROUP
        ),
        "    Force                            = $true".into(),
        "}".into(),
        "Set-VpnConnectionIPsecConfiguration @ipsec".into(),
        "foreach ($route in $splitRoutes) {".into(),
        "    Add-VpnConnectionRoute -ConnectionName $name -DestinationPrefix $route".into(),
        "}".into(),
        String::new(),
    ]);
    if embed {
        lines.extend([
            "# Connect once so that Windows saves the password (RememberCredential).".to_owned(),
            "Write-Host $msgSaving".into(),
            "rasdial $name $user $secret | Out-Null".into(),
            "$saved = $LASTEXITCODE -eq 0".into(),
            "rasdial $name /disconnect | Out-Null".into(),
            "Remove-Variable secret".into(),
            "if ($saved) {".into(),
            "    Write-Host $msgSaved -ForegroundColor Green".into(),
            "} else {".into(),
            "    Write-Host $msgNotSaved -ForegroundColor Yellow".into(),
            "}".into(),
            "Write-Host $msgDone -ForegroundColor Yellow".into(),
        ]);
    } else {
        lines.extend([
            "# The password is entered (pasted) at the first connection.".to_owned(),
            "Write-Host $msgPaste -ForegroundColor Yellow".into(),
            "Write-Host $user".into(),
            "Write-Host $msgDone -ForegroundColor Green".into(),
        ]);
    }

    let mut body = Zeroizing::new(String::with_capacity(4096));
    body.push_str(BOM);
    for l in &lines {
        body.push_str(l);
        body.push_str("\r\n");
    }
    // `lines` holds the secret too.
    drop(Zeroizing::new(lines));
    Ok(Rendered {
        content_type: CONTENT_TYPE,
        filename: filename(input.login_name),
        body: Zeroizing::new(std::mem::take(&mut *body).into_bytes()),
    })
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;
    use crate::config::{Locale, VpnConfig};
    use crate::i18n::ui;

    const SECRET: &str = "abcd-efgh-jkmn-pqrs-tuvw-xyz2";

    fn vpn() -> VpnConfig {
        VpnConfig {
            domain: "vpn.example.com".into(),
            server_address: "vpn.example.com".into(),
            remote_identifier: "vpn.example.com".into(),
            display_name: "Example VPN".into(),
            on_demand: false,
            include_all_networks: false,
            windows_split_routes: Vec::new(),
            windows_embed_secret: true,
        }
    }

    fn input<'a>(vpn: &'a VpnConfig, login: &'a str, locale: Locale) -> Input<'a> {
        let id = Uuid::parse_str("0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b").unwrap();
        Input {
            device_id: id,
            lineage_id: id,
            login_name: login,
            secret: SECRET,
            vpn,
            t: ui(locale),
        }
    }

    fn text(r: &Rendered) -> String {
        let s = std::str::from_utf8(&r.body).unwrap();
        s.strip_prefix(BOM).expect("BOM").replace("\r\n", "\n")
    }

    #[test]
    fn quoting() {
        assert_eq!(ps_quote("abc").unwrap(), "'abc'");
        assert_eq!(ps_quote("it's").unwrap(), "'it''s'");
        assert_eq!(ps_quote("a\u{2019}b").unwrap(), "'a\u{2019}\u{2019}b'");
        assert_eq!(
            ps_quote("$(calc) `n \"x\" @' ;").unwrap(),
            "'$(calc) `n \"x\" @'' ;'"
        );
        assert!(ps_quote("a\nb").is_err());
        assert!(ps_quote("a\rb").is_err());
        assert!(ps_quote("a\0b").is_err());
        assert!(ps_quote("a\u{2028}b").is_err());
    }

    #[test]
    fn snapshot_en_full_tunnel() {
        let v = vpn();
        let r = render(&input(&v, "alice+k7mq@vpn.example.com", Locale::En)).unwrap();
        assert_eq!(r.content_type, "application/octet-stream");
        assert_eq!(r.filename, "ikepass-alice-k7mq.ps1");
        assert!(r.body.starts_with("\u{feff}".as_bytes()));
        assert!(
            !std::str::from_utf8(&r.body)
                .unwrap()
                .replace("\r\n", "")
                .contains('\n')
        );
        insta::assert_snapshot!(text(&r));
    }

    #[test]
    fn snapshot_ja_split_tunnel() {
        let mut v = vpn();
        v.display_name = "社内 VPN".into();
        v.windows_split_routes = vec!["192.0.2.0/24".into(), "2001:db8::/32".into()];
        let r = render(&input(&v, "alice+k7mq@vpn.example.com", Locale::Ja)).unwrap();
        insta::assert_snapshot!(text(&r));
    }

    /// Hostile values stay inside their literal; none can end it early.
    #[test]
    fn hostile_values_are_inert() {
        let mut v = vpn();
        v.display_name = "x'; Remove-Item C:\\ -Recurse; '\u{2018}$(evil)`".into();
        v.server_address = "vpn.example.com'+(calc)+'".into();
        let login = "o'brien+k7mq@vpn.example.com";
        let r = render(&input(&v, login, Locale::En)).unwrap();
        let s = text(&r);
        assert!(s.contains("$name   = 'x''; Remove-Item C:\\ -Recurse; ''\u{2018}\u{2018}$(evil)`'"));
        assert!(s.contains("$server = 'vpn.example.com''+(calc)+'''"));
        assert!(s.contains("$user   = 'o''brien+k7mq@vpn.example.com'"));
        insta::assert_snapshot!(s);

        v.display_name = "line\nbreak".into();
        assert!(render(&input(&v, login, Locale::En)).is_err());
        let mut v = vpn();
        v.windows_split_routes = vec!["192.0.2.0/24'; calc; '".into()];
        assert!(render(&input(&v, login, Locale::En)).is_err());
    }

    /// S-4: the script without the password (design §7.3, threat-model R14).
    #[test]
    fn snapshot_without_the_secret() {
        let mut v = vpn();
        v.windows_embed_secret = false;
        let r = render(&input(&v, "alice+k7mq@vpn.example.com", Locale::En)).unwrap();
        let s = text(&r);
        assert!(!s.contains(SECRET) && !s.contains("$secret"), "{s}");
        assert!(s.contains("$user   = 'alice+k7mq@vpn.example.com'"));
        assert!(!s.contains("rasdial $name $user"));
        insta::assert_snapshot!(s);
        let ja = text(&render(&input(&v, "alice+k7mq@vpn.example.com", Locale::Ja)).unwrap());
        assert!(!ja.contains(SECRET) && ja.contains("貼り付け"));
    }

    #[test]
    fn debug_of_rendered_input_redacts() {
        let v = vpn();
        let i = input(&v, "alice+k7mq@vpn.example.com", Locale::En);
        assert!(!format!("{i:?}").contains(SECRET));
    }

    /// Parses the generated scripts with PowerShell's own parser when `pwsh` is installed
    /// (`IKEPASS_PWSH=/path/to/pwsh` to point at one). Skipped otherwise.
    #[test]
    fn parses_with_pwsh() {
        let pwsh = std::env::var("IKEPASS_PWSH").unwrap_or_else(|_| "pwsh".into());
        let works = std::process::Command::new(&pwsh)
            .args(["-NoProfile", "-NonInteractive", "-Command", "exit 0"])
            .output()
            .is_ok_and(|o| o.status.success());
        if !works {
            eprintln!("pwsh not found or not working; skipping the PowerShell parse check");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mut hostile = vpn();
        hostile.display_name = "x'; calc; '\u{2019}$(evil)` \"q\" @' '@ 社内".into();
        hostile.windows_split_routes = vec!["192.0.2.0/24".into()];
        let mut no_secret = hostile.clone();
        no_secret.windows_embed_secret = false;
        let cases = [
            (vpn(), "alice+k7mq@vpn.example.com", Locale::En),
            (vpn(), "alice+k7mq@vpn.example.com", Locale::Ja),
            (hostile, "o'brien+k7mq@vpn.example.com", Locale::Ja),
            (no_secret, "o'brien+k7mq@vpn.example.com", Locale::Ja),
        ];
        for (n, (v, login, locale)) in cases.iter().enumerate() {
            let r = render(&input(v, login, *locale)).unwrap();
            let path = dir.path().join(format!("case{n}.ps1"));
            std::fs::write(&path, r.body.as_slice()).unwrap();
            // Parse only (never run). Print errors, the variable values PowerShell sees,
            // and the commands the script would call.
            let check = format!(
                "$t=$null;$e=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile('{}',[ref]$t,[ref]$e);\
                 if($e.Count){{$e|%{{'ERR '+$_.Message}};exit 2}};\
                 $ast.FindAll({{param($a)$a -is [System.Management.Automation.Language.AssignmentStatementAst]}},$true)|\
                 ?{{$_.Left.VariablePath.UserPath -in 'name','server','user','secret'}}|\
                 %{{'VAR '+$_.Left.VariablePath.UserPath+'='+$_.Right.Expression.Value}};\
                 $ast.FindAll({{param($a)$a -is [System.Management.Automation.Language.CommandAst]}},$true)|\
                 %{{'CMD '+$_.GetCommandName()}}",
                path.display()
            );
            let out = std::process::Command::new(&pwsh)
                .args(["-NoProfile", "-NonInteractive", "-Command", &check])
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success(),
                "case {n}: {stdout}{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                stdout.contains(&format!("VAR name={}", v.display_name)),
                "case {n}: {stdout}"
            );
            assert!(
                stdout.contains(&format!("VAR user={login}")),
                "case {n}: {stdout}"
            );
            assert_eq!(
                stdout.contains(&format!("VAR secret={SECRET}")),
                v.windows_embed_secret,
                "case {n}: {stdout}"
            );
            let mut cmds: Vec<&str> = stdout.lines().filter_map(|l| l.strip_prefix("CMD ")).collect();
            cmds.sort_unstable();
            cmds.dedup();
            let mut expected = vec![
                "Add-VpnConnection",
                "Add-VpnConnectionRoute",
                "Get-Command",
                "Get-VpnConnection",
                "Out-Null",
                "Remove-Variable",
                "Remove-VpnConnection",
                "Set-VpnConnectionIPsecConfiguration",
                "Write-Host",
                "rasdial",
            ];
            if !v.windows_embed_secret {
                expected.retain(|c| *c != "Remove-Variable");
            }
            assert_eq!(cmds, expected, "case {n}: unexpected commands");
        }
    }
}
