/*
 * chrono-ikepass
 * smtp.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! An in-process SMTP server for the notification tests: STARTTLS or implicit TLS with a
//! self-signed certificate for `localhost`, optional AUTH PLAIN / LOGIN, and canned
//! failures. It records every message it accepts.

#![allow(dead_code, reason = "shared by several test binaries; each uses a subset")]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    StartTls,
    Implicit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fail {
    None,
    /// 451 to MAIL FROM (transient).
    Transient,
    /// 550 to RCPT TO (permanent).
    Permanent,
}

#[derive(Debug, Clone, Default)]
pub struct Received {
    pub from: String,
    pub rcpt: Vec<String>,
    pub data: String,
    /// `user:password` when the client authenticated.
    pub auth: Option<String>,
    pub tls: bool,
}

pub struct FakeSmtp {
    pub port: u16,
    pub ca_file: PathBuf,
    pub key_file: PathBuf,
    pub mails: Arc<Mutex<Vec<Received>>>,
    pub fail: Arc<Mutex<Fail>>,
    _dir: tempfile::TempDir,
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

impl FakeSmtp {
    pub async fn start(mode: Mode, auth: Option<(&str, &str)>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = dir.path().join("smtp.pem");
        let key = dir.path().join("smtp.key");
        std::fs::write(&cert, ck.cert.pem()).unwrap();
        std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
        ikepass::tls::install_default_provider();
        let acceptor = TlsAcceptor::from(ikepass::tls::server_config(&cert, &key, None).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mails = Arc::new(Mutex::new(Vec::new()));
        let fail = Arc::new(Mutex::new(Fail::None));
        let auth = auth.map(|(u, p)| format!("{u}:{p}"));
        {
            let mails = mails.clone();
            let fail = fail.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        return;
                    };
                    let acceptor = acceptor.clone();
                    let mails = mails.clone();
                    let fail = fail.clone();
                    let auth = auth.clone();
                    tokio::spawn(async move {
                        let io: Box<dyn Io> = match mode {
                            Mode::StartTls => Box::new(tcp),
                            Mode::Implicit => match acceptor.accept(tcp).await {
                                Ok(t) => Box::new(t),
                                Err(_) => return,
                            },
                        };
                        let _ = session(io, mode, acceptor, auth, mails, fail).await;
                    });
                }
            });
        }
        Self {
            port,
            ca_file: cert,
            key_file: key,
            mails,
            fail,
            _dir: dir,
        }
    }

    pub fn set_fail(&self, f: Fail) {
        *self.fail.lock().unwrap() = f;
    }

    pub fn received(&self) -> Vec<Received> {
        self.mails.lock().unwrap().clone()
    }

    pub fn addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }
}

async fn session(
    io: Box<dyn Io>,
    mode: Mode,
    acceptor: TlsAcceptor,
    auth: Option<String>,
    mails: Arc<Mutex<Vec<Received>>>,
    fail: Arc<Mutex<Fail>>,
) -> std::io::Result<()> {
    let mut tls = mode == Mode::Implicit;
    let mut io = BufReader::new(io);
    let mut cur = Received::default();
    io.get_mut().write_all(b"220 localhost ESMTP fake\r\n").await?;
    let mut line = String::new();
    loop {
        line.clear();
        if io.read_line(&mut line).await? == 0 {
            return Ok(());
        }
        let cmd = line.trim_end().to_owned();
        let upper = cmd.to_ascii_uppercase();
        let reply: String = if upper.starts_with("EHLO") || upper.starts_with("HELO") {
            let mut r = String::from("250-localhost\r\n");
            if !tls {
                r.push_str("250-STARTTLS\r\n");
            }
            if tls && auth.is_some() {
                r.push_str("250-AUTH PLAIN LOGIN\r\n");
            }
            r.push_str("250 8BITMIME\r\n");
            r
        } else if upper == "STARTTLS" && !tls {
            io.get_mut().write_all(b"220 go ahead\r\n").await?;
            let inner = io.into_inner();
            let stream = acceptor.accept(inner).await?;
            io = BufReader::new(Box::new(stream));
            tls = true;
            continue;
        } else if upper.starts_with("AUTH PLAIN") {
            let arg = if let Some(a) = cmd.split_whitespace().nth(2) {
                a.to_owned()
            } else {
                io.get_mut().write_all(b"334 \r\n").await?;
                let mut l = String::new();
                io.read_line(&mut l).await?;
                l.trim().to_owned()
            };
            let raw = STANDARD.decode(arg).unwrap_or_default();
            let parts: Vec<String> = raw
                .split(|b| *b == 0)
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .collect();
            let got = format!(
                "{}:{}",
                parts.get(1).cloned().unwrap_or_default(),
                parts.get(2).cloned().unwrap_or_default()
            );
            if Some(&got) == auth.as_ref() {
                cur.auth = Some(got);
                "235 ok\r\n".into()
            } else {
                "535 bad credentials\r\n".into()
            }
        } else if upper.starts_with("AUTH LOGIN") {
            io.get_mut().write_all(b"334 VXNlcm5hbWU6\r\n").await?;
            let mut u = String::new();
            io.read_line(&mut u).await?;
            io.get_mut().write_all(b"334 UGFzc3dvcmQ6\r\n").await?;
            let mut p = String::new();
            io.read_line(&mut p).await?;
            let dec = |s: &str| {
                String::from_utf8_lossy(&STANDARD.decode(s.trim()).unwrap_or_default()).into_owned()
            };
            let got = format!("{}:{}", dec(&u), dec(&p));
            if Some(&got) == auth.as_ref() {
                cur.auth = Some(got);
                "235 ok\r\n".into()
            } else {
                "535 bad credentials\r\n".into()
            }
        } else if upper.starts_with("MAIL FROM:") {
            if auth.is_some() && cur.auth.is_none() {
                "530 authentication required\r\n".into()
            } else if *fail.lock().unwrap() == Fail::Transient {
                "451 try again later\r\n".into()
            } else {
                cur.from = cmd[10..].trim().to_owned();
                "250 ok\r\n".into()
            }
        } else if upper.starts_with("RCPT TO:") {
            if *fail.lock().unwrap() == Fail::Permanent {
                "550 no such user\r\n".into()
            } else {
                cur.rcpt.push(cmd[8..].trim().to_owned());
                "250 ok\r\n".into()
            }
        } else if upper == "DATA" {
            io.get_mut().write_all(b"354 send it\r\n").await?;
            let mut data = String::new();
            loop {
                let mut l = String::new();
                if io.read_line(&mut l).await? == 0 {
                    return Ok(());
                }
                if l == ".\r\n" {
                    break;
                }
                data.push_str(&l);
            }
            cur.data = data;
            cur.tls = tls;
            let authed = cur.auth.clone();
            mails.lock().unwrap().push(std::mem::take(&mut cur));
            cur.auth = authed;
            "250 queued\r\n".into()
        } else if upper == "RSET" || upper == "NOOP" {
            "250 ok\r\n".into()
        } else if upper == "QUIT" {
            io.get_mut().write_all(b"221 bye\r\n").await?;
            return Ok(());
        } else {
            "502 unknown\r\n".into()
        };
        io.get_mut().write_all(reply.as_bytes()).await?;
    }
}
