/*
 * chrono-ikepass
 * mail.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! SMTP delivery with lettre over rustls (STARTTLS or implicit TLS, design §8.6).

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use lettre::message::header::ContentType;
use lettre::message::{Mailbox, Message};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Certificate, CertificateStore, Tls, TlsParameters};
use lettre::transport::smtp::extension::ClientId;
use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
use secrecy::{ExposeSecret, SecretString};

use crate::config::SmtpConfig;

/// One email ready to send.
#[derive(Debug, Clone)]
pub struct Outgoing {
    /// Unique per outbox row; the same on every retry.
    pub message_id: String,
    pub to: String,
    pub subject: String,
    pub body: String,
}

/// Why a delivery failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// Try again later (connection, timeout, 4xx).
    Retry(String),
    /// Retrying cannot help (bad address, 5xx answer to the message).
    Permanent(String),
}

pub type SendFuture<'a> = Pin<Box<dyn Future<Output = Result<(), Failure>> + Send + 'a>>;

/// Sends one email. [`Smtp`] in production; a recorder in tests.
pub trait Mailer: Send + Sync {
    fn send<'a>(&'a self, mail: &'a Outgoing) -> SendFuture<'a>;
}

pub struct Smtp {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl fmt::Debug for Smtp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Smtp")
            .field("from", &self.from.to_string())
            .finish_non_exhaustive()
    }
}

impl Smtp {
    /// `ca_pem`: trust only these roots (private CA) instead of the system verifier.
    pub fn new(
        cfg: &SmtpConfig,
        password: Option<&SecretString>,
        sender_name: &str,
        hello: &str,
        ca_pem: Option<&[u8]>,
    ) -> Result<Self, String> {
        crate::tls::install_default_provider();
        let mut tls = TlsParameters::builder(cfg.host.clone());
        if let Some(pem) = ca_pem {
            let cert = Certificate::from_pem(pem).map_err(|e| format!("notify.ca_file: {e}"))?;
            tls = tls
                .certificate_store(CertificateStore::None)
                .add_root_certificate(cert);
        }
        let tls = tls.build_rustls().map_err(|e| format!("SMTP TLS: {e}"))?;
        let mode = if cfg.starttls {
            Tls::Required(tls)
        } else {
            Tls::Wrapper(tls)
        };
        let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(cfg.host.clone())
            .port(cfg.port)
            .tls(mode)
            .timeout(Some(Duration::from_secs(u64::from(cfg.timeout_secs))))
            .hello_name(ClientId::Domain(hello.to_owned()));
        if let (Some(user), Some(pass)) = (&cfg.username, password) {
            builder = builder.credentials(Credentials::new(user.clone(), pass.expose_secret().to_owned()));
        }
        let addr = cfg.from.parse().map_err(|e| format!("notify.smtp.from: {e}"))?;
        let name = sender_name
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>();
        Ok(Self {
            transport: builder.build(),
            from: Mailbox::new(Some(name), addr),
        })
    }

    fn message(&self, m: &Outgoing) -> Result<Message, Failure> {
        let to: Mailbox =
            m.to.parse()
                .map_err(|_| Failure::Permanent("invalid recipient address".into()))?;
        Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(m.subject.clone())
            .message_id(Some(m.message_id.clone()))
            .header(ContentType::TEXT_PLAIN)
            .body(m.body.clone())
            .map_err(|e| Failure::Permanent(format!("message: {e}")))
    }
}

impl Mailer for Smtp {
    fn send<'a>(&'a self, mail: &'a Outgoing) -> SendFuture<'a> {
        Box::pin(async move {
            let msg = self.message(mail)?;
            match self.transport.send(msg).await {
                Ok(_) => Ok(()),
                Err(e) if e.is_permanent() => Err(Failure::Permanent(short(&e.to_string()))),
                Err(e) => Err(Failure::Retry(short(&e.to_string()))),
            }
        })
    }
}

/// Server answers can be long; keep the first line, bounded.
pub fn short(s: &str) -> String {
    s.lines().next().unwrap_or_default().chars().take(200).collect()
}
