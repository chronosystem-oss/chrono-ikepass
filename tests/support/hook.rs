/*
 * chrono-ikepass
 * hook.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! An HTTPS webhook receiver for the notification tests (self-signed for `localhost`).

#![allow(dead_code, reason = "shared by several test binaries; each uses a subset")]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;

#[derive(Debug, Clone)]
pub struct Hit {
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

#[derive(Clone)]
struct Shared {
    hits: Arc<Mutex<Vec<Hit>>>,
    status: Arc<AtomicU16>,
}

pub struct Hook {
    pub url: String,
    pub ca_file: PathBuf,
    hits: Arc<Mutex<Vec<Hit>>>,
    status: Arc<AtomicU16>,
    _dir: tempfile::TempDir,
}

async fn receive(State(s): State<Shared>, headers: HeaderMap, body: Bytes) -> StatusCode {
    s.hits.lock().unwrap().push(Hit {
        headers,
        body: body.to_vec(),
    });
    StatusCode::from_u16(s.status.load(Ordering::SeqCst)).unwrap()
}

impl Hook {
    /// `cert_dir`: reuse the certificate of another test server (one `notify.ca_file`).
    #[expect(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "async like the other harness constructors; every test awaits it"
    )]
    pub async fn start(cert: Option<(&std::path::Path, &std::path::Path)>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = if let Some((c, k)) = cert {
            (c.to_owned(), k.to_owned())
        } else {
            let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let c = dir.path().join("hook.pem");
            let k = dir.path().join("hook.key");
            std::fs::write(&c, ck.cert.pem()).unwrap();
            std::fs::write(&k, ck.signing_key.serialize_pem()).unwrap();
            (c, k)
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let shared = Shared {
            hits: Arc::new(Mutex::new(Vec::new())),
            status: Arc::new(AtomicU16::new(200)),
        };
        let app = Router::new()
            .route("/hooks/T000/secretpath", post(receive))
            .with_state(shared.clone());
        ikepass::tls::install_default_provider();
        let tls = axum_server::tls_rustls::RustlsConfig::from_config(
            ikepass::tls::server_config(&cert, &key, None).unwrap(),
        );
        let server = axum_server::tls_rustls::from_tcp_rustls(listener, tls).unwrap();
        tokio::spawn(async move {
            let _ = server.serve(app.into_make_service()).await;
        });
        Self {
            url: format!("https://localhost:{port}/hooks/T000/secretpath"),
            ca_file: cert,
            hits: shared.hits,
            status: shared.status,
            _dir: dir,
        }
    }

    pub fn set_status(&self, s: u16) {
        self.status.store(s, Ordering::SeqCst);
    }

    pub fn hits(&self) -> Vec<Hit> {
        self.hits.lock().unwrap().clone()
    }
}
