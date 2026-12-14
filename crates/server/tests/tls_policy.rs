//! The TLS policy is process-wide: built-in HTTPS refuses to start under a
//! policy other than the one the process already uses. Its own binary,
//! because the installed policy cannot be undone for other tests.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use std::sync::Arc;

use oauthz_server::tls::{CertSource, Tls, TlsSettings};

#[tokio::test]
async fn https_refuses_a_second_tls_policy() {
    let Ctx { state, _guard: _g, .. } = skip_without_db!();
    oauthz_tls::Policy::default().install().unwrap();
    let mut config = state.config.as_ref().clone();
    config.tls_policy = oauthz_tls::Policy::from_vars(|k| (k == "OAUTHZ_PQC_MODE").then(|| "loose".to_owned())).unwrap();
    let mut loose = state.clone();
    loose.config = Arc::new(config);
    let source = CertSource::Files { cert: "/nonexistent/cert.pem".into(), key: "/nonexistent/key.pem".into() };
    let e =
        Tls::new(loose, TlsSettings { listen: "127.0.0.1:0".parse().unwrap(), source, client_certs: Default::default() }).map(|_| ()).unwrap_err().to_string();
    assert!(e.contains("already uses a different TLS crypto provider"), "{e}");
}
