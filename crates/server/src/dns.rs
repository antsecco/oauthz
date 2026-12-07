//! DNS TXT lookups for custom domain verification (pluggable for tests).

use std::collections::HashMap;
use std::sync::Mutex;

use futures::future::BoxFuture;

pub trait TxtResolver: Send + Sync {
    fn lookup_txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>>;
}

/// System resolver (reads /etc/resolv.conf).
pub struct HickoryResolver(hickory_resolver::TokioResolver);

impl HickoryResolver {
    pub fn from_system() -> anyhow::Result<Self> {
        Ok(Self(hickory_resolver::TokioResolver::builder_tokio()?.build()?))
    }
}

impl TxtResolver for HickoryResolver {
    fn lookup_txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>> {
        Box::pin(async move {
            match self.0.txt_lookup(name).await {
                Ok(r) => Ok(r
                    .answers()
                    .iter()
                    .filter_map(|rec| match &rec.data {
                        hickory_resolver::proto::rr::RData::TXT(txt) => Some(txt.txt_data.iter().map(|d| String::from_utf8_lossy(d)).collect::<String>()),
                        _ => None,
                    })
                    .collect()),
                Err(e) if e.is_no_records_found() => Ok(Vec::new()),
                Err(e) => Err(e.to_string()),
            }
        })
    }
}

/// In-memory resolver for tests and local development.
#[derive(Default)]
pub struct StaticResolver(Mutex<HashMap<String, Result<Vec<String>, String>>>);

impl StaticResolver {
    pub fn set(&self, name: &str, values: Vec<String>) {
        self.0.lock().unwrap().insert(name.to_owned(), Ok(values));
    }

    /// Makes lookups of `name` fail with `error`.
    pub fn fail(&self, name: &str, error: &str) {
        self.0.lock().unwrap().insert(name.to_owned(), Err(error.to_owned()));
    }
}

impl TxtResolver for StaticResolver {
    fn lookup_txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>> {
        let v = self.0.lock().unwrap().get(name).cloned().unwrap_or(Ok(Vec::new()));
        Box::pin(async move { v })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
    use hickory_resolver::net::runtime::TokioRuntimeProvider;
    use hickory_resolver::proto::op::{Message, ResponseCode};
    use hickory_resolver::proto::rr::rdata::{A, TXT};
    use hickory_resolver::proto::rr::{RData, Record};

    /// A DNS server on a local UDP port: TXT values for `txt.test.`, no
    /// such name for `none.test.`, a server failure for anything else.
    async fn server() -> u16 {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            loop {
                let (n, from) = sock.recv_from(&mut buf).await.unwrap();
                let q = Message::from_vec(&buf[..n]).unwrap();
                let name = q.queries[0].name().clone();
                let code = match name.to_ascii().as_str() {
                    "txt.test." => ResponseCode::NoError,
                    "none.test." => ResponseCode::NXDomain,
                    _ => ResponseCode::ServFail,
                };
                let mut r = Message::error_msg(q.metadata.id, q.metadata.op_code, code);
                r.metadata.recursion_desired = q.metadata.recursion_desired;
                r.metadata.recursion_available = true;
                r.add_query(q.queries[0].clone());
                if code == ResponseCode::NoError {
                    r.add_answer(Record::from_rdata(name.clone(), 60, RData::TXT(TXT::try_new([&b"v=1;"[..], b"token"].into_iter()).unwrap())));
                    // Not a TXT record: skipped.
                    r.add_answer(Record::from_rdata(name, 60, RData::A(A::new(127, 0, 0, 1))));
                }
                sock.send_to(&r.to_vec().unwrap(), from).await.unwrap();
            }
        });
        port
    }

    #[tokio::test]
    async fn hickory_lookups() {
        let mut udp = ConnectionConfig::udp();
        udp.port = server().await;
        let ns = NameServerConfig::new([127, 0, 0, 1].into(), true, vec![udp]);
        let mut b = hickory_resolver::TokioResolver::builder_with_config(ResolverConfig::from_name_servers(vec![ns]), TokioRuntimeProvider::default());
        b.options_mut().attempts = 1;
        let r = HickoryResolver(b.build().unwrap());
        assert_eq!(r.lookup_txt("txt.test.").await, Ok(vec!["v=1;token".to_owned()]));
        assert_eq!(r.lookup_txt("none.test.").await, Ok(vec![]));
        assert!(r.lookup_txt("fail.test.").await.is_err());
    }
}
