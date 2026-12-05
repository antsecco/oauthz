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
        Ok(Self(
            hickory_resolver::TokioResolver::builder_tokio()?.build()?,
        ))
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
                        hickory_resolver::proto::rr::RData::TXT(txt) => Some(
                            txt.txt_data
                                .iter()
                                .map(|d| String::from_utf8_lossy(d))
                                .collect::<String>(),
                        ),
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
pub struct StaticResolver(pub Mutex<HashMap<String, Vec<String>>>);

impl StaticResolver {
    pub fn set(&self, name: &str, values: Vec<String>) {
        self.0.lock().unwrap().insert(name.to_owned(), values);
    }
}

impl TxtResolver for StaticResolver {
    fn lookup_txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>> {
        let v = self
            .0
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .unwrap_or_default();
        Box::pin(async move { Ok(v) })
    }
}
