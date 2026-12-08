//! OpenTelemetry tracing (optional).
//!
//! Off unless `OTEL_EXPORTER_OTLP_ENDPOINT` or
//! `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` is set; then spans are exported over
//! OTLP/HTTP (protobuf), configured by the standard `OTEL_*` variables
//! (`OTEL_SERVICE_NAME`, `OTEL_EXPORTER_OTLP_HEADERS`,
//! `OTEL_TRACES_SAMPLER`, …). Incoming W3C `traceparent` headers continue
//! the caller's trace; outgoing Actions calls carry ours.

use axum::http::{HeaderMap, Request};
use opentelemetry::propagation::{Extractor, Injector};
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::SdkTracerProvider;
use tracing_opentelemetry::OpenTelemetrySpanExt as _;

/// Whether the standard OTLP variables ask for export.
pub fn enabled() -> bool {
    ["OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"].iter().any(|v| std::env::var(v).is_ok_and(|s| !s.trim().is_empty()))
}

/// Builds the exporter and tracer provider; `None` when disabled. Keep the
/// provider and call [`SdkTracerProvider::shutdown`] on exit to flush.
pub fn provider() -> anyhow::Result<Option<SdkTracerProvider>> {
    if !enabled() {
        return Ok(None);
    }
    let exporter = opentelemetry_otlp::SpanExporter::builder().with_http().build()?;
    // OTEL_SERVICE_NAME, when set and not empty, names the service; oauthz otherwise.
    let resource = opentelemetry_sdk::Resource::builder()
        .with_attribute(opentelemetry::KeyValue::new("service.version", env!("CARGO_PKG_VERSION")))
        .with_service_name(Some(std::env::var("OTEL_SERVICE_NAME").unwrap_or_default()).filter(|v| !v.is_empty()).unwrap_or_else(|| "oauthz".to_owned()));
    let provider = SdkTracerProvider::builder().with_batch_exporter(exporter).with_resource(resource.build()).build();
    opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());
    opentelemetry::global::set_tracer_provider(provider.clone());
    Ok(Some(provider))
}

/// The `tracing` layer that turns spans into OpenTelemetry spans.
pub fn layer<S>(provider: &SdkTracerProvider) -> impl tracing_subscriber::Layer<S>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    tracing_opentelemetry::layer().with_tracer(provider.tracer("oauthz"))
}

struct HeaderExtractor<'a>(&'a HeaderMap);

impl Extractor for HeaderExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }
    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(|k| k.as_str()).collect()
    }
}

struct HeaderInjector<'a>(&'a mut reqwest::header::HeaderMap);

impl Injector for HeaderInjector<'_> {
    fn set(&mut self, key: &str, value: String) {
        let name = reqwest::header::HeaderName::from_bytes(key.as_bytes()).ok();
        self.0.extend(name.zip(reqwest::header::HeaderValue::from_str(&value).ok()));
    }
}

/// The span of an HTTP request: the route's method and path (never the
/// query, which can hold codes and tokens), parented to an incoming
/// `traceparent`.
pub fn request_span<B>(req: &Request<B>) -> tracing::Span {
    let name = format!("{} {}", req.method(), req.uri().path());
    let span = tracing::info_span!(
        "request",
        otel.name = name.as_str(),
        otel.kind = "server",
        http.request.method = %req.method(),
        url.path = %req.uri().path(),
    );
    if enabled() {
        let parent = opentelemetry::global::get_text_map_propagator(|p| p.extract(&HeaderExtractor(req.headers())));
        let _ = span.set_parent(parent);
    }
    span
}

/// Adds the current trace context (`traceparent`) to outgoing headers.
pub fn inject(headers: &mut reqwest::header::HeaderMap) {
    if !enabled() {
        return;
    }
    let cx = tracing::Span::current().context();
    opentelemetry::global::get_text_map_propagator(|p| p.inject_context(&cx, &mut HeaderInjector(headers)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_extractor_reads_headers() {
        let mut h = HeaderMap::new();
        h.insert("traceparent", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01".parse().unwrap());
        h.insert("x-bin", axum::http::HeaderValue::from_bytes(b"\xff").unwrap());
        let e = HeaderExtractor(&h);
        assert!(e.get("traceparent").is_some_and(|v| v.starts_with("00-")));
        assert_eq!(e.get("x-bin"), None, "a value that is not text is no value");
        let mut keys = e.keys();
        keys.sort_unstable();
        assert_eq!(keys, ["traceparent", "x-bin"]);
    }
}
