//! HTTP transports with separate delivery and ABaaS policies.
//!
//! [`HttpClient`] keeps the blocking contract for other consumers and starts delivery transfers on workers.
//! Delivery completion is polled at frame boundaries, with WinHTTP phase timeouts and redirect policy.
//! [`CurlHttpClient`] independently implements ABaaS's HTTP-only curl policies; these must not inherit delivery
//! redirects or certificate gates. Neither transport automatically decompresses responses.

#[cfg(not(target_arch = "wasm32"))]
use std::collections::VecDeque;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{Arc, mpsc};
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;
use std::time::Duration;

use crate::Unsupported;

#[cfg(not(target_arch = "wasm32"))]
mod delivery_tls;

/// HTTP method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
    /// `PUT` (the sales-management-site status and counter reports).
    Put,
}

/// One request. Header order is the order of `headers`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// Method.
    pub method: Method,
    /// Absolute URL.
    pub url: String,
    /// Headers in wire order.
    pub headers: Vec<(String, String)>,
    /// Request body.
    pub body: Vec<u8>,
    /// Connect and total timeout.
    pub timeout: Duration,
}

/// Delivery-only WinHTTP session policy, independent of retry scheduling and other HTTP families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeliveryOptions {
    /// Require a present, valid OCSP response and the original certificate display-name gate.
    pub verify_auth_server: bool,
}

/// The answer to a request that got an HTTP status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Status code.
    pub status: u16,
    /// Headers as received.
    pub headers: Vec<(String, String)>,
    /// Response body.
    pub body: Vec<u8>,
}

/// A transfer that produced no HTTP status.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HttpError {
    /// The connection could not be established.
    #[error("could not connect")]
    Connect,
    /// The transfer timed out.
    #[error("operation timed out")]
    Timeout,
    /// Any other transfer error.
    #[error("transfer failed: {0}")]
    Transfer(String),
}

/// Blocking HTTP client.
pub trait HttpClient {
    /// Performs the request.
    fn request(&mut self, request: &HttpRequest) -> Result<HttpResponse, HttpError>;
    /// Starts a delivery transfer on a worker. The returned handle never blocks when polled or cancelled.
    fn start(&mut self, request: HttpRequest, options: DeliveryOptions) -> Result<Box<dyn HttpTransfer>, HttpError>;
}

/// Proxy selection for a curl-style transfer, independent of delivery's direct connection policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyPolicy {
    /// Do not consult proxy environment variables.
    Direct,
    /// Consult curl's scheme/all-proxy variables and its no-proxy bypass list.
    CurlEnvironment,
}

/// A sustained minimum transfer speed, not an idle timeout or a total deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LowSpeed {
    /// Minimum body bytes per second (upload or download).
    pub bytes_per_second: u64,
    /// Fail when the moving speed stays below the minimum for this long.
    pub time: Duration,
}

/// Independent timeout and rate controls of an ABaaS transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CurlOptions {
    /// Connection establishment, including name resolution.
    pub connect_timeout: Duration,
    /// Whole-transfer deadline; `None` allows an indefinitely progressing transfer.
    pub total_timeout: Option<Duration>,
    /// Sustained low-speed rule; `None` disables it.
    pub low_speed: Option<LowSpeed>,
    /// Upload cap in bytes/s; `None` or zero means unlimited.
    pub max_send_speed: Option<u64>,
    /// Download cap in bytes/s; `None` or zero means unlimited.
    pub max_receive_speed: Option<u64>,
    /// Connection destination policy.
    pub proxy: ProxyPolicy,
}

/// An owned request, moved to the transfer worker without copying its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurlRequest {
    /// HTTP method.
    pub method: Method,
    /// Absolute HTTP URL.
    pub url: String,
    /// Request headers.
    pub headers: Vec<(String, String)>,
    /// Encrypted ABaaS request body.
    pub body: Vec<u8>,
    /// Independent transport controls.
    pub options: CurlOptions,
}

/// A live transfer. Dropping the handle cancels it without joining a worker or waiting for network IO.
pub trait HttpTransfer: std::fmt::Debug {
    /// Returns `None` while running, or takes the completed result. Never waits for IO.
    fn poll(&mut self) -> Option<Result<HttpResponse, HttpError>>;
    /// Cancels the transfer; never waits for IO. No result is applied after cancellation.
    fn cancel(&mut self);
}

/// HTTP-only start/poll transport for ABaaS; delivery continues to use [`HttpClient`].
pub trait CurlHttpClient {
    /// Starts a transfer without waiting for DNS, connection establishment or the response.
    fn start(&mut self, request: CurlRequest) -> Result<Box<dyn HttpTransfer>, HttpError>;
}

/// Worker-backed curl-style transport. Each live request owns a cancellable current-thread Tokio runtime.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Default)]
pub struct CurlHttp;

/// Delivery and blocking HTTP(S) on ureq. Blocking consumers use native TLS, no proxy and no redirects;
/// delivery workers use separate WinHTTP phase/redirect rules and optional supplied-OCSP/display-name gates.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone)]
pub struct UreqHttp {
    agent: ureq::Agent,
}

#[cfg(not(target_arch = "wasm32"))]
impl UreqHttp {
    /// A client with its own connection pool.
    pub fn new() -> Self {
        use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
        let tls = TlsConfig::builder().provider(TlsProvider::NativeTls).root_certs(RootCerts::PlatformVerifier).build();
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .proxy(None)
            .tls_config(tls)
            .build();
        Self { agent: ureq::Agent::new_with_config(config) }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Default for UreqHttp {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn with_headers<B>(mut builder: ureq::RequestBuilder<B>, headers: &[(String, String)]) -> ureq::RequestBuilder<B> {
    for (name, value) in headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    builder
}

#[cfg(not(target_arch = "wasm32"))]
impl HttpClient for UreqHttp {
    fn request(&mut self, request: &HttpRequest) -> Result<HttpResponse, HttpError> {
        let timeout = Some(request.timeout);
        let mut response = match request.method {
            Method::Get => with_headers(self.agent.get(&request.url), &request.headers)
                .config()
                .timeout_connect(timeout)
                .timeout_global(timeout)
                .build()
                .call(),
            Method::Post => with_headers(self.agent.post(&request.url), &request.headers)
                .config()
                .timeout_connect(timeout)
                .timeout_global(timeout)
                .build()
                .send(&request.body[..]),
            Method::Put => with_headers(self.agent.put(&request.url), &request.headers)
                .config()
                .timeout_connect(timeout)
                .timeout_global(timeout)
                .build()
                .send(&request.body[..]),
        }
        .map_err(http_error)?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(name, value)| (name.as_str().to_owned(), String::from_utf8_lossy(value.as_bytes()).into_owned()))
            .collect();
        let body = response.body_mut().with_config().limit(u64::MAX).read_to_vec().map_err(http_error)?;
        Ok(HttpResponse { status, headers, body })
    }

    fn start(&mut self, request: HttpRequest, options: DeliveryOptions) -> Result<Box<dyn HttpTransfer>, HttpError> {
        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancelled = Arc::clone(&cancelled);
        let (send, result) = mpsc::channel();
        std::thread::Builder::new()
            .name("delivery-http".into())
            .spawn(move || {
                let agent = if options.verify_auth_server {
                    delivery_tls::agent(Arc::clone(&worker_cancelled))
                } else {
                    Ok(delivery_tls::direct_agent(Arc::clone(&worker_cancelled)))
                };
                let _ = send.send(agent.and_then(|agent| delivery_exchange(agent, request, &worker_cancelled)));
            })
            .map_err(|error| HttpError::Transfer(error.to_string()))?;
        Ok(Box::new(DeliveryTransfer { result: Some(result), cancelled }))
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
struct DeliveryTransfer {
    result: Option<mpsc::Receiver<Result<HttpResponse, HttpError>>>,
    cancelled: Arc<AtomicBool>,
}

#[cfg(not(target_arch = "wasm32"))]
impl HttpTransfer for DeliveryTransfer {
    fn poll(&mut self) -> Option<Result<HttpResponse, HttpError>> {
        let receiver = self.result.as_ref()?;
        match receiver.try_recv() {
            Ok(result) => {
                self.result = None;
                Some(result)
            }
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                self.result = None;
                Some(Err(HttpError::Transfer("delivery worker stopped".into())))
            }
        }
    }

    fn cancel(&mut self) {
        self.cancelled.store(true, Ordering::Relaxed);
        self.result = None;
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for DeliveryTransfer {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// A cabinet without a network: no connection is ever made.
impl HttpClient for Unsupported {
    fn request(&mut self, _request: &HttpRequest) -> Result<HttpResponse, HttpError> {
        Err(HttpError::Connect)
    }

    fn start(&mut self, _request: HttpRequest, _options: DeliveryOptions) -> Result<Box<dyn HttpTransfer>, HttpError> {
        Err(HttpError::Connect)
    }
}

impl CurlHttpClient for Unsupported {
    fn start(&mut self, _request: CurlRequest) -> Result<Box<dyn HttpTransfer>, HttpError> {
        Err(HttpError::Connect)
    }
}

/// Immediate transfer for an in-process endpoint, not a network client.
#[derive(Debug)]
pub struct CompletedTransfer(pub Option<Result<HttpResponse, HttpError>>);

impl HttpTransfer for CompletedTransfer {
    fn poll(&mut self) -> Option<Result<HttpResponse, HttpError>> {
        self.0.take()
    }
    fn cancel(&mut self) {
        self.0 = None;
    }
}

/// WinHTTP leaves DNS unbounded, limits connect to 60 s and each send/receive operation to 30 s. Redirects
/// preserve the keychip User-Agent, follow at most ten hops, and never downgrade HTTPS to HTTP.
#[cfg(not(target_arch = "wasm32"))]
fn delivery_exchange(
    agent: ureq::Agent,
    mut request: HttpRequest,
    cancelled: &AtomicBool,
) -> Result<HttpResponse, HttpError> {
    for hop in 0..=10 {
        if cancelled.load(Ordering::Relaxed) {
            return Err(HttpError::Transfer("delivery cancelled".into()));
        }
        let mut response = match request.method {
            Method::Get => with_headers(agent.get(&request.url), &request.headers)
                .config()
                .timeout_global(None)
                .timeout_resolve(None)
                .timeout_connect(Some(Duration::from_secs(60)))
                .timeout_per_call(None)
                .build()
                .call(),
            Method::Post => with_headers(agent.post(&request.url), &request.headers)
                .config()
                .timeout_global(None)
                .timeout_resolve(None)
                .timeout_connect(Some(Duration::from_secs(60)))
                .timeout_per_call(None)
                .build()
                .send(&request.body[..]),
            Method::Put => with_headers(agent.put(&request.url), &request.headers)
                .config()
                .timeout_global(None)
                .timeout_resolve(None)
                .timeout_connect(Some(Duration::from_secs(60)))
                .timeout_per_call(None)
                .build()
                .send(&request.body[..]),
        }
        .map_err(http_error)?;
        let status = response.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308)
            && let Some(location) = response.headers().get("location").and_then(|value| value.to_str().ok())
        {
            if hop == 10 {
                return Err(HttpError::Transfer("delivery redirect limit".into()));
            }
            let current = reqwest::Url::parse(&request.url).map_err(|error| HttpError::Transfer(error.to_string()))?;
            let next = current.join(location).map_err(|error| HttpError::Transfer(error.to_string()))?;
            if !matches!(next.scheme(), "http" | "https") || current.scheme() == "https" && next.scheme() == "http" {
                return Err(HttpError::Transfer("delivery insecure redirect".into()));
            }
            if status == 303 || matches!(status, 301 | 302) && request.method == Method::Post {
                request.method = Method::Get;
                request.body.clear();
                request.headers.retain(|(name, _)| !name.eq_ignore_ascii_case("Content-Type"));
            }
            request.url = next.into();
            continue;
        }
        let headers = response
            .headers()
            .iter()
            .map(|(name, value)| (name.as_str().to_owned(), String::from_utf8_lossy(value.as_bytes()).into_owned()))
            .collect();
        let body = response.body_mut().with_config().limit(u64::MAX).read_to_vec().map_err(http_error)?;
        return Ok(HttpResponse { status, headers, body });
    }
    unreachable!("redirect loop returns after its final hop")
}

#[cfg(not(target_arch = "wasm32"))]
fn http_error(error: ureq::Error) -> HttpError {
    use std::io::ErrorKind;
    match error {
        ureq::Error::Timeout(_) => HttpError::Timeout,
        ureq::Error::HostNotFound | ureq::Error::ConnectionFailed => HttpError::Connect,
        ureq::Error::Io(io) => match io.kind() {
            ErrorKind::TimedOut | ErrorKind::WouldBlock => HttpError::Timeout,
            ErrorKind::ConnectionRefused
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
            | ErrorKind::AddrNotAvailable => HttpError::Connect,
            _ => HttpError::Transfer(io.to_string()),
        },
        other => HttpError::Transfer(other.to_string()),
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
struct WorkerTransfer {
    result: mpsc::Receiver<Result<HttpResponse, HttpError>>,
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
    finished: bool,
}

#[cfg(not(target_arch = "wasm32"))]
impl HttpTransfer for WorkerTransfer {
    fn poll(&mut self) -> Option<Result<HttpResponse, HttpError>> {
        if self.finished {
            return None;
        }
        match self.result.try_recv() {
            Ok(result) => {
                self.finished = true;
                Some(result)
            }
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                self.finished = true;
                Some(Err(HttpError::Transfer("HTTP worker stopped".into())))
            }
        }
    }

    fn cancel(&mut self) {
        self.finished = true;
        if let Some(cancel) = self.cancel.take() {
            let _ = cancel.send(());
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for WorkerTransfer {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl CurlHttpClient for CurlHttp {
    fn start(&mut self, request: CurlRequest) -> Result<Box<dyn HttpTransfer>, HttpError> {
        let (send, result) = mpsc::channel();
        let (cancel, cancelled) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("abaas-http".into())
            .spawn(move || match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(runtime) => runtime.block_on(async {
                    tokio::select! {
                        biased;
                        _ = cancelled => (),
                        answer = curl_request(request) => { let _ = send.send(answer); }
                    }
                }),
                Err(error) => {
                    let _ = send.send(Err(HttpError::Transfer(error.to_string())));
                }
            })
            .map_err(|error| HttpError::Transfer(error.to_string()))?;
        Ok(Box::new(WorkerTransfer { result, cancel: Some(cancel), finished: false }))
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn curl_proxy_url(url: &reqwest::Url, get: impl Fn(&str) -> Option<String>) -> Result<Option<reqwest::Url>, HttpError> {
    let bypass = get("no_proxy").or_else(|| get("NO_PROXY"));
    if bypass.as_deref().is_some_and(|list| curl_bypass(url.host_str().unwrap_or_default(), list)) {
        return Ok(None);
    }
    let scheme_key = format!("{}_proxy", url.scheme());
    // HTTP_PROXY is intentionally not a fallback: curl excludes it to avoid CGI header injection.
    let scheme =
        get(&scheme_key).or_else(|| (url.scheme() != "http").then(|| get(&scheme_key.to_ascii_uppercase())).flatten());
    let proxy = scheme.filter(|value| !value.is_empty()).or_else(|| get("all_proxy").or_else(|| get("ALL_PROXY")));
    let Some(proxy) = proxy.filter(|value| !value.is_empty()) else { return Ok(None) };
    let (scheme, address) = proxy.split_once("://").unwrap_or(("http", &proxy));
    let scheme = match scheme.to_ascii_lowercase().as_str() {
        "socks5h" => "socks5h",
        "socks5" => "socks5",
        "socks4a" => "socks4a",
        "socks4" | "socks" => "socks4",
        _ => "http",
    };
    let authority = address.split('/').next().unwrap_or_default().rsplit('@').next().unwrap_or_default();
    let explicit_port = if authority.starts_with('[') {
        authority.split_once(']').is_some_and(|(_, rest)| rest.starts_with(':'))
    } else {
        authority.contains(':')
    };
    let mut endpoint = reqwest::Url::parse(&format!("{scheme}://{address}"))
        .map_err(|error| HttpError::Transfer(error.to_string()))?;
    if !explicit_port {
        endpoint.set_port(Some(1080)).map_err(|()| HttpError::Transfer("invalid proxy port".into()))?;
    }
    Ok(Some(endpoint))
}

/// This curl build uses whole-label, case-insensitive suffix matching, not CIDR/port/glob extensions.
#[cfg(not(target_arch = "wasm32"))]
fn curl_bypass(host: &str, list: &str) -> bool {
    if list == "*" {
        return true;
    }
    let host = host.split(':').next().unwrap_or(host);
    list.split([',', ' ']).filter(|part| !part.is_empty()).any(|part| {
        let part = part.strip_prefix('.').unwrap_or(part);
        host.len() >= part.len()
            && host[host.len() - part.len()..].eq_ignore_ascii_case(part)
            && (host.len() == part.len() || host.as_bytes()[host.len() - part.len() - 1] == b'.')
    })
}

#[cfg(not(target_arch = "wasm32"))]
fn limiter(rate: Option<u64>) -> Option<async_speed_limit::Limiter> {
    rate.filter(|&rate| rate != 0).map(|rate| async_speed_limit::Limiter::new(rate as f64))
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Default)]
struct ByteProgress {
    sent: AtomicU64,
    received: AtomicU64,
}

#[cfg(not(target_arch = "wasm32"))]
async fn curl_request(request: CurlRequest) -> Result<HttpResponse, HttpError> {
    let progress = Arc::new(ByteProgress::default());
    let options = request.options;
    let transfer = curl_exchange(request, Arc::clone(&progress));
    let monitored = async {
        tokio::pin!(transfer);
        let started = Instant::now();
        let mut below_since = started;
        // curl keeps six once-per-second observations: a five-second moving speed, or all elapsed time at startup.
        let mut samples = VecDeque::with_capacity(6);
        samples.push_back((started, 0u64));
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                answer = &mut transfer => return answer,
                _ = tick.tick() => {
                    let Some(rule) = options.low_speed.filter(|rule| rule.bytes_per_second != 0 && !rule.time.is_zero()) else { continue };
                    let now = Instant::now();
                    let count = progress.sent.load(Ordering::Relaxed).max(progress.received.load(Ordering::Relaxed));
                    if samples.len() == 6 { samples.pop_front(); }
                    let (then, previous) = samples.front().copied().unwrap_or((started, 0));
                    let seconds = now.duration_since(then).as_secs_f64();
                    let speed = if seconds > 0.0 { count.saturating_sub(previous) as f64 / seconds } else { 0.0 };
                    samples.push_back((now, count));
                    if speed >= rule.bytes_per_second as f64 {
                        below_since = now;
                    } else if now.duration_since(below_since) >= rule.time {
                        return Err(HttpError::Timeout);
                    }
                }
            }
        }
    };
    match options.total_timeout.filter(|timeout| !timeout.is_zero()) {
        Some(timeout) => tokio::time::timeout(timeout, monitored).await.map_err(|_| HttpError::Timeout)?,
        None => monitored.await,
    }
}

#[cfg(not(target_arch = "wasm32"))]
async fn curl_exchange(request: CurlRequest, progress: Arc<ByteProgress>) -> Result<HttpResponse, HttpError> {
    let mut url = reqwest::Url::parse(&request.url).map_err(|error| HttpError::Transfer(error.to_string()))?;
    if url.scheme() != "http" {
        return Err(HttpError::Transfer("ABaaS only supports HTTP".into()));
    }
    let mut builder = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).http1_only();
    if !request.options.connect_timeout.is_zero() {
        builder = builder.connect_timeout(request.options.connect_timeout);
    }
    if request.options.proxy == ProxyPolicy::CurlEnvironment {
        // DNS redirect wrappers keep the logical authority in Host. Bypass checks and proxy absolute-form URLs
        // must use that authority; only a direct connection uses the rewritten address/startup port.
        let logical_url = request
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("Host"))
            .map(|(_, host)| {
                let mut logical = reqwest::Url::parse(&format!("http://{host}"))
                    .map_err(|error| HttpError::Transfer(error.to_string()))?;
                logical.set_path(url.path());
                logical.set_query(url.query());
                Ok::<_, HttpError>(logical)
            })
            .transpose()?;
        if let Some(proxy) = curl_proxy_url(logical_url.as_ref().unwrap_or(&url), |key| std::env::var(key).ok())? {
            builder = builder.proxy(reqwest::Proxy::all(proxy).map_err(curl_error)?);
            if let Some(logical) = logical_url {
                url = logical;
            }
        }
    }
    let client = builder.build().map_err(curl_error)?;
    let method = match request.method {
        Method::Get => reqwest::Method::GET,
        Method::Post => reqwest::Method::POST,
        Method::Put => reqwest::Method::PUT,
    };
    let body_len = request.body.len();
    let mut outgoing = client.request(method, url);
    for (name, value) in request.headers {
        outgoing = outgoing.header(name, value);
    }
    // A streaming body otherwise becomes chunked; POSTFIELDS has an explicit Content-Length.
    outgoing = outgoing.header(reqwest::header::CONTENT_LENGTH, body_len).header(reqwest::header::ACCEPT, "*/*");
    let upload_progress = Arc::clone(&progress);
    let upload = (bytes::Bytes::from(request.body), limiter(request.options.max_send_speed), upload_progress);
    let stream = futures_util::stream::unfold(upload, |(mut bytes, cap, progress)| async move {
        if bytes.is_empty() {
            return None;
        }
        let chunk = bytes.split_to(bytes.len().min(16_384));
        if let Some(cap) = &cap {
            cap.consume(chunk.len()).await;
        }
        progress.sent.fetch_add(chunk.len() as u64, Ordering::Relaxed);
        Some((Ok::<_, std::io::Error>(chunk), (bytes, cap, progress)))
    });
    let mut response = outgoing.body(reqwest::Body::wrap_stream(stream)).send().await.map_err(curl_error)?;
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str().to_owned(), String::from_utf8_lossy(value.as_bytes()).into_owned()))
        .collect();
    let cap = limiter(request.options.max_receive_speed);
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(curl_error)? {
        // Pace consumption so the network stack's backpressure bounds receive-ahead rather than buffering the response.
        for part in chunk.chunks(16_384) {
            if let Some(cap) = &cap {
                cap.consume(part.len()).await;
            }
            progress.received.fetch_add(part.len() as u64, Ordering::Relaxed);
            body.extend_from_slice(part);
        }
    }
    Ok(HttpResponse { status, headers, body })
}

#[cfg(not(target_arch = "wasm32"))]
fn curl_error(error: reqwest::Error) -> HttpError {
    if error.is_timeout() {
        HttpError::Timeout
    } else if error.is_connect() {
        HttpError::Connect
    } else {
        HttpError::Transfer(error.to_string())
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    type ProxyCase<'a> = (&'a [(&'a str, &'a str)], Option<&'a str>);

    #[test]
    fn curl_environment_selects_the_destination_with_original_precedence_and_bypass_rules() {
        let url = reqwest::Url::parse("http://SDEY.amlog.sys-all.net/api/polling").unwrap();
        let cases: &[ProxyCase<'_>] = &[
            (&[("http_proxy", "lower:3128"), ("all_proxy", "fallback:8080")], Some("http://lower:3128/")),
            (&[("HTTP_PROXY", "upper:3128"), ("ALL_PROXY", "fallback:8080")], Some("http://fallback:8080/")),
            (&[("http_proxy", ""), ("all_proxy", "fallback")], Some("http://fallback:1080/")),
            (&[("all_proxy", ""), ("ALL_PROXY", "fallback:8080")], None),
            (&[("http_proxy", "lower:3128"), ("no_proxy", ""), ("NO_PROXY", "*")], Some("http://lower:3128/")),
            (&[("http_proxy", "lower:3128"), ("no_proxy", "localhost, .SYS-ALL.NET")], None),
            (&[("http_proxy", "lower:3128"), ("NO_PROXY", "*")], None),
            (&[("http_proxy", "lower:3128"), ("no_proxy", "all.net")], Some("http://lower:3128/")),
            (&[("http_proxy", "lower:3128"), ("no_proxy", "sys-all.net:80")], Some("http://lower:3128/")),
            (&[("http_proxy", "socks5h://socks")], Some("socks5h://socks:1080")),
        ];
        for (environment, expected) in cases {
            let selected = curl_proxy_url(&url, |key| {
                environment.iter().find(|(name, _)| *name == key).map(|(_, value)| (*value).into())
            })
            .unwrap();
            assert_eq!(selected.as_ref().map(reqwest::Url::as_str), *expected, "{environment:?}");
        }
    }
}
