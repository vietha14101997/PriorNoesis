use priornoesis_core::secrets::{sanitize_text, SecretApiKey};
use priornoesis_judgment::JudgmentError;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DEFAULT_MAX_RESPONSE_BODY_BYTES: usize = 262_144;

pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

#[derive(Debug, Default)]
pub struct RealClock;

impl Clock for RealClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }
}

#[derive(Debug)]
pub struct MockClock {
    now_ms: AtomicU64,
}

impl MockClock {
    pub fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(initial_ms),
        }
    }

    pub fn advance_ms(&self, delta_ms: u64) {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }

    pub fn set_ms(&self, value_ms: u64) {
        self.now_ms.store(value_ms, Ordering::SeqCst);
    }
}

impl Default for MockClock {
    fn default() -> Self {
        Self::new(0)
    }
}

impl Clock for MockClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

#[derive(Debug)]
pub struct ClockAdvancingSleeper {
    pub clock: Arc<MockClock>,
    pub durations: Mutex<Vec<Duration>>,
}

impl ClockAdvancingSleeper {
    pub fn new(clock: Arc<MockClock>) -> Self {
        Self {
            clock,
            durations: Mutex::new(Vec::new()),
        }
    }
}

impl Sleeper for ClockAdvancingSleeper {
    fn sleep(&self, dur: Duration) {
        self.durations.lock().expect("lock").push(dur);
        let ms = dur.as_millis().min(u64::MAX as u128) as u64;
        self.clock.advance_ms(ms);
    }
}

#[derive(Debug)]
pub enum BoundedTransportError {
    OversizedBody { observed_bytes: u64, limit: usize },
    Other(JudgmentError),
}

impl From<JudgmentError> for BoundedTransportError {
    fn from(value: JudgmentError) -> Self {
        Self::Other(value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
}

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub url: String,
    pub body: Option<Vec<u8>>,
    pub extra_headers: BTreeMap<String, String>,
    pub timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

pub trait HttpTransport: Send + Sync {
    fn execute(
        &self,
        req: &HttpRequest,
        api_key: &SecretApiKey,
    ) -> Result<HttpResponse, JudgmentError>;

    fn execute_with_limits(
        &self,
        req: &HttpRequest,
        api_key: &SecretApiKey,
        max_response_bytes: usize,
    ) -> Result<HttpResponse, BoundedTransportError> {
        let resp = self.execute(req, api_key).map_err(BoundedTransportError::Other)?;
        if resp.body.len() > max_response_bytes {
            return Err(BoundedTransportError::OversizedBody {
                observed_bytes: resp.body.len() as u64,
                limit: max_response_bytes,
            });
        }
        Ok(resp)
    }
}

pub trait Sleeper: Send + Sync {
    fn sleep(&self, dur: Duration);
}

#[derive(Debug, Default)]
pub struct RealSleeper;

impl Sleeper for RealSleeper {
    fn sleep(&self, dur: Duration) {
        std::thread::sleep(dur);
    }
}

#[derive(Debug, Default)]
pub struct RecordingSleeper {
    pub durations: Mutex<Vec<Duration>>,
}

impl Sleeper for RecordingSleeper {
    fn sleep(&self, dur: Duration) {
        self.durations.lock().expect("lock").push(dur);
    }
}

pub struct ReqwestTransport {
    rt: tokio::runtime::Runtime,
    client: reqwest::Client,
}

impl ReqwestTransport {
    pub fn new() -> Result<Self, JudgmentError> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| JudgmentError::TransientError(format!("Failed to init tokio runtime: {e}")))?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|e| JudgmentError::TransientError(format!("Failed to init HTTP client: {e}")))?;
        Ok(Self { rt, client })
    }
}

impl HttpTransport for ReqwestTransport {
    fn execute(
        &self,
        req: &HttpRequest,
        api_key: &SecretApiKey,
    ) -> Result<HttpResponse, JudgmentError> {
        self.execute_with_limits(req, api_key, DEFAULT_MAX_RESPONSE_BODY_BYTES)
            .map_err(|e| match e {
                BoundedTransportError::OversizedBody {
                    observed_bytes,
                    limit,
                } => JudgmentError::TransientError(format!(
                    "HTTP response exceeded body byte ceiling ({observed_bytes} > {limit})"
                )),
                BoundedTransportError::Other(err) => err,
            })
    }

    fn execute_with_limits(
        &self,
        req: &HttpRequest,
        api_key: &SecretApiKey,
        max_response_bytes: usize,
    ) -> Result<HttpResponse, BoundedTransportError> {
        let secret = api_key.expose();
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(USER_AGENT, HeaderValue::from_static("jev-skill-client/2.0"));
        let auth_val = HeaderValue::from_str(&format!("Bearer {secret}"))
            .map_err(|_| JudgmentError::BadRequest("Invalid API key header characters".to_string()))?;
        headers.insert(AUTHORIZATION, auth_val);
        if req.body.is_some() {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        }
        for (k, v) in &req.extra_headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                headers.insert(hn, hv);
            }
        }

        let method = match req.method {
            HttpMethod::Get => reqwest::Method::GET,
            HttpMethod::Post => reqwest::Method::POST,
        };

        let mut builder = self
            .client
            .request(method, &req.url)
            .headers(headers)
            .timeout(req.timeout);
        if let Some(ref b) = req.body {
            builder = builder.body(b.clone());
        }

        self.rt.block_on(async move {
            let mut resp = builder.send().await.map_err(|e| {
                BoundedTransportError::Other(JudgmentError::TransientError(format!(
                    "Network/timeout error: {}",
                    sanitize_text(&e.to_string(), secret)
                )))
            })?;
            let status = resp.status().as_u16();
            let mut hdr_map = BTreeMap::new();
            for (k, v) in resp.headers() {
                if let Ok(vs) = v.to_str() {
                    hdr_map.insert(k.as_str().to_ascii_lowercase(), vs.to_string());
                }
            }
            let mut body = Vec::new();
            let mut observed_bytes: u64 = 0;
            while let Some(chunk) = resp.chunk().await.map_err(|e| {
                BoundedTransportError::Other(JudgmentError::TransientError(format!(
                    "Failed reading HTTP body: {}",
                    sanitize_text(&e.to_string(), secret)
                )))
            })? {
                observed_bytes = observed_bytes.saturating_add(chunk.len() as u64);
                if body.len().saturating_add(chunk.len()) > max_response_bytes {
                    return Err(BoundedTransportError::OversizedBody {
                        observed_bytes,
                        limit: max_response_bytes,
                    });
                }
                body.extend_from_slice(&chunk);
            }
            Ok(HttpResponse {
                status,
                headers: hdr_map,
                body,
            })
        })
    }
}

type MockHandler = Box<dyn FnMut(&HttpRequest) -> Result<HttpResponse, JudgmentError> + Send>;

#[derive(Default)]
pub struct MockTransport {
    handlers: Mutex<Vec<MockHandler>>,
    pub recorded_requests: Arc<Mutex<Vec<HttpRequest>>>,
}

impl MockTransport {
    pub fn push_response(&self, resp: Result<HttpResponse, JudgmentError>) {
        let mut opt = Some(resp);
        self.handlers.lock().expect("lock").push(Box::new(move |_| {
            opt.take().unwrap_or_else(|| {
                Err(JudgmentError::TransientError(
                    "MockTransport exhausted".to_string(),
                ))
            })
        }));
    }

    pub fn push_handler<F>(&self, handler: F)
    where
        F: FnMut(&HttpRequest) -> Result<HttpResponse, JudgmentError> + Send + 'static,
    {
        self.handlers.lock().expect("lock").push(Box::new(handler));
    }

    pub fn call_count(&self) -> usize {
        self.recorded_requests.lock().expect("lock").len()
    }
}

impl HttpTransport for MockTransport {
    fn execute(
        &self,
        req: &HttpRequest,
        _api_key: &SecretApiKey,
    ) -> Result<HttpResponse, JudgmentError> {
        self.recorded_requests.lock().expect("lock").push(req.clone());
        let mut guard = self.handlers.lock().expect("lock");
        if guard.is_empty() {
            return Err(JudgmentError::TransientError(
                "MockTransport unexpected HTTP call (no queued responses)".to_string(),
            ));
        }
        let mut handler = guard.remove(0);
        drop(guard);
        handler(req)
    }
}
