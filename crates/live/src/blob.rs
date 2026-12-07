//! The live blob store (PL1 §1 and §3): page content packages larger than
//! [`pdfcraft_organize::pagepack::MAX_INLINE_BYTES`] travel through craft_office's per-room store
//! (lane K3) instead of the replica.
//!
//! [`BlobClient`] is the host's side: it starts an upload or a download and answers later
//! through [`BlobClient::poll`], so the browser (fetch, which is asynchronous) and the desktop app
//! (a thread per request) share one interface and the pump never blocks.
//!
//! - [`MemBlobs`]: an in-memory store for tests, with failures and delays on demand.
//! - `HttpBlobs` (desktop, feature `blob-http`) and `WebBlobs` (browser builds): K3's routes,
//!   `PUT {base}/{room}` and `GET {base}/{room}/{sha256}`, with `Authorization: Craft <ticket>`.
//!   The ticket is never logged.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

/// `Send` where the host needs it (native); nothing in a browser, whose fetch is not `Send`.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSend: Send {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send> MaybeSend for T {}
/// `Send` where the host needs it (native); nothing in a browser, whose fetch is not `Send`.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}
#[cfg(target_arch = "wasm32")]
impl<T> MaybeSend for T {}

/// Why a blob request failed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BlobError {
    /// The store has no such blob (404).
    NotFound,
    /// The room's grant ended or changed (409 `not_live`): a new ticket is needed.
    NotLive,
    /// Refused for good: too large, the grant is full, read-only, wrong room (413, 403).
    Refused(String),
    /// Worth another try: the network, a rate limit, a server error.
    Failed(String),
}

impl std::fmt::Display for BlobError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BlobError::NotFound => f.write_str("the blob is not in the store"),
            BlobError::NotLive => f.write_str("the live session's store is gone"),
            BlobError::Refused(why) => write!(f, "the store refused it: {why}"),
            BlobError::Failed(why) => write!(f, "the store did not answer: {why}"),
        }
    }
}

impl BlobError {
    /// Whether trying again may help.
    #[must_use]
    pub fn retry(&self) -> bool {
        matches!(self, BlobError::Failed(_) | BlobError::NotFound)
    }
}

/// A finished request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlobDone {
    /// The upload of the blob named `sha256` (the client's own hash of the bytes). On success the
    /// store's hash matched it.
    Put { sha256: String, result: Result<(), BlobError> },
    /// The download of `sha256`: the bytes as the store sent them (checked by the caller).
    Got { sha256: String, result: Result<Vec<u8>, BlobError> },
}

/// The host's blob store client: `put(bytes) -> sha` and `get(sha) -> bytes`, started now and
/// answered by [`poll`](Self::poll).
pub trait BlobClient: MaybeSend {
    /// Start uploading `bytes`, named `sha256` (its SHA-256 in lowercase hex).
    fn put(&mut self, sha256: &str, bytes: Arc<Vec<u8>>);
    /// Start downloading `sha256`.
    fn get(&mut self, sha256: &str);
    /// The requests finished since the last call.
    fn poll(&mut self) -> Vec<BlobDone>;
    /// A fresh ticket for the same room (tickets last 600 s).
    fn set_ticket(&mut self, _ticket: &str) {}
}

/// The store's answer to a PUT: `{"sha256": ..., "size": ...}`.
#[cfg(any(test, feature = "blob-http", target_arch = "wasm32"))]
fn check_put(sha256: &str, size: usize, body: &[u8]) -> Result<(), BlobError> {
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|e| BlobError::Failed(format!("an unreadable answer: {e}")))?;
    let got = v.get("sha256").and_then(serde_json::Value::as_str).unwrap_or_default();
    let n = v.get("size").and_then(serde_json::Value::as_u64).unwrap_or(u64::MAX);
    if got != sha256 || usize::try_from(n).ok() != Some(size) {
        return Err(BlobError::Refused("the store named the blob differently".into()));
    }
    Ok(())
}

/// A status and the `error` code of K3's JSON error body, as a [`BlobError`].
#[cfg(any(test, feature = "blob-http", target_arch = "wasm32"))]
fn status_error(status: u16, body: &[u8]) -> BlobError {
    let code = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("error").and_then(serde_json::Value::as_str).map(str::to_owned))
        .unwrap_or_default();
    match status {
        404 => BlobError::NotFound,
        409 => BlobError::NotLive,
        // The routes never redirect; one is not followed (the ticket stays on this host).
        300..=399 => BlobError::Refused(format!("redirect (status {status})")),
        401 | 403 | 413 => BlobError::Refused(if code.is_empty() { format!("status {status}") } else { code }),
        _ => BlobError::Failed(if code.is_empty() { format!("status {status}") } else { code }),
    }
}

/// The routes of one room: `{base}/{room}` and `{base}/{room}/{sha256}`.
#[derive(Clone)]
pub struct BlobRoutes {
    base: String,
    room: String,
    ticket: String,
}

impl std::fmt::Debug for BlobRoutes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the ticket.
        f.debug_struct("BlobRoutes").field("base", &self.base).field("room", &self.room).finish_non_exhaustive()
    }
}

impl BlobRoutes {
    /// `base` is the app's blob route without a trailing slash, for example
    /// `https://cloud.example/index.php/apps/craft_office/live/blob`; `room` the ticket's room.
    #[must_use]
    pub fn new(base: &str, room: &str, ticket: &str) -> BlobRoutes {
        BlobRoutes { base: base.trim_end_matches('/').to_owned(), room: room.to_owned(), ticket: ticket.to_owned() }
    }

    #[must_use]
    pub fn put_url(&self) -> String {
        format!("{}/{}", self.base, self.room)
    }

    #[must_use]
    pub fn get_url(&self, sha256: &str) -> String {
        format!("{}/{}/{}", self.base, self.room, sha256)
    }

    #[must_use]
    pub fn auth(&self) -> String {
        format!("Craft {}", self.ticket)
    }
}

/// Whether `s` is a SHA-256 name (64 lowercase hex digits).
#[must_use]
pub fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

// ── in memory (tests) ─────────────────────────────────────────────────────────────────────────

#[derive(Default)]
struct MemStore {
    blobs: HashMap<String, Vec<u8>>,
    /// Downloads to fail before one succeeds.
    fail_gets: usize,
    /// Uploads to fail before one succeeds.
    fail_puts: usize,
    /// Requests are held (not answered) while set.
    hold: bool,
    puts: usize,
    gets: usize,
}

/// An in-memory blob store shared by every client made from it (a test's craft_office).
#[derive(Clone, Default)]
pub struct MemBlobs(Arc<Mutex<MemStore>>);

/// One peer's client of a [`MemBlobs`].
pub struct MemBlobClient {
    store: MemBlobs,
    waiting: Vec<(String, Option<Arc<Vec<u8>>>)>,
}

impl MemBlobs {
    #[must_use]
    pub fn new() -> MemBlobs {
        MemBlobs::default()
    }

    fn with<R>(&self, f: impl FnOnce(&mut MemStore) -> R) -> R {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    #[must_use]
    pub fn client(&self) -> MemBlobClient {
        MemBlobClient { store: self.clone(), waiting: Vec::new() }
    }

    /// Fail the next `n` downloads.
    pub fn fail_gets(&self, n: usize) {
        self.with(|s| s.fail_gets = n);
    }

    /// Fail the next `n` uploads.
    pub fn fail_puts(&self, n: usize) {
        self.with(|s| s.fail_puts = n);
    }

    /// Hold every answer while `hold` is set.
    pub fn hold(&self, hold: bool) {
        self.with(|s| s.hold = hold);
    }

    /// (uploads, downloads) answered so far.
    #[must_use]
    pub fn counts(&self) -> (usize, usize) {
        self.with(|s| (s.puts, s.gets))
    }

    #[must_use]
    pub fn contains(&self, sha256: &str) -> bool {
        self.with(|s| s.blobs.contains_key(sha256))
    }

    /// Whether any stored blob holds `needle` (tests: a secret must never reach the store).
    #[must_use]
    pub fn any_contains(&self, needle: &[u8]) -> bool {
        self.with(|s| s.blobs.values().any(|b| !needle.is_empty() && b.windows(needle.len()).any(|w| w == needle)))
    }
}

impl BlobClient for MemBlobClient {
    fn put(&mut self, sha256: &str, bytes: Arc<Vec<u8>>) {
        self.waiting.push((sha256.to_owned(), Some(bytes)));
    }

    fn get(&mut self, sha256: &str) {
        self.waiting.push((sha256.to_owned(), None));
    }

    fn poll(&mut self) -> Vec<BlobDone> {
        if self.store.with(|s| s.hold) {
            return Vec::new();
        }
        let waiting = std::mem::take(&mut self.waiting);
        self.store.with(|s| {
            waiting
                .into_iter()
                .map(|(sha256, bytes)| match bytes {
                    Some(b) => {
                        s.puts += 1;
                        let result = if s.fail_puts > 0 {
                            s.fail_puts -= 1;
                            Err(BlobError::Failed("the test store failed the upload".into()))
                        } else if pdfcraft_organize::pagepack::sha256_hex(&b) != sha256 {
                            Err(BlobError::Refused("the store named the blob differently".into()))
                        } else {
                            s.blobs.insert(sha256.clone(), b.to_vec());
                            Ok(())
                        };
                        BlobDone::Put { sha256, result }
                    }
                    None => {
                        s.gets += 1;
                        let result = if s.fail_gets > 0 {
                            s.fail_gets -= 1;
                            Err(BlobError::Failed("the test store failed the download".into()))
                        } else {
                            s.blobs.get(&sha256).cloned().ok_or(BlobError::NotFound)
                        };
                        BlobDone::Got { sha256, result }
                    }
                })
                .collect()
        })
    }
}

// ── desktop: K3's routes over native HTTP ─────────────────────────────────────────────────────

#[cfg(all(not(target_arch = "wasm32"), feature = "blob-http"))]
pub use native::HttpBlobs;

#[cfg(all(not(target_arch = "wasm32"), feature = "blob-http"))]
mod native {
    use std::io::Read;
    use std::sync::{Arc, Mutex, PoisonError};

    use super::{BlobClient, BlobDone, BlobError, BlobRoutes, check_put, status_error};

    /// The largest body read back (K3's default `live_blob_max_mb` and the package cap).
    const MAX_BODY: u64 = pdfcraft_organize::pagepack::MAX_PACKAGE_BYTES as u64 + 1;

    /// K3's routes over native HTTP, one thread per request.
    pub struct HttpBlobs {
        routes: Arc<Mutex<BlobRoutes>>,
        agent: ureq::Agent,
        done: Arc<Mutex<Vec<BlobDone>>>,
    }

    impl HttpBlobs {
        #[must_use]
        pub fn new(routes: BlobRoutes) -> HttpBlobs {
            // K3's routes never redirect, and every request carries the ticket: a redirect is an
            // answer (3xx, refused), never followed to another host. TLS is checked against the
            // system's roots (`platform-verifier`, the feature the workspace's ureq already has).
            let tls = ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build();
            let config = ureq::Agent::config_builder()
                .tls_config(tls)
                .http_status_as_error(false)
                .max_redirects(0)
                .max_redirects_will_error(false)
                .timeout_global(Some(std::time::Duration::from_secs(120)))
                .build();
            HttpBlobs { routes: Arc::new(Mutex::new(routes)), agent: config.into(), done: Arc::default() }
        }

        fn spawn(&self, job: impl FnOnce(&ureq::Agent, &BlobRoutes) -> BlobDone + Send + 'static) {
            let (agent, routes, done) = (self.agent.clone(), self.routes.clone(), self.done.clone());
            std::thread::spawn(move || {
                let routes = routes.lock().unwrap_or_else(PoisonError::into_inner).clone();
                let out = job(&agent, &routes);
                done.lock().unwrap_or_else(PoisonError::into_inner).push(out);
            });
        }
    }

    fn body(resp: &mut ureq::http::Response<ureq::Body>) -> Result<Vec<u8>, BlobError> {
        let mut out = Vec::new();
        resp.body_mut().as_reader().take(MAX_BODY).read_to_end(&mut out).map_err(|e| BlobError::Failed(e.to_string()))?;
        Ok(out)
    }

    impl BlobClient for HttpBlobs {
        fn put(&mut self, sha256: &str, bytes: Arc<Vec<u8>>) {
            let sha256 = sha256.to_owned();
            self.spawn(move |agent, routes| {
                let result = (|| {
                    let mut resp = agent
                        .put(&routes.put_url())
                        .header("Authorization", &routes.auth())
                        .header("Content-Type", "application/octet-stream")
                        .send(&bytes[..])
                        .map_err(|e| BlobError::Failed(e.to_string()))?;
                    let status = resp.status().as_u16();
                    let b = body(&mut resp)?;
                    if status == 200 || status == 201 { check_put(&sha256, bytes.len(), &b) } else { Err(status_error(status, &b)) }
                })();
                BlobDone::Put { sha256, result }
            });
        }

        fn get(&mut self, sha256: &str) {
            let sha256 = sha256.to_owned();
            self.spawn(move |agent, routes| {
                let result = (|| {
                    let mut resp = agent
                        .get(&routes.get_url(&sha256))
                        .header("Authorization", &routes.auth())
                        .call()
                        .map_err(|e| BlobError::Failed(e.to_string()))?;
                    let status = resp.status().as_u16();
                    let b = body(&mut resp)?;
                    if status == 200 { Ok(b) } else { Err(status_error(status, &b)) }
                })();
                BlobDone::Got { sha256, result }
            });
        }

        fn poll(&mut self) -> Vec<BlobDone> {
            std::mem::take(&mut *self.done.lock().unwrap_or_else(PoisonError::into_inner))
        }

        fn set_ticket(&mut self, ticket: &str) {
            let mut r = self.routes.lock().unwrap_or_else(PoisonError::into_inner);
            *r = BlobRoutes::new(&r.base, &r.room, ticket);
        }
    }
}

// ── browser: K3's routes over the page's fetch ────────────────────────────────────────────────

#[cfg(target_arch = "wasm32")]
pub use web::WebBlobs;

#[cfg(target_arch = "wasm32")]
mod web {
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::Arc;

    use wasm_bindgen::{JsCast, JsValue};
    use wasm_bindgen_futures::JsFuture;

    use super::{BlobClient, BlobDone, BlobError, BlobRoutes, check_put, status_error};

    /// K3's routes over the page's `fetch`.
    pub struct WebBlobs {
        routes: Rc<RefCell<BlobRoutes>>,
        done: Rc<RefCell<Vec<BlobDone>>>,
    }

    impl WebBlobs {
        #[must_use]
        pub fn new(routes: BlobRoutes) -> WebBlobs {
            WebBlobs { routes: Rc::new(RefCell::new(routes)), done: Rc::default() }
        }
    }

    fn js_err(e: JsValue) -> BlobError {
        BlobError::Failed(e.as_string().unwrap_or_else(|| "fetch failed".to_owned()))
    }

    async fn send(url: String, auth: String, body: Option<Arc<Vec<u8>>>) -> Result<(u16, Vec<u8>), BlobError> {
        let init = web_sys::RequestInit::new();
        init.set_method(if body.is_some() { "PUT" } else { "GET" });
        init.set_credentials(web_sys::RequestCredentials::Omit);
        // The request carries the ticket: never follow a redirect with it (the fetch fails instead).
        init.set_redirect(web_sys::RequestRedirect::Error);
        let headers = web_sys::Headers::new().map_err(js_err)?;
        headers.set("Authorization", &auth).map_err(js_err)?;
        if let Some(b) = &body {
            headers.set("Content-Type", "application/octet-stream").map_err(js_err)?;
            let arr = js_sys::Uint8Array::from(&b[..]);
            init.set_body(&arr.into());
        }
        init.set_headers(&headers.into());
        let req = web_sys::Request::new_with_str_and_init(&url, &init).map_err(js_err)?;
        let window = web_sys::window().ok_or_else(|| BlobError::Failed("no window".into()))?;
        let resp: web_sys::Response = JsFuture::from(window.fetch_with_request(&req)).await.map_err(js_err)?.dyn_into().map_err(js_err)?;
        let status = resp.status();
        let buf = JsFuture::from(resp.array_buffer().map_err(js_err)?).await.map_err(js_err)?;
        Ok((status, js_sys::Uint8Array::new(&buf).to_vec()))
    }

    impl BlobClient for WebBlobs {
        fn put(&mut self, sha256: &str, bytes: Arc<Vec<u8>>) {
            let (sha256, routes, done) = (sha256.to_owned(), self.routes.borrow().clone(), self.done.clone());
            wasm_bindgen_futures::spawn_local(async move {
                let size = bytes.len();
                let result = match send(routes.put_url(), routes.auth(), Some(bytes)).await {
                    Ok((200 | 201, b)) => check_put(&sha256, size, &b),
                    Ok((status, b)) => Err(status_error(status, &b)),
                    Err(e) => Err(e),
                };
                done.borrow_mut().push(BlobDone::Put { sha256, result });
            });
        }

        fn get(&mut self, sha256: &str) {
            let (sha256, routes, done) = (sha256.to_owned(), self.routes.borrow().clone(), self.done.clone());
            wasm_bindgen_futures::spawn_local(async move {
                let result = match send(routes.get_url(&sha256), routes.auth(), None).await {
                    Ok((200, b)) => Ok(b),
                    Ok((status, b)) => Err(status_error(status, &b)),
                    Err(e) => Err(e),
                };
                done.borrow_mut().push(BlobDone::Got { sha256, result });
            });
        }

        fn poll(&mut self) -> Vec<BlobDone> {
            std::mem::take(&mut *self.done.borrow_mut())
        }

        fn set_ticket(&mut self, ticket: &str) {
            let r = self.routes.borrow().clone();
            *self.routes.borrow_mut() = BlobRoutes::new(&r.base, &r.room, ticket);
        }
    }
}

// ── base64 (inline packages in snapshots) ─────────────────────────────────────────────────────

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding.
#[must_use]
pub(crate) fn b64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= c.len() {
                out.push(char::from(B64[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Standard base64 with padding; `None` for anything else.
#[must_use]
pub(crate) fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    if !s.len().is_multiple_of(4) {
        return None;
    }
    let val = |b: u8| -> Option<u32> {
        Some(u32::from(match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        }))
    };
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let quads = s.len() / 4;
    for (q, c) in s.chunks(4).enumerate() {
        let pad = if q + 1 == quads { c.iter().rev().take_while(|b| **b == b'=').count() } else { 0 };
        if pad > 2 {
            return None;
        }
        let mut n = 0u32;
        for (i, b) in c.iter().enumerate() {
            n = (n << 6) | if i >= 4 - pad { 0 } else { val(*b)? };
        }
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&bytes[..3 - pad]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn base64_round_trips_and_refuses_junk() {
        for n in 0..70usize {
            let bytes: Vec<u8> = (0..n).map(|i| (i * 37 % 256) as u8).collect();
            let s = b64_encode(&bytes);
            assert_eq!(b64_decode(&s).as_deref(), Some(&bytes[..]), "{n}");
        }
        assert_eq!(b64_encode(b"Man"), "TWFu");
        assert_eq!(b64_encode(b"Ma"), "TWE=");
        for bad in ["A", "AB=C", "A===", "*AAA", "TWE=TWFu"] {
            assert_eq!(b64_decode(bad), None, "{bad}");
        }
    }

    #[test]
    fn k3_errors_map_to_blob_errors_and_routes_hide_the_ticket() {
        assert_eq!(status_error(404, br#"{"error":"not_found"}"#), BlobError::NotFound);
        assert_eq!(status_error(409, br#"{"error":"not_live"}"#), BlobError::NotLive);
        assert_eq!(status_error(413, br#"{"error":"grant_full"}"#), BlobError::Refused("grant_full".into()));
        assert!(status_error(429, br#"{"error":"rate_limited"}"#).retry());
        assert!(!status_error(403, b"").retry());
        let r = BlobRoutes::new("https://x/apps/craft_office/live/blob/", "i:12:3", "SECRET");
        assert_eq!(r.put_url(), "https://x/apps/craft_office/live/blob/i:12:3");
        assert_eq!(r.get_url("ab"), "https://x/apps/craft_office/live/blob/i:12:3/ab");
        assert!(!format!("{r:?}").contains("SECRET"));
        let sha = "a".repeat(64);
        assert_eq!(check_put(&sha, 3, format!(r#"{{"sha256":"{sha}","size":3}}"#).as_bytes()), Ok(()));
        assert!(check_put(&sha, 4, format!(r#"{{"sha256":"{sha}","size":3}}"#).as_bytes()).is_err());
    }
}
