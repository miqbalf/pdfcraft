//! Fetching validation data for long-term validation: CRLs and issuer certificates by `GET`, OCSP
//! answers by `POST`, from the addresses in the certificates of the seal's and the timestamp
//! authority's chains. Revocation data is signed, so plain http is taken (most CRL and OCSP
//! servers serve only that). Every answer is checked by the engine before it is used.

use std::time::{Duration, Instant};

use pdfcraft_engine::esign::Fetch;

/// One fetch, connect included.
pub const TIMEOUT: Duration = Duration::from_secs(10);
/// The largest answer taken (CRLs of public CAs stay far below this).
pub const MAX_ANSWER: u64 = 5 * 1024 * 1024;
/// All fetches of one extension together, so a seal call stays well inside the host's 180 s.
pub const BUDGET: Duration = Duration::from_secs(60);

pub struct HttpFetch {
    agent: ureq::Agent,
    deadline: Instant,
}

impl HttpFetch {
    pub fn new() -> Self {
        let tls = ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build();
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_global(Some(TIMEOUT))
            .http_status_as_error(false)
            .max_redirects(2)
            .build()
            .new_agent();
        HttpFetch { agent, deadline: Instant::now() + BUDGET }
    }
}

fn body(mut reply: ureq::http::Response<ureq::Body>) -> Option<Vec<u8>> {
    if reply.status().as_u16() != 200 {
        return None;
    }
    let bytes = reply.body_mut().with_config().limit(MAX_ANSWER + 1).read_to_vec().ok()?;
    (bytes.len() as u64 <= MAX_ANSWER && !bytes.is_empty()).then_some(bytes)
}

impl Fetch for HttpFetch {
    fn get(&self, url: &str) -> Option<Vec<u8>> {
        if Instant::now() >= self.deadline {
            return None;
        }
        body(self.agent.get(url).call().ok()?)
    }

    fn ocsp(&self, url: &str, request: &[u8]) -> Option<Vec<u8>> {
        if Instant::now() >= self.deadline {
            return None;
        }
        body(
            self.agent
                .post(url)
                .header("Content-Type", "application/ocsp-request")
                .header("Accept", "application/ocsp-response")
                .send(request)
                .ok()?,
        )
    }
}
