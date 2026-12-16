//! Fetching validation data for long-term validation: CRLs and issuer certificates by `GET`, OCSP
//! answers by `POST`, from the addresses in the certificates of the seal's and the timestamp
//! authority's chains. Revocation data is signed, so plain http is taken (most CRL and OCSP
//! servers serve only that). Every answer is checked by the engine before it is used.
//!
//! The addresses come from certificates, and a certificate can name any host, the worker's own
//! network included. So no redirect is followed, and a host is resolved once, here: an address
//! inside a private, loopback, link-local (cloud metadata), shared (CGNAT), unique-local,
//! unspecified, broadcast or multicast range is refused, and the connection goes to an address
//! that was checked, never to a second lookup. `--allow-private-fetch` (tests and closed
//! networks only) lifts the address check; redirects stay off. No proxy is used, so the address
//! checked is the address connected to.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use pdfcraft_engine::esign::Fetch;
use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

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

/// Whether a certificate's address may never reach `ip`: anything but a public unicast address.
/// An IPv4 address inside IPv6 (mapped, compatible or NAT64 `64:ff9b::/96`) is judged as the
/// IPv4 address it carries.
pub fn forbidden(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => forbidden_v4(v4),
        IpAddr::V6(v6) => forbidden_v6(v6),
    }
}

fn forbidden_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    ip.is_unspecified()
        || a == 0 // "this network", 0.0.0.0/8
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local() // 169.254.0.0/16, the cloud metadata service included
        || (a == 100 && (64..128).contains(&b)) // shared address space (CGNAT), 100.64.0.0/10
        || ip.is_multicast()
        || ip.is_broadcast()
        || a >= 240 // reserved, 240.0.0.0/4
}

fn forbidden_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    if let Some(v4) = ip.to_ipv4_mapped() {
        return forbidden_v4(v4);
    }
    // IPv4-compatible (::a.b.c.d, deprecated) and NAT64 (64:ff9b::/96): the IPv4 address inside.
    let embedded = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
    if s[..6] == [0; 6] && !ip.is_unspecified() && !ip.is_loopback() {
        return forbidden_v4(embedded);
    }
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return forbidden_v4(embedded);
    }
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00 // unique local, fc00::/7
        || (s[0] & 0xffc0) == 0xfe80 // link-local, fe80::/10
        || (s[0] & 0xffc0) == 0xfec0 // site-local (deprecated), fec0::/10
}

/// Resolves as ureq does, then keeps only the addresses [`forbidden`] allows (all of them with
/// `allow_private`). ureq connects to what this returns, so the address checked is the one used.
#[derive(Debug)]
struct VettedResolver {
    inner: DefaultResolver,
    allow_private: bool,
}

impl Resolver for VettedResolver {
    fn resolve(&self, uri: &Uri, config: &Config, timeout: NextTimeout) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let all = self.inner.resolve(uri, config, timeout)?;
        let mut kept = self.empty();
        for addr in all.iter().filter(|a: &&SocketAddr| self.allow_private || !forbidden(a.ip())) {
            kept.push(*addr);
        }
        if kept.is_empty() { Err(ureq::Error::HostNotFound) } else { Ok(kept) }
    }
}

impl HttpFetch {
    /// `allow_private`: also reach private and loopback addresses (`--allow-private-fetch`).
    pub fn new(allow_private: bool) -> Self {
        let tls = ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build();
        let config = ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_global(Some(TIMEOUT))
            .http_status_as_error(false)
            // A redirect could lead anywhere the certificate's own address could not; it is
            // answered as what it is, not 200, so it counts as no answer.
            .max_redirects(0)
            // The address vetted must be the one connected to, not a proxy's.
            .proxy(None)
            .build();
        let resolver = VettedResolver { inner: DefaultResolver::default(), allow_private };
        let agent = ureq::Agent::with_parts(config, DefaultConnector::new(), resolver);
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

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{IpAddr, TcpListener};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// A server on 127.0.0.1 that answers every connection with `reply` and counts them.
    fn server(reply: impl Fn(u16) -> String + Send + 'static) -> (u16, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("addr").port();
        let hits = Arc::new(AtomicUsize::new(0));
        let counted = hits.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                counted.fetch_add(1, Ordering::SeqCst);
                let mut seen = Vec::new();
                let mut buf = [0u8; 1024];
                while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => seen.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = s.write_all(reply(port).as_bytes());
            }
        });
        (port, hits)
    }

    fn ok_reply(_: u16) -> String {
        "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nCRL".into()
    }

    #[test]
    fn internal_and_special_addresses_are_forbidden() {
        for a in [
            "127.0.0.1",
            "127.8.9.10",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "169.254.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.1",
            "239.255.255.250",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "64:ff9b::a9fe:a9fe",
        ] {
            let ip: IpAddr = a.parse().unwrap();
            assert!(forbidden(ip), "{a} must be refused");
        }
        for a in ["8.8.8.8", "1.1.1.1", "100.63.255.255", "100.128.0.1", "172.32.0.1", "192.169.0.1", "2606:4700::1111", "::ffff:8.8.8.8"] {
            let ip: IpAddr = a.parse().unwrap();
            assert!(!forbidden(ip), "{a} is a public address");
        }
    }

    #[test]
    fn loopback_is_refused_without_connecting_by_address_or_by_name() {
        let (port, hits) = server(ok_reply);
        let fetch = HttpFetch::new(false);
        assert_eq!(fetch.get(&format!("http://127.0.0.1:{port}/ca.crl")), None);
        assert_eq!(fetch.get(&format!("http://localhost:{port}/ca.crl")), None);
        assert_eq!(fetch.get(&format!("http://[::ffff:127.0.0.1]:{port}/ca.crl")), None);
        assert_eq!(fetch.ocsp(&format!("http://127.0.0.1:{port}/ocsp"), b"req"), None);
        assert_eq!(hits.load(Ordering::SeqCst), 0, "no connection was made");
    }

    #[test]
    fn link_local_metadata_is_refused() {
        let fetch = HttpFetch::new(false);
        let started = Instant::now();
        assert_eq!(fetch.get("http://169.254.169.254/latest/meta-data/"), None);
        // Refused before connecting, not after a connect timeout.
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
    }

    #[test]
    fn redirects_are_not_followed() {
        let (target, target_hits) = server(ok_reply);
        let (redirector, _) = server(move |_| {
            format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target}/ca.crl\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        });
        // Local servers only answer with the explicit opt-in.
        let fetch = HttpFetch::new(true);
        assert_eq!(fetch.get(&format!("http://127.0.0.1:{redirector}/moved")), None);
        assert_eq!(target_hits.load(Ordering::SeqCst), 0, "the redirect was not followed");
        // The opt-in does reach a local server directly.
        let (direct, _) = server(ok_reply);
        assert_eq!(fetch.get(&format!("http://127.0.0.1:{direct}/ca.crl")).as_deref(), Some(&b"CRL"[..]));
    }
}
