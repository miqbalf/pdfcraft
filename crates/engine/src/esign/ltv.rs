//! Long-term validation for a sealed request (PAdES B-LT, then B-LTA): after the locking final
//! seal, the validation data every signature needs goes into the document security store, an
//! archive document timestamp covers the whole file, and the timestamp's own validation data
//! follows it.
//!
//! The evidence is collected for the signatures this instance made only ([`own_fields`]): the
//! seals whose signer chains to the seal's root, their timestamp tokens, and the archive
//! timestamp. A signature dictionary the requester's file brought along is never read, so no
//! address it names is fetched.
//!
//! The evidence: every certificate those signatures carry (the seal's chain, each timestamp
//! token's chain, completed from the host's CA bundle or through the AIA "CA Issuers" address
//! when a token lacks an issuer),
//! and for every certificate but a root (self-signed, or a CA certificate whose issuer cannot be
//! had, such as a cross-signed root), revocation data that was checked here first: the
//! instance CA's CRL (given by the host) for certificates it issued, else the CRL from the
//! certificate's distribution point, else an OCSP answer from its AIA responder. A revoked
//! certificate refuses the extension; evidence that cannot be had or does not verify makes it
//! fail with a code the host retries on. Nothing here opens a socket or reads a file: [`Fetch`]
//! and the CA bundle ([`Ltv::issuers`]) are the caller's.
//!
//! A certificate's issuer is looked for among the certificates the signatures carry, then in the
//! host's CA bundle (a root found there goes into the store, and the certificate it issued gets
//! its revocation checked), then at its AIA "CA Issuers" address. Only a CA certificate whose
//! issuer none of these has ends its chain unchecked.
//!
//! The instance CRL must also be newer than the last seal signature (its signature timestamp's
//! genTime, else its `/M`): validators accept revocation data issued after the best signature
//! time only. An older one fails with `crl_stale` (the host publishes a new CRL and retries).
//!
//! The final seal's lock (`/P 1`) permits exactly these revisions: the store and an invisible
//! document timestamp ([`pdfcraft_sign::timestamp_document_in_field`]).

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::Arc;

use pdfcraft_sign::der::{self, Tlv, tag};
use pdfcraft_sign::dss::{self, Evidence};
use pdfcraft_sign::revocation::{CertId, CertificateList, OcspResponse, RevocationStatus};
use pdfcraft_sign::{Certificate, DigestAlg, DigitalId, Modification, Status, Time, TimestampAuthority};

use super::EsignError;
use super::inspect::{session_at, sha256_hex};
use super::prepare::parse_date;
use super::seal::trust_root;

/// At most this many addresses are fetched in one extension (CRLs, OCSP answers, issuers).
pub const MAX_FETCHES: usize = 24;
/// A CRL or a CRL's issuer this many seconds in the future still counts (clock skew).
const SKEW: i64 = 600;
const AIA: &str = "1.3.6.1.5.5.7.1.1";
const CA_ISSUERS: &str = "1.3.6.1.5.5.7.48.2";
const OCSP_NOCHECK: &str = "1.3.6.1.5.5.7.48.1.5";

/// How the extension reaches the CRL and OCSP servers and the issuers' certificates. `None`:
/// no answer (connect failure, timeout, a status other than 200, too large).
pub trait Fetch {
    /// `GET url`.
    fn get(&self, url: &str) -> Option<Vec<u8>>;
    /// `POST url` with an `application/ocsp-request` body.
    fn ocsp(&self, url: &str, request: &[u8]) -> Option<Vec<u8>>;
}

/// What the extension needs besides the file and the seal's identity.
pub struct Ltv<'a> {
    /// The instance CA's current CRL (DER), from the host. Required: the seal certificate's
    /// revocation data.
    pub instance_crl: Option<&'a [u8]>,
    pub fetch: &'a dyn Fetch,
    /// More certificates to find issuers among (the host's CA bundle, such as the operating
    /// system's), after the certificates the signatures carry and before AIA "CA Issuers"
    /// fetching. An issuer found here goes into the store; a self-signed one ends its chain.
    pub issuers: &'a [Certificate],
    /// The archive timestamp's authority.
    pub tsa: &'a dyn TimestampAuthority,
    /// ISO 8601 UTC, `YYYY-MM-DDTHH:MM:SSZ`: the time the evidence must be current at.
    pub date: &'a str,
    /// The archive timestamp's (new, invisible) field.
    pub field: &'a str,
}

/// The extended file and what it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extended {
    pub bytes: Vec<u8>,
    /// Lowercase hex SHA-256 of `bytes`.
    pub sha256: String,
    pub certs: usize,
    pub crls: usize,
    pub ocsps: usize,
}

/// The state of the instance CA's CRL, for the worker's health: whether it verifies against the
/// seal's root and covers the seal certificate now, and its next update (unix seconds).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrlState {
    /// `good`, `revoked` (the seal certificate is on it), `stale` (outside its window) or
    /// `invalid` (not the root's, or not a CRL).
    pub status: &'static str,
    pub next_update: Option<i64>,
    pub this_update: Option<i64>,
}

/// Check the instance CRL `crl` against the seal's identity at `now` (unix seconds).
pub fn crl_state(crl: &[u8], id: &DigitalId, now: i64) -> CrlState {
    let Ok(list) = CertificateList::parse(crl) else { return CrlState { status: "invalid", next_update: None, this_update: None } };
    let root = trust_root(id);
    let next_update = list.next_update.map(|t| t.unix());
    let this_update = Some(list.this_update.unix());
    let status = match list.check(&id.certificate, &root, Time::from_unix(now)) {
        RevocationStatus::Good => "good",
        RevocationStatus::Revoked { .. } => "revoked",
        RevocationStatus::Unknown => {
            // Unknown is a bad signature, another issuer or the window. Tell the window apart.
            let at_this = list.check(&id.certificate, &root, list.this_update);
            if matches!(at_this, RevocationStatus::Unknown) { "invalid" } else { "stale" }
        }
    };
    CrlState { status, next_update, this_update }
}

/// A fetcher that remembers what it fetched and stops after [`MAX_FETCHES`].
struct Budgeted<'a> {
    inner: &'a dyn Fetch,
    left: Cell<usize>,
    seen: RefCell<HashMap<String, Option<Vec<u8>>>>,
}

impl Budgeted<'_> {
    fn call(&self, key: String, f: impl FnOnce() -> Option<Vec<u8>>) -> Option<Vec<u8>> {
        if let Some(v) = self.seen.borrow().get(&key) {
            return v.clone();
        }
        if self.left.get() == 0 {
            return None;
        }
        self.left.set(self.left.get() - 1);
        let v = f();
        self.seen.borrow_mut().insert(key, v.clone());
        v
    }
    fn get(&self, url: &str) -> Option<Vec<u8>> {
        if !fetchable(url) {
            return None;
        }
        self.call(format!("GET {url}"), || self.inner.get(url))
    }
    fn ocsp(&self, url: &str, request: &[u8]) -> Option<Vec<u8>> {
        if !fetchable(url) {
            return None;
        }
        self.call(format!("OCSP {url} {}", sha256_hex(request)), || self.inner.ocsp(url, request))
    }
}

/// Only http and https addresses are fetched (never ldap or file).
fn fetchable(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    (lower.starts_with("http://") || lower.starts_with("https://")) && url.len() <= 2048 && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// The extensions of a certificate, as (OID, value) pairs.
fn extensions(raw: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let Ok(cert) = Tlv::parse_all(raw) else { return out };
    let Some(tbs) = cert.children().ok().and_then(|c| c.into_iter().next()) else { return out };
    let Some(exts) = tbs.children().ok().and_then(|f| f.into_iter().find(|t| t.tag == tag::ctx(3))) else { return out };
    let Ok(list) = exts.inner() else { return out };
    for ext in list.children().unwrap_or_default() {
        let Ok(parts) = ext.children() else { continue };
        let (Some(oid), Some(value)) = (parts.first().and_then(|o| o.oid().ok()), parts.last()) else { continue };
        if value.tag == tag::OCTET_STRING {
            out.push((oid, value.value.to_vec()));
        }
    }
    out
}

/// The AIA "CA Issuers" addresses of a certificate.
fn ca_issuer_urls(cert: &Certificate) -> Vec<String> {
    let mut out = Vec::new();
    for (oid, value) in extensions(&cert.raw) {
        if oid != AIA {
            continue;
        }
        let Ok(aia) = Tlv::parse_all(&value) else { continue };
        for access in aia.children().unwrap_or_default() {
            let Ok(a) = access.children() else { continue };
            if a.len() >= 2 && a[0].oid().ok().as_deref() == Some(CA_ISSUERS) && a[1].tag == tag::ctx_prim(6) {
                out.push(String::from_utf8_lossy(a[1].value).into_owned());
            }
        }
    }
    out
}

/// An OCSP responder certificate that needs no revocation check of its own (RFC 6960 §4.2.2.2.1).
fn no_check(cert: &Certificate) -> bool {
    extensions(&cert.raw).iter().any(|(oid, _)| oid == OCSP_NOCHECK)
}

/// An `OCSPRequest` for `cert` issued by `issuer` (SHA-1 CertID, as every responder takes).
fn ocsp_request(cert: &Certificate, issuer: &Certificate) -> Vec<u8> {
    let id = CertId::build(cert, issuer, DigestAlg::Sha1);
    let cert_id =
        der::seq(&[&DigestAlg::Sha1.algorithm(), &der::octets(&id.issuer_name_hash), &der::octets(&id.issuer_key_hash), &der::uint(&id.serial)]);
    let request = der::seq(&[&cert_id]);
    let tbs = der::seq(&[&der::seq(&[&request])]);
    der::seq(&[&tbs])
}

/// A CRL's verdict at `now`, or at its thisUpdate when that is up to [`SKEW`] ahead.
fn crl_check(list: &CertificateList, cert: &Certificate, issuer: &Certificate, now: Time) -> RevocationStatus {
    match list.check(cert, issuer, now) {
        RevocationStatus::Unknown if list.this_update.unix() > now.unix() && list.this_update.unix() - now.unix() <= SKEW => {
            list.check(cert, issuer, list.this_update)
        }
        other => other,
    }
}

fn add_blob(list: &mut Vec<Vec<u8>>, blob: &[u8]) {
    if !list.iter().any(|b| b.as_slice() == blob) {
        list.push(blob.to_vec());
    }
}

/// The issuer of `cert` among `pool`: the name matches and its key verifies the certificate.
fn issuer_in<'p>(cert: &Certificate, pool: &'p [Certificate]) -> Option<&'p Certificate> {
    pool.iter().find(|p| p.subject.raw == cert.issuer.raw && cert.signed_by(&p.public_key))
}

/// Certificates and verified revocation data for every certificate in `start`.
fn collect(start: Vec<Certificate>, id: &DigitalId, ltv: &Ltv<'_>, fetch: &Budgeted<'_>, now: Time) -> Result<Evidence, EsignError> {
    let root = trust_root(id);
    let mut pool: Vec<Certificate> = Vec::new();
    for c in start.into_iter().chain([id.certificate.clone()]).chain(id.chain.iter().cloned()) {
        if !pool.iter().any(|p| p.raw == c.raw) {
            pool.push(c);
        }
    }
    let mut ev = Evidence::default();
    let mut i = 0;
    while i < pool.len() {
        let cert = pool[i].clone();
        i += 1;
        add_blob(&mut ev.certs, &cert.raw);
        if cert.is_self_signed() || no_check(&cert) {
            continue;
        }
        // The host's CA bundle after the pool: a root the token does not carry (USERTrust RSA
        // for Sectigo's cross-signed R46) is anchored there, goes into the store, and the
        // certificate it issued gets its revocation checked like any other.
        let known = issuer_in(&cert, &pool).cloned().or_else(|| {
            let issuer = issuer_in(&cert, ltv.issuers)?.clone();
            pool.push(issuer.clone());
            Some(issuer)
        });
        let issuer = match known {
            Some(issuer) => issuer,
            None => {
                let mut found = None;
                let mut unanswered = false;
                for url in ca_issuer_urls(&cert) {
                    let Some(bytes) = fetch.get(&url) else {
                        unanswered = true;
                        continue;
                    };
                    for c in pdfcraft_sign::x509::load_certificates(&bytes).unwrap_or_default() {
                        if c.subject.raw == cert.issuer.raw && cert.signed_by(&c.public_key) && !pool.iter().any(|p| p.raw == c.raw) {
                            found.get_or_insert_with(|| c.clone());
                            pool.push(c);
                        }
                    }
                    if found.is_some() {
                        break;
                    }
                }
                match found {
                    Some(issuer) => issuer,
                    // A CA certificate whose issuer is nowhere to be had is the top of its chain:
                    // timestamp tokens often end in a cross-signed root (Sectigo's Time Stamping
                    // Root R46, issued by USERTrust RSA, which the token does not carry and no AIA
                    // "CA Issuers" address names). Validators anchor at that root's self-signed
                    // twin, so the cross-certificate's own revocation is not needed: it stays in
                    // the store and its check is skipped. An issuer address that did not answer
                    // is a failure to retry, not a top; an end-entity certificate always needs
                    // its issuer.
                    None if cert.is_ca && !unanswered => continue,
                    None => return Err(EsignError::RevocationUnavailable(format!("no issuer for {}", cert.subject.display()))),
                }
            }
        };
        // The seal certificate (and anything else the instance CA issued): the host's CRL.
        if issuer.raw == root.raw {
            let crl = ltv.instance_crl.ok_or(EsignError::CrlUnavailable)?;
            let list = CertificateList::parse(crl).map_err(|_| EsignError::CrlUnavailable)?;
            match crl_check(&list, &cert, &issuer, now) {
                RevocationStatus::Good => add_blob(&mut ev.crls, crl),
                RevocationStatus::Revoked { .. } => return Err(EsignError::Revoked),
                RevocationStatus::Unknown => return Err(EsignError::CrlUnavailable),
            }
            continue;
        }
        let mut covered = false;
        for url in &cert.crl_urls {
            let Some(bytes) = fetch.get(url) else { continue };
            let Ok(list) = CertificateList::parse(&bytes) else { continue };
            match crl_check(&list, &cert, &issuer, now) {
                RevocationStatus::Good => {
                    add_blob(&mut ev.crls, &bytes);
                    covered = true;
                    break;
                }
                RevocationStatus::Revoked { .. } => return Err(EsignError::Revoked),
                RevocationStatus::Unknown => {}
            }
        }
        if !covered {
            let request = ocsp_request(&cert, &issuer);
            for url in &cert.ocsp_urls {
                let Some(bytes) = fetch.ocsp(url, &request) else { continue };
                let Ok(answer) = OcspResponse::parse(&bytes) else { continue };
                match answer.check(&cert, &issuer, now) {
                    RevocationStatus::Good => {
                        add_blob(&mut ev.ocsps, &bytes);
                        covered = true;
                        break;
                    }
                    RevocationStatus::Revoked { .. } => return Err(EsignError::Revoked),
                    RevocationStatus::Unknown => {}
                }
            }
        }
        if !covered {
            return Err(EsignError::RevocationUnavailable(cert.subject.display()));
        }
    }
    Ok(ev)
}

/// ISO 8601 UTC, as in messages.
fn iso(t: Time) -> String {
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", t.year, t.month, t.day, t.hour, t.minute, t.second)
}

/// The instance CRL must have been issued after the last signature it vouches for: validators
/// (the EU DSS among them) take revocation data only when it is newer than a signature's best
/// signature time, so an older CRL leaves the file at B-T whatever the store holds. The
/// signatures it vouches for are those whose signer certificate the instance root issued (the
/// seal signatures); each one's time is its signature timestamp's genTime, else its signing
/// time or `/M` ([`dss::signature_times_of`], over [`own_fields`]). The CRL's thisUpdate must be strictly later than the
/// latest of them.
///
/// Checked before anything is fetched, with the instance CRL's own verdict on the seal
/// certificate first (when the root issued it): a CRL that is not the root's, is outside its
/// window or revokes the seal fails as it would in [`collect`], and one that is only older than
/// the seal fails `crl_stale`, so neither costs a fetch.
fn crl_is_fresh(cos: &pdfcraft_cos::Document, own: &[&str], id: &DigitalId, ltv: &Ltv<'_>, now: Time) -> Result<(), EsignError> {
    let root = trust_root(id);
    if id.certificate.raw != root.raw && id.certificate.issuer.raw == root.subject.raw && id.certificate.signed_by(&root.public_key) {
        let crl = ltv.instance_crl.ok_or(EsignError::CrlUnavailable)?;
        let list = CertificateList::parse(crl).map_err(|_| EsignError::CrlUnavailable)?;
        match crl_check(&list, &id.certificate, &root, now) {
            RevocationStatus::Good => {}
            RevocationStatus::Revoked { .. } => return Err(EsignError::Revoked),
            RevocationStatus::Unknown => return Err(EsignError::CrlUnavailable),
        }
    }
    let last = dss::signature_times_of(cos, own)
        .into_iter()
        .filter(|s| s.signer.issuer.raw == root.subject.raw && s.signer.signed_by(&root.public_key))
        .map(|s| s.time)
        .max_by_key(|t| t.unix());
    let Some(last) = last else { return Ok(()) };
    let crl = ltv.instance_crl.ok_or(EsignError::CrlUnavailable)?;
    let list = CertificateList::parse(crl).map_err(|_| EsignError::CrlUnavailable)?;
    if list.this_update.unix() > last.unix() {
        return Ok(());
    }
    Err(EsignError::CrlStale { this_update: iso(list.this_update), last_signature: iso(last) })
}

fn open_cos(bytes: &[u8]) -> Result<pdfcraft_cos::Document, EsignError> {
    pdfcraft_cos::Document::open(Arc::new(bytes.to_vec())).map_err(|_| EsignError::NotPdf("This file is not a PDF that can be read.".into()))
}

/// Add B-LT validation data and a B-LTA archive timestamp to a sealed file. The output starts
/// with `bytes`; every signature the seal's root vouches for must still be valid after it, and
/// no revision may be a change a signature forbids.
pub fn extend(bytes: &[u8], id: &DigitalId, ltv: &Ltv<'_>) -> Result<Extended, EsignError> {
    let now_secs = parse_date(ltv.date)?;
    let now = Time::from_unix(now_secs);
    let fetch = Budgeted { inner: ltv.fetch, left: Cell::new(MAX_FETCHES), seen: RefCell::new(HashMap::new()) };

    // 1. The store for the signatures this instance made. The instance CRL is checked first: a
    // stale one fails the extension whatever the fetches bring, so it costs none.
    let cos = open_cos(bytes)?;
    let own = own_fields(bytes, now_secs, id, None)?;
    let own: Vec<&str> = own.iter().map(String::as_str).collect();
    let start = dss::signature_certificates_of(&cos, &own);
    if start.is_empty() {
        return Err(EsignError::Validation("This PDF has no signature to keep valid.".into()));
    }
    crl_is_fresh(&cos, &own, id, ltv, now)?;
    let first = collect(start, id, ltv, &fetch, now)?;
    let with_store = dss::embed(&cos, &first)?;

    // 2. The archive timestamp over the whole file.
    let stamped = {
        let cos = open_cos(&with_store)?;
        let pdf_date = now.to_pdf();
        pdfcraft_sign::timestamp_document_in_field(&cos, ltv.tsa, &pdf_date, ltv.field).map_err(|_| EsignError::TsaUnavailable)?
    };

    // 3. The timestamp's own validation data (and a VRI entry for it).
    let cos = open_cos(&stamped)?;
    let own = own_fields(&stamped, now_secs, id, Some(ltv.field))?;
    let own: Vec<&str> = own.iter().map(String::as_str).collect();
    let second = collect(dss::signature_certificates_of(&cos, &own), id, ltv, &fetch, now)?;
    let out = dss::embed(&cos, &second)?;

    checked(&out, now_secs, id, ltv.field)?;
    if !out.starts_with(bytes) {
        return Err(EsignError::Validation("The extended PDF did not keep the bytes it was given, so it was not kept.".into()));
    }
    let (certs, crls, ocsps) = (second.certs.len(), second.crls.len(), second.ocsps.len());
    Ok(Extended { sha256: sha256_hex(&out), bytes: out, certs, crls, ocsps })
}

/// The signature fields of `bytes` whose evidence the extension collects: the signatures this
/// instance made (signed field signatures that verify, whose signer certificate chains to the
/// seal's root through the seal's own chain) and, when given, the archive timestamp's field
/// (a signed document timestamp that does not fail). Every other signature dictionary, a planted
/// one that no field holds or that signs no bytes included, is ignored: the addresses in its
/// certificates are the requester's, and the worker must not fetch them.
fn own_fields(bytes: &[u8], now: i64, id: &DigitalId, archive: Option<&str>) -> Result<Vec<String>, EsignError> {
    let failed = || EsignError::Validation("This PDF has no signature to keep valid.".into());
    let root = trust_root(id);
    let pool: Vec<Certificate> = id.chain.iter().cloned().chain([root.clone()]).collect();
    let ours = |c: &Certificate| c.raw == root.raw || pdfcraft_sign::x509::build_chain(c, &pool, None).iter().any(|x| x.raw == root.raw);
    let mut session = session_at(now);
    session.set_trusted_certificates(vec![root.clone()]);
    let doc_id = session.open("document.pdf", None, Arc::new(bytes.to_vec()), None).map_err(|_| failed())?;
    let doc = session.get(doc_id).ok_or_else(failed)?;
    Ok(doc
        .signatures
        .iter()
        .filter(|s| s.signed && !matches!(s.status, Status::Invalid))
        .filter(|s| if s.doc_timestamp { archive == Some(s.field.as_str()) } else { s.certificate.as_ref().is_some_and(ours) })
        .map(|s| s.field.clone())
        .collect())
}

/// Every signature the seal's root vouches for stays valid, the archive timestamp is there and
/// not invalid, and nothing after any signature is a change it forbids.
fn checked(bytes: &[u8], now: i64, id: &DigitalId, field: &str) -> Result<(), EsignError> {
    let failed = || EsignError::Validation("The extended PDF did not pass its own signature check, so it was not kept.".into());
    let mut session = session_at(now);
    session.set_trusted_certificates(vec![trust_root(id)]);
    let doc_id = session.open("document.pdf", None, Arc::new(bytes.to_vec()), None).map_err(|_| failed())?;
    let doc = session.get(doc_id).ok_or_else(failed)?;
    let mut archive = false;
    for s in doc.signatures.iter().filter(|s| s.signed) {
        if matches!(s.modification, Modification::Disallowed(_)) || matches!(s.status, Status::Invalid) {
            return Err(failed());
        }
        archive |= s.field == field;
    }
    if !archive {
        return Err(failed());
    }
    Ok(())
}

/// Whether the file already carries an archive timestamp in `field`.
pub fn has_archive_timestamp(bytes: &[u8], field: &str) -> bool {
    let Ok(cos) = open_cos(bytes) else { return false };
    pdfcraft_forms::fields(&cos).iter().any(|f| f.name == field)
}
