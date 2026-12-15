//! E-sign long-term validation (`pdfcraft_engine::esign::extend`): B-LT data and a B-LTA archive
//! timestamp after the locking final seal, over a test PKI and a fake fetcher.

use std::collections::HashMap;
use std::sync::Arc;

use pdfcraft_cos::Object;
use pdfcraft_engine::esign::{
    AuditHeader, EsignError, Fetch, FinalSeal, Ltv, SignerSeal, SignerSlot, crl_state, extend, graphic_from_json, inspect_trusting, prepare, seal,
};
use pdfcraft_engine::sign::der::{self, tag};
use pdfcraft_engine::sign::timestamp::{TimestampIssuance, TimestampSigner, parse_request, respond};
use pdfcraft_engine::sign::{Certificate, DigestAlg, DigitalId, Name, PrivateKey, SignError, Time, TimestampAuthority};
use pdfcraft_engine::{Edit, FieldValue, NewField, Session};
use serde_json::json;

const RID: u64 = 7;
const SEALED_AT: &str = "2026-11-23T12:00:00Z";
const LTV_AT: &str = "2026-11-23T12:00:30Z";
const ARCHIVE: &str = "CraftOffice.R7.Archive";
const TSA_CRL_URL: &str = "http://tsa.test/ca.crl";
const TSA_OCSP_URL: &str = "http://tsa.test/ocsp";
const TSA_ISSUER_URL: &str = "http://tsa.test/root.crt";

fn t(y: u32, m: u32, d: u32) -> Time {
    Time { year: y, month: m, day: d, hour: 0, minute: 0, second: 0 }
}

struct Party {
    name: Name,
    key: PrivateKey,
    cert: Certificate,
}

fn ext(oid: &str, critical: bool, value: &[u8]) -> Vec<u8> {
    if critical { der::seq(&[&der::oid(oid), &der::boolean(true), &der::octets(value)]) } else { der::seq(&[&der::oid(oid), &der::octets(value)]) }
}

fn uri(u: &str) -> Vec<u8> {
    der::tlv(tag::ctx_prim(6), u.as_bytes())
}

fn ca_exts() -> Vec<Vec<u8>> {
    vec![ext("2.5.29.19", true, &der::seq(&[&der::boolean(true)])), ext("2.5.29.15", true, &der::bit_string(&[0x06]))]
}

/// A certificate for a fresh key, signed by `issuer` (or by itself).
fn issue(cn: &str, serial: u8, issuer: Option<&Party>, exts: &[Vec<u8>]) -> Party {
    let key = PrivateKey::generate_p256().unwrap();
    let name = Name::build(cn, "", "LTV Tests", "", "ID");
    let signer = issuer.map_or(&key, |i| &i.key);
    let issuer_name = issuer.map_or(&name, |i| &i.name);
    let alg = signer.preferred_digest();
    let sig_alg = signer.signature_algorithm(alg);
    let refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
    let tbs = der::seq(&[
        &der::explicit(0, &der::int(2)),
        &der::uint(&[serial]),
        &sig_alg,
        &issuer_name.raw,
        &der::seq(&[&t(2026, 1, 1).encode(), &t(2036, 1, 1).encode()]),
        &name.raw,
        &key.public_key().spki(),
        &der::explicit(3, &der::seq(&refs)),
    ]);
    let signature = signer.sign(alg, &tbs).unwrap();
    let cert = Certificate::parse(&der::seq(&[&tbs, &sig_alg, &der::bit_string(&signature)])).unwrap();
    Party { name, key, cert }
}

/// A CRL from `issuer`, revoking `revoked` if given.
fn crl(issuer: &Party, revoked: Option<&[u8]>, this: Time, next: Time) -> Vec<u8> {
    let alg = issuer.key.signature_algorithm(DigestAlg::Sha256);
    let mut tbs = vec![der::int(1), alg.clone(), issuer.name.raw.clone(), this.encode(), next.encode()];
    if let Some(serial) = revoked {
        tbs.push(der::seq(&[&der::seq(&[&der::uint(serial), &this.encode()])]));
    }
    let refs: Vec<&[u8]> = tbs.iter().map(Vec::as_slice).collect();
    let tbs = der::seq(&refs);
    let sig = issuer.key.sign(DigestAlg::Sha256, &tbs).unwrap();
    der::seq(&[&tbs, &alg, &der::bit_string(&sig)])
}

/// A good OCSP answer for `cert`, signed by its issuer.
fn ocsp_good(cert: &Certificate, issuer: &Party, this: Time, next: Time) -> Vec<u8> {
    let cert_id = der::seq(&[
        &DigestAlg::Sha1.algorithm(),
        &der::octets(&DigestAlg::Sha1.digest(&[&cert.issuer.raw])),
        &der::octets(&DigestAlg::Sha1.digest(&[&issuer.cert.public_key.key_bits()])),
        &der::uint(&cert.serial),
    ]);
    let single = der::seq(&[&cert_id, &der::tlv(tag::ctx_prim(0), &[]), &this.encode(), &der::tlv(tag::ctx(0), &next.encode())]);
    let tbs = der::seq(&[&der::tlv(tag::ctx(1), &issuer.name.raw), &this.encode(), &der::seq(&[&single])]);
    let alg = issuer.key.signature_algorithm(DigestAlg::Sha256);
    let sig = issuer.key.sign(DigestAlg::Sha256, &tbs).unwrap();
    let basic = der::seq(&[&tbs, &alg, &der::bit_string(&sig)]);
    der::seq(&[&der::tlv(tag::ENUMERATED, &[0]), &der::explicit(0, &der::seq(&[&der::oid("1.3.6.1.5.5.7.48.1.1"), &der::octets(&basic)]))])
}

struct Pki {
    root: Party,
    seal: DigitalId,
    tsa_root: Party,
    tsa: Party,
}

fn pki() -> Pki {
    let root = issue("Instance Root CA", 1, None, &ca_exts());
    let seal_exts = vec![
        ext("2.5.29.19", true, &der::seq(&[])),
        ext("2.5.29.15", true, &der::bit_string(&[0xC0])),
        ext("2.5.29.37", false, &der::seq(&[&der::oid("1.3.6.1.5.5.7.3.36")])),
    ];
    let leaf = issue("Instance seal", 2, Some(&root), &seal_exts);
    let seal = DigitalId { key: leaf.key, certificate: leaf.cert, chain: vec![root.cert.clone()], friendly_name: None };
    let tsa_root = issue("TSA Root", 3, None, &ca_exts());
    let tsa_exts = vec![
        ext("2.5.29.37", true, &der::seq(&[&der::oid("1.3.6.1.5.5.7.3.8")])),
        ext("2.5.29.31", false, &der::seq(&[&der::seq(&[&der::tlv(tag::ctx(0), &der::tlv(tag::ctx(0), &uri(TSA_CRL_URL)))])])),
        ext(
            "1.3.6.1.5.5.7.1.1",
            false,
            &der::seq(&[
                &der::seq(&[&der::oid("1.3.6.1.5.5.7.48.1"), &uri(TSA_OCSP_URL)]),
                &der::seq(&[&der::oid("1.3.6.1.5.5.7.48.2"), &uri(TSA_ISSUER_URL)]),
            ]),
        ),
    ];
    let tsa = issue("TSA signer", 4, Some(&tsa_root), &tsa_exts);
    Pki { root, seal, tsa_root, tsa }
}

/// The TSA signs with its leaf and the chain given (none for the test PKI's TSA: its root must
/// come through the AIA issuer address).
struct TestTsa<'a>(&'a Party, &'a [Certificate]);

impl TimestampAuthority for TestTsa<'_> {
    fn timestamp(&self, request: &[u8]) -> Result<Vec<u8>, SignError> {
        let q = parse_request(request)?;
        respond(
            TimestampSigner { key: &self.0.key, certificate: &self.0.cert, chain: self.1, digest: DigestAlg::Sha256 },
            TimestampIssuance {
                query: &q,
                policy: "1.2.3.4",
                generation_time: Time { year: 2026, month: 11, day: 23, hour: 12, minute: 0, second: 5 },
                serial: 9,
            },
        )
    }
}

#[derive(Default)]
struct FakeFetch {
    get: HashMap<String, Vec<u8>>,
    ocsp: HashMap<String, Vec<u8>>,
}

impl Fetch for FakeFetch {
    fn get(&self, url: &str) -> Option<Vec<u8>> {
        self.get.get(url).cloned()
    }
    fn ocsp(&self, url: &str, _request: &[u8]) -> Option<Vec<u8>> {
        self.ocsp.get(url).cloned()
    }
}

fn blank() -> Vec<u8> {
    Session::new().with_clock(|| 1_700_000_000).create_blank(612.0, 792.0, 1).expect("blank").to_vec()
}

fn form() -> Vec<u8> {
    let mut s = Session::new().with_clock(|| 1_700_000_000);
    let id = s.open("x.pdf", None, Arc::new(blank()), None).expect("opens");
    let add = Edit::AddField { page: 0, rect: [100.0, 600.0, 300.0, 630.0], kind: NewField::Text { multiline: false }, name: Some("Vendor".into()) };
    s.apply(id, add).expect("adds");
    s.apply(id, Edit::SetFieldValue { name: "Vendor".into(), value: FieldValue::Text("PT Contoh".into()) }).expect("fills");
    s.save_bytes(id).expect("saves").to_vec()
}

/// A one-signer request, signed and sealed (B-T) by the test PKI.
fn sealed(p: &Pki) -> Vec<u8> {
    sealed_by(p, &TestTsa(&p.tsa, &[]))
}

/// The same, timestamped by `tsa`.
fn sealed_by(p: &Pki, tsa: &dyn TimestampAuthority) -> Vec<u8> {
    let header = AuditHeader {
        request_id: RID,
        title: "Contract".into(),
        requester_uid: "alice".into(),
        requester_name: "Alice".into(),
        created_utc: "2026-11-23T08:00:00Z".into(),
        instance: "workspace.test".into(),
        organisation: "Test Org".into(),
    };
    let slot = SignerSlot { position: 1, uid: "dina@example.org".into(), display_name: "Dina Email".into(), placement: None };
    let prepared = prepare(&form(), &header, &[slot], "2026-11-23T09:00:00Z").expect("prepares").bytes;
    let graphic = graphic_from_json(&json!({ "kind": "name" }), "Dina Email").unwrap();
    let signer = SignerSeal {
        request_id: RID,
        position: 1,
        uid: "dina@example.org",
        display_name: "Dina Email",
        graphic: &graphic,
        row_text: "Dina Email (dina@example.org) · identity verified by email (link and one-time code)",
        date: SEALED_AT,
    };
    let fin = FinalSeal { completed_text: "Completed", date: SEALED_AT, instance: "workspace.test", organisation: "Test Org" };
    seal(&prepared, &p.seal, &signer, Some(&fin), Some(tsa)).expect("seals").bytes
}

/// Fetching that answers the TSA's CRL and issuer (and OCSP when `ocsp`).
fn fetcher(p: &Pki, with_crl: bool, with_ocsp: bool) -> FakeFetch {
    let mut f = FakeFetch::default();
    f.get.insert(TSA_ISSUER_URL.into(), p.tsa_root.cert.raw.clone());
    if with_crl {
        f.get.insert(TSA_CRL_URL.into(), crl(&p.tsa_root, None, t(2026, 11, 20), t(2026, 12, 20)));
    }
    if with_ocsp {
        f.ocsp.insert(TSA_OCSP_URL.into(), ocsp_good(&p.tsa.cert, &p.tsa_root, t(2026, 11, 23), t(2026, 11, 30)));
    }
    f
}

fn instance_crl(p: &Pki) -> Vec<u8> {
    crl(&p.root, None, t(2026, 11, 20), t(2026, 12, 20))
}

fn run(p: &Pki, bytes: &[u8], crl: Option<&[u8]>, fetch: &FakeFetch) -> Result<pdfcraft_engine::esign::Extended, EsignError> {
    run_by(p, bytes, crl, fetch, &TestTsa(&p.tsa, &[]))
}

fn run_by(
    p: &Pki,
    bytes: &[u8],
    crl: Option<&[u8]>,
    fetch: &FakeFetch,
    tsa: &dyn TimestampAuthority,
) -> Result<pdfcraft_engine::esign::Extended, EsignError> {
    extend(bytes, &p.seal, &Ltv { instance_crl: crl, fetch, tsa, date: LTV_AT, field: ARCHIVE })
}

/// The store's arrays, decoded, and its number of VRI entries.
struct Store {
    certs: Vec<Vec<u8>>,
    crls: Vec<Vec<u8>>,
    ocsps: Vec<Vec<u8>>,
    vri: usize,
}

fn store(bytes: &[u8]) -> Store {
    let doc = pdfcraft_cos::Document::open(Arc::new(bytes.to_vec())).unwrap();
    let catalog = doc.get(doc.root().unwrap()).as_dict().cloned().unwrap();
    let dss = doc.resolve(catalog.get(b"DSS").expect("has a DSS")).as_dict().cloned().unwrap();
    let list = |key: &[u8]| -> Vec<Vec<u8>> {
        let Some(a) = dss.get(key).map(|a| doc.resolve(a)).and_then(|a| a.as_array().cloned()) else { return Vec::new() };
        a.iter()
            .filter_map(|o| match &*doc.resolve(o) {
                Object::Stream(s) => s.decoded_within(1 << 20).ok(),
                _ => None,
            })
            .collect()
    };
    let vri = dss.get(b"VRI").map(|v| doc.resolve(v)).and_then(|v| v.as_dict().map(|d| d.iter().count())).unwrap_or(0);
    Store { certs: list(b"Certs"), crls: list(b"CRLs"), ocsps: list(b"OCSPs"), vri }
}

#[test]
fn a_sealed_request_becomes_b_lta_and_every_signature_stays_valid() {
    let p = pki();
    let input = sealed(&p);
    let icrl = instance_crl(&p);
    let out = run(&p, &input, Some(&icrl), &fetcher(&p, true, false)).expect("extends");
    assert!(out.bytes.starts_with(&input) && out.bytes.len() > input.len());

    let Store { certs, crls, ocsps, vri } = store(&out.bytes);
    for c in [&p.seal.certificate.raw, &p.root.cert.raw, &p.tsa.cert.raw, &p.tsa_root.cert.raw] {
        assert!(certs.contains(c), "every certificate of every chain is in the store");
    }
    assert!(crls.contains(&icrl), "the instance CRL covers the seal certificate");
    assert!(crls.len() >= 2 && ocsps.is_empty(), "the TSA's CRL came from its distribution point");

    let report = inspect_trusting(&out.bytes, std::slice::from_ref(&p.root.cert)).expect("inspects");
    let signed: Vec<_> = report.signatures.iter().filter(|s| s.signed).collect();
    assert!(signed.iter().any(|s| s.field == ARCHIVE), "the archive timestamp is a field validators list");
    assert!(vri >= signed.len(), "a VRI entry for each signature, the archive timestamp's included");
    for s in &signed {
        assert_ne!(s.modification, "disallowed", "{} allows what followed it", s.field);
        assert_ne!(s.status, "invalid", "{} is not broken", s.field);
        if s.field != ARCHIVE {
            assert_eq!(s.status, "valid", "{} stays valid", s.field);
        }
    }
}

#[test]
fn ocsp_is_used_when_the_crl_server_does_not_answer() {
    let p = pki();
    let input = sealed(&p);
    let out = run(&p, &input, Some(&instance_crl(&p)), &fetcher(&p, false, true)).expect("extends with OCSP");
    let ocsps = store(&out.bytes).ocsps;
    assert!(!ocsps.is_empty());
}

#[test]
fn no_revocation_data_for_the_tsa_fails_and_keeps_nothing() {
    let p = pki();
    let input = sealed(&p);
    let e = run(&p, &input, Some(&instance_crl(&p)), &fetcher(&p, false, false)).unwrap_err();
    assert_eq!(e.code(), "revocation_unavailable");
}

#[test]
fn the_instance_crl_must_be_there_current_and_the_roots() {
    let p = pki();
    let input = sealed(&p);
    let f = fetcher(&p, true, false);
    assert_eq!(run(&p, &input, None, &f).unwrap_err().code(), "crl_unavailable");
    let lapsed = crl(&p.root, None, t(2026, 10, 1), t(2026, 11, 1));
    assert_eq!(run(&p, &input, Some(&lapsed), &f).unwrap_err().code(), "crl_unavailable");
    let foreign = crl(&p.tsa_root, None, t(2026, 11, 20), t(2026, 12, 20));
    assert_eq!(run(&p, &input, Some(&foreign), &f).unwrap_err().code(), "crl_unavailable");
}

#[test]
fn a_revoked_seal_certificate_refuses_the_extension() {
    let p = pki();
    let input = sealed(&p);
    let revoked = crl(&p.root, Some(&p.seal.certificate.serial), t(2026, 11, 20), t(2026, 12, 20));
    assert_eq!(run(&p, &input, Some(&revoked), &fetcher(&p, true, false)).unwrap_err().code(), "certificate_revoked");
}

#[test]
fn crl_state_tells_good_stale_and_foreign_apart() {
    let p = pki();
    let now = 1_795_420_800; // 2026-11-23T08:00:00Z
    let good = crl_state(&instance_crl(&p), &p.seal, now);
    assert_eq!(good.status, "good");
    assert!(good.next_update.is_some_and(|n| n > now));
    assert_eq!(crl_state(&crl(&p.root, None, t(2026, 10, 1), t(2026, 11, 1)), &p.seal, now).status, "stale");
    assert_eq!(crl_state(&crl(&p.tsa_root, None, t(2026, 11, 20), t(2026, 12, 20)), &p.seal, now).status, "invalid");
    assert_eq!(crl_state(b"not a crl", &p.seal, now).status, "invalid");
}

/// A CRL distribution point extension for `url`.
fn crl_dp(url: &str) -> Vec<u8> {
    ext("2.5.29.31", false, &der::seq(&[&der::seq(&[&der::tlv(tag::ctx(0), &der::tlv(tag::ctx(0), &uri(url)))])]))
}

/// An AIA extension with an OCSP responder only (no "CA Issuers" address).
fn aia_ocsp(url: &str) -> Vec<u8> {
    ext("1.3.6.1.5.5.7.1.1", false, &der::seq(&[&der::seq(&[&der::oid("1.3.6.1.5.5.7.48.1"), &uri(url)])]))
}

#[test]
fn a_cross_signed_tsa_root_whose_issuer_is_absent_ends_the_chain() {
    // As Sectigo's tokens: signer, CA, and a root that is a cross-certificate from a CA the token
    // does not carry and no AIA "CA Issuers" address names.
    let p = pki();
    let absent = issue("Absent Old Root", 20, None, &ca_exts());
    let mut cross_exts = ca_exts();
    cross_exts.extend([crl_dp("http://old.test/root.crl"), aia_ocsp("http://old.test/ocsp")]);
    let cross = issue("Cross-signed TSA Root", 21, Some(&absent), &cross_exts);
    let mut ca_exts2 = ca_exts();
    ca_exts2.extend([crl_dp("http://x.test/root.crl"), aia_ocsp("http://x.test/ocsp")]);
    let ca = issue("Cross TSA CA", 22, Some(&cross), &ca_exts2);
    let signer_exts =
        vec![ext("2.5.29.37", true, &der::seq(&[&der::oid("1.3.6.1.5.5.7.3.8")])), crl_dp("http://x.test/ca.crl"), aia_ocsp("http://x.test/ocsp")];
    let signer = issue("Cross TSA signer", 23, Some(&ca), &signer_exts);
    let chain = [ca.cert.clone(), cross.cert.clone()];
    let tsa = TestTsa(&signer, &chain);

    let mut f = FakeFetch::default();
    let ca_crl = crl(&ca, None, t(2026, 11, 20), t(2026, 12, 20));
    let root_crl = crl(&cross, None, t(2026, 11, 20), t(2026, 12, 20));
    f.get.insert("http://x.test/ca.crl".into(), ca_crl.clone());
    f.get.insert("http://x.test/root.crl".into(), root_crl.clone());

    let input = sealed_by(&p, &tsa);
    let out = run_by(&p, &input, Some(&instance_crl(&p)), &f, &tsa).expect("extends: the cross-certificate is the top of its chain");
    let s = store(&out.bytes);
    for c in [&signer.cert.raw, &ca.cert.raw, &cross.cert.raw] {
        assert!(s.certs.contains(c), "every certificate of the TSA chain is in the store");
    }
    assert!(!s.certs.contains(&absent.cert.raw));
    assert!(s.crls.contains(&ca_crl), "the signer's CRL is in the store");
    assert!(s.crls.contains(&root_crl), "the TSA CA's CRL is in the store");
}

#[test]
fn an_end_entity_tsa_certificate_without_a_findable_issuer_still_fails() {
    let p = pki();
    let absent = issue("Absent TSA CA", 30, None, &ca_exts());
    let signer_exts =
        vec![ext("2.5.29.37", true, &der::seq(&[&der::oid("1.3.6.1.5.5.7.3.8")])), crl_dp("http://y.test/ca.crl"), aia_ocsp("http://y.test/ocsp")];
    let signer = issue("Orphan TSA signer", 31, Some(&absent), &signer_exts);
    assert!(!signer.cert.is_ca);
    let tsa = TestTsa(&signer, &[]);
    let mut f = FakeFetch::default();
    f.get.insert("http://y.test/ca.crl".into(), crl(&absent, None, t(2026, 11, 20), t(2026, 12, 20)));
    let input = sealed_by(&p, &tsa);
    let e = run_by(&p, &input, Some(&instance_crl(&p)), &f, &tsa).unwrap_err();
    assert_eq!(e.code(), "revocation_unavailable");
}
