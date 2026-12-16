//! E-sign long-term validation (`pdfcraft_engine::esign::extend`): B-LT data and a B-LTA archive
//! timestamp after the locking final seal, over a test PKI and a fake fetcher.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;

use pdfcraft_cos::Object;
use pdfcraft_engine::esign::{
    AuditHeader, EsignError, Fetch, FinalSeal, Ltv, SignerSeal, SignerSlot, crl_state, extend, graphic_from_json, inspect_trusting, prepare, seal,
};
use pdfcraft_engine::sign::der::{self, tag};
use pdfcraft_engine::sign::timestamp::{TimestampIssuance, TimestampQuery, TimestampSigner, parse_request, parse_response, respond};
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
    sealed_with(p, Some(tsa))
}

/// The same, timestamped by `tsa` when given (else B-B: the signatures' time is their `/M`).
fn sealed_with(p: &Pki, tsa: Option<&dyn TimestampAuthority>) -> Vec<u8> {
    sealed_from(p, &form(), tsa)
}

/// A one-signer request on `source` (the requester's file), signed and sealed by the test PKI.
fn sealed_from(p: &Pki, source: &[u8], tsa: Option<&dyn TimestampAuthority>) -> Vec<u8> {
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
    let prepared = prepare(source, &header, &[slot], "2026-11-23T09:00:00Z").expect("prepares").bytes;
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
    seal(&prepared, &p.seal, &signer, Some(&fin), tsa).expect("seals").bytes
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

/// The instance CRL as the host publishes it after the final seal: issued after the seal
/// signatures' timestamps (12:00:05) and before the extension (12:00:30).
fn instance_crl(p: &Pki) -> Vec<u8> {
    crl(&p.root, None, Time { hour: 12, minute: 0, second: 10, ..t(2026, 11, 23) }, t(2026, 12, 20))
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
    run_with(p, bytes, crl, fetch, tsa, &[])
}

/// The same, with `issuers` as the host's CA bundle.
fn run_with(
    p: &Pki,
    bytes: &[u8],
    crl: Option<&[u8]>,
    fetch: &FakeFetch,
    tsa: &dyn TimestampAuthority,
    issuers: &[Certificate],
) -> Result<pdfcraft_engine::esign::Extended, EsignError> {
    extend(bytes, &p.seal, &Ltv { instance_crl: crl, fetch, issuers, tsa, date: LTV_AT, field: ARCHIVE })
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
    let good = crl_state(&crl(&p.root, None, t(2026, 11, 20), t(2026, 12, 20)), &p.seal, now);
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

/// As Sectigo's tokens: signer, CA, and a root that is a cross-certificate from a CA the token
/// does not carry and no AIA "CA Issuers" address names (Sectigo's Time Stamping Root R46, issued
/// by USERTrust RSA). The cross-certificate's CRL is at `http://old.test/root.crl`.
struct Cross {
    absent: Party,
    cross: Party,
    ca: Party,
    signer: Party,
    chain: [Certificate; 2],
}

fn cross_chain() -> Cross {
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
    Cross { absent, cross, ca, signer, chain }
}

/// The CRLs of the cross chain's signer and CA, answered.
fn cross_fetcher(x: &Cross) -> (FakeFetch, Vec<u8>, Vec<u8>) {
    let mut f = FakeFetch::default();
    let ca_crl = crl(&x.ca, None, t(2026, 11, 20), t(2026, 12, 20));
    let root_crl = crl(&x.cross, None, t(2026, 11, 20), t(2026, 12, 20));
    f.get.insert("http://x.test/ca.crl".into(), ca_crl.clone());
    f.get.insert("http://x.test/root.crl".into(), root_crl.clone());
    (f, ca_crl, root_crl)
}

#[test]
fn a_cross_signed_tsa_root_whose_issuer_is_absent_ends_the_chain() {
    let p = pki();
    let x = cross_chain();
    let tsa = TestTsa(&x.signer, &x.chain);
    let (f, ca_crl, root_crl) = cross_fetcher(&x);

    let input = sealed_by(&p, &tsa);
    let out = run_by(&p, &input, Some(&instance_crl(&p)), &f, &tsa).expect("extends: the cross-certificate is the top of its chain");
    let s = store(&out.bytes);
    for c in [&x.signer.cert.raw, &x.ca.cert.raw, &x.cross.cert.raw] {
        assert!(s.certs.contains(c), "every certificate of the TSA chain is in the store");
    }
    assert!(!s.certs.contains(&x.absent.cert.raw));
    assert!(s.crls.contains(&ca_crl), "the signer's CRL is in the store");
    assert!(s.crls.contains(&root_crl), "the TSA CA's CRL is in the store");
}

#[test]
fn a_cross_signed_tsa_root_whose_issuer_is_in_the_ca_bundle_gets_its_revocation_checked() {
    let p = pki();
    let x = cross_chain();
    let tsa = TestTsa(&x.signer, &x.chain);
    let (mut f, ca_crl, root_crl) = cross_fetcher(&x);
    let cross_crl = crl(&x.absent, None, t(2026, 11, 20), t(2026, 12, 20));
    f.get.insert("http://old.test/root.crl".into(), cross_crl.clone());
    let unrelated = issue("Unrelated Bundle Root", 40, None, &ca_exts());
    let bundle = [unrelated.cert.clone(), x.absent.cert.clone()];

    let input = sealed_by(&p, &tsa);
    let out = run_with(&p, &input, Some(&instance_crl(&p)), &f, &tsa, &bundle).expect("extends up to the bundle's root");
    let s = store(&out.bytes);
    for c in [&x.signer.cert.raw, &x.ca.cert.raw, &x.cross.cert.raw, &x.absent.cert.raw] {
        assert!(s.certs.contains(c), "every certificate up to the bundle's root is in the store");
    }
    assert!(!s.certs.contains(&unrelated.cert.raw), "a bundle certificate no chain uses stays out");
    for c in [&ca_crl, &root_crl, &cross_crl] {
        assert!(s.crls.contains(c), "every CRL of the chain is in the store, the cross-certificate's included");
    }
}

#[test]
fn a_cross_certificate_whose_bundle_issuer_is_known_but_whose_revocation_cannot_be_had_fails() {
    let p = pki();
    let x = cross_chain();
    let tsa = TestTsa(&x.signer, &x.chain);
    let (f, _, _) = cross_fetcher(&x);
    let input = sealed_by(&p, &tsa);
    let e = run_with(&p, &input, Some(&instance_crl(&p)), &f, &tsa, std::slice::from_ref(&x.absent.cert)).unwrap_err();
    assert_eq!(e.code(), "revocation_unavailable", "an issuer that is known needs the cross-certificate's revocation data");
}

#[test]
fn an_instance_crl_not_newer_than_the_last_seal_signature_is_stale() {
    let p = pki();
    let input = sealed(&p);
    let f = fetcher(&p, true, false);
    // Current at the extension and the root's, but issued before the seal signatures' timestamps.
    let before = crl(&p.root, None, t(2026, 11, 20), t(2026, 12, 20));
    let e = run(&p, &input, Some(&before), &f).unwrap_err();
    assert_eq!(e.code(), "crl_stale");
    let message = e.to_string();
    assert!(message.contains("2026-11-20T00:00:00Z") && message.contains("2026-11-23T12:00:05Z"), "{message}");
    // Strictly later: a CRL issued in the same second as the timestamp is not newer.
    let same = crl(&p.root, None, Time { hour: 12, minute: 0, second: 5, ..t(2026, 11, 23) }, t(2026, 12, 20));
    assert_eq!(run(&p, &input, Some(&same), &f).unwrap_err().code(), "crl_stale");
    // Issued after the timestamp's genTime: extends (the seal's own /M, 12:00:00, is not the time).
    let after = crl(&p.root, None, Time { hour: 12, minute: 0, second: 6, ..t(2026, 11, 23) }, t(2026, 12, 20));
    run(&p, &input, Some(&after), &f).expect("a CRL newer than the last signature timestamp extends");
}

#[test]
fn without_a_signature_timestamp_the_signature_time_is_its_date() {
    let p = pki();
    let input = sealed_with(&p, None);
    let f = fetcher(&p, true, false);
    let before = crl(&p.root, None, Time { hour: 11, minute: 59, second: 0, ..t(2026, 11, 23) }, t(2026, 12, 20));
    assert_eq!(run(&p, &input, Some(&before), &f).unwrap_err().code(), "crl_stale");
    let after = crl(&p.root, None, Time { hour: 12, minute: 0, second: 1, ..t(2026, 11, 23) }, t(2026, 12, 20));
    run(&p, &input, Some(&after), &f).expect("a CRL newer than the seal's /M extends");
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

/// A fetcher that records every address it is asked for, then answers as `inner` does.
struct Logged<'a> {
    inner: &'a FakeFetch,
    urls: RefCell<Vec<String>>,
}

impl<'a> Logged<'a> {
    fn new(inner: &'a FakeFetch) -> Self {
        Logged { inner, urls: RefCell::new(Vec::new()) }
    }
}

impl Fetch for Logged<'_> {
    fn get(&self, url: &str) -> Option<Vec<u8>> {
        self.urls.borrow_mut().push(url.to_string());
        self.inner.get(url)
    }
    fn ocsp(&self, url: &str, request: &[u8]) -> Option<Vec<u8>> {
        self.urls.borrow_mut().push(url.to_string());
        self.inner.ocsp(url, request)
    }
}

#[test]
fn a_stale_instance_crl_fails_before_anything_is_fetched() {
    let p = pki();
    let input = sealed(&p);
    let f = fetcher(&p, true, false);
    let logged = Logged::new(&f);
    let tsa = TestTsa(&p.tsa, &[]);
    let before = crl(&p.root, None, t(2026, 11, 20), t(2026, 12, 20));
    let ltv = Ltv { instance_crl: Some(&before), fetch: &logged, issuers: &[], tsa: &tsa, date: LTV_AT, field: ARCHIVE };
    assert_eq!(extend(&input, &p.seal, &ltv).unwrap_err().code(), "crl_stale");
    assert!(logged.urls.borrow().is_empty(), "a CRL that cannot pass costs no fetch: {:?}", logged.urls.borrow());
    // No CRL at all: the same, before any fetch.
    let ltv = Ltv { instance_crl: None, ..ltv };
    assert_eq!(extend(&input, &p.seal, &ltv).unwrap_err().code(), "crl_unavailable");
    assert!(logged.urls.borrow().is_empty(), "{:?}", logged.urls.borrow());
}

/// Addresses inside the host's network that a requester's certificate names.
const PLANTED_URLS: [&str; 3] = ["http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:6379/crl", "http://10.0.0.1/ocsp"];

/// The requester's file with an RFC 3161 signature dictionary that no field holds and that has
/// no /ByteRange, whose token's certificate names [`PLANTED_URLS`].
fn planted_form() -> Vec<u8> {
    let absent = issue("Planted CA", 50, None, &ca_exts());
    let exts = vec![
        ext("2.5.29.37", true, &der::seq(&[&der::oid("1.3.6.1.5.5.7.3.8")])),
        crl_dp(PLANTED_URLS[1]),
        ext(
            "1.3.6.1.5.5.7.1.1",
            false,
            &der::seq(&[
                &der::seq(&[&der::oid("1.3.6.1.5.5.7.48.1"), &uri(PLANTED_URLS[2])]),
                &der::seq(&[&der::oid("1.3.6.1.5.5.7.48.2"), &uri(PLANTED_URLS[0])]),
            ]),
        ),
    ];
    let planted = issue("Planted signer", 51, Some(&absent), &exts);
    let q = TimestampQuery { digest: DigestAlg::Sha256, imprint: vec![7; 32], policy: None, nonce: None, certificate_request: true };
    let reply = respond(
        TimestampSigner { key: &planted.key, certificate: &planted.cert, chain: &[], digest: DigestAlg::Sha256 },
        TimestampIssuance { query: &q, policy: "1.2.3.4", generation_time: Time { hour: 11, ..t(2026, 11, 23) }, serial: 1 },
    )
    .expect("token");
    let token = parse_response(&reply, &q).expect("parses").raw;
    let mut doc = pdfcraft_cos::Document::open(Arc::new(form())).expect("opens");
    let mut d = pdfcraft_cos::Dict::new();
    d.set(b"Type".to_vec(), Object::name("DocTimeStamp"));
    d.set(b"SubFilter".to_vec(), Object::name("ETSI.RFC3161"));
    d.set(b"Contents".to_vec(), Object::String(pdfcraft_cos::PdfString { bytes: token, hex: true }));
    let r = doc.add(Object::Dict(d));
    let root = doc.root().expect("catalog");
    doc.update_dict(root, |c| c.set(b"Planted".to_vec(), Object::Ref(r))).expect("links");
    pdfcraft_cos::write_incremental(&doc, &pdfcraft_cos::SaveOptions::default()).expect("saves")
}

#[test]
fn a_planted_signature_dictionary_is_not_collected_and_its_addresses_are_never_fetched() {
    let p = pki();
    let tsa = TestTsa(&p.tsa, &[]);
    let input = sealed_from(&p, &planted_form(), Some(&tsa));
    let f = fetcher(&p, true, false);
    let logged = Logged::new(&f);
    let icrl = instance_crl(&p);
    let ltv = Ltv { instance_crl: Some(&icrl), fetch: &logged, issuers: &[], tsa: &tsa, date: LTV_AT, field: ARCHIVE };
    let out = extend(&input, &p.seal, &ltv).expect("extends the instance's own signatures");
    for url in logged.urls.borrow().iter() {
        assert!(!PLANTED_URLS.contains(&url.as_str()), "fetched a planted address: {url}");
    }
    assert!(logged.urls.borrow().iter().any(|u| u == TSA_CRL_URL), "the instance's own evidence was fetched");
    let s = store(&out.bytes);
    assert!(s.certs.contains(&p.seal.certificate.raw) && s.certs.contains(&p.tsa.cert.raw));
}
