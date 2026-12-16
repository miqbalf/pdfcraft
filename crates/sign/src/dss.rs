//! The Document Security Store (ISO 32000-2 §12.8.4.3, formerly A.6.5): a `/DSS` dictionary in
//! the catalog holds certificates and revocation evidence (OCSP responses, CRLs) so signatures
//! stay verifiable offline (PAdES B-LT), and `/VRI` indexes the evidence per signature.
//!
//! Evidence is caller-supplied DER for now: validating OCSP responses and CRLs themselves is
//! the remaining piece of the LTV plan. Embedding never rewrites signed bytes — it appends an
//! incremental update, which the change classifier treats as a permitted "document security
//! store" change.

use pdfcraft_cos::{Dict, Document, Object, SaveOptions, Stream};

use crate::SignError;

/// Revocation evidence to embed, as DER blobs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Evidence {
    pub certs: Vec<Vec<u8>>,
    pub ocsps: Vec<Vec<u8>>,
    pub crls: Vec<Vec<u8>>,
}

/// Uppercase-hex SHA-1 of a signature's `/Contents` — the `/VRI` key convention.
fn vri_key(contents: &[u8]) -> String {
    crate::keys::DigestAlg::Sha1.digest(&[contents]).iter().map(|b| format!("{b:02X}")).collect()
}

/// Merge `evidence` into the catalog's `/DSS` (deduplicating byte-identical blobs against any
/// existing store), add `/VRI` entries for every signature in the file, and return the file
/// written incrementally.
///
/// An existing store only grows: its objects keep their numbers, its arrays keep every entry and
/// gain the new evidence, and its `/VRI` entries stay as they are. A signature or document
/// timestamp made after the store (a PAdES B-LTA archive timestamp) then sees the next store as
/// added validation data, not as a rewrite of what it signed; nor is an earlier store left behind
/// as a stray object that a validator judging later changes cannot place.
pub fn embed(doc: &Document, evidence: &Evidence) -> Result<Vec<u8>, SignError> {
    let mut doc = doc.clone();
    let root = doc.root().ok_or_else(|| SignError::Pdf("the document has no catalog".into()))?;
    let store_ref = doc.get(root).as_dict().and_then(|c| c.get(b"DSS").and_then(Object::as_ref));
    let existing = doc.get(root).as_dict().and_then(|c| c.get(b"DSS").cloned()).map(|d| doc.resolve(&d)).and_then(|d| d.as_dict().cloned());

    // What is already in the store, so the update only appends new bytes.
    let mut lists = [List::new(b"Certs"), List::new(b"OCSPs"), List::new(b"CRLs")];
    if let Some(d) = &existing {
        let mut budget = MAX_EXISTING_EVIDENCE;
        // Shared by the three reads: a stream listed under two keys is decoded and charged once.
        let mut decoded = std::collections::HashMap::new();
        for list in &mut lists {
            pull(&doc, d, list.key, &mut list.blobs, &mut budget, &mut decoded)?;
            list.array = d.get(list.key).and_then(Object::as_ref);
            list.items = d.get(list.key).map(|o| doc.resolve(o)).and_then(|o| o.as_array().cloned()).unwrap_or_default();
        }
    }
    let [certs, ocsps, crls] = &mut lists;
    for (list, new) in [(&mut *certs, &evidence.certs), (&mut *ocsps, &evidence.ocsps), (&mut *crls, &evidence.crls)] {
        for blob in new {
            if !list.blobs.iter().any(|b| b == blob) {
                list.blobs.push(blob.clone());
                let r = embed_stream(&mut doc, blob);
                list.items.push(Object::Ref(r));
            }
        }
    }
    if lists.iter().all(|l| l.blobs.is_empty()) {
        return Err(SignError::Pdf("no evidence to embed".into()));
    }
    let mut dss = existing.clone().unwrap_or_default();
    // Only the entries ISO 32000-2 §12.8.4.3 (Table 260) defines: a validator judging later
    // changes under DocMDP P 1, or a lock's `/P 1`, accepts a store of these alone.
    dss.set(b"Type".to_vec(), Object::name("DSS"));
    // Each list is one indirect array the store and every signature's VRI entry point to, so the
    // output does not grow with signatures times evidence. An indirect list is updated in place.
    let mut refs: [Option<Object>; 3] = [None, None, None];
    for (list, out) in lists.iter().zip(refs.iter_mut()) {
        if list.items.is_empty() {
            continue;
        }
        let r = match list.array {
            Some(r) => {
                doc.set(r, Object::Array(list.items.clone()));
                r
            }
            None => doc.add(Object::Array(list.items.clone())),
        };
        dss.set(list.key.to_vec(), Object::Ref(r));
        *out = Some(Object::Ref(r));
    }
    let [cert_list, ocsp_list, crl_list] = refs;
    // Keep any existing /VRI entries, then cover every signature that has none.
    let mut vri =
        existing.as_ref().and_then(|d| d.get(b"VRI").cloned()).map(|v| doc.resolve(&v)).and_then(|v| v.as_dict().cloned()).unwrap_or_default();
    for contents in crate::pdf::signature_contents(&doc) {
        let key = vri_key(&contents).into_bytes();
        if vri.contains(&key) {
            continue;
        }
        let mut e = Dict::new();
        e.set(b"Type".to_vec(), Object::name("VRI"));
        for (k, l) in [(&b"Cert"[..], &cert_list), (b"OCSP", &ocsp_list), (b"CRL", &crl_list)] {
            if let Some(l) = l {
                e.set(k.to_vec(), l.clone());
            }
        }
        vri.set(key, Object::Dict(e));
    }
    if !vri.is_empty() {
        let vri_ref = existing.as_ref().and_then(|d| d.get(b"VRI").and_then(Object::as_ref));
        match vri_ref {
            Some(r) => doc.set(r, Object::Dict(vri)),
            None => dss.set(b"VRI".to_vec(), Object::Dict(vri)),
        }
    }
    match store_ref {
        Some(r) => doc.set(r, Object::Dict(dss)),
        None => {
            let dss_ref = doc.add(Object::Dict(dss));
            doc.update_dict(root, |c| c.set(b"DSS".to_vec(), Object::Ref(dss_ref)))?;
        }
    }
    // What the user removed again before this (a cleared redaction mark) stays out of the file,
    // as in a save; the store and everything in it are reachable from the catalog.
    Ok(pdfcraft_cos::write_incremental(&doc, &SaveOptions { drop_unlinked: true, ..SaveOptions::default() })?)
}

/// One of the store's evidence lists while [`embed`] extends it.
struct List {
    key: &'static [u8],
    /// The evidence it holds, each content once.
    blobs: Vec<Vec<u8>>,
    /// Its array object, when it is one of its own.
    array: Option<pdfcraft_cos::ObjRef>,
    /// The array's entries as they are, then the new evidence.
    items: Vec<Object>,
}

impl List {
    fn new(key: &'static [u8]) -> Self {
        Self { key, blobs: Vec::new(), array: None, items: Vec::new() }
    }
}

/// Every certificate the signatures of `doc` carry: each signature's CMS certificates, those of
/// the RFC 3161 token attached to it, and those of each document timestamp's token. What a
/// B-LT store needs revocation data for. Deduplicated by their DER; unreadable signatures add
/// nothing.
pub fn signature_certificates(doc: &Document) -> Vec<crate::Certificate> {
    certificates_in(crate::pdf::signature_contents(doc))
}

/// [`signature_certificates`] for the signature fields named in `fields` only: each must be a field
/// of the form whose value has a `/ByteRange`. A signature dictionary no field holds is never
/// read, so a caller that names the signatures it made takes no certificate a file planted.
pub fn signature_certificates_of(doc: &Document, fields: &[&str]) -> Vec<crate::Certificate> {
    certificates_in(named(doc, fields).map(|(contents, _)| contents))
}

/// The `/Contents` and `/M` of the signature fields of `doc` named in `fields`.
fn named<'a>(doc: &Document, fields: &'a [&str]) -> impl Iterator<Item = (Vec<u8>, Option<String>)> + 'a {
    crate::pdf::field_signature_values(doc).into_iter().filter(|(name, _, _)| fields.contains(&name.as_str())).map(|(_, contents, m)| (contents, m))
}

fn certificates_in(contents: impl IntoIterator<Item = Vec<u8>>) -> Vec<crate::Certificate> {
    let mut out: Vec<crate::Certificate> = Vec::new();
    let mut add = |c: crate::Certificate| {
        if !out.iter().any(|o| o.raw == c.raw) {
            out.push(c);
        }
    };
    for contents in contents {
        // /Contents is zero-padded after the DER.
        let Ok(sd) = crate::cms::SignedData::parse(trim_padding(&contents)) else { continue };
        for c in sd.certificates {
            add(c);
        }
        if let Some(token) = sd.signer.timestamp_token.as_deref() {
            for c in crate::timestamp::token_certs(token) {
                add(c);
            }
        }
    }
    out
}

/// When one signature of a document was made, and the certificate that made it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureTime {
    pub signer: crate::Certificate,
    /// The generation time of the RFC 3161 token attached to the signature (its
    /// signature-timestamp, the time a validator takes as the best signature time) when there is
    /// one that parses, else the CMS signing-time attribute, else the signature dictionary's
    /// `/M`. A document timestamp's time is its own token's generation time.
    pub time: crate::Time,
}

/// Every signature (and document timestamp) of `doc` with its signer certificate and its time
/// ([`SignatureTime`]). A signature that cannot be read, names no signer certificate it carries,
/// or has no time at all is left out. The tokens are parsed and their own CMS signature checked,
/// but their authority is not judged: this says when, not whether to trust it.
pub fn signature_times(doc: &Document) -> Vec<SignatureTime> {
    times_in(crate::pdf::signature_values(doc))
}

/// [`signature_times`] for the signature fields named in `fields` only, as
/// [`signature_certificates_of`] selects them.
pub fn signature_times_of(doc: &Document, fields: &[&str]) -> Vec<SignatureTime> {
    times_in(named(doc, fields))
}

fn times_in(values: impl IntoIterator<Item = (Vec<u8>, Option<String>)>) -> Vec<SignatureTime> {
    let mut out = Vec::new();
    for (contents, m) in values {
        let der = trim_padding(&contents);
        let Ok(sd) = crate::cms::SignedData::parse(der) else { continue };
        let Some(signer) = sd.signer_certificate().cloned() else { continue };
        let own_token = (sd.signer.content_type.as_deref() == Some(crate::timestamp::TST_INFO))
            .then(|| crate::timestamp::parse_token(der).ok().map(|t| t.gen_time))
            .flatten();
        let attached = sd.signer.timestamp_token.as_deref().and_then(|t| crate::timestamp::parse_token(t).ok()).map(|t| t.gen_time);
        let time = own_token.or(attached).or(sd.signer.signing_time).or_else(|| m.as_deref().and_then(crate::Time::from_pdf));
        if let Some(time) = time {
            out.push(SignatureTime { signer, time });
        }
    }
    out
}

/// The DER at the start of a zero-padded `/Contents`.
fn trim_padding(contents: &[u8]) -> &[u8] {
    match crate::der::Tlv::parse(contents) {
        Ok((_, rest)) => &contents[..contents.len() - rest.len()],
        Err(_) => contents,
    }
}

/// Store one DER blob as a `/Type /Embed` stream.
fn embed_stream(doc: &mut Document, blob: &[u8]) -> pdfcraft_cos::ObjRef {
    let mut d = Dict::new();
    d.set(b"Type".to_vec(), Object::name("Embed"));
    doc.add(Object::Stream(Stream::from_raw(d, blob.to_vec())))
}

/// Most decoded bytes of the store's existing evidence one [`embed`] reads. The store is rewritten
/// as a union, so what is there has to be read; a file whose evidence is larger than this is
/// refused rather than extended, never silently trimmed.
const MAX_EXISTING_EVIDENCE: usize = 256 << 20;

/// Pull the raw bytes of an existing DSS array into `into`, each stream once (however often the
/// array lists it) and each distinct content once, spending the decoded size from `budget`.
fn pull(
    doc: &Document,
    dss: &Dict,
    key: &[u8],
    into: &mut Vec<Vec<u8>>,
    budget: &mut usize,
    decoded: &mut std::collections::HashMap<pdfcraft_cos::ObjRef, Vec<u8>>,
) -> Result<(), SignError> {
    let Some(a) = dss.get(key).map(|o| doc.resolve(o)).and_then(|o| o.as_array().cloned()) else {
        return Ok(());
    };
    let mut seen_refs = std::collections::HashSet::new();
    let mut seen_content: std::collections::HashSet<Vec<u8>> = into.iter().map(|b| crate::keys::DigestAlg::Sha256.digest(&[b.as_slice()])).collect();
    for item in a {
        if item.as_ref().is_some_and(|r| !seen_refs.insert(r)) {
            continue;
        }
        // A stream another DSS array already read is reused: it is neither decoded again nor
        // charged twice, so a store that lists the same evidence under two keys still fits.
        let bytes = match item.as_ref().and_then(|r| decoded.get(&r).cloned()) {
            Some(bytes) => bytes,
            None => {
                let o = doc.resolve(&item);
                let Object::Stream(s) = &*o else { continue };
                let too_big = || SignError::Pdf("the document's existing validation data is too large to extend".into());
                match s.decoded_within(*budget) {
                    Ok(bytes) => {
                        *budget = budget.checked_sub(bytes.len()).ok_or_else(too_big)?;
                        if let Some(r) = item.as_ref() {
                            decoded.insert(r, bytes.clone());
                        }
                        bytes
                    }
                    // The allowance is spent: refuse, rather than drop evidence the store holds.
                    Err(e) if e.to_string().contains("exceeds the limit") => return Err(too_big()),
                    // Not decodable at all: skipped, as before.
                    Err(_) => continue,
                }
            }
        };
        if seen_content.insert(crate::keys::DigestAlg::Sha256.digest(&[bytes.as_slice()])) {
            into.push(bytes);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(blobs: &[&[u8]], listed: &[usize]) -> (Document, Dict) {
        let mut doc = Document::new_empty();
        let refs: Vec<_> = blobs.iter().map(|b| doc.add(Object::Stream(Stream::from_raw(Dict::new(), b.to_vec())))).collect();
        let mut dss = Dict::new();
        dss.set(b"Certs".to_vec(), Object::Array(listed.iter().map(|i| Object::Ref(refs[*i])).collect()));
        (doc, dss)
    }

    #[test]
    fn a_stream_listed_many_times_is_read_once_and_the_decoded_size_is_spent() {
        let (doc, dss) = store(&[&[1; 100], &[1; 100], &[2; 50]], &[0, 0, 0, 1, 2, 2]);
        let mut out = Vec::new();
        let mut budget = 1000;
        pull(&doc, &dss, b"Certs", &mut out, &mut budget, &mut std::collections::HashMap::new()).unwrap();
        // Two distinct streams are listed with the same bytes: one copy; the repeats were not read.
        assert_eq!(out, [vec![1; 100], vec![2; 50]]);
        assert_eq!(budget, 1000 - 100 - 100 - 50);
        // Past the allowance the store is refused, not trimmed.
        let mut budget = 120;
        assert!(pull(&doc, &dss, b"Certs", &mut Vec::new(), &mut budget, &mut std::collections::HashMap::new()).is_err());
    }
}
