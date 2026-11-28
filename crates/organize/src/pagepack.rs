//! Page content packages: the unit in which a live session shares one page's content edits
//! (PL1 design §1, "How content edits merge").
//!
//! A **package** is a self-contained one-page PDF holding a page's content streams and the
//! resources they use: no annotations, structure tree, form fields, outline or document
//! information. Peers [`install`] it on their copy of the page, which keeps the page object, its
//! live id, annotations, rotation and boxes, so only what the page draws changes.
//!
//! - [`package`] copies the content streams and resources as they are stored (fonts, images and
//!   form XObjects keep their bytes and filters; nothing is decoded or re-encoded), drops the
//!   XObjects the page never draws, and writes the result with PdfCraft's own full writer.
//! - **Determinism.** The same page of the same file gives the same bytes, and so the same
//!   [`sha256_hex`]: objects are numbered in the order the page's dictionaries list them, the
//!   writer adds no date, and the file identifier is derived from the written bytes. It does not
//!   hold across edits that produce equal-looking content in different bytes: a content edit that
//!   subsets or re-embeds a font at edit time, recompresses a stream, or orders resource entries
//!   differently gives a different package for a page that draws the same.
//! - [`install`] refuses a package that is over [`MAX_PACKAGE_BYTES`], is not exactly one page,
//!   is encrypted, carries JavaScript or actions that run by themselves (`/OpenAction`, `/AA`),
//!   carries annotations, or cannot be read. It never panics, and a refused package leaves the
//!   document as it was.
//! - Installed objects get new numbers in the document. Resources equal to ones the page used
//!   before (an unchanged font) are shared rather than stored again; nothing else in the document
//!   changes, except that layers (optional content groups) the content uses are registered in the
//!   catalog's `/OCProperties`, as Insert Pages does.
//! - [`split_for_wire`] says whether a package travels inline in the replica
//!   ([`MAX_INLINE_BYTES`] or less) or through the room's blob store.

use std::collections::HashMap;
use std::sync::Arc;

use pdfcraft_cos::{CosError, Dict, Document, ObjRef, Object, SaveOptions, write_full};
use sha2::{Digest, Sha256};

use crate::OrganizeError;
use crate::import::{Copier, register_layers};

/// The largest package a live page may share, in bytes (the live blob store's limit).
pub const MAX_PACKAGE_BYTES: usize = 32 << 20;
/// Packages up to this size travel inside the shared replica; larger ones go through the blob store.
pub const MAX_INLINE_BYTES: usize = 256 << 10;
/// More objects than any one page's content and resources use.
const MAX_PACKAGE_OBJECTS: usize = 100_000;
/// The decompression bound for a package's object streams (they hold dictionaries, not content).
const PACKAGE_STREAM_LIMIT: usize = 64 << 20;
/// Values looked into while checking a package for scripts, across all its objects.
const MAX_SCAN_VALUES: usize = 8_000_000;

/// Why a page could not be packaged, or a package was refused.
#[derive(Debug, thiserror::Error, PartialEq)]
pub enum PackageError {
    #[error("the page content is {size} bytes, more than the {} MiB a live page may share", MAX_PACKAGE_BYTES >> 20)]
    TooLarge { size: usize },
    #[error("a page content package holds exactly one page; this one holds {0}")]
    NotOnePage(usize),
    #[error("the page content package is encrypted")]
    Encrypted,
    #[error("the page content package carries JavaScript or actions that run by themselves")]
    Script,
    #[error("the page content package carries annotations")]
    Annotations,
    #[error("the page content package can't be read: {0}")]
    Unreadable(String),
    #[error("{0}")]
    Organize(#[from] OrganizeError),
}

/// How a package travels: inside the replica, or as a blob named by its SHA-256.
#[derive(Debug, PartialEq)]
pub enum Wire<'a> {
    Inline { sha256: String, bytes: &'a [u8] },
    Blob { sha256: String, size: usize },
}

/// The leaf page `page` of `doc`, with its inherited attributes resolved.
fn leaf(doc: &Document, page: ObjRef) -> Result<Dict, PackageError> {
    crate::walk(doc)?
        .into_iter()
        .find(|(r, _)| *r == page)
        .map(|(_, attrs)| attrs)
        .ok_or_else(|| OrganizeError::Invalid(format!("object {} is not a page of this document", page.num)).into())
}

/// The content of page `page` of `doc` as a package: a one-page PDF with the page's content
/// streams, the resources they use and its media box, and nothing else.
pub fn package(doc: &Document, page: ObjRef) -> Result<Vec<u8>, PackageError> {
    let attrs = leaf(doc, page)?;
    let own = doc.get(page).as_dict().cloned().unwrap_or_default();
    let resources = attrs.get(b"Resources").cloned().unwrap_or(Object::Dict(Dict::new()));
    let contents = own.get(b"Contents").cloned().unwrap_or(Object::Null);
    let both = Object::Array(vec![resources, contents]);
    crate::reachable(doc, &both, MAX_PACKAGE_OBJECTS, MAX_PACKAGE_BYTES)?;

    let mut out = Document::new_empty();
    let pages = crate::pages_root(&out)?;
    let mut copier = Copier::new(doc, HashMap::new(), HashMap::new());
    let copied = copier.copy_value(&mut out, &both, None)?;
    let media_box = match attrs.get(b"MediaBox") {
        Some(m) => copier.copy_value(&mut out, m, None)?,
        None => Object::Array([0.0, 0.0, 612.0, 792.0].iter().map(|v| Object::Real(*v)).collect()),
    };
    register_layers(&mut out, doc, &copier.ocgs)?;
    let mut held = match copied {
        Object::Array(a) => a.into_iter(),
        _ => Vec::new().into_iter(),
    };
    let resources = held.next().unwrap_or(Object::Dict(Dict::new()));
    let contents = held.next().unwrap_or(Object::Null);

    let mut pd = Dict::new();
    pd.set(b"Type".to_vec(), Object::name("Page"));
    pd.set(b"Parent".to_vec(), Object::Ref(pages));
    pd.set(b"MediaBox".to_vec(), media_box);
    pd.set(b"Resources".to_vec(), resources);
    if !matches!(contents, Object::Null) {
        pd.set(b"Contents".to_vec(), contents);
    }
    let p = out.add(pd);
    out.update_dict(pages, |d| {
        d.set(b"Kids".to_vec(), Object::Array(vec![Object::Ref(p)]));
        d.set(b"Count".to_vec(), Object::Int(1));
    })
    .map_err(OrganizeError::from)?;
    // A resource dictionary shared by many pages lists every image of the document.
    crate::prune::prune_unused_xobjects(&mut out)?;
    let bytes = write_full(&out, &SaveOptions::default()).map_err(OrganizeError::from)?;
    if bytes.len() > MAX_PACKAGE_BYTES {
        return Err(PackageError::TooLarge { size: bytes.len() });
    }
    Ok(bytes)
}

/// Replace the content of page `page` of `doc` (its `/Contents` and `/Resources`) with that of
/// `package`, keeping the page object and everything else on it. A refused package leaves `doc`
/// unchanged.
pub fn install(doc: &mut Document, page: ObjRef, package: &[u8]) -> Result<(), PackageError> {
    let pkg = open_package(package)?;
    let pkg_pages = crate::walk(&pkg).map_err(|e| PackageError::Unreadable(e.to_string()))?;
    let [(pkg_page, attrs)] = pkg_pages.as_slice() else { return Err(PackageError::NotOnePage(pkg_pages.len())) };
    let pkg_dict = pkg.get(*pkg_page).as_dict().cloned().unwrap_or_default();
    let annotated = pkg_dict.get(b"Annots").is_some_and(|a| match &*pkg.resolve(a) {
        Object::Array(a) => !a.is_empty(),
        Object::Null => false,
        _ => true,
    });
    if annotated {
        return Err(PackageError::Annotations);
    }
    let target = leaf(doc, page)?;
    let resources = attrs.get(b"Resources").cloned().unwrap_or(Object::Dict(Dict::new()));
    let contents = pkg_dict.get(b"Contents").cloned().unwrap_or(Object::Null);
    let both = Object::Array(vec![resources, contents]);
    crate::reachable(&pkg, &both, MAX_PACKAGE_OBJECTS, MAX_PACKAGE_BYTES)?;

    // Worked on a copy (copy-on-write, so cheap), which replaces `doc` only when all went well.
    let mut work = doc.clone();
    let mut copier = Copier::new(&pkg, HashMap::new(), HashMap::new());
    let copied = copier.copy_value(&mut work, &both, None)?;
    register_layers(&mut work, &pkg, &copier.ocgs)?;
    // Held in an array object while equal resources merge, so the references in it follow them.
    let holder = work.add(copied);
    let mut created: Vec<ObjRef> = copier.map.values().copied().collect();
    created.push(holder);
    // Where equal resources are: what the page drew with before (an unchanged font or image).
    let previous = target.get(b"Resources").and_then(|r| crate::reachable(&work, r, MAX_PACKAGE_OBJECTS, usize::MAX).ok()).unwrap_or_default();
    crate::dedupe::dedupe_among(&mut work, &created, &previous);
    let held = work.get(holder).as_array().cloned().unwrap_or_default();
    work.free(holder);
    let mut held = held.into_iter();
    let resources = held.next().unwrap_or(Object::Dict(Dict::new()));
    let contents = held.next().unwrap_or(Object::Null);
    work.update_dict(page, |d| {
        d.set(b"Resources".to_vec(), resources);
        if matches!(contents, Object::Null) {
            d.remove(b"Contents");
        } else {
            d.set(b"Contents".to_vec(), contents);
        }
    })
    .map_err(OrganizeError::from)?;
    *doc = work;
    Ok(())
}

/// Parse `bytes` as a package, refusing what a package never is.
fn open_package(bytes: &[u8]) -> Result<Document, PackageError> {
    if bytes.len() > MAX_PACKAGE_BYTES {
        return Err(PackageError::TooLarge { size: bytes.len() });
    }
    let doc = match Document::open_with_stream_limit(Arc::new(bytes.to_vec()), None, PACKAGE_STREAM_LIMIT) {
        Ok(doc) => doc,
        Err(CosError::NeedsPassword | CosError::WrongPassword) => return Err(PackageError::Encrypted),
        Err(e) => return Err(PackageError::Unreadable(e.to_string())),
    };
    if doc.security().is_some() || doc.trailer().contains(b"Encrypt") {
        return Err(PackageError::Encrypted);
    }
    let numbers = doc.object_numbers();
    if numbers.len() > MAX_PACKAGE_OBJECTS {
        return Err(PackageError::Unreadable(format!("it has more than {MAX_PACKAGE_OBJECTS} objects")));
    }
    // Every object, referenced or not: a package is small, and nothing in it may run.
    let mut budget = MAX_SCAN_VALUES;
    scripted(&Object::Dict(doc.trailer().clone()), &mut budget)?;
    for (_, obj) in doc.scan_objects_subset(numbers) {
        let obj = obj.map_err(|e| PackageError::Unreadable(e.to_string()))?;
        scripted(&obj, &mut budget)?;
    }
    Ok(doc)
}

/// Refuse `value` when anything in it is a script or an action that runs by itself. Looks
/// through nested arrays and dictionaries without recursing, within `budget` values in all.
fn scripted(value: &Object, budget: &mut usize) -> Result<(), PackageError> {
    let mut pending = vec![value];
    while let Some(o) = pending.pop() {
        *budget = budget.checked_sub(1).ok_or_else(|| PackageError::Unreadable("it is nested too deeply or too widely".into()))?;
        match o {
            Object::Array(a) => pending.extend(a.iter()),
            Object::Dict(_) | Object::Stream(_) => {
                let Some(d) = o.as_dict() else { continue };
                if d.contains(b"JS")
                    || d.contains(b"AA")
                    || d.contains(b"OpenAction")
                    || d.contains(b"JavaScript")
                    || d.name(b"S") == Some(b"JavaScript")
                {
                    return Err(PackageError::Script);
                }
                pending.extend(d.iter().map(|(_, v)| v));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Whether `package` travels inline (at most [`MAX_INLINE_BYTES`]) or as a blob, with its name.
pub fn split_for_wire(package: &[u8]) -> Wire<'_> {
    let sha256 = sha256_hex(package);
    if package.len() <= MAX_INLINE_BYTES { Wire::Inline { sha256, bytes: package } } else { Wire::Blob { sha256, size: package.len() } }
}

/// The SHA-256 of `bytes` in lowercase hex: a package's name in the replica and the blob store.
pub fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest.iter() {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 15)]));
    }
    out
}

#[cfg(test)]
mod tests;
