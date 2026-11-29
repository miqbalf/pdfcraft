//! Page content packages: built in code, checked by rendering the page at 72 dpi.

use std::collections::HashSet;
use std::sync::Arc;

use pdfcraft_cos::{Algorithm, Dict, Document, NewEncryption, ObjRef, Object, PdfString, SaveOptions, Stream, write_full, write_incremental};

use super::*;

/// An OFL font already in the repository (`assets/fonts`, see `ATTRIBUTION.toml`), embedded so a
/// package has a font file to carry.
const INTER: &[u8] = include_bytes!("../../../../assets/fonts/Inter-Regular.ttf");

fn dict(entries: Vec<(&str, Object)>) -> Dict {
    let mut d = Dict::new();
    for (k, v) in entries {
        d.set(k.as_bytes().to_vec(), v);
    }
    d
}

fn nums(v: &[f64]) -> Object {
    Object::Array(v.iter().map(|x| Object::Real(*x)).collect())
}

fn name(s: &str) -> Object {
    Object::name(s)
}

fn open(bytes: Vec<u8>) -> Document {
    Document::open(Arc::new(bytes)).expect("opens")
}

fn pages_node(doc: &Document) -> ObjRef {
    crate::pages_root(doc).expect("page tree")
}

fn page_ref(doc: &Document, index: usize) -> ObjRef {
    crate::pages(doc).expect("pages")[index].obj
}

fn helvetica(doc: &mut Document) -> ObjRef {
    doc.add(Object::Dict(dict(vec![("Type", name("Font")), ("Subtype", name("Type1")), ("BaseFont", name("Helvetica"))])))
}

fn inter(doc: &mut Document) -> ObjRef {
    let file = doc.add(Object::Stream(Stream::flate(dict(vec![("Length1", Object::Int(INTER.len() as i64))]), INTER)));
    let descriptor = doc.add(Object::Dict(dict(vec![
        ("Type", name("FontDescriptor")),
        ("FontName", name("Inter-Regular")),
        ("Flags", Object::Int(32)),
        ("FontBBox", nums(&[-200.0, -300.0, 1200.0, 1000.0])),
        ("ItalicAngle", Object::Int(0)),
        ("Ascent", Object::Int(969)),
        ("Descent", Object::Int(-242)),
        ("CapHeight", Object::Int(727)),
        ("StemV", Object::Int(80)),
        ("FontFile2", Object::Ref(file)),
    ])));
    doc.add(Object::Dict(dict(vec![
        ("Type", name("Font")),
        ("Subtype", name("TrueType")),
        ("BaseFont", name("Inter-Regular")),
        ("Encoding", name("WinAnsiEncoding")),
        ("FirstChar", Object::Int(32)),
        ("LastChar", Object::Int(126)),
        ("Widths", Object::Array((32..=126).map(|_| Object::Int(600)).collect())),
        ("FontDescriptor", Object::Ref(descriptor)),
    ])))
}

fn image(doc: &mut Document, rgb: &[u8; 12]) -> ObjRef {
    let d = dict(vec![
        ("Type", name("XObject")),
        ("Subtype", name("Image")),
        ("Width", Object::Int(2)),
        ("Height", Object::Int(2)),
        ("ColorSpace", name("DeviceRGB")),
        ("BitsPerComponent", Object::Int(8)),
    ]);
    doc.add(Object::Stream(Stream::flate(d, rgb)))
}

fn form(doc: &mut Document, font: ObjRef) -> ObjRef {
    let d = dict(vec![
        ("Type", name("XObject")),
        ("Subtype", name("Form")),
        ("BBox", nums(&[0.0, 0.0, 80.0, 40.0])),
        ("Resources", Object::Dict(dict(vec![("Font", Object::Dict(dict(vec![("H", Object::Ref(font))])))]))),
    ]);
    doc.add(Object::Stream(Stream::flate(d, b"0 0 1 rg 0 0 80 40 re f 1 g BT /H 10 Tf 4 15 Td (form) Tj ET")))
}

fn content(doc: &mut Document, ops: &str) -> ObjRef {
    doc.add(Object::Stream(Stream::flate(Dict::new(), ops.as_bytes())))
}

/// Two pages sharing one resource dictionary: Helvetica, (optionally) embedded Inter, an image, a
/// form XObject and an image nothing draws. Page 1 has an annotation, a live id, a rotation and a
/// crop box; the catalog has a structure tree and an outline, which no package may carry.
fn two_page_file(with_inter: bool) -> Vec<u8> {
    let mut doc = Document::new_empty();
    let pages = pages_node(&doc);
    let helv = helvetica(&mut doc);
    let mut fonts = dict(vec![("F1", Object::Ref(helv))]);
    if with_inter {
        let f = inter(&mut doc);
        fonts.set(b"F2".to_vec(), Object::Ref(f));
    }
    let im = image(&mut doc, &[255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 0]);
    let unused = image(&mut doc, &[9; 12]);
    let fm = form(&mut doc, helv);
    let resources = doc.add(Object::Dict(dict(vec![
        ("Font", Object::Dict(fonts)),
        ("XObject", Object::Dict(dict(vec![("Im1", Object::Ref(im)), ("Fm1", Object::Ref(fm)), ("Unused", Object::Ref(unused))]))),
    ])));
    let inter_text = if with_inter { "BT /F2 16 Tf 20 60 Td (Inter text) Tj ET" } else { "" };
    let c0 = content(
        &mut doc,
        &format!("BT /F1 18 Tf 20 330 Td (Page one) Tj ET q 60 0 0 60 20 220 cm /Im1 Do Q q 1 0 0 1 120 120 cm /Fm1 Do Q {inter_text}"),
    );
    let c1 = content(&mut doc, "BT /F1 18 Tf 20 330 Td (Page two) Tj ET");
    let p0 = doc.add(Object::Null);
    let p1 = doc.add(Object::Null);
    let annot = doc.add(Object::Dict(dict(vec![
        ("Type", name("Annot")),
        ("Subtype", name("Square")),
        ("Rect", nums(&[200.0, 300.0, 260.0, 360.0])),
        ("C", nums(&[1.0, 0.0, 0.0])),
        ("P", Object::Ref(p0)),
        ("NM", Object::String(PdfString::literal("craft-live:1"))),
    ])));
    doc.set(
        p0,
        Object::Dict(dict(vec![
            ("Type", name("Page")),
            ("Parent", Object::Ref(pages)),
            ("MediaBox", nums(&[0.0, 0.0, 300.0, 400.0])),
            ("CropBox", nums(&[0.0, 0.0, 290.0, 390.0])),
            ("Rotate", Object::Int(90)),
            ("Resources", Object::Ref(resources)),
            ("Contents", Object::Ref(c0)),
            ("Annots", Object::Array(vec![Object::Ref(annot)])),
            ("PCLiveId", Object::String(PdfString::literal("100000003"))),
        ])),
    );
    doc.set(
        p1,
        Object::Dict(dict(vec![
            ("Type", name("Page")),
            ("Parent", Object::Ref(pages)),
            ("MediaBox", nums(&[0.0, 0.0, 300.0, 400.0])),
            ("Resources", Object::Ref(resources)),
            ("Contents", Object::Ref(c1)),
        ])),
    );
    doc.update_dict(pages, |d| {
        d.set(b"Kids".to_vec(), Object::Array(vec![Object::Ref(p0), Object::Ref(p1)]));
        d.set(b"Count".to_vec(), Object::Int(2));
    })
    .unwrap();
    let root = doc.root().unwrap();
    doc.update_dict(root, |d| {
        d.set(b"StructTreeRoot".to_vec(), Object::Dict(dict(vec![("Type", name("StructTreeRoot"))])));
        d.set(b"Outlines".to_vec(), Object::Dict(dict(vec![("Type", name("Outlines")), ("Count", Object::Int(0))])));
    })
    .unwrap();
    write_full(&doc, &SaveOptions::default()).unwrap()
}

/// A different file: one page whose resources (embedded Inter and an image) are inherited from
/// the page tree node.
fn other_file() -> Vec<u8> {
    let mut doc = Document::new_empty();
    let pages = pages_node(&doc);
    let f = inter(&mut doc);
    let im = image(&mut doc, &[0, 0, 0, 200, 0, 200, 0, 200, 200, 90, 90, 90]);
    let c = content(&mut doc, "0.9 0.9 0.2 rg 10 10 280 120 re f BT /F2 22 Tf 30 200 Td (Carried font) Tj ET q 80 0 0 80 150 260 cm /Pic Do Q");
    let p = doc.add(Object::Dict(dict(vec![("Type", name("Page")), ("Parent", Object::Ref(pages)), ("Contents", Object::Ref(c))])));
    doc.update_dict(pages, |d| {
        d.set(b"Kids".to_vec(), Object::Array(vec![Object::Ref(p)]));
        d.set(b"Count".to_vec(), Object::Int(1));
        d.set(b"MediaBox".to_vec(), nums(&[0.0, 0.0, 300.0, 400.0]));
        d.set(
            b"Resources".to_vec(),
            Object::Dict(dict(vec![
                ("Font", Object::Dict(dict(vec![("F2", Object::Ref(f))]))),
                ("XObject", Object::Dict(dict(vec![("Pic", Object::Ref(im))]))),
            ])),
        );
    })
    .unwrap();
    write_full(&doc, &SaveOptions::default()).unwrap()
}

/// A content edit on page `index`, as an editing mode would make one.
fn edit_page(doc: &mut Document, index: usize) {
    let c = content(
        doc,
        "1 0 0 rg 30 30 200 100 re f BT /F1 24 Tf 40 200 Td (Edited) Tj ET q 1 0 0 1 150 250 cm /Fm1 Do Q BT /F2 12 Tf 40 160 Td (Inter again) Tj ET",
    );
    let page = page_ref(doc, index);
    doc.update_dict(page, |d| d.set(b"Contents".to_vec(), Object::Ref(c))).unwrap();
}

/// The page as the renderer draws it at 72 dpi, from the saved file.
fn render(doc: &Document, page: usize) -> (u32, u32, Vec<u8>) {
    let bytes = write_incremental(doc, &SaveOptions::default()).unwrap();
    let mut renderer = pdfcraft_render::PageRenderer::new(Arc::new(bytes), pdfcraft_render::RenderConfig::default());
    let out = renderer.render(pdfcraft_render::RenderRequest { page, kind: pdfcraft_render::RequestKind::Pixels, scale: 1.0, ..Default::default() });
    assert!(out.error.is_none(), "render failed: {:?}", out.error);
    (out.width, out.height, out.rgba[..].to_vec())
}

fn reopen(doc: &Document) -> Document {
    open(write_incremental(doc, &SaveOptions::default()).unwrap())
}

#[test]
fn an_installed_package_renders_the_edited_page_on_another_copy() {
    let bytes = two_page_file(true);
    let mut editor = open(bytes.clone());
    let mut peer = open(bytes);
    edit_page(&mut editor, 0);
    assert_ne!(render(&peer, 0), render(&editor, 0), "the edit changes what the page shows");
    let other_page_before = render(&peer, 1);

    let pkg = package(&editor, page_ref(&editor, 0)).unwrap();
    let target = page_ref(&peer, 0);
    install(&mut peer, target, &pkg).unwrap();

    let peer = reopen(&peer);
    assert_eq!(render(&peer, 0), render(&editor, 0), "the peer's page draws as the editor's");
    assert_eq!(render(&peer, 1), other_page_before, "the other page is untouched");
}

#[test]
fn install_keeps_the_page_object_its_id_annotations_rotation_and_boxes() {
    let bytes = two_page_file(true);
    let mut editor = open(bytes.clone());
    edit_page(&mut editor, 0);
    let pkg = package(&editor, page_ref(&editor, 0)).unwrap();

    let mut peer = open(bytes);
    let page = page_ref(&peer, 0);
    let pages_before = crate::pages(&peer).unwrap();
    let before = peer.get(page).as_dict().cloned().unwrap();
    let old: HashSet<u32> = peer.object_numbers().into_iter().collect();
    install(&mut peer, page, &pkg).unwrap();

    assert_eq!(crate::pages(&peer).unwrap(), pages_before, "the same page objects, in the same order");
    let after = peer.get(page).as_dict().cloned().unwrap();
    for key in ["Type", "Parent", "MediaBox", "CropBox", "Rotate", "Annots", "PCLiveId"] {
        assert_eq!(after.get(key.as_bytes()), before.get(key.as_bytes()), "/{key} kept");
    }
    assert_ne!(after.get(b"Contents"), before.get(b"Contents"), "the content is the package's");
    for n in peer.modified_objects() {
        assert!(n == page.num || !old.contains(&n), "object {n} of the document changed");
    }

    let reopened = reopen(&peer);
    let d = reopened.get(page).as_dict().cloned().unwrap();
    let annots = reopened.resolve(d.get(b"Annots").unwrap());
    let annot = reopened.resolve(&annots.as_array().unwrap()[0]);
    assert!(annot.as_dict().unwrap().get(b"NM").is_some_and(|n| n.as_string().is_some_and(|s| s.text_eq("craft-live:1"))));
}

#[test]
fn two_packages_of_the_same_page_are_byte_identical() {
    let bytes = two_page_file(true);
    let one = open(bytes.clone());
    let two = open(bytes);
    let a = package(&one, page_ref(&one, 0)).unwrap();
    assert_eq!(a, package(&one, page_ref(&one, 0)).unwrap(), "packaged twice from one document");
    assert_eq!(a, package(&two, page_ref(&two, 0)).unwrap(), "packaged from another open of the same file");
    assert_eq!(sha256_hex(&a), sha256_hex(&package(&two, page_ref(&two, 0)).unwrap()));
    assert_ne!(sha256_hex(&a), sha256_hex(&package(&one, page_ref(&one, 1)).unwrap()), "another page, another name");
}

#[test]
fn a_package_from_another_file_carries_its_fonts() {
    let source = open(other_file());
    let mut target = open(two_page_file(false));
    assert_ne!(render(&target, 1), render(&source, 0));
    let pkg = package(&source, page_ref(&source, 0)).unwrap();
    let page = page_ref(&target, 1);
    install(&mut target, page, &pkg).unwrap();
    let target = reopen(&target);
    assert_eq!(render(&target, 1), render(&source, 0), "the page draws as in its own file");

    // The font file arrived as it was stored: the same compressed bytes, not re-encoded.
    let font_file = |doc: &Document, page: ObjRef| -> Vec<u8> {
        let res = crate::walk(doc).unwrap().into_iter().find(|(r, _)| *r == page).unwrap().1;
        let res = doc.resolve(res.get(b"Resources").unwrap());
        let fonts = doc.resolve(res.as_dict().unwrap().get(b"Font").unwrap());
        let font = doc.resolve(fonts.as_dict().unwrap().get(b"F2").unwrap());
        let desc = doc.resolve(font.as_dict().unwrap().get(b"FontDescriptor").unwrap());
        let file = doc.resolve(desc.as_dict().unwrap().get(b"FontFile2").unwrap());
        let Object::Stream(s) = &*file else { panic!("font file is a stream") };
        s.raw.to_vec()
    };
    assert_eq!(font_file(&target, page), font_file(&source, page_ref(&source, 0)));
}

#[test]
fn installing_a_package_of_the_same_file_shares_the_fonts_already_there() {
    let bytes = two_page_file(true);
    let mut editor = open(bytes.clone());
    edit_page(&mut editor, 0);
    let pkg = package(&editor, page_ref(&editor, 0)).unwrap();
    let mut peer = open(bytes);
    let page = page_ref(&peer, 0);
    let font_ref = |doc: &Document| {
        let res = crate::walk(doc).unwrap().into_iter().find(|(r, _)| *r == page).unwrap().1;
        let res = doc.resolve(res.get(b"Resources").unwrap());
        let fonts = doc.resolve(res.as_dict().unwrap().get(b"Font").unwrap());
        fonts.as_dict().unwrap().reference(b"F2").unwrap()
    };
    let before = font_ref(&peer);
    install(&mut peer, page, &pkg).unwrap();
    assert_eq!(font_ref(&peer), before, "no second copy of the embedded font");
}

#[test]
fn a_package_holds_the_page_content_and_nothing_else() {
    let doc = open(two_page_file(true));
    let pkg = open(package(&doc, page_ref(&doc, 0)).unwrap());
    assert_eq!(crate::page_count(&pkg).unwrap(), 1);
    let catalog = pkg.get(pkg.root().unwrap());
    let keys: Vec<Vec<u8>> = catalog.as_dict().unwrap().iter().map(|(k, _)| k.clone()).collect();
    assert!(keys.iter().all(|k| k == b"Type" || k == b"Pages"), "catalog carries {keys:?}");
    let page = pkg.get(page_ref(&pkg, 0));
    let page = page.as_dict().unwrap();
    for key in ["Annots", "PCLiveId", "Rotate", "CropBox", "StructParents"] {
        assert!(!page.contains(key.as_bytes()), "/{key} on the package page");
    }
    let res = pkg.resolve(page.get(b"Resources").unwrap());
    let xobjects = pkg.resolve(res.as_dict().unwrap().get(b"XObject").unwrap());
    let xobjects = xobjects.as_dict().unwrap();
    assert!(xobjects.contains(b"Im1") && xobjects.contains(b"Fm1"), "what the page draws comes along");
    assert!(!xobjects.contains(b"Unused"), "an image nothing draws stays behind");
}

/// A valid package changed by `f` and saved again.
fn altered(pkg: &[u8], f: impl FnOnce(&mut Document)) -> Vec<u8> {
    let mut doc = open(pkg.to_vec());
    f(&mut doc);
    write_full(&doc, &SaveOptions::default()).unwrap()
}

#[test]
fn hostile_packages_are_refused_and_leave_the_document_alone() {
    let doc = open(two_page_file(true));
    let good = package(&doc, page_ref(&doc, 0)).unwrap();
    let encrypt = |user: &'static str| {
        move |d: &mut Document| {
            d.set_encryption(&NewEncryption {
                algorithm: Algorithm::Aes256,
                user_password: user,
                owner_password: "owner",
                permissions: -4,
                encrypt_metadata: true,
                seed: [7; 32],
            })
            .unwrap();
        }
    };
    let js = || {
        let mut a = Dict::new();
        a.set(b"S".to_vec(), name("JavaScript"));
        a.set(b"JS".to_vec(), Object::String(PdfString::literal("app.alert(1)")));
        Object::Dict(a)
    };
    let cases: Vec<(&str, Vec<u8>, PackageError)> = vec![
        ("two pages", two_page_file(false), PackageError::NotOnePage(2)),
        ("encrypted, empty user password", altered(&good, encrypt("")), PackageError::Encrypted),
        ("encrypted, with a password", altered(&good, encrypt("secret")), PackageError::Encrypted),
        (
            "open action script",
            altered(&good, |d| {
                let root = d.root().unwrap();
                d.update_dict(root, |c| c.set(b"OpenAction".to_vec(), js())).unwrap();
            }),
            PackageError::Script,
        ),
        (
            "script in an image's dictionary",
            altered(&good, |d| {
                let page = page_ref(d, 0);
                let p = d.get(page).as_dict().cloned().unwrap();
                let res = d.resolve(p.get(b"Resources").unwrap()).as_dict().cloned().unwrap();
                let xo = d.resolve(res.get(b"XObject").unwrap()).as_dict().cloned().unwrap();
                let im = xo.reference(b"Im1").unwrap();
                let Object::Stream(mut s) = (*d.get(im)).clone() else { panic!() };
                s.dict.set(b"AA".to_vec(), Object::Dict(dict(vec![("O", js())])));
                d.set(im, Object::Stream(s));
            }),
            PackageError::Script,
        ),
        (
            "annotations",
            altered(&good, |d| {
                let page = page_ref(d, 0);
                let a = d.add(Object::Dict(dict(vec![("Type", name("Annot")), ("Subtype", name("Text")), ("Rect", nums(&[0.0, 0.0, 9.0, 9.0]))])));
                d.update_dict(page, |p| p.set(b"Annots".to_vec(), Object::Array(vec![Object::Ref(a)]))).unwrap();
            }),
            PackageError::Annotations,
        ),
        ("over 32 MiB", vec![b' '; MAX_PACKAGE_BYTES + 1], PackageError::TooLarge { size: MAX_PACKAGE_BYTES + 1 }),
    ];
    let mut target = open(two_page_file(true));
    let page = page_ref(&target, 0);
    for (what, bytes, expected) in cases {
        assert_eq!(install(&mut target, page, &bytes), Err(expected), "{what}");
    }
    for (what, bytes) in [("not a PDF", b"not a pdf at all".to_vec()), ("cut short", good[..good.len() / 3].to_vec()), ("empty", Vec::new())] {
        assert!(install(&mut target, page, &bytes).is_err(), "{what} is refused");
    }
    assert!(install(&mut target, ObjRef::new(9_999, 0), &good).is_err(), "not a page of the document");
    assert!(target.modified_objects().is_empty(), "a refused package changes nothing");
}

#[test]
fn small_packages_travel_inline_and_large_ones_as_blobs() {
    let at_limit = vec![7u8; MAX_INLINE_BYTES];
    let over = vec![7u8; MAX_INLINE_BYTES + 1];
    assert!(matches!(split_for_wire(&at_limit), Wire::Inline { bytes, .. } if bytes.len() == MAX_INLINE_BYTES));
    match split_for_wire(&over) {
        Wire::Blob { sha256, size } => {
            assert_eq!(size, over.len());
            assert_eq!(sha256, sha256_hex(&over));
            assert_ne!(sha256, sha256_hex(&at_limit));
        }
        other => panic!("{other:?}"),
    }
}
