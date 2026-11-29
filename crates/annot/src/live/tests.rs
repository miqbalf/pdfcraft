use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use pdfcraft_cos::{Dict, Document, ObjRef, Object, SaveOptions, Stream, write_incremental};

use super::*;
use crate::links::{LinkAction, LinkStyle, LinkZoom};
use crate::{FillMark, LineEnding, Markup, Meta, NewAnnotation, NoteIcon, OverlayLook, Shape, StampKind, Style, add_annotation, add_reply, annots};

/// Two pages (objects 3 and 4). Page 2 lists a stamp PdfCraft can't redraw (6), a checkbox widget
/// (7) and a direct square.
fn fixture_bytes() -> Vec<u8> {
    let objs: Vec<&[u8]> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 /MediaBox [0 0 612 792] >>",
        b"<< /Type /Page /Parent 2 0 R >>",
        b"<< /Type /Page /Parent 2 0 R /Annots [6 0 R 7 0 R << /Type /Annot /Subtype /Square /Rect [10 10 50 50] /C [1 0 0] >>] >>",
        b"<< /Type /XObject /Subtype /Form /BBox [0 0 10 10] /Length 0 >>\nstream\n\nendstream",
        b"<< /Type /Annot /Subtype /Stamp /Rect [100 100 200 150] /Name /Approved /Foo (kept) /AP << /N 5 0 R >> >>",
        b"<< /Type /Annot /Subtype /Widget /FT /Btn /T (agree) /Rect [300 300 320 320] /F 4 /AS /Off /AP << /N << /Yes 5 0 R /Off 5 0 R >> >> >>",
    ];
    let mut out = b"%PDF-1.7\n".to_vec();
    let mut offsets = Vec::new();
    for (i, o) in objs.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        out.extend_from_slice(o);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
    for o in offsets {
        out.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(format!("trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n", objs.len() + 1).as_bytes());
    out
}

fn fixture() -> Document {
    Document::open(Arc::new(fixture_bytes())).expect("opens")
}

const PAGE: ObjRef = ObjRef::new(3, 0);
const PAGE2: ObjRef = ObjRef::new(4, 0);

fn reopen(doc: &Document) -> Document {
    let bytes = write_incremental(doc, &SaveOptions::default()).expect("writes");
    Document::open(Arc::new(bytes)).expect("reopens")
}

fn meta(id: &str) -> Meta {
    Meta { date: Some("D:20261128120000Z".into()), id: id.into() }
}

/// The last annotation on `page` that is not a pop-up.
fn last(doc: &Document, page: ObjRef) -> ObjRef {
    annots(doc, page)
        .iter()
        .rev()
        .filter_map(Object::as_ref)
        .find(|r| doc.get(*r).as_dict().is_some_and(|d| d.name(b"Subtype") != Some(b"Popup")))
        .expect("an annotation")
}

fn add(doc: &mut Document, shape: Shape) -> ObjRef {
    let new = NewAnnotation {
        page: 0,
        shape,
        style: Style { color: [0.1, 0.4, 0.9], opacity: 0.8, width: 2.0, fill: Some([1.0, 1.0, 0.0]), ..Style::default() },
        contents: "hello".into(),
        author: "Ada".into(),
    };
    add_annotation(doc, &new, &meta("id-1")).expect("adds");
    last(doc, PAGE)
}

fn shapes() -> Vec<(&'static str, Shape)> {
    let quad = vec![[100.0, 120.0, 200.0, 120.0, 100.0, 100.0, 200.0, 100.0]];
    let strokes = vec![vec![[10.0, 10.0], [40.0, 60.0], [80.0, 20.0]], vec![[90.0, 90.0], [95.0, 99.0]]];
    let markup = |kind| Shape::TextMarkup { kind, quads: quad.clone() };
    vec![
        ("note", Shape::Note { at: [50.0, 700.0], icon: NoteIcon::Comment }),
        ("highlight", markup(Markup::Highlight)),
        ("underline", markup(Markup::Underline)),
        ("strike-out", markup(Markup::StrikeOut)),
        ("squiggly", markup(Markup::Squiggly)),
        ("rectangle", Shape::Rectangle { rect: [100.0, 100.0, 200.0, 180.0] }),
        ("oval", Shape::Oval { rect: [100.0, 100.0, 200.0, 180.0] }),
        ("arrow", Shape::Line { from: [10.0, 10.0], to: [200.0, 300.0], start: LineEnding::None, end: LineEnding::OpenArrow }),
        ("freehand highlight", Shape::FreehandHighlight { strokes: strokes.clone() }),
        ("ink", Shape::Ink { strokes: strokes.clone() }),
        ("text box", Shape::TextBox { rect: [300.0, 300.0, 450.0, 360.0], font_size: 12.0 }),
        ("typewriter", Shape::Typewriter { rect: [300.0, 300.0, 450.0, 320.0], font_size: 11.0 }),
        ("check mark", Shape::Mark { rect: [20.0, 20.0, 34.0, 34.0], mark: FillMark::Check }),
        ("signature", Shape::Signature { strokes }),
        ("stamp", Shape::Stamp { rect: [200.0, 200.0, 350.0, 250.0], stamp: StampKind::Approved, by: Some("Ada".into()) }),
        ("typed signature", Shape::TypedSignature { rect: [200.0, 200.0, 300.0, 240.0], contours: vec![vec![[0.0, 0.0], [1.0, 0.0], [0.5, 1.0]]] }),
        ("redaction", Shape::Redact { quads: quad.clone(), overlay: "gone".into(), look: OverlayLook::default() }),
        ("polygon", Shape::Polygon { vertices: vec![[10.0, 10.0], [100.0, 10.0], [50.0, 90.0]], cloud: false }),
        ("cloud", Shape::Polygon { vertices: vec![[10.0, 10.0], [100.0, 10.0], [50.0, 90.0]], cloud: true }),
        (
            "polyline",
            Shape::PolyLine { vertices: vec![[10.0, 10.0], [100.0, 10.0], [50.0, 90.0]], start: LineEnding::Circle, end: LineEnding::ClosedArrow },
        ),
        (
            "callout",
            Shape::Callout {
                rect: [300.0, 500.0, 450.0, 560.0],
                knee: [250.0, 530.0],
                point: [150.0, 450.0],
                font_size: 12.0,
                ending: LineEnding::OpenArrow,
            },
        ),
        ("caret", Shape::Caret { rect: [100.0, 100.0, 110.0, 112.0] }),
    ]
}

/// `props → upsert → props` is equal in a document that never had the annotation, and writing
/// what an annotation holds changes nothing, also after a save and reopen.
fn round_trips(what: &str, a: &Document, r: ObjRef, images: &dyn ImageSource) {
    let p = props(a, r).unwrap_or_else(|e| panic!("{what}: props: {e}"));
    assert!(!p.ro, "{what}: PdfCraft draws it, so it is not read-only");
    let mut b = fixture();
    let made = upsert(&mut b, PAGE, None, &p, images).unwrap_or_else(|e| panic!("{what}: upsert: {e}"));
    assert_eq!(props(&b, made).expect("props"), p, "{what}: props → upsert → props");
    assert!(annots(&b, PAGE).iter().any(|e| e.as_ref() == Some(made)), "{what}: listed on its page");

    let mut c = reopen(&b);
    let held = props(&c, made).expect("props after reopen");
    upsert(&mut c, PAGE, Some(made), &held, images).unwrap_or_else(|e| panic!("{what}: equal upsert: {e}"));
    assert!(!c.is_modified(), "{what}: an upsert of equal props changed the document");
}

#[test]
fn every_supported_subtype_round_trips() {
    for (what, shape) in shapes() {
        let mut a = fixture();
        let r = add(&mut a, shape);
        round_trips(what, &a, r, &NoImages);
    }
}

#[test]
fn a_changed_prop_is_written_and_redrawn() {
    let mut a = fixture();
    let r = add(&mut a, Shape::Rectangle { rect: [100.0, 100.0, 200.0, 180.0] });
    let before = props(&a, r).expect("props");
    let ap_before = a.get(r).as_dict().and_then(|d| d.get(b"AP").cloned());
    let mut moved = before.clone();
    moved.rect = [150.0, 150.0, 260.0, 230.0];
    moved.color = Some(vec![1.0, 0.0, 0.0]);
    moved.contents = Some("changed".into());
    assert_eq!(upsert(&mut a, PAGE, Some(r), &moved, &NoImages).expect("upsert"), r, "rewritten in place");
    assert_eq!(props(&a, r).expect("props"), moved);
    assert_ne!(a.get(r).as_dict().and_then(|d| d.get(b"AP").cloned()), ap_before, "the appearance was redrawn");
}

#[test]
fn a_custom_stamp_carries_its_picture_by_hash() {
    let picture = |doc: &mut Document| {
        let mut d = Dict::new();
        d.set(b"Type".to_vec(), Object::name("XObject"));
        d.set(b"Subtype".to_vec(), Object::name("Image"));
        d.set(b"Width".to_vec(), Object::Int(2));
        d.set(b"Height".to_vec(), Object::Int(1));
        d.set(b"ColorSpace".to_vec(), Object::name("DeviceRGB"));
        d.set(b"BitsPerComponent".to_vec(), Object::Int(8));
        doc.add(Object::Stream(Stream::from_raw(d, vec![255, 0, 0, 0, 0, 255])))
    };
    let mut a = fixture();
    let pic = picture(&mut a);
    let r = add(
        &mut a,
        Shape::CustomStamp { rect: [100.0, 100.0, 200.0, 150.0], name: "Signature".into(), picture: pic, image: true, size: (2.0, 1.0), line: None },
    );
    let p = props(&a, r).expect("props");
    let image = p.image.clone().expect("a picture reference");
    assert_eq!((image.sha256.len(), image.w, image.h), (64, 2.0, 1.0));
    // Without the picture it can't be made.
    assert!(upsert(&mut fixture(), PAGE, None, &p, &NoImages).is_err());
    let asked = std::cell::Cell::new(0);
    let source = |doc: &mut Document, want: &ImageRef| {
        asked.set(asked.get() + 1);
        (want.sha256 == image.sha256).then(|| picture(doc))
    };
    round_trips("custom stamp", &a, r, &source);
    assert!(asked.get() >= 1);
}

#[test]
fn a_reply_names_its_parent_by_live_id() {
    let mut a = fixture();
    let parent = add(&mut a, Shape::Note { at: [50.0, 700.0], icon: NoteIcon::Note });
    set_live_id(&mut a, parent, 0x1_0000_0007).expect("live id");
    let index = annots(&a, PAGE).iter().position(|e| e.as_ref() == Some(parent)).expect("listed");
    add_reply(&mut a, 0, index, "re", "Bob", &meta("id-2")).expect("reply");
    let reply = last(&a, PAGE);
    let p = props(&a, reply).expect("props");
    assert_eq!(p.irt, Some(AnnotId::Live(0x1_0000_0007)));

    let mut b = fixture();
    let made_parent = upsert(&mut b, PAGE, None, &props(&a, parent).expect("props"), &NoImages).expect("parent");
    set_live_id(&mut b, made_parent, 0x1_0000_0007).expect("live id");
    let made = upsert(&mut b, PAGE, None, &p, &NoImages).expect("reply");
    assert_eq!(b.get(made).as_dict().and_then(|d| d.reference(b"IRT")), Some(made_parent), "points at the parent in this document");
    assert_eq!(props(&b, made).expect("props"), p);
}

#[test]
fn links_round_trip_with_page_ids() {
    for action in [LinkAction::Page { page: 1, zoom: LinkZoom::Percent(150.0) }, LinkAction::Uri("https://example.org/a?b=c".into())] {
        let mut a = fixture();
        crate::links::add(&mut a, 0, [100.0, 100.0, 200.0, 120.0], &action, &LinkStyle::default()).expect("link");
        let r = last(&a, PAGE);
        let p = props(&a, r).expect("props");
        match (&action, &p.link) {
            (LinkAction::Page { .. }, Some(LinkProps::Page { page, .. })) => assert_eq!(page_by_id(&a, page), Some(PAGE2)),
            (LinkAction::Uri(u), Some(LinkProps::Uri(v))) => assert_eq!(u, v),
            other => panic!("unexpected link {other:?}"),
        }
        round_trips("link", &a, r, &NoImages);
    }
}

#[test]
fn a_widget_changes_its_appearance_state_only() {
    let mut doc = fixture();
    let w = ObjRef::new(7, 0);
    let p = props(&doc, w).expect("props");
    assert_eq!((p.sub.as_str(), p.appearance_state.as_deref()), ("Widget", Some("Off")));
    assert!(p.author.is_none(), "a widget's /T is its field's name, not an author");
    let mut on = p.clone();
    on.appearance_state = Some("Yes".into());
    upsert(&mut doc, PAGE2, Some(w), &on, &NoImages).expect("upsert");
    assert_eq!(props(&doc, w).expect("props"), on);
    let d = doc.get(w).as_dict().cloned().expect("dict");
    assert!(d.get(b"T").is_some() && d.get(b"AP").is_some(), "the field's entries and appearances stay");
    // A widget is made by form design, not here.
    assert!(upsert(&mut fixture(), PAGE, None, &on, &NoImages).is_err());
    let mut again = reopen(&doc);
    upsert(&mut again, PAGE2, Some(w), &on, &NoImages).expect("equal upsert");
    assert!(!again.is_modified());
}

#[test]
fn a_comment_pdfcraft_cannot_draw_moves_but_is_not_made() {
    let mut doc = fixture();
    let stamp = ObjRef::new(6, 0);
    let p = props(&doc, stamp).expect("props");
    assert!(p.ro, "a stamp PdfCraft didn't draw is read-only");
    assert!(p.keep.contains_key("Foo"), "unknown keys are carried");
    let mut moved = p.clone();
    moved.rect = [110.0, 110.0, 210.0, 160.0];
    upsert(&mut doc, PAGE2, Some(stamp), &moved, &NoImages).expect("moves");
    let d = doc.get(stamp).as_dict().cloned().expect("dict");
    assert_eq!(d.get(b"AP").and_then(|ap| ap.as_dict()).and_then(|ap| ap.reference(b"N")), Some(ObjRef::new(5, 0)), "its own appearance stays");
    assert!(d.get(b"Foo").is_some());
    assert_eq!(props(&doc, stamp).expect("props"), moved);
    assert!(upsert(&mut fixture(), PAGE, None, &p, &NoImages).is_err(), "read-only props can't be made");
}

#[test]
fn ids_are_the_same_on_every_open() {
    let one = list(&fixture());
    let two = list(&fixture());
    assert_eq!(one, two);
    assert_eq!(one.len(), 3);
    assert!(one.contains(&(PAGE2, AnnotId::Obj(ObjRef::new(6, 0)))));
    assert!(one.contains(&(PAGE2, AnnotId::Direct { page: PAGE2, index: 2 })));
    for (page, id) in &one {
        let back: AnnotId = id.to_string().parse().expect("parses");
        assert_eq!(&back, id);
        assert_eq!(find(&fixture(), id).map(|(p, _)| p), Some(*page));
    }
}

#[test]
fn live_ids_survive_an_incremental_save() {
    let mut doc = fixture();
    let r = add(&mut doc, Shape::Rectangle { rect: [100.0, 100.0, 200.0, 180.0] });
    let id = (7u64 << 32) | 42;
    set_live_id(&mut doc, r, id).expect("live id");
    assert_eq!(props(&doc, r).expect("props").name, None, "a live id is not a name");
    let mut back = reopen(&doc);
    assert_eq!(live_id(&back, r), Some(id));
    let index = annots(&back, PAGE).iter().position(|e| e.as_ref() == Some(r)).expect("listed");
    assert_eq!(id_of(&back, PAGE, index), Some(AnnotId::Live(id)));
    assert_eq!(find(&back, &AnnotId::Live(id)), Some((PAGE, index)));
    set_live_id(&mut back, r, id).expect("same id");
    assert!(!back.is_modified(), "writing the id it has changes nothing");
}

#[test]
fn remove_takes_the_pop_up_and_keeps_replies() {
    let mut doc = fixture();
    let note = add(&mut doc, Shape::Note { at: [50.0, 700.0], icon: NoteIcon::Note });
    let popup = doc.get(note).as_dict().and_then(|d| d.reference(b"Popup")).expect("a pop-up");
    let index = annots(&doc, PAGE).iter().position(|e| e.as_ref() == Some(note)).expect("listed");
    add_reply(&mut doc, 0, index, "re", "Bob", &meta("id-2")).expect("reply");
    let reply = last(&doc, PAGE);
    let p = props(&doc, note).expect("props");
    remove(&mut doc, PAGE, note).expect("removes");
    let left: Vec<_> = annots(&doc, PAGE).iter().filter_map(Object::as_ref).collect();
    assert!(!left.contains(&note) && !left.contains(&popup), "the comment and its pop-up go");
    assert!(left.contains(&reply), "its reply stays");
    assert!(remove(&mut doc, PAGE, note).is_err(), "not listed any more");
    upsert(&mut doc, PAGE, Some(note), &p, &NoImages).expect("restores");
    assert!(annots(&doc, PAGE).iter().any(|e| e.as_ref() == Some(note)), "listed again");
    assert_eq!(props(&doc, note).expect("props"), p);
}

#[test]
fn hostile_props_are_refused() {
    let mut base = fixture();
    let r = add(&mut base, Shape::Ink { strokes: vec![vec![[1.0, 1.0], [2.0, 2.0]]] });
    let good = props(&base, r).expect("props");
    let mut cases: Vec<(&str, AnnotProps)> = Vec::new();
    let mut p = good.clone();
    p.rect = [f64::NAN, 0.0, 1.0, 1.0];
    cases.push(("NaN rect", p));
    let mut p = good.clone();
    p.rect = [0.0, 0.0, f64::INFINITY, 1.0];
    cases.push(("infinite rect", p));
    let mut p = good.clone();
    p.ink = vec![(0..2_000_000).map(|i| f64::from(i % 500)).collect()];
    cases.push(("a 10^6-point ink path", p));
    let mut p = good.clone();
    p.ink = vec![vec![1.0, 2.0]; MAX_STROKES + 1];
    cases.push(("too many strokes", p));
    let mut p = good.clone();
    p.keep.insert("Big".into(), Val::Str("x".repeat(MAX_VAL_BYTES + 1)));
    cases.push(("an oversized keep", p));
    let mut p = good.clone();
    p.keep = (0..=MAX_VAL_NODES).map(|i| (format!("K{i}"), Val::Int(1))).collect();
    cases.push(("a keep with too many values", p));
    let mut p = good.clone();
    let mut deep = Val::Null;
    for _ in 0..1000 {
        deep = Val::Arr(vec![deep]);
    }
    p.look.insert("BS".into(), deep);
    cases.push(("a deep value", p));
    let mut p = good.clone();
    p.contents = Some("x".repeat(MAX_TEXT_BYTES + 1));
    cases.push(("oversized contents", p));
    let mut p = good.clone();
    p.color = Some(vec![0.0; 9]);
    cases.push(("a nine-part colour", p));
    let mut p = good.clone();
    p.opacity = Some(f64::NAN);
    cases.push(("NaN opacity", p));
    let mut p = good.clone();
    p.sub = String::new();
    cases.push(("no subtype", p));
    for (what, p) in cases {
        let mut doc = fixture();
        let out = catch_unwind(AssertUnwindSafe(|| upsert(&mut doc, PAGE, None, &p, &NoImages)));
        assert!(matches!(out, Ok(Err(_))), "{what}: not refused without a panic");
        assert!(p.check().is_err(), "{what}: check passes");
    }
    let deep_json = format!("{{\"keep\":{{\"a\":{{\"arr\":[{}0{}", "{\"arr\":[".repeat(5000), "]}".repeat(5000));
    for json in [deep_json, "{".repeat(100_000), " ".repeat(MAX_JSON_BYTES + 1), "{\"rect\":[1e999,0,0,0]}".into(), "{\"irt\":\"o1\"}".into()] {
        let out = catch_unwind(AssertUnwindSafe(|| AnnotProps::from_json(&json)));
        assert!(matches!(out, Ok(Err(_))), "hostile JSON not refused without a panic");
    }
    let ok = serde_json::to_string(&good).expect("json");
    assert_eq!(AnnotProps::from_json(&ok).expect("accepted"), good, "props survive JSON");
    for id in ["", "o", "o1", "o1.x", "p1.0#", "p1.0#x", "x", "craft-live:1", "11111111111111111", "o99999999999.0"] {
        assert!(id.parse::<AnnotId>().is_err(), "{id:?} parsed as an id");
    }
}
