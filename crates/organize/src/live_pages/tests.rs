use std::collections::HashSet;
use std::sync::Arc;

use pdfcraft_cos::{Document, ObjRef, Object, SaveOptions, write_full, write_incremental};

use super::*;
use crate::live_order::between;
use crate::{page_count, pages, pages_root};

fn build(objs: &[String], catalog_extra: &str) -> Vec<u8> {
    let mut out = b"%PDF-1.7\n".to_vec();
    let mut offsets = Vec::new();
    let mut all = vec![format!("<< /Type /Catalog /Pages 2 0 R {catalog_extra} >>")];
    all.extend(objs.iter().cloned());
    for (i, o) in all.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n{o}\nendobj\n", i + 1).as_bytes());
    }
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", all.len() + 1).as_bytes());
    for o in offsets {
        out.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(format!("trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n", all.len() + 1).as_bytes());
    out
}

fn stream(body: &str) -> String {
    format!("<< /Length {} >>\nstream\n{body}\nendstream", body.len())
}

/// Three pages under a nested tree: the root gives MediaBox and Rotate 90, an intermediate node
/// gives Resources to pages 1 and 2; page 3 has its own MediaBox and Resources. Page 1 has a
/// comment with a live `/NM` and a text field's widget; page 2 has a transition; pages carry
/// labels i, ii, then 1.
fn fixture() -> Document {
    let objs = vec![
        "<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 3 /MediaBox [0 0 300 400] /Rotate 90 >>".to_string(), // 2
        "<< /Type /Pages /Parent 2 0 R /Kids [4 0 R 5 0 R] /Count 2 /Resources << /Font << /F1 10 0 R >> >> >>".into(), // 3
        "<< /Type /Page /Parent 3 0 R /Contents 7 0 R /Annots [11 0 R 12 0 R] >>".into(),                 // 4
        "<< /Type /Page /Parent 3 0 R /Contents 8 0 R /Trans << /Type /Trans /S /Wipe /Di 90 >> /Dur 3 >>".into(), // 5
        "<< /Type /Page /Parent 2 0 R /Contents 9 0 R /Resources << /Font << /F1 10 0 R >> >> /MediaBox [0 0 500 500] >>".into(), // 6
        stream("BT /F1 12 Tf 20 20 Td (Page 1) Tj ET"),                                                   // 7
        stream("BT /F1 12 Tf 20 20 Td (Page 2) Tj ET"),                                                   // 8
        stream("BT /F1 12 Tf 20 20 Td (Page 3) Tj ET"),                                                   // 9
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".into(),                                  // 10
        "<< /Type /Annot /Subtype /Text /Rect [10 10 30 30] /NM (craft-live:abc1) /Contents (hi) /P 4 0 R >>".into(), // 11
        "<< /Type /Annot /Subtype /Widget /FT /Tx /T (name) /V (Ann) /Rect [50 50 150 70] /P 4 0 R >>".into(), // 12
    ];
    let bytes = build(&objs, "/AcroForm << /Fields [12 0 R] >> /PageLabels << /Nums [0 << /S /r >> 2 << /S /D >>] >>");
    Document::open(Arc::new(bytes)).unwrap()
}

/// The text each page shows, in tree order ("blank" for a page without content).
fn texts(doc: &Document) -> Vec<String> {
    pages(doc)
        .unwrap()
        .iter()
        .map(|p| {
            let page = doc.get(p.obj);
            match page.as_dict().and_then(|d| d.get(b"Contents").cloned()).map(|c| doc.resolve(&c)).as_deref() {
                Some(Object::Stream(s)) => {
                    let data = s.decoded().unwrap();
                    String::from_utf8_lossy(&data).split('(').nth(1).and_then(|x| x.split(')').next()).unwrap_or("").to_string()
                }
                _ => "blank".into(),
            }
        })
        .collect()
}

/// Move `id` to just before the page now at `at` (or to the end), as a mover sees it.
fn move_before(states: &mut [PageState], id: &PageId, at: Option<&PageId>, space: u32) {
    let mut live: Vec<&PageState> = states.iter().filter(|s| !s.del && &s.id != id).collect();
    live.sort_by(|a, b| (&a.pos, &a.id).cmp(&(&b.pos, &b.id)));
    let i = at.and_then(|a| live.iter().position(|s| &s.id == a)).unwrap_or(live.len());
    let lo = i.checked_sub(1).and_then(|j| live.get(j)).map(|s| s.pos.clone());
    let hi = live.get(i).map(|s| s.pos.clone());
    let key = between(lo.as_deref(), hi.as_deref(), space);
    states.iter_mut().find(|s| &s.id == id).unwrap().pos = key;
}

fn effective(doc: &Document) -> Vec<(Option<Object>, Option<Object>, Option<Object>)> {
    crate::walk(doc)
        .unwrap()
        .iter()
        .map(|(r, inh)| {
            let d = doc.get(*r).as_dict().cloned().unwrap();
            let get = |k: &[u8]| d.get(k).or_else(|| inh.get(k)).cloned();
            (get(b"Resources"), get(b"Rotate"), get(b"MediaBox"))
        })
        .collect()
}

#[test]
fn reorder_delete_and_restore_round_trip() {
    let mut doc = fixture();
    let mut states = read_pages(&doc).unwrap();
    let ids: Vec<PageId> = states.iter().map(|s| s.id.clone()).collect();
    // Page 3 to the front.
    move_before(&mut states, &ids[2], Some(&ids[0]), 1);
    apply_pages(&mut doc, &states, &NoNewPages).unwrap();
    assert_eq!(texts(&doc), ["Page 3", "Page 1", "Page 2"]);
    // Delete page 1: it leaves the tree, its object stays.
    states.iter_mut().find(|s| s.id == ids[0]).unwrap().del = true;
    apply_pages(&mut doc, &states, &NoNewPages).unwrap();
    assert_eq!(texts(&doc), ["Page 3", "Page 2"]);
    assert_eq!(page_count(&doc).unwrap(), 2);
    let gone = page_by_id(&doc, &ids[0]).expect("a tombstoned page is still found");
    assert!(doc.get(gone).as_dict().is_some_and(|d| d.contains(b"Annots")), "its annotations stay with it");
    // Save and reopen in between: Restore needs no bytes, only the object.
    let mut doc = Document::open(Arc::new(write_incremental(&doc, &SaveOptions::default()).unwrap())).unwrap();
    states.iter_mut().find(|s| s.id == ids[0]).unwrap().del = false;
    apply_pages(&mut doc, &states, &NoNewPages).unwrap();
    assert_eq!(texts(&doc), ["Page 3", "Page 1", "Page 2"]);
    let back = read_pages(&doc).unwrap();
    assert_eq!(back.iter().map(|s| &s.id).collect::<Vec<_>>(), [&ids[2], &ids[0], &ids[1]], "ids survive the round trip");
}

#[test]
fn inherited_resources_and_rotate_survive_a_reorder_across_kids_parents() {
    let mut doc = fixture();
    let before = effective(&doc);
    let mut states = read_pages(&doc).unwrap();
    let ids: Vec<PageId> = states.iter().map(|s| s.id.clone()).collect();
    // Page 2 (under the intermediate node) after page 3 (under the root).
    move_before(&mut states, &ids[1], None, 2);
    apply_pages(&mut doc, &states, &NoNewPages).unwrap();
    let after = effective(&doc);
    assert_eq!(texts(&doc), ["Page 1", "Page 3", "Page 2"]);
    assert_eq!(after, vec![before[0].clone(), before[2].clone(), before[1].clone()], "each page shows what it inherited before");
    // A page that leaves the tree takes its inherited attributes along, so Restore finds it whole.
    states.iter_mut().find(|s| s.id == ids[0]).unwrap().del = true;
    let mut doc = fixture();
    apply_pages(&mut doc, &states, &NoNewPages).unwrap();
    states.iter_mut().find(|s| s.id == ids[0]).unwrap().del = false;
    apply_pages(&mut doc, &states, &NoNewPages).unwrap();
    assert_eq!(effective(&doc)[0], before[0], "the restored page keeps its inherited Resources, Rotate and MediaBox");
    assert_eq!(crate::page_rotations(&doc).unwrap(), [90, 90, 90]);
}

#[test]
fn applying_the_current_state_changes_nothing() {
    for doc in [fixture(), Document::open(Arc::new(write_full(&fixture(), &SaveOptions::default()).unwrap())).unwrap()] {
        let mut doc = doc;
        let states = read_pages(&doc).unwrap();
        assert!(states[1].transition.is_some() && states[0].label.is_some(), "the fixture carries transitions and labels");
        apply_pages(&mut doc, &states, &NoNewPages).unwrap();
        assert!(!doc.is_modified(), "objects changed: {:?}", doc.modified_objects());
    }
}

#[test]
fn rotation_boxes_labels_and_transitions_apply_and_read_back() {
    let mut doc = fixture();
    let mut states = read_pages(&doc).unwrap();
    states[0].rotate = 180;
    states[0].boxes.crop = Some([10.0, 10.0, 200.0, 300.0]);
    states[2].boxes.trim = Some([20.0, 20.0, 400.0, 400.0]);
    states[1].transition = None;
    states[2].transition = Some(TransitionSpec { transition: Some(Transition::new("Fade")), display: Some(2.0) });
    states[1].label = Some(PageLabelStart { style: LabelStyle::Decimal, prefix: "A-".into(), first: 1 });
    states[2].label = None;
    apply_pages(&mut doc, &states, &NoNewPages).unwrap();
    let back = read_pages(&doc).unwrap();
    for (want, got) in states.iter().zip(&back) {
        assert_eq!(
            (want.rotate, want.boxes, &want.label, &want.transition),
            (got.rotate, got.boxes, &got.label, &got.transition),
            "page {}",
            want.id
        );
    }
    assert_eq!(crate::page_labels(&doc).unwrap(), ["i", "A-1", "A-2"]);
}

#[test]
fn a_new_id_is_made_by_the_page_source_and_keeps_its_id() {
    let mut doc = fixture();
    let mut states = read_pages(&doc).unwrap();
    let mut new = states[2].clone();
    new.id = PageId::live(7, 1);
    new.boxes = Boxes { media: [0.0, 0.0, 200.0, 100.0], crop: None, bleed: None, trim: None, art: None };
    new.label = None;
    new.transition = None;
    let second = states[1].id.clone();
    states.push(new.clone());
    move_before(&mut states, &new.id, Some(&second), 7);
    apply_pages(&mut doc, &states, &BlankPages).unwrap();
    assert_eq!(texts(&doc), ["Page 1", "blank", "Page 2", "Page 3"]);
    let r = page_by_id(&doc, &new.id).unwrap();
    assert_eq!(page_id(&doc, r).unwrap(), new.id);
    assert_eq!(read_pages(&doc).unwrap()[1].boxes.media, new.boxes.media);
    // A source that makes no pages refuses, and the document stays as it was.
    let mut other = fixture();
    let mut s2 = read_pages(&other).unwrap();
    s2.push(PageState { id: PageId::live(7, 2), ..new });
    assert!(apply_pages(&mut other, &s2, &NoNewPages).is_err());
    assert!(!other.is_modified());
}

#[test]
fn a_page_id_survives_a_save_and_reopen() {
    let mut doc = fixture();
    let pages_now = pages(&doc).unwrap();
    let live = PageId::live(3, 42);
    set_page_live_id(&mut doc, pages_now[1].obj, &live).unwrap();
    let ref_id = page_id(&doc, pages_now[2].obj).unwrap();
    assert!(!ref_id.is_live());
    // Incremental keeps object numbers: both forms survive.
    let inc = Document::open(Arc::new(write_incremental(&doc, &SaveOptions::default()).unwrap())).unwrap();
    let ids: Vec<PageId> = read_pages(&inc).unwrap().into_iter().map(|s| s.id).collect();
    assert_eq!(ids[1], live);
    assert_eq!(ids[2], ref_id);
    // A full save may renumber objects; the live id is in the page itself.
    let full = Document::open(Arc::new(write_full(&doc, &SaveOptions::default()).unwrap())).unwrap();
    assert_eq!(read_pages(&full).unwrap()[1].id, live);
    assert!(page_by_id(&full, &live).is_some());
    // An `o<n>.<g>` id is not stored: it is the reference already.
    assert!(set_page_live_id(&mut doc, pages_now[0].obj, &ref_id).is_err());
}

#[test]
fn a_copied_live_id_goes_to_the_first_page_only() {
    let mut doc = fixture();
    let live = PageId::live(1, 9);
    let first = pages(&doc).unwrap()[0].obj;
    set_page_live_id(&mut doc, first, &live).unwrap();
    // A plain Duplicate copies `/PCLiveId` with the page.
    crate::duplicate_pages(&mut doc, &[0], None).unwrap();
    let ids: Vec<PageId> = read_pages(&doc).unwrap().into_iter().map(|s| s.id).collect();
    assert_eq!(ids.iter().collect::<HashSet<_>>().len(), ids.len(), "ids are unique: {ids:?}");
    assert_eq!(ids[0], live);
    assert_eq!(page_by_id(&doc, &live), Some(first));
}

#[test]
fn a_duplicate_remaps_annotation_and_field_ids() {
    let mut doc = fixture();
    let source = read_pages(&doc).unwrap()[0].id.clone();
    let mut n = 0u32;
    let mut mint = || {
        n += 1;
        format!("{:x}", 0x5_0000_0000u64 + u64::from(n))
    };
    let new_id = PageId::live(5, 0);
    let dup = duplicate_with_ids(&mut doc, &source, &new_id, &mut mint).unwrap();
    assert_eq!(texts(&doc), ["Page 1", "Page 1", "Page 2", "Page 3"]);
    assert_eq!(page_by_id(&doc, &new_id), Some(dup.page));
    assert_eq!(dup.annots.len(), 2, "{dup:?}");
    let olds: Vec<&str> = dup.annots.iter().map(|(o, _)| o.as_str()).collect();
    assert!(olds.contains(&"craft-live:abc1") && olds.contains(&"o12.0"), "{olds:?}");
    let news: HashSet<&String> = dup.annots.iter().map(|(_, n)| n).collect();
    assert_eq!(news.len(), 2);
    for (old, new) in &dup.annots {
        assert_ne!(old, new);
        assert!(new.starts_with(ANNOT_LIVE_PREFIX));
    }
    // The copies carry their new ids; the originals keep theirs.
    let nms = |p: ObjRef| -> Vec<String> {
        let list = doc.get(p).as_dict().unwrap().get(b"Annots").map(|a| doc.resolve(a).as_array().cloned().unwrap()).unwrap();
        list.iter()
            .filter_map(|a| doc.resolve(a).as_dict().and_then(|d| d.get(b"NM").map(|n| doc.resolve(n).as_string().unwrap().to_text())))
            .collect()
    };
    let copy_nms: HashSet<String> = nms(dup.page).into_iter().collect();
    assert_eq!(copy_nms, news.into_iter().cloned().collect());
    assert_eq!(nms(pages(&doc).unwrap()[0].obj), ["craft-live:abc1"]);
    // The text field (its own widget in the source) maps to the copy's field.
    assert_eq!(dup.fields.len(), 1, "{:?}", dup.fields);
    assert_eq!(dup.fields[0].old, ObjRef::new(12, 0));
    assert_ne!(dup.fields[0].new, dup.fields[0].old);
    // A taken id is refused.
    assert!(duplicate_with_ids(&mut doc, &source, &new_id, &mut || "77".into()).is_err());
}

/// A small deterministic generator (no extra dependency).
struct Lcg(u64);
impl Lcg {
    fn next(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        ((self.0 >> 33) as usize) % n.max(1)
    }
}

/// A valid flat tree listing exactly `want`, in order, every page pointing at the root.
fn assert_valid_tree(doc: &Document, want: &[PageId]) {
    let root = pages_root(doc).unwrap();
    let rd = doc.get(root).as_dict().cloned().unwrap();
    let kids: Vec<ObjRef> = rd.get(b"Kids").unwrap().as_array().unwrap().iter().map(|k| k.as_ref().unwrap()).collect();
    assert_eq!(rd.int(b"Count"), Some(kids.len() as i64));
    assert_eq!(kids.iter().collect::<HashSet<_>>().len(), kids.len(), "no page twice");
    for k in &kids {
        let d = doc.get(*k).as_dict().cloned().unwrap();
        assert_eq!(d.reference(b"Parent"), Some(root));
        assert_eq!(d.name(b"Type"), Some(&b"Page"[..]));
    }
    let got: Vec<PageId> = read_pages(doc).unwrap().into_iter().map(|s| s.id).collect();
    assert_eq!(got, want);
}

#[test]
fn a_thousand_random_concurrent_style_orders_give_a_valid_tree() {
    let mut doc = fixture();
    let mut states = read_pages(&doc).unwrap();
    let mut rng = Lcg(0x5eed);
    let mut next = 1u32;
    for round in 0..1000 {
        let ids: Vec<PageId> = states.iter().map(|s| s.id.clone()).collect();
        for _ in 0..1 + rng.next(4) {
            let who = ids[rng.next(ids.len())].clone();
            match rng.next(6) {
                // Two peers moving pages against the same stale view: both moves land.
                0 | 1 => {
                    let at = ids[rng.next(ids.len())].clone();
                    move_before(&mut states, &who, (at != who).then_some(&at), 1 + rng.next(8) as u32);
                }
                2 => {
                    let s = states.iter_mut().find(|s| s.id == who).unwrap();
                    s.del = !s.del;
                }
                // Equal keys from two peers: the id breaks the tie.
                3 => {
                    let other = states[rng.next(states.len())].pos.clone();
                    states.iter_mut().find(|s| s.id == who).unwrap().pos = other;
                }
                4 if states.len() < 40 => {
                    let mut s = states[0].clone();
                    s.id = PageId::live(9, next);
                    next += 1;
                    s.del = false;
                    s.label = None;
                    s.transition = None;
                    states.push(s.clone());
                    move_before(&mut states, &s.id, None, 9);
                }
                // A peer's junk key still orders.
                _ => states.iter_mut().find(|s| s.id == who).unwrap().pos = format!("~{}", rng.next(1000)),
            }
        }
        if states.iter().all(|s| s.del) {
            states[0].del = false;
        }
        // Labels must stay writable whatever page ends up first.
        for s in &mut states {
            s.label = None;
        }
        apply_pages(&mut doc, &states, &BlankPages).unwrap_or_else(|e| panic!("round {round}: {e}"));
        let mut live: Vec<&PageState> = states.iter().filter(|s| !s.del).collect();
        live.sort_by(|a, b| (&a.pos, &a.id).cmp(&(&b.pos, &b.id)));
        let want: Vec<PageId> = live.iter().map(|s| s.id.clone()).collect();
        assert_valid_tree(&doc, &want);
    }
}

#[test]
fn hostile_states_are_refused_without_a_panic() {
    let doc = fixture();
    let good = read_pages(&doc).unwrap();
    let refused = |states: Vec<PageState>, what: &str| {
        let mut d = doc.clone();
        assert!(apply_pages(&mut d, &states, &BlankPages).is_err(), "{what} was accepted");
        assert!(!d.is_modified(), "{what} changed the document");
    };
    let mut dup = good.clone();
    dup.push(good[0].clone());
    refused(dup, "a duplicate id");
    let mut many = Vec::with_capacity(1_000_000);
    for i in 0..1_000_000u32 {
        let mut s = good[0].clone();
        s.id = PageId::live(1, i);
        many.push(s);
    }
    refused(many, "a million pages");
    let mut empty = good.clone();
    empty[1].pos = String::new();
    refused(empty, "an empty pos");
    let mut long = good.clone();
    long[1].pos = "a".repeat(MAX_POS_LEN + 1);
    refused(long, "a huge pos");
    let mut all_gone = good.clone();
    all_gone.iter_mut().for_each(|s| s.del = true);
    refused(all_gone, "deleting every page");
    let mut turn = good.clone();
    turn[0].rotate = 45;
    refused(turn, "a 45 degree turn");
    for bad in [[f64::NAN, 0.0, 1.0, 1.0], [0.0, 0.0, 0.0, 10.0], [0.0, 0.0, 1e300, 10.0]] {
        let mut b = good.clone();
        b[0].boxes.crop = Some(bad);
        refused(b, "a bad box");
    }
    let mut label = good.clone();
    label[0].label = Some(PageLabelStart { style: LabelStyle::Decimal, prefix: String::new(), first: 0 });
    refused(label, "a label from 0");
    let mut trans = good.clone();
    trans[0].transition = Some(TransitionSpec { transition: Some(Transition::new("Explode")), display: None });
    refused(trans, "an unknown transition");
    // Ids that name something other than a page, or one page twice.
    let mut catalog = good.clone();
    catalog[0].id = PageId::from_ref(ObjRef::new(1, 0));
    refused(catalog, "the catalog as a page");
    let mut node = good.clone();
    node[0].id = PageId::from_ref(ObjRef::new(3, 0));
    refused(node, "a page-tree node as a page");
    let mut missing = good.clone();
    missing[0].id = PageId::from_ref(ObjRef::new(999, 0));
    refused(missing, "an id that names nothing");
    for s in ["", "o", "o0.0", "o01.0", "oo1.0", "O1.0", "xyz", "12345678901234567", "o1.0 ", "o99999999999.0"] {
        assert!(PageId::parse(s).is_none(), "{s:?}");
    }
    let mut forged = good.clone();
    forged[0].id = PageId(String::from("not an id"));
    refused(forged, "a forged id");
}
