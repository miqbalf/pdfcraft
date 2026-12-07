//! pdfcraft-live: sessions joined through craft-live's in-memory relay, with real engine sessions.

use std::collections::BTreeSet;
use std::sync::Arc;

use craft_live::testing::{MemHub, MemRelay, ROOM};
use pdfcraft_engine::{DocId, Edit, FieldValue, NewAnnotation, NoteIcon, Session, Shape, Style};
use pdfcraft_live::schema::DEL;
use pdfcraft_live::{Access, EDIT_TOO_LARGE_TEXT, PdfLive, Presence, RootName, Snapshot, Tomb, UNDO_SKIPPED_TEXT, snapshot};

/// A file with `n` pages, a text field on page 1, two bookmarks and a title.
fn fixture(n: usize) -> Vec<u8> {
    // 1 catalog, 2 pages, 3 font, 4 acroform, 5 field widget, 6 outlines, 7-8 bookmarks, 9 info,
    // then each page and its content.
    let first = 10;
    let page = |i: usize| first + 2 * i;
    let kids: Vec<String> = (0..n).map(|i| format!("{} 0 R", page(i))).collect();
    let mut objs: Vec<String> = vec![
        "<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R /Outlines 6 0 R >>".into(),
        format!("<< /Type /Pages /Kids [{}] /Count {n} /MediaBox [0 0 200 300] >>", kids.join(" ")),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".into(),
        "<< /Fields [5 0 R] /DA (/Helv 0 Tf 0 g) >>".into(),
        format!("<< /Type /Annot /Subtype /Widget /FT /Tx /T (name) /Rect [10 10 150 30] /P {} 0 R >>", page(0)),
        "<< /Type /Outlines /First 7 0 R /Last 8 0 R /Count 2 >>".into(),
        format!("<< /Title (One) /Parent 6 0 R /Next 8 0 R /Dest [{} 0 R /Fit] >>", page(0)),
        format!("<< /Title (Two) /Parent 6 0 R /Prev 7 0 R /Dest [{} 0 R /Fit] >>", page(n - 1)),
        "<< /Title (Live fixture) >>".into(),
    ];
    for i in 0..n {
        let annots = if i == 0 { " /Annots [5 0 R]" } else { "" };
        objs.push(format!("<< /Type /Page /Parent 2 0 R /Contents {} 0 R /Resources << /Font << /F1 3 0 R >> >>{annots} >>", page(i) + 1));
        let body = format!("BT /F1 24 Tf 20 150 Td (Page {}) Tj ET", i + 1);
        objs.push(format!("<< /Length {} >>\nstream\n{body}\nendstream", body.len()));
    }
    let mut out = b"%PDF-1.7\n".to_vec();
    let mut offsets = Vec::new();
    for (i, o) in objs.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n{o}\nendobj\n", i + 1).as_bytes());
    }
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
    for o in offsets {
        out.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(format!("trailer\n<< /Size {} /Root 1 0 R /Info 9 0 R >>\nstartxref\n{xref}\n%%EOF\n", objs.len() + 1).as_bytes());
    out
}

struct Peer {
    session: Session,
    doc: DocId,
    live: PdfLive<MemHub>,
    notices: Vec<pdfcraft_live::Notice>,
}

impl Peer {
    fn join(relay: &MemRelay, uid: &str, bytes: &Arc<Vec<u8>>) -> Peer {
        Peer::join_with(relay, uid, bytes, &[])
    }

    /// [`Peer::join`] naming the handshake capabilities `caps` (`["steps"]` for an editor that
    /// takes part in steps, `["step"]` for the document service).
    fn join_with(relay: &MemRelay, uid: &str, bytes: &Arc<Vec<u8>>, caps: &[&str]) -> Peer {
        let mut session = Session::new().with_clock(|| 1_700_000_000);
        let doc = session.open("live.pdf", None, bytes.clone(), None).expect("opens");
        let hub = relay.connect_with_caps(uid, uid, true, caps);
        let live = PdfLive::start(hub, ROOM, &mut session, doc, uid, Access::Edit).expect("starts");
        Peer { session, doc, live, notices: Vec::new() }
    }

    fn pump(&mut self) {
        self.live.pump(&mut self.session);
        self.notices.extend(self.live.take_notices());
    }

    fn apply(&mut self, edit: Edit) -> bool {
        self.session.apply(self.doc, edit).is_ok()
    }

    fn undo(&mut self) -> bool {
        self.session.undo(self.doc).is_ok()
    }

    fn redo(&mut self) -> bool {
        self.session.redo(self.doc).is_ok()
    }

    fn told(&self, text: &str) -> bool {
        self.notices.iter().any(|n| n.text == text)
    }

    /// What the engine holds now, read as the seed reads a file.
    fn engine(&self) -> Snapshot {
        snapshot(self.session.live_cos(self.doc).expect("open"))
    }

    fn page_count(&self) -> usize {
        self.engine().page_order().len()
    }

    fn annots_on(&self, page: usize) -> usize {
        let snap = self.engine();
        let Some(id) = snap.page_order().get(page).cloned() else { return 0 };
        snap.annots
            .values()
            .filter(|e| e.get("page").and_then(|p| p.as_str()) == Some(id.as_str()) && e.get("sub").and_then(|s| s.as_str()) != Some("Widget"))
            .count()
    }
}

/// Pump every peer until the relay has nothing more to hand out.
fn settle(peers: &mut [Peer], relay: &MemRelay) {
    for _ in 0..40 {
        for p in peers.iter_mut() {
            p.pump();
        }
        if relay.quiet() {
            for p in peers.iter_mut() {
                p.pump();
            }
            if relay.quiet() {
                return;
            }
        }
    }
}

fn room(n: usize, pages: usize) -> (MemRelay, Vec<Peer>) {
    let relay = MemRelay::new();
    let bytes = Arc::new(fixture(pages));
    let mut peers: Vec<Peer> = (0..n).map(|i| Peer::join(&relay, &format!("user{i}"), &bytes)).collect();
    settle(&mut peers, &relay);
    for p in &peers {
        assert!(p.live.editable(), "{}", p.live.not_editable());
    }
    (relay, peers)
}

fn note(page: usize, x: f64, text: &str) -> Edit {
    let shape = Shape::Note { at: [x, 200.0], icon: NoteIcon::Comment };
    let style = Style::default_for(&shape);
    Edit::AddAnnotation(NewAnnotation { page, style, shape, contents: text.into(), author: "Ann".into() })
}

fn ids(s: &Snapshot) -> Vec<BTreeSet<String>> {
    RootName::ALL.iter().map(|r| s.root(*r).keys().cloned().collect()).collect()
}

#[test]
fn seed_is_the_same_for_every_peer_that_opens_the_file() {
    let bytes = Arc::new(fixture(4));
    let open = || {
        let mut s = Session::new();
        let id = s.open("a.pdf", None, bytes.clone(), None).expect("opens");
        snapshot(s.live_cos(id).expect("open"))
    };
    let (a, b) = (open(), open());
    assert_eq!(ids(&a), ids(&b));
    assert_eq!(a, b);
    assert_eq!(a.page_order().len(), 4);
    assert!(!a.fields.is_empty() && !a.outline.is_empty() && !a.info.is_empty());
}

/// A small deterministic generator: no rand dependency for one test.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) as usize) % n.max(1)
    }
}

fn random_op(p: &mut Peer, rng: &mut Lcg, step: usize) {
    let pages = p.page_count();
    let page = rng.next(pages);
    match rng.next(13) {
        0 if pages > 1 => {
            let to = rng.next(pages);
            p.apply(Edit::MovePages { pages: vec![page], to });
        }
        1 if pages > 2 => {
            let id = p.engine().page_order()[page].clone();
            p.live.delete_pages(vec![id]);
        }
        2 => {
            let snap = p.live.shared();
            if let Some(id) = snap.pages.keys().find(|id| snap.is_deleted(RootName::Pages, id)).cloned() {
                p.live.restore(Tomb { root: RootName::Pages, id });
            }
        }
        3 => {
            p.apply(Edit::RotatePages { pages: vec![page], degrees: 90 });
        }
        4 => {
            p.apply(Edit::SetPageBox {
                pages: vec![page],
                which: pdfcraft_engine::PageBox::Crop,
                spec: pdfcraft_engine::BoxSpec::Rect([5.0, 5.0, 190.0, 290.0]),
            });
        }
        5 => {
            p.apply(Edit::InsertBlankPage { at: page, width: 200.0, height: 300.0 });
        }
        6 => {
            p.apply(Edit::DuplicatePages { pages: vec![page], at: None });
        }
        7 => {
            p.apply(note(page, 20.0 + rng.next(100) as f64, &format!("n{step}")));
        }
        8 if p.annots_on(page) > 0 => {
            p.apply(Edit::MoveAnnotation { page, index: first_note(p, page), dx: 3.0, dy: -2.0 });
        }
        9 if p.annots_on(page) > 0 => {
            p.apply(Edit::DeleteAnnotation { page, index: first_note(p, page) });
        }
        10 if p.annots_on(page) > 0 => {
            p.apply(Edit::ReplyToAnnotation { page, index: first_note(p, page), text: format!("r{step}"), author: "Bo".into() });
        }
        11 => {
            p.apply(Edit::SetFieldValue { name: "name".into(), value: FieldValue::Text(format!("v{step}")) });
        }
        _ => {
            p.apply(Edit::SetInfo { key: "Title".into(), value: format!("t{step}") });
        }
    }
}

/// The comments (not widgets or popups) in page `page`'s /Annots, as the file holds them.
fn raw_notes(p: &Peer, page: usize) -> usize {
    let cos = p.session.live_cos(p.doc).expect("open");
    let r = pdfcraft_model::pages(cos)[page].obj;
    let annots = cos.get(r).as_dict().and_then(|d| d.get(b"Annots").cloned());
    let list = annots.map(|a| cos.resolve(&a)).and_then(|a| a.as_array().cloned()).unwrap_or_default();
    list.iter().filter(|a| cos.resolve(a).as_dict().and_then(|d| d.name(b"Subtype")).is_some_and(|s| s != b"Widget" && s != b"Popup")).count()
}

/// The annotation index (in the page's /Annots) of the first comment that is not a widget.
fn first_note(p: &Peer, page: usize) -> usize {
    let cos = p.session.live_cos(p.doc).expect("open");
    let pages = pdfcraft_model::pages(cos);
    let r = pages[page].obj;
    let annots = cos.get(r).as_dict().and_then(|d| d.get(b"Annots").cloned());
    let list = annots.map(|a| cos.resolve(&a)).and_then(|a| a.as_array().cloned()).unwrap_or_default();
    list.iter()
        .position(|a| {
            let o = cos.resolve(a);
            o.as_dict().and_then(|d| d.name(b"Subtype")).is_some_and(|s| s != b"Widget" && s != b"Popup")
        })
        .unwrap_or(0)
}

fn assert_converged(peers: &[Peer], what: &str) {
    let first = peers[0].live.shared();
    for (i, p) in peers.iter().enumerate().skip(1) {
        assert_eq!(p.live.shared(), first, "{what}: replica {i} differs");
    }
    for (i, p) in peers.iter().enumerate() {
        let engine = p.engine().page_order();
        if engine != first.page_order() {
            // Why the engine did not follow: land the replica into a copy of it.
            let mut cos = p.session.live_cos(p.doc).expect("open").clone();
            let landed = pdfcraft_live::land_all(&mut cos, &first, &mut pdfcraft_live::Refs::default());
            let after = snapshot(&cos).page_order();
            panic!(
                "{what}: engine {i} page order {engine:?} is not the replica's {:?}; a fresh land gives {landed:?} and {after:?}; notices {:?}",
                first.page_order(),
                p.notices
            );
        }
    }
}

#[test]
fn random_edits_converge_for_two_to_eight_editors() {
    for (n, seed) in [(2, 7u64), (3, 11), (5, 23), (8, 42)] {
        let (relay, mut peers) = room(n, 3);
        let mut rng = Lcg(seed);
        for step in 0..60 {
            let who = rng.next(n);
            random_op(&mut peers[who], &mut rng, step);
            // Some edits race: only a few peers pump between edits.
            for _ in 0..rng.next(3) {
                let k = rng.next(n);
                peers[k].pump();
            }
        }
        settle(&mut peers, &relay);
        assert_converged(&peers, &format!("{n} editors"));
        // A rebuild from the replica changes nothing.
        let before: Vec<Snapshot> = peers.iter().map(Peer::engine).collect();
        for p in &mut peers {
            p.live.resync(&mut p.session);
        }
        let after: Vec<Snapshot> = peers.iter().map(Peer::engine).collect();
        assert_eq!(before.iter().map(Snapshot::page_order).collect::<Vec<_>>(), after.iter().map(Snapshot::page_order).collect::<Vec<_>>());
        assert_converged(&peers, &format!("{n} editors after resync"));
    }
}

#[test]
fn a_comment_racing_a_page_delete_is_kept_with_a_notice_and_restore_brings_it_back() {
    let (relay, mut peers) = room(2, 3);
    let page = peers[1].engine().page_order()[1].clone();
    // Ann comments on page 2 while Bob deletes it; neither has seen the other.
    assert!(peers[0].apply(note(1, 40.0, "mine")));
    peers[1].live.delete_pages(vec![page.clone()]);
    peers[1].pump();
    peers[0].pump();
    settle(&mut peers, &relay);
    assert_converged(&peers, "after the race");
    assert_eq!(peers[0].page_count(), 2);
    let notice = peers[0].notices.iter().find(|n| n.restore.is_some()).expect("Ann is told");
    assert!(notice.text.contains("page 2"), "{}", notice.text);
    assert!(peers[1].notices.iter().all(|n| n.restore.is_none()), "only the commenter is told");
    let shared = peers[0].live.shared();
    assert!(shared.annots.values().any(|a| a.get("page").and_then(|p| p.as_str()) == Some(page.as_str())), "the comment is kept under the tombstone");
    let tomb = notice.restore.clone().expect("restore");
    peers[0].live.restore(tomb);
    settle(&mut peers, &relay);
    assert_converged(&peers, "after restore");
    for p in &peers {
        assert_eq!(p.page_count(), 3);
        assert_eq!(p.annots_on(1), 1, "the comment is back on its page");
    }
}

#[test]
fn a_reply_to_a_deleted_comment_becomes_a_note_and_only_the_replier_is_told() {
    let (relay, mut peers) = room(2, 2);
    assert!(peers[0].apply(note(0, 40.0, "question")));
    settle(&mut peers, &relay);
    let at = first_note(&peers[1], 0);
    assert!(peers[1].apply(Edit::ReplyToAnnotation { page: 0, index: at, text: "answer".into(), author: "Bo".into() }));
    let at = first_note(&peers[0], 0);
    assert!(peers[0].apply(Edit::DeleteAnnotation { page: 0, index: at }));
    peers[0].pump();
    peers[1].pump();
    settle(&mut peers, &relay);
    assert_converged(&peers, "after the race");
    assert!(peers[1].notices.iter().any(|n| n.restore.is_some() && n.text.contains("reply")), "the replier is told");
    assert!(peers[0].notices.iter().all(|n| n.restore.is_none()), "the deleter is not told");
    for p in &peers {
        assert_eq!(p.annots_on(0), 1, "the reply shows as a note of its own");
    }
}

#[test]
fn undo_skips_a_key_another_editor_changed_since() {
    let (relay, mut peers) = room(2, 2);
    assert!(peers[0].apply(Edit::SetInfo { key: "Title".into(), value: "Mine".into() }));
    settle(&mut peers, &relay);
    assert!(peers[1].apply(Edit::SetInfo { key: "Title".into(), value: "Theirs".into() }));
    settle(&mut peers, &relay);
    assert!(peers[0].live.can_undo());
    assert!(peers[0].undo());
    settle(&mut peers, &relay);
    assert!(peers[0].told(UNDO_SKIPPED_TEXT));
    assert_converged(&peers, "after the skipped undo");
    let title = peers[1].live.shared().info.get("Title").and_then(|e| e.get("v")).cloned();
    assert_eq!(title, Some(serde_json::json!("Theirs")));
}

#[test]
fn undo_of_my_page_delete_restores_the_page() {
    let (relay, mut peers) = room(2, 3);
    let page = peers[0].engine().page_order()[0].clone();
    peers[0].live.delete_pages(vec![page.clone()]);
    settle(&mut peers, &relay);
    assert_eq!(peers[1].page_count(), 2);
    assert!(peers[0].undo(), "the live hook takes Undo");
    settle(&mut peers, &relay);
    assert_converged(&peers, "after undo");
    for p in &peers {
        assert_eq!(p.engine().page_order()[0], page);
    }
    assert!(peers[0].redo());
    settle(&mut peers, &relay);
    assert_eq!(peers[1].page_count(), 2, "redo deletes it again");
}

#[test]
fn live_ids_survive_save_and_reopen() {
    let (relay, mut peers) = room(2, 2);
    assert!(peers[0].apply(Edit::InsertBlankPage { at: 1, width: 200.0, height: 300.0 }));
    assert!(peers[0].apply(note(1, 30.0, "on the new page")));
    settle(&mut peers, &relay);
    let shared = peers[1].live.shared();
    let bytes = peers[1].session.save_bytes(peers[1].doc).expect("saves");
    let mut again = Session::new();
    let id = again.open("again.pdf", None, bytes, None).expect("reopens");
    let reopened = snapshot(again.live_cos(id).expect("open"));
    assert_eq!(reopened.page_order(), shared.page_order());
    let live_annots: BTreeSet<&String> = shared.annots.keys().filter(|k| pdfcraft_live::schema::is_live_id(k)).collect();
    assert!(!live_annots.is_empty());
    let engine = peers[1].engine();
    for k in live_annots {
        assert!(
            reopened.annots.contains_key(k),
            "annotation {k} kept its id: reopened {:?}, engine {:?}, shared {:?}",
            reopened.annots.keys().collect::<Vec<_>>(),
            engine.annots.keys().collect::<Vec<_>>(),
            shared.annots
        );
    }
}

#[test]
fn an_update_over_the_budget_is_refused_and_put_back() {
    let (relay, mut peers) = room(2, 1);
    // One step that makes more than an update may carry: many notes with long text at once.
    let text = "x".repeat(4096);
    let n = pdfcraft_live::UPDATE_BUDGET / 4096 + 8;
    let notes = (0..n).map(|i| note(0, 10.0 + (i % 150) as f64, &text)).collect();
    assert!(peers[0].apply(Edit::Batch { label: "Notes".into(), edits: notes }));
    settle(&mut peers, &relay);
    let eng = peers[0].engine();
    assert!(
        peers[0].told(EDIT_TOO_LARGE_TEXT),
        "engine annots {:?} unread {:?}, shared {:?}, notices {:?}",
        eng.annots.len(),
        eng.unread,
        peers[0].live.shared().annots.keys().collect::<Vec<_>>(),
        peers[0].notices.iter().map(|n| n.text.chars().take(200).collect::<String>()).collect::<Vec<_>>()
    );
    assert_eq!(peers[0].annots_on(0), 0, "the engine was put back");
    assert_eq!(peers[1].annots_on(0), 0, "nothing reached the other editor");
}

#[test]
fn deleted_items_stay_out_of_the_page_and_a_deleted_page_has_its_mark() {
    let (relay, mut peers) = room(2, 3);
    let id = peers[0].engine().page_order()[2].clone();
    peers[0].live.delete_pages(vec![id.clone()]);
    settle(&mut peers, &relay);
    let shared = peers[1].live.shared();
    assert_eq!(shared.pages.get(&id).and_then(|e| e.get(DEL)), Some(&serde_json::json!(true)));
    // The bookmark to the deleted page loses its destination on every peer.
    for p in &peers {
        let cos = p.session.live_cos(p.doc).expect("open");
        let marks = pdfcraft_organize::bookmarks(cos);
        assert!(marks.iter().any(|b| b.title == "Two" && b.page.is_none()), "bookmark Two points nowhere");
    }
}

#[test]
fn page_ids_follow_one_rule_in_annot_and_organize() {
    // Page 1 and 2 claim the same id, page 3 an uppercase one, page 4 a bad one.
    let mut session = Session::new();
    let doc = session.open("a.pdf", None, Arc::new(fixture(5)), None).expect("opens");
    let cos = session.live_cos(doc).expect("open").clone();
    let mut cos = cos;
    let pages: Vec<_> = pdfcraft_model::pages(&cos).into_iter().map(|p| p.obj).collect();
    let set = |cos: &mut pdfcraft_cos::Document, r, v: &str| {
        cos.update_dict(r, |d| d.set(b"PCLiveId".to_vec(), pdfcraft_cos::Object::String(pdfcraft_cos::PdfString::text(v)))).expect("sets");
    };
    set(&mut cos, pages[0], "10000000a");
    set(&mut cos, pages[1], "10000000a");
    set(&mut cos, pages[2], "10000000B");
    set(&mut cos, pages[3], "not-hex!");
    for p in &pages {
        let organize = pdfcraft_organize::page_id(&cos, *p).expect("id").as_str().to_owned();
        assert_eq!(pdfcraft_annot::live::page_id(&cos, *p), organize, "page {p:?}");
        let found = pdfcraft_annot::live::page_by_id(&cos, &organize);
        assert_eq!(found, Some(*p));
    }
}

#[test]
fn presence_from_a_peer_is_read_with_caps() {
    let good = Presence { page: "100000001".into(), at: Some([10.0, 20.0]), annot: Some("o12.0".into()), editing: true };
    assert_eq!(Presence::from_payload(&good.to_payload()), Some(good));
    for bad in [
        serde_json::json!({"page": "x".repeat(200)}),
        serde_json::json!({"page": "100000001", "at": [f64::MAX, 0.0]}),
        serde_json::json!({"page": "100000001", "at": [1.0]}),
        serde_json::json!({"page": "100000001", "annot": "<script>"}),
        serde_json::json!({"page": 5}),
        serde_json::json!([1, 2, 3]),
    ] {
        assert_eq!(Presence::from_payload(&bad), None, "{bad}");
    }
}

#[test]
fn damaged_updates_are_refused_without_a_panic() {
    use craft_collab::Replica;
    let mut session = Session::new();
    let doc = session.open("a.pdf", None, Arc::new(fixture(2)), None).expect("opens");
    let seed = snapshot(session.live_cos(doc).expect("open"));
    let mut replica = pdfcraft_live::PdfDoc::seeded(&seed).expect("seeds");
    let state = replica.state();
    let mut rng = Lcg(5);
    for cut in [0, 1, 2, 7, state.len() / 2, state.len().saturating_sub(1)] {
        let _ = replica.apply(&state[..cut.min(state.len())]);
    }
    for _ in 0..200 {
        let len = rng.next(64);
        let junk: Vec<u8> = (0..len).map(|_| rng.next(256) as u8).collect();
        let _ = replica.apply(&junk);
        let _ = replica.apply_state(&junk);
    }
    assert_eq!(ids(&replica.snapshot()), ids(&seed), "nothing a damaged update said was kept");
}

#[test]
fn two_undos_before_the_next_pump_take_two_steps() {
    let (relay, mut peers) = room(2, 1);
    let title = |p: &Peer| p.live.shared().info.get("Title").and_then(|e| e.get("v")).cloned();
    let original = title(&peers[0]);
    assert!(peers[0].apply(Edit::SetInfo { key: "Title".into(), value: "One".into() }));
    peers[0].pump();
    assert!(peers[0].apply(Edit::SetInfo { key: "Title".into(), value: "Two".into() }));
    settle(&mut peers, &relay);
    assert!(peers[0].undo(), "first undo");
    assert!(peers[0].undo(), "second undo, before any pump");
    settle(&mut peers, &relay);
    assert_converged(&peers, "after two undos");
    assert_eq!(title(&peers[1]), original, "both steps were undone");
    assert!(peers[0].redo());
    settle(&mut peers, &relay);
    assert_eq!(title(&peers[1]), Some(serde_json::json!("One")), "redo takes one step back");
}

#[test]
fn a_comment_with_more_text_than_live_carries_is_refused_not_cut() {
    let (relay, mut peers) = room(2, 1);
    let long = "x".repeat(pdfcraft_annot::live::MAX_TEXT_BYTES + 16);
    assert!(peers[0].apply(note(0, 30.0, &long)));
    settle(&mut peers, &relay);
    assert!(peers[0].told(EDIT_TOO_LARGE_TEXT));
    assert_eq!(raw_notes(&peers[0], 0), 0, "the engine was put back");
    assert_eq!(raw_notes(&peers[1], 0), 0, "no cut-down copy reached the other editor");
    assert!(
        peers[1]
            .live
            .shared()
            .annots
            .values()
            .all(|a| a.get("contents").and_then(|c| c.as_str()).is_none_or(|c| c.len() <= pdfcraft_annot::live::MAX_TEXT_BYTES))
    );
}

/// FX3: once the room is settled, a frame with nothing new, a local comment, a remote comment and
/// a remote page move read no whole replica: each change re-reads only the entries it touched.
#[test]
fn frames_and_edits_never_read_the_whole_replica() {
    let (relay, mut peers) = room(3, 3);
    let reads = |p: &Peer| p.live.replica().expect("a replica").whole_reads();
    let before: Vec<usize> = peers.iter().map(reads).collect();
    for _ in 0..10 {
        for p in peers.iter_mut() {
            p.pump();
        }
    }
    assert!(peers[0].apply(note(1, 30.0, "fx3 local")));
    assert!(peers[2].apply(Edit::MovePages { pages: vec![0], to: 2 }));
    settle(&mut peers, &relay);
    for (i, p) in peers.iter().enumerate() {
        let notes = p.engine().annots.values().filter(|e| e.get("contents").and_then(|c| c.as_str()) == Some("fx3 local")).count();
        assert_eq!(notes, 1, "peer {i} shows the comment");
    }
    assert_converged(&peers, "after a comment and a move");
    let after: Vec<usize> = peers.iter().map(reads).collect();
    assert_eq!(after, before, "whole-replica reads");
}

/// FX3: the replica's kept view equals a fresh read of the yrs document after every step of
/// random edits by several editors (local writes, remote updates, undo, restore, deletes).
#[test]
fn the_kept_view_equals_a_fresh_read_after_every_step() {
    for (n, seed) in [(3, 5u64), (4, 99)] {
        let (relay, mut peers) = room(n, 3);
        let mut rng = Lcg(seed);
        for step in 0..60 {
            let who = rng.next(n);
            random_op(&mut peers[who], &mut rng, step);
            if rng.next(5) == 0 {
                peers[who].undo();
            }
            for _ in 0..rng.next(3) {
                let k = rng.next(n);
                peers[k].pump();
            }
            for (i, p) in peers.iter().enumerate() {
                let r = p.live.replica().expect("a replica");
                assert!(r.snapshot() == r.read_fresh(), "{n} editors, step {step}: peer {i}'s view is not the replica");
            }
        }
        settle(&mut peers, &relay);
        for (i, p) in peers.iter().enumerate() {
            let r = p.live.replica().expect("a replica");
            assert!(r.snapshot() == r.read_fresh(), "{n} editors, settled: peer {i}'s view is not the replica");
        }
        assert_converged(&peers, &format!("{n} editors"));
    }
}

/// FX3: a local comment reads the props of the annotations it may have changed, not of every
/// annotation in the file (twice).
#[test]
fn a_local_comment_reads_only_the_annotations_it_may_have_changed() {
    let (relay, mut peers) = room(2, 3);
    for k in 0..30 {
        assert!(peers[0].apply(note(k % 3, 20.0 + k as f64, &format!("n{k}"))));
        peers[0].pump();
    }
    settle(&mut peers, &relay);
    let p = &mut peers[0];
    assert!(p.apply(note(1, 33.0, "one more")));
    let before = pdfcraft_live::read::annot_props_read();
    p.live.flush(&mut p.session);
    let read = pdfcraft_live::read::annot_props_read() - before;
    // Page 2 holds 11 comments now; a whole read of both sides would be 62.
    assert!(read <= 2 * 12, "{read} annotations read for one new comment");
    settle(&mut peers, &relay);
    assert_converged(&peers, "after the comment");
    let shared = peers[1].live.shared();
    assert!(shared.annots.values().any(|e| e.get("contents").and_then(|c| c.as_str()) == Some("one more")));
}

/// FX3: for every random local edit, the annotations [`pdfcraft_live::read::read_changed`] reads
/// hold every change a whole read of both sides shows, with the same values.
#[test]
fn read_changed_agrees_with_whole_reads_for_random_edits() {
    use std::sync::Mutex;
    let roots = [RootName::Annots, RootName::Pages];
    for seed in [3u64, 17, 29] {
        let mut s = Session::new().with_clock(|| 1_700_000_000);
        let doc = s.open("r.pdf", None, Arc::new(fixture(3)), None).expect("opens");
        let seen: Arc<Mutex<Vec<(pdfcraft_cos::Document, pdfcraft_cos::Document)>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        s.set_edit_observer(
            doc,
            Some(Box::new(move |ed: &pdfcraft_engine::Edited<'_>| {
                sink.lock().expect("sink").push((ed.before.clone(), ed.after.clone()));
            })),
        );
        let mut rng = Lcg(seed);
        for step in 0..80 {
            let cos = s.live_cos(doc).expect("open").clone();
            let pages = pdfcraft_model::pages(&cos).len();
            let page = rng.next(pages);
            let notes = |cos: &pdfcraft_cos::Document, page: usize| -> Vec<usize> {
                let r = pdfcraft_model::pages(cos)[page].obj;
                let list = cos
                    .get(r)
                    .as_dict()
                    .and_then(|d| d.get(b"Annots").cloned())
                    .map(|a| cos.resolve(&a))
                    .and_then(|a| a.as_array().cloned())
                    .unwrap_or_default();
                list.iter()
                    .enumerate()
                    .filter(|(_, a)| cos.resolve(a).as_dict().and_then(|d| d.name(b"Subtype")).is_some_and(|t| t != b"Widget" && t != b"Popup"))
                    .map(|(i, _)| i)
                    .collect()
            };
            let on = notes(&cos, page);
            let edit = match rng.next(9) {
                0..=2 => note(page, 10.0 + rng.next(150) as f64, &format!("s{step}")),
                3 if !on.is_empty() => Edit::MoveAnnotation { page, index: on[rng.next(on.len())], dx: 2.0, dy: 1.0 },
                4 if !on.is_empty() => Edit::DeleteAnnotation { page, index: on[rng.next(on.len())] },
                5 if !on.is_empty() => Edit::ReplyToAnnotation { page, index: on[rng.next(on.len())], text: format!("r{step}"), author: "Bo".into() },
                6 if pages > 1 => Edit::MovePages { pages: vec![page], to: rng.next(pages) },
                7 if pages < 6 => Edit::DuplicatePages { pages: vec![page], at: None },
                _ => Edit::SetFieldValue { name: "name".into(), value: FieldValue::Text(format!("v{step}")) },
            };
            let _ = s.apply(doc, edit);
        }
        let pairs = std::mem::take(&mut *seen.lock().expect("sink"));
        assert!(pairs.len() > 40, "{} edits observed", pairs.len());
        for (k, (before, after)) in pairs.iter().enumerate() {
            let (wb, wa) = (pdfcraft_live::read_roots(before, &roots), pdfcraft_live::read_roots(after, &roots));
            let (cb, ca) = pdfcraft_live::read::read_changed(before, after, &roots);
            assert_eq!(cb.pages, wb.pages, "seed {seed} edit {k}: pages before");
            assert_eq!(ca.pages, wa.pages, "seed {seed} edit {k}: pages after");
            for (id, e) in &cb.annots {
                assert_eq!(wb.annots.get(id), Some(e), "seed {seed} edit {k}: {id} before");
            }
            for (id, e) in &ca.annots {
                assert_eq!(wa.annots.get(id), Some(e), "seed {seed} edit {k}: {id} after");
            }
            let ids: BTreeSet<&String> = wb.annots.keys().chain(wa.annots.keys()).collect();
            for id in ids {
                if wb.annots.get(id) != wa.annots.get(id) {
                    assert_eq!(cb.annots.get(id), wb.annots.get(id), "seed {seed} edit {k}: changed {id} missing before");
                    assert_eq!(ca.annots.get(id), wa.annots.get(id), "seed {seed} edit {k}: changed {id} missing after");
                }
            }
            for id in wa.unread.iter().filter(|id| !wb.unread.contains(id)) {
                assert!(ca.unread.contains(id), "seed {seed} edit {k}: new unread {id}");
            }
        }
    }
}

mod content;

mod steps;

mod forms;

mod desktop;

/// Records what the crate logs, so a test can check that no ticket reaches the log.
mod capture {
    use std::sync::{Mutex, Once};

    static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

    struct Capture;

    impl log::Log for Capture {
        fn enabled(&self, _: &log::Metadata<'_>) -> bool {
            true
        }
        fn log(&self, record: &log::Record<'_>) {
            LINES.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(format!("{}: {}", record.target(), record.args()));
        }
        fn flush(&self) {}
    }

    static CAPTURE: Capture = Capture;

    pub fn install() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            if log::set_logger(&CAPTURE).is_ok() {
                log::set_max_level(log::LevelFilter::Trace);
            }
        });
    }

    pub fn text() -> String {
        LINES.lock().unwrap_or_else(std::sync::PoisonError::into_inner).join("\n")
    }
}
