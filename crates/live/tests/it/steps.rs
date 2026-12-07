//! Whole-document steps (lane P1): an edit the keyed replica cannot carry runs once on the
//! holder under the step lock and the room moves to its result as the new base file.

use std::sync::Arc;

use craft_live::testing::MemRelay;
use pdfcraft_engine::{Edit, Hidden};
use pdfcraft_live::docstep::{FINAL_TEXT, STEP_NO_SERVICE, STEP_OLD_CLIENT, UNDO_CONFLICT, base_of};
use pdfcraft_live::gate::kind;
use pdfcraft_live::{Gate, MemBlobs, Snapshot, gate};

use super::{Peer, fixture, note};

/// A room that takes steps: the document service (named `step`) and `n` editors (`steps`).
fn step_room(n: usize, pages: usize) -> (MemRelay, Vec<Peer>) {
    let relay = MemRelay::with_steps();
    let bytes = Arc::new(fixture(pages));
    let mut peers = vec![Peer::join_with(&relay, craft_live::SERVICE_UID, &bytes, &["step"])];
    for i in 0..n {
        peers.push(Peer::join_with(&relay, &format!("user{i}"), &bytes, &["steps"]));
    }
    settle(&mut peers, &relay);
    for p in &peers[1..] {
        assert!(p.live.editable(), "{}", p.live.not_editable());
        assert!(p.live.core().steps_available(), "the room takes steps");
    }
    (relay, peers)
}

fn settle(peers: &mut [Peer], relay: &MemRelay) {
    for _ in 0..200 {
        for p in peers.iter_mut() {
            p.pump();
        }
        if relay.quiet() && peers.iter().all(|p| !p.live.step_pending() && !p.live.base_loading()) {
            for p in peers.iter_mut() {
                p.pump();
            }
            if relay.quiet() {
                return;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

fn bytes_of(p: &Peer) -> Arc<Vec<u8>> {
    p.session.live_cos(p.doc).expect("open").bytes().clone()
}

/// The shared parts of the engine, as the seed reads them (the doc root is the replica's own).
fn shown(p: &Peer) -> Snapshot {
    p.engine()
}

fn attach(name: &str, size: usize) -> Edit {
    // Bytes that do not compress, so the file grows by about `size`.
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let bytes: Vec<u8> = (0..size)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect();
    Edit::AddAttachment { name: name.into(), bytes, description: None, mime: Some("application/octet-stream".into()) }
}

#[test]
fn every_edit_live_refused_before_is_a_step_now() {
    for (edit, k) in [
        (Edit::Sanitize, kind::SECURITY),
        (Edit::RemoveProtection, kind::SECURITY),
        (Edit::ApplyRedactions { pages: None }, kind::REDACT),
        (Edit::XfaToStatic, kind::FORM),
        (Edit::AutoTagText, kind::ACCESS),
        (Edit::SetDocumentScript { name: "a".into(), script: None }, kind::SCRIPTS),
        (attach("a.bin", 3), kind::ATTACH),
        (Edit::DeleteAttachment { key: "a.bin".into() }, kind::ATTACH),
        (Edit::RemoveHidden { which: vec![Hidden::Comments] }, kind::SECURITY),
    ] {
        assert_eq!(gate(&edit), Gate::Step { kind: k }, "{}", edit.label());
    }
    assert_eq!(gate(&note(0, 10.0, "x")), Gate::Free, "a comment stays a free edit");
    // A batch of a free edit and a step is one step.
    let mixed = Edit::Batch { label: "mixed".into(), edits: vec![note(0, 10.0, "x"), attach("b", 2)] };
    assert_eq!(gate(&mixed), Gate::Step { kind: kind::ATTACH });
}

#[test]
fn an_attachment_reaches_every_window_as_the_new_base() {
    let (relay, mut peers) = step_room(2, 2);
    peers[1].live.run_step(attach("notes.bin", 64)).expect("asks for the step");
    settle(&mut peers, &relay);
    let base = base_of(peers[2].live.replica().expect("replica").view()).expect("the room names a base");
    assert_eq!(base.kind, kind::ATTACH);
    assert_eq!(base.by, "user0");
    // The document service (peers[0]) saves from the room's state and does not follow it.
    for p in &peers[1..] {
        assert_eq!(bytes_of(p), bytes_of(&peers[1]), "every window shows the same base");
        assert!(bytes_of(p).windows(9).any(|w| w == b"notes.bin"), "the attachment is in the file");
    }
    assert_eq!(shown(&peers[1]), shown(&peers[2]));
    // A window that joins later swaps to the base too.
    let pinned = Arc::new(fixture(2));
    peers.push(Peer::join_with(&relay, "late", &pinned, &["steps"]));
    settle(&mut peers, &relay);
    assert_eq!(bytes_of(&peers[3]), bytes_of(&peers[1]));
}

#[test]
fn comments_keep_their_ids_across_a_step_and_edits_follow() {
    let (relay, mut peers) = step_room(2, 2);
    assert!(peers[2].apply(note(0, 20.0, "before")));
    settle(&mut peers, &relay);
    peers[1].live.run_step(attach("x.bin", 10)).expect("step");
    settle(&mut peers, &relay);
    let ids_before: Vec<String> = shown(&peers[1]).annots.keys().cloned().collect();
    assert_eq!(ids_before, shown(&peers[2]).annots.keys().cloned().collect::<Vec<_>>());
    // A comment after the step lands on everyone's new base.
    assert!(peers[2].apply(note(1, 30.0, "after")));
    settle(&mut peers, &relay);
    assert_eq!(peers[1].annots_on(1), 1);
    assert_eq!(shown(&peers[1]).annots, shown(&peers[2]).annots);
}

#[test]
fn pages_from_another_file_become_pages_everywhere() {
    let (relay, mut peers) = step_room(2, 2);
    let other = Arc::new(fixture(3));
    let insert = Edit::InsertPagesFrom { name: "other.pdf".into(), bytes: other, pages: None, at: 1, field_conflicts: Default::default() };
    assert!(matches!(gate(&insert), Gate::Step { .. }));
    peers[1].live.run_step(insert).expect("step");
    settle(&mut peers, &relay);
    assert_eq!(peers[1].page_count(), 5);
    assert_eq!(peers[2].page_count(), 5);
    assert_eq!(shown(&peers[1]).page_order(), shown(&peers[2]).page_order());
    // The other editor comments on an inserted page; it lands for the holder.
    assert!(peers[2].apply(note(2, 40.0, "on a new page")));
    settle(&mut peers, &relay);
    assert_eq!(peers[1].annots_on(2), 1);
}

#[test]
fn removed_comments_are_purged_and_never_come_back() {
    let (relay, mut peers) = step_room(2, 1);
    assert!(peers[2].apply(note(0, 20.0, "secret")));
    settle(&mut peers, &relay);
    assert_eq!(peers[1].annots_on(0), 1);
    peers[1].live.run_step(Edit::RemoveHidden { which: vec![Hidden::Comments] }).expect("step");
    settle(&mut peers, &relay);
    assert_eq!(peers[1].annots_on(0), 0);
    assert_eq!(peers[2].annots_on(0), 0);
    let view = peers[2].live.replica().expect("replica").view().clone();
    let purged: Vec<_> = view.annots.values().filter(|e| e.get("purged").and_then(|v| v.as_bool()) == Some(true)).collect();
    assert_eq!(purged.len(), 1, "the comment is purged");
    assert_eq!(purged[0].get("contents").and_then(|v| v.as_str()), Some(""), "its text is gone from the room");
    assert!(base_of(&view).expect("base").rewrite, "the file is written whole from now on");
    // Undo of the comment's author cannot bring it back.
    let _ = peers[2].undo();
    settle(&mut peers, &relay);
    assert_eq!(peers[1].annots_on(0), 0);
    assert_eq!(peers[2].annots_on(0), 0);
}

#[test]
fn undo_of_a_step_moves_the_room_back_unless_someone_changed_it() {
    let (relay, mut peers) = step_room(2, 1);
    let pinned = bytes_of(&peers[1]);
    peers[1].live.run_step(attach("u.bin", 10)).expect("step");
    settle(&mut peers, &relay);
    assert_ne!(bytes_of(&peers[2]), pinned);
    assert!(peers[1].undo(), "Undo takes the step");
    settle(&mut peers, &relay);
    assert_eq!(bytes_of(&peers[1]), pinned, "back to the pinned file: {:?}", peers[1].notices);
    assert_eq!(bytes_of(&peers[2]), pinned);
    assert!(peers[1].redo());
    settle(&mut peers, &relay);
    assert_ne!(bytes_of(&peers[2]), pinned, "Redo makes it again");
    // Someone else's change since: Undo is refused, and says so.
    assert!(peers[2].apply(note(0, 10.0, "mine")));
    settle(&mut peers, &relay);
    let now = bytes_of(&peers[1]);
    assert!(peers[1].undo());
    settle(&mut peers, &relay);
    assert!(peers[1].told(UNDO_CONFLICT), "{:?}", peers[1].notices);
    assert_eq!(bytes_of(&peers[2]), now);
}

#[test]
fn a_large_base_travels_through_the_blob_store() {
    let (relay, mut peers) = step_room(2, 1);
    let store = MemBlobs::new();
    for p in &mut peers {
        p.live.set_blob_client(Box::new(store.client()));
    }
    peers[1].live.run_step(attach("big.bin", 400 * 1024)).expect("step");
    settle(&mut peers, &relay);
    let base = base_of(peers[2].live.replica().expect("replica").view()).expect("base");
    assert!(base.inline.is_none(), "too large to go inline");
    // Only what the step appended to the file goes up (review I7), not the whole file.
    let seg = base.chain.last().expect("a chained base");
    assert!(!seg.full && store.contains(&seg.sha256));
    assert!(!store.contains(&base.sha256), "the whole file is never uploaded");
    assert!(seg.size < base.size);
    assert_eq!(bytes_of(&peers[2]), bytes_of(&peers[1]));
    // A second step chains on; a window that joins later puts the file together.
    peers[1].live.run_step(attach("more.bin", 300 * 1024)).expect("step");
    settle(&mut peers, &relay);
    assert_eq!(base_of(peers[2].live.replica().expect("replica").view()).expect("base").chain.len(), 2);
    let pinned = Arc::new(fixture(1));
    let mut late = Peer::join_with(&relay, "late", &pinned, &["steps"]);
    late.live.set_blob_client(Box::new(store.client()));
    peers.push(late);
    settle(&mut peers, &relay);
    assert_eq!(bytes_of(&peers[3]), bytes_of(&peers[1]));
}

#[test]
fn without_the_document_service_a_step_is_refused_with_why() {
    let relay = MemRelay::with_steps();
    let bytes = Arc::new(fixture(1));
    let mut peers = vec![Peer::join_with(&relay, "a", &bytes, &["steps"]), Peer::join_with(&relay, "b", &bytes, &["steps"])];
    settle(&mut peers, &relay);
    let edit = attach("n.bin", 3);
    assert_eq!(peers[0].live.gate(&edit), Gate::Refused(STEP_NO_SERVICE.to_owned()));
    assert_eq!(peers[0].live.run_step(edit), Err(STEP_NO_SERVICE.to_owned()));
}

#[test]
fn editors_join_with_the_steps_capability_and_the_version_2_schema() {
    assert_eq!(pdfcraft_live::desktop::JOIN_CAPS, [craft_collab::CAP_STEPS]);
    assert!(pdfcraft_live::schema().starts_with("pdfcraft/1_"), "the family stays, so older builds are never refused");
}

/// An editor of an older build (no `steps` capability) is never locked out: it edits as before,
/// and while it is in the room whole-document changes wait, saying why.
#[test]
fn an_older_editor_keeps_editing_and_steps_wait_for_it() {
    let relay = MemRelay::with_steps();
    let bytes = Arc::new(fixture(1));
    let mut peers = vec![
        Peer::join_with(&relay, craft_live::SERVICE_UID, &bytes, &["step"]),
        Peer::join_with(&relay, "new", &bytes, &["steps"]),
        Peer::join_with(&relay, "old", &bytes, &[]),
    ];
    settle(&mut peers, &relay);
    assert!(peers[2].live.editable(), "the older editor edits");
    assert!(peers[2].apply(note(0, 10.0, "from the old build")));
    settle(&mut peers, &relay);
    assert_eq!(peers[1].annots_on(0), 1, "and its edits reach the others");
    assert_eq!(peers[1].live.run_step(attach("w.bin", 3)), Err(STEP_OLD_CLIENT.to_owned()));
}

/// A step that adds or changes pages also writes them as content packages, so a window that
/// lands the room without following its base (an older build joining later) shows them.
#[test]
fn a_window_that_ignores_the_base_still_shows_the_new_pages() {
    let (relay, mut peers) = step_room(2, 2);
    let other = Arc::new(fixture(3));
    let insert = Edit::InsertPagesFrom { name: "other.pdf".into(), bytes: other, pages: None, at: 1, field_conflicts: Default::default() };
    peers[1].live.run_step(insert).expect("step");
    settle(&mut peers, &relay);
    let mut snap = peers[2].live.replica().expect("replica").view().clone();
    // An older build reads neither the doc root nor a package's base.
    snap.doc.clear();
    for e in snap.pages.values_mut() {
        if let Some(serde_json::Value::Object(c)) = e.get_mut("content") {
            c.remove("base");
        }
    }
    let mut old = pdfcraft_cos::Document::open(Arc::new(fixture(2))).expect("the pinned file");
    pdfcraft_live::land_all(&mut old, &snap, &mut pdfcraft_live::Refs::default()).expect("lands");
    pdfcraft_live::install_packages(&mut old, &snap, &mut |_| None).expect("the packages travel inline");
    let shown = pdfcraft_live::snapshot(&old);
    assert_eq!(shown.page_order(), snap.page_order(), "the same pages, in the same order");
    let text = |doc: &pdfcraft_cos::Document, i: usize| {
        let r = pdfcraft_live::read::page_refs(doc)[i].0;
        pdfcraft_organize::pagepack::package(doc, r).expect("packages")
    };
    let new = pdfcraft_cos::Document::open(bytes_of(&peers[1])).expect("the new base");
    for i in 0..5 {
        assert_eq!(text(&old, i), text(&new, i), "page {} as the step made it", i + 1);
    }
}

/// Protect is a final step: the protected file is the room's last word, every window leaves live
/// editing, and the password is nowhere in the room or its blob store.
#[test]
fn protection_ends_live_editing_and_the_password_never_enters_the_room() {
    let (relay, mut peers) = step_room(2, 1);
    let store = MemBlobs::new();
    for p in &mut peers {
        p.live.set_blob_client(Box::new(store.client()));
    }
    let secret = "Pa55-word-that-must-not-travel";
    let protect = Edit::Protect(pdfcraft_engine::Protection { open_password: Some(secret.into()), ..Default::default() });
    assert!(matches!(gate(&protect), Gate::Step { .. }));
    peers[1].live.run_step(protect).expect("step");
    settle(&mut peers, &relay);
    assert_eq!(peers[1].live.step_ended(), Some(FINAL_TEXT));
    assert_eq!(peers[2].live.step_ended(), Some(FINAL_TEXT));
    let state = craft_collab::Replica::state(peers[2].live.replica().expect("replica"));
    assert!(!state.windows(secret.len()).any(|w| w == secret.as_bytes()), "not in the room's state");
    assert!(!store.any_contains(secret.as_bytes()), "not in the blob store");
}

// ── fix round 1 (review P1) ─────────────────────────────────────────────────────────────────

fn text_line(page: usize, text: &str) -> Edit {
    Edit::EditTextLine { page, line: 0, text: text.into() }
}

/// The text page `page` shows, from the peer's working file.
fn page_text(p: &Peer, page: usize) -> String {
    let bytes = p.session.save_bytes(p.doc).expect("saves");
    let mut r = pdfcraft_render::PageRenderer::new(bytes, pdfcraft_render::RenderConfig::default());
    let out = r.render(pdfcraft_render::RenderRequest { page, kind: pdfcraft_render::RequestKind::Text, ..Default::default() });
    out.text.map(|t| t.plain_text()).unwrap_or_default()
}

/// C1 (the reviewer's red sequence): Bob's page edit is fully out while Alice does not pump;
/// Alice asks for Flatten fields without pumping; Bob and the service answer the pause; one
/// Alice pump then brings Bob's edit and the drain together. Both stand everywhere.
#[test]
fn a_step_never_runs_on_stale_pages() {
    let (relay, mut peers) = step_room(2, 1);
    assert!(peers[1].apply(Edit::SetFieldValue { name: "name".into(), value: pdfcraft_engine::FieldValue::Text("Ann".into()) }));
    settle(&mut peers, &relay);
    peers[2].live.run_content(text_line(0, "BobWasHere")).expect("runs");
    for _ in 0..30 {
        peers[2].pump();
        peers[0].pump();
    }
    assert!(!peers[2].live.content_pending(), "Bob's edit is fully out");
    peers[1].live.run_step(Edit::Flatten { comments: false, fields: true }).expect("step");
    for _ in 0..10 {
        peers[2].pump();
        peers[0].pump();
    }
    peers[1].pump();
    for _ in 0..20 {
        settle(&mut peers, &relay);
        if peers.iter().all(|p| !p.live.content_pending()) {
            break;
        }
    }
    assert!(base_of(peers[2].live.replica().expect("replica").view()).is_some(), "the step ran");
    for p in &peers[1..] {
        let t = page_text(p, 0);
        assert!(t.contains("BobWasHere") && t.contains("Ann"), "Bob's edit and the step both stand: {t:?} {:?}", p.notices);
    }
}

/// R1 and N2: Carol sits in a text box on page 1 and Bob's page edit there waits for her; Alice
/// flattens the form. Carol's idle hold does not stall the room, the step runs, and Bob's edit,
/// which got the page only around the step, lands on the step's page: never the other way round.
#[test]
fn a_page_edit_waiting_for_its_lock_never_undoes_a_step() {
    let (relay, mut peers) = step_room(3, 1);
    assert!(peers[1].apply(Edit::SetFieldValue { name: "name".into(), value: pdfcraft_engine::FieldValue::Text("Ann".into()) }));
    settle(&mut peers, &relay);
    let page = peers[3].live.page_order()[0].clone();
    // Carol takes page 1; Bob, who has not heard of it yet, asks for it too and waits.
    peers[3].live.begin_editing(&page).expect("Carol takes page 1");
    for _ in 0..5 {
        peers[3].pump();
        peers[0].pump();
    }
    peers[2].live.run_content(text_line(0, "BobLate")).expect("queues");
    for _ in 0..5 {
        peers[2].pump();
        peers[3].pump();
        peers[0].pump();
    }
    assert!(peers[2].live.content_pending(), "Bob waits for Carol's page");
    peers[1].live.run_step(Edit::Flatten { comments: false, fields: true }).expect("step");
    for _ in 0..20 {
        settle(&mut peers, &relay);
        if peers.iter().all(|p| !p.live.content_pending()) {
            break;
        }
    }
    assert!(base_of(peers[2].live.replica().expect("replica").view()).is_some(), "Carol's idle box did not stop the step: {:?}", peers[1].notices);
    for p in &peers[1..] {
        let t = page_text(p, 0);
        assert!(t.contains("Ann"), "the step stands: {t:?}");
        assert!(
            t.contains("BobLate") || p.notices.iter().any(|n| n.text == pdfcraft_live::docstep::EDIT_SUPERSEDED),
            "Bob's edit lands or he is told: {t:?}"
        );
    }
}

/// N1: a page deleted before a step that removes nothing for good (Remove hidden ▸ Metadata)
/// can still be restored, and its comments keep their text.
#[test]
fn a_non_content_step_purges_nothing_deleted_before() {
    let (relay, mut peers) = step_room(2, 2);
    assert!(peers[2].apply(note(1, 20.0, "on page two")));
    settle(&mut peers, &relay);
    let gone = peers[2].live.page_order()[1].clone();
    peers[2].live.delete_pages(vec![gone.clone()]);
    settle(&mut peers, &relay);
    assert_eq!(peers[1].page_count(), 1);
    peers[1].live.run_step(Edit::RemoveHidden { which: vec![Hidden::Metadata] }).expect("step");
    settle(&mut peers, &relay);
    assert!(base_of(peers[2].live.replica().expect("replica").view()).is_some(), "the step ran");
    peers[2].live.restore(pdfcraft_live::Tomb { root: pdfcraft_live::RootName::Pages, id: gone });
    settle(&mut peers, &relay);
    assert_eq!(peers[1].page_count(), 2, "the page comes back");
    assert_eq!(peers[1].annots_on(1), 1, "with its comment");
}

/// I7: a 60-page document with an embedded font and a picture on every page, measured
/// (run by hand: `--ignored --nocapture`).
#[test]
#[ignore = "measurement"]
fn measure_steps_on_a_large_document() {
    let relay = MemRelay::with_steps();
    let bytes = Arc::new(large_pdf(60));
    let mut peers = vec![Peer::join_with(&relay, craft_live::SERVICE_UID, &bytes, &["step"])];
    for i in 0..2 {
        peers.push(Peer::join_with(&relay, &format!("user{i}"), &bytes, &["steps"]));
    }
    let store = MemBlobs::new();
    for p in &mut peers {
        p.live.set_blob_client(Box::new(store.client()));
    }
    settle(&mut peers, &relay);
    eprintln!("MEASURE file {} bytes, {} pages", bytes.len(), peers[1].page_count());
    for (name, edit) in [
        ("attachment", attach("m.bin", 1000)),
        ("autotag", Edit::AutoTagText),
        ("remove comments", Edit::RemoveHidden { which: vec![Hidden::Comments] }),
    ] {
        let t = std::time::Instant::now();
        peers[1].live.run_step(edit).expect("step");
        settle(&mut peers, &relay);
        let base = base_of(peers[2].live.replica().expect("replica").view());
        let state = craft_collab::Replica::state(peers[2].live.replica().expect("replica")).len();
        eprintln!(
            "MEASURE {name}: {:?} end to end in memory, base {} bytes, replica state {state} bytes, notices {:?}",
            t.elapsed(),
            base.map_or(0, |b| b.size),
            peers[1].notices
        );
    }
}

/// `n` pages, each drawing text in an embedded (stand-in) font and a 256x256 RGB picture.
fn large_pdf(n: usize) -> Vec<u8> {
    let mut x: u64 = 0x2545_F491_4F6C_DD1D;
    let mut noise = |len: usize| -> Vec<u8> {
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    };
    let font = noise(150_000);
    let first = 5;
    let page = |i: usize| first + 3 * i;
    let kids: Vec<String> = (0..n).map(|i| format!("{} 0 R", page(i))).collect();
    let mut objs: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        format!("<< /Type /Pages /Kids [{}] /Count {n} /MediaBox [0 0 612 792] >>", kids.join(" ")).into_bytes(),
        b"<< /Type /Font /Subtype /TrueType /BaseFont /Stand /FirstChar 32 /LastChar 32 /Widths [500] /FontDescriptor 4 0 R >>".to_vec(),
    ];
    let mut fd = format!("<< /Type /FontDescriptor /FontName /Stand /Flags 32 /FontBBox [0 0 1000 1000] /ItalicAngle 0 /Ascent 800 /Descent -200 /CapHeight 700 /StemV 80 /FontFile2 {} 0 R >>", first + 3 * n).into_bytes();
    objs.push(std::mem::take(&mut fd));
    for i in 0..n {
        objs.push(
            format!(
                "<< /Type /Page /Parent 2 0 R /Contents {} 0 R /Resources << /Font << /F1 3 0 R >> /XObject << /Im1 {} 0 R >> >> >>",
                page(i) + 1,
                page(i) + 2
            )
            .into_bytes(),
        );
        let body = format!("BT /F1 24 Tf 72 700 Td (Page {}) Tj ET q 200 0 0 200 72 400 cm /Im1 Do Q", i + 1);
        objs.push(format!("<< /Length {} >>\nstream\n{body}\nendstream", body.len()).into_bytes());
        let img = noise(256 * 256 * 3);
        let mut o = format!(
            "<< /Type /XObject /Subtype /Image /Width 256 /Height 256 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Length {} >>\nstream\n",
            img.len()
        )
        .into_bytes();
        o.extend_from_slice(&img);
        o.extend_from_slice(b"\nendstream");
        objs.push(o);
    }
    let mut ff = format!("<< /Length {} /Length1 {} >>\nstream\n", font.len(), font.len()).into_bytes();
    ff.extend_from_slice(&font);
    ff.extend_from_slice(b"\nendstream");
    objs.push(ff);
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

/// I1: a step that removed things for good is not undone, and the person is told so.
#[test]
fn undo_of_a_purging_step_is_refused_with_why() {
    let (relay, mut peers) = step_room(2, 1);
    assert!(peers[2].apply(note(0, 20.0, "keep me")));
    settle(&mut peers, &relay);
    peers[1].live.run_step(Edit::RemoveHidden { which: vec![Hidden::Comments] }).expect("step");
    settle(&mut peers, &relay);
    let base = bytes_of(&peers[2]);
    // Undo is off, and says why (never an engine "Undid …" for a step it does not take back).
    assert!(!peers[1].live.can_undo());
    assert_eq!(peers[1].live.undo_refusal().as_deref(), Some(pdfcraft_live::docstep::PURGE_NO_UNDO));
    assert!(!peers[1].undo(), "the engine takes no Undo");
    settle(&mut peers, &relay);
    assert_eq!(bytes_of(&peers[2]), base, "nothing moved");
    assert_eq!(peers[2].annots_on(0), 0, "no half undo");
}

/// I2: a comment deleted before a purging step stays gone: its author's Undo and Restore are
/// refused with why.
#[test]
fn nothing_deleted_before_a_purge_comes_back() {
    let (relay, mut peers) = step_room(2, 1);
    assert!(peers[2].apply(note(0, 20.0, "secret")));
    settle(&mut peers, &relay);
    let id = shown(&peers[2])
        .annots
        .keys()
        .find(|k| shown(&peers[2]).annots[*k].get("sub").and_then(|s| s.as_str()) != Some("Widget"))
        .cloned()
        .expect("the comment");
    assert!(peers[2].apply(Edit::DeleteAnnotation { page: 0, index: 1 }) || peers[2].apply(Edit::DeleteAnnotation { page: 0, index: 0 }));
    settle(&mut peers, &relay);
    assert_eq!(peers[2].annots_on(0), 0);
    // One comment still on the page, so the step has something to remove.
    assert!(peers[1].apply(note(0, 60.0, "visible")));
    settle(&mut peers, &relay);
    peers[1].live.run_step(Edit::RemoveHidden { which: vec![Hidden::Comments] }).expect("step");
    settle(&mut peers, &relay);
    assert!(base_of(peers[2].live.replica().expect("replica").view()).is_some(), "the step ran: {:?}", peers[1].notices);
    assert_eq!(peers[2].annots_on(0), 0);
    let _ = peers[2].undo();
    settle(&mut peers, &relay);
    assert_eq!(peers[1].annots_on(0), 0, "Undo does not bring it back");
    assert_eq!(peers[2].annots_on(0), 0);
    peers[2].live.restore(pdfcraft_live::Tomb { root: pdfcraft_live::RootName::Annots, id: id.clone() });
    settle(&mut peers, &relay);
    assert_eq!(peers[1].annots_on(0), 0, "Restore does not either");
    assert!(peers[2].told(pdfcraft_live::tomb::PURGED_TEXT), "{:?}", peers[2].notices);
    let e = peers[1].live.replica().expect("replica").view().annots.get(&id).cloned().expect("entry");
    assert_eq!(e.get("contents").and_then(|v| v.as_str()), Some(""), "its text is gone from the room");
}

/// A one-page file whose page holds a note with more text than live editing carries.
fn long_note_pdf() -> Vec<u8> {
    let text = "x".repeat(2 * 1024 * 1024);
    let objs = [
        "<< /Type /Catalog /Pages 2 0 R >>".to_owned(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 /MediaBox [0 0 200 300] >>".to_owned(),
        "<< /Type /Page /Parent 2 0 R /Annots [4 0 R] >>".to_owned(),
        format!("<< /Type /Annot /Subtype /Text /Rect [10 10 30 30] /Contents ({text}) >>"),
    ];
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
    out.extend_from_slice(format!("trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n", objs.len() + 1).as_bytes());
    out
}

/// I3: a step that fails after the command ran on this window leaves it on the shared state,
/// and a later step does not carry the failed change along.
#[test]
fn a_failed_step_puts_the_holder_back() {
    let (relay, mut peers) = step_room(2, 1);
    let insert =
        Edit::InsertPagesFrom { name: "long.pdf".into(), bytes: Arc::new(long_note_pdf()), pages: None, at: 1, field_conflicts: Default::default() };
    peers[1].live.run_step(insert).expect("asks");
    settle(&mut peers, &relay);
    assert_eq!(peers[1].page_count(), 1, "the failed insert is not kept here");
    assert!(!peers[1].notices.is_empty(), "and the person is told");
    peers[1].live.run_step(attach("real.bin", 10)).expect("step");
    settle(&mut peers, &relay);
    assert_eq!(peers[2].page_count(), 1, "a later step does not carry it along");
    assert!(bytes_of(&peers[2]).windows(8).any(|w| w == b"real.bin"));
}

/// I3: a step the room refuses after it was sent leaves this window on the shared state.
#[test]
fn a_refused_step_puts_the_holder_back() {
    let (relay, mut peers) = step_room(2, 1);
    let shared = bytes_of(&peers[2]);
    relay.refuse_next_step_op("fenced");
    peers[1].live.run_step(attach("ghost.bin", 10)).expect("step");
    settle(&mut peers, &relay);
    assert!(!bytes_of(&peers[1]).windows(9).any(|w| w == b"ghost.bin"), "the refused change is not kept here");
    assert_eq!(bytes_of(&peers[2]), shared);
}

/// I6: a page edit made before a step can no longer be undone to "the page as in the file": its
/// Undo is skipped with the usual notice, never silently does nothing.
#[test]
fn a_page_undo_across_a_step_says_it_was_skipped() {
    let (relay, mut peers) = step_room(2, 1);
    peers[2].live.run_content(text_line(0, "Edited")).expect("runs");
    for _ in 0..10 {
        settle(&mut peers, &relay);
    }
    peers[1].live.run_step(attach("a.bin", 10)).expect("step");
    settle(&mut peers, &relay);
    let _ = peers[2].undo();
    for _ in 0..10 {
        settle(&mut peers, &relay);
    }
    assert!(peers[2].told(&pdfcraft_live::content::content_undo_skipped_text(1)), "{:?}", peers[2].notices);
    assert!(page_text(&peers[1], 0).contains("Edited"));
}

// ── fix round 3 (re-review round 2) ──────────────────────────────────────────────────────────

/// F1 (the reviewer's probe): a page edit that reached everyone before a step is in the step's
/// base: its author is never told it was not kept.
#[test]
fn a_kept_page_edit_is_not_reported_lost() {
    let (relay, mut peers) = step_room(2, 1);
    peers[2].live.run_content(text_line(0, "BobKept")).expect("runs");
    for _ in 0..10 {
        settle(&mut peers, &relay);
        if peers.iter().all(|p| !p.live.content_pending()) {
            break;
        }
    }
    assert!(page_text(&peers[1], 0).contains("BobKept"));
    peers[1].live.run_step(attach("k.bin", 10)).expect("step");
    settle(&mut peers, &relay);
    assert!(base_of(peers[2].live.replica().expect("replica").view()).is_some(), "the step ran");
    for p in &peers[1..] {
        assert!(page_text(p, 0).contains("BobKept"), "kept everywhere");
    }
    assert!(!peers[2].told(pdfcraft_live::docstep::EDIT_SUPERSEDED), "Bob is not told to redo it: {:?}", peers[2].notices);
    // A second step does not tell him either.
    peers[1].live.run_step(attach("k2.bin", 10)).expect("step");
    settle(&mut peers, &relay);
    assert!(!peers[2].told(pdfcraft_live::docstep::EDIT_SUPERSEDED), "{:?}", peers[2].notices);
}

/// N3: a base whose bytes never arrive ends live editing in a window after a bound, with why.
#[test]
fn a_base_that_never_arrives_ends_live_editing_after_a_bound() {
    let (relay, mut peers) = step_room(2, 1);
    let store = MemBlobs::new();
    for p in &mut peers {
        p.live.set_blob_client(Box::new(store.client()));
    }
    let t = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1));
    {
        let c = t.clone();
        peers[2].live.set_clock(Box::new(move || c.load(std::sync::atomic::Ordering::Relaxed) as f64));
    }
    // The blob store stops answering fetches; Alice's step still goes out.
    store.fail_gets(1_000_000);
    peers[1].live.run_step(attach("far.bin", 400 * 1024)).expect("step");
    settle(&mut peers, &relay);
    assert!(base_of(peers[1].live.replica().expect("replica").view()).is_some(), "the step ran");
    assert!(peers[2].live.base_loading(), "Bob waits for the base");
    t.fetch_add(6 * 60_000, std::sync::atomic::Ordering::Relaxed);
    for _ in 0..5 {
        peers[2].pump();
    }
    assert_eq!(peers[2].live.step_ended(), Some(pdfcraft_live::docstep::BASE_FAILED_TEXT));
}

/// Round 4: a new build names the base of every page edit, the pinned file included, so an edit
/// racing the room's first step is told apart from an older build's (which names none).
#[test]
fn a_page_edit_always_names_its_base() {
    let (relay, mut peers) = step_room(2, 1);
    peers[2].live.run_content(text_line(0, "Named")).expect("runs");
    for _ in 0..10 {
        settle(&mut peers, &relay);
        if peers.iter().all(|p| !p.live.content_pending()) {
            break;
        }
    }
    let view = peers[1].live.replica().expect("replica").view().clone();
    let page = view.page_order()[0].clone();
    let base = view.pages[&page]["content"]["base"].as_str().map(str::to_owned);
    assert_eq!(base.as_deref(), Some(pdfcraft_live::content::PINNED), "named even before any step");
    // A package naming the pinned file after a step raced it; it is not an older build's edit.
    let mut raced = view.clone();
    let value = pdfcraft_live::BaseValue {
        generation: 1,
        sha256: "a".repeat(64),
        size: 1,
        inline: None,
        kind: "attach".into(),
        by: "user0".into(),
        rewrite: false,
        last: false,
        chain: Vec::new(),
        baked: Vec::new(),
    };
    raced.doc.insert("base".into(), [("v".to_owned(), value.value())].into_iter().collect());
    assert!(!pdfcraft_live::docstep::older_edit_after_step(&raced), "a new build's raced edit is not an older build's");
    if let Some(serde_json::Value::Object(c)) = raced.pages.get_mut(&page).and_then(|e| e.get_mut("content")) {
        c.remove("base");
    }
    assert!(pdfcraft_live::docstep::older_edit_after_step(&raced), "one naming no base is");
}
