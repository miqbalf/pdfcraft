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
    assert!(store.contains(&base.sha256));
    assert_eq!(bytes_of(&peers[2]), bytes_of(&peers[1]));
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
    snap.doc.clear();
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
