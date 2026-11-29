//! Lane PO: ordered content edits, blobs, content undo, and the ruling-4 link fix.

use pdfcraft_engine::{LinkAction, LinkStyle, LinkZoom};

use super::*;

/// The page object a link on page `page` (engine order) goes to: its `/Dest` or `/A /D`, first
/// element. `None` when it has no destination; panics when there is no link.
fn link_target(p: &Peer, page: usize) -> Option<pdfcraft_cos::ObjRef> {
    let cos = p.session.live_cos(p.doc).expect("open");
    let r = pdfcraft_model::pages(cos)[page].obj;
    let annots = cos.get(r).as_dict().and_then(|d| d.get(b"Annots").cloned());
    let list = annots.map(|a| cos.resolve(&a)).and_then(|a| a.as_array().cloned()).unwrap_or_default();
    let link = list
        .iter()
        .find_map(|a| {
            let o = cos.resolve(a);
            let d = o.as_dict()?;
            (d.name(b"Subtype") == Some(&b"Link"[..])).then(|| d.clone())
        })
        .expect("a link on the page");
    let dest = match link.get(b"Dest") {
        Some(d) => Some((*cos.resolve(d)).clone()),
        None => link.get(b"A").and_then(|a| cos.resolve(a).as_dict().and_then(|a| a.get(b"D").map(|d| (*cos.resolve(d)).clone()))),
    };
    dest.and_then(|d| d.as_array().and_then(|a| a.first().and_then(pdfcraft_cos::Object::as_ref)))
}

#[test]
fn a_link_to_a_deleted_page_loses_its_destination_and_restore_puts_it_back() {
    let (relay, mut peers) = room(2, 3);
    let link = Edit::AddLink {
        page: 0,
        rect: [10.0, 100.0, 120.0, 130.0],
        action: LinkAction::Page { page: 2, zoom: LinkZoom::FitPage },
        style: LinkStyle::default(),
    };
    assert!(peers[0].apply(link));
    settle(&mut peers, &relay);
    let target = peers[1].engine().page_order()[2].clone();
    for p in &peers {
        let cos = p.session.live_cos(p.doc).expect("open");
        assert_eq!(link_target(p, 0), pdfcraft_annot::live::page_by_id(cos, &target), "the link goes to page 3 at first");
    }
    peers[1].live.delete_pages(vec![target.clone()]);
    settle(&mut peers, &relay);
    assert_converged(&peers, "after the delete");
    for (i, p) in peers.iter().enumerate() {
        assert_eq!(p.page_count(), 2);
        assert_eq!(link_target(p, 0), None, "peer {i}: a link to a deleted page has no destination");
    }
    // The shared link still names its page: Restore puts the destination back.
    let shared = peers[0].live.shared();
    assert!(shared.annots.values().any(|a| a.get("link").is_some_and(|l| l.to_string().contains(&target))), "the replica keeps the link's page");
    peers[0].live.restore(Tomb { root: RootName::Pages, id: target.clone() });
    settle(&mut peers, &relay);
    for (i, p) in peers.iter().enumerate() {
        let cos = p.session.live_cos(p.doc).expect("open");
        let back = pdfcraft_annot::live::page_by_id(cos, &target);
        assert!(back.is_some(), "peer {i}: the page is back");
        assert_eq!(link_target(p, 0), back, "peer {i}: Restore puts the destination back");
    }
}

/// Ruling 4 at the land itself: a link whose target page is tombstoned in the shared state is
/// written with no destination even while that page is still in the tree (a land of the
/// annotation alone, or a page tree that did not land).
#[test]
fn a_land_writes_a_link_to_a_tombstoned_page_with_no_destination() {
    let (relay, mut peers) = room(1, 3);
    let link = Edit::AddLink {
        page: 0,
        rect: [10.0, 100.0, 120.0, 130.0],
        action: LinkAction::Page { page: 2, zoom: LinkZoom::FitPage },
        style: LinkStyle::default(),
    };
    assert!(peers[0].apply(link));
    settle(&mut peers, &relay);
    let mut snap = peers[0].live.shared();
    let target = snap.page_order()[2].clone();
    let link_id = snap.annots.iter().find(|(_, e)| e.get("sub").and_then(|s| s.as_str()) == Some("Link")).map(|(id, _)| id.clone()).expect("link");
    snap.pages.get_mut(&target).expect("page").insert(DEL.into(), serde_json::json!(true));
    let mut cos = peers[0].session.live_cos(peers[0].doc).expect("open").clone();
    let only: BTreeSet<(RootName, String)> = [(RootName::Annots, link_id)].into_iter().collect();
    pdfcraft_live::land(&mut cos, &snap, Some(&only), &mut pdfcraft_live::Refs::default()).expect("lands");
    let r = pdfcraft_model::pages(&cos)[0].obj;
    let annots =
        cos.get(r).as_dict().and_then(|d| d.get(b"Annots").cloned()).map(|a| cos.resolve(&a)).and_then(|a| a.as_array().cloned()).unwrap_or_default();
    let link = annots.iter().find_map(|a| cos.resolve(a).as_dict().filter(|d| d.name(b"Subtype") == Some(&b"Link"[..])).cloned()).expect("link");
    assert!(!link.contains(b"Dest") && !link.contains(b"A"), "the link to the tombstoned page keeps a destination: {link:?}");
}

// ── lane PO: ordered content edits ────────────────────────────────────────────────────────────

use std::sync::atomic::{AtomicU64, Ordering};

use pdfcraft_engine::Watermark;
use pdfcraft_live::content::{BUSY_TEXT, LOCK_LOST_TEXT, PageContent, content_undo_skipped_text, idle_text};
use pdfcraft_live::{Gate, MemBlobs};

/// One clock for every peer, in milliseconds, moved by the test.
fn clock(peers: &mut [Peer]) -> Arc<AtomicU64> {
    let t = Arc::new(AtomicU64::new(1));
    for p in peers.iter_mut() {
        let c = t.clone();
        p.live.set_clock(Box::new(move || c.load(Ordering::Relaxed) as f64));
    }
    t
}

fn later(t: &AtomicU64, ms: u64) {
    t.fetch_add(ms, Ordering::Relaxed);
}

fn blobs(peers: &mut [Peer]) -> MemBlobs {
    let store = MemBlobs::new();
    for p in peers.iter_mut() {
        p.live.set_blob_client(Box::new(store.client()));
    }
    store
}

fn text_line(page: usize, text: &str) -> Edit {
    Edit::EditTextLine { page, line: 0, text: text.into() }
}

fn watermark(pages: Vec<usize>, text: &str) -> Edit {
    Edit::AddWatermark { pages, settings: Watermark { text: text.into(), ..Watermark::default() }, file: None, replace: false }
}

/// Every page as the renderer draws it, from the peer's working file.
fn pixels(p: &Peer) -> Vec<(u32, u32, Vec<u8>)> {
    let bytes = p.session.save_bytes(p.doc).expect("saves");
    let mut r = pdfcraft_render::PageRenderer::new(bytes, pdfcraft_render::RenderConfig::default());
    (0..p.page_count())
        .map(|page| {
            let out = r.render(pdfcraft_render::RenderRequest { page, kind: pdfcraft_render::RequestKind::Pixels, scale: 0.5, ..Default::default() });
            assert!(out.error.is_none(), "render failed: {:?}", out.error);
            (out.width, out.height, out.rgba[..].to_vec())
        })
        .collect()
}

/// The text page `page` shows, from the peer's working file.
fn text(p: &Peer, page: usize) -> String {
    let bytes = p.session.save_bytes(p.doc).expect("saves");
    let mut r = pdfcraft_render::PageRenderer::new(bytes, pdfcraft_render::RenderConfig::default());
    let out = r.render(pdfcraft_render::RenderRequest { page, kind: pdfcraft_render::RequestKind::Text, ..Default::default() });
    out.text.map(|t| t.plain_text()).unwrap_or_default()
}

fn content_of(p: &Peer, id: &str) -> PageContent {
    p.live.shared().pages.get(id).map_or(PageContent::Unknown, PageContent::of)
}

fn rev(p: &Peer, id: &str) -> u64 {
    match content_of(p, id) {
        PageContent::Package(k) => k.rev,
        _ => 0,
    }
}

fn page_id(p: &Peer, page: usize) -> String {
    p.live.shared().page_order()[page].clone()
}

/// Every peer shows the same pages, drawn the same.
fn assert_drawn_alike(peers: &[Peer], what: &str) {
    let first = pixels(&peers[0]);
    for (i, p) in peers.iter().enumerate().skip(1) {
        let mine = pixels(p);
        assert_eq!(mine.len(), first.len(), "{what}: peer {i} has another page count");
        for (n, (a, b)) in mine.iter().zip(&first).enumerate() {
            assert!(a == b, "{what}: page {} draws differently on peer {i}", n + 1);
        }
    }
}

/// Settle until no content edit is pending anywhere.
fn settle_content(peers: &mut [Peer], relay: &MemRelay) {
    for _ in 0..10 {
        settle(peers, relay);
        if peers.iter().all(|p| !p.live.content_pending()) {
            settle(peers, relay);
            return;
        }
    }
}

#[test]
fn two_editors_edit_text_on_different_pages_at_once_and_both_land() {
    let (relay, mut peers) = room(2, 3);
    let _t = clock(&mut peers);
    let before = pixels(&peers[0]);
    let (p0, p2) = (page_id(&peers[0], 0), page_id(&peers[0], 2));
    peers[0].live.run_content(text_line(0, "Alpha")).expect("runs");
    peers[1].live.run_content(text_line(2, "Gamma")).expect("runs");
    settle_content(&mut peers, &relay);
    assert_converged(&peers, "after both edits");
    assert_drawn_alike(&peers, "after both edits");
    for (i, p) in peers.iter().enumerate() {
        assert!(text(p, 0).contains("Alpha"), "peer {i} page 1: {}", text(p, 0));
        assert!(text(p, 2).contains("Gamma"), "peer {i} page 3: {}", text(p, 2));
        assert_eq!((rev(p, &p0), rev(p, &p2)), (1, 1));
    }
    let after = pixels(&peers[0]);
    assert_ne!(after[0], before[0], "page 1 changed");
    assert_eq!(after[1], before[1], "page 2 was left alone");
}

#[test]
fn a_second_edit_of_the_same_page_queues_and_runs_on_the_first_ones_result() {
    let (relay, mut peers) = room(2, 2);
    let _t = clock(&mut peers);
    let id = page_id(&peers[0], 1);
    peers[0].live.run_content(text_line(1, "First")).expect("runs");
    peers[0].pump();
    // Bob asks for the same page before he has heard of Ann's lock: he queues behind her.
    peers[1].live.run_content(watermark(vec![1], "SECOND")).expect("queues");
    settle_content(&mut peers, &relay);
    assert_converged(&peers, "after both edits");
    assert_drawn_alike(&peers, "after both edits");
    for (i, p) in peers.iter().enumerate() {
        let t = text(p, 1);
        assert!(t.contains("First") && t.contains("SECOND"), "peer {i}: neither edit is lost: {t}");
        assert_eq!(rev(p, &id), 2, "two revisions of the page");
    }
}

#[test]
fn a_lock_held_for_more_than_ten_seconds_gives_the_edit_up_and_says_who_holds_it() {
    let (relay, mut peers) = room(2, 2);
    let t = clock(&mut peers);
    let id = page_id(&peers[0], 0);
    peers[0].live.begin_editing(&id).expect("asks");
    peers[0].pump();
    peers[1].live.run_content(text_line(0, "Mine")).expect("queues");
    for _ in 0..3 {
        peers[1].pump();
        peers[0].pump();
    }
    assert!(peers[1].live.content_pending(), "still waiting before ten seconds");
    later(&t, 11_000);
    peers[1].pump();
    peers[0].pump();
    assert!(!peers[1].live.content_pending(), "given up");
    assert!(peers[1].notices.iter().any(|n| n.text == "user0 is editing page 1"), "{:?}", peers[1].notices);
    settle(&mut peers, &relay);
    assert_eq!(content_of(&peers[1], &id), PageContent::Base, "nothing ran");
    assert!(!text(&peers[1], 0).contains("Mine"));
    // While Ann holds the page, its content commands are greyed out with why.
    assert_eq!(peers[1].live.gate(&text_line(0, "Mine")), Gate::Refused("user0 is editing page 1".into()));
}

#[test]
fn a_lock_lost_mid_run_takes_the_edit_back() {
    let (relay, mut peers) = room(2, 2);
    let _t = clock(&mut peers);
    let id = page_id(&peers[0], 0);
    let original = text(&peers[0], 0);
    peers[0].live.begin_editing(&id).expect("asks");
    settle(&mut peers, &relay);
    assert!(peers[0].live.editing().is_some_and(|e| e.held));
    // The lease runs out at the relay while Ann edits: her change is refused there.
    relay.lapse(&format!("page:{id}"));
    peers[0].live.run_content(text_line(0, "Lost")).expect("runs");
    settle_content(&mut peers, &relay);
    assert!(peers[0].told(LOCK_LOST_TEXT), "{:?}", peers[0].notices);
    assert_converged(&peers, "after the loss");
    assert_drawn_alike(&peers, "after the loss");
    for p in &peers {
        assert_eq!(text(p, 0), original, "the edit was taken back");
        assert_eq!(content_of(p, &id), PageContent::Base);
    }
}

#[test]
fn a_watermark_on_three_pages_takes_three_locks_and_one_refused_lock_runs_nothing() {
    let (relay, mut peers) = room(2, 3);
    let t = clock(&mut peers);
    let ids: Vec<String> = (0..3).map(|i| page_id(&peers[0], i)).collect();
    // Bob holds page 3 before Ann asks; she has not heard of it yet.
    peers[1].live.begin_editing(&ids[2]).expect("asks");
    peers[1].pump();
    peers[0].live.run_content(watermark(vec![0, 1, 2], "DRAFT")).expect("queues");
    for _ in 0..3 {
        peers[0].pump();
        peers[1].pump();
    }
    later(&t, 11_000);
    peers[0].pump();
    settle(&mut peers, &relay);
    assert!(peers[0].told("user1 is editing page 3"), "{:?}", peers[0].notices);
    for p in &peers {
        for id in &ids {
            assert_eq!(content_of(p, id), PageContent::Base, "nothing ran");
        }
    }
    for id in &ids[..2] {
        assert_eq!(relay.holder(&format!("page:{id}")), None, "the locks Ann got went back");
    }
    // Once Bob lets go, the watermark runs on all three pages as one step.
    peers[1].live.end_editing();
    settle(&mut peers, &relay);
    peers[0].live.run_content(watermark(vec![0, 1, 2], "DRAFT")).expect("runs");
    settle_content(&mut peers, &relay);
    assert_converged(&peers, "after the watermark");
    assert_drawn_alike(&peers, "after the watermark");
    for p in &peers {
        for (n, id) in ids.iter().enumerate() {
            assert_eq!(rev(p, id), 1);
            assert!(text(p, n).contains("DRAFT"), "page {}: {}", n + 1, text(p, n));
        }
    }
    // Undo takes all three back.
    assert!(peers[0].undo());
    settle_content(&mut peers, &relay);
    assert_drawn_alike(&peers, "after undo");
    for p in &peers {
        for (n, id) in ids.iter().enumerate() {
            assert!(!text(p, n).contains("DRAFT"), "page {} after undo", n + 1);
            assert_eq!(content_of(p, id), PageContent::Base);
        }
    }
}

#[test]
fn undo_of_a_content_edit_runs_when_the_page_is_still_mine_and_is_skipped_after_a_peers_edit() {
    let (relay, mut peers) = room(2, 2);
    let _t = clock(&mut peers);
    let id = page_id(&peers[0], 0);
    let original = text(&peers[0], 0);
    peers[0].live.run_content(text_line(0, "Mine")).expect("runs");
    settle_content(&mut peers, &relay);
    assert!(peers[0].live.can_undo());
    assert!(peers[0].undo());
    settle_content(&mut peers, &relay);
    assert_drawn_alike(&peers, "after undo");
    for p in &peers {
        assert_eq!(text(p, 0), original, "undone");
    }
    assert!(peers[0].redo());
    settle_content(&mut peers, &relay);
    assert_drawn_alike(&peers, "after redo");
    assert!(text(&peers[1], 0).contains("Mine"), "redone");
    // Bob edits the page after Ann: her undo is skipped and his edit stays.
    peers[1].live.run_content(text_line(0, "Theirs")).expect("runs");
    settle_content(&mut peers, &relay);
    assert!(peers[0].undo());
    settle_content(&mut peers, &relay);
    assert!(peers[0].told(&content_undo_skipped_text(1)), "{:?}", peers[0].notices);
    assert_converged(&peers, "after the skipped undo");
    assert_drawn_alike(&peers, "after the skipped undo");
    for p in &peers {
        assert!(text(p, 0).contains("Theirs"));
    }
    assert!(matches!(content_of(&peers[0], &id), PageContent::Package(_)));
}

#[test]
fn an_edit_mode_lets_its_page_go_after_thirty_idle_seconds() {
    let (relay, mut peers) = room(2, 2);
    let t = clock(&mut peers);
    let id = page_id(&peers[0], 0);
    peers[0].live.begin_editing(&id).expect("asks");
    settle(&mut peers, &relay);
    assert!(peers[0].live.editing().is_some_and(|e| e.held));
    assert!(relay.holder(&format!("page:{id}")).is_some());
    later(&t, 20_000);
    peers[0].live.touch_editing();
    later(&t, 20_000);
    settle(&mut peers, &relay);
    assert!(peers[0].live.editing().is_some(), "a touch keeps it");
    later(&t, 31_000);
    settle(&mut peers, &relay);
    assert!(peers[0].told(&idle_text(1)), "{:?}", peers[0].notices);
    assert_eq!(relay.holder(&format!("page:{id}")), None, "the lock went back");
    assert!(peers[1].live.page_busy(&id).is_none());
    peers[1].live.run_content(text_line(0, "Free now")).expect("runs");
    settle_content(&mut peers, &relay);
    assert!(text(&peers[0], 0).contains("Free now"));
}

#[test]
fn a_second_content_edit_waits_for_the_first_to_be_shared() {
    let (_relay, mut peers) = room(1, 2);
    let _t = clock(&mut peers);
    peers[0].live.run_content(text_line(0, "One")).expect("runs");
    assert_eq!(peers[0].live.run_content(text_line(1, "Two")), Err(BUSY_TEXT.to_owned()));
}

// ── packages inline and as blobs ──────────────────────────────────────────────────────────────

/// Two pages; page 1 draws a grey image of `pad` noise bytes (stored as is, so its package is
/// about that large) under a line of text.
fn image_fixture(pad: usize) -> Vec<u8> {
    let mut rng = Lcg(99);
    let noise: Vec<u8> = (0..pad).map(|_| rng.next(256) as u8).collect();
    let text = |n: usize| format!("BT /F1 24 Tf 20 150 Td (Page {n}) Tj ET");
    let c1 = format!("q 100 0 0 20 20 200 cm /Im1 Do Q {}", text(1));
    let c2 = text(2);
    let mut objs: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [4 0 R 7 0 R] /Count 2 /MediaBox [0 0 200 300] >>".to_vec(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /Contents 5 0 R /Resources << /Font << /F1 3 0 R >> /XObject << /Im1 6 0 R >> >> >>".to_vec(),
        format!("<< /Length {} >>\nstream\n{c1}\nendstream", c1.len()).into_bytes(),
    ];
    let mut img =
        format!("<< /Type /XObject /Subtype /Image /Width {pad} /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8 /Length {pad} >>\nstream\n")
            .into_bytes();
    img.extend_from_slice(&noise);
    img.extend_from_slice(b"\nendstream");
    objs.push(img);
    objs.push(b"<< /Type /Page /Parent 2 0 R /Contents 8 0 R /Resources << /Font << /F1 3 0 R >> >> >>".to_vec());
    objs.push(format!("<< /Length {} >>\nstream\n{c2}\nendstream", c2.len()).into_bytes());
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

fn image_room(n: usize, pad: usize) -> (MemRelay, Vec<Peer>) {
    let relay = MemRelay::new();
    let bytes = Arc::new(image_fixture(pad));
    let mut peers: Vec<Peer> = (0..n).map(|i| Peer::join(&relay, &format!("user{i}"), &bytes)).collect();
    settle(&mut peers, &relay);
    (relay, peers)
}

/// The size of page 1's package once `edit` ran on it, outside live.
fn edited_size(pad: usize, edit: &Edit) -> usize {
    let mut s = Session::new().with_clock(|| 1_700_000_000);
    let id = s.open("probe.pdf", None, Arc::new(image_fixture(pad)), None).expect("opens");
    assert!(s.apply(id, edit.clone()).is_ok());
    let cos = s.live_cos(id).expect("open");
    pdfcraft_organize::pagepack::package(cos, pdfcraft_model::pages(cos)[0].obj).expect("packages").len()
}

/// A pad whose edited package is `want` bytes.
fn pad_for(want: usize, edit: &Edit) -> usize {
    let mut pad = want;
    for _ in 0..8 {
        let got = edited_size(pad, edit);
        if got == want {
            return pad;
        }
        pad = (pad as i64 + want as i64 - got as i64) as usize;
    }
    panic!("no pad gives a {want}-byte package");
}

#[test]
fn a_package_at_the_inline_limit_travels_inline_and_one_byte_more_as_a_blob() {
    let edit = text_line(0, "Edited");
    let max = pdfcraft_organize::pagepack::MAX_INLINE_BYTES;
    for (size, inline) in [(max, true), (max + 1, false)] {
        let (relay, mut peers) = image_room(2, pad_for(size, &edit));
        let _t = clock(&mut peers);
        let store = blobs(&mut peers);
        let id = page_id(&peers[0], 0);
        peers[0].live.run_content(edit.clone()).expect("runs");
        settle_content(&mut peers, &relay);
        let PageContent::Package(p) = content_of(&peers[1], &id) else { panic!("a package") };
        assert_eq!(p.size as usize, size, "the probe matched the live edit");
        assert_eq!(p.inline.is_some(), inline, "{size} bytes inline: {inline}");
        let (puts, gets) = store.counts();
        assert_eq!((puts > 0, gets > 0), (!inline, !inline), "the blob store is used only past the limit");
        assert!(peers[1].live.loading_pages().is_empty());
        assert_drawn_alike(&peers, &format!("{size} bytes"));
        assert!(text(&peers[1], 0).contains("Edited"));
    }
}

#[test]
fn a_blob_that_fails_to_load_is_tried_again_with_backoff() {
    let edit = text_line(0, "Edited");
    let (relay, mut peers) = image_room(2, 300 << 10);
    let t = clock(&mut peers);
    let store = blobs(&mut peers);
    let id = page_id(&peers[0], 0);
    store.fail_gets(2);
    peers[0].live.run_content(edit).expect("runs");
    settle_content(&mut peers, &relay);
    assert_eq!(peers[1].live.loading_pages(), vec![id.clone()], "page 1 is loading on the peer");
    for _ in 0..4 {
        later(&t, 5_000);
        settle(&mut peers, &relay);
    }
    assert!(peers[1].live.loading_pages().is_empty(), "loaded after two failures");
    assert_drawn_alike(&peers, "after the retries");
}

#[test]
fn a_page_deleted_mid_edit_keeps_the_edit_under_its_tombstone_and_restore_brings_it_back() {
    let (relay, mut peers) = image_room(2, 300 << 10);
    let _t = clock(&mut peers);
    let store = blobs(&mut peers);
    let id = page_id(&peers[0], 0);
    // Ann's edit ran and its package is uploading when Bob deletes the page.
    store.hold(true);
    peers[0].live.run_content(text_line(0, "Kept")).expect("runs");
    for _ in 0..3 {
        peers[0].pump();
    }
    assert!(peers[0].live.content_pending());
    peers[1].live.delete_pages(vec![id.clone()]);
    settle(&mut peers, &relay);
    store.hold(false);
    settle_content(&mut peers, &relay);
    assert_converged(&peers, "after the race");
    assert!(peers[1].live.shared().is_deleted(RootName::Pages, &id));
    assert!(matches!(content_of(&peers[1], &id), PageContent::Package(_)), "the package is published under the tombstone");
    let notice = peers[0].notices.iter().find(|n| n.restore.is_some() && n.text.contains("deleted page 1")).expect("Ann is told").clone();
    assert!(peers[1].notices.iter().all(|n| n.restore.is_none()), "only the editor is told");
    peers[0].live.restore(notice.restore.expect("restore"));
    settle_content(&mut peers, &relay);
    assert_converged(&peers, "after restore");
    assert_drawn_alike(&peers, "after restore");
    for p in &peers {
        assert_eq!(p.page_count(), 2);
        assert!(text(p, 0).contains("Kept"), "{}", text(p, 0));
    }
}

// ── the sweep ─────────────────────────────────────────────────────────────────────────────────

fn content_op(p: &mut Peer, rng: &mut Lcg, step: usize) {
    let pages = p.page_count();
    let page = rng.next(pages);
    let edit = match rng.next(3) {
        0 => watermark(vec![page], &format!("W{step}")),
        1 if pages > 1 => watermark(vec![page, rng.next(pages)], &format!("M{step}")),
        _ => text_line(page, &format!("T{step}")),
    };
    // Refused (busy, greyed out) or given up: the sweep goes on.
    let _ = p.live.run_content(edit);
}

#[test]
fn ordered_content_edits_and_random_edits_converge_for_two_to_six_editors() {
    for (n, seed) in [(2, 3u64), (3, 17), (4, 29), (6, 31)] {
        let (relay, mut peers) = room(n, 3);
        let t = clock(&mut peers);
        let _store = blobs(&mut peers);
        let mut rng = Lcg(seed);
        for step in 0..40 {
            let who = rng.next(n);
            if rng.next(3) == 0 {
                content_op(&mut peers[who], &mut rng, step);
            } else {
                random_op(&mut peers[who], &mut rng, step);
            }
            for _ in 0..rng.next(4) {
                let k = rng.next(n);
                peers[k].pump();
            }
            if rng.next(5) == 0 {
                later(&t, 3_000);
            }
        }
        later(&t, 30_000);
        settle_content(&mut peers, &relay);
        assert_converged(&peers, &format!("{n} editors"));
        assert!(peers.iter().all(|p| !p.live.content_pending()), "{n} editors: nothing left pending");
        assert!(peers.iter().all(|p| p.live.loading_pages().is_empty()), "{n} editors: nothing loading");
        let edited = peers[0].live.shared().pages.values().filter(|e| matches!(PageContent::of(e), PageContent::Package(_))).count();
        assert!(edited > 0, "{n} editors: some content edits landed");
        assert_drawn_alike(&peers, &format!("{n} editors"));
    }
}
