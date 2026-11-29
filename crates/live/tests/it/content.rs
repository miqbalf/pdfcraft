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
    let annots = cos.get(r).as_dict().and_then(|d| d.get(b"Annots").cloned()).map(|a| cos.resolve(&a)).and_then(|a| a.as_array().cloned()).unwrap_or_default();
    let link = annots.iter().find_map(|a| cos.resolve(a).as_dict().filter(|d| d.name(b"Subtype") == Some(&b"Link"[..])).cloned()).expect("link");
    assert!(!link.contains(b"Dest") && !link.contains(b"A"), "the link to the tombstoned page keeps a destination: {link:?}");
}
