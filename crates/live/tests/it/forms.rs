//! PX findings on forms: calculated fields (F1) and a join that changes nothing.

use pdfcraft_forms::live::values;

use super::*;

/// apples and pears, and total = `AFSimple_Calculate("SUM", …)` of the two (in `/CO`).
fn form_fixture() -> Vec<u8> {
    let calc = r#"AFSimple_Calculate\("SUM", new Array \("apples", "pears"\)\);"#;
    let objs: Vec<String> = vec![
        "<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>".into(),
        "<< /Type /Pages /Kids [8 0 R] /Count 1 /MediaBox [0 0 300 200] >>".into(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".into(),
        "<< /Fields [5 0 R 6 0 R 7 0 R] /CO [7 0 R] /DA (/Helv 0 Tf 0 g) /DR << /Font << /Helv 3 0 R >> >> >>".into(),
        "<< /Type /Annot /Subtype /Widget /FT /Tx /T (apples) /Rect [10 150 110 170] /P 8 0 R >>".into(),
        "<< /Type /Annot /Subtype /Widget /FT /Tx /T (pears) /Rect [10 110 110 130] /P 8 0 R >>".into(),
        format!(
            "<< /Type /Annot /Subtype /Widget /FT /Tx /T (total) /Ff 1 /Rect [10 70 110 90] /P 8 0 R /AA << /C << /S /JavaScript /JS ({calc}) >> >> >>"
        ),
        "<< /Type /Page /Parent 2 0 R /Annots [5 0 R 6 0 R 7 0 R] /Resources << /Font << /Helv 3 0 R >> >> >>".into(),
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

fn text(v: &std::collections::BTreeMap<String, pdfcraft_forms::FieldValue>, name: &str) -> String {
    match v.get(name) {
        Some(pdfcraft_forms::FieldValue::Text(t)) => t.clone(),
        other => panic!("{name}: {other:?}"),
    }
}

fn fill(name: &str, value: &str) -> Edit {
    Edit::SetFieldValue { name: name.into(), value: FieldValue::Text(value.into()) }
}

/// PX F1: two editors fill the two fields a total adds up at the same time. Each computed the
/// total from its own view; now each works it out again once the other's value lands, so every
/// editor, and the document service's save (the base with the shared state landed on it), shows
/// the sum of both.
#[test]
fn concurrent_fills_give_the_same_calculated_total_everywhere_and_in_the_save() {
    let relay = MemRelay::new();
    let bytes = Arc::new(form_fixture());
    let mut peers: Vec<Peer> = ["alice", "bob"].iter().map(|u| Peer::join(&relay, u, &bytes)).collect();
    settle(&mut peers, &relay);
    // Each fills one field before hearing of the other's.
    assert!(peers[0].apply(fill("apples", "3")));
    assert!(peers[1].apply(fill("pears", "4")));
    assert_eq!(text(&values(peers[0].session.live_cos(peers[0].doc).unwrap()), "total"), "3", "alice's own view first");
    settle(&mut peers, &relay);
    for p in &peers {
        let v = values(p.session.live_cos(p.doc).expect("open"));
        assert_eq!((text(&v, "apples"), text(&v, "pears"), text(&v, "total")), ("3".into(), "4".into(), "7".into()));
    }
    // The worker's save: the shared state landed on the base bytes.
    let mut saved = pdfcraft_cos::Document::open(bytes.clone()).expect("opens");
    pdfcraft_live::land_all(&mut saved, &peers[0].live.shared(), &mut pdfcraft_live::Refs::default()).expect("lands");
    assert_eq!(text(&values(&saved), "total"), "7", "the saved file adds both");
    // A later fill of one field still adds the other's value, on the other editor too.
    assert!(peers[1].apply(fill("apples", "10")));
    settle(&mut peers, &relay);
    for p in &peers {
        assert_eq!(text(&values(p.session.live_cos(p.doc).expect("open")), "total"), "14");
    }
}

/// PX minor: joining a room whose shared state is the file's own changes nothing, so the window
/// does not say it has unsaved changes.
#[test]
fn joining_a_room_with_no_edit_leaves_the_document_clean() {
    let (_relay, peers) = room(2, 2);
    for p in &peers {
        assert!(!p.session.get(p.doc).expect("open").dirty, "no edit, nothing unsaved");
    }
    let relay = MemRelay::new();
    let bytes = Arc::new(form_fixture());
    let mut peers: Vec<Peer> = ["alice", "bob"].iter().map(|u| Peer::join(&relay, u, &bytes)).collect();
    settle(&mut peers, &relay);
    for p in &peers {
        assert!(!p.session.get(p.doc).expect("open").dirty, "a form with a calculation: nothing recalculated on join");
    }
}

/// The resend hole (collab-craft 12300bd, the hotfix/resend-hole release). Alice fills the name
/// field three times, each value following the one before. The relay refuses the first for now,
/// orders the second alone, and refuses the third for now. The retry sends the first and third
/// again: merged into one update, they had a hole where the second sits, and every other peer
/// held the second (it waits on the first) and the merge (it waits on the second) for good.
/// Sent apart, every peer, and one that joins later, shows the third value.
#[test]
fn a_retry_across_a_hole_in_own_clocks_reaches_every_peer() {
    let relay = MemRelay::new();
    let bytes = Arc::new(fixture(1));
    let mut peers: Vec<Peer> = ["alice", "bob", "carol"].iter().map(|u| Peer::join(&relay, u, &bytes)).collect();
    settle(&mut peers, &relay);
    for (k, value) in ["one", "two", "three"].into_iter().enumerate() {
        if k != 1 {
            relay.refuse_next_submits(1);
        }
        assert!(peers[0].apply(fill("name", value)));
        peers[0].pump();
    }
    let name = |p: &Peer| text(&values(p.session.live_cos(p.doc).expect("open")), "name");
    // A refused submit goes again on wall time (collab-craft `RETRY_FIRST`, 250 ms).
    for _ in 0..40 {
        settle(&mut peers, &relay);
        if peers.iter().all(|p| name(p) == "three") && peers[0].live.core().live().unconfirmed_edits() == 0 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert_eq!(peers[0].live.core().live().unconfirmed_edits(), 0, "alice still owes edits");
    let shared = peers[0].live.shared();
    for (i, p) in peers.iter().enumerate() {
        assert_eq!(name(p), "three", "peer {i} is behind");
        assert_eq!(p.live.shared(), shared, "peer {i} holds another shared state");
    }
    peers.push(Peer::join(&relay, "dave", &bytes));
    settle(&mut peers, &relay);
    assert_eq!(name(&peers[3]), "three", "a later joiner is behind");
    assert_eq!(peers[3].live.shared(), shared);
}
