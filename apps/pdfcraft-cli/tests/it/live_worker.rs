//! `live-worker`'s document service (PL1 §3) against editors in an in-memory room, and the shared
//! worker loop (craft-live-worker's `Room`) with the PdfCraft service against a fake Nextcloud.
//! PDFs are built in code; packages come from PdfCraft's own `pagepack`.

// The service is part of the binary; the tests compile the same file.
#[path = "../../src/live_worker.rs"]
mod service;

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use craft_collab::Replica;
use craft_live::testing::{MemHub, MemRelay, ROOM};
use craft_live::{Access, SERVICE_UID};
use craft_live_worker::{Clock, DocumentService, Flow, LiveDocument, Nextcloud, Room, RoomFiles, Secret};
use pdfcraft_engine::{DocId, Edit, NewAnnotation, NoteIcon, ReviewState, Session, Shape, Style};
use pdfcraft_live::{PdfDoc, PdfLive, RootName, Snapshot, Write, snapshot};
use pdfcraft_organize::pagepack;
use pdfcraft_organize::{PageId, page_by_id};
use serde_json::{Value, json};
use service::{BlobFetch, DAMAGED_TEXT, HttpBlobs, PASSWORD_TEXT, PdfService, PdfWorkerDoc, SIGNED_TEXT, XFA_TEXT};

const NAME: &str = "Live.pdf";

// ---- fixtures ---------------------------------------------------------------------------------

/// A PDF of the given objects (1-based) with a classic cross-reference table; `extra` goes in
/// the trailer.
fn pdf_of(objs: &[String], extra: &str) -> Vec<u8> {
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
    out.extend_from_slice(format!("trailer\n<< /Size {} /Root 1 0 R{extra} >>\nstartxref\n{xref}\n%%EOF\n", objs.len() + 1).as_bytes());
    out
}

/// A file with `n` pages, each drawing `<label> <n>`; `catalog` is added to the catalog.
fn pages_pdf(n: usize, label: &str, catalog: &str) -> Vec<u8> {
    let first = 4;
    let page = |i: usize| first + 2 * i;
    let kids: Vec<String> = (0..n).map(|i| format!("{} 0 R", page(i))).collect();
    let mut objs = vec![
        format!("<< /Type /Catalog /Pages 2 0 R{catalog} >>"),
        format!("<< /Type /Pages /Kids [{}] /Count {n} /MediaBox [0 0 200 300] >>", kids.join(" ")),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_owned(),
    ];
    for i in 0..n {
        objs.push(format!("<< /Type /Page /Parent 2 0 R /Contents {} 0 R /Resources << /Font << /F1 3 0 R >> >> >>", page(i) + 1));
        let body = format!("BT /F1 24 Tf 20 150 Td ({label} {}) Tj ET", i + 1);
        objs.push(format!("<< /Length {} >>\nstream\n{body}\nendstream", body.len()));
    }
    pdf_of(&objs, "")
}

fn base(n: usize) -> Vec<u8> {
    pages_pdf(n, "Page", "")
}

fn note(page: usize, x: f64, text: &str) -> Edit {
    let shape = Shape::Note { at: [x, 200.0], icon: NoteIcon::Comment };
    let style = Style::default_for(&shape);
    Edit::AddAnnotation(NewAnnotation { page, style, shape, contents: text.into(), author: "Ann".into() })
}

/// The package of the first page of a file whose page reads "Edited 1".
fn edited_package() -> Vec<u8> {
    let doc = pdfcraft_cos::Document::open(Arc::new(pages_pdf(1, "Edited", ""))).expect("opens");
    let id = snapshot(&doc).page_order().remove(0);
    let page = page_by_id(&doc, &PageId::parse(&id).expect("id")).expect("page");
    pagepack::package(&doc, page).expect("packages")
}

/// A page's `content` for package `bytes`, inline or as a blob, in PO's own shape
/// (`pdfcraft_live::Package::value`: `inline` is base64 text, stored as bytes in the replica).
fn content_of(bytes: &[u8], inline: bool) -> Value {
    let inline = inline.then(|| bytes.to_vec());
    pdfcraft_live::Package { rev: 1, sha256: pagepack::sha256_hex(bytes), size: bytes.len() as u64, inline, base: None }.value()
}

/// The text of page `index` (file order) as the renderer reads it.
fn rendered_text(bytes: &[u8], index: usize) -> String {
    let mut r = pdfcraft_render::PageRenderer::new(Arc::new(bytes.to_vec()), pdfcraft_render::RenderConfig::default());
    let out = r.render(pdfcraft_render::RenderRequest { page: index, kind: pdfcraft_render::RequestKind::Text, ..Default::default() });
    out.text.map(|t| t.plain_text()).unwrap_or_default()
}

/// `state` with page `page`'s content set to `content`, as a peer of space 77 would write it.
fn with_content(state: &[u8], page: &str, content: Value) -> Vec<u8> {
    let mut d = PdfDoc::from_state(state).expect("state");
    d.set_client(77).expect("space");
    d.write(&[Write::Key { root: RootName::Pages, id: page.to_owned(), key: "content".to_owned(), value: content }]).expect("write");
    d.state()
}

/// The decoded content of page `id` of `bytes` (empty for a blank page, which has no `/Contents`).
fn page_text(bytes: &[u8], id: &str) -> String {
    use pdfcraft_cos::Object;
    let doc = pdfcraft_cos::Document::open(Arc::new(bytes.to_vec())).expect("opens");
    let page = page_by_id(&doc, &PageId::parse(id).expect("id")).expect("the page is in the file");
    let Some(contents) = doc.get(page).as_dict().and_then(|d| d.get(b"Contents").cloned()) else {
        return String::new();
    };
    let refs = match contents {
        Object::Array(a) => a,
        other => vec![other],
    };
    let mut out = Vec::new();
    for r in refs {
        if let Object::Stream(s) = &*doc.resolve(&r) {
            out.extend(s.decoded().expect("decodes"));
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---- blobs ------------------------------------------------------------------------------------

#[derive(Default)]
struct FakeBlobs {
    store: Mutex<HashMap<String, Vec<u8>>>,
    /// Fetches still to fail.
    fail: AtomicUsize,
    calls: AtomicUsize,
}

impl FakeBlobs {
    fn put(&self, bytes: &[u8]) {
        self.store.lock().unwrap().insert(pagepack::sha256_hex(bytes), bytes.to_vec());
    }
}

impl BlobFetch for FakeBlobs {
    fn get(&self, _room: &str, sha256: &str) -> Result<Vec<u8>, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) > 0 {
            self.fail.fetch_sub(1, Ordering::SeqCst);
            return Err("the blob store answered 503".into());
        }
        self.store.lock().unwrap().get(sha256).cloned().ok_or_else(|| "the blob store answered 404 not_found".into())
    }
}

fn service_with(blobs: Arc<FakeBlobs>) -> PdfService {
    PdfService { retry_first: Duration::ZERO, ..PdfService::new(blobs) }
}

// ---- one editor and the worker in a room -------------------------------------------------------

struct Editor {
    session: Session,
    doc: DocId,
    live: PdfLive<MemHub>,
}

impl Editor {
    fn join(relay: &MemRelay, room: &str, bytes: &[u8]) -> Editor {
        let mut session = Session::new().with_clock(|| 1_700_000_000);
        let doc = session.open(NAME, None, Arc::new(bytes.to_vec()), None).expect("opens");
        let live = PdfLive::start(relay.connect("alice", "Alice", true), room, &mut session, doc, "alice", Access::Edit).expect("starts");
        Editor { session, doc, live }
    }

    fn pump(&mut self) {
        self.live.pump(&mut self.session);
    }

    fn apply(&mut self, edit: Edit) {
        self.session.apply(self.doc, edit).expect("the edit applies");
    }
}

struct Rig {
    relay: MemRelay,
    editor: Editor,
    worker: PdfWorkerDoc<MemHub>,
    base: Vec<u8>,
}

impl Rig {
    fn new(bytes: Vec<u8>, blobs: Arc<FakeBlobs>) -> Rig {
        let relay = MemRelay::new();
        let editor = Editor::join(&relay, ROOM, &bytes);
        let worker = service_with(blobs).open(relay.connect(SERVICE_UID, "Document service", true), ROOM, NAME, &bytes).expect("the worker opens it");
        let mut rig = Rig { relay, editor, worker, base: bytes };
        rig.settle();
        assert!(rig.editor.live.editable(), "{}", rig.editor.live.not_editable());
        rig
    }

    fn settle(&mut self) {
        for _ in 0..64 {
            self.editor.pump();
            self.worker.pump();
            if self.relay.quiet() {
                self.editor.pump();
                self.worker.pump();
                if self.relay.quiet() {
                    return;
                }
            }
        }
    }

    fn edit(&mut self, edit: Edit) {
        self.editor.apply(edit);
        self.settle();
    }

    /// The worker checkpoints the room; the state.
    fn checkpoint(&mut self) -> Vec<u8> {
        let state = self.worker.live_mut().checkpoint().expect("checkpoint");
        self.settle();
        state
    }

    fn save(&mut self, state: &[u8]) -> Vec<u8> {
        self.worker.save(state, NAME).expect("the worker saves")
    }

    fn saved(&mut self) -> Vec<u8> {
        let state = self.checkpoint();
        self.save(&state)
    }

    fn shared(&self) -> Snapshot {
        self.worker.live().live().doc().expect("replica").snapshot()
    }
}

fn reopened(bytes: &[u8]) -> Snapshot {
    snapshot(&pdfcraft_cos::Document::open(Arc::new(bytes.to_vec())).expect("the saved file opens"))
}

fn live_annots(s: &Snapshot) -> Vec<String> {
    s.annots.iter().filter(|(_, e)| !pdfcraft_live::schema::deleted(e)).map(|(id, _)| id.clone()).collect()
}

// ---- saves ---------------------------------------------------------------------------------------

#[test]
fn only_pdf_files_are_served() {
    let s = service_with(Arc::default());
    assert!(s.accepts("Report.pdf") && s.accepts("dir/REPORT.PDF"));
    assert!(!s.accepts("Report.docx") && !s.accepts(".pdf") && !s.accepts("pdf"));
    assert!(s.pinned_base());
}

#[test]
fn each_save_is_a_byte_prefix_of_the_next() {
    let mut rig = Rig::new(base(2), Arc::default());
    rig.edit(note(0, 40.0, "first"));
    let one = rig.saved();
    rig.edit(note(1, 60.0, "second"));
    let two = rig.saved();
    assert!(one.len() > rig.base.len() && one.starts_with(&rig.base), "the first save appends to the base");
    assert!(two.len() > one.len() && two.starts_with(&one), "the second save appends to the first");
    assert_eq!(live_annots(&reopened(&two)), live_annots(&rig.shared()), "the file holds the room's annotations");
}

#[test]
fn nothing_changed_appends_nothing() {
    let mut rig = Rig::new(base(2), Arc::default());
    assert_eq!(rig.saved(), rig.base, "an untouched room writes the base as it is");
    rig.edit(note(0, 40.0, "kept"));
    let state = rig.checkpoint();
    let one = rig.save(&state);
    assert!(one.len() > rig.base.len());
    assert_eq!(rig.save(&state), one, "the same state again appends no revision");
    assert_eq!(rig.saved(), one, "a checkpoint with no change appends no revision");
}

#[test]
fn reorder_delete_and_content_edit_survive_a_save_and_reseed_to_the_same_ids() {
    let pkg = edited_package();
    let mut rig = Rig::new(base(3), Arc::default());
    let order = rig.shared().page_order();
    rig.edit(Edit::MovePages { pages: vec![2], to: 0 });
    rig.editor.live.delete_pages(vec![order[1].clone()]);
    rig.settle();
    rig.edit(note(0, 40.0, "on the moved page"));
    let state = rig.checkpoint();
    // A content edit (PO's package) on the page that is first now.
    let first = rig.shared().page_order()[0].clone();
    assert_eq!(first, order[2], "the move is shared");
    let state = with_content(&state, &first, content_of(&pkg, true));
    let bytes = rig.save(&state);

    let want = PdfDoc::from_state(&state).expect("state").snapshot();
    let file = reopened(&bytes);
    assert_eq!(file.page_order(), want.page_order(), "the page order and the deletion survive, by id");
    assert_eq!(file.page_order().len(), 2);
    assert!(page_text(&bytes, &first).contains("Edited 1"), "the content edit is in the file");
    assert!(page_text(&bytes, &order[0]).contains("Page 1"), "the other page keeps its content");
    assert_eq!(live_annots(&file), live_annots(&want), "the annotations reseed to the same ids");

    // A new room on the saved file seeds the same ids.
    let relay = MemRelay::new();
    let again = Editor::join(&relay, ROOM, &bytes);
    let seeded = again.live.shared();
    assert_eq!(seeded.page_order(), want.page_order());
    assert_eq!(live_annots(&seeded), live_annots(&want));
}

/// Lane PD2: the entry comes from PO's queue itself (`PdfLive::run_content`), not a hand-built
/// map. A duplicate made before the content edit names its source (`{dup: page}`), which PO
/// defines as the source's base content; the worker's file must agree with the editor's.
#[test]
fn a_content_edit_from_the_ordered_queue_survives_a_save_and_a_reopen() {
    let mut rig = Rig::new(base(2), Arc::default());
    let order = rig.shared().page_order();
    rig.edit(Edit::DuplicatePages { pages: vec![1], at: None });
    let dup = rig.shared().page_order().into_iter().find(|id| !order.contains(id)).expect("the duplicate is shared");
    rig.editor.live.run_content(Edit::EditTextLine { page: 1, line: 0, text: "Edited 2".into() }).expect("the content edit runs");
    for _ in 0..10 {
        rig.settle();
        if !rig.editor.live.content_pending() {
            break;
        }
    }
    assert!(!rig.editor.live.content_pending(), "the content edit is shared");
    rig.settle();

    let shared = rig.shared();
    let entry = &shared.pages[&order[1]];
    let pdfcraft_live::PageContent::Package(p) = pdfcraft_live::PageContent::of(entry) else {
        panic!("page 2 carries PO's package: {:?}", entry.get("content"));
    };
    assert!(p.inline.is_some() && p.rev == 1, "a small package travels inline at rev 1: {p:?}");
    assert_eq!(shared.pages[&dup].get("content"), Some(&json!({ "dup": order[1] })), "the duplicate names page 2");

    let bytes = rig.saved();
    assert!(bytes.len() > rig.base.len() && bytes.starts_with(&rig.base), "an incremental save");
    let file = reopened(&bytes);
    assert_eq!(file.page_order(), shared.page_order(), "the page order survives, by id");
    let at = |id: &String| file.page_order().iter().position(|x| x == id).expect("page in the file");
    let edited = rendered_text(&bytes, at(&order[1]));
    let copy = rendered_text(&bytes, at(&dup));
    assert!(edited.contains("Edited 2"), "the content edit is in the file: {edited:?}");
    assert!(rendered_text(&bytes, at(&order[0])).contains("Page 1"), "page 1 keeps its content");
    assert!(copy.contains("Page 2") && !copy.contains("Edited"), "the duplicate keeps page 2's base content: {copy:?}");

    // The editor shows the same pages.
    let mine = rig.editor.session.save_bytes(rig.editor.doc).expect("the editor's file");
    for (i, _) in shared.page_order().iter().enumerate() {
        assert_eq!(rendered_text(&mine, i).trim(), rendered_text(&bytes, i).trim(), "page {} as the editor shows it", i + 1);
    }

    // A new room on the saved file seeds the same pages, with the edit in them.
    let relay = MemRelay::new();
    let again = Editor::join(&relay, ROOM, &bytes);
    assert_eq!(again.live.shared().page_order(), shared.page_order());
    assert!(rendered_text(&again.session.save_bytes(again.doc).expect("saves"), at(&order[1])).contains("Edited 2"));
}

#[test]
fn a_page_inserted_with_a_package_is_made_and_filled() {
    let pkg = edited_package();
    let mut rig = Rig::new(base(1), Arc::default());
    let state = rig.checkpoint();
    // A page made live, carrying a package (an insert from another file).
    let mut d = PdfDoc::from_state(&state).expect("state");
    d.set_client(77).expect("space");
    let mut entry = rig.shared().pages.values().next().expect("a page").clone();
    entry.insert("pos".into(), Value::from("~"));
    entry.insert("content".into(), content_of(&pkg, true));
    let id = pdfcraft_live::schema::live_id(77, 1);
    d.write(&[Write::Put { root: RootName::Pages, id: id.clone(), entry }]).expect("write");
    let bytes = rig.save(&d.state());
    let file = reopened(&bytes);
    assert_eq!(file.page_order().last(), Some(&id), "the new page is last, under its live id");
    assert!(page_text(&bytes, &id).contains("Edited 1"));
}

/// A raw peer ("bob") in `room`, seeded from `base`, caught up.
fn raw_peer(relay: &MemRelay, room: &str, base: &[u8], mut settle: impl FnMut()) -> craft_collab::Live<MemHub, PdfDoc> {
    let seed = snapshot(&pdfcraft_cos::Document::open(Arc::new(base.to_vec())).expect("opens"));
    let mut bob: craft_collab::Live<MemHub, PdfDoc> = craft_collab::Live::with_replica(relay.connect("bob", "Bob", true), room);
    bob.seed(&seed).expect("seeds");
    for _ in 0..32 {
        bob.pump();
        settle();
        if bob.ready_to_type() {
            break;
        }
    }
    assert!(bob.ready_to_type(), "bob joined");
    bob
}

/// Bob publishes `pkg` as page `page`'s content through the blob store (not inline).
fn publish_blob(bob: &mut craft_collab::Live<MemHub, PdfDoc>, page: &str, pkg: &[u8]) {
    let write = Write::Key { root: RootName::Pages, id: page.to_owned(), key: "content".into(), value: content_of(pkg, false) };
    bob.edit(|d| d.write(&[write])).expect("bob writes");
    bob.pump();
}

fn texts(notices: &[pdfcraft_live::Notice]) -> Vec<String> {
    notices.iter().map(|n| n.text.clone()).collect()
}

/// FX2 (PX F4b): a missing blob holds back only the page that needs it. An unrelated comment
/// still changes the room and is written; the page keeps its saved content; the editors are told
/// which page waits; once the blob is here the next save writes the page.
#[test]
fn a_missing_blob_holds_back_only_its_page() {
    let pkg = edited_package();
    let blobs = Arc::new(FakeBlobs::default());
    blobs.put(&pkg);
    let mut rig = Rig::new(base(2), blobs.clone());
    let page = rig.shared().page_order()[0].clone();
    rig.edit(note(1, 40.0, "before"));
    let saved = rig.saved();

    let (relay, base_bytes) = (rig.relay.clone(), rig.base.clone());
    let mut bob = raw_peer(&relay, ROOM, &base_bytes, || rig.settle());
    // The store fails until told otherwise.
    blobs.fail.store(usize::MAX / 2, Ordering::SeqCst);
    publish_blob(&mut bob, &page, &pkg);
    rig.settle();
    assert!(rig.shared().pages[&page]["content"].is_object(), "the worker's replica has the package");
    assert!(blobs.calls.load(Ordering::SeqCst) >= 1, "the worker asked for the blob");
    let told = texts(&rig.editor.live.take_notices());
    assert!(told.contains(&service::waiting_text(&[1])), "the editors are told page 1 waits: {told:?}");

    // An unrelated comment changes the room at once and is written on time.
    let before = rig.worker.snapshot();
    rig.edit(note(1, 80.0, "unrelated"));
    assert!(!rig.worker.unchanged(&rig.worker.snapshot(), &before), "the comment is a change while the blob is missing");
    let state = rig.checkpoint();
    let partial = rig.save(&state);
    assert!(partial.len() > saved.len() && partial.starts_with(&saved), "an incremental save");
    let file = reopened(&partial);
    assert!(file.annots.values().any(|e| e.get("contents") == Some(&json!("unrelated"))), "the unrelated comment is in the file");
    assert!(page_text(&partial, &page).contains("Page 1"), "the page keeps its saved content until the package is here");
    let shown = rig.worker.snapshot();
    assert!(shown.annots.values().any(|e| e.get("contents") == Some(&json!("unrelated"))));
    assert_ne!(shown.pages[&page].get("content"), rig.shared().pages[&page].get("content"), "the page reads as last saved");

    // The store answers again: the page changes, the editors are told, and the save carries it.
    blobs.fail.store(0, Ordering::SeqCst);
    let held = rig.worker.snapshot();
    for _ in 0..4 {
        rig.worker.pump();
    }
    rig.settle();
    assert!(!rig.worker.unchanged(&rig.worker.snapshot(), &held), "the page's content shows once the blob is here");
    let told = texts(&rig.editor.live.take_notices());
    assert!(told.contains(&service::arrived_text(&[1])), "the editors are told page 1 arrived: {told:?}");
    let state = rig.checkpoint();
    let done = rig.save(&state);
    assert!(done.starts_with(&partial), "still incremental");
    assert!(page_text(&done, &page).contains("Edited 1"), "the page lands at the next save");
    assert!(reopened(&done).annots.values().any(|e| e.get("contents") == Some(&json!("unrelated"))));
}

/// A page that never had content in the file (made live with a blob package) is blank until its
/// package is here, and the rest saves.
#[test]
fn a_new_page_waiting_for_its_blob_is_saved_blank() {
    let pkg = edited_package();
    let blobs = Arc::new(FakeBlobs::default());
    blobs.fail.store(usize::MAX / 2, Ordering::SeqCst);
    blobs.put(&pkg);
    let mut rig = Rig::new(base(1), blobs.clone());
    let state = rig.checkpoint();
    let mut d = PdfDoc::from_state(&state).expect("state");
    d.set_client(77).expect("space");
    let mut entry = rig.shared().pages.values().next().expect("a page").clone();
    entry.insert("pos".into(), Value::from("~"));
    entry.insert("content".into(), content_of(&pkg, false));
    let id = pdfcraft_live::schema::live_id(77, 1);
    d.write(&[Write::Put { root: RootName::Pages, id: id.clone(), entry }]).expect("write");
    let bytes = rig.save(&d.state());
    let file = reopened(&bytes);
    assert_eq!(file.page_order().last(), Some(&id), "the new page is made");
    assert!(page_text(&bytes, &id).trim().is_empty(), "blank until its package is here");
    let first = rig.shared().page_order()[0].clone();
    assert!(page_text(&bytes, &first).contains("Page 1"), "the other page is as it was");

    // The store answers: the next save fills the page, still as an incremental update.
    blobs.fail.store(0, Ordering::SeqCst);
    let filled = rig.save(&d.state());
    assert!(filled.len() > bytes.len() && filled.starts_with(&bytes), "an incremental save");
    assert!(page_text(&filled, &id).contains("Edited 1"), "the page lands once its package is here");
}

// ---- refusals ------------------------------------------------------------------------------------

fn refused(bytes: &[u8], svc: &PdfService) -> String {
    let relay = MemRelay::new();
    match svc.open(relay.connect(SERVICE_UID, "Document service", true), ROOM, NAME, bytes) {
        Ok(_) => panic!("the worker took a file it must refuse"),
        Err(e) => e,
    }
}

/// A file whose only page holds a signature field with a value.
fn signed_pdf() -> Vec<u8> {
    let objs = vec![
        "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] /SigFlags 3 >> >>".to_owned(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 /MediaBox [0 0 200 300] >>".to_owned(),
        "<< /Type /Page /Parent 2 0 R /Annots [4 0 R] >>".to_owned(),
        "<< /Type /Annot /Subtype /Widget /FT /Sig /T (sig) /Rect [0 0 0 0] /P 3 0 R /V 5 0 R >>".to_owned(),
        "<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached /ByteRange [0 10 20 10] /Contents <3000> /M (D:20261101000000Z) >>"
            .to_owned(),
    ];
    pdf_of(&objs, "")
}

fn protected() -> Vec<u8> {
    let mut doc = pdfcraft_cos::Document::open(Arc::new(base(1))).expect("opens");
    doc.set_encryption_legacy(&pdfcraft_cos::NewEncryption {
        algorithm: pdfcraft_cos::Algorithm::Aes128,
        user_password: "user",
        owner_password: "owner",
        permissions: 0,
        encrypt_metadata: true,
        seed: [3; 32],
    })
    .expect("encrypts");
    pdfcraft_cos::write_full(&doc, &Default::default()).expect("writes")
}

fn dynamic_xfa() -> Vec<u8> {
    let xdp = r#"<xdp:xdp xmlns:xdp="http://ns.adobe.com/xdp/"><template xmlns="http://www.xfa.org/schema/xfa-template/3.3/"><subform name="form" layout="tb"><pageSet><pageArea name="page"><contentArea x="20pt" y="20pt" w="160pt" h="260pt"/><medium short="200pt" long="300pt"/></pageArea></pageSet><field name="name" w="160pt" h="20pt"><ui><textEdit/></ui></field></subform></template></xdp:xdp>"#;
    let objs = vec![
        "<< /Type /Catalog /Pages 2 0 R /NeedsRendering true /AcroForm << /XFA 5 0 R /Fields [] >> >>".to_owned(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_owned(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>".to_owned(),
        "<< /Length 0 >>\nstream\n\nendstream".to_owned(),
        format!("<< /Length {} >>\nstream\n{xdp}\nendstream", xdp.len()),
    ];
    pdf_of(&objs, "")
}

/// The base with its cross-reference offsets off by one: it opens only by reconstruction.
fn damaged() -> Vec<u8> {
    let good = base(1);
    let text = String::from_utf8_lossy(&good).into_owned();
    let at = text.rfind("startxref\n").expect("startxref") + "startxref\n".len();
    let end = text[at..].find('\n').expect("eol") + at;
    let off: usize = text[at..end].parse().expect("offset");
    format!("{}{}{}", &text[..at], off + 7, &text[end..]).into_bytes()
}

#[test]
fn files_that_are_never_live_are_refused_with_the_reason() {
    let svc = service_with(Arc::default());
    assert_eq!(refused(&protected(), &svc), PASSWORD_TEXT);
    assert_eq!(refused(&dynamic_xfa(), &svc), XFA_TEXT);
    assert_eq!(refused(&signed_pdf(), &svc), SIGNED_TEXT);
    assert_eq!(refused(&pages_pdf(1, "Page", " /Perms << /DocMDP 5 0 R >>"), &svc), SIGNED_TEXT, "certified");
    assert_eq!(refused(&damaged(), &svc), DAMAGED_TEXT);
    let small = PdfService { seed_cap: 64, ..service_with(Arc::default()) };
    assert!(refused(&base(2), &small).contains("too many comments, fields or bookmarks"), "over the seed cap");
    // The same files under the default cap and unsigned are taken.
    let relay = MemRelay::new();
    assert!(svc.open(relay.connect(SERVICE_UID, "s", true), ROOM, NAME, &base(2)).is_ok());
}

#[test]
fn a_refusal_is_told_to_the_editors_and_ends_their_session() {
    let relay = MemRelay::new();
    let mut editor = Editor::join(&relay, ROOM, &base(1));
    for _ in 0..8 {
        editor.pump();
    }
    let svc = PdfService { seed_cap: 64, ..service_with(Arc::default()) };
    let why = refused_in(&relay, &svc, &base(1));
    let mut notices = Vec::new();
    for _ in 0..8 {
        editor.pump();
        notices.extend(editor.live.take_notices().into_iter().map(|n| n.text));
    }
    assert!(notices.contains(&why), "the editor is told why: {notices:?}");
    assert!(!editor.live.editable(), "the editor's live session ended");
}

fn refused_in(relay: &MemRelay, svc: &PdfService, bytes: &[u8]) -> String {
    match svc.open(relay.connect(SERVICE_UID, "Document service", true), ROOM, NAME, bytes) {
        Ok(_) => panic!("the worker took a file it must refuse"),
        Err(e) => e,
    }
}

// ---- no ticket in the logs -----------------------------------------------------------------------

struct Capture(Mutex<Vec<String>>);

impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }
    fn log(&self, r: &log::Record<'_>) {
        self.0.lock().unwrap().push(format!("{}", r.args()));
    }
    fn flush(&self) {}
}

fn captured() -> &'static Capture {
    static LOG: OnceLock<&'static Capture> = OnceLock::new();
    LOG.get_or_init(|| {
        let c: &'static Capture = Box::leak(Box::new(Capture(Mutex::new(Vec::new()))));
        let _ = log::set_logger(c);
        log::set_max_level(log::LevelFilter::Trace);
        c
    })
}

/// A blob store on a local port answering each request from `answers` in turn; the requests'
/// first line and `Authorization` header.
/// Each request's first line and `Authorization` header.
type Seen = Arc<Mutex<Vec<(String, String)>>>;

fn blob_server(answers: Vec<(u16, Vec<u8>)>) -> (SocketAddr, Seen) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for (status, body) in answers {
            let Ok((mut s, _)) = listener.accept() else { return };
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&buf[..n]),
                }
            }
            let text = String::from_utf8_lossy(&req).into_owned();
            let line = text.lines().next().unwrap_or("").to_owned();
            let auth =
                text.lines().find_map(|l| l.strip_prefix("authorization: ").or_else(|| l.strip_prefix("Authorization: "))).unwrap_or("").to_owned();
            log.lock().unwrap().push((line, auth));
            let head = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            let _ = s.write_all(head.as_bytes());
            let _ = s.write_all(&body);
        }
    });
    (addr, seen)
}

#[test]
fn blob_fetches_carry_the_service_ticket_and_no_log_line_names_it() {
    let logs = captured();
    let pkg = edited_package();
    let sha = pagepack::sha256_hex(&pkg);
    let refusal = br#"{"error":"not_live","message":"get a new ticket"}"#.to_vec();
    let (addr, seen) = blob_server(vec![(409, refusal), (200, pkg.clone())]);
    let secret = Arc::new(Secret::new("CRAFT_RELAY_SECRET", Some(&"r".repeat(64))).expect("secret"));
    let http = HttpBlobs::new(&format!("http://{addr}"), secret);
    let room = "inst:42:7";
    let err = http.get(room, &sha).expect_err("409");
    assert!(err.contains("409") && err.contains("not_live"), "{err}");
    // Through the worker too: a failed fetch is logged.
    let blobs = Arc::new(FakeBlobs::default());
    blobs.fail.store(1, Ordering::SeqCst);
    let mut rig = Rig::new(base(1), blobs);
    let page = rig.shared().page_order()[0].clone();
    let state = rig.checkpoint();
    let _ = rig.save(&with_content(&state, &page, content_of(&pkg, false)));
    assert_eq!(http.get(room, &sha).expect("200"), pkg);

    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    for (line, auth) in &seen {
        assert!(line.starts_with(&format!("GET /index.php/apps/craft_office/live/blob/{room}/{sha} ")), "{line}");
        let ticket = auth.strip_prefix("Craft ").expect("a Craft ticket");
        assert!(ticket.len() > 40 && ticket.contains('.'));
        let lines = logs.0.lock().unwrap().clone();
        assert!(lines.iter().any(|l| l.contains("could not be fetched")), "the failure is logged");
        for part in std::iter::once(ticket).chain(ticket.split('.')) {
            assert!(!err.contains(part), "the error names the ticket");
            assert!(lines.iter().all(|l| !l.contains(part)), "a log line names the ticket");
        }
    }
}

// ---- the shared worker loop with a fake Nextcloud --------------------------------------------------

const NC_ROOM: &str = "dev:42:1";
const TOKEN: &str = "grantTokenAbc123";
const PREFIX: &str = "/index.php/apps/craft_office/api/v1";

#[derive(Default)]
struct NcState {
    file: Vec<u8>,
    etag: String,
    base: Vec<u8>,
    puts: Vec<Vec<u8>>,
    copies: Vec<String>,
    /// Room closes, and those sent without `idle` (closed whatever tickets came).
    closes: usize,
    unconditional_closes: usize,
    heartbeats: usize,
}

type Nc = Arc<Mutex<NcState>>;

fn reply(status: StatusCode, headers: &[(&'static str, String)], body: Vec<u8>) -> Response {
    let mut r = (status, body).into_response();
    for (k, v) in headers {
        if let Ok(v) = HeaderValue::from_str(v) {
            r.headers_mut().insert(*k, v);
        }
    }
    r
}

async fn get_file(State(st): State<Nc>, Path(_room): Path<String>) -> Response {
    let s = st.lock().unwrap();
    reply(StatusCode::OK, &[("ETag", format!("\"{}\"", s.etag)), ("Content-Disposition", format!("attachment; filename=\"{NAME}\""))], s.file.clone())
}

async fn put_file(State(st): State<Nc>, headers: HeaderMap, Path(_room): Path<String>, body: Bytes) -> Response {
    let if_match = headers.get("If-Match").and_then(|v| v.to_str().ok()).unwrap_or("").trim_matches('"').to_owned();
    let mut s = st.lock().unwrap();
    if if_match != s.etag {
        return reply(StatusCode::PRECONDITION_FAILED, &[], Vec::new());
    }
    s.puts.push(body.to_vec());
    s.file = body.to_vec();
    s.etag = format!("etag-after-{}", s.puts.len());
    reply(StatusCode::OK, &[("Content-Type", "application/json".into())], json!({ "etag": s.etag }).to_string().into_bytes())
}

async fn copy_file(State(st): State<Nc>, Path(_room): Path<String>, body: Bytes) -> Response {
    let name = serde_json::from_slice::<Value>(&body).ok().and_then(|v| v["name"].as_str().map(str::to_owned)).unwrap_or_default();
    st.lock().unwrap().copies.push(name.clone());
    reply(StatusCode::OK, &[("Content-Type", "application/json".into())], json!({ "name": name }).to_string().into_bytes())
}

async fn get_base(State(st): State<Nc>, Path(_room): Path<String>) -> Response {
    let b = st.lock().unwrap().base.clone();
    reply(StatusCode::OK, &[("X-Craft-Base-Sha256", pagepack::sha256_hex(&b))], b)
}

async fn heartbeat(State(st): State<Nc>, Path(_room): Path<String>) -> Response {
    st.lock().unwrap().heartbeats += 1;
    reply(StatusCode::OK, &[], Vec::new())
}

async fn close(State(st): State<Nc>, Path(_room): Path<String>, uri: axum::http::Uri) -> Response {
    let mut s = st.lock().unwrap();
    s.closes += 1;
    if !uri.query().unwrap_or("").contains("idle=") {
        s.unconditional_closes += 1;
    }
    reply(StatusCode::OK, &[], Vec::new())
}

async fn fake_nextcloud(file: &[u8]) -> (SocketAddr, Nc) {
    let st: Nc = Arc::new(Mutex::new(NcState { file: file.to_vec(), etag: "etag-0".into(), base: file.to_vec(), ..NcState::default() }));
    let app = Router::new()
        .route(&format!("{PREFIX}/file/{{room}}"), get(get_file).put(put_file))
        .route(&format!("{PREFIX}/file/{{room}}/copy"), post(copy_file))
        .route(&format!("{PREFIX}/base/{{room}}"), get(get_base))
        .route(&format!("{PREFIX}/room/{{room}}/heartbeat"), post(heartbeat))
        .route(&format!("{PREFIX}/room/{{room}}/close"), post(close))
        .with_state(st.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, st)
}

struct TestClock(AtomicU64);

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
    fn unix_ms(&self) -> i64 {
        // 2026-11-21 14:03 UTC
        1_795_269_780_000
    }
}

#[tokio::test]
async fn the_worker_loop_saves_incrementally_and_keeps_an_outside_change_as_a_conflict_copy() {
    let bytes = base(2);
    let (addr, nc) = fake_nextcloud(&bytes).await;
    let secret = Secret::new("CRAFT_WORKER_SECRET", Some(&"w".repeat(64))).expect("secret");
    let client = Nextcloud::new(&format!("http://{addr}"), Arc::new(secret)).expect("client");
    let (_tx, rx) = tokio::sync::watch::channel(TOKEN.to_owned());
    let files = RoomFiles::new(Arc::new(client), NC_ROOM.to_owned(), rx);
    let relay = MemRelay::new();
    let clock = Arc::new(TestClock(AtomicU64::new(0)));
    let svc = Arc::new(service_with(Arc::default()));
    let mut room = Room::open_with(svc, relay.connect(SERVICE_UID, "Document service", true), files, clock.clone()).await.expect("room opens");
    let mut alice = Editor::join(&relay, &format!("doc:{NC_ROOM}"), &bytes);

    for _ in 0..8 {
        step(&mut room, &mut alice, &clock).await;
    }
    alice.apply(note(0, 40.0, "first"));
    run(&mut room, &mut alice, &clock, &nc, |s| !s.puts.is_empty()).await;
    let first = nc.lock().unwrap().puts[0].clone();
    assert!(first.len() > bytes.len() && first.starts_with(&bytes), "the first write is an update of the base");

    // Someone changes the file outside the session; the next write keeps their version aside.
    {
        let mut s = nc.lock().unwrap();
        s.file = pages_pdf(2, "Outside", "");
        s.etag = "etag-outside".into();
    }
    alice.apply(note(1, 60.0, "second"));
    run(&mut room, &mut alice, &clock, &nc, |s| s.puts.len() >= 2).await;
    let s = nc.lock().unwrap();
    assert_eq!(s.copies, vec!["Live (conflict 2026-11-21 1403).pdf".to_owned()]);
    assert!(s.puts[1].starts_with(&first), "the room goes on appending to its own file");
}

/// FX2 (PX F4b) through the shared worker loop: the worker's blob fetch is blocked; an unrelated
/// comment is still written on time, the page keeps its saved content, and the editors get a
/// notice naming the page; unblocked, the page lands at the next save.
#[tokio::test]
async fn the_worker_loop_writes_other_changes_while_a_page_waits_for_its_blob() {
    let bytes = base(2);
    let pkg = edited_package();
    let (addr, nc) = fake_nextcloud(&bytes).await;
    let secret = Secret::new("CRAFT_WORKER_SECRET", Some(&"w".repeat(64))).expect("secret");
    let client = Nextcloud::new(&format!("http://{addr}"), Arc::new(secret)).expect("client");
    let (_tx, rx) = tokio::sync::watch::channel(TOKEN.to_owned());
    let files = RoomFiles::new(Arc::new(client), NC_ROOM.to_owned(), rx);
    let relay = MemRelay::new();
    let clock = Arc::new(TestClock(AtomicU64::new(0)));
    let blobs = Arc::new(FakeBlobs::default());
    blobs.put(&pkg);
    blobs.fail.store(usize::MAX / 2, Ordering::SeqCst);
    let svc = Arc::new(service_with(blobs.clone()));
    let doc_room = format!("doc:{NC_ROOM}");
    let mut room = Room::open_with(svc, relay.connect(SERVICE_UID, "Document service", true), files, clock.clone()).await.expect("room opens");
    let mut alice = Editor::join(&relay, &doc_room, &bytes);
    for _ in 0..8 {
        step(&mut room, &mut alice, &clock).await;
    }
    let page = alice.live.shared().page_order()[0].clone();
    let mut bob = raw_peer(&relay, &doc_room, &bytes, || alice.pump());
    publish_blob(&mut bob, &page, &pkg);
    for _ in 0..3 {
        bob.pump();
        step(&mut room, &mut alice, &clock).await;
    }
    alice.apply(note(1, 40.0, "unrelated"));
    run(&mut room, &mut alice, &clock, &nc, |s| !s.puts.is_empty()).await;
    let first = nc.lock().unwrap().puts.last().cloned().expect("a write");
    assert!(first.starts_with(&bytes), "an update of the base");
    assert!(reopened(&first).annots.values().any(|e| e.get("contents") == Some(&json!("unrelated"))), "the unrelated comment is in the file");
    assert!(page_text(&first, &page).contains("Page 1"), "the waiting page keeps its saved content");
    let told = texts(&alice.live.take_notices());
    assert!(told.contains(&service::waiting_text(&[1])), "the editors are told page 1 waits: {told:?}");
    // The write is announced partial: alice's comment is in the file, but the room's sequence
    // past the last complete save is not claimed saved (bob's page is not in the file).
    for _ in 0..3 {
        step(&mut room, &mut alice, &clock).await;
    }
    let first_etag = alice.live.core().saved().map(|(_, e)| e.to_owned());
    assert!(alice.live.core().saved_partial(), "the save is announced partial");
    assert!(!alice.live.core().edits_saved(), "alice's edits are not claimed saved past the last complete save");
    for _ in 0..20 {
        step(&mut room, &mut alice, &clock).await;
    }
    assert!(alice.live.core().saved_partial(), "nothing re-announces past the partial save while the page waits");

    blobs.fail.store(0, Ordering::SeqCst);
    run(&mut room, &mut alice, &clock, &nc, |s| s.puts.last().is_some_and(|b| page_text(b, &first_page_id(b)).contains("Edited 1"))).await;
    let last = nc.lock().unwrap().puts.last().cloned().expect("a write");
    assert!(last.starts_with(&first), "still incremental");
    assert!(page_text(&last, &page).contains("Edited 1"), "the page lands at the next save");
    assert!(texts(&alice.live.take_notices()).contains(&service::arrived_text(&[1])));
    for _ in 0..3 {
        step(&mut room, &mut alice, &clock).await;
    }
    assert!(!alice.live.core().saved_partial(), "the save with the page is complete");
    assert_ne!(alice.live.core().saved().map(|(_, e)| e.to_owned()), first_etag);
    assert!(alice.live.core().edits_saved(), "alice's edits are saved");
}

/// The id of the first page of `bytes`.
fn first_page_id(bytes: &[u8]) -> String {
    reopened(bytes).page_order().remove(0)
}

async fn step(room: &mut Room<MemHub, PdfService>, alice: &mut Editor, clock: &TestClock) {
    clock.0.fetch_add(1_000, Ordering::SeqCst);
    alice.pump();
    assert_eq!(room.step().await, Flow::Continue, "the room stays open");
    alice.pump();
}

async fn run(room: &mut Room<MemHub, PdfService>, alice: &mut Editor, clock: &TestClock, nc: &Nc, until: fn(&NcState) -> bool) {
    for _ in 0..200 {
        step(room, alice, clock).await;
        if until(&nc.lock().unwrap()) {
            return;
        }
    }
    panic!("the room never got there");
}

/// The writes the fake Nextcloud has had; waits through the worker loop for one more than
/// `before`, at most the quiet period plus 20 s, without any manual save.
async fn next_write(room: &mut Room<MemHub, PdfService>, alice: &mut Editor, clock: &TestClock, nc: &Nc, before: usize, what: &str) -> Vec<u8> {
    for _ in 0..(craft_live_worker::QUIET_MS / 1_000 + 20) {
        step(room, alice, clock).await;
        let s = nc.lock().unwrap();
        if s.puts.len() > before {
            return s.file.clone();
        }
    }
    panic!("{what}: the worker never saved the change on its own");
}

/// Owner, 2026-12-16: a comment must be saved without a manual save. Every comment change (a
/// note, a reply, an edit of its text, a status, a delete) lies in the `annots` root, which the
/// worker's snapshot compares: the shared worker loop writes each one on its own, and the file it
/// writes holds it.
#[tokio::test]
async fn every_comment_change_is_saved_by_the_worker_loop_without_a_manual_save() {
    let bytes = base(1);
    let (addr, nc) = fake_nextcloud(&bytes).await;
    let secret = Secret::new("CRAFT_WORKER_SECRET", Some(&"w".repeat(64))).expect("secret");
    let client = Nextcloud::new(&format!("http://{addr}"), Arc::new(secret)).expect("client");
    let (_tx, rx) = tokio::sync::watch::channel(TOKEN.to_owned());
    let files = RoomFiles::new(Arc::new(client), NC_ROOM.to_owned(), rx);
    let relay = MemRelay::new();
    let clock = Arc::new(TestClock(AtomicU64::new(0)));
    let svc = Arc::new(service_with(Arc::default()));
    let mut room = Room::open_with(svc, relay.connect(SERVICE_UID, "Document service", true), files, clock.clone()).await.expect("room opens");
    let mut alice = Editor::join(&relay, &format!("doc:{NC_ROOM}"), &bytes);
    for _ in 0..8 {
        step(&mut room, &mut alice, &clock).await;
    }
    let shown = |b: &[u8]| format!("{:?}", reopened(b).annots);

    alice.apply(note(0, 40.0, "first note"));
    let saved = next_write(&mut room, &mut alice, &clock, &nc, 0, "note").await;
    assert!(shown(&saved).contains("first note"), "the note is in the file");

    let n = nc.lock().unwrap().puts.len();
    alice.apply(Edit::ReplyToAnnotation { page: 0, index: 0, text: "a reply".into(), author: "Bob".into() });
    let saved = next_write(&mut room, &mut alice, &clock, &nc, n, "reply").await;
    assert!(shown(&saved).contains("a reply"), "the reply is in the file");

    let n = nc.lock().unwrap().puts.len();
    alice.apply(Edit::SetAnnotationContents { page: 0, index: 0, text: "first note, edited".into() });
    let saved = next_write(&mut room, &mut alice, &clock, &nc, n, "edit").await;
    assert!(shown(&saved).contains("first note, edited"), "the edit is in the file");

    let n = nc.lock().unwrap().puts.len();
    alice.apply(Edit::SetAnnotationStatus { page: 0, index: 0, state: ReviewState::Completed, author: "Bob".into() });
    let saved = next_write(&mut room, &mut alice, &clock, &nc, n, "status").await;
    assert!(shown(&saved).contains("Completed"), "the status is in the file");

    let n = nc.lock().unwrap().puts.len();
    alice.apply(Edit::DeleteAnnotation { page: 0, index: 0 });
    let saved = next_write(&mut room, &mut alice, &clock, &nc, n, "delete").await;
    let left = reopened(&saved);
    assert!(live_annots(&left).iter().all(|id| !format!("{:?}", left.annots.get(id)).contains("first note")), "the note is gone from the file");
}

// ---- whole-document steps (lane P1) -----------------------------------------------------------

/// `state` with the room moved to base file `bytes` (inline), as a step of peer space 77 writes it.
fn with_base(state: &[u8], bytes: &[u8], rewrite: bool, last: bool) -> Vec<u8> {
    let base = pdfcraft_live::BaseValue {
        generation: 1,
        sha256: pagepack::sha256_hex(bytes),
        size: bytes.len() as u64,
        inline: Some(bytes.to_vec()),
        kind: "document".into(),
        by: "bob".into(),
        rewrite,
        last,
        chain: Vec::new(),
        baked: Vec::new(),
    };
    let mut d = PdfDoc::from_state(state).expect("state");
    d.set_client(77).expect("space");
    d.write(&[Write::Key { root: RootName::Doc, id: "base".into(), key: "v".into(), value: base.value() }]).expect("write");
    d.state()
}

#[test]
fn a_step_base_is_saved_with_the_room_landed_on_it() {
    let mut rig = Rig::new(base(1), Arc::default());
    let moved = pages_pdf(1, "Moved", "");
    let state = with_base(&rig.checkpoint(), &moved, false, false);
    let bytes = rig.save(&state);
    assert!(bytes.starts_with(&moved), "the save is an update of the new base");
    assert!(rendered_text(&bytes, 0).contains("Moved"));
}

#[test]
fn after_a_purge_the_file_is_written_whole() {
    let mut rig = Rig::new(base(1), Arc::default());
    let moved = pages_pdf(1, "Clean", "");
    let state = with_base(&rig.checkpoint(), &moved, true, false);
    let bytes = rig.save(&state);
    assert!(!bytes.starts_with(&moved), "written whole, not appended");
    assert_eq!(bytes.windows(5).filter(|w| w == b"%%EOF").count(), 1, "one revision only");
    assert!(rendered_text(&bytes, 0).contains("Clean"));
}

#[test]
fn a_final_step_is_written_as_it_is_and_a_signed_base_never() {
    let mut rig = Rig::new(base(1), Arc::default());
    let protected_file = protected();
    let state = with_base(&rig.checkpoint(), &protected_file, true, true);
    assert_eq!(rig.save(&state), protected_file, "the protected file as the step made it");
    let mut rig = Rig::new(base(1), Arc::default());
    let state = with_base(&rig.checkpoint(), &signed_pdf(), false, false);
    assert!(rig.worker.save(&state, NAME).is_err(), "a signed base is never saved over the file");
}

#[test]
fn the_service_names_the_schema_and_saves_steps() {
    let s = service_with(Arc::default());
    assert_eq!(s.schema(), pdfcraft_live::schema());
    assert!(s.schema().starts_with("pdfcraft/1_"));
    assert!(s.saves_steps());
}

/// `state` with the room moved to base file `bytes` named by sha only (it travels as a blob).
fn with_blob_base(state: &[u8], bytes: &[u8]) -> Vec<u8> {
    let base = pdfcraft_live::BaseValue {
        generation: 1,
        sha256: pagepack::sha256_hex(bytes),
        size: bytes.len() as u64,
        inline: None,
        kind: "attach".into(),
        by: "bob".into(),
        rewrite: false,
        last: false,
        chain: Vec::new(),
        baked: Vec::new(),
    };
    let mut d = PdfDoc::from_state(state).expect("state");
    d.set_client(77).expect("space");
    d.write(&[Write::Key { root: RootName::Doc, id: "base".into(), key: "v".into(), value: base.value() }]).expect("write");
    d.state()
}

/// I4: a base the blob store did not hand over yet keeps the last good file, is not an error
/// (which would end the room), and is written once it arrives.
#[test]
fn a_missing_base_keeps_the_last_save_and_is_tried_again() {
    let blobs = Arc::new(FakeBlobs::default());
    let mut rig = Rig::new(base(1), blobs.clone());
    let moved = pages_pdf(1, "Moved", "");
    blobs.put(&moved);
    blobs.fail.store(1, Ordering::SeqCst);
    let state = with_blob_base(&rig.checkpoint(), &moved);
    let before = rig.base.clone();
    let first = rig.worker.save(&state, NAME).expect("not an error: the room goes on");
    assert_eq!(first, before, "the file keeps its last save");
    assert!(!rig.worker.last_save_complete());
    let second = rig.worker.save(&state, NAME).expect("saves");
    assert!(second.starts_with(&moved), "written once the base is here");
    assert!(rig.worker.last_save_complete());
}

/// I5: after a final step nothing later is written: a later base can never take the
/// protection away.
#[test]
fn nothing_is_written_after_a_final_step() {
    let mut rig = Rig::new(base(1), Arc::default());
    let protected_file = protected();
    let state = with_base(&rig.checkpoint(), &protected_file, true, true);
    assert_eq!(rig.save(&state), protected_file);
    let later = with_base(&rig.checkpoint(), &pages_pdf(1, "Open", ""), false, false);
    assert_eq!(rig.save(&later), protected_file, "the protected file stays the file");
}

/// R1: a page package made on another base than the room's (a page edit that raced a
/// whole-document step) is superseded by that base; one made on the room's base is installed.
#[test]
fn a_package_made_on_an_older_base_is_superseded() {
    let mut rig = Rig::new(base(1), Arc::default());
    let page = first_page_id(&rig.base);
    let moved = pages_pdf(1, "Moved", "");
    let pkg = edited_package();
    let stale = with_content(&with_base(&rig.checkpoint(), &moved, false, false), &page, content_of(&pkg, true));
    let bytes = rig.save(&stale);
    assert!(rendered_text(&bytes, 0).contains("Moved"), "the step's page stands: {}", rendered_text(&bytes, 0));
    let mut on_base =
        pdfcraft_live::Package { rev: 2, sha256: pagepack::sha256_hex(&pkg), size: pkg.len() as u64, inline: Some(pkg.clone()), base: None };
    on_base.base = Some(pagepack::sha256_hex(&moved));
    let fresh = with_content(&with_base(&rig.checkpoint(), &moved, false, false), &page, on_base.value());
    let bytes = rig.save(&fresh);
    assert!(rendered_text(&bytes, 0).contains("Edited"), "an edit made on the room's base is installed");
}

/// I7: a chained base (the pinned file and what a step appended) is put together by the worker.
#[test]
fn a_chained_base_is_put_together_and_saved() {
    let blobs = Arc::new(FakeBlobs::default());
    let mut rig = Rig::new(base(1), blobs.clone());
    let pinned = Arc::new(rig.base.clone());
    let mut s = Session::new();
    let id = s.open(NAME, None, pinned.clone(), None).expect("opens");
    s.apply(id, Edit::SetInfo { key: "Title".into(), value: "Chained".into() }).expect("edits");
    let whole = pdfcraft_live::docstep::new_base(&pinned, s.live_cos(id).expect("open")).expect("an update");
    assert!(whole.starts_with(&pinned));
    let delta = whole[pinned.len()..].to_vec();
    blobs.put(&delta);
    let value = pdfcraft_live::BaseValue {
        generation: 1,
        sha256: pagepack::sha256_hex(&whole),
        size: whole.len() as u64,
        inline: None,
        kind: "document".into(),
        by: "bob".into(),
        rewrite: false,
        last: false,
        chain: vec![pdfcraft_live::docstep::Seg { sha256: pagepack::sha256_hex(&delta), size: delta.len() as u64, full: false }],
        baked: Vec::new(),
    };
    let mut d = PdfDoc::from_state(&rig.checkpoint()).expect("state");
    d.set_client(77).expect("space");
    d.write(&[Write::Key { root: RootName::Doc, id: "base".into(), key: "v".into(), value: value.value() }]).expect("write");
    let bytes = rig.save(&d.state());
    assert!(bytes.starts_with(&whole), "the save is an update of the put-together base");
}

/// O1: an older build's page edit (a package naming no base) that reaches a room after a step
/// is never dropped silently: the editors' sessions end with the update text.
#[test]
fn an_older_editors_page_edit_after_a_step_ends_the_session_with_the_update_text() {
    let mut rig = Rig::new(base(1), Arc::default());
    let page = first_page_id(&rig.base);
    let moved = pages_pdf(1, "Moved", "");
    // The room took a step (bob, space 77, writes it as a step would).
    let mut bob = raw_peer(&rig.relay, ROOM, &rig.base, || {});
    let base = pdfcraft_live::BaseValue {
        generation: 1,
        sha256: pagepack::sha256_hex(&moved),
        size: moved.len() as u64,
        inline: Some(moved.clone()),
        kind: "attach".into(),
        by: "bob".into(),
        rewrite: false,
        last: false,
        chain: Vec::new(),
        baked: Vec::new(),
    };
    bob.edit(|d| d.write(&[Write::Key { root: RootName::Doc, id: "base".into(), key: "v".into(), value: base.value() }])).expect("step");
    bob.pump();
    rig.settle();
    let mut notices = Vec::new();
    for _ in 0..8 {
        rig.settle();
        notices.extend(rig.editor.live.take_notices().into_iter().map(|n| n.text));
    }
    assert!(!notices.iter().any(|n| n == service::UPDATE_TEXT), "nothing older yet: {notices:?}");
    // Then an older build edits page 1: its package names no base.
    let old_edit = content_of(&edited_package(), true);
    bob.edit(|d| d.write(&[Write::Key { root: RootName::Pages, id: page.clone(), key: "content".into(), value: old_edit }])).expect("old edit");
    bob.pump();
    for _ in 0..8 {
        rig.settle();
        notices.extend(rig.editor.live.take_notices().into_iter().map(|n| n.text));
    }
    assert!(notices.iter().any(|n| n == service::UPDATE_TEXT), "the editors are told: {notices:?}");
    assert!(!rig.editor.live.editable(), "and their session ended");
}

// ---- a password-protected file through the worker loop ------------------------------------------

/// A password-protected PDF as qpdf writes one (AES-256), made from a synthetic one-page file:
/// `qpdf --encrypt synthetic-user synthetic-owner 256 -- plain.pdf password-aes256.pdf` (qpdf 11.9.1).
const QPDF_PASSWORD_PDF: &[u8] = include_bytes!("../fixtures/password-aes256.pdf");

#[test]
fn a_qpdf_password_pdf_is_refused_with_the_password_reason() {
    assert_eq!(refused(QPDF_PASSWORD_PDF, &service_with(Arc::default())), PASSWORD_TEXT);
}

/// Prod 2026-12-08: a password PDF was re-notified by the app every five minutes for its whole
/// grant, because the worker heartbeated, refused the file and left the grant live. Through the
/// shared worker loop the worker now tries once and ends the grant (a close without `idle`), so
/// the app has nothing to re-notify; nothing is written.
#[tokio::test]
async fn a_password_pdf_is_tried_once_and_its_grant_ended() {
    let (addr, nc) = fake_nextcloud(QPDF_PASSWORD_PDF).await;
    let secret = Secret::new("CRAFT_WORKER_SECRET", Some(&"w".repeat(64))).expect("secret");
    let client = Nextcloud::new(&format!("http://{addr}"), Arc::new(secret)).expect("client");
    let (_tx, rx) = tokio::sync::watch::channel(TOKEN.to_owned());
    let files = RoomFiles::new(Arc::new(client), NC_ROOM.to_owned(), rx);
    let relay_secret = Secret::new("CRAFT_RELAY_SECRET", Some(&"r".repeat(64))).expect("secret");
    let relay = MemRelay::new();
    let connects = Arc::new(AtomicUsize::new(0));
    let seen = connects.clone();
    let connect = move |_join: craft_live_worker::Join| {
        seen.fetch_add(1, Ordering::SeqCst);
        let hub = relay.connect(SERVICE_UID, "Document service", true);
        async move { Ok::<_, String>(hub) }
    };
    let clock = Arc::new(TestClock(AtomicU64::new(0)));
    craft_live_worker::serve_grant(Arc::new(service_with(Arc::default())), &relay_secret, files, clock, connect).await;
    let s = nc.lock().unwrap();
    assert_eq!(connects.load(Ordering::SeqCst), 1, "one attempt");
    assert_eq!(s.closes, 1, "the grant was ended");
    assert_eq!(s.unconditional_closes, 1, "closed without idle, so a ticket just handed out cannot keep the grant live");
    assert!(s.puts.is_empty() && s.copies.is_empty(), "nothing was written");
}
