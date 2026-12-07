//! [`Linked`]: a joined `pdfcraft-live` session as the window's [`LiveLink`]. Generic over the
//! hub, so it is tested natively over craft-live's in-memory relay; the browser hands it a
//! `WebHub` behind a `Handover` (`live_web`).

use std::collections::BTreeMap;

use craft_collab::Hub;
use pdfcraft_engine::{DocId, Edit};
use pdfcraft_live::{CONTENT_IN_PO_TEXT, Gate, LiveStatus, NOT_SHARED_TEXT, PdfLive, PdfPos, Peer, Presence, Tomb};
use pdfcraft_ui_egui::PdfCraftApp;
use pdfcraft_ui_egui::live_view::{CommandClass, LiveGate, LiveHere, LiveLine, LiveLink, LiveNotice, LivePeer, LiveStepLine, LiveTick};

/// The `/NM` prefix of a comment made live (`craft-live:<hex>`).
const NM_PREFIX: &str = "craft-live:";

/// One joined session.
pub struct Linked<H: Hub> {
    live: PdfLive<H>,
    doc: DocId,
    /// Restore tokens handed to the window, and what they bring back.
    tombs: BTreeMap<u64, Tomb>,
    next_token: u64,
    notices: Vec<LiveNotice>,
    peers: Vec<Peer<PdfPos>>,
    /// Page ids in this window's page order, as of the last frame.
    ids: Vec<String>,
    /// The room's newest save marker and the local time (`HH:MM`) this window saw it.
    saved: Option<(String, String)>,
    /// The local time as `HH:MM`.
    wall: Box<dyn FnMut() -> String>,
    /// The last place sent, so an unchanged one is not sent again.
    sent: Option<LiveHere>,
    /// The page whose edit mode this window holds (PO's `begin_editing`).
    editing: Option<String>,
}

impl<H: Hub> Linked<H> {
    /// Why live editing ended here (a step ended it), for the page's live line once the session
    /// is gone.
    pub fn ended_text(&self) -> String {
        self.live.step_ended().map_or_else(|| pdfcraft_live::docstep::BASE_FAILED_TEXT.to_owned(), str::to_owned)
    }

    pub fn new(live: PdfLive<H>, doc: DocId, wall: Box<dyn FnMut() -> String>) -> Linked<H> {
        Linked {
            live,
            doc,
            tombs: BTreeMap::new(),
            next_token: 1,
            notices: Vec::new(),
            peers: Vec::new(),
            ids: Vec::new(),
            saved: None,
            wall,
            sent: None,
            editing: None,
        }
    }

    pub fn live(&self) -> &PdfLive<H> {
        &self.live
    }

    pub fn live_mut(&mut self) -> &mut PdfLive<H> {
        &mut self.live
    }

    /// The page renewed the ticket: the hub's next link and the blob store take it.
    pub fn renew(&mut self, ticket: &str) {
        self.live.core_mut().hub_mut().set_token(ticket.to_owned());
        self.live.set_blob_ticket(ticket);
    }

    /// Who else is here, for the page's `live-state`.
    pub fn peer_list(&self) -> &[Peer<PdfPos>] {
        &self.peers
    }

    /// The room's save marker as of the last frame, with when this window saw it.
    pub fn saved(&self) -> Option<&(String, String)> {
        self.saved.as_ref()
    }

    fn page_ids(&self, pages: &[usize]) -> Vec<String> {
        pages.iter().filter_map(|&p| self.ids.get(p).cloned()).collect()
    }
}

impl<H: Hub> LiveLink for Linked<H> {
    fn doc(&self) -> Option<DocId> {
        Some(self.doc)
    }

    fn frame(&mut self, app: &mut PdfCraftApp) -> LiveTick {
        let status_before = self.live.status().clone();
        let peers = self.live.pump(&mut app.session);
        let changed = peers.len() != self.peers.len()
            || peers.iter().zip(&self.peers).any(|(a, b)| a.id != b.id || a.caret != b.caret)
            || *self.live.status() != status_before;
        self.peers = peers;
        // The order alone, every frame: no copy of the shared document (FX3).
        self.ids = self.live.page_order();
        if let LiveStatus::Live { saved_at: Some(marker) } = self.live.status()
            && self.saved.as_ref().is_none_or(|(seen, _)| seen != marker)
        {
            self.saved = Some((marker.clone(), (self.wall)()));
        }
        for n in self.live.take_notices() {
            let restore = n.restore.map(|t| {
                let token = self.next_token;
                self.next_token += 1;
                self.tombs.insert(token, t);
                token
            });
            self.notices.push(LiveNotice { text: n.text, restore });
        }
        // A step ended live editing here (protection changed, a change that does not load): the
        // window keeps the document for one person and says why.
        if let Some(why) = self.live.step_ended().map(str::to_owned) {
            self.live.end(&mut app.session, "step");
            app.left_live(self.live.doc());
            app.notify(pdfcraft_ui_egui::i18n::t(&why).to_owned());
            return LiveTick { keep: false, changed: true };
        }
        LiveTick { keep: true, changed }
    }

    fn gate(&self, edit: &Edit) -> LiveGate {
        if !self.live.editable() {
            return LiveGate::Refused(self.live.not_editable());
        }
        match self.live.gate(edit) {
            Gate::Free => LiveGate::Free,
            Gate::Ordered => LiveGate::Ordered,
            Gate::Step { .. } => LiveGate::Step,
            Gate::Refused(why) => LiveGate::Refused(why),
            _ => LiveGate::Refused(NOT_SHARED_TEXT.to_owned()),
        }
    }

    fn command_refusal(&self, class: CommandClass, pages: &[usize]) -> Option<String> {
        match class {
            // Whole-document changes run as steps: greyed out only while the room takes none.
            CommandClass::Never(r) => self.live.step_class_refusal(r.text()),
            CommandClass::NotShared => self.live.step_class_refusal(NOT_SHARED_TEXT),
            CommandClass::NewPages => self.live.step_class_refusal(CONTENT_IN_PO_TEXT),
            CommandClass::Content | CommandClass::ContentAll => {
                if self.live.content_pending() {
                    return Some(pdfcraft_live::content::BUSY_TEXT.to_owned());
                }
                self.page_ids(pages).iter().find_map(|id| self.live.page_busy(id))
            }
        }
    }

    fn not_editable(&self) -> Option<String> {
        (!self.live.editable()).then(|| self.live.not_editable())
    }

    fn run_content(&mut self, edit: Edit) -> Result<(), String> {
        self.live.run_content(edit)
    }

    fn run_step(&mut self, edit: Edit) -> Result<(), String> {
        self.live.run_step(edit)
    }

    fn step_line(&self) -> Option<LiveStepLine> {
        self.live.step_line().map(|l| LiveStepLine { key: l.key.to_owned(), name: l.name, what: l.what.map(str::to_owned) })
    }

    fn delete_pages(&mut self, pages: &[usize]) {
        let ids = self.page_ids(pages);
        if !ids.is_empty() {
            self.live.delete_pages(ids);
        }
    }

    fn restore(&mut self, token: u64) {
        if let Some(t) = self.tombs.remove(&token) {
            self.live.restore(t);
        }
    }

    fn take_notices(&mut self) -> Vec<LiveNotice> {
        std::mem::take(&mut self.notices)
    }

    fn line(&self) -> LiveLine {
        match self.live.status() {
            // A signed file is never edited live: the worker refuses it, so it never joins.
            LiveStatus::Connecting | LiveStatus::ReadOnly if self.live.signed() => {
                LiveLine::Ended(pdfcraft_live::gate::SIGNED_NOT_LIVE_TEXT.to_owned())
            }
            LiveStatus::Connecting => LiveLine::Connecting,
            LiveStatus::Live { .. } => LiveLine::Live { saved: self.saved.as_ref().map(|(_, at)| at.clone()) },
            LiveStatus::ReadOnly => LiveLine::ReadOnly,
            LiveStatus::Reconnecting => LiveLine::Reconnecting,
            LiveStatus::Refused(why) | LiveStatus::Broken(why) => LiveLine::Ended(why.clone()),
        }
    }

    fn peers(&self) -> Vec<LivePeer> {
        let wanted = self.peers.iter().any(|p| p.caret.as_ref().is_some_and(|c| c.annot.is_some()));
        let annots = if wanted { self.live.replica().map(|r| &r.view().annots) } else { None };
        self.peers
            .iter()
            .map(|p| {
                let caret = p.caret.as_ref();
                let annot_rect = caret.and_then(|c| c.annot.as_ref()).and_then(|id| annots?.get(id)).and_then(|e| {
                    let r = e.get("rect")?.as_array()?;
                    let v: Vec<f64> = r.iter().filter_map(serde_json::Value::as_f64).collect();
                    <[f64; 4]>::try_from(v).ok()
                });
                LivePeer {
                    name: p.display.clone(),
                    color_seed: p.color_seed,
                    page: caret.and_then(|c| c.page),
                    at: caret.and_then(|c| c.at),
                    annot_rect,
                    editing: caret.is_some_and(|c| c.editing),
                }
            })
            .collect()
    }

    fn busy_pages(&self) -> Vec<(usize, String)> {
        self.ids.iter().enumerate().filter_map(|(i, id)| self.live.page_busy(id).map(|why| (i, why))).collect()
    }

    fn page_id(&self, page: usize) -> Option<String> {
        self.ids.get(page).cloned()
    }

    fn page_index(&self, id: &str) -> Option<usize> {
        self.ids.iter().position(|p| p == id)
    }

    fn page_deleted(&mut self, id: &str) -> Option<LiveNotice> {
        let n = self.live.page_deleted(id)?;
        let restore = n.restore.map(|t| {
            let token = self.next_token;
            self.next_token += 1;
            self.tombs.insert(token, t);
            token
        });
        Some(LiveNotice { text: n.text, restore })
    }

    fn loading_pages(&self) -> Vec<usize> {
        let loading = self.live.loading_pages();
        self.ids.iter().enumerate().filter(|(_, id)| loading.contains(id)).map(|(i, _)| i).collect()
    }

    fn undo_refusal(&self) -> Option<String> {
        self.live.undo_refusal()
    }

    fn can_undo(&self) -> bool {
        self.live.can_undo()
    }

    fn can_redo(&self) -> bool {
        self.live.can_redo()
    }

    fn here(&mut self, here: &LiveHere) {
        let Some(id) = self.ids.get(here.page).cloned() else { return };
        // The edit mode holds the page's lock while a box on it is open (PL1 §1), and lets it go
        // when the box closes; PO's idle release covers a box left open.
        match (&self.editing, here.editing) {
            (Some(held), true) if *held == id => self.live.touch_editing(),
            (_, true) => {
                if self.editing.is_some() {
                    self.live.end_editing();
                }
                if let Err(why) = self.live.begin_editing(&id) {
                    log::info!("pdfcraft-web: edit mode not held: {why}");
                }
                self.editing = Some(id.clone());
            }
            (Some(_), false) => {
                self.live.end_editing();
                self.editing = None;
            }
            (None, false) => {}
        }
        if self.sent.as_ref() == Some(here) {
            return;
        }
        self.sent = Some(here.clone());
        let annot = here.annot.as_deref().and_then(|nm| nm.strip_prefix(NM_PREFIX)).map(str::to_owned);
        self.live.send_presence(&Presence { page: id, at: here.at, annot, editing: here.editing });
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::Arc;

    use craft_live::testing::{MemHub, MemRelay, ROOM};
    use pdfcraft_live::Access;

    use super::*;

    /// Two pages, 200 × 300.
    fn fixture() -> Vec<u8> {
        let objs = [
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 /MediaBox [0 0 200 300] >>",
            "<< /Type /Page /Parent 2 0 R >>",
            "<< /Type /Page /Parent 2 0 R >>",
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

    fn window(relay: &MemRelay, uid: &str, bytes: &Arc<Vec<u8>>) -> PdfCraftApp {
        let mut app = PdfCraftApp::new();
        app.open_bytes("live.pdf", None, bytes.to_vec()).unwrap();
        let doc = app.views[0].id;
        let live = PdfLive::start(relay.connect(uid, uid, true), ROOM, &mut app.session, doc, uid, Access::Edit).unwrap();
        app.live_link = Some(Box::new(Linked::<MemHub>::new(live, doc, Box::new(|| "10:42".to_owned()))));
        app
    }

    fn settle(apps: &mut [&mut PdfCraftApp], relay: &MemRelay) {
        for _ in 0..40 {
            for a in apps.iter_mut() {
                a.live_link_frame();
            }
            if relay.quiet() {
                return;
            }
        }
    }

    fn pages(app: &PdfCraftApp) -> usize {
        app.session.get(app.views[0].id).unwrap().info.pages.len()
    }

    /// A window joined with the steps capability (the room's editors), and the document
    /// service (`step`), which the room needs before it takes steps.
    fn steps_window(relay: &MemRelay, uid: &str, bytes: &Arc<Vec<u8>>) -> PdfCraftApp {
        let mut app = PdfCraftApp::new();
        app.open_bytes("live.pdf", None, bytes.to_vec()).unwrap();
        let doc = app.views[0].id;
        let hub = relay.connect_with_caps(uid, uid, true, &["steps"]);
        let live = PdfLive::start(hub, ROOM, &mut app.session, doc, uid, Access::Edit).unwrap();
        app.live_link = Some(Box::new(Linked::<MemHub>::new(live, doc, Box::new(|| "10:42".to_owned()))));
        app
    }

    /// Through the real window link: after a step that removed comments for good, Undo is
    /// greyed with why, running it says so, and nothing is undone (never "Undid …").
    #[test]
    fn undo_after_removing_comments_for_good_says_why_through_the_window() {
        let relay = MemRelay::with_steps();
        let bytes = Arc::new(fixture());
        let mut svc_session = pdfcraft_engine::Session::new();
        let sdoc = svc_session.open("live.pdf", None, bytes.clone(), None).unwrap();
        let svc_hub = relay.connect_with_caps(craft_live::SERVICE_UID, "Document service", true, &["step"]);
        let mut svc = PdfLive::start(svc_hub, ROOM, &mut svc_session, sdoc, craft_live::SERVICE_UID, Access::Edit).unwrap();
        let mut alice = steps_window(&relay, "alice", &bytes);
        let mut bob = steps_window(&relay, "bob", &bytes);
        let mut settle_all = |alice: &mut PdfCraftApp, bob: &mut PdfCraftApp| {
            for _ in 0..300 {
                alice.live_link_frame();
                bob.live_link_frame();
                svc.pump(&mut svc_session);
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        };
        settle_all(&mut alice, &mut bob);
        let shape = pdfcraft_engine::Shape::Note { at: [20.0, 200.0], icon: pdfcraft_engine::NoteIcon::Comment };
        let style = pdfcraft_engine::Style::default_for(&shape);
        let note = Edit::AddAnnotation(pdfcraft_engine::NewAnnotation { page: 0, style, shape, contents: "bob's".into(), author: "Bob".into() });
        assert!(bob.apply_edit(note));
        settle_all(&mut alice, &mut bob);
        assert!(alice.apply_edit(Edit::RemoveHidden { which: vec![pdfcraft_engine::Hidden::Comments] }), "the step is asked for");
        settle_all(&mut alice, &mut bob);
        let why = pdfcraft_live::docstep::PURGE_NO_UNDO;
        assert_eq!(alice.live_link.as_ref().unwrap().undo_refusal().as_deref(), Some(why));
        assert!(!alice.command_ready("edit.undo"), "Undo is greyed");
        let generation = alice.session.get(alice.views[0].id).unwrap().edit_generation();
        alice.execute("edit.undo");
        assert!(alice.toast.as_ref().is_some_and(|(t, _)| t == why), "{:?}", alice.toast);
        assert_eq!(alice.session.get(alice.views[0].id).unwrap().edit_generation(), generation, "nothing undone");
    }

    /// A signed file is never edited live (the worker refuses it): the live line says so instead
    /// of "Connecting…".
    #[test]
    fn a_signed_file_shows_why_it_is_not_live() {
        let objs = [
            "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] /SigFlags 3 >> >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 /MediaBox [0 0 200 300] >>",
            "<< /Type /Page /Parent 2 0 R /Annots [4 0 R] >>",
            "<< /Type /Annot /Subtype /Widget /FT /Sig /T (sig) /Rect [0 0 0 0] /P 3 0 R /V 5 0 R >>",
            "<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached /ByteRange [0 10 20 10] /Contents <3000> /M (D:20261101000000Z) >>",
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
        let relay = MemRelay::new();
        let app = window(&relay, "alice", &Arc::new(out));
        let line = app.live_link.as_ref().unwrap().line();
        assert_eq!(line, LiveLine::Ended(pdfcraft_live::gate::SIGNED_NOT_LIVE_TEXT.to_owned()), "{line:?}");
    }

    /// Bob deletes a page through the window: it goes as a tombstone, Alice's window follows
    /// without any input of hers, and her Undo stays off (nothing of hers to take back) while
    /// Bob's is on.
    #[test]
    fn a_peers_page_delete_reaches_the_other_window_and_undo_is_per_person() {
        let relay = MemRelay::new();
        let bytes = Arc::new(fixture());
        let mut alice = window(&relay, "alice", &bytes);
        let mut bob = window(&relay, "bob", &bytes);
        settle(&mut [&mut alice, &mut bob], &relay);
        assert!(bob.apply_edit(Edit::DeletePages { pages: vec![1] }));
        settle(&mut [&mut alice, &mut bob], &relay);
        assert_eq!(pages(&alice), 1, "the delete landed in Alice's window");
        assert_eq!(pages(&bob), 1);
        assert!(!alice.command_ready("edit.undo"), "Alice has nothing of hers to undo");
        assert!(bob.command_ready("edit.undo"), "Bob can take his delete back");
    }

    /// Alice comments on a page Bob deletes at the same time: her comment is kept under the
    /// tombstone, her window says so with Restore, and Restore brings the page back for both.
    #[test]
    fn a_comment_racing_a_page_delete_offers_restore_and_restore_brings_the_page_back() {
        let relay = MemRelay::new();
        let bytes = Arc::new(fixture());
        let mut alice = window(&relay, "alice", &bytes);
        let mut bob = window(&relay, "bob", &bytes);
        settle(&mut [&mut alice, &mut bob], &relay);
        let shape = pdfcraft_engine::Shape::Note { at: [20.0, 200.0], icon: pdfcraft_engine::NoteIcon::Comment };
        let style = pdfcraft_engine::Style::default_for(&shape);
        let note = pdfcraft_engine::NewAnnotation { page: 1, style, shape, contents: "mine".into(), author: "alice".into() };
        assert!(alice.apply_edit(Edit::AddAnnotation(note)));
        assert!(bob.apply_edit(Edit::DeletePages { pages: vec![1] }));
        settle(&mut [&mut alice, &mut bob], &relay);
        let i = alice.live_notices().iter().position(|n| n.restore.is_some()).expect("a notice with Restore");
        alice.live_restore(i);
        settle(&mut [&mut alice, &mut bob], &relay);
        assert_eq!(pages(&alice), 2, "the page is back");
        assert_eq!(pages(&bob), 2, "for Bob too");
    }

    /// The page's renewed ticket reaches the hub (its next link) and the blob store.
    #[test]
    fn a_renewed_ticket_reaches_the_hub_and_the_blob_store() {
        type Seen = Arc<std::sync::Mutex<Vec<String>>>;
        struct Recording(Seen);
        impl pdfcraft_live::BlobClient for Recording {
            fn put(&mut self, _: &str, _: Arc<Vec<u8>>) {}
            fn get(&mut self, _: &str) {}
            fn poll(&mut self) -> Vec<pdfcraft_live::BlobDone> {
                Vec::new()
            }
            fn set_ticket(&mut self, ticket: &str) {
                self.0.lock().unwrap().push(ticket.to_owned());
            }
        }
        let relay = MemRelay::new();
        let bytes = Arc::new(fixture());
        let mut app = PdfCraftApp::new();
        app.open_bytes("live.pdf", None, bytes.to_vec()).unwrap();
        let doc = app.views[0].id;
        let mut live = PdfLive::start(relay.connect("alice", "alice", true), ROOM, &mut app.session, doc, "alice", Access::Edit).unwrap();
        let seen = Seen::default();
        live.set_blob_client(Box::new(Recording(Arc::clone(&seen))));
        let mut linked = Linked::new(live, doc, Box::new(String::new));
        linked.renew("t2");
        assert_eq!(*seen.lock().unwrap(), ["t2"]);
        assert_eq!(relay.tokens(linked.live().core().hub()), ["t2"], "the hub's next link uses it");
    }
}
