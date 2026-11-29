//! The hook a desktop live session hangs on the window (lane PF, `pdfcraft --live-session`).
//!
//! The UI knows nothing of the live crate: the desktop app implements [`LiveDesk`] over
//! `pdfcraft-live` and sets [`PdfCraftApp::live_desk`]. The UI then
//! - drives it once per `logic` pass, which also runs while the window is covered;
//! - asks it about every edit to the live document ([`LiveDesk::route`]): page deletes go to the
//!   live session as tombstones, and edits it refuses are not applied, with its reason;
//! - turns Save of the live document into its line ("saved live"), never a file write; Save As
//!   and Export stay local;
//! - shows its status line under the document, and reports it through the control channel,
//!   which also refuses edits while the session is connecting.

use pdfcraft_engine::{DocId, Edit, Session};
use serde_json::Value;

use crate::PdfCraftApp;

/// What becomes of an edit to the live document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LiveRoute {
    /// Apply it as usual; the live session shares it.
    Run,
    /// The live session took it (a page delete); nothing more to do here.
    Taken,
    /// Not taken now, with the reason for the person.
    Refused(String),
}

/// A desktop window's live session, as the UI sees it.
pub trait LiveDesk {
    /// The document shared live.
    fn doc(&self) -> DocId;
    /// Once per `logic` pass: pump the session, show its notices. False when it is over and the
    /// window keeps the document for one person (the hook is then dropped).
    fn frame(&mut self, app: &mut PdfCraftApp) -> bool;
    /// What becomes of `edit` to the live document.
    fn route(&mut self, session: &Session, edit: &Edit) -> LiveRoute;
    /// The status line ("Live · saved HH:MM", "Reconnecting…", "Read-only", …).
    fn status(&self) -> String;
    /// What Save of the live document says (it writes no file: the room saves it).
    fn save_line(&self) -> String;
    /// Why the control channel refuses edits now (connecting), if it does.
    fn edits_held(&self) -> Option<String>;
    /// The live state for the control channel (`ui.inspect`, `ui.state`). Never the ticket.
    fn state(&self) -> Value;
}

impl PdfCraftApp {
    /// The live session's document, when this window has one.
    pub fn live_desk_doc(&self) -> Option<DocId> {
        self.live_desk.as_ref().map(|d| d.doc())
    }

    /// Drives the live session once (from `logic`).
    pub(crate) fn live_desk_frame(&mut self) {
        let Some(mut desk) = self.live_desk.take() else { return };
        let keep = desk.frame(self);
        if keep && self.live_desk.is_none() {
            self.live_desk = Some(desk);
            // The link is pumped from `logic`: ask for one at least this often.
            if let Some(ctx) = &self.ctx {
                ctx.request_repaint_after(std::time::Duration::from_millis(250));
            }
        }
    }

    /// What becomes of `edit` to document `id`: [`LiveRoute::Run`] unless `id` is live.
    pub(crate) fn live_desk_route(&mut self, id: DocId, edit: &Edit) -> LiveRoute {
        match self.live_desk.as_mut() {
            Some(desk) if desk.doc() == id => desk.route(&self.session, edit),
            _ => LiveRoute::Run,
        }
    }

    /// Save of document `id` when it is live: says so and returns true; false otherwise.
    pub(crate) fn live_save(&mut self, id: DocId) -> bool {
        let Some(line) = self.live_desk.as_ref().filter(|d| d.doc() == id).map(|d| d.save_line()) else { return false };
        self.notify(line);
        true
    }

    /// The status line shown under the live document while it is the active one.
    pub(crate) fn live_status_line(&self) -> Option<String> {
        let desk = self.live_desk.as_ref()?;
        let active = self.active.and_then(|i| self.views.get(i)).map(|v| v.id);
        (active == Some(desk.doc())).then(|| desk.status())
    }

    /// Draws the live status line along the bottom of the window.
    pub(crate) fn live_status_bar(&self, ui: &mut egui::Ui) {
        let Some(line) = self.live_status_line() else { return };
        egui::Panel::bottom("live-status").resizable(false).show(ui, |ui| {
            ui.label(crate::i18n::t(&line));
        });
    }
}

/// Whether a command with `needs` changes the document (held while a live session connects).
pub(crate) fn changes_document(needs: pdfcraft_engine::commands::Needs) -> bool {
    use pdfcraft_engine::commands::Needs as N;
    matches!(
        needs,
        N::Assembly
            | N::Modification
            | N::Annotate
            | N::FillForms
            | N::HasComments
            | N::HasFields
            | N::HasRedactions
            | N::Marks(_)
            | N::Security
            | N::ProtectedSecurity
            | N::Undo
            | N::Redo
    )
}

/// Keys that only move around, taken while a live session connects.
pub(crate) fn moves_only(key: egui::Key) -> bool {
    use egui::Key as K;
    matches!(key, K::ArrowUp | K::ArrowDown | K::ArrowLeft | K::ArrowRight | K::Home | K::End | K::PageUp | K::PageDown | K::Tab | K::Escape)
}

/// A live session stand-in: held until joined, refusing what it is told to, recording deletes.
#[cfg(test)]
pub(crate) struct FakeDesk {
    pub doc: DocId,
    pub held: Option<String>,
    pub refuse: Option<String>,
    pub deleted: std::rc::Rc<std::cell::RefCell<Vec<Vec<usize>>>>,
}

#[cfg(test)]
impl LiveDesk for FakeDesk {
    fn doc(&self) -> DocId {
        self.doc
    }
    fn frame(&mut self, _app: &mut PdfCraftApp) -> bool {
        true
    }
    fn route(&mut self, _session: &Session, edit: &Edit) -> LiveRoute {
        if let Some(why) = &self.refuse {
            return LiveRoute::Refused(why.clone());
        }
        match edit {
            Edit::DeletePages { pages } => {
                self.deleted.borrow_mut().push(pages.clone());
                LiveRoute::Taken
            }
            _ => LiveRoute::Run,
        }
    }
    fn status(&self) -> String {
        "Live".into()
    }
    fn save_line(&self) -> String {
        "Live: the server saves this document as you edit".into()
    }
    fn edits_held(&self) -> Option<String> {
        self.held.clone()
    }
    fn state(&self) -> Value {
        serde_json::json!({"status": if self.held.is_some() { "connecting" } else { "live" }})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app_with_desk(refuse: Option<&str>) -> (PdfCraftApp, DocId, std::rc::Rc<std::cell::RefCell<Vec<Vec<usize>>>>) {
        let mut app = PdfCraftApp::new();
        app.open_bytes("live.pdf", None, include_bytes!("../tests/data/form.pdf").to_vec()).unwrap();
        let doc = app.views[0].id;
        let deleted = std::rc::Rc::default();
        app.live_desk = Some(Box::new(FakeDesk { doc, held: None, refuse: refuse.map(str::to_owned), deleted: std::rc::Rc::clone(&deleted) }));
        (app, doc, deleted)
    }

    /// A page delete on the live document goes to the live session (PC: never the engine's own
    /// delete); an edit the session refuses is not applied and says why; Save writes nothing and
    /// says the room saves it.
    #[test]
    fn edits_and_save_of_the_live_document_go_through_the_desk() {
        let (mut app, doc, deleted) = app_with_desk(None);
        let pages = app.session.get(doc).unwrap().info.pages.len();
        assert!(app.apply_edit(Edit::DeletePages { pages: vec![0] }));
        assert_eq!(*deleted.borrow(), [vec![0]]);
        assert_eq!(app.session.get(doc).unwrap().info.pages.len(), pages, "the engine did not delete it itself");
        assert!(app.save_active(crate::SaveTarget::InPlace), "Save of a live document is done at once");
        assert!(app.toast.as_ref().is_some_and(|(t, _)| t.contains("server saves")));
        assert!(app.session.get(doc).unwrap().path.is_none(), "no file was written or chosen");

        let (mut app, doc, _) = app_with_desk(Some("Read-only"));
        let before = app.session.get(doc).unwrap().edit_generation();
        assert!(!app.apply_edit(Edit::RotatePages { pages: vec![0], degrees: 90 }));
        assert_eq!(app.session.get(doc).unwrap().edit_generation(), before);
        assert!(app.toast.as_ref().is_some_and(|(t, _)| t == "Read-only"));
    }

    /// Another document in the same window edits as usual.
    #[test]
    fn other_documents_are_not_routed() {
        let (mut app, _, deleted) = app_with_desk(Some("Read-only"));
        app.open_bytes("other.pdf", None, include_bytes!("../tests/data/form.pdf").to_vec()).unwrap();
        assert!(app.apply_edit(Edit::RotatePages { pages: vec![0], degrees: 90 }));
        assert!(deleted.borrow().is_empty());
    }
}
