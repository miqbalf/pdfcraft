//! `--live-session <file>`: the udinCraft Launcher opened a Nextcloud PDF for live editing. The
//! window joins the room the session file names over the native socket hub, with the file
//! argument (the room's pinned base) as its document, and picks up the launcher's fresh tickets
//! from the same file (`pdfcraft_live::desktop`).
//!
//! When it cannot go live it writes `<session file>.fallback` before the document shows, opens the
//! working copy for one person under its own path (Save writes it, the launcher uploads it) and
//! says so. Later, a relay that refuses the first link or has not joined it within
//! `JOIN_WITHIN` has the same effect: edits wait for the join, so nothing made meanwhile is
//! lost. The ticket is never logged.
//!
//! The window sees the session through the shared [`LiveLink`] hook (lane PI): the same gate,
//! peers, busy pages, "loading page N" placeholders, presence and notices with Restore as the
//! web page, plus the desktop's own Save line ("saved live") and its held edits while it
//! connects. The presence and notice mapping follows the web app's `Linked`
//! (`apps/pdfcraft-web/src/live_link.rs`); an app does not depend on another app's crate.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use craft_collab::Hub;
use pdfcraft_engine::{DocId, Edit};
use pdfcraft_live::desktop::{self, Desk, DeskEvent, DeskStatus, DesktopHub, Monotonic, Runtime, SessionError, SessionFile};
use pdfcraft_live::{CONTENT_IN_PO_TEXT, Gate, NOT_SHARED_TEXT, PdfLive, PdfPos, Peer, Presence, Tomb};
use pdfcraft_ui_egui::craft_share::{self, ShareRoute};
use pdfcraft_ui_egui::live_view::{CommandClass, LiveGate, LiveHere, LiveLine, LiveLink, LiveNotice, LivePeer, LiveStepLine, LiveTick};
use pdfcraft_ui_egui::{PdfCraftApp, ShareLookup};
use serde_json::{Value, json};

/// The window's live session. Fields drop in order: the session, then the runtime its links
/// run on.
pub struct DesktopLive<H: Hub = DesktopHub> {
    live: PdfLive<H>,
    desk: Desk,
    file: SessionFile,
    /// Restore tokens handed to the window, and what they bring back.
    tombs: BTreeMap<u64, Tomb>,
    next_token: u64,
    notices: Vec<LiveNotice>,
    peers: Vec<Peer<PdfPos>>,
    /// Page ids in this window's page order, as of the last frame.
    ids: Vec<String>,
    /// The last place sent, so an unchanged one is not sent again.
    sent: Option<LiveHere>,
    /// The page whose edit mode this window holds (PO's `begin_editing`).
    editing: Option<String>,
    /// The links' runtime (none for a test hub).
    _runtime: Option<Runtime>,
}

/// The `/NM` prefix of a comment made live (`craft-live:<hex>`).
const NM_PREFIX: &str = "craft-live:";

impl<H: Hub> DesktopLive<H> {
    fn new(live: PdfLive<H>, desk: Desk, file: SessionFile, runtime: Option<Runtime>) -> DesktopLive<H> {
        DesktopLive {
            live,
            desk,
            file,
            tombs: BTreeMap::new(),
            next_token: 1,
            notices: Vec::new(),
            peers: Vec::new(),
            ids: Vec::new(),
            sent: None,
            editing: None,
            _runtime: runtime,
        }
    }

    fn page_ids(&self, pages: &[usize]) -> Vec<String> {
        pages.iter().filter_map(|&p| self.ids.get(p).cloned()).collect()
    }
}

/// Opens the launcher's working copy (the first of `files`, removed from it) in `app`: live when
/// the session in `session` starts, otherwise for one person after the fallback signal.
pub fn open(app: &mut PdfCraftApp, session: &str, files: &mut Vec<String>) {
    let session = Path::new(session);
    if files.is_empty() {
        log::warn!("--live-session without a file: opened nothing live");
        desktop::signal_fallback(session, &SessionError::Missing("file").to_string());
        return;
    }
    let working = files.remove(0);
    // Share for the working copy opens its file on Nextcloud, live or not.
    let other = std::mem::replace(&mut app.share_lookup, Box::new(|_| ShareRoute::None));
    app.share_lookup = share_lookup(&working, session, other);
    let name = Path::new(&working).file_name().map_or_else(|| working.clone(), |n| n.to_string_lossy().into_owned());
    let bytes = match std::fs::read(&working) {
        Ok(b) => b,
        Err(e) => {
            log::warn!("live editing did not start: the working copy could not be read: {e}");
            desktop::signal_fallback(session, desktop::UNREADABLE_TEXT);
            app.open_path(&working);
            return;
        }
    };
    let prepared = desktop::read(session).and_then(|s| {
        s.check_base(&bytes)?;
        let relay = s.relay_endpoint()?;
        Ok((s, relay))
    });
    // Before the document shows, so the launcher uploads every save.
    let (file, relay) = match prepared {
        Ok(p) => p,
        Err(e) => return one_person(app, session, &name, &working, bytes, &e.to_string()),
    };
    if let Err(e) = app.open_bytes(&name, Some(working.clone()), bytes.clone()) {
        app.notify(e);
        return;
    }
    let Some(doc) = app.active.and_then(|i| app.views.get(i)).map(|v| v.id) else { return };
    // Comments are by the Nextcloud user the ticket names, as on the web (PX).
    if let Some(author) = file.author() {
        app.set_session_author(&author);
    }
    match start(app, session, &file, &relay, doc) {
        Ok(live) => app.live_link = Some(Box::new(live)),
        Err(why) => {
            desktop::signal_fallback(session, &why);
            app.notify(not_shared_line(&why));
        }
    }
}

/// Share's lookup with the launcher's working copy in front of `other`: the copy at `working`
/// shares the Nextcloud file the session file names ([`craft_share::live_route`]); any other path,
/// or a session that names no usable file, goes to `other` (the desktop client's lookup).
pub fn share_lookup(working: &str, session: &Path, other: ShareLookup) -> ShareLookup {
    let working = PathBuf::from(working);
    let session = session.to_path_buf();
    Box::new(move |path| {
        if path == working
            && let Some(route) = craft_share::live_route(&session)
        {
            return route;
        }
        other(path)
    })
}

/// Opens the working copy for one person after the fallback signal, and says why.
fn one_person(app: &mut PdfCraftApp, session: &Path, name: &str, working: &str, bytes: Vec<u8>, why: &str) {
    log::warn!("live editing did not start: {why}");
    desktop::signal_fallback(session, why);
    if let Err(e) = app.open_bytes(name, Some(working.to_owned()), bytes) {
        app.notify(e);
        return;
    }
    app.notify(not_shared_line(why));
}

fn not_shared_line(why: &str) -> String {
    pdfcraft_ui_egui::i18n::t(desktop::NOT_SHARED_TEXT).replace("{why}", why)
}

/// Joins the room for document `doc` (already open, the room's base).
fn start(app: &mut PdfCraftApp, session: &Path, file: &SessionFile, relay: &str, doc: DocId) -> Result<DesktopLive, String> {
    let runtime = Runtime::new().map_err(|e| e.to_string())?;
    let hub = desktop::connect(&runtime, file, relay);
    let uid = file.uid().unwrap_or_else(|| "user".to_owned());
    let mut live = PdfLive::start(hub, &file.doc(), &mut app.session, doc, &uid, file.access()).map_err(|e| e.to_string())?;
    // Page packages too large to travel inline (lane PO); the desk hands it renewed tickets.
    if let Some(blobs) = desktop::blob_client(file) {
        live.set_blob_client(Box::new(blobs));
    }
    log::info!("live: joining room {} for file {:?}", file.room, file.file_id);
    if !file.saver {
        app.notify(pdfcraft_ui_egui::i18n::t(desktop::NOT_SAVING_TEXT).to_owned());
    }
    Ok(DesktopLive::new(live, Desk::new(session, file, Box::new(Monotonic::default())), file.clone(), Some(runtime)))
}

/// `HH:MM` in local time.
fn hhmm(t: SystemTime) -> String {
    chrono::DateTime::<chrono::Local>::from(t).format("%H:%M").to_string()
}

impl<H: Hub + 'static> LiveLink for DesktopLive<H> {
    fn doc(&self) -> Option<DocId> {
        Some(self.live.doc())
    }

    fn frame(&mut self, app: &mut PdfCraftApp) -> LiveTick {
        let doc = self.live.doc();
        if app.session.get(doc).is_none() {
            // The tab was closed: leave the room.
            self.live.end(&mut app.session, "closed");
            return LiveTick { keep: false, changed: true };
        }
        let status_before = self.desk.status(&self.live);
        let peers = self.live.pump(&mut app.session);
        let mut changed = peers.len() != self.peers.len() || peers.iter().zip(&self.peers).any(|(a, b)| a.id != b.id || a.caret != b.caret);
        self.peers = peers;
        // The order alone, every frame: no copy of the shared document (FX3).
        self.ids = self.live.page_order();
        for n in self.live.take_notices() {
            let restore = n.restore.map(|t| {
                let token = self.next_token;
                self.next_token += 1;
                self.tombs.insert(token, t);
                token
            });
            self.notices.push(LiveNotice { text: n.text, restore });
        }
        match self.desk.tick(&mut self.live, &mut app.session) {
            Some(DeskEvent::FellBack(why)) => {
                // Nothing was edited (edits wait for the join): the document is the working
                // copy's, and Save now writes it.
                app.notify(not_shared_line(pdfcraft_ui_egui::i18n::t(&why)));
                return LiveTick { keep: false, changed: true };
            }
            Some(DeskEvent::Restarted) => app.notify(pdfcraft_ui_egui::i18n::t(desktop::RESTARTED_TEXT).to_owned()),
            // The window stays on the room, read-only; its status line says the same.
            Some(DeskEvent::NewerBuild) => app.notify(pdfcraft_ui_egui::i18n::t(desktop::NEWER_BUILD_TEXT).to_owned()),
            Some(DeskEvent::NotSaving) => app.notify(pdfcraft_ui_egui::i18n::t(desktop::NOT_SAVING_TEXT).to_owned()),
            Some(DeskEvent::Renewed) | None => {}
        }
        // The room's saver has stored every edit this window made: closing need not ask to save.
        if self.live.core().saved().is_some() && self.live.core().edits_saved() && app.session.get(doc).is_some_and(|d| d.dirty) {
            app.session.mark_saved_live(doc);
        }
        // A step ended live editing here (protection changed, a change that does not load).
        if let Some(why) = self.live.step_ended().map(str::to_owned) {
            self.live.end(&mut app.session, "step");
            app.left_live(self.live.doc());
            app.notify(pdfcraft_ui_egui::i18n::t(&why).to_owned());
            return LiveTick { keep: false, changed: true };
        }
        changed |= self.desk.status(&self.live) != status_before;
        LiveTick { keep: true, changed }
    }

    fn gate(&self, edit: &Edit) -> LiveGate {
        if let Some(why) = self.desk.edits_held() {
            return LiveGate::Refused(why.to_owned());
        }
        if !self.live.editable() {
            return LiveGate::Refused(self.live.not_editable());
        }
        match self.live.gate(edit) {
            Gate::Free => LiveGate::Free,
            // A page content edit runs in lane PO's queue under its pages' locks, at a later pump.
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
        if let Some(why) = self.desk.edits_held() {
            return Some(why.to_owned());
        }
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

    /// Through the live tombstones, never the engine's own delete (PC).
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
        match self.desk.status(&self.live) {
            // A signed file is never edited live: the worker refuses it, so it never joins.
            DeskStatus::Connecting | DeskStatus::ReadOnly if self.live.signed() => {
                LiveLine::Ended(pdfcraft_live::gate::SIGNED_NOT_LIVE_TEXT.to_owned())
            }
            DeskStatus::Connecting => LiveLine::Connecting,
            DeskStatus::Live { saved_at } => LiveLine::Live { saved: saved_at.map(hhmm) },
            DeskStatus::Reconnecting => LiveLine::Reconnecting,
            DeskStatus::ReadOnly => LiveLine::ReadOnly,
            DeskStatus::NotSaving => LiveLine::Note(desktop::NOT_SAVING_TEXT.to_owned()),
            DeskStatus::Ended(why) => LiveLine::Ended(why),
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
                    let v: Vec<f64> = r.iter().filter_map(Value::as_f64).collect();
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
                    log::info!("live: edit mode not held: {why}");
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

    fn save_line(&self) -> Option<String> {
        Some(self.desk.save_line(&self.live, hhmm))
    }

    fn edits_held(&self) -> Option<String> {
        self.desk.edits_held().map(str::to_owned)
    }

    fn state(&self) -> Value {
        let status = self.desk.status(&self.live);
        json!({
            "status": status.name(),
            "line": status.line(hhmm),
            "joined": self.desk.joined(),
            "editable": self.live.editable(),
            "read_only": self.file.access() == pdfcraft_live::Access::Read,
            "room": self.file.room,
            "saver": self.file.saver,
            "content_pending": self.live.content_pending(),
            "loading_pages": self.live.loading_pages().len(),
            "busy_pages": self.busy_pages().len(),
            "peers": self.peers.len(),
            "doc": self.live.doc().0,
        })
    }
}

#[cfg(test)]
mod tests {
    use pdfcraft_engine::Session;

    use super::*;

    const FORM: &[u8] = include_bytes!("../../../crates/ui-egui/tests/data/form.pdf");

    /// A folder of its own with a working copy and a session file naming `sha` (or the copy's).
    fn setup(name: &str, v: u64, sha: Option<[u8; 32]>) -> (PathBuf, String, String) {
        let dir = std::env::temp_dir().join(format!("pdf-live-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("Doc.pdf");
        std::fs::write(&file, FORM).unwrap();
        let hex: String = sha.unwrap_or_else(|| desktop::base_sha256(FORM)).iter().map(|b| format!("{b:02x}")).collect();
        // Nothing listens on port 9 here: the relay is never reached.
        let session = json!({"v": v, "server": "http://127.0.0.1:9", "ticket": "e30.sig", "relayUrl": "/craft",
            "room": "inst:7:1", "base": {"sha256": hex}});
        let path = dir.join("s.json");
        std::fs::write(&path, serde_json::to_vec(&session).unwrap()).unwrap();
        (dir, path.to_string_lossy().into_owned(), file.to_string_lossy().into_owned())
    }

    fn reason(session: &str) -> Option<String> {
        let bytes = std::fs::read(desktop::fallback_path(Path::new(session))).ok()?;
        let v: Value = serde_json::from_slice(&bytes).ok()?;
        v["reason"].as_str().map(str::to_owned)
    }

    /// The working copy is open under its own path, so Save writes it for the launcher to upload.
    fn edits_the_working_copy(app: &PdfCraftApp, file: &str) -> bool {
        app.live_link.is_none() && app.views.len() == 1 && app.session.get(app.views[0].id).is_some_and(|d| d.path.as_deref() == Some(file))
    }

    #[test]
    fn a_working_copy_that_is_not_the_rooms_base_falls_back_before_the_file_shows() {
        let (dir, session, file) = setup("mismatch", 1, Some([7; 32]));
        let mut app = PdfCraftApp::new();
        let mut files = vec![file.clone(), "other.pdf".to_owned()];
        open(&mut app, &session, &mut files);
        assert_eq!(files, ["other.pdf".to_owned()], "the working copy is opened here, the rest by the caller");
        assert_eq!(reason(&session).as_deref(), Some(desktop::BASE_CHANGED_TEXT));
        assert!(edits_the_working_copy(&app, &file));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unknown_session_version_falls_back() {
        let (dir, session, file) = setup("version", 2, None);
        let mut app = PdfCraftApp::new();
        open(&mut app, &session, &mut vec![file.clone()]);
        assert_eq!(reason(&session).as_deref(), Some(desktop::NEWER_SESSION_TEXT));
        assert!(edits_the_working_copy(&app, &file));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The base matches: the window is live-connecting, edits wait for the join, and Save
    /// writes no file.
    #[test]
    fn a_matching_base_starts_the_session_and_holds_edits_until_the_join() {
        let (dir, session, file) = setup("start", 1, None);
        let mut app = PdfCraftApp::new();
        open(&mut app, &session, &mut vec![file.clone()]);
        assert_eq!(reason(&session), None);
        let desk = app.live_link.as_ref().expect("the session starts");
        assert_eq!(desk.edits_held().as_deref(), Some(desktop::CONTROL_CONNECTING_TEXT));
        assert_eq!(desk.state()["status"], "connecting");
        assert!(!app.apply_edit(Edit::RotatePages { pages: vec![0], degrees: 90 }));
        let before = std::fs::read(&file).unwrap();
        assert!(app.save_active(pdfcraft_ui_egui::SaveTarget::InPlace));
        assert_eq!(std::fs::read(&file).unwrap(), before, "Save wrote the working copy");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The relay refuses the join because the room edits with another build: the window stays on
    /// the room, read-only, never tells the launcher to upload, and Save writes no file.
    #[test]
    fn a_room_of_another_build_keeps_the_window_on_the_room_and_save_writes_nothing() {
        use craft_live::testing::{MemRelay, ROOM};
        let (dir, session, file) = setup("schema", 1, None);
        let sf = desktop::read(Path::new(&session)).unwrap();
        let relay = MemRelay::new();
        let mut app = PdfCraftApp::new();
        app.open_bytes("Doc.pdf", Some(file.clone()), FORM.to_vec()).unwrap();
        let doc = app.views[0].id;
        let hub = relay.connect("ann", "Ann", true);
        let live = PdfLive::start(hub.clone(), ROOM, &mut app.session, doc, "ann", pdfcraft_live::Access::Edit).unwrap();
        let desk = Desk::new(Path::new(&session), &sf, Box::new(Monotonic::default()));
        app.live_link = Some(Box::new(DesktopLive::new(live, desk, sf, None)));
        relay.drop_link(&hub);
        relay.refuse(&hub, craft_collab::REFUSED_SCHEMA, "this file is being edited live by another app or version (pdfcraft/1_x9)");
        relay.drop_link_after_read(&hub);
        for _ in 0..5 {
            app.live_link_frame();
        }
        assert_eq!(reason(&session), None, "the launcher is never told to upload the copy");
        let state = app.live_link.as_ref().expect("the window stays on the room").state();
        assert_eq!(state["line"], desktop::NEWER_BUILD_TEXT, "the status line says what to do");
        assert_eq!(state["editable"], false);
        assert!(!app.apply_edit(Edit::RotatePages { pages: vec![0], degrees: 90 }), "no edits");
        let before = std::fs::read(&file).unwrap();
        assert!(app.save_active(pdfcraft_ui_egui::SaveTarget::InPlace));
        assert_eq!(std::fs::read(&file).unwrap(), before, "Save wrote nothing over the working copy");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A window in a room of the in-memory relay, beside the room's saver, both joined.
    struct Room {
        dir: PathBuf,
        app: PdfCraftApp,
        saver: (Session, DocId, PdfLive<craft_live::testing::MemHub>),
        relay: craft_live::testing::MemRelay,
    }

    impl Room {
        fn new(name: &str) -> Room {
            use craft_live::testing::{MemRelay, ROOM};
            let (dir, session, file) = setup(name, 1, None);
            let sf = desktop::read(Path::new(&session)).unwrap();
            let relay = MemRelay::new();
            let mut app = PdfCraftApp::new();
            app.open_bytes("Doc.pdf", Some(file), FORM.to_vec()).unwrap();
            let doc = app.views[0].id;
            let live = PdfLive::start(relay.connect("ann", "Ann", true), ROOM, &mut app.session, doc, "ann", pdfcraft_live::Access::Edit).unwrap();
            let desk = Desk::new(Path::new(&session), &sf, Box::new(Monotonic::default()));
            app.live_link = Some(Box::new(DesktopLive::new(live, desk, sf, None)));
            let mut s = Session::new();
            let sdoc = s.open("Doc.pdf", None, std::sync::Arc::new(FORM.to_vec()), None).unwrap();
            let uid = craft_live::SERVICE_UID;
            let saver = PdfLive::start(relay.connect(uid, uid, true), ROOM, &mut s, sdoc, uid, pdfcraft_live::Access::Edit).unwrap();
            let mut room = Room { dir, app, saver: (s, sdoc, saver), relay };
            room.pump();
            assert_eq!(room.desk().edits_held(), None, "joined");
            room
        }

        fn desk(&self) -> &dyn LiveLink {
            self.app.live_link.as_deref().unwrap()
        }

        /// The window's frames and the saver's pumps until the relay is quiet.
        fn pump(&mut self) {
            for _ in 0..40 {
                self.app.live_link_frame();
                assert!(self.app.live_link.is_some(), "the session ended");
                let (s, _, live) = &mut self.saver;
                live.pump(s);
            }
        }

        fn dirty(&self) -> bool {
            self.app.session.get(self.app.views[0].id).unwrap().dirty
        }
    }

    impl Drop for Room {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// A page content edit is ordered (lane PO): the desk hands it to `run_content` and the
    /// engine does not run it on its own.
    #[test]
    fn a_page_content_edit_goes_to_the_ordered_queue() {
        let mut room = Room::new("ordered");
        let edit = Edit::EditTextLine { page: 0, line: 0, text: "x".into() };
        assert_eq!(pdfcraft_live::gate(&edit), Gate::Ordered);
        let generation = room.app.session.get(room.app.views[0].id).unwrap().edit_generation();
        assert!(room.app.apply_edit(edit), "taken by the live session");
        assert_eq!(room.desk().state()["content_pending"], true, "queued for its page lock");
        assert_eq!(room.app.session.get(room.app.views[0].id).unwrap().edit_generation(), generation, "the engine did not run it unlocked");
    }

    /// Another editor holds page 1 (a text box open there): the desktop window greys that page's
    /// content commands, as the web window does (one shared `LiveLink`); comments stay on.
    #[test]
    fn a_peers_page_lock_greys_the_page_on_the_desktop() {
        use craft_live::testing::ROOM;
        let mut room = Room::new("busy");
        let mut s = Session::new();
        let bdoc = s.open("Doc.pdf", None, std::sync::Arc::new(FORM.to_vec()), None).unwrap();
        let mut bob = PdfLive::start(room.relay.connect("bob", "Bob", true), ROOM, &mut s, bdoc, "bob", pdfcraft_live::Access::Edit).unwrap();
        for _ in 0..10 {
            bob.pump(&mut s);
            room.pump();
        }
        assert!(room.app.command_ready("edit.edit_text"), "page 1 is free");
        let first = bob.shared().page_order()[0].clone();
        bob.begin_editing(&first).expect("Bob asks for page 1");
        for _ in 0..10 {
            bob.pump(&mut s);
            room.pump();
        }
        assert!(bob.editing().is_some_and(|e| e.held), "Bob holds page 1");
        assert!(!room.app.command_ready("edit.edit_text"), "page 1 is Bob's: its content commands are greyed");
        assert!(room.app.command_ready("comment.note"), "comments stay on");
    }

    /// Once the room's saver has stored this window's edit, the document is not dirty: closing
    /// does not ask to save. A newer edit makes it dirty again.
    #[test]
    fn a_save_by_the_rooms_saver_clears_the_dirty_flag() {
        use pdfcraft_engine::{NewAnnotation, NoteIcon, Shape, Style};
        let mut room = Room::new("dirty");
        let note = |text: &str| {
            let shape = Shape::Note { at: [40.0, 200.0], icon: NoteIcon::Comment };
            Edit::AddAnnotation(NewAnnotation { page: 0, style: Style::default_for(&shape), shape, contents: text.into(), author: "Ann".into() })
        };
        assert!(room.app.apply_edit(note("one")));
        room.pump();
        assert!(room.dirty(), "not saved yet");
        let seq = room.relay.seq();
        room.saver.2.core_mut().announce_saved(seq, "e1").unwrap();
        room.pump();
        assert!(!room.dirty(), "the saver stored it");
        assert!(room.app.apply_edit(note("two")));
        assert!(room.dirty(), "a newer edit is not saved yet");
    }

    /// The session file `setup` wrote, with the Nextcloud file the launcher opened.
    fn name_the_file(session: &str, file_id: u64, path: &str) {
        let mut v: Value = serde_json::from_slice(&std::fs::read(session).unwrap()).unwrap();
        v["fileId"] = json!(file_id);
        v["path"] = json!(path);
        std::fs::write(session, serde_json::to_vec(&v).unwrap()).unwrap();
    }

    /// A Nextcloud desktop client syncing `/synced/`, as `craft_share::desktop_route` would see it.
    fn synced(path: &Path) -> ShareRoute {
        match path.strip_prefix("/synced") {
            Ok(rest) => ShareRoute::NextcloudDesktop {
                server: "https://cloud.example.test".into(),
                user: "alice".into(),
                remote_path: format!("/{}", rest.to_string_lossy()),
            },
            Err(_) => ShareRoute::None,
        }
    }

    /// Share for the launcher's working copy opens that file's sharing on its Nextcloud, whether
    /// the session started or fell back to one person; another document keeps the desktop lookup.
    #[test]
    fn share_opens_the_launchers_file_on_its_nextcloud() {
        for (name, sha) in [("share-live", None), ("share-one", Some([7; 32]))] {
            let (dir, session, file) = setup(name, 1, sha);
            name_the_file(&session, 42, "/Reports/Doc.pdf");
            let mut app = PdfCraftApp::new();
            app.share_lookup = Box::new(synced);
            open(&mut app, &session, &mut vec![file.clone()]);
            app.share_active();
            let expected = craft_share::file_sharing_url("http://127.0.0.1:9", 42, "/Reports/Doc.pdf");
            assert_eq!(app.last_opened_url.as_deref(), Some(expected.as_str()), "{name}");
            app.live_link = None;
            app.open_bytes("q3.pdf", Some("/synced/q3.pdf".into()), FORM.to_vec()).unwrap();
            app.share_active();
            let expected = craft_share::sharing_url("https://cloud.example.test", "/q3.pdf");
            assert_eq!(app.last_opened_url.as_deref(), Some(expected.as_str()), "{name}: another document");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A session that names no file leaves the working copy to the desktop lookup: outside a
    /// synced folder, "No Nextcloud connected", as before.
    #[test]
    fn a_session_without_a_file_shares_the_working_copy_as_before() {
        let (dir, session, file) = setup("share-none", 1, Some([7; 32]));
        let mut app = PdfCraftApp::new();
        app.share_lookup = Box::new(synced);
        open(&mut app, &session, &mut vec![file.clone()]);
        app.share_active();
        assert_eq!(app.last_opened_url, None);
        assert_eq!(app.toast.as_ref().map(|t| t.0.as_str()), Some(craft_share::NO_NEXTCLOUD));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
