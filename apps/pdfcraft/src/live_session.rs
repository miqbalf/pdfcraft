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

use std::path::Path;
use std::time::SystemTime;

use craft_collab::Hub;
use pdfcraft_engine::{DocId, Edit, Session};
use pdfcraft_live::desktop::{self, Desk, DeskEvent, DesktopHub, Monotonic, Runtime, SessionError, SessionFile};
use pdfcraft_live::{Gate, PdfLive};
use pdfcraft_ui_egui::PdfCraftApp;
use pdfcraft_ui_egui::live_desk::{LiveDesk, LiveRoute};
use serde_json::{Value, json};

/// The window's live session. Fields drop in order: the session, then the runtime its links
/// run on.
pub struct DesktopLive<H: Hub = DesktopHub> {
    live: PdfLive<H>,
    desk: Desk,
    file: SessionFile,
    /// The links' runtime (none for a test hub).
    _runtime: Option<Runtime>,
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
    match start(app, session, &file, &relay, doc) {
        Ok(live) => app.live_desk = Some(Box::new(live)),
        Err(why) => {
            desktop::signal_fallback(session, &why);
            app.notify(not_shared_line(&why));
        }
    }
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
    Ok(DesktopLive { live, desk: Desk::new(session, file, Box::new(Monotonic::default())), file: file.clone(), _runtime: Some(runtime) })
}

/// `HH:MM` in local time.
fn hhmm(t: SystemTime) -> String {
    chrono::DateTime::<chrono::Local>::from(t).format("%H:%M").to_string()
}

impl<H: Hub + 'static> LiveDesk for DesktopLive<H> {
    fn doc(&self) -> DocId {
        self.live.doc()
    }

    fn frame(&mut self, app: &mut PdfCraftApp) -> bool {
        if app.session.get(self.live.doc()).is_none() {
            // The tab was closed: leave the room.
            self.live.end(&mut app.session, "closed");
            return false;
        }
        self.live.pump(&mut app.session);
        for notice in self.live.take_notices() {
            app.notify(pdfcraft_ui_egui::i18n::t(&notice.text).to_owned());
        }
        let event = self.desk.tick(&mut self.live, &mut app.session);
        match event {
            Some(DeskEvent::FellBack(why)) => {
                // Nothing was edited (edits wait for the join): the document is the working
                // copy's, and Save now writes it.
                app.notify(not_shared_line(pdfcraft_ui_egui::i18n::t(&why)));
                return false;
            }
            Some(DeskEvent::Restarted) => app.notify(pdfcraft_ui_egui::i18n::t(desktop::RESTARTED_TEXT).to_owned()),
            Some(DeskEvent::NotSaving) => app.notify(pdfcraft_ui_egui::i18n::t(desktop::NOT_SAVING_TEXT).to_owned()),
            Some(DeskEvent::Renewed) | None => {}
        }
        // The room's saver has stored every edit this window made: closing need not ask to save.
        let doc = self.live.doc();
        if self.live.core().saved().is_some() && self.live.core().edits_saved() && app.session.get(doc).is_some_and(|d| d.dirty) {
            app.session.mark_saved_live(doc);
        }
        true
    }

    fn route(&mut self, session: &Session, edit: &Edit) -> LiveRoute {
        if let Some(why) = self.desk.edits_held() {
            return LiveRoute::Refused(why.to_owned());
        }
        if !self.live.editable() {
            return LiveRoute::Refused(self.live.not_editable());
        }
        match self.live.gate(edit) {
            Gate::Refused(why) => return LiveRoute::Refused(why),
            // A page content edit runs in lane PO's queue under its pages' locks, at a later pump.
            Gate::Ordered => {
                return match self.live.run_content(edit.clone()) {
                    Ok(()) => LiveRoute::Taken,
                    Err(why) => LiveRoute::Refused(why),
                };
            }
            _ => {}
        }
        match edit {
            // Through the live tombstones, never the engine's own delete (PC).
            Edit::DeletePages { pages } => {
                self.live.delete_page_numbers(session, pages);
                LiveRoute::Taken
            }
            _ => LiveRoute::Run,
        }
    }

    fn status(&self) -> String {
        self.desk.status(&self.live).line(hhmm)
    }

    fn save_line(&self) -> String {
        self.desk.save_line(&self.live, hhmm)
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
            "doc": self.live.doc().0,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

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
        app.live_desk.is_none() && app.views.len() == 1 && app.session.get(app.views[0].id).is_some_and(|d| d.path.as_deref() == Some(file))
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
        let desk = app.live_desk.as_ref().expect("the session starts");
        assert_eq!(desk.edits_held().as_deref(), Some(desktop::CONTROL_CONNECTING_TEXT));
        assert_eq!(desk.state()["status"], "connecting");
        assert!(!app.apply_edit(Edit::RotatePages { pages: vec![0], degrees: 90 }));
        let before = std::fs::read(&file).unwrap();
        assert!(app.save_active(pdfcraft_ui_egui::SaveTarget::InPlace));
        assert_eq!(std::fs::read(&file).unwrap(), before, "Save wrote the working copy");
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
            app.live_desk = Some(Box::new(DesktopLive { live, desk, file: sf, _runtime: None }));
            let mut s = Session::new();
            let sdoc = s.open("Doc.pdf", None, std::sync::Arc::new(FORM.to_vec()), None).unwrap();
            let uid = craft_live::SERVICE_UID;
            let saver = PdfLive::start(relay.connect(uid, uid, true), ROOM, &mut s, sdoc, uid, pdfcraft_live::Access::Edit).unwrap();
            let mut room = Room { dir, app, saver: (s, sdoc, saver), relay };
            room.pump();
            assert_eq!(room.desk().edits_held(), None, "joined");
            room
        }

        fn desk(&self) -> &dyn LiveDesk {
            self.app.live_desk.as_deref().unwrap()
        }

        /// The window's frames and the saver's pumps until the relay is quiet.
        fn pump(&mut self) {
            for _ in 0..40 {
                let mut d = self.app.live_desk.take().unwrap();
                assert!(d.frame(&mut self.app), "the session ended");
                self.app.live_desk = Some(d);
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
        let mut d = room.app.live_desk.take().unwrap();
        let route = d.route(&room.app.session, &edit);
        assert!(matches!(route, LiveRoute::Taken), "{route:?}");
        assert_eq!(d.state()["content_pending"], true, "queued for its page lock");
        room.app.live_desk = Some(d);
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
}
