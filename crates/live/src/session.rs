//! [`PdfLive`]: one PDF edited live, as a host (web, desktop, the worker) drives it.
//!
//! The host owns the engine [`Session`] and passes it to each call. Starting binds the engine's
//! edit observer and live undo hook to the document; [`PdfLive::end`] unbinds them. Each frame
//! the host calls [`PdfLive::pump`], draws the peers it returns and shows
//! [`PdfLive::take_notices`].

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use craft_collab::Hub;
pub use craft_live::{Access, LiveStatus, Peer};
use craft_live::{EditQueue, LiveEditing};
use pdfcraft_engine::{DocId, Edit, Edited, Label, LiveUndoHook, Session};
use serde_json::Value;

pub use crate::app::EDIT_TOO_LARGE_TEXT;
use crate::app::{Mapping, PdfApp};
use crate::doc::PdfDoc;
use crate::gate::{Gate, SIGNED_TEXT, gate};
use crate::kind::{Local, Pdf, PdfEdit, PdfPos};
use crate::presence::Presence;
use crate::read::snapshot;
use crate::schema::{MAX_SEED_BYTES, Snapshot};
use crate::tomb::{Notice, Tomb};

/// Why a live session did not start.
#[derive(Debug)]
#[non_exhaustive]
pub enum LiveFail {
    /// The document is not open in the session, or is read-only there.
    NotOpen,
    /// The file's shared state is larger than [`MAX_SEED_BYTES`] (its size in bytes).
    TooLarge(usize),
    /// The shared document could not be made.
    Replica(String),
}

impl fmt::Display for LiveFail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LiveFail::NotOpen => f.write_str("the document is not open for editing"),
            LiveFail::TooLarge(n) => write!(f, "the document's shared state is too large to edit live ({n} bytes)"),
            LiveFail::Replica(e) => write!(f, "the shared document could not be made: {e}"),
        }
    }
}

impl std::error::Error for LiveFail {}

/// The engine's live undo hook: Undo and Redo go to the queue, mapped at the next flush. It holds
/// this person's steps as of the last pump, and moves a label from one stack to the other on each
/// press, so several presses before the next pump take as many steps.
struct UndoHook {
    queue: EditQueue<PdfEdit>,
    undo: Vec<Label>,
    redo: Vec<Label>,
    /// Set on each press: the host reinstalls the hook from the mapping at the next pump.
    pressed: Arc<AtomicBool>,
}

impl LiveUndoHook for UndoHook {
    fn step(&mut self, redo: bool) -> Option<Label> {
        let label = if redo { self.redo.pop() } else { self.undo.pop() }?;
        if redo {
            self.undo.push(label.clone())
        } else {
            self.redo.push(label.clone())
        }
        self.queue.push(if redo { PdfEdit::Redo } else { PdfEdit::Undo });
        self.pressed.store(true, Ordering::Relaxed);
        Some(label)
    }

    fn next(&self, redo: bool) -> Option<&Label> {
        if redo { self.redo.last() } else { self.undo.last() }
    }
}

/// The clock lane PO's locks and the link's carets run on, in milliseconds.
pub(crate) type Clock = Arc<Mutex<Box<dyn FnMut() -> f64 + Send>>>;

fn default_clock() -> Clock {
    #[cfg(not(target_arch = "wasm32"))]
    let clock: Box<dyn FnMut() -> f64 + Send> = {
        let start = std::time::Instant::now();
        Box::new(move || start.elapsed().as_secs_f64() * 1000.0)
    };
    #[cfg(target_arch = "wasm32")]
    let clock: Box<dyn FnMut() -> f64 + Send> = Box::new(js_sys::Date::now);
    Arc::new(Mutex::new(clock))
}

/// One PDF edited live.
pub struct PdfLive<H: Hub> {
    pub(crate) core: LiveEditing<H, Pdf>,
    pub(crate) map: Mapping,
    /// Page content (lane PO).
    pub(crate) content: crate::content::ContentState,
    pub(crate) clock: Clock,
    /// The label stacks the installed undo hook started from.
    labels: (Vec<Label>, Vec<Label>),
    /// The installed hook took a press since.
    pressed: Arc<AtomicBool>,
    /// Whole-document steps (lane P1).
    pub(crate) steps: crate::docstep::DocSteps,
}

impl<H: Hub> PdfLive<H> {
    /// Start live editing of document `doc` of `session` on `hub` in `room`, as user `uid` with
    /// the ticket's `access`. The replica is seeded from the document as opened (every peer
    /// seeds the same pinned file). A signed file is read-only while live.
    pub fn start(hub: H, room: &str, session: &mut Session, doc: DocId, uid: &str, access: Access) -> Result<PdfLive<H>, LiveFail> {
        let signed = session.get(doc).ok_or(LiveFail::NotOpen)?.is_signed();
        let seed = snapshot(session.live_cos(doc).ok_or(LiveFail::NotOpen)?);
        let access = if signed { Access::Read } else { access };
        let core: LiveEditing<H, Pdf> = LiveEditing::start(hub, room, &seed, access).map_err(|e| LiveFail::Replica(e.to_string()))?;
        let size = core.live().doc().ok_or_else(|| LiveFail::Replica("the shared document was not seeded".into()))?.state_bytes();
        if size > MAX_SEED_BYTES {
            return Err(LiveFail::TooLarge(size));
        }
        let mut map = Mapping::new(doc, uid, signed);
        map.order = seed.page_order();
        let mut live = PdfLive {
            core,
            map,
            content: crate::content::ContentState::default(),
            clock: default_clock(),
            labels: (Vec::new(), Vec::new()),
            pressed: Arc::new(AtomicBool::new(false)),
            steps: crate::docstep::DocSteps::default(),
        };
        if let Some(cos) = session.live_cos(doc) {
            live.steps.start(cos.bytes().clone());
        }
        live.install_observer(session);
        live.install_hook(session);
        // The engine is brought in line with the replica (ids as the room sees them).
        if let Some(replica) = live.core.live().doc() {
            let mut app = PdfApp { session, map: &mut live.map };
            if let Err(e) = craft_live::LiveApp::resync(&mut app, replica) {
                log::warn!("pdfcraft-live: the first resync failed: {e}");
            }
        }
        Ok(live)
    }

    /// Bind the engine's edit observer: each local edit goes to the queue.
    pub(crate) fn install_observer(&mut self, session: &mut Session) {
        let queue = self.core.queue();
        session.set_edit_observer(
            self.map.doc,
            Some(Box::new(move |ed: &Edited<'_>| {
                queue.push(PdfEdit::Edited(Box::new(Local {
                    before: ed.before.clone(),
                    after: ed.after.clone(),
                    edit: ed.edit.clone(),
                    scope: ed.scope,
                })));
            })),
        );
    }

    fn install_hook(&mut self, session: &mut Session) {
        let labels = (self.map.undo.labels(false), self.map.undo.labels(true));
        self.pressed = Arc::new(AtomicBool::new(false));
        let hook = UndoHook { queue: self.core.queue(), undo: labels.0.clone(), redo: labels.1.clone(), pressed: self.pressed.clone() };
        session.set_live_undo_hook(self.map.doc, Some(Box::new(hook)));
        self.labels = labels;
    }

    /// Reinstall the undo hook when the steps changed or it took a press (its `next` lends a
    /// label, so it holds its own copy).
    fn refresh_hook(&mut self, session: &mut Session) {
        let now = (self.map.undo.labels(false), self.map.undo.labels(true));
        if self.pressed.load(Ordering::Relaxed) || now != self.labels || !session.has_live_undo_hook(self.map.doc) {
            self.install_hook(session);
        }
    }

    /// One frame: share local edits, take in the other editors' edits and carets. Returns who
    /// else is here.
    pub fn pump(&mut self, session: &mut Session) -> Vec<Peer<PdfPos>> {
        self.queue_echo();
        let peers = {
            let mut app = PdfApp { session, map: &mut self.map };
            self.core.pump(&mut app)
        };
        for p in &peers {
            self.map.tombs.names.insert(craft_live::uid_of(&p.id).to_owned(), p.display.clone());
        }
        // Page content first: a step drained in this pump runs on every page as the room has
        // it (C1).
        self.content_step(session);
        self.doc_step(session);
        self.refresh_hook(session);
        peers
    }

    /// Share the local edits made since the last call, now.
    pub fn flush(&mut self, session: &mut Session) {
        self.queue_echo();
        {
            let mut app = PdfApp { session, map: &mut self.map };
            self.core.flush(&mut app);
        }
        self.refresh_hook(session);
    }

    /// Rebuild the engine's shared part from the replica (no undo step).
    pub fn resync(&mut self, session: &mut Session) {
        let Some(replica) = self.core.live().doc() else { return };
        let mut app = PdfApp { session, map: &mut self.map };
        if let Err(e) = craft_live::LiveApp::resync(&mut app, replica) {
            log::warn!("pdfcraft-live: a resync failed: {e}");
        }
    }

    fn queue_echo(&mut self) {
        let echo = std::mem::take(&mut self.map.echo);
        if !echo.is_empty() {
            self.core.queue().push(PdfEdit::Echo(echo));
        }
    }

    /// Whether `edit` may run while live; a refusal carries the reason to show on the greyed
    /// command. Signed files refuse every edit. [`Gate::Ordered`]: run it with
    /// [`PdfLive::run_content`]; it is refused while another editor holds one of its pages
    /// ("Bob is editing page 3").
    #[must_use]
    pub fn gate(&self, edit: &Edit) -> Gate {
        if self.map.signed {
            return Gate::Refused(SIGNED_TEXT.to_owned());
        }
        if self.base_loading() {
            return Gate::Refused(crate::docstep::LOADING_HOLD.to_owned());
        }
        match gate(edit) {
            Gate::Ordered => self.content_gate(edit),
            Gate::Step { kind } => match self.step_refusal(edit) {
                Some(why) => Gate::Refused(why),
                None => Gate::Step { kind },
            },
            g => g,
        }
    }

    /// Notices since the last call: the link's lines, then the mapping's (with Restore where
    /// they are about a deleted item).
    pub fn take_notices(&mut self) -> Vec<Notice> {
        let mut out: Vec<Notice> = self.core.take_notices().into_iter().map(|text| Notice { text, restore: None }).collect();
        out.append(&mut self.map.notices);
        out
    }

    /// When page `id` is deleted in the shared document: the notice, with Restore, for a comment
    /// still being written on it (PX F6: it is not posted elsewhere). `None` when it is not
    /// deleted.
    #[must_use]
    pub fn page_deleted(&self, id: &str) -> Option<Notice> {
        let snap = self.replica()?.view();
        if !snap.is_deleted(crate::schema::RootName::Pages, id) {
            return None;
        }
        let by = snap.pages.get(id).and_then(|e| e.get(crate::schema::DEL_BY)).and_then(Value::as_str).unwrap_or("");
        let n = snap.all_pages_in_order().iter().position(|p| p == id).map_or(0, |i| i + 1);
        let text = crate::tomb::draft_page_deleted_text(&self.map.tombs.name(by), n);
        Some(Notice { text, restore: Some(Tomb { root: crate::schema::RootName::Pages, id: id.to_owned() }) })
    }

    /// Bring back a deleted item (one undo step), shared at the next flush.
    pub fn restore(&mut self, tomb: Tomb) {
        self.core.queue().push(PdfEdit::Restore(tomb));
    }

    /// Delete pages by id, as tombstones (one undo step), shared at the next flush.
    pub fn delete_pages(&mut self, ids: Vec<String>) {
        self.core.queue().push(PdfEdit::DeletePages(ids));
    }

    /// Delete the pages at 0-based `pages` of the engine's document, by their live ids, as
    /// [`PdfLive::delete_pages`] does. Numbers past the end are left out.
    pub fn delete_page_numbers(&mut self, session: &Session, pages: &[usize]) {
        let Some(cos) = session.live_cos(self.map.doc) else { return };
        let refs = crate::read::page_refs(cos);
        let ids: Vec<String> = pages.iter().filter_map(|p| refs.get(*p).map(|(_, id)| id.clone())).collect();
        if !ids.is_empty() {
            self.delete_pages(ids);
        }
    }

    /// The document this session shares.
    #[must_use]
    pub fn doc(&self) -> DocId {
        self.map.doc
    }

    /// Tell the others where this editor is (held to five a second).
    pub fn send_presence(&mut self, presence: &Presence) {
        self.core.send_presence(presence.to_payload());
    }

    #[must_use]
    pub fn can_undo(&self) -> bool {
        self.map.undo.can(false)
    }

    #[must_use]
    pub fn can_redo(&self) -> bool {
        self.map.undo.can(true)
    }

    #[must_use]
    pub fn status(&self) -> &LiveStatus {
        self.core.status()
    }

    /// Whether lock-free edits are taken now; [`PdfLive::not_editable`] says why not.
    #[must_use]
    pub fn editable(&self) -> bool {
        !self.map.signed && !self.base_loading() && self.core.editable()
    }

    #[must_use]
    pub fn not_editable(&self) -> String {
        if self.map.signed {
            SIGNED_TEXT.to_owned()
        } else if self.base_loading() {
            crate::docstep::LOADING_HOLD.to_owned()
        } else {
            self.core.not_editable()
        }
    }

    /// The shared document; `None` only while the link holds none (it was given up).
    #[must_use]
    pub fn replica(&self) -> Option<&PdfDoc> {
        self.core.live().doc()
    }

    /// The shared state as a [`Snapshot`] (empty while there is no shared document). A copy: a
    /// host that reads it every frame wants [`PdfLive::page_order`] or [`PdfDoc::view`].
    #[must_use]
    pub fn shared(&self) -> Snapshot {
        self.replica().map(PdfDoc::snapshot).unwrap_or_default()
    }

    /// The live page ids of the shared document in page order (empty while there is none),
    /// with no copy of the rest of it.
    #[must_use]
    pub fn page_order(&self) -> Vec<String> {
        self.replica().map(|r| r.view().page_order()).unwrap_or_default()
    }

    /// The `craft-live` session, for what this wrapper does not cover (saves, locks).
    #[must_use]
    pub fn core(&self) -> &LiveEditing<H, Pdf> {
        &self.core
    }

    pub fn core_mut(&mut self) -> &mut LiveEditing<H, Pdf> {
        &mut self.core
    }

    /// The clock carets, lock waits and edit modes run on, in milliseconds (a browser host
    /// passes the page's).
    pub fn set_clock(&mut self, clock: Box<dyn FnMut() -> f64 + Send>) {
        *self.clock.lock().unwrap_or_else(PoisonError::into_inner) = clock;
        let shared = self.clock.clone();
        self.core.set_clock(Box::new(move || (*shared.lock().unwrap_or_else(PoisonError::into_inner))()));
    }

    /// The peer's payload as a caret, for a host that reads presence itself.
    #[must_use]
    pub fn read_presence(payload: &Value) -> Option<Presence> {
        Presence::from_payload(payload)
    }

    /// Leave: unbind the observer and the undo hook, and end the link with `reason`.
    pub fn end(&mut self, session: &mut Session, reason: &str) {
        session.set_edit_observer(self.map.doc, None);
        session.set_live_undo_hook(self.map.doc, None);
        self.core.end(reason);
    }
}
