//! Whole-document steps (lane P1, `steps-gd/P1/DESIGN.md`): an edit live editing cannot share
//! key by key (pages from another file, attachments, tags, scripts, redaction, sanitize, PDF/A,
//! protection…) runs once on the holder's full document under the room's step lock, and the room
//! moves to the result as its new **base file**.
//!
//! - **Holder** ([`PdfLive::run_step`]): asks for the step (slow lease); once the room drained it
//!   runs the edit on the engine with the edit observer unbound, diffs the object graphs before
//!   and after into key writes (the free edits' own planner, [`crate::local::plan`], with new
//!   pages taking their content from the base), writes the minted live ids into the result, and
//!   lays the result over the current base as an incremental update: object numbers are kept, so
//!   every id survives. The bytes travel inline up to [`MAX_INLINE_BYTES`], else through the
//!   room's blob store first. The writes and the `doc/base` value leave as the step's one op;
//!   then the holder swaps its own engine to the new base.
//! - **Peers** (the pump, [`PdfLive::doc_step`]): a `doc/base` that is not the one this engine
//!   shows is fetched (checked by sha256 and size), swapped in with `Session::mark_saved` (same
//!   document id, the new object graph) and everything is landed again. While it loads, edits
//!   wait ([`LOADING`]).
//! - **Purge**: a redaction or a security step marks what it removed `purged`, with its text
//!   cleared: it never lands again and is never restored. Its base says `rewrite`, so the worker
//!   writes the file whole from then on (no earlier revision keeps what was removed).
//! - **Final** (Protect, Remove protection): the holder's own full save is the base, marked
//!   `final`; the worker writes it as it is and every window ends live editing ([`FINAL_TEXT`]).
//! - **Undo**: the step is one entry of this window's undo log; Undo and Redo of it are steps
//!   too, refused when another editor's change landed since ([`UNDO_CONFLICT`]).
//! - **Signed files** never take a step (the e-sign rule), and no window or worker installs a base
//!   over a signed file or a signed base.

use std::sync::Arc;

use craft_collab::Hub;
use craft_live::{LockAnswer, SendError, StepFailure, StepSent, StepUndo};
use pdfcraft_cos::{Document, SaveOptions};
use pdfcraft_engine::{Edit, RemoteScope, Scope, Session};
use pdfcraft_organize::pagepack::{self, MAX_INLINE_BYTES, MAX_PACKAGE_BYTES};
use serde_json::{Map, Value, json};

use crate::app::{PdfApp, stamp};
use crate::blob::{b64_decode, b64_encode, is_sha256};
use crate::doc::{PdfDoc, Write};
use crate::gate::{SIGNED_TEXT, is_final, kind, purges};
use crate::kind::Local;
use crate::local::{Ctx, plan};
use crate::schema::{BASE, CONTENT, CONTENTS, DEL, PURGED, RootName, Snapshot, VALUE};
use crate::session::PdfLive;
use crate::tomb::Notice;
use crate::undo::{Group, KeyWrite, run};

// ── texts (English keys; craft-i18n holds the translations) ───────────────────────────────────

/// The holder's text when a step could not be made.
pub const STEP_FAILED: &str = "That change could not be made, try again.";
/// The change is larger than a step takes.
pub const STEP_TOO_LARGE: &str = "That change is too large to make while others are editing.";
/// No link to the other editors.
pub const STEP_OFFLINE: &str = "This change needs the connection to the other editors. Try again once you are reconnected.";
/// Someone in the room runs an older or different editor (`old_peer`).
pub const STEP_OLD_CLIENT: &str =
    "This feature is paused because someone in the file uses an older or different version of the editor. It works again when they reload.";
/// No document service that saves steps is in the room (`no_saver`).
pub const STEP_NO_SERVICE: &str = "This feature needs the document service, which is not running right now. Try again in a moment.";
/// The holder's own earlier change is still being made.
pub const STEP_BUSY: &str = "Your previous change is still being made. Try again in a moment.";
/// Undo or Redo of a whole-document step after someone else changed the document.
pub const UNDO_CONFLICT: &str = "This Undo would change the document, which someone else has changed since. It wasn't undone.";
/// Another editor holds a page (a text box or an object being edited) when the step would run.
pub const PAGE_HELD: &str = "Someone is still editing a page, so that change was not made. Try again when they finish.";
/// The room moved to a base this window cannot open or check: it leaves live editing.
pub const BASE_FAILED_TEXT: &str =
    "Another editor's change to the whole document could not be loaded here, so live editing ended in this window. Open the file again to go on.";
/// A final step (password protection changed) ended live editing.
pub const FINAL_TEXT: &str = "The PDF's password protection was changed, so live editing ended. Open the file again to go on.";

/// Undo of a step that removed things for good (a redaction, a sanitize, Remove hidden
/// information): such a step is not undone by design.
pub const PURGE_NO_UNDO: &str = "This change removed things for good, so it can't be undone.";
/// A step asked for after the room's password protection changed (live editing is ending).
pub const AFTER_FINAL: &str = "The PDF's password protection was changed, so this change can't be made while others edit.";

/// Peers, while paused: `{name}` is the holder, `{what}` comes from the kind ([`what_key`]).
pub const PAUSED: &str = "{name} is changing {what}… Your changes continue in a moment.";
/// Peers, once the pause is longer than [`STILL_MS`].
pub const STILL_WAITING: &str = "Still waiting for {name}'s change.";
/// The holder, while its step runs.
pub const MAKING: &str = "Making this change for everyone… This one can take a little longer.";
/// The holder, while another step runs.
pub const WAITING_FOR: &str = "Waiting for {name}'s change…";
/// A window loading the new base of another editor's step.
pub const LOADING: &str = "Loading {name}'s change…";
/// Why edits wait while this window loads another editor's change (the edit gate's reason).
pub const LOADING_HOLD: &str = "Loading another editor's change…";
/// `{name}` when the roster has no name.
pub const ANOTHER_EDITOR: &str = "Another editor";
/// After this long a pause says it is still waiting.
pub const STILL_MS: f64 = 3000.0;

/// The `{what}` phrase of a step kind (English key, translation context `step`).
#[must_use]
pub fn what_key(k: &str) -> &'static str {
    match k {
        kind::PAGES => "the pages",
        kind::FORM => "the form",
        kind::ATTACH => "the attachments",
        kind::ACCESS => "the accessibility tags",
        kind::SCRIPTS => "the scripts",
        kind::REDACT => "the redactions",
        kind::SECURITY => "the document's security",
        _ => "the document",
    }
}

/// A line for the window: a text key with its arguments (`what` is a [`what_key`] to translate
/// before it goes in).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepLine {
    pub key: &'static str,
    pub name: Option<String>,
    pub what: Option<&'static str>,
}

/// The most page packages a step writes for older builds (review I7): past it the base alone
/// carries the step's pages.
pub const PACKAGES_BUDGET: usize = 4 << 20;
/// How long a window waits for the room's base file before it leaves live editing (review N3).
pub const LOADING_GIVE_UP_MS: f64 = 5.0 * 60_000.0;
/// How long a drained step waits for another editor's page hold before it gives up (review N2).
pub const HOLD_WAIT_MS: f64 = 3000.0;
/// A page edit of this window was superseded by another editor's whole-document change.
pub const EDIT_SUPERSEDED: &str =
    "Your page change was made at the same moment as another editor's change to the whole document, so it was not kept. Please make it again.";

/// The largest base file a step takes: what the room's blob store takes for one package.
pub const MAX_BASE_BYTES: usize = MAX_PACKAGE_BYTES;

// ── the base value ────────────────────────────────────────────────────────────────────────────

/// The room's base file as `doc/base` names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseValue {
    /// Counts the room's base swaps (the step that made it).
    pub generation: u64,
    pub sha256: String,
    pub size: u64,
    /// The bytes, when they travel in the replica.
    pub inline: Option<Vec<u8>>,
    pub kind: String,
    /// The uid of the editor whose step made it.
    pub by: String,
    /// From this base on, the saved file is written whole (a purge happened).
    pub rewrite: bool,
    /// A final step: the worker writes it as it is and live editing ends.
    pub last: bool,
    /// How the file is put together (review I7): empty, the file itself travels (`inline` or a
    /// blob named `sha256`); else, from the pinned file, each segment in order replaces it
    /// (`full`) or is appended to it (an incremental update), and `inline` is the last
    /// segment's bytes. A step then uploads only what it appended.
    pub chain: Vec<Seg>,
    /// The sha256 of every page package the room held when the step ran: the step's holder had
    /// them installed, so the base holds them. A package not among them that names another base
    /// raced the step and was not kept (review F1); one without any base is an older build's
    /// edit made after the step (review O1).
    pub baked: Vec<String>,
}

/// One part of a base file's chain ([`BaseValue::chain`]): a blob named by its sha256.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seg {
    pub sha256: String,
    pub size: u64,
    /// The whole file (else bytes appended to what comes before).
    pub full: bool,
}

/// The most baked package names a base carries.
pub const MAX_BAKED: usize = 100_000;

/// The longest chain a base carries; past it a step sends the whole file again.
pub const MAX_CHAIN: usize = 64;

/// Put base `b` together from the pinned file and its segments, each from `get` (by sha256)
/// unless it travels inline. `Err(sha)`: that segment is not here (fetch it). The result is not
/// checked here: the caller compares its sha256 with `b.sha256`.
pub fn assemble(b: &BaseValue, pinned: &[u8], get: impl Fn(&str) -> Option<Arc<Vec<u8>>>) -> Result<Vec<u8>, String> {
    if b.chain.is_empty() {
        return match &b.inline {
            Some(i) => Ok(i.clone()),
            None => get(&b.sha256).map(|x| x.to_vec()).ok_or_else(|| b.sha256.clone()),
        };
    }
    let mut out = pinned.to_vec();
    let last = b.chain.len() - 1;
    for (i, seg) in b.chain.iter().enumerate() {
        let bytes = match (&b.inline, i == last) {
            (Some(inline), true) => Arc::new(inline.clone()),
            _ => get(&seg.sha256).ok_or_else(|| seg.sha256.clone())?,
        };
        if seg.full {
            out = bytes.to_vec();
        } else {
            out.extend_from_slice(&bytes);
        }
    }
    Ok(out)
}

impl BaseValue {
    /// The replica value.
    #[must_use]
    pub fn value(&self) -> Value {
        let mut m = Map::new();
        m.insert("gen".into(), json!(self.generation));
        m.insert("sha256".into(), json!(self.sha256));
        m.insert("size".into(), json!(self.size));
        if let Some(b) = &self.inline {
            m.insert("inline".into(), json!(b64_encode(b)));
        }
        m.insert("kind".into(), json!(self.kind));
        m.insert("by".into(), json!(self.by));
        m.insert("rewrite".into(), json!(self.rewrite));
        m.insert("final".into(), json!(self.last));
        if !self.baked.is_empty() {
            m.insert("baked".into(), Value::Array(self.baked.iter().map(|b| json!(b)).collect()));
        }
        if !self.chain.is_empty() {
            let chain: Vec<Value> = self.chain.iter().map(|c| json!({"sha256": c.sha256, "size": c.size, "full": c.full})).collect();
            m.insert("chain".into(), Value::Array(chain));
        }
        Value::Object(m)
    }

    /// Read a replica value; `None` for anything that is not well formed (a peer's junk is
    /// ignored, never half read).
    #[must_use]
    pub fn of(v: &Value) -> Option<BaseValue> {
        let m = v.as_object()?;
        let sha256 = m.get("sha256")?.as_str().filter(|s| is_sha256(s))?.to_owned();
        let size = m.get("size")?.as_u64().filter(|n| *n <= MAX_BASE_BYTES as u64)?;
        let mut chain = Vec::new();
        if let Some(c) = m.get("chain") {
            for seg in c.as_array()?.iter().take(MAX_CHAIN + 1) {
                let o = seg.as_object()?;
                chain.push(Seg {
                    sha256: o.get("sha256")?.as_str().filter(|s| is_sha256(s))?.to_owned(),
                    size: o.get("size")?.as_u64().filter(|n| *n <= MAX_BASE_BYTES as u64)?,
                    full: o.get("full").and_then(Value::as_bool).unwrap_or(false),
                });
            }
        }
        let inline_size = chain.last().map_or(size, |c| c.size);
        let inline = match m.get("inline") {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.as_str().and_then(b64_decode).filter(|b| b.len() as u64 == inline_size)?),
        };
        let text = |k: &str| m.get(k).and_then(Value::as_str).unwrap_or("").chars().take(64).collect::<String>();
        Some(BaseValue {
            generation: m.get("gen").and_then(Value::as_u64).unwrap_or(0),
            sha256,
            size,
            inline,
            kind: text("kind"),
            by: text("by"),
            rewrite: m.get("rewrite").and_then(Value::as_bool).unwrap_or(false),
            last: m.get("final").and_then(Value::as_bool).unwrap_or(false),
            chain,
            baked: m
                .get("baked")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).filter(|s| baked_entry(s)).take(MAX_BAKED).map(str::to_owned).collect())
                .unwrap_or_default(),
        })
    }
}

/// The base value a snapshot names (`None`: the pinned file, or a value that does not read).
#[must_use]
pub fn base_of(snap: &Snapshot) -> Option<BaseValue> {
    snap.doc.get(BASE).and_then(|e| e.get(VALUE)).and_then(BaseValue::of)
}

/// The sha256 of the base a snapshot names (`None`: the pinned file).
#[must_use]
pub fn base_sha(snap: &Snapshot) -> Option<String> {
    base_of(snap).map(|b| b.sha256)
}

/// Whether an undo group is a whole-document step (it writes the base).
pub(crate) fn is_doc_group(g: &Group) -> bool {
    g.writes.iter().any(|w| w.root == RootName::Doc && w.id == BASE)
}

/// The bytes of `doc` laid over the base `base` as an incremental update of it: every object
/// keeps its number, so ids made from object numbers stay what they were.
pub fn new_base(base: &Arc<Vec<u8>>, doc: &Document) -> Result<Vec<u8>, String> {
    let mut out = Document::open(base.clone()).map_err(|e| format!("the base does not open: {e}"))?;
    out.overlay_changes_from(doc).map_err(|e| e.to_string())?;
    pdfcraft_cos::write_incremental(&out, &SaveOptions::default()).map_err(|e| e.to_string())
}

/// Whether `bytes` are a file a live room may take as its base: it opens without a password and
/// carries no signature (the e-sign rule).
#[must_use]
pub fn base_allowed(bytes: &Arc<Vec<u8>>) -> bool {
    let mut s = Session::new();
    s.set_javascript(false);
    match s.open("base.pdf", None, bytes.clone(), None) {
        Ok(id) => s.live_cos(id).is_some() && s.get(id).is_some_and(|d| !d.is_signed()),
        Err(_) => false,
    }
}

// ── state ─────────────────────────────────────────────────────────────────────────────────────

/// What a step sends once drained, made ready on [`LockAnswer::Drained`].
struct Prepared {
    writes: Vec<Write>,
    undo: Group,
    base: BaseValue,
    bytes: Arc<Vec<u8>>,
    /// The engine before the step ran, to put back when it does not happen.
    before: Option<Document>,
    /// An Undo or Redo of a step: (redo, the group taken, its inverse).
    history: Option<(bool, Group, Group)>,
    /// Page content packages too large to go inline, to upload first (sha256, bytes).
    packages: Vec<(String, Arc<Vec<u8>>)>,
}

enum Work {
    Edit(Box<Edit>),
    History(bool, Group),
}

struct Pending {
    work: Option<Work>,
    kind: &'static str,
    granted: bool,
    waiting_for: Option<String>,
    prepared: Option<Prepared>,
    /// Blobs still going up before the step is sent (sha256).
    uploading: Vec<String>,
    /// The room drained: the work runs once this window's pages are up to date and no other
    /// editor holds a page (it waits within the lease, never on stale pages).
    drained: bool,
}

/// The whole-document step state of one window.
#[derive(Default)]
pub(crate) struct DocSteps {
    pending: Option<Pending>,
    /// The bytes of the base this engine shows.
    current: Option<Arc<Vec<u8>>>,
    /// The pinned file's bytes.
    pinned: Option<Arc<Vec<u8>>>,
    /// The base being loaded, and who made it.
    loading: Option<(String, String)>,
    /// Live editing ended here (a final step, a base that does not load), with why.
    ended: Option<String>,
    paused_since: Option<f64>,
    /// Since when a drained step has waited for another editor's page hold.
    held_since: Option<f64>,
    /// Since when this window has waited for the room's base file.
    loading_since: Option<f64>,
}

impl DocSteps {
    pub(crate) fn start(&mut self, pinned: Arc<Vec<u8>>) {
        self.current = Some(pinned.clone());
        self.pinned = Some(pinned);
    }
}

fn failure_text(why: StepFailure, off: Option<&str>) -> &'static str {
    match why {
        StepFailure::TooLarge => STEP_TOO_LARGE,
        StepFailure::Offline | StepFailure::LinkLost => STEP_OFFLINE,
        StepFailure::Unavailable => match off {
            Some(craft_collab::REASON_OLD_PEER) => STEP_OLD_CLIENT,
            _ => STEP_NO_SERVICE,
        },
        StepFailure::ReadOnly => "This file is read-only for you.",
        _ => STEP_FAILED,
    }
}

impl<H: Hub> PdfLive<H> {
    /// Whether this window is loading the base of another editor's step (edits wait).
    #[must_use]
    pub fn base_loading(&self) -> bool {
        if self.steps.loading.is_some() {
            return true;
        }
        // The room names a base this engine does not show yet (it swaps in this pump): nothing
        // runs on the old pages meanwhile (review R1).
        self.map.uid != craft_live::SERVICE_UID
            && self.steps.ended.is_none()
            && self.replica().is_some_and(|r| base_sha(r.view()) != self.map.base_shown)
    }

    /// Live editing ended in this window because of a step (a final step, a base that does not
    /// load), with why: the host leaves the session and keeps the document for one person.
    #[must_use]
    pub fn step_ended(&self) -> Option<&str> {
        self.steps.ended.as_deref()
    }

    /// Why Undo is off while nothing of mine can be undone because a step removed things for
    /// good ([`PURGE_NO_UNDO`]); `None` otherwise (the window says "nothing of yours to undo").
    #[must_use]
    pub fn undo_refusal(&self) -> Option<String> {
        (!self.can_undo() && self.map.purge_barrier).then(|| PURGE_NO_UNDO.to_owned())
    }

    /// Whether the document is signed or certified: it is never edited live (the worker refuses
    /// it), so a window shows [`crate::gate::SIGNED_NOT_LIVE_TEXT`] instead of "Connecting…".
    #[must_use]
    pub fn signed(&self) -> bool {
        self.map.signed
    }

    /// Whether this window's own whole-document step is still being made.
    #[must_use]
    pub fn step_pending(&self) -> bool {
        self.steps.pending.is_some() || !self.map.doc_history.is_empty()
    }

    /// The line the window shows about steps now: its own step, another editor's, or a base
    /// loading; `None` when there is none.
    #[must_use]
    pub fn step_line(&self) -> Option<StepLine> {
        if let Some((_, by)) = &self.steps.loading {
            return Some(StepLine { key: LOADING, name: Some(self.display(by)), what: None });
        }
        if let Some(p) = &self.steps.pending {
            if let Some(name) = &p.waiting_for {
                return Some(StepLine { key: WAITING_FOR, name: Some(name.clone()), what: None });
            }
            return Some(StepLine { key: MAKING, name: None, what: None });
        }
        let pause = self.core.paused()?;
        let name = if pause.holder.trim().is_empty() { ANOTHER_EDITOR.to_owned() } else { pause.holder.clone() };
        let still = self.steps.paused_since.is_some_and(|t| self.now() - t > STILL_MS);
        Some(StepLine { key: if still { STILL_WAITING } else { PAUSED }, name: Some(name), what: (!still).then(|| what_key(&pause.kind)) })
    }

    fn display(&self, uid: &str) -> String {
        let name = self.map.tombs.name(uid);
        if name.is_empty() { ANOTHER_EDITOR.to_owned() } else { name }
    }

    /// Why `edit`, a whole-document step, cannot be asked for now; `None`: it can.
    #[must_use]
    pub fn step_refusal(&self, edit: &Edit) -> Option<String> {
        if self.map.signed {
            return Some(SIGNED_TEXT.to_owned());
        }
        if !self.core.editable() {
            return Some(self.core.not_editable());
        }
        if let Some(why) = self.step_class_refusal(&todays_text(edit)) {
            return Some(why);
        }
        if self.step_pending() {
            return Some(STEP_BUSY.to_owned());
        }
        None
    }

    /// Why a whole-document command is greyed out now: only while the room takes no steps, with
    /// the reason the relay gave, else `todays` (switched off, no right, an older relay: design
    /// 6.3). `None` while steps are available.
    #[must_use]
    pub fn step_class_refusal(&self, todays: &str) -> Option<String> {
        if self.core.steps_available() {
            return None;
        }
        Some(match self.core.steps_off_reason() {
            Some(craft_collab::REASON_OLD_PEER) => STEP_OLD_CLIENT.to_owned(),
            Some(craft_collab::REASON_NO_SAVER) => STEP_NO_SERVICE.to_owned(),
            _ => todays.to_owned(),
        })
    }

    /// Run `edit` as a whole-document step: asked for now, run once the room drained (a later
    /// pump). Err(why) when it cannot start.
    pub fn run_step(&mut self, edit: Edit) -> Result<(), String> {
        if let Some(why) = self.step_refusal(&edit) {
            return Err(why);
        }
        if self.steps.current.as_ref().is_some_and(|b| b.len() > MAX_BASE_BYTES) {
            return Err(STEP_TOO_LARGE.to_owned());
        }
        let kind = match crate::gate::gate(&edit) {
            crate::gate::Gate::Step { kind } => kind,
            _ => kind::DOCUMENT,
        };
        self.core.step_request(kind, true);
        self.steps.pending = Some(Pending {
            work: Some(Work::Edit(Box::new(edit))),
            kind,
            granted: false,
            waiting_for: None,
            prepared: None,
            uploading: Vec::new(),
            drained: false,
        });
        Ok(())
    }

    /// One frame of whole-document steps (from [`PdfLive::pump`]): follow the room's base, drive
    /// this window's own step, run Undo and Redo of steps.
    pub(crate) fn doc_step(&mut self, session: &mut Session) {
        let now = self.now();
        match (self.core.paused().is_some(), self.steps.paused_since) {
            (true, None) => self.steps.paused_since = Some(now),
            (false, Some(_)) => self.steps.paused_since = None,
            _ => {}
        }
        if self.steps.ended.is_some() {
            return;
        }
        self.follow_base(session);
        if self.steps.ended.is_some() {
            return;
        }
        if self.steps.pending.is_none()
            && let Some((redo, g)) = (!self.map.doc_history.is_empty()).then(|| self.map.doc_history.remove(0))
        {
            if is_purge_group(&g) {
                // Removed for good by design: said, and the entry is not kept to try again.
                self.map.notices.push(Notice { text: PURGE_NO_UNDO.to_owned(), restore: None });
            } else if self.changed_since_step() {
                self.map.undo.put_back(redo, g);
                self.map.notices.push(Notice { text: UNDO_CONFLICT.to_owned(), restore: None });
            } else if let Some(why) = self.step_refusal(&Edit::Batch { label: "Undo".into(), edits: Vec::new() }) {
                self.map.undo.put_back(redo, g);
                self.map.notices.push(Notice { text: why, restore: None });
            } else {
                let kind = kind::DOCUMENT;
                self.core.step_request(kind, true);
                self.steps.pending = Some(Pending {
                    work: Some(Work::History(redo, g)),
                    kind,
                    granted: false,
                    waiting_for: None,
                    prepared: None,
                    uploading: Vec::new(),
                    drained: false,
                });
            }
        }
        self.drive(session);
    }

    fn drive(&mut self, session: &mut Session) {
        while let Some(answer) = self.core.step_poll() {
            let Some(p) = self.steps.pending.as_mut() else {
                continue;
            };
            match answer {
                LockAnswer::Busy { holder } => p.waiting_for = Some(holder),
                LockAnswer::Granted { .. } => {
                    p.granted = true;
                    p.waiting_for = None;
                }
                LockAnswer::Drained { .. } => {
                    p.waiting_for = None;
                    p.drained = true;
                }
                LockAnswer::Ordered { .. } => {
                    let last = self.steps.pending.take().and_then(|p| p.prepared).is_some_and(|p| p.base.last);
                    if last {
                        self.steps.ended = Some(FINAL_TEXT.to_owned());
                    }
                }
                LockAnswer::Failed(why) => {
                    let off = self.core.steps_off_reason().map(str::to_owned);
                    let text = failure_text(why, off.as_deref());
                    self.fail(session, text);
                }
            }
        }
        // Drained: run once this window shows every page as the room has it.
        if self.steps.pending.as_ref().is_some_and(|p| p.drained && p.prepared.is_none() && p.work.is_some()) {
            if !self.content_settled() {
                // Wait within the lease: the lease running out fails the step (Failed answer).
                return;
            }
            if let Some(why) = self.other_page_hold() {
                // Paused editors let idle holds go; one still held after a short wait is someone
                // editing: give up now, naming them, rather than pause the room for the lease.
                let now = self.now();
                let since = *self.steps.held_since.get_or_insert(now);
                if now - since < HOLD_WAIT_MS {
                    return;
                }
                self.steps.held_since = None;
                self.core.step_release(None);
                self.fail(session, &why);
                return;
            }
            self.steps.held_since = None;
            if let Err(why) = self.prepare(session) {
                self.core.step_release(None);
                self.fail(session, &why);
                return;
            }
        }
        // Uploads under the lock: send once they are all in.
        let left = match self.steps.pending.as_ref() {
            Some(Pending { uploading, prepared: Some(_), .. }) if !uploading.is_empty() => uploading.clone(),
            _ => return,
        };
        let mut still = Vec::new();
        for sha in left {
            match self.content.base_put_done(&sha) {
                None => still.push(sha),
                Some(Ok(())) => {}
                Some(Err(e)) => {
                    log::info!("pdfcraft-live: a step upload failed: {e}");
                    self.core.step_release(None);
                    self.fail(session, STEP_FAILED);
                    return;
                }
            }
        }
        let done = still.is_empty();
        if let Some(p) = self.steps.pending.as_mut() {
            p.uploading = still;
        }
        if done {
            self.send(session);
        }
    }

    /// The step did not happen: put the engine back, put an Undo back, and say why.
    fn fail(&mut self, session: &mut Session, why: &str) {
        let Some(p) = self.steps.pending.take() else { return };
        for sha in &p.uploading {
            self.content.drop_base_put(sha);
        }
        if let Some(pr) = p.prepared {
            if let Some(before) = pr.before {
                let _ = session.apply_remote(self.map.doc, &[RemoteScope::Full], |ed| {
                    *ed.cos_mut() = before;
                    Ok(())
                });
            }
            if let Some((redo, g, _)) = pr.history {
                self.map.undo.put_back(redo, g);
            }
        } else if let Some(Work::History(redo, g)) = p.work {
            self.map.undo.put_back(redo, g);
        }
        self.map.notices.push(Notice { text: why.to_owned(), restore: None });
        // The engine shows the room's state again.
        self.resync(session);
    }

    /// Drained: run the work and make the step ready; send it, or upload its base first.
    fn prepare(&mut self, session: &mut Session) -> Result<(), String> {
        if self.map.signed || session.get(self.map.doc).is_some_and(pdfcraft_engine::Document::is_signed) {
            return Err(SIGNED_TEXT.to_owned());
        }
        if self.content_pending() {
            return Err(PAGE_HELD.to_owned());
        }
        if self.replica().and_then(|r| base_of(r.view())).is_some_and(|b| b.last) {
            return Err(AFTER_FINAL.to_owned());
        }
        let Some(p) = self.steps.pending.as_mut() else { return Ok(()) };
        let kind = p.kind;
        let work = p.work.take();
        let prepared = match work {
            Some(Work::Edit(edit)) => self.prepare_edit(session, *edit, kind)?,
            Some(Work::History(redo, g)) => self.prepare_history(redo, g)?,
            None => return Ok(()),
        };
        if prepared.bytes.len() > MAX_BASE_BYTES {
            if let Some(p) = self.steps.pending.as_mut() {
                p.prepared = Some(prepared);
            }
            return Err(STEP_TOO_LARGE.to_owned());
        }
        // Only what is made now goes up: an Undo or Redo names a base the room already has
        // (the pinned file, or a step's base already in the store).
        let mut uploads: Vec<(String, Arc<Vec<u8>>)> = Vec::new();
        if prepared.history.is_none() {
            if prepared.base.inline.is_none() && prepared.base.chain.is_empty() {
                uploads.push((prepared.base.sha256.clone(), prepared.bytes.clone()));
            }
            uploads.extend(prepared.packages.iter().cloned());
        }
        let (sha, bytes) = (prepared.base.sha256.clone(), prepared.bytes.clone());
        if let Some(p) = self.steps.pending.as_mut() {
            p.prepared = Some(prepared);
            p.uploading = uploads.iter().map(|(s, _)| s.clone()).collect();
        }
        self.content.keep_blob(&sha, bytes);
        if !uploads.is_empty() {
            if !self.content.has_blobs() {
                return Err(STEP_TOO_LARGE.to_owned());
            }
            let now = self.now();
            for (sha, bytes) in uploads {
                self.content.put_base(&sha, bytes, now);
            }
            return Ok(());
        }
        self.send(session);
        Ok(())
    }

    /// Whether the shared state changed since this window's last step was sent (a redraw that
    /// moved a rectangle by a hair is no change).
    fn changed_since_step(&self) -> bool {
        let (Some(then), Some(now)) = (self.map.step_view.as_ref(), self.replica().map(PdfDoc::view)) else { return false };
        !same_but_rects(then, now)
    }

    /// Whether this engine shows every page as the room has it: every package installed, none
    /// loading (C1: a step never runs on stale pages).
    fn content_settled(&self) -> bool {
        let Some(snap) = self.replica().map(PdfDoc::view) else { return false };
        self.content.packages_installed(snap)
    }

    /// Another editor's page hold, as "Bob is editing page 3".
    fn other_page_hold(&self) -> Option<String> {
        let snap = self.replica()?.view();
        snap.pages.keys().find_map(|id| self.page_busy(id))
    }

    fn base_value(&self, bytes: &[u8], kind: &str, rewrite: bool, last: bool) -> BaseValue {
        let prev = self.replica().and_then(|r| base_of(r.view()));
        BaseValue {
            generation: prev.as_ref().map_or(0, |b| b.generation) + 1,
            sha256: pagepack::sha256_hex(bytes),
            size: bytes.len() as u64,
            inline: (bytes.len() <= MAX_INLINE_BYTES).then(|| bytes.to_vec()),
            kind: kind.to_owned(),
            by: self.map.uid.clone(),
            rewrite: rewrite || prev.is_some_and(|b| b.rewrite),
            last,
            chain: Vec::new(),
            baked: self.replica().map(|r| packages_held(r.view())).unwrap_or_default(),
        }
    }

    /// Make `base` (the whole file `bytes`, an incremental update of the file this engine shows)
    /// travel as a chain: only the appended bytes go up (review I7). The uploads it needs:
    /// the appended bytes, and the previous base when it travelled only inline. Unchanged (the
    /// whole file travels) without a blob store, past [`MAX_CHAIN`], or when `bytes` is not an
    /// update of the current file.
    fn chain_base(&self, base: &mut BaseValue, bytes: &Arc<Vec<u8>>) -> Vec<(String, Arc<Vec<u8>>)> {
        let Some(current) = self.steps.current.as_ref() else { return Vec::new() };
        if !self.content.has_blobs() || !bytes.starts_with(current) || bytes.len() == current.len() {
            return Vec::new();
        }
        let prev = self.replica().and_then(|r| base_of(r.view()));
        let mut uploads = Vec::new();
        let mut chain = match &prev {
            None => Vec::new(),
            Some(p) if !p.chain.is_empty() => p.chain.clone(),
            Some(p) => {
                // The previous base travelled whole: it opens the chain, and goes up if it was
                // only inline (a later joiner fetches every segment).
                if let Some(i) = &p.inline {
                    uploads.push((p.sha256.clone(), Arc::new(i.clone())));
                }
                vec![Seg { sha256: p.sha256.clone(), size: p.size, full: true }]
            }
        };
        if chain.len() >= MAX_CHAIN {
            return Vec::new();
        }
        let delta = Arc::new(bytes[current.len()..].to_vec());
        let sha = pagepack::sha256_hex(&delta);
        chain.push(Seg { sha256: sha.clone(), size: delta.len() as u64, full: false });
        base.inline = (delta.len() <= MAX_INLINE_BYTES).then(|| delta.to_vec());
        base.chain = chain;
        uploads.push((sha, delta));
        uploads
    }

    fn prepare_edit(&mut self, session: &mut Session, edit: Edit, kind: &'static str) -> Result<Prepared, String> {
        let doc = self.map.doc;
        let before = session.live_cos(doc).ok_or_else(|| STEP_FAILED.to_owned())?.clone();
        // The step's edit is not a free edit: the observer must not hear of it.
        session.set_edit_observer(doc, None);
        let ran = session.apply(doc, edit.clone());
        self.install_observer(session);
        if let Err(e) = ran {
            return Err(e.to_string());
        }
        // From here on the engine holds the edit: any failure puts it back, so a change nobody
        // else has never stays here (nor rides along with a later step).
        match self.prepare_ran(session, &edit, kind, before.clone()) {
            Ok(p) => Ok(p),
            Err(why) => {
                let _ = session.apply_remote(doc, &[RemoteScope::Full], |ed| {
                    *ed.cos_mut() = before;
                    Ok(())
                });
                Err(why)
            }
        }
    }

    fn prepare_ran(&mut self, session: &mut Session, edit: &Edit, kind: &'static str, before: Document) -> Result<Prepared, String> {
        let doc = self.map.doc;
        let last = is_final(edit);
        let after = session.live_cos(doc).ok_or_else(|| STEP_FAILED.to_owned())?.clone();
        let snap = self.replica().map(|r| r.view().clone()).unwrap_or_default();
        let base_before = snap.doc.get(BASE).and_then(|e| e.get(VALUE)).cloned().unwrap_or(Value::Null);
        if last {
            // Protection changed: the holder's own save is the file, written whole.
            let bytes = session.save_bytes(doc).map_err(|e| e.to_string())?;
            let base = self.base_value(&bytes, kind, true, true);
            let undo = Group {
                writes: vec![KeyWrite { root: RootName::Doc, id: BASE.into(), key: VALUE.into(), before: base_before, after: base.value() }],
                label: Some(edit.label()),
            };
            let writes = vec![Write::Key { root: RootName::Doc, id: BASE.into(), key: VALUE.into(), value: base.value() }];
            return Ok(Prepared { writes, undo, base, bytes, before: Some(before), history: None, packages: Vec::new() });
        }
        let local = Local { before: before.clone(), after: after.clone(), edit: edit.clone(), scope: Scope::Full };
        let mut ctx = Ctx { space: self.map.space, next: &mut self.map.next, uid: &self.map.uid, replica: &snap, minted: &[], step: true };
        let p = plan(&mut ctx, &local)?;
        let mut stamped = after;
        stamp(&mut stamped, &p.mints);
        let current = self.steps.current.clone().ok_or_else(|| STEP_FAILED.to_owned())?;
        let bytes = Arc::new(new_base(&current, &stamped)?);
        // The saved file is written whole after anything that removes data from it; only a
        // command that removes content for good (redaction, sanitize, remove comments or fields)
        // purges, and only what it removed (review N1).
        let rewrite = purges(kind) || crate::gate::purges_edit(edit);
        let scope = crate::gate::purge_scope(edit);
        let purge = scope.any();
        let mut base = self.base_value(&bytes, kind, rewrite, false);
        let chain_uploads = self.chain_base(&mut base, &bytes);
        let mut writes = p.writes;
        let mut undo = p.undo;
        // Each page whose drawing the step changed, and each page it added, also carries its new
        // content as a package (made on the new base): a window that does not follow bases (an
        // older build joining later) still shows the step's pages. Within a budget: past it the
        // base alone carries them (review I7).
        let mut packages = Vec::new();
        let changed = changed_pages(&before, &stamped, &snap);
        let changed_ids: Vec<String> = changed.iter().map(|(id, _)| id.clone()).collect();
        let total: usize = changed.iter().map(|(_, b)| b.len()).sum();
        if total <= PACKAGES_BUDGET {
            for (id, bytes) in changed {
                let rev = snap.pages.get(&id).map_or(0, |e| match crate::content::PageContent::of(e) {
                    crate::content::PageContent::Package(p) => p.rev,
                    _ => 0,
                }) + 1;
                let sha = pagepack::sha256_hex(&bytes);
                let inline = (bytes.len() <= MAX_INLINE_BYTES).then(|| bytes.clone());
                let value = crate::content::Package {
                    rev,
                    sha256: sha.clone(),
                    size: bytes.len() as u64,
                    inline: inline.clone(),
                    base: Some(base.sha256.clone()),
                }
                .value();
                if inline.is_none() {
                    packages.push((sha, Arc::new(bytes)));
                }
                set_content(&mut writes, &mut undo, &snap, &id, value);
            }
        } else {
            log::info!("pdfcraft-live: a step changed {} pages ({total} bytes); the base alone carries them", changed_ids.len());
        }
        if purge {
            purge_writes(&mut writes, &snap, scope, &changed_ids);
        }
        writes.push(Write::Key { root: RootName::Doc, id: BASE.into(), key: VALUE.into(), value: base.value() });
        undo.push(KeyWrite { root: RootName::Doc, id: BASE.into(), key: VALUE.into(), before: base_before, after: base.value() });
        if purge {
            // Removed for good: Undo says so and does nothing (`is_purge_group`).
            undo.push(KeyWrite { root: RootName::Doc, id: PURGED.into(), key: VALUE.into(), before: Value::Null, after: Value::Bool(true) });
        }
        packages.extend(chain_uploads);
        Ok(Prepared { writes, undo: Group { writes: undo, label: Some(edit.label()) }, base, bytes, before: Some(before), history: None, packages })
    }

    fn prepare_history(&mut self, redo: bool, g: Group) -> Result<Prepared, String> {
        let snap = self.replica().map(|r| r.view().clone()).unwrap_or_default();
        let ran = run(&snap, &g);
        if ran.skipped > 0 || self.changed_since_step() {
            self.map.undo.put_back(redo, g);
            return Err(UNDO_CONFLICT.to_owned());
        }
        let target = ran.writes.iter().find_map(|w| match w {
            Write::Key { root: RootName::Doc, id, value, .. } if id == BASE => Some(value.clone()),
            _ => None,
        });
        let (base, bytes) = match target.as_ref().and_then(BaseValue::of) {
            Some(b) => {
                let pinned = self.steps.pinned.clone().unwrap_or_default();
                let bytes = self
                    .content
                    .blob(&b.sha256)
                    .or_else(|| assemble(&b, &pinned, |sha| self.content.blob(sha)).ok().map(Arc::new))
                    .ok_or_else(|| STEP_FAILED.to_owned())?;
                (b, bytes)
            }
            None => {
                let bytes = self.steps.pinned.clone().ok_or_else(|| STEP_FAILED.to_owned())?;
                let b = BaseValue {
                    generation: 0,
                    sha256: pagepack::sha256_hex(&bytes),
                    size: bytes.len() as u64,
                    inline: None,
                    kind: kind::DOCUMENT.into(),
                    by: self.map.uid.clone(),
                    rewrite: false,
                    last: false,
                    chain: Vec::new(),
                    baked: Vec::new(),
                };
                (b, bytes)
            }
        };
        let inverse = ran.inverse.clone();
        Ok(Prepared {
            writes: ran.writes,
            undo: Group::default(),
            base,
            bytes,
            before: None,
            history: Some((redo, g, inverse)),
            packages: Vec::new(),
        })
    }

    /// Send the prepared step as the one fenced op, then swap this engine to its base.
    fn send(&mut self, session: &mut Session) {
        let Some(pr) = self.steps.pending.as_mut().and_then(|p| p.prepared.as_ref()) else { return };
        let writes = pr.writes.clone();
        let sent = {
            let mut app = PdfApp { session, map: &mut self.map };
            self.core.step_with(&mut app, StepUndo::Untracked, |replica: &mut PdfDoc| {
                let mut out = Vec::new();
                for chunk in chunks(&writes) {
                    out.push(replica.write(&chunk)?);
                }
                Ok(out)
            })
        };
        match sent {
            Ok(StepSent::Sent { .. } | StepSent::Unchanged) => {
                self.map.step_view = self.replica().map(PdfDoc::view_handle);
                let Some(pr) = self.steps.pending.as_mut().and_then(|p| p.prepared.as_mut()) else { return };
                match pr.history.take() {
                    Some((redo, _, inverse)) => self.map.undo.done(redo, inverse),
                    // A step that removed things for good is not undone (review I1): Undo stops
                    // before it, saying why, instead of taking it back.
                    None if is_purge_group(&pr.undo) => {
                        self.map.undo.clear();
                        self.map.purge_barrier = true;
                    }
                    None => self.map.undo.record(pr.undo.clone()),
                }
                pr.before = None;
                let (bytes, last) = (pr.bytes.clone(), pr.base.last);
                if !last {
                    self.swap(session, bytes);
                }
            }
            Err(e) => {
                let why = match e {
                    SendError::NotSent(f) | SendError::Refused(f) | SendError::Unknown { why: f, .. } => f,
                };
                let off = self.core.steps_off_reason().map(str::to_owned);
                if matches!(e, SendError::Unknown { .. }) {
                    // The room settles it; the pump follows whatever base it names.
                    return;
                }
                self.fail(session, failure_text(why, off.as_deref()));
            }
        }
    }

    /// Follow the room's base: swap to the one the replica names when it is not the one shown.
    fn follow_base(&mut self, session: &mut Session) {
        // The document service saves from the room's state and fetches the base itself.
        if self.map.uid == craft_live::SERVICE_UID {
            return;
        }
        let Some(snap) = self.replica().map(PdfDoc::view_handle) else { return };
        let want = base_of(&snap);
        let want_sha = want.as_ref().map(|b| b.sha256.clone());
        if want_sha == self.map.base_shown {
            self.steps.loading = None;
            return;
        }
        // A step of this window sent and not settled yet swaps when it is sent.
        if self.steps.pending.as_ref().is_some_and(|p| p.prepared.is_some() && !p.uploading.is_empty()) {
            return;
        }
        if want.as_ref().is_some_and(|b| b.last) {
            self.steps.ended = Some(FINAL_TEXT.to_owned());
            return;
        }
        if session.get(self.map.doc).is_some_and(pdfcraft_engine::Document::is_signed) {
            log::warn!("pdfcraft-live: the room moved to another base over a signed file; not followed");
            self.steps.ended = Some(BASE_FAILED_TEXT.to_owned());
            return;
        }
        let pinned = self.steps.pinned.clone().unwrap_or_default();
        let bytes = match &want {
            None => Ok(pinned.clone()),
            Some(b) => match self.content.blob(&b.sha256) {
                Some(x) => Ok(x),
                None => assemble(b, &pinned, |sha| self.content.blob(sha)).map(Arc::new),
            },
        };
        let bytes = match bytes {
            Ok(b) => b,
            Err(missing) => {
                let Some(b) = want else { return };
                if !self.content.has_blobs() {
                    self.steps.ended = Some(BASE_FAILED_TEXT.to_owned());
                    return;
                }
                // A failed fetch is tried again (with the packages' backoff); edits wait meanwhile.
                if self.content.blob_failed(&missing) {
                    self.content.retry_blob(&missing);
                }
                let now = self.now();
                self.content.want_blob(&missing, now);
                // A base that never arrives ends live editing here after a bound (review N3).
                let since = *self.steps.loading_since.get_or_insert(now);
                if now - since > LOADING_GIVE_UP_MS {
                    self.steps.loading = None;
                    self.steps.loading_since = None;
                    self.steps.ended = Some(BASE_FAILED_TEXT.to_owned());
                    return;
                }
                self.steps.loading = Some((b.sha256.clone(), b.by.clone()));
                return;
            }
        };
        if let Some(b) = &want
            && (pagepack::sha256_hex(&bytes) != b.sha256 || bytes.len() as u64 != b.size || !base_allowed(&bytes))
        {
            log::warn!("pdfcraft-live: the room's base does not check out; leaving live editing");
            self.steps.ended = Some(BASE_FAILED_TEXT.to_owned());
            return;
        }
        self.steps.loading = None;
        self.steps.loading_since = None;
        self.swap(session, bytes);
    }

    /// Show `bytes` as the base: the same document, its object graph reopened from them, and
    /// everything shared landed again.
    fn swap(&mut self, session: &mut Session, bytes: Arc<Vec<u8>>) {
        let sha = pagepack::sha256_hex(&bytes);
        let pinned = self.steps.pinned.as_ref().is_some_and(|p| pagepack::sha256_hex(p) == sha);
        if let Err(e) = session.mark_saved(self.map.doc, bytes.clone(), None) {
            log::warn!("pdfcraft-live: the new base did not open: {e}");
            self.steps.ended = Some(BASE_FAILED_TEXT.to_owned());
            return;
        }
        self.content.keep_blob(&sha, bytes.clone());
        self.content.base_swapped();
        // A page edit of mine the room holds but which was made on another base is superseded.
        if let Some(snap) = self.replica().map(PdfDoc::view_handle) {
            let baked = base_of(&snap).map(|b| b.baked).unwrap_or_default();
            // Only an edit the step's holder did not have: one the base holds was kept (F1).
            let lost = self.content.mine.iter().any(|(id, mine)| {
                snap.pages.get(id).is_some_and(|e| {
                    matches!(crate::content::PageContent::of(e), crate::content::PageContent::Package(p)
                        if p.sha256 == *mine && !crate::content::made_on_room_base(p.base.as_deref(), &snap) && !baked.contains(&baked_key(id, mine)))
                })
            });
            if lost {
                self.content.mine.clear();
                self.map.notices.push(Notice { text: EDIT_SUPERSEDED.to_owned(), restore: None });
            }
        }
        self.map.undo.content_stale(|g| crate::content::is_content_group(g) && !is_doc_group(g));
        self.steps.current = Some(bytes);
        let named = self.replica().and_then(|r| base_sha(r.view()));
        self.map.base_shown = if pinned && named.is_none() { None } else { Some(sha) };
        self.map.refs = crate::land::Refs::default();
        // Live undo history is this window's own log; the engine's snapshots stay empty.
        self.resync(session);
    }
}

/// Whether two shared states hold the same, annotation rectangles aside (each peer's redraw may
/// answer one).
fn same_but_rects(a: &Snapshot, b: &Snapshot) -> bool {
    let strip = |r: &crate::schema::Root| -> crate::schema::Root {
        r.iter()
            .map(|(id, e)| {
                let mut e = e.clone();
                e.remove("rect");
                (id.clone(), e)
            })
            .collect()
    };
    a.pages == b.pages
        && a.fields == b.fields
        && a.forms == b.forms
        && a.outline == b.outline
        && a.info == b.info
        && strip(&a.annots) == strip(&b.annots)
}

/// The pages of `after` whose content differs from `before`, or that `before` lacks, with their
/// new content package; pages `before` held live by the same id are compared by package.
fn changed_pages(before: &Document, after: &Document, snap: &Snapshot) -> Vec<(String, Vec<u8>)> {
    let old: std::collections::HashMap<String, pdfcraft_cos::ObjRef> = crate::read::page_refs(before).into_iter().map(|(r, id)| (id, r)).collect();
    let changed = changed_objects(before, after);
    let mut out = Vec::new();
    if changed.is_empty() {
        return out;
    }
    for (r, id) in crate::read::page_refs(after) {
        if snap.is_deleted(RootName::Pages, &id) {
            continue;
        }
        if old.contains_key(&id) && !reaches(after, r, &changed) {
            continue;
        }
        let Ok(now) = pagepack::package(after, r) else { continue };
        let same = old.get(&id).and_then(|o| pagepack::package(before, *o).ok()).is_some_and(|was| was == now);
        if !same {
            out.push((id, now));
        }
    }
    out
}

/// The object numbers whose value differs between `before` and `after`.
fn changed_objects(before: &Document, after: &Document) -> std::collections::HashSet<u32> {
    let mut nums = before.modified_objects();
    nums.extend(after.modified_objects());
    nums.sort_unstable();
    nums.dedup();
    nums.into_iter()
        .filter(|&n| {
            let r = pdfcraft_cos::ObjRef::new(n, after.generation(n));
            let (a, b) = (before.get(r), after.get(r));
            !Arc::ptr_eq(&a, &b) && a != b
        })
        .collect()
}

/// Whether page `page` or what it draws with (contents, resources, fonts, images, forms; not its
/// parent or annotations) is among `changed`. Out of budget counts as yes.
fn reaches(doc: &Document, page: pdfcraft_cos::ObjRef, changed: &std::collections::HashSet<u32>) -> bool {
    use pdfcraft_cos::Object;
    let mut budget = 100_000usize;
    let mut seen = std::collections::HashSet::new();
    let mut pending = vec![page];
    while let Some(r) = pending.pop() {
        if !seen.insert(r) {
            continue;
        }
        if changed.contains(&r.num) {
            return true;
        }
        let object = doc.get(r);
        let skip: &[&[u8]] = if r == page { &[b"Parent", b"Annots", b"B", b"StructParents"] } else { &[b"Parent", b"P"] };
        let mut stack: Vec<(&Object, usize)> = vec![(&object, 0)];
        while let Some((o, depth)) = stack.pop() {
            budget = match budget.checked_sub(1) {
                Some(b) => b,
                None => return true,
            };
            if depth > 32 {
                return true;
            }
            match o {
                Object::Ref(x) => pending.push(*x),
                Object::Array(v) => stack.extend(v.iter().map(|x| (x, depth + 1))),
                _ => {
                    if let Some(d) = o.as_dict() {
                        for (k, v) in d.iter() {
                            if depth > 0 || !skip.contains(&k.as_slice()) {
                                stack.push((v, depth + 1));
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

/// Write page `id`'s `content` as `value`: into the step's new entry for it, else as a key.
fn set_content(writes: &mut Vec<Write>, undo: &mut Vec<KeyWrite>, snap: &Snapshot, id: &str, value: Value) {
    for w in writes.iter_mut() {
        if let Write::Put { root: RootName::Pages, id: wid, entry } = w
            && wid == id
        {
            entry.insert(CONTENT.into(), value);
            return;
        }
    }
    let before = snap.pages.get(id).and_then(|e| e.get(CONTENT)).cloned().unwrap_or(Value::Null);
    writes.push(Write::Key { root: RootName::Pages, id: id.to_owned(), key: CONTENT.into(), value: value.clone() });
    undo.push(KeyWrite { root: RootName::Pages, id: id.to_owned(), key: CONTENT.into(), before, after: value });
}

/// A [`BaseValue::baked`] entry: `<page id>#<package sha256>`.
#[must_use]
pub fn baked_key(page: &str, sha: &str) -> String {
    format!("{page}#{sha}")
}

fn baked_entry(s: &str) -> bool {
    s.rsplit_once('#').is_some_and(|(page, sha)| !page.is_empty() && page.len() <= crate::schema::MAX_ID_LEN && is_sha256(sha))
}

/// Every page content package `snap` holds (in the room or superseded), as [`baked_key`]s.
#[must_use]
pub fn packages_held(snap: &Snapshot) -> Vec<String> {
    let mut out: Vec<String> = snap
        .pages
        .iter()
        .filter_map(|(id, e)| match crate::content::PageContent::of(e) {
            crate::content::PageContent::Package(p) => Some(baked_key(id, &p.sha256)),
            _ => None,
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Whether `snap` holds a page edit from an older build made after the room took a step: a
/// package naming no base (a new build always names one, the pinned file included) that the
/// step did not bake in (review O1, round 4).
#[must_use]
pub fn older_edit_after_step(snap: &Snapshot) -> bool {
    let Some(b) = base_of(snap) else { return false };
    snap.pages.iter().any(|(id, e)| {
        !crate::schema::deleted(e)
            && matches!(crate::content::PageContent::of(e), crate::content::PageContent::Package(p)
                if p.base.is_none() && !b.baked.contains(&baked_key(id, &p.sha256)))
    })
}

/// Split writes into updates within the replica's budget per update.
fn chunks(writes: &[Write]) -> Vec<Vec<Write>> {
    let mut out: Vec<Vec<Write>> = Vec::new();
    let mut size = 0;
    for w in writes {
        let n = w.size();
        if out.is_empty() || size + n > crate::schema::UPDATE_BUDGET {
            out.push(Vec::new());
            size = 0;
        }
        size += n;
        if let Some(last) = out.last_mut() {
            last.push(w.clone());
        }
    }
    out
}

/// What a purging step removed is purged: what it tombstoned itself, and what it removes for good
/// among earlier tombstones (review N1): deleted comments for Sanitize and Remove comments,
/// deleted fields for Sanitize and Remove fields, and for a redaction the deleted comments on the
/// pages it changed and deleted pages that carry redaction marks. Text is cleared; it is never
/// landed, restored or undone.
fn purge_writes(writes: &mut Vec<Write>, snap: &Snapshot, scope: crate::gate::PurgeScope, changed_pages: &[String]) {
    let mut gone: std::collections::BTreeSet<(RootName, String)> = std::collections::BTreeSet::new();
    for w in writes.iter() {
        if let Write::Key { root, id, key, value } = w
            && key == DEL
            && value.as_bool() == Some(true)
        {
            gone.insert((*root, id.clone()));
        }
    }
    let earlier = |root: RootName| {
        snap.root(root).iter().filter(|(_, e)| crate::schema::deleted(e) && !crate::schema::purged(e)).map(|(id, e)| (id.clone(), e))
    };
    if scope.annots {
        gone.extend(earlier(RootName::Annots).map(|(id, _)| (RootName::Annots, id)));
    }
    if scope.fields {
        gone.extend(earlier(RootName::Forms).map(|(id, _)| (RootName::Forms, id)));
    }
    if scope.redact {
        let page_of = |e: &crate::schema::Entry| e.get(crate::schema::PAGE).and_then(Value::as_str).map(str::to_owned);
        gone.extend(
            earlier(RootName::Annots).filter(|(_, e)| page_of(e).is_some_and(|p| changed_pages.contains(&p))).map(|(id, _)| (RootName::Annots, id)),
        );
        let marked: std::collections::BTreeSet<String> =
            snap.annots.values().filter(|e| e.get("sub").and_then(Value::as_str) == Some("Redact")).filter_map(page_of).collect();
        gone.extend(earlier(RootName::Pages).filter(|(id, _)| marked.contains(id)).map(|(id, _)| (RootName::Pages, id)));
    }
    for (root, id) in gone {
        writes.push(Write::Key { root, id: id.clone(), key: PURGED.into(), value: Value::Bool(true) });
        if root == RootName::Annots && snap.annots.get(&id).is_some_and(|e| e.contains_key(CONTENTS)) {
            writes.push(Write::Key { root, id, key: CONTENTS.into(), value: Value::from("") });
        }
    }
}

/// Whether an undo group is a step that removed things for good.
pub(crate) fn is_purge_group(g: &Group) -> bool {
    g.writes.iter().any(|w| w.root == RootName::Doc && w.id == PURGED)
}

/// Today's refusal of a whole-document edit, for a room where steps are off (design 6.3).
#[must_use]
pub fn todays_text(edit: &Edit) -> String {
    match pdfcraft_engine::live_scope(edit) {
        pdfcraft_engine::LiveClass::Refused(r) => r.text().to_owned(),
        _ => match edit {
            Edit::InsertPagesFrom { .. } | Edit::ReplacePages { .. } | Edit::SpawnTemplate { .. } => crate::gate::CONTENT_IN_PO_TEXT.to_owned(),
            _ => crate::gate::NOT_SHARED_TEXT.to_owned(),
        },
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn a_base_value_reads_back_and_junk_reads_as_none() {
        let b = BaseValue {
            generation: 2,
            sha256: "a".repeat(64),
            size: 3,
            inline: Some(vec![1, 2, 3]),
            kind: "redact".into(),
            by: "alice".into(),
            rewrite: true,
            last: false,
            chain: Vec::new(),
            baked: vec![baked_key("o12.0", &"e".repeat(64))],
        };
        assert_eq!(BaseValue::of(&b.value()), Some(b.clone()));
        let chained =
            BaseValue { chain: vec![Seg { sha256: "c".repeat(64), size: 9, full: true }, Seg { sha256: "d".repeat(64), size: 3, full: false }], ..b };
        assert_eq!(BaseValue::of(&chained.value()), Some(chained.clone()));
        let pinned = b"PINNED".to_vec();
        let whole = assemble(&chained, &pinned, |sha| (sha == "c".repeat(64)).then(|| Arc::new(b"012345678".to_vec())));
        assert_eq!(whole.as_deref(), Ok(&b"012345678\x01\x02\x03"[..]), "the full segment, then the inline update");
        let missing = BaseValue { inline: None, ..chained };
        assert_eq!(assemble(&missing, &pinned, |_| None), Err("c".repeat(64)));
        assert_eq!(BaseValue::of(&json!({"sha256": "x", "size": 1})), None);
        assert_eq!(BaseValue::of(&json!({"sha256": "a".repeat(64), "size": 9, "inline": "AQID"})), None, "inline must be the size it says");
        assert_eq!(BaseValue::of(&json!("junk")), None);
    }

    #[test]
    fn every_kind_has_its_own_what() {
        for k in [kind::PAGES, kind::FORM, kind::ATTACH, kind::ACCESS, kind::SCRIPTS, kind::REDACT, kind::SECURITY] {
            assert_ne!(what_key(k), "the document", "{k}");
        }
        assert_eq!(what_key("zzz"), "the document");
    }

    #[test]
    fn writes_split_within_the_update_budget() {
        let big = Value::from("x".repeat(crate::schema::UPDATE_BUDGET / 3));
        let w: Vec<Write> = (0..7).map(|i| Write::Key { root: RootName::Info, id: format!("k{i}"), key: VALUE.into(), value: big.clone() }).collect();
        let c = chunks(&w);
        assert!(c.len() >= 3);
        assert_eq!(c.iter().map(Vec::len).sum::<usize>(), 7);
    }
}
