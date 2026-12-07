//! Page content while live (PL1 §1, "How content edits merge", lane PO): ordered edits under
//! page locks, content packages inline or as blobs, and content undo.
//!
//! - **Ordered edits.** [`PdfLive::run_content`] takes the relay locks `page:<id>` of the pages an
//!   edit names, in id order, one after the other (so two editors never wait on each other in a
//!   circle), all or nothing: a lock still refused after [`GIVE_UP_MS`] gives the whole edit up
//!   and says who holds the page. Once every lock is held and the replica has applied the grant's
//!   sequence, the edit runs on the current pages ([`Session::run_ordered`]), each changed page is
//!   packaged (lane PK), and `content: {rev, sha256, size, inline?}` is written with `rev` one up.
//!   The locks are given back once the room has ordered the writes. A lock lost on the way takes
//!   the edit back and says so.
//! - **Edit modes.** [`PdfLive::begin_editing`] holds a page's lock while the person edits a text
//!   block or a selection there; a content edit on it commits and gives the lock back, as does
//!   [`PdfLive::end_editing`] and 30 s with no [`PdfLive::touch_editing`] (with a notice).
//! - **Packages.** Up to [`pagepack::MAX_INLINE_BYTES`] they go in the replica (`inline`, stored
//!   as bytes, read as base64 text); larger ones through the host's [`BlobClient`]. Every peer
//!   installs the package of each page into its engine (the page object, its id and annotations
//!   stay), fetching blobs with retries and backoff; [`PdfLive::loading_pages`] lists the pages
//!   still waiting, for a "loading page N" placeholder.
//! - **Content undo.** A content edit is one undo step whose content keys hold the package before
//!   and after. Undo and Redo of it are ordered edits under the same locks: they run only if every
//!   page still holds my package, else the step is skipped with a notice.
//! - **Deleted mid-edit.** A package is still written to a page someone deleted meanwhile; the
//!   editor is told, with Restore.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::Arc;

use craft_collab::{Hub, LockEvent};
use craft_live::LiveStatus;
use craft_live::ordered::{Action, Ordered, Polled};
use pdfcraft_cos::{Document, ObjRef};
use pdfcraft_engine::{Edit, EditError, LiveClass, OrderedPages, RemoteScope, Scope, Session, live_scope};
use pdfcraft_organize::PageId;
use pdfcraft_organize::pagepack::{self, MAX_PACKAGE_BYTES, Wire};
use serde_json::{Map, Value};

use crate::blob::{BlobClient, BlobDone, BlobError, b64_decode, b64_encode, is_sha256};
use crate::doc::{PdfDoc, Write};
use crate::gate::{Gate, SIGNED_TEXT};
use crate::kind::{Local, PdfEdit};
use crate::local::{Ctx, plan};
use crate::read::page_refs;
use crate::schema::{CONTENT, CONTENT_BASE, CONTENT_BLANK, CONTENT_DUP, DEL_BY, Entry, RootName, Snapshot, deleted};
use crate::session::PdfLive;
use crate::tomb::{Notice, Tomb};
use crate::undo::{Group, KeyWrite, run};

pub use craft_live::ordered::GIVE_UP_MS;

/// The relay scope of a page's content lock: `page:<id>`.
pub const SCOPE_PREFIX: &str = "page:";
/// How long an edit mode keeps its page with no change.
pub const IDLE_MS: f64 = 30_000.0;
/// The keys of a content package value.
pub const REV: &str = "rev";
pub const SHA256: &str = "sha256";
pub const SIZE: &str = "size";
pub const INLINE: &str = "inline";
/// The base file a package was made on (lane P1): a base's sha256, or [`PINNED`].
pub const BASE_KEY: &str = "base";
/// [`BASE_KEY`] of a package made on the room's pinned file. A new build always names its base,
/// so a package naming none is an older build's (review round 4).
pub const PINNED: &str = "pinned";

/// Fetches of a blob before it is given up (then [`PdfLive::retry_loading`]).
const FETCH_TRIES: u32 = 5;
/// Uploads of a blob before the edit is taken back.
const PUT_TRIES: u32 = 3;
/// The first retry's wait; each next one doubles it.
const BACKOFF_MS: f64 = 1_000.0;
/// Packages kept in memory for installs and undo (blobs can be fetched again).
const CACHE_BYTES: usize = 128 << 20;
/// My latest content writes remembered for the deleted-mid-edit notice.
const PUBLISHED_MAX: usize = 64;

/// The edit is still waiting for its locks or being shared.
pub const BUSY_TEXT: &str = "Another page change is still being shared. Try again in a moment.";
/// The pages moved while the edit waited for its locks.
pub const MOVED_TEXT: &str = "The pages moved while your change waited, so it didn't run. Please try again.";
/// A run's lock was lost before its change was shared.
pub const LOCK_LOST_TEXT: &str = "Someone else took the page while your change was being shared, so your change was taken back.";
/// An upload failed for good.
pub const UPLOAD_FAILED_TEXT: &str = "Your page change couldn't be uploaded for the other editors, so it was taken back.";
/// A host ran an ordered edit through `Session::apply` instead of [`PdfLive::run_content`].
pub const ORDERED_TEXT: &str = "Page content is changed through the page's lock while others edit.";

/// "Bob is editing page 3".
#[must_use]
pub fn page_busy_text(name: &str, page: usize) -> String {
    format!("{name} is editing page {page}")
}

/// An edit mode let go after [`IDLE_MS`].
#[must_use]
pub fn idle_text(page: usize) -> String {
    format!("Page {page} was let go after 30 seconds without a change, so others can edit it.")
}

/// An edit mode whose lock was lost.
#[must_use]
pub fn mode_lost_text(page: usize) -> String {
    format!("Your hold on page {page} ended, so others can edit it now.")
}

/// A page deleted before the edit could run.
#[must_use]
pub fn gone_text(page: usize) -> String {
    format!("Page {page} was deleted while your change waited, so it didn't run.")
}

/// "Bob deleted page 3; your edit is kept with it" (with Restore).
#[must_use]
pub fn deleted_mid_edit_text(name: &str, page: usize) -> String {
    format!("{name} deleted page {page}; your edit is kept with it")
}

/// Content undo (or redo) skipped because someone edited the page since.
#[must_use]
pub fn content_undo_skipped_text(page: usize) -> String {
    format!("Someone edited page {page} since; undo skipped")
}

/// A page whose package could not be fetched.
#[must_use]
pub fn load_failed_text(page: usize) -> String {
    format!("Page {page} couldn't be loaded from the other editors; it shows an earlier version here.")
}

/// Whether a package made on `base` (its [`BASE_KEY`]) is on the base the room names now. A
/// package naming no base (an older build) counts as made on the pinned file.
#[must_use]
pub fn made_on_room_base(base: Option<&str>, snap: &Snapshot) -> bool {
    match (base, crate::docstep::base_sha(snap)) {
        (None | Some(PINNED), None) => true,
        (Some(b), Some(room)) => b == room,
        _ => false,
    }
}

// ── the replica's content value ───────────────────────────────────────────────────────────────

/// A page content package as the replica names it.
#[derive(Clone, Debug, PartialEq)]
pub struct Package {
    pub rev: u64,
    pub sha256: String,
    pub size: u64,
    /// The package itself when it travels inline.
    pub inline: Option<Vec<u8>>,
    /// The base file the page was edited on (sha256; `None`: the pinned file). A package made on
    /// another base than the room's is superseded: a whole-document step baked the page into its
    /// base after it, or it was made on pages the step had already changed (lane P1, R1).
    pub base: Option<String>,
}

impl Package {
    /// The replica value (`inline` as base64 text; the replica stores it as bytes).
    #[must_use]
    pub fn value(&self) -> Value {
        let mut m = Map::new();
        m.insert(REV.into(), Value::from(self.rev));
        m.insert(SHA256.into(), Value::from(self.sha256.clone()));
        m.insert(SIZE.into(), Value::from(self.size));
        if let Some(b) = &self.inline {
            m.insert(INLINE.into(), Value::from(b64_encode(b)));
        }
        if let Some(b) = &self.base {
            m.insert(BASE_KEY.into(), Value::from(b.clone()));
        }
        Value::Object(m)
    }

    fn of(m: &Map<String, Value>) -> Option<Package> {
        let sha256 = m.get(SHA256)?.as_str().filter(|s| is_sha256(s))?.to_owned();
        let size = m.get(SIZE)?.as_u64().filter(|n| *n <= MAX_PACKAGE_BYTES as u64)?;
        let rev = m.get(REV)?.as_u64()?;
        let inline = match m.get(INLINE) {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.as_str().and_then(b64_decode).filter(|b| b.len() as u64 == size)?),
        };
        let base = m.get(BASE_KEY).and_then(Value::as_str).filter(|s| is_sha256(s) || *s == PINNED).map(str::to_owned);
        Some(Package { rev, sha256, size, inline, base })
    }
}

/// A page's `content` in the replica.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum PageContent {
    /// As in the pinned base file.
    Base,
    /// A blank page inserted live.
    Blank,
    /// A duplicate of that page's content.
    Dup(String),
    /// A content package (lane PO).
    Package(Package),
    /// A value this build does not read (a peer's junk): left as it is.
    Unknown,
}

impl PageContent {
    #[must_use]
    pub fn of(entry: &Entry) -> PageContent {
        match entry.get(CONTENT) {
            None => PageContent::Base,
            Some(Value::String(s)) if s == CONTENT_BASE => PageContent::Base,
            Some(Value::String(s)) if s == CONTENT_BLANK => PageContent::Blank,
            Some(Value::Object(m)) => match m.get(CONTENT_DUP).and_then(Value::as_str) {
                Some(d) => PageContent::Dup(d.to_owned()),
                None => Package::of(m).map_or(PageContent::Unknown, PageContent::Package),
            },
            Some(_) => PageContent::Unknown,
        }
    }

    /// The content as the room shows it: a package made on another base than the room's is
    /// superseded by that base (lane P1, R1), so it reads as [`PageContent::Base`].
    #[must_use]
    pub fn in_room(entry: &Entry, snap: &Snapshot) -> PageContent {
        match PageContent::of(entry) {
            PageContent::Package(p) if !made_on_room_base(p.base.as_deref(), snap) => PageContent::Base,
            c => c,
        }
    }

    fn rev(&self) -> u64 {
        match self {
            PageContent::Package(p) => p.rev,
            _ => 0,
        }
    }
}

/// Whether a `content` value is a package (it names a SHA-256), not `base`, `blank` or a dup.
#[must_use]
pub fn is_package(v: &Value) -> bool {
    v.as_object().is_some_and(|m| m.contains_key(SHA256))
}

/// Whether an undo group is a content step (it holds a page's `content` key).
pub(crate) fn is_content_group(g: &Group) -> bool {
    g.writes.iter().any(|w| w.root == RootName::Pages && w.key == CONTENT)
}

fn page_ref(doc: &Document, id: &str) -> Option<ObjRef> {
    page_refs(doc).into_iter().find(|(_, p)| p == id).map(|(r, _)| r)
}

/// Install the package of every live page of `snap` that has one into `doc` (the worker's save,
/// after [`crate::land_all`]). `fetch` gives a blob's bytes by SHA-256. Each package is checked
/// against its name. `Err` lists the pages left as they were, with why.
pub fn install_packages(doc: &mut Document, snap: &Snapshot, fetch: &mut dyn FnMut(&str) -> Option<Vec<u8>>) -> Result<(), Vec<String>> {
    let mut failed = Vec::new();
    for (id, e) in &snap.pages {
        if deleted(e) {
            continue;
        }
        let PageContent::Package(p) = PageContent::in_room(e, snap) else { continue };
        let bytes = match p.inline {
            Some(b) => Some(b),
            None => fetch(&p.sha256),
        };
        let Some(bytes) = bytes.filter(|b| pagepack::sha256_hex(b) == p.sha256) else {
            failed.push(format!("page {id}: its content package is missing"));
            continue;
        };
        let Some(r) = page_ref(doc, id) else {
            failed.push(format!("page {id}: not in the page tree"));
            continue;
        };
        if let Err(err) = pagepack::install(doc, r, &bytes) {
            failed.push(format!("page {id}: {err}"));
        }
    }
    if failed.is_empty() { Ok(()) } else { Err(failed) }
}

// ── the queue ─────────────────────────────────────────────────────────────────────────────────

/// What lane PO's queue sends through the link: one content edit's replica writes.
#[derive(Clone, Debug)]
pub struct Publish {
    /// Each chunk is one update (a page's package is up to 340 KiB of base64).
    pub(crate) chunks: Vec<Vec<Write>>,
    /// The undo step it records (an edit).
    pub(crate) undo: Option<Group>,
    /// The step it took, to move to the other stack (Undo or Redo).
    pub(crate) history: Option<(bool, Group)>,
    /// Rebuild the engine from the replica afterwards (Undo and Redo).
    pub(crate) resync: bool,
}

struct PageLock {
    ord: Ordered<()>,
    held: bool,
    asked: bool,
}

enum Kind {
    Edit(Box<Edit>),
    History { redo: bool, group: Group },
}

struct Upload {
    bytes: Arc<Vec<u8>>,
    tries: u32,
    next: f64,
    inflight: bool,
}

enum Phase {
    Locking,
    Uploading { publish: Box<Publish>, left: BTreeMap<String, Upload> },
    Publishing,
}

struct Job {
    kind: Kind,
    /// The pages it locks, in id order.
    ids: Vec<String>,
    /// Where each named page was (listed pages), or the whole order (every page).
    at: Vec<(String, usize)>,
    order: Option<Vec<String>>,
    started: f64,
    phase: Phase,
    /// The pages its writes touch.
    touched: Vec<String>,
}

struct Mode {
    id: String,
    last: f64,
}

struct Fetch {
    tries: u32,
    next: f64,
    inflight: bool,
    failed: bool,
}

/// An edit mode, as the host shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Editing {
    pub page: String,
    /// The lock is held (false while it is asked for).
    pub held: bool,
}

/// Lane PO's state in a [`PdfLive`].
#[derive(Default)]
pub(crate) struct ContentState {
    locks: BTreeMap<String, PageLock>,
    releasing: BTreeSet<String>,
    job: Option<Job>,
    mode: Option<Mode>,
    /// Pages another editor holds: page id -> their relay peer id.
    others: BTreeMap<String, String>,
    /// The package each page shows in this engine (absent: as the file or the land made it).
    installed: HashMap<String, String>,
    /// Each page's content before this engine first installed a package on it.
    base: HashMap<String, Arc<Vec<u8>>>,
    cache: HashMap<String, Arc<Vec<u8>>>,
    cache_order: VecDeque<String>,
    cache_bytes: usize,
    fetches: BTreeMap<String, Fetch>,
    loading: BTreeSet<String>,
    blobs: Option<Box<dyn BlobClient>>,
    published: VecDeque<String>,
    told: BTreeSet<String>,
    reconnecting: bool,
    other_events: Vec<LockEvent>,
    /// My latest content packages (page id, sha256), to tell when a step superseded one.
    pub(crate) mine: VecDeque<(String, String)>,
    /// Whole-document step uploads (lane P1): sha -> the bytes, whether one is on the way, and
    /// its answer once in.
    base_puts: BTreeMap<String, BasePut>,
}

/// One base file upload of a whole-document step.
pub(crate) struct BasePut {
    bytes: Arc<Vec<u8>>,
    tries: u32,
    next: f64,
    inflight: bool,
    pub(crate) done: Option<Result<(), BlobError>>,
}

impl ContentState {
    fn keep(&mut self, sha: &str, bytes: Arc<Vec<u8>>) {
        if self.cache.contains_key(sha) {
            return;
        }
        self.cache_bytes += bytes.len();
        self.cache.insert(sha.to_owned(), bytes);
        self.cache_order.push_back(sha.to_owned());
        while self.cache_bytes > CACHE_BYTES && self.cache_order.len() > 1 {
            if let Some(old) = self.cache_order.pop_front()
                && let Some(b) = self.cache.remove(&old)
            {
                self.cache_bytes -= b.len();
            }
        }
    }

    /// Fetch blob `sha` (a base file) into the cache, with the packages' retries.
    pub(crate) fn want_blob(&mut self, sha: &str, now: f64) {
        if !self.cache.contains_key(sha) {
            self.fetches.entry(sha.to_owned()).or_insert(Fetch { tries: 0, next: now, inflight: false, failed: false });
        }
    }

    /// Blob `sha`, when it is here.
    pub(crate) fn blob(&self, sha: &str) -> Option<Arc<Vec<u8>>> {
        self.cache.get(sha).cloned()
    }

    /// Whether fetching `sha` was given up.
    pub(crate) fn blob_failed(&self, sha: &str) -> bool {
        self.fetches.get(sha).is_some_and(|f| f.failed)
    }

    /// Keep `bytes` as blob `sha` (a base this window made or swapped to).
    pub(crate) fn keep_blob(&mut self, sha: &str, bytes: Arc<Vec<u8>>) {
        self.keep(sha, bytes);
    }

    /// Start uploading a base file.
    pub(crate) fn put_base(&mut self, sha: &str, bytes: Arc<Vec<u8>>, now: f64) {
        self.base_puts.insert(sha.to_owned(), BasePut { bytes, tries: 0, next: now, inflight: false, done: None });
    }

    /// The answer to a base upload, once in (taken).
    pub(crate) fn base_put_done(&mut self, sha: &str) -> Option<Result<(), BlobError>> {
        let done = self.base_puts.get_mut(sha)?.done.take()?;
        self.base_puts.remove(sha);
        Some(done)
    }

    /// Stop uploading a base or package of a step that failed.
    pub(crate) fn drop_base_put(&mut self, sha: &str) {
        self.base_puts.remove(sha);
    }

    /// Try a given-up fetch again, from the first backoff.
    pub(crate) fn retry_blob(&mut self, sha: &str) {
        if let Some(f) = self.fetches.get_mut(sha) {
            f.failed = false;
            f.tries = 0;
        }
    }

    /// Whether every live page's package in `snap` is installed in this engine, none loading.
    pub(crate) fn packages_installed(&self, snap: &Snapshot) -> bool {
        self.loading.is_empty()
            && snap.pages.iter().all(|(id, e)| {
                deleted(e)
                    || match PageContent::in_room(e, snap) {
                        PageContent::Package(p) => self.installed.get(id) == Some(&p.sha256),
                        _ => true,
                    }
            })
    }

    /// Whether this window can reach the blob store.
    pub(crate) fn has_blobs(&self) -> bool {
        self.blobs.is_some()
    }

    /// Forget which packages this engine installed: a new base holds them all.
    pub(crate) fn base_swapped(&mut self) {
        self.installed.clear();
        self.base.clear();
    }

    fn wanted(&self) -> BTreeSet<String> {
        let mut w: BTreeSet<String> = self.job.iter().flat_map(|j| j.ids.iter().cloned()).collect();
        w.extend(self.mode.iter().map(|m| m.id.clone()));
        w
    }
}

fn scope_of(id: &str) -> String {
    format!("{SCOPE_PREFIX}{id}")
}

fn page_of(scope: &str) -> Option<&str> {
    scope.strip_prefix(SCOPE_PREFIX)
}

fn event_scope(ev: &LockEvent) -> &str {
    match ev {
        LockEvent::Granted { scope, .. }
        | LockEvent::Denied { scope, .. }
        | LockEvent::Released { scope, .. }
        | LockEvent::HeldByOther { scope, .. }
        | LockEvent::Lost { scope, .. } => scope,
        // Step answers and room terms name no page.
        _ => "",
    }
}

fn act<H: Hub>(core: &mut craft_live::LiveEditing<H, crate::kind::Pdf>, id: &str, lock: &mut PageLock, actions: Vec<Action>) {
    for a in actions {
        match a {
            Action::SendLock => {
                if let Err(e) = core.lock(&scope_of(id)) {
                    log::debug!("pdfcraft-live: the lock on page {id} was not asked for: {e}");
                    lock.ord.ask_failed();
                }
            }
            Action::SendUnlock => {
                if let Err(e) = core.unlock(&scope_of(id)) {
                    log::debug!("pdfcraft-live: the lock on page {id} was not given back: {e}");
                }
            }
        }
    }
}

impl<H: Hub> PdfLive<H> {
    pub(crate) fn now(&self) -> f64 {
        let mut clock = self.clock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        (*clock)()
    }

    /// The page number (1-based, in this window's order) of page `id`, for notices.
    fn page_no(&self, id: &str) -> usize {
        let Some(snap) = self.replica().map(PdfDoc::view) else { return 0 };
        snap.all_pages_in_order().iter().position(|p| p == id).map_or(0, |i| i + 1)
    }

    fn name_of(&self, peer: &str) -> String {
        self.map.tombs.name(craft_live::uid_of(peer))
    }

    fn tell(&mut self, text: String, restore: Option<Tomb>) {
        self.map.notices.push(Notice { text, restore });
    }

    /// The host's blob store client (K3's routes); without one, packages larger than
    /// [`pagepack::MAX_INLINE_BYTES`] can't be shared or loaded.
    pub fn set_blob_client(&mut self, client: Box<dyn BlobClient>) {
        self.content.blobs = Some(client);
    }

    /// A renewed ticket for the blob client (the web page renews it every 480 s; the desktop's
    /// `Desk` hands on the launcher's with the hub's), so blob puts and gets keep working past
    /// the first ticket's expiry.
    pub fn set_blob_ticket(&mut self, ticket: &str) {
        if let Some(blobs) = self.content.blobs.as_mut() {
            blobs.set_ticket(ticket);
        }
    }

    /// Whether another editor holds page `id`: "Bob is editing page 3", to grey out the page's
    /// content commands with.
    #[must_use]
    pub fn page_busy(&self, id: &str) -> Option<String> {
        let holder = self.content.others.get(id)?;
        Some(page_busy_text(&self.name_of(holder), self.page_no(id)))
    }

    /// The pages whose newest content is still being fetched ("loading page N").
    #[must_use]
    pub fn loading_pages(&self) -> Vec<String> {
        self.content.loading.iter().cloned().collect()
    }

    /// Whether a content edit (or its Undo) is waiting for its locks or being shared.
    #[must_use]
    pub fn content_pending(&self) -> bool {
        self.content.job.is_some()
    }

    /// The edit mode, if any.
    #[must_use]
    pub fn editing(&self) -> Option<Editing> {
        let m = self.content.mode.as_ref()?;
        Some(Editing { page: m.id.clone(), held: self.content.locks.get(&m.id).is_some_and(|l| l.held) })
    }

    /// Lock events for scopes other than pages (PD and PE), which the pump takes off the link.
    pub fn take_other_lock_events(&mut self) -> Vec<LockEvent> {
        std::mem::take(&mut self.content.other_events)
    }

    /// Fetch the pages given up on again.
    pub fn retry_loading(&mut self) {
        for f in self.content.fetches.values_mut() {
            f.failed = false;
            f.tries = 0;
        }
    }

    /// How an ordered edit runs now: [`Gate::Ordered`] (through [`PdfLive::run_content`]), or
    /// refused with why (offline, another editor on one of its pages, another change pending).
    pub(crate) fn content_gate(&self, edit: &Edit) -> Gate {
        if !self.core.ordered_editable() {
            return Gate::Refused(self.core.not_editable());
        }
        if self.content.job.is_some() {
            return Gate::Refused(BUSY_TEXT.to_owned());
        }
        let ids = match self.pages_of(edit) {
            Ok((ids, _, _)) => ids,
            Err(why) => return Gate::Refused(why),
        };
        match ids.iter().find_map(|id| self.page_busy(id)) {
            Some(why) => Gate::Refused(why),
            None => Gate::Ordered,
        }
    }

    #[allow(clippy::type_complexity)]
    fn pages_of(&self, edit: &Edit) -> Result<(Vec<String>, Vec<(String, usize)>, Option<Vec<String>>), String> {
        let LiveClass::Ordered { pages } = live_scope(edit) else { return Err(ORDERED_TEXT.to_owned()) };
        let order = &self.map.order;
        let (mut ids, at, all) = match pages {
            OrderedPages::Listed(v) => {
                let at: Vec<(String, usize)> = v
                    .iter()
                    .map(|i| order.get(*i).map(|id| (id.clone(), *i)).ok_or_else(|| "That page is not in the document.".to_owned()))
                    .collect::<Result<_, _>>()?;
                (at.iter().map(|(id, _)| id.clone()).collect::<Vec<_>>(), at, None)
            }
            _ => (order.clone(), Vec::new(), Some(order.clone())),
        };
        ids.sort();
        ids.dedup();
        Ok((ids, at, all))
    }

    /// Run a page content edit (an [`Edit`] whose [`live_scope`] is ordered) under its pages'
    /// locks: it runs at a later pump, once the locks are held. `Err` is why it can't start.
    pub fn run_content(&mut self, edit: Edit) -> Result<(), String> {
        if self.map.signed {
            return Err(SIGNED_TEXT.to_owned());
        }
        if let Gate::Refused(why) = self.content_gate(&edit) {
            return Err(why);
        }
        let (ids, at, order) = self.pages_of(&edit)?;
        let now = self.now();
        self.content.job = Some(Job { kind: Kind::Edit(Box::new(edit)), ids, at, order, started: now, phase: Phase::Locking, touched: Vec::new() });
        self.drive_locks(now);
        Ok(())
    }

    /// Enter an edit mode (a text block, an object selection) on page `id`: its lock is asked
    /// for now and held until a content edit there commits, [`PdfLive::end_editing`], or
    /// [`IDLE_MS`] with no [`PdfLive::touch_editing`].
    pub fn begin_editing(&mut self, id: &str) -> Result<(), String> {
        if self.map.signed {
            return Err(SIGNED_TEXT.to_owned());
        }
        if !self.core.ordered_editable() {
            return Err(self.core.not_editable());
        }
        if let Some(why) = self.page_busy(id) {
            return Err(why);
        }
        if !self.map.order.iter().any(|p| p == id) {
            return Err("That page is not in the document.".to_owned());
        }
        let now = self.now();
        self.content.mode = Some(Mode { id: id.to_owned(), last: now });
        self.drive_locks(now);
        Ok(())
    }

    /// The person is still editing (resets the idle time).
    pub fn touch_editing(&mut self) {
        let now = self.now();
        if let Some(m) = &mut self.content.mode {
            m.last = now;
        }
    }

    /// Leave the edit mode: its lock is given back once this window's edits are shared.
    pub fn end_editing(&mut self) {
        self.content.mode = None;
    }

    /// Ask for the next lock each want needs: the job's in id order, one at a time, and the mode's.
    fn drive_locks(&mut self, now: f64) {
        let mut want: Vec<String> = Vec::new();
        if let Some(j) = &self.content.job
            && matches!(j.phase, Phase::Locking)
            && let Some(id) = j.ids.iter().find(|id| !self.content.locks.get(*id).is_some_and(|l| l.held))
        {
            want.push(id.clone());
        }
        if let Some(m) = &self.content.mode {
            want.push(m.id.clone());
        }
        for id in want {
            self.content.releasing.remove(&id);
            let lock =
                self.content.locks.entry(id.clone()).or_insert_with(|| PageLock { ord: Ordered::new(scope_of(&id)), held: false, asked: false });
            if lock.held || lock.asked {
                continue;
            }
            if let Ok(actions) = lock.ord.request((), now) {
                lock.asked = true;
                act(&mut self.core, &id, lock, actions);
            }
        }
    }

    /// Lane PO's part of a frame, after the link's pump.
    pub(crate) fn content_step(&mut self, session: &mut Session) {
        let now = self.now();
        // While another editor's step runs, no new content edit starts (one already asking for
        // or holding its locks finishes, so the step's holder, which waits for page holds and
        // installs, never runs on stale pages); while this window swaps to a new base nothing is
        // installed on the old pages. Blobs still come and go (lane P1).
        let in_flight =
            self.content.job.as_ref().is_some_and(|j| j.ids.iter().any(|id| self.content.locks.get(id).is_some_and(|l| l.asked || l.held)));
        if (self.core.paused().is_some() && !in_flight) || self.base_loading() {
            self.lock_events(now);
            // A text box held open on a page does not stall another editor's step: the hold is
            // let go (the box stays open; what is typed there runs as a page edit afterwards) and
            // the release goes out now (review N2).
            if self.core.paused().is_some() && self.content.mode.is_some() {
                self.content.mode = None;
            }
            self.release_unwanted();
            self.blob_answers(session, now);
            self.send_requests(now);
            return;
        }
        self.lock_events(now);
        self.poll_locks(session, now);
        self.drive_locks(now);
        self.advance(session, now);
        self.blob_answers(session, now);
        self.release_unwanted();
        self.reconcile(session, now);
        self.send_requests(now);
    }

    fn lock_events(&mut self, now: f64) {
        let status = self.core.status().clone();
        let rejoined = self.content.reconnecting && matches!(status, LiveStatus::Live { .. });
        if matches!(status, LiveStatus::Reconnecting) {
            self.content.reconnecting = true;
        } else if rejoined {
            self.content.reconnecting = false;
        }
        for ev in self.core.take_lock_events() {
            let Some(page) = page_of(event_scope(&ev)).map(str::to_owned) else {
                self.content.other_events.push(ev);
                continue;
            };
            match &ev {
                LockEvent::HeldByOther { holder, .. } | LockEvent::Denied { holder, .. } => {
                    self.content.others.insert(page.clone(), holder.clone());
                }
                LockEvent::Released { .. } => {
                    self.content.others.remove(&page);
                }
                _ => {}
            }
            if let Some(lock) = self.content.locks.get_mut(&page) {
                let actions = lock.ord.on_lock(&ev, now);
                act(&mut self.core, &page, lock, actions);
            }
        }
        if rejoined {
            for (id, lock) in &mut self.content.locks {
                let actions = lock.ord.rejoined(now);
                act(&mut self.core, id, lock, actions);
            }
        }
    }

    fn poll_locks(&mut self, session: &mut Session, now: f64) {
        let applied = self.core.newest_seq();
        let wanted = self.content.wanted();
        let mut gave_up: Vec<(String, String)> = Vec::new();
        let mut lost: Vec<String> = Vec::new();
        for (id, lock) in &mut self.content.locks {
            match lock.ord.poll(applied, now) {
                Polled::Run(()) => {
                    lock.held = true;
                    lock.asked = false;
                    if !wanted.contains(id) {
                        self.content.releasing.insert(id.clone());
                    }
                }
                Polled::GaveUp { holder, .. } => {
                    lock.asked = false;
                    if wanted.contains(id) {
                        gave_up.push((id.clone(), holder));
                    }
                }
                Polled::LockLost { .. } => {
                    lock.held = false;
                    // The unlock ends the dead fence; it is owed even though nothing is held.
                    let actions = lock.ord.finish(true);
                    act(&mut self.core, id, lock, actions);
                    lost.push(id.clone());
                }
                _ => {}
            }
        }
        for (id, holder) in gave_up {
            let text = if holder.is_empty() {
                format!("Page {} couldn't be locked for editing: the other editors did not answer.", self.page_no(&id))
            } else {
                page_busy_text(&self.name_of(&holder), self.page_no(&id))
            };
            if self.content.mode.as_ref().is_some_and(|m| m.id == id) {
                self.content.mode = None;
            }
            if self.content.job.as_ref().is_some_and(|j| j.ids.contains(&id)) {
                self.fail_job(session, Some(text));
            } else {
                self.tell(text, None);
            }
        }
        for id in lost {
            if self.content.mode.as_ref().is_some_and(|m| m.id == id) {
                self.content.mode = None;
                let n = self.page_no(&id);
                self.tell(mode_lost_text(n), None);
            }
            let running = self.content.job.as_ref().is_some_and(|j| j.ids.contains(&id) && !matches!(j.phase, Phase::Locking));
            if running {
                self.fail_job(session, Some(LOCK_LOST_TEXT.to_owned()));
            }
        }
    }

    /// End the job: its locks go back, an Undo or Redo goes back to its stack, and anything this
    /// engine changed that the replica does not hold is taken back.
    fn fail_job(&mut self, session: &mut Session, text: Option<String>) {
        let Some(job) = self.content.job.take() else { return };
        if let Kind::History { redo, group } = job.kind
            && matches!(job.phase, Phase::Locking)
        {
            self.map.undo.done(!redo, group);
        }
        if !matches!(job.phase, Phase::Locking) {
            self.resync(session);
        }
        if let Some(t) = text {
            self.tell(t, None);
        }
    }

    fn advance(&mut self, session: &mut Session, now: f64) {
        // A content Undo or Redo the engine asked for: an ordered job of its own.
        if self.content.job.is_none()
            && let Some((redo, group)) = self.map.content_history.pop()
        {
            let mut ids: Vec<String> = group.writes.iter().filter(|w| w.root == RootName::Pages && w.key == CONTENT).map(|w| w.id.clone()).collect();
            ids.sort();
            ids.dedup();
            self.content.job = Some(Job {
                kind: Kind::History { redo, group },
                ids,
                at: Vec::new(),
                order: None,
                started: now,
                phase: Phase::Locking,
                touched: Vec::new(),
            });
            self.drive_locks(now);
        }
        // Idle edit mode.
        let idle = self
            .content
            .mode
            .as_ref()
            .filter(|m| now - m.last > IDLE_MS && self.content.locks.get(&m.id).is_some_and(|l| l.held))
            .map(|m| m.id.clone());
        if let Some(id) = idle {
            let busy = self.content.job.as_ref().is_some_and(|j| j.ids.contains(&id));
            if !busy {
                self.content.mode = None;
                let n = self.page_no(&id);
                self.tell(idle_text(n), None);
            }
        }
        let Some(job) = &self.content.job else { return };
        let all_held = job.ids.iter().all(|id| self.content.locks.get(id).is_some_and(|l| l.held));
        let step = match &job.phase {
            Phase::Locking if all_held => 1,
            Phase::Locking if now - job.started > GIVE_UP_MS * 3.0 => 2,
            Phase::Uploading { left, .. } if left.is_empty() => 3,
            Phase::Publishing => 4,
            _ => 0,
        };
        match step {
            1 => self.run_job(session, now),
            // Each lock gives up on its own; this bounds a chain of grants and losses.
            2 => self.fail_job(session, Some("The pages couldn't be locked for editing in time. Please try again.".to_owned())),
            3 => {
                let Some(j) = self.content.job.as_mut() else { return };
                if let Phase::Uploading { publish, .. } = std::mem::replace(&mut j.phase, Phase::Publishing) {
                    self.send_publish(session, *publish);
                }
            }
            4 => {
                if std::mem::take(&mut self.map.publish_failed) {
                    self.fail_job(session, None);
                } else if self.core.local_settled() {
                    self.finish_job();
                }
            }
            _ => {}
        }
    }

    fn send_publish(&mut self, session: &mut Session, publish: Publish) {
        self.map.publish_failed = false;
        self.core.queue().push(PdfEdit::Publish(Box::new(publish)));
        self.flush(session);
        if std::mem::take(&mut self.map.publish_failed) {
            self.fail_job(session, None);
        }
    }

    fn finish_job(&mut self) {
        let Some(job) = self.content.job.take() else { return };
        for id in job.touched {
            self.content.published.retain(|p| *p != id);
            self.content.published.push_back(id);
            while self.content.published.len() > PUBLISHED_MAX {
                self.content.published.pop_front();
            }
        }
        // A content edit on the edit mode's page commits it.
        if self.content.mode.as_ref().is_some_and(|m| job.ids.contains(&m.id)) {
            self.content.mode = None;
        }
    }

    fn run_job(&mut self, session: &mut Session, now: f64) {
        let Some(job) = self.content.job.as_mut() else { return };
        let kind = std::mem::replace(&mut job.kind, Kind::Edit(Box::new(Edit::Batch { label: String::new(), edits: Vec::new() })));
        let out = match kind {
            Kind::Edit(edit) => self.run_edit(session, *edit),
            Kind::History { redo, group } => self.run_history(redo, group),
        };
        match out {
            Ok(Some((publish, uploads, touched))) => {
                let Some(job) = self.content.job.as_mut() else { return };
                job.touched = touched;
                if uploads.is_empty() {
                    job.phase = Phase::Publishing;
                    self.send_publish(session, publish);
                } else {
                    let left = uploads.into_iter().map(|(sha, bytes)| (sha, Upload { bytes, tries: 0, next: now, inflight: false })).collect();
                    job.phase = Phase::Uploading { publish: Box::new(publish), left };
                }
            }
            Ok(None) => {
                self.content.job = None;
            }
            Err(why) => {
                self.content.job = None;
                self.tell(why, None);
            }
        }
    }

    /// Run a content edit: check its pages, run it, package what changed. `Ok(None)` when it
    /// changed nothing.
    #[allow(clippy::type_complexity)]
    fn run_edit(&mut self, session: &mut Session, edit: Edit) -> Result<Option<(Publish, Vec<(String, Arc<Vec<u8>>)>, Vec<String>)>, String> {
        let snap = self.shared();
        let Some(job) = self.content.job.as_ref() else { return Ok(None) };
        let (ids, at, order) = (job.ids.clone(), job.at.clone(), job.order.clone());
        for id in &ids {
            if !snap.pages.contains_key(id) || snap.is_deleted(RootName::Pages, id) {
                return Err(gone_text(self.page_no(id)));
            }
        }
        let now_order = snap.page_order();
        let moved = match &order {
            Some(o) => *o != now_order,
            None => at.iter().any(|(id, i)| now_order.get(*i) != Some(id)),
        };
        if moved || self.map.order != now_order {
            return Err(MOVED_TEXT.to_owned());
        }
        let doc = self.map.doc;
        let before = session.live_cos(doc).cloned().ok_or_else(|| "The document is not open.".to_owned())?;
        let run = session.run_ordered(doc, edit.clone()).map_err(|e| e.to_string())?;
        let after = run.after;
        let take_back = |session: &mut Session, before: &Document| {
            let b = before.clone();
            if let Err(e) = session.apply_remote(doc, &[RemoteScope::Full], |ed| {
                *ed.cos_mut() = b;
                Ok(())
            }) {
                log::warn!("pdfcraft-live: a content edit was not taken back: {e}");
            }
        };
        let mut chunks = Vec::new();
        let mut undo = Vec::new();
        let mut uploads = Vec::new();
        let mut touched = Vec::new();
        let mut installs = Vec::new();
        for id in &ids {
            let (Some(rb), Some(ra)) = (page_ref(&before, id), page_ref(&after, id)) else { continue };
            let pkg = |d: &Document, r| pagepack::package(d, r).map_err(|e| format!("Page {} couldn't be shared: {e}", self.page_no(id)));
            let (old, new) = match (pkg(&before, rb), pkg(&after, ra)) {
                (Ok(o), Ok(n)) => (o, n),
                (Err(e), _) | (_, Err(e)) => {
                    take_back(session, &before);
                    return Err(e);
                }
            };
            if old == new {
                continue;
            }
            let Some(entry) = snap.pages.get(id) else { continue };
            let prev = entry.get(CONTENT).cloned().unwrap_or_else(|| Value::from(CONTENT_BASE));
            let rev = PageContent::of(entry).rev() + 1;
            let sha = pagepack::sha256_hex(&new);
            let inline = match pagepack::split_for_wire(&new) {
                Wire::Inline { .. } => Some(new.clone()),
                Wire::Blob { .. } => None,
            };
            let value = Package {
                rev,
                sha256: sha.clone(),
                size: new.len() as u64,
                inline: inline.clone(),
                base: Some(self.map.base_shown.clone().unwrap_or_else(|| PINNED.to_owned())),
            }
            .value();
            self.content.mine.push_back((id.clone(), sha.clone()));
            while self.content.mine.len() > PUBLISHED_MAX {
                self.content.mine.pop_front();
            }
            let new = Arc::new(new);
            if inline.is_none() {
                if self.content.blobs.is_none() {
                    take_back(session, &before);
                    return Err(format!("Page {} is too large to share without the file's blob store.", self.page_no(id)));
                }
                uploads.push((sha.clone(), new.clone()));
            }
            installs.push((id.clone(), sha, new, Arc::new(old)));
            chunks.push(vec![Write::Key { root: RootName::Pages, id: id.clone(), key: CONTENT.into(), value: value.clone() }]);
            undo.push(KeyWrite { root: RootName::Pages, id: id.clone(), key: CONTENT.into(), before: prev, after: value });
            touched.push(id.clone());
        }
        // What else the run changed (comments flattened onto a page, for one): shared as keys.
        let local = Local { before: before.clone(), after: after.clone(), edit: edit.clone(), scope: Scope::Full };
        let mut ctx = Ctx { space: self.map.space, next: &mut self.map.next, uid: &self.map.uid, replica: &snap, minted: &[], step: false };
        let keys = match plan(&mut ctx, &local) {
            Ok(p) => p,
            Err(why) => {
                take_back(session, &before);
                return Err(why);
            }
        };
        if touched.is_empty() && keys.writes.is_empty() {
            return Ok(None);
        }
        for (id, sha, new, old) in installs {
            if !self.content.installed.contains_key(&id) {
                self.content.base.entry(id.clone()).or_insert(old);
            }
            self.content.keep(&sha, new);
            self.content.installed.insert(id, sha);
        }
        self.map.mints.extend(keys.mints);
        let mut writes = keys.undo;
        writes.extend(undo);
        if !keys.writes.is_empty() {
            chunks.insert(0, keys.writes);
        }
        let publish = Publish { chunks, undo: Some(Group { writes, label: Some(edit.label()) }), history: None, resync: false };
        Ok(Some((publish, uploads, touched)))
    }

    /// Undo or Redo of a content step, under its pages' locks: all or nothing on the content.
    #[allow(clippy::type_complexity)]
    fn run_history(&mut self, redo: bool, group: Group) -> Result<Option<(Publish, Vec<(String, Arc<Vec<u8>>)>, Vec<String>)>, String> {
        let snap = self.shared();
        for w in group.writes.iter().filter(|w| w.root == RootName::Pages && w.key == CONTENT) {
            let now = snap.pages.get(&w.id).and_then(|e| e.get(CONTENT)).cloned().unwrap_or(Value::Null);
            if now != w.after {
                return Err(content_undo_skipped_text(self.page_no(&w.id)));
            }
        }
        let ran = run(&snap, &group);
        let touched: Vec<String> = group.writes.iter().filter(|w| w.root == RootName::Pages && w.key == CONTENT).map(|w| w.id.clone()).collect();
        let publish = Publish { chunks: vec![ran.writes], undo: None, history: Some((redo, ran.inverse)), resync: true };
        Ok(Some((publish, Vec::new(), touched)))
    }

    fn blob_answers(&mut self, session: &mut Session, now: f64) {
        let Some(blobs) = self.content.blobs.as_mut() else { return };
        let done = blobs.poll();
        for d in done {
            match d {
                BlobDone::Put { sha256, result } => {
                    if let Some(up) = self.content.base_puts.get_mut(&sha256) {
                        up.inflight = false;
                        match result {
                            Err(e) if e.retry() && up.tries + 1 < PUT_TRIES => {
                                up.tries += 1;
                                up.next = now + BACKOFF_MS * f64::from(1u32 << up.tries.min(10));
                            }
                            r => up.done = Some(r),
                        }
                        continue;
                    }
                    let Some(Job { phase: Phase::Uploading { left, .. }, .. }) = self.content.job.as_mut() else { continue };
                    let Some(up) = left.get_mut(&sha256) else { continue };
                    up.inflight = false;
                    match result {
                        Ok(()) => {
                            left.remove(&sha256);
                        }
                        Err(e) => {
                            up.tries += 1;
                            log::info!("pdfcraft-live: an upload failed ({e}), try {}", up.tries);
                            if !e.retry() || up.tries >= PUT_TRIES {
                                self.fail_job(session, Some(UPLOAD_FAILED_TEXT.to_owned()));
                            } else {
                                up.next = now + BACKOFF_MS * f64::from(1u32 << up.tries.min(10));
                            }
                        }
                    }
                }
                BlobDone::Got { sha256, result } => {
                    let Some(f) = self.content.fetches.get_mut(&sha256) else { continue };
                    f.inflight = false;
                    match result {
                        Ok(bytes) if pagepack::sha256_hex(&bytes) == sha256 => {
                            self.content.fetches.remove(&sha256);
                            self.content.keep(&sha256, Arc::new(bytes));
                        }
                        other => {
                            let retry = match &other {
                                Err(e) => e.retry(),
                                Ok(_) => true,
                            };
                            f.tries += 1;
                            if !retry || f.tries >= FETCH_TRIES {
                                f.failed = true;
                                let pages: Vec<String> = self.pages_wanting(&sha256);
                                for p in pages {
                                    let n = self.page_no(&p);
                                    self.tell(load_failed_text(n), None);
                                }
                            } else {
                                f.next = now + BACKOFF_MS * f64::from(1u32 << (f.tries - 1).min(10));
                            }
                        }
                    }
                }
            }
        }
    }

    fn pages_wanting(&self, sha: &str) -> Vec<String> {
        let Some(snap) = self.replica().map(PdfDoc::view) else { return Vec::new() };
        snap.pages
            .iter()
            .filter(|(_, e)| matches!(PageContent::in_room(e, snap), PageContent::Package(p) if p.sha256 == sha))
            .map(|(id, _)| id.clone())
            .collect()
    }

    fn send_requests(&mut self, now: f64) {
        let Some(blobs) = self.content.blobs.as_mut() else {
            // Nothing can fetch: give up at once, and say so.
            for up in self.content.base_puts.values_mut() {
                if up.done.is_none() {
                    up.done = Some(Err(BlobError::Refused("no blob store".into())));
                }
            }
            let stuck: Vec<String> = self.content.fetches.iter().filter(|(_, f)| !f.failed).map(|(s, _)| s.clone()).collect();
            for sha in stuck {
                if let Some(f) = self.content.fetches.get_mut(&sha) {
                    f.failed = true;
                }
                for p in self.pages_wanting(&sha) {
                    let n = self.page_no(&p);
                    self.tell(load_failed_text(n), None);
                }
            }
            return;
        };
        for (sha, f) in &mut self.content.fetches {
            if !f.inflight && !f.failed && f.next <= now {
                f.inflight = true;
                blobs.get(sha);
            }
        }
        for (sha, up) in &mut self.content.base_puts {
            if !up.inflight && up.done.is_none() && up.next <= now {
                up.inflight = true;
                blobs.put(sha, up.bytes.clone());
            }
        }
        if let Some(Job { phase: Phase::Uploading { left, .. }, .. }) = self.content.job.as_mut() {
            for (sha, up) in left.iter_mut() {
                if !up.inflight && up.next <= now {
                    up.inflight = true;
                    blobs.put(sha, up.bytes.clone());
                }
            }
        }
    }

    /// Give back each held lock nobody wants any more, once this window's edits are ordered.
    fn release_unwanted(&mut self) {
        let wanted = self.content.wanted();
        for (id, lock) in &self.content.locks {
            if lock.held && !wanted.contains(id) {
                self.content.releasing.insert(id.clone());
            }
        }
        if self.content.releasing.is_empty() || !self.core.local_settled() {
            return;
        }
        for id in std::mem::take(&mut self.content.releasing) {
            if wanted.contains(&id) {
                continue;
            }
            let Some(lock) = self.content.locks.get_mut(&id) else { continue };
            let actions = lock.ord.finish(true);
            lock.held = false;
            act(&mut self.core, &id, lock, actions);
        }
    }

    /// Bring this engine's page content in line with the replica's packages.
    fn reconcile(&mut self, session: &mut Session, now: f64) {
        // The kept view, not a whole read: this runs every frame (FX3).
        let Some(snap) = self.replica().map(PdfDoc::view_handle) else { return };
        let me = self.map.uid.clone();
        let mut loading = BTreeSet::new();
        for (id, e) in &snap.pages {
            if deleted(e) {
                let by = e.get(DEL_BY).and_then(Value::as_str).unwrap_or("").to_owned();
                if by != me && self.content.published.contains(id) && self.content.told.insert(id.clone()) {
                    let n = snap.all_pages_in_order().iter().position(|p| p == id).map_or(0, |i| i + 1);
                    let name = self.map.tombs.name(&by);
                    self.tell(deleted_mid_edit_text(&name, n), Some(Tomb { root: RootName::Pages, id: id.clone() }));
                }
                continue;
            }
            self.content.told.remove(id);
            match PageContent::in_room(e, &snap) {
                PageContent::Package(p) => {
                    if self.content.installed.get(id) == Some(&p.sha256) {
                        continue;
                    }
                    let bytes = match &p.inline {
                        Some(b) => Some(Arc::new(b.clone())),
                        None => self.content.cache.get(&p.sha256).cloned(),
                    };
                    let Some(bytes) = bytes else {
                        self.content.fetches.entry(p.sha256.clone()).or_insert(Fetch { tries: 0, next: now, inflight: false, failed: false });
                        loading.insert(id.clone());
                        continue;
                    };
                    if pagepack::sha256_hex(&bytes) != p.sha256 {
                        log::warn!("pdfcraft-live: page {id}'s package does not match its name");
                        continue;
                    }
                    if !self.content.installed.contains_key(id) && !self.content.base.contains_key(id) {
                        let cos = session.live_cos(self.map.doc);
                        if let Some(old) = cos.and_then(|c| page_ref(c, id).and_then(|r| pagepack::package(c, r).ok())) {
                            self.content.base.insert(id.clone(), Arc::new(old));
                        }
                    }
                    match self.install(session, id, &bytes) {
                        Ok(()) => {
                            self.content.keep(&p.sha256, bytes);
                            self.content.installed.insert(id.clone(), p.sha256.clone());
                        }
                        Err(e) => {
                            log::warn!("pdfcraft-live: page {id}'s content did not install: {e}");
                            // Not tried again until it changes.
                            self.content.installed.insert(id.clone(), p.sha256.clone());
                        }
                    }
                }
                _ => {
                    if self.content.installed.contains_key(id) {
                        match self.content.base.get(id).cloned() {
                            Some(b) => {
                                if let Err(e) = self.install(session, id, &b) {
                                    log::warn!("pdfcraft-live: page {id}'s earlier content did not install: {e}");
                                }
                            }
                            None => log::warn!("pdfcraft-live: page {id}'s earlier content is not known here"),
                        }
                        self.content.installed.remove(id);
                    }
                }
            }
        }
        self.content.loading = loading;
    }

    fn install(&mut self, session: &mut Session, id: &str, bytes: &[u8]) -> Result<(), String> {
        let doc = self.map.doc;
        let cos = session.live_cos(doc).ok_or_else(|| "not open".to_owned())?;
        let idx = page_refs(cos).iter().position(|(_, p)| p == id).ok_or_else(|| "not in the page tree".to_owned())?;
        let pid = PageId::parse(id).ok_or_else(|| "not a page id".to_owned())?;
        session
            .apply_remote(doc, &[RemoteScope::Content(vec![idx])], |ed| {
                let r = pdfcraft_organize::page_by_id(ed.cos(), &pid).ok_or_else(|| EditError::Invalid("no such page".into()))?;
                pagepack::install(ed.cos_mut(), r, bytes).map_err(|e| EditError::Invalid(e.to_string()))
            })
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn a_package_value_reads_back_and_junk_reads_as_unknown() {
        let p = Package { rev: 3, sha256: "a".repeat(64), size: 3, inline: Some(vec![1, 2, 3]), base: Some("b".repeat(64)) };
        let mut e = Entry::new();
        e.insert(CONTENT.into(), p.value());
        assert_eq!(PageContent::of(&e), PageContent::Package(p));
        for junk in [
            serde_json::json!({"rev": 1, "sha256": "zz", "size": 1}),
            serde_json::json!({"rev": 1, "sha256": "a".repeat(64), "size": 4, "inline": "AQID"}),
            serde_json::json!({"rev": -1, "sha256": "a".repeat(64), "size": 1}),
            serde_json::json!({"rev": 1, "sha256": "a".repeat(64), "size": u64::MAX}),
            serde_json::json!(7),
        ] {
            e.insert(CONTENT.into(), junk.clone());
            assert_eq!(PageContent::of(&e), PageContent::Unknown, "{junk}");
        }
    }
}
