//! `pdfcraft-cli live-worker`: PdfCraft's document service for live co-editing (PL1 §3).
//!
//! The worker loop (the notify endpoint, room tasks, service tickets, checkpoint-then-write saves
//! with `If-Match`, conflict copies on `412`, heartbeats, closing empty rooms) is
//! craft-live-worker's, shared by every Craft app. What is PdfCraft's is here:
//!
//! - only `.pdf` files are served, a room opens from the base the Nextcloud app pinned for the
//!   grant, and saves come at most every 10 s after the last edit and at least every 2 minutes;
//! - **refused at open**, with the reason in the log and told to the editors (a notice, then
//!   `ended`, so their page goes on without live editing): a file that needs a user password, a
//!   dynamic XFA form, a signed or certified file (owner answer 3), a damaged file that only a
//!   full rewrite would save, and a file whose shared state is over [`MAX_SEED_BYTES`];
//! - **each save** lands the checkpoint's state on the base: the page tree in replica order with
//!   tombstoned pages left out, every page content package installed (inline, or fetched from the
//!   room's blob store with the service ticket), then annotations, fields, form design, outline
//!   and information (`pdfcraft_live::land_all`, which writes `/PCLiveId` on pages and fields and
//!   `/NM` on annotations). That object graph is laid over the file as last saved and written
//!   with the engine's `Session::save_bytes`: always an incremental update, so the base, and each
//!   earlier save, is a byte prefix of the next. Nothing changed: nothing is appended.
//! - **blobs:** a package that is not in the replica inline is fetched as soon as the room holds
//!   it. A missing package holds back only the page that needs it: every other change saves on
//!   time, and that page keeps the content it had in the file as last written (blank for a page
//!   the file never had) until the package is here; the save after that writes it. The editors
//!   get a notice naming the page that waits, and another when it arrived. A failed fetch is
//!   tried again with backoff. Such a save reports itself partial
//!   ([`LiveDocument::last_save_complete`]): the room announces `saved` with the file's new ETag
//!   at the last complete save's sequence, so the editors' edits after it read unsaved until the
//!   page lands.
//!
//! Tickets, tokens and secrets are never logged.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use craft_collab::{Hub, Replica};
use craft_live::{Access, LiveEditing, SERVICE_UID, uid_of};
use craft_live_worker::{DocumentService, ENDED_KIND, LiveDocument, NOTICE_KIND, Secret};
use pdfcraft_engine::{DocId, EditError, RemoteScope, Session};
use pdfcraft_live::schema::{CONTENT, CONTENT_BLANK};
use pdfcraft_live::{MAX_SEED_BYTES, PageContent, Pdf, PdfDoc, PdfLive, Refs, Snapshot, install_packages, land_all};
use pdfcraft_organize::pagepack::{self, MAX_PACKAGE_BYTES};
use serde_json::{Value, json};

/// Save this long after the last edit (PL1 §3: a PDF save reads and lays over the whole file).
pub const QUIET_MS: u64 = 10_000;
/// Save at least this often while edits keep coming.
pub const MAX_UNSAVED_MS: u64 = 120_000;

/// Why a file is not edited live; each ends with what the editor sees next.
pub const PASSWORD_TEXT: &str = "This PDF needs a password to open, so it can't be edited live. It opens without live editing.";
pub const XFA_TEXT: &str = "This PDF is a dynamic XFA form, which can't be edited live. It opens without live editing.";
pub const SIGNED_TEXT: &str = "This PDF is signed or certified, so it can't be edited live. It opens without live editing.";
pub const DAMAGED_TEXT: &str =
    "This PDF is damaged and could only be saved by rewriting all of it, so it can't be edited live. It opens without live editing.";

/// The refusal for a file whose shared state is `n` bytes, over `cap`.
#[must_use]
pub fn too_large_text(n: usize, cap: usize) -> String {
    format!(
        "This PDF has too many comments, fields or bookmarks to edit live ({} KiB of shared state; at most {} KiB). It opens without live editing.",
        n.div_ceil(1024),
        cap / 1024
    )
}

/// The page numbers (1-based) whose new content has not reached the worker: told to the editors.
#[must_use]
pub fn waiting_text(pages: &[usize]) -> String {
    let p = page_list(pages);
    format!(
        "The new content of {p} hasn't reached the document service yet, so the file keeps its earlier version of {p}. Everything else is being saved. Keep this window open until it arrives."
    )
}

/// The waiting pages arrived: their content is in the next save.
#[must_use]
pub fn arrived_text(pages: &[usize]) -> String {
    format!("The new content of {} reached the document service and is saved with the next save.", page_list(pages))
}

fn page_list(pages: &[usize]) -> String {
    let n: Vec<String> = pages.iter().map(ToString::to_string).collect();
    match n.as_slice() {
        [one] => format!("page {one}"),
        [rest @ .., last] => format!("pages {} and {last}", rest.join(", ")),
        [] => "a page".to_owned(),
    }
}

/// The app's blob route, under the Nextcloud URL (K3): `GET …/<room>/<sha256>`.
const BLOB_PATH: &str = "/index.php/apps/craft_office/live/blob";
/// One blob fetch is given up after this long.
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
/// The first wait after a failed fetch, doubled on each failure up to [`RETRY_MAX`].
const RETRY_FIRST: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(60);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---- blobs -----------------------------------------------------------------------------------

/// Where page content packages too large for the replica are fetched from.
pub trait BlobFetch: Send + Sync {
    /// The bytes of blob `sha256` (lowercase hex) of room `room`. The error names no ticket.
    fn get(&self, room: &str, sha256: &str) -> Result<Vec<u8>, String>;
}

/// The room's live blob store in the Nextcloud app (K3): `GET` with a service ticket for the
/// room, minted with the relay secret like the worker's relay ticket.
pub struct HttpBlobs {
    base: String,
    relay_secret: Arc<Secret>,
    agent: ureq::Agent,
}

impl HttpBlobs {
    /// A store under the Nextcloud URL `nextcloud` (already checked by the worker's config).
    #[must_use]
    pub fn new(nextcloud: &str, relay_secret: Arc<Secret>) -> HttpBlobs {
        let tls = ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build();
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_global(Some(FETCH_TIMEOUT))
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .build()
            .new_agent();
        HttpBlobs { base: nextcloud.trim_end_matches('/').to_owned(), relay_secret, agent }
    }

    fn url(&self, room: &str, sha256: &str) -> String {
        format!("{}{BLOB_PATH}/{}/{sha256}", self.base, path_segment(room))
    }
}

/// `s` as one URL path segment: unreserved characters and `:` as they are, the rest escaped.
fn path_segment(s: &str) -> String {
    use std::fmt::Write as _;
    s.bytes().fold(String::with_capacity(s.len()), |mut out, b| {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b':') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
        out
    })
}

fn unix_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

impl BlobFetch for HttpBlobs {
    fn get(&self, room: &str, sha256: &str) -> Result<Vec<u8>, String> {
        let ticket = craft_live_worker::service_ticket(&self.relay_secret, room, unix_secs())?;
        let mut reply = self
            .agent
            .get(&self.url(room, sha256))
            .header("Authorization", format!("Craft {ticket}"))
            .call()
            .map_err(|e| format!("the blob store did not answer ({})", e.to_string().replace(&ticket, "…")))?;
        let status = reply.status().as_u16();
        if status != 200 {
            // K3's refusals are JSON `{error, message}`: the code is enough for the log.
            let body = reply.body_mut().with_config().limit(4096).read_to_vec().unwrap_or_default();
            let code = serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
                .filter(|c| c.len() <= 32 && c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
            return Err(match code {
                Some(c) => format!("the blob store answered {status} {c}"),
                None => format!("the blob store answered {status}"),
            });
        }
        // ureq refuses a body that reaches its limit, so one past the cap lets the cap itself in.
        reply.body_mut().with_config().limit(MAX_PACKAGE_BYTES as u64 + 1).read_to_vec().map_err(|_| "the blob did not arrive whole".to_owned())
    }
}

/// Run `f`, which blocks on the network, off the async worker threads when there are some.
fn blocking<T>(f: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => tokio::task::block_in_place(f),
        _ => f(),
    }
}

/// A page content package the worker needs: PO's `content` entry (`pdfcraft_live::Package`,
/// read by `PageContent::of` exactly as the editors read it).
#[derive(Clone, Debug, PartialEq)]
struct Package {
    sha256: String,
    size: usize,
    /// The bytes, when the package travels in the replica (checked against `sha256`).
    inline: Option<Arc<Vec<u8>>>,
}

/// The package page `entry` carries itself (a duplicate of a page names its source instead, and
/// PO defines that as the source's base content). `None` when there is none, or its inline bytes
/// are not what it names: the page then keeps its content, as `install_packages` would.
fn package_of(entry: &pdfcraft_live::Entry, snap: &Snapshot) -> Option<Package> {
    // A package made on another base than the room's is superseded by that base (lane P1).
    let PageContent::Package(p) = PageContent::in_room(entry, snap) else { return None };
    let size = usize::try_from(p.size).ok()?;
    if p.inline.as_ref().is_some_and(|b| pagepack::sha256_hex(b) != p.sha256) {
        return None;
    }
    Some(Package { sha256: p.sha256, size, inline: p.inline.map(Arc::new) })
}

/// The packages a worker holds, and when each missing one may be asked for again.
struct Blobs {
    fetch: Arc<dyn BlobFetch>,
    held: HashMap<String, Arc<Vec<u8>>>,
    /// Per sha: when the next try may go, and the wait after it fails again.
    retry: HashMap<String, (Instant, Duration)>,
    first_wait: Duration,
}

impl Blobs {
    /// Make every package of `needed` held: inline ones at once, the others fetched from `room`'s
    /// store (one whose retry is not due yet is skipped unless `now`). The shas still missing.
    fn ensure(&mut self, room: &str, needed: &[Package], now: bool) -> Vec<String> {
        let mut missing = Vec::new();
        for p in needed {
            if self.held.contains_key(&p.sha256) {
                continue;
            }
            if let Some(b) = &p.inline {
                self.held.insert(p.sha256.clone(), b.clone());
                continue;
            }
            if !now && self.retry.get(&p.sha256).is_some_and(|(at, _)| Instant::now() < *at) {
                missing.push(p.sha256.clone());
                continue;
            }
            let got = blocking(|| self.fetch.get(room, &p.sha256));
            match got {
                Ok(b) if b.len() == p.size && pagepack::sha256_hex(&b) == p.sha256 => {
                    self.retry.remove(&p.sha256);
                    self.held.insert(p.sha256.clone(), Arc::new(b));
                }
                other => {
                    let why = match other {
                        Ok(_) => "the bytes are not the ones named".to_owned(),
                        Err(e) => e,
                    };
                    let wait = self.retry.get(&p.sha256).map_or(self.first_wait, |(_, w)| (*w * 2).min(RETRY_MAX));
                    self.retry.insert(p.sha256.clone(), (Instant::now() + wait, wait));
                    log::warn!("live-worker: doc:{room}: page content {} could not be fetched ({why}); trying again", short(&p.sha256));
                    missing.push(p.sha256.clone());
                }
            }
        }
        missing
    }

    /// Forget every package not in `keep`.
    fn keep_only(&mut self, keep: &BTreeSet<String>) {
        self.held.retain(|k, _| keep.contains(k));
        self.retry.retain(|k, _| keep.contains(k));
    }
}

fn short(sha: &str) -> &str {
    sha.get(..12).unwrap_or(sha)
}

// ---- the save plan ---------------------------------------------------------------------------

/// What a save writes over the base: the shared state as it is (`land_all` makes a page with a
/// package blank and follows duplicates to their source's base, lane PO), and the package each
/// page carries, by page id, installed after it with `install_packages`.
#[derive(Clone, Debug, Default, PartialEq)]
struct Plan {
    snap: Snapshot,
    installs: BTreeMap<String, String>,
    /// The base file the room names (lane P1): `None` for the pinned file.
    base: Option<pdfcraft_live::BaseValue>,
}

/// The package each page of `snap` carries, by page id, and the packages that needs (deleted
/// pages' too, so a Restore has them).
fn packages_of(snap: &Snapshot) -> (BTreeMap<String, String>, Vec<Package>) {
    let mut installs = BTreeMap::new();
    let mut needed: Vec<Package> = Vec::new();
    // The base file of a whole-document step travels like a package.
    if let Some(b) = pdfcraft_live::base_of(snap) {
        if b.chain.is_empty() {
            if b.inline.as_ref().is_none_or(|i| pagepack::sha256_hex(i) == b.sha256)
                && let Ok(size) = usize::try_from(b.size)
            {
                needed.push(Package { sha256: b.sha256.clone(), size, inline: b.inline.map(Arc::new) });
            }
        } else {
            // A chained base: every segment, the last one inline when it travels so.
            let last = b.chain.len() - 1;
            for (i, seg) in b.chain.iter().enumerate() {
                let inline = if i == last { b.inline.clone().filter(|x| pagepack::sha256_hex(x) == seg.sha256).map(Arc::new) } else { None };
                if let Ok(size) = usize::try_from(seg.size) {
                    needed.push(Package { sha256: seg.sha256.clone(), size, inline });
                }
            }
        }
    }
    for (id, e) in &snap.pages {
        let Some(p) = package_of(e, snap) else { continue };
        installs.insert(id.clone(), p.sha256.clone());
        if !needed.iter().any(|n| n.sha256 == p.sha256) {
            needed.push(p);
        }
    }
    (installs, needed)
}

/// The plan for `snap`, and the packages it needs.
fn plan_of(snap: &Snapshot) -> (Plan, Vec<Package>) {
    let (installs, needed) = packages_of(snap);
    (Plan { snap: snap.clone(), installs, base: pdfcraft_live::base_of(snap) }, needed)
}

/// The pages of `installs` whose package is one of `missing`.
fn pages_missing(installs: &BTreeMap<String, String>, missing: &[String]) -> BTreeSet<String> {
    installs.iter().filter(|(_, sha)| missing.contains(sha)).map(|(id, _)| id.clone()).collect()
}

/// `snap` with each page of `pages` holding the content it has in `last` (the state the file was
/// last written from), or blank for a page that file never had: what a save writes while those
/// pages' packages are not here. Everything else is as in `snap`.
fn held_back(snap: &Snapshot, pages: &BTreeSet<String>, last: &Snapshot) -> Snapshot {
    let mut out = snap.clone();
    for id in pages {
        let Some(e) = out.pages.get_mut(id) else { continue };
        match last.pages.get(id) {
            Some(l) => match l.get(CONTENT) {
                Some(c) => {
                    e.insert(CONTENT.to_owned(), c.clone());
                }
                None => {
                    e.remove(CONTENT);
                }
            },
            None => {
                e.insert(CONTENT.to_owned(), Value::from(CONTENT_BLANK));
            }
        }
    }
    out
}

// ---- the service -----------------------------------------------------------------------------

/// PdfCraft's document service: PDF files (`.pdf`) only.
pub struct PdfService {
    pub blobs: Arc<dyn BlobFetch>,
    /// The largest shared state a room takes ([`MAX_SEED_BYTES`]; smaller in tests).
    pub seed_cap: usize,
    /// The first wait after a failed blob fetch.
    pub retry_first: Duration,
    /// [`pdfcraft_live::schema`], named on every connection.
    pub schema: String,
}

impl PdfService {
    #[must_use]
    pub fn new(blobs: Arc<dyn BlobFetch>) -> PdfService {
        PdfService { blobs, seed_cap: MAX_SEED_BYTES, retry_first: RETRY_FIRST, schema: pdfcraft_live::schema() }
    }
}

/// A PDF open in a live session in the worker: the engine session following the room, and what
/// the saves need. The worker never edits; it only follows the room and saves it.
pub struct PdfWorkerDoc<H: Hub> {
    live: PdfLive<H>,
    session: Session,
    doc: DocId,
    /// The room id as the app and the blob store know it (no `doc:` prefix); never a ticket.
    room: String,
    /// The room as the hub names it (with its `doc:` prefix), for notices.
    doc_id: String,
    /// The pinned base.
    base: Arc<Vec<u8>>,
    blobs: Mutex<Blobs>,
    view: View,
    /// The last file written, and the plan it was written from.
    last: Mutex<Saved>,
    /// The last save wrote every page's content (none was held back).
    complete: AtomicBool,
    /// A final step's file was written: the editors' sessions end (told again to anyone who
    /// joins after), and nothing later is written.
    final_written: AtomicBool,
    /// Editors in the room when the end was last told.
    told_end: usize,
    /// An older build's page edit reached the room after a step (review O1): the editors'
    /// sessions end with [`UPDATE_TEXT`] (the relay normally refuses such editors already).
    outdated: bool,
    /// Since when the room's base file has not arrived (review N3).
    base_missing_since: Mutex<Option<Instant>>,
}

/// What the room is seen as holding: the newest shared state read, and that state with each page
/// whose package is not here holding its content as last written (what
/// [`LiveDocument::snapshot`] reports, and what a save writes).
struct View {
    key: (u64, u64),
    latest: Arc<Snapshot>,
    shown: Arc<Snapshot>,
    /// The packages still missing (sha256).
    missing: Vec<String>,
    /// The live pages the editors were told wait for their content.
    told: BTreeSet<String>,
}

struct Saved {
    plan: Plan,
    bytes: Arc<Vec<u8>>,
}

/// Whether `name` is a PDF (`.pdf`), the only format edited live here.
fn is_pdf(name: &str) -> bool {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    base.rsplit_once('.').is_some_and(|(stem, ext)| !stem.is_empty() && ext.eq_ignore_ascii_case("pdf"))
}

/// Whether the catalog asks for a certification signature (`/Perms /DocMDP`).
fn certified(cos: &pdfcraft_cos::Document) -> bool {
    let Some(root) = cos.root() else { return false };
    let catalog = cos.get(root);
    let Some(perms) = catalog.as_dict().and_then(|d| d.get(b"Perms")) else { return false };
    cos.resolve(perms).as_dict().is_some_and(|p| p.contains(b"DocMDP"))
}

/// Open `base` in `session` for the worker, or say why it is not edited live.
fn open_checked(session: &mut Session, name: &str, base: &Arc<Vec<u8>>, seed_cap: usize) -> Result<DocId, String> {
    use pdfcraft_render::{OpenError, Xfa};
    match pdfcraft_render::inspect(base.clone(), None) {
        Err(OpenError::NeedsPassword | OpenError::WrongPassword) => return Err(PASSWORD_TEXT.to_owned()),
        Err(e) => return Err(format!("the file does not open: {e}")),
        Ok(info) if info.xfa == Some(Xfa::Dynamic) => return Err(XFA_TEXT.to_owned()),
        Ok(_) => {}
    }
    let doc = session.open(name, None, base.clone(), None).map_err(|e| match e {
        OpenError::NeedsPassword | OpenError::WrongPassword => PASSWORD_TEXT.to_owned(),
        e => format!("the file does not open: {e}"),
    })?;
    let cos = session.live_cos(doc).ok_or_else(|| "the file opens read-only".to_owned())?;
    if session.get(doc).is_some_and(pdfcraft_engine::Document::is_signed) || certified(cos) {
        return Err(SIGNED_TEXT.to_owned());
    }
    if cos.reconstructed() || cos.full_save_required() {
        return Err(DAMAGED_TEXT.to_owned());
    }
    let seed = pdfcraft_live::snapshot(cos);
    let size = PdfDoc::seeded(&seed).map_err(|e| format!("the shared document could not be made: {e}"))?.state_bytes();
    if size > seed_cap {
        return Err(too_large_text(size, seed_cap));
    }
    Ok(doc)
}

/// Tell the editors in `room` why the worker leaves it: a notice, then `ended`, which ends their
/// live session (the page goes on without live editing).
fn refuse<H: Hub>(mut hub: H, room: &str, why: &str) {
    for (kind, key) in [(NOTICE_KIND, "text"), (ENDED_KIND, "reason")] {
        let msg = craft_collab::ClientMsg::Ephemeral { doc: room.to_owned(), kind: kind.to_owned(), payload: json!({ key: why }) };
        if let Err(e) = hub.send(msg) {
            log::warn!("live-worker: {room}: the editors could not be told: {e}");
        }
    }
    let _ = hub.poll();
}

impl DocumentService for PdfService {
    type Doc<H: Hub> = PdfWorkerDoc<H>;

    fn accepts(&self, file_name: &str) -> bool {
        is_pdf(file_name)
    }

    fn refusal(&self, file_name: &str) -> String {
        format!("only .pdf files are edited live here, not {file_name}")
    }

    /// Refuses, naming the reason in the log and to the editors, what is never live (see the
    /// module).
    fn open<H: Hub>(&self, hub: H, room: &str, file_name: &str, bytes: &[u8]) -> Result<PdfWorkerDoc<H>, String> {
        let base = Arc::new(bytes.to_vec());
        let mut session = Session::new();
        // The worker runs no document scripts: it only follows the room.
        session.set_javascript(false);
        let doc = match open_checked(&mut session, file_name, &base, self.seed_cap) {
            Ok(doc) => doc,
            Err(why) => {
                log::warn!("live-worker: {room}: not edited live: {why}");
                refuse(hub, room, &why);
                return Err(why);
            }
        };
        let live = PdfLive::start(hub, room, &mut session, doc, SERVICE_UID, Access::Edit).map_err(|e| e.to_string())?;
        let seed = Arc::new(live.shared());
        let (plan, _) = plan_of(&seed);
        let blobs = Blobs { fetch: self.blobs.clone(), held: HashMap::new(), retry: HashMap::new(), first_wait: self.retry_first };
        Ok(PdfWorkerDoc {
            live,
            session,
            doc,
            room: room.strip_prefix("doc:").unwrap_or(room).to_owned(),
            doc_id: room.to_owned(),
            base: base.clone(),
            blobs: Mutex::new(blobs),
            view: View { key: (0, 0), latest: seed.clone(), shown: seed, missing: Vec::new(), told: BTreeSet::new() },
            last: Mutex::new(Saved { plan, bytes: base }),
            complete: AtomicBool::new(true),
            final_written: AtomicBool::new(false),
            told_end: 0,
            outdated: false,
            base_missing_since: Mutex::new(None),
        })
    }

    fn cadence(&self) -> (u64, u64) {
        (QUIET_MS, MAX_UNSAVED_MS)
    }

    /// Every editor seeds from the base the app pinned when the room opened, so the worker does
    /// too, and every save is an incremental update of it.
    fn pinned_base(&self) -> bool {
        true
    }

    /// The editors' schema (`pdfcraft/1_<build>`), so the relay pins the room to it.
    fn schema(&self) -> &str {
        &self.schema
    }

    /// Saves whole-document steps (lane P1): the room's base file and what is landed on it.
    fn saves_steps(&self) -> bool {
        true
    }
}

impl<H: Hub> PdfWorkerDoc<H> {
    /// Read the room's state when it moved, and fetch the packages it needs. A page whose package
    /// is still missing keeps its content as last written in the state reported, and the editors
    /// are told it waits; every other change shows at once.
    fn refresh(&mut self) {
        let generation = self.session.get(self.doc).map_or(0, pdfcraft_engine::Document::edit_generation);
        let key = (self.live.core().newest_seq(), generation);
        if key != self.view.key {
            self.view.key = key;
            let now = self.live.shared();
            if now != *self.view.latest {
                self.view.latest = Arc::new(now);
            }
        } else if self.view.missing.is_empty() {
            return;
        }
        let (installs, needed) = packages_of(&self.view.latest);
        let mut blobs = lock(&self.blobs);
        let missing = blobs.ensure(&self.room, &needed, false);
        let waiting = pages_missing(&installs, &missing);
        let shown =
            if waiting.is_empty() { self.view.latest.clone() } else { Arc::new(held_back(&self.view.latest, &waiting, &lock(&self.last).plan.snap)) };
        // The same content keeps its identity, so the loop sees no change.
        if !Arc::ptr_eq(&shown, &self.view.shown) && *shown != *self.view.shown {
            self.view.shown = shown;
        }
        if missing.is_empty() {
            if !self.view.missing.is_empty() {
                log::info!("live-worker: doc:{}: the page content arrived; it is saved with the next save", self.room);
            }
            // Only the packages the room or the file still use are kept.
            let mut keep: BTreeSet<String> = installs.into_values().collect();
            keep.extend(lock(&self.last).plan.installs.values().cloned());
            // The room's base and its segments too (lane P1).
            keep.extend(needed.iter().map(|p| p.sha256.clone()));
            blobs.keep_only(&keep);
        } else if missing != self.view.missing {
            log::warn!(
                "live-worker: doc:{}: waiting for the content of {} page package(s); those pages keep their saved content, everything else saves",
                self.room,
                missing.len()
            );
        }
        drop(blobs);
        self.view.missing = missing;
        self.tell_waiting(&waiting);
    }

    /// Tell the editors which live pages started waiting for their content, and which arrived.
    fn tell_waiting(&mut self, waiting: &BTreeSet<String>) {
        if waiting.is_empty() && self.view.told.is_empty() {
            return;
        }
        let order = self.view.latest.page_order();
        let number = |ids: &BTreeSet<String>| -> Vec<usize> {
            let mut n: Vec<usize> = ids.iter().filter_map(|id| order.iter().position(|o| o == id)).map(|i| i + 1).collect();
            n.sort_unstable();
            n
        };
        let now: BTreeSet<String> = waiting.iter().filter(|id| order.contains(id)).cloned().collect();
        // A told page that left the order still waiting (deleted) did not arrive.
        let arrived: BTreeSet<String> = self.view.told.iter().filter(|id| !waiting.contains(*id)).cloned().collect();
        let arrived = number(&arrived);
        if !arrived.is_empty() {
            self.tell(&arrived_text(&arrived));
        }
        if now.iter().any(|id| !self.view.told.contains(id)) {
            self.tell(&waiting_text(&number(&now)));
        }
        self.view.told = now;
    }

    /// A `notice` for every editor in the room.
    fn tell(&mut self, text: &str) {
        let msg = craft_collab::ClientMsg::Ephemeral { doc: self.doc_id.clone(), kind: NOTICE_KIND.to_owned(), payload: json!({ "text": text }) };
        if let Err(e) = self.live.core_mut().hub_mut().send(msg) {
            log::warn!("live-worker: doc:{}: a notice did not go out: {e}", self.room);
        }
    }

    /// The bytes of the base `plan` names: the pinned file, or a whole-document step's base
    /// (fetched, checked, and never a signed or password-protected one: the e-sign rule).
    fn base_bytes(&self, plan: &Plan, blobs: &Blobs) -> Result<Arc<Vec<u8>>, String> {
        let Some(b) = &plan.base else { return Ok(self.base.clone()) };
        let bytes = match blobs.held.get(&b.sha256).cloned() {
            Some(x) => x,
            None => Arc::new(
                pdfcraft_live::docstep::assemble(b, &self.base, |sha| blobs.held.get(sha).cloned())
                    .map_err(|_| "the room's base file is not here yet".to_owned())?,
            ),
        };
        if pagepack::sha256_hex(&bytes) != b.sha256 || bytes.len() as u64 != b.size {
            return Err("the room's base file is not the one it names; it is not saved".into());
        }
        if !b.last && !pdfcraft_live::docstep::base_allowed(&bytes) {
            return Err("the room's base file is signed or needs a password; it is not saved".into());
        }
        if self.session.get(self.doc).is_some_and(pdfcraft_engine::Document::is_signed) {
            return Err("the file is signed; a new base is never written over it".into());
        }
        Ok(bytes)
    }

    /// The base with `plan` landed on it: the object graph a save writes.
    fn landed(&self, plan: &Plan, blobs: &Blobs, base: &Arc<Vec<u8>>) -> Result<pdfcraft_cos::Document, String> {
        let mut doc = pdfcraft_cos::Document::open(base.clone()).map_err(|e| format!("the base does not open: {e}"))?;
        let landing = land_all(&mut doc, &plan.snap, &mut Refs::default())?;
        for f in &landing.failed {
            log::warn!("live-worker: doc:{}: {f}", self.room);
        }
        if landing.skipped > 0 {
            log::info!("live-worker: doc:{}: {} shared entries did not land", self.room, landing.skipped);
        }
        if let Some(id) = plan.installs.iter().find(|(_, sha)| !blobs.held.contains_key(*sha)).map(|(id, _)| id) {
            return Err(format!("page {id}'s content is not here"));
        }
        // PO's install (a deleted page is not in the tree: its package waits with it). A package
        // it refuses leaves that page with the content it had.
        if let Err(failed) = install_packages(&mut doc, &plan.snap, &mut |sha| blobs.held.get(sha).map(|b| b.to_vec())) {
            for f in failed {
                log::warn!("live-worker: doc:{}: {f}; the page keeps the content it had", self.room);
            }
        }
        Ok(doc)
    }
}

/// `want` laid over the file `prev` and written as an incremental update of it, through the
/// engine's own save; the bytes are checked to open again before they are handed out.
fn append(prev: &Arc<Vec<u8>>, want: &pdfcraft_cos::Document, name: &str) -> Result<Arc<Vec<u8>>, String> {
    let mut session = Session::new();
    session.set_javascript(false);
    let id = session.open(name, None, prev.clone(), None).map_err(|e| format!("the file as last saved does not open: {e}"))?;
    session
        .apply_remote(id, &[RemoteScope::Full], |ed| ed.cos_mut().overlay_changes_from(want).map_err(|e| EditError::Invalid(e.to_string())))
        .map_err(|e| format!("the shared state did not land: {e}"))?;
    let bytes = session.save_bytes(id).map_err(|e| e.to_string())?;
    session.check_save(id, &bytes).map_err(|e| format!("the written PDF does not open again: {e}"))?;
    if !bytes.starts_with(prev) {
        return Err("the save was not an incremental update of the file".into());
    }
    Ok(bytes)
}

/// The editors' text when an older build edited a room that holds a whole-document step.
pub const UPDATE_TEXT: &str = "This file was changed with a newer udinCraft. Update udinCraft to edit it live.";
/// How long the room's base file may stay missing before saving stops (review N3).
pub const BASE_GIVE_UP: Duration = Duration::from_secs(10 * 60);

/// The editors' text when a final step (protection changed) ends the room.
pub const FINAL_TEXT: &str = pdfcraft_live::docstep::FINAL_TEXT;

/// Whether a final step's file may be written as the file: a PDF that either needs its new
/// password (nothing more can be checked without it) or opens and carries no signature.
fn final_allowed(bytes: &Arc<Vec<u8>>) -> bool {
    if !bytes.starts_with(b"%PDF-") {
        return false;
    }
    match pdfcraft_render::inspect(bytes.clone(), None) {
        Err(pdfcraft_render::OpenError::NeedsPassword | pdfcraft_render::OpenError::WrongPassword) => true,
        Err(_) => false,
        Ok(_) => {
            pdfcraft_live::docstep::base_allowed(bytes) || {
                let mut s = Session::new();
                s.set_javascript(false);
                s.open("final.pdf", None, bytes.clone(), None).is_ok_and(|id| s.get(id).is_some_and(|d| !d.is_signed()))
            }
        }
    }
}

/// `want` laid over the base `base` and written whole (no earlier revision kept), through the
/// engine's own full save; the bytes are checked to open again.
fn rewrite(base: &Arc<Vec<u8>>, want: &pdfcraft_cos::Document, name: &str) -> Result<Arc<Vec<u8>>, String> {
    let mut session = Session::new();
    session.set_javascript(false);
    let id = session.open(name, None, base.clone(), None).map_err(|e| format!("the base does not open: {e}"))?;
    session
        .apply_remote(id, &[RemoteScope::Full], |ed| ed.cos_mut().overlay_changes_from(want).map_err(|e| EditError::Invalid(e.to_string())))
        .map_err(|e| format!("the shared state did not land: {e}"))?;
    let bytes = session.save_full_bytes(id).map_err(|e| e.to_string())?;
    session.check_save(id, &bytes).map_err(|e| format!("the written PDF does not open again: {e}"))?;
    Ok(bytes)
}

impl<H: Hub> LiveDocument<H> for PdfWorkerDoc<H> {
    type Kind = Pdf;
    /// The room's shared state, each page whose package is not here holding its content as last
    /// written.
    type Snapshot = Arc<Snapshot>;

    fn live(&self) -> &LiveEditing<H, Pdf> {
        self.live.core()
    }

    fn live_mut(&mut self) -> &mut LiveEditing<H, Pdf> {
        self.live.core_mut()
    }

    fn pump(&mut self) -> usize {
        let peers = self.live.pump(&mut self.session);
        self.refresh();
        let editors = peers.iter().filter(|p| uid_of(&p.id) != SERVICE_UID).count();
        if !self.outdated && pdfcraft_live::docstep::older_edit_after_step(&self.view.latest) {
            log::warn!("live-worker: doc:{}: an older editor changed a page after a step; its edit is not saved and the session ends", self.room);
            self.outdated = true;
            self.told_end = 0;
        }
        if self.outdated && editors > 0 && editors != self.told_end {
            for (kind, key) in [(NOTICE_KIND, "text"), (ENDED_KIND, "reason")] {
                let msg =
                    craft_collab::ClientMsg::Ephemeral { doc: self.doc_id.clone(), kind: kind.to_owned(), payload: json!({ key: UPDATE_TEXT }) };
                if let Err(e) = self.live.core_mut().hub_mut().send(msg) {
                    log::warn!("live-worker: doc:{}: the end of the session did not go out: {e}", self.room);
                }
            }
            self.told_end = editors;
            return editors;
        }
        // After a final step: end every editor's session, and again whenever someone joins (an
        // older build that ignores the base would otherwise edit into a file no longer written).
        if self.final_written.load(Ordering::SeqCst) && editors > 0 && editors != self.told_end {
            for (kind, key) in [(NOTICE_KIND, "text"), (ENDED_KIND, "reason")] {
                let msg = craft_collab::ClientMsg::Ephemeral { doc: self.doc_id.clone(), kind: kind.to_owned(), payload: json!({ key: FINAL_TEXT }) };
                if let Err(e) = self.live.core_mut().hub_mut().send(msg) {
                    log::warn!("live-worker: doc:{}: the end of the session did not go out: {e}", self.room);
                }
            }
            self.told_end = editors;
        } else if editors == 0 {
            self.told_end = 0;
        }
        editors
    }

    fn snapshot(&self) -> Arc<Snapshot> {
        self.view.shown.clone()
    }

    fn unchanged(&self, a: &Arc<Snapshot>, b: &Arc<Snapshot>) -> bool {
        Arc::ptr_eq(a, b)
    }

    fn same(&self, a: &Arc<Snapshot>, b: &Arc<Snapshot>) -> bool {
        Arc::ptr_eq(a, b) || a == b
    }

    /// The checkpoint's state landed on the base and written as an incremental update of the
    /// file as last saved. A page whose package is still not here keeps the content it had in
    /// that file (never a page without its content); everything else is written now, and that
    /// page follows in the save after its package arrives.
    fn save(&self, state: &[u8], name: &str) -> Result<Vec<u8>, String> {
        if !is_pdf(name) {
            return Err(format!("only .pdf files are edited live here, not {name}"));
        }
        let snap = PdfDoc::from_state(state).map_err(|e| format!("the checkpoint does not read: {e}"))?.snapshot();
        let mut blobs = lock(&self.blobs);
        let (mut plan, needed) = plan_of(&snap);
        let missing = blobs.ensure(&self.room, &needed, true);
        self.complete.store(missing.is_empty(), Ordering::SeqCst);
        // A final step's file is the room's last word: nothing after it is written (a later base
        // can never take the protection away).
        let last_final = lock(&self.last).plan.base.as_ref().is_some_and(|b| b.last);
        if last_final {
            if plan.base.as_ref().is_none_or(|b| !b.last) || plan.base != lock(&self.last).plan.base {
                log::warn!("live-worker: doc:{}: a change after the protection changed is not written", self.room);
            }
            return Ok(lock(&self.last).bytes.to_vec());
        }
        // The room's base is not here yet (the blob store did not answer): nothing new is
        // written, the file keeps its last good save, and the fetch is tried again with backoff.
        if let Some(b) = &plan.base
            && (missing.contains(&b.sha256) || b.chain.iter().any(|c| missing.contains(&c.sha256)))
        {
            let mut since = lock(&self.base_missing_since);
            let first = *since.get_or_insert_with(Instant::now);
            if first.elapsed() > BASE_GIVE_UP {
                return Err("the room's base file never arrived from the blob store".into());
            }
            drop(since);
            log::warn!("live-worker: doc:{}: the room's base file is not here yet; the file keeps its last save", self.room);
            self.complete.store(false, Ordering::SeqCst);
            return Ok(lock(&self.last).bytes.to_vec());
        }
        if !missing.is_empty() {
            let waiting = pages_missing(&plan.installs, &missing);
            log::warn!(
                "live-worker: doc:{}: {} page(s) wait for their content; they keep their saved content in this save, the rest is written",
                self.room,
                waiting.len()
            );
            let (held, needed) = plan_of(&held_back(&snap, &waiting, &lock(&self.last).plan.snap));
            if !blobs.ensure(&self.room, &needed, true).is_empty() {
                return Err("page content could not be fetched".into());
            }
            plan = held;
        }
        let mut last = lock(&self.last);
        if last.plan == plan {
            // Nothing changed since the last write: nothing is appended.
            return Ok(last.bytes.to_vec());
        }
        *lock(&self.base_missing_since) = None;
        let base = self.base_bytes(&plan, &blobs)?;
        // A final step (protection changed): its file is written as it is.
        if plan.base.as_ref().is_some_and(|b| b.last) {
            if !final_allowed(&base) {
                return Err("the protected file the room names is not a PDF this service writes".into());
            }
            log::info!("live-worker: doc:{}: the protection changed; the file is written as the step made it, then the room ends", self.room);
            *last = Saved { plan, bytes: base.clone() };
            self.final_written.store(true, Ordering::SeqCst);
            return Ok(base.to_vec());
        }
        let want = self.landed(&plan, &blobs, &base)?;
        drop(blobs);
        let same_base = last.plan.base.as_ref().map(|b| &b.sha256) == plan.base.as_ref().map(|b| &b.sha256);
        let bytes = if plan.base.as_ref().is_some_and(|b| b.rewrite) {
            // What a redaction or a sanitize removed must be in no earlier revision.
            rewrite(&base, &want, name)?
        } else if same_base {
            append(&last.bytes, &want, name)?
        } else {
            append(&base, &want, name)?
        };
        log::info!("live-worker: doc:{}: PDF written, state {} bytes, file {} bytes", self.room, state.len(), bytes.len());
        *last = Saved { plan, bytes: bytes.clone() };
        Ok(bytes.to_vec())
    }

    /// False when the last save held a page back for its missing package.
    fn last_save_complete(&self) -> bool {
        self.complete.load(Ordering::SeqCst)
    }
}
