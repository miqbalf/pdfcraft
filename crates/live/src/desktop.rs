//! The desktop app's side of a live session (PL1 §3 "Desktop"; the DJ contract §2, §2b, §3).
//!
//! The udinCraft Launcher asks Nextcloud for a ticket, downloads the room's pinned base file and
//! starts PdfCraft with `--live-session <file>` and that file. The session file ([`SessionFile`])
//! carries the ticket, the relay, the room and the base file's checksum. The launcher rewrites
//! it with a fresh ticket before the old one expires ([`Watch`]), and deletes it once the app has
//! quit. The window joins over [`LazyHub`] (feature `native-hub`), a native socket hub that
//! connects in the background, so no frame waits on the relay.
//!
//! [`Desk`] drives the session from the window's `logic` pass on its own monotonic [`Clock`],
//! never on egui time, which stands still while the window is covered (DJ-G F5): the session
//! file is looked at every [`WATCH_EVERY`], and a relay that has not joined within
//! [`JOIN_WITHIN`] makes the window fall back.
//!
//! When the window cannot go live it writes `<session file>.fallback` ([`write_fallback`])
//! before the document shows, so the launcher takes the check-out flow and uploads the saves.
//!
//! The ticket is never logged, and no `Debug` output here shows it.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use craft_collab::Hub;
use pdfcraft_engine::Session;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::session::{Access, LiveStatus, PdfLive};

/// The session file format this build reads.
pub const SESSION_VERSION: u64 = 1;
/// How often the session file is looked at for a fresh ticket.
pub const WATCH_EVERY: Duration = Duration::from_secs(2);
/// How long the relay may take to join the first link before the window falls back.
pub const JOIN_WITHIN: Duration = Duration::from_secs(30);

/// Said when the session file could not be read.
pub const UNREADABLE_TEXT: &str = "The live session file could not be read.";
/// Said when the session file is of a format this build does not know.
pub const NEWER_SESSION_TEXT: &str = "This live session needs a newer PdfCraft.";
/// Said when the session file lacks something a join needs: `{field}`.
pub const MISSING_TEXT: &str = "The live session file has no {field}.";
/// Said when the relay is not on the server the file came from.
pub const RELAY_ELSEWHERE_TEXT: &str = "The live session's relay is not on the file's server.";
/// Said when the session names no checksum for the room's base file.
pub const NO_BASE_HASH_TEXT: &str = "The live session gives no checksum for the file, so it cannot be checked.";
/// Said when the working copy is not the room's base file.
pub const BASE_CHANGED_TEXT: &str = "The file changed since the live session was opened.";
/// Fallback reason: the relay refused the link before it ever joined.
pub const RELAY_REFUSED_TEXT: &str = "The relay refused the live session.";
/// Fallback reason: the relay did not join the link in time.
pub const RELAY_UNREACHABLE_TEXT: &str = "The relay could not be reached.";
/// Said when the window opened the file for one person; `{why}` ends with a stop.
pub const NOT_SHARED_TEXT: &str = "Live editing isn't available: {why} Changes upload when you save.";
/// Said when the launcher's session moved to another room while this window was in one.
pub const RESTARTED_TEXT: &str = "The live session was restarted. Reopen the file.";
/// Status: the first join is on its way.
pub const CONNECTING_TEXT: &str = "Connecting to live session…";
/// Status: live, before the room's first save.
pub const LIVE_TEXT: &str = "Live";
/// Status: live, after a save the window saw at `{time}` (HH:MM).
pub const SAVED_TEXT: &str = "Live · saved {time}";
/// Status: the link dropped and is coming back.
pub const RECONNECTING_TEXT: &str = "Reconnecting…";
/// Status: the ticket only lets this window view.
pub const READ_ONLY_TEXT: &str = "Read-only";
/// Status: no document service saves the room right now (the ticket answer's `saver` is false).
pub const NOT_SAVING_TEXT: &str = "Changes are not being saved right now";
/// Save, before the room's first save.
pub const SAVES_LIVE_TEXT: &str = "Live: the server saves this document as you edit";
/// Save, while edits are still on their way to the room.
pub const SENDING_TEXT: &str = "Live: your latest changes are still being sent";
/// The control channel's refusal of an edit before the first join (the DJ-G lesson).
pub const CONTROL_CONNECTING_TEXT: &str = "live session connecting; edits not accepted yet";

/// Every English key this module adds, for the translation report.
pub const ENGLISH_KEYS: &[&str] = &[
    UNREADABLE_TEXT,
    NEWER_SESSION_TEXT,
    MISSING_TEXT,
    RELAY_ELSEWHERE_TEXT,
    NO_BASE_HASH_TEXT,
    BASE_CHANGED_TEXT,
    RELAY_REFUSED_TEXT,
    RELAY_UNREACHABLE_TEXT,
    NOT_SHARED_TEXT,
    RESTARTED_TEXT,
    CONNECTING_TEXT,
    LIVE_TEXT,
    SAVED_TEXT,
    RECONNECTING_TEXT,
    READ_ONLY_TEXT,
    NOT_SAVING_TEXT,
    SAVES_LIVE_TEXT,
    SENDING_TEXT,
];

/// The relay's permission bit for changing the file (OCS numbering: read 1, update 2).
const PERMISSION_UPDATE: u64 = 2;

/// What the launcher handed over (`v` 1). Fields this build does not know are ignored.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionFile {
    /// The Nextcloud server, `https://host[/path]`.
    pub server: String,
    pub file_id: Option<u64>,
    /// The file's path on the server, for the person.
    pub path: Option<String>,
    pub ticket: String,
    /// The relay as the ticket answer gave it: absolute, or a path on the server.
    pub relay_url: String,
    /// The ticket answer's room (`<instance>:<fileId>:<gen>`).
    pub room: String,
    pub expires_at: Option<String>,
    pub read_only: bool,
    pub display_name: Option<String>,
    /// `base.sha256` of the ticket answer: the working copy must be exactly these bytes.
    pub base_sha256: Option<[u8; 32]>,
    /// `base.url`, absolute on the server (the launcher resolved it).
    pub base_url: Option<String>,
    /// The ticket answer's `saver`: false when no document service saves the room right now.
    /// True when the launcher does not say.
    pub saver: bool,
}

impl std::fmt::Debug for SessionFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionFile")
            .field("server", &self.server)
            .field("file_id", &self.file_id)
            .field("room", &self.room)
            .field("relay_url", &self.relay_url)
            .field("read_only", &self.read_only)
            .field("saver", &self.saver)
            .field("ticket", &"<hidden>")
            .finish_non_exhaustive()
    }
}

/// Why a session file cannot be used. Its `Display` is the line for the person (an English key).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionError {
    Unreadable,
    /// A `v` this build does not know (or none).
    Version(Option<u64>),
    Missing(&'static str),
    RelayElsewhere,
    NoBaseHash,
    /// The working copy is not the room's base file.
    BaseMismatch,
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionError::Unreadable => f.write_str(UNREADABLE_TEXT),
            SessionError::Version(_) => f.write_str(NEWER_SESSION_TEXT),
            SessionError::Missing(field) => f.write_str(&MISSING_TEXT.replace("{field}", field)),
            SessionError::RelayElsewhere => f.write_str(RELAY_ELSEWHERE_TEXT),
            SessionError::NoBaseHash => f.write_str(NO_BASE_HASH_TEXT),
            SessionError::BaseMismatch => f.write_str(BASE_CHANGED_TEXT),
        }
    }
}

impl std::error::Error for SessionError {}

/// Reads a session file.
///
/// # Errors
/// [`SessionError`].
pub fn read(path: &Path) -> Result<SessionFile, SessionError> {
    let bytes = std::fs::read(path).map_err(|_| SessionError::Unreadable)?;
    parse(&bytes)
}

/// Parses a session file's bytes.
///
/// # Errors
/// [`SessionError`]: not JSON, another version, or a field a join needs is missing.
pub fn parse(bytes: &[u8]) -> Result<SessionFile, SessionError> {
    let v: Value = serde_json::from_slice(bytes).map_err(|_| SessionError::Unreadable)?;
    let version = v.get("v").and_then(Value::as_u64);
    if version != Some(SESSION_VERSION) {
        return Err(SessionError::Version(version));
    }
    let text = |key: &str| v.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned);
    let need = |key: &'static str| text(key).ok_or(SessionError::Missing(key));
    let base = v.get("base");
    Ok(SessionFile {
        server: need("server")?,
        file_id: v.get("fileId").and_then(Value::as_u64),
        path: text("path"),
        ticket: need("ticket")?,
        relay_url: need("relayUrl")?,
        room: need("room")?,
        expires_at: text("expiresAt"),
        // `permissions` is the ticket answer's own field, taken too in case the launcher copies it.
        read_only: v.get("readOnly").and_then(Value::as_bool).unwrap_or(false) || text("permissions").as_deref() == Some("read"),
        display_name: text("displayName"),
        base_sha256: base.and_then(|b| b.get("sha256")).and_then(Value::as_str).and_then(hex32),
        base_url: base.and_then(|b| b.get("url")).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned),
        saver: v.get("saver").and_then(Value::as_bool).unwrap_or(true),
    })
}

/// 64 hex digits as 32 bytes.
fn hex32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (byte, pair) in out.iter_mut().zip(hex.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// The SHA-256 of `bytes`.
#[must_use]
pub fn base_sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// `scheme://authority` of an absolute URL, the scheme lower-cased, and the rest; `None` for
/// anything else (no authority, or userinfo in it).
fn split_origin(url: &str) -> Option<(String, &str, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(at) => rest.split_at(at),
        None => (rest, ""),
    };
    (!authority.is_empty() && !authority.contains('@')).then(|| (scheme.to_ascii_lowercase(), authority, path))
}

impl SessionFile {
    /// The relay to connect to, as an absolute `http(s)` URL on the server's own host: a path is
    /// taken on the server, a `ws(s)` URL as its `http(s)` twin. A relay on another host is
    /// refused, so the ticket goes nowhere else (the web app's same-host rule).
    ///
    /// # Errors
    /// [`SessionError::RelayElsewhere`].
    pub fn relay_endpoint(&self) -> Result<String, SessionError> {
        let (server_scheme, server_host, _) = split_origin(&self.server).ok_or(SessionError::RelayElsewhere)?;
        if !matches!(server_scheme.as_str(), "http" | "https") {
            return Err(SessionError::RelayElsewhere);
        }
        if self.relay_url.starts_with('/') && !self.relay_url.starts_with("//") {
            return Ok(format!("{server_scheme}://{server_host}{}", self.relay_url));
        }
        let (scheme, host, path) = split_origin(&self.relay_url).ok_or(SessionError::RelayElsewhere)?;
        let scheme = match scheme.as_str() {
            "http" | "ws" => "http",
            "https" | "wss" => "https",
            _ => return Err(SessionError::RelayElsewhere),
        };
        if !host.eq_ignore_ascii_case(server_host) {
            return Err(SessionError::RelayElsewhere);
        }
        Ok(format!("{scheme}://{host}{path}"))
    }

    /// Checks that `working_copy` is the room's base file.
    ///
    /// # Errors
    /// [`SessionError::NoBaseHash`] when the session names no checksum, [`SessionError::BaseMismatch`]
    /// when the bytes differ.
    pub fn check_base(&self, working_copy: &[u8]) -> Result<(), SessionError> {
        let want = self.base_sha256.ok_or(SessionError::NoBaseHash)?;
        if base_sha256(working_copy) == want { Ok(()) } else { Err(SessionError::BaseMismatch) }
    }

    /// The access to join with: read-only when the launcher says so or the ticket lacks the
    /// update bit (the relay enforces it either way).
    #[must_use]
    pub fn access(&self) -> Access {
        if self.read_only || ticket_access(&self.ticket) == Access::Read { Access::Read } else { Access::Edit }
    }

    /// The relay's name for the room: `doc:<rm>` of the ticket, as the relay names it on the
    /// wire; the session's `room` when the ticket can't be read.
    #[must_use]
    pub fn doc(&self) -> String {
        craft_collab::doc_from_token(&self.ticket).unwrap_or_else(|| self.room.clone())
    }

    /// The user id the ticket names.
    #[must_use]
    pub fn uid(&self) -> Option<String> {
        claims(&self.ticket)?.get("uid")?.as_str().filter(|u| !u.is_empty()).map(str::to_owned)
    }

    /// Where the room's blobs are (K2/K3 `PUT|GET …/live/blob/<room>`): beside `base.url` when
    /// it is on the server (so a server without pretty URLs keeps its `/index.php`), otherwise
    /// under the server's `/index.php`. `None` when the server is not an `http(s)` URL.
    #[must_use]
    pub fn blob_root(&self) -> Option<String> {
        let (scheme, host, server_path) = split_origin(&self.server)?;
        if !matches!(scheme.as_str(), "http" | "https") {
            return None;
        }
        let room = encode_segment(&self.room);
        let beside_base = self.base_url.as_deref().and_then(|url| {
            let (s, h, _) = split_origin(url)?;
            let at = url.find("/live/base/")?;
            (s == scheme && h.eq_ignore_ascii_case(host)).then(|| format!("{}/live/blob/{room}", &url[..at]))
        });
        Some(
            beside_base
                .unwrap_or_else(|| format!("{scheme}://{host}{}/index.php/apps/craft_office/live/blob/{room}", server_path.trim_end_matches('/'))),
        )
    }
}

/// A path segment with everything but unreserved characters and `:` percent-encoded.
fn encode_segment(s: &str) -> String {
    use std::fmt::Write as _;
    s.bytes().fold(String::with_capacity(s.len()), |mut out, b| {
        if b.is_ascii_alphanumeric() || b"-._~:".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
        out
    })
}

/// The claims of a ticket (`payload.signature`, base64url JSON). The relay checks the signature;
/// this only reads what the window needs.
fn claims(ticket: &str) -> Option<Value> {
    let payload = ticket.split('.').next()?;
    let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// The access a ticket grants, from its `perm` claim; one that can't be read is left to the relay.
fn ticket_access(ticket: &str) -> Access {
    match claims(ticket).and_then(|c| c.get("perm").and_then(Value::as_u64)) {
        Some(perm) if perm & PERMISSION_UPDATE == 0 => Access::Read,
        _ => Access::Edit,
    }
}

/// The file that tells the launcher this window opened for one person: `<session file>.fallback`.
#[must_use]
pub fn fallback_path(session: &Path) -> PathBuf {
    let mut name = session.as_os_str().to_owned();
    name.push(".fallback");
    PathBuf::from(name)
}

/// Tells the launcher the window opened the file for one person (contract §2b), so it takes the
/// check-out flow and uploads the saves: writes `{"v":1,"reason":…}` to [`fallback_path`],
/// readable by its owner only, through a temporary file renamed over it. `reason` is a short
/// English line with no secrets.
///
/// # Errors
/// The write's.
pub fn write_fallback(session: &Path, reason: &str) -> std::io::Result<()> {
    let path = fallback_path(session);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let body = serde_json::to_vec(&serde_json::json!({"v": SESSION_VERSION, "reason": reason})).map_err(std::io::Error::other)?;
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open.mode(0o600);
    }
    {
        use std::io::Write as _;
        let mut f = open.open(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &path)
}

/// Writes the fallback signal, logging a failure (the launcher then stays in live mode; the
/// window has said that live editing is not available).
pub fn signal_fallback(session: &Path, reason: &str) {
    if let Err(e) = write_fallback(session, reason) {
        log::error!("pdfcraft-live: the fallback signal could not be written: {e}");
    }
}

/// What a rewrite of the session file brought.
#[derive(Clone, PartialEq, Eq)]
pub enum Change {
    /// A fresh ticket for the room.
    Ticket(String),
    /// The session moved to another room: this window's link ends ([`RESTARTED_TEXT`]).
    Restarted,
}

impl std::fmt::Debug for Change {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Change::Ticket(_) => f.write_str("Ticket(<hidden>)"),
            Change::Restarted => f.write_str("Restarted"),
        }
    }
}

/// Watches the session file for the launcher's rewrites. [`Watch::check`] compares the file's
/// content with what it last took, so a rename that keeps the modification time, or a rewrite
/// that landed between the first read and the watch starting, is still seen (the DJ-G lesson).
/// A file that is gone, half written or unreadable is looked at again next time.
pub struct Watch {
    path: PathBuf,
    /// The bytes last taken; empty until the first check, so that check compares with the
    /// session the window started from.
    last: Vec<u8>,
    ticket: String,
    room: String,
    restarted: bool,
    saver: bool,
}

impl std::fmt::Debug for Watch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Watch").field("path", &self.path).field("room", &self.room).field("saver", &self.saver).finish_non_exhaustive()
    }
}

impl Watch {
    /// Watches `path`; the window started from `now`.
    #[must_use]
    pub fn new(path: &Path, now: &SessionFile) -> Watch {
        Watch { path: path.to_owned(), last: Vec::new(), ticket: now.ticket.clone(), room: now.room.clone(), restarted: false, saver: now.saver }
    }

    /// What changed since the last check, if anything.
    pub fn check(&mut self) -> Option<Change> {
        if self.restarted {
            return None;
        }
        let bytes = std::fs::read(&self.path).ok()?;
        if bytes == self.last {
            return None;
        }
        let file = match parse(&bytes) {
            Ok(f) => f,
            Err(e) => {
                // Not taken: the next check reads it again.
                log::warn!("pdfcraft-live: a rewrite of the live session file was not used: {e}");
                return None;
            }
        };
        self.last = bytes;
        self.saver = file.saver;
        if file.room != self.room {
            self.restarted = true;
            return Some(Change::Restarted);
        }
        if file.ticket == self.ticket {
            return None;
        }
        self.ticket = file.ticket;
        Some(Change::Ticket(self.ticket.clone()))
    }

    /// Whether the newest session file says a document service saves the room.
    #[must_use]
    pub fn saver(&self) -> bool {
        self.saver
    }

    /// The newest ticket taken.
    #[must_use]
    pub fn ticket(&self) -> &str {
        &self.ticket
    }
}

/// A monotonic clock: the time since some fixed start. The window's own, never egui's time,
/// which stands still while the window is covered (DJ-G F5). Tests pass their own.
pub trait Clock {
    fn now(&self) -> Duration;
}

/// [`Clock`] over [`Instant`].
#[derive(Debug)]
pub struct Monotonic(Instant);

impl Default for Monotonic {
    fn default() -> Self {
        Monotonic(Instant::now())
    }
}

impl Clock for Monotonic {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
}

/// What [`Desk::tick`] did that the window shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeskEvent {
    /// The window never joined and fell back (the signal is written): it keeps the document
    /// for one person, and Save writes the working copy, which the launcher uploads. The
    /// reason, for [`NOT_SHARED_TEXT`].
    FellBack(String),
    /// The launcher moved the session to another room; the link ended ([`RESTARTED_TEXT`]).
    Restarted,
    /// The room has no document service saving it any more ([`NOT_SAVING_TEXT`]).
    NotSaving,
    /// A fresh ticket went to the hub ([`Desk::ticket`]).
    Renewed,
}

/// The window's live state, for its status bar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeskStatus {
    Connecting,
    /// Live; `saved_at` is when the window first saw the room's newest save.
    Live {
        saved_at: Option<SystemTime>,
    },
    Reconnecting,
    ReadOnly,
    NotSaving,
    /// The link ended, with the reason.
    Ended(String),
}

impl DeskStatus {
    /// The status bar's line; `hhmm` writes a save time as `HH:MM` in local time.
    #[must_use]
    pub fn line(&self, hhmm: impl Fn(SystemTime) -> String) -> String {
        match self {
            DeskStatus::Connecting => CONNECTING_TEXT.to_owned(),
            DeskStatus::Live { saved_at: None } => LIVE_TEXT.to_owned(),
            DeskStatus::Live { saved_at: Some(t) } => SAVED_TEXT.replace("{time}", &hhmm(*t)),
            DeskStatus::Reconnecting => RECONNECTING_TEXT.to_owned(),
            DeskStatus::ReadOnly => READ_ONLY_TEXT.to_owned(),
            DeskStatus::NotSaving => NOT_SAVING_TEXT.to_owned(),
            DeskStatus::Ended(why) => why.clone(),
        }
    }

    /// A short name for the control channel.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            DeskStatus::Connecting => "connecting",
            DeskStatus::Live { .. } => "live",
            DeskStatus::Reconnecting => "reconnecting",
            DeskStatus::ReadOnly => "read-only",
            DeskStatus::NotSaving => "not-saving",
            DeskStatus::Ended(_) => "ended",
        }
    }
}

/// Drives a desktop window's live session from its `logic` pass: the first join or the
/// fallback, the launcher's renewed tickets, a room change, and the save time the status shows.
pub struct Desk {
    path: PathBuf,
    watch: Watch,
    clock: Box<dyn Clock>,
    started: Duration,
    next_check: Duration,
    /// The link was live once: from then on a drop reconnects and never falls back.
    joined: bool,
    /// Fell back or restarted: nothing more to do.
    over: bool,
    /// The room's newest save the window saw: its sequence and when.
    saved: Option<(u64, SystemTime)>,
}

impl std::fmt::Debug for Desk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Desk").field("path", &self.path).field("joined", &self.joined).field("over", &self.over).finish_non_exhaustive()
    }
}

impl Desk {
    /// Drives the session the window started from `file`, read from `path`.
    #[must_use]
    pub fn new(path: &Path, file: &SessionFile, clock: Box<dyn Clock>) -> Desk {
        let now = clock.now();
        Desk { path: path.to_owned(), watch: Watch::new(path, file), clock, started: now, next_check: now, joined: false, over: false, saved: None }
    }

    /// Once per `logic` pass (also while the window is covered), after the session's pump.
    pub fn tick<H: Hub>(&mut self, live: &mut PdfLive<H>, session: &mut Session) -> Option<DeskEvent> {
        if self.over {
            return None;
        }
        let now = self.clock.now();
        if !self.joined
            && let Some(reason) = self.first_join(live, now)
        {
            self.over = true;
            log::warn!("pdfcraft-live: live editing did not start: {reason}");
            signal_fallback(&self.path, reason);
            live.end(session, reason);
            return Some(DeskEvent::FellBack(reason.to_owned()));
        }
        if let Some((seq, _)) = live.core().saved()
            && self.saved.map(|(s, _)| s) != Some(seq)
        {
            self.saved = Some((seq, SystemTime::now()));
        }
        // A window refused after it was live looks for a fresher ticket at once.
        let refused = self.joined && matches!(live.status(), LiveStatus::Refused(_) | LiveStatus::Broken(_));
        if now < self.next_check && !refused {
            return None;
        }
        self.next_check = now + WATCH_EVERY;
        let was_saving = self.watch.saver();
        let change = self.watch.check();
        let not_saving = (was_saving && !self.watch.saver()).then_some(DeskEvent::NotSaving);
        match change {
            Some(Change::Ticket(ticket)) => {
                live.core_mut().hub_mut().set_token(ticket);
                not_saving.or(Some(DeskEvent::Renewed))
            }
            Some(Change::Restarted) => {
                self.over = true;
                live.end(session, RESTARTED_TEXT);
                Some(DeskEvent::Restarted)
            }
            None => not_saving,
        }
    }

    /// Until the first join: notes it, or says why the window falls back.
    fn first_join<H: Hub>(&mut self, live: &PdfLive<H>, now: Duration) -> Option<&'static str> {
        match live.status() {
            LiveStatus::Live { .. } => {
                self.joined = true;
                None
            }
            LiveStatus::ReadOnly if live.core().hub().connected() => {
                self.joined = true;
                None
            }
            LiveStatus::Refused(_) | LiveStatus::Broken(_) => Some(RELAY_REFUSED_TEXT),
            _ if now.saturating_sub(self.started) >= JOIN_WITHIN => Some(RELAY_UNREACHABLE_TEXT),
            _ => None,
        }
    }

    /// Whether the window has joined the room once.
    #[must_use]
    pub fn joined(&self) -> bool {
        self.joined
    }

    /// Whether the session is over (fell back or restarted).
    #[must_use]
    pub fn over(&self) -> bool {
        self.over
    }

    /// Why the control channel refuses edits now: before the first join (the DJ-G lesson).
    #[must_use]
    pub fn edits_held(&self) -> Option<&'static str> {
        (!self.joined && !self.over).then_some(CONTROL_CONNECTING_TEXT)
    }

    /// The newest ticket from the session file.
    #[must_use]
    pub fn ticket(&self) -> &str {
        self.watch.ticket()
    }

    /// The window's live state.
    #[must_use]
    pub fn status<H: Hub>(&self, live: &PdfLive<H>) -> DeskStatus {
        let saving = self.watch.saver() && !live.core().saver_missing();
        match live.status() {
            LiveStatus::Connecting => DeskStatus::Connecting,
            LiveStatus::Live { .. } if !saving => DeskStatus::NotSaving,
            LiveStatus::Live { .. } => DeskStatus::Live { saved_at: self.saved.map(|(_, t)| t) },
            LiveStatus::Reconnecting => DeskStatus::Reconnecting,
            LiveStatus::ReadOnly => DeskStatus::ReadOnly,
            LiveStatus::Refused(why) | LiveStatus::Broken(why) => DeskStatus::Ended(why.clone()),
        }
    }

    /// What Save says for the live document (it writes no file: the room saves it).
    #[must_use]
    pub fn save_line<H: Hub>(&self, live: &PdfLive<H>, hhmm: impl Fn(SystemTime) -> String) -> String {
        match (self.status(live), self.saved) {
            (DeskStatus::Live { .. }, None) => SAVES_LIVE_TEXT.to_owned(),
            (DeskStatus::Live { .. }, Some(_)) if !live.core().edits_saved() => SENDING_TEXT.to_owned(),
            (status, _) => status.line(hhmm),
        }
    }
}

#[cfg(all(feature = "native-hub", not(target_arch = "wasm32")))]
pub use native::{BlobError, DesktopHub, LazyHub, NativeBlobs, Runtime, connect};

#[cfg(all(feature = "native-hub", not(target_arch = "wasm32")))]
mod native {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, PoisonError, mpsc};
    use std::time::Duration;

    use craft_collab::native::NativeHub;
    use craft_collab::{ClientMsg, Handover, Hub, Reopen, ServerMsg, Wake};

    use super::SessionFile;

    /// The first wait after a connect that failed, and the longest.
    const RETRY_FIRST: Duration = Duration::from_millis(500);
    const RETRY_MAX: Duration = Duration::from_secs(5);

    /// The links' runtime, kept by the window for as long as the session lasts.
    pub struct Runtime(tokio::runtime::Runtime);

    impl Runtime {
        /// One worker thread, named for the logs.
        ///
        /// # Errors
        /// Tokio's.
        pub fn new() -> std::io::Result<Runtime> {
            tokio::runtime::Builder::new_multi_thread().worker_threads(1).thread_name("pdfcraft-live").enable_all().build().map(Runtime)
        }

        #[must_use]
        pub fn handle(&self) -> &tokio::runtime::Handle {
            self.0.handle()
        }
    }

    /// The desktop window's hub: [`LazyHub`] inside a [`Handover`], so a renewed ticket opens a
    /// second link that takes over once it has joined (as the web app's).
    pub type DesktopHub = Handover<LazyHub>;

    /// Opens the window's hub for `file` at `relay` ([`SessionFile::relay_endpoint`]).
    #[must_use]
    pub fn connect(runtime: &Runtime, file: &SessionFile, relay: &str) -> DesktopHub {
        let schema = crate::schema();
        let hub = LazyHub::connect(runtime.handle(), relay, &file.ticket, None, &schema);
        let (handle, relay) = (runtime.handle().clone(), relay.to_owned());
        Handover::new(hub, move |r: &Reopen<'_>| Ok(LazyHub::connect(&handle, &relay, r.ticket, r.applied, &schema)))
    }

    /// What the hub and its connecting task share: the token the next attempt uses, and whether
    /// the hub was closed (or dropped), which ends the task.
    struct Want {
        token: Mutex<String>,
        closed: AtomicBool,
    }

    /// A native socket hub that connects in the background on a runtime, so opening one never
    /// blocks a frame. Until the relay has answered it is not connected, and what is sent is
    /// dropped as a link that is down drops it (`craft-live` sends its unconfirmed edits again
    /// once joined). A connect that fails is tried again, backing off to five seconds, with the
    /// newest token ([`Hub::set_token`]), until it succeeds or the hub is closed.
    pub struct LazyHub {
        hub: Option<NativeHub>,
        ready: mpsc::Receiver<NativeHub>,
        want: Arc<Want>,
        space: Option<u32>,
        wake: Option<Wake>,
    }

    impl LazyHub {
        /// Starts connecting to `url` with `token`, resuming at `applied`, naming `schema`.
        #[must_use]
        pub fn connect(runtime: &tokio::runtime::Handle, url: &str, token: &str, applied: Option<u64>, schema: &str) -> LazyHub {
            let want = Arc::new(Want { token: Mutex::new(token.to_owned()), closed: AtomicBool::new(false) });
            let (tx, ready) = mpsc::channel();
            let (task_want, url, schema) = (want.clone(), url.to_owned(), schema.to_owned());
            runtime.spawn(async move {
                let mut wait = RETRY_FIRST;
                while !task_want.closed.load(Ordering::SeqCst) {
                    let token = task_want.token.lock().unwrap_or_else(PoisonError::into_inner).clone();
                    match NativeHub::connect_as(&url, &token, applied, Some(&schema)).await {
                        Ok(hub) => {
                            // Dropped at once (closing it) when the hub went meanwhile.
                            let _ = tx.send(hub);
                            return;
                        }
                        Err(e) => {
                            // The error names the relay, never the token (it travels in the auth).
                            log::warn!("pdfcraft-live: the relay could not be reached: {e}");
                            tokio::time::sleep(wait).await;
                            wait = (wait * 2).min(RETRY_MAX);
                        }
                    }
                }
            });
            LazyHub { hub: None, ready, want, space: None, wake: None }
        }

        /// Takes the connected hub once the task has it.
        fn arrive(&mut self) {
            if self.hub.is_some() || self.want.closed.load(Ordering::SeqCst) {
                return;
            }
            let Ok(mut hub) = self.ready.try_recv() else { return };
            // A token renewed while connecting: the hub reconnects with it.
            hub.set_token(self.want.token.lock().unwrap_or_else(PoisonError::into_inner).clone());
            if let Some(space) = self.space {
                hub.set_space(space);
            }
            if let Some(wake) = &self.wake {
                hub.set_wake(wake);
            }
            self.hub = Some(hub);
        }
    }

    impl Hub for LazyHub {
        fn send(&mut self, msg: ClientMsg) -> craft_collab::Result<()> {
            self.arrive();
            match self.hub.as_mut() {
                Some(hub) => hub.send(msg),
                None => Ok(()),
            }
        }

        fn poll(&mut self) -> Vec<ServerMsg> {
            self.arrive();
            self.hub.as_mut().map(Hub::poll).unwrap_or_default()
        }

        fn connected(&self) -> bool {
            self.hub.as_ref().is_some_and(Hub::connected)
        }

        fn set_token(&mut self, token: String) {
            *self.want.token.lock().unwrap_or_else(PoisonError::into_inner) = token.clone();
            if let Some(hub) = self.hub.as_mut() {
                hub.set_token(token);
            }
        }

        fn set_space(&mut self, space: u32) {
            self.space = Some(space);
            if let Some(hub) = self.hub.as_mut() {
                hub.set_space(space);
            }
        }

        fn close(&mut self) {
            self.want.closed.store(true, Ordering::SeqCst);
            if let Some(hub) = self.hub.as_mut() {
                hub.close();
            }
            self.hub = None;
        }

        fn set_wake(&mut self, wake: &Wake) {
            self.wake = Some(wake.clone());
            if let Some(hub) = self.hub.as_mut() {
                hub.set_wake(wake);
            }
        }
    }

    impl Drop for LazyHub {
        fn drop(&mut self) {
            self.want.closed.store(true, Ordering::SeqCst);
        }
    }

    /// The largest blob the server takes (K3: 32 MiB).
    const BLOB_MAX: usize = 32 << 20;

    /// Why a blob call failed. Never names the ticket.
    #[derive(Clone, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum BlobError {
        /// The server answered with this status and error code (`not_live`: get a new ticket).
        Status(u16, String),
        /// No answer, or not a complete one.
        Transport(String),
        /// The bytes are over [`BLOB_MAX`].
        TooLarge,
        /// What came back is not the blob asked for.
        WrongBytes,
    }

    impl std::fmt::Display for BlobError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                BlobError::Status(code, why) => write!(f, "the server refused the page data ({code} {why})"),
                BlobError::Transport(why) => write!(f, "the page data could not be sent or fetched: {why}"),
                BlobError::TooLarge => f.write_str("the page data is too large to share"),
                BlobError::WrongBytes => f.write_str("the page data fetched is not what was asked for"),
            }
        }
    }

    impl std::error::Error for BlobError {}

    /// The room's blob store over native HTTP (K2/K3 routes), with the session's ticket as
    /// `Authorization: Craft <ticket>`: the desktop side of lane PO's `BlobClient`
    /// (`put(bytes) -> sha`, `get(sha) -> bytes`). Blocking: call it off the UI thread.
    pub struct NativeBlobs {
        root: String,
        ticket: Mutex<String>,
        agent: ureq::Agent,
    }

    impl std::fmt::Debug for NativeBlobs {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("NativeBlobs").field("root", &self.root).field("ticket", &"<hidden>").finish()
        }
    }

    impl NativeBlobs {
        /// The store of `file`'s room; `None` when the server is not an `http(s)` URL.
        #[must_use]
        pub fn new(file: &SessionFile) -> Option<NativeBlobs> {
            let root = file.blob_root()?;
            let tls = ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build();
            let agent = ureq::Agent::config_builder()
                .tls_config(tls)
                .timeout_global(Some(Duration::from_secs(60)))
                .http_status_as_error(false)
                .max_redirects(0)
                .max_redirects_will_error(false)
                .build()
                .new_agent();
            Some(NativeBlobs { root, ticket: Mutex::new(file.ticket.clone()), agent })
        }

        /// Use the launcher's fresh ticket from now on.
        pub fn set_ticket(&self, ticket: &str) {
            ticket.clone_into(&mut self.ticket.lock().unwrap_or_else(PoisonError::into_inner));
        }

        fn auth(&self) -> String {
            format!("Craft {}", self.ticket.lock().unwrap_or_else(PoisonError::into_inner))
        }

        /// Stores `bytes`; returns their SHA-256 (hex) as the server checked it.
        ///
        /// # Errors
        /// [`BlobError`].
        pub fn put(&self, bytes: &[u8]) -> Result<String, BlobError> {
            if bytes.len() > BLOB_MAX {
                return Err(BlobError::TooLarge);
            }
            let want = crate::schema::hex(&super::base_sha256(bytes));
            let mut reply = self
                .agent
                .put(&self.root)
                .header("Authorization", &self.auth())
                .header("Content-Type", "application/octet-stream")
                .send(bytes)
                .map_err(|e| BlobError::Transport(e.to_string()))?;
            let status = reply.status().as_u16();
            let body = reply.body_mut().with_config().limit(64 * 1024).read_to_vec().map_err(|e| BlobError::Transport(e.to_string()))?;
            let answer: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            if !matches!(status, 200 | 201) {
                return Err(BlobError::Status(status, error_code(&answer)));
            }
            match answer.get("sha256").and_then(serde_json::Value::as_str) {
                Some(sha) if sha == want => Ok(want),
                _ => Err(BlobError::WrongBytes),
            }
        }

        /// Fetches the blob `sha256` (hex), checked against it.
        ///
        /// # Errors
        /// [`BlobError`].
        pub fn get(&self, sha256: &str) -> Result<Vec<u8>, BlobError> {
            if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(BlobError::WrongBytes);
            }
            let mut reply = self
                .agent
                .get(format!("{}/{}", self.root, sha256.to_ascii_lowercase()))
                .header("Authorization", &self.auth())
                .call()
                .map_err(|e| BlobError::Transport(e.to_string()))?;
            let status = reply.status().as_u16();
            let body = reply.body_mut().with_config().limit(BLOB_MAX as u64 + 1).read_to_vec().map_err(|e| BlobError::Transport(e.to_string()))?;
            if status != 200 {
                let answer: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
                return Err(BlobError::Status(status, error_code(&answer)));
            }
            if crate::schema::hex(&super::base_sha256(&body)) != sha256.to_ascii_lowercase() {
                return Err(BlobError::WrongBytes);
            }
            Ok(body)
        }
    }

    /// The server's error code (`{"error": …}`), or empty.
    fn error_code(answer: &serde_json::Value) -> String {
        answer.get("error").and_then(serde_json::Value::as_str).unwrap_or_default().chars().take(64).collect()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn file(extra: &str) -> Vec<u8> {
        format!(
            r#"{{"v":1,"server":"https://cloud.example","fileId":7,"path":"/Docs/a.pdf","ticket":"t.s","relayUrl":"/craft","room":"inst:7:1","expiresAt":"2026-11-27T12:00:00Z","readOnly":false,"displayName":"A"{extra}}}"#
        )
        .into_bytes()
    }

    fn with_relay(relay: &str) -> SessionFile {
        SessionFile { relay_url: relay.to_owned(), ..parse(&file("")).unwrap() }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pdf-desk-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn unknown_fields_are_ignored_and_an_unknown_version_is_refused() {
        let s = parse(&file(r#","later":{"x":1},"app":"pdfcraft""#)).unwrap();
        assert_eq!(s.room, "inst:7:1");
        assert!(s.saver, "saver defaults to true");
        let newer = String::from_utf8(file("")).unwrap().replace(r#""v":1"#, r#""v":2"#);
        assert_eq!(parse(newer.as_bytes()), Err(SessionError::Version(Some(2))));
        assert_eq!(SessionError::Version(Some(2)).to_string(), NEWER_SESSION_TEXT);
        assert_eq!(parse(b"{}"), Err(SessionError::Version(None)));
        assert_eq!(parse(b"not json"), Err(SessionError::Unreadable));
        let no_ticket = String::from_utf8(file("")).unwrap().replace(r#""ticket":"t.s","#, "");
        assert_eq!(parse(no_ticket.as_bytes()), Err(SessionError::Missing("ticket")));
    }

    #[test]
    fn the_base_checksum_is_read_and_checked() {
        let bytes = b"%PDF-1.7 base";
        let hex = crate::schema::hex(&base_sha256(bytes));
        let s = parse(&file(&format!(r#","base":{{"url":"https://cloud.example/apps/craft_office/live/base/r?sha256={hex}","sha256":"{hex}"}}"#)))
            .unwrap();
        assert_eq!(s.check_base(bytes), Ok(()));
        assert_eq!(s.check_base(b"%PDF-1.7 other"), Err(SessionError::BaseMismatch));
        let none = parse(&file(r#","base":{"sha256":"abc"}"#)).unwrap();
        assert_eq!(none.base_sha256, None);
        assert_eq!(none.check_base(bytes), Err(SessionError::NoBaseHash));
    }

    #[test]
    fn the_relay_must_be_on_the_servers_host() {
        assert_eq!(with_relay("/craft").relay_endpoint().unwrap(), "https://cloud.example/craft");
        assert_eq!(with_relay("wss://CLOUD.example/craft").relay_endpoint().unwrap(), "https://CLOUD.example/craft");
        for elsewhere in ["https://evil.example/craft", "//evil.example/craft", "https://cloud.example@evil.example/", "ftp://cloud.example/"] {
            assert_eq!(with_relay(elsewhere).relay_endpoint(), Err(SessionError::RelayElsewhere), "{elsewhere}");
        }
    }

    #[test]
    fn access_and_uid_come_from_the_session_and_the_ticket_claims() {
        let ticket = |perm: u64| format!("{}.sig", URL_SAFE_NO_PAD.encode(format!(r#"{{"uid":"ann","perm":{perm}}}"#)));
        let s = SessionFile { ticket: ticket(3), ..parse(&file("")).unwrap() };
        assert_eq!(s.access(), Access::Edit);
        assert_eq!(s.uid().as_deref(), Some("ann"));
        assert_eq!(SessionFile { read_only: true, ..s.clone() }.access(), Access::Read);
        assert_eq!(SessionFile { ticket: ticket(1), ..s }.access(), Access::Read);
        assert_eq!(parse(&file(r#","permissions":"read""#)).unwrap().access(), Access::Read);
    }

    #[test]
    fn blobs_live_beside_the_base_url_on_the_server_or_under_index_php() {
        let pretty = parse(&file(r#","base":{"url":"https://cloud.example/apps/craft_office/live/base/inst:7:1?sha256=x"}"#)).unwrap();
        assert_eq!(pretty.blob_root().unwrap(), "https://cloud.example/apps/craft_office/live/blob/inst:7:1");
        let plain = parse(&file(r#","base":{"url":"https://cloud.example/index.php/apps/craft_office/live/base/inst:7:1"}"#)).unwrap();
        assert_eq!(plain.blob_root().unwrap(), "https://cloud.example/index.php/apps/craft_office/live/blob/inst:7:1");
        // A base elsewhere is not followed; the room is encoded as one segment.
        let elsewhere = parse(&file(r#","base":{"url":"https://evil.example/apps/craft_office/live/base/x"}"#)).unwrap();
        let odd = SessionFile { room: "a/b c".into(), server: "https://cloud.example/nc/".into(), ..elsewhere };
        assert_eq!(odd.blob_root().unwrap(), "https://cloud.example/nc/index.php/apps/craft_office/live/blob/a%2Fb%20c");
    }

    /// The launcher's rewrites, as a temporary file renamed over the session file: a fresh
    /// ticket is told once, also when the rename keeps the modification time or landed before
    /// the watch began; a room without a saver is noted; another room ends the session.
    #[test]
    fn the_watch_compares_content_and_tells_each_rewrite_once() {
        let dir = scratch("watch");
        let path = dir.join("live.json");
        let write = |body: &str| {
            let tmp = dir.join("live.tmp");
            std::fs::write(&tmp, body).unwrap();
            std::fs::rename(&tmp, &path).unwrap();
        };
        let first = String::from_utf8(file("")).unwrap();
        write(&first);
        let started = read(&path).unwrap();
        // A rewrite between the first read and the watch starting.
        write(&first.replace(r#""ticket":"t.s""#, r#""ticket":"t1.s1""#));
        let mut watch = Watch::new(&path, &started);
        assert_eq!(watch.check(), Some(Change::Ticket("t1.s1".into())));
        assert_eq!(watch.check(), None);
        // Two rewrites in the same second keep the modification time; the second is still seen.
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        write(&first.replace(r#""ticket":"t.s""#, r#""ticket":"t2.s2""#).replace(r#""readOnly""#, r#""saver":false,"readOnly""#));
        std::fs::File::options().write(true).open(&path).unwrap().set_modified(mtime).unwrap();
        assert_eq!(watch.check(), Some(Change::Ticket("t2.s2".into())));
        assert!(!watch.saver());
        // Half written: not taken, read again next time.
        write("{\"v\":1,");
        assert_eq!(watch.check(), None);
        write(&first.replace(r#""room":"inst:7:1""#, r#""room":"inst:7:2""#));
        assert_eq!(watch.check(), Some(Change::Restarted));
        assert_eq!(watch.check(), None, "a restart is told once");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_fallback_signal_sits_beside_the_session_file_for_its_owner_only() {
        let dir = scratch("fallback");
        let session = dir.join("abc.json");
        write_fallback(&session, RELAY_UNREACHABLE_TEXT).unwrap();
        let path = fallback_path(&session);
        assert_eq!(path, dir.join("abc.json.fallback"));
        let v: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(v["v"], 1);
        assert_eq!(v["reason"], RELAY_UNREACHABLE_TEXT);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0, "others can read it");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_ticket_never_shows_in_debug_output() {
        let s = SessionFile { ticket: "SECRET-TICKET".into(), ..parse(&file("")).unwrap() };
        assert!(!format!("{s:?}").contains("SECRET"));
        assert!(!format!("{:?}", Change::Ticket("SECRET-TICKET".into())).contains("SECRET"));
        let watch = Watch::new(Path::new("/nonexistent"), &s);
        assert!(!format!("{watch:?}").contains("SECRET"));
        let desk = Desk::new(Path::new("/nonexistent"), &s, Box::new(Monotonic::default()));
        assert!(!format!("{desk:?}").contains("SECRET"));
        #[cfg(feature = "native-hub")]
        assert!(!format!("{:?}", NativeBlobs::new(&s).unwrap()).contains("SECRET"));
    }

    #[test]
    fn status_lines() {
        let at = |_: SystemTime| "09:41".to_owned();
        assert_eq!(DeskStatus::Live { saved_at: Some(SystemTime::UNIX_EPOCH) }.line(at), "Live · saved 09:41");
        assert_eq!(DeskStatus::Live { saved_at: None }.line(at), LIVE_TEXT);
        assert_eq!(DeskStatus::Reconnecting.line(at), "Reconnecting…");
        assert_eq!(DeskStatus::ReadOnly.line(at), "Read-only");
        assert_eq!(DeskStatus::NotSaving.line(at), "Changes are not being saved right now");
    }
}
