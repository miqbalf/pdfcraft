//! What the web app reads off a live ticket, a file URL and a relay URL before it joins a room,
//! and when it joins. Pure, so it is tested natively; `live_web` (wasm32) does the browser part.
//!
//! This is a fourth copy of WordCraft's `live_ticket` (after GridCraft's and DeckCraft's), with
//! PdfCraft's additions: the blob store's address beside the base file's, and sign mode. Kept in
//! step by hand; logged as craft-libs debt (Ruling D20): one shared module there replaces all four.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use craft_web_host::live::{LiveError, LiveStatus as HostStatus};
use pdfcraft_live::{Access, LiveStatus};
use sha2::Digest as _;

/// The capabilities this page names in its join: it takes part in exclusive steps (pauses for
/// another editor's, reads the step codes, listens for `room_caps`). An older relay ignores them.
pub const JOIN_CAPS: &[&str] = &[craft_collab::CAP_STEPS];

/// The window's end when the page sends a `live` message for another room after the join.
pub const RESTARTED: &str = "The live session was restarted. Reopen the file.";
/// The window's end when the page's refreshed ticket for the room gives less access.
pub const ACCESS_CHANGED: &str = "Your access changed. Reopen the file.";
/// Told when the file URL carries no `sha256`: the base cannot be checked, so there is no join.
pub const NO_BASE_HASH: &str = "The file address carries no checksum, so the file cannot be checked.";
/// Told when the fetched file is not the one the room was opened on.
pub const BASE_CHANGED: &str = "The file changed since the room was opened. Reopen the file.";
/// Added to the notice of a live open that failed.
pub const SAVE_OFF_AFTER_FAILED_JOIN: &str = "Saving is off in this window; reopen the file to edit it live.";
/// Why a PDF save is refused while the window belongs to a room.
pub const SAVE_BY_SERVICE: &str = "the document service saves this file while it is edited live";

/// How often the page renews the ticket (craft_office `editor.js` `REFRESH_MS`, the worker's
/// `TICKET_REFRESH_SECS`): a ticket lives 600 s.
#[cfg(test)]
pub const RENEW_EVERY_MS: f64 = 480_000.0;
/// A ticket this old has expired: no renewal came.
pub const TICKET_LIFE_MS: f64 = 600_000.0;

/// The relay's permission bit for changing the file (OCS numbering: read 1, update 2).
const PERMISSION_UPDATE: u64 = 2;

/// The route the server builds for a pinned base file, and the blob store's beside it (K3).
const BASE_ROUTE: &str = "/apps/craft_office/live/base/";
const BLOB_ROUTE: &str = "/apps/craft_office/live/blob";

/// The claims of a ticket (`payload.signature`, base64url JSON). The relay and the server check
/// the signature; this only reads what the interface needs.
fn claims(ticket: &str) -> Option<serde_json::Value> {
    let payload = ticket.split('.').next()?;
    let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// The access a ticket grants, read from its `perm` claim, so a read-only ticket starts
/// read-only. One that can't be read is left to the relay, which refuses it at the join.
#[must_use]
pub fn ticket_access(ticket: &str) -> Access {
    let perm = claims(ticket).and_then(|c| c.get("perm").and_then(serde_json::Value::as_u64));
    match perm {
        Some(perm) if perm & PERMISSION_UPDATE == 0 => Access::Read,
        _ => Access::Edit,
    }
}

/// The user id a ticket names (its `uid` claim), or `None` when it can't be read.
#[must_use]
pub fn ticket_uid(ticket: &str) -> Option<String> {
    claims(ticket)?.get("uid")?.as_str().filter(|u| !u.is_empty()).map(str::to_owned)
}

/// Whether a resolved file or blob URL may be fetched with the user's cookies or ticket: plain
/// HTTP(S) on the page's own origin only, so a forged `fileUrl` cannot point the credentials
/// anywhere else.
#[must_use]
pub fn same_origin(protocol: &str, origin: &str, page_origin: &str) -> bool {
    matches!(protocol, "http:" | "https:") && !origin.is_empty() && origin == page_origin
}

/// Whether a resolved relay URL may be connected to with the user's ticket: HTTP(S) or
/// WebSocket on the page's own host only.
#[must_use]
pub fn same_host(protocol: &str, host: &str, page_host: &str) -> bool {
    matches!(protocol, "http:" | "https:" | "ws:" | "wss:") && !host.is_empty() && host.eq_ignore_ascii_case(page_host)
}

/// The hash the room says its base file has: the `sha256` query parameter of the file URL.
#[must_use]
pub fn base_sha256(file_url: &str) -> Option<[u8; 32]> {
    let query = file_url.split('#').next()?.split_once('?')?.1;
    let hex = query.split('&').find_map(|pair| pair.strip_prefix("sha256="))?;
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (byte, pair) in out.iter_mut().zip(hex.as_bytes().chunks(2)) {
        let digit = |c: u8| (c as char).to_digit(16);
        *byte = u8::try_from(digit(*pair.first()?)? * 16 + digit(*pair.get(1)?)?).ok()?;
    }
    Some(out)
}

/// Checks the fetched base against the file URL's `sha256`.
///
/// # Errors
/// The message to show: no hash ([`NO_BASE_HASH`]) or other bytes ([`BASE_CHANGED`]).
pub fn checked_base(file_url: &str, bytes: &[u8]) -> Result<[u8; 32], &'static str> {
    let expected = base_sha256(file_url).ok_or(NO_BASE_HASH)?;
    let got: [u8; 32] = sha2::Sha256::digest(bytes).into();
    if got == expected { Ok(expected) } else { Err(BASE_CHANGED) }
}

/// The blob store's address for the room whose base file is at `file_url`: the same server
/// prefix (with `/index.php` when the server has no pretty URLs), `…/live/blob`. `None` when the
/// file URL is not the server's base route (an absolute or another site's URL included), so a
/// forged `fileUrl` never sends the ticket elsewhere.
#[must_use]
pub fn blob_base(file_url: &str) -> Option<String> {
    if !file_url.starts_with('/') || file_url.starts_with("//") {
        return None;
    }
    let path = file_url.split(['?', '#']).next()?;
    let at = path.find(BASE_ROUTE)?;
    Some(format!("{}{BLOB_ROUTE}", &path[..at]))
}

/// When the window joins a room, as the parent's `live` messages arrive.
#[derive(Debug, Default, PartialEq, Eq)]
pub enum Joining {
    #[default]
    Idle,
    /// Fetching the file, then joining.
    Opening,
    /// Joined this room, with this access.
    Joined(String, Access),
    /// The file can't be edited live, or the page is in sign mode: it stays open for one person.
    Refused,
}

/// What to do with a `live` message.
#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    Open,
    Refresh,
    Restarted,
    AccessDropped,
    Ignore,
}

impl Next {
    /// Why the link ends, for a message that ends it.
    #[must_use]
    pub fn end_reason(&self) -> Option<&'static str> {
        match self {
            Next::Restarted => Some(RESTARTED),
            Next::AccessDropped => Some(ACCESS_CHANGED),
            Next::Open | Next::Refresh | Next::Ignore => None,
        }
    }
}

impl Joining {
    /// A `live` message for `room`, with a ticket granting `access`, arrived. `signing`: the page
    /// is in sign or request mode, which takes precedence: it never starts live.
    pub fn message(&mut self, room: &str, access: Access, signing: bool) -> Next {
        if signing && !matches!(self, Joining::Joined(..)) {
            *self = Joining::Refused;
            return Next::Ignore;
        }
        match self {
            Joining::Idle => {
                *self = Joining::Opening;
                Next::Open
            }
            Joining::Opening => Next::Refresh,
            Joining::Refused => Next::Ignore,
            Joining::Joined(joined, _) if joined != room => Next::Restarted,
            Joining::Joined(_, Access::Edit) if access == Access::Read => Next::AccessDropped,
            Joining::Joined(..) => Next::Refresh,
        }
    }

    /// The fetch or the join failed: the next message opens again.
    pub fn failed(&mut self) {
        *self = Joining::Idle;
    }

    /// The file can never be edited live (too large, signed): later messages open nothing.
    pub fn refused(&mut self) {
        *self = Joining::Refused;
    }

    pub fn joined(&mut self, room: &str, access: Access) {
        *self = Joining::Joined(room.to_owned(), access);
    }
}

/// Whether the ticket handed over at `last` (page ms) has run out by `now` with no renewal:
/// the page stopped renewing, so the next reconnect will be refused.
#[must_use]
pub fn ticket_expired(last: f64, now: f64) -> bool {
    now - last >= TICKET_LIFE_MS
}

/// Whether the page should warn before the tab closes. While live the document service saves
/// the file, so only edits the relay has not confirmed count.
#[must_use]
pub fn page_dirty(live: bool, docs_dirty: bool, unconfirmed: bool) -> bool {
    if live { unconfirmed } else { docs_dirty }
}

/// Why a save of `name` must not go to the host, or `None`: a window the page made a room's never
/// saves the PDF itself (the document service does, or the join failed and it never was the
/// room's file). Other names (exports) are copies and go.
#[must_use]
pub fn save_refusal(joined: bool, asked: bool, name: &str) -> Option<&'static str> {
    let pdf = name.rsplit_once('.').is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("pdf"));
    if !(joined || asked) || !pdf {
        return None;
    }
    Some(if joined { SAVE_BY_SERVICE } else { SAVE_OFF_AFTER_FAILED_JOIN })
}

/// What a `live` message the host crate refused means for the window.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    Newer,
    Unusable,
}

/// A `live` message was refused: the window is marked as the room's (`asked`), whatever the
/// reason. The error never quotes the message, so no ticket is shown or logged.
pub fn note_refused(asked: &std::cell::Cell<bool>, error: &LiveError) -> Refusal {
    asked.set(true);
    if matches!(error, LiveError::UnsupportedProto(_)) { Refusal::Newer } else { Refusal::Unusable }
}

/// The `live-state` state and reason for the session's status.
#[must_use]
pub fn host_status(status: &LiveStatus) -> (HostStatus, Option<String>) {
    match status {
        LiveStatus::Connecting => (HostStatus::Connecting, None),
        LiveStatus::Live { .. } => (HostStatus::Live, None),
        LiveStatus::ReadOnly => (HostStatus::Readonly, None),
        LiveStatus::Reconnecting => (HostStatus::Reconnecting, None),
        LiveStatus::Refused(why) => (HostStatus::Refused, Some(why.clone())),
        LiveStatus::Broken(why) => (HostStatus::Broken, Some(why.clone())),
    }
}

/// Why live editing ended in this page, kept as its live line once no session is left
/// (P1 review): a step ended it, the page was told to end, or the room's file is signed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EndedLine {
    why: Option<String>,
    /// The page's host was told (once).
    told: bool,
}

impl EndedLine {
    /// The room's file opened: a signed or certified one is never edited live (the worker
    /// refuses it), so no session starts and the line says why; any other clears an earlier end.
    /// True when live editing may start.
    pub fn opened(&mut self, signed: bool) -> bool {
        if signed {
            self.end(pdfcraft_live::gate::SIGNED_NOT_LIVE_TEXT);
            false
        } else {
            *self = EndedLine::default();
            true
        }
    }

    /// Live editing ended for `why`.
    pub fn end(&mut self, why: &str) {
        self.why = Some(why.to_owned());
        self.told = false;
    }

    /// The ended line, if live editing ended here.
    #[must_use]
    pub fn line(&self) -> Option<&str> {
        self.why.as_deref()
    }

    /// The reason to post to the page's host as an ended live-state, once, and only for a window
    /// a room asked to join (a window that is not a room's keeps its old behaviour).
    pub fn take_report(&mut self, asked: bool) -> Option<String> {
        if !asked || self.told {
            return None;
        }
        let why = self.why.clone()?;
        self.told = true;
        Some(why)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn an_ended_line_is_cleared_by_a_new_open_and_told_once_only_when_asked() {
        let mut e = EndedLine::default();
        assert!(!e.opened(true), "a signed file does not start live");
        assert_eq!(e.line(), Some(pdfcraft_live::gate::SIGNED_NOT_LIVE_TEXT));
        assert_eq!(e.take_report(false), None, "a window not asked to join posts nothing");
        assert_eq!(e.take_report(true).as_deref(), Some(pdfcraft_live::gate::SIGNED_NOT_LIVE_TEXT));
        assert_eq!(e.take_report(true), None, "once");
        assert!(e.opened(false), "an unsigned file joins after a signed view");
        assert_eq!(e.line(), None, "the earlier end is gone");
        e.end("ended");
        assert_eq!(e.take_report(true).as_deref(), Some("ended"));
    }

    #[test]
    fn the_page_joins_naming_the_steps_capability() {
        assert_eq!(JOIN_CAPS, [craft_collab::CAP_STEPS]);
        assert!(pdfcraft_live::schema().starts_with("pdfcraft/1_"));
    }

    fn ticket(claims: &str) -> String {
        format!("{}.c2lnbmF0dXJl", URL_SAFE_NO_PAD.encode(claims))
    }

    fn hex(hash: [u8; 32]) -> String {
        hash.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn ticket_access_reads_perm() {
        let read = ticket(r#"{"rm":"oc:1:2","uid":"bob","dsp":"bob","perm":1,"exp":1795198977,"pid":"bob~1"}"#);
        let edit = ticket(r#"{"rm":"oc:1:2","uid":"bob","dsp":"bob","perm":3,"exp":1795198977,"pid":"bob~2"}"#);
        assert_eq!(ticket_access(&read), Access::Read);
        assert_eq!(ticket_access(&edit), Access::Edit);
        assert_eq!(ticket_access("not a ticket"), Access::Edit, "the relay decides what it can't be read for");
        assert_eq!(ticket_uid(&edit).as_deref(), Some("bob"));
    }

    /// The file, the blob store and the relay are reached on the page's own origin only: a forged
    /// `fileUrl` or `relayUrl` never gets the cookies or the ticket.
    #[test]
    fn only_the_pages_own_origin_gets_the_credentials() {
        let page = "https://cloud.example";
        assert!(same_origin("https:", "https://cloud.example", page));
        assert!(!same_origin("https:", "https://evil.example", page));
        assert!(!same_origin("http:", "http://cloud.example", page), "another scheme is another origin");
        assert!(!same_origin("data:", "null", "null"));
        assert!(same_host("wss:", "Cloud.Example", "cloud.example"));
        assert!(!same_host("wss:", "cloud.example:8443", "cloud.example"), "another port is another host");
        let sha = "a".repeat(64);
        assert_eq!(blob_base(&format!("/apps/craft_office/live/base/42?sha256={sha}")).as_deref(), Some("/apps/craft_office/live/blob"));
        assert_eq!(
            blob_base(&format!("/index.php/apps/craft_office/live/base/42?sha256={sha}")).as_deref(),
            Some("/index.php/apps/craft_office/live/blob"),
            "the server's prefix is kept"
        );
        assert_eq!(blob_base("https://evil.example/apps/craft_office/live/base/42"), None, "an absolute URL is not the server's");
        assert_eq!(blob_base("//evil.example/apps/craft_office/live/base/42"), None);
        assert_eq!(blob_base("/remote.php/dav/files/sam/a.pdf"), None, "only the pinned base route");
    }

    #[test]
    fn the_base_is_checked_against_the_urls_hash() {
        let bytes = b"%PDF-1.7 the base";
        let hash: [u8; 32] = sha2::Sha256::digest(bytes).into();
        let url = format!("/apps/craft_office/live/base/9?sha256={}", hex(hash));
        assert_eq!(checked_base(&url, bytes), Ok(hash));
        assert_eq!(checked_base(&url, b"other"), Err(BASE_CHANGED));
        assert_eq!(checked_base("/apps/craft_office/live/base/9", bytes), Err(NO_BASE_HASH));
    }

    /// The page renews the ticket every 480 s: a renewal for the joined room is a refresh, never
    /// a second open; less access or another room ends the link.
    #[test]
    fn a_renewal_refreshes_and_a_change_of_room_or_access_ends() {
        let mut j = Joining::default();
        assert_eq!(j.message("oc:1:a", Access::Edit, false), Next::Open);
        assert_eq!(j.message("oc:1:a", Access::Edit, false), Next::Refresh, "a ticket while the file is fetched");
        j.joined("oc:1:a", Access::Edit);
        assert_eq!(j.message("oc:1:a", Access::Edit, false), Next::Refresh);
        assert_eq!(j.message("oc:1:a", Access::Read, false), Next::AccessDropped);
        assert_eq!(j.message("oc:1:b", Access::Edit, false), Next::Restarted);
        const { assert!(RENEW_EVERY_MS < TICKET_LIFE_MS, "renewed before it runs out") };
        assert!(!ticket_expired(0.0, RENEW_EVERY_MS), "renewed in time");
        assert!(ticket_expired(0.0, TICKET_LIFE_MS), "no renewal came");
        j.failed();
        assert_eq!(j.message("oc:1:a", Access::Edit, false), Next::Open, "a failed join tries again");
    }

    /// Sign mode takes precedence: a page in sign or request mode never starts live, and later
    /// messages open nothing.
    #[test]
    fn in_sign_mode_the_page_never_starts_live() {
        let mut j = Joining::default();
        assert_eq!(j.message("oc:1:a", Access::Edit, true), Next::Ignore);
        assert_eq!(j, Joining::Refused);
        assert_eq!(j.message("oc:1:a", Access::Edit, false), Next::Ignore, "nor after");
    }

    #[test]
    fn a_window_made_a_rooms_never_saves_the_pdf_itself() {
        assert!(save_refusal(true, true, "Plan.pdf").is_some());
        assert!(save_refusal(false, true, "Plan.PDF").is_some(), "a failed join does not save over the room's file");
        assert!(save_refusal(true, true, "Plan.png").is_none(), "an export is a copy");
        assert!(save_refusal(false, false, "Plan.pdf").is_none(), "a plain window saves as before");
        assert!(!page_dirty(true, true, false), "the service saves a live room");
        assert!(page_dirty(true, false, true));
    }

    #[test]
    fn a_refused_live_message_marks_the_window_without_quoting_it() {
        let asked = std::cell::Cell::new(false);
        let Err(error) = craft_web_host::live::LiveMessage::parse(r#"{"type":"live","ticket":"t","relayUrl":"http://not-ws","room":"r"}"#) else {
            panic!("refused")
        };
        assert_eq!(note_refused(&asked, &error), Refusal::Unusable);
        assert!(asked.get());
        assert!(!error.to_string().contains("not-ws"));
    }
}
