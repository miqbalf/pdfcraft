//! Live editing in the browser (`craft-live/1`, `?host=parent` only; PL1 §3 "Web").
//!
//! - The parent page sends the unprefixed `live` message `{ticket, relayUrl, room, fileUrl,
//!   fileName, proto}` (`craft-web-host`'s `live` module checks every field). The first one
//!   fetches `fileUrl`, the room's pinned base file, only from this page's own origin
//!   ([`crate::live_ticket::same_origin`]), checks it against the URL's `sha256`, opens it, and
//!   joins: the relay must be on the page's own host ([`crate::live_ticket::same_host`]), and the
//!   blob store is K3's route beside the base file ([`crate::live_ticket::blob_base`]).
//! - A later `live` for the same room is the page's ticket renewal (every 480 s): the hub opens a
//!   second link with it and switches once it joined (`craft_collab::Handover`), and the blob
//!   store takes it. If no renewal came within the ticket's life, the window asks the page again
//!   with `ready`.
//! - Sign mode takes precedence: a page in sign or request mode never starts live.
//! - `live-state` `{state, reason, savedAt, peers}` goes to the parent on every change of state,
//!   and at most once a second for peers and saves.
//! - While live, and after a `live` message that failed, the PDF itself is not saved from this
//!   window (the document service saves the room; [`crate::live_ticket::save_refusal`]).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use craft_collab::web::WebHub;
use craft_collab::{Handover, Hub as _};
use craft_web_host::live::{LiveMessage, LiveState, Peer as HostPeer};
use craft_web_host::web::Host;
use pdfcraft_engine::{DocId, Edit};
use pdfcraft_live::blob::WebBlobs;
use pdfcraft_live::{BlobRoutes, LiveFail, PdfLive};
use pdfcraft_ui_egui::PdfCraftApp;
use pdfcraft_ui_egui::live_view::{CommandClass, LiveGate, LiveHere, LiveLine, LiveLink, LiveNotice, LivePeer, LiveTick};

use crate::live_link::Linked;
use crate::live_ticket::{self as lt, Joining, Next};

/// A started link and its document, or why not and whether the file is unusable.
type Started = Result<(PdfLive<Handover<WebHub>>, DocId), (String, bool)>;

/// Told when the page speaks a newer live protocol than this build.
const NEWER_TEXT: &str = "This file is being edited with a newer PdfCraft. Update to join.";
/// Told when the page's `live` message was refused.
const UNUSABLE_TEXT: &str = "Live editing could not start. Saving is off in this window; reopen the file.";
/// Told when the file did not open for live editing: `{error}`.
const NOT_OPENED_TEXT: &str = "Couldn't open the file for live editing: {error}";
/// The least time between two `live-state` posts that only differ in the peers or the save.
const REPORT_EVERY_MS: f64 = 1000.0;

type WebLinked = Linked<Handover<WebHub>>;

/// What the parent's `live` messages brought, for the next frame.
pub enum LiveEvent {
    Open(Box<LiveMessage>, Vec<u8>),
    Ticket(String),
    Failed(String),
    Newer,
    Unusable,
    End(&'static str),
}

/// The window's live session: the listener's queue, the join, and the joined session.
pub struct WebLive {
    host: Rc<Host>,
    ctx: egui::Context,
    events: Rc<RefCell<Vec<LiveEvent>>>,
    joining: Rc<RefCell<Joining>>,
    /// The page sent a `live` message: this window is a room's, joined or not.
    pub asked: Rc<Cell<bool>>,
    /// Joined now.
    pub on: Rc<Cell<bool>>,
    inner: Option<WebLinked>,
    /// Why live editing ended in this page, shown as its live line from then on.
    ended: lt::EndedLine,
    /// A ticket that arrived while the file was fetched.
    pending: Option<String>,
    /// When the hub last got a ticket (page ms).
    ticket_at: f64,
    reported: Option<(LiveState, f64)>,
    /// The room's save marker and the ISO time this window saw it.
    saved_iso: Option<(String, String)>,
}

impl WebLive {
    /// Listen to the parent's `live` messages and tell it the window is ready for them.
    pub fn connect(host: Rc<Host>, ctx: egui::Context, sign: pdfcraft_ui_egui::HostSign, on: Rc<Cell<bool>>, asked: Rc<Cell<bool>>) -> WebLive {
        let live = WebLive {
            host,
            ctx,
            events: Rc::default(),
            joining: Rc::default(),
            asked,
            on,
            ended: lt::EndedLine::default(),
            inner: None,
            pending: None,
            ticket_at: 0.0,
            reported: None,
            saved_iso: None,
        };
        live.listen(sign);
        if let Err(e) = live.host.post_live_ready() {
            log::debug!("pdfcraft-web: no live host: {e}");
        }
        live
    }

    fn listen(&self, sign: pdfcraft_ui_egui::HostSign) {
        let (events, joining, asked, ctx) = (self.events.clone(), self.joining.clone(), self.asked.clone(), self.ctx.clone());
        self.host.listen_live(move |message| match message {
            Err(e) => {
                // The error never quotes the message, so no ticket reaches the log.
                log::warn!("pdfcraft-web: live message refused: {e}");
                let event = match lt::note_refused(&asked, &e) {
                    lt::Refusal::Newer => LiveEvent::Newer,
                    lt::Refusal::Unusable => LiveEvent::Unusable,
                };
                events.borrow_mut().push(event);
                ctx.request_repaint();
            }
            Ok(message) => {
                let access = lt::ticket_access(message.ticket());
                let next = joining.borrow_mut().message(&message.room, access, sign.sign_mode());
                if next != Next::Ignore {
                    asked.set(true);
                }
                match next {
                    Next::Restarted | Next::AccessDropped => {
                        events.borrow_mut().push(LiveEvent::End(next.end_reason().unwrap_or(lt::RESTARTED)));
                    }
                    Next::Ignore => return,
                    Next::Refresh => events.borrow_mut().push(LiveEvent::Ticket(message.ticket().to_owned())),
                    Next::Open => {
                        let (events, ctx, joining) = (events.clone(), ctx.clone(), joining.clone());
                        wasm_bindgen_futures::spawn_local(async move {
                            let fetched = match fetch_same_origin(&message.file_url).await {
                                Ok(bytes) => lt::checked_base(&message.file_url, &bytes).map(|_| bytes).map_err(str::to_owned),
                                Err(e) => Err(e),
                            };
                            let event = match fetched {
                                Ok(bytes) => LiveEvent::Open(Box::new(message), bytes),
                                Err(e) => {
                                    joining.borrow_mut().failed();
                                    LiveEvent::Failed(e)
                                }
                            };
                            events.borrow_mut().push(event);
                            ctx.request_repaint();
                        });
                    }
                }
                ctx.request_repaint();
            }
        });
    }

    fn open(&mut self, app: &mut PdfCraftApp, message: &LiveMessage, bytes: Vec<u8>) {
        let access = lt::ticket_access(message.ticket());
        let uid = lt::ticket_uid(message.ticket()).unwrap_or_else(|| "user".to_owned());
        let ended = &mut self.ended;
        let started = (|| -> Started {
            relay_on_page_host(&message.relay_url).map_err(|e| (e, false))?;
            let blobs = blob_routes(&message.file_url, &message.room, message.ticket()).map_err(|e| (e, false))?;
            let schema = pdfcraft_live::schema();
            let hub = WebHub::connect_with_caps(&message.relay_url, message.ticket(), None, Some(&schema), crate::live_ticket::JOIN_CAPS)
                .map_err(|e| (e.to_string(), false))?;
            let url = message.relay_url.clone();
            let mut hub = Handover::new(hub, move |r: &craft_collab::Reopen<'_>| {
                WebHub::connect_with_caps(&url, r.ticket, r.applied, Some(&schema), crate::live_ticket::JOIN_CAPS)
            });
            // Something arrived: draw a frame now, with no input (the link is pumped from `logic`).
            let wake = craft_collab::Wake::default();
            let ctx = self.ctx.clone();
            wake.set(move || ctx.request_repaint());
            hub.set_wake(&wake);
            app.open_bytes(&message.file_name, None, bytes).map_err(|e| (e, false))?;
            let doc = app.views.last().map(|v| v.id).ok_or_else(|| ("the file did not open".to_owned(), false))?;
            // The room's file is signed or certified: never live (the worker refuses it); the
            // page shows why and goes on for one person.
            if !ended.opened(app.session.get(doc).is_some_and(pdfcraft_engine::Document::is_signed)) {
                return Err((pdfcraft_live::gate::SIGNED_NOT_LIVE_TEXT.to_owned(), true));
            }
            let mut live = PdfLive::start(hub, &message.room, &mut app.session, doc, &uid, access).map_err(|e| {
                let final_ = matches!(e, LiveFail::TooLarge(_));
                (e.to_string(), final_)
            })?;
            live.set_clock(Box::new(js_sys::Date::now));
            live.set_blob_client(Box::new(WebBlobs::new(blobs)));
            Ok((live, doc))
        })();
        match started {
            Ok((live, doc)) => {
                app.host_doc = Some(doc);
                let mut linked = Linked::new(live, doc, Box::new(local_hhmm));
                if let Some(t) = self.pending.take() {
                    linked.renew(&t);
                }
                self.inner = Some(linked);
                self.ticket_at = js_sys::Date::now();
                self.joining.borrow_mut().joined(&message.room, access);
                self.on.set(true);
            }
            Err((e, final_)) => {
                if final_ {
                    self.joining.borrow_mut().refused()
                } else {
                    self.joining.borrow_mut().failed()
                }
                self.pending = None;
                log::error!("pdfcraft-web: live editing did not start: {e}");
                not_opened(app, &e);
            }
        }
    }

    /// `live-state` to the page: at once when the state or its reason changes, otherwise at most
    /// once a second.
    fn report(&mut self) {
        let Some(inner) = self.inner.as_ref() else {
            // No session: an end is posted to the page once, as broken (reopen the file), and
            // only for a window a room asked to join.
            if let Some(why) = self.ended.take_report(self.asked.get()) {
                let report = LiveState { state: craft_web_host::live::LiveStatus::Broken, reason: Some(why), saved_at: None, peers: Vec::new() };
                if let Err(e) = self.host.post_live_state(&report) {
                    log::warn!("pdfcraft-web: live-state not delivered: {e}");
                }
            }
            return;
        };
        let now = js_sys::Date::now();
        if let Some((marker, _)) = inner.saved()
            && self.saved_iso.as_ref().is_none_or(|(seen, _)| seen != marker)
        {
            let iso = js_sys::Date::new_0().to_iso_string().as_string().unwrap_or_default();
            self.saved_iso = Some((marker.clone(), iso));
        }
        let (state, reason) = lt::host_status(inner.live().status());
        let report = LiveState {
            state,
            reason,
            saved_at: self.saved_iso.as_ref().map(|(_, iso)| iso.clone()),
            peers: inner.peer_list().iter().map(|p| HostPeer { id: p.id.clone(), display: p.display.clone() }).collect(),
        };
        let due = match &self.reported {
            None => true,
            Some((last, _)) if *last == report => false,
            Some((last, at)) => last.state != report.state || last.reason != report.reason || now - at >= REPORT_EVERY_MS,
        };
        if due {
            if let Err(e) = self.host.post_live_state(&report) {
                log::warn!("pdfcraft-web: live-state not delivered: {e}");
            }
            self.reported = Some((report, now));
        }
        // No renewal came within the ticket's life: ask the page again (it answers `ready`
        // with a fresh ticket).
        if lt::ticket_expired(self.ticket_at, now) {
            log::warn!("pdfcraft-web: no ticket renewal came; asking the page");
            let _ = self.host.post_live_ready();
            self.ticket_at = now;
        }
    }
}

impl LiveLink for WebLive {
    fn doc(&self) -> Option<DocId> {
        self.inner.as_ref().and_then(LiveLink::doc)
    }

    fn frame(&mut self, app: &mut PdfCraftApp) -> LiveTick {
        let arrived = std::mem::take(&mut *self.events.borrow_mut());
        let mut changed = !arrived.is_empty();
        for event in arrived {
            match event {
                LiveEvent::Newer => app.notify(pdfcraft_ui_egui::i18n::t(NEWER_TEXT).to_owned()),
                LiveEvent::Unusable => app.notify(pdfcraft_ui_egui::i18n::t(UNUSABLE_TEXT).to_owned()),
                LiveEvent::End(reason) => {
                    if let Some(mut inner) = self.inner.take() {
                        inner.live_mut().end(&mut app.session, reason);
                    }
                    self.on.set(false);
                    self.ended.end(reason);
                    app.notify(pdfcraft_ui_egui::i18n::t(reason).to_owned());
                }
                LiveEvent::Failed(e) => {
                    log::error!("pdfcraft-web: live file not fetched: {e}");
                    self.pending = None;
                    not_opened(app, &e);
                }
                LiveEvent::Open(message, bytes) => self.open(app, &message, bytes),
                LiveEvent::Ticket(ticket) => match self.inner.as_mut() {
                    Some(inner) => {
                        inner.renew(&ticket);
                        self.ticket_at = js_sys::Date::now();
                    }
                    None => self.pending = Some(ticket),
                },
            }
        }
        if let Some(inner) = self.inner.as_mut() {
            let tick = inner.frame(app);
            changed |= tick.changed;
            // The session ended inside (a step ended live editing here): this page goes on alone.
            if !tick.keep {
                self.ended.end(&inner.ended_text());
                self.inner = None;
                self.on.set(false);
            }
        }
        self.report();
        LiveTick { keep: true, changed }
    }

    fn gate(&self, edit: &Edit) -> LiveGate {
        self.inner.as_ref().map_or(LiveGate::Free, |i| i.gate(edit))
    }

    fn command_refusal(&self, class: CommandClass, pages: &[usize]) -> Option<String> {
        self.inner.as_ref()?.command_refusal(class, pages)
    }

    fn not_editable(&self) -> Option<String> {
        self.inner.as_ref()?.not_editable()
    }

    fn run_content(&mut self, edit: Edit) -> Result<(), String> {
        self.inner.as_mut().ok_or_else(|| lt::SAVE_OFF_AFTER_FAILED_JOIN.to_owned())?.run_content(edit)
    }

    fn run_step(&mut self, edit: Edit) -> Result<(), String> {
        self.inner.as_mut().ok_or_else(|| lt::SAVE_OFF_AFTER_FAILED_JOIN.to_owned())?.run_step(edit)
    }

    fn step_line(&self) -> Option<pdfcraft_ui_egui::live_view::LiveStepLine> {
        self.inner.as_ref()?.step_line()
    }

    fn delete_pages(&mut self, pages: &[usize]) {
        if let Some(i) = self.inner.as_mut() {
            i.delete_pages(pages);
        }
    }

    fn restore(&mut self, token: u64) {
        if let Some(i) = self.inner.as_mut() {
            i.restore(token);
        }
    }

    fn take_notices(&mut self) -> Vec<LiveNotice> {
        self.inner.as_mut().map(LiveLink::take_notices).unwrap_or_default()
    }

    fn line(&self) -> LiveLine {
        if self.inner.is_none()
            && let Some(why) = self.ended.line()
        {
            return LiveLine::Ended(why.to_owned());
        }
        self.inner.as_ref().map_or(LiveLine::Connecting, LiveLink::line)
    }

    fn peers(&self) -> Vec<LivePeer> {
        self.inner.as_ref().map(LiveLink::peers).unwrap_or_default()
    }

    fn busy_pages(&self) -> Vec<(usize, String)> {
        self.inner.as_ref().map(LiveLink::busy_pages).unwrap_or_default()
    }

    fn page_id(&self, page: usize) -> Option<String> {
        self.inner.as_ref()?.page_id(page)
    }

    fn page_index(&self, id: &str) -> Option<usize> {
        self.inner.as_ref()?.page_index(id)
    }

    fn page_deleted(&mut self, id: &str) -> Option<LiveNotice> {
        self.inner.as_mut()?.page_deleted(id)
    }

    fn loading_pages(&self) -> Vec<usize> {
        self.inner.as_ref().map(LiveLink::loading_pages).unwrap_or_default()
    }

    fn undo_refusal(&self) -> Option<String> {
        self.inner.as_ref()?.undo_refusal()
    }

    fn can_undo(&self) -> bool {
        self.inner.as_ref().is_some_and(LiveLink::can_undo)
    }

    fn can_redo(&self) -> bool {
        self.inner.as_ref().is_some_and(LiveLink::can_redo)
    }

    fn here(&mut self, here: &LiveHere) {
        if let Some(i) = self.inner.as_mut() {
            i.here(here);
        }
    }
}

fn not_opened(app: &mut PdfCraftApp, error: &str) {
    let t = pdfcraft_ui_egui::i18n::t;
    app.notify(format!("{} {}", t(NOT_OPENED_TEXT).replace("{error}", error), t(lt::SAVE_OFF_AFTER_FAILED_JOIN)));
}

/// The page's local time as `HH:MM`.
fn local_hhmm() -> String {
    let d = js_sys::Date::new_0();
    format!("{:02}:{:02}", d.get_hours(), d.get_minutes())
}

fn page_location() -> Result<web_sys::Location, String> {
    Ok(web_sys::window().ok_or("no window")?.location())
}

/// The relay URL must be on the page's own host, so the ticket goes nowhere else.
fn relay_on_page_host(relay_url: &str) -> Result<(), String> {
    let location = page_location()?;
    let page = location.href().map_err(|_| "no page address")?;
    let page_host = location.host().map_err(|_| "no page host")?;
    let url = web_sys::Url::new_with_base(relay_url, &page).map_err(|_| "the relay address is not a URL")?;
    if lt::same_host(&url.protocol(), &url.host(), &page_host) { Ok(()) } else { Err("the relay is not on this site".into()) }
}

/// K3's blob routes for the room, on the page's own origin.
fn blob_routes(file_url: &str, room: &str, ticket: &str) -> Result<BlobRoutes, String> {
    let base = lt::blob_base(file_url).ok_or("the file address is not the server's base file")?;
    let origin = page_location()?.origin().map_err(|_| "no page origin")?;
    Ok(BlobRoutes::new(&format!("{origin}{base}"), room, ticket))
}

/// Fetch `url` with the user's cookies, only from the page's own origin.
async fn fetch_same_origin(url: &str) -> Result<Vec<u8>, String> {
    use eframe::wasm_bindgen::JsCast;
    let location = page_location()?;
    let page = location.href().map_err(|_| "no page address")?;
    let resolved = web_sys::Url::new_with_base(url, &page).map_err(|_| "the file address is not a URL")?;
    let page_origin = location.origin().map_err(|_| "no page origin")?;
    if !lt::same_origin(&resolved.protocol(), &resolved.origin(), &page_origin) {
        return Err("the file is not on this site".into());
    }
    let window = web_sys::window().ok_or("no window")?;
    let resp = wasm_bindgen_futures::JsFuture::from(window.fetch_with_str(&resolved.href())).await.map_err(|_| "the file could not be fetched")?;
    let resp: web_sys::Response = resp.dyn_into().map_err(|_| "not a response")?;
    if !resp.ok() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let buf = wasm_bindgen_futures::JsFuture::from(resp.array_buffer().map_err(|_| "no body")?).await.map_err(|_| "the body could not be read")?;
    Ok(js_sys::Uint8Array::new(&buf).to_vec())
}
