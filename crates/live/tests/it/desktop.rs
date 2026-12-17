//! The desktop window's session (`desktop`): the launcher's session file, the first join or the
//! fallback, renewal on the window's own clock and a room change, through craft-live's in-memory
//! relay; with feature `native-hub`, the blob store over native HTTP against a local fake server
//! and, ignored by default, a real collab-craft relay beside a web-protocol client (needs
//! `CRAFT_TEST_RELAY` and `CRAFT_TEST_SECRET`). No ticket or secret is printed.

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use craft_live::testing::{MemHub, MemRelay};
use pdfcraft_engine::{DocId, Session};
use pdfcraft_live::desktop::{self, Clock, Desk, DeskEvent, DeskStatus, SessionFile};
use pdfcraft_live::{Access, PdfLive};
use serde_json::json;

use super::fixture;

/// A clock the test moves by hand: a covered window, whose egui time stands still, still has it.
#[derive(Clone, Default)]
struct HandClock(Rc<Cell<Duration>>);

impl HandClock {
    fn advance(&self, by: Duration) {
        self.0.set(self.0.get() + by);
    }
}

impl Clock for HandClock {
    fn now(&self) -> Duration {
        self.0.get()
    }
}

fn scratch(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("pdf-desk-it-{name}-{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The session file as the launcher writes it: a temporary file renamed over it.
fn write_session(path: &Path, room: &str, ticket: &str, sha: &str, saver: bool) {
    let body = json!({
        "v": 1, "server": "http://127.0.0.1:9", "fileId": 7, "path": "/Docs/live.pdf", "ticket": ticket,
        "relayUrl": "/craft", "room": room, "expiresAt": "2026-11-29T12:00:00Z", "readOnly": false,
        "displayName": "Desk", "saver": saver, "app": "pdfcraft",
        "base": {"url": "/apps/craft_office/live/base/x", "sha256": sha}, "later": "a field this build does not know"
    });
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec(&body).unwrap()).unwrap();
    std::fs::rename(&tmp, path).unwrap();
}

struct Window {
    session: Session,
    doc: DocId,
    live: PdfLive<MemHub>,
    hub: MemHub,
    desk: Desk,
    clock: HandClock,
    path: PathBuf,
}

impl Window {
    /// A desktop window joined from a session file over the in-memory relay.
    fn open(relay: &MemRelay, dir: &Path, bytes: &Arc<Vec<u8>>) -> Window {
        let path = dir.join("live.json");
        let sha = pdfcraft_live::schema::hex(&desktop::base_sha256(bytes));
        write_session(&path, "inst:7:1", "first.ticket", &sha, true);
        let file: SessionFile = desktop::read(&path).unwrap();
        file.check_base(bytes).unwrap();
        let mut session = Session::new().with_clock(|| 1_700_000_000);
        let doc = session.open("live.pdf", None, bytes.clone(), None).expect("opens");
        let hub = relay.connect("desk", "Desk", true);
        let live = PdfLive::start(hub.clone(), "test:room:1", &mut session, doc, "desk", Access::Edit).expect("starts");
        let clock = HandClock::default();
        let desk = Desk::new(&path, &file, Box::new(clock.clone()));
        Window { session, doc, live, hub, desk, clock, path }
    }

    /// One `logic` pass: the pump, then the desk.
    fn frame(&mut self) -> Option<DeskEvent> {
        self.live.pump(&mut self.session);
        let _ = self.live.take_notices();
        self.desk.tick(&mut self.live, &mut self.session)
    }
}

fn web(relay: &MemRelay, bytes: &Arc<Vec<u8>>) -> (Session, DocId, PdfLive<MemHub>) {
    let mut session = Session::new().with_clock(|| 1_700_000_000);
    let doc = session.open("live.pdf", None, bytes.clone(), None).expect("opens");
    let live = PdfLive::start(relay.connect("web", "Web", true), "test:room:1", &mut session, doc, "web", Access::Edit).expect("starts");
    (session, doc, live)
}

fn pages(session: &Session, doc: DocId) -> usize {
    pdfcraft_live::snapshot(session.live_cos(doc).expect("open")).page_order().len()
}

/// The launcher renews the ticket while the window is covered: egui time stands still but the
/// window's own clock moves, so the rewrite is read on the next look and the hub gets it once.
#[test]
fn a_renewal_while_covered_reaches_the_hub_on_the_windows_own_clock() {
    let dir = scratch("renew");
    let relay = MemRelay::new();
    let bytes = Arc::new(fixture(3));
    let mut w = Window::open(&relay, &dir, &bytes);
    for _ in 0..5 {
        w.frame();
    }
    assert!(w.desk.joined() && w.live.editable(), "{}", w.live.not_editable());
    assert_eq!(w.desk.edits_held(), None);
    // Looked at once at the start; the next look is due after WATCH_EVERY.
    let sha = pdfcraft_live::schema::hex(&desktop::base_sha256(&bytes));
    write_session(&w.path, "inst:7:1", "fresh.ticket", &sha, true);
    for _ in 0..50 {
        assert_eq!(w.frame(), None, "the look waits for the window's own clock");
    }
    assert!(relay.tokens(&w.hub).is_empty());
    w.clock.advance(desktop::WATCH_EVERY);
    assert_eq!(w.frame(), Some(DeskEvent::Renewed));
    assert_eq!(relay.tokens(&w.hub), ["fresh.ticket".to_owned()]);
    w.clock.advance(desktop::WATCH_EVERY);
    assert_eq!(w.frame(), None, "one rewrite is handed over once");
    assert!(matches!(w.desk.status(&w.live), DeskStatus::Live { .. }));
    // The launcher says nothing saves the room any more.
    write_session(&w.path, "inst:7:1", "fresh.ticket", &sha, false);
    w.clock.advance(desktop::WATCH_EVERY);
    assert_eq!(w.frame(), Some(DeskEvent::NotSaving));
    assert_eq!(w.desk.status(&w.live), DeskStatus::NotSaving);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A rewrite naming another room ends this window's link: edits are refused from then on, and
/// the status says why.
#[test]
fn a_room_change_restarts_the_session() {
    let dir = scratch("restart");
    let relay = MemRelay::new();
    let bytes = Arc::new(fixture(2));
    let mut w = Window::open(&relay, &dir, &bytes);
    for _ in 0..5 {
        w.frame();
    }
    assert!(w.live.editable());
    let sha = pdfcraft_live::schema::hex(&desktop::base_sha256(&bytes));
    write_session(&w.path, "inst:7:2", "next.ticket", &sha, true);
    w.clock.advance(desktop::WATCH_EVERY);
    assert_eq!(w.frame(), Some(DeskEvent::Restarted));
    assert!(w.desk.over());
    assert!(!w.live.editable());
    assert_eq!(w.desk.status(&w.live), DeskStatus::Ended(desktop::RESTARTED_TEXT.to_owned()));
    assert!(relay.tokens(&w.hub).is_empty(), "another room's ticket never reaches this link");
    assert!(!desktop::fallback_path(&w.path).exists(), "a restart after a join is not a fallback");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Before the first join, edits are held (the control channel refuses them); a relay that has
/// not joined within JOIN_WITHIN on the window's clock makes it fall back, with the signal.
#[test]
fn a_relay_that_never_joins_falls_back_after_the_join_wait() {
    let dir = scratch("nojoin");
    let relay = MemRelay::new();
    let bytes = Arc::new(fixture(2));
    let mut w = Window::open(&relay, &dir, &bytes);
    // No pump: the link never joins.
    assert_eq!(w.desk.tick(&mut w.live, &mut w.session), None);
    assert_eq!(w.desk.edits_held(), Some(desktop::CONTROL_CONNECTING_TEXT));
    assert_eq!(w.desk.status(&w.live), DeskStatus::Connecting);
    w.clock.advance(desktop::JOIN_WITHIN - Duration::from_secs(1));
    assert_eq!(w.desk.tick(&mut w.live, &mut w.session), None);
    assert!(!desktop::fallback_path(&w.path).exists(), "no fallback while the relay may still answer");
    w.clock.advance(Duration::from_secs(1));
    assert_eq!(w.desk.tick(&mut w.live, &mut w.session), Some(DeskEvent::FellBack(desktop::RELAY_UNREACHABLE_TEXT.to_owned())));
    let signal: serde_json::Value = serde_json::from_slice(&std::fs::read(desktop::fallback_path(&w.path)).unwrap()).unwrap();
    assert_eq!(signal["v"], 1);
    assert_eq!(signal["reason"], desktop::RELAY_UNREACHABLE_TEXT);
    assert_eq!(w.desk.edits_held(), None, "the window edits its own copy now");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The relay refuses the first join because the room edits with another build (`schema`): the
/// window must not fall back to the working copy (it would be edited next to the live room and
/// uploaded), and must not join again with the launcher's next ticket. It stays on the room,
/// read-only, and says to update.
#[test]
fn a_room_of_another_build_never_falls_back_and_stays_read_only() {
    let dir = scratch("schema");
    let relay = MemRelay::new();
    let bytes = Arc::new(fixture(2));
    let mut w = Window::open(&relay, &dir, &bytes);
    relay.drop_link(&w.hub);
    relay.refuse(
        &w.hub,
        craft_collab::REFUSED_SCHEMA,
        "this file is being edited live by another app or version (pdfcraft/1_x9); reopen it once that session has ended",
    );
    relay.drop_link_after_read(&w.hub);
    assert_eq!(w.frame(), Some(DeskEvent::NewerBuild));
    w.clock.advance(desktop::JOIN_WITHIN + desktop::WATCH_EVERY);
    for _ in 0..5 {
        assert_eq!(w.frame(), None, "said once");
    }
    assert!(!desktop::fallback_path(&w.path).exists(), "the launcher is never told to upload the copy");
    assert_eq!(w.desk.status(&w.live), DeskStatus::Ended(desktop::NEWER_BUILD_TEXT.to_owned()), "the status says what to do");
    assert!(!w.live.editable(), "read-only");
    assert!(w.desk.edits_held().is_none() || !w.live.editable());
    // A fresh ticket from the launcher is not handed on: the window does not join again.
    let sha = pdfcraft_live::schema::hex(&desktop::base_sha256(&bytes));
    write_session(&w.path, "inst:7:1", "later.ticket", &sha, true);
    w.clock.advance(desktop::WATCH_EVERY);
    assert_eq!(w.frame(), None);
    assert!(relay.tokens(&w.hub).is_empty(), "no reconnect with the new ticket");
    assert!(!desktop::fallback_path(&w.path).exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A page delete by page number from the desktop goes through the live tombstones and reaches
/// the web peer (PC: hosts delete pages through `PdfLive`).
#[test]
fn a_desktop_page_delete_by_number_reaches_the_web_peer() {
    let dir = scratch("delete");
    let relay = MemRelay::new();
    let bytes = Arc::new(fixture(3));
    let mut w = Window::open(&relay, &dir, &bytes);
    let (mut ws, wdoc, mut wl) = web(&relay, &bytes);
    for _ in 0..10 {
        w.frame();
        wl.pump(&mut ws);
    }
    w.live.delete_page_numbers(&w.session, &[1, 99]);
    for _ in 0..10 {
        w.frame();
        wl.pump(&mut ws);
    }
    assert_eq!(pages(&w.session, w.doc), 2);
    assert_eq!(pages(&ws, wdoc), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

/// What the desk logs, start to fallback, with a ticket that would be easy to spot.
#[test]
fn no_ticket_reaches_the_log() {
    super::capture::install();
    let dir = scratch("log");
    let relay = MemRelay::new();
    let bytes = Arc::new(fixture(2));
    let mut w = Window::open(&relay, &dir, &bytes);
    let sha = pdfcraft_live::schema::hex(&desktop::base_sha256(&bytes));
    write_session(&w.path, "inst:7:1", "SECRET-TICKET-1", &sha, true);
    w.desk.tick(&mut w.live, &mut w.session);
    // A half-written rewrite is logged as unused.
    std::fs::write(&w.path, br#"{"v":1,"ticket":"SECRET-TICKET-2""#).unwrap();
    w.clock.advance(desktop::WATCH_EVERY);
    w.desk.tick(&mut w.live, &mut w.session);
    w.clock.advance(desktop::JOIN_WITHIN);
    assert!(matches!(w.desk.tick(&mut w.live, &mut w.session), Some(DeskEvent::FellBack(_))));
    let logged = super::capture::text();
    assert!(logged.contains("live editing did not start"), "the fallback is logged");
    assert!(!logged.contains("SECRET"), "a ticket reached the log");
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "native-hub")]
mod native {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::net::TcpListener;

    use pdfcraft_live::blob::{BlobClient as _, BlobDone, BlobError, HttpBlobs};

    use super::*;

    /// One HTTP exchange: the request line, the `Authorization` header and the body.
    type Seen = (String, String, Vec<u8>);

    /// Answers each request with the next of `answers` (status, body) and reports what came.
    fn fake_server(answers: Vec<(u16, Vec<u8>)>) -> (String, std::sync::mpsc::Receiver<Seen>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for (status, body) in answers {
                let Ok((stream, _)) = listener.accept() else { return };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let (mut auth, mut len) = (String::new(), 0usize);
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    let h = h.trim_end().to_owned();
                    if h.is_empty() {
                        break;
                    }
                    let (k, v) = h.split_once(':').unwrap();
                    match k.to_ascii_lowercase().as_str() {
                        "authorization" => auth = v.trim().to_owned(),
                        "content-length" => len = v.trim().parse().unwrap(),
                        _ => {}
                    }
                }
                let mut got = vec![0; len];
                reader.read_exact(&mut got).unwrap();
                tx.send((line.trim_end().to_owned(), auth, got)).unwrap();
                let mut out = stream;
                write!(out, "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
                out.write_all(&body).unwrap();
            }
        });
        (format!("http://127.0.0.1:{port}"), rx)
    }

    fn blobs(server: &str, ticket: &str) -> HttpBlobs {
        let s = desktop::parse(
            json!({"v":1,"server":server,"ticket":ticket,"relayUrl":"/craft","room":"inst:7:1",
                "base":{"url": format!("{server}/index.php/apps/craft_office/live/base/inst:7:1")}})
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        desktop::blob_client(&s).unwrap()
    }

    /// The next answer the client reports, waiting for its request thread.
    fn done(store: &mut HttpBlobs) -> BlobDone {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            if let Some(d) = store.poll().pop() {
                return d;
            }
            assert!(std::time::Instant::now() < end, "no answer");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// The desktop blob client (PO's `HttpBlobs`, from the session file) puts and gets over
    /// K3's routes with the session ticket, takes a renewed ticket, and passes the server's
    /// refusal on.
    #[test]
    fn the_blob_store_carries_the_session_ticket() {
        let data = b"a page package".to_vec();
        let sha = pdfcraft_live::schema::hex(&desktop::base_sha256(&data));
        let (server, seen) = fake_server(vec![
            (201, json!({"sha256": sha, "size": data.len()}).to_string().into_bytes()),
            (200, data.clone()),
            (409, br#"{"error":"not_live"}"#.to_vec()),
        ]);
        let mut store = blobs(&server, "first.ticket");
        store.put(&sha, std::sync::Arc::new(data.clone()));
        assert!(matches!(done(&mut store), BlobDone::Put { result: Ok(()), .. }));
        let (line, auth, body) = seen.recv().unwrap();
        assert_eq!(line, "PUT /index.php/apps/craft_office/live/blob/inst:7:1 HTTP/1.1");
        assert_eq!(auth, "Craft first.ticket");
        assert_eq!(body, data);
        store.set_ticket("fresh.ticket");
        store.get(&sha);
        let BlobDone::Got { result: Ok(got), .. } = done(&mut store) else { panic!("the get fails") };
        assert_eq!(got, data);
        let (line, auth, _) = seen.recv().unwrap();
        assert_eq!(line, format!("GET /index.php/apps/craft_office/live/blob/inst:7:1/{sha} HTTP/1.1"));
        assert_eq!(auth, "Craft fresh.ticket");
        store.get(&sha);
        assert!(matches!(done(&mut store), BlobDone::Got { result: Err(BlobError::NotLive), .. }));
    }

    /// A blob route that answers with a redirect to another host is refused: the client does
    /// not follow it, so the ticket never reaches the other host.
    #[test]
    fn a_redirected_blob_request_is_refused_and_the_ticket_stays_home() {
        // The other host: records any connection at all.
        let elsewhere = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = format!("http://127.0.0.1:{}/stolen", elsewhere.local_addr().unwrap().port());
        elsewhere.set_nonblocking(true).unwrap();
        // The server: one 302 to the other host per request.
        let home = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = format!("http://127.0.0.1:{}", home.local_addr().unwrap().port());
        std::thread::spawn(move || {
            for stream in home.incoming().take(2) {
                let stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut len = 0usize;
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    let h = h.trim_end().to_ascii_lowercase();
                    if h.is_empty() {
                        break;
                    }
                    if let Some(v) = h.strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; len];
                reader.read_exact(&mut body).unwrap();
                let mut out = stream;
                write!(out, "HTTP/1.1 302 Found\r\nLocation: {target}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
            }
        });
        let mut store = blobs(&server, "secret.ticket");
        let data = b"a page package".to_vec();
        let sha = pdfcraft_live::schema::hex(&desktop::base_sha256(&data));
        store.put(&sha, std::sync::Arc::new(data));
        assert!(matches!(done(&mut store), BlobDone::Put { result: Err(BlobError::Refused(_)), .. }));
        store.get(&sha);
        assert!(matches!(done(&mut store), BlobDone::Got { result: Err(BlobError::Refused(_)), .. }));
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(elsewhere.accept().is_err(), "the redirect was followed to the other host");
    }

    mod relay {
        //! A real collab-craft relay: a desktop window from a session file (the relay on the
        //! server, the background hub inside a renewing one, the base checked) beside a client
        //! that joins as the web app does (its own socket and Handover).

        use std::time::{Instant, SystemTime, UNIX_EPOCH};

        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use craft_collab::native::NativeHub;
        use craft_collab::{ClientMsg, Handover, Hub, ServerMsg, Wake};
        use craft_live::LiveStatus;
        use hmac::digest::KeyInit;
        use hmac::{Hmac, Mac};
        use pdfcraft_engine::{Edit, NewAnnotation, NoteIcon, Shape, Style};
        use pdfcraft_live::desktop::{Change, Runtime, Watch};
        use pdfcraft_live::{Gate, PageContent, schema};
        use sha2::Sha256;

        use super::*;

        /// A boxed hub, so the web-like and the desktop client have one type.
        struct Dyn(Box<dyn Hub>);

        impl Hub for Dyn {
            fn send(&mut self, msg: ClientMsg) -> craft_collab::Result<()> {
                self.0.send(msg)
            }
            fn poll(&mut self) -> Vec<ServerMsg> {
                self.0.poll()
            }
            fn connected(&self) -> bool {
                self.0.connected()
            }
            fn set_token(&mut self, token: String) {
                self.0.set_token(token);
            }
            fn set_space(&mut self, space: u32) {
                self.0.set_space(space);
            }
            fn close(&mut self) {
                self.0.close();
            }
            fn set_wake(&mut self, wake: &Wake) {
                self.0.set_wake(wake);
            }
        }

        fn env(name: &str) -> String {
            std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
        }

        fn now() -> u64 {
            SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
        }

        /// A join ticket as the Nextcloud app signs it, valid for `secs`.
        fn ticket(secret: &str, room: &str, uid: &str, secs: u64) -> String {
            let pid = format!("{uid}~{}", SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0));
            let claims = json!({"rm": room, "uid": uid, "dsp": uid, "perm": 3, "exp": now() + secs, "pid": pid});
            let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
            let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
            mac.update(payload.as_bytes());
            format!("{payload}.{}", URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
        }

        fn session_file(path: &Path, relay: &str, room: &str, ticket: &str, sha: &str) {
            let body = json!({"v": 1, "server": relay, "ticket": ticket, "relayUrl": relay, "room": room,
                "readOnly": false, "displayName": "Desk", "saver": true, "base": {"sha256": sha}});
            let tmp = path.with_extension("tmp");
            std::fs::write(&tmp, serde_json::to_vec(&body).unwrap()).unwrap();
            std::fs::rename(&tmp, path).unwrap();
        }

        struct Peer {
            s: Session,
            doc: DocId,
            live: PdfLive<Dyn>,
        }

        impl Peer {
            fn live(&self) -> bool {
                matches!(self.live.status(), LiveStatus::Live { .. }) && self.live.editable()
            }
            fn order(&self) -> Vec<String> {
                pdfcraft_live::snapshot(self.s.live_cos(self.doc).unwrap()).page_order()
            }
            fn notes(&self) -> Vec<String> {
                let snap = pdfcraft_live::snapshot(self.s.live_cos(self.doc).unwrap());
                let mut out: Vec<String> =
                    snap.annots.values().filter_map(|e| e.get("contents").and_then(|c| c.as_str()).map(str::to_owned)).collect();
                out.sort();
                out
            }
            /// Page `page`'s text as the renderer reads it from the working file.
            fn text(&self, page: usize) -> String {
                let bytes = self.s.save_bytes(self.doc).unwrap();
                let mut r = pdfcraft_render::PageRenderer::new(bytes, pdfcraft_render::RenderConfig::default());
                let out = r.render(pdfcraft_render::RenderRequest { page, kind: pdfcraft_render::RequestKind::Text, ..Default::default() });
                out.text.map(|t| t.plain_text()).unwrap_or_default()
            }
            fn note(&mut self, text: &str) {
                let shape = Shape::Note { at: [40.0, 200.0], icon: NoteIcon::Comment };
                let style = Style::default_for(&shape);
                let edit = Edit::AddAnnotation(NewAnnotation { page: 0, style, shape, contents: text.into(), author: "A".into() });
                self.s.apply(self.doc, edit).unwrap();
            }
        }

        async fn until(web: &mut Peer, desk: &mut Peer, secs: u64, what: &str, done: impl Fn(&Peer, &Peer) -> bool) {
            let end = Instant::now() + Duration::from_secs(secs);
            loop {
                for p in [&mut *web, &mut *desk] {
                    p.live.pump(&mut p.s);
                    let _ = p.live.take_notices();
                }
                if done(web, desk) {
                    return;
                }
                assert!(Instant::now() < end, "timed out waiting for {what}: web {:?}, desktop {:?}", web.live.status(), desk.live.status());
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }

        /// A page reorder and a comment from each side converge; a content edit is refused on
        /// both ways through lane PO's ordered queue; the launcher's renewed ticket keeps the
        /// desktop link live past the first ticket's expiry.
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs relay"]
        async fn a_desktop_window_from_a_session_file_coedits_with_a_web_client() {
            let (relay, secret) = (env("CRAFT_TEST_RELAY"), env("CRAFT_TEST_SECRET"));
            let rm = format!("it-pdf-desk-{}", SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
            let bytes = Arc::new(fixture(4));
            let sha = pdfcraft_live::schema::hex(&desktop::base_sha256(&bytes));

            // The web client: its own socket, renewing hub.
            let web_hub =
                NativeHub::connect_as(&relay, &ticket(&secret, &rm, "web", 900), None, Some(&schema())).await.expect("the web client connects");
            let web_hub = Handover::new(web_hub, |_: &craft_collab::Reopen<'_>| Err(craft_collab::Error::Hub("no renewal in this test".into())));
            let mut ws = Session::new();
            let wdoc = ws.open("live.pdf", None, bytes.clone(), None).unwrap();
            let wl = PdfLive::start(Dyn(Box::new(web_hub)), &format!("doc:{rm}"), &mut ws, wdoc, "web", Access::Edit).expect("web starts");
            let mut web = Peer { s: ws, doc: wdoc, live: wl };

            // The desktop window, from the launcher's hand-off; its first ticket expires soon.
            let dir = scratch("relay");
            let path = dir.join("live.json");
            let first_expiry = Instant::now() + Duration::from_secs(20);
            session_file(&path, &relay, &rm, &ticket(&secret, &rm, "desk", 20), &sha);
            let file = desktop::read(&path).unwrap();
            file.check_base(&bytes).unwrap();
            let endpoint = file.relay_endpoint().unwrap();
            let rt = Runtime::new().unwrap();
            let hub = desktop::connect(&rt, &file, &endpoint);
            let mut ds = Session::new();
            let ddoc = ds.open("live.pdf", None, bytes.clone(), None).unwrap();
            let dl = PdfLive::start(Dyn(Box::new(hub)), &file.doc(), &mut ds, ddoc, &file.uid().unwrap(), file.access()).expect("desk starts");
            let mut desk = Peer { s: ds, doc: ddoc, live: dl };
            let mut watch = Watch::new(&path, &file);

            until(&mut web, &mut desk, 30, "both live", |w, d| w.live() && d.live()).await;
            let before = web.order();
            // Desktop → web: a reorder and a comment.
            desk.s.apply(desk.doc, Edit::MovePages { pages: vec![0], to: 3 }).unwrap();
            desk.note("from the desktop");
            until(&mut web, &mut desk, 20, "desktop edits on the web", |w, d| {
                w.order() == d.order() && w.notes() == d.notes() && w.notes().len() == 1
            })
            .await;
            assert_ne!(web.order(), before);
            // Web → desktop.
            web.s.apply(web.doc, Edit::MovePages { pages: vec![3], to: 0 }).unwrap();
            web.note("from the browser");
            until(&mut web, &mut desk, 20, "web edits on the desktop", |w, d| {
                w.order() == d.order() && d.notes().len() == 2 && w.notes() == d.notes()
            })
            .await;
            assert_eq!(desk.order(), before);
            // Content edits (lane PO's ordered queue, under page locks), both ways at once.
            let line = |page: usize, text: &str| Edit::EditTextLine { page, line: 0, text: text.into() };
            for (p, page, text) in [(&mut desk, 1, "Desk line"), (&mut web, 2, "Web line")] {
                assert_eq!(p.live.gate(&line(page, text)), Gate::Ordered);
                p.live.run_content(line(page, text)).expect("the content edit starts");
            }
            // Rendering is slow in a debug build: wait on the shared packages, then read the text once.
            let packaged = |p: &Peer, page: usize| {
                let id = p.live.shared().page_order()[page].clone();
                matches!(p.live.shared().pages.get(&id).map(PageContent::of), Some(PageContent::Package(_)))
            };
            until(&mut web, &mut desk, 30, "content edits both ways", |w, d| {
                [w, d].iter().all(|p| !p.live.content_pending() && p.live.loading_pages().is_empty() && packaged(p, 1) && packaged(p, 2))
            })
            .await;
            for p in [&web, &desk] {
                assert!(p.text(1).contains("Desk line"), "page 2: {}", p.text(1));
                assert!(p.text(2).contains("Web line"), "page 3: {}", p.text(2));
            }

            // The launcher renews the ticket: the watch hands it to the hub, and the link outlives
            // the first ticket.
            session_file(&path, &relay, &rm, &ticket(&secret, &rm, "desk", 900), &sha);
            let Some(Change::Ticket(fresh)) = watch.check() else { panic!("the rewrite is seen") };
            desk.live.core_mut().hub_mut().set_token(fresh);
            let wait = first_expiry.saturating_duration_since(Instant::now()).as_secs() + 8;
            let mut dropped = false;
            let end = Instant::now() + Duration::from_secs(wait);
            while Instant::now() < end {
                for p in [&mut web, &mut desk] {
                    p.live.pump(&mut p.s);
                    let _ = p.live.take_notices();
                }
                dropped |= !desk.live();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(!dropped, "the desktop link dropped at the first ticket's expiry: {:?}", desk.live.status());
            desk.note("after renewal");
            until(&mut web, &mut desk, 20, "an edit after renewal", |w, d| w.notes().len() == 3 && w.notes() == d.notes()).await;
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
