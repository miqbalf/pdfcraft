//! The live session as the window shows it (lane PE, PL1 §3 "Web"; the desktop's
//! `--live-session`, lane PF, through the same hook since lane PI).
//!
//! The UI knows nothing of the live crate: the host (the web app or the desktop app, over
//! `pdfcraft-live`) implements [`LiveLink`] and sets [`PdfCraftApp::live_link`]. The UI then
//! - drives it once per `logic` pass ([`LiveLink::frame`]); when the link changed the document
//!   (another editor's change landed) every view of it is refreshed and the window repaints,
//!   with no input;
//! - asks it about every edit to the live document ([`LiveLink::gate`]): page content runs under
//!   the page's lock ([`LiveLink::run_content`]), page deletes become tombstones
//!   ([`LiveLink::delete_pages`]), and the rest is refused with its reason;
//! - greys out the commands that would be refused, or whose page another editor holds, with the
//!   reason as the tooltip ([`command_class`], [`LiveLink::command_refusal`]);
//! - enables Undo and Redo from the link's own history ([`LiveLink::can_undo`]): only my changes;
//! - keeps each notice ("Bob deleted page 3; your comment is kept with it") until it is dismissed,
//!   with its Restore button;
//! - draws the other editors: a pointer with their name, an outline round the comment they have
//!   selected, "editing" badges on page thumbnails, and the presence bar with the status line
//!   ("Live · saved 10:42", "Reconnecting…", "Read-only"). They are painted, never fed to the
//!   pages as input (the page-pointer rule in canvas/page_pointer);
//! - turns Save of the live document into the host's line when it has one
//!   ([`LiveLink::save_line`], the desktop's "saved live"), never a file write; Save As and Export
//!   stay local;
//! - has the control channel refuse edits out loud while the host holds them
//!   ([`LiveLink::edits_held`], the desktop while it connects), and report [`LiveLink::state`]
//!   under `live` in `ui.inspect` and `ui.state`.

use egui::{Color32, CornerRadius, Stroke};
use pdfcraft_engine::commands::CommandSpec;
use pdfcraft_engine::{DocId, Edit, LiveRefusal};

use crate::PdfCraftApp;

/// The status line while live and saved: `{time}` is the local time of the last save.
pub const LIVE_SAVED_TEXT: &str = "Live · saved {time}";
/// The status line while live, before the first save.
pub const LIVE_TEXT: &str = "Live";
/// The status line while the link is being made.
pub const CONNECTING_TEXT: &str = "Connecting…";
/// The status line while the link is down and being made again.
pub const RECONNECTING_TEXT: &str = "Reconnecting…";
/// The status line with a read-only ticket (or a signed file).
pub const READ_ONLY_TEXT: &str = "Read-only";
/// Undo's tooltip while live with none of my changes to take back.
pub const NOTHING_OF_MINE_TEXT: &str = "Nothing of yours to undo";
/// Redo's tooltip while live with nothing to redo.
pub const NOTHING_TO_REDO_TEXT: &str = "Nothing of yours to redo";
/// The badge on a page thumbnail another editor is editing: `{name}`.
pub const EDITING_BADGE_TEXT: &str = "{name} is editing";
/// Over a page whose newest content is still being fetched: `{page}`.
pub const LOADING_PAGE_TEXT: &str = "Loading page {page}…";
/// Takes a notice away.
pub const DISMISS_TEXT: &str = "Dismiss";
/// The button on a notice about something deleted (the same label as the engine's Undo step).
pub const RESTORE_TEXT: &str = "Restore";
/// In a comment card whose page another editor deleted while it was being written: Post is off
/// and the text is kept until the page is restored (PX F6).
pub const DRAFT_PAGE_GONE_TEXT: &str = "This page was deleted. Restore it to post your comment.";

/// A step line from the link: an English key with `{name}` and `{what}` (a key of its own,
/// translated on its own) to fill in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveStepLine {
    pub key: String,
    pub name: Option<String>,
    pub what: Option<String>,
}

impl LiveStepLine {
    /// The line as shown, translated.
    #[must_use]
    pub fn text(&self) -> String {
        let name = self.name.clone().unwrap_or_default();
        let what = self.what.as_deref().map(|w| tl!(w).to_owned()).unwrap_or_default();
        crate::i18n::fmt(tl!(&self.key), &[("name", &name), ("what", &what)])
    }
}

/// Save of a window whose live session ended because the shared file changed under it.
pub const LEFT_LIVE_SAVE_TEXT: &str = "This copy is out of date: the shared file was changed while you were editing live. Save doesn't write over it. Open the file again to go on, or use Save As to keep this copy.";

/// How an edit runs while live.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LiveGate {
    /// Runs as usual; the link shares it.
    Free,
    /// Page content: the link runs it under the page locks ([`LiveLink::run_content`]).
    Ordered,
    /// A whole-document step: the link runs it under the room's step lock
    /// ([`LiveLink::run_step`]).
    Step,
    /// Not now, with the reason for the person (never live, another editor's page, offline).
    Refused(String),
}

/// What a command does to a live document, before its edit is known (a dialog may come first).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandClass {
    /// Page content on the target pages (the selection, else the current page).
    Content,
    /// Page content on every page (headers, watermarks, flatten…).
    ContentAll,
    /// Bytes the room does not carry yet (attachments).
    NotShared,
    /// Pages that bring content of their own (insert from file, replace, paste).
    NewPages,
    /// A whole-document step (lane P1); `LiveRefusal` is today's reason, shown only while the
    /// room takes no steps.
    Never(LiveRefusal),
}

/// What a registered command does to a live document; `None` for commands that are shared as
/// they are (comments, pages, fields…) or change nothing (views, export).
#[must_use]
pub fn command_class(id: &str) -> Option<CommandClass> {
    use CommandClass::{Content, ContentAll, Never, NewPages, NotShared};
    use LiveRefusal as R;
    Some(match id {
        "edit.edit_text" | "edit.text" | "edit.image" | "ocr.recognize" | "ocr.correct" | "ocr.enhance_camera" => Content,
        "edit.header_footer"
        | "edit.header_footer.update"
        | "edit.header_footer.remove"
        | "edit.watermark"
        | "edit.watermark.update"
        | "edit.watermark.remove"
        | "edit.background"
        | "edit.background.update"
        | "edit.background.remove"
        | "edit.bates"
        | "comment.flatten"
        | "ocr.enhance"
        | "prepress.marks"
        | "prepress.marks.remove"
        | "prepress.convert_colors"
        | "prepress.hairlines" => ContentAll,
        "comment.attach" | "edit.attach" => NotShared,
        "page.insert" | "page.replace" | "page.paste" => NewPages,
        "protect.password" | "protect.remove" | "protect.remove_hidden" | "redact.sanitize" | "standards.pdfa" => Never(R::WholeFile),
        "redact.apply" => Never(R::Redaction),
        "form.flatten" => Never(R::FlattenFields),
        "a11y.autotag" | "a11y.alt_text" | "a11y.autotag_fields" => Never(R::Tags),
        "tools.document_js" => Never(R::Scripts),
        "measure.scale" => Never(R::MeasurementScale),
        _ => return None,
    })
}

/// Where the link stands, for the status line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LiveLine {
    Connecting,
    /// Joined; `saved` is the local time (`HH:MM`) of the room's last save, when there was one.
    Live {
        saved: Option<String>,
    },
    Reconnecting,
    ReadOnly,
    /// Joined, with a line of the host's own in place of the save time (the desktop's "Changes
    /// are not being saved right now").
    Note(String),
    /// The session ended or was refused, with why.
    Ended(String),
}

impl LiveLine {
    /// The line as shown, translated.
    #[must_use]
    pub fn text(&self) -> String {
        match self {
            LiveLine::Connecting => tl!(CONNECTING_TEXT).to_owned(),
            LiveLine::Live { saved: Some(time) } => crate::i18n::fmt(tl!(LIVE_SAVED_TEXT), &[("time", time)]),
            LiveLine::Live { saved: None } => tl!(LIVE_TEXT).to_owned(),
            LiveLine::Reconnecting => tl!(RECONNECTING_TEXT).to_owned(),
            LiveLine::ReadOnly => tl!(READ_ONLY_TEXT).to_owned(),
            LiveLine::Note(text) | LiveLine::Ended(text) => tl!(text).to_owned(),
        }
    }

    /// A short name for the control channel.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            LiveLine::Connecting => "connecting",
            LiveLine::Live { .. } => "live",
            LiveLine::Reconnecting => "reconnecting",
            LiveLine::ReadOnly => "read-only",
            LiveLine::Note(_) => "note",
            LiveLine::Ended(_) => "ended",
        }
    }
}

/// Another editor, as the window draws them.
#[derive(Clone, Debug, PartialEq)]
pub struct LivePeer {
    pub name: String,
    /// The same for every connection of the same person: their colour.
    pub color_seed: u64,
    /// The page they are on, as an index in this window's page order.
    pub page: Option<usize>,
    /// Their pointer on that page, in PDF user space.
    pub at: Option<[f64; 2]>,
    /// The comment they have selected: its rectangle on `page`, in PDF user space.
    pub annot_rect: Option<[f64; 4]>,
    /// Whether they are editing that page.
    pub editing: bool,
}

/// A notice from the link; `restore` is the link's token for Restore.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveNotice {
    pub text: String,
    pub restore: Option<u64>,
}

/// Where this editor is, for the others.
#[derive(Clone, Debug, PartialEq)]
pub struct LiveHere {
    pub page: usize,
    /// The pointer on that page, in PDF user space.
    pub at: Option<[f64; 2]>,
    /// The selected comment's `/NM`, when it has one.
    pub annot: Option<String>,
    /// A text box or an object on the page is being edited.
    pub editing: bool,
}

/// What one frame of the link did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LiveTick {
    /// False when the session is over and the window keeps the document for one person.
    pub keep: bool,
    /// The link changed something to show (a remote change landed, a peer moved, the status).
    pub changed: bool,
}

/// A live session as the window sees it. Implemented by the host over `pdfcraft-live`.
pub trait LiveLink {
    /// The document shared live, once it is open.
    fn doc(&self) -> Option<DocId>;
    /// Once per `logic` pass: take the host's messages (which may open the document), pump the
    /// session, land remote changes.
    fn frame(&mut self, app: &mut PdfCraftApp) -> LiveTick;
    /// How `edit` to the live document runs now.
    fn gate(&self, edit: &Edit) -> LiveGate;
    /// Why a command of `class` on `pages` is greyed out now, or `None`.
    fn command_refusal(&self, class: CommandClass, pages: &[usize]) -> Option<String>;
    /// Whether lock-free edits are taken now; `Some(why)` when they are not (read-only,
    /// connecting, signed).
    fn not_editable(&self) -> Option<String>;
    /// Run a page content edit under its pages' locks; Err(why) when it can't start.
    fn run_content(&mut self, edit: Edit) -> Result<(), String>;
    /// Run a whole-document step under the room's step lock (lane P1); Err(why) when it can't
    /// start.
    /// Required, with no default: a link that wraps another must hand steps on (a default
    /// that refused them made the web page refuse every whole-document command, GO-GD).
    fn run_step(&mut self, edit: Edit) -> Result<(), String>;
    /// The step line: this window's own step, another editor's that pauses it, or a change
    /// loading; `None` when there is none.
    fn step_line(&self) -> Option<LiveStepLine>;
    /// Delete pages (indices in this window's order) as tombstones.
    fn delete_pages(&mut self, pages: &[usize]);
    /// Bring back what a notice was about.
    fn restore(&mut self, token: u64);
    /// Notices since the last call.
    fn take_notices(&mut self) -> Vec<LiveNotice>;
    fn line(&self) -> LiveLine;
    fn peers(&self) -> Vec<LivePeer>;
    /// Pages another editor holds, with "Bob is editing page 3".
    fn busy_pages(&self) -> Vec<(usize, String)>;
    /// Pages whose newest content is still being fetched: drawn as "Loading page N…".
    fn loading_pages(&self) -> Vec<usize> {
        Vec::new()
    }
    /// The live id of page `page` (0-based, this window's order), so what must follow the page,
    /// not its number, can hold on to it (a comment being written, PX F6). `None`: not known.
    fn page_id(&self, _page: usize) -> Option<String> {
        None
    }
    /// Where page `id` is now (0-based); `None` when it is deleted or not known.
    fn page_index(&self, _id: &str) -> Option<usize> {
        None
    }
    /// The notice, with Restore, for a comment still being written on page `id`, which another
    /// editor deleted. `None` when the page is not deleted.
    fn page_deleted(&mut self, _id: &str) -> Option<LiveNotice> {
        None
    }
    fn can_undo(&self) -> bool;
    /// Why Undo is off when it is not just "nothing of yours to undo" (a step of mine removed
    /// things for good); `None` otherwise. Required: a wrapping link hands it on.
    fn undo_refusal(&self) -> Option<String>;
    fn can_redo(&self) -> bool;
    /// Tell the others where this editor is.
    fn here(&mut self, here: &LiveHere);
    /// What Save of the live document says instead of writing a file (the desktop: the room's
    /// saver stores it). `None`: Save goes on as usual (the web page refuses it itself).
    fn save_line(&self) -> Option<String> {
        None
    }
    /// Why edits are held now (the desktop while it connects: edits made before the join would
    /// be lost), for the control channel to refuse them out loud. The edit gate refuses them too.
    fn edits_held(&self) -> Option<String> {
        None
    }
    /// The live state for the control channel (`ui.inspect`, `ui.state`). Never the ticket.
    fn state(&self) -> serde_json::Value {
        let line = self.line();
        serde_json::json!({"status": line.name(), "line": line.text()})
    }
}

/// What the views draw of the other editors this frame.
#[derive(Clone, Debug, Default)]
pub struct ViewMarks {
    pub peers: Vec<LivePeer>,
    /// Page index → "Bob is editing page 3".
    pub busy: Vec<(usize, String)>,
    /// Pages whose newest content is still on its way.
    pub loading: Vec<usize>,
}

impl ViewMarks {
    /// The placeholder over page `i` while its newest content is still on its way.
    #[must_use]
    pub fn loading_text(&self, i: usize) -> Option<String> {
        self.loading.contains(&i).then(|| crate::i18n::fmt(tl!(LOADING_PAGE_TEXT), &[("page", &(i + 1).to_string())]))
    }

    /// The badge for page `i`'s thumbnail: whoever is editing it.
    #[must_use]
    pub fn badge(&self, i: usize) -> Option<String> {
        let name = self.peers.iter().find(|p| p.editing && p.page == Some(i)).map(|p| p.name.clone());
        name.map(|n| crate::i18n::fmt(tl!(EDITING_BADGE_TEXT), &[("name", &n)]))
            .or_else(|| self.busy.iter().find(|(p, _)| *p == i).map(|(_, why)| tl!(why).to_owned()))
    }
}

/// A peer's colour from their seed: one of a few hues that read on white and on a dark theme.
#[must_use]
pub fn peer_color(seed: u64) -> Color32 {
    const HUES: [Color32; 8] = [
        Color32::from_rgb(0xd9, 0x48, 0x2b),
        Color32::from_rgb(0x1f, 0x7a, 0xd1),
        Color32::from_rgb(0x2e, 0x9e, 0x4f),
        Color32::from_rgb(0x9b, 0x4d, 0xca),
        Color32::from_rgb(0xd1, 0x8a, 0x00),
        Color32::from_rgb(0x00, 0x96, 0x96),
        Color32::from_rgb(0xc2, 0x3b, 0x80),
        Color32::from_rgb(0x5c, 0x6b, 0xc0),
    ];
    HUES[(seed % HUES.len() as u64) as usize]
}

impl PdfCraftApp {
    /// Comments made in this window carry `name` as their author until it closes (the desktop's
    /// live session: the Nextcloud user the ticket names, not the computer's login, PX). The
    /// author in settings is kept and saved as it was.
    pub fn set_session_author(&mut self, name: &str) {
        let name: String = name.trim().chars().take(200).collect();
        if name.is_empty() {
            return;
        }
        if self.saved_author.is_none() {
            self.saved_author = Some(self.comment_prefs.author.clone());
        }
        self.comment_prefs.author = name;
    }

    /// The live session's document, when this window has one.
    pub fn live_doc(&self) -> Option<DocId> {
        self.live_link.as_ref().and_then(|l| l.doc())
    }

    /// Whether the registered command `id` can run now (greyed out otherwise).
    pub fn command_ready(&self, id: &str) -> bool {
        pdfcraft_engine::commands::command(id).is_some_and(|spec| self.command_enabled(spec))
    }

    /// Whether `id` is the live document.
    pub(crate) fn is_live(&self, id: DocId) -> bool {
        self.live_doc() == Some(id)
    }

    /// Drives the live session once (from `logic`): lands what arrived, refreshes the views of
    /// the live document when it changed, keeps its notices, and says where this editor is.
    pub fn live_link_frame(&mut self) {
        let Some(mut link) = self.live_link.take() else { return };
        let before = link.doc().and_then(|id| self.session.get(id)).map(|d| d.edit_generation());
        // A comment card opened since the last pass holds on to its page by id before anything
        // else lands, so a page moved or deleted meanwhile is told apart from its number.
        if let Some(id) = link.doc() {
            for v in self.views.iter_mut().filter(|v| v.id == id) {
                v.comments.anchor_composer(|page| link.page_id(page));
            }
        }
        let tick = link.frame(self);
        if !tick.keep {
            self.live_marks_clear();
            return;
        }
        if self.live_link.is_none() {
            self.live_link = Some(link);
        }
        let Some(link) = self.live_link.as_mut() else { return };
        let notices = link.take_notices();
        let marks = ViewMarks { peers: link.peers(), busy: link.busy_pages(), loading: link.loading_pages() };
        let id = link.doc();
        let after = id.and_then(|id| self.session.get(id)).map(|d| d.edit_generation());
        let mut repaint = tick.changed || !notices.is_empty();
        self.live_notices.extend(notices);
        if let Some(id) = id {
            // Each comment card follows its page; one whose page was deleted keeps its text, its
            // Post is off, and the person is told once, with Restore (PX F6).
            let pages = self.session.get(id).map_or(0, |d| d.info.pages.len());
            for v in self.views.iter_mut().filter(|v| v.id == id) {
                let Some(page) = v.comments.anchored_page() else { continue };
                let at = link.page_index(&page);
                if let Some(told) = v.comments.follow_composer(at, pages)
                    && told
                    && let Some(n) = link.page_deleted(&page)
                {
                    self.live_notices.push(n);
                    repaint = true;
                }
            }
            // Another editor's change landed: every view of the document starts from it, at
            // the same place, and the window shows it now, without waiting for input.
            if before.is_some()
                && after != before
                && let Some(doc) = self.session.get(id)
            {
                for v in self.views.iter_mut().filter(|v| v.id == id) {
                    v.document_changed(&doc.info);
                    // A field being filled takes the other editor's value unless the person
                    // typed there; leaving it then writes nothing back (PX F2).
                    if let Some(focus) = v.forms.focus.as_mut()
                        && let Some(f) = crate::forms_ui::focused_field(focus, &doc.form)
                    {
                        crate::forms_ui::follow_remote(focus, f);
                    }
                }
                repaint = true;
            }
            for v in self.views.iter_mut() {
                v.live = if v.id == id { marks.clone() } else { ViewMarks::default() };
            }
        }
        self.live_send_here();
        if let Some(ctx) = &self.ctx {
            if repaint {
                ctx.request_repaint();
            }
            // The link is pumped from `logic`: ask for a pass at least this often.
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }
    }

    fn live_marks_clear(&mut self) {
        for v in self.views.iter_mut() {
            v.live = ViewMarks::default();
        }
    }

    /// Tell the others where this editor is: the active view's page, pointer and selection.
    fn live_send_here(&mut self) {
        let Some(id) = self.live_doc() else { return };
        let Some(view) = self.active.and_then(|i| self.views.get(i)).filter(|v| v.id == id) else { return };
        let info = self.session.get(id).map(|d| &d.info);
        let annot = view
            .comments
            .selected
            .and_then(|(page, index)| info?.annotations.iter().find(|a| a.page == page && a.index == index).and_then(|a| a.name.clone()));
        let (page, at) = match view.live_pointer(info) {
            Some((page, at)) => (page, Some(at)),
            None => (view.current, None),
        };
        // A text box open on the page, or objects picked with Edit text & images: the page's lock
        // is held while either lasts.
        let editing = view.line_editor.is_some() || (self.quick_tool == crate::QuickTool::EditText && view.objects.count() > 0);
        let here = LiveHere { page, at, annot, editing };
        if let Some(link) = self.live_link.as_mut() {
            link.here(&here);
        }
    }

    /// What becomes of `edit` to document `id`: `None` when it runs as usual (not live, or a
    /// lock-free edit), `Some(applied)` when the link took it or refused it.
    pub(crate) fn live_route(&mut self, id: DocId, edit: &Edit) -> Option<bool> {
        let link = self.live_link.as_mut().filter(|l| l.doc() == Some(id))?;
        let gate = link.gate(edit);
        match gate {
            LiveGate::Refused(why) => {
                self.notify(tl!(&why).to_owned());
                Some(false)
            }
            LiveGate::Step => match link.run_step(edit.clone()) {
                Ok(()) => Some(true),
                Err(why) => {
                    self.notify(tl!(&why).to_owned());
                    Some(false)
                }
            },
            LiveGate::Ordered => match link.run_content(edit.clone()) {
                Ok(()) => Some(true),
                Err(why) => {
                    self.notify(tl!(&why).to_owned());
                    Some(false)
                }
            },
            LiveGate::Free => match edit {
                // Live saves are incremental: a page delete is a tombstone, never the engine's own.
                Edit::DeletePages { pages } => {
                    link.delete_pages(pages);
                    Some(true)
                }
                _ => None,
            },
        }
    }

    /// Why `spec` is greyed out on the live document now, or `None`.
    pub(crate) fn live_command_refusal(&self, spec: &CommandSpec) -> Option<String> {
        let link = self.live_link.as_ref()?;
        let (_, id) = self.active_ids()?;
        if link.doc() != Some(id) {
            return None;
        }
        use pdfcraft_engine::commands::Needs;
        match spec.needs {
            Needs::Undo => {
                return (!link.can_undo())
                    .then(|| link.undo_refusal().map_or_else(|| tl!(NOTHING_OF_MINE_TEXT).to_owned(), |why| tl!(&why).to_owned()));
            }
            Needs::Redo => return (!link.can_redo()).then(|| tl!(NOTHING_TO_REDO_TEXT).to_owned()),
            _ => {}
        }
        let changes = crate::live_view::changes_document(spec.needs);
        if changes && let Some(why) = link.not_editable() {
            return Some(tl!(&why).to_owned());
        }
        let class = command_class(spec.id)?;
        let pages: Vec<usize> = match class {
            CommandClass::ContentAll => (0..self.session.get(id).map_or(0, |d| d.info.pages.len())).collect(),
            _ => self.active.and_then(|i| self.views.get(i)).map(|v| v.target_pages()).unwrap_or_default(),
        };
        link.command_refusal(class, &pages).map(|why| tl!(&why).to_owned())
    }

    /// Save of document `id` when it is live and the host saves it: says so and returns true;
    /// false otherwise.
    pub(crate) fn live_save(&mut self, id: DocId) -> bool {
        let Some(line) = self.live_link.as_ref().filter(|l| l.doc() == Some(id)).and_then(|l| l.save_line()) else { return false };
        self.notify(tl!(&line).to_owned());
        true
    }

    /// The live session of document `id` ended because the shared file changed under it: from
    /// now on Save refuses with [`LEFT_LIVE_SAVE_TEXT`] (Save As stays).
    pub fn left_live(&mut self, id: DocId) {
        if !self.live_left.contains(&id) {
            self.live_left.push(id);
        }
    }

    /// Restore what live notice `i` is about, and take the notice away.
    pub fn live_restore(&mut self, i: usize) {
        if i >= self.live_notices.len() {
            return;
        }
        let notice = self.live_notices.remove(i);
        if let (Some(token), Some(link)) = (notice.restore, self.live_link.as_mut()) {
            link.restore(token);
        }
    }

    /// Take live notice `i` away.
    pub fn live_dismiss(&mut self, i: usize) {
        if i < self.live_notices.len() {
            self.live_notices.remove(i);
        }
    }

    /// The notices kept until dismissed.
    pub fn live_notices(&self) -> &[LiveNotice] {
        &self.live_notices
    }

    /// The presence bar and the status line along the bottom of the window, and the notices
    /// over the document, while the live document is the active one.
    /// The line the live bar shows when the link has no session left but live editing ended
    /// with a reason (a step ended it, or the room's file is signed); `None` otherwise.
    pub(crate) fn live_bar_ended(&self) -> Option<String> {
        let link = self.live_link.as_ref()?;
        if link.doc().is_some() {
            return None;
        }
        matches!(link.line(), LiveLine::Ended(_)).then(|| link.line().text())
    }

    pub(crate) fn live_bar(&mut self, ui: &mut egui::Ui) {
        let Some(link) = self.live_link.as_ref() else { return };
        let Some(id) = link.doc() else {
            // No session left: the bar still says why live editing ended.
            if let Some(text) = self.live_bar_ended() {
                let t = crate::theme::Tokens::get(ui.ctx());
                egui::Panel::bottom("live-bar").resizable(false).show(ui, |ui| {
                    ui.label(egui::RichText::new(text).color(t.text_muted));
                });
            }
            return;
        };
        if self.active_ids().map(|(_, a)| a) != Some(id) {
            return;
        }
        let line = link.line().text();
        let step = link.step_line().map(|l| l.text());
        let peers = link.peers();
        let t = crate::theme::Tokens::get(ui.ctx());
        egui::Panel::bottom("live-bar").resizable(false).show(ui, |ui| {
            // The step bar: who is changing what (or this window's own change), in words, with
            // nothing greyed and nothing taking focus (step design 4.2, 4.3).
            if let Some(step) = &step {
                ui.horizontal(|ui| {
                    let r = ui.label(egui::RichText::new(format!("⏳ {step}")).color(t.text).strong());
                    r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, step));
                });
            }
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(&line).color(t.text_muted));
                for p in &peers {
                    let color = peer_color(p.color_seed);
                    let chip = egui::RichText::new(&p.name).color(Color32::WHITE).background_color(color);
                    ui.label(chip);
                }
            });
        });
        if self.live_notices.is_empty() {
            return;
        }
        let mut restore = None;
        let mut dismiss = None;
        egui::Area::new(egui::Id::unique("live-notices")).anchor(egui::Align2::RIGHT_TOP, egui::vec2(-16.0, 56.0)).show(ui.ctx(), |ui| {
            for (i, n) in self.live_notices.iter().enumerate() {
                egui::Frame::popup(ui.style()).show(ui, |ui| {
                    ui.set_max_width(320.0);
                    ui.label(tl!(&n.text));
                    ui.horizontal(|ui| {
                        if n.restore.is_some() && ui.button(tl!(RESTORE_TEXT)).clicked() {
                            restore = Some(i);
                        }
                        if ui.button(tl!(DISMISS_TEXT)).clicked() {
                            dismiss = Some(i);
                        }
                    });
                });
            }
        });
        if let Some(i) = restore {
            self.live_restore(i);
        } else if let Some(i) = dismiss {
            self.live_dismiss(i);
        }
    }
}

/// Whether a command with `needs` changes the document (Undo and Redo included: the control
/// channel holds them while a live session connects; the greying handles them first).
pub(crate) fn changes_document(needs: pdfcraft_engine::commands::Needs) -> bool {
    use pdfcraft_engine::commands::Needs as N;
    matches!(
        needs,
        N::Assembly
            | N::Modification
            | N::Annotate
            | N::FillForms
            | N::HasComments
            | N::HasFields
            | N::HasRedactions
            | N::Marks(_)
            | N::Security
            | N::ProtectedSecurity
            | N::Undo
            | N::Redo
    )
}

/// Keys that only move around, taken while a live session holds edits.
pub(crate) fn moves_only(key: egui::Key) -> bool {
    use egui::Key as K;
    matches!(key, K::ArrowUp | K::ArrowDown | K::ArrowLeft | K::ArrowRight | K::Home | K::End | K::PageUp | K::PageDown | K::Tab | K::Escape)
}

/// Paint the other editors on the pages drawn this frame: a pointer with their name, and an
/// outline round the comment they have selected. Only painted: nothing here reads or takes input.
pub(crate) fn paint_peers(painter: &egui::Painter, marks: &ViewMarks, pages: &[(usize, crate::canvas::PageXform)], info: &pdfcraft_render::DocInfo) {
    for (i, xf) in pages {
        let Some(text) = marks.loading_text(*i) else { continue };
        painter.rect_filled(xf.rect, CornerRadius::ZERO, Color32::from_black_alpha(96));
        painter.text(xf.rect.center(), egui::Align2::CENTER_CENTER, text, egui::FontId::proportional(16.0), Color32::WHITE);
    }
    for p in &marks.peers {
        let Some(page) = p.page else { continue };
        let Some((_, xf)) = pages.iter().find(|(i, _)| *i == page) else { continue };
        if page >= info.pages.len() {
            continue;
        }
        let color = peer_color(p.color_seed);
        if let Some(r) = p.annot_rect {
            let rect = xf.user_rect_f64(info, page, r).expand(3.0);
            painter.rect_stroke(rect, CornerRadius::same(3), Stroke::new(2.0, color), egui::StrokeKind::Outside);
        }
        let Some(at) = p.at else { continue };
        let tip = xf.user_rect_f64(info, page, [at[0], at[1], at[0], at[1]]).min;
        if !xf.rect.expand(4.0).contains(tip) {
            continue;
        }
        let arrow = vec![tip, tip + egui::vec2(0.0, 16.0), tip + egui::vec2(4.5, 12.0), tip + egui::vec2(11.0, 11.0)];
        painter.add(egui::Shape::convex_polygon(arrow, color, Stroke::new(1.0, Color32::WHITE)));
        let galley = painter.layout_no_wrap(p.name.clone(), egui::FontId::proportional(11.0), Color32::WHITE);
        let label = egui::Rect::from_min_size(tip + egui::vec2(10.0, 14.0), galley.size() + egui::vec2(8.0, 4.0));
        painter.rect_filled(label, CornerRadius::same(3), color);
        painter.galley(label.min + egui::vec2(4.0, 2.0), galley, Color32::WHITE);
    }
}

/// A live session stand-in for the tests: what it is told, what it refuses, what it lands.
#[cfg(test)]
pub(crate) mod fake {
    use std::cell::RefCell;
    use std::rc::Rc;

    use super::*;

    #[derive(Default)]
    pub struct Seen {
        pub content: Vec<Edit>,
        pub steps: Vec<Edit>,
        pub deleted: Vec<Vec<usize>>,
        pub restored: Vec<u64>,
        pub here: Vec<LiveHere>,
    }

    /// A change the fake lands on its next frame, as another editor's.
    pub type Remote = Box<dyn FnOnce(&mut PdfCraftApp)>;

    pub struct FakeLink {
        pub doc: DocId,
        pub seen: Rc<RefCell<Seen>>,
        pub refuse: Option<String>,
        pub busy: Vec<(usize, String)>,
        pub can_undo: bool,
        pub notices: Vec<LiveNotice>,
        pub remote: Rc<RefCell<Vec<Remote>>>,
        pub peers: Vec<LivePeer>,
        pub loading: Vec<usize>,
        /// Edits held (connecting), with why.
        pub held: Option<String>,
        /// What Save says, when the host saves the document.
        pub save_line: Option<String>,
        /// The pages' live ids in this window's order (empty: ids not known).
        pub ids: Rc<RefCell<Vec<String>>>,
        /// The room takes no steps: whole-document changes show today's reasons.
        pub steps_off: bool,
        /// The step line shown.
        pub step: Option<LiveStepLine>,
        /// Why Undo is off (a purge), when it says more than "nothing of yours".
        pub undo_refusal: Option<String>,
        /// No session left (the link ended), and the ended line.
        pub docless: bool,
        pub ended_line: Option<String>,
    }

    impl FakeLink {
        pub fn new(doc: DocId) -> FakeLink {
            FakeLink {
                doc,
                seen: Rc::default(),
                refuse: None,
                busy: Vec::new(),
                can_undo: false,
                notices: Vec::new(),
                remote: Rc::default(),
                peers: Vec::new(),
                loading: Vec::new(),
                held: None,
                save_line: None,
                ids: Rc::default(),
                steps_off: false,
                step: None,
                undo_refusal: None,
                docless: false,
                ended_line: None,
            }
        }
    }

    impl LiveLink for FakeLink {
        fn doc(&self) -> Option<DocId> {
            (!self.docless).then_some(self.doc)
        }
        fn frame(&mut self, app: &mut PdfCraftApp) -> LiveTick {
            let remote = std::mem::take(&mut *self.remote.borrow_mut());
            for change in remote {
                change(app);
            }
            LiveTick { keep: true, changed: false }
        }
        fn gate(&self, edit: &Edit) -> LiveGate {
            if let Some(why) = self.held.as_ref().or(self.refuse.as_ref()) {
                return LiveGate::Refused(why.clone());
            }
            match pdfcraft_engine::live_scope(edit) {
                pdfcraft_engine::LiveClass::Ordered { .. } => LiveGate::Ordered,
                pdfcraft_engine::LiveClass::Refused(r) if self.steps_off => LiveGate::Refused(r.text().to_owned()),
                pdfcraft_engine::LiveClass::Refused(_) => LiveGate::Step,
                _ => LiveGate::Free,
            }
        }
        fn command_refusal(&self, class: CommandClass, pages: &[usize]) -> Option<String> {
            match class {
                CommandClass::Never(r) => self.steps_off.then(|| r.text().to_owned()),
                CommandClass::NotShared => self.steps_off.then(|| "not shared".into()),
                CommandClass::NewPages => self.steps_off.then(|| "new pages".into()),
                CommandClass::Content | CommandClass::ContentAll => self.busy.iter().find(|(p, _)| pages.contains(p)).map(|(_, why)| why.clone()),
            }
        }
        fn not_editable(&self) -> Option<String> {
            None
        }
        fn run_content(&mut self, edit: Edit) -> Result<(), String> {
            self.seen.borrow_mut().content.push(edit);
            Ok(())
        }
        fn run_step(&mut self, edit: Edit) -> Result<(), String> {
            self.seen.borrow_mut().steps.push(edit);
            Ok(())
        }
        fn step_line(&self) -> Option<LiveStepLine> {
            self.step.clone()
        }
        fn delete_pages(&mut self, pages: &[usize]) {
            self.seen.borrow_mut().deleted.push(pages.to_vec());
        }
        fn restore(&mut self, token: u64) {
            self.seen.borrow_mut().restored.push(token);
        }
        fn take_notices(&mut self) -> Vec<LiveNotice> {
            std::mem::take(&mut self.notices)
        }
        fn line(&self) -> LiveLine {
            if let Some(why) = &self.ended_line {
                return LiveLine::Ended(why.clone());
            }
            if self.held.is_some() { LiveLine::Connecting } else { LiveLine::Live { saved: Some("10:42".into()) } }
        }
        fn peers(&self) -> Vec<LivePeer> {
            self.peers.clone()
        }
        fn busy_pages(&self) -> Vec<(usize, String)> {
            self.busy.clone()
        }
        fn loading_pages(&self) -> Vec<usize> {
            self.loading.clone()
        }
        fn undo_refusal(&self) -> Option<String> {
            self.undo_refusal.clone()
        }
        fn can_undo(&self) -> bool {
            self.can_undo
        }
        fn can_redo(&self) -> bool {
            false
        }
        fn here(&mut self, here: &LiveHere) {
            self.seen.borrow_mut().here.push(here.clone());
        }
        fn save_line(&self) -> Option<String> {
            self.save_line.clone()
        }
        fn edits_held(&self) -> Option<String> {
            self.held.clone()
        }
        fn page_id(&self, page: usize) -> Option<String> {
            self.ids.borrow().get(page).cloned()
        }
        fn page_index(&self, id: &str) -> Option<usize> {
            self.ids.borrow().iter().position(|p| p == id)
        }
        fn page_deleted(&mut self, id: &str) -> Option<LiveNotice> {
            let gone = !self.ids.borrow().iter().any(|p| p == id);
            gone.then(|| LiveNotice { text: format!("Bob deleted page {id} while you were writing a comment on it"), restore: Some(9) })
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::fake::FakeLink;
    use super::*;

    type Handles = (std::rc::Rc<std::cell::RefCell<super::fake::Seen>>, std::rc::Rc<std::cell::RefCell<Vec<super::fake::Remote>>>);

    fn app_with(link: impl FnOnce(DocId) -> FakeLink) -> (PdfCraftApp, DocId, Handles) {
        let mut app = PdfCraftApp::new();
        app.open_bytes("live.pdf", None, include_bytes!("../tests/data/form.pdf").to_vec()).unwrap();
        let doc = app.views[0].id;
        let link = link(doc);
        let handles = (std::rc::Rc::clone(&link.seen), std::rc::Rc::clone(&link.remote));
        app.live_link = Some(Box::new(link));
        (app, doc, handles)
    }

    fn spec(id: &str) -> &'static CommandSpec {
        pdfcraft_engine::commands::command(id).unwrap()
    }

    /// Every id in the live command table is a registered command (a renamed one would quietly
    /// stop being greyed out).
    #[test]
    fn the_live_command_table_names_registered_commands() {
        let src = include_str!("live_view.rs");
        let table = src.split("pub fn command_class").nth(1).and_then(|s| s.split("_ => return None").next()).unwrap();
        let ids: Vec<&str> = table.split('"').skip(1).step_by(2).collect();
        assert!(ids.len() > 30, "{ids:?}");
        for id in ids {
            assert!(pdfcraft_engine::commands::command(id).is_some(), "{id} is not a command");
            assert!(command_class(id).is_some(), "{id}");
        }
    }

    /// No command is greyed out for being live (lane P1): whole-document changes stay on and
    /// run as steps; copies (Reduce file size, Optimize, the Action Wizard) are not live changes.
    #[test]
    fn live_greys_no_whole_document_command_when_the_room_takes_steps() {
        let (app, _, _) = app_with(FakeLink::new);
        for id in [
            "protect.password",
            "protect.remove",
            "protect.remove_hidden",
            "redact.sanitize",
            "redact.apply",
            "standards.pdfa",
            "form.flatten",
            "a11y.autotag",
            "tools.document_js",
            "measure.scale",
            "comment.attach",
            "page.insert",
            "page.replace",
        ] {
            assert_eq!(app.live_command_refusal(spec(id)), None, "{id} is not greyed out");
        }
        for id in ["optimize.reduce", "optimize.advanced", "actions.distribution", "actions.optimize_scans"] {
            assert_eq!(command_class(id), None, "{id} writes a copy: not a live change");
        }
    }

    /// With no session left, the live bar still shows why live editing ended; a link that is
    /// only connecting shows no bar (a window that is not a room's keeps its old look).
    #[test]
    fn the_live_bar_shows_an_ended_line_without_a_session() {
        let (mut app, _, _) = app_with(|doc| {
            let mut link = FakeLink::new(doc);
            link.docless = true;
            link.ended_line = Some("Signed: not live".into());
            link
        });
        assert_eq!(app.live_bar_ended().as_deref(), Some("Signed: not live"));
        let (app2, _, _) = app_with(|doc| {
            let mut link = FakeLink::new(doc);
            link.docless = true;
            link
        });
        assert_eq!(app2.live_bar_ended(), None);
        app.live_link = None;
        assert_eq!(app.live_bar_ended(), None);
    }

    /// Undo after a step that removed things for good says so, and never "Undid …".
    #[test]
    fn undo_after_a_purging_step_says_why_and_undoes_nothing() {
        let why = "This change removed things for good, so it can't be undone.";
        let (mut app, doc, _) = app_with(|doc| {
            let mut link = FakeLink::new(doc);
            link.undo_refusal = Some(why.to_owned());
            link
        });
        let generation = app.session.get(doc).unwrap().edit_generation();
        let undo = pdfcraft_engine::commands::command("edit.undo").unwrap();
        assert_eq!(app.live_command_refusal(undo).as_deref(), Some(why));
        app.execute("edit.undo");
        assert!(app.toast.as_ref().is_some_and(|(t, _)| t == why), "{:?}", app.toast);
        assert_eq!(app.session.get(doc).unwrap().edit_generation(), generation);
    }

    /// After a step ended live editing, Save does not write the stale copy or say "Saved".
    #[test]
    fn save_after_live_ended_by_a_step_says_the_copy_is_stale() {
        let (mut app, doc, _) = app_with(FakeLink::new);
        app.live_link = None;
        app.left_live(doc);
        let generation = app.session.get(doc).unwrap().edit_generation();
        assert!(!app.save_active(crate::SaveTarget::InPlace));
        assert!(app.toast.as_ref().is_some_and(|(t, _)| t == LEFT_LIVE_SAVE_TEXT), "{:?}", app.toast);
        assert_eq!(app.session.get(doc).unwrap().edit_generation(), generation);
    }

    /// A whole-document edit goes to the link as a step, never to the engine directly; the step
    /// line shows in words.
    #[test]
    fn a_whole_document_edit_runs_as_a_step() {
        let (mut app, doc, (seen, _)) = app_with(|doc| {
            let mut link = FakeLink::new(doc);
            link.step = Some(LiveStepLine {
                key: "{name} is changing {what}… Your changes continue in a moment.".into(),
                name: Some("Bob".into()),
                what: Some("the pages".into()),
            });
            link
        });
        let generation = app.session.get(doc).unwrap().edit_generation();
        assert!(app.apply_edit(Edit::Sanitize));
        assert_eq!(seen.borrow().steps, [Edit::Sanitize]);
        assert_eq!(app.session.get(doc).unwrap().edit_generation(), generation, "the link runs it under the step lock");
        let line = app.live_link.as_ref().unwrap().step_line().unwrap().text();
        assert!(line.contains("Bob") && line.contains("the pages"), "{line}");
    }

    /// Commands a room that takes no steps cannot share, and page content another editor holds,
    /// are greyed out with today's reason (the tooltip and the notice when run anyway); the rest
    /// stay on.
    #[test]
    fn live_greys_refused_and_busy_commands_with_their_reason() {
        let (mut app, _, _) = app_with(|doc| {
            let mut link = FakeLink::new(doc);
            link.busy = vec![(0, "Bob is editing page 1".into())];
            link.steps_off = true;
            link
        });
        let protect = spec("protect.password");
        assert!(!app.command_enabled(protect), "a whole-file rewrite is greyed out");
        assert_eq!(app.live_command_refusal(protect).as_deref(), Some(LiveRefusal::WholeFile.text()));
        let edit_text = spec("edit.edit_text");
        assert!(!app.command_enabled(edit_text), "page 1 is Bob's");
        assert_eq!(app.live_command_refusal(edit_text).as_deref(), Some("Bob is editing page 1"));
        assert!(!app.execute("redact.apply"), "a greyed command does not run");
        assert!(app.toast.as_ref().is_some_and(|(t, _)| t == LiveRefusal::Redaction.text()), "{:?}", app.toast);
        assert!(app.command_enabled(spec("comment.note")), "comments are shared as they are");
        assert!(app.command_enabled(spec("page.rotate")), "so are page turns");
    }

    /// An edit the link refuses is not applied and says why; page content goes to the link's
    /// ordered queue, not the engine; a page delete becomes the link's tombstone.
    #[test]
    fn live_edits_are_gated_routed_and_deleted_as_tombstones() {
        let (mut app, doc, (seen, _)) = app_with(|doc| {
            let mut link = FakeLink::new(doc);
            link.steps_off = true;
            link
        });
        let generation = app.session.get(doc).unwrap().edit_generation();
        let pages = app.session.get(doc).unwrap().info.pages.len();
        assert!(app.apply_edit(Edit::DeletePages { pages: vec![0] }));
        assert_eq!(seen.borrow().deleted, [vec![0]]);
        assert_eq!(app.session.get(doc).unwrap().info.pages.len(), pages, "the engine did not delete it itself");
        assert!(!app.apply_edit(Edit::Sanitize));
        assert!(app.toast.as_ref().is_some_and(|(t, _)| t == LiveRefusal::WholeFile.text()));
        assert_eq!(app.session.get(doc).unwrap().edit_generation(), generation, "nothing ran");
        let flatten = Edit::FlattenFillSign;
        assert!(app.apply_edit(flatten.clone()));
        assert_eq!(seen.borrow().content, [flatten], "page content waits for its locks");
        assert_eq!(app.session.get(doc).unwrap().edit_generation(), generation, "and does not run unlocked");
    }

    /// Another editor's change lands in the engine between frames: the views of the document
    /// follow it and the window repaints, with no input from this person.
    #[test]
    fn a_remote_edit_repaints_without_input() {
        let (mut app, doc, (_, remote)) = app_with(FakeLink::new);
        let ctx = egui::Context::default();
        app.ctx = Some(ctx.clone());
        let pages = app.session.get(doc).unwrap().info.pages.len();
        ctx.run_ui(egui::RawInput::default(), |_| app.live_link_frame()).textures_delta.clear();
        assert!(!ctx.requested_repaint_last_pass(), "nothing changed: no repaint now");
        remote.borrow_mut().push(Box::new(move |app: &mut PdfCraftApp| {
            app.session
                .apply_remote(doc, &[], |ed| {
                    pdfcraft_organize::insert_blank_page(ed.cos_mut(), 0, 612.0, 792.0)
                        .map(|_| ())
                        .map_err(|e| pdfcraft_engine::EditError::Invalid(e.to_string()))
                })
                .unwrap();
        }));
        ctx.run_ui(egui::RawInput::default(), |_| app.live_link_frame()).textures_delta.clear();
        assert!(ctx.requested_repaint_last_pass(), "the remote change is shown at once");
        assert_eq!(app.views[0].page_count(), pages + 1, "the view follows the new page list");
    }

    /// A notice about something deleted keeps its Restore until it is used or dismissed;
    /// Restore hands the link its token.
    #[test]
    fn a_notice_about_a_deleted_page_offers_restore() {
        let (mut app, _, (seen, _)) = app_with(|doc| {
            let mut link = FakeLink::new(doc);
            link.notices = vec![
                LiveNotice { text: "Bob deleted page 3; your comment is kept with it".into(), restore: Some(7) },
                LiveNotice { text: "Someone edited page 2 since; undo skipped".into(), restore: None },
            ];
            link
        });
        app.live_link_frame();
        assert_eq!(app.live_notices().len(), 2, "both kept");
        app.live_link_frame();
        assert_eq!(app.live_notices().len(), 2, "until they are used");
        app.live_restore(0);
        assert_eq!(seen.borrow().restored, [7]);
        assert_eq!(app.live_notices().len(), 1);
        app.live_dismiss(0);
        assert!(app.live_notices().is_empty());
    }

    /// Undo while live takes back my changes only: with none of mine it is off, whatever the
    /// engine's own history holds, and on once the link has one.
    #[test]
    fn undo_is_off_when_nothing_of_mine_is_left_to_undo() {
        let mut app = PdfCraftApp::new();
        app.open_bytes("live.pdf", None, include_bytes!("../tests/data/form.pdf").to_vec()).unwrap();
        let doc = app.views[0].id;
        assert!(app.apply_edit(Edit::RotatePages { pages: vec![0], degrees: 90 }));
        let undo = spec("edit.undo");
        assert!(app.command_enabled(undo), "the engine has a step");
        app.live_link = Some(Box::new(FakeLink::new(doc)));
        assert!(!app.command_enabled(undo), "but none of it is mine to take back live");
        assert_eq!(app.live_command_refusal(undo).as_deref(), Some(NOTHING_OF_MINE_TEXT));
        let mut link = FakeLink::new(doc);
        link.can_undo = true;
        app.live_link = Some(Box::new(link));
        assert!(app.command_enabled(undo));
    }

    /// Save of a live document the host saves writes nothing and says the host's line (lane PF's
    /// desktop: the room's saver stores it); an edit the link refuses is not applied and says why.
    #[test]
    fn save_of_a_live_document_the_host_saves_writes_nothing_and_says_so() {
        let (mut app, doc, _) = app_with(|doc| {
            let mut link = FakeLink::new(doc);
            link.save_line = Some("Live: the server saves this document as you edit".into());
            link
        });
        assert!(app.save_active(crate::SaveTarget::InPlace), "Save of a live document is done at once");
        assert!(app.toast.as_ref().is_some_and(|(t, _)| t.contains("server saves")));
        assert!(app.session.get(doc).unwrap().path.is_none(), "no file was written or chosen");

        let (mut app, doc, _) = app_with(|doc| {
            let mut link = FakeLink::new(doc);
            link.refuse = Some("Read-only".into());
            link
        });
        let before = app.session.get(doc).unwrap().edit_generation();
        assert!(!app.apply_edit(Edit::RotatePages { pages: vec![0], degrees: 90 }));
        assert_eq!(app.session.get(doc).unwrap().edit_generation(), before);
        assert!(app.toast.as_ref().is_some_and(|(t, _)| t == "Read-only"));
    }

    /// Another document in the same window edits as usual.
    #[test]
    fn other_documents_are_not_routed() {
        let (mut app, _, (seen, _)) = app_with(|doc| {
            let mut link = FakeLink::new(doc);
            link.refuse = Some("Read-only".into());
            link
        });
        app.open_bytes("other.pdf", None, include_bytes!("../tests/data/form.pdf").to_vec()).unwrap();
        assert!(app.apply_edit(Edit::RotatePages { pages: vec![0], degrees: 90 }));
        assert!(seen.borrow().deleted.is_empty() && seen.borrow().content.is_empty());
    }

    /// Other editors are drawn from the link each frame: pointers on the views of the live
    /// document only, and an "editing" badge on the thumbnail of the page they edit.
    #[test]
    fn peers_mark_the_live_views_and_their_thumbnails() {
        let (mut app, doc, _) = app_with(|doc| {
            let mut link = FakeLink::new(doc);
            link.peers = vec![LivePeer { name: "Bob".into(), color_seed: 3, page: Some(0), at: Some([10.0, 20.0]), annot_rect: None, editing: true }];
            link.loading = vec![1];
            link
        });
        app.open_bytes("other.pdf", None, include_bytes!("../tests/data/form.pdf").to_vec()).unwrap();
        app.live_link_frame();
        let live = app.views.iter().find(|v| v.id == doc).unwrap();
        assert_eq!(live.live.peers.len(), 1);
        assert_eq!(live.live.badge(0).as_deref(), Some("Bob is editing"));
        assert_eq!(live.live.badge(1), None);
        assert!(live.live.loading_text(1).is_some_and(|t| t.contains('2')), "page 2's content is on its way");
        assert_eq!(live.live.loading_text(0), None);
        assert!(app.views.iter().filter(|v| v.id != doc).all(|v| v.live.peers.is_empty()), "other documents show no one");
    }

    /// A field this editor has open, with nothing typed, takes another editor's value as it lands,
    /// and leaving it writes nothing back; typed text stays this editor's to commit (PX F2).
    #[test]
    fn a_field_left_without_typing_keeps_the_other_editors_value() {
        let (mut app, doc, (_, remote)) = app_with(FakeLink::new);
        let name = |app: &PdfCraftApp| app.session.get(doc).unwrap().form.iter().find(|f| f.name == "name").cloned().unwrap();
        let field = name(&app);
        let before = field.value.first().cloned().unwrap_or_default();
        let peer_value = format!("{before}4");
        let set = |value: String| -> super::fake::Remote {
            Box::new(move |app: &mut PdfCraftApp| {
                let obj = app.session.get(doc).unwrap().form.iter().find(|f| f.name == "name").unwrap().obj;
                app.session
                    .apply_remote(doc, &[pdfcraft_engine::RemoteScope::Form], |ed| {
                        ed.cos_mut()
                            .update_dict(obj, |d| d.set(b"V".to_vec(), pdfcraft_cos::Object::String(pdfcraft_cos::PdfString::text(&value))))
                            .map_err(|e| pdfcraft_engine::EditError::Invalid(e.to_string()))
                    })
                    .unwrap();
            })
        };
        // Focus on the field, nothing typed; the other editor's value lands.
        app.views[0].forms.focus = Some(crate::forms_ui::open_focus(&field, 0));
        remote.borrow_mut().push(set(peer_value.clone()));
        app.live_link_frame();
        assert_eq!(name(&app).value.first(), Some(&peer_value), "the value landed");
        let form = app.session.get(doc).unwrap().form.clone();
        assert_eq!(app.views[0].forms.focus.as_ref().unwrap().text, peer_value, "the open editor shows it");
        crate::forms_ui::commit(&mut app.views[0], &form);
        assert!(app.views[0].pending_edit.is_none(), "leaving the field writes nothing back");
        // Even when the editor did not follow (the value landed while it opened), leaving an
        // untouched field writes nothing.
        let mut stale = crate::forms_ui::open_focus(&field, 0);
        stale.text = before.clone();
        assert_eq!(crate::forms_ui::draft_edit(&stale, &form), None);
        // Typing is kept over a value landing, and commits.
        let mut typing = crate::forms_ui::open_focus(&name(&app), 0);
        typing.text = "typed".into();
        app.views[0].forms.focus = Some(typing);
        remote.borrow_mut().push(set("later".into()));
        app.live_link_frame();
        assert_eq!(app.views[0].forms.focus.as_ref().unwrap().text, "typed");
        let form = app.session.get(doc).unwrap().form.clone();
        crate::forms_ui::commit(&mut app.views[0], &form);
        assert!(matches!(&app.views[0].pending_edit, Some(Edit::SetFieldValue { value: pdfcraft_engine::FieldValue::Text(t), .. }) if t == "typed"));
    }

    /// Three wide pages, so all of them are in view.
    fn wide_pages(n: usize) -> Vec<u8> {
        let kids: Vec<String> = (0..n).map(|i| format!("{} 0 R", 3 + i)).collect();
        let mut objs = vec![
            "<< /Type /Catalog /Pages 2 0 R >>".to_owned(),
            format!("<< /Type /Pages /Kids [{}] /Count {n} /MediaBox [0 0 600 120] >>", kids.join(" ")),
        ];
        objs.extend((0..n).map(|_| "<< /Type /Page /Parent 2 0 R >>".to_owned()));
        let mut out = b"%PDF-1.7\n".to_vec();
        let mut offsets = Vec::new();
        for (i, o) in objs.iter().enumerate() {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n{o}\nendobj\n", i + 1).as_bytes());
        }
        let xref = out.len();
        out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
        for o in offsets {
            out.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(format!("trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n", objs.len() + 1).as_bytes());
        out
    }

    fn notes_on(app: &PdfCraftApp, page: usize) -> usize {
        let doc = app.views[0].id;
        app.session.get(doc).unwrap().info.annotations.iter().filter(|a| a.page == page && a.subtype == "Text").count()
    }

    /// PX F6: a note being written follows its page, not the page number. When another editor
    /// deletes the page meanwhile, Post is refused, the text is kept, and a notice offers Restore;
    /// once the page is back, the note posts onto it.
    #[test]
    fn a_comment_whose_page_is_deleted_while_typed_waits_for_restore() {
        use egui_kittest::kittest::Queryable;
        use std::cell::RefCell;
        use std::rc::Rc;
        let ids: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(vec!["a".into(), "b".into(), "c".into()]));
        let remote: Rc<RefCell<Vec<super::fake::Remote>>> = Rc::default();
        let (link_ids, link_remote) = (Rc::clone(&ids), Rc::clone(&remote));
        let mut h = egui_kittest::Harness::builder().with_size(egui::vec2(1200.0, 900.0)).build_eframe(move |_| {
            let mut app = PdfCraftApp::new();
            app.set_option("language", "en").unwrap();
            app.open_bytes("live.pdf", None, wide_pages(3)).unwrap();
            let mut link = FakeLink::new(app.views[0].id);
            link.ids = link_ids;
            link.remote = link_remote;
            app.live_link = Some(Box::new(link));
            app
        });
        h.run_steps(4);
        let text = "Racing the delete";
        h.state_mut().views[0].comments.composer =
            Some(crate::comments::Composer { page: 1, at: [60.0, 80.0], kind: crate::comments::ComposerKind::Note, text: text.into(), focus: false });
        h.run_steps(2);
        // A peer deletes page 2 (id "b") while the text is typed.
        let kept: Rc<RefCell<Option<pdfcraft_cos::Document>>> = Rc::default();
        let (keep, gone_ids) = (Rc::clone(&kept), Rc::clone(&ids));
        remote.borrow_mut().push(Box::new(move |app: &mut PdfCraftApp| {
            let doc = app.views[0].id;
            app.session
                .apply_remote(doc, &[], |ed| {
                    *keep.borrow_mut() = Some(ed.cos_mut().clone());
                    pdfcraft_organize::delete_pages(ed.cos_mut(), &[1]).map_err(|e| pdfcraft_engine::EditError::Invalid(e.to_string()))
                })
                .unwrap();
            *gone_ids.borrow_mut() = vec!["a".into(), "c".into()];
        }));
        h.run_steps(3);
        assert!(h.state().views[0].comments.composer.as_ref().is_some_and(|c| c.text == text), "the text is kept");
        assert!(h.state().live_notices().iter().any(|n| n.restore.is_some()), "told, with Restore: {:?}", h.state().live_notices());
        assert!(h.query_by_label(DRAFT_PAGE_GONE_TEXT).is_some(), "the card says why it can't post");
        h.get_by_label("Post").click();
        h.run_steps(2);
        assert_eq!((0..2).map(|p| notes_on(h.state(), p)).sum::<usize>(), 0, "nothing was posted, on the page in its slot or any other");
        assert!(h.state().views[0].comments.composer.is_some(), "the card stays open");
        // Restore: the page comes back, and the note goes onto it.
        h.get_by_label("Restore").click();
        let back_ids = Rc::clone(&ids);
        remote.borrow_mut().push(Box::new(move |app: &mut PdfCraftApp| {
            let doc = app.views[0].id;
            let before = kept.borrow_mut().take().unwrap();
            app.session
                .apply_remote(doc, &[], |ed| {
                    *ed.cos_mut() = before;
                    Ok(())
                })
                .unwrap();
            *back_ids.borrow_mut() = vec!["a".into(), "b".into(), "c".into()];
        }));
        h.run_steps(3);
        assert!(h.query_by_label(DRAFT_PAGE_GONE_TEXT).is_none());
        h.get_by_label("Post").click();
        h.run_steps(3);
        assert_eq!(notes_on(h.state(), 1), 1, "posted on the page it was written on");
        assert_eq!(notes_on(h.state(), 0) + notes_on(h.state(), 2), 0);
    }

    /// PX: the "is editing" badge painted on a thumbnail is in the thumbnail's name too, so the
    /// control channel's `ui.inspect` (and a screen reader) has it.
    #[test]
    fn the_editing_badge_is_in_the_thumbnails_name() {
        use egui_kittest::kittest::{NodeT as _, Queryable};
        let mut h = egui_kittest::Harness::builder().with_size(egui::vec2(1200.0, 900.0)).build_eframe(move |_| {
            let mut app = PdfCraftApp::new();
            app.set_option("language", "en").unwrap();
            app.open_bytes("live.pdf", None, wide_pages(2)).unwrap();
            app.set_option("panel", "pages").unwrap();
            let mut link = FakeLink::new(app.views[0].id);
            link.peers = vec![LivePeer { name: "Bob".into(), color_seed: 3, page: Some(1), at: None, annot_rect: None, editing: true }];
            app.live_link = Some(Box::new(link));
            app
        });
        h.run_steps(4);
        let named: Vec<String> =
            h.query_all_by_label_contains("Bob is editing").filter_map(|n| n.accesskit_node().label().map(|l| l.to_string())).collect();
        assert!(named.iter().any(|l| l.starts_with("Page 2")), "{named:?}");
        assert!(!named.iter().any(|l| l.starts_with("Page 1")), "{named:?}");
    }
}
