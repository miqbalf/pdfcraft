//! [`PdfApp`]: PdfCraft's side of each step of a live session, made per call from the engine
//! session and the mapping's state.

use std::collections::{BTreeSet, HashMap};

use craft_live::{Landed, LiveApp, LocalError};
use pdfcraft_engine::{DocId, EditError, RemoteScope, Session};
use serde_json::Value;

use crate::doc::{PdfChange, PdfDoc, Write};
use crate::gate::{Gate, SIGNED_TEXT, gate};
use crate::kind::{Pdf, PdfCaret, PdfEdit};
use crate::land::{Landing, Refs, land};
use crate::local::{Ctx, Mint, plan};
use crate::presence::Presence;
use crate::schema::{DEL, DEL_BY, RootName, Snapshot, UPDATE_BUDGET};
use crate::tomb::{Notice, Tomb, Tombs, restore_writes, value_refused_text};
use crate::undo::{Group, KeyWrite, UNDO_SKIPPED_TEXT, UndoLog, run};

/// Why a single change too large for one update is refused.
pub const EDIT_TOO_LARGE_TEXT: &str = "This change is too large to share while editing live";
/// An edit made right after Undo in the same batch.
const AFTER_UNDO_TEXT: &str = "An edit made right after Undo was not kept. Please make it again.";

/// What the mapping keeps between calls.
pub(crate) struct Mapping {
    pub doc: DocId,
    pub uid: String,
    pub space: u32,
    /// The next number to mint in `space`.
    pub next: u32,
    /// The file is signed: read-only in live (owner, 2026-11-28).
    pub signed: bool,
    pub refs: Refs,
    pub undo: UndoLog,
    pub tombs: Tombs,
    pub notices: Vec<Notice>,
    /// Ids minted in the last batch, to write back into the engine.
    pub mints: Vec<Mint>,
    /// The engine is rebuilt from the replica once the batch landed.
    pub resync_after: bool,
    /// Part of the batch could not be written.
    pub partial: bool,
    /// Rectangles a redraw moved, to answer once ([`PdfEdit::Echo`]).
    pub echo: Vec<(String, [f64; 4])>,
    /// The rectangles answered, so an echo is never answered twice.
    pub echoed: HashMap<String, [f64; 4]>,
    /// The live page ids in order, for carets.
    pub order: Vec<String>,
    /// Content Undo and Redo steps taken, to run as ordered edits (lane PO): (redo, step).
    pub content_history: Vec<(bool, Group)>,
    /// A content edit's writes were refused.
    pub publish_failed: bool,
    /// Whole-document step Undo and Redo taken, to run as steps (lane P1): (redo, step).
    pub doc_history: Vec<(bool, Group)>,
    /// The shared state right after this window's last whole-document step was sent: Undo or
    /// Redo of a step is refused once it differs (the touched part is the whole document).
    pub step_view: Option<std::sync::Arc<Snapshot>>,
    /// The base file this engine shows: its sha256, `None` for the pinned file (lane P1).
    pub base_shown: Option<String>,
    /// A step of mine removed things for good: Undo stops there and says so.
    pub purge_barrier: bool,
}

impl Mapping {
    pub(crate) fn new(doc: DocId, uid: &str, signed: bool) -> Mapping {
        Mapping {
            doc,
            uid: uid.to_owned(),
            space: 0,
            next: 1,
            signed,
            refs: Refs::default(),
            undo: UndoLog::default(),
            tombs: Tombs::default(),
            notices: Vec::new(),
            mints: Vec::new(),
            resync_after: false,
            partial: false,
            echo: Vec::new(),
            echoed: HashMap::new(),
            order: Vec::new(),
            content_history: Vec::new(),
            publish_failed: false,
            doc_history: Vec::new(),
            step_view: None,
            base_shown: None,
            purge_barrier: false,
        }
    }

    fn told(&mut self, l: Landing) {
        for (name, why) in l.refused {
            self.notices.push(Notice { text: value_refused_text(&name, &why), restore: None });
        }
        for (id, rect) in l.echo {
            if self.echoed.get(&id) != Some(&rect) {
                self.echo.push((id, rect));
            }
        }
        if l.skipped > 0 {
            log::info!("pdfcraft-live: {} entries did not land", l.skipped);
        }
        for f in l.failed {
            log::warn!("pdfcraft-live: {f}");
        }
    }
}

/// The engine session and the mapping, for one call.
pub(crate) struct PdfApp<'a> {
    pub session: &'a mut Session,
    pub map: &'a mut Mapping,
}

/// The view refresh a land needs, from the roots it touched.
fn scopes(only: Option<&BTreeSet<(RootName, String)>>) -> Vec<RemoteScope> {
    let Some(only) = only else { return vec![RemoteScope::Full] };
    let roots: BTreeSet<RootName> = only.iter().map(|(r, _)| *r).collect();
    if roots.contains(&RootName::Pages) {
        return vec![RemoteScope::Pages];
    }
    if roots.iter().any(|r| matches!(r, RootName::Forms | RootName::Outline | RootName::Info)) {
        return vec![RemoteScope::Full];
    }
    let mut out = Vec::new();
    if roots.contains(&RootName::Annots) {
        out.push(RemoteScope::Comments);
    }
    if roots.contains(&RootName::Fields) {
        out.push(RemoteScope::Form);
    }
    out
}

/// Write each minted live id into the object it names (pages, fields and bookmarks as
/// `/PCLiveId`, annotations as `/NM craft-live:<hex>`). One that does not take is logged.
pub(crate) fn stamp(doc: &mut pdfcraft_cos::Document, mints: &[Mint]) {
    for m in mints {
        let done = u64::from_str_radix(&m.id, 16).map_err(|e| e.to_string()).and_then(|n| match m.root {
            RootName::Pages => pdfcraft_organize::PageId::parse(&m.id)
                .ok_or_else(|| "bad id".to_owned())
                .and_then(|id| pdfcraft_organize::set_page_live_id(doc, m.at, &id).map_err(|e| e.to_string())),
            RootName::Annots => pdfcraft_annot::live::set_live_id(doc, m.at, n).map_err(|e| e.to_string()),
            RootName::Forms => pdfcraft_forms::live::set_live_id(doc, m.at, n).map_err(|e| e.to_string()),
            RootName::Outline => doc
                .update_dict(m.at, |d| d.set(b"PCLiveId".to_vec(), pdfcraft_cos::Object::String(pdfcraft_cos::PdfString::text(&m.id))))
                .map_err(|e| e.to_string()),
            _ => Ok(()),
        });
        if let Err(e) = done {
            log::warn!("pdfcraft-live: id {} was not written back: {e}", m.id);
        }
    }
}

impl PdfApp<'_> {
    /// Land `snap` (all, or `only`) into the engine, with no undo step.
    fn land(&mut self, snap: &Snapshot, only: Option<&BTreeSet<(RootName, String)>>) -> Result<(), String> {
        let refs = &mut self.map.refs;
        let scopes = scopes(only);
        if scopes.is_empty() {
            return Ok(());
        }
        let landed = self.session.apply_remote(self.map.doc, &scopes, |ed| land(ed.cos_mut(), snap, only, refs).map_err(EditError::Invalid));
        match landed {
            Ok(l) => {
                self.map.told(l);
                self.map.order = snap.page_order();
                Ok(())
            }
            Err(e) => Err(e.to_string()),
        }
    }

    /// Write the minted ids back into the engine's objects (no undo step).
    fn write_back(&mut self) -> Result<(), String> {
        let mints = std::mem::take(&mut self.map.mints);
        if mints.is_empty() {
            return Ok(());
        }
        for m in &mints {
            match m.root {
                RootName::Annots => {
                    self.map.refs.annots.insert(m.id.clone(), m.at);
                }
                RootName::Forms => {
                    self.map.refs.fields.insert(m.id.clone(), m.at);
                }
                RootName::Outline => {
                    self.map.refs.outline.insert(m.id.clone(), m.at);
                }
                _ => {}
            }
        }
        // Writing an id back changes only the objects it names: the view refresh is the one
        // their roots need (FX2: a full re-inspection per new comment cost most of a note's
        // local apply under PX's load).
        let roots: BTreeSet<(RootName, String)> = mints.iter().map(|m| (m.root, String::new())).collect();
        let scopes = scopes(Some(&roots));
        let r = self.session.apply_remote(self.map.doc, &scopes, |ed| {
            stamp(ed.cos_mut(), &mints);
            Ok(())
        });
        r.map_err(|e| e.to_string())
    }

    /// Write `writes` as one update, recorded as one undo step (`record`).
    fn write_group(&mut self, replica: &mut PdfDoc, writes: &[Write], undo: Option<Group>, updates: &mut Vec<Vec<u8>>) -> Result<(), LocalError> {
        if writes.is_empty() {
            return Ok(());
        }
        let size: usize = writes.iter().map(Write::size).sum();
        if size > UPDATE_BUDGET {
            return Err(LocalError::Refused(EDIT_TOO_LARGE_TEXT.to_owned()));
        }
        match replica.write(writes) {
            Ok(u) => {
                updates.push(u);
                if let Some(g) = undo {
                    self.map.undo.record(g);
                }
                Ok(())
            }
            Err(e) if updates.is_empty() => Err(LocalError::Failed(e.to_string())),
            Err(e) => {
                log::warn!("pdfcraft-live: a local write was refused: {e}");
                self.map.partial = true;
                Ok(())
            }
        }
    }

    fn edited(&mut self, replica: &mut PdfDoc, l: &crate::kind::Local, updates: &mut Vec<Vec<u8>>) -> Result<(), LocalError> {
        match gate(&l.edit) {
            Gate::Refused(why) => return Err(LocalError::Refused(why)),
            Gate::Ordered => return Err(LocalError::Refused(crate::content::ORDERED_TEXT.to_owned())),
            // A whole-document step runs through `PdfLive::run_step`; one that reached the engine
            // directly is put back.
            Gate::Step { .. } => return Err(LocalError::Refused(crate::docstep::STEP_FAILED.to_owned())),
            _ => {}
        }
        let mut ctx = Ctx {
            space: self.map.space,
            next: &mut self.map.next,
            uid: &self.map.uid,
            replica: replica.view(),
            minted: &self.map.mints,
            step: false,
        };
        let p = plan(&mut ctx, l).map_err(LocalError::Refused)?;
        let mints = p.mints;
        // Only a write to the pages root can change the page order (FX2: a second full snapshot
        // per comment was a large part of a note's local apply).
        let pages = p.writes.iter().any(|w| matches!(w, Write::Put { root: RootName::Pages, .. } | Write::Key { root: RootName::Pages, .. }));
        let group = Group { writes: p.undo, label: Some(l.edit.label()) };
        self.write_group(replica, &p.writes, Some(group), updates)?;
        for t in p.wrote {
            self.map.tombs.wrote(t);
        }
        self.map.mints.extend(mints);
        if pages {
            self.map.order = replica.view().page_order();
        }
        Ok(())
    }

    fn history(&mut self, replica: &mut PdfDoc, redo: bool, updates: &mut Vec<Vec<u8>>) -> Result<(), LocalError> {
        let Some(g) = self.map.undo.take(redo) else { return Ok(()) };
        // An Undo of a whole-document step is still on its way: the next one waits for it.
        if !self.map.doc_history.is_empty() {
            self.map.undo.put_back(redo, g);
            return Ok(());
        }
        // Nothing removed for good comes back.
        let snap = replica.view();
        if g.writes.iter().any(|w| snap.root(w.root).get(&w.id).is_some_and(crate::schema::purged)) {
            self.map.notices.push(Notice { text: crate::tomb::PURGED_TEXT.to_owned(), restore: None });
        }
        // A whole-document step is undone as a step of its own, from the pump (lane P1).
        if crate::docstep::is_doc_group(&g) {
            self.map.doc_history.push((redo, g));
            return Ok(());
        }
        // A content step runs under its pages' locks, from the pump (lane PO).
        if crate::content::is_content_group(&g) {
            self.map.content_history.push((redo, g));
            return Ok(());
        }
        let ran = run(replica.view(), &g);
        if ran.skipped > 0 {
            self.map.notices.push(Notice { text: UNDO_SKIPPED_TEXT.to_owned(), restore: None });
        }
        self.write_group(replica, &ran.writes, None, updates)?;
        self.map.undo.done(redo, ran.inverse);
        self.map.resync_after = true;
        Ok(())
    }

    fn restore(&mut self, replica: &mut PdfDoc, t: &Tomb, updates: &mut Vec<Vec<u8>>) -> Result<(), LocalError> {
        if replica.view().root(t.root).get(&t.id).is_some_and(crate::schema::purged) {
            self.map.notices.push(Notice { text: crate::tomb::PURGED_TEXT.to_owned(), restore: None });
            return Ok(());
        }
        let pairs = restore_writes(replica.view(), t);
        let (writes, undo): (Vec<Write>, Vec<KeyWrite>) = pairs.into_iter().unzip();
        self.write_group(
            replica,
            &writes,
            Some(Group { writes: undo, label: Some(pdfcraft_engine::Label::of(crate::tomb::RESTORE_LABEL)) }),
            updates,
        )?;
        self.map.tombs.told.remove(t);
        self.map.resync_after = true;
        Ok(())
    }

    fn delete_pages(&mut self, replica: &mut PdfDoc, ids: &[String], updates: &mut Vec<Vec<u8>>) -> Result<(), LocalError> {
        let snap = replica.view();
        let live: Vec<&String> = ids.iter().filter(|id| snap.pages.contains_key(*id) && !snap.is_deleted(RootName::Pages, id)).collect();
        if live.len() >= snap.page_order().len() {
            return Err(LocalError::Refused("A document must keep at least one page.".to_owned()));
        }
        let mut writes = Vec::new();
        let mut undo = Vec::new();
        for id in live {
            for (key, before, after) in [(DEL, Value::Bool(false), Value::Bool(true)), (DEL_BY, Value::Null, Value::from(self.map.uid.clone()))] {
                writes.push(Write::Key { root: RootName::Pages, id: id.clone(), key: key.into(), value: after.clone() });
                undo.push(KeyWrite { root: RootName::Pages, id: id.clone(), key: key.into(), before, after });
            }
        }
        self.write_group(replica, &writes, Some(Group { writes: undo, label: Some(pdfcraft_engine::Label::of("Delete pages")) }), updates)?;
        self.map.resync_after = true;
        Ok(())
    }

    fn echo(&mut self, replica: &mut PdfDoc, rects: &[(String, [f64; 4])], updates: &mut Vec<Vec<u8>>) -> Result<(), LocalError> {
        let snap = replica.view();
        let mut writes = Vec::new();
        for (id, rect) in rects {
            if self.map.echoed.insert(id.clone(), *rect) == Some(*rect) {
                continue;
            }
            let v = serde_json::json!(rect);
            if snap.annots.get(id).is_some_and(|e| e.get("rect") != Some(&v)) {
                writes.push(Write::Key { root: RootName::Annots, id: id.clone(), key: "rect".into(), value: v });
            }
        }
        self.write_group(replica, &writes, None, updates)
    }

    fn publish(&mut self, replica: &mut PdfDoc, p: &crate::content::Publish, updates: &mut Vec<Vec<u8>>) -> Result<(), LocalError> {
        for chunk in &p.chunks {
            if let Err(e) = self.write_group(replica, chunk, None, updates) {
                self.map.publish_failed = true;
                return Err(e);
            }
            if self.map.partial {
                self.map.publish_failed = true;
                return Ok(());
            }
        }
        if let Some(g) = &p.undo {
            self.map.undo.record(g.clone());
        }
        if let Some((redo, inverse)) = &p.history {
            self.map.undo.done(*redo, inverse.clone());
        }
        if p.resync {
            self.map.resync_after = true;
        }
        Ok(())
    }

    fn local_inner(&mut self, replica: &mut PdfDoc, edits: &[PdfEdit]) -> Result<Vec<Vec<u8>>, LocalError> {
        let mut updates = Vec::new();
        let mut after_history = false;
        for e in edits {
            match e {
                PdfEdit::Edited(l) if after_history => {
                    let _ = l;
                    self.map.resync_after = true;
                    self.map.notices.push(Notice { text: AFTER_UNDO_TEXT.to_owned(), restore: None });
                }
                PdfEdit::Edited(l) => self.edited(replica, l, &mut updates)?,
                PdfEdit::Undo => {
                    self.history(replica, false, &mut updates)?;
                    after_history = true;
                }
                PdfEdit::Redo => {
                    self.history(replica, true, &mut updates)?;
                    after_history = true;
                }
                PdfEdit::Restore(t) => self.restore(replica, t, &mut updates)?,
                PdfEdit::DeletePages(ids) => self.delete_pages(replica, ids, &mut updates)?,
                PdfEdit::Echo(rects) => self.echo(replica, rects, &mut updates)?,
                PdfEdit::Publish(p) => self.publish(replica, p, &mut updates)?,
            }
            if self.map.partial {
                break;
            }
        }
        Ok(updates)
    }
}

impl LiveApp<Pdf> for PdfApp<'_> {
    fn local(&mut self, replica: &mut PdfDoc, edits: &[PdfEdit]) -> Result<Vec<Vec<u8>>, LocalError> {
        if self.map.signed {
            return Err(LocalError::Refused(SIGNED_TEXT.to_owned()));
        }
        if self.map.space == 0 {
            return Err(LocalError::Refused(craft_live::CONNECTING.to_owned()));
        }
        self.local_inner(replica, edits)
    }

    fn landed(&mut self) -> Landed {
        let wrote = self.write_back();
        if std::mem::take(&mut self.map.partial) {
            return Landed::Partial;
        }
        if std::mem::take(&mut self.map.resync_after) || wrote.is_err() {
            return Landed::Resync;
        }
        Landed::Done
    }

    fn put_back(&mut self, edits: Vec<PdfEdit>) -> Result<(), String> {
        self.map.mints.clear();
        let first = edits.into_iter().find_map(|e| if let PdfEdit::Edited(l) = e { Some(l.before) } else { None });
        let Some(before) = first else { return Ok(()) };
        self.session
            .apply_remote(self.map.doc, &[RemoteScope::Full], |ed| {
                *ed.cos_mut() = before;
                Ok(())
            })
            .map_err(|e| e.to_string())
    }

    fn received(&mut self, _replica: &mut PdfDoc, changes: Vec<PdfChange>) -> (Vec<PdfChange>, Vec<Vec<u8>>) {
        (changes, Vec::new())
    }

    fn apply(&mut self, replica: &PdfDoc, changes: &[PdfChange]) -> Result<(), String> {
        let snap = replica.view();
        // The room moved to another base file: the pump swaps to it and lands everything then.
        if crate::docstep::base_sha(snap) != self.map.base_shown {
            return Ok(());
        }
        let only: BTreeSet<(RootName, String)> = changes.iter().map(|c| (c.root, c.id.clone())).collect();
        let told = self.map.tombs.deletes(snap, &only, &self.map.uid);
        self.map.notices.extend(told);
        self.land(snap, Some(&only))
    }

    fn resync(&mut self, replica: &PdfDoc) -> Result<(), String> {
        if crate::docstep::base_sha(replica.view()) != self.map.base_shown {
            return Ok(());
        }
        self.land(replica.view(), None)
    }

    fn reset(&mut self, space: u32) {
        self.map.undo.clear();
        self.map.purge_barrier = false;
        self.map.doc_history.clear();
        self.map.tombs.told.clear();
        self.map.tombs.recent.clear();
        self.map.echo.clear();
        self.set_space(space);
    }

    fn set_space(&mut self, space: u32) {
        if self.map.space != space {
            self.map.space = space;
            self.map.next = 1;
        }
    }

    fn caret(&self, payload: &Value) -> Option<PdfCaret> {
        let presence = Presence::from_payload(payload)?;
        let page = self.map.order.iter().position(|p| *p == presence.page);
        Some(PdfCaret { presence, page })
    }

    fn follow(&self, carets: &mut HashMap<String, PdfCaret>) {
        for c in carets.values_mut() {
            c.page = self.map.order.iter().position(|p| *p == c.presence.page);
        }
        carets.retain(|_, c| c.page.is_some());
    }
}
