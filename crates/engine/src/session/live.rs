//! Engine hooks for live co-editing (PL1 §1 and §3): how the live layer hears of local edits, how
//! it lands other people's changes, and how it takes Undo and Redo.
//!
//! - [`Session::set_edit_observer`]: an [`EditObserver`] hears of each successful outer
//!   [`Session::apply`] of its document (a [`Edit::Batch`] is one), never of a part of one, of
//!   [`Session::apply_remote`] or of [`Session::run_ordered`].
//! - [`Session::apply_remote`]: someone else's change, made on a copy of the object graph. No undo
//!   step; the working file is written incrementally; the view is refreshed by [`RemoteScope`].
//! - [`Session::set_live_undo_hook`]: while set, Undo and Redo of the document go to the
//!   [`LiveUndoHook`]. Setting or clearing it clears the snapshot history.
//! - [`Session::run_ordered`]: one content edit run under the live layer's page locks, reporting
//!   the page objects it changed ([`OrderedRun`]).
//! - [`live_scope`]: whether an edit is lock-free, ordered (and on which pages) or never live.
//!
//! Contract (DeckCraft D4 I-1): the live layer installs the observer and the undo hook together,
//! before its first [`Session::apply_remote`], and clears both when it leaves.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use pdfcraft_cos::{ObjRef, Object};

use super::{DocId, Document, Edit, EditError, Label, Scope, Session, guard};

/// One local change to an observed document: the object graphs before and after it.
#[derive(Debug)]
#[non_exhaustive]
pub struct Edited<'a> {
    /// The document changed.
    pub doc: DocId,
    pub before: &'a pdfcraft_cos::Document,
    pub after: &'a pdfcraft_cos::Document,
    /// The edit as it ran (a text edit of OCR words carries the cover the engine added).
    pub edit: &'a Edit,
    /// What it may have changed ([`Scope::Full`] for anything).
    pub scope: Scope,
}

/// Hears of the local edits of one document ([`Session::set_edit_observer`]).
pub trait EditObserver: Send {
    fn edited(&mut self, edited: &Edited<'_>);
}

impl<F: FnMut(&Edited<'_>) + Send> EditObserver for F {
    fn edited(&mut self, edited: &Edited<'_>) {
        self(edited)
    }
}

/// Takes Undo and Redo of one document while live ([`Session::set_live_undo_hook`]).
pub trait LiveUndoHook: Send {
    /// Undo (`redo == false`) or redo one of this person's own steps. The label of the step taken,
    /// or `None` when there was none to take.
    fn step(&mut self, redo: bool) -> Option<Label>;
    /// The step Undo (or Redo) would take now, for the Edit menu; `None` greys it out.
    fn next(&self, redo: bool) -> Option<&Label>;
}

/// The observers and undo hooks, by document.
#[derive(Default)]
pub(crate) struct Live {
    observers: HashMap<DocId, Box<dyn EditObserver>>,
    undo_hooks: HashMap<DocId, Box<dyn LiveUndoHook>>,
}

impl Live {
    /// Drop what was bound to a closed document.
    pub(crate) fn closed(&mut self, id: DocId) {
        self.observers.remove(&id);
        self.undo_hooks.remove(&id);
    }
}

/// What a remote change touched, and so what the view is refreshed from
/// ([`Session::apply_remote`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RemoteScope {
    /// Annotations (comments, marks, links, widgets): the comment list is read again.
    Comments,
    /// Form field values and their widget appearances.
    Form,
    /// The content of these pages (0-based, in the order as it is): content streams and resources.
    /// The page count must not change.
    Content(Vec<usize>),
    /// The page tree: order, deletion, rotation, boxes, inserted pages. A full re-inspection.
    Pages,
    /// Anything else: a full re-inspection.
    Full,
}

/// The copy of a document's object graph a remote change edits ([`Session::apply_remote`]).
pub struct RemoteEditor<'a> {
    cos: &'a mut pdfcraft_cos::Document,
}

impl RemoteEditor<'_> {
    /// The object graph as the change has left it so far.
    pub fn cos(&self) -> &pdfcraft_cos::Document {
        self.cos
    }

    /// The object graph to change.
    pub fn cos_mut(&mut self) -> &mut pdfcraft_cos::Document {
        self.cos
    }
}

/// Where the pages and annotations of a document went in a remote change, by object: what the
/// caller keeps its selection with ([`Session::apply_remote_with`]). Page and annotation indices
/// are 0-based; annotation indices are positions in the page's `/Annots`.
#[derive(Clone, Debug, Default)]
pub struct Remap {
    before: Vec<(ObjRef, Vec<ObjRef>)>,
    after: Vec<(ObjRef, Vec<ObjRef>)>,
}

impl Remap {
    fn of(before: &pdfcraft_cos::Document, after: &pdfcraft_cos::Document) -> Self {
        Self { before: page_annots(before), after: page_annots(after) }
    }

    /// The page object that was page `page` before the change.
    pub fn page_ref(&self, page: usize) -> Option<ObjRef> {
        self.before.get(page).map(|(p, _)| *p)
    }

    /// Where page `page` is now; `None` when it is gone.
    pub fn page(&self, page: usize) -> Option<usize> {
        let (obj, _) = self.before.get(page)?;
        self.after.iter().position(|(p, _)| p == obj)
    }

    /// Where annotation `index` of page `page` is now (page, index); `None` when it is gone.
    pub fn annotation(&self, page: usize, index: usize) -> Option<(usize, usize)> {
        let annot = *self.before.get(page)?.1.get(index)?;
        self.after.iter().enumerate().find_map(|(p, (_, annots))| annots.iter().position(|a| *a == annot).map(|i| (p, i)))
    }
}

/// Each page's object and its annotations' objects (direct annotations have none and are left
/// out, so they never match).
fn page_annots(cos: &pdfcraft_cos::Document) -> Vec<(ObjRef, Vec<ObjRef>)> {
    pdfcraft_model::pages(cos)
        .into_iter()
        .map(|p| {
            let annots = p.dict.get(b"Annots").map(|a| cos.resolve(a));
            let refs = annots.as_deref().and_then(Object::as_array).map(|a| a.iter().filter_map(Object::as_ref).collect()).unwrap_or_default();
            (p.obj, refs)
        })
        .collect()
}

/// Which pages an ordered edit locks ([`LiveClass::Ordered`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OrderedPages {
    /// These pages (0-based, ascending, each once).
    Listed(Vec<usize>),
    /// The edit names no pages (flatten, remove marks, scan clean-up): every page it may touch,
    /// so every page is locked.
    All,
}

impl OrderedPages {
    fn listed(pages: impl IntoIterator<Item = usize>) -> Self {
        let mut pages: Vec<usize> = pages.into_iter().collect();
        pages.sort_unstable();
        pages.dedup();
        Self::Listed(pages)
    }

    fn union(self, other: Self) -> Self {
        match (self, other) {
            (Self::Listed(a), Self::Listed(b)) => Self::listed(a.into_iter().chain(b)),
            _ => Self::All,
        }
    }
}

/// Why an edit is never live (PL1 §1, "Never live"): the gate greys it out and says why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LiveRefusal {
    /// It rewrites or transforms the whole file (protection, PDF/A, sanitize, XFA to static…).
    WholeFile,
    /// Applying redactions needs a full rewrite; leave live first.
    Redaction,
    /// Flattening form fields removes the form; leave live first.
    FlattenFields,
    /// The tag structure (accessibility) is not part of the live document.
    Tags,
    /// Document and field scripts are not part of the live document.
    Scripts,
    /// Page templates are not part of the live document.
    Templates,
    /// XFA forms are not live.
    Xfa,
    /// A measurement scale lives in the page's viewports, which are not part of the live document.
    MeasurementScale,
    /// A batch mixes lock-free and ordered edits, or holds one that is never live.
    MixedBatch,
}

impl LiveRefusal {
    /// The reason in English, for the gate (the interface translates it).
    pub fn text(self) -> &'static str {
        match self {
            Self::WholeFile => "Rewrites the whole file, so it can't run while others edit. Leave the live session first.",
            Self::Redaction => "Applying redactions rewrites the whole file. Leave the live session first.",
            Self::FlattenFields => "Flattening form fields removes the form. Leave the live session first.",
            Self::Tags => "Tags can't be edited while others edit.",
            Self::Scripts => "Scripts can't be edited while others edit.",
            Self::Templates => "Page templates can't be used while others edit.",
            Self::Xfa => "XFA forms can't be edited while others edit.",
            Self::MeasurementScale => "Measurement scales can't be set while others edit.",
            Self::MixedBatch => "This change can't run while others edit.",
        }
    }
}

/// How an edit runs while live ([`live_scope`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LiveClass {
    /// Keyed state (pages, annotations, fields, form design, bookmarks, metadata, attachments):
    /// applied locally, reported by the observer, merged without a lock.
    Free,
    /// Page content: run with [`Session::run_ordered`] under the page locks.
    Ordered { pages: OrderedPages },
    /// Never live.
    Refused(LiveRefusal),
}

/// How `edit` runs while live (PL1 §1). Every variant is named: a new one does not compile until
/// it is classified here.
pub fn live_scope(edit: &Edit) -> LiveClass {
    use LiveClass::{Free, Refused};
    use LiveRefusal as R;
    let page = |p: &usize| LiveClass::Ordered { pages: OrderedPages::listed([*p]) };
    let pages = |p: &Vec<usize>| LiveClass::Ordered { pages: OrderedPages::listed(p.iter().copied()) };
    let all = LiveClass::Ordered { pages: OrderedPages::All };
    match edit {
        // Pages: order, tombstones, rotation, boxes, labels, transitions, inserted pages.
        Edit::RotatePages { .. }
        | Edit::DeletePages { .. }
        | Edit::MovePages { .. }
        | Edit::ReversePages { .. }
        | Edit::InsertBlankPage { .. }
        | Edit::DuplicatePages { .. }
        | Edit::ReplacePages { .. }
        | Edit::SetPageBox { .. }
        | Edit::SetTransition { .. }
        | Edit::InsertPagesFrom { .. }
        | Edit::NumberPages { .. } => Free,
        Edit::SpawnTemplate { .. } | Edit::SetTemplateHidden { .. } => Refused(R::Templates),
        // Metadata.
        Edit::SetInfo { .. } | Edit::SetInitialView(_) => Free,
        // Bookmarks.
        Edit::AddBookmark { .. }
        | Edit::RenameBookmark { .. }
        | Edit::DeleteBookmark { .. }
        | Edit::MoveBookmark { .. }
        | Edit::SetBookmarkPage { .. }
        | Edit::SetBookmarkColor { .. }
        | Edit::SetBookmarkStyle { .. }
        | Edit::ImportBookmarks { .. }
        | Edit::BookmarksFromStructure
        | Edit::BookmarksFromTextStyles { .. } => Free,
        // Annotations: comments, marks, stamps, links.
        Edit::AddMeasurement(_)
        | Edit::AddAnnotation(_)
        | Edit::AddCustomStamp { .. }
        | Edit::AddModel3d { .. }
        | Edit::DeleteAnnotation { .. }
        | Edit::SetAnnotationContents { .. }
        | Edit::ReplyToAnnotation { .. }
        | Edit::SetAnnotationStatus { .. }
        | Edit::EraseInk { .. }
        | Edit::ReplaceText { .. }
        | Edit::MarkAnnotation { .. }
        | Edit::LockAnnotation { .. }
        | Edit::MoveAnnotation { .. }
        | Edit::ReshapeAnnotation { .. }
        | Edit::SetAnnotationPopup { .. }
        | Edit::ResizeAnnotation { .. }
        | Edit::StyleAnnotation { .. }
        | Edit::FillAnnotation { .. }
        | Edit::PartOpacity { .. }
        | Edit::FontSizeAnnotation { .. }
        | Edit::BorderColorAnnotation { .. }
        | Edit::BorderShapeAnnotation { .. }
        | Edit::SetAnnotationInfo { .. }
        | Edit::PasteComments { .. }
        | Edit::AddLink { .. }
        | Edit::SetLink { .. }
        | Edit::DeleteLink { .. }
        | Edit::RemoveLinks { .. }
        | Edit::AddLinks { .. }
        // Redaction marks are annotations; removing them unapplied is a delete.
        | Edit::ClearRedactions => Free,
        Edit::SetMeasurementScale { .. } => Refused(R::MeasurementScale),
        // Field values.
        Edit::SetFieldValue { .. }
        | Edit::ResetForm { .. }
        | Edit::SetFieldImage { .. }
        | Edit::SetFieldImageTarget { .. }
        | Edit::ApplyScriptChanges { .. }
        | Edit::ImportData { .. } => Free,
        // Form design: fields, widgets, tab and calculation order.
        Edit::AddField { .. }
        | Edit::SetFieldProps { .. }
        | Edit::DuplicateField { .. }
        | Edit::DeleteField { .. }
        | Edit::DeleteWidget { .. }
        | Edit::SetTabOrder { .. }
        | Edit::MoveInTabOrder { .. }
        | Edit::SetCalculationOrder { .. } => Free,
        Edit::SetDocumentScript { .. } | Edit::SetFieldScript { .. } => Refused(R::Scripts),
        Edit::XfaEvent { .. } | Edit::XfaToStatic => Refused(R::Xfa),
        // Attachments (blobs).
        Edit::AddAttachment { .. } | Edit::DeleteAttachment { .. } | Edit::EditAttachmentDescription { .. } => Free,
        // Tags.
        Edit::AutoTagText
        | Edit::SetAltText { .. }
        | Edit::AutoTagFormFields
        | Edit::SetTagProperty { .. }
        | Edit::MoveTag { .. }
        | Edit::MarkDecorative { .. }
        | Edit::MarkTagArtifact { .. }
        | Edit::LayoutTableToBlocks { .. } => Refused(R::Tags),
        // Page content, one page at a time under its lock.
        Edit::AddOcrText { page: p, .. }
        | Edit::EditTextLine { page: p, .. }
        | Edit::EditPageImage { page: p, .. }
        | Edit::MoveObjects { page: p, .. }
        | Edit::DeleteObjects { page: p, .. }
        | Edit::EditTextBlock { page: p, .. }
        | Edit::PrepareText { page: p }
        | Edit::RegisterTextFont { page: p, .. }
        | Edit::AddText { page: p, .. }
        | Edit::AddImage { page: p, .. }
        | Edit::UpdateContent { page: p, .. }
        | Edit::DeleteContent { page: p, .. }
        | Edit::ReplaceImage { page: p, .. }
        | Edit::PasteContent { page: p, .. }
        | Edit::PasteObjects { page: p, .. } => page(p),
        Edit::AddPrinterMarks { pages: p, .. }
        | Edit::FixHairlines { pages: p, .. }
        | Edit::ConvertColours { pages: p, .. }
        | Edit::AddHeaderFooter { pages: p, .. }
        | Edit::AddWatermark { pages: p, .. }
        | Edit::AddBackground { pages: p, .. } => pages(p),
        Edit::EnhanceScan { .. } | Edit::RemoveMarks { .. } | Edit::FlattenFillSign => all,
        Edit::Flatten { fields: true, .. } => Refused(R::FlattenFields),
        Edit::Flatten { fields: false, .. } => all,
        // Whole-file transforms.
        Edit::ApplyRedactions { .. } => Refused(R::Redaction),
        Edit::ConvertPdfA { .. }
        | Edit::RemoveStandardId { .. }
        | Edit::RemoveHidden { .. }
        | Edit::Sanitize
        | Edit::Protect(_)
        | Edit::RemoveProtection => Refused(R::WholeFile),
        Edit::Batch { edits, .. } => batch_class(edits),
    }
}

/// A batch is free when every part is, ordered (on the pages of all its parts) when every part is,
/// and refused otherwise. An empty batch changes nothing, so it is free.
fn batch_class(edits: &[Edit]) -> LiveClass {
    let mut ordered: Option<OrderedPages> = None;
    let mut free = false;
    for class in edits.iter().map(live_scope) {
        match class {
            LiveClass::Free => free = true,
            LiveClass::Ordered { pages } => ordered = Some(ordered.map_or(pages.clone(), |o| o.union(pages))),
            LiveClass::Refused(r) => return LiveClass::Refused(r),
        }
    }
    match (free, ordered) {
        (_, None) => LiveClass::Free,
        (false, Some(pages)) => LiveClass::Ordered { pages },
        (true, Some(_)) => LiveClass::Refused(LiveRefusal::MixedBatch),
    }
}

/// What [`Session::run_ordered`] did.
#[derive(Clone)]
#[non_exhaustive]
pub struct OrderedRun {
    /// The page objects whose dictionary, content or resources changed, in page order.
    pub touched_pages: Vec<ObjRef>,
    pub before: pdfcraft_cos::Document,
    pub after: pdfcraft_cos::Document,
}

impl std::fmt::Debug for OrderedRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OrderedRun").field("touched_pages", &self.touched_pages).finish_non_exhaustive()
    }
}

/// Objects visited per page before it is taken as touched without looking further.
const TOUCH_BUDGET: usize = 200_000;

/// The pages of `after` that also exist in `before` and whose dictionary, or anything it reaches
/// (content, resources, fonts, images; not its parent or its annotations' own objects), differs.
fn touched_pages(before: &pdfcraft_cos::Document, after: &pdfcraft_cos::Document) -> Vec<ObjRef> {
    let mut candidates: Vec<u32> = before.modified_objects();
    candidates.extend(after.modified_objects());
    candidates.sort_unstable();
    candidates.dedup();
    let changed: HashSet<u32> = candidates
        .into_iter()
        .filter(|&n| {
            let r = ObjRef::new(n, after.generation(n));
            let (a, b) = (before.get(r), after.get(r));
            !Arc::ptr_eq(&a, &b) && a != b
        })
        .collect();
    if changed.is_empty() {
        return Vec::new();
    }
    let existed: HashSet<ObjRef> = pdfcraft_model::pages(before).into_iter().map(|p| p.obj).collect();
    pdfcraft_model::pages(after).into_iter().filter(|p| existed.contains(&p.obj) && reaches_changed(after, p.obj, &changed)).map(|p| p.obj).collect()
}

/// Whether `page` or an object it reaches is in `changed` (out of budget counts as yes).
fn reaches_changed(cos: &pdfcraft_cos::Document, page: ObjRef, changed: &HashSet<u32>) -> bool {
    let mut budget = TOUCH_BUDGET;
    let mut seen = HashSet::new();
    let mut pending = vec![page];
    while let Some(r) = pending.pop() {
        if !seen.insert(r) {
            continue;
        }
        if changed.contains(&r.num) {
            return true;
        }
        let object = cos.get(r);
        // The page's own links up and out are not its content.
        let skip: &[&[u8]] = if r == page { &[b"Parent", b"Annots", b"B", b"StructParents"] } else { &[b"Parent", b"P"] };
        if collect_refs(&object, skip, &mut pending, &mut budget, 0).is_none() {
            return true;
        }
    }
    false
}

fn collect_refs(object: &Object, skip: &[&[u8]], refs: &mut Vec<ObjRef>, budget: &mut usize, depth: usize) -> Option<()> {
    *budget = budget.checked_sub(1)?;
    if depth == 64 {
        return None;
    }
    match object {
        Object::Ref(r) => refs.push(*r),
        Object::Array(values) => {
            for v in values {
                collect_refs(v, &[], refs, budget, depth + 1)?;
            }
        }
        _ => {
            if let Some(dict) = object.as_dict() {
                for (key, value) in dict.iter() {
                    if !skip.contains(&key.as_slice()) {
                        collect_refs(value, &[], refs, budget, depth + 1)?;
                    }
                }
            }
        }
    }
    Some(())
}

impl Session {
    /// Bind `observer` to document `id` (replacing any earlier one); `None` removes it. It is
    /// dropped when the document closes; one for a document that is not open is dropped at once.
    pub fn set_edit_observer(&mut self, id: DocId, observer: Option<Box<dyn EditObserver>>) {
        match observer {
            Some(o) if self.get(id).is_some() => {
                self.live.observers.insert(id, o);
            }
            _ => {
                self.live.observers.remove(&id);
            }
        }
    }

    /// Bind `hook` to document `id`: while it is set, Undo and Redo of that document go to it. Setting
    /// or clearing it clears the document's undo and redo history (snapshots from before or during
    /// live would undo other people's changes). `None` removes it; one for a document that is not
    /// open is dropped at once.
    pub fn set_live_undo_hook(&mut self, id: DocId, hook: Option<Box<dyn LiveUndoHook>>) {
        match hook {
            Some(h) if self.get(id).is_some() => {
                self.live.undo_hooks.insert(id, h);
            }
            _ => {
                self.live.undo_hooks.remove(&id);
            }
        }
        self.clear_history(id);
    }

    /// The object graph of document `id` as the session holds it now: what the live layer seeds
    /// and compares against. `None` when it is not open or is read-only.
    pub fn live_cos(&self, id: DocId) -> Option<&pdfcraft_cos::Document> {
        self.get(id)?.editor.as_ref().map(|e| &e.cos)
    }

    /// The live room's saver has stored every change of document `id` (the host checked its
    /// save marker): the document is not dirty, so closing does not ask to save it. Undo history
    /// and the file under the document are kept; the next change makes it dirty again.
    pub fn mark_saved_live(&mut self, id: DocId) {
        if let Ok(doc) = self.doc_mut(id) {
            doc.dirty = false;
        }
    }

    /// Whether document `id` has a live undo hook.
    pub fn has_live_undo_hook(&self, id: DocId) -> bool {
        self.live.undo_hooks.contains_key(&id)
    }

    /// The step the live undo hook of `id` would take on Undo (or Redo); `None` without a hook.
    pub fn live_undo_next(&self, id: DocId, redo: bool) -> Option<&Label> {
        self.live.undo_hooks.get(&id)?.next(redo)
    }

    fn clear_history(&mut self, id: DocId) {
        if let Some(editor) = self.docs.iter_mut().find(|d| d.id == id).and_then(|d| d.editor.as_mut()) {
            editor.undo.clear();
            editor.redo.clear();
        }
    }

    /// Undo or redo through the live hook of `id`: `None` without one.
    pub(super) fn live_undo(&mut self, id: DocId, redo: bool) -> Option<Result<Label, EditError>> {
        let hook = self.live.undo_hooks.get_mut(&id)?;
        Some(match guard(|| hook.step(redo)) {
            Ok(Some(label)) => Ok(label),
            Ok(None) if redo => Err(EditError::NothingToRedo),
            Ok(None) => Err(EditError::NothingToUndo),
            Err(m) => Err(EditError::Invalid(format!("the live undo failed unexpectedly ({m}); the document was not changed"))),
        })
    }

    /// After a kept local edit: tell the document's observer. A panicking observer is not the
    /// edit's failure: the edit stays, and the observer is dropped so it is not called half-broken.
    pub(super) fn live_edited(&mut self, id: DocId, edit: &Edit, scope: Scope) {
        let Session { docs, live, .. } = self;
        let Some(observer) = live.observers.get_mut(&id) else { return };
        let Some(editor) = docs.iter().find(|d| d.id == id).and_then(|d| d.editor.as_ref()) else { return };
        let Some((_, before, _, _)) = editor.undo.last() else { return };
        let edited = Edited { doc: id, before, after: &editor.cos, edit, scope };
        if guard(|| observer.edited(&edited)).is_err() {
            live.observers.remove(&id);
        }
    }

    /// While a live undo hook is set, the snapshot history stays empty.
    pub(super) fn live_forget_history(&mut self, id: DocId) {
        if self.live.undo_hooks.contains_key(&id) {
            self.clear_history(id);
        }
    }

    /// Land someone else's change in document `id`: `change` edits a copy of its object graph,
    /// and the copy replaces it when `change` succeeds. No undo step and no observer call; the
    /// working file is written incrementally (it still starts with the file as opened or last
    /// saved) and the view is refreshed by `scopes` (none: a full refresh). On Err, or if `change`
    /// panics, the document is exactly as before.
    pub fn apply_remote<R>(
        &mut self,
        id: DocId,
        scopes: &[RemoteScope],
        change: impl FnOnce(&mut RemoteEditor<'_>) -> Result<R, EditError>,
    ) -> Result<R, EditError> {
        self.apply_remote_with(id, scopes, change, |_| {})
    }

    /// [`Self::apply_remote`], then `remap` with where the pages and annotations went, so the
    /// caller can keep its selection by object.
    pub fn apply_remote_with<R>(
        &mut self,
        id: DocId,
        scopes: &[RemoteScope],
        change: impl FnOnce(&mut RemoteEditor<'_>) -> Result<R, EditError>,
        remap: impl FnOnce(&Remap),
    ) -> Result<R, EditError> {
        let doc = self.doc_mut(id)?;
        let reason = doc.read_only_reason.clone().unwrap_or_default();
        let signed = doc.is_signed();
        let editor = doc.editor.as_mut().ok_or(EditError::ReadOnly(reason))?;
        let mut next = editor.cos.clone();
        let value = guard(|| change(&mut RemoteEditor { cos: &mut next }))
            .unwrap_or_else(|m| Err(EditError::Invalid(format!("a remote change failed unexpectedly ({m}); the document was not changed"))))?;
        // Live saves are incremental: a change that needs a rewrite is refused, as for a signed file.
        let rewrites = |c: &pdfcraft_cos::Document| c.full_save_required() || c.encryption_changed();
        if (rewrites(&next) && !rewrites(&editor.cos)) || (signed && next.is_modified() && next.revisions().is_empty()) {
            return Err(EditError::Invalid("a remote change would rewrite the whole file; the document was not changed".into()));
        }
        // A change that wrote nothing new (a join landing what the file already holds) leaves
        // the document as clean as it was: no "unsaved changes" with no edit (PX).
        let changed = !same_objects(&editor.cos, &next);
        let previous = std::mem::replace(&mut editor.cos, next);
        let refreshed = guard(|| Self::refresh_remote(doc, scopes)).unwrap_or_else(|m| Err(EditError::Reopen(m)));
        if let Err(e) = refreshed {
            if let Some(ed) = doc.editor.as_mut() {
                ed.cos = previous;
            }
            if !matches!(guard(|| Self::refresh(doc)), Ok(Ok(()))) {
                Self::show_released(doc);
            }
            return Err(e);
        }
        doc.dirty |= changed;
        doc.generation += 1;
        if let Ok(mut runtime) = doc.js_runtime.lock() {
            runtime.sync_field_ids(doc.form.iter().map(|f| crate::js::field_object_id(f.obj)));
        }
        if let Some(editor) = doc.editor.as_ref() {
            let map = Remap::of(&previous, &editor.cos);
            // The caller's own bookkeeping: its panic is not the change's failure.
            let _ = guard(|| remap(&map));
        }
        Ok(value)
    }

    /// Refresh the view after a remote change, by its scopes.
    fn refresh_remote(doc: &mut Document, scopes: &[RemoteScope]) -> Result<(), EditError> {
        if scopes.is_empty() || scopes.iter().any(|s| matches!(s, RemoteScope::Pages | RemoteScope::Full)) {
            return Self::refresh(doc);
        }
        let mut done: Vec<Scope> = Vec::new();
        for scope in scopes {
            let scope = match scope {
                RemoteScope::Comments => Scope::Comments,
                RemoteScope::Form => Scope::Form,
                _ => Scope::Content,
            };
            if done.contains(&scope) {
                continue;
            }
            done.push(scope);
            if scope == Scope::Content { Self::refresh_content(doc, None)? } else { Self::refresh_scoped(doc, scope)? }
        }
        Ok(())
    }

    /// Run one content edit (or a batch of them) as [`Session::apply`] does, for the live layer
    /// holding the page locks [`live_scope`] names: the observer does not hear of it, and the
    /// result says which page objects changed. An edit that is not [`LiveClass::Ordered`] is
    /// refused, with the document unchanged.
    pub fn run_ordered(&mut self, id: DocId, edit: Edit) -> Result<OrderedRun, EditError> {
        if !matches!(live_scope(&edit), LiveClass::Ordered { .. }) {
            return Err(EditError::Invalid(format!("{} is not a page content edit; the document was not changed", edit.label())));
        }
        let (_, ran) = self.apply_reporting(id, edit)?;
        let editor = self.get(id).and_then(|d| d.editor.as_ref()).ok_or_else(|| EditError::Invalid("the document is not open".into()))?;
        let after = editor.cos.clone();
        let run = match (ran, editor.undo.last()) {
            (Some(_), Some((_, before, _, _))) => OrderedRun { touched_pages: touched_pages(before, &after), before: before.clone(), after },
            _ => OrderedRun { touched_pages: Vec::new(), before: after.clone(), after },
        };
        self.live_forget_history(id);
        Ok(run)
    }
}

/// Whether two object graphs of one document hold the same objects and trailer: the same edited
/// object numbers, each with the same generation and value. Untouched objects share their
/// storage, so most are told apart by pointer.
fn same_objects(a: &pdfcraft_cos::Document, b: &pdfcraft_cos::Document) -> bool {
    let nums = b.modified_objects();
    if a.modified_objects() != nums || a.encryption_changed() != b.encryption_changed() || a.trailer() != b.trailer() {
        return false;
    }
    nums.into_iter().all(|n| {
        let generation = b.generation(n);
        if a.generation(n) != generation {
            return false;
        }
        let r = ObjRef::new(n, generation);
        let (x, y) = (a.get(r), b.get(r));
        Arc::ptr_eq(&x, &y) || *x == *y
    })
}

#[cfg(test)]
mod tests;
