//! The types of a PdfCraft live session on top of `craft-live`: what a local edit is, and where
//! another editor is.

use craft_live::LiveKind;
use pdfcraft_engine::{Edit, Scope};

use crate::doc::PdfDoc;
use crate::presence::Presence;
use crate::tomb::Tomb;

/// PdfCraft's [`LiveKind`].
pub struct Pdf;

/// One edit the engine reported: its object graphs before and after (the observer's
/// [`pdfcraft_engine::Edited`], owned).
#[derive(Clone)]
pub struct Local {
    pub before: pdfcraft_cos::Document,
    pub after: pdfcraft_cos::Document,
    pub edit: Edit,
    pub scope: Scope,
}

impl std::fmt::Debug for Local {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Local").field("edit", &self.edit.label().as_str()).field("scope", &self.scope).finish_non_exhaustive()
    }
}

/// One local change, queued by the engine's observer, its live undo hook or the host, and mapped
/// at the next flush.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum PdfEdit {
    /// An edit the engine made (a lock-free kind; [`crate::gate`] refuses the rest).
    Edited(Box<Local>),
    /// The person asked for Undo (the engine's live undo hook).
    Undo,
    /// The person asked for Redo.
    Redo,
    /// Bring back a deleted page, annotation, field or bookmark, as an undo step of its own.
    Restore(Tomb),
    /// Delete pages (ids) as tombstones, never through the engine's own delete, which would
    /// make the working file need a full rewrite (PA open item 4).
    DeletePages(Vec<String>),
    /// Rectangles a redraw moved (a hand-made props echo): written once, with no undo step.
    Echo(Vec<(String, [f64; 4])>),
    /// A content edit's writes, under its page locks (lane PO, [`crate::content`]).
    Publish(Box<crate::content::Publish>),
}

/// Another editor's caret as the mapping keeps it: what it sent, and its page's index now.
#[derive(Clone, Debug, PartialEq)]
pub struct PdfCaret {
    pub presence: Presence,
    pub(crate) page: Option<usize>,
}

/// Where another editor is, as the host draws it.
#[derive(Clone, Debug, PartialEq)]
pub struct PdfPos {
    /// The page's index in this window's page order; `None` while it is deleted or not here.
    pub page: Option<usize>,
    pub page_id: String,
    /// The pointer on the page, in PDF user space.
    pub at: Option<[f64; 2]>,
    /// The annotation it has selected.
    pub annot: Option<String>,
    /// Whether it is editing that page (a text box, an object) — "editing page N".
    pub editing: bool,
}

impl LiveKind for Pdf {
    type Replica = PdfDoc;
    type Edit = PdfEdit;
    type Caret = PdfCaret;
    type Pos = PdfPos;

    fn pos(caret: &PdfCaret) -> PdfPos {
        let p = &caret.presence;
        PdfPos { page: caret.page, page_id: p.page.clone(), at: p.at, annot: p.annot.clone(), editing: p.editing }
    }
}
