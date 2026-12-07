//! What runs while live (PL1 §1, lane P1), on top of the engine's [`live_scope`]: lock-free kinds
//! run, content edits run under page locks ([`crate::PdfLive::run_content`]), and everything else
//! runs as a **whole-document step** ([`crate::PdfLive::run_step`], [`crate::docstep`]): nothing is
//! greyed out for being live. Signed and certified files stay read-only (the e-sign rule).

use pdfcraft_engine::{Edit, LiveClass, LiveRefusal, live_scope};

/// New pages that bring content of their own: today's text, kept for a room where steps are off.
pub const CONTENT_IN_PO_TEXT: &str = "Pages from another file can't be added while others edit yet.";
/// Bytes the replica does not carry outside a step: today's text, kept for a room where steps
/// are off.
pub const NOT_SHARED_TEXT: &str = "This change isn't shared while others edit yet.";
/// A signed or certified PDF is never edited live (the worker refuses it): the live line says so.
pub const SIGNED_NOT_LIVE_TEXT: &str = "This PDF is signed or certified, so it can't be edited live. It opens without live editing.";
/// Signed and certified PDFs are read-only in live (owner, 2026-11-28).
pub const SIGNED_TEXT: &str = "Signed PDFs are read-only while others edit.";

/// The step kinds ([`Gate::Step`]): the short code the relay carries, which the other editors map
/// to their own words ("{name} is changing {what}…").
pub mod kind {
    /// Pages from another file, replaced pages, page templates.
    pub const PAGES: &str = "pages";
    /// The form: flatten, XFA, field pictures.
    pub const FORM: &str = "form";
    /// Attachments, custom stamps, 3D models, the initial view.
    pub const ATTACH: &str = "attach";
    /// Accessibility tags.
    pub const ACCESS: &str = "access";
    /// Document and field scripts.
    pub const SCRIPTS: &str = "scripts";
    /// Applying redactions (what it removes is purged).
    pub const REDACT: &str = "redact";
    /// Sanitize, remove hidden information, PDF/A, protection (what it removes is purged).
    pub const SECURITY: &str = "security";
    /// Anything else.
    pub const DOCUMENT: &str = "document";
}

/// The gate's answer for one edit.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Gate {
    /// Runs as usual; the observer reports it.
    Free,
    /// Page content: run it with [`crate::PdfLive::run_content`], under its pages' locks.
    Ordered,
    /// A whole-document step: run it with [`crate::PdfLive::run_step`]. `kind` is a [`kind`] code.
    Step { kind: &'static str },
    /// Not now, with the reason (a signed file, a room that takes no steps).
    Refused(String),
}

/// The step kind of an edit the engine never runs lock-free or under page locks.
fn refusal_kind(r: LiveRefusal) -> &'static str {
    match r {
        LiveRefusal::WholeFile => kind::SECURITY,
        LiveRefusal::Redaction => kind::REDACT,
        LiveRefusal::FlattenFields | LiveRefusal::Xfa => kind::FORM,
        LiveRefusal::Tags => kind::ACCESS,
        LiveRefusal::Scripts => kind::SCRIPTS,
        LiveRefusal::Templates => kind::PAGES,
        _ => kind::DOCUMENT,
    }
}

/// How `edit` runs while live.
#[must_use]
pub fn gate(edit: &Edit) -> Gate {
    match live_scope(edit) {
        LiveClass::Refused(r) => return Gate::Step { kind: refusal_kind(r) },
        LiveClass::Ordered { .. } => return Gate::Ordered,
        _ => {}
    }
    match edit {
        Edit::Batch { edits, .. } => {
            let parts: Vec<Gate> = edits.iter().map(gate).collect();
            if parts.iter().any(|g| matches!(g, Gate::Step { .. })) {
                return parts.into_iter().find(|g| matches!(g, Gate::Step { .. })).unwrap_or(Gate::Step { kind: kind::DOCUMENT });
            }
            parts.into_iter().find(|g| *g != Gate::Free).unwrap_or(Gate::Free)
        }
        // New page content of its own: the whole document travels.
        Edit::InsertPagesFrom { .. } | Edit::ReplacePages { .. } | Edit::SpawnTemplate { .. } => Gate::Step { kind: kind::PAGES },
        Edit::SetFieldImage { .. } | Edit::SetFieldImageTarget { .. } => Gate::Step { kind: kind::FORM },
        // Bytes the keyed replica does not carry (attachments, pictures, 3D models), and the
        // initial view, which is not in the schema.
        Edit::AddAttachment { .. }
        | Edit::DeleteAttachment { .. }
        | Edit::EditAttachmentDescription { .. }
        | Edit::AddCustomStamp { .. }
        | Edit::AddModel3d { .. }
        | Edit::SetInitialView(_) => Gate::Step { kind: kind::ATTACH },
        _ => Gate::Free,
    }
}

/// Whether a step of `kind` removes things for good (a redaction, a sanitize): what it removes is
/// purged, and the saved file is rewritten whole from then on.
#[must_use]
pub fn purges(kind: &str) -> bool {
    kind == kind::REDACT || kind == kind::SECURITY
}

/// Whether `edit` changes the file's password protection: a final step ([`crate::docstep`]).
#[must_use]
pub fn is_final(edit: &Edit) -> bool {
    match edit {
        Edit::Protect(_) | Edit::RemoveProtection => true,
        Edit::Batch { edits, .. } => edits.iter().any(is_final),
        _ => false,
    }
}

/// Whether any part of `edit` removes things for good (a redaction, a whole-file transform):
/// such a step purges and makes the saved file be written whole, whatever its kind says.
#[must_use]
pub fn purges_edit(edit: &Edit) -> bool {
    match edit {
        Edit::Batch { edits, .. } => edits.iter().any(purges_edit),
        e => matches!(live_scope(e), LiveClass::Refused(LiveRefusal::Redaction | LiveRefusal::WholeFile)),
    }
}

/// What a whole-document edit removes for good among what was already deleted (review N1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PurgeScope {
    /// Deleted comments (Sanitize, Remove hidden ▸ Comments).
    pub annots: bool,
    /// Deleted form fields (Sanitize, Remove hidden ▸ Form fields).
    pub fields: bool,
    /// Apply redactions: deleted comments on the pages it changed, deleted pages with marks.
    pub redact: bool,
}

impl PurgeScope {
    /// Whether the edit removes content for good at all (then it purges and is not undone).
    #[must_use]
    pub fn any(self) -> bool {
        self.annots || self.fields || self.redact
    }
}

/// The [`PurgeScope`] of `edit`. PDF/A, Remove standard identification and the other Remove
/// hidden categories purge nothing (their file is still written whole).
#[must_use]
pub fn purge_scope(edit: &Edit) -> PurgeScope {
    use pdfcraft_engine::Hidden;
    match edit {
        Edit::Sanitize => PurgeScope { annots: true, fields: true, redact: false },
        Edit::RemoveHidden { which } => {
            PurgeScope { annots: which.contains(&Hidden::Comments), fields: which.contains(&Hidden::FormFields), redact: false }
        }
        Edit::ApplyRedactions { .. } => PurgeScope { annots: false, fields: false, redact: true },
        Edit::Batch { edits, .. } => edits.iter().map(purge_scope).fold(PurgeScope::default(), |a, b| PurgeScope {
            annots: a.annots || b.annots,
            fields: a.fields || b.fields,
            redact: a.redact || b.redact,
        }),
        _ => PurgeScope::default(),
    }
}
