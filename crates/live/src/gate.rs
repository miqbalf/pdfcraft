//! What runs while live (PL1 §1), on top of the engine's [`live_scope`]: lock-free kinds run,
//! content edits wait for lane PO, and the rest is greyed out with its reason.

use pdfcraft_engine::{Edit, LiveClass, live_scope};

/// Page content (an ordered edit under a page lock) is not shared yet: lane PO replaces this.
pub const CONTENT_IN_PO_TEXT: &str = "Page content can't be edited while others edit yet.";
/// A lock-free kind whose bytes (attachments, pictures, imported pages) are not shared yet.
pub const NOT_SHARED_TEXT: &str = "This change isn't shared while others edit yet.";
/// Signed and certified PDFs are read-only in live (owner, 2026-11-28).
pub const SIGNED_TEXT: &str = "Signed PDFs are read-only while others edit.";

/// The gate's answer for one edit.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Gate {
    /// Runs as usual; the observer reports it.
    Free,
    /// Greyed out, with the reason as the tooltip.
    Refused(String),
}

/// How `edit` runs while live.
#[must_use]
pub fn gate(edit: &Edit) -> Gate {
    match live_scope(edit) {
        LiveClass::Refused(r) => return Gate::Refused(r.text().to_owned()),
        LiveClass::Ordered { .. } => return Gate::Refused(CONTENT_IN_PO_TEXT.to_owned()),
        _ => {}
    }
    match edit {
        Edit::Batch { edits, .. } => edits.iter().map(gate).find(|g| *g != Gate::Free).unwrap_or(Gate::Free),
        // New page content: a content package each (lane PO).
        Edit::InsertPagesFrom { .. } | Edit::ReplacePages { .. } | Edit::SpawnTemplate { .. } => Gate::Refused(CONTENT_IN_PO_TEXT.to_owned()),
        // Bytes the replica does not carry yet (attachments, pictures, 3D models), and the
        // initial view, which is not in the schema.
        Edit::AddAttachment { .. }
        | Edit::DeleteAttachment { .. }
        | Edit::EditAttachmentDescription { .. }
        | Edit::AddCustomStamp { .. }
        | Edit::AddModel3d { .. }
        | Edit::SetFieldImage { .. }
        | Edit::SetFieldImageTarget { .. }
        | Edit::SetInitialView(_) => Gate::Refused(NOT_SHARED_TEXT.to_owned()),
        _ => Gate::Free,
    }
}
