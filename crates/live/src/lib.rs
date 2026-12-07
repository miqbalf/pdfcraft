//! PdfCraft live co-editing (layer 7, no egui): the core of PL1 §1.
//!
//! One yrs document per room holds the pinned base file's keyed state (pages, annotations, field
//! values, form design, bookmarks and document information) and what peers changed since. Page
//! content never goes in it: a page's content is `"base"` (as in the pinned file), `"blank"` (a
//! page inserted live), `{"dup": <page id>}` (a duplicate) or a content package
//! `{rev, sha256, size, inline?}` ([`content`], lane PO).
//!
//! - [`schema`]: the roots and keys, [`schema()`], the size limits, id minting.
//! - [`read`]: an object graph as a [`Snapshot`] (the seed, and both sides of a local edit).
//! - [`land`]: a [`Snapshot`] into an object graph, with tombstones hidden (the remote side, the
//!   resync and the worker's save).
//! - [`doc`]: [`PdfDoc`], the `craft-collab` replica.
//! - [`gate`]: how each edit runs while live (free, under page locks, or as a step).
//! - [`docstep`]: whole-document steps: the room moves to a new base file (lane P1).
//! - [`undo`], [`tomb`], [`presence`]: per-user undo, Restore and its notices, carets.
//! - [`content`], [`blob`]: page content edits under page locks, packages inline or as blobs,
//!   content undo (lane PO).
//! - [`PdfLive`]: the session a host (web, desktop) drives.
//! - [`desktop`]: the desktop window's `--live-session` (session file, watch, fallback, hub).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unimplemented, clippy::todo, clippy::unreachable)]
#![forbid(unsafe_code)]

mod app;
pub mod blob;
pub mod content;
pub mod desktop;
pub mod doc;
pub mod docstep;
pub mod gate;
pub mod kind;
pub mod land;
mod local;
pub mod outline;
pub mod presence;
pub mod read;
pub mod schema;
pub mod session;
pub mod tomb;
pub mod undo;

pub use blob::{BlobClient, BlobDone, BlobError, BlobRoutes, MemBlobClient, MemBlobs};
pub use content::{Editing, Package, PageContent, install_packages};
pub use doc::{PdfChange, PdfDoc, Write};
pub use docstep::{BaseValue, StepLine, base_of, what_key};
pub use gate::{CONTENT_IN_PO_TEXT, Gate, NOT_SHARED_TEXT, SIGNED_TEXT, gate};
pub use kind::{Pdf, PdfCaret, PdfEdit, PdfPos};
pub use land::{Landing, Refs, land, land_all};
pub use presence::Presence;
pub use read::{read_roots, snapshot};
pub use schema::{Entry, MAX_SEED_BYTES, Root, RootName, Snapshot, UPDATE_BUDGET, WIRE_LIMIT, schema};
pub use session::{Access, EDIT_TOO_LARGE_TEXT, LiveFail, LiveStatus, PdfLive, Peer};
pub use tomb::{Notice, RESTORE_LABEL, Tomb};
pub use undo::UNDO_SKIPPED_TEXT;
