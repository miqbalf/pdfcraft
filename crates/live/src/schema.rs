//! The `pdfcraft/1` yrs schema (PL1 §1): roots, keys, ids, the relay schema string and the size
//! limits.
//!
//! ```text
//! "pages"   YMap  page id -> YMap: "pos" order key, "del", "delBy", "rotate", "boxes"
//!                 {media, crop, bleed, trim, art}, "label" {style, prefix, first} | null,
//!                 "transition" {style, duration, horizontal, inward, direction, scale, opaque,
//!                 display} | null, "content" "base" | "blank" | {"dup": page id} | {rev, sha256,
//!                 size, inline?} (lane PO)
//! "annots"  YMap  annotation id -> YMap: "page" (a page id), "del", "delBy", "field" (widgets:
//!                 the field id), and one key per `AnnotProps` field; "contents" is a YText
//! "fields"  YMap  fully qualified field name -> YMap: "v" (a `FieldValue`)
//! "forms"   YMap  field id -> YMap: "del", "delBy", one key per `FieldProps` field, "tab" and
//!                 "calc" order keys (null: not in that order)
//! "outline" YMap  bookmark id -> YMap: "parent" ("" at the top), "pos", "del", "delBy", "title",
//!                 "style" {bold, italic}, "color", "open", "dest" {page, view} | null
//! "info"    YMap  document-information key -> YMap: "v" (text, null when removed)
//! "doc"     YMap  "base" -> YMap: "v" (the room's current base file, [`crate::docstep::BaseValue`];
//!                 absent: the pinned file). Written only by a whole-document step (lane P1).
//! ```
//!
//! Every value is JSON (`craft_collab::replica::to_any`). Entries are never removed: a deleted
//! page, annotation, field or bookmark is a tombstone (`del: true`, `delBy` the deleter's uid).
//! Ids: an object from the pinned base is `o<n>.<g>`; anything made live is `(space << 32) | n` in
//! lowercase hex, written to the file as `/PCLiveId` (pages, fields, bookmarks) or as `/NM`
//! `craft-live:<hex>` (annotations), the one format lanes PG, PB1 and PB2 share.

use std::collections::BTreeMap;

use serde_json::Value;

pub const PAGES: &str = "pages";
pub const ANNOTS: &str = "annots";
pub const FIELDS: &str = "fields";
pub const FORMS: &str = "forms";
pub const OUTLINE: &str = "outline";
pub const INFO: &str = "info";
pub const DOC: &str = "doc";
/// The `doc` entry naming the room's current base file.
pub const BASE: &str = "base";
/// A tombstone a whole-document step wrote for something it removed for good (a redaction, a
/// sanitize): never shown again, never restored.
pub const PURGED: &str = "purged";

pub const POS: &str = "pos";
pub const DEL: &str = "del";
pub const DEL_BY: &str = "delBy";
pub const ROTATE: &str = "rotate";
pub const BOXES: &str = "boxes";
pub const LABEL: &str = "label";
pub const TRANSITION: &str = "transition";
pub const CONTENT: &str = "content";
pub const PAGE: &str = "page";
pub const FIELD: &str = "field";
pub const CONTENTS: &str = "contents";
pub const VALUE: &str = "v";
pub const TAB: &str = "tab";
pub const CALC: &str = "calc";
pub const PARENT: &str = "parent";
pub const TITLE: &str = "title";
pub const STYLE: &str = "style";
pub const COLOR: &str = "color";
pub const OPEN: &str = "open";
pub const DEST: &str = "dest";

/// A page's content as in the pinned base file.
pub const CONTENT_BASE: &str = "base";
/// A blank page inserted live (made from its media box).
pub const CONTENT_BLANK: &str = "blank";
/// `{"dup": <page id>}`: a duplicate of that page's base content.
pub const CONTENT_DUP: &str = "dup";

/// The keys held as a YText (merged per character), by root.
pub fn is_text_key(root: RootName, key: &str) -> bool {
    root == RootName::Annots && key == CONTENTS
}

/// The order keys of each root, which a local edit writes as moves, never as plain values.
pub fn is_order_key(root: RootName, key: &str) -> bool {
    match root {
        RootName::Pages | RootName::Outline => key == POS,
        RootName::Forms => key == TAB || key == CALC,
        _ => false,
    }
}

/// Whether a root's entries are tombstoned (pages, annotations, form fields, bookmarks), rather
/// than cleared (values, information).
pub fn has_tombs(root: RootName) -> bool {
    matches!(root, RootName::Pages | RootName::Annots | RootName::Forms | RootName::Outline)
}

/// The largest seed a room takes, in encoded state bytes (DeckCraft ruling D9; annotation and
/// structure data only, no content bytes).
pub const MAX_SEED_BYTES: usize = 8 * 1024 * 1024;
/// The planned content of one local update at most (DeckCraft ruling D10).
pub const UPDATE_BUDGET: usize = 640 * 1024;
/// The relay's frame for one update (base64 inside its submit).
pub const FRAME: usize = 1024 * 1024;
/// What one update may fill on the wire: the frame less a margin.
pub const WIRE_LIMIT: usize = FRAME - FRAME / 16;

/// The compile-time `PDFCRAFT_LIVE_BUILD`, kept in the binary as a literal. With the id only in
/// [`schema`], an optimised build may fold a short id into immediate values, and the release
/// workflow, which greps the desktop binaries for the id, then refuses a correct build.
#[used]
static LIVE_BUILD: &str = match option_env!("PDFCRAFT_LIVE_BUILD") {
    Some(id) => id,
    None => "",
};

/// The relay's schema string for this build: `pdfcraft/1_<build>`. The family stays `pdfcraft/1`
/// although the `doc` root is new (lane P1). The relay pins a room to the whole string of its
/// first editor and refuses a join naming any other build, of this family too (collab-craft
/// 1c47c42); with `COLLABCRAFT_LIVE_BUILDS` set it also refuses a build that is not on that list,
/// even into an empty room. The refusal is code `schema` (its text starts "this page is out of
/// date"): the web page and the desktop window then stay read-only and never join or fall back
/// (`desktop::DeskEvent::NewerBuild`). `<build>` is the compile-time `PDFCRAFT_LIVE_BUILD` (ASCII
/// letters and digits, at most 40), else the crate version, so a room never mixes builds.
#[must_use]
pub fn schema() -> String {
    let build: String = std::hint::black_box(LIVE_BUILD).chars().filter(char::is_ascii_alphanumeric).take(40).collect();
    let build = if build.is_empty() { env!("CARGO_PKG_VERSION").to_owned() } else { build };
    format!("pdfcraft/1_{build}")
}

/// A live id: `(space << 32) | n` in lowercase hex.
#[must_use]
pub fn live_id(space: u32, n: u32) -> String {
    format!("{:x}", (u64::from(space) << 32) | u64::from(n))
}

/// Whether `s` is a live id (1 to 16 lowercase hex digits).
#[must_use]
pub fn is_live_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 16 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The longest id or key taken from a peer.
pub const MAX_ID_LEN: usize = 128;

/// One root of the document.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RootName {
    Pages,
    Annots,
    Fields,
    Forms,
    Outline,
    Info,
    Doc,
}

impl RootName {
    /// Every root, in the order the seed writes them.
    pub const ALL: [RootName; 7] =
        [RootName::Pages, RootName::Annots, RootName::Fields, RootName::Forms, RootName::Outline, RootName::Info, RootName::Doc];

    /// The root's name in the yrs document.
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            RootName::Pages => PAGES,
            RootName::Annots => ANNOTS,
            RootName::Fields => FIELDS,
            RootName::Forms => FORMS,
            RootName::Outline => OUTLINE,
            RootName::Info => INFO,
            RootName::Doc => DOC,
        }
    }

    #[must_use]
    pub fn of(key: &str) -> Option<RootName> {
        RootName::ALL.into_iter().find(|r| r.key() == key)
    }
}

/// One entry: key -> JSON value (a YText reads as its string).
pub type Entry = BTreeMap<String, Value>;
/// One root: id -> entry.
pub type Root = BTreeMap<String, Entry>;

/// The whole shared state as plain values: what the file holds ([`crate::read`]), what a replica
/// holds ([`crate::PdfDoc::snapshot`]), and what lands in a file ([`crate::land`]).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    pub pages: Root,
    pub annots: Root,
    pub fields: Root,
    pub forms: Root,
    pub outline: Root,
    pub info: Root,
    /// The room's base file ([`DOC`]); always empty when read from a file.
    pub doc: Root,
    /// Annotations of the file read could not take (too large, or not well formed), by id: left
    /// out of the roots. Empty in a replica's snapshot.
    pub unread: Vec<String>,
}

impl Snapshot {
    #[must_use]
    pub fn root(&self, r: RootName) -> &Root {
        match r {
            RootName::Pages => &self.pages,
            RootName::Annots => &self.annots,
            RootName::Fields => &self.fields,
            RootName::Forms => &self.forms,
            RootName::Outline => &self.outline,
            RootName::Info => &self.info,
            RootName::Doc => &self.doc,
        }
    }

    pub fn root_mut(&mut self, r: RootName) -> &mut Root {
        match r {
            RootName::Pages => &mut self.pages,
            RootName::Annots => &mut self.annots,
            RootName::Fields => &mut self.fields,
            RootName::Forms => &mut self.forms,
            RootName::Outline => &mut self.outline,
            RootName::Info => &mut self.info,
            RootName::Doc => &mut self.doc,
        }
    }

    /// Whether the entry `id` of `root` is a tombstone.
    #[must_use]
    pub fn is_deleted(&self, root: RootName, id: &str) -> bool {
        self.root(root).get(id).is_some_and(deleted)
    }

    /// The live page ids in page order: `(pos, id)`, tombstones left out.
    #[must_use]
    pub fn page_order(&self) -> Vec<String> {
        let mut live: Vec<(&str, &str)> =
            self.pages.iter().filter(|(_, e)| !deleted(e)).map(|(id, e)| (e.get(POS).and_then(Value::as_str).unwrap_or(""), id.as_str())).collect();
        live.sort_unstable();
        live.into_iter().map(|(_, id)| id.to_owned()).collect()
    }

    /// Every page id (tombstones too) in `(pos, id)` order, for page numbers in notices.
    #[must_use]
    pub fn all_pages_in_order(&self) -> Vec<String> {
        let mut all: Vec<(&str, &str)> = self.pages.iter().map(|(id, e)| (e.get(POS).and_then(Value::as_str).unwrap_or(""), id.as_str())).collect();
        all.sort_unstable();
        all.into_iter().map(|(_, id)| id.to_owned()).collect()
    }
}

/// Whether an entry is a tombstone. A purged entry ([`PURGED`]) is one for good, whatever `del`
/// says later.
#[must_use]
pub fn deleted(e: &Entry) -> bool {
    e.get(DEL).and_then(Value::as_bool).unwrap_or(false) || purged(e)
}

/// Whether a whole-document step removed this entry for good.
#[must_use]
pub fn purged(e: &Entry) -> bool {
    e.get(PURGED).and_then(Value::as_bool).unwrap_or(false)
}

/// Lowercase hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
