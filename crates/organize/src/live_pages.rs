//! Page identity and page structure for live co-editing (PL1 design §1, "How page operations
//! merge"): every page has a stable [`PageId`], the replica holds a [`PageState`] per page, and
//! [`apply_pages`] rebuilds the page tree from the replica.
//!
//! Ids: a page made live carries `/PCLiveId` (lowercase hex of `(space << 32) | n`); any other
//! page is known by its object reference, `o<n>.<g>`. `/PCLiveId` is honoured only in the hex
//! form and only for the first page in tree order that carries it: a page copied by a tool that
//! does not know about live ids keeps the copied value, and falls back to its own reference.
//!
//! Order: a live page list is sorted by `(pos, id)`, `pos` being a fractional key
//! ([`crate::live_order`]). Tombstoned pages leave the page tree but stay in the document as
//! objects, so a Restore needs no bytes. Before the tree is rebuilt, inheritable attributes are
//! pushed down onto every page that leaves its parent, tombstoned ones included.
//!
//! Everything a peer sends is untrusted: [`apply_pages`] checks the whole state before it changes
//! anything, and works on a copy that it keeps only on success.

use std::collections::{HashMap, HashSet};

use pdfcraft_cos::{Dict, Document, ObjRef, Object, PdfString};

use crate::labels::{LabelRange, LabelStyle, page_label_ranges, set_page_label_ranges};
use crate::transition::{TRANSITION_DIRECTIONS, TRANSITION_STYLES, Transition, TransitionSpec, trans_dict};
use crate::{INHERITABLE, OrganizeError, import_pages, rebuild, resolved_rotation, walk};

/// The page dictionary key that holds a live page id.
pub const LIVE_ID_KEY: &[u8] = b"PCLiveId";
/// The most pages a live state may list.
pub const MAX_LIVE_PAGES: usize = 100_000;
/// The longest `pos` accepted, in bytes. DeckCraft measured 256 after 1,000 inserts at one spot.
pub const MAX_POS_LEN: usize = 4096;
/// The prefix of an annotation's live id in `/NM` (PdfCraft live design).
pub const ANNOT_LIVE_PREFIX: &str = "craft-live:";
/// The longest hex live id: 16 digits hold `(space << 32) | n`.
const MAX_HEX_ID: usize = 16;
/// The largest coordinate a box may have, in default user-space units.
const MAX_COORD: f64 = 1.0e7;
/// How deep a field chain is followed (as deep as a copy goes).
const MAX_FIELD_DEPTH: usize = 256;
/// The default media box (US Letter) of a page that states none, as `page_boxes` uses.
const LETTER: [f64; 4] = [0.0, 0.0, 612.0, 792.0];

/// A page's live id: `o<n>.<g>` (its object reference) or 1–16 lowercase hex digits.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PageId(String);

impl PageId {
    /// The id of a page known by its object reference.
    pub fn from_ref(r: ObjRef) -> Self {
        Self(format!("o{}.{}", r.num, r.generation))
    }

    /// A live id: `(space << 32) | n` in lowercase hex.
    pub fn live(space: u32, n: u32) -> Self {
        Self(format!("{:x}", (u64::from(space) << 32) | u64::from(n)))
    }

    /// Parse an id from a peer or a file; `None` for anything that is not one of the two forms.
    pub fn parse(s: &str) -> Option<Self> {
        (Self::parse_ref(s).is_some() || is_hex_id(s)).then(|| Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The object reference an `o<n>.<g>` id names; `None` for a live (hex) id.
    pub fn obj_ref(&self) -> Option<ObjRef> {
        Self::parse_ref(&self.0)
    }

    /// True for a hex live id, the form `/PCLiveId` holds.
    pub fn is_live(&self) -> bool {
        is_hex_id(&self.0)
    }

    fn parse_ref(s: &str) -> Option<ObjRef> {
        let (n, g) = s.strip_prefix('o')?.split_once('.')?;
        let digits = |x: &str| !x.is_empty() && x.len() <= 10 && x.bytes().all(|b| b.is_ascii_digit()) && (x == "0" || !x.starts_with('0'));
        if !digits(n) || !digits(g) {
            return None;
        }
        let r = ObjRef::new(n.parse().ok()?, g.parse().ok()?);
        (r.num > 0).then_some(r)
    }
}

impl std::fmt::Display for PageId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn is_hex_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_HEX_ID && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The page boxes a live page carries (ISO 32000-2 §14.11.2), each as `[xmin, ymin, xmax, ymax]`.
/// `media` is the effective (inherited) media box; `crop` the page's own or inherited crop box;
/// the others the page's own. `None` is "not set": the box defaults to its parent box.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Boxes {
    pub media: [f64; 4],
    pub crop: Option<[f64; 4]>,
    pub bleed: Option<[f64; 4]>,
    pub trim: Option<[f64; 4]>,
    pub art: Option<[f64; 4]>,
}

/// A page-label range that starts on this page (`/PageLabels`, §12.4.2): the page and those
/// after it, up to the next page that starts one, are labelled `prefix` + a number in `style`
/// counting from `first`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageLabelStart {
    pub style: LabelStyle,
    pub prefix: String,
    pub first: u32,
}

/// One page of the live replica.
#[derive(Clone, Debug, PartialEq)]
pub struct PageState {
    pub id: PageId,
    /// Fractional order key; the page list sorts by `(pos, id)`.
    pub pos: String,
    /// Tombstone: the page is out of the page tree, and Restore clears it.
    pub del: bool,
    /// Clockwise rotation, a multiple of 90 in `0..360`.
    pub rotate: i64,
    pub boxes: Boxes,
    pub label: Option<PageLabelStart>,
    /// The page's transition and display time; `None` when it has neither.
    pub transition: Option<TransitionSpec>,
}

/// Makes the page object for an id the document does not have yet (a live insert): a blank page,
/// or a content package (lane PK) installed through this trait. The page is returned unlinked;
/// [`apply_pages`] links it into the tree and sets its id, rotation, boxes, label and transition.
pub trait PageSource {
    fn create(&self, doc: &mut Document, state: &PageState) -> Result<ObjRef, OrganizeError>;
}

/// A [`PageSource`] of blank pages the size of the state's media box.
#[derive(Clone, Copy, Debug, Default)]
pub struct BlankPages;

impl PageSource for BlankPages {
    fn create(&self, doc: &mut Document, state: &PageState) -> Result<ObjRef, OrganizeError> {
        let mut page = Dict::new();
        page.set(b"Type".to_vec(), Object::name("Page"));
        page.set(b"MediaBox".to_vec(), rect_object(state.boxes.media));
        page.set(b"Resources".to_vec(), Object::Dict(Dict::new()));
        Ok(doc.add(page))
    }
}

/// A [`PageSource`] that refuses every new page: for callers that only reorder, delete and
/// restore.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoNewPages;

impl PageSource for NoNewPages {
    fn create(&self, _doc: &mut Document, state: &PageState) -> Result<ObjRef, OrganizeError> {
        Err(OrganizeError::Invalid(format!("page {} is not in the document", state.id)))
    }
}

/// The hex live id a page dictionary holds, if it holds a valid one.
fn stored_live_id(doc: &Document, page: &Dict) -> Option<PageId> {
    let v = doc.resolve(page.get(LIVE_ID_KEY)?);
    let s = match &*v {
        Object::String(s) => String::from_utf8(s.bytes.clone()).ok()?,
        Object::Name(n) => String::from_utf8(n.clone()).ok()?,
        _ => return None,
    };
    is_hex_id(&s).then_some(PageId(s))
}

/// The leaf pages in tree order with their inherited attributes and their ids, each hex id given
/// to the first page that carries it.
fn tree_ids(doc: &Document) -> Result<Vec<(ObjRef, Dict, PageId)>, OrganizeError> {
    let mut claimed = HashSet::new();
    Ok(walk(doc)?
        .into_iter()
        .map(|(r, inherited)| {
            let stored = doc.get(r).as_dict().and_then(|d| stored_live_id(doc, d)).filter(|id| claimed.insert(id.clone()));
            (r, inherited, stored.unwrap_or_else(|| PageId::from_ref(r)))
        })
        .collect())
}

/// The id of `page`: its `/PCLiveId`, else `o<n>.<g>` (also when an earlier page in the tree
/// claims the same `/PCLiveId`).
pub fn page_id(doc: &Document, page: ObjRef) -> Result<PageId, OrganizeError> {
    if let Some((_, _, id)) = tree_ids(doc)?.into_iter().find(|(r, _, _)| *r == page) {
        return Ok(id);
    }
    let obj = doc.get(page);
    let d = obj.as_dict().filter(|d| is_page(d)).ok_or_else(|| OrganizeError::Invalid(format!("object {} is not a page", page.num)))?;
    Ok(stored_live_id(doc, d).unwrap_or_else(|| PageId::from_ref(page)))
}

/// Give `page` the live id `id` (written as `/PCLiveId`). Only hex ids are stored: an `o<n>.<g>`
/// id is the page's reference already.
pub fn set_page_live_id(doc: &mut Document, page: ObjRef, id: &PageId) -> Result<(), OrganizeError> {
    if !id.is_live() {
        return Err(OrganizeError::Invalid(format!("{id} is not a live page id")));
    }
    if !doc.get(page).as_dict().is_some_and(is_page) {
        return Err(OrganizeError::Invalid(format!("object {} is not a page", page.num)));
    }
    let value = Object::String(PdfString::text(id.as_str()));
    if doc.get(page).as_dict().and_then(|d| d.get(LIVE_ID_KEY)) == Some(&value) {
        return Ok(());
    }
    doc.update_dict(page, |d| d.set(LIVE_ID_KEY.to_vec(), value))?;
    Ok(())
}

fn is_page(d: &Dict) -> bool {
    d.name(b"Type") == Some(b"Page") || (d.name(b"Type").is_none() && !d.contains(b"Kids") && d.contains(b"Parent"))
}

/// The page with id `id`, in the page tree or out of it (a tombstoned page, or one created this
/// session and not linked yet).
pub fn page_by_id(doc: &Document, id: &PageId) -> Option<ObjRef> {
    let tree = tree_ids(doc).ok()?;
    resolve_ids(doc, &tree, std::slice::from_ref(id)).ok()?.remove(id)
}

/// Resolve `ids` to page objects: the tree first, then `o<n>.<g>` references, then one scan of
/// the document for out-of-tree pages with a matching `/PCLiveId`.
fn resolve_ids(doc: &Document, tree: &[(ObjRef, Dict, PageId)], ids: &[PageId]) -> Result<HashMap<PageId, ObjRef>, OrganizeError> {
    let in_tree: HashMap<&PageId, ObjRef> = tree.iter().map(|(r, _, id)| (id, *r)).collect();
    let tree_refs: HashSet<ObjRef> = tree.iter().map(|(r, _, _)| *r).collect();
    let mut found = HashMap::new();
    let mut scan_for: HashSet<&PageId> = HashSet::new();
    for id in ids {
        if let Some(r) = in_tree.get(id) {
            found.insert(id.clone(), *r);
        } else if let Some(r) = id.obj_ref() {
            // A tree page is known by its tree id; an out-of-tree page by its reference only when
            // it carries no live id of its own.
            let obj = doc.get(r);
            if !tree_refs.contains(&r) && obj.as_dict().is_some_and(|d| is_page(d) && stored_live_id(doc, d).is_none()) {
                found.insert(id.clone(), r);
            }
        } else {
            scan_for.insert(id);
        }
    }
    if !scan_for.is_empty() {
        for (r, obj) in doc.scan_objects() {
            let Some(d) = obj.as_dict().filter(|d| is_page(d)) else { continue };
            if tree_refs.contains(&r) {
                continue;
            }
            if let Some(id) = stored_live_id(doc, d).filter(|id| scan_for.remove(id)) {
                found.insert(id, r);
                if scan_for.is_empty() {
                    break;
                }
            }
        }
    }
    Ok(found)
}

/// The live state of every page in the tree, in order, with `pos` seeded over the current order
/// (DeckCraft's `seed_keys`).
pub fn read_pages(doc: &Document) -> Result<Vec<PageState>, OrganizeError> {
    let tree = tree_ids(doc)?;
    let keys = crate::live_order::seed_keys(tree.len());
    let ranges = page_label_ranges(doc);
    let mut out = Vec::with_capacity(tree.len());
    for (i, ((r, inherited, id), pos)) in tree.iter().zip(keys).enumerate() {
        let obj = doc.get(*r);
        let own = obj.as_dict().cloned().unwrap_or_default();
        let label = ranges.iter().find(|l| l.start == i).map(|l| PageLabelStart { style: l.style, prefix: l.prefix.clone(), first: l.first });
        out.push(PageState {
            id: id.clone(),
            pos,
            del: false,
            rotate: effective_rotation(doc, &own, inherited),
            boxes: read_boxes(doc, &own, inherited),
            label,
            transition: read_transition(doc, &own),
        });
    }
    Ok(out)
}

fn effective_rotation(doc: &Document, own: &Dict, inherited: &Dict) -> i64 {
    let attrs = if own.contains(b"Rotate") { own } else { inherited };
    resolved_rotation(doc, attrs).rem_euclid(360)
}

/// `[xmin, ymin, xmax, ymax]` of a 4-number rectangle with finite coordinates and some area.
fn rect(doc: &Document, o: Option<&Object>) -> Option<[f64; 4]> {
    let o = doc.resolve(o?);
    let v: Vec<f64> = o.as_array()?.iter().filter_map(|x| doc.resolve(x).as_f64()).collect();
    let [a, b, c, d] = v.as_slice() else { return None };
    let r = [a.min(*c), b.min(*d), a.max(*c), b.max(*d)];
    (r.iter().all(|x| x.is_finite()) && r[2] > r[0] && r[3] > r[1]).then_some(r)
}

fn rect_object(r: [f64; 4]) -> Object {
    Object::Array(r.iter().map(|x| Object::Real(*x)).collect())
}

fn read_boxes(doc: &Document, own: &Dict, inherited: &Dict) -> Boxes {
    let either = |k: &[u8]| rect(doc, own.get(k).or_else(|| inherited.get(k)));
    Boxes {
        media: either(b"MediaBox").unwrap_or(LETTER),
        crop: either(b"CropBox"),
        bleed: rect(doc, own.get(b"BleedBox")),
        trim: rect(doc, own.get(b"TrimBox")),
        art: rect(doc, own.get(b"ArtBox")),
    }
}

fn read_transition(doc: &Document, own: &Dict) -> Option<TransitionSpec> {
    let display = own.get(b"Dur").and_then(|v| doc.resolve(v).as_f64()).filter(|s| s.is_finite()).map(|s| s as f32);
    let trans = own.get(b"Trans").map(|t| doc.resolve(t)).and_then(|t| t.as_dict().cloned());
    let transition = trans.map(|t| {
        let num = |k: &[u8]| t.get(k).and_then(|v| doc.resolve(v).as_f64()).filter(|x| x.is_finite());
        let name = |k: &[u8]| t.name(k).map(<[u8]>::to_vec);
        let style = name(b"S").map(|s| String::from_utf8_lossy(&s).into_owned()).unwrap_or_else(|| "R".into());
        let direction = match t.get(b"Di").map(|v| doc.resolve(v)).as_deref() {
            Some(Object::Name(n)) if n.as_slice() == b"None" => None,
            Some(v) => Some(v.as_int().and_then(|d| u16::try_from(d).ok()).unwrap_or(0)),
            None => Some(0),
        };
        Transition {
            style,
            duration: num(b"D").map_or(1.0, |d| d as f32),
            horizontal: name(b"Dm").as_deref() != Some(b"V"),
            inward: name(b"M").as_deref() != Some(b"O"),
            direction,
            scale: num(b"SS").map_or(1.0, |s| s as f32),
            opaque: t.get(b"B").is_some_and(|b| matches!(*doc.resolve(b), Object::Bool(true))),
        }
    });
    (transition.is_some() || display.is_some()).then_some(TransitionSpec { transition, display })
}

fn invalid(m: impl Into<String>) -> OrganizeError {
    OrganizeError::Invalid(m.into())
}

/// Check a peer's state before anything changes: unique ids, a bounded list, usable `pos` keys,
/// quarter-turn rotations, finite boxes with area, and label and transition values the writers
/// accept.
fn check_states(states: &[PageState]) -> Result<(), OrganizeError> {
    if states.len() > MAX_LIVE_PAGES {
        return Err(invalid(format!("a live document has at most {MAX_LIVE_PAGES} pages")));
    }
    let mut ids = HashSet::with_capacity(states.len());
    for s in states {
        if PageId::parse(s.id.as_str()).is_none() {
            return Err(invalid("a page id is not valid"));
        }
        if !ids.insert(&s.id) {
            return Err(invalid(format!("page {} is listed twice", s.id)));
        }
        if s.pos.is_empty() || s.pos.len() > MAX_POS_LEN {
            return Err(invalid(format!("page {} has no usable position", s.id)));
        }
        if s.rotate % 90 != 0 {
            return Err(invalid("rotation must be a multiple of 90 degrees"));
        }
        let b = &s.boxes;
        for r in [Some(b.media), b.crop, b.bleed, b.trim, b.art].into_iter().flatten() {
            if !(r.iter().all(|x| x.is_finite() && x.abs() <= MAX_COORD) && r[2] > r[0] && r[3] > r[1]) {
                return Err(invalid(format!("page {} has a box without area", s.id)));
            }
        }
        if let Some(l) = &s.label
            && (l.first == 0 || l.prefix.len() > pdfcraft_cos::page_labels::MAX_PREFIX_BYTES)
        {
            return Err(invalid(format!("page {} has a label that can't be written", s.id)));
        }
    }
    if !states.iter().any(|s| !s.del) {
        return Err(OrganizeError::WouldRemoveAllPages);
    }
    Ok(())
}

/// A transition value the writer accepts (as `set_transition` checks it).
fn check_transition(spec: &TransitionSpec) -> Result<(), OrganizeError> {
    if let Some(t) = &spec.transition {
        let ok = TRANSITION_STYLES.contains(&t.style.as_str())
            && t.duration.is_finite()
            && t.duration >= 0.0
            && t.direction.is_none_or(|d| TRANSITION_DIRECTIONS.contains(&d))
            && t.scale.is_finite()
            && t.scale > 0.0;
        if !ok {
            return Err(invalid("a page transition can't be written"));
        }
    }
    if spec.display.is_some_and(|s| !(s.is_finite() && s >= 0.0)) {
        return Err(invalid("the display time must be zero or more seconds"));
    }
    Ok(())
}

/// Rebuild the page tree from a live replica: the pages that are not tombstoned, in `(pos, id)`
/// order, each with the rotation, boxes, label and transition its state gives. Pages the
/// document lacks are made by `content`. Tombstoned pages, and tree pages the state does not
/// list, leave the tree but stay in the document, so a later state can restore them.
///
/// Applying the document's own state ([`read_pages`]) changes nothing. The state is checked
/// before anything changes, and an error leaves `doc` as it was.
pub fn apply_pages(doc: &mut Document, states: &[PageState], content: &dyn PageSource) -> Result<(), OrganizeError> {
    check_states(states)?;
    let mut work = doc.clone();
    apply_checked(&mut work, states, content)?;
    *doc = work;
    Ok(())
}

fn apply_checked(doc: &mut Document, states: &[PageState], content: &dyn PageSource) -> Result<(), OrganizeError> {
    let tree = tree_ids(doc)?;
    let mut live: Vec<&PageState> = states.iter().filter(|s| !s.del).collect();
    live.sort_by(|a, b| (&a.pos, &a.id).cmp(&(&b.pos, &b.id)));
    let ids: Vec<PageId> = live.iter().map(|s| s.id.clone()).collect();
    let mut found = resolve_ids(doc, &tree, &ids)?;
    for s in &live {
        if found.contains_key(&s.id) {
            continue;
        }
        if !s.id.is_live() {
            return Err(invalid(format!("page {} is not in the document", s.id)));
        }
        let r = content.create(doc, s)?;
        set_page_live_id(doc, r, &s.id)?;
        found.insert(s.id.clone(), r);
    }
    let order: Vec<ObjRef> = live.iter().filter_map(|s| found.get(&s.id).copied()).collect();
    if order.iter().collect::<HashSet<_>>().len() != order.len() {
        return Err(invalid("two page ids name the same page"));
    }
    let current: Vec<ObjRef> = tree.iter().map(|(r, _, _)| *r).collect();
    if order != current {
        relink(doc, &tree, &order)?;
    }
    let walked = walk(doc)?;
    for (s, (r, inherited)) in live.iter().zip(&walked) {
        set_attributes(doc, *r, inherited, s)?;
    }
    set_labels(doc, &live)
}

/// Push inheritable attributes down onto every page that leaves its parent (those leaving the
/// tree included, so a Restore finds them whole), then make `order` the tree's one flat level.
fn relink(doc: &mut Document, tree: &[(ObjRef, Dict, PageId)], order: &[ObjRef]) -> Result<(), OrganizeError> {
    let kept: HashSet<&ObjRef> = order.iter().collect();
    for (r, inherited, _) in tree.iter().filter(|(r, _, _)| !kept.contains(r)) {
        let own = doc.get(*r).as_dict().cloned().unwrap_or_default();
        let missing: Vec<&[u8]> = INHERITABLE.iter().copied().filter(|k| !own.contains(k) && inherited.contains(k)).collect();
        if missing.is_empty() {
            continue;
        }
        doc.update_dict(*r, |d| {
            for k in missing {
                if let Some(v) = inherited.get(k) {
                    d.set(k.to_vec(), v.clone());
                }
            }
        })?;
    }
    let inherited: HashMap<ObjRef, &Dict> = tree.iter().map(|(r, d, _)| (*r, d)).collect();
    let empty = Dict::new();
    let pairs: Vec<(ObjRef, Dict)> = order.iter().map(|r| (*r, inherited.get(r).copied().unwrap_or(&empty).clone())).collect();
    // A page that was out of the tree points at its old parent; rebuild points it at the root.
    rebuild(doc, &pairs)
}

/// Write the state's rotation, boxes and transition onto a page in the tree, changing only what
/// differs from what the page shows now.
fn set_attributes(doc: &mut Document, page: ObjRef, inherited: &Dict, s: &PageState) -> Result<(), OrganizeError> {
    let own = doc.get(page).as_dict().cloned().unwrap_or_default();
    let mut edits: Vec<(&[u8], Option<Object>)> = Vec::new();
    let rotate = s.rotate.rem_euclid(360);
    if effective_rotation(doc, &own, inherited) != rotate {
        edits.push((b"Rotate", Some(Object::Int(rotate))));
    }
    let now = read_boxes(doc, &own, inherited);
    let want = s.boxes;
    if now.media != want.media {
        edits.push((b"MediaBox", Some(rect_object(want.media))));
    }
    if now.crop != want.crop {
        // An inherited crop box can't be removed from the page alone: the media box is the
        // default it would fall back to.
        let inherits = inherited.contains(b"CropBox");
        edits.push((b"CropBox", want.crop.or(inherits.then_some(want.media)).map(rect_object)));
    }
    for (key, now, want) in [(&b"BleedBox"[..], now.bleed, want.bleed), (b"TrimBox", now.trim, want.trim), (b"ArtBox", now.art, want.art)] {
        if now != want {
            edits.push((key, want.map(rect_object)));
        }
    }
    let transition = s.transition.clone().filter(|t| t.transition.is_some() || t.display.is_some());
    if read_transition(doc, &own) != transition {
        let spec = transition.unwrap_or(TransitionSpec { transition: None, display: None });
        check_transition(&spec)?;
        edits.push((b"Trans", spec.transition.as_ref().map(|t| Object::Dict(trans_dict(t)))));
        edits.push((b"Dur", spec.display.map(|d| Object::Real(f64::from(d)))));
    }
    if edits.is_empty() {
        return Ok(());
    }
    doc.update_dict(page, |d| {
        for (k, v) in edits {
            match v {
                Some(v) => d.set(k.to_vec(), v),
                None => {
                    d.remove(k);
                }
            }
        }
    })?;
    Ok(())
}

/// Rewrite `/PageLabels` from the label starts of the pages in their new order, when that differs
/// from what the document has (ranges past the last page are never shown, so they don't count).
fn set_labels(doc: &mut Document, live: &[&PageState]) -> Result<(), OrganizeError> {
    let want: Vec<LabelRange> = live
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.label.as_ref().map(|l| LabelRange { start: i, style: l.style, prefix: l.prefix.clone(), first: l.first }))
        .collect();
    let now: Vec<LabelRange> = page_label_ranges(doc).into_iter().filter(|r| r.start < live.len()).collect();
    if now == want {
        return Ok(());
    }
    set_page_label_ranges(doc, &want)
}

/// What [`duplicate_with_ids`] made.
#[derive(Clone, Debug, PartialEq)]
pub struct Duplicated {
    /// The new page, in the tree right after its source.
    pub page: ObjRef,
    /// Each copied annotation's id → its copy's id (`craft-live:<minted>`, also written to the
    /// copy's `/NM`). An annotation's id is its `/NM` when that is a live id, else `o<n>.<g>`.
    pub annots: Vec<(String, String)>,
    /// Each copied form field (a widget's field, up to the top one) → its copy, with the live id
    /// minted for the copy. Nothing is written for it: the fields layer stores field ids.
    pub fields: Vec<FieldCopy>,
}

/// One form field copied by [`duplicate_with_ids`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldCopy {
    pub old: ObjRef,
    pub new: ObjRef,
    pub id: String,
}

fn annot_id(doc: &Document, entry: &Object) -> Option<String> {
    let nm = doc.resolve(entry).as_dict().and_then(|d| d.get(b"NM").map(|n| doc.resolve(n))).and_then(|n| n.as_string().map(|s| s.to_text()));
    match nm.filter(|n| n.strip_prefix(ANNOT_LIVE_PREFIX).is_some_and(is_hex_id)) {
        Some(n) => Some(n),
        None => entry.as_ref().map(|r| PageId::from_ref(r).0),
    }
}

/// Duplicate the page `source` (it must be in the tree) as a new page with id `new_id`, placed
/// right after it, as Duplicate does (resources are shared, fields keep their names). Every
/// copied annotation gets a new live id and every copied field a minted one, from `mint`, which
/// must give a fresh hex id (1–16 lowercase hex digits) per call.
pub fn duplicate_with_ids(
    doc: &mut Document,
    source: &PageId,
    new_id: &PageId,
    mint: &mut dyn FnMut() -> String,
) -> Result<Duplicated, OrganizeError> {
    if !new_id.is_live() {
        return Err(invalid(format!("{new_id} is not a live page id")));
    }
    let tree = tree_ids(doc)?;
    if tree.iter().any(|(_, _, id)| id == new_id) || page_by_id(doc, new_id).is_some() {
        return Err(invalid(format!("page {new_id} exists already")));
    }
    let index = tree.iter().position(|(_, _, id)| id == source).ok_or_else(|| invalid(format!("page {source} is not in the page tree")))?;
    let old_page = tree[index].0;
    let mut work = doc.clone();
    let src = work.clone();
    let new_page = import_pages(&mut work, &src, &[index], index + 1)?.into_iter().next().ok_or_else(|| invalid("the page was not copied"))?;
    set_page_live_id(&mut work, new_page, new_id)?;
    let list = |d: &Document, p: ObjRef| -> Vec<Object> {
        let obj = d.get(p);
        let annots = obj.as_dict().and_then(|x| x.get(b"Annots")).map(|a| d.resolve(a).as_array().cloned().unwrap_or_default());
        annots.unwrap_or_default().into_iter().filter(|a| matches!(a, Object::Ref(_) | Object::Dict(_))).collect()
    };
    let (old_annots, new_annots) = (list(doc, old_page), list(&work, new_page));
    if old_annots.len() != new_annots.len() {
        return Err(invalid("the copy's annotations don't match its source"));
    }
    let mut annots = Vec::new();
    let mut fields: Vec<FieldCopy> = Vec::new();
    for (old, new) in old_annots.iter().zip(&new_annots) {
        let Some(new_ref) = new.as_ref() else { continue };
        let minted = mint();
        if !is_hex_id(&minted) {
            return Err(invalid("the minted id is not a live id"));
        }
        let new_name = format!("{ANNOT_LIVE_PREFIX}{minted}");
        work.update_dict(new_ref, |d| d.set(b"NM".to_vec(), Object::String(PdfString::text(&new_name))))?;
        if let Some(old_id) = annot_id(doc, old) {
            annots.push((old_id, new_name));
        }
        pair_fields(doc, &work, old, new_ref, mint, &mut fields)?;
    }
    *doc = work;
    Ok(Duplicated { page: new_page, annots, fields })
}

/// Walk a widget's field chain in the source and in the copy together, pairing each field with its
/// copy. A widget that was its own field is split by the copy into a field and a widget, so the
/// source widget pairs with the copy's new parent field.
fn pair_fields(
    doc: &Document,
    work: &Document,
    old: &Object,
    new: ObjRef,
    mint: &mut dyn FnMut() -> String,
    out: &mut Vec<FieldCopy>,
) -> Result<(), OrganizeError> {
    let old_dict = doc.resolve(old);
    let Some(od) = old_dict.as_dict().filter(|d| d.name(b"Subtype") == Some(b"Widget")) else { return Ok(()) };
    let parent = |d: &Document, r: ObjRef| d.get(r).as_dict().and_then(|x| x.reference(b"Parent"));
    let mut o = od.reference(b"Parent").or_else(|| old.as_ref().filter(|_| od.contains(b"T")));
    let mut n = parent(work, new);
    let mut seen = HashSet::new();
    while let (Some(a), Some(b)) = (o, n) {
        if seen.len() >= MAX_FIELD_DEPTH || !seen.insert(a) {
            break;
        }
        if !out.iter().any(|f| f.old == a) {
            let id = mint();
            if !is_hex_id(&id) {
                return Err(invalid("the minted id is not a live id"));
            }
            out.push(FieldCopy { old: a, new: b, id });
        }
        o = parent(doc, a);
        n = parent(work, b);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
