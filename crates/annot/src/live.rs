//! Annotations by stable id, for live co-editing (PL1 §1 "Annotations"; the PdfCraft live design,
//! "Annotation ids" and "Engine hooks" item 4).
//!
//! - [`AnnotId`]: `o<n>.<g>` (the object from the file), `p<n>.<g>#<i>` (a direct dictionary
//!   in the `/Annots` of page `n g R` at index `i`), or a live id in hex, which is also written
//!   to `/NM` as `craft-live:<hex>` ([`set_live_id`]) so a reopened file maps back to it.
//! - [`AnnotProps`]: everything live shares about one annotation, peer-independent and bounded.
//!   [`props`] reads it, [`upsert`] writes it (equal props change nothing), [`remove`] takes an
//!   annotation and its pop-up off its page.
//!
//! Everything here takes peer input: nothing panics, and sizes are capped ([`AnnotProps::check`]).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use sha2::{Digest, Sha256};

use super::create::num_array;
use super::draw::{can_draw, draw_appearance};
use super::info::{final_ref, is_comment_subtype, own_popup};
use super::lookup::{annots, change_annots, page_refs};
use super::types::{FLAG_NO_ROTATE, FLAG_NO_ZOOM, FLAG_PRINT};
use super::{AnnotError, Dict, Document, ObjRef, Object, PdfString};
use val::{Budget, from_obj, to_obj, within};

mod val;

pub use val::Val;

#[cfg(test)]
mod tests;

/// The `/NM` prefix of a live id.
pub const LIVE_NM_PREFIX: &str = "craft-live:";

/// Numbers one annotation's geometry may hold in all (quad points, ink, vertices): a 10^6-point
/// ink path is refused.
pub const MAX_NUMBERS: usize = 200_000;
/// Ink strokes one annotation may hold.
pub const MAX_STROKES: usize = 4_096;
/// Bytes of one text value (contents, author, …).
pub const MAX_TEXT_BYTES: usize = 256 << 10;
/// Nesting of one [`Val`].
pub const MAX_VAL_DEPTH: usize = 8;
/// Values in all of one annotation's `look`, and again in its `keep`.
pub const MAX_VAL_NODES: usize = 4_096;
/// Bytes of strings and names in all of one annotation's `look`, and again in its `keep`.
pub const MAX_VAL_BYTES: usize = 64 << 10;
/// Bytes of one props JSON ([`AnnotProps::from_json`]).
pub const MAX_JSON_BYTES: usize = 8 << 20;
/// How far from the origin a coordinate may be.
pub const MAX_COORD: f64 = 1.0e7;

/// A stable annotation id. As a string: `o<n>.<g>`, `p<n>.<g>#<i>`, or the live id in lowercase hex.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum AnnotId {
    /// Made live: `(space << 32) | n`.
    Live(u64),
    /// The annotation object from the file.
    Obj(ObjRef),
    /// A direct dictionary: entry `index` of the `/Annots` of `page`.
    Direct { page: ObjRef, index: usize },
}

/// `o<n>.<g>` for an object reference.
pub fn obj_id(r: ObjRef) -> String {
    format!("o{}.{}", r.num, r.generation)
}

fn parse_ref(s: &str) -> Option<ObjRef> {
    let (n, g) = s.split_once('.')?;
    let all_digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    (all_digits(n) && all_digits(g)).then_some(())?;
    Some(ObjRef::new(n.parse().ok()?, g.parse().ok()?))
}

fn parse_live(s: &str) -> Option<u64> {
    let ok = (1..=16).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    ok.then(|| u64::from_str_radix(s, 16).ok()).flatten()
}

impl std::fmt::Display for AnnotId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AnnotId::Live(n) => write!(f, "{n:x}"),
            AnnotId::Obj(r) => f.write_str(&obj_id(*r)),
            AnnotId::Direct { page, index } => write!(f, "p{}.{}#{index}", page.num, page.generation),
        }
    }
}

impl std::str::FromStr for AnnotId {
    type Err = AnnotError;

    fn from_str(s: &str) -> Result<Self, AnnotError> {
        let bad = || AnnotError::Invalid("not an annotation id".into());
        if s.len() > 48 {
            return Err(bad());
        }
        if let Some(rest) = s.strip_prefix('o') {
            return parse_ref(rest).map(AnnotId::Obj).ok_or_else(bad);
        }
        if let Some(rest) = s.strip_prefix('p') {
            let (page, index) = rest.split_once('#').ok_or_else(bad)?;
            let all_digits = !index.is_empty() && index.bytes().all(|b| b.is_ascii_digit());
            let index = if all_digits { index.parse().map_err(|_| bad())? } else { return Err(bad()) };
            return Ok(AnnotId::Direct { page: parse_ref(page).ok_or_else(bad)?, index });
        }
        parse_live(s).map(AnnotId::Live).ok_or_else(bad)
    }
}

impl TryFrom<String> for AnnotId {
    type Error = AnnotError;

    fn try_from(s: String) -> Result<Self, AnnotError> {
        s.parse()
    }
}

impl From<AnnotId> for String {
    fn from(id: AnnotId) -> String {
        id.to_string()
    }
}

/// A comment's pop-up window.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PopupProps {
    pub rect: [f64; 4],
    pub open: bool,
}

/// Where a link goes, peer-independent. A link to anything else (a named destination, a script,
/// another file) has no `link`: its `/A` or `/Dest` is carried in `keep`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LinkProps {
    /// A page of this document, by page id ([`page_id`]), and the destination's view after the
    /// page (`/XYZ left top zoom`, `/Fit`, …: where on the page and how). `action`: written as a
    /// `/GoTo` action rather than a `/Dest`.
    Page {
        page: String,
        view: Vec<Val>,
        action: bool,
    },
    Uri(String),
}

/// The picture a picture signature or custom stamp draws (`/PCPicture`): the SHA-256 of the
/// stream's stored bytes, and its size (`/Width` and `/Height` of an image, the `/BBox` of a
/// form). The bytes travel separately (lane PO); [`upsert`] gets the object from an [`ImageSource`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ImageRef {
    pub sha256: String,
    pub w: f64,
    pub h: f64,
}

/// Gives [`upsert`] the picture an [`ImageRef`] names, as an object in `doc`.
pub trait ImageSource {
    fn image(&self, doc: &mut Document, image: &ImageRef) -> Option<ObjRef>;
}

impl<F: Fn(&mut Document, &ImageRef) -> Option<ObjRef>> ImageSource for F {
    fn image(&self, doc: &mut Document, image: &ImageRef) -> Option<ObjRef> {
        self(doc, image)
    }
}

/// An [`ImageSource`] with no pictures.
pub struct NoImages;

impl ImageSource for NoImages {
    fn image(&self, _: &mut Document, _: &ImageRef) -> Option<ObjRef> {
        None
    }
}

/// One annotation as live shares it: a superset of [`crate::Summary`]. Each field is latest-wins
/// on its own; `look` and `keep` are latest-wins per key.
///
/// - Typed fields are the entries live edits: `/Rect`, `/Contents`, `/T`, `/Subj`, `/M`,
///   `/CreationDate`, `/NM` (unless it is a live id), `/C`, `/IC`, `/CA`, `/F`, `/QuadPoints`,
///   `/InkList`, `/Vertices`, `/L`, `/LE`, `/Name` (icon), `/IT`, `/State`, `/StateModel`, the
///   pop-up, `/IRT` (as an id) and `/RT`, `/PCFillSign`, `/AS` (a widget's appearance state), a
///   link's target and `/PCPicture` (as an [`ImageRef`]).
/// - `look`: the other entries PdfCraft draws from (`/BS`, `/Border`, `/BE`, `/DA`, `/DS`, `/RC`,
///   `/Q`, `/RD`, `/CL`, `/Sy`, `/ca`, `/Open`, `/OverlayText`, `/Repeat`, `/Measure`, `/H` and
///   PdfCraft's own `/PC…` keys), references followed.
/// - `keep`: every other entry, carried and never rewritten on an existing annotation. References
///   in it stay references (`ref`) and are not written into another document.
/// - `ro`: PdfCraft cannot redraw it (or it is larger than live carries): it can be moved, have
///   its text and flags changed, and be removed, but not restyled, and [`upsert`] cannot create it.
///
/// Not here: `/Type`, `/P` and `/AP` (derived), `/Popup` and `/Parent` of the pop-up (in
/// `popup`), and the page (the caller's, by page id).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AnnotProps {
    pub sub: String,
    pub rect: [f64; 4],
    pub contents: Option<String>,
    pub author: Option<String>,
    pub subject: Option<String>,
    pub modified: Option<String>,
    pub created: Option<String>,
    pub name: Option<String>,
    pub color: Option<Vec<f64>>,
    pub fill: Option<Vec<f64>>,
    pub opacity: Option<f64>,
    pub flags: i64,
    pub quads: Vec<f64>,
    pub ink: Vec<Vec<f64>>,
    pub vertices: Vec<f64>,
    pub line: Option<[f64; 4]>,
    pub endings: Option<Val>,
    pub icon: Option<String>,
    pub intent: Option<String>,
    pub state: Option<String>,
    pub state_model: Option<String>,
    pub popup: Option<PopupProps>,
    pub irt: Option<AnnotId>,
    pub rt: Option<String>,
    pub fill_sign: bool,
    pub appearance_state: Option<String>,
    pub link: Option<LinkProps>,
    pub image: Option<ImageRef>,
    pub look: BTreeMap<String, Val>,
    pub ro: bool,
    pub keep: BTreeMap<String, Val>,
}

fn invalid(what: &str) -> AnnotError {
    AnnotError::Invalid(what.into())
}

fn finite_coord(v: f64) -> bool {
    v.is_finite() && v.abs() <= MAX_COORD
}

impl AnnotProps {
    /// Whether these props keep within every cap, with every number finite.
    pub fn check(&self) -> Result<(), AnnotError> {
        let short = |s: &str| !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-');
        if !short(&self.sub) {
            return Err(invalid("the annotation needs a subtype"));
        }
        let texts = [
            &self.contents,
            &self.author,
            &self.subject,
            &self.modified,
            &self.created,
            &self.name,
            &self.icon,
            &self.intent,
            &self.state,
            &self.state_model,
            &self.rt,
            &self.appearance_state,
        ];
        if texts.iter().any(|t| t.as_ref().is_some_and(|t| t.len() > MAX_TEXT_BYTES)) {
            return Err(invalid("an annotation text is too long"));
        }
        let coords = |v: &[f64]| v.iter().all(|x| finite_coord(*x));
        if !coords(&self.rect) || !self.line.is_none_or(|l| coords(&l)) || !self.popup.as_ref().is_none_or(|p| coords(&p.rect)) {
            return Err(invalid("an annotation coordinate is not a finite number"));
        }
        let colour = |c: &Option<Vec<f64>>| c.as_ref().is_none_or(|c| c.len() <= 4 && c.iter().all(|x| x.is_finite()));
        if !colour(&self.color) || !colour(&self.fill) || !self.opacity.is_none_or(f64::is_finite) {
            return Err(invalid("an annotation colour or opacity is not valid"));
        }
        if self.ink.len() > MAX_STROKES {
            return Err(invalid("the drawing has too many strokes"));
        }
        let count = self.ink.iter().map(Vec::len).fold(self.quads.len().saturating_add(self.vertices.len()), usize::saturating_add);
        if count > MAX_NUMBERS {
            return Err(invalid("the annotation has too many points"));
        }
        if !coords(&self.quads) || !coords(&self.vertices) || !self.ink.iter().all(|s| coords(s)) {
            return Err(invalid("an annotation point is not a finite number"));
        }
        let mut look = Budget::new();
        // A dictionary key: a PDF name's regular characters.
        let key = |k: &str| !k.is_empty() && k.len() <= 128 && k.bytes().all(|b| (0x21..=0x7e).contains(&b) && !b"()<>[]{}/%".contains(&b));
        let keyed = |m: &BTreeMap<String, Val>, budget: &mut Budget| m.iter().all(|(k, v)| key(k) && within(v, budget));
        let mut extra = Vec::new();
        extra.extend(self.endings.iter());
        if let Some(LinkProps::Page { page, view, .. }) = &self.link {
            if page.len() > 64 {
                return Err(invalid("not a page id"));
            }
            extra.extend(view.iter());
        }
        if let Some(LinkProps::Uri(u)) = &self.link
            && u.len() > MAX_TEXT_BYTES
        {
            return Err(invalid("the web address is too long"));
        }
        if !keyed(&self.look, &mut look) || !extra.into_iter().all(|v| within(v, &mut look)) || !keyed(&self.keep, &mut Budget::new()) {
            return Err(invalid("the annotation carries too much"));
        }
        if let Some(i) = &self.image {
            let hex = i.sha256.len() == 64 && i.sha256.bytes().all(|b| b.is_ascii_hexdigit());
            if !hex || !i.w.is_finite() || !i.h.is_finite() {
                return Err(invalid("not a picture reference"));
            }
        }
        Ok(())
    }

    /// Props from peer JSON: at most [`MAX_JSON_BYTES`], then [`check`](Self::check)ed.
    pub fn from_json(json: &str) -> Result<Self, AnnotError> {
        if json.len() > MAX_JSON_BYTES {
            return Err(invalid("the annotation is too large"));
        }
        let p: AnnotProps = serde_json::from_str(json).map_err(|_| invalid("not annotation props"))?;
        p.check()?;
        Ok(p)
    }
}

/// The longest hex page id `/PCLiveId` may hold (lane PG's limit).
const MAX_PAGE_HEX: usize = 16;

/// The hex live id the page `page` holds in `/PCLiveId`, if it holds a valid one: 1 to
/// [`MAX_PAGE_HEX`] lowercase hex digits, the only form lane PG writes or honours.
fn stored_page_id(doc: &Document, page: ObjRef) -> Option<String> {
    let v = doc.get(page).as_dict().and_then(|d| d.get(b"PCLiveId").map(|o| doc.resolve(o)))?;
    let s = match &*v {
        Object::String(s) => String::from_utf8(s.bytes.clone()).ok()?,
        Object::Name(n) => String::from_utf8(n.clone()).ok()?,
        _ => return None,
    };
    (!s.is_empty() && s.len() <= MAX_PAGE_HEX && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then_some(s)
}

/// The pages in tree order with their ids, each hex id given to the first page that carries it.
fn page_ids(doc: &Document) -> Vec<(ObjRef, String)> {
    let mut claimed = std::collections::HashSet::new();
    page_refs(doc)
        .unwrap_or_default()
        .into_iter()
        .map(|p| {
            let id = stored_page_id(doc, p).filter(|id| claimed.insert(id.clone())).unwrap_or_else(|| obj_id(p));
            (p, id)
        })
        .collect()
}

/// The page id of `page`: its `/PCLiveId` when it holds a lowercase hex id that no earlier page
/// in the tree claims, else `o<n>.<g>`. This is lane PG's rule (`pdfcraft_organize::page_id`),
/// kept here as a copy because annot sits below organize; `pdfcraft-live` tests that the two agree.
pub fn page_id(doc: &Document, page: ObjRef) -> String {
    if let Some((_, id)) = page_ids(doc).into_iter().find(|(r, _)| *r == page) {
        return id;
    }
    stored_page_id(doc, page).unwrap_or_else(|| obj_id(page))
}

/// The page in the tree whose [`page_id`] is `id`.
pub fn page_by_id(doc: &Document, id: &str) -> Option<ObjRef> {
    page_ids(doc).into_iter().find(|(_, p)| p == id).map(|(r, _)| r)
}

fn live_of(doc: &Document, d: &Dict) -> Option<u64> {
    let nm = d.get(b"NM").map(|o| doc.resolve(o));
    let text = nm.as_deref().and_then(Object::as_string).filter(|s| s.bytes.len() <= 64)?.to_text();
    parse_live(text.strip_prefix(LIVE_NM_PREFIX)?)
}

/// The live id in the annotation `r`'s `/NM`.
pub fn live_id(doc: &Document, r: ObjRef) -> Option<u64> {
    live_of(doc, doc.get(final_ref(doc, r)).as_dict()?)
}

/// Write `id` to the annotation `r`'s `/NM` (`craft-live:<hex>`). Nothing changes when it is there.
pub fn set_live_id(doc: &mut Document, r: ObjRef, id: u64) -> Result<(), AnnotError> {
    let r = final_ref(doc, r);
    if doc.get(r).as_dict().is_none() {
        return Err(invalid("not an annotation"));
    }
    if live_id(doc, r) == Some(id) {
        return Ok(());
    }
    Ok(doc.update_dict(r, |d| d.set(b"NM".to_vec(), PdfString::text(&format!("{LIVE_NM_PREFIX}{id:x}"))))?)
}

/// The id of entry `index` of `page`'s `/Annots`: the live id in its `/NM` first, then its object
/// reference, then `p<page>#<index>` for a direct dictionary.
pub fn id_of(doc: &Document, page: ObjRef, index: usize) -> Option<AnnotId> {
    entry_id(doc, page, index, annots(doc, page).get(index)?)
}

fn entry_id(doc: &Document, page: ObjRef, index: usize, entry: &Object) -> Option<AnnotId> {
    match entry.as_ref() {
        Some(r) => {
            let r = final_ref(doc, r);
            let obj = doc.get(r);
            let d = obj.as_dict()?;
            Some(live_of(doc, d).map_or(AnnotId::Obj(r), AnnotId::Live))
        }
        None => {
            let d = entry.as_dict()?;
            Some(live_of(doc, d).map_or(AnnotId::Direct { page, index }, AnnotId::Live))
        }
    }
}

fn is_popup(doc: &Document, entry: &Object) -> bool {
    doc.resolve(entry).as_dict().is_some_and(|d| d.name(b"Subtype") == Some(b"Popup"))
}

/// Every annotation but pop-ups, with its page and id, in page order.
pub fn list(doc: &Document) -> Vec<(ObjRef, AnnotId)> {
    let mut out = Vec::new();
    for page in page_refs(doc).unwrap_or_default() {
        for (i, e) in annots(doc, page).iter().enumerate() {
            if !is_popup(doc, e)
                && let Some(id) = entry_id(doc, page, i, e)
            {
                out.push((page, id));
            }
        }
    }
    out
}

/// The page and `/Annots` index of the annotation `id`.
pub fn find(doc: &Document, id: &AnnotId) -> Option<(ObjRef, usize)> {
    for page in page_refs(doc).ok()? {
        if let AnnotId::Direct { page: p, index } = id {
            if *p == page {
                return (annots(doc, page).get(*index)?.as_dict().is_some()).then_some((page, *index));
            }
            continue;
        }
        for (i, e) in annots(doc, page).iter().enumerate() {
            if entry_id(doc, page, i, e).as_ref() == Some(id) {
                return Some((page, i));
            }
        }
    }
    None
}

/// The annotation `r`'s props.
pub fn props(doc: &Document, r: ObjRef) -> Result<AnnotProps, AnnotError> {
    props_of(doc, &Object::Ref(r))
}

/// Entries live never carries: the type, the page, the appearance (each peer draws its own) and
/// PdfCraft's could-not-draw mark.
const SKIPPED: [&[u8]; 4] = [b"Type", b"P", b"AP", pdfcraft_fonts::UNDRAWN_MARK];

/// Entries a typed field holds, cleared before a rewrite writes them again.
const TYPED: [&[u8]; 24] = [
    b"Rect",
    b"Contents",
    b"T",
    b"Subj",
    b"M",
    b"CreationDate",
    b"C",
    b"IC",
    b"CA",
    b"F",
    b"QuadPoints",
    b"InkList",
    b"Vertices",
    b"L",
    b"LE",
    b"Name",
    b"IT",
    b"State",
    b"StateModel",
    b"IRT",
    b"RT",
    b"PCFillSign",
    b"AS",
    b"PCPicture",
];

/// The entries other than typed ones that PdfCraft draws from (`look`).
fn is_look(key: &[u8]) -> bool {
    const LOOK: [&[u8]; 16] =
        [b"BS", b"Border", b"BE", b"DA", b"DS", b"RC", b"Q", b"RD", b"CL", b"Sy", b"ca", b"Open", b"OverlayText", b"Repeat", b"Measure", b"H"];
    LOOK.contains(&key) || (key.starts_with(b"PC") && !TYPED.contains(&key) && key != b"PCLiveId")
}

fn rect_of(doc: &Document, o: Option<&Object>) -> Option<[f64; 4]> {
    let v = nums(doc, o)?;
    let [a, b, c, d] = v[..] else { return None };
    Some([a.min(c), b.min(d), a.max(c), b.max(d)])
}

/// The numbers of an array, every one finite and within [`MAX_COORD`]; `None` past [`MAX_NUMBERS`].
fn nums(doc: &Document, o: Option<&Object>) -> Option<Vec<f64>> {
    let a = doc.resolve(o?);
    let a = a.as_array().filter(|a| a.len() <= MAX_NUMBERS)?;
    a.iter().map(|x| doc.resolve(x).as_f64().filter(|v| finite_coord(*v))).collect()
}

fn text_of(doc: &Document, d: &Dict, key: &[u8]) -> Option<String> {
    let o = doc.resolve(d.get(key)?);
    let s = o.as_string().filter(|s| s.bytes.len() <= MAX_TEXT_BYTES)?;
    Some(s.to_text())
}

fn name_of(doc: &Document, d: &Dict, key: &[u8]) -> Option<String> {
    let o = doc.resolve(d.get(key)?);
    o.as_name().filter(|n| n.len() <= 64).map(|n| String::from_utf8_lossy(n).into_owned())
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// The [`ImageRef`] of the picture `r`.
fn image_of(doc: &Document, r: ObjRef) -> Option<ImageRef> {
    let obj = doc.get(r);
    let Object::Stream(s) = &*obj else { return None };
    let num = |k: &[u8]| s.dict.get(k).and_then(|o| doc.resolve(o).as_f64());
    let (w, h) = match (num(b"Width"), num(b"Height")) {
        (Some(w), Some(h)) => (w, h),
        _ => rect_of(doc, s.dict.get(b"BBox")).map(|b| (b[2] - b[0], b[3] - b[1]))?,
    };
    Some(ImageRef { sha256: sha256_hex(&s.raw), w, h })
}

fn link_of(doc: &Document, d: &Dict) -> Option<LinkProps> {
    let page_view = |dest: &Object, action: bool| -> Option<LinkProps> {
        let a = doc.resolve(dest);
        let a = a.as_array().filter(|a| a.len() <= 8)?;
        let page = final_ref(doc, a.first()?.as_ref()?);
        page_refs(doc).ok()?.contains(&page).then_some(())?;
        let view = a.iter().skip(1).map(|v| from_obj(doc, v, true, 1, &mut Budget::new())).collect::<Option<_>>()?;
        Some(LinkProps::Page { page: page_id(doc, page), view, action })
    };
    if let Some(dest) = d.get(b"Dest") {
        return if d.contains(b"A") { None } else { page_view(dest, false) };
    }
    let a = doc.resolve(d.get(b"A")?);
    let a = a.as_dict()?;
    if a.len() > 3 || a.contains(b"Next") {
        return None;
    }
    match a.name(b"S")? {
        b"GoTo" => page_view(a.get(b"D")?, true),
        b"URI" => {
            let u = doc.resolve(a.get(b"URI")?);
            let u = u.as_string().filter(|s| s.bytes.len() <= MAX_TEXT_BYTES)?;
            Some(LinkProps::Uri(String::from_utf8(u.bytes.clone()).ok()?))
        }
        _ => None,
    }
}

/// The own pop-up of the annotation `own` (dictionary `d`), with its props.
fn popup_of(doc: &Document, own: Option<ObjRef>, d: &Dict) -> Option<(ObjRef, PopupProps)> {
    let r = own_popup(doc, own, d)?;
    let obj = doc.get(r);
    let p = obj.as_dict()?;
    let rect = rect_of(doc, p.get(b"Rect"))?;
    let open = p.get(b"Open").map(|o| doc.resolve(o)).is_some_and(|o| matches!(&*o, Object::Bool(true)));
    Some((r, PopupProps { rect, open }))
}

/// The props of `entry`, an entry of a page's `/Annots` (a reference or a direct dictionary).
pub fn props_of(doc: &Document, entry: &Object) -> Result<AnnotProps, AnnotError> {
    let own = entry.as_ref().map(|r| final_ref(doc, r));
    let obj = match own {
        Some(r) => doc.get(r),
        None => doc.resolve(entry),
    };
    let d = obj.as_dict().ok_or_else(|| invalid("not an annotation"))?;
    let sub = d.name(b"Subtype").filter(|s| !s.is_empty() && s.len() <= 64).ok_or_else(|| invalid("the annotation has no subtype"))?;
    let sub = String::from_utf8_lossy(sub).into_owned();
    if sub == "Popup" {
        return Err(invalid("a pop-up is part of its comment"));
    }
    let widget = sub == "Widget";
    let mut p = AnnotProps { sub, ..AnnotProps::default() };
    let mut used: Vec<&[u8]> = vec![b"Subtype"];
    let mut big = false;
    match rect_of(doc, d.get(b"Rect")) {
        Some(r) => {
            p.rect = r;
            used.push(b"Rect");
        }
        None => big = true,
    }
    if let Some(f) = d.get(b"F").and_then(|o| doc.resolve(o).as_int()) {
        p.flags = f;
        used.push(b"F");
    }
    p.appearance_state = name_of(doc, d, b"AS");
    if p.appearance_state.is_some() {
        used.push(b"AS");
    }
    if !widget {
        read_typed(doc, own, d, &mut p, &mut used, &mut big);
    }
    let mut look = Budget::new();
    let mut keep = Budget::new();
    for (k, v) in d.iter() {
        let k = k.as_slice();
        if used.contains(&k) || SKIPPED.contains(&k) || (k == b"NM" && live_of(doc, d).is_some()) || (k == b"Popup" && p.popup.is_some()) {
            continue;
        }
        let key = String::from_utf8_lossy(k).into_owned();
        if !widget && is_look(k) {
            match from_obj(doc, v, true, 1, &mut look) {
                Some(v) => {
                    p.look.insert(key, v);
                }
                None => big = true,
            }
        } else if let Some(v) = from_obj(doc, v, false, 1, &mut keep) {
            // Past the budget a carried entry is left out: it stays in the file, which never
            // rewrites `keep`.
            p.keep.insert(key, v);
        }
    }
    let comment = is_comment_subtype(&p.sub);
    let drawable = comment && p.sub != "FileAttachment" && can_draw(doc, d);
    p.ro = big || (comment && !drawable) || (!comment && p.sub != "Link" && !widget);
    if big {
        p.quads.clear();
        p.ink.clear();
        p.vertices.clear();
    }
    Ok(p)
}

/// The typed entries of a comment or link.
fn read_typed<'k>(doc: &Document, own: Option<ObjRef>, d: &Dict, p: &mut AnnotProps, used: &mut Vec<&'k [u8]>, big: &mut bool) {
    let text = |key: &'k [u8], used: &mut Vec<&'k [u8]>| {
        let t = text_of(doc, d, key);
        if t.is_some() {
            used.push(key);
        }
        t
    };
    p.contents = text(b"Contents", used);
    p.author = text(b"T", used);
    p.subject = text(b"Subj", used);
    p.modified = text(b"M", used);
    p.created = text(b"CreationDate", used);
    p.state = text(b"State", used);
    p.state_model = text(b"StateModel", used);
    if live_of(doc, d).is_none() {
        p.name = text(b"NM", used);
    }
    let name = |key: &'k [u8], used: &mut Vec<&'k [u8]>| {
        let n = name_of(doc, d, key);
        if n.is_some() {
            used.push(key);
        }
        n
    };
    p.icon = name(b"Name", used);
    p.intent = name(b"IT", used);
    p.rt = name(b"RT", used);
    let colour = |key: &[u8]| nums(doc, d.get(key)).filter(|c| c.len() <= 4);
    p.color = colour(b"C");
    p.fill = colour(b"IC");
    used.extend(p.color.as_ref().map(|_| &b"C"[..]));
    used.extend(p.fill.as_ref().map(|_| &b"IC"[..]));
    p.opacity = d.get(b"CA").and_then(|o| doc.resolve(o).as_f64()).filter(|v| v.is_finite());
    used.extend(p.opacity.map(|_| &b"CA"[..]));
    let mut budget = MAX_NUMBERS;
    let mut points = |key: &'k [u8], used: &mut Vec<&'k [u8]>, big: &mut bool| -> Vec<f64> {
        let Some(o) = d.get(key) else { return Vec::new() };
        match nums(doc, Some(o)).filter(|v| v.len() <= budget) {
            Some(v) => {
                budget -= v.len();
                used.push(key);
                v
            }
            None => {
                *big = true;
                Vec::new()
            }
        }
    };
    p.quads = points(b"QuadPoints", used, big);
    p.vertices = points(b"Vertices", used, big);
    if let Some(l) = d.get(b"L") {
        match nums(doc, Some(l)).as_deref() {
            Some(&[a, b, c, e]) => {
                p.line = Some([a, b, c, e]);
                used.push(b"L");
            }
            _ => *big = true,
        }
    }
    if let Some(ink) = d.get(b"InkList") {
        let strokes = doc.resolve(ink);
        let strokes = strokes.as_array().filter(|s| s.len() <= MAX_STROKES).and_then(|s| {
            s.iter()
                .map(|st| {
                    let v = nums(doc, Some(st)).filter(|v| v.len() <= budget)?;
                    budget -= v.len();
                    Some(v)
                })
                .collect::<Option<Vec<_>>>()
        });
        match strokes {
            Some(s) => {
                p.ink = s;
                used.push(b"InkList");
            }
            None => *big = true,
        }
    }
    if let Some(le) = d.get(b"LE") {
        p.endings = from_obj(doc, le, true, 1, &mut Budget::new());
        if p.endings.is_some() {
            used.push(b"LE");
        }
    }
    if let Some((_, popup)) = popup_of(doc, own, d) {
        p.popup = Some(popup);
    }
    if let Some(target) = d.get(b"IRT").and_then(Object::as_ref) {
        let target = final_ref(doc, target);
        if doc.get(target).as_dict().is_some() {
            p.irt = Some(live_id(doc, target).map_or(AnnotId::Obj(target), AnnotId::Live));
            used.push(b"IRT");
        }
    }
    if matches!(d.get(b"PCFillSign").map(|o| doc.resolve(o)).as_deref(), Some(Object::Bool(true))) {
        p.fill_sign = true;
        used.push(b"PCFillSign");
    }
    if p.sub == "Link" {
        p.link = link_of(doc, d);
        if p.link.is_some() {
            used.extend([&b"A"[..], b"Dest"]);
        }
    }
    if let Some(pic) = d.get(b"PCPicture").and_then(Object::as_ref) {
        p.image = image_of(doc, final_ref(doc, pic));
        if p.image.is_some() {
            used.push(b"PCPicture");
        } else {
            *big = true;
        }
    }
}

/// Create (`existing` `None`) or rewrite the annotation on `page` to hold `props`, redrawing its
/// appearance with the builders comments are drawn with. Props equal to what the annotation
/// already holds, on the page that lists it, change nothing. An existing annotation the page does
/// not list (one [`remove`]d) is listed again. Returns the annotation's reference.
///
/// A read-only annotation ([`AnnotProps::ro`], from the file) takes only its rectangle, flags,
/// texts, state, reply target and pop-up; a widget only its rectangle, flags and appearance state
/// (its field is `pdfcraft-forms`'). Neither is created here.
pub fn upsert(
    doc: &mut Document,
    page: ObjRef,
    existing: Option<ObjRef>,
    props: &AnnotProps,
    images: &dyn ImageSource,
) -> Result<ObjRef, AnnotError> {
    props.check()?;
    if !page_refs(doc)?.contains(&page) {
        return Err(invalid("that page does not exist"));
    }
    let widget = props.sub == "Widget";
    let listed = |doc: &Document, r: ObjRef| annots(doc, page).iter().any(|e| e.as_ref().map(|x| final_ref(doc, x)) == Some(r));
    let r = match existing {
        Some(r) => {
            let r = final_ref(doc, r);
            let current = self::props(doc, r)?;
            if current == *props && listed(doc, r) {
                return Ok(r);
            }
            if current.sub != props.sub {
                return Err(invalid("an annotation's subtype can't change"));
            }
            let mut d = doc.get(r).as_dict().cloned().unwrap_or_default();
            if widget {
                d.set(b"Rect".to_vec(), num_array(&props.rect));
                set_or_remove(&mut d, b"F", (props.flags != 0).then_some(Object::Int(props.flags)));
                set_or_remove(&mut d, b"AS", props.appearance_state.as_deref().map(Object::name));
            } else if current.ro {
                write_info(doc, &mut d, props);
            } else {
                let picture = d.reference(b"PCPicture");
                for k in TYPED.iter().filter(|k| !current.keep.contains_key(&*String::from_utf8_lossy(k))) {
                    d.remove(k);
                }
                if props.link.is_some() || current.link.is_some() {
                    d.remove(b"A");
                    d.remove(b"Dest");
                }
                for k in current.look.keys() {
                    d.remove(k.as_bytes());
                }
                let picture = current.image.as_ref().and(picture);
                write_all(doc, &mut d, props, images, picture)?;
            }
            d.set(b"P".to_vec(), Object::Ref(page));
            let draw = !widget && !current.ro && is_comment_subtype(&props.sub);
            if draw && !can_draw(doc, &d) {
                return Err(AnnotError::Unsupported(props.sub.clone()));
            }
            doc.set(r, Object::Dict(d));
            if draw {
                draw_appearance(doc, r)?;
            }
            r
        }
        None => {
            if props.ro || widget {
                return Err(AnnotError::Unsupported(props.sub.clone()));
            }
            let mut d = Dict::new();
            d.set(b"Type".to_vec(), Object::name("Annot"));
            write_all(doc, &mut d, props, images, None)?;
            for (k, v) in &props.keep {
                if let Some(o) = to_obj(v) {
                    d.set(k.as_bytes().to_vec(), o);
                }
            }
            d.set(b"P".to_vec(), Object::Ref(page));
            let draw = is_comment_subtype(&props.sub);
            if draw && (props.sub == "FileAttachment" || !can_draw(doc, &d)) {
                return Err(AnnotError::Unsupported(props.sub.clone()));
            }
            let r = doc.add(Object::Dict(d));
            if draw {
                draw_appearance(doc, r)?;
            }
            r
        }
    };
    let popup = if widget { Popup::None } else { sync_popup(doc, r, props.popup.as_ref())? };
    let mut list = annots(doc, page);
    let before = list.clone();
    let at = match list.iter().position(|e| e.as_ref().map(|x| final_ref(doc, x)) == Some(r)) {
        Some(i) => i,
        None => {
            list.push(Object::Ref(r));
            list.len() - 1
        }
    };
    match popup {
        Popup::Keep(p) if !list.iter().any(|e| e.as_ref() == Some(p)) => list.insert(at + 1, Object::Ref(p)),
        Popup::Drop(p) => list.retain(|e| e.as_ref() != Some(p)),
        _ => {}
    }
    if list != before {
        change_annots(doc, page, list)?;
    }
    Ok(r)
}

enum Popup {
    None,
    Keep(ObjRef),
    Drop(ObjRef),
}

/// Give the annotation `r` the pop-up `want` (or none): what its page's `/Annots` must then list.
fn sync_popup(doc: &mut Document, r: ObjRef, want: Option<&PopupProps>) -> Result<Popup, AnnotError> {
    let d = doc.get(r).as_dict().cloned().unwrap_or_default();
    let current = popup_of(doc, Some(r), &d);
    Ok(match (current, want) {
        (None, None) => Popup::None,
        (Some((p, _)), None) => {
            doc.update_dict(r, |d| {
                d.remove(b"Popup");
            })?;
            Popup::Drop(p)
        }
        (Some((p, have)), Some(want)) => {
            if have != *want {
                doc.update_dict(p, |d| {
                    d.set(b"Rect".to_vec(), num_array(&want.rect));
                    d.set(b"Open".to_vec(), Object::Bool(want.open));
                })?;
            }
            Popup::Keep(p)
        }
        (None, Some(want)) => {
            let mut popup = Dict::new();
            popup.set(b"Type".to_vec(), Object::name("Annot"));
            popup.set(b"Subtype".to_vec(), Object::name("Popup"));
            popup.set(b"Rect".to_vec(), num_array(&want.rect));
            popup.set(b"Parent".to_vec(), Object::Ref(r));
            popup.set(b"Open".to_vec(), Object::Bool(want.open));
            popup.set(b"F".to_vec(), Object::Int(FLAG_PRINT | FLAG_NO_ZOOM | FLAG_NO_ROTATE));
            let p = doc.add(Object::Dict(popup));
            doc.update_dict(r, |d| d.set(b"Popup".to_vec(), Object::Ref(p)))?;
            Popup::Keep(p)
        }
    })
}

fn set_or_remove(d: &mut Dict, key: &[u8], value: Option<Object>) {
    match value {
        Some(v) => d.set(key.to_vec(), v),
        None => {
            d.remove(key);
        }
    }
}

fn text_obj(t: &Option<String>) -> Option<Object> {
    t.as_deref().map(|t| Object::String(PdfString::text(t)))
}

/// What a read-only annotation takes: where it is, its flags, texts, state and reply target.
fn write_info(doc: &Document, d: &mut Dict, p: &AnnotProps) {
    d.set(b"Rect".to_vec(), num_array(&p.rect));
    set_or_remove(d, b"F", (p.flags != 0).then_some(Object::Int(p.flags)));
    for (key, value) in [
        (&b"Contents"[..], &p.contents),
        (b"T", &p.author),
        (b"Subj", &p.subject),
        (b"M", &p.modified),
        (b"State", &p.state),
        (b"StateModel", &p.state_model),
    ] {
        set_or_remove(d, key, text_obj(value));
    }
    if live_of(doc, d).is_none() {
        set_or_remove(d, b"NM", text_obj(&p.name));
    }
    write_irt(doc, d, p);
}

fn write_irt(doc: &Document, d: &mut Dict, p: &AnnotProps) {
    // A reply whose parent is gone is a comment of its own (the PdfCraft live design, conflicts).
    let target = p.irt.as_ref().and_then(|id| find(doc, id)).and_then(|(page, i)| annots(doc, page).get(i)?.as_ref());
    set_or_remove(d, b"IRT", target.map(Object::Ref));
    set_or_remove(d, b"RT", p.rt.as_deref().map(Object::name));
}

/// Write every typed and `look` entry of `p` into `d`. `picture`: the picture `d` draws now,
/// kept when it is the one `p` names.
fn write_all(doc: &mut Document, d: &mut Dict, p: &AnnotProps, images: &dyn ImageSource, picture: Option<ObjRef>) -> Result<(), AnnotError> {
    d.set(b"Subtype".to_vec(), Object::name(&p.sub));
    write_info(doc, d, p);
    d.set(b"Rect".to_vec(), num_array(&p.rect));
    set_or_remove(d, b"CreationDate", text_obj(&p.created));
    set_or_remove(d, b"C", p.color.as_deref().map(num_array));
    set_or_remove(d, b"IC", p.fill.as_deref().map(num_array));
    set_or_remove(d, b"CA", p.opacity.map(Object::Real));
    for (key, v) in [(&b"QuadPoints"[..], &p.quads), (b"Vertices", &p.vertices)] {
        set_or_remove(d, key, (!v.is_empty()).then(|| num_array(v)));
    }
    let ink = p.ink.iter().map(|s| num_array(s)).collect::<Vec<_>>();
    set_or_remove(d, b"InkList", (!p.ink.is_empty()).then_some(Object::Array(ink)));
    set_or_remove(d, b"L", p.line.as_ref().map(|l| num_array(l)));
    set_or_remove(d, b"LE", p.endings.as_ref().and_then(to_obj));
    for (key, value) in [(&b"Name"[..], &p.icon), (b"IT", &p.intent)] {
        set_or_remove(d, key, value.as_deref().map(Object::name));
    }
    set_or_remove(d, b"PCFillSign", p.fill_sign.then_some(Object::Bool(true)));
    set_or_remove(d, b"AS", p.appearance_state.as_deref().map(Object::name));
    match &p.link {
        Some(LinkProps::Page { page, view, action }) => {
            d.remove(b"A");
            d.remove(b"Dest");
            // A link to a page that is not in the document (deleted) is written with no destination.
            if let Some(target) = page_by_id(doc, page) {
                let dest = std::iter::once(Some(Object::Ref(target))).chain(view.iter().map(to_obj)).collect::<Option<Vec<_>>>();
                let dest = Object::Array(dest.ok_or_else(|| invalid("not a link destination"))?);
                if *action {
                    let mut a = Dict::new();
                    a.set(b"S".to_vec(), Object::name("GoTo"));
                    a.set(b"D".to_vec(), dest);
                    d.set(b"A".to_vec(), Object::Dict(a));
                } else {
                    d.set(b"Dest".to_vec(), dest);
                }
            }
        }
        Some(LinkProps::Uri(u)) => {
            d.remove(b"Dest");
            let mut a = Dict::new();
            a.set(b"S".to_vec(), Object::name("URI"));
            a.set(b"URI".to_vec(), Object::String(PdfString::literal(u.as_bytes().to_vec())));
            d.set(b"A".to_vec(), Object::Dict(a));
        }
        None => {}
    }
    match &p.image {
        Some(want) => {
            let same = picture.filter(|r| image_of(doc, *r).as_ref() == Some(want));
            let r = match same {
                Some(r) => r,
                None => images
                    .image(doc, want)
                    .filter(|r| image_of(doc, *r).as_ref() == Some(want))
                    .ok_or_else(|| invalid("the picture is not available"))?,
            };
            d.set(b"PCPicture".to_vec(), Object::Ref(r));
        }
        None => {
            d.remove(b"PCPicture");
        }
    }
    for (k, v) in &p.look {
        if let Some(o) = to_obj(v) {
            d.set(k.as_bytes().to_vec(), o);
        }
    }
    Ok(())
}

/// Take the annotation `r` and its own pop-up off `page`'s `/Annots`. Replies stay. The objects
/// stay too, so an [`upsert`] of `r` lists it again.
pub fn remove(doc: &mut Document, page: ObjRef, r: ObjRef) -> Result<(), AnnotError> {
    let r = final_ref(doc, r);
    let mut list = annots(doc, page);
    if !list.iter().any(|e| e.as_ref().map(|x| final_ref(doc, x)) == Some(r)) {
        return Err(invalid("that annotation is not on the page"));
    }
    let d = doc.get(r).as_dict().cloned().unwrap_or_default();
    let popup = popup_of(doc, Some(r), &d).map(|(p, _)| p);
    list.retain(|e| {
        let at = e.as_ref().map(|x| final_ref(doc, x));
        at != Some(r) && (at.is_none() || at != popup)
    });
    change_annots(doc, page, list)
}
