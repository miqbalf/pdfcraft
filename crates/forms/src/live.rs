//! Form fields for live co-editing (PL1 §1, "Field values" and "Form design").
//!
//! - [`values`] and [`set_values`]: every field's value by fully qualified name, and values
//!   another person entered, written with [`ScriptPolicy::FormatOnly`]: their Format scripts run
//!   (so each peer shows the same text), their Keystroke, Validate and Calculate do not (the
//!   editing peer already ran them, and running them again could loop between peers).
//! - [`FieldId`]: a field's stable identity, the field object's reference or a live id stored in
//!   the field dictionary as `/PCLiveId`.
//! - [`FieldProps`]: what a field is, as the form-design root of the replica holds it, bounded so a
//!   hostile peer can't make a peer allocate without limit ([`FieldProps::check`]).
//!   [`upsert_field`] and [`remove_field`] apply it; writing equal props changes nothing.
//!   Widgets are annotations (`pdfcraft-annot`), not part of the props.
//! - [`tab_order_ids`] / [`set_tab_order_ids`] and [`calculation_order_ids`] /
//!   [`set_calculation_order_ids`]: the two orders as id lists.
//!
//! Nothing here makes an undo step: that is the session's (`apply_remote`).

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use pdfcraft_cos::{Document, ObjRef, Object, PdfString};

use crate::{Field, FieldKind, FieldValue, FormError, NoScripts, Scripts, fields, flags, invalid};

/// The field dictionary key that holds a live id (lowercase hex text).
pub const LIVE_ID_KEY: &[u8] = b"PCLiveId";

/// The most name parts (`a.b.c` has three), as the field tree takes them.
pub const MAX_NAME_PARTS: usize = 32;
/// The longest name part, option text, export value, default value or tooltip, in bytes.
pub const MAX_TEXT_BYTES: usize = 32 * 1024;
/// The most choice options, button export values or default values.
pub const MAX_ITEMS: usize = 4096;
/// All the text of one [`FieldProps`] together, in bytes.
pub const MAX_PROPS_BYTES: usize = 1024 * 1024;
/// The longest character limit (`/MaxLen`).
pub const MAX_LEN_LIMIT: u32 = 1_000_000;
/// The largest font size; the default appearance reader caps sizes here too.
pub const MAX_FONT_SIZE: f64 = 300.0;
/// The longest font resource name, in bytes.
pub const MAX_FONT_NAME: usize = 127;

/// A field's identity: `o<num>.<gen>` for a field from the file (the same on every peer that
/// opened the same bytes), or a live id written as lowercase hex, for a field made live.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FieldId {
    Obj(ObjRef),
    Live(u64),
}

impl fmt::Display for FieldId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FieldId::Obj(r) => write!(f, "o{}.{}", r.num, r.generation),
            FieldId::Live(n) => write!(f, "{n:x}"),
        }
    }
}

impl std::str::FromStr for FieldId {
    type Err = FormError;

    fn from_str(s: &str) -> Result<Self, FormError> {
        let bad = || FormError::Invalid(format!("not a field id: {:?}", s.chars().take(40).collect::<String>()));
        if s.len() > 32 {
            return Err(bad());
        }
        if let Some(rest) = s.strip_prefix('o') {
            let (num, generation) = rest.split_once('.').ok_or_else(bad)?;
            let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
            if !digits(num) || !digits(generation) {
                return Err(bad());
            }
            return Ok(FieldId::Obj(ObjRef::new(num.parse().map_err(|_| bad())?, generation.parse().map_err(|_| bad())?)));
        }
        live_hex(s).map(FieldId::Live).ok_or_else(bad)
    }
}

/// A live id written as hex: 1 to 16 lowercase hex digits (the one form every live id takes).
fn live_hex(s: &str) -> Option<u64> {
    (!s.is_empty() && s.len() <= 16 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then(|| u64::from_str_radix(s, 16).ok()).flatten()
}

impl Serialize for FieldId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for FieldId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// The live id the field dictionary `obj` holds, if it holds a valid one.
pub fn live_id(doc: &Document, obj: ObjRef) -> Option<u64> {
    let d = doc.get(obj);
    let v = d.as_dict()?.get(LIVE_ID_KEY)?;
    let text = doc.resolve(v).as_string()?.to_text();
    live_hex(&text)
}

/// Give the field dictionary `obj` the live id `id` (nothing is written when it has it already).
pub fn set_live_id(doc: &mut Document, obj: ObjRef, id: u64) -> Result<(), FormError> {
    if live_id(doc, obj) == Some(id) {
        return Ok(());
    }
    if doc.get(obj).as_dict().is_none() {
        return invalid("a live id goes on a field dictionary");
    }
    doc.update_dict(obj, |d| d.set(LIVE_ID_KEY.to_vec(), PdfString::text(&format!("{id:x}"))))?;
    Ok(())
}

/// The id of the field dictionary `obj`: its live id, else its object reference.
pub fn field_id_of(doc: &Document, obj: ObjRef) -> FieldId {
    live_id(doc, obj).map_or(FieldId::Obj(obj), FieldId::Live)
}

/// The id of `field`.
pub fn field_id(doc: &Document, field: &Field) -> FieldId {
    field_id_of(doc, field.obj)
}

/// The terminal field whose id is `id`.
pub fn find_field(doc: &Document, id: &FieldId) -> Option<Field> {
    fields(doc).into_iter().find(|f| field_id(doc, f) == *id)
}

// ── values ──────────────────────────────────────────────────────────────────────────────────

/// Which field scripts run on a value from another peer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScriptPolicy {
    /// Format only (PL1 §1): no Keystroke, Validate or Calculate, no read-only refusal.
    #[default]
    FormatOnly,
}

/// What [`set_values`] did.
#[derive(Debug, Default, PartialEq)]
pub struct Applied {
    /// The names whose value changed, in name order.
    pub changed: Vec<String>,
    /// The values refused, with why (no such field, a value the field's kind can't take).
    pub refused: Vec<(String, FormError)>,
}

/// Every field's value, by fully qualified name (fields sharing a name are one field: the first's
/// value). Text: `Text`; check box: `Check(false)` when off, else the on state as `Text`; radio
/// group: `Radio`; combo and list boxes: `Choice` (export values). Push buttons and signature
/// fields have no value here.
pub fn values(doc: &Document) -> BTreeMap<String, FieldValue> {
    let mut out = BTreeMap::new();
    for f in fields(doc) {
        if let Some(v) = value_of(&f) {
            out.entry(f.name.clone()).or_insert(v);
        }
    }
    out
}

/// The fields each peer works out for itself (PX finding F1): those with a Calculate formula
/// PdfCraft runs without a script engine (`AFSimple_Calculate`, simplified field notation). Their
/// values are not shared: a value computed from one peer's view of the form is stale on another,
/// and the last write would win. Instead each peer, and the document service's save, runs the
/// form's calculations once other people's values land ([`recalculate_derived`]). Fields whose
/// calculation is a custom script are not in this set: they need the JavaScript engine, so their
/// computed value is still shared as it is.
#[must_use]
pub fn derived(doc: &Document) -> std::collections::BTreeSet<String> {
    fields(doc)
        .into_iter()
        .filter(|f| f.actions.calculate != crate::af::Calculate::None && f.actions.scripts.calculate.is_none())
        .map(|f| f.name)
        .collect()
}

/// Run the form's calculations (in its calculation order) after other people's values landed, so
/// the [`derived`] fields follow them. Custom calculation scripts are left as they are (no script
/// engine here). Returns how many fields changed; writes nothing when every result is unchanged.
pub fn recalculate_derived(doc: &mut Document) -> Result<usize, FormError> {
    crate::recalculate(doc)
}

/// The value [`values`] lists for `f`.
fn value_of(f: &Field) -> Option<FieldValue> {
    match f.kind {
        FieldKind::Text => Some(FieldValue::Text(f.value.first().cloned().unwrap_or_default())),
        FieldKind::CheckBox => Some(match f.check_box_value(f.value.first().map(String::as_str)) {
            FieldValue::Check(true) => FieldValue::Text(f.value.first().cloned().unwrap_or_default()),
            other => other,
        }),
        FieldKind::Radio => Some(FieldValue::Radio(f.value.first().cloned())),
        FieldKind::Combo | FieldKind::List => Some(FieldValue::Choice(f.value.clone())),
        FieldKind::PushButton | FieldKind::Signature => None,
    }
}

/// Write values another peer entered, under `policy`, with no Format scripts beyond the AF
/// formats (no script engine). See [`set_values_with`].
pub fn set_values(doc: &mut Document, changes: &BTreeMap<String, FieldValue>, policy: ScriptPolicy) -> Applied {
    set_values_with(doc, changes, policy, &mut NoScripts)
}

/// Write values another peer entered: a value equal to the field's current one is left alone (so
/// a repeated apply changes nothing), the others are written as [`crate::set_values`] writes them
/// but under `policy`, with Format scripts run through `scripts`. No recalculation follows.
pub fn set_values_with(doc: &mut Document, changes: &BTreeMap<String, FieldValue>, policy: ScriptPolicy, scripts: &mut dyn Scripts) -> Applied {
    let ScriptPolicy::FormatOnly = policy;
    let current = values(doc);
    let todo: Vec<(String, FieldValue)> = changes.iter().filter(|(n, v)| current.get(*n) != Some(*v)).map(|(n, v)| (n.clone(), v.clone())).collect();
    let results = crate::values::set_remote_values(doc, &todo, scripts);
    let mut out = Applied::default();
    for ((name, _), r) in todo.into_iter().zip(results) {
        match r {
            Ok(()) => out.changed.push(name),
            Err(e) => out.refused.push((name, e)),
        }
    }
    out
}

// ── form design ─────────────────────────────────────────────────────────────────────────────

/// What a terminal field is (the form-design root of the replica). Every entry is the field's
/// effective value, inherited ones included.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldProps {
    pub kind: FieldKind,
    /// The partial names (`/T`) from the top of the field tree down to the field's own.
    pub name: Vec<String>,
    /// `/Ff`, including the bits that make the kind (radio, push button, combo).
    #[serde(default)]
    pub flags: u32,
    /// Combo and list boxes: (export value, display text).
    #[serde(default)]
    pub options: Vec<(String, String)>,
    /// Check boxes and radio groups: the export value of each widget (`/Opt`), or none.
    #[serde(default)]
    pub exports: Vec<String>,
    /// `/DV`: what Reset form restores.
    #[serde(default)]
    pub default: Vec<String>,
    /// Text fields: the character limit.
    #[serde(default)]
    pub max_len: Option<u32>,
    /// `/Q`: 0 left, 1 centred, 2 right.
    #[serde(default)]
    pub align: u8,
    /// The default appearance's font resource name (`Helv`) and size (0 is auto).
    #[serde(default)]
    pub font: String,
    #[serde(default)]
    pub size: f64,
    /// `/TU`.
    #[serde(default)]
    pub tooltip: Option<String>,
}

impl FieldProps {
    /// Refuse props past the bounds above, or whose flags say another kind than `kind`.
    pub fn check(&self) -> Result<(), FormError> {
        if self.name.is_empty() || self.name.len() > MAX_NAME_PARTS {
            return invalid(format!("a field name has 1 to {MAX_NAME_PARTS} parts"));
        }
        if self.name.iter().any(|p| p.trim().is_empty()) {
            return invalid("field names can't have an empty part");
        }
        if self.options.len() > MAX_ITEMS || self.exports.len() > MAX_ITEMS || self.default.len() > MAX_ITEMS {
            return invalid(format!("at most {MAX_ITEMS} options, export values or defaults"));
        }
        let texts = self
            .name
            .iter()
            .chain(self.options.iter().flat_map(|(e, d)| [e, d]))
            .chain(&self.exports)
            .chain(&self.default)
            .chain(self.tooltip.as_ref())
            .chain(std::iter::once(&self.font));
        let mut total = 0usize;
        for t in texts {
            if t.len() > MAX_TEXT_BYTES {
                return invalid(format!("a field text is at most {MAX_TEXT_BYTES} bytes"));
            }
            total = total.saturating_add(t.len());
        }
        if total > MAX_PROPS_BYTES {
            return invalid(format!("a field's properties hold at most {MAX_PROPS_BYTES} bytes of text"));
        }
        if self.max_len.is_some_and(|m| m > MAX_LEN_LIMIT) {
            return invalid(format!("a character limit is at most {MAX_LEN_LIMIT}"));
        }
        if self.align > 2 {
            return invalid("alignment is 0 (left), 1 (centre) or 2 (right)");
        }
        if !self.size.is_finite() || !(0.0..=MAX_FONT_SIZE).contains(&self.size) {
            return invalid(format!("a font size is 0 (auto) to {MAX_FONT_SIZE}"));
        }
        let name_char = |b: u8| (0x21..=0x7e).contains(&b) && !b"()<>[]{}/%#".contains(&b);
        if self.font.len() > MAX_FONT_NAME || !self.font.bytes().all(name_char) {
            return invalid("a font is a resource name such as Helv");
        }
        if self.exports.iter().any(|e| e.is_empty() || e == "Off") {
            return invalid("an export value is not empty and not Off");
        }
        if kind_of(self.flags, self.kind) != self.kind {
            return invalid("the flags name another kind of field");
        }
        Ok(())
    }
}

/// The kind `/Ff` makes of a field of the same type (`/FT`) as `kind`.
fn kind_of(ff: u32, kind: FieldKind) -> FieldKind {
    match kind {
        FieldKind::Text => FieldKind::Text,
        FieldKind::Signature => FieldKind::Signature,
        FieldKind::CheckBox | FieldKind::Radio | FieldKind::PushButton if ff & flags::PUSH_BUTTON != 0 => FieldKind::PushButton,
        FieldKind::CheckBox | FieldKind::Radio | FieldKind::PushButton if ff & flags::RADIO != 0 => FieldKind::Radio,
        FieldKind::CheckBox | FieldKind::Radio | FieldKind::PushButton => FieldKind::CheckBox,
        FieldKind::Combo | FieldKind::List if ff & flags::COMBO != 0 => FieldKind::Combo,
        FieldKind::Combo | FieldKind::List => FieldKind::List,
    }
}

/// `/FT` for `kind`.
fn field_type(kind: FieldKind) -> &'static str {
    match kind {
        FieldKind::Text => "Tx",
        FieldKind::CheckBox | FieldKind::Radio | FieldKind::PushButton => "Btn",
        FieldKind::Combo | FieldKind::List => "Ch",
        FieldKind::Signature => "Sig",
    }
}

/// The partial names of `obj` up its `/Parent` chain, top first; `full` split at its periods when
/// the chain doesn't spell it (a kid that doesn't name its parent).
fn name_parts_of(doc: &Document, obj: ObjRef, full: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut cur = Some(obj);
    while let Some(c) = cur {
        if seen.len() > 64 || !seen.insert(c) {
            break;
        }
        let o = doc.get(c);
        let Some(d) = o.as_dict() else { break };
        if let Some(t) = d.get(b"T").and_then(|t| crate::text_of(&doc.resolve(t))) {
            parts.push(t);
        }
        cur = d.reference(b"Parent").filter(|p| doc.get(*p).as_dict().is_some());
    }
    parts.reverse();
    if parts.join(".") == full { parts } else { full.split('.').map(str::to_owned).collect() }
}

/// The props of `f`.
pub fn props_of(doc: &Document, f: &Field) -> FieldProps {
    let da = crate::appearance::parse_da(&f.da);
    let button = matches!(f.kind, FieldKind::CheckBox | FieldKind::Radio);
    let choice = matches!(f.kind, FieldKind::Combo | FieldKind::List);
    FieldProps {
        kind: f.kind,
        name: name_parts_of(doc, f.obj, &f.name),
        flags: f.flags,
        options: if choice { f.options.clone() } else { Vec::new() },
        exports: if button { f.options.iter().map(|(e, _)| e.clone()).collect() } else { Vec::new() },
        default: f.default.clone(),
        max_len: if f.kind == FieldKind::Text { f.max_len.and_then(|m| u32::try_from(m).ok()) } else { None },
        align: u8::try_from(f.quadding.clamp(0, 2)).unwrap_or(0),
        font: da.font,
        size: da.size,
        tooltip: f.tooltip.clone(),
    }
}

/// The props of the field `id`.
pub fn props(doc: &Document, id: &FieldId) -> Result<FieldProps, FormError> {
    let f = find_field(doc, id).ok_or_else(|| FormError::NoSuchField(id.to_string()))?;
    Ok(props_of(doc, &f))
}

/// Make the field `id` what `props` says: rewrite it, or create it (with no widgets, which are
/// annotations) when `id` is `None` or a live id no field has. Equal props change nothing. A
/// changed name moves the field in the field tree, under parent fields made as needed, so the
/// kids of a renamed parent each follow it as their props arrive, keeping their widgets and
/// values; calculations that read the old name read the new one. Returns the field's id.
pub fn upsert_field(doc: &mut Document, id: Option<&FieldId>, props: &FieldProps) -> Result<FieldId, FormError> {
    props.check()?;
    let found = id.and_then(|id| find_field(doc, id));
    let f = match (found, id) {
        (Some(f), _) => f,
        (None, Some(FieldId::Obj(r))) => return Err(FormError::NoSuchField(FieldId::Obj(*r).to_string())),
        (None, live) => create(doc, live.copied(), props)?,
    };
    update(doc, &f, props)?;
    Ok(field_id_of(doc, f.obj))
}

/// Delete the field `id` and its widgets.
pub fn remove_field(doc: &mut Document, id: &FieldId) -> Result<(), FormError> {
    let f = find_field(doc, id).ok_or_else(|| FormError::NoSuchField(id.to_string()))?;
    crate::delete_field_object(doc, f.obj)
}

/// Why the full name `name` can't be taken beside the fields `all` (other than `obj`), if it can't.
fn name_taken(all: &[Field], obj: Option<ObjRef>, name: &str) -> Option<String> {
    let inside = |a: &str, b: &str| a.strip_prefix(b).is_some_and(|rest| rest.starts_with('.'));
    all.iter()
        .filter(|f| Some(f.obj) != obj)
        .find(|f| f.name == name || inside(name, &f.name) || inside(&f.name, name))
        .map(|f| format!("{name:?} can't be used beside the field {:?}", f.name))
}

/// A new field of `props.kind` under `props.name`, with no widgets; stamped with the live id.
fn create(doc: &mut Document, id: Option<FieldId>, props: &FieldProps) -> Result<Field, FormError> {
    let full = props.name.join(".");
    if props.name.iter().any(|p| p.contains('.')) {
        return invalid("a new field's name parts can't hold periods");
    }
    if let Some(why) = name_taken(&fields(doc), None, &full) {
        return invalid(why);
    }
    let af = crate::author::ensure_form(doc)?;
    let mut d = pdfcraft_cos::Dict::new();
    d.set(b"FT".to_vec(), Object::name(field_type(props.kind)));
    d.set(b"Ff".to_vec(), Object::Int(i64::from(props.flags)));
    let obj = doc.add(Object::Dict(d));
    let parts: Vec<&str> = props.name.iter().map(String::as_str).collect();
    crate::author::attach_field(doc, af, obj, &parts)?;
    if let Some(FieldId::Live(n)) = id {
        set_live_id(doc, obj, n)?;
    }
    fields(doc).into_iter().find(|f| f.obj == obj).ok_or_else(|| FormError::Invalid("the new field could not be read back".into()))
}

/// Rewrite `f` to `props`, writing only what differs.
fn update(doc: &mut Document, f: &Field, props: &FieldProps) -> Result<(), FormError> {
    let cur = props_of(doc, f);
    if cur == *props {
        return Ok(());
    }
    if cur.kind != props.kind {
        return invalid(format!("{:?} is a {:?} field; its kind can't change", f.name, cur.kind));
    }
    let mut name = f.name.clone();
    if cur.name != props.name {
        let full = props.name.join(".");
        if props.name.iter().any(|p| p.contains('.')) {
            return invalid("a renamed field's name parts can't hold periods");
        }
        if let Some(why) = name_taken(&fields(doc), Some(f.obj), &full) {
            return invalid(why);
        }
        let rename = crate::FieldProps { name: Some(full), ..crate::FieldProps::default() };
        name = crate::author::set_props_object(doc, &f.name, f.obj, &rename)?;
    }
    let button = matches!(f.kind, FieldKind::CheckBox | FieldKind::Radio);
    let parent_default = crate::author::ancestor_sets(doc, f.obj, b"DV");
    let parent_limit = crate::author::ancestor_sets(doc, f.obj, b"MaxLen");
    let text = |s: &str| Object::String(PdfString::text(s));
    let da = crate::appearance::parse_da(&f.da);
    let new_da = (cur.font != props.font || cur.size != props.size).then(|| format!("/{} {} Tf {}", props.font, props.size, da.color));
    let redraw = cur.flags != props.flags
        || cur.options != props.options
        || cur.exports != props.exports
        || cur.max_len != props.max_len
        || cur.align != props.align
        || new_da.is_some();
    doc.update_dict(f.obj, |d| {
        if cur.flags != props.flags {
            d.set(b"Ff".to_vec(), Object::Int(i64::from(props.flags)));
        }
        if cur.options != props.options || cur.exports != props.exports {
            let opt: Vec<Object> = if button {
                props.exports.iter().map(|e| text(e)).collect()
            } else {
                props.options.iter().map(|(e, s)| if e == s { text(s) } else { Object::Array(vec![text(e), text(s)]) }).collect()
            };
            if opt.is_empty() {
                d.remove(b"Opt");
            } else {
                d.set(b"Opt".to_vec(), Object::Array(opt));
            }
        }
        if cur.default != props.default {
            match props.default.as_slice() {
                [] if parent_default && button => d.set(b"DV".to_vec(), Object::Name(b"Off".to_vec())),
                [] if parent_default => d.set(b"DV".to_vec(), text("")),
                [] => {
                    d.remove(b"DV");
                }
                [one] if button => d.set(b"DV".to_vec(), Object::Name(crate::name_bytes(one))),
                [one] => d.set(b"DV".to_vec(), text(one)),
                many => d.set(b"DV".to_vec(), Object::Array(many.iter().map(|v| text(v)).collect())),
            }
        }
        if cur.max_len != props.max_len {
            match props.max_len {
                Some(m) => d.set(b"MaxLen".to_vec(), Object::Int(i64::from(m))),
                // Zero is "no limit" and keeps a parent's limit from passing down.
                None if parent_limit => d.set(b"MaxLen".to_vec(), Object::Int(0)),
                None => {
                    d.remove(b"MaxLen");
                }
            }
        }
        if cur.align != props.align {
            d.set(b"Q".to_vec(), Object::Int(i64::from(props.align)));
        }
        if let Some(da) = &new_da {
            d.set(b"DA".to_vec(), PdfString::literal(da.clone().into_bytes()));
        }
        if cur.tooltip != props.tooltip {
            match &props.tooltip {
                Some(t) => d.set(b"TU".to_vec(), text(t)),
                None => {
                    d.remove(b"TU");
                }
            }
        }
    })?;
    if redraw && !f.widgets.is_empty() {
        crate::author::redraw_field_object(doc, &name, f.obj)?;
    }
    Ok(())
}

// ── orders ──────────────────────────────────────────────────────────────────────────────────

/// The fields in tab order (by their first widget's place); fields with no widget on a page are
/// left out.
pub fn tab_order_ids(doc: &Document) -> Vec<FieldId> {
    let all = fields(doc);
    let mut ranked: Vec<(usize, usize)> =
        all.iter().enumerate().filter_map(|(i, f)| f.widgets.iter().filter(|w| w.page.is_some()).map(|w| w.tab).min().map(|t| (t, i))).collect();
    ranked.sort_unstable();
    ranked.into_iter().filter_map(|(_, i)| all.get(i)).map(|f| field_id(doc, f)).collect()
}

/// Put the fields in the tab order `ids`, page by page: on each page the fields `ids` lists come
/// first in that order, then the others in their current order. A page whose order is already
/// that is left alone; another switches to annotation order with its widgets reordered in
/// `/Annots`. Ids no field has are skipped.
pub fn set_tab_order_ids(doc: &mut Document, ids: &[FieldId]) -> Result<(), FormError> {
    let all = fields(doc);
    let rank: std::collections::HashMap<FieldId, usize> = ids.iter().enumerate().rev().map(|(i, id)| (*id, i)).collect();
    let pages = crate::page_refs(doc).len();
    for page in 0..pages {
        // This page's fields in their current order (a field at its first widget here).
        let mut current: Vec<(usize, usize)> = all
            .iter()
            .enumerate()
            .filter_map(|(fi, g)| g.widgets.iter().filter(|w| w.page == Some(page)).map(|w| w.tab).min().map(|t| (t, fi)))
            .collect();
        current.sort_unstable();
        let current: Vec<usize> = current.into_iter().map(|(_, fi)| fi).collect();
        let mut wanted = current.clone();
        // Stable: unlisted fields keep their order after the listed ones.
        wanted.sort_by_key(|fi| all.get(*fi).and_then(|f| rank.get(&field_id(doc, f)).copied()).unwrap_or(usize::MAX));
        if wanted != current {
            crate::tab_order::write_page_order(doc, &all, page, &wanted)?;
        }
    }
    Ok(())
}

/// The calculated fields in the order they recalculate.
pub fn calculation_order_ids(doc: &Document) -> Vec<FieldId> {
    let all = fields(doc);
    crate::calc_order::run_order(doc, &all).0.into_iter().filter_map(|(i, _)| all.get(i)).map(|f| field_id(doc, f)).collect()
}

/// Make `ids` the calculation order (`/CO`): the calculated fields it lists, in its order, then the
/// other calculated fields in their current order. Ids of fields that don't calculate, or that no
/// field has, are skipped. Nothing is written when the order is already that.
pub fn set_calculation_order_ids(doc: &mut Document, ids: &[FieldId]) -> Result<(), FormError> {
    let all = fields(doc);
    let run: Vec<ObjRef> = crate::calc_order::run_order(doc, &all).0.into_iter().filter_map(|(i, _)| all.get(i)).map(|f| f.obj).collect();
    let mut order: Vec<ObjRef> = Vec::with_capacity(run.len());
    for id in ids {
        if let Some(obj) = run.iter().find(|r| field_id_of(doc, **r) == *id)
            && !order.contains(obj)
        {
            order.push(*obj);
        }
    }
    order.extend(run.iter().filter(|r| !order.contains(r)).copied().collect::<Vec<_>>());
    let written: Vec<ObjRef> = crate::calc_order::co_entries(doc).iter().filter_map(Object::as_ref).collect();
    if written == order {
        return Ok(());
    }
    crate::calc_order::write_co(doc, order.into_iter().map(Object::Ref).collect())
}

#[cfg(test)]
mod tests;
