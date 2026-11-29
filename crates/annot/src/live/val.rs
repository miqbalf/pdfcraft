//! [`Val`]: a COS value as JSON, for the annotation entries live carries as they are (`look`,
//! `keep`). Peer input: every conversion is bounded in depth, count and bytes.

use std::collections::BTreeMap;

use pdfcraft_cos::{Dict, Document, Object, PdfString};
use serde::{Deserialize, Serialize};

use super::{MAX_VAL_BYTES, MAX_VAL_DEPTH, MAX_VAL_NODES, obj_id};

/// One COS value. A string that reads back the same as text is `str`; any other string is `hex`.
/// `ref` is an indirect reference (`o<n>.<g>`), meaningful only in the file it came from: it is
/// carried, never written into another document.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Val {
    Null,
    Bool(bool),
    Int(i64),
    Real(f64),
    Name(String),
    Str(String),
    Hex(String),
    Ref(String),
    Arr(Vec<Val>),
    Dict(BTreeMap<String, Val>),
}

/// What reading or checking values may still use.
pub(crate) struct Budget {
    pub nodes: usize,
    pub bytes: usize,
}

impl Budget {
    pub(crate) fn new() -> Self {
        Self { nodes: MAX_VAL_NODES, bytes: MAX_VAL_BYTES }
    }

    fn take(&mut self, nodes: usize, bytes: usize) -> Option<()> {
        self.nodes = self.nodes.checked_sub(nodes)?;
        self.bytes = self.bytes.checked_sub(bytes)?;
        Some(())
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect()
}

/// `s` as a [`Val`]: `str` when writing that text gives the same bytes back, else `hex`.
pub(crate) fn string_val(s: &PdfString) -> Val {
    let text = s.to_text();
    if PdfString::text(&text).bytes == s.bytes { Val::Str(text) } else { Val::Hex(hex(&s.bytes)) }
}

/// `o` as a [`Val`]. With `follow`, references are read through (at most [`MAX_VAL_DEPTH`]
/// levels); without, they stay `ref`. A stream, or anything past the budget, is `None`.
pub(crate) fn from_obj(doc: &Document, o: &Object, follow: bool, depth: usize, budget: &mut Budget) -> Option<Val> {
    if depth > MAX_VAL_DEPTH {
        return None;
    }
    let held;
    let o = match o {
        Object::Ref(r) if follow => {
            held = doc.get(*r);
            if matches!(&*held, Object::Ref(_)) {
                return None;
            }
            &*held
        }
        other => other,
    };
    Some(match o {
        Object::Null => {
            budget.take(1, 0)?;
            Val::Null
        }
        Object::Bool(b) => {
            budget.take(1, 0)?;
            Val::Bool(*b)
        }
        Object::Int(i) => {
            budget.take(1, 0)?;
            Val::Int(*i)
        }
        Object::Real(x) if x.is_finite() => {
            budget.take(1, 0)?;
            Val::Real(*x)
        }
        Object::Real(_) | Object::Stream(_) => return None,
        Object::Name(n) => {
            budget.take(1, n.len())?;
            Val::Name(String::from_utf8_lossy(n).into_owned())
        }
        Object::String(s) => {
            budget.take(1, s.bytes.len().saturating_mul(2))?;
            string_val(s)
        }
        Object::Ref(r) => {
            budget.take(1, 0)?;
            Val::Ref(obj_id(*r))
        }
        Object::Array(a) => {
            budget.take(1, 0)?;
            Val::Arr(a.iter().map(|x| from_obj(doc, x, follow, depth + 1, budget)).collect::<Option<_>>()?)
        }
        Object::Dict(d) => {
            budget.take(1, 0)?;
            Val::Dict(dict_vals(doc, d, follow, depth + 1, budget)?)
        }
    })
}

fn dict_vals(doc: &Document, d: &Dict, follow: bool, depth: usize, budget: &mut Budget) -> Option<BTreeMap<String, Val>> {
    let mut out = BTreeMap::new();
    for (k, v) in d.iter() {
        budget.take(0, k.len())?;
        out.insert(String::from_utf8_lossy(k).into_owned(), from_obj(doc, v, follow, depth, budget)?);
    }
    Some(out)
}

/// `v` as a COS value. A `ref` has no meaning in this document, so a value holding one is `None`
/// (the entry is left out); so is a `hex` string that is not hex or a non-finite real.
pub(crate) fn to_obj(v: &Val) -> Option<Object> {
    Some(match v {
        Val::Null => Object::Null,
        Val::Bool(b) => Object::Bool(*b),
        Val::Int(i) => Object::Int(*i),
        Val::Real(x) if x.is_finite() => Object::Real(*x),
        Val::Real(_) | Val::Ref(_) => return None,
        Val::Name(n) => Object::name(n),
        Val::Str(s) => Object::String(PdfString::text(s)),
        Val::Hex(h) => Object::String(PdfString::literal(unhex(h)?)),
        Val::Arr(a) => Object::Array(a.iter().map(to_obj).collect::<Option<_>>()?),
        Val::Dict(d) => {
            let mut out = Dict::new();
            for (k, v) in d {
                out.set(k.as_bytes().to_vec(), to_obj(v)?);
            }
            Object::Dict(out)
        }
    })
}

/// Whether `v` keeps within the depth and the budget, with every real finite. Iterative over
/// a stack, so a hostile depth can't overflow it.
pub(crate) fn within(v: &Val, budget: &mut Budget) -> bool {
    let mut todo = vec![(v, 0usize)];
    while let Some((v, depth)) = todo.pop() {
        if depth > MAX_VAL_DEPTH {
            return false;
        }
        let bytes = match v {
            Val::Name(s) | Val::Str(s) | Val::Hex(s) | Val::Ref(s) => s.len(),
            Val::Real(x) if !x.is_finite() => return false,
            _ => 0,
        };
        if budget.take(1, bytes).is_none() {
            return false;
        }
        match v {
            Val::Arr(a) => todo.extend(a.iter().map(|x| (x, depth + 1))),
            Val::Dict(d) => {
                for (k, x) in d {
                    if budget.take(0, k.len()).is_none() {
                        return false;
                    }
                    todo.push((x, depth + 1));
                }
            }
            _ => {}
        }
    }
    true
}
