//! Presence: where each editor is, in stable ids.
//!
//! The payload is `{"page": <page id>, "at": [x, y] | null, "annot": <annotation id> | null,
//! "editing": bool}`. `craft-live` sends it at most five times a second. A payload from a peer is
//! read with caps: ids at most [`ID_MAX`] bytes and of the id forms, coordinates finite and within
//! ±1e7; anything else drops the caret, never a panic.

use serde_json::{Value, json};

use crate::schema::is_live_id;

/// The longest id a payload names.
pub const ID_MAX: usize = 48;
/// The largest coordinate taken.
const COORD_MAX: f64 = 1.0e7;
/// The largest payload read, in serialized bytes.
const PAYLOAD_MAX: usize = 1024;

/// One editor's presence.
#[derive(Clone, Debug, PartialEq)]
pub struct Presence {
    pub page: String,
    pub at: Option<[f64; 2]>,
    pub annot: Option<String>,
    pub editing: bool,
}

fn is_ref_id(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('o') else { return false };
    let Some((n, g)) = rest.split_once('.') else { return false };
    let digits = |x: &str| !x.is_empty() && x.len() <= 10 && x.bytes().all(|b| b.is_ascii_digit());
    digits(n) && digits(g)
}

fn is_annot_id(s: &str) -> bool {
    is_live_id(s)
        || is_ref_id(s)
        || s.strip_prefix('p')
            .and_then(|r| r.split_once('#'))
            .is_some_and(|(p, i)| is_ref_id(&format!("o{p}")) && !i.is_empty() && i.len() <= 6 && i.bytes().all(|b| b.is_ascii_digit()))
}

impl Presence {
    /// The payload to send.
    #[must_use]
    pub fn to_payload(&self) -> Value {
        json!({"page": self.page, "at": self.at, "annot": self.annot, "editing": self.editing})
    }

    /// A peer's payload; `None` for anything that is not one.
    #[must_use]
    pub fn from_payload(v: &Value) -> Option<Presence> {
        if serde_json::to_vec(v).map_or(true, |b| b.len() > PAYLOAD_MAX) {
            return None;
        }
        let page = v.get("page")?.as_str().filter(|p| p.len() <= ID_MAX && (is_live_id(p) || is_ref_id(p)))?.to_owned();
        let at = match v.get("at") {
            None | Some(Value::Null) => None,
            Some(a) => {
                let a = a.as_array().filter(|a| a.len() == 2)?;
                let x = a[0].as_f64().filter(|x| x.is_finite() && x.abs() <= COORD_MAX)?;
                let y = a[1].as_f64().filter(|y| y.is_finite() && y.abs() <= COORD_MAX)?;
                Some([x, y])
            }
        };
        let annot = match v.get("annot") {
            None | Some(Value::Null) => None,
            Some(a) => Some(a.as_str().filter(|a| a.len() <= ID_MAX && is_annot_id(a))?.to_owned()),
        };
        let editing = match v.get("editing") {
            None => false,
            Some(e) => e.as_bool()?,
        };
        Some(Presence { page, at, annot, editing })
    }
}
