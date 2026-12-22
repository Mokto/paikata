//! `CharacterReference`, `CharacterEntityReference` and `NumericCharacterReference` parsing and
//! decoding, with `Config.CurrentCompatibilityMode` fixed to Jericho's default (IE).

use super::chars::is_white_space;
use super::entities::ENTITIES;

pub(super) const INVALID_CODE_POINT: i32 = -1;
const MAX_CODE_POINT: i32 = 0x10FFFF;
const MAX_NAME_LENGTH: usize = 8;

/// `Config.UnterminatedCharacterReferenceSettings`: the largest code point an unterminated
/// reference may decode to, or `INVALID_CODE_POINT` to reject unterminated references.
pub(super) struct Unterminated {
    entity: i32,
    decimal: i32,
    hexadecimal: i32,
}

pub(super) const ACCEPT_ALL: Unterminated = Unterminated {
    entity: MAX_CODE_POINT,
    decimal: MAX_CODE_POINT,
    hexadecimal: MAX_CODE_POINT,
};
const IE_INSIDE_ATTRIBUTE: Unterminated = Unterminated {
    entity: 0xFF,
    decimal: MAX_CODE_POINT,
    hexadecimal: MAX_CODE_POINT,
};
const IE_OUTSIDE_ATTRIBUTE: Unterminated = Unterminated {
    entity: 0xFF,
    decimal: MAX_CODE_POINT,
    hexadecimal: INVALID_CODE_POINT,
};

fn parse_char(text: &[u16], i: usize) -> Option<u16> {
    text.get(i).map(|&c| {
        if (0x41..=0x5A).contains(&c) {
            c ^ 0x20
        } else {
            c
        }
    })
}

/// `CharacterReference.construct` at `begin`: the reference's end and code point.
pub(super) fn construct(
    text: &[u16],
    begin: usize,
    settings: &Unterminated,
) -> Option<(usize, i32)> {
    if parse_char(text, begin)? != u16::from(b'&') {
        return None;
    }
    if parse_char(text, begin + 1)? == u16::from(b'#') {
        numeric(text, begin, settings)
    } else {
        entity(text, begin, settings.entity)
    }
}

fn numeric(text: &[u16], begin: usize, settings: &Unterminated) -> Option<(usize, i32)> {
    let mut digits_begin = begin + 2;
    let hex = parse_char(text, digits_begin)? == u16::from(b'x');
    if hex {
        digits_begin += 1;
    }
    let max = if hex {
        settings.hexadecimal
    } else {
        settings.decimal
    };
    let last = text.len() - 1;
    let mut x = digits_begin;
    let mut unterminated = false;
    let end = loop {
        let ch = parse_char(text, x)?;
        if ch == u16::from(b';') {
            break x + 1;
        }
        let digit = (0x30..=0x39).contains(&ch) || (hex && ((0x61..=0x66).contains(&ch)));
        if !digit {
            unterminated = true;
        } else if x == last {
            unterminated = true;
            x += 1;
        }
        if unterminated {
            if max == INVALID_CODE_POINT {
                return None;
            }
            break x;
        }
        x += 1;
    };
    let digits_end = if unterminated { end } else { end - 1 };
    let digits = &text[digits_begin..digits_end];
    if digits.is_empty() {
        return None;
    }
    let parsed = String::from_utf16(digits)
        .ok()
        .and_then(|d| i32::from_str_radix(&d, if hex { 16 } else { 10 }).ok());
    let code_point = match parsed {
        Some(v) if unterminated && v > max => return None,
        Some(v) if v > MAX_CODE_POINT => INVALID_CODE_POINT,
        Some(v) => v,
        None if unterminated => return None,
        None => INVALID_CODE_POINT,
    };
    Some((end, code_point))
}

fn entity(text: &[u16], begin: usize, max: i32) -> Option<(usize, i32)> {
    let name_begin = begin + 1;
    let last = text.len() - 1;
    let mut x = name_begin;
    let mut unterminated = false;
    let end = loop {
        let ch = *text.get(x)?;
        if ch == u16::from(b';') {
            break x + 1;
        }
        if !(ch < 0x80 && (ch as u8).is_ascii_alphanumeric()) {
            unterminated = true;
        } else if x == last {
            unterminated = true;
            x += 1;
        }
        if unterminated {
            if max == INVALID_CODE_POINT {
                return None;
            }
            break x;
        }
        x += 1;
        if x > name_begin + MAX_NAME_LENGTH {
            return None;
        }
    };
    let name_end = if unterminated { end } else { end - 1 };
    let name: String = text[name_begin..name_end]
        .iter()
        .map(|&c| c as u8 as char)
        .collect();
    let code_point = code_point_from_name(&name);
    if code_point == INVALID_CODE_POINT || (unterminated && code_point > max) {
        return None;
    }
    Some((end, code_point))
}

fn code_point_from_name(name: &str) -> i32 {
    let find = |n: &str| ENTITIES.binary_search_by(|(e, _)| (*e).cmp(n)).ok();
    find(name)
        .or_else(|| find(&name.to_ascii_lowercase()))
        .map_or(INVALID_CODE_POINT, |i| i32::from(ENTITIES[i].1))
}

/// `CharacterReference.appendCharTo` with `Config.ConvertNonBreakingSpaces` on.
fn append_char(out: &mut Vec<u16>, code_point: i32) {
    if code_point >= 0x10000 {
        let c = (code_point - 0x10000) as u32;
        out.push(0xD800 + (c >> 10) as u16);
        out.push(0xDC00 + (c & 0x3FF) as u16);
    } else if code_point == 0xA0 {
        out.push(0x20);
    } else {
        out.push(code_point as u16);
    }
}

/// `CharacterReference.decode(text[begin..end], insideAttributeValue)`. References are recognised
/// against the whole of `text`, so one may run past `end` exactly as in Jericho.
pub(super) fn decode(text: &[u16], begin: usize, end: usize, inside_attribute: bool) -> Vec<u16> {
    let settings = if inside_attribute {
        &IE_INSIDE_ATTRIBUTE
    } else {
        &IE_OUTSIDE_ATTRIBUTE
    };
    let ampersand = |from: usize| (from..end).find(|&i| text[i] == u16::from(b'&'));
    let mut out = Vec::with_capacity(end - begin);
    let mut copied = begin;
    let mut pos = ampersand(begin);
    while let Some(p) = pos {
        if let Some((reference_end, code_point)) = construct(text, p, settings) {
            out.extend_from_slice(&text[copied..p]);
            append_char(&mut out, code_point);
            copied = reference_end;
            pos = ampersand(copied);
        } else {
            pos = ampersand(p + 1);
        }
    }
    if copied < end {
        out.extend_from_slice(&text[copied..end]);
    }
    out
}

/// `Segment.appendCollapseWhiteSpace`.
pub(super) fn collapse_white_space(text: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(text.len());
    let mut last_was_white_space = false;
    for &c in text.iter().skip_while(|&&c| is_white_space(c)) {
        if is_white_space(c) {
            last_was_white_space = true;
        } else {
            if last_was_white_space {
                out.push(0x20);
                last_was_white_space = false;
            }
            out.push(c);
        }
    }
    out
}

/// `CharacterReference.decodeCollapseWhiteSpace`.
pub(super) fn decode_collapse_white_space(text: &[u16]) -> Vec<u16> {
    let collapsed = collapse_white_space(text);
    decode(&collapsed, 0, collapsed.len(), false)
}
