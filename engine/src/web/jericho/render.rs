//! `Renderer` and `RendererCSS`, with `setMaxLineLength(0)` and otherwise default settings.

use super::charref::{decode, decode_collapse_white_space};
use super::chars::{is_space_char, is_white_space, java_lower, trim, utf16};
use super::parse::{ElemId, Parser, Pos};

const NO_MARGIN: i32 = -1;
const UNORDERED_LIST: i32 = -1;
const MAX_LINE_LENGTH: i32 = 0;
/// `setMaxLineLength(0)` leaves the default `hrLineLength` of 76-4.
const HR_LINE_LENGTH: i32 = 72;
const NEW_LINE: &[u16] = &[0x0D, 0x0A];
const BLOCK_INDENT_SIZE: i32 = 4;
const LIST_INDENT_SIZE: i32 = 6;
const LIST_BULLETS: [u16; 4] = [0x2A, 0x6F, 0x2B, 0x23];
const TABLE_CELL_SEPARATOR: &[u16] = &[0x20, 0x09];

#[derive(Clone, Copy)]
enum Block {
    Standard,
    Hr,
    List(i32),
    Li,
    Pre,
}

#[derive(Clone, Copy)]
enum Handler {
    Remove,
    Inline,
    Block(i32, i32, bool, Block),
    A,
    Br,
    AlternateText,
    Td,
}

/// `Renderer.ELEMENT_HANDLERS`; font styles render as inline because decoration is off.
fn handler(name: &str) -> Handler {
    use Handler::*;
    let block = |top, bottom, indent| Block(top, bottom, indent, self::Block::Standard);
    match name {
        "a" => A,
        "address" | "caption" | "div" | "dt" | "legend" | "tr" => block(0, 0, false),
        "applet" | "img" | "input" => AlternateText,
        "blockquote" => block(1, 1, true),
        "br" => Br,
        "button" | "head" | "map" | "noframes" | "noscript" | "script" | "select" | "style"
        | "textarea" => Remove,
        "center" | "fieldset" | "form" | "p" => block(1, 1, false),
        "dd" => block(0, 0, true),
        "dir" | "menu" | "ul" => Block(0, 0, false, self::Block::List(UNORDERED_LIST)),
        "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => block(2, 1, false),
        "hr" => Block(0, 0, false, self::Block::Hr),
        "li" => Block(0, 0, false, self::Block::Li),
        "ol" => Block(0, 0, false, self::Block::List(0)),
        "pre" => Block(1, 1, false, self::Block::Pre),
        "td" | "th" => Td,
        _ => Inline,
    }
}

struct Processor<'a> {
    p: &'a mut Parser,
    out: Vec<u16>,
    rendered_index: Pos,
    at_start_of_line: bool,
    skip_initial_new_lines: bool,
    col: i32,
    list_indent_level: i32,
    indent_size: i32,
    block_vertical_margin: i32,
    preformatted: bool,
    last_char_white_space: bool,
    bullet: bool,
    list_bullet_number: i32,
}

/// `Renderer.toString()` for the segment `begin..end`; `is_source` when it is the whole `Source`.
pub(super) fn render(p: &mut Parser, begin: Pos, end: Pos, is_source: bool) -> Vec<u16> {
    let children = if is_source {
        p.source_children()
    } else {
        p.segment_children(begin, end)
    };
    let mut x = Processor {
        p,
        out: Vec::new(),
        rendered_index: 0,
        at_start_of_line: true,
        skip_initial_new_lines: true,
        col: 0,
        list_indent_level: 0,
        indent_size: 0,
        block_vertical_margin: NO_MARGIN,
        preformatted: false,
        last_char_white_space: false,
        bullet: false,
        list_bullet_number: 0,
    };
    x.append_segment_processing_child_elements(begin, end, &children);
    x.out
}

impl Processor<'_> {
    fn append_element_content(&mut self, element: ElemId) {
        let start_end = self.p.tags[self.p.elems[element].start_tag].end;
        let content_end = self.p.elems[element].content_end(&self.p.tags);
        if start_end == content_end || self.rendered_index >= content_end {
            return;
        }
        let children = self.p.element_children(element);
        self.append_segment_processing_child_elements(
            self.rendered_index.max(start_end),
            content_end,
            &children,
        );
    }

    fn append_segment_processing_child_elements(
        &mut self,
        begin: Pos,
        end: Pos,
        children: &[ElemId],
    ) {
        let mut index = begin;
        for &child in children {
            let (child_begin, child_end) = (self.p.elems[child].begin, self.p.elems[child].end);
            if index >= child_end {
                continue;
            }
            if index < child_begin {
                self.append_segment_removing_tags(index, child_begin);
            }
            self.process(child);
            index = self.rendered_index.max(child_end);
        }
        if index < end {
            self.append_segment_removing_tags(index, end);
        }
    }

    fn append_segment_removing_tags(&mut self, begin: Pos, end: Pos) {
        let mut index = begin;
        while let Some(tag) = self.p.next_tag(index) {
            let (tag_begin, tag_end) = (self.p.tags[tag].begin, self.p.tags[tag].end);
            if tag_begin >= end {
                break;
            }
            self.append_segment(index, tag_begin);
            index = tag_end;
        }
        self.append_segment(index, end);
    }

    fn append_segment(&mut self, begin: Pos, end: Pos) {
        let begin = begin.max(self.rendered_index);
        if begin >= end {
            return;
        }
        if self.preformatted {
            self.append_preformatted_segment(begin, end);
        } else {
            self.append_non_preformatted_segment(begin, end);
        }
        self.rendered_index = self.rendered_index.max(end);
    }

    fn append_preformatted_segment(&mut self, begin: Pos, end: Pos) {
        if self.is_block_boundary() {
            self.append_block_vertical_margin();
        }
        let slice = &self.p.text[begin as usize..end as usize];
        let text = decode(slice, 0, slice.len(), false);
        let mut i = 0;
        while i < text.len() {
            match text[i] {
                0x0A => self.new_line(),
                0x0D => {
                    self.new_line();
                    if i + 1 == text.len() {
                        break;
                    }
                    if text[i + 1] == 0x0A {
                        i += 1;
                    }
                }
                ch => self.append_char(ch),
            }
            i += 1;
        }
    }

    fn append_non_preformatted_segment(&mut self, begin: Pos, end: Pos) {
        let text = decode_collapse_white_space(&self.p.text[begin as usize..end as usize]);
        if text.is_empty() {
            self.last_char_white_space = true;
            return;
        }
        let start = is_white_space(self.p.text[begin as usize]);
        let end = is_white_space(self.p.text[end as usize - 1]);
        self.append_non_preformatted_text(&text, start, end);
    }

    fn append_text(&mut self, text: &[u16]) {
        let (start, end) = (
            is_white_space(text[0]),
            is_white_space(text[text.len() - 1]),
        );
        self.append_non_preformatted_text(text, start, end);
    }

    fn append_non_preformatted_text(
        &mut self,
        text: &[u16],
        white_space_at_start: bool,
        white_space_at_end: bool,
    ) {
        if self.is_block_boundary() {
            self.append_block_vertical_margin();
        } else if self.last_char_white_space || white_space_at_start {
            self.append_char(0x20);
        }
        let mut text_index = 0;
        let mut i = 0;
        self.last_char_white_space = false;
        let from = utf16("From ");
        loop {
            while i < text.len() {
                if text[i] != 0x20
                    || (i + 1 < text.len() && text[i + 1] == u16::from(b'>'))
                    || (i + 6 < text.len() && text[i + 1..].starts_with(&from))
                {
                    i += 1;
                    continue;
                }
                break;
            }
            if MAX_LINE_LENGTH > 0 && self.col + (i - text_index) as i32 + 1 >= MAX_LINE_LENGTH {
                if self.last_char_white_space && (self.list_indent_level | self.indent_size) == 0 {
                    self.append_char(0x20);
                }
                self.start_new_line(0);
            } else if self.last_char_white_space {
                self.append_char(0x20);
            }
            self.append_units(&text[text_index..i]);
            if i == text.len() {
                break;
            }
            self.last_char_white_space = true;
            i += 1;
            text_index = i;
        }
        self.last_char_white_space = white_space_at_end;
    }

    fn is_block_boundary(&self) -> bool {
        self.block_vertical_margin != NO_MARGIN
    }

    fn append_block_vertical_margin(&mut self) {
        if self.skip_initial_new_lines {
            self.skip_initial_new_lines = false;
            let indent_col = self.indent_size + self.list_indent_level * LIST_INDENT_SIZE;
            if self.col == indent_col {
                self.at_start_of_line = false;
            } else if self.bullet || self.col > indent_col {
                self.start_new_line(0);
            } else {
                while indent_col > self.col {
                    self.out.push(0x20);
                    self.col += 1;
                }
                self.at_start_of_line = false;
            }
        } else {
            self.start_new_line(self.block_vertical_margin);
        }
        self.block_vertical_margin = NO_MARGIN;
    }

    fn block_boundary(&mut self, vertical_margin: i32) {
        self.block_vertical_margin = self.block_vertical_margin.max(vertical_margin);
    }

    fn start_new_line(&mut self, vertical_margin: i32) {
        let required = vertical_margin + i32::from(!self.at_start_of_line);
        for _ in 0..required {
            self.out.extend_from_slice(NEW_LINE);
        }
        self.at_start_of_line = true;
        self.col = 0;
    }

    fn new_line(&mut self) {
        self.out.extend_from_slice(NEW_LINE);
        self.at_start_of_line = true;
        self.col = 0;
    }

    fn append_text_init(&mut self) {
        self.skip_initial_new_lines = false;
        if self.at_start_of_line {
            self.append_indent();
        }
    }

    fn spaces(&mut self, count: i32) {
        for _ in 0..count {
            self.out.push(0x20);
        }
    }

    fn append_indent(&mut self) {
        self.spaces(self.indent_size);
        if self.bullet {
            self.spaces((self.list_indent_level - 1) * LIST_INDENT_SIZE);
            if self.list_bullet_number == UNORDERED_LIST {
                self.spaces(LIST_INDENT_SIZE - 2);
                // Java would throw for a negative index; a bulleted level is always at least 1.
                let bullet = (self.list_indent_level - 1).rem_euclid(LIST_BULLETS.len() as i32);
                self.out.push(LIST_BULLETS[bullet as usize]);
                self.out.push(0x20);
            } else {
                let number = utf16(&self.list_bullet_number.to_string());
                self.spaces(LIST_INDENT_SIZE - number.len() as i32 - 2);
                self.out.extend_from_slice(&number);
                self.out.extend_from_slice(&utf16(". "));
            }
            self.bullet = false;
        } else {
            self.spaces(self.list_indent_level * LIST_INDENT_SIZE);
        }
        self.col = self.indent_size + self.list_indent_level * LIST_INDENT_SIZE;
        self.at_start_of_line = false;
    }

    fn append_char(&mut self, ch: u16) {
        self.append_text_init();
        self.out.push(ch);
        self.col += 1;
    }

    fn append_units(&mut self, text: &[u16]) {
        self.append_text_init();
        self.out.extend_from_slice(text);
        self.col += text.len() as i32;
    }

    fn attribute(&self, element: ElemId, name: &str) -> Option<Vec<u16>> {
        self.p
            .attribute_value(self.p.elems[element].start_tag, name)
    }

    fn process(&mut self, element: ElemId) {
        let start = self.p.elems[element].start_tag;
        let handler = if self.p.tags[start].tag_type.is_server_tag() {
            Handler::Remove
        } else {
            handler(&self.p.tags[start].name)
        };
        match handler {
            Handler::Remove => {}
            Handler::Inline => self.append_element_content(element),
            Handler::Block(top, bottom, indent, block) => {
                let style = self.attribute(element, "style");
                self.block_boundary(css_margin(style.as_deref(), Side::Top, top));
                let default_left = if indent { BLOCK_INDENT_SIZE } else { 0 };
                let mut left_margin = css_margin(style.as_deref(), Side::Left, default_left);
                if left_margin > MAX_LINE_LENGTH - self.indent_size {
                    left_margin = MAX_LINE_LENGTH - self.indent_size;
                }
                self.indent_size += left_margin;
                self.process_block_content(element, block);
                self.indent_size -= left_margin;
                let style = self.attribute(element, "style");
                self.block_boundary(css_margin(style.as_deref(), Side::Bottom, bottom));
            }
            Handler::A => self.process_a(element),
            Handler::Br => {
                if self.is_block_boundary()
                    && !self.at_start_of_line
                    && !self.skip_initial_new_lines
                {
                    self.new_line();
                }
                self.new_line();
                self.block_boundary(0);
            }
            Handler::AlternateText => {
                if &*self.p.tags[start].name == "area" {
                    return;
                }
                let Some(alt) = self.attribute(element, "alt").filter(|a| !a.is_empty()) else {
                    return;
                };
                let mut text = vec![u16::from(b'[')];
                text.extend_from_slice(&alt);
                text.push(u16::from(b']'));
                self.append_text(&text);
            }
            Handler::Td => {
                if !self.is_block_boundary() {
                    self.append_units(TABLE_CELL_SEPARATOR);
                }
                self.last_char_white_space = false;
                self.append_element_content(element);
            }
        }
    }

    fn process_block_content(&mut self, element: ElemId, block: Block) {
        match block {
            Block::Standard => self.append_element_content(element),
            Block::Hr => {
                self.append_block_vertical_margin();
                if HR_LINE_LENGTH > 0 {
                    self.append_char(u16::from(b'-'));
                    for _ in self.col..HR_LINE_LENGTH {
                        self.out.push(u16::from(b'-'));
                    }
                    self.col = HR_LINE_LENGTH;
                }
            }
            Block::List(initial) => {
                let old = self.list_bullet_number;
                self.list_bullet_number = initial;
                self.list_indent_level += 1;
                self.append_element_content(element);
                self.list_indent_level -= 1;
                self.list_bullet_number = old;
            }
            Block::Li => {
                if self.list_bullet_number != UNORDERED_LIST {
                    self.list_bullet_number += 1;
                }
                self.bullet = true;
                self.append_block_vertical_margin();
                self.append_indent();
                self.skip_initial_new_lines = true;
                self.block_boundary(0);
                self.append_element_content(element);
                self.bullet = false;
            }
            Block::Pre => {
                let old = self.preformatted;
                self.preformatted = true;
                self.append_element_content(element);
                self.preformatted = old;
            }
        }
    }

    fn process_a(&mut self, element: ElemId) {
        let href = self.attribute(element, "href");
        let rendered = href
            .as_ref()
            .filter(|h| !h.starts_with(&utf16("javascript:")) && is_absolute_uri(h));
        let Some(href) = rendered else {
            self.append_element_content(element);
            return;
        };
        let mut url = vec![u16::from(b'<')];
        url.extend_from_slice(href);
        url.push(u16::from(b'>'));
        let content = {
            let e = &self.p.elems[element];
            let begin = self.p.tags[e.start_tag].end as usize;
            self.p.text[begin..e.content_end(&self.p.tags) as usize].to_vec()
        };
        let display_content = informal_url(href) != informal_url(&content);
        let mut link_length = url.len() as i32;
        if display_content {
            self.append_element_content(element);
            link_length += 1;
        }
        if MAX_LINE_LENGTH > 0 && self.col + link_length >= MAX_LINE_LENGTH {
            self.start_new_line(0);
        } else if display_content {
            self.append_char(0x20);
        }
        self.append_units(&url);
        self.last_char_white_space = true;
    }
}

fn informal_url(url: &[u16]) -> &[u16] {
    let url = url.strip_prefix(&utf16("http://")[..]).unwrap_or(url);
    url.strip_suffix(&[u16::from(b'/')]).unwrap_or(url)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Top,
    Bottom,
    Left,
}

impl Side {
    fn name(self) -> &'static str {
        match self {
            Side::Top => "top",
            Side::Bottom => "bottom",
            Side::Left => "left",
        }
    }

    /// `Side.ordinal()` in Jericho's `top, right, bottom, left` order.
    fn ordinal(self) -> usize {
        match self {
            Side::Top => 0,
            Side::Bottom => 2,
            Side::Left => 3,
        }
    }
}

/// `String.split(regex)` with Java's removal of trailing empty strings.
fn java_split(s: &[u16], separator: impl Fn(u16) -> bool, collapse: bool) -> Vec<&[u16]> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < s.len() {
        if separator(s[i]) {
            parts.push(&s[start..i]);
            i += 1;
            while collapse && i < s.len() && separator(s[i]) {
                i += 1;
            }
            start = i;
        } else {
            i += 1;
        }
    }
    parts.push(&s[start..]);
    if parts.len() > 1 || !s.is_empty() {
        while parts.last().is_some_and(|p| p.is_empty()) && parts.len() > 1 {
            parts.pop();
        }
        if parts.len() == 1 && parts[0].is_empty() && !s.is_empty() {
            parts.pop();
        }
    }
    parts
}

/// `RendererCSS.getMargin`.
fn css_margin(css: Option<&[u16]>, side: Side, default: i32) -> i32 {
    let Some(css) = css else {
        return default;
    };
    let styles: Vec<Vec<u16>> = java_split(css, |c| c == u16::from(b';'), false)
        .into_iter()
        .map(|s| trim(&java_lower(s)).to_vec())
        .collect();
    let margin = style_value(&styles, side, "margin");
    let padding = style_value(&styles, side, "padding");
    if margin == -1 {
        return if padding != -1 { padding } else { default };
    }
    if padding != -1 {
        margin + padding
    } else {
        margin
    }
}

/// `RendererCSS.getStyleValue`.
fn style_value(styles: &[Vec<u16>], side: Side, style_name: &str) -> i32 {
    let name = utf16(style_name);
    let side_name = utf16(side.name());
    let mut combined = -1;
    for style in styles {
        if style.len() <= name.len() + 1 || !style.starts_with(&name) {
            continue;
        }
        let Some(colon) = style.iter().position(|&c| c == u16::from(b':')) else {
            continue;
        };
        let mut value: &[u16] = trim(&style[colon + 1..]);
        if value.is_empty() {
            continue;
        }
        let mut explicit_side = false;
        let mut name_end = name.len();
        if style[name.len()] == u16::from(b'-') && style[name.len() + 1..].starts_with(&side_name) {
            explicit_side = true;
            name_end = name.len() + 1 + side_name.len();
            if style.len() <= name_end + 1 {
                continue;
            }
        }
        if name_end != colon && !is_white_space(style[name_end]) {
            continue;
        }
        if !explicit_side {
            let items = java_split(
                value,
                |c| matches!(c, 0x20 | 0x09 | 0x0A | 0x0B | 0x0C | 0x0D),
                true,
            );
            let index = match items.len() {
                0 => continue,
                1 => 0,
                2 => side.ordinal() % 2,
                3 if side == Side::Left => 1,
                _ => side.ordinal(),
            };
            value = trim(items[index]);
        }
        if value.is_empty() || value[value.len() - 1] == u16::from(b'%') {
            continue;
        }
        if value == utf16("auto") || value == utf16("inherit") {
            continue;
        }
        let parsed = if value.len() < 3 {
            if value != utf16("0") {
                continue;
            }
            0
        } else {
            let unit = String::from_utf16_lossy(&value[value.len() - 2..]);
            let factor: f32 = match unit.as_str() {
                "em" | "ex" => 1.0,
                "px" => 0.125,
                "in" => 8.0,
                "cm" => 3.0,
                "mm" => 0.3,
                "pt" => 0.1,
                "pc" => 1.2,
                _ => continue,
            };
            let Some(raw) = java_parse_float(&value[..value.len() - 2]) else {
                continue;
            };
            java_round(raw * factor)
        };
        if explicit_side {
            return parsed;
        }
        combined = parsed;
    }
    combined
}

/// `Math.round(float)`.
fn java_round(x: f32) -> i32 {
    if x.is_nan() {
        return 0;
    }
    (f64::from(x) + 0.5).floor() as i32
}

/// `Float.parseFloat`. ponytail: hexadecimal floats go through f64 first, so they may round
/// differently from Java in the last bit; implement Java's direct hex-to-float rounding if one matters.
fn java_parse_float(s: &[u16]) -> Option<f32> {
    let s = String::from_utf16(trim(s)).ok()?;
    let b = s.as_bytes();
    let mut i = 0;
    let negative = match b.first() {
        Some(b'-') => {
            i = 1;
            true
        }
        Some(b'+') => {
            i = 1;
            false
        }
        _ => false,
    };
    let rest = &s[i..];
    if rest == "NaN" {
        return Some(f32::NAN);
    }
    if rest == "Infinity" {
        return Some(if negative {
            f32::NEG_INFINITY
        } else {
            f32::INFINITY
        });
    }
    let rest = rest.strip_suffix(['f', 'F', 'd', 'D']).unwrap_or(rest);
    let value = if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        parse_hex_float(hex)?
    } else {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let mut j = digits;
        let mut fraction = 0;
        if rest.as_bytes().get(j) == Some(&b'.') {
            j += 1;
            fraction = rest[j..].bytes().take_while(u8::is_ascii_digit).count();
            j += fraction;
        }
        if digits + fraction == 0 {
            return None;
        }
        if matches!(rest.as_bytes().get(j), Some(b'e' | b'E')) {
            j += 1;
            if matches!(rest.as_bytes().get(j), Some(b'+' | b'-')) {
                j += 1;
            }
            let exponent = rest[j..].bytes().take_while(u8::is_ascii_digit).count();
            if exponent == 0 {
                return None;
            }
            j += exponent;
        }
        if j != rest.len() {
            return None;
        }
        rest.parse::<f32>().ok()?
    };
    Some(if negative { -value } else { value })
}

fn parse_hex_float(s: &str) -> Option<f32> {
    let (mantissa, exponent) = s.split_once(['p', 'P'])?;
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if whole.is_empty() && fraction.is_empty() {
        return None;
    }
    if !whole
        .bytes()
        .chain(fraction.bytes())
        .all(|c| c.is_ascii_hexdigit())
    {
        return None;
    }
    let exponent_digits = exponent.strip_prefix(['+', '-']).unwrap_or(exponent);
    if exponent_digits.is_empty() || !exponent_digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut value = 0f64;
    for c in whole.chars().chain(fraction.chars()) {
        value = value * 16.0 + f64::from(c.to_digit(16)?);
    }
    let exponent: i32 = exponent.parse().unwrap_or(if exponent.starts_with('-') {
        i32::MIN / 2
    } else {
        i32::MAX / 2
    });
    let scale = exponent.saturating_sub(4 * fraction.len() as i32);
    Some((value * 2f64.powi(scale)) as f32)
}

/// `new URI(href).isAbsolute()`, false where the constructor throws `URISyntaxException`.
fn is_absolute_uri(input: &[u16]) -> bool {
    UriParser {
        input,
        ipv6_byte_count: 0,
    }
    .parse()
    .unwrap_or(false)
}

const L_DIGIT: u64 = 0x3FF000000000000;
const H_ALPHA: u64 = 0x7FFFFFE07FFFFFE;
const L_ALPHANUM: u64 = L_DIGIT;
const H_ALPHANUM: u64 = H_ALPHA;
const L_HEX: u64 = L_DIGIT;
const H_HEX: u64 = 0x7E0000007E;
const L_MARK: u64 = 0x678200000000;
const H_MARK: u64 = 0x4000000080000000;
const L_UNRESERVED: u64 = L_ALPHANUM | L_MARK;
const H_UNRESERVED: u64 = H_ALPHANUM | H_MARK;
const L_RESERVED: u64 = 0xAC00985000000000;
const H_RESERVED: u64 = 0x28000001;
const L_ESCAPED: u64 = 1;
const L_URIC: u64 = L_RESERVED | L_UNRESERVED | L_ESCAPED;
const H_URIC: u64 = H_RESERVED | H_UNRESERVED;
const L_PCHAR: u64 = L_UNRESERVED | L_ESCAPED | 0x2400185000000000;
const H_PCHAR: u64 = H_UNRESERVED | 0x1;
const L_PATH: u64 = L_PCHAR | 0x800800000000000;
const H_PATH: u64 = H_PCHAR;
const L_DASH: u64 = 0x200000000000;
const L_DOT: u64 = 0x400000000000;
const L_USERINFO: u64 = L_UNRESERVED | L_ESCAPED | 0x2C00185000000000;
const H_USERINFO: u64 = H_UNRESERVED;
const L_REG_NAME: u64 = L_UNRESERVED | L_ESCAPED | 0x2C00185000000000;
const H_REG_NAME: u64 = H_UNRESERVED | 0x1;
const L_SERVER: u64 = L_USERINFO | L_ALPHANUM | L_DASH | 0x400400000000000;
const H_SERVER: u64 = H_USERINFO | H_ALPHANUM | 0x28000001;
const L_SERVER_PERCENT: u64 = L_SERVER | 0x2000000000;
const H_SERVER_PERCENT: u64 = H_SERVER;
const L_SCHEME: u64 = L_DIGIT | 0x680000000000;
const H_SCHEME: u64 = H_ALPHA;
const L_SCOPE_ID: u64 = L_ALPHANUM | 0x400000000000;
const H_SCOPE_ID: u64 = H_ALPHANUM | 0x80000000;

fn mask_match(c: u16, low: u64, high: u64) -> bool {
    match c {
        0 => false,
        1..=63 => (1u64 << c) & low != 0,
        64..=127 => (1u64 << (c - 64)) & high != 0,
        _ => false,
    }
}

/// `Character.isISOControl`.
fn is_iso_control(c: u16) -> bool {
    c <= 0x1F || (0x7F..=0x9F).contains(&c)
}

/// A `URISyntaxException` (or the stray `NumberFormatException` Jericho would not catch either).
struct Invalid;

/// `java.net.URI.Parser` from OpenJDK 17, keeping only what decides success and the scheme.
struct UriParser<'a> {
    input: &'a [u16],
    ipv6_byte_count: i32,
}

type U<T> = Result<T, Invalid>;

impl UriParser<'_> {
    fn ch(&self, i: usize) -> u16 {
        self.input[i]
    }

    fn at(&self, start: usize, end: usize, c: u8) -> bool {
        start < end && self.ch(start) == u16::from(c)
    }

    fn at_str(&self, start: usize, end: usize, s: &str) -> bool {
        let s = s.as_bytes();
        s.len() <= end.saturating_sub(start)
            && s.iter()
                .enumerate()
                .all(|(i, &c)| self.ch(start + i) == u16::from(c))
    }

    fn scan_char(&self, start: usize, end: usize, c: u8) -> usize {
        if self.at(start, end, c) {
            start + 1
        } else {
            start
        }
    }

    /// `scan(start, end, err, stop)`: `None` for -1.
    fn scan_err_stop(&self, start: usize, end: usize, err: &str, stop: &str) -> Option<usize> {
        let mut p = start;
        while p < end {
            let c = self.ch(p);
            if err.bytes().any(|e| u16::from(e) == c) {
                return None;
            }
            if stop.bytes().any(|s| u16::from(s) == c) {
                break;
            }
            p += 1;
        }
        Some(p)
    }

    fn scan_stop(&self, start: usize, end: usize, stop: &str) -> usize {
        self.scan_err_stop(start, end, "", stop).unwrap_or(start)
    }

    fn scan_escape(&self, p: usize, n: usize, c: u16) -> U<usize> {
        if c == u16::from(b'%') {
            if p + 3 <= n
                && mask_match(self.ch(p + 1), L_HEX, H_HEX)
                && mask_match(self.ch(p + 2), L_HEX, H_HEX)
            {
                return Ok(p + 3);
            }
            return Err(Invalid);
        }
        if c > 128 && !is_space_char(c) && !is_iso_control(c) {
            return Ok(p + 1);
        }
        Ok(p)
    }

    fn scan_mask(&self, start: usize, n: usize, low: u64, high: u64) -> U<usize> {
        let mut p = start;
        while p < n {
            let c = self.ch(p);
            if mask_match(c, low, high) {
                p += 1;
                continue;
            }
            if low & L_ESCAPED != 0 {
                let q = self.scan_escape(p, n, c)?;
                if q > p {
                    p = q;
                    continue;
                }
            }
            break;
        }
        Ok(p)
    }

    fn check_chars(&self, start: usize, end: usize, low: u64, high: u64) -> U<()> {
        if self.scan_mask(start, end, low, high)? < end {
            return Err(Invalid);
        }
        Ok(())
    }

    /// `parse(false)`; `Ok(true)` when a scheme was found.
    fn parse(&mut self) -> U<bool> {
        let n = self.input.len();
        let mut p;
        let scheme = match self.scan_err_stop(0, n, "/?#", ":") {
            Some(colon) if self.at(colon, n, b':') => {
                if colon == 0 {
                    return Err(Invalid);
                }
                self.check_chars(0, 1, 0, H_ALPHA)?;
                self.check_chars(1, colon, L_SCHEME, H_SCHEME)?;
                p = colon + 1;
                if self.at(p, n, b'/') {
                    p = self.parse_hierarchical(p, n)?;
                } else {
                    let q = self.scan_stop(p, n, "#");
                    if q <= p {
                        return Err(Invalid);
                    }
                    self.check_chars(p, q, L_URIC, H_URIC)?;
                    p = q;
                }
                true
            }
            _ => {
                p = self.parse_hierarchical(0, n)?;
                false
            }
        };
        if self.at(p, n, b'#') {
            self.check_chars(p + 1, n, L_URIC, H_URIC)?;
            p = n;
        }
        if p < n {
            return Err(Invalid);
        }
        Ok(scheme)
    }

    fn parse_hierarchical(&mut self, start: usize, n: usize) -> U<usize> {
        let mut p = start;
        if self.at(p, n, b'/') && self.at(p + 1, n, b'/') {
            p += 2;
            let q = self.scan_stop(p, n, "/?#");
            if q > p {
                p = self.parse_authority(p, q)?;
            } else if q >= n {
                return Err(Invalid);
            }
        }
        let q = self.scan_stop(p, n, "?#");
        self.check_chars(p, q, L_PATH, H_PATH)?;
        p = q;
        if self.at(p, n, b'?') {
            p += 1;
            let q = self.scan_stop(p, n, "#");
            self.check_chars(p, q, L_URIC, H_URIC)?;
            p = q;
        }
        Ok(p)
    }

    fn parse_authority(&mut self, p: usize, n: usize) -> U<usize> {
        let server_chars = if self.scan_stop(p, n, "]") > p {
            self.scan_mask(p, n, L_SERVER_PERCENT, H_SERVER_PERCENT)? == n
        } else {
            self.scan_mask(p, n, L_SERVER, H_SERVER)? == n
        };
        let reg_chars = self.scan_mask(p, n, L_REG_NAME, H_REG_NAME)? == n;
        if reg_chars && !server_chars {
            return Ok(n);
        }
        let skip_parse_exception = reg_chars;
        let mut q = p;
        if server_chars {
            match self.parse_server(p, n, skip_parse_exception) {
                Ok(end) if end < n => {
                    if skip_parse_exception {
                        q = p;
                    } else {
                        return Err(Invalid);
                    }
                }
                Ok(end) => q = end,
                Err(Invalid) => q = p,
            }
        }
        if q < n && !reg_chars {
            return Err(Invalid);
        }
        Ok(n)
    }

    fn parse_server(&mut self, start: usize, n: usize, skip_parse_exception: bool) -> U<usize> {
        let mut p = start;
        if let Some(q) = self.scan_err_stop(p, n, "/?#", "@")
            && self.at(q, n, b'@')
        {
            self.check_chars(p, q, L_USERINFO, H_USERINFO)?;
            p = q + 1;
        }
        if self.at(p, n, b'[') {
            p += 1;
            let q = self.scan_err_stop(p, n, "/?#", "]");
            match q {
                Some(q) if q > p && self.at(q, n, b']') => {
                    let r = self.scan_stop(p, q, "%");
                    if r > p {
                        self.parse_ipv6_reference(p, r)?;
                        if r + 1 == q {
                            return Err(Invalid);
                        }
                        self.check_chars(r + 1, q, L_SCOPE_ID, H_SCOPE_ID)?;
                    } else {
                        self.parse_ipv6_reference(p, q)?;
                    }
                    p = q + 1;
                }
                _ => return Err(Invalid),
            }
        } else {
            let q = self.parse_ipv4_address(p, n);
            p = match q {
                Some(q) if q > p => q,
                _ => self.parse_hostname(p, n, skip_parse_exception)?,
            };
        }
        if self.at(p, n, b':') {
            p += 1;
            let q = self.scan_stop(p, n, "/");
            if q > p {
                self.check_chars(p, q, L_DIGIT, 0)?;
                self.parse_int(p, q)?;
                p = q;
            }
        } else if p < n && skip_parse_exception {
            return Ok(p);
        }
        if p < n {
            return Err(Invalid);
        }
        Ok(p)
    }

    /// `Integer.parseInt` over ASCII digits.
    fn parse_int(&self, p: usize, q: usize) -> U<i32> {
        String::from_utf16(&self.input[p..q])
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or(Invalid)
    }

    fn scan_byte(&self, p: usize, n: usize) -> U<usize> {
        let q = self.scan_mask(p, n, L_DIGIT, 0)?;
        if q <= p {
            return Ok(q);
        }
        if self.parse_int(p, q)? > 255 {
            return Ok(p);
        }
        Ok(q)
    }

    /// `scanIPv4Address`: `Ok(None)` for -1.
    fn scan_ipv4_address(&self, start: usize, n: usize, strict: bool) -> U<Option<usize>> {
        let mut p = start;
        let m = self.scan_mask(p, n, L_DIGIT | L_DOT, 0)?;
        if m <= p || (strict && m != n) {
            return Ok(None);
        }
        for step in 0..7 {
            let q = if step % 2 == 0 {
                self.scan_byte(p, m)?
            } else {
                self.scan_char(p, m, b'.')
            };
            if q <= p {
                return Err(Invalid);
            }
            p = q;
        }
        if p < m {
            return Err(Invalid);
        }
        Ok(Some(p))
    }

    fn take_ipv4_address(&self, start: usize, n: usize) -> U<usize> {
        match self.scan_ipv4_address(start, n, true)? {
            Some(p) if p > start => Ok(p),
            _ => Err(Invalid),
        }
    }

    fn parse_ipv4_address(&self, start: usize, n: usize) -> Option<usize> {
        let p = self.scan_ipv4_address(start, n, false).ok()??;
        if p > start && p < n && self.ch(p) != u16::from(b':') {
            return None;
        }
        Some(p)
    }

    fn parse_hostname(&self, start: usize, n: usize, skip_parse_exception: bool) -> U<usize> {
        let mut p = start;
        let mut last_label: Option<usize> = None;
        loop {
            let q = self.scan_mask(p, n, L_ALPHANUM, H_ALPHANUM)?;
            if q <= p {
                break;
            }
            last_label = Some(p);
            p = q;
            let q = self.scan_mask(p, n, L_ALPHANUM | L_DASH, H_ALPHANUM)?;
            if q > p {
                if self.ch(q - 1) == u16::from(b'-') {
                    return Err(Invalid);
                }
                p = q;
            }
            let q = self.scan_char(p, n, b'.');
            if q <= p {
                break;
            }
            p = q;
            if p >= n {
                break;
            }
        }
        if p < n && !self.at(p, n, b':') {
            if skip_parse_exception {
                return Ok(p);
            }
            return Err(Invalid);
        }
        let Some(l) = last_label else {
            return Err(Invalid);
        };
        if l > start && !mask_match(self.ch(l), 0, H_ALPHA) {
            return Err(Invalid);
        }
        Ok(p)
    }

    fn parse_ipv6_reference(&mut self, start: usize, n: usize) -> U<usize> {
        let mut p = start;
        let mut compressed_zeros = false;
        let q = self.scan_hex_seq(p, n)?;
        match q {
            Some(q) if q > p => {
                p = q;
                if self.at_str(p, n, "::") {
                    compressed_zeros = true;
                    p = self.scan_hex_post(p + 2, n)?;
                } else if self.at(p, n, b':') {
                    p = self.take_ipv4_address(p + 1, n)?;
                    self.ipv6_byte_count += 4;
                }
            }
            _ => {
                if self.at_str(p, n, "::") {
                    compressed_zeros = true;
                    p = self.scan_hex_post(p + 2, n)?;
                }
            }
        }
        if p < n
            || self.ipv6_byte_count > 16
            || (!compressed_zeros && self.ipv6_byte_count < 16)
            || (compressed_zeros && self.ipv6_byte_count == 16)
        {
            return Err(Invalid);
        }
        Ok(p)
    }

    fn scan_hex_post(&mut self, start: usize, n: usize) -> U<usize> {
        let mut p = start;
        if p == n {
            return Ok(p);
        }
        match self.scan_hex_seq(p, n)? {
            Some(q) if q > p => {
                p = q;
                if self.at(p, n, b':') {
                    p = self.take_ipv4_address(p + 1, n)?;
                    self.ipv6_byte_count += 4;
                }
            }
            _ => {
                p = self.take_ipv4_address(p, n)?;
                self.ipv6_byte_count += 4;
            }
        }
        Ok(p)
    }

    /// `scanHexSeq`: `Ok(None)` for -1.
    fn scan_hex_seq(&mut self, start: usize, n: usize) -> U<Option<usize>> {
        let mut p = start;
        let q = self.scan_mask(p, n, L_HEX, H_HEX)?;
        if q <= p || self.at(q, n, b'.') {
            return Ok(None);
        }
        if q > p + 4 {
            return Err(Invalid);
        }
        self.ipv6_byte_count += 2;
        p = q;
        while p < n {
            if !self.at(p, n, b':') || self.at(p + 1, n, b':') {
                break;
            }
            p += 1;
            let q = self.scan_mask(p, n, L_HEX, H_HEX)?;
            if q <= p {
                return Err(Invalid);
            }
            if self.at(q, n, b'.') {
                p -= 1;
                break;
            }
            if q > p + 4 {
                return Err(Invalid);
            }
            self.ipv6_byte_count += 2;
            p = q;
        }
        Ok(Some(p))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_absolute() {
        let abs = |s: &str| is_absolute_uri(&utf16(s));
        assert!(abs("http://example.com/a?b#c"));
        assert!(abs("mailto:a@b"));
        assert!(abs("http://[::1]:80/"));
        assert!(!abs("/relative"));
        assert!(!abs("http://exa mple.com/"));
        assert!(!abs("http:"));
        assert!(!abs("http://a/%zz"));
    }

    #[test]
    fn float_and_round() {
        let f = |s: &str| java_parse_float(&utf16(s));
        assert_eq!(f("1.5"), Some(1.5));
        assert_eq!(f(" 2f"), Some(2.0));
        assert_eq!(f("1e"), None);
        assert_eq!(f("."), None);
        assert_eq!(f("1.e1"), Some(10.0));
        assert_eq!(f("-.5"), Some(-0.5));
        assert_eq!(f("0x1p3"), Some(8.0));
        assert_eq!(java_round(0.49999997), 0);
        assert_eq!(java_round(-0.5), 0);
        assert_eq!(java_round(2.5), 3);
    }
}
