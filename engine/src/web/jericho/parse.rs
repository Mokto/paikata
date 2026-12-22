//! `Source`, `Tag`, `StartTag`, `EndTag`, `Element`, `Attributes` and the tag types' parsing.
//! Positions are UTF-16 offsets held in `i32` like Jericho's, because several searches rely on
//! `-1` sentinels and step backwards past zero.

use super::cache::Cache;
use super::chars::{
    eq_ignore_case, is_white_space, is_xml_name_char, is_xml_name_start_char, java_lower, utf16,
};
use super::html;
use super::tagtype::{TagType, prospective};
use std::rc::Rc;

pub(super) type Pos = i32;
pub(super) type TagId = usize;
pub(super) type ElemId = usize;

/// A Java `IndexOutOfBoundsException`, which Jericho catches in several places to reject a tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Oob;
pub(super) type J<T> = Result<T, Oob>;

const NO_BREAK: Pos = -1;

/// A lazily computed reference: Jericho's `NOT_CACHED` sentinel versus a cached, possibly null, value.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Slot<T> {
    NotCached,
    Is(Option<T>),
}

pub(super) struct AttributeData {
    pub(super) begin: Pos,
    pub(super) end: Pos,
    pub(super) key: Vec<u16>,
    pub(super) name: (Pos, Pos),
    pub(super) value: Option<(Pos, Pos)>,
    /// The value including quotes; `None` when unquoted, where Jericho uses the same segment object.
    pub(super) quoted_value: Option<(Pos, Pos)>,
}

pub(super) struct AttributesData {
    pub(super) list: Vec<AttributeData>,
}

impl AttributesData {
    /// `Attributes.get(name)`.
    pub(super) fn get(&self, name: &str) -> Option<&AttributeData> {
        let name = utf16(name);
        self.list.iter().find(|a| eq_ignore_case(&a.key, &name))
    }
}

pub(super) struct TagData {
    pub(super) begin: Pos,
    pub(super) end: Pos,
    pub(super) tag_type: TagType,
    pub(super) name: Rc<str>,
    pub(super) attributes: Option<Rc<AttributesData>>,
    pub(super) element: Slot<ElemId>,
    previous: Slot<TagId>,
    next: Slot<TagId>,
}

impl TagData {
    pub(super) fn is_start(&self) -> bool {
        self.tag_type.is_start()
    }

    pub(super) fn is_unregistered(&self) -> bool {
        matches!(
            self.tag_type,
            TagType::Unregistered | TagType::EndUnregistered
        )
    }

    pub(super) fn orphan(&mut self) {
        self.next = Slot::NotCached;
    }
}

pub(super) struct ElemData {
    pub(super) begin: Pos,
    pub(super) end: Pos,
    pub(super) start_tag: TagId,
    /// `None` also when Jericho found a zero-length implicit end tag.
    pub(super) end_tag: Option<TagId>,
    parent: Slot<ElemId>,
    depth: i32,
    children: Option<Vec<ElemId>>,
}

impl ElemData {
    /// `Element.getContentEnd()`.
    pub(super) fn content_end(&self, tags: &[TagData]) -> Pos {
        self.end_tag.map_or(self.end, |t| tags[t].begin)
    }
}

/// `Element.getParentElement()` failed: Jericho throws `IllegalStateException` because no full
/// sequential parse was done, or it was done after tags had already been cached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParentUnavailable;

/// The mutable state of a Jericho `Source`.
pub(super) struct Parser {
    pub(super) text: Vec<u16>,
    /// `ParseText`: the source with `A`-`Z` lowercased.
    pub(super) parse_text: Vec<u16>,
    pub(super) end: Pos,
    pub(super) tags: Vec<TagData>,
    pub(super) elems: Vec<ElemData>,
    pub(super) cache: Cache,
    pub(super) use_all_types_cache: bool,
    use_special_types_cache: bool,
    /// `fullSequentialParseData[0]`, or `None` while the array is null.
    full_sequential_parse_data: Option<Pos>,
    all_tags: Option<Vec<TagId>>,
    all_start_tags: Option<Vec<TagId>>,
    all_elements: Option<Vec<ElemId>>,
    child_elements: Option<Vec<ElemId>>,
}

fn len16(s: &str) -> Pos {
    s.encode_utf16().count() as Pos
}

/// `StartTag.isPartialNameSearchMatch`.
fn is_partial_name_search_match(search_name: &str) -> bool {
    let last = search_name.encode_utf16().last().unwrap_or(0);
    last == u16::from(b':') || !is_xml_name_char(last)
}

/// `Tag.isXMLName`.
pub(super) fn is_xml_name(name: &str) -> bool {
    let mut chars = name.encode_utf16();
    chars.next().is_some_and(is_xml_name_start_char) && chars.all(is_xml_name_char)
}

impl Parser {
    pub(super) fn new(text: Vec<u16>) -> Self {
        let parse_text = text
            .iter()
            .map(|&c| {
                if (0x41..=0x5A).contains(&c) {
                    c ^ 0x20
                } else {
                    c
                }
            })
            .collect();
        let end = text.len() as Pos;
        Parser {
            text,
            parse_text,
            end,
            tags: Vec::new(),
            elems: Vec::new(),
            cache: Cache::new(end),
            use_all_types_cache: true,
            use_special_types_cache: true,
            full_sequential_parse_data: None,
            all_tags: None,
            all_start_tags: None,
            all_elements: None,
            child_elements: None,
        }
    }

    // ParseText

    pub(super) fn char_at(&self, i: Pos) -> J<u16> {
        self.text
            .get(usize::try_from(i).map_err(|_| Oob)?)
            .copied()
            .ok_or(Oob)
    }

    fn parse_char_at(&self, i: Pos) -> J<u16> {
        self.parse_text
            .get(usize::try_from(i).map_err(|_| Oob)?)
            .copied()
            .ok_or(Oob)
    }

    fn contains_at(&self, s: &[u16], pos: Pos) -> J<bool> {
        for (i, &c) in s.iter().enumerate() {
            if self.parse_char_at(pos + i as Pos)? != c {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn index_of_char(&self, c: u16, from: Pos, break_at: Pos) -> Pos {
        let stop = if break_at == NO_BREAK || break_at > self.end {
            self.end
        } else {
            break_at
        };
        let start = from.max(0);
        if start >= stop {
            return -1;
        }
        self.parse_text[start as usize..stop as usize]
            .iter()
            .position(|&x| x == c)
            .map_or(-1, |i| start + i as Pos)
    }

    fn index_of(&self, s: &[u16], from: Pos, break_at: Pos) -> Pos {
        match s.len() {
            0 => return from,
            1 => return self.index_of_char(s[0], from, break_at),
            _ => {}
        }
        let last_possible = self.end - s.len() as Pos + 1;
        let stop = if break_at == NO_BREAK || break_at > last_possible {
            last_possible
        } else {
            break_at
        };
        let mut i = from.max(0);
        while i < stop {
            if self.parse_text[i as usize..i as usize + s.len()] == *s {
                return i;
            }
            i += 1;
        }
        -1
    }

    fn last_index_of_char(&self, c: u16, from: Pos, break_at: Pos) -> J<Pos> {
        let mut i = from.min(self.end);
        while i > break_at {
            if self.parse_char_at(i)? == c {
                return Ok(i);
            }
            i -= 1;
        }
        Ok(-1)
    }

    fn last_index_of(&self, s: &[u16], from: Pos, break_at: Pos) -> J<Pos> {
        match s.len() {
            0 => return Ok(from),
            1 => return self.last_index_of_char(s[0], from, break_at),
            _ => {}
        }
        let right = self.end - s.len() as Pos;
        if break_at > right {
            return Ok(-1);
        }
        let mut start = from.min(right);
        while start > break_at {
            if start >= 0 && self.parse_text[start as usize..start as usize + s.len()] == *s {
                return Ok(start);
            }
            start -= 1;
        }
        Ok(-1)
    }

    /// `Source.getNameEnd`.
    fn name_end(&self, pos: Pos) -> J<Pos> {
        if !is_xml_name_start_char(self.char_at(pos)?) {
            return Ok(-1);
        }
        let mut pos = pos + 1;
        while pos < self.end && is_xml_name_char(self.text[pos as usize]) {
            pos += 1;
        }
        Ok(pos)
    }

    /// `Source.getName`: the lowercased substring.
    fn name(&self, begin: Pos, end: Pos) -> J<String> {
        if begin < 0 || end < begin || end > self.end {
            return Err(Oob);
        }
        Ok(String::from_utf16_lossy(&java_lower(
            &self.text[begin as usize..end as usize],
        )))
    }

    pub(super) fn was_full_sequential_parse_called(&self) -> bool {
        self.all_tags.is_some()
    }

    fn new_tag(
        &mut self,
        begin: Pos,
        end: Pos,
        tag_type: TagType,
        name: &str,
        attributes: Option<AttributesData>,
    ) -> TagId {
        self.tags.push(TagData {
            begin,
            end,
            tag_type,
            name: name.into(),
            attributes: attributes.map(Rc::new),
            element: Slot::NotCached,
            previous: Slot::NotCached,
            next: Slot::NotCached,
        });
        self.tags.len() - 1
    }

    // TagType.getTagAt and the tag types' constructTagAt

    /// `TagType.getTagAt` (never assuming no nested tags).
    pub(super) fn tag_at_uncached(&mut self, pos: Pos, server_tag_only: bool) -> J<Option<TagId>> {
        let Ok(at) = usize::try_from(pos) else {
            return Ok(None);
        };
        let candidates: Vec<TagType> = prospective(&self.parse_text, at).collect();
        for tag_type in candidates {
            if server_tag_only && !tag_type.is_server_tag() {
                continue;
            }
            if !self.is_valid_position(tag_type, pos)? {
                continue;
            }
            if let Ok(Some(tag)) = self.construct_tag_at(tag_type, pos) {
                return Ok(Some(tag));
            }
        }
        Ok(None)
    }

    /// `TagType.isValidPosition`.
    fn is_valid_position(&mut self, tag_type: TagType, pos: Pos) -> J<bool> {
        if tag_type.is_server_tag() {
            if self.full_sequential_parse_data.is_some() {
                return Ok(true);
            }
            return Ok(!self.tag_encloses(TagType::ServerCommonComment, pos));
        }
        if let Some(data) = self.full_sequential_parse_data {
            if data == Pos::MAX {
                if tag_type == TagType::EndNormal && self.contains_at(&utf16("</script"), pos)? {
                    self.full_sequential_parse_data = Some(pos);
                    return Ok(true);
                }
                return Ok(false);
            }
            return Ok(pos >= data);
        }
        for ignoring in [TagType::Comment, TagType::CdataSection] {
            if tag_type == TagType::Comment && ignoring == TagType::Comment {
                continue;
            }
            if self.tag_encloses(ignoring, pos) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// `TagType.tagEncloses`.
    fn tag_encloses(&mut self, tag_type: TagType, pos: Pos) -> bool {
        if pos == 0 {
            return false;
        }
        self.enclosing_tag(pos - 1, Some(tag_type))
            .is_some_and(|t| pos != self.tags[t].end)
    }

    /// `Source.getEnclosingTag`.
    fn enclosing_tag(&mut self, pos: Pos, tag_type: Option<TagType>) -> Option<TagId> {
        let tag = self.previous_tag_of_type(pos, tag_type)?;
        (self.tags[tag].end > pos).then_some(tag)
    }

    fn construct_tag_at(&mut self, tag_type: TagType, pos: Pos) -> J<Option<TagId>> {
        use TagType::*;
        match tag_type {
            Unregistered => {
                let closing = self.index_of_char(u16::from(b'>'), pos + 1, NO_BREAK);
                if closing == -1 {
                    return Ok(None);
                }
                Ok(Some(self.new_tag(pos, closing + 1, Unregistered, "", None)))
            }
            EndUnregistered => {
                let name_begin = pos + 2;
                let name_end = self.index_of_char(u16::from(b'>'), name_begin, NO_BREAK);
                let name = self.name(name_begin, name_end)?;
                Ok(Some(self.new_tag(
                    pos,
                    name_end + 1,
                    EndUnregistered,
                    &name,
                    None,
                )))
            }
            EndNormal | EndMasonComponentCalledWithContent | EndMasonNamedBlock => {
                self.construct_end_tag(tag_type, pos)
            }
            MarkupDeclaration => Ok(self.construct_start_tag(tag_type, pos)?.filter(|&t| {
                matches!(
                    &*self.tags[t].name,
                    "!element" | "!attlist" | "!entity" | "!notation"
                )
            })),
            MasonNamedBlock => {
                let Some(tag) = self.construct_start_tag(tag_type, pos)? else {
                    return Ok(None);
                };
                let (end, name) = (self.tags[tag].end, self.tags[tag].name.clone());
                if self.char_at(end - 2)? == u16::from(b'%') {
                    return Ok(None);
                }
                if self
                    .next_end_tag_named(end, &name, EndMasonNamedBlock)
                    .is_none()
                {
                    return Ok(None);
                }
                Ok(Some(tag))
            }
            PhpScript => {
                let Some(tag) = self.construct_start_tag(tag_type, pos)? else {
                    return Ok(None);
                };
                let language = self.attribute_value(tag, "language");
                Ok(language
                    .is_some_and(|l| eq_ignore_case(&l, &utf16("php")))
                    .then_some(tag))
            }
            _ => self.construct_start_tag(tag_type, pos),
        }
    }

    /// `StartTagTypeGenericImplementation.constructTagAt`.
    fn construct_start_tag(&mut self, tag_type: TagType, pos: Pos) -> J<Option<TagId>> {
        let prefix = tag_type.name_prefix();
        let name_begin = pos + 1;
        let mut name = prefix.to_owned();
        let mut name_end = name_begin + prefix.len() as Pos;
        if tag_type.is_name_after_prefix_required() {
            let extended = self.name_end(name_end)?;
            if extended == -1 {
                return Ok(None);
            }
            name = self.name(name_begin, extended)?;
            name_end = extended;
        } else if !tag_type.name_char_after_prefix_allowed()
            && is_xml_name_char(self.parse_char_at(name_end)?)
        {
            return Ok(None);
        }
        let (end, attributes) = if tag_type.has_attributes() {
            let Some(attributes) = self.parse_attributes(pos, tag_type, &name) else {
                return Ok(None);
            };
            let end = self.closing_end(tag_type, attributes.1)?;
            (end, Some(attributes.0))
        } else {
            (self.closing_end(tag_type, name_end)?, None)
        };
        if end < 0 {
            return Ok(None);
        }
        Ok(Some(self.new_tag(pos, end, tag_type, &name, attributes)))
    }

    /// The tag types' `getEnd`: the position after the closing delimiter, or negative.
    fn closing_end(&mut self, tag_type: TagType, mut pos: Pos) -> J<Pos> {
        use TagType::*;
        let closing = utf16(tag_type.closing_delimiter());
        match tag_type {
            DoctypeDeclaration => {
                let (mut quoted, mut bracketed) = (false, false);
                loop {
                    let c = self.parse_char_at(pos)?;
                    if quoted {
                        if c == u16::from(b'"') {
                            quoted = false;
                        }
                    } else {
                        match c {
                            0x3E if !bracketed => return Ok(pos + 1),
                            0x22 => quoted = true,
                            0x5B => bracketed = true,
                            0x5D => bracketed = false,
                            _ => {}
                        }
                    }
                    pos += 1;
                    if pos >= self.end {
                        return Ok(-1);
                    }
                }
            }
            MarkupDeclaration => {
                let mut quoted = false;
                loop {
                    let c = self.parse_char_at(pos)?;
                    if c == u16::from(b'"') {
                        quoted = !quoted;
                    } else if c == u16::from(b'>') && !quoted {
                        return Ok(pos + 1);
                    }
                    pos += 1;
                    if pos >= self.end {
                        return Ok(-1);
                    }
                }
            }
            MsDownlevelRevealedValidatingIf | MsDownlevelRevealedValidatingSimplifiedIf => {
                let delimiter = self.index_of(&utf16("]>"), pos, NO_BREAK);
                if delimiter == -1 {
                    return Ok(-1);
                }
                if self.contains_at(&closing, delimiter)? {
                    return Ok(delimiter + closing.len() as Pos);
                }
                Ok(-2)
            }
            ServerCommonEscaped => {
                let mut server = self.next_tag_of_type(pos, Some(ServerCommon));
                let mut comment = self.next_tag_of_type(pos, Some(ServerCommonComment));
                loop {
                    let delimiter = self.index_of(&closing, pos, NO_BREAK);
                    if delimiter == -1 {
                        return Ok(-1);
                    }
                    let potential_end = delimiter + closing.len() as Pos;
                    loop {
                        let mut skip_to = pos;
                        if let Some(t) = server.filter(|&t| self.tags[t].end <= potential_end) {
                            skip_to = self.tags[t].end + 1;
                        }
                        if let Some(t) = comment.filter(|&t| self.tags[t].end <= potential_end) {
                            skip_to = skip_to.max(self.tags[t].end + 1);
                        }
                        if skip_to == pos {
                            return Ok(potential_end);
                        }
                        pos = skip_to;
                        if server.is_some_and(|t| self.tags[t].end <= pos) {
                            server = self.next_tag_of_type(pos, Some(ServerCommon));
                        }
                        if comment.is_some_and(|t| self.tags[t].end <= pos) {
                            comment = self.next_tag_of_type(pos, Some(ServerCommonComment));
                        }
                        if pos >= potential_end {
                            break;
                        }
                    }
                }
            }
            _ => {
                let delimiter = self.index_of(&closing, pos, NO_BREAK);
                Ok(if delimiter == -1 {
                    -1
                } else {
                    delimiter + closing.len() as Pos
                })
            }
        }
    }

    /// `EndTagTypeGenericImplementation.constructTagAt`.
    fn construct_end_tag(&mut self, tag_type: TagType, pos: Pos) -> J<Option<TagId>> {
        let name_begin = pos + 2;
        let delimiter_end = pos + tag_type.start_delimiter().len() as Pos;
        let closing = utf16(tag_type.closing_delimiter());
        let (name, end) = if tag_type.is_static_end() {
            if !self.contains_at(&closing, delimiter_end)? {
                return Ok(None);
            }
            (
                tag_type.name_prefix().to_owned(),
                delimiter_end + closing.len() as Pos,
            )
        } else {
            let name_end = self.name_end(delimiter_end)?;
            if name_end == -1 {
                return Ok(None);
            }
            let name = self.name(name_begin, name_end)?;
            let mut expected = name_end;
            while is_white_space(self.parse_char_at(expected)?) {
                expected += 1;
            }
            if !self.contains_at(&closing, expected)? {
                return Ok(None);
            }
            (name, expected + closing.len() as Pos)
        };
        Ok(Some(self.new_tag(pos, end, tag_type, &name, None)))
    }

    /// `Attributes.construct` for a start tag; also returns the attributes' end.
    fn parse_attributes(
        &mut self,
        start_tag_begin: Pos,
        tag_type: TagType,
        tag_name: &str,
    ) -> Option<(AttributesData, Pos)> {
        #[derive(PartialEq, Clone, Copy)]
        enum State {
            AfterTagName,
            BetweenAttributes,
            InName,
            AfterName,
            StartValue,
            InValue,
        }
        const MAX_ERROR_COUNT: i32 = 2;
        let closing_slash_ignored =
            tag_type == TagType::Normal && html::is_closing_slash_ignored(tag_name);
        let begin = start_tag_begin + 1 + len16(tag_name);
        let mut state = State::AfterTagName;
        let mut attributes_end = begin;
        let mut list = Vec::new();
        let mut i = begin;
        let mut quote = u16::from(b' ');
        let mut name = (0, 0);
        let mut key = Vec::new();
        let mut current_begin = -1;
        let mut terminating = false;
        let mut error_count = 0;
        let space = u16::from(b' ');
        let attribute =
            |key: &Vec<u16>, name: (Pos, Pos), value: Option<((Pos, Pos), bool)>| AttributeData {
                begin: name.0,
                end: value.map_or(name.1, |(v, quoted)| if quoted { v.1 + 1 } else { v.1 }),
                key: key.clone(),
                name,
                value: value.map(|v| v.0),
                quoted_value: value.and_then(|(v, quoted)| quoted.then_some((v.0 - 1, v.1 + 1))),
            };
        let result: J<Option<()>> = (|| {
            while !terminating {
                if self.at_end_of_attributes(tag_type, i, closing_slash_ignored)? {
                    terminating = true;
                }
                let ch = self.parse_char_at(i)?;
                if ch == u16::from(b'<')
                    && let Some(interloping) = self.tag_at(i, true)?
                {
                    if state == State::StartValue {
                        current_begin = i;
                        quote = space;
                        state = State::InValue;
                    }
                    i = self.tags[interloping].end;
                    attributes_end = i;
                    continue;
                }
                match state {
                    State::InValue => {
                        if terminating || ch == quote || (quote == space && is_white_space(ch)) {
                            if quote == space {
                                list.push(attribute(&key, name, Some(((current_begin, i), false))));
                                attributes_end = i;
                            } else if terminating {
                                // Jericho only accepts an unclosed quote at maxEnd, which start tags lack.
                                terminating = false;
                                i += 1;
                                continue;
                            } else {
                                list.push(attribute(&key, name, Some(((current_begin, i), true))));
                                attributes_end = i + 1;
                            }
                            state = State::BetweenAttributes;
                        } else if ch == u16::from(b'<') && quote == space {
                            return Ok(None);
                        }
                    }
                    State::InName => {
                        if terminating || ch == u16::from(b'=') || is_white_space(ch) {
                            name = (current_begin, i);
                            key = java_lower(&self.text[current_begin as usize..i as usize]);
                            if terminating {
                                list.push(attribute(&key, name, None));
                                attributes_end = i;
                            } else {
                                state = if ch == u16::from(b'=') {
                                    State::StartValue
                                } else {
                                    State::AfterName
                                };
                            }
                        } else if !is_xml_name_char(ch) {
                            if ch == u16::from(b'<') {
                                return Ok(None);
                            }
                            if !self.is_invalid_empty_element_tag(tag_type, i)? {
                                error_count += 1;
                                if error_count > MAX_ERROR_COUNT {
                                    return Ok(None);
                                }
                            }
                        }
                    }
                    State::AfterName => {
                        if terminating || !(ch == u16::from(b'=') || is_white_space(ch)) {
                            list.push(attribute(&key, name, None));
                            attributes_end = name.1;
                            if !terminating {
                                state = State::BetweenAttributes;
                                i -= 1;
                            }
                        } else if ch == u16::from(b'=') {
                            state = State::StartValue;
                        }
                    }
                    State::BetweenAttributes => {
                        if !terminating {
                            if is_white_space(ch) {
                                quote = space;
                            } else {
                                if quote != space && error_count > 0 {
                                    error_count += 1;
                                    if error_count > MAX_ERROR_COUNT {
                                        return Ok(None);
                                    }
                                }
                                let mut accept = true;
                                if !is_xml_name_start_char(ch) {
                                    if ch == u16::from(b'<') {
                                        return Ok(None);
                                    }
                                    if self.is_invalid_empty_element_tag(tag_type, i)?
                                        || (tag_type == TagType::Normal
                                            && self.at_end_of_attributes(tag_type, i, false)?)
                                    {
                                        accept = false;
                                    } else {
                                        error_count += 1;
                                        if error_count > MAX_ERROR_COUNT {
                                            return Ok(None);
                                        }
                                    }
                                }
                                if accept {
                                    state = State::InName;
                                    current_begin = i;
                                }
                            }
                        }
                    }
                    State::StartValue => {
                        current_begin = i;
                        if terminating {
                            if error_count > 0 {
                                error_count += 1;
                                if error_count > MAX_ERROR_COUNT {
                                    return Ok(None);
                                }
                            }
                            list.push(attribute(&key, name, Some(((i, i), false))));
                            attributes_end = i;
                            state = State::BetweenAttributes;
                        } else if ch == u16::from(b'\'') || ch == u16::from(b'"') {
                            quote = ch;
                            current_begin += 1;
                            state = State::InValue;
                        } else if is_white_space(ch) {
                        } else if ch == u16::from(b'<') {
                            return Ok(None);
                        } else {
                            quote = space;
                            state = State::InValue;
                        }
                    }
                    State::AfterTagName => {
                        if !terminating {
                            if !is_white_space(ch) {
                                if self.is_invalid_empty_element_tag(tag_type, i)? {
                                    i += 1;
                                    continue;
                                }
                                return Ok(None);
                            }
                            state = State::BetweenAttributes;
                        }
                    }
                }
                i += 1;
            }
            Ok(Some(()))
        })();
        match result {
            Ok(Some(())) => Some((AttributesData { list }, attributes_end)),
            _ => None,
        }
    }

    /// `StartTagType.atEndOfAttributes`.
    fn at_end_of_attributes(
        &self,
        tag_type: TagType,
        pos: Pos,
        closing_slash_ignored: bool,
    ) -> J<bool> {
        if tag_type == TagType::Normal {
            return Ok(self.parse_char_at(pos)? == u16::from(b'>')
                || (!closing_slash_ignored && self.contains_at(&utf16("/>"), pos)?));
        }
        self.contains_at(&utf16(tag_type.closing_delimiter()), pos)
    }

    fn is_invalid_empty_element_tag(&self, tag_type: TagType, pos: Pos) -> J<bool> {
        Ok(tag_type == TagType::Normal && self.at_end_of_attributes(tag_type, pos, false)?)
    }

    /// `StartTag.getTagContent()` bounds.
    pub(super) fn tag_content(&self, tag: TagId) -> (Pos, Pos) {
        let t = &self.tags[tag];
        (
            t.begin + 1 + len16(&t.name),
            (t.end - len16(t.tag_type.closing_delimiter())).max(t.begin + 1 + len16(&t.name)),
        )
    }

    /// `StartTag.getAttributeValue`: decoded, as UTF-16.
    pub(super) fn attribute_value(&self, tag: TagId, name: &str) -> Option<Vec<u16>> {
        let attribute = self.tags[tag].attributes.as_ref()?.get(name)?;
        let (begin, end) = attribute.value?;
        Some(super::charref::decode(
            &self.text,
            begin as usize,
            end as usize,
            true,
        ))
    }

    // Tag searches

    /// `Tag.getTagAt(source, pos, serverTagOnly)`.
    pub(super) fn tag_at(&mut self, pos: Pos, server_tag_only: bool) -> J<Option<TagId>> {
        if self.use_all_types_cache {
            self.cache_tag_at(pos, server_tag_only)
        } else {
            self.tag_at_uncached(pos, server_tag_only)
        }
    }

    /// `Tag.getPreviousTag(source, pos)`.
    pub(super) fn previous_tag(&mut self, pos: Pos) -> Option<TagId> {
        if self.use_all_types_cache {
            self.sub_previous_tag(0, pos)
        } else {
            self.previous_tag_uncached(pos, NO_BREAK)
        }
    }

    /// `Tag.getNextTag(source, pos)`.
    pub(super) fn next_tag(&mut self, pos: Pos) -> Option<TagId> {
        if self.use_all_types_cache {
            self.sub_next_tag(0, pos)
        } else {
            self.next_tag_uncached(pos, NO_BREAK)
        }
    }

    fn previous_tag_uncached(&mut self, pos: Pos, break_at: Pos) -> Option<TagId> {
        let mut begin = pos;
        loop {
            begin = self
                .last_index_of_char(u16::from(b'<'), begin, break_at)
                .ok()?;
            if begin == -1 {
                return None;
            }
            if let Some(tag) = self.tag_at(begin, false).ok()?
                && !self.tags[tag].is_unregistered()
            {
                return Some(tag);
            }
            begin -= 1;
            if begin < 0 {
                return None;
            }
        }
    }

    fn next_tag_uncached(&mut self, pos: Pos, break_at: Pos) -> Option<TagId> {
        let mut begin = pos;
        loop {
            begin = self.index_of_char(u16::from(b'<'), begin, break_at);
            if begin == -1 {
                return None;
            }
            if let Some(tag) = self.tag_at(begin, false).ok()?
                && !self.tags[tag].is_unregistered()
            {
                return Some(tag);
            }
            begin += 1;
            if begin >= self.end {
                return None;
            }
        }
    }

    /// `Tag.getPreviousTag(source, pos, tagType)`.
    pub(super) fn previous_tag_of_type(
        &mut self,
        pos: Pos,
        tag_type: Option<TagType>,
    ) -> Option<TagId> {
        let Some(tag_type) = tag_type else {
            return self.previous_tag(pos);
        };
        if self.use_special_types_cache {
            return self.cache_previous_tag_of_type(pos, tag_type);
        }
        self.previous_tag_uncached_of_type(pos, Some(tag_type), NO_BREAK)
    }

    /// `Tag.getNextTag(source, pos, tagType)`.
    pub(super) fn next_tag_of_type(
        &mut self,
        pos: Pos,
        tag_type: Option<TagType>,
    ) -> Option<TagId> {
        let Some(tag_type) = tag_type else {
            return self.next_tag(pos);
        };
        if self.use_special_types_cache {
            return self.cache_next_tag_of_type(pos, tag_type);
        }
        self.next_tag_uncached_of_type(pos, Some(tag_type), NO_BREAK)
    }

    pub(super) fn previous_tag_uncached_of_type(
        &mut self,
        pos: Pos,
        tag_type: Option<TagType>,
        break_at: Pos,
    ) -> Option<TagId> {
        let Some(tag_type) = tag_type else {
            return self.previous_tag_uncached(pos, break_at);
        };
        let delimiter = utf16(tag_type.start_delimiter());
        let mut begin = pos;
        loop {
            begin = self.last_index_of(&delimiter, begin, break_at).ok()?;
            if begin == -1 {
                return None;
            }
            if let Some(tag) = self.tag_at(begin, false).ok()?
                && self.tags[tag].tag_type == tag_type
            {
                return Some(tag);
            }
            begin -= 1;
            if begin < 0 {
                return None;
            }
        }
    }

    pub(super) fn next_tag_uncached_of_type(
        &mut self,
        pos: Pos,
        tag_type: Option<TagType>,
        break_at: Pos,
    ) -> Option<TagId> {
        let Some(tag_type) = tag_type else {
            return self.next_tag_uncached(pos, break_at);
        };
        let delimiter = utf16(tag_type.start_delimiter());
        let mut begin = pos;
        loop {
            begin = self.index_of(&delimiter, begin, break_at);
            if begin == -1 {
                return None;
            }
            if let Some(tag) = self.tag_at(begin, false).ok()?
                && self.tags[tag].tag_type == tag_type
            {
                return Some(tag);
            }
            begin += 1;
            if begin >= self.end {
                return None;
            }
        }
    }

    /// `tag.getNextTag()`.
    pub(super) fn tag_next(&mut self, tag: TagId) -> Option<TagId> {
        if let Slot::Is(next) = self.tags[tag].next {
            return next;
        }
        let next = self.next_tag(self.tags[tag].begin + 1);
        if !self.was_full_sequential_parse_called() {
            self.tags[tag].next = Slot::Is(next);
        }
        next
    }

    /// `tag.getPreviousTag()`.
    fn tag_previous(&mut self, tag: TagId) -> Option<TagId> {
        if let Slot::Is(previous) = self.tags[tag].previous {
            return previous;
        }
        let previous = self.previous_tag(self.tags[tag].begin - 1);
        self.tags[tag].previous = Slot::Is(previous);
        previous
    }

    /// `tag.getNextTag(tagType)`.
    pub(super) fn tag_next_of_type(
        &mut self,
        tag: TagId,
        tag_type: Option<TagType>,
    ) -> Option<TagId> {
        let Some(tag_type) = tag_type else {
            return self.tag_next(tag);
        };
        if matches!(tag_type, TagType::Unregistered | TagType::EndUnregistered) {
            return self.next_tag_of_type(self.tags[tag].begin + 1, Some(tag_type));
        }
        let mut tag = tag;
        loop {
            match self.tags[tag].next {
                Slot::NotCached => {
                    return self.next_tag_of_type(self.tags[tag].begin + 1, Some(tag_type));
                }
                Slot::Is(None) => return None,
                Slot::Is(Some(next)) => {
                    tag = next;
                    if self.tags[tag].tag_type == tag_type {
                        return Some(tag);
                    }
                }
            }
        }
    }

    /// `tag.getNextStartTag()`.
    fn tag_next_start(&mut self, mut tag: TagId) -> Option<TagId> {
        loop {
            tag = self.tag_next(tag)?;
            if self.tags[tag].is_start() {
                return Some(tag);
            }
        }
    }

    /// `tag.getPreviousStartTag()`.
    fn tag_previous_start(&mut self, mut tag: TagId) -> Option<TagId> {
        loop {
            tag = self.tag_previous(tag)?;
            if self.tags[tag].is_start() {
                return Some(tag);
            }
        }
    }

    /// `StartTag.getNext(source, pos)`.
    pub(super) fn next_start_tag(&mut self, pos: Pos) -> Option<TagId> {
        let tag = self.next_tag(pos)?;
        if self.tags[tag].is_start() {
            return Some(tag);
        }
        self.tag_next_start(tag)
    }

    /// `StartTag.getPrevious(source, pos)`.
    fn previous_start_tag(&mut self, pos: Pos) -> Option<TagId> {
        let tag = self.previous_tag(pos)?;
        if self.tags[tag].is_start() {
            return Some(tag);
        }
        self.tag_previous_start(tag)
    }

    /// `StartTag.getNext(source, pos, searchName, searchStartTagType, isXMLTagName)`.
    pub(super) fn next_start_tag_named(
        &mut self,
        pos: Pos,
        search_name: &str,
        search_type: TagType,
        is_xml_tag_name: bool,
    ) -> Option<TagId> {
        let search_len = len16(search_name);
        if self.was_full_sequential_parse_called() && is_xml_tag_name {
            let search = utf16(search_name);
            let mut tag = self.next_tag_of_type(pos, Some(search_type));
            loop {
                let t = tag?;
                let name = &self.tags[t].name;
                if &**name == search_name
                    || (name.starts_with(search_name) && is_partial_name_search_match(search_name))
                    || (len16(name) < search_len
                        && self
                            .contains_at(
                                &search,
                                self.tags[t].begin + search_type.start_delimiter_prefix_len(),
                            )
                            .unwrap_or(false))
                {
                    return Some(t);
                }
                tag = self.tag_next_of_type(t, Some(search_type));
            }
        }
        if search_name.is_empty() || search_name.starts_with('/') {
            return None;
        }
        let delimiter = utf16(&format!("<{search_name}"));
        let mut begin = pos;
        loop {
            begin = self.index_of(&delimiter, begin, NO_BREAK);
            if begin == -1 {
                return None;
            }
            let Ok(found) = self.tag_at(begin, false) else {
                return None;
            };
            if let Some(t) = found.filter(|&t| self.tags[t].is_start()) {
                let tag = &self.tags[t];
                let type_ok = search_type == tag.tag_type
                    || (search_type == TagType::Normal
                        && !is_xml_tag_name
                        && tag.is_unregistered());
                if type_ok
                    && !(len16(&tag.name) > search_len
                        && !is_partial_name_search_match(search_name))
                {
                    return Some(t);
                }
            }
            begin += 1;
            if begin >= self.end {
                return None;
            }
        }
    }

    /// `EndTag.getNext(source, pos, name, endTagType)`.
    pub(super) fn next_end_tag_named(
        &mut self,
        pos: Pos,
        name: &str,
        end_type: TagType,
    ) -> Option<TagId> {
        if name.is_empty() {
            return None;
        }
        if self.was_full_sequential_parse_called() {
            let mut tag = self.next_tag_of_type(pos, Some(end_type));
            loop {
                let t = tag?;
                if &*self.tags[t].name == name {
                    return Some(t);
                }
                tag = self.tag_next_of_type(t, Some(end_type));
            }
        }
        let search = utf16(&format!("</{name}"));
        let mut begin = pos;
        loop {
            begin = self.index_of(&search, begin, NO_BREAK);
            if begin == -1 {
                return None;
            }
            let Ok(found) = self.tag_at(begin, false) else {
                return None;
            };
            if let Some(t) = found
                && self.tags[t].tag_type == end_type
                && &*self.tags[t].name == name
            {
                return Some(t);
            }
            begin += 1;
            if begin >= self.end {
                return None;
            }
        }
    }

    // Elements

    pub(super) fn is_syntactical_empty_element_tag(&self, tag: TagId) -> bool {
        let t = &self.tags[tag];
        t.tag_type == TagType::Normal && self.char_at(t.end - 2) == Ok(u16::from(b'/'))
    }

    /// `StartTag.isEmptyElementTag`.
    pub(super) fn is_empty_element_tag(&self, tag: TagId) -> bool {
        self.is_syntactical_empty_element_tag(tag)
            && !html::is_closing_slash_ignored(&self.tags[tag].name)
    }

    /// `StartTag.getElement`.
    pub(super) fn start_tag_element(&mut self, start: TagId) -> ElemId {
        if let Slot::Is(Some(element)) = self.tags[start].element {
            return element;
        }
        let end_tag = self.end_tag_internal(start);
        let begin = self.tags[start].begin;
        let end = end_tag.map_or(self.tags[start].end, |t| self.tags[t].end);
        self.elems.push(ElemData {
            begin,
            end,
            start_tag: start,
            end_tag: end_tag.filter(|&t| self.tags[t].end > self.tags[t].begin),
            parent: Slot::NotCached,
            depth: -1,
            children: None,
        });
        let element = self.elems.len() - 1;
        if let Some(t) = end_tag {
            self.tags[t].element = Slot::Is(Some(element));
        }
        self.tags[start].element = Slot::Is(Some(element));
        element
    }

    /// `EndTag.getElement`.
    pub(super) fn end_tag_element(&mut self, end_tag: TagId) -> Option<ElemId> {
        if let Slot::Is(element) = self.tags[end_tag].element {
            return element;
        }
        let mut pos = self.tags[end_tag].begin;
        while pos != 0 {
            let Some(start) = self.previous_start_tag(pos - 1) else {
                break;
            };
            let found = self.start_tag_element(start);
            if self.elems[found].end_tag == Some(end_tag) {
                return Some(found);
            }
            pos = self.tags[start].begin;
        }
        self.tags[end_tag].element = Slot::Is(None);
        None
    }

    /// `tag.getElement()`.
    pub(super) fn tag_element(&mut self, tag: TagId) -> Option<ElemId> {
        if self.tags[tag].is_start() {
            Some(self.start_tag_element(tag))
        } else {
            self.end_tag_element(tag)
        }
    }

    /// `StartTag.getEndTagInternal`.
    fn end_tag_internal(&mut self, start: TagId) -> Option<TagId> {
        let (start_type, name, start_end) = {
            let t = &self.tags[start];
            (t.tag_type, t.name.clone(), t.end)
        };
        let mut check_for_empty_element_tag = true;
        if start_type == TagType::Normal {
            check_for_empty_element_tag = !html::is_closing_slash_ignored(&name);
            if check_for_empty_element_tag && self.is_syntactical_empty_element_tag(start) {
                return None;
            }
            if html::END_TAG_FORBIDDEN.contains(&&*name) {
                return None;
            }
            if let Some(sets) = html::terminating_tag_name_sets(&name) {
                return Some(self.optional_end_tag(start, &sets));
            }
        }
        let end_type = start_type.corresponding_end_type()?;
        let next_end = self.next_end_tag_named(
            start_end,
            &java_lower_str(&end_type.end_tag_name(&name)),
            end_type,
        )?;
        let is_xml = is_xml_name(&name);
        if start_type == TagType::Normal
            && html::END_TAG_REQUIRED_NESTING_FORBIDDEN.contains(&&*name)
        {
            let next_start = self.next_start_tag_named(start_end, &name, TagType::Normal, is_xml);
            return match next_start {
                Some(s) if self.tags[s].begin <= self.tags[next_end].begin => {
                    let begin = self.tags[s].begin;
                    Some(self.new_tag(begin, begin, TagType::EndNormal, &name, None))
                }
                _ => Some(next_end),
            };
        }
        self.end_tag_for(start, next_end, check_for_empty_element_tag, is_xml)
            .map(|(end_tag, _)| end_tag)
    }

    /// `StartTag.getOptionalEndTag`.
    fn optional_end_tag(&mut self, start: TagId, sets: &html::TerminatingSets) -> TagId {
        let name = self.tags[start].name.clone();
        let mut pos = self.tags[start].end;
        while pos < self.end {
            let Some(tag) = self.next_tag(pos) else {
                break;
            };
            let tag_name = self.tags[tag].name.clone();
            let terminating = if !self.tags[tag].is_start() {
                if tag_name == name {
                    return tag;
                }
                sets.end
            } else {
                if sets.nonterminating.contains(&&*tag_name) {
                    let element = self.start_tag_element(tag);
                    pos = self.elems[element].end;
                    continue;
                }
                sets.start
            };
            if terminating.contains(&&*tag_name) {
                let begin = self.tags[tag].begin;
                return self.new_tag(begin, begin, TagType::EndNormal, &name, None);
            }
            pos = self.tags[tag].begin + 1;
        }
        let end = self.end;
        self.new_tag(end, end, TagType::EndNormal, &name, None)
    }

    /// `StartTag.getEndTag(nextEndTag, checkForEmptyElementTag, isXMLTagName)`.
    fn end_tag_for(
        &mut self,
        start: TagId,
        next_end: TagId,
        check_for_empty_element_tag: bool,
        is_xml: bool,
    ) -> Option<(TagId, Option<TagId>)> {
        let (name, start_type, start_end) = {
            let t = &self.tags[start];
            (t.name.clone(), t.tag_type, t.end)
        };
        let mut next_start = self.next_start_tag_named(start_end, &name, start_type, is_xml);
        if check_for_empty_element_tag {
            while let Some(s) = next_start.filter(|&s| self.is_syntactical_empty_element_tag(s)) {
                let end = self.tags[s].end;
                next_start = self.next_start_tag_named(end, &name, start_type, is_xml);
            }
        }
        let mut next_end = Some(next_end);
        loop {
            let end_tag = next_end?;
            let Some(s) = next_start.filter(|&s| self.tags[s].begin <= self.tags[end_tag].begin)
            else {
                return Some((end_tag, next_start));
            };
            let (nested_end, after) =
                self.end_tag_for(s, end_tag, check_for_empty_element_tag, is_xml)?;
            let (end_name, end_type) =
                (self.tags[end_tag].name.clone(), self.tags[end_tag].tag_type);
            let pos = self.tags[nested_end].end;
            next_end = self.next_end_tag_named(pos, &end_name, end_type);
            next_start = after;
        }
    }

    /// `Element.getChildElements(depth)`.
    pub(super) fn element_children_at_depth(&mut self, element: ElemId, depth: i32) -> Vec<ElemId> {
        if depth != -1 {
            self.elems[element].depth = depth;
        }
        if self.elems[element].children.is_none() {
            let e = &self.elems[element];
            let (start, end, end_tag) = (e.start_tag, e.end, e.end_tag);
            let start_end = self.tags[start].end;
            self.elems[element].children = Some(Vec::new());
            if end != start_end {
                let child_depth = if depth == -1 { -1 } else { depth + 1 };
                let max_child_begin = end_tag.map_or(end, |t| self.tags[t].begin);
                let mut pos = start_end;
                while let Some(child_start) = self.next_start_tag(pos) {
                    if self.tags[child_start].begin >= max_child_begin {
                        break;
                    }
                    if self.tags[child_start].tag_type.is_server_tag() {
                        pos = self.tags[child_start].end;
                        continue;
                    }
                    let child = self.start_tag_element(child_start);
                    self.element_children_at_depth(child, child_depth);
                    if self.elems[child].parent == Slot::NotCached {
                        self.elems[child].parent = Slot::Is(Some(element));
                        self.elems[element].children.as_mut().unwrap().push(child);
                    }
                    pos = self.elems[child].end;
                }
            }
        }
        self.elems[element].children.clone().unwrap_or_default()
    }

    /// `Element.getChildElements()`.
    pub(super) fn element_children(&mut self, element: ElemId) -> Vec<ElemId> {
        match &self.elems[element].children {
            Some(children) => children.clone(),
            None => self.element_children_at_depth(element, -1),
        }
    }

    /// `Element.getParentElement()`.
    pub(super) fn element_parent(
        &mut self,
        element: ElemId,
    ) -> Result<Option<ElemId>, ParentUnavailable> {
        if self.elems[element].parent == Slot::NotCached {
            if !self.was_full_sequential_parse_called() {
                return Err(ParentUnavailable);
            }
            let start = self.elems[element].start_tag;
            if self.tags[start].next == Slot::NotCached {
                return Err(ParentUnavailable);
            }
            self.source_children();
            if self.elems[element].parent == Slot::NotCached {
                self.elems[element].parent = Slot::Is(None);
            }
        }
        match self.elems[element].parent {
            Slot::Is(parent) => Ok(parent),
            Slot::NotCached => unreachable!(),
        }
    }

    /// `Source.getChildElements()`.
    pub(super) fn source_children(&mut self) -> Vec<ElemId> {
        if self.child_elements.is_none() {
            if self.end == 0 {
                self.child_elements = Some(Vec::new());
            } else {
                if self.all_tags.is_none() {
                    self.full_sequential_parse();
                }
                self.child_elements = Some(Vec::new());
                let mut pos = 0;
                while let Some(child_start) = self.next_start_tag(pos) {
                    if self.tags[child_start].tag_type.is_server_tag() {
                        pos = self.tags[child_start].end;
                        continue;
                    }
                    let child = self.start_tag_element(child_start);
                    self.element_children_at_depth(child, 0);
                    if self.elems[child].parent == Slot::NotCached {
                        self.elems[child].parent = Slot::Is(None);
                        self.child_elements.as_mut().unwrap().push(child);
                    }
                    pos = self.elems[child].end;
                }
            }
        }
        self.child_elements.clone().unwrap_or_default()
    }

    /// `Segment.getChildElements()` for a plain segment.
    pub(super) fn segment_children(&mut self, begin: Pos, end: Pos) -> Vec<ElemId> {
        let mut children = Vec::new();
        if end == begin {
            return children;
        }
        let mut pos = begin;
        while let Some(child_start) = self.next_start_tag(pos) {
            if self.tags[child_start].begin >= end {
                break;
            }
            if self.tags[child_start].tag_type.is_server_tag() {
                pos = self.tags[child_start].end;
                continue;
            }
            let child = self.start_tag_element(child_start);
            children.push(child);
            self.element_children(child);
            pos = self.elems[child].end;
        }
        children
    }

    // Full sequential parse and Source-level lists

    /// `Source.fullSequentialParse()`.
    pub(super) fn full_sequential_parse(&mut self) {
        if self.all_tags.is_some() {
            return;
        }
        if self.cache.tag_count() != 0 {
            self.cache_clear();
        }
        let use_all_types_cache = self.use_all_types_cache;
        self.use_all_types_cache = false;
        self.use_special_types_cache = false;
        self.parse_all();
        self.use_all_types_cache = use_all_types_cache;
        self.use_special_types_cache = true;
    }

    /// `Tag.parseAll`.
    fn parse_all(&mut self) {
        let mut list = Vec::new();
        self.full_sequential_parse_data = Some(0);
        if self.end != 0 {
            let mut tag = self.parse_all_next_tag(0);
            while let Some(t) = tag {
                list.push(t);
                let pos = if self.tags[t].tag_type == TagType::ServerCommonComment {
                    self.tags[t].end
                } else {
                    self.tags[t].begin + 1
                };
                if pos == self.end {
                    break;
                }
                tag = self.parse_all_next_tag(pos);
            }
        }
        let registered: Vec<TagId> = list
            .iter()
            .copied()
            .filter(|&t| !self.tags[t].is_unregistered())
            .collect();
        self.cache_load_all_tags(&list);
        for (i, &t) in registered.iter().enumerate() {
            self.tags[t].previous = Slot::Is(i.checked_sub(1).map(|p| registered[p]));
            self.tags[t].next = Slot::Is(registered.get(i + 1).copied());
        }
        self.all_start_tags = Some(
            registered
                .iter()
                .copied()
                .filter(|&t| self.tags[t].is_start())
                .collect(),
        );
        self.all_tags = Some(registered);
    }

    fn parse_all_next_tag(&mut self, pos: Pos) -> Option<TagId> {
        let mut begin = pos;
        loop {
            begin = self.index_of_char(u16::from(b'<'), begin, NO_BREAK);
            if begin == -1 {
                return None;
            }
            if let Some(tag) = self.tag_at_uncached(begin, false).ok()? {
                let t = &self.tags[tag];
                let data = self.full_sequential_parse_data.unwrap_or(0);
                if t.end > data
                    && !matches!(
                        t.tag_type,
                        TagType::DoctypeDeclaration
                            | TagType::Unregistered
                            | TagType::EndUnregistered
                    )
                {
                    let script = t.tag_type == TagType::Normal
                        && &*t.name == "script"
                        && !self.is_empty_element_tag(tag);
                    self.full_sequential_parse_data = Some(if script { Pos::MAX } else { t.end });
                }
                return Some(tag);
            }
            begin += 1;
            if begin >= self.end {
                return None;
            }
        }
    }

    /// `Source.getAllTags()`.
    pub(super) fn all_tags(&mut self) -> Vec<TagId> {
        if self.all_tags.is_none() {
            self.full_sequential_parse();
        }
        self.all_tags.clone().unwrap_or_default()
    }

    /// `Source.getAllStartTags()`.
    pub(super) fn all_start_tags(&mut self) -> Vec<TagId> {
        if self.all_start_tags.is_none() {
            let all = self.all_tags();
            self.all_start_tags = Some(
                all.into_iter()
                    .filter(|&t| self.tags[t].is_start())
                    .collect(),
            );
        }
        self.all_start_tags.clone().unwrap_or_default()
    }

    /// `Source.getAllElements()`.
    pub(super) fn all_elements(&mut self) -> Vec<ElemId> {
        if self.all_elements.is_none() {
            let starts = self.all_start_tags();
            if starts.is_empty() {
                return Vec::new();
            }
            let elements = starts
                .into_iter()
                .map(|t| self.start_tag_element(t))
                .collect();
            self.all_elements = Some(elements);
        }
        self.all_elements.clone().unwrap_or_default()
    }

    /// `Segment.getAllStartTags(name)` over the whole source.
    pub(super) fn all_start_tags_named(&mut self, name: &str) -> Vec<TagId> {
        self.segment_start_tags_named(0, self.end, name)
    }

    /// `Segment.getAllStartTags(name)` for the segment `[begin, end)`, including `checkEnclosure`.
    pub(super) fn segment_start_tags_named(
        &mut self,
        begin: Pos,
        end: Pos,
        name: &str,
    ) -> Vec<TagId> {
        let is_xml = is_xml_name(name);
        let name = java_lower_str(name);
        let mut list = Vec::new();
        let enclosed = |p: &Self, t: Option<TagId>| t.filter(|&t| p.tags[t].end <= end);
        let first = self.next_start_tag_named(begin, &name, TagType::Normal, is_xml);
        let Some(mut tag) = enclosed(self, first) else {
            return list;
        };
        list.push(tag);
        if self.was_full_sequential_parse_called() && is_xml {
            let partial = is_partial_name_search_match(&name);
            loop {
                let next = self.tag_next_of_type(tag, Some(TagType::Normal));
                let Some(next) = enclosed(self, next) else {
                    break;
                };
                tag = next;
                let tag_name = &self.tags[tag].name;
                if **tag_name == *name || (tag_name.starts_with(&*name) && partial) {
                    list.push(tag);
                }
            }
        } else {
            loop {
                let next = self.next_start_tag_named(
                    self.tags[tag].begin + 1,
                    &name,
                    TagType::Normal,
                    is_xml,
                );
                let Some(next) = enclosed(self, next) else {
                    break;
                };
                tag = next;
                list.push(tag);
            }
        }
        list
    }

    /// `Segment.getFirstElement(name)` over the whole source.
    pub(super) fn first_element_named(&mut self, name: &str) -> Option<ElemId> {
        let is_xml = is_xml_name(name);
        let name = java_lower_str(name);
        let mut tag = self.next_start_tag_named(0, &name, TagType::Normal, is_xml);
        while let Some(t) = tag {
            let element = self.start_tag_element(t);
            if self.elems[element].end <= self.end {
                return Some(element);
            }
            tag = self.next_start_tag_named(self.tags[t].begin + 1, &name, TagType::Normal, is_xml);
        }
        None
    }

    /// `Segment.getAllTags(tagType)` over the whole source.
    pub(super) fn all_tags_of_type(&mut self, tag_type: Option<TagType>) -> Vec<TagId> {
        let mut list = Vec::new();
        let mut tag = self.next_tag_of_type(0, tag_type);
        while let Some(t) = tag {
            list.push(t);
            tag = self.tag_next_of_type(t, tag_type);
        }
        list
    }
}

pub(super) fn java_lower_str(s: &str) -> String {
    String::from_utf16_lossy(&java_lower(&utf16(s)))
}
