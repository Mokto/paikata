//! Port of the Jericho HTML Parser 3.4 subset ZAP 2.17 uses (Apache-2.0).

mod cache;
mod charref;
mod chars;
mod entities;
mod html;
mod parse;
mod render;
mod tagtype;
#[cfg(test)]
mod tests;
mod text;

use parse::{ElemId, Parser, Pos, TagId};
use std::cell::RefCell;
use std::rc::Rc;

pub use parse::ParentUnavailable;
pub use tagtype::TagType;

type Shared = Rc<RefCell<Parser>>;

fn string(units: &[u16]) -> String {
    String::from_utf16_lossy(units)
}

/// A Jericho `Source`. Tags and elements share its parser state, so queries made through any of
/// them see and update the same cache, as one Jericho `Source` shared by several ZAP rules does.
pub struct Source {
    p: Shared,
}

impl Source {
    pub fn new(text: &str) -> Self {
        Source {
            p: Rc::new(RefCell::new(Parser::new(text.encode_utf16().collect()))),
        }
    }

    fn tags(&self, ids: Vec<TagId>) -> Vec<Tag> {
        ids.into_iter()
            .map(|id| Tag {
                p: self.p.clone(),
                id,
            })
            .collect()
    }

    fn elements(&self, ids: Vec<ElemId>) -> Vec<Element> {
        ids.into_iter()
            .map(|id| Element {
                p: self.p.clone(),
                id,
            })
            .collect()
    }

    /// Length in UTF-16 units.
    pub fn len(&self) -> usize {
        self.p.borrow().text.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The source text between two UTF-16 offsets.
    pub fn substring(&self, begin: usize, end: usize) -> String {
        string(&self.p.borrow().text[begin..end])
    }

    pub fn full_sequential_parse(&self) {
        self.p.borrow_mut().full_sequential_parse();
    }

    pub fn all_elements(&self) -> Vec<Element> {
        let ids = self.p.borrow_mut().all_elements();
        self.elements(ids)
    }

    /// `getAllElements(name)`.
    pub fn all_elements_named(&self, name: &str) -> Vec<Element> {
        let ids = {
            let mut p = self.p.borrow_mut();
            let starts = p.all_start_tags_named(name);
            let end = p.end;
            let elements: Vec<ElemId> =
                starts.into_iter().map(|t| p.start_tag_element(t)).collect();
            elements
                .into_iter()
                .filter(|&e| p.elems[e].end <= end)
                .collect()
        };
        self.elements(ids)
    }

    pub fn all_start_tags(&self) -> Vec<Tag> {
        let ids = self.p.borrow_mut().all_start_tags();
        self.tags(ids)
    }

    /// `getAllStartTags(name)`.
    pub fn all_start_tags_named(&self, name: &str) -> Vec<Tag> {
        let ids = self.p.borrow_mut().all_start_tags_named(name);
        self.tags(ids)
    }

    /// `getAllStartTags(StartTagType)`.
    pub fn all_start_tags_of_type(&self, tag_type: TagType) -> Vec<Tag> {
        assert!(tag_type.is_start(), "not a start tag type");
        let ids = self.p.borrow_mut().all_tags_of_type(Some(tag_type));
        self.tags(ids)
    }

    pub fn all_tags(&self) -> Vec<Tag> {
        let ids = self.p.borrow_mut().all_tags();
        self.tags(ids)
    }

    /// `getAllTags(TagType)`.
    pub fn all_tags_of_type(&self, tag_type: TagType) -> Vec<Tag> {
        let ids = self.p.borrow_mut().all_tags_of_type(Some(tag_type));
        self.tags(ids)
    }

    /// `getFirstElement(name)`.
    pub fn first_element(&self, name: &str) -> Option<Element> {
        let id = self.p.borrow_mut().first_element_named(name)?;
        Some(Element {
            p: self.p.clone(),
            id,
        })
    }

    /// `getTextExtractor().toString()`.
    pub fn text_extractor(&self) -> String {
        let mut p = self.p.borrow_mut();
        let end = p.end;
        string(&text::extract(&mut p, 0, end, true))
    }

    /// `getRenderer().setMaxLineLength(0).toString()`.
    pub fn render(&self) -> String {
        let mut p = self.p.borrow_mut();
        let end = p.end;
        string(&render::render(&mut p, 0, end, true))
    }
}

/// A Jericho `Tag`: a `StartTag` or an `EndTag`.
#[derive(Clone)]
pub struct Tag {
    p: Shared,
    id: TagId,
}

/// An attribute of a start tag, with Jericho's `Attribute` getters resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attribute {
    pub begin: usize,
    pub end: usize,
    /// `getKey()`: the lowercased name.
    pub key: String,
    /// `getName()`: the name as written.
    pub name: String,
    /// `getValue()`: character references decoded; `None` without a value.
    pub value: Option<String>,
    /// `getValueSegment()`: the raw value without quotes.
    pub raw_value: Option<String>,
    /// `getQuoteChar()`: `'"'`, `'\''` or `' '` when unquoted or valueless.
    pub quote: char,
}

impl Tag {
    pub fn begin(&self) -> usize {
        self.p.borrow().tags[self.id].begin as usize
    }

    pub fn end(&self) -> usize {
        self.p.borrow().tags[self.id].end as usize
    }

    pub fn tag_type(&self) -> TagType {
        self.p.borrow().tags[self.id].tag_type
    }

    pub fn is_start(&self) -> bool {
        self.tag_type().is_start()
    }

    /// `getName()`: lowercased.
    pub fn name(&self) -> String {
        self.p.borrow().tags[self.id].name.to_string()
    }

    /// The tag's source text.
    pub fn text(&self) -> String {
        let p = self.p.borrow();
        let t = &p.tags[self.id];
        string(&p.text[t.begin as usize..t.end as usize])
    }

    /// `StartTag.getTagContent()`.
    pub fn tag_content(&self) -> String {
        let p = self.p.borrow();
        let (begin, end) = p.tag_content(self.id);
        string(&p.text[begin as usize..end as usize])
    }

    /// `StartTag.isEmptyElementTag()`; false for end tags.
    pub fn is_empty_element_tag(&self) -> bool {
        let p = self.p.borrow();
        p.tags[self.id].is_start() && p.is_empty_element_tag(self.id)
    }

    /// `StartTag.getAttributes()`: `None` for tag types without attributes and for end tags.
    pub fn attributes(&self) -> Option<Vec<Attribute>> {
        let p = self.p.borrow();
        let attributes = p.tags[self.id].attributes.as_ref()?;
        let text = &p.text;
        Some(
            attributes
                .list
                .iter()
                .map(|a| Attribute {
                    begin: a.begin as usize,
                    end: a.end as usize,
                    key: string(&a.key),
                    name: string(&text[a.name.0 as usize..a.name.1 as usize]),
                    value: a
                        .value
                        .map(|(b, e)| string(&charref::decode(text, b as usize, e as usize, true))),
                    raw_value: a.value.map(|(b, e)| string(&text[b as usize..e as usize])),
                    quote: a.quoted_value.map_or(' ', |(b, _)| {
                        char::from_u32(u32::from(text[b as usize])).unwrap_or(' ')
                    }),
                })
                .collect(),
        )
    }

    /// `StartTag.getAttributeValue(name)`.
    pub fn attribute_value(&self, name: &str) -> Option<String> {
        self.p
            .borrow()
            .attribute_value(self.id, name)
            .map(|v| string(&v))
    }

    /// `Tag.getElement()`.
    pub fn element(&self) -> Option<Element> {
        let id = self.p.borrow_mut().tag_element(self.id)?;
        Some(Element {
            p: self.p.clone(),
            id,
        })
    }
}

/// A Jericho `Element`.
#[derive(Clone)]
pub struct Element {
    p: Shared,
    id: ElemId,
}

impl Element {
    pub fn begin(&self) -> usize {
        self.p.borrow().elems[self.id].begin as usize
    }

    pub fn end(&self) -> usize {
        self.p.borrow().elems[self.id].end as usize
    }

    /// `getName()`: the start tag's name.
    pub fn name(&self) -> String {
        self.start_tag().name()
    }

    /// `getContent()` as UTF-16 offsets.
    pub fn content_span(&self) -> (usize, usize) {
        let p = self.p.borrow();
        let e = &p.elems[self.id];
        (
            p.tags[e.start_tag].end as usize,
            e.content_end(&p.tags) as usize,
        )
    }

    /// `getContent().toString()`.
    pub fn content(&self) -> String {
        let (begin, end) = self.content_span();
        string(&self.p.borrow().text[begin..end])
    }

    /// The element's source text.
    pub fn text(&self) -> String {
        string(&self.p.borrow().text[self.begin()..self.end()])
    }

    pub fn start_tag(&self) -> Tag {
        Tag {
            p: self.p.clone(),
            id: self.p.borrow().elems[self.id].start_tag,
        }
    }

    /// `getEndTag()`: `None` also for an implied end tag.
    pub fn end_tag(&self) -> Option<Tag> {
        let id = self.p.borrow().elems[self.id].end_tag?;
        Some(Tag {
            p: self.p.clone(),
            id,
        })
    }

    /// `getParentElement()`: `Err` where Jericho throws `IllegalStateException`.
    pub fn parent(&self) -> Result<Option<Element>, ParentUnavailable> {
        let parent = self.p.borrow_mut().element_parent(self.id)?;
        Ok(parent.map(|id| Element {
            p: self.p.clone(),
            id,
        }))
    }

    /// `getChildElements()`.
    pub fn children(&self) -> Vec<Element> {
        let ids = self.p.borrow_mut().element_children(self.id);
        ids.into_iter()
            .map(|id| Element {
                p: self.p.clone(),
                id,
            })
            .collect()
    }

    /// `getAttributeValue(name)`.
    pub fn attribute_value(&self, name: &str) -> Option<String> {
        self.start_tag().attribute_value(name)
    }

    /// `getAllElements(name)` on this element as a segment, including the element itself.
    pub fn all_elements_named(&self, name: &str) -> Vec<Element> {
        let ids = {
            let mut p = self.p.borrow_mut();
            let (begin, end) = (p.elems[self.id].begin, p.elems[self.id].end);
            let starts = p.segment_start_tags_named(begin, end, name);
            let elements: Vec<ElemId> =
                starts.into_iter().map(|t| p.start_tag_element(t)).collect();
            elements
                .into_iter()
                .filter(|&e| p.elems[e].end <= end)
                .collect::<Vec<_>>()
        };
        ids.into_iter()
            .map(|id| Element {
                p: self.p.clone(),
                id,
            })
            .collect()
    }

    /// `getTextExtractor().toString()`.
    pub fn text_extractor(&self) -> String {
        let (begin, end) = (self.begin() as Pos, self.end() as Pos);
        string(&text::extract(&mut self.p.borrow_mut(), begin, end, false))
    }

    /// `getContent().getRenderer().setMaxLineLength(0).toString()`.
    pub fn render_content(&self) -> String {
        let (begin, end) = self.content_span();
        string(&render::render(
            &mut self.p.borrow_mut(),
            begin as Pos,
            end as Pos,
            false,
        ))
    }
}
