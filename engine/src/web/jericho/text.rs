//! `TextExtractor` with its default settings, and the `NodeIterator` it walks.

use super::charref::decode_collapse_white_space;
use super::html;
use super::parse::{Parser, Pos, TagId};
use super::tagtype::TagType;

/// `NodeIterator`, yielding tags and the text between them. Jericho also splits character
/// references out of the text, which callers here never distinguish, so text runs stay whole.
pub(super) struct NodeIterator {
    pub(super) pos: Pos,
    end: Pos,
    next_tag: Option<TagId>,
}

pub(super) enum Node {
    Tag(TagId),
    Text(Pos, Pos),
}

impl NodeIterator {
    pub(super) fn new(p: &mut Parser, begin: Pos, end: Pos, is_source: bool) -> Self {
        if is_source {
            p.full_sequential_parse();
        }
        let next_tag = p.next_tag(begin).filter(|&t| p.tags[t].begin < end);
        NodeIterator {
            pos: begin,
            end,
            next_tag,
        }
    }

    pub(super) fn next(&mut self, p: &mut Parser) -> Option<Node> {
        let Some(tag) = self.next_tag else {
            if self.pos >= self.end {
                return None;
            }
            let begin = self.pos;
            self.pos = self.end;
            return Some(Node::Text(begin, self.end));
        };
        let tag_begin = p.tags[tag].begin;
        if self.pos < tag_begin {
            let begin = self.pos;
            self.pos = tag_begin;
            return Some(Node::Text(begin, tag_begin));
        }
        self.next_tag = p.tag_next(tag).filter(|&t| p.tags[t].begin < self.end);
        self.pos = self.pos.max(p.tags[tag].end);
        Some(Node::Tag(tag))
    }

    /// `skipToPos`: unlike the constructor and `next`, Jericho doesn't bound the new next tag by
    /// the segment's end here, so iteration can run on past it.
    pub(super) fn skip_to_pos(&mut self, p: &mut Parser, pos: Pos) {
        if pos < self.pos {
            return;
        }
        self.pos = pos;
        self.next_tag = p.next_tag(pos);
    }
}

/// `TextExtractor.toString()` over `begin..end`; `is_source` when the segment is the `Source`.
pub(super) fn extract(p: &mut Parser, begin: Pos, end: Pos, is_source: bool) -> Vec<u16> {
    let mut out = Vec::new();
    let mut nodes = NodeIterator::new(p, begin, end, is_source);
    while let Some(node) = nodes.next(p) {
        let tag = match node {
            Node::Text(b, e) => {
                out.extend_from_slice(&p.text[b as usize..e as usize]);
                continue;
            }
            Node::Tag(tag) => tag,
        };
        let tag_type = p.tags[tag].tag_type;
        if tag_type.is_server_tag() {
            if let Some(element) = p.tag_element(tag)
                && p.elems[element].end > p.tags[tag].end
            {
                let to = p.elems[element].end;
                nodes.skip_to_pos(p, to);
            }
            continue;
        }
        let name = p.tags[tag].name.clone();
        if tag_type == TagType::Normal && matches!(&*name, "script" | "style") {
            let element = p.start_tag_element(tag);
            let to = p.elems[element].end;
            nodes.skip_to_pos(p, to);
            continue;
        }
        if &*name == "br" || !html::INLINE.contains(&&*name) {
            out.push(u16::from(b' '));
        }
    }
    decode_collapse_white_space(&out)
}
