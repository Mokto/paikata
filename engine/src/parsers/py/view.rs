use ruff_text_size::TextRange;
use tree_sitter::Point;

#[derive(Default)]
pub(super) struct Index {
    pub nodes: Vec<Entry>,
    pub lines: Vec<u32>,
}

pub(super) struct Entry {
    pub kind: &'static str,
    pub field: &'static str,
    pub range: TextRange,
    pub parent: u32,
    pub after: u32,
}

#[derive(Clone, Copy)]
pub(crate) struct Node<'a>(Inner<'a>);

#[derive(Clone, Copy)]
enum Inner<'a> {
    Ruff(&'a Index, u32),
    Fallback(tree_sitter::Node<'a>),
}

use Inner::*;

impl PartialEq for Node<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (self.0, other.0) {
            (Ruff(a, i), Ruff(b, j)) => i == j && std::ptr::eq(a, b),
            (Fallback(a), Fallback(b)) => a == b,
            _ => false,
        }
    }
}

impl Index {
    fn point(&self, byte: u32) -> Point {
        let row = self.lines.partition_point(|&start| start <= byte) - 1;
        Point::new(row, (byte - self.lines[row]) as usize)
    }

    pub fn root(&self) -> Node<'_> {
        Node(Ruff(self, 0))
    }
}

impl<'a> Node<'a> {
    pub(crate) fn fallback(node: tree_sitter::Node<'a>) -> Self {
        Self(Fallback(node))
    }

    pub(crate) fn kind(self) -> &'a str {
        match self.0 {
            Ruff(tree, i) => tree.nodes[i as usize].kind,
            Fallback(n) => n.kind(),
        }
    }

    pub(crate) fn start_position(self) -> Point {
        match self.0 {
            Ruff(tree, i) => tree.point(tree.nodes[i as usize].range.start().into()),
            Fallback(n) => n.start_position(),
        }
    }

    pub(crate) fn byte_range(self) -> std::ops::Range<usize> {
        match self.0 {
            Ruff(tree, i) => tree.nodes[i as usize].range.into(),
            Fallback(n) => n.byte_range(),
        }
    }

    pub(crate) fn start_byte(self) -> usize {
        self.byte_range().start
    }

    pub(crate) fn end_byte(self) -> usize {
        self.byte_range().end
    }

    pub(crate) fn parent(&self) -> Option<Self> {
        match self.0 {
            Ruff(tree, i) => (i != 0).then(|| Self(Ruff(tree, tree.nodes[i as usize].parent))),
            Fallback(n) => n.parent().map(Self::fallback),
        }
    }

    pub(crate) fn prev_named_sibling(self) -> Option<Self> {
        match self.0 {
            Ruff(tree, i) => {
                let parent = tree.nodes[i as usize].parent;
                let mut prev = i.checked_sub(1)?;
                while prev > parent {
                    let node = Self(Ruff(tree, prev));
                    let owner = tree.nodes[prev as usize].parent;
                    if owner == parent && node.named() {
                        return Some(node);
                    }
                    prev = if owner == parent { prev - 1 } else { owner };
                }
                None
            }
            Fallback(n) => n.prev_named_sibling().map(Self::fallback),
        }
    }

    fn named(self) -> bool {
        match self.0 {
            Ruff(tree, i) => tree.nodes[i as usize].field != "operator",
            Fallback(n) => n.is_named(),
        }
    }

    pub(crate) fn visit(self, visit: &mut impl FnMut(Self, usize) -> Option<bool>) -> Option<()> {
        match self.0 {
            Ruff(tree, _) => {
                let mut depth = 0;
                let mut i = 0;
                while (i as usize) < tree.nodes.len() {
                    let node = Self(Ruff(tree, i));
                    let entry = &tree.nodes[i as usize];
                    let descend = node.named() && visit(node, depth)?;
                    if descend && entry.after > i + 1 {
                        i += 1;
                        depth += 1;
                    } else {
                        let after = entry.after;
                        while depth > 0
                            && tree.nodes[tree.nodes[i as usize].parent as usize].after == after
                        {
                            depth -= 1;
                            i = tree.nodes[i as usize].parent;
                        }
                        i = after;
                    }
                }
            }
            Fallback(root) => {
                let mut cursor = root.walk();
                let mut depth = 0;
                loop {
                    let n = cursor.node();
                    if n.is_named()
                        && visit(Self::fallback(n), depth)?
                        && n.named_child_count() != 0
                        && cursor.goto_first_child()
                    {
                        depth += 1;
                        continue;
                    }
                    while !cursor.goto_next_sibling() {
                        if !cursor.goto_parent() {
                            return Some(());
                        }
                        depth -= 1;
                    }
                }
            }
        }
        Some(())
    }

    pub(crate) fn children(self) -> impl Iterator<Item = Self> {
        self.filtered(None)
    }

    fn filtered(self, field: Option<&str>) -> impl Iterator<Item = Self> {
        let mut cursor = match self.0 {
            Fallback(n) => Some(n.walk()),
            _ => None,
        };
        let mut offset = 0;
        std::iter::from_fn(move || {
            loop {
                let (node, name) = match self.0 {
                    Ruff(tree, i) => {
                        let next = if offset == 0 { i + 1 } else { offset };
                        if next >= tree.nodes[i as usize].after {
                            return None;
                        }
                        offset = tree.nodes[next as usize].after;
                        (
                            Self(Ruff(tree, next)),
                            Some(tree.nodes[next as usize].field),
                        )
                    }
                    Fallback(_) => {
                        let cursor = cursor.as_mut()?;
                        let ok = if offset == 0 {
                            cursor.goto_first_child()
                        } else {
                            cursor.goto_next_sibling()
                        };
                        offset = 1;
                        if !ok {
                            return None;
                        }
                        (
                            Self::fallback(cursor.node()),
                            if field.is_some() {
                                cursor.field_name()
                            } else {
                                None
                            },
                        )
                    }
                };
                if field.is_none() || field == name {
                    return Some(node);
                }
            }
        })
    }

    pub(crate) fn named_children(self) -> impl Iterator<Item = Self> {
        self.children().filter(|n| n.named())
    }

    pub(crate) fn named_child(self, i: u32) -> Option<Self> {
        match self.0 {
            Fallback(n) => n.named_child(i).map(Self::fallback),
            _ => self.named_children().nth(i as usize),
        }
    }

    pub(crate) fn named_child_count(self) -> usize {
        match self.0 {
            Fallback(n) => n.named_child_count(),
            _ => self.named_children().count(),
        }
    }

    pub(crate) fn child_by_field_name(self, field: &str) -> Option<Self> {
        match self.0 {
            Fallback(n) => n.child_by_field_name(field).map(Self::fallback),
            _ => self.children_by_field_name(field).next(),
        }
    }

    pub(crate) fn children_by_field_name(self, field: &str) -> impl Iterator<Item = Self> {
        self.filtered(Some(field))
    }
}
