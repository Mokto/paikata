//! `Cache` and `SubCache`: Jericho remembers every position it has examined so that later searches
//! in a lazily parsed `Source` reuse earlier results. Results depend on what was cached before, so
//! this is a literal port rather than a simpler memo.

use super::parse::{J, Parser, Pos, TagId};
use super::tagtype::TagType;

const BOF: usize = 0;
const EOF: usize = 1;
const NONE: usize = usize::MAX;

struct Entry {
    index: i32,
    pos: Pos,
    tag: Option<TagId>,
    previous_cached: bool,
    next_cached: bool,
    removed: bool,
}

impl Entry {
    fn is_redundant(&self) -> bool {
        self.tag.is_none() && self.previous_cached && self.next_cached
    }
}

pub(super) struct SubCache {
    pub(super) tag_type: Option<TagType>,
    /// Every entry ever created; `array` refers to the live ones by position, like Java references.
    entries: Vec<Entry>,
    array: Vec<usize>,
}

impl SubCache {
    pub(super) fn new(tag_type: Option<TagType>, source_length: Pos) -> Self {
        let entry = |index, pos| Entry {
            index,
            pos,
            tag: None,
            previous_cached: false,
            next_cached: false,
            removed: false,
        };
        let mut array = vec![NONE; 64];
        array[0] = BOF;
        array[1] = EOF;
        SubCache {
            tag_type,
            entries: vec![entry(0, -1), entry(1, source_length)],
            array,
        }
    }

    fn last_index(&self) -> i32 {
        self.entries[EOF].index
    }

    pub(super) fn size(&self) -> i32 {
        self.last_index() + 1
    }

    fn at(&self, index: i32) -> usize {
        self.array[index as usize]
    }

    fn next(&self, entry: usize) -> usize {
        self.at(self.entries[entry].index + 1)
    }

    fn previous(&self, entry: usize) -> usize {
        self.at(self.entries[entry].index - 1)
    }

    fn push(
        &mut self,
        index: i32,
        pos: Pos,
        tag: Option<TagId>,
        previous: bool,
        next: bool,
    ) -> usize {
        self.entries.push(Entry {
            index,
            pos,
            tag,
            previous_cached: previous,
            next_cached: next,
            removed: false,
        });
        self.entries.len() - 1
    }

    pub(super) fn clear(&mut self) {
        self.entries[BOF].next_cached = false;
        self.entries[EOF].index = 1;
        self.entries[EOF].previous_cached = false;
        self.array[1] = EOF;
    }

    pub(super) fn tags(&self) -> Vec<TagId> {
        (1..=self.last_index())
            .filter_map(|i| self.entries[self.at(i)].tag)
            .collect()
    }

    pub(super) fn bulk_load_init(&mut self, tag_count: usize) {
        self.array = vec![NONE; tag_count + 2];
        self.array[0] = BOF;
        self.entries[BOF].next_cached = true;
        self.entries[EOF].index = tag_count as i32 + 1;
        self.array[tag_count + 1] = EOF;
        self.entries[EOF].previous_cached = true;
    }

    pub(super) fn bulk_load_set(&mut self, tags_index: usize, tag: TagId, pos: Pos) {
        let index = tags_index + 1;
        self.array[index] = self.push(index as i32, pos, Some(tag), true, true);
    }

    pub(super) fn bulk_load_add(&mut self, tag: TagId, pos: Pos) {
        let index = self.entries[EOF].index;
        if self.array.len() as i32 == index + 1 {
            self.double_capacity();
        }
        self.array[index as usize] = self.push(index, pos, Some(tag), true, true);
        self.entries[EOF].index += 1;
    }

    pub(super) fn bulk_load_finalise(&mut self) {
        self.entries[BOF].next_cached = true;
        self.entries[EOF].previous_cached = true;
        let eof = self.entries[EOF].index;
        self.array[eof as usize] = EOF;
    }

    pub(super) fn add_tag_at(&mut self, pos: Pos, tag: Option<TagId>) {
        let index = self.index_of_pos(pos);
        let next = self.at(index);
        let previous = self.previous(next);
        let (previous_pos, next_pos) = (self.entries[previous].pos, self.entries[next].pos);
        let new = self.push(
            index,
            pos,
            tag,
            pos == previous_pos + 1,
            pos == next_pos - 1,
        );
        if !self.entries[new].is_redundant() {
            self.insert(new);
        }
        if self.entries[new].previous_cached {
            self.entries[previous].next_cached = true;
            if self.entries[previous].is_redundant() {
                self.remove(previous);
            }
        }
        if self.entries[new].next_cached {
            self.entries[next].previous_cached = true;
            if self.entries[next].is_redundant() {
                self.remove(next);
            }
        }
    }

    fn index_of_pos(&self, pos: Pos) -> i32 {
        let mut min = 0;
        let mut max = self.last_index();
        let mut index = max >> 1;
        loop {
            let entry = &self.entries[self.at(index)];
            if pos > entry.pos {
                let next = &self.entries[self.next(self.at(index))];
                if pos <= next.pos {
                    return next.index;
                }
                min = next.index;
            } else if pos < entry.pos {
                let previous = &self.entries[self.previous(self.at(index))];
                if pos == previous.pos {
                    return previous.index;
                }
                if pos > previous.pos {
                    return index;
                }
                max = previous.index;
            } else {
                return index;
            }
            index = (min + max) >> 1;
        }
    }

    fn insert(&mut self, entry: usize) {
        let index = self.entries[entry].index;
        if self.array.len() as i32 == self.size() {
            self.double_capacity();
        }
        for i in (index..=self.last_index()).rev() {
            let moved = self.at(i);
            self.entries[moved].index = i + 1;
            self.array[(i + 1) as usize] = moved;
        }
        self.array[index as usize] = entry;
    }

    fn remove(&mut self, entry: usize) {
        let last_index = self.last_index();
        for i in self.entries[entry].index..last_index {
            let moved = self.at(i + 1);
            self.entries[moved].index = i;
            self.array[i as usize] = moved;
        }
    }

    fn compact(&mut self, mut i: i32) {
        let last_index = self.last_index();
        let mut removed_count = 1;
        while i < last_index {
            i += 1;
            let entry = self.at(i);
            if self.entries[entry].removed {
                removed_count += 1;
            } else {
                self.entries[entry].index = i - removed_count;
                self.array[(i - removed_count) as usize] = entry;
            }
        }
    }

    fn double_capacity(&mut self) {
        let len = self.array.len() * 2;
        self.array.resize(len, NONE);
    }

    fn mark_removed(&mut self, entry: usize, compact_start: &mut i32) {
        self.entries[entry].removed = true;
        *compact_start = (*compact_start).min(self.entries[entry].index);
    }
}

/// `Cache`: subcache 0 holds every tag type; the others hold `TagType.getTagTypesIgnoringEnclosedMarkup()`.
pub(super) struct Cache {
    pub(super) subs: Vec<SubCache>,
}

impl Cache {
    pub(super) fn new(source_length: Pos) -> Self {
        Cache {
            subs: vec![
                SubCache::new(None, source_length),
                SubCache::new(Some(TagType::Comment), source_length),
                SubCache::new(Some(TagType::CdataSection), source_length),
            ],
        }
    }

    pub(super) fn tag_count(&self) -> i32 {
        self.subs[0].size() - 2
    }
}

impl Parser {
    pub(super) fn cache_clear(&mut self) {
        for tag in self.cache.subs[0].tags() {
            self.tags[tag].orphan();
        }
        for sub in &mut self.cache.subs {
            sub.clear();
        }
    }

    pub(super) fn cache_load_all_tags(&mut self, tags: &[TagId]) {
        self.cache.subs[0].bulk_load_init(tags.len());
        for (i, &tag) in tags.iter().enumerate() {
            let (pos, tag_type) = (self.tags[tag].begin, self.tags[tag].tag_type);
            self.cache.subs[0].bulk_load_set(i, tag, pos);
            if let Some(sub) = self.cache.subs[1..]
                .iter_mut()
                .find(|s| s.tag_type == Some(tag_type))
            {
                sub.bulk_load_add(tag, pos);
            }
        }
        for sub in &mut self.cache.subs[1..] {
            sub.bulk_load_finalise();
        }
    }

    /// `Cache.getTagAt`.
    pub(super) fn cache_tag_at(&mut self, pos: Pos, server_tag_only: bool) -> J<Option<TagId>> {
        if !self.use_all_types_cache {
            return self.tag_at_uncached(pos, server_tag_only);
        }
        if self.end == 0 || pos < 0 || pos >= self.end {
            return Ok(None);
        }
        let sub = &self.cache.subs[0];
        let entry = &sub.entries[sub.at(sub.index_of_pos(pos))];
        if entry.pos == pos {
            // Jericho would throw a NullPointerException for a cached gap when serverTagOnly is set.
            return Ok(entry
                .tag
                .filter(|&t| !server_tag_only || self.tags[t].tag_type.is_server_tag()));
        }
        if entry.previous_cached {
            return Ok(None);
        }
        self.cache_add_tag_at(pos, server_tag_only)
    }

    /// `Cache.addTagAt`.
    fn cache_add_tag_at(&mut self, pos: Pos, server_tag_only: bool) -> J<Option<TagId>> {
        let tag = self.tag_at_uncached(pos, server_tag_only)?;
        if server_tag_only && tag.is_none() {
            return Ok(None);
        }
        self.cache.subs[0].add_tag_at(pos, tag);
        if let Some(t) = tag {
            let tag_type = self.tags[t].tag_type;
            if let Some(sub) = self.cache.subs[1..]
                .iter_mut()
                .find(|s| s.tag_type == Some(tag_type))
            {
                sub.add_tag_at(pos, tag);
            }
        }
        Ok(tag)
    }

    /// `Cache.getPreviousTag(pos, tagType)`.
    pub(super) fn cache_previous_tag_of_type(
        &mut self,
        pos: Pos,
        tag_type: TagType,
    ) -> Option<TagId> {
        match (1..self.cache.subs.len()).find(|&i| self.cache.subs[i].tag_type == Some(tag_type)) {
            Some(sub) => self.sub_previous_tag(sub, pos),
            None => self.previous_tag_uncached_of_type(pos, Some(tag_type), -1),
        }
    }

    /// `Cache.getNextTag(pos, tagType)`.
    pub(super) fn cache_next_tag_of_type(&mut self, pos: Pos, tag_type: TagType) -> Option<TagId> {
        match (1..self.cache.subs.len()).find(|&i| self.cache.subs[i].tag_type == Some(tag_type)) {
            Some(sub) => self.sub_next_tag(sub, pos),
            None => self.next_tag_uncached_of_type(pos, Some(tag_type), -1),
        }
    }

    fn include_in_search(&self, tag: Option<TagId>) -> Option<TagId> {
        tag.filter(|&t| !self.tags[t].is_unregistered())
    }

    /// `SubCache.getPreviousTag(pos)`.
    pub(super) fn sub_previous_tag(&mut self, s: usize, pos: Pos) -> Option<TagId> {
        if self.end == 0 || pos < 0 || pos >= self.end {
            return None;
        }
        let sub = &self.cache.subs[s];
        let entry = sub.at(sub.index_of_pos(pos));
        if sub.entries[entry].pos == pos
            && let Some(t) = self.include_in_search(sub.entries[entry].tag)
        {
            return Some(t);
        }
        let previous = sub.previous(entry);
        let tag = self.sub_walk_previous(s, previous, pos, entry);
        self.sub_add_previous_tag(s, pos, tag);
        tag
    }

    /// `SubCache.getNextTag(pos)`.
    pub(super) fn sub_next_tag(&mut self, s: usize, pos: Pos) -> Option<TagId> {
        if self.end == 0 || pos < 0 || pos >= self.end {
            return None;
        }
        let sub = &self.cache.subs[s];
        let entry = sub.at(sub.index_of_pos(pos));
        let tag = if sub.entries[entry].pos == pos {
            if let Some(t) = self.include_in_search(sub.entries[entry].tag) {
                return Some(t);
            }
            let next = sub.next(entry);
            self.sub_walk_next(s, entry, pos, next)
        } else {
            let previous = sub.previous(entry);
            self.sub_walk_next(s, previous, pos, entry)
        };
        self.sub_add_next_tag(s, pos, tag);
        tag
    }

    fn sub_walk_previous(
        &mut self,
        s: usize,
        mut previous: usize,
        mut pos: Pos,
        mut next: usize,
    ) -> Option<TagId> {
        loop {
            if !self.cache.subs[s].entries[next].previous_cached {
                let sub = &self.cache.subs[s];
                let (tag_type, break_at) = (sub.tag_type, sub.entries[previous].pos);
                if let Some(t) = self.previous_tag_uncached_of_type(pos, tag_type, break_at) {
                    if !self.use_all_types_cache {
                        let begin = self.tags[t].begin;
                        self.cache.subs[s].add_tag_at(begin, Some(t));
                    }
                    return Some(t);
                }
            }
            if previous == BOF {
                return None;
            }
            let sub = &self.cache.subs[s];
            if let Some(t) = self.include_in_search(sub.entries[previous].tag) {
                return Some(t);
            }
            pos = sub.entries[previous].pos - 1;
            next = previous;
            previous = sub.previous(next);
        }
    }

    fn sub_walk_next(
        &mut self,
        s: usize,
        mut previous: usize,
        mut pos: Pos,
        mut next: usize,
    ) -> Option<TagId> {
        loop {
            if !self.cache.subs[s].entries[previous].next_cached {
                let sub = &self.cache.subs[s];
                let (tag_type, break_at) = (sub.tag_type, sub.entries[next].pos);
                if let Some(t) = self.next_tag_uncached_of_type(pos, tag_type, break_at) {
                    if !self.use_all_types_cache {
                        let begin = self.tags[t].begin;
                        self.cache.subs[s].add_tag_at(begin, Some(t));
                    }
                    return Some(t);
                }
            }
            if next == EOF {
                return None;
            }
            let sub = &self.cache.subs[s];
            if let Some(t) = self.include_in_search(sub.entries[next].tag) {
                return Some(t);
            }
            pos = sub.entries[next].pos + 1;
            previous = next;
            next = sub.next(previous);
        }
    }

    fn sub_add_gap(&mut self, s: usize, pos: Pos) {
        if self.cache.subs[s].tag_type.is_none() {
            // A failure here would be an exception in Jericho; the gap simply stays unrecorded.
            let _ = self.cache_add_tag_at(pos, false);
        } else {
            self.cache.subs[s].add_tag_at(pos, None);
        }
    }

    fn sub_add_previous_tag(&mut self, s: usize, pos: Pos, tag: Option<TagId>) {
        let tag_pos = tag.map_or(-1, |t| self.tags[t].begin);
        if tag_pos == pos {
            return;
        }
        let mut compact_start = i32::MAX;
        let mut index = self.cache.subs[s].index_of_pos(pos);
        let mut step = self.cache.subs[s].at(index);
        if self.cache.subs[s].entries[step].pos == pos {
            let sub = &mut self.cache.subs[s];
            sub.entries[step].previous_cached = true;
            if sub.entries[step].is_redundant() {
                sub.mark_removed(step, &mut compact_start);
            }
        } else if !self.cache.subs[s].entries[step].previous_cached {
            self.sub_add_gap(s, pos);
            let sub = &mut self.cache.subs[s];
            index = sub.index_of_pos(pos);
            step = sub.at(index);
            if sub.entries[step].pos == pos {
                sub.entries[step].previous_cached = true;
                if sub.entries[step].is_redundant() {
                    sub.mark_removed(step, &mut compact_start);
                }
            }
        }
        let tags = &self.tags;
        let sub = &mut self.cache.subs[s];
        loop {
            index -= 1;
            step = sub.at(index);
            if sub.entries[step].pos <= tag_pos {
                break;
            }
            match sub.entries[step].tag {
                Some(t) => {
                    debug_assert!(
                        tags[t].is_unregistered(),
                        "jericho cache entry no longer found in source"
                    );
                    sub.entries[step].previous_cached = true;
                    sub.entries[step].next_cached = true;
                }
                None => sub.mark_removed(step, &mut compact_start),
            }
        }
        debug_assert_eq!(
            sub.entries[step].pos, tag_pos,
            "jericho cache entry missing for found tag"
        );
        sub.entries[step].next_cached = true;
        sub.compact(compact_start);
    }

    fn sub_add_next_tag(&mut self, s: usize, pos: Pos, tag: Option<TagId>) {
        let tag_pos = tag.map_or(self.cache.subs[s].entries[EOF].pos, |t| self.tags[t].begin);
        if tag_pos == pos {
            return;
        }
        let mut compact_start = i32::MAX;
        let mut index = self.cache.subs[s].index_of_pos(pos);
        let mut step = self.cache.subs[s].at(index);
        let sub = &self.cache.subs[s];
        if sub.entries[step].pos == pos {
            let sub = &mut self.cache.subs[s];
            sub.entries[step].next_cached = true;
            if sub.entries[step].is_redundant() {
                sub.mark_removed(step, &mut compact_start);
            }
        } else if !sub.entries[sub.previous(step)].next_cached {
            self.sub_add_gap(s, pos);
            let sub = &mut self.cache.subs[s];
            index = sub.index_of_pos(pos);
            step = sub.at(index);
            if sub.entries[step].pos == pos {
                sub.entries[step].next_cached = true;
                if sub.entries[step].is_redundant() {
                    sub.mark_removed(step, &mut compact_start);
                }
            }
        }
        let tags = &self.tags;
        let sub = &mut self.cache.subs[s];
        if sub.entries[step].pos < tag_pos {
            loop {
                index += 1;
                step = sub.at(index);
                if sub.entries[step].pos >= tag_pos {
                    break;
                }
                match sub.entries[step].tag {
                    Some(t) => {
                        debug_assert!(
                            tags[t].is_unregistered(),
                            "jericho cache entry no longer found in source"
                        );
                        sub.entries[step].previous_cached = true;
                        sub.entries[step].next_cached = true;
                    }
                    None => sub.mark_removed(step, &mut compact_start),
                }
            }
            debug_assert_eq!(
                sub.entries[step].pos, tag_pos,
                "jericho cache entry missing for found tag"
            );
        }
        sub.entries[step].previous_cached = true;
        sub.compact(compact_start);
    }
}
