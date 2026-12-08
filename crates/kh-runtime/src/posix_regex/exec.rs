//! Matching.
//!
//! The tree compiles to one NFA in which every node owns a contiguous range of
//! instructions `[start, end)`, so any subexpression can be run on its own.
//!
//! * The overall match is found by simulating all threads at once: leftmost
//!   start, then longest end.
//! * Subexpressions are then settled top down, as POSIX orders them: each one,
//!   left to right, takes the longest span that still lets the rest match.
//! * Patterns with back-references need real backtracking instead.

use super::parse::{Anchor, Node, Set};
use super::{CharTables, Error, Flags, Range};

/// Backtracking steps allowed per `regexec` before giving up.
const BACKTRACK_STEPS: u64 = 20_000_000;

#[derive(Clone, Debug)]
pub(super) enum Inst {
    Char(u32),
    Any,
    Set(Set),
    Anchor(Anchor),
    Backref(usize),
    Open(usize),
    Close(usize),
    /// Try the first target, then the second.
    Split(usize, usize),
    Jump(usize),
}

impl Inst {
    fn consumes(&self) -> bool {
        matches!(self, Self::Char(_) | Self::Any | Self::Set(_))
    }
}

/// A node with the instructions it compiled to.
#[derive(Debug)]
pub(super) struct Span {
    start: usize,
    end: usize,
    captures: bool,
    kind: Kind,
}

#[derive(Debug)]
enum Kind {
    Leaf,
    Group(usize, Box<Span>),
    Concat(Vec<Span>),
    Alternate(Vec<Span>),
    Maybe(Box<Span>),
    Star(Box<Span>),
}

impl Span {
    /// Highest group number inside this node, 0 when there is none.
    fn last_group(&self) -> usize {
        match &self.kind {
            Kind::Leaf => 0,
            Kind::Group(index, inner) => inner.last_group().max(*index),
            Kind::Maybe(inner) | Kind::Star(inner) => inner.last_group(),
            Kind::Concat(parts) | Kind::Alternate(parts) => {
                parts.iter().map(Self::last_group).max().unwrap_or(0)
            }
        }
    }
}

pub(super) struct Program {
    code: Vec<Inst>,
    /// Predecessors of every instruction, for running backwards.
    back: Vec<Vec<usize>>,
    root: Span,
}

fn emit(node: &Node, code: &mut Vec<Inst>) -> Result<Span, Error> {
    if code.len() > super::SIZE_MAX {
        return Err(Error::Space);
    }
    let start = code.len();
    let (kind, captures) = match node {
        Node::Empty => (Kind::Leaf, false),
        Node::Char(c) => {
            code.push(Inst::Char(*c));
            (Kind::Leaf, false)
        }
        Node::Any => {
            code.push(Inst::Any);
            (Kind::Leaf, false)
        }
        Node::Set(set) => {
            code.push(Inst::Set(set.clone()));
            (Kind::Leaf, false)
        }
        Node::Anchor(a) => {
            code.push(Inst::Anchor(*a));
            (Kind::Leaf, false)
        }
        Node::Backref(n) => {
            code.push(Inst::Backref(*n));
            (Kind::Leaf, false)
        }
        Node::Group(index, inner) => {
            code.push(Inst::Open(*index));
            let inner = emit(inner, code)?;
            code.push(Inst::Close(*index));
            (Kind::Group(*index, Box::new(inner)), true)
        }
        Node::Concat(items) => {
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                parts.push(emit(item, code)?);
            }
            let captures = parts.iter().any(|p| p.captures);
            (Kind::Concat(parts), captures)
        }
        Node::Alternate(items) => {
            let mut parts = Vec::with_capacity(items.len());
            let mut jumps = Vec::new();
            for (i, item) in items.iter().enumerate() {
                let last = i.saturating_add(1) == items.len();
                let split = code.len();
                if !last {
                    code.push(Inst::Jump(0));
                }
                parts.push(emit(item, code)?);
                if !last {
                    jumps.push(code.len());
                    code.push(Inst::Jump(0));
                    let next = code.len();
                    set(code, split, Inst::Split(split.saturating_add(1), next));
                }
            }
            let end = code.len();
            for jump in jumps {
                set(code, jump, Inst::Jump(end));
            }
            let captures = parts.iter().any(|p| p.captures);
            (Kind::Alternate(parts), captures)
        }
        Node::Maybe(inner) => {
            code.push(Inst::Jump(0));
            let inner = emit(inner, code)?;
            let end = code.len();
            set(code, start, Inst::Split(start.saturating_add(1), end));
            let captures = inner.captures;
            (Kind::Maybe(Box::new(inner)), captures)
        }
        Node::Star(inner) => {
            code.push(Inst::Jump(0));
            let inner = emit(inner, code)?;
            code.push(Inst::Jump(start));
            let end = code.len();
            set(code, start, Inst::Split(start.saturating_add(1), end));
            let captures = inner.captures;
            (Kind::Star(Box::new(inner)), captures)
        }
    };
    Ok(Span {
        start,
        end: code.len(),
        captures,
        kind,
    })
}

fn set(code: &mut [Inst], at: usize, inst: Inst) {
    if let Some(slot) = code.get_mut(at) {
        *slot = inst;
    }
}

impl Program {
    pub(super) fn new(tree: &Node) -> Result<Self, Error> {
        let mut code = Vec::new();
        let root = emit(tree, &mut code)?;
        let mut back = vec![Vec::new(); code.len().saturating_add(1)];
        for (pc, inst) in code.iter().enumerate() {
            let next = pc.saturating_add(1);
            let targets = match *inst {
                Inst::Split(a, b) => [Some(a), Some(b)],
                Inst::Jump(a) => [Some(a), None],
                _ => [Some(next), None],
            };
            for target in targets.into_iter().flatten() {
                if let Some(list) = back.get_mut(target) {
                    list.push(pc);
                }
            }
        }
        Ok(Self { code, back, root })
    }
}

/// The string being searched, decoded once.
pub(super) struct Subject {
    pub(super) chars: Vec<u32>,
    /// Byte offset of every character, plus the total length.
    pub(super) offsets: Vec<usize>,
    pub(super) not_bol: bool,
    pub(super) not_eol: bool,
}

struct Matcher<'a> {
    program: &'a Program,
    subject: &'a Subject,
    flags: Flags,
    chars: &'a CharTables,
}

/// Threads at one position: which instructions, and where each one started.
struct Threads {
    list: Vec<usize>,
    origin: Vec<usize>,
}

const NONE: usize = usize::MAX;

impl Threads {
    fn new(size: usize) -> Self {
        Self {
            list: Vec::new(),
            origin: vec![NONE; size],
        }
    }

    fn clear(&mut self) {
        for &pc in &self.list {
            if let Some(slot) = self.origin.get_mut(pc) {
                *slot = NONE;
            }
        }
        self.list.clear();
    }

    fn origin(&self, pc: usize) -> usize {
        self.origin.get(pc).copied().unwrap_or(NONE)
    }

    /// Record `pc` unless a thread that started no later already holds it.
    fn claim(&mut self, pc: usize, origin: usize) -> bool {
        let Some(slot) = self.origin.get_mut(pc) else {
            return false;
        };
        if *slot <= origin {
            return false;
        }
        if *slot == NONE {
            self.list.push(pc);
        }
        *slot = origin;
        true
    }
}

impl Matcher<'_> {
    fn code(&self, pc: usize) -> Option<&Inst> {
        self.program.code.get(pc)
    }

    fn at(&self, pos: usize) -> Option<u32> {
        self.subject.chars.get(pos).copied()
    }

    fn holds(&self, anchor: Anchor, pos: usize) -> bool {
        let newline = u32::from(b'\n');
        let before = pos.checked_sub(1).and_then(|p| self.at(p));
        let word = |c| self.chars.is_word(c);
        let after = self.at(pos);
        match anchor {
            Anchor::LineStart => match before {
                None => !self.subject.not_bol,
                Some(c) => self.flags.newline && c == newline,
            },
            Anchor::LineEnd => match after {
                None => !self.subject.not_eol,
                Some(c) => self.flags.newline && c == newline,
            },
            Anchor::WordStart => !before.is_some_and(word) && after.is_some_and(word),
            Anchor::WordEnd => before.is_some_and(word) && !after.is_some_and(word),
        }
    }

    /// Whether the consuming instruction at `pc` accepts the character `c`.
    fn accepts(&self, pc: usize, c: u32) -> bool {
        let newline = self.flags.newline && c == u32::from(b'\n');
        match self.code(pc) {
            Some(Inst::Char(want)) => {
                *want == c || (self.flags.icase && self.chars.lower(*want) == self.chars.lower(c))
            }
            Some(Inst::Any) => !newline,
            Some(Inst::Set(set)) => {
                if set.negate && newline {
                    return false;
                }
                let has = |c: u32| {
                    set.ranges.iter().any(|&(low, high)| low <= c && c <= high)
                        || set
                            .classes
                            .iter()
                            .any(|&class| self.chars.in_class(class, c))
                };
                let found = has(c)
                    || (self.flags.icase && (has(self.chars.lower(c)) || has(self.chars.upper(c))));
                found != set.negate
            }
            _ => false,
        }
    }

    /// Follow every instruction that consumes nothing, staying inside `[low, high]`.
    fn add(&self, threads: &mut Threads, pc: usize, origin: usize, pos: usize, high: usize) {
        let mut pending = vec![pc];
        while let Some(pc) = pending.pop() {
            if !threads.claim(pc, origin) || pc >= high {
                continue;
            }
            let next = pc.saturating_add(1);
            match self.code(pc) {
                Some(&Inst::Split(a, b)) => {
                    pending.push(b);
                    pending.push(a);
                }
                Some(&Inst::Jump(a)) => pending.push(a),
                Some(Inst::Open(_) | Inst::Close(_)) => pending.push(next),
                Some(&Inst::Anchor(anchor)) if self.holds(anchor, pos) => pending.push(next),
                _ => {}
            }
        }
    }

    /// Leftmost start at or after the beginning, with the longest end.
    fn search(&self) -> Option<(usize, usize)> {
        let (start, end) = (self.program.root.start, self.program.root.end);
        let size = self.program.code.len().saturating_add(1);
        let mut now = Threads::new(size);
        let mut next = Threads::new(size);
        let mut best: Option<(usize, usize)> = None;
        for pos in 0..=self.subject.chars.len() {
            if best.is_none() {
                self.add(&mut now, start, pos, pos, end);
            }
            let reached = now.origin(end);
            if reached != NONE && best.is_none_or(|(s, _)| reached <= s) {
                best = Some((reached, pos));
            }
            if now.list.is_empty() && best.is_some() {
                break;
            }
            if let Some(c) = self.at(pos) {
                for &pc in &now.list {
                    let origin = now.origin(pc);
                    if pc < end && best.is_none_or(|(s, _)| origin <= s) && self.accepts(pc, c) {
                        let after = pos.saturating_add(1);
                        self.add(&mut next, pc.saturating_add(1), origin, after, end);
                    }
                }
            }
            core::mem::swap(&mut now, &mut next);
            next.clear();
        }
        best
    }

    /// Every position up to `to` at which `[low, high)`, entered at `from`, can end.
    fn ends(&self, low: usize, high: usize, from: usize, to: usize) -> Vec<bool> {
        let size = self.program.code.len().saturating_add(1);
        let mut out = vec![false; to.saturating_sub(from).saturating_add(1)];
        let mut now = Threads::new(size);
        let mut next = Threads::new(size);
        self.add(&mut now, low, 0, from, high);
        for (i, pos) in (from..=to).enumerate() {
            if now.list.is_empty() {
                break;
            }
            if let Some(slot) = out.get_mut(i) {
                *slot = now.origin(high) != NONE;
            }
            if pos < to
                && let Some(c) = self.at(pos)
            {
                for &pc in &now.list {
                    if pc < high && self.accepts(pc, c) {
                        let after = pos.saturating_add(1);
                        self.add(&mut next, pc.saturating_add(1), 0, after, high);
                    }
                }
            }
            core::mem::swap(&mut now, &mut next);
            next.clear();
        }
        out
    }

    /// Every position from `from` on at which `[low, high)` can be entered and
    /// still finish exactly at `to`.
    fn starts(&self, low: usize, high: usize, from: usize, to: usize) -> Vec<bool> {
        let size = self.program.code.len().saturating_add(1);
        let mut out = vec![false; to.saturating_sub(from).saturating_add(1)];
        let mut now = Threads::new(size);
        let mut next = Threads::new(size);
        let mut pos = to;
        let mut seed = vec![high];
        loop {
            // Walk back over instructions that consume nothing.
            while let Some(pc) = seed.pop() {
                if !now.claim(pc, 0) {
                    continue;
                }
                for &prev in self.program.back.get(pc).map_or(&[][..], Vec::as_slice) {
                    if prev < low || prev >= high {
                        continue;
                    }
                    match self.code(prev) {
                        Some(Inst::Split(..) | Inst::Jump(_) | Inst::Open(_) | Inst::Close(_)) => {
                            seed.push(prev);
                        }
                        Some(&Inst::Anchor(anchor)) if self.holds(anchor, pos) => seed.push(prev),
                        _ => {}
                    }
                }
            }
            if let Some(slot) = out.get_mut(pos.saturating_sub(from)) {
                *slot = now.origin(low) != NONE;
            }
            let Some(before) = pos.checked_sub(1).filter(|&p| p >= from) else {
                break;
            };
            let Some(c) = self.at(before) else {
                break;
            };
            for &pc in &now.list {
                for &prev in self.program.back.get(pc).map_or(&[][..], Vec::as_slice) {
                    if prev >= low
                        && prev < high
                        && self.code(prev).is_some_and(Inst::consumes)
                        && self.accepts(prev, c)
                    {
                        next.list.push(prev);
                    }
                }
            }
            if next.list.is_empty() {
                break;
            }
            seed.append(&mut next.list);
            core::mem::swap(&mut now, &mut next);
            now.clear();
            next.clear();
            pos = before;
        }
        out
    }

    fn matches_exactly(&self, node: &Span, from: usize, to: usize) -> bool {
        self.ends(node.start, node.end, from, to)
            .last()
            .copied()
            .unwrap_or(false)
    }

    /// Longest end of `node` from `from` that is also marked in `allowed`
    /// (indexed from `base`).
    fn longest(
        &self,
        node: &Span,
        from: usize,
        to: usize,
        allowed: &[bool],
        base: usize,
    ) -> Option<usize> {
        let ends = self.ends(node.start, node.end, from, to);
        (from..=to).rev().find(|&end| {
            ends.get(end.saturating_sub(from)) == Some(&true)
                && allowed.get(end.saturating_sub(base)) == Some(&true)
        })
    }

    /// Record the subexpressions of `node`, which matches exactly `[from, to]`.
    fn settle(&self, node: &Span, from: usize, to: usize, found: &mut [Option<(usize, usize)>]) {
        if !node.captures {
            return;
        }
        match &node.kind {
            Kind::Leaf => {}
            Kind::Group(index, inner) => {
                // A new pass forgets what the groups inside matched before.
                let nested = inner.last_group().max(*index);
                if let Some(slots) = found.get_mut(*index..=nested) {
                    slots.fill(None);
                }
                if let Some(slot) = found.get_mut(*index) {
                    *slot = Some((from, to));
                }
                self.settle(inner, from, to, found);
            }
            Kind::Concat(parts) => {
                let mut pos = from;
                for (i, part) in parts.iter().enumerate() {
                    let rest = parts.get(i.saturating_add(1)).map(|next| next.start);
                    let end = match rest {
                        None => to,
                        Some(rest) => {
                            let allowed = self.starts(rest, node.end, pos, to);
                            self.longest(part, pos, to, &allowed, pos).unwrap_or(to)
                        }
                    };
                    self.settle(part, pos, end, found);
                    pos = end;
                }
            }
            Kind::Alternate(parts) => {
                if let Some(part) = parts.iter().find(|p| self.matches_exactly(p, from, to)) {
                    self.settle(part, from, to, found);
                }
            }
            Kind::Maybe(inner) => {
                if self.matches_exactly(inner, from, to) {
                    self.settle(inner, from, to, found);
                }
            }
            Kind::Star(inner) => {
                if from == to {
                    // One empty pass, if the body can match nothing.
                    if self.matches_exactly(inner, from, to) {
                        self.settle(inner, from, to, found);
                    }
                    return;
                }
                // Only the last pass is reported.
                let allowed = self.starts(node.start, node.end, from, to);
                let mut last = from;
                let mut pos = from;
                while pos < to {
                    let Some(end) = self
                        .longest(inner, pos, to, &allowed, from)
                        .filter(|&end| end > pos)
                    else {
                        break;
                    };
                    last = pos;
                    pos = end;
                }
                self.settle(inner, last, pos, found);
            }
        }
    }
}

// ── Backtracking (back-references) ───────────────────────────────────────────

enum Frame {
    Resume(usize, usize),
    Restore(usize, usize),
}

impl Matcher<'_> {
    /// Longest match that starts at `from`, with its group positions.
    fn backtrack(
        &self,
        from: usize,
        groups: usize,
        steps: &mut u64,
    ) -> Result<Option<Vec<usize>>, Error> {
        let end = self.program.code.len();
        // Two slots per group, then the position each loop was last entered at.
        let loops = groups.saturating_add(1).saturating_mul(2);
        let mut slots = vec![NONE; loops.saturating_add(end)];
        let mut best: Option<Vec<usize>> = None;
        let mut stack = vec![Frame::Resume(0, from)];
        while let Some(frame) = stack.pop() {
            let (mut pc, mut pos) = match frame {
                Frame::Restore(slot, old) => {
                    if let Some(s) = slots.get_mut(slot) {
                        *s = old;
                    }
                    continue;
                }
                Frame::Resume(pc, pos) => (pc, pos),
            };
            loop {
                *steps = steps.checked_sub(1).ok_or(Error::Space)?;
                if pc >= end {
                    if best
                        .as_ref()
                        .is_none_or(|b| b.get(1).is_some_and(|&e| pos > e))
                    {
                        let mut found = slots.get(..loops).unwrap_or_default().to_vec();
                        if let Some(whole) = found.get_mut(..2) {
                            whole.copy_from_slice(&[from, pos]);
                        }
                        best = Some(found);
                    }
                    break;
                }
                let next = pc.saturating_add(1);
                let mut save = |slot: usize, value: usize, stack: &mut Vec<Frame>| {
                    if let Some(s) = slots.get_mut(slot) {
                        stack.push(Frame::Restore(slot, *s));
                        *s = value;
                    }
                };
                match self.code(pc) {
                    Some(&Inst::Split(a, b)) => {
                        // A loop must consume something to go round again.
                        let looping = matches!(
                            b.checked_sub(1).and_then(|i| self.code(i)),
                            Some(&Inst::Jump(to)) if to == pc
                        );
                        if looping {
                            let slot = loops.saturating_add(pc);
                            if slots.get(slot) == Some(&pos) {
                                pc = b;
                                continue;
                            }
                            let mut save = |value: usize, stack: &mut Vec<Frame>| {
                                if let Some(s) = slots.get_mut(slot) {
                                    stack.push(Frame::Restore(slot, *s));
                                    *s = value;
                                }
                            };
                            stack.push(Frame::Resume(b, pos));
                            save(pos, &mut stack);
                        } else {
                            stack.push(Frame::Resume(b, pos));
                        }
                        pc = a;
                    }
                    Some(&Inst::Jump(a)) => pc = a,
                    Some(&Inst::Open(n)) => {
                        save(n.saturating_mul(2), pos, &mut stack);
                        save(n.saturating_mul(2).saturating_add(1), NONE, &mut stack);
                        pc = next;
                    }
                    Some(&Inst::Close(n)) => {
                        save(n.saturating_mul(2).saturating_add(1), pos, &mut stack);
                        pc = next;
                    }
                    Some(&Inst::Anchor(anchor)) => {
                        if !self.holds(anchor, pos) {
                            break;
                        }
                        pc = next;
                    }
                    Some(&Inst::Backref(n)) => {
                        let low = slots.get(n.saturating_mul(2)).copied().unwrap_or(NONE);
                        let high = slots
                            .get(n.saturating_mul(2).saturating_add(1))
                            .copied()
                            .unwrap_or(NONE);
                        if low == NONE || high == NONE {
                            break;
                        }
                        let same = (low..high).all(|i| {
                            let here = pos.saturating_add(i.saturating_sub(low));
                            match (self.at(i), self.at(here)) {
                                (Some(a), Some(b)) => {
                                    a == b
                                        || (self.flags.icase
                                            && self.chars.lower(a) == self.chars.lower(b))
                                }
                                _ => false,
                            }
                        });
                        if !same {
                            break;
                        }
                        pos = pos.saturating_add(high.saturating_sub(low));
                        pc = next;
                    }
                    Some(_) => {
                        if !self.at(pos).is_some_and(|c| self.accepts(pc, c)) {
                            break;
                        }
                        pos = pos.saturating_add(1);
                        pc = next;
                    }
                    None => break,
                }
            }
        }
        Ok(best)
    }
}

/// Character positions of the match and of each of the `groups`.
pub(super) fn run(
    program: &Program,
    subject: &Subject,
    (flags, chars): (Flags, &CharTables),
    groups: usize,
    backrefs: bool,
    want_groups: bool,
) -> Result<Option<Vec<Range>>, Error> {
    let matcher = Matcher {
        program,
        subject,
        flags,
        chars,
    };
    let mut found = vec![None; groups.saturating_add(1)];
    if backrefs {
        let mut steps = BACKTRACK_STEPS;
        for from in 0..=subject.chars.len() {
            if let Some(slots) = matcher.backtrack(from, groups, &mut steps)? {
                for (slot, pair) in found.iter_mut().zip(slots.as_chunks::<2>().0) {
                    let [low, high] = *pair;
                    if low != NONE && high != NONE {
                        *slot = Some((low, high));
                    }
                }
                return Ok(Some(found));
            }
        }
        return Ok(None);
    }
    let Some((from, to)) = matcher.search() else {
        return Ok(None);
    };
    if let Some(whole) = found.first_mut() {
        *whole = Some((from, to));
    }
    if want_groups && groups > 0 {
        matcher.settle(&program.root, from, to, &mut found);
    }
    Ok(Some(found))
}
