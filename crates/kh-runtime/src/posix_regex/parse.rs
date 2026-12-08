//! BRE / ERE parser: pattern bytes to a [`Node`] tree.

use super::{Error, Flags};

/// Largest repetition count (`RE_DUP_MAX`).
const DUP_MAX: u32 = 255;
/// Bound on group and quantifier nesting.
const DEPTH_MAX: u32 = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Class {
    Alnum,
    Alpha,
    Blank,
    Cntrl,
    Digit,
    Graph,
    Lower,
    Print,
    Punct,
    Space,
    Upper,
    Xdigit,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Set {
    pub(super) negate: bool,
    pub(super) ranges: Vec<(u32, u32)>,
    pub(super) classes: Vec<Class>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Anchor {
    LineStart,
    LineEnd,
    WordStart,
    WordEnd,
}

#[derive(Clone, Debug)]
pub(super) enum Node {
    Empty,
    Char(u32),
    Any,
    Set(Set),
    Anchor(Anchor),
    Backref(usize),
    Group(usize, Box<Node>),
    Concat(Vec<Node>),
    Alternate(Vec<Node>),
    /// Zero or one.
    Maybe(Box<Node>),
    /// Zero or more.
    Star(Box<Node>),
}

pub(super) struct Parsed {
    pub(super) tree: Node,
    pub(super) groups: usize,
    pub(super) backrefs: bool,
}

struct Parser<'a> {
    pattern: &'a [u8],
    at: usize,
    flags: Flags,
    /// One entry per group, `true` once it is closed.
    closed: Vec<bool>,
    backrefs: bool,
    depth: u32,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.pattern.get(self.at).copied()
    }

    fn peek_at(&self, ahead: usize) -> Option<u8> {
        self.pattern.get(self.at.saturating_add(ahead)).copied()
    }

    fn skip(&mut self, n: usize) {
        self.at = self.at.saturating_add(n);
    }

    fn eat(&mut self, text: &[u8]) -> bool {
        let found = self
            .pattern
            .get(self.at..)
            .is_some_and(|rest| rest.starts_with(text));
        if found {
            self.skip(text.len());
        }
        found
    }

    /// Next character of the pattern in the locale's encoding.
    fn char(&mut self) -> Result<u32, Error> {
        let rest = self.pattern.get(self.at..).unwrap_or_default();
        let (c, len) = super::decode(rest, self.flags.utf8).ok_or(Error::IllegalSequence)?;
        self.skip(len);
        Ok(c)
    }

    fn deeper(&mut self) -> Result<(), Error> {
        self.depth = self.depth.saturating_add(1);
        if self.depth > DEPTH_MAX {
            return Err(Error::Space);
        }
        Ok(())
    }

    // ── extended ─────────────────────────────────────────────────────────

    fn ere(&mut self, in_group: bool) -> Result<Node, Error> {
        let mut branches = Vec::new();
        loop {
            let mut items = Vec::new();
            while let Some(c) = self.peek() {
                if c == b'|' || (c == b')' && in_group) {
                    break;
                }
                items.push(self.ere_item()?);
            }
            if items.is_empty() && in_group && self.peek().is_none() {
                return Err(Error::Paren);
            }
            if items.is_empty() {
                // `()` is allowed, an empty branch is not.
                let bare_group = in_group && branches.is_empty() && self.peek() == Some(b')');
                if !bare_group {
                    return Err(Error::Empty);
                }
            }
            branches.push(concat(items));
            if !self.eat(b"|") {
                break;
            }
        }
        Ok(match branches.len() {
            1 => branches.pop().unwrap_or(Node::Empty),
            _ => Node::Alternate(branches),
        })
    }

    fn ere_item(&mut self) -> Result<Node, Error> {
        let mut repeatable = true;
        let node = match self.peek() {
            Some(b'(') => {
                self.skip(1);
                self.deeper()?;
                self.closed.push(false);
                let index = self.closed.len();
                let inner = self.ere(true)?;
                if !self.eat(b")") {
                    return Err(Error::Paren);
                }
                self.close(index);
                self.depth = self.depth.saturating_sub(1);
                Node::Group(index, Box::new(inner))
            }
            Some(b'^') => {
                self.skip(1);
                repeatable = false;
                Node::Anchor(Anchor::LineStart)
            }
            Some(b'$') => {
                self.skip(1);
                Node::Anchor(Anchor::LineEnd)
            }
            Some(b'*' | b'+' | b'?') => return Err(Error::BadRepeat),
            Some(b'{') if self.peek_at(1).is_some_and(|c| c.is_ascii_digit()) => {
                return Err(Error::BadRepeat);
            }
            Some(b'.') => {
                self.skip(1);
                Node::Any
            }
            Some(b'[') => self.bracket()?,
            Some(b'\\') => {
                self.skip(1);
                if self.peek().is_none() {
                    return Err(Error::Escape);
                }
                Node::Char(self.char()?)
            }
            _ => Node::Char(self.char()?),
        };
        let quantified = match self.peek() {
            Some(b'*') => {
                self.skip(1);
                Node::Star(Box::new(node))
            }
            Some(b'+') => {
                self.skip(1);
                Node::Concat(vec![node.clone(), Node::Star(Box::new(node))])
            }
            Some(b'?') => {
                self.skip(1);
                Node::Maybe(Box::new(node))
            }
            Some(b'{') if self.peek_at(1).is_some_and(|c| c.is_ascii_digit()) => {
                self.skip(1);
                let (low, high) = self.bounds(b"}")?;
                repeat(&node, low, high)?
            }
            _ => return Ok(node),
        };
        if !repeatable || self.at_quantifier() {
            return Err(Error::BadRepeat);
        }
        Ok(quantified)
    }

    fn at_quantifier(&self) -> bool {
        match self.peek() {
            Some(b'*' | b'+' | b'?') => true,
            Some(b'{') => self.peek_at(1).is_some_and(|c| c.is_ascii_digit()),
            _ => false,
        }
    }

    // ── basic ────────────────────────────────────────────────────────────

    fn bre(&mut self, in_group: bool) -> Result<Node, Error> {
        let mut items: Vec<Node> = Vec::new();
        // `*` is ordinary at the start of an expression or after its `^`.
        let mut leading = true;
        if self.eat(b"^") {
            items.push(Node::Anchor(Anchor::LineStart));
        }
        while let Some(c) = self.peek() {
            if c == b'\\' && self.peek_at(1) == Some(b')') {
                if in_group {
                    break;
                }
                return Err(Error::Paren);
            }
            let node = self.bre_atom(c, leading, in_group)?;
            leading = false;
            let node = if self.eat(b"*") {
                Node::Star(Box::new(node))
            } else if self.eat(b"\\{") {
                let (low, high) = self.bounds(b"\\}")?;
                repeat(&node, low, high)?
            } else {
                node
            };
            items.push(node);
        }
        Ok(concat(items))
    }

    fn bre_atom(&mut self, c: u8, leading: bool, in_group: bool) -> Result<Node, Error> {
        Ok(match c {
            b'.' => {
                self.skip(1);
                Node::Any
            }
            b'[' => self.bracket()?,
            b'*' if !leading => return Err(Error::BadRepeat),
            b'$' => {
                self.skip(1);
                let ends = self.peek().is_none()
                    || (in_group && self.peek() == Some(b'\\') && self.peek_at(1) == Some(b')'));
                if ends {
                    Node::Anchor(Anchor::LineEnd)
                } else {
                    Node::Char(u32::from(b'$'))
                }
            }
            b'\\' => {
                self.skip(1);
                match self.peek() {
                    None => return Err(Error::Escape),
                    Some(b'(') => {
                        self.skip(1);
                        self.deeper()?;
                        self.closed.push(false);
                        let index = self.closed.len();
                        let inner = self.bre(true)?;
                        if !self.eat(b"\\)") {
                            return Err(Error::Paren);
                        }
                        self.close(index);
                        self.depth = self.depth.saturating_sub(1);
                        Node::Group(index, Box::new(inner))
                    }
                    Some(b'{') => return Err(Error::BadRepeat),
                    Some(d @ b'1'..=b'9') => {
                        self.skip(1);
                        let index = usize::from(d.saturating_sub(b'0'));
                        if self.closed.get(index.saturating_sub(1)) != Some(&true) {
                            return Err(Error::SubRegex);
                        }
                        self.backrefs = true;
                        Node::Backref(index)
                    }
                    Some(_) => Node::Char(self.char()?),
                }
            }
            _ => Node::Char(self.char()?),
        })
    }

    fn close(&mut self, index: usize) {
        if let Some(flag) = self.closed.get_mut(index.saturating_sub(1)) {
            *flag = true;
        }
    }

    // ── shared ───────────────────────────────────────────────────────────

    fn number(&mut self) -> Option<u32> {
        let mut value = None;
        while let Some(d) = self.peek().filter(u8::is_ascii_digit) {
            let digit = u32::from(d.saturating_sub(b'0'));
            value = Some(
                value
                    .unwrap_or(0_u32)
                    .saturating_mul(10)
                    .saturating_add(digit),
            );
            self.skip(1);
        }
        value
    }

    /// `m`, `m,` or `m,n` followed by `close`.
    fn bounds(&mut self, close: &[u8]) -> Result<(u32, Option<u32>), Error> {
        let low = self.number();
        let high = if self.eat(b",") { self.number() } else { low };
        let Some(low) = low else {
            return Err(self.bad_bounds(close));
        };
        if !self.eat(close) {
            return Err(self.bad_bounds(close));
        }
        if low > DUP_MAX || high.is_some_and(|h| h > DUP_MAX) {
            return Err(Error::TooManyRepeats);
        }
        if high.is_some_and(|h| h < low) {
            return Err(Error::BadBound);
        }
        Ok((low, high))
    }

    /// Unterminated braces and junk inside them are different errors.
    fn bad_bounds(&self, close: &[u8]) -> Error {
        let rest = self.pattern.get(self.at..).unwrap_or_default();
        if rest.windows(close.len()).any(|w| w == close) {
            Error::BadBound
        } else {
            Error::Brace
        }
    }

    /// One bracket element usable as a range end: a character or `[.c.]`.
    fn set_char(&mut self) -> Result<u32, Error> {
        if self.eat(b"[.") {
            let c = self.char()?;
            if !self.eat(b".]") {
                return Err(Error::Collate);
            }
            return Ok(c);
        }
        self.char()
    }

    fn bracket(&mut self) -> Result<Node, Error> {
        if self.eat(b"[[:<:]]") {
            return Ok(Node::Anchor(Anchor::WordStart));
        }
        if self.eat(b"[[:>:]]") {
            return Ok(Node::Anchor(Anchor::WordEnd));
        }
        self.skip(1);
        let mut set = Set {
            negate: self.eat(b"^"),
            ..Set::default()
        };
        let mut first = true;
        loop {
            match self.peek() {
                None => return Err(Error::Bracket),
                Some(b']') if !first => {
                    self.skip(1);
                    break;
                }
                _ => {}
            }
            first = false;
            if self.eat(b"[:") {
                set.classes.push(self.class_name()?);
                continue;
            }
            if self.eat(b"[=") {
                let c = self.char()?;
                if !self.eat(b"=]") {
                    return Err(Error::Collate);
                }
                set.ranges.push((c, c));
                continue;
            }
            let low = self.set_char()?;
            let high = if self.peek() == Some(b'-') && self.peek_at(1).is_some_and(|c| c != b']') {
                self.skip(1);
                self.set_char()?
            } else {
                low
            };
            if high < low {
                return Err(Error::Range);
            }
            set.ranges.push((low, high));
        }
        Ok(Node::Set(set))
    }

    fn class_name(&mut self) -> Result<Class, Error> {
        let rest = self.pattern.get(self.at..).unwrap_or_default();
        let len = rest
            .windows(2)
            .position(|w| w == b":]")
            .ok_or(Error::Bracket)?;
        let class = match rest.get(..len).unwrap_or_default() {
            b"alnum" => Class::Alnum,
            b"alpha" => Class::Alpha,
            b"blank" => Class::Blank,
            b"cntrl" => Class::Cntrl,
            b"digit" => Class::Digit,
            b"graph" => Class::Graph,
            b"lower" => Class::Lower,
            b"print" => Class::Print,
            b"punct" => Class::Punct,
            b"space" => Class::Space,
            b"upper" => Class::Upper,
            b"xdigit" => Class::Xdigit,
            _ => return Err(Error::CharClass),
        };
        self.skip(len.saturating_add(2));
        Ok(class)
    }
}

fn concat(mut items: Vec<Node>) -> Node {
    match items.len() {
        0 => Node::Empty,
        1 => items.pop().unwrap_or(Node::Empty),
        _ => Node::Concat(items),
    }
}

/// Spell out `node{low,high}`.
fn repeat(node: &Node, low: u32, high: Option<u32>) -> Result<Node, Error> {
    let copies = high.unwrap_or(low).max(1);
    // Nested counts multiply; refuse what would not fit anyway.
    if weight(node).saturating_mul(usize::try_from(copies).unwrap_or(usize::MAX)) > super::SIZE_MAX
    {
        return Err(Error::Space);
    }
    let mut items: Vec<Node> = (0..low).map(|_| node.clone()).collect();
    match high {
        None => items.push(Node::Star(Box::new(node.clone()))),
        Some(high) => {
            // Nest the optional copies so that each needs the one before it.
            let mut tail = Node::Empty;
            for _ in low..high {
                tail = Node::Maybe(Box::new(concat(match tail {
                    Node::Empty => vec![node.clone()],
                    deeper => vec![node.clone(), deeper],
                })));
            }
            if !matches!(tail, Node::Empty) {
                items.push(tail);
            }
        }
    }
    Ok(concat(items))
}

/// Number of nodes in a tree.
fn weight(node: &Node) -> usize {
    match node {
        Node::Group(_, inner) | Node::Maybe(inner) | Node::Star(inner) => {
            weight(inner).saturating_add(1)
        }
        Node::Concat(items) | Node::Alternate(items) => items
            .iter()
            .fold(1_usize, |n, item| n.saturating_add(weight(item))),
        _ => 1,
    }
}

pub(super) fn parse(pattern: &[u8], flags: Flags) -> Result<Parsed, Error> {
    let mut parser = Parser {
        pattern,
        at: 0,
        flags,
        closed: Vec::new(),
        backrefs: false,
        depth: 0,
    };
    let tree = if flags.literal {
        let mut items = Vec::new();
        while parser.peek().is_some() {
            items.push(Node::Char(parser.char()?));
        }
        concat(items)
    } else if flags.extended {
        parser.ere(false)?
    } else {
        parser.bre(false)?
    };
    if pattern.is_empty() {
        return Err(Error::Empty);
    }
    Ok(Parsed {
        tree,
        groups: parser.closed.len(),
        backrefs: parser.backrefs,
    })
}
