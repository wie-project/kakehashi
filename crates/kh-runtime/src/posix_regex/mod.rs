//! POSIX regular expressions behind the guest's `regcomp` / `regexec`.
//!
//! An own engine, because POSIX asks for the leftmost-longest match and its own
//! subexpression rules, plus back-references; behaviour follows
//! `tests/golden/match`.

mod chars;
mod exec;
mod parse;
#[cfg(test)]
mod tests;

pub(crate) use chars::CharTables;

/// Bound on compiled instructions (nested repetition counts multiply).
const SIZE_MAX: usize = 1 << 16;

/// Darwin `regcomp` / `regexec` error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    NoMatch = 1,
    Collate = 3,
    CharClass = 4,
    Escape = 5,
    SubRegex = 6,
    Bracket = 7,
    Paren = 8,
    Brace = 9,
    BadBound = 10,
    Range = 11,
    Space = 12,
    BadRepeat = 13,
    Empty = 14,
    Invalid = 16,
    IllegalSequence = 17,
    TooManyRepeats = 18,
}

impl Error {
    #[must_use]
    pub(crate) fn code(self) -> u64 {
        // Discriminants are the Darwin values.
        #[allow(clippy::as_conversions)]
        let code = self as u64;
        code
    }
}

#[derive(Clone, Copy, Debug, Default)]
#[allow(clippy::struct_excessive_bools)] // independent `REG_*` bits
pub(crate) struct Flags {
    pub(crate) extended: bool,
    pub(crate) icase: bool,
    pub(crate) nosub: bool,
    pub(crate) newline: bool,
    pub(crate) literal: bool,
    /// The guest's locale encodes characters as UTF-8.
    pub(crate) utf8: bool,
}

pub(crate) struct Regex {
    program: exec::Program,
    flags: Flags,
    chars: CharTables,
    groups: usize,
    backrefs: bool,
}

/// Byte range of a match or subexpression.
pub(crate) type Range = Option<(usize, usize)>;

fn decode(bytes: &[u8], utf8: bool) -> Option<(u32, usize)> {
    let &first = bytes.first()?;
    if !utf8 || first.is_ascii() {
        return Some((u32::from(first), 1));
    }
    let len = match first {
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return None,
    };
    let c = core::str::from_utf8(bytes.get(..len)?)
        .ok()?
        .chars()
        .next()?;
    Some((u32::from(c), len))
}

impl Regex {
    ///
    /// The `REG_*` code `regcomp` reports for the pattern.
    pub(crate) fn new(pattern: &[u8], mut flags: Flags, chars: CharTables) -> Result<Self, Error> {
        if flags.literal {
            flags.extended = false;
        }
        let parsed = parse::parse(pattern, flags)?;
        Ok(Self {
            program: exec::Program::new(&parsed.tree)?,
            flags,
            chars,
            groups: parsed.groups,
            backrefs: parsed.backrefs,
        })
    }

    /// `re_nsub`.
    #[must_use]
    pub(crate) fn groups(&self) -> usize {
        self.groups
    }

    #[must_use]
    pub(crate) fn nosub(&self) -> bool {
        self.flags.nosub
    }

    /// Search `text`; the result holds the whole match and then every group.
    ///
    ///
    /// [`Error::IllegalSequence`] for broken text, [`Error::Space`] when
    /// back-references need more work than allowed.
    pub(crate) fn exec(
        &self,
        text: &[u8],
        not_bol: bool,
        not_eol: bool,
        want_groups: bool,
    ) -> Result<Option<Vec<Range>>, Error> {
        let mut subject = exec::Subject {
            chars: Vec::with_capacity(text.len()),
            offsets: Vec::with_capacity(text.len().saturating_add(1)),
            not_bol,
            not_eol,
        };
        let mut at = 0;
        while let Some(rest) = text.get(at..).filter(|r| !r.is_empty()) {
            let (c, len) = decode(rest, self.flags.utf8).ok_or(Error::IllegalSequence)?;
            subject.chars.push(c);
            subject.offsets.push(at);
            at = at.saturating_add(len);
        }
        subject.offsets.push(text.len());
        let found = exec::run(
            &self.program,
            &subject,
            (self.flags, &self.chars),
            self.groups,
            self.backrefs,
            want_groups,
        )?;
        let byte = |i: usize| subject.offsets.get(i).copied().unwrap_or(text.len());
        Ok(found.map(|ranges| {
            ranges
                .into_iter()
                .map(|r| r.map(|(low, high)| (byte(low), byte(high))))
                .collect()
        }))
    }
}
