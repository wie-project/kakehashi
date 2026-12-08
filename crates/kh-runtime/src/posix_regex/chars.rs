//! Character classes and case maps of the guest's `LC_CTYPE` locale. The guest
//! hands over the tables libSystem itself answers from (recorded on macOS), so
//! regular expressions agree with `isalpha`, `towlower` and `fnmatch`.

use super::parse::Class;

/// `(first, count, delta, step)`: `delta` is added to every `step`-th value.
pub(crate) type CaseRun = (u32, u32, i32, u8);

#[derive(Clone, Debug, Default)]
pub(crate) struct CharTables {
    /// `(first character, mask)` in order. Mask bits 0..=10 are alpha cntrl
    /// digit graph lower punct space upper xdigit blank print.
    pub(crate) runs: Vec<(u32, u16)>,
    pub(crate) lower: Vec<CaseRun>,
    pub(crate) upper: Vec<CaseRun>,
}

const ALPHA: u16 = 1 << 0;
const DIGIT: u16 = 1 << 2;

fn map(c: u32, table: &[CaseRun]) -> u32 {
    let i = table.partition_point(|run| run.0 <= c);
    let Some(&(first, count, delta, step)) = i.checked_sub(1).and_then(|i| table.get(i)) else {
        return c;
    };
    let offset = c.saturating_sub(first);
    let step = u32::from(step.max(1));
    if offset.checked_rem(step) == Some(0) && offset.checked_div(step).is_some_and(|n| n < count) {
        c.wrapping_add_signed(delta)
    } else {
        c
    }
}

impl CharTables {
    fn mask(&self, c: u32) -> u16 {
        let i = self.runs.partition_point(|run| run.0 <= c);
        i.checked_sub(1)
            .and_then(|i| self.runs.get(i))
            .map_or(0, |run| run.1)
    }

    pub(super) fn in_class(&self, class: Class, c: u32) -> bool {
        let bits = match class {
            Class::Alnum => ALPHA | DIGIT,
            Class::Alpha => ALPHA,
            Class::Cntrl => 1 << 1,
            Class::Digit => DIGIT,
            Class::Graph => 1 << 3,
            Class::Lower => 1 << 4,
            Class::Punct => 1 << 5,
            Class::Space => 1 << 6,
            Class::Upper => 1 << 7,
            Class::Xdigit => 1 << 8,
            Class::Blank => 1 << 9,
            Class::Print => 1 << 10,
        };
        self.mask(c) & bits != 0
    }

    pub(super) fn is_word(&self, c: u32) -> bool {
        c == u32::from(b'_') || self.in_class(Class::Alnum, c)
    }

    pub(super) fn lower(&self, c: u32) -> u32 {
        map(c, &self.lower)
    }

    pub(super) fn upper(&self, c: u32) -> u32 {
        map(c, &self.upper)
    }
}
