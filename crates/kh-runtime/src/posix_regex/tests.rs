//! Answers recorded on macOS (`tests/golden/match`).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used
)]

use std::fmt::Write as _;

use super::{CharTables, Flags, Regex};

/// ASCII, plus the one accented letter the recorded cases use.
fn tables() -> CharTables {
    let mask = |c: u8| {
        let bits = [
            c.is_ascii_alphabetic(),
            c.is_ascii_control(),
            c.is_ascii_digit(),
            c.is_ascii_graphic(),
            c.is_ascii_lowercase(),
            c.is_ascii_punctuation(),
            c.is_ascii_whitespace(),
            c.is_ascii_uppercase(),
            c.is_ascii_hexdigit(),
            c == b' ' || c == b'\t',
            c.is_ascii_graphic() || c == b' ',
        ];
        bits.iter()
            .enumerate()
            .fold(0_u16, |m, (i, &on)| m | (u16::from(on) << i))
    };
    let mut runs: Vec<(u32, u16)> = (0..128).map(|c| (u32::from(c), mask(c))).collect();
    runs.extend([
        (0x80, 0),
        (0xc9, mask(b'E')),
        (0xca, 0),
        (0xe9, mask(b'e')),
        (0xea, 0),
    ]);
    CharTables {
        runs,
        lower: vec![(0x41, 26, 32, 1), (0xc9, 1, 32, 1)],
        upper: vec![(0x61, 26, -32, 1), (0xe9, 1, -32, 1)],
    }
}

type Case = (&'static [u8], u32, &'static [u8], u32, &'static str, bool);

const CASES: &[Case] = &[
    (b"abc", 1, b"xxabcxx", 0, "n=0 r=0 2,5 -1,-1", false),
    (b"a.c", 1, b"abc", 0, "n=0 r=0 0,3 -1,-1", false),
    (b"a*", 1, b"baaa", 0, "n=0 r=0 0,0 -1,-1", false),
    (b"a*", 1, b"aaab", 0, "n=0 r=0 0,3 -1,-1", false),
    (b"a+", 1, b"baaa", 0, "n=0 r=0 1,4 -1,-1", false),
    (b"a?b", 1, b"aab", 0, "n=0 r=0 1,3 -1,-1", false),
    (b"^a", 1, b"ba", 0, "n=0 r=1", false),
    (b"a$", 1, b"ab", 0, "n=0 r=1", false),
    (b"a|ab", 1, b"xab", 0, "n=0 r=0 1,3 -1,-1", false),
    (b"ab|abcd|abc", 1, b"abcde", 0, "n=0 r=0 0,4 -1,-1", false),
    (
        b"(a|ab)(c|bcd)(d*)",
        1,
        b"abcd",
        0,
        "n=3 r=0 0,4 0,2 2,3 3,4 -1,-1",
        false,
    ),
    (
        b"(a*)(a*)",
        1,
        b"aaa",
        0,
        "n=2 r=0 0,3 0,3 3,3 -1,-1",
        false,
    ),
    (b"(a*)*", 1, b"b", 0, "n=1 r=0 0,0 0,0 -1,-1", false),
    (b"(a*)+", 1, b"b", 0, "n=1 r=0 0,0 0,0 -1,-1", false),
    (b"(a|b)*", 1, b"abab", 0, "n=1 r=0 0,4 3,4 -1,-1", false),
    (b"(a)|(b)", 1, b"b", 0, "n=2 r=0 0,1 -1,-1 0,1 -1,-1", false),
    (
        b"(.*)(.*)",
        1,
        b"xyz",
        0,
        "n=2 r=0 0,3 0,3 3,3 -1,-1",
        false,
    ),
    (b"(a*?)", 1, b"aaa", 0, "comp=13", false),
    (
        b"x(a|b|c)+y",
        1,
        b"xabcy",
        0,
        "n=1 r=0 0,5 3,4 -1,-1",
        false,
    ),
    (
        b"((a)(b))",
        1,
        b"ab",
        0,
        "n=3 r=0 0,2 0,2 0,1 1,2 -1,-1",
        false,
    ),
    (
        b"(a(b)?)+",
        1,
        b"aba",
        0,
        "n=2 r=0 0,3 2,3 -1,-1 -1,-1",
        false,
    ),
    (
        b"(ab|a)(bc|c)",
        1,
        b"abc",
        0,
        "n=2 r=0 0,3 0,2 2,3 -1,-1",
        false,
    ),
    (
        b"(a|bcd)*(d*)",
        1,
        b"abcdd",
        0,
        "n=2 r=0 0,5 1,4 4,5 -1,-1",
        false,
    ),
    (
        b"(week|wee)(night|knights)",
        1,
        b"weeknights",
        0,
        "n=2 r=0 0,10 0,3 3,10 -1,-1",
        false,
    ),
    (b"a{2}", 1, b"aaa", 0, "n=0 r=0 0,2 -1,-1", false),
    (b"a{2,}", 1, b"aaaa", 0, "n=0 r=0 0,4 -1,-1", false),
    (b"a{1,2}", 1, b"aaaa", 0, "n=0 r=0 0,2 -1,-1", false),
    (b"a{0}b", 1, b"ab", 0, "n=0 r=0 1,2 -1,-1", false),
    (b"a{,2}", 1, b"aa", 0, "n=0 r=1", false),
    (b"a{2,1}", 1, b"aa", 0, "comp=10", false),
    (b"a{256}", 1, b"a", 0, "comp=18", false),
    (b"a{", 1, b"a{", 0, "n=0 r=0 0,2 -1,-1", false),
    (b"a{x}", 1, b"a{x}", 0, "n=0 r=0 0,4 -1,-1", false),
    (b"{1}", 1, b"x", 0, "comp=13", false),
    (b"[a-z]+", 1, b"ABcdEF", 0, "n=0 r=0 2,4 -1,-1", false),
    (b"[^a-z]+", 1, b"abCDef", 0, "n=0 r=0 2,4 -1,-1", false),
    (b"[[:digit:]]+", 1, b"ab12cd", 0, "n=0 r=0 2,4 -1,-1", false),
    (b"[]a]+", 1, b"x]a]", 0, "n=0 r=0 1,4 -1,-1", false),
    (b"[^]a]+", 1, b"]axy", 0, "n=0 r=0 2,4 -1,-1", false),
    (b"[a-]+", 1, b"x-a", 0, "n=0 r=0 1,3 -1,-1", false),
    (b"[[:nope:]]", 1, b"a", 0, "comp=4", false),
    (b"[z-a]", 1, b"a", 0, "comp=11", false),
    (b"[a", 1, b"a", 0, "comp=7", false),
    (b"[[.a.]-c]+", 1, b"abcd", 0, "n=0 r=0 0,3 -1,-1", false),
    (b"[[=a=]]", 1, b"a", 0, "n=0 r=0 0,1 -1,-1", false),
    (b"[[.ab.]]", 1, b"a", 0, "comp=3", false),
    (b"[\\]", 1, b"\\", 0, "n=0 r=0 0,1 -1,-1", false),
    (b"\\.", 1, b"a.b", 0, "n=0 r=0 1,2 -1,-1", false),
    (b"a\\", 1, b"a", 0, "comp=5", false),
    (b"\\d", 1, b"d5", 0, "n=0 r=0 0,1 -1,-1", false),
    (b"\\w+", 1, b" ab_1 ", 0, "n=0 r=1", false),
    (b"\\s", 1, b"a b", 0, "n=0 r=1", false),
    (b"\\b", 1, b"ab", 0, "n=0 r=0 1,2 -1,-1", false),
    (b"\\<ab\\>", 1, b"x ab y", 0, "n=0 r=1", false),
    (
        b"[[:<:]]ab[[:>:]]",
        1,
        b"x ab y",
        0,
        "n=0 r=0 2,4 -1,-1",
        false,
    ),
    (b"(a)\\1", 1, b"aa", 0, "n=1 r=1", false),
    (b"*a", 1, b"a", 0, "comp=13", false),
    (b"a**", 1, b"aa", 0, "comp=13", false),
    (b"a+*", 1, b"aa", 0, "comp=13", false),
    (b"(*a)", 1, b"a", 0, "comp=13", false),
    (b"a|*b", 1, b"b", 0, "comp=13", false),
    (b"|a", 1, b"a", 0, "comp=14", false),
    (b"a|", 1, b"a", 0, "comp=14", false),
    (b"a||b", 1, b"b", 0, "comp=14", false),
    (b"()", 1, b"a", 0, "n=1 r=0 0,0 0,0 -1,-1", false),
    (b"()a", 1, b"a", 0, "n=1 r=0 0,1 0,0 -1,-1", false),
    (b"(", 1, b"a", 0, "comp=8", false),
    (b")", 1, b"a)", 0, "n=0 r=0 1,2 -1,-1", false),
    (b"a)", 1, b"a)", 0, "n=0 r=0 0,2 -1,-1", false),
    (b"", 1, b"abc", 0, "comp=14", false),
    (b"^*", 1, b"*", 0, "comp=13", false),
    (b"a^b", 1, b"a^b", 0, "n=0 r=1", false),
    (b"a$b", 1, b"a$b", 0, "n=0 r=1", false),
    (b"(^a)", 1, b"a", 0, "n=1 r=0 0,1 0,1 -1,-1", false),
    (b"(a$)", 1, b"a", 0, "n=1 r=0 0,1 0,1 -1,-1", false),
    (b"^$", 1, b"", 0, "n=0 r=0 0,0 -1,-1", false),
    (b".", 1, b"\x0a", 0, "n=0 r=0 0,1 -1,-1", false),
    (b"[^x]", 1, b"\x0a", 0, "n=0 r=0 0,1 -1,-1", false),
    (b"a.*b", 1, b"a1b2b3", 0, "n=0 r=0 0,5 -1,-1", false),
    (b"(a+|b)*c", 1, b"aababc", 0, "n=1 r=0 0,6 4,5 -1,-1", false),
    (b"abc", 0, b"xabcx", 0, "n=0 r=0 1,4 -1,-1", false),
    (b"a+", 0, b"a+", 0, "n=0 r=0 0,2 -1,-1", false),
    (b"a?", 0, b"a?", 0, "n=0 r=0 0,2 -1,-1", false),
    (b"a|b", 0, b"a|b", 0, "n=0 r=0 0,3 -1,-1", false),
    (b"a\\+", 0, b"aaa", 0, "n=0 r=1", false),
    (b"a\\?", 0, b"b", 0, "n=0 r=1", false),
    (b"a\\|b", 0, b"b", 0, "n=0 r=1", false),
    (b"(a)", 0, b"(a)", 0, "n=0 r=0 0,3 -1,-1", false),
    (b"\\(a\\)", 0, b"a", 0, "n=1 r=0 0,1 0,1 -1,-1", false),
    (b"a{2}", 0, b"a{2}", 0, "n=0 r=0 0,4 -1,-1", false),
    (b"a\\{2\\}", 0, b"aaa", 0, "n=0 r=0 0,2 -1,-1", false),
    (b"a\\{1,\\}", 0, b"aa", 0, "n=0 r=0 0,2 -1,-1", false),
    (
        b"\\(a*\\)b\\1",
        0,
        b"aabaa",
        0,
        "n=1 r=0 0,5 0,2 -1,-1",
        false,
    ),
    (b"\\(.\\)\\1", 0, b"abbc", 0, "n=1 r=0 1,3 1,2 -1,-1", false),
    (
        b"\\(a\\)\\(b\\)\\2\\1",
        0,
        b"abba",
        0,
        "n=2 r=0 0,4 0,1 1,2 -1,-1",
        false,
    ),
    (b"\\1", 0, b"a", 0, "comp=6", false),
    (b"\\(a\\1\\)", 0, b"a", 0, "comp=6", false),
    (b"*a", 0, b"*a", 0, "n=0 r=0 0,2 -1,-1", false),
    (b"^*", 0, b"*", 0, "n=0 r=0 0,1 -1,-1", false),
    (b"a*", 0, b"aaa", 0, "n=0 r=0 0,3 -1,-1", false),
    (b"\\(*a\\)", 0, b"*a", 0, "n=1 r=0 0,2 0,2 -1,-1", false),
    (b"a^", 0, b"a^", 0, "n=0 r=0 0,2 -1,-1", false),
    (b"$a", 0, b"$a", 0, "n=0 r=0 0,2 -1,-1", false),
    (b"^a$", 0, b"a", 0, "n=0 r=0 0,1 -1,-1", false),
    (b"\\(^a\\)", 0, b"a", 0, "n=1 r=0 0,1 0,1 -1,-1", false),
    (b"\\(a$\\)", 0, b"a", 0, "n=1 r=0 0,1 0,1 -1,-1", false),
    (b"\\(", 0, b"a", 0, "comp=8", false),
    (b"\\)", 0, b"a", 0, "comp=8", false),
    (b"a\\{1", 0, b"a", 0, "comp=9", false),
    (b"a\\{3,2\\}", 0, b"a", 0, "comp=10", false),
    (
        b"[0-9]\\{3\\}-[0-9]*",
        0,
        b"tel 555-12 x",
        0,
        "n=0 r=0 4,10 -1,-1",
        false,
    ),
    (
        b"\\([^/]*\\)/\\(.*\\)",
        0,
        b"a/b/c",
        0,
        "n=2 r=0 0,5 0,1 2,5 -1,-1",
        false,
    ),
    (b"\\<a", 0, b"ba a", 0, "n=0 r=1", false),
    (b"\\w\\+", 0, b"  hi  ", 0, "n=0 r=1", false),
    (b"", 0, b"x", 0, "comp=14", false),
    (b"AbC", 3, b"xxabc", 0, "n=0 r=0 2,5 -1,-1", false),
    (b"[a-z]+", 3, b"ABC", 0, "n=0 r=0 0,3 -1,-1", false),
    (b"a.c", 9, b"a\x0ac", 0, "n=0 r=1", false),
    (b"a[^x]c", 9, b"a\x0ac", 0, "n=0 r=1", false),
    (b"^b$", 9, b"a\x0ab\x0ac", 0, "n=0 r=0 2,3 -1,-1", false),
    (b"^b$", 1, b"a\x0ab\x0ac", 0, "n=0 r=1", false),
    (
        b"(a)(b)",
        5,
        b"ab",
        0,
        "n=2 r=0 -7,-7 -7,-7 -7,-7 -7,-7",
        false,
    ),
    (b"^a", 1, b"a", 1, "n=0 r=1", false),
    (b"a$", 1, b"a", 2, "n=0 r=1", false),
    (b"^a", 9, b"x\x0aa", 1, "n=0 r=0 2,3 -1,-1", false),
    (b"[a-z]+", 1, b"abcdef", 4, "n=0 r=0 2,5 -1,-1", false),
    (b"^c", 1, b"abcdef", 4, "n=0 r=0 2,3 -1,-1", false),
    (b"e$", 1, b"abcdef", 4, "n=0 r=0 4,5 -1,-1", false),
    (b"a.b(c)", 16, b"a.b(c)", 0, "n=0 r=0 0,6 -1,-1", false),
    (b"a", 17, b"a", 0, "n=0 r=0 0,1 -1,-1", false),
    (b"^.$", 1, b"\xc3\xa9", 0, "n=0 r=0 0,2 -1,-1", true),
    (b"^..$", 1, b"\xc3\xa9", 0, "n=0 r=1", true),
    (
        b"[\xc3\xa9]+",
        1,
        b"x\xc3\xa9\xc3\xa9y",
        0,
        "n=0 r=0 1,5 -1,-1",
        true,
    ),
    (
        b"[[:alpha:]]+",
        1,
        b"1caf\xc3\xa9 2",
        0,
        "n=0 r=0 1,6 -1,-1",
        true,
    ),
    (b"\xc3\x89", 2, b"\xc3\xa9", 0, "n=0 r=0 0,2 -1,-1", true),
    (b"a.b", 1, b"a\xffb", 0, "n=0 r=17", true),
];

fn run((pattern, cflags, text, eflags, _, utf8): Case) -> String {
    let flags = Flags {
        extended: cflags & 1 != 0,
        icase: cflags & 2 != 0,
        nosub: cflags & 4 != 0,
        newline: cflags & 8 != 0,
        literal: cflags & 16 != 0,
        utf8,
    };
    let re = match Regex::new(pattern, flags, tables()) {
        Ok(re) => re,
        Err(e) => return format!("comp={}", e.code()),
    };
    let (from, to) = if eflags & 4 == 0 {
        (0, text.len())
    } else {
        (2, text.len() - 1)
    };
    let found = re.exec(
        &text[from..to],
        eflags & 1 != 0,
        eflags & 2 != 0,
        !flags.nosub,
    );
    let mut out = format!("n={}", re.groups());
    match found {
        Err(e) => write!(out, " r={}", e.code()).unwrap(),
        Ok(None) => out.push_str(" r=1"),
        Ok(Some(ranges)) => {
            out.push_str(" r=0");
            for i in 0..=(re.groups() + 1).min(9) {
                match ranges.get(i).copied().flatten() {
                    _ if flags.nosub => out.push_str(" -7,-7"),
                    Some((a, b)) => write!(out, " {},{}", a + from, b + from).unwrap(),
                    None => out.push_str(" -1,-1"),
                }
            }
        }
    }
    out
}

#[test]
fn matches_macos() {
    let mut wrong = String::new();
    for &case in CASES {
        let got = run(case);
        // `NOSUB` leaves the whole array untouched, one entry fewer than printed.
        let want = case.4;
        let same = got == want || (case.1 & 4 != 0 && got.starts_with(want));
        if !same {
            writeln!(
                wrong,
                "{:?} cflags={} on {:?}: got `{got}`, macOS `{want}`",
                String::from_utf8_lossy(case.0),
                case.1,
                String::from_utf8_lossy(case.2),
            )
            .unwrap();
        }
    }
    assert!(wrong.is_empty(), "\n{wrong}");
}

#[test]
fn long_input_stays_fast() {
    let flags = Flags {
        extended: true,
        ..Flags::default()
    };
    let re = Regex::new(b"(a|b)*c.*(d+)", flags, tables()).unwrap();
    let mut text = b"ab".repeat(5_000);
    text.extend_from_slice(b"c");
    text.extend_from_slice(&b"x".repeat(10_000));
    text.extend_from_slice(b"ddd");
    let found = re.exec(&text, false, false, true).unwrap().unwrap();
    assert_eq!(found[0], Some((0, text.len())));
    assert_eq!(found[1], Some((9_999, 10_000)));
}

/// The quoting class of libtool's `sed` scripts: `[` is ordinary inside it.
#[test]
fn class_with_open_bracket() {
    let re = Regex::new(b"[^|&;<>()$`\\\"*?[]", Flags::default(), tables()).unwrap();
    assert_eq!(re.exec(b"[", false, false, false).unwrap(), None);
    assert!(re.exec(b"a", false, false, false).unwrap().is_some());
}
