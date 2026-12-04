//! `<ctype.h>` functions. They read the wide-character tables of the current
//! `LC_CTYPE` (see [`super::wide_ctype`]), so `isalpha(0xe9)` and
//! `toupper(0xe9)` follow the locale, as on macOS.

use core::ffi::c_int;

use super::wide_ctype::{flags, lower, upper};

const ALPHA: u32 = 0x100;
const CNTRL: u32 = 0x200;
const DIGIT: u32 = 0x400;
const GRAPH: u32 = 0x800;
const LOWER: u32 = 0x1000;
const PUNCT: u32 = 0x2000;
const SPACE: u32 = 0x4000;
const UPPER: u32 = 0x8000;
const XDIGIT: u32 = 0x1_0000;
const BLANK: u32 = 0x2_0000;
const PRINT: u32 = 0x4_0000;

fn is(c: c_int, mask: u32) -> c_int {
    c_int::from(flags(c) & mask != 0)
}

macro_rules! class {
    ($($name:ident => $mask:expr),* $(,)?) => {$(
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $name(c: c_int) -> c_int {
            is(c, $mask)
        }
    )*};
}

class! {
    isalnum => ALPHA | DIGIT,
    isalpha => ALPHA,
    isblank => BLANK,
    iscntrl => CNTRL,
    isdigit => DIGIT,
    isgraph => GRAPH,
    islower => LOWER,
    isprint => PRINT,
    ispunct => PUNCT,
    isspace => SPACE,
    isupper => UPPER,
    isxdigit => XDIGIT,
    ishexnumber => XDIGIT,
    isnumber => DIGIT,
}

/// C `isascii`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn isascii(c: c_int) -> c_int {
    c_int::from(c & !0x7f == 0)
}

/// C `toascii`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn toascii(c: c_int) -> c_int {
    c & 0x7f
}

/// C `tolower`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn tolower(c: c_int) -> c_int {
    lower(c)
}

/// C `toupper`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn toupper(c: c_int) -> c_int {
    upper(c)
}

/// `___tolower` (the `<ctype.h>` macro backend).
#[unsafe(export_name = "__tolower")]
pub(crate) unsafe extern "C" fn __tolower(c: c_int) -> c_int {
    lower(c)
}

/// `___toupper` (the `<ctype.h>` macro backend).
#[unsafe(export_name = "__toupper")]
pub(crate) unsafe extern "C" fn __toupper(c: c_int) -> c_int {
    upper(c)
}

/// C `digittoint`: value of a hex digit, else 0.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn digittoint(c: c_int) -> c_int {
    match u8::try_from(c) {
        Ok(b @ b'0'..=b'9') => c_int::from(b.wrapping_sub(b'0')),
        Ok(b @ b'a'..=b'f') => c_int::from(b.wrapping_sub(b'a')).wrapping_add(10),
        Ok(b @ b'A'..=b'F') => c_int::from(b.wrapping_sub(b'A')).wrapping_add(10),
        _ => 0,
    }
}
