//! Constants in double-double (generated with 90-digit arithmetic).

// Numeric code: exact float comparisons are the point (special values, exact
// results), constants are written with all their digits, and the arithmetic is
// on bounded values.
#![allow(
    clippy::float_cmp,
    clippy::unreadable_literal,
    clippy::approx_constant,
    clippy::arithmetic_side_effects,
    clippy::integer_division,
    clippy::cast_precision_loss,
    clippy::manual_is_multiple_of,
    clippy::if_same_then_else,
    clippy::needless_range_loop,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::indexing_slicing,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::suboptimal_flops,
    clippy::unnecessary_cast
)]

use super::dd::Dd;

pub(crate) const PI: Dd = (3.141592653589793, 1.2246467991473532e-16);
pub(crate) const PI_2: Dd = (1.5707963267948966, 6.123233995736766e-17);
pub(crate) const LN2: Dd = (0.6931471805599453, 2.3190468138462996e-17);
pub(crate) const LN10: Dd = (2.302585092994046, -2.1707562233822494e-16);
pub(crate) const HALF_LN_2PI: Dd = (0.9189385332046728, -3.8782941580672414e-17);
pub(crate) const TWO_OVER_SQRT_PI: Dd = (1.1283791670955126, 1.533545961316588e-17);
pub(crate) const SQRT_PI: Dd = (1.772453850905516, -7.666586499825799e-17);
pub(crate) const PIO2_PARTS: [f64; 3] = [
    1.5707963267948966,
    6.123233995736766e-17,
    -1.4973849048591698e-33,
];
/// Fraction bits of 2/pi, most significant word first (1664 bits).
pub(crate) const TWO_OVER_PI: [u64; 26] = [
    0xa2f9836e4e441529,
    0xfc2757d1f534ddc0,
    0xdb6295993c439041,
    0xfe5163abdebbc561,
    0xb7246e3a424dd2e0,
    0x06492eea09d1921c,
    0xfe1deb1cb129a73e,
    0xe88235f52ebb4484,
    0xe99c7026b45f7e41,
    0x3991d639835339f4,
    0x9c845f8bbdf9283b,
    0x1ff897ffde05980f,
    0xef2f118b5a0a6d1f,
    0x6d367ecf27cb09b7,
    0x4f463f669e5fea2d,
    0x7527bac7ebe5f17b,
    0x3d0739f78a5292ea,
    0x6bfb5fb11f8d5d08,
    0x56033046fc7b6bab,
    0xf0cfbc209af4361d,
    0xa9e391615ee61b08,
    0x6599855f14a06840,
    0x8dffd8804d732731,
    0x06061556ca73a8c9,
    0x60e27bc08c6b47c4,
    0x19c367cddce8092a,
];
