//! `libsystem_c` — C library surface (stdio, string, POSIX, net, …).

pub(crate) mod ctype_narrow;
pub(crate) mod dl;
pub(crate) mod dns_name;
pub(crate) mod extra_path;
pub(crate) mod fs_stats;
pub(crate) mod fts;
pub(crate) mod ident;
pub(crate) mod locale;
pub(crate) mod locale_ctype;
pub(crate) mod locale_state;
pub(crate) mod locale_table;
pub(crate) mod mbcs;
pub(crate) mod net;
pub(crate) mod path_extras;
pub(crate) mod posix;
pub(crate) mod random;
pub(crate) mod regex;
pub(crate) mod simple;
pub(crate) mod stdio;
pub(crate) mod stdio_buf;
pub(crate) mod string;
pub(crate) mod string_bsd;
pub(crate) mod strtod;
pub(crate) mod strtoint;
pub(crate) mod utf8;
pub(crate) mod wide_ctype;
