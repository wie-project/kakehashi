//! Freestanding substrate: syscalls, errno, heap, process, helpers.

pub(crate) mod errno;
pub(crate) mod heap;
pub(crate) mod helpers;
pub(crate) mod process;
pub(crate) mod sys;
pub(crate) mod trace;
