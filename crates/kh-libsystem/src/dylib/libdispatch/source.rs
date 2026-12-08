//! Dispatch sources (timer, data, read, write, signal) and `dispatch_after`,
//! served by one event thread.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::{c_int, c_void};
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};

use super::queue::{self, Queue, Work};
use super::{Callback, FOREVER, Header, Kind, deadline, lock, pool};
use crate::dylib::libsystem_c::{net, posix, stdio};
use crate::dylib::libsystem_pthread::futex::Deadline;
use crate::kh_core::errno;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Type {
    Timer,
    Read,
    Write,
    Signal,
    DataAdd,
    DataOr,
    DataReplace,
    /// Kinds that never fire here.
    Inert,
}

macro_rules! source_types {
    ($($name:ident = $value:expr),*) => {
        $(
            #[unsafe(no_mangle)]
            static $name: u64 = $value;
        )*
    };
}

// `DISPATCH_SOURCE_TYPE_*` are the addresses of these.
source_types!(
    _dispatch_source_type_timer = 1,
    _dispatch_source_type_read = 2,
    _dispatch_source_type_write = 3,
    _dispatch_source_type_signal = 4,
    _dispatch_source_type_data_add = 5,
    _dispatch_source_type_data_or = 6,
    _dispatch_source_type_data_replace = 7,
    _dispatch_source_type_proc = 8,
    _dispatch_source_type_vnode = 9,
    _dispatch_source_type_mach_send = 10,
    _dispatch_source_type_mach_recv = 11,
    _dispatch_source_type_memorypressure = 12
);

fn type_of(symbol: *const u64) -> Option<Type> {
    // SAFETY: programs pass the address of one of the symbols above.
    let value = unsafe { symbol.as_ref() }?;
    Some(match *value {
        1 => Type::Timer,
        2 => Type::Read,
        3 => Type::Write,
        4 => Type::Signal,
        5 => Type::DataAdd,
        6 => Type::DataOr,
        7 => Type::DataReplace,
        8..=12 => Type::Inert,
        _ => return None,
    })
}

#[repr(C)]
pub(crate) struct Source {
    header: Header,
    kind: Type,
    handle: usize,
    mask: usize,
    event: Option<Callback>,
    cancel: Option<Callback>,
    registration: Option<Callback>,
    /// Collected since the handler last ran.
    pending: u64,
    /// A descriptor was ready (end of file gives no bytes to count).
    ready: bool,
    /// What `dispatch_source_get_data` reports.
    data: u64,
    /// A handler call is queued or running.
    scheduled: bool,
    cancelled: bool,
    cancel_queued: bool,
    watched: bool,
    /// Next expiry as a `dispatch_time_t`; `FOREVER` when disarmed.
    next: u64,
    interval: u64,
}

struct After {
    when: u64,
    target: *mut Queue,
    callback: Callback,
}

static mut WATCHED: Vec<*mut Source> = Vec::new();
static mut AFTERS: Vec<After> = Vec::new();

/// Write end of the pipe that interrupts the event thread's wait; 0: not started.
static WAKE_WRITE: AtomicI32 = AtomicI32::new(0);
static WAKE_READ: AtomicI32 = AtomicI32::new(0);

const SIGNALS: usize = 32;
static SIGNAL_COUNT: [AtomicU32; SIGNALS] = [const { AtomicU32::new(0) }; SIGNALS];
static SIGNAL_USERS: [AtomicU32; SIGNALS] = [const { AtomicU32::new(0) }; SIGNALS];
/// The program's own handler, called after ours.
static SIGNAL_CHAIN: [AtomicUsize; SIGNALS] = [const { AtomicUsize::new(0) }; SIGNALS];
static mut SIGNAL_PREVIOUS: [SigAction; SIGNALS] = [SigAction {
    handler: 0,
    mask: 0,
    flags: 0,
}; SIGNALS];

/// Darwin `struct sigaction`.
#[repr(C)]
#[derive(Clone, Copy)]
struct SigAction {
    handler: usize,
    mask: u32,
    flags: c_int,
}

/// Darwin `struct pollfd`.
#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

const POLLIN: i16 = 0x1;
const POLLOUT: i16 = 0x4;
const F_SETFD: c_int = 2;
const F_SETFL: c_int = 4;
const FD_CLOEXEC: u64 = 1;
const O_NONBLOCK: u64 = 4;
const FIONREAD: u64 = 0x4004_667F;
const SIG_DFL: usize = 0;
const SIG_IGN: usize = 1;
const SA_RESTART: c_int = 2;

// ── signals ─────────────────────────────────────────────────────────────────

fn wake() {
    let fd = WAKE_WRITE.load(Ordering::Acquire);
    if fd > 0 {
        let byte = 1_u8;
        // SAFETY: one byte into our non-blocking pipe.
        let _ = unsafe { stdio::write(fd, (&raw const byte).cast(), 1) };
    }
}

unsafe extern "C" fn on_signal(signal: c_int) {
    let saved = errno::get_errno();
    if let Ok(at) = usize::try_from(signal)
        && let Some(count) = SIGNAL_COUNT.get(at)
    {
        count.fetch_add(1, Ordering::AcqRel);
        wake();
        let chain = SIGNAL_CHAIN[at].load(Ordering::Acquire);
        if chain != 0 {
            // SAFETY: the program's handler, stripped of its signature.
            unsafe {
                let handler: unsafe extern "C" fn(c_int) = core::mem::transmute(chain);
                handler(signal);
            }
        }
    }
    errno::set_errno(saved);
}

/// Signals whose default action does nothing.
fn ignored_by_default(signal: usize) -> bool {
    matches!(signal, 16 | 20 | 23 | 28 | 29)
}

/// Start counting `signal`. A signal that would kill the program is left alone.
unsafe fn watch_signal(signal: usize) {
    if signal >= SIGNALS || SIGNAL_USERS[signal].fetch_add(1, Ordering::AcqRel) != 0 {
        return;
    }
    let number = c_int::try_from(signal).unwrap_or(0);
    // SAFETY: local and static `struct sigaction`s, under the dispatch lock.
    unsafe {
        let slot = (&raw mut SIGNAL_PREVIOUS).cast::<SigAction>().add(signal);
        let _ = posix::sigaction(number, core::ptr::null(), slot.cast());
        let previous = (*slot).handler;
        if previous == SIG_DFL && !ignored_by_default(signal) {
            return;
        }
        let chain = if previous == SIG_DFL || previous == SIG_IGN {
            0
        } else {
            crate::kh_core::sys::strip_ptrauth_ia(previous)
        };
        SIGNAL_CHAIN[signal].store(chain, Ordering::Release);
        let action = SigAction {
            handler: on_signal as *const () as usize,
            mask: 0,
            flags: SA_RESTART,
        };
        let _ = posix::sigaction(number, (&raw const action).cast(), core::ptr::null_mut());
    }
}

unsafe fn unwatch_signal(signal: usize) {
    if signal >= SIGNALS || SIGNAL_USERS[signal].fetch_sub(1, Ordering::AcqRel) != 1 {
        return;
    }
    let number = c_int::try_from(signal).unwrap_or(0);
    // SAFETY: put back what `watch_signal` saved.
    unsafe {
        let slot = (&raw mut SIGNAL_PREVIOUS).cast::<SigAction>().add(signal);
        let _ = posix::sigaction(number, slot.cast_const().cast(), core::ptr::null_mut());
    }
}

// ── delivery ────────────────────────────────────────────────────────────────

/// Queue a handler call if the source has something to say. The lock is held.
unsafe fn update(source: *mut Source) {
    // SAFETY: a live source under the lock.
    unsafe {
        let s = &mut *source;
        if s.header.suspend != 0 || s.scheduled {
            return;
        }
        let work = if s.cancelled {
            if s.cancel_queued || s.cancel.is_none() {
                return;
            }
            s.cancel_queued = true;
            Work::SourceCancel(source)
        } else {
            if (s.pending == 0 && !s.ready) || s.event.is_none() {
                return;
            }
            s.scheduled = true;
            Work::Source(source)
        };
        super::retain(source.cast());
        queue::enqueue_locked(s.header.target, work, false, core::ptr::null_mut());
    }
}

/// Run the event handler (called from the source's queue).
pub(crate) unsafe fn deliver(source: *mut Source) {
    // SAFETY: the queued call holds a reference.
    unsafe {
        let call = {
            let _held = lock();
            let s = &mut *source;
            if s.cancelled {
                None
            } else {
                s.data = core::mem::take(&mut s.pending);
                s.ready = false;
                s.event.map(|e| (e, s.header.context))
            }
        };
        if let Some((callback, context)) = call {
            callback.call(context);
        }
        {
            let _held = lock();
            (*source).scheduled = false;
            update(source);
        }
        wake();
        super::release(source.cast());
    }
}

/// Run the cancel handler.
pub(crate) unsafe fn deliver_cancel(source: *mut Source) {
    // SAFETY: the queued call holds a reference.
    unsafe {
        if let Some(callback) = (*source).cancel {
            callback.call((*source).header.context);
        }
        super::release(source.cast());
    }
}

/// The source was resumed or activated. The lock is held.
pub(crate) unsafe fn resumed(source: *mut Source) {
    // SAFETY: a live source under the lock.
    unsafe {
        let s = &mut *source;
        if !s.watched && !s.cancelled && !matches!(s.kind, Type::Inert) {
            s.watched = true;
            if s.kind == Type::Signal {
                watch_signal(s.handle);
            }
            if matches!(
                s.kind,
                Type::Timer | Type::Read | Type::Write | Type::Signal
            ) {
                super::retain(source.cast());
                (*(&raw mut WATCHED)).push(source);
                start_event_thread();
            }
        }
        let registration = s.registration.take();
        if let Some(callback) = registration {
            queue::enqueue_locked(
                s.header.target,
                Work::Run(callback),
                false,
                core::ptr::null_mut(),
            );
        }
        update(source);
        wake();
    }
}

pub(crate) unsafe fn destroy(source: *mut Source) {
    // SAFETY: the last reference is gone.
    unsafe {
        let s = Box::from_raw(source);
        for callback in [s.event, s.cancel, s.registration].into_iter().flatten() {
            callback.drop();
        }
        super::release(s.header.target.cast());
    }
}

// ── event thread ────────────────────────────────────────────────────────────

/// The lock is held.
unsafe fn start_event_thread() {
    if WAKE_WRITE.load(Ordering::Acquire) != 0 {
        return;
    }
    let mut ends = [0_i32; 2];
    // SAFETY: two descriptor slots.
    unsafe {
        if net::pipe(ends.as_mut_ptr()) != 0 {
            return;
        }
        for fd in ends {
            let _ = posix::kh_fcntl_impl(fd, F_SETFD, FD_CLOEXEC);
            let _ = posix::kh_fcntl_impl(fd, F_SETFL, O_NONBLOCK);
        }
    }
    WAKE_READ.store(ends[0], Ordering::Release);
    WAKE_WRITE.store(ends[1], Ordering::Release);
    let _ = pool::spawn(event_thread);
}

/// In a forked child the thread is gone.
pub(crate) unsafe fn forget_event_thread() {
    WAKE_WRITE.store(0, Ordering::Release);
    // SAFETY: single threaded child.
    unsafe {
        core::mem::forget(core::mem::take(&mut *(&raw mut WATCHED)));
        core::mem::forget(core::mem::take(&mut *(&raw mut AFTERS)));
    }
}

/// Nanoseconds until `when`; 0 once it has passed.
fn until(when: u64) -> u64 {
    match deadline(when) {
        Deadline::Never => u64::MAX,
        other => other.left().unwrap_or(0),
    }
}

/// Collect what became due. Returns how long the next wait may last.
unsafe fn collect_due() -> u64 {
    let mut wait = 1_000_000_000_u64;
    // SAFETY: called with the lock held.
    unsafe {
        // Take the counts first: every source of a signal sees the same ones.
        let mut signals = [0_u32; SIGNALS];
        for (taken, count) in signals.iter_mut().zip(&SIGNAL_COUNT) {
            *taken = count.swap(0, Ordering::AcqRel);
        }
        for &source in &*(&raw const WATCHED) {
            let s = &mut *source;
            match s.kind {
                Type::Signal => {
                    if let Some(&n) = signals.get(s.handle)
                        && n != 0
                    {
                        s.pending += u64::from(n);
                        update(source);
                    }
                }
                Type::Timer if s.next != FOREVER => {
                    if until(s.next) == 0 {
                        if s.interval == FOREVER {
                            s.pending += 1;
                            s.next = FOREVER;
                        } else {
                            // Missed periods add up in the data.
                            let now = if s.next >> 63 == 0 {
                                super::dispatch_time(0, 0)
                            } else {
                                super::dispatch_walltime(core::ptr::null(), 0)
                            };
                            let periods = 1 + now.saturating_sub(s.next) / s.interval;
                            s.pending += periods;
                            s.next = s.next.saturating_add(periods.saturating_mul(s.interval));
                        }
                        update(source);
                    }
                    wait = wait.min(until(s.next));
                }
                _ => {}
            }
        }
        let afters = &mut *(&raw mut AFTERS);
        let mut at = 0;
        while at < afters.len() {
            let left = until(afters[at].when);
            if left == 0 {
                let after = afters.remove(at);
                queue::enqueue_locked(
                    after.target,
                    Work::Run(after.callback),
                    false,
                    core::ptr::null_mut(),
                );
                super::release_locked_queue(after.target);
            } else {
                wait = wait.min(left);
                at += 1;
            }
        }
    }
    wait
}

unsafe extern "C" fn event_thread(_: *mut c_void) -> *mut c_void {
    pool::block_signals();
    let wake_read = WAKE_READ.load(Ordering::Acquire);
    let mut fds: Vec<PollFd> = Vec::new();
    let mut owners: Vec<*mut Source> = Vec::new();
    loop {
        fds.clear();
        owners.clear();
        fds.push(PollFd {
            fd: wake_read,
            events: POLLIN,
            revents: 0,
        });
        let wait = {
            let _held = lock();
            // SAFETY: the lock is held.
            unsafe {
                let wait = collect_due();
                for &source in &*(&raw const WATCHED) {
                    let s = &*source;
                    let events = match s.kind {
                        Type::Read => POLLIN,
                        Type::Write => POLLOUT,
                        _ => continue,
                    };
                    if s.scheduled || s.ready || s.header.suspend != 0 {
                        continue;
                    }
                    fds.push(PollFd {
                        fd: c_int::try_from(s.handle).unwrap_or(-1),
                        events,
                        revents: 0,
                    });
                    owners.push(source);
                }
                wait
            }
        };
        let timeout = c_int::try_from(wait.div_ceil(1_000_000)).unwrap_or(1000);
        let count = u32::try_from(fds.len()).unwrap_or(1);
        // SAFETY: `count` entries of `struct pollfd`.
        let ready = unsafe { net::poll(fds.as_mut_ptr().cast(), count, timeout) };
        let mut drain = [0_u8; 64];
        // SAFETY: non-blocking pipe and local buffer.
        while unsafe { posix::read(wake_read, drain.as_mut_ptr().cast(), drain.len()) } > 0 {}
        if ready <= 0 {
            continue;
        }
        let _held = lock();
        for (fd, &source) in fds.iter().skip(1).zip(&owners) {
            // SAFETY: still watched means still alive.
            unsafe {
                if fd.revents == 0 || !(*(&raw const WATCHED)).contains(&source) {
                    continue;
                }
                let s = &mut *source;
                s.pending = if s.kind == Type::Read {
                    let mut available = 0_i32;
                    let _ = posix::kh_ioctl_impl(
                        fd.fd,
                        FIONREAD,
                        u64::try_from((&raw mut available).addr()).unwrap_or(0),
                    );
                    u64::try_from(available).unwrap_or(0)
                } else {
                    4096
                };
                s.ready = true;
                update(source);
            }
        }
    }
}

// ── exports ─────────────────────────────────────────────────────────────────

/// `dispatch_source_create`: suspended until resumed or activated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_source_create(
    kind: *const u64,
    handle: usize,
    mask: usize,
    target: *mut Queue,
) -> *mut Source {
    let Some(kind) = type_of(kind) else {
        return core::ptr::null_mut();
    };
    // SAFETY: a queue or NULL.
    unsafe {
        let mut header = Header::new(Kind::Source, 1);
        header.inactive = true;
        header.suspend = 1;
        header.target = queue::as_target(target, true);
        super::retain(header.target.cast());
        Box::into_raw(Box::new(Source {
            header,
            kind,
            handle,
            mask,
            event: None,
            cancel: None,
            registration: None,
            pending: 0,
            ready: false,
            data: 0,
            scheduled: false,
            cancelled: false,
            cancel_queued: false,
            watched: false,
            next: FOREVER,
            interval: FOREVER,
        }))
    }
}

unsafe fn set_handler(
    source: *mut Source,
    callback: Option<Callback>,
    field: impl FnOnce(&mut Source) -> &mut Option<Callback>,
) {
    if source.is_null() {
        return;
    }
    // SAFETY: a live source.
    unsafe {
        let old = {
            let _held = lock();
            let old = core::mem::replace(field(&mut *source), callback);
            if !(*source).header.inactive {
                update(source);
            }
            old
        };
        if let Some(old) = old {
            old.drop();
        }
    }
}

macro_rules! handlers {
    ($set:ident, $set_f:ident, $field:ident) => {
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $set(source: *mut Source, block: *mut c_void) {
            let callback = (!block.is_null()).then(|| unsafe { Callback::copy(block) });
            unsafe { set_handler(source, callback, |s| &mut s.$field) };
        }

        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $set_f(
            source: *mut Source,
            function: Option<unsafe extern "C" fn(*mut c_void)>,
        ) {
            let callback = function.map(|f| Callback::function(Some(f)));
            unsafe { set_handler(source, callback, |s| &mut s.$field) };
        }
    };
}

handlers!(
    dispatch_source_set_event_handler,
    dispatch_source_set_event_handler_f,
    event
);
handlers!(
    dispatch_source_set_cancel_handler,
    dispatch_source_set_cancel_handler_f,
    cancel
);
handlers!(
    dispatch_source_set_registration_handler,
    dispatch_source_set_registration_handler_f,
    registration
);

/// `dispatch_source_set_timer` (the leeway is not used).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_source_set_timer(
    source: *mut Source,
    start: u64,
    interval: u64,
    _leeway: u64,
) {
    if source.is_null() {
        return;
    }
    // SAFETY: a live source.
    unsafe {
        let _held = lock();
        let s = &mut *source;
        s.next = if start == 0 {
            super::dispatch_time(0, 0)
        } else {
            start
        };
        s.interval = if interval == 0 || interval >= 1 << 62 {
            FOREVER
        } else {
            interval
        };
        s.pending = 0;
    }
    wake();
}

/// `dispatch_source_merge_data` for the data sources.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_source_merge_data(source: *mut Source, value: u64) {
    if source.is_null() || value == 0 {
        return;
    }
    // SAFETY: a live source.
    unsafe {
        let _held = lock();
        let s = &mut *source;
        match s.kind {
            Type::DataAdd => s.pending = s.pending.saturating_add(value),
            Type::DataOr => s.pending |= value,
            Type::DataReplace => s.pending = value,
            _ => return,
        }
        update(source);
    }
}

/// `dispatch_source_cancel`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_source_cancel(source: *mut Source) {
    if source.is_null() {
        return;
    }
    // SAFETY: a live source; the watch list holds a reference of its own.
    unsafe {
        let unlisted = {
            let _held = lock();
            let s = &mut *source;
            if s.cancelled {
                return;
            }
            s.cancelled = true;
            if s.watched && s.kind == Type::Signal {
                unwatch_signal(s.handle);
            }
            let watched = &mut *(&raw mut WATCHED);
            let before = watched.len();
            watched.retain(|&other| other != source);
            let unlisted = watched.len() != before;
            update(source);
            unlisted
        };
        wake();
        if unlisted {
            super::release(source.cast());
        }
    }
}

/// `dispatch_source_testcancel`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_source_testcancel(source: *mut Source) -> isize {
    // SAFETY: a live source or NULL.
    unsafe { source.as_ref() }.map_or(0, |s| isize::from(s.cancelled))
}

/// `dispatch_source_get_data`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_source_get_data(source: *mut Source) -> u64 {
    // SAFETY: a live source or NULL.
    unsafe { source.as_ref() }.map_or(0, |s| s.data)
}

/// `dispatch_source_get_handle`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_source_get_handle(source: *mut Source) -> usize {
    // SAFETY: a live source or NULL.
    unsafe { source.as_ref() }.map_or(0, |s| s.handle)
}

/// `dispatch_source_get_mask`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_source_get_mask(source: *mut Source) -> usize {
    // SAFETY: a live source or NULL.
    unsafe { source.as_ref() }.map_or(0, |s| s.mask)
}

unsafe fn after(when: u64, target: *mut Queue, callback: Callback) {
    // SAFETY: a queue.
    unsafe {
        if target.is_null() || when == FOREVER {
            return;
        }
        let _held = lock();
        if when == 0 || until(when) == 0 {
            queue::enqueue_locked(target, Work::Run(callback), false, core::ptr::null_mut());
            return;
        }
        super::retain(target.cast());
        (*(&raw mut AFTERS)).push(After {
            when,
            target,
            callback,
        });
        start_event_thread();
    }
    wake();
}

/// `dispatch_after`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_after(when: u64, target: *mut Queue, block: *mut c_void) {
    unsafe { after(when, target, Callback::copy(block)) };
}

/// `dispatch_after_f`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_after_f(
    when: u64,
    target: *mut Queue,
    context: *mut c_void,
    function: Option<unsafe extern "C" fn(*mut c_void)>,
) {
    let callback = Callback::bound(function, context);
    unsafe { after(when, target, callback) };
}
