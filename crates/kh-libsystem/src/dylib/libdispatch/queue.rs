//! Queues: serial, concurrent, global and main; submitting and running work.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::ffi::{c_char, c_void};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use super::{Callback, Event, Header, Kind, lock, trap};
use super::{group, pool, source};
use crate::dylib::libsystem_pthread as pthread;
use crate::dylib::libsystem_pthread::futex;
use crate::kh_core::heap::{free, malloc};

/// What a queued item does when its turn comes.
pub(crate) enum Work {
    Run(Callback),
    /// A `dispatch_sync` caller waiting to run on its own thread.
    Waiter(*mut Waiter),
    Source(*mut source::Source),
    SourceCancel(*mut source::Source),
}

/// Work together with the queues it currently occupies.
pub(crate) struct Task {
    work: Work,
    group: *mut group::Group,
    /// `(queue, exclusive)`, the queue it was submitted to first.
    chain: Vec<(*mut Queue, bool)>,
}

pub(crate) struct Waiter {
    event: Event,
    chain: Vec<(*mut Queue, bool)>,
}

struct Item {
    task: Task,
    barrier: bool,
}

struct Specific {
    key: usize,
    value: *mut c_void,
    destructor: usize,
}

#[repr(C)]
pub(crate) struct Queue {
    header: Header,
    label: *const c_char,
    concurrent: bool,
    /// A global queue: no ordering of any kind.
    root: bool,
    items: VecDeque<Item>,
    active: u32,
    exclusive: bool,
    specific: Vec<Specific>,
}

impl Queue {
    const fn fixed(label: &'static core::ffi::CStr, root: bool) -> Self {
        Self {
            header: Header::new(Kind::Queue, 0),
            label: label.as_ptr(),
            concurrent: root,
            root,
            items: VecDeque::new(),
            active: 0,
            exclusive: false,
            specific: Vec::new(),
        }
    }
}

/// `dispatch_get_main_queue()` is the address of this symbol.
#[unsafe(no_mangle)]
static mut _dispatch_main_q: Queue = Queue::fixed(c"com.apple.main-thread", false);

static mut GLOBALS: [Queue; 5] = [
    Queue::fixed(c"com.apple.root.user-interactive-qos", true),
    Queue::fixed(c"com.apple.root.user-initiated-qos", true),
    Queue::fixed(c"com.apple.root.default-qos", true),
    Queue::fixed(c"com.apple.root.utility-qos", true),
    Queue::fixed(c"com.apple.root.background-qos", true),
];

/// Work for the main thread, until `dispatch_main` gives the queue to the pool.
static mut MAIN_TASKS: VecDeque<Task> = VecDeque::new();
static MAIN_RELEASED: AtomicBool = AtomicBool::new(false);
static MAIN_SEQ: AtomicU32 = AtomicU32::new(0);

fn main_queue() -> *mut Queue {
    &raw mut _dispatch_main_q
}

fn global(index: usize) -> *mut Queue {
    // SAFETY: indices are constants below the length.
    unsafe { (&raw mut GLOBALS).cast::<Queue>().add(index) }
}

pub(crate) fn default_queue() -> *mut Queue {
    global(2)
}

/// The queue to store as another object's target.
pub(crate) unsafe fn as_target(target: *mut Queue, of_source: bool) -> *mut Queue {
    // SAFETY: a queue or NULL.
    unsafe {
        if of_source {
            if target.is_null() {
                default_queue()
            } else {
                target
            }
        } else if target.is_null() || (*target).root {
            core::ptr::null_mut()
        } else {
            target
        }
    }
}

// ── scheduling ──────────────────────────────────────────────────────────────

/// Start whatever may run next on `queue`. The lock is held.
pub(crate) unsafe fn pump(queue: *mut Queue) {
    // SAFETY: queue state is only touched under the lock.
    unsafe {
        loop {
            let q = &mut *queue;
            if q.header.suspend != 0 || q.exclusive {
                return;
            }
            let Some(front) = q.items.front() else {
                return;
            };
            let exclusive = !q.root && (front.barrier || !q.concurrent);
            if exclusive && q.active != 0 {
                return;
            }
            let Some(mut item) = q.items.pop_front() else {
                return;
            };
            q.active += 1;
            q.exclusive = exclusive;
            item.task.chain.push((queue, exclusive));
            forward(queue, item);
        }
    }
}

/// `queue` let `item` through: pass it on to the target, or run it.
unsafe fn forward(queue: *mut Queue, item: Item) {
    // SAFETY: the lock is held.
    unsafe {
        let target = (*queue).header.target;
        if !target.is_null() {
            (*target).items.push_back(item);
            pump(target);
            return;
        }
        let task = item.task;
        if queue == main_queue() && !MAIN_RELEASED.load(Ordering::Acquire) {
            (*(&raw mut MAIN_TASKS)).push_back(task);
            MAIN_SEQ.fetch_add(1, Ordering::Release);
            futex::wake_all(&MAIN_SEQ);
        } else if let Work::Waiter(waiter) = task.work {
            hand_over(waiter, task.chain);
        } else {
            pool::submit(task);
        }
    }
}

unsafe fn hand_over(waiter: *mut Waiter, chain: Vec<(*mut Queue, bool)>) {
    // SAFETY: the waiter is on the stack of a thread that waits for the event.
    unsafe {
        (*waiter).chain = chain;
        (*waiter).event.set();
    }
}

/// Add work to `queue`. The lock is held.
pub(crate) unsafe fn enqueue_locked(
    queue: *mut Queue,
    work: Work,
    barrier: bool,
    group: *mut group::Group,
) {
    // SAFETY: the lock is held; the queue lives until the work has run.
    unsafe {
        super::retain(queue.cast());
        (*queue).items.push_back(Item {
            task: Task {
                work,
                group,
                chain: Vec::new(),
            },
            barrier: barrier && !(*queue).root,
        });
        pump(queue);
    }
}

pub(crate) unsafe fn enqueue(queue: *mut Queue, work: Work, barrier: bool) {
    if queue.is_null() {
        return;
    }
    // SAFETY: a dispatch queue.
    unsafe {
        let _held = lock();
        enqueue_locked(queue, work, barrier, core::ptr::null_mut());
    }
}

/// Free the queues a task occupied.
unsafe fn complete(chain: &[(*mut Queue, bool)]) {
    // SAFETY: queues in a chain are alive.
    unsafe {
        {
            let _held = lock();
            for &(queue, exclusive) in chain.iter().rev() {
                (*queue).active -= 1;
                if exclusive {
                    (*queue).exclusive = false;
                }
                pump(queue);
            }
        }
        if let Some(&(first, _)) = chain.first() {
            super::release(first.cast());
        }
    }
}

// ── current queue ───────────────────────────────────────────────────────────

/// One level of "this thread is running work of `queue`".
struct Frame {
    queue: *mut Queue,
    previous: *const Frame,
}

static FRAME_KEY: AtomicUsize = AtomicUsize::new(0);

fn frame_key() -> core::ffi::c_ulong {
    let mut key = FRAME_KEY.load(Ordering::Acquire);
    if key == 0 {
        let _held = lock();
        key = FRAME_KEY.load(Ordering::Acquire);
        if key == 0 {
            let mut made = 0;
            // SAFETY: local out-parameter.
            let _ = unsafe { pthread::pthread_key_create(&raw mut made, None) };
            key = usize::try_from(made).unwrap_or(0);
            FRAME_KEY.store(key, Ordering::Release);
        }
    }
    core::ffi::c_ulong::try_from(key).unwrap_or(0)
}

fn top_frame() -> *const Frame {
    // SAFETY: the key is ours.
    unsafe { pthread::pthread_getspecific(frame_key()) }
        .cast_const()
        .cast()
}

/// Run `f` as work of `queue`.
fn within<R>(queue: *mut Queue, f: impl FnOnce() -> R) -> R {
    let key = frame_key();
    let frame = Frame {
        queue,
        previous: top_frame(),
    };
    // SAFETY: the frame outlives its registration.
    unsafe {
        let _ = pthread::pthread_setspecific(key, (&raw const frame).cast());
    }
    let result = f();
    // SAFETY: restore the outer frame.
    unsafe {
        let _ = pthread::pthread_setspecific(key, frame.previous.cast());
    }
    result
}

fn on_unreleased_main_thread() -> bool {
    // SAFETY: plain query.
    let main = unsafe { pthread::pthread_main_np() } != 0;
    main && !MAIN_RELEASED.load(Ordering::Acquire)
}

fn current() -> *mut Queue {
    // SAFETY: frames are live while registered.
    unsafe {
        match top_frame().as_ref() {
            Some(frame) => frame.queue,
            None if on_unreleased_main_thread() => main_queue(),
            None => default_queue(),
        }
    }
}

/// Whether `queue` is `other` or targets it.
unsafe fn targets(mut queue: *mut Queue, other: *mut Queue) -> bool {
    while !queue.is_null() {
        if queue == other {
            return true;
        }
        // SAFETY: a target chain of live queues.
        queue = unsafe { (*queue).header.target };
    }
    false
}

/// Whether the calling thread is running work of `queue`.
unsafe fn holds(queue: *mut Queue) -> bool {
    // SAFETY: frames and their queues are live.
    unsafe {
        let mut frame = top_frame();
        if frame.is_null() {
            return on_unreleased_main_thread() && queue == main_queue();
        }
        while let Some(f) = frame.as_ref() {
            if targets(f.queue, queue) {
                return true;
            }
            frame = f.previous;
        }
        false
    }
}

// ── running ─────────────────────────────────────────────────────────────────

/// Run a task on the calling thread.
pub(crate) unsafe fn run(task: Task) {
    let Task { work, group, chain } = task;
    // SAFETY: the task's pointers are alive until it completes.
    unsafe {
        if let Work::Waiter(waiter) = work {
            hand_over(waiter, chain);
            return;
        }
        let queue = chain.first().map_or_else(default_queue, |&(q, _)| q);
        within(queue, || match work {
            Work::Run(callback) => {
                callback.call((*queue).header.context);
                callback.drop();
            }
            Work::Source(s) => source::deliver(s),
            Work::SourceCancel(s) => source::deliver_cancel(s),
            Work::Waiter(_) => {}
        });
        complete(&chain);
        if !group.is_null() {
            group::leave(group);
        }
    }
}

/// Run `body` on the calling thread when `queue` gets to it.
unsafe fn sync_with(queue: *mut Queue, barrier: bool, body: impl FnOnce()) {
    if queue.is_null() {
        return;
    }
    // SAFETY: a dispatch queue; the waiter outlives the item that points to it.
    unsafe {
        if (barrier && !(*queue).root || !(*queue).concurrent) && holds(queue) {
            trap();
        }
        let mut waiter = Waiter {
            event: Event::new(),
            chain: Vec::new(),
        };
        enqueue(queue, Work::Waiter(&raw mut waiter), barrier);
        waiter.event.wait();
        within(queue, body);
        complete(&waiter.chain);
    }
}

// ── exports ─────────────────────────────────────────────────────────────────

macro_rules! submit {
    ($async:ident, $async_f:ident, $sync:ident, $sync_f:ident, $barrier:expr) => {
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $async(queue: *mut Queue, block: *mut c_void) {
            unsafe { enqueue(queue, Work::Run(Callback::copy(block)), $barrier) };
        }

        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $async_f(
            queue: *mut Queue,
            context: *mut c_void,
            function: Option<unsafe extern "C" fn(*mut c_void)>,
        ) {
            let work = Work::Run(Callback::bound(function, context));
            unsafe { enqueue(queue, work, $barrier) };
        }

        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $sync(queue: *mut Queue, block: *mut c_void) {
            unsafe { sync_with(queue, $barrier, || super::invoke(block)) };
        }

        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $sync_f(
            queue: *mut Queue,
            context: *mut c_void,
            function: Option<unsafe extern "C" fn(*mut c_void)>,
        ) {
            let work = Callback::function(function);
            unsafe { sync_with(queue, $barrier, || work.call(context)) };
        }
    };
}

submit!(
    dispatch_async,
    dispatch_async_f,
    dispatch_sync,
    dispatch_sync_f,
    false
);
submit!(
    dispatch_barrier_async,
    dispatch_barrier_async_f,
    dispatch_barrier_sync,
    dispatch_barrier_sync_f,
    true
);

/// `dispatch_async_and_wait`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_async_and_wait(queue: *mut Queue, block: *mut c_void) {
    unsafe { dispatch_sync(queue, block) };
}

/// `dispatch_block_create` (the flags are scheduling hints here).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_block_create(
    _flags: u64,
    block: *mut c_void,
) -> *mut c_void {
    unsafe { crate::dylib::libsystem_blocks::block_copy(block) }
}

/// `dispatch_main`: run what is queued for the main thread, then leave the main
/// queue to the workers.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_main() -> ! {
    if !on_unreleased_main_thread() {
        trap();
    }
    loop {
        let task = {
            let _held = lock();
            // SAFETY: the list is only touched under the lock.
            let task = unsafe { (*(&raw mut MAIN_TASKS)).pop_front() };
            if task.is_none() {
                MAIN_RELEASED.store(true, Ordering::Release);
            }
            task
        };
        let Some(task) = task else {
            break;
        };
        // SAFETY: a task the main queue let through.
        unsafe { run(task) };
    }
    loop {
        futex::park(&MAIN_SEQ, MAIN_SEQ.load(Ordering::Relaxed), 0);
    }
}

/// The attribute objects programs pass to `dispatch_queue_create`.
#[unsafe(no_mangle)]
static _dispatch_queue_attr_concurrent: u64 = 2;
static INACTIVE_SERIAL: u64 = 1;
static INACTIVE_CONCURRENT: u64 = 3;

/// `(concurrent, inactive)` of a `dispatch_queue_attr_t`.
fn attributes(attr: *const u64) -> (bool, bool) {
    if attr == &raw const _dispatch_queue_attr_concurrent {
        (true, false)
    } else if attr == &raw const INACTIVE_SERIAL {
        (false, true)
    } else if attr == &raw const INACTIVE_CONCURRENT {
        (true, true)
    } else {
        (false, false)
    }
}

/// `dispatch_queue_attr_make_initially_inactive`.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn dispatch_queue_attr_make_initially_inactive(
    attr: *const u64,
) -> *const u64 {
    if attributes(attr).0 {
        &raw const INACTIVE_CONCURRENT
    } else {
        &raw const INACTIVE_SERIAL
    }
}

/// `dispatch_queue_attr_make_with_qos_class` (priorities are the host's).
#[unsafe(no_mangle)]
pub(crate) extern "C" fn dispatch_queue_attr_make_with_qos_class(
    attr: *const u64,
    _class: u32,
    _priority: i32,
) -> *const u64 {
    attr
}

/// `dispatch_queue_attr_make_with_autorelease_frequency`.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn dispatch_queue_attr_make_with_autorelease_frequency(
    attr: *const u64,
    _frequency: usize,
) -> *const u64 {
    attr
}

unsafe fn create(label: *const c_char, attr: *const u64, target: *mut Queue) -> *mut Queue {
    let (concurrent, inactive) = attributes(attr);
    // SAFETY: guest C string or NULL.
    unsafe {
        let text = if label.is_null() {
            &[][..]
        } else {
            core::ffi::CStr::from_ptr(label).to_bytes()
        };
        let copy = malloc(text.len() + 1).cast::<u8>();
        if copy.is_null() {
            return core::ptr::null_mut();
        }
        core::ptr::copy_nonoverlapping(text.as_ptr(), copy, text.len());
        copy.add(text.len()).write(0);
        let mut header = Header::new(Kind::Queue, 1);
        header.inactive = inactive;
        header.suspend = u32::from(inactive);
        header.target = as_target(target, false);
        super::retain(header.target.cast());
        Box::into_raw(Box::new(Queue {
            header,
            label: copy.cast_const().cast(),
            concurrent,
            root: false,
            items: VecDeque::new(),
            active: 0,
            exclusive: false,
            specific: Vec::new(),
        }))
    }
}

/// Free a queue whose last reference is gone.
pub(crate) unsafe fn destroy(queue: *mut Queue) {
    // SAFETY: nobody else can reach it.
    unsafe {
        let queue = Box::from_raw(queue);
        for entry in &queue.specific {
            Callback::Function(entry.destructor).call(entry.value);
        }
        free(queue.label.cast_mut().cast());
        super::release(queue.header.target.cast());
    }
}

/// `dispatch_queue_create`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_queue_create(
    label: *const c_char,
    attr: *const u64,
) -> *mut Queue {
    unsafe { create(label, attr, core::ptr::null_mut()) }
}

/// `dispatch_queue_create_with_target`.
#[unsafe(export_name = "dispatch_queue_create_with_target$V2")]
pub(crate) unsafe extern "C" fn dispatch_queue_create_with_target(
    label: *const c_char,
    attr: *const u64,
    target: *mut Queue,
) -> *mut Queue {
    unsafe { create(label, attr, target) }
}

/// `dispatch_workloop_create`: a serial queue.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_workloop_create(label: *const c_char) -> *mut Queue {
    unsafe { create(label, core::ptr::null(), core::ptr::null_mut()) }
}

/// `dispatch_workloop_create_inactive`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_workloop_create_inactive(
    label: *const c_char,
) -> *mut Queue {
    unsafe { create(label, &raw const INACTIVE_SERIAL, core::ptr::null_mut()) }
}

/// `dispatch_get_global_queue`: by priority or QoS class.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn dispatch_get_global_queue(identifier: isize, _flags: usize) -> *mut Queue {
    match identifier {
        0x21 => global(0),
        2 | 0x19 => global(1),
        0 | 0x15 => global(2),
        -2 | 0x11 => global(3),
        -32768 | 0x09 => global(4),
        _ => core::ptr::null_mut(),
    }
}

/// `dispatch_get_current_queue`.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn dispatch_get_current_queue() -> *mut Queue {
    current()
}

/// `dispatch_queue_get_label`; NULL asks for the current queue.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_queue_get_label(queue: *mut Queue) -> *const c_char {
    let queue = if queue.is_null() { current() } else { queue };
    // SAFETY: a live queue.
    unsafe { (*queue).label }
}

/// `dispatch_queue_set_specific`; a NULL value removes the entry.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_queue_set_specific(
    queue: *mut Queue,
    key: *const c_void,
    value: *mut c_void,
    destructor: Option<unsafe extern "C" fn(*mut c_void)>,
) {
    if queue.is_null() || key.is_null() {
        return;
    }
    let destructor = match Callback::function(destructor) {
        Callback::Function(address) => address,
        Callback::Block(_) | Callback::Bound(..) => 0,
    };
    // SAFETY: a live queue.
    unsafe {
        let old = {
            let _held = lock();
            let entries = &mut (*queue).specific;
            let old = entries
                .iter()
                .position(|e| e.key == key.addr())
                .map(|at| entries.swap_remove(at));
            if !value.is_null() {
                entries.push(Specific {
                    key: key.addr(),
                    value,
                    destructor,
                });
            }
            old
        };
        if let Some(old) = old {
            Callback::Function(old.destructor).call(old.value);
        }
    }
}

/// The value for `key` on `queue` or a queue it targets.
unsafe fn specific(mut queue: *mut Queue, key: *const c_void) -> *mut c_void {
    // SAFETY: a live target chain; entries change under the lock.
    unsafe {
        let _held = lock();
        while !queue.is_null() {
            if let Some(e) = (*queue).specific.iter().find(|e| e.key == key.addr()) {
                return e.value;
            }
            queue = (*queue).header.target;
        }
    }
    core::ptr::null_mut()
}

/// `dispatch_queue_get_specific`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_queue_get_specific(
    queue: *mut Queue,
    key: *const c_void,
) -> *mut c_void {
    unsafe { specific(queue, key) }
}

/// `dispatch_get_specific`: of the current queue.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_get_specific(key: *const c_void) -> *mut c_void {
    unsafe { specific(current(), key) }
}

/// `dispatch_assert_queue`.
#[unsafe(export_name = "dispatch_assert_queue$V2")]
pub(crate) unsafe extern "C" fn dispatch_assert_queue(queue: *mut Queue) {
    if !unsafe { holds(queue) } {
        trap();
    }
}

/// `dispatch_assert_queue_not`.
#[unsafe(export_name = "dispatch_assert_queue_not$V2")]
pub(crate) unsafe extern "C" fn dispatch_assert_queue_not(queue: *mut Queue) {
    if unsafe { holds(queue) } {
        trap();
    }
}

// ── apply ───────────────────────────────────────────────────────────────────

/// Shared by the threads running one `dispatch_apply`.
struct Apply {
    next: AtomicUsize,
    done: AtomicUsize,
    total: usize,
    references: AtomicUsize,
    finished: Event,
}

impl Apply {
    /// Take indices until none are left.
    fn work(&self, body: &dyn Fn(usize)) {
        loop {
            let index = self.next.fetch_add(1, Ordering::AcqRel);
            if index >= self.total {
                return;
            }
            body(index);
            if self.done.fetch_add(1, Ordering::AcqRel) + 1 == self.total {
                self.finished.set();
            }
        }
    }
}

/// What a helper thread needs; `body` is only used while indices remain, and
/// the caller waits for those.
struct Helper {
    apply: *mut Apply,
    body: *const (dyn Fn(usize) + 'static),
}

unsafe fn drop_apply(apply: *mut Apply) {
    // SAFETY: freed by whoever holds the last reference.
    unsafe {
        if (*apply).references.fetch_sub(1, Ordering::AcqRel) == 1 {
            drop(Box::from_raw(apply));
        }
    }
}

unsafe extern "C" fn apply_helper(helper: *mut c_void) {
    // SAFETY: the box made by `apply_parallel`.
    unsafe {
        let helper = Box::from_raw(helper.cast::<Helper>());
        if (*helper.apply).next.load(Ordering::Acquire) < (*helper.apply).total {
            (*helper.apply).work(&*helper.body);
        }
        drop_apply(helper.apply);
    }
}

fn apply_parallel(total: usize, body: &dyn Fn(usize)) {
    let helpers = pool::processors().min(total).saturating_sub(1);
    let apply = Box::into_raw(Box::new(Apply {
        next: AtomicUsize::new(0),
        done: AtomicUsize::new(0),
        total,
        references: AtomicUsize::new(helpers + 1),
        finished: Event::new(),
    }));
    // SAFETY: the lifetime is bounded by the wait below.
    let shared: *const (dyn Fn(usize) + 'static) =
        unsafe { core::mem::transmute::<*const dyn Fn(usize), _>(body) };
    for _ in 0..helpers {
        let helper = Box::into_raw(Box::new(Helper {
            apply,
            body: shared,
        }));
        let work = Work::Run(Callback::bound(Some(apply_helper), helper.cast()));
        // SAFETY: the default queue; the call frees its record.
        unsafe { enqueue(default_queue(), work, false) };
    }
    // SAFETY: this thread holds a reference.
    unsafe {
        (*apply).work(body);
        (*apply).finished.wait();
        drop_apply(apply);
    }
}

unsafe fn apply(total: usize, queue: *mut Queue, body: &dyn Fn(usize)) {
    if total == 0 {
        return;
    }
    // SAFETY: a queue, or NULL for "any".
    unsafe {
        if queue.is_null() {
            // `DISPATCH_APPLY_AUTO` runs in order: see `compat/FINDINGS.md`.
            (0..total).for_each(body);
        } else if (*queue).concurrent {
            apply_parallel(total, body);
        } else {
            sync_with(queue, false, || (0..total).for_each(body));
        }
    }
}

/// `dispatch_apply`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_apply(
    iterations: usize,
    queue: *mut Queue,
    block: *mut c_void,
) {
    if block.is_null() {
        return;
    }
    // SAFETY: an apply block takes `(block, index)`.
    unsafe {
        let address = super::invoke_address(block);
        if address == 0 {
            return;
        }
        let function: unsafe extern "C" fn(*mut c_void, usize) = core::mem::transmute(address);
        apply(iterations, queue, &|index| function(block, index));
    }
}

/// `dispatch_apply_f`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_apply_f(
    iterations: usize,
    queue: *mut Queue,
    context: *mut c_void,
    function: Option<unsafe extern "C" fn(*mut c_void, usize)>,
) {
    let Some(function) = function else {
        return;
    };
    let address = crate::kh_core::sys::strip_ptrauth_ia(function as usize);
    // SAFETY: the same function without its signature.
    unsafe {
        let function: unsafe extern "C" fn(*mut c_void, usize) = core::mem::transmute(address);
        apply(iterations, queue, &|index| function(context, index));
    }
}
