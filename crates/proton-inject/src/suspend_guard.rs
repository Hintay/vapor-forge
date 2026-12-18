// Suspension guard for Wine's process-wide ntdll locks.
//
// Wine keeps two locks reachable from the PEB: the PEB lock (environment,
// current directory and DOS path conversion, so CreateFileW too) and the
// loader lock (module loading and lookup). A thread suspended while holding
// either one blocks every other thread that needs it until it is resumed. Code
// that suspends the other threads of its process and then calls into such APIs
// deadlocks.
//
// The NtSuspendThread detour returns only once the target is stopped outside
// both locks: a thread caught holding one is resumed, given time to leave, and
// suspended again. A thread that was already suspended is passed through
// unchanged.
//
// The hook can run while other threads are suspended inside glibc with its
// locks held, so it must not allocate.
//
// On x86_64 the guard hooks the PE ntdll export and calls the PE NT functions.
// On aarch64 the PE export is an x64 syscall stub run by the emulator, and x64
// and ARM64EC callers only meet in ntdll.so, so the guard hooks the Unix-side
// NtSuspendThread there and calls the Unix-side NT functions with the C ABI.

use std::sync::atomic::{AtomicUsize, Ordering};

use crate::arch::{pe_abi, TEB_CLIENT_PROCESS, TEB_CLIENT_THREAD, TEB_PEB};
use crate::detour::PreparedDetour;
use crate::loader::{log, log_args};
use crate::ntdll::Ntdll;

type Handle = *mut core::ffi::c_void;

const PEB_FAST_PEB_LOCK: usize = 0x38;
const PEB_LOADER_LOCK: usize = 0x110;
const CS_OWNING_THREAD: usize = 0x10;

const THREAD_BASIC_INFORMATION: u32 = 0;
const THREAD_GET_CONTEXT: u32 = 0x0008;
const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;
const CURRENT_PROCESS: usize = usize::MAX;
/// CONTEXT_AMD64 | CONTEXT_CONTROL, and where CONTEXT keeps its flags.
#[cfg(target_arch = "x86_64")]
const CONTEXT_CONTROL: u32 = 0x0010_0001;
#[cfg(target_arch = "x86_64")]
const CONTEXT_FLAGS: usize = 0x30;
/// CONTEXT_ARM64 | CONTEXT_CONTROL, and where CONTEXT keeps its flags.
#[cfg(target_arch = "aarch64")]
const CONTEXT_CONTROL: u32 = 0x0040_0001;
#[cfg(target_arch = "aarch64")]
const CONTEXT_FLAGS: usize = 0;

const MAX_RETRIES: u32 = 2000;
// Relative 100 us, in 100 ns units.
const RETRY_DELAY: i64 = -1000;

static TRAMPOLINE: AtomicUsize = AtomicUsize::new(0);
static RESUME: AtomicUsize = AtomicUsize::new(0);
static GET_CONTEXT: AtomicUsize = AtomicUsize::new(0);
static QUERY_THREAD: AtomicUsize = AtomicUsize::new(0);
static DELAY: AtomicUsize = AtomicUsize::new(0);
static DUPLICATE: AtomicUsize = AtomicUsize::new(0);
static CLOSE: AtomicUsize = AtomicUsize::new(0);

/// Large enough for the AMD64 and the ARM64 CONTEXT.
#[repr(C, align(16))]
struct Context([u8; 0x4d0]);

#[repr(C)]
#[derive(Default)]
struct ThreadBasicInformation {
    exit_status: i32,
    teb: usize,
    unique_process: usize,
    unique_thread: usize,
    affinity_mask: usize,
    priority: i32,
    base_priority: i32,
}

/// Call one of the resolved NT functions: through the PE ABI on x86_64, the C
/// ABI of ntdll.so on aarch64. Unused arguments are ignored by the callee.
///
/// # Safety
/// `function` must be an NT function whose parameters match `args`.
unsafe fn nt_call<const N: usize>(function: usize, args: [usize; N]) -> i32 {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: forwarded caller contract.
        unsafe { crate::arch::call_pe(function, args) as i32 }
    }
    #[cfg(target_arch = "aarch64")]
    {
        const { assert!(N <= 7) };
        type Function = unsafe extern "C" fn(usize, usize, usize, usize, usize, usize, usize) -> i32;
        let mut all = [0; 7];
        all[..N].copy_from_slice(&args);
        // SAFETY: the caller guarantees an ntdll.so function with the C ABI.
        let function: Function = unsafe { std::mem::transmute(function) };
        let [a, b, c, d, e, f, g] = all;
        // SAFETY: forwarded caller contract.
        unsafe { function(a, b, c, d, e, f, g) }
    }
}

/// Install the NtSuspendThread detour. Must run while no other thread can
/// execute NtSuspendThread's prologue.
pub fn install(ntdll: &Ntdll) -> bool {
    if TRAMPOLINE.load(Ordering::Acquire) != 0 {
        return true;
    }
    #[cfg(target_arch = "x86_64")]
    let export = |name: &str| ntdll.export(name);
    #[cfg(target_arch = "aarch64")]
    let export = |name: &str| {
        let _ = ntdll;
        crate::pe_context::unix_ntdll_symbol(name.as_bytes())
    };
    let (
        Some(suspend),
        Some(resume),
        Some(get_context),
        Some(query_thread),
        Some(delay),
        Some(duplicate),
        Some(close),
    ) = (
        export("NtSuspendThread"),
        export("NtResumeThread"),
        export("NtGetContextThread"),
        export("NtQueryInformationThread"),
        export("NtDelayExecution"),
        export("NtDuplicateObject"),
        export("NtClose"),
    )
    else {
        log("suspend guard: missing ntdll exports");
        return false;
    };
    RESUME.store(resume, Ordering::Release);
    GET_CONTEXT.store(get_context, Ordering::Release);
    QUERY_THREAD.store(query_thread, Ordering::Release);
    DELAY.store(delay, Ordering::Release);
    DUPLICATE.store(duplicate, Ordering::Release);
    CLOSE.store(close, Ordering::Release);

    // SAFETY: suspend is NtSuspendThread's entry in ntdll.
    let Some(prepared) =
        (unsafe { PreparedDetour::prepare(suspend, hook_nt_suspend_thread as *const () as usize) })
    else {
        log("suspend guard: detour preparation failed");
        return false;
    };
    let trampoline = prepared.trampoline();
    TRAMPOLINE.store(trampoline, Ordering::Release);
    // SAFETY: the caller serializes installation before other PE threads run.
    if unsafe { prepared.activate() }.is_none() {
        TRAMPOLINE.store(0, Ordering::Release);
        log("suspend guard: detour activation failed");
        return false;
    }
    log("suspend guard: NtSuspendThread detour installed");
    true
}

pe_abi! {
/// # Safety
/// Called with NtSuspendThread's arguments.
unsafe fn hook_nt_suspend_thread(handle: Handle, previous: *mut u32) -> i32 {
    // The hook is only reachable after install published TRAMPOLINE.
    let suspend = TRAMPOLINE.load(Ordering::Acquire);
    // Callers often open threads with suspend access only.
    let inspect = InspectHandle::open(handle);
    let Some(thread_id) = query_target(inspect.handle).other_thread() else {
        // SAFETY: forwards the caller's arguments unchanged.
        return unsafe { nt_call(suspend, [handle as usize, previous as usize]) };
    };

    let mut retries = 0;
    loop {
        let mut count = 0u32;
        // SAFETY: count is a valid out pointer for this call.
        let status = unsafe { nt_call(suspend, [handle as usize, &mut count as *mut u32 as usize]) };
        // Only a suspension this call started can be undone and retried.
        let retry = status >= 0 && count == 0 && retries < MAX_RETRIES && {
            wait_until_stopped(inspect.handle);
            holds_any(&lock_owners(), thread_id)
        };
        if !retry {
            if !previous.is_null() {
                // SAFETY: previous is the caller's optional out pointer.
                unsafe { *previous = count };
            }
            // SAFETY: the hook runs on the Wine PE thread that called
            // NtSuspendThread.
            let _scope = unsafe { crate::pe_context::UnixScope::enter() };
            if retries == MAX_RETRIES {
                log_args(format_args!(
                    "suspend guard: suspended thread {thread_id:#x} still holding an ntdll lock after {retries} retries"
                ));
            } else if retries > 0 {
                log_args(format_args!(
                    "suspend guard: thread {thread_id:#x} left the ntdll locks after {retries} retries"
                ));
            }
            return status;
        }
        resume(handle);
        delay();
        retries += 1;
    }
}
}

/// A handle to the same thread with query and context access, duplicated from
/// the caller's handle when possible and closed on drop.
struct InspectHandle {
    handle: Handle,
    owned: bool,
}

impl InspectHandle {
    fn open(handle: Handle) -> Self {
        let duplicate = DUPLICATE.load(Ordering::Acquire);
        if duplicate == 0 {
            return Self {
                handle,
                owned: false,
            };
        }
        let mut copy: Handle = std::ptr::null_mut();
        // SAFETY: duplicate is NtDuplicateObject; copy is a valid out pointer
        // and both process handles are the current-process pseudo handle.
        let status = unsafe {
            nt_call(
                duplicate,
                [
                    CURRENT_PROCESS,
                    handle as usize,
                    CURRENT_PROCESS,
                    &mut copy as *mut Handle as usize,
                    (THREAD_QUERY_LIMITED_INFORMATION | THREAD_GET_CONTEXT) as usize,
                    0,
                    0,
                ],
            )
        };
        let owned = status >= 0 && !copy.is_null();
        Self {
            handle: if owned { copy } else { handle },
            owned,
        }
    }
}

impl Drop for InspectHandle {
    fn drop(&mut self) {
        if !self.owned {
            return;
        }
        // SAFETY: CLOSE holds NtClose, set before the hook was activated, and
        // the handle was duplicated by this guard.
        unsafe { nt_call(CLOSE.load(Ordering::Acquire), [self.handle as usize]) };
    }
}

/// The thread behind a handle, next to the calling thread's own ids.
#[derive(Default)]
struct Target {
    status: i32,
    process: usize,
    thread: usize,
    own_process: usize,
    own_thread: usize,
}

impl Target {
    /// Thread id when the handle names another thread of this process.
    fn other_thread(&self) -> Option<usize> {
        (self.status >= 0 && self.process == self.own_process && self.thread != self.own_thread)
            .then_some(self.thread)
    }
}

fn query_target(handle: Handle) -> Target {
    let query = QUERY_THREAD.load(Ordering::Acquire);
    let teb = crate::arch::teb();
    if query == 0 || teb == 0 {
        return Target {
            status: -1,
            ..Target::default()
        };
    }
    let mut info = ThreadBasicInformation::default();
    // SAFETY: query is NtQueryInformationThread; info is a writable
    // THREAD_BASIC_INFORMATION of the stated size.
    let status = unsafe {
        nt_call(
            query,
            [
                handle as usize,
                THREAD_BASIC_INFORMATION as usize,
                &mut info as *mut ThreadBasicInformation as usize,
                std::mem::size_of::<ThreadBasicInformation>(),
                0,
            ],
        )
    };
    // SAFETY: TEB client id fields are always mapped for the current thread.
    let (own_process, own_thread) = unsafe {
        (
            std::ptr::read_volatile((teb + TEB_CLIENT_PROCESS) as *const usize),
            std::ptr::read_volatile((teb + TEB_CLIENT_THREAD) as *const usize),
        )
    };
    Target {
        status,
        process: info.unique_process,
        thread: info.unique_thread,
        own_process,
        own_thread,
    }
}

/// Wine delivers a suspension asynchronously; fetching the context waits until
/// the target has actually stopped.
fn wait_until_stopped(handle: Handle) {
    let get_context = GET_CONTEXT.load(Ordering::Acquire);
    if get_context == 0 {
        return;
    }
    let mut context = Context([0; 0x4d0]);
    context.0[CONTEXT_FLAGS..CONTEXT_FLAGS + 4].copy_from_slice(&CONTEXT_CONTROL.to_le_bytes());
    // SAFETY: get_context is NtGetContextThread; context is a 16-byte aligned,
    // CONTEXT-sized buffer.
    unsafe { nt_call(get_context, [handle as usize, &mut context as *mut Context as usize]) };
}

/// Thread ids recorded as owners of the PEB lock and the loader lock; 0 for a
/// free or missing lock.
fn lock_owners() -> [usize; 2] {
    let teb = crate::arch::teb();
    if teb == 0 {
        return [0; 2];
    }
    // SAFETY: the TEB, its PEB and the critical sections the PEB points to stay
    // mapped for the life of the process.
    unsafe {
        let peb = std::ptr::read_volatile((teb + TEB_PEB) as *const usize);
        if peb == 0 {
            return [0; 2];
        }
        [PEB_FAST_PEB_LOCK, PEB_LOADER_LOCK].map(|field| {
            let lock = std::ptr::read_volatile((peb + field) as *const usize);
            if lock == 0 {
                0
            } else {
                std::ptr::read_volatile((lock + CS_OWNING_THREAD) as *const usize)
            }
        })
    }
}

fn holds_any(owners: &[usize], thread_id: usize) -> bool {
    thread_id != 0 && owners.contains(&thread_id)
}

fn resume(handle: Handle) {
    // SAFETY: RESUME holds NtResumeThread, set before the hook was activated;
    // a null previous-count pointer is allowed.
    unsafe { nt_call(RESUME.load(Ordering::Acquire), [handle as usize, 0]) };
}

fn delay() {
    // SAFETY: DELAY holds NtDelayExecution, set before the hook was activated;
    // the interval points to a live relative timeout.
    unsafe { nt_call(DELAY.load(Ordering::Acquire), [0, &RETRY_DELAY as *const i64 as usize]) };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(process: usize, thread: usize) -> Target {
        Target {
            status: 0,
            process,
            thread,
            own_process: 0x20,
            own_thread: 0x24,
        }
    }

    #[test]
    fn guards_other_threads_of_this_process_only() {
        assert_eq!(target(0x20, 0x30).other_thread(), Some(0x30));
        assert_eq!(target(0x20, 0x24).other_thread(), None);
        assert_eq!(target(0x40, 0x30).other_thread(), None);
        let denied = Target {
            status: 0xc000_0022_u32 as i32,
            ..target(0x20, 0x30)
        };
        assert_eq!(denied.other_thread(), None);
    }

    #[test]
    fn retries_only_while_the_target_owns_a_lock() {
        assert!(holds_any(&[0x30, 0], 0x30));
        assert!(holds_any(&[0, 0x30], 0x30));
        assert!(!holds_any(&[0x34, 0], 0x30));
        assert!(!holds_any(&[0, 0], 0));
    }
}
