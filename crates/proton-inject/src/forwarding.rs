// Guard cached API pointers only after validating the owning detour and trampoline.

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::forwarding_state::{absolute_jump, relative_jump, valid_trampoline, PeImage};
use crate::loader::{log, log_args};
use crate::loader_fix::{read, read_into, write};
use crate::maps::{self, MapEntry};
use crate::pe_context::UnixScope;

type GetProcAddressFn = unsafe extern "win64" fn(usize, usize) -> usize;

#[derive(Clone, Copy)]
struct Forwarding {
    target: usize,
    trampoline: usize,
    slot: usize,
}

static STARTED: AtomicBool = AtomicBool::new(false);
static FORWARDING: OnceLock<Forwarding> = OnceLock::new();
static RECURSIVE: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, PartialEq, Eq)]
struct Query {
    module: usize,
    name: usize,
}

thread_local! {
    static QUERY: Cell<Option<Query>> = const { Cell::new(None) };
}

/// Start the observer thread. Must run in Unix context.
pub fn start() {
    if STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    if std::thread::Builder::new()
        .name("vapor-forge-api-guard".into())
        .spawn(|| {
            let deadline = Instant::now() + Duration::from_secs(30);
            while Instant::now() < deadline {
                if try_install() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        })
        .is_err()
    {
        log("loader compatibility: failed to start API forwarding observer");
    }
}

fn contains(entries: &[MapEntry], address: usize, length: usize, permission: char) -> bool {
    address.checked_add(length).is_some_and(|end| {
        entries.iter().any(|entry| {
            entry.base <= address && end <= entry.end && entry.perms.contains(permission)
        })
    })
}

fn detour_owner(entries: &[MapEntry], hook: usize) -> Option<&MapEntry> {
    if !contains(entries, hook, 1, 'x') {
        return None;
    }
    let mut owners = entries.iter().filter(|entry| {
        if entry.offset != 0
            || !entry.perms.contains('r')
            || !entry.path.ends_with(".dll")
            || entry.base > hook
        {
            return false;
        }
        let Some(header) = read::<[u8; 4096]>(entry.base) else {
            return false;
        };
        let Some(image) = PeImage::parse(&header) else {
            return false;
        };
        hook - entry.base < image.size
    });
    let owner = owners.next()?;
    owners.next().is_none().then_some(owner)
}

fn try_install() -> bool {
    let entries = maps::parse_self_maps();
    let Some((base, path)) = maps::find_module_with_path(&entries, "x86_64-windows/kernel32.dll")
    else {
        return false;
    };
    let Some(bytes) = std::fs::read(path).ok() else {
        return false;
    };
    let Some(image) = PeImage::parse(&bytes) else {
        return false;
    };
    let Some(rva) = crate::pe::find_export_rva(&bytes, "GetProcAddress") else {
        return false;
    };
    let Some(original) = image.rva_bytes(rva as usize, 32) else {
        return false;
    };
    let target = base + rva as usize;
    let Some(entry) = read::<[u8; 5]>(target) else {
        return false;
    };
    let Some(relay) = relative_jump(target, &entry) else {
        return false;
    };
    if !contains(&entries, relay, 14, 'x') {
        return false;
    }
    let Some(bridge) = read::<[u8; 14]>(relay) else {
        return false;
    };
    let Some(hook) = absolute_jump(&bridge) else {
        return false;
    };
    let Some(owner) = detour_owner(&entries, hook) else {
        return false;
    };
    let owner_base = owner.base;
    if owner_base == base {
        return false;
    }
    let Some(owner_bytes) = std::fs::read(&owner.path).ok() else {
        return false;
    };
    let Some(owner_image) = PeImage::parse(&owner_bytes) else {
        return false;
    };
    if hook
        .checked_sub(owner_base)
        .is_none_or(|rva| rva >= owner_image.size)
    {
        return false;
    }
    let Some(trampoline) = (5..=32).find_map(|stolen| {
        let candidate = relay.checked_sub(14 + stolen)?;
        if !contains(&entries, candidate, stolen + 14, 'x') {
            return None;
        }
        let mut bytes = [0; 46];
        (read_into(candidate, &mut bytes[..stolen + 14])
            && valid_trampoline(target, candidate, &bytes[..stolen + 14], original))
        .then_some(candidate)
    }) else {
        return false;
    };

    let mut slots = Vec::new();
    for section in owner_image.writable_data() {
        let start = owner_base + section.start;
        let size = section.end - section.start;
        if !contains(&entries, start, size, 'w') {
            continue;
        }
        let mut data = vec![0; size];
        if !read_into(start, &mut data) {
            continue;
        }
        for (index, chunk) in data.chunks_exact(8).enumerate() {
            let rva = section.start + index * 8;
            if usize::from_le_bytes(chunk.try_into().unwrap()) == target
                && owner_image.is_private_zero_slot(rva)
            {
                slots.push(owner_base + rva);
            }
        }
    }
    if slots.len() != 1
        || read::<[u8; 5]>(target) != Some(entry)
        || read::<[u8; 14]>(relay) != Some(bridge)
        || read::<usize>(slots[0]) != Some(target)
    {
        return false;
    }
    let forwarding = Forwarding {
        target,
        trampoline,
        slot: slots[0],
    };
    let state = FORWARDING.get_or_init(|| forwarding);
    if state.target != target || state.trampoline != trampoline || state.slot != slots[0] {
        return false;
    }
    let guard = forwarding_guard as *const () as usize;
    if !write(state.slot, &guard) {
        return false;
    }
    log_args(format_args!(
        "loader compatibility: installed API forwarding guard at {:#x}",
        state.slot
    ));
    true
}

unsafe extern "win64" fn forwarding_guard(module: usize, name: usize) -> usize {
    // SAFETY: the guard runs on the Wine PE thread that called GetProcAddress.
    let mut scope = unsafe { UnixScope::enter() };
    // SAFETY: the guard forwards its own arguments.
    unsafe { forward(module, name, &mut scope) }
}

/// # Safety
/// Must run inside `scope` with GetProcAddress's arguments.
unsafe fn forward(module: usize, name: usize, scope: &mut UnixScope) -> usize {
    let Some(state) = FORWARDING.get() else {
        return 0;
    };
    let query = Query { module, name };
    let previous = QUERY.with(|active| active.replace(Some(query)));
    let repeated = previous == Some(query);
    if repeated && !RECURSIVE.swap(true, Ordering::AcqRel) {
        log("loader compatibility: recursive GetProcAddress forwarding confirmed and repaired");
    }
    let address = if repeated || RECURSIVE.load(Ordering::Acquire) {
        state.trampoline
    } else {
        state.target
    };
    // SAFETY: the export ABI and the trampoline's unchanged original instructions
    // are validated before publishing the guard in the pointer slot.
    let function: GetProcAddressFn = unsafe { std::mem::transmute(address) };
    // SAFETY: forward the original query using the same Microsoft x64 ABI.
    let result = scope.call_pe(|| unsafe { function(module, name) });
    QUERY.with(|active| active.set(previous));
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    static ORIGINAL_CALLS: AtomicUsize = AtomicUsize::new(0);
    static HOOK_CALLS: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "win64" fn original(module: usize, name: usize) -> usize {
        ORIGINAL_CALLS.fetch_add(1, Ordering::Relaxed);
        module ^ name
    }

    /// Run the guard body on a plain test thread, which has no TEB.
    unsafe fn guarded(module: usize, name: usize) -> usize {
        // SAFETY: the caller supplies ordinary integer query arguments.
        unsafe { forward(module, name, &mut UnixScope::detached()) }
    }

    unsafe extern "win64" fn hooked(module: usize, name: usize) -> usize {
        HOOK_CALLS.fetch_add(1, Ordering::Relaxed);
        if name == 7 {
            // SAFETY: the test supplies ordinary integer query arguments.
            unsafe { guarded(module, name) }
        } else {
            // SAFETY: the test original uses the matching ABI.
            unsafe { original(module, name) }
        }
    }

    #[test]
    fn resolves_anonymous_code_through_its_file_backed_pe_header() {
        let mut header = [0u8; 4096];
        header[..2].copy_from_slice(b"MZ");
        header[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        header[0x80..0x84].copy_from_slice(b"PE\0\0");
        header[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        header[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        header[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
        header[0xd0..0xd4].copy_from_slice(&0x2000u32.to_le_bytes());
        let base = header.as_ptr() as usize;
        let mut entries = vec![
            MapEntry {
                base,
                end: base + 4096,
                perms: "r--p".into(),
                offset: 0,
                path: "/module.dll".into(),
            },
            MapEntry {
                base: base + 4096,
                end: base + 8192,
                perms: "r-xp".into(),
                offset: 0,
                path: String::new(),
            },
        ];
        assert_eq!(detour_owner(&entries, base + 4096).unwrap().base, base);
        assert!(detour_owner(&entries, base + 8192).is_none());
        entries[1].perms = "rw-p".into();
        assert!(detour_owner(&entries, base + 4096).is_none());
    }

    #[test]
    fn preserves_normal_forwarding_and_breaks_only_observed_recursion() {
        FORWARDING
            .set(Forwarding {
                target: hooked as *const () as usize,
                trampoline: original as *const () as usize,
                slot: 0,
            })
            .ok()
            .unwrap();
        // SAFETY: test addresses use the same ABI and remain live throughout.
        unsafe {
            assert_eq!(guarded(0x1000, 5), 0x1005);
            assert!(!RECURSIVE.load(Ordering::Acquire));
            assert_eq!(HOOK_CALLS.load(Ordering::Relaxed), 1);
            assert_eq!(guarded(0x1000, 7), 0x1007);
            assert!(RECURSIVE.load(Ordering::Acquire));
            assert_eq!(HOOK_CALLS.load(Ordering::Relaxed), 2);
            assert_eq!(guarded(0x1000, 9), 0x1009);
            assert_eq!(HOOK_CALLS.load(Ordering::Relaxed), 2);
            assert_eq!(ORIGINAL_CALLS.load(Ordering::Relaxed), 3);
            assert!(QUERY.with(|active| active.get().is_none()));
        }
    }
}
