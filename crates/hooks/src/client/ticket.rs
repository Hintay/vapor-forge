use core::ffi::c_void;
use std::sync::{Mutex, OnceLock};

use tracing::{debug, info, warn};
use vapor_forge_config::AppId;
use vapor_forge_hook_engine::detour::Detour;

use super::install::{config, effective_ticket_mode, runtime_snapshot, TICKET_CACHE};
use vapor_forge_hook_engine::original::detour_or_return;

pub(crate) const TICKET_EXT_DATA_NAME: &str = "IClientUser::GetAppOwnershipTicketExtendedData";
pub(crate) const UPDATE_TICKET_NAME: &str = "IClientUser::BUpdateAppOwnershipTicket";
pub(crate) const IS_SUBSCRIBED_IN_TICKET_NAME: &str = "IClientUser::IsUserSubscribedAppInTicket";

// ---------------------------------------------------------------------------
// Function type aliases
// ---------------------------------------------------------------------------

pub(crate) type TicketExtDataFn = unsafe extern "C" fn(
    *mut c_void, // this (CUser implementation)
    u32,         // app_id
    *mut u8,     // p_ticket buffer
    u32,         // ticket_buf_size
    *mut u32,    // pi_app_id (out)
    *mut u32,    // pi_steam_id (out)
    *mut u32,    // pi_signature (out)
    *mut u32,    // pcb_signature (out)
) -> u32;
pub(crate) type UpdateTicketFn = unsafe extern "C" fn(*mut c_void, u32, bool) -> bool;
#[cfg(target_pointer_width = "32")]
pub(crate) type IsSubscribedInTicketFn =
    unsafe extern "C" fn(*mut c_void, u32, u32, *const u64, u32) -> i32;
#[cfg(target_pointer_width = "64")]
pub(crate) type IsSubscribedInTicketFn =
    unsafe extern "C" fn(*mut c_void, u64, *const u64, u32) -> i32;
const USER_HAS_LICENSE_FOR_APP_RESULT_HAS_LICENSE: i32 = 0;

// ---------------------------------------------------------------------------
// Static state
// ---------------------------------------------------------------------------

pub(crate) static mut TICKET_EXT_DATA_DETOUR: Option<Detour<TicketExtDataFn>> = None;
pub(crate) static mut UPDATE_TICKET_DETOUR: Option<Detour<UpdateTicketFn>> = None;
pub(crate) static mut IS_SUBSCRIBED_IN_TICKET_DETOUR: Option<Detour<IsSubscribedInTicketFn>> = None;
/// Offsets from a `CUser` to the `this` each of the two ticket functions
/// receives: 0 when it takes the `CUser`, the `IClientUser` subobject offset
/// when it takes that subobject. The hooks call each other's originals, so
/// each converts the pointer it received.
#[derive(Clone, Copy)]
struct Receivers {
    ticket_ext_data: usize,
    update_ticket: usize,
}

static RECEIVERS: OnceLock<Receivers> = OnceLock::new();

/// Record the receivers of `GetAppOwnershipTicketExtendedData` and
/// `BUpdateAppOwnershipTicket`, before their hooks are enabled.
pub(crate) fn set_receivers(ticket_ext_data: usize, update_ticket: usize) {
    let _ = RECEIVERS.set(Receivers {
        ticket_ext_data,
        update_ticket,
    });
}

/// A `CUser`, whichever pointer to it a ticket function received.
#[derive(Clone, Copy)]
struct CUser(*mut c_void);

impl CUser {
    fn from_ticket_ext_data(this: *mut c_void) -> Option<Self> {
        let receivers = RECEIVERS.get()?;
        Some(Self(this.wrapping_byte_sub(receivers.ticket_ext_data)))
    }

    fn from_update_ticket(this: *mut c_void) -> Option<Self> {
        let receivers = RECEIVERS.get()?;
        Some(Self(this.wrapping_byte_sub(receivers.update_ticket)))
    }

    fn ticket_ext_data_this(self) -> Option<*mut c_void> {
        Some(self.0.wrapping_byte_add(RECEIVERS.get()?.ticket_ext_data))
    }

    fn update_ticket_this(self) -> Option<*mut c_void> {
        Some(self.0.wrapping_byte_add(RECEIVERS.get()?.update_ticket))
    }
}

/// Forge source ticket, kept once Steam has returned one.
pub(crate) static SOURCE_TICKET: Mutex<Option<Vec<u8>>> = Mutex::new(None);

// ---------------------------------------------------------------------------
// Hook replacement functions: GetAppOwnershipTicketExtendedData (ticket forge)
// ---------------------------------------------------------------------------

pub(crate) unsafe extern "C" fn hk_ticket_ext_data(
    this: *mut c_void,
    app_id: u32,
    p_ticket: *mut u8,
    ticket_buf_size: u32,
    pi_app_id: *mut u32,
    pi_steam_id: *mut u32,
    pi_signature: *mut u32,
    pcb_signature: *mut u32,
) -> u32 {
    let original = detour_or_return!(
        "GetAppOwnershipTicketExtendedData",
        TICKET_EXT_DATA_DETOUR,
        0
    );
    if !crate::capability::is_ready(crate::capability::Capability::TicketOverrides) {
        // SAFETY: forwards Steam's untouched ticket arguments.
        return unsafe {
            original(
                this,
                app_id,
                p_ticket,
                ticket_buf_size,
                pi_app_id,
                pi_steam_id,
                pi_signature,
                pcb_signature,
            )
        };
    }
    let runtime = runtime_snapshot();
    let authority = vapor_forge_features::apps::classify_app(&runtime.config, AppId(app_id));
    if authority.requires_injected_ownership() {
        return provide_local_ticket(
            this,
            app_id,
            p_ticket,
            ticket_buf_size,
            pi_app_id,
            pi_steam_id,
            pi_signature,
            pcb_signature,
            &runtime,
        );
    }

    let result = // SAFETY: the typed Steam function and arguments satisfy the active FFI callback contract.
unsafe { original(
        this,
        app_id,
        p_ticket,
        ticket_buf_size,
        pi_app_id,
        pi_steam_id,
        pi_signature,
        pcb_signature,
    ) };

    // If Steam returned a valid ticket, cache it.
    // Persist decision:
    //   Controlled + delegate → always disk (cross-account)
    //   Controlled + forge   → never disk (re-acquirable)
    //   Uncontrolled (real)  → follows [ticket] cache setting
    if result > 0 && !p_ticket.is_null() {
        let size = result as usize;
        // SAFETY: p_ticket points to a buffer with at least `result` bytes written by Steam.
        let ticket_data = unsafe { std::slice::from_raw_parts(p_ticket, size) }.to_vec();
        let cfg = config();
        let persist = if cfg.is_controlled_app(AppId(app_id)) {
            effective_ticket_mode(&cfg, AppId(app_id)) == vapor_forge_config::TicketMode::Delegate
        } else {
            cfg.ticket.cache == vapor_forge_config::TicketCacheMode::Disk
        };
        TICKET_CACHE.store_app_ticket(AppId(app_id), ticket_data, persist);
        return result;
    }

    result
}

#[allow(clippy::too_many_arguments)] // Mirrors Steam's FFI output parameters.
fn provide_local_ticket(
    this: *mut c_void,
    app_id: u32,
    p_ticket: *mut u8,
    ticket_buf_size: u32,
    pi_app_id: *mut u32,
    pi_steam_id: *mut u32,
    pi_signature: *mut u32,
    pcb_signature: *mut u32,
    runtime: &super::install::RuntimeSnapshot,
) -> u32 {
    let cfg = &runtime.config;
    let ticket_mode = effective_ticket_mode(cfg, AppId(app_id));
    let ss = &runtime.script_state;

    // Delegate mode: while inside the initial request window, prefer the
    // cached ticket (from a previous owner session) over forging so the
    // ticket's embedded SteamID matches an account that actually owns the
    // app. Once the window closes, fall through to the normal forge path
    // and stop spoofing GetSteamID.
    if ticket_mode == vapor_forge_config::TicketMode::Delegate {
        if vapor_forge_features::ticket::in_delegate_window(AppId(app_id)) {
            if let Some(ticket) = TICKET_CACHE.get_app_ticket(AppId(app_id), &ss.app_tickets) {
                if let Some(steamid) = extract_steamid_from_ticket(&ticket) {
                    vapor_forge_features::ticket::set_delegate_steamid(AppId(app_id), steamid);
                }
                let Some(layout) = cached_ticket_layout(&ticket) else {
                    return 0;
                };
                return // SAFETY: the typed Steam function and arguments satisfy the active FFI callback contract.
unsafe { copy_ticket_to_buffer(
                    &ticket,
                    &layout,
                    p_ticket,
                    ticket_buf_size,
                    pi_app_id,
                    pi_steam_id,
                    pi_signature,
                    pcb_signature,
                    app_id,
                    "delegate-cached",
                ) };
            }
            // No cached ticket available yet, fall through to forge below.
            debug!(
                app_id,
                "ticket: delegate window active but no cached ticket, forging"
            );
        } else {
            // Window closed: stop overriding GetSteamID so the rest of the
            // game session runs under the real user (matches OpenSteamTool's
            // DenuvoAuth `IsAuthorizedPipe` returning false past the window).
            vapor_forge_features::ticket::clear_delegate_steamid(AppId(app_id));
        }
    }

    // A delegate app's cache holds the owner's tickets, which no longer match
    // GetSteamID once the window closes, so it forges instead.
    let cached = if ticket_mode == vapor_forge_config::TicketMode::Delegate {
        None
    } else {
        TICKET_CACHE.get_app_ticket(AppId(app_id), &ss.app_tickets)
    };
    if let Some(ticket) = cached {
        let Some(layout) = cached_ticket_layout(&ticket) else {
            return 0;
        };
        return // SAFETY: the typed Steam function and arguments satisfy the active FFI callback contract.
unsafe { copy_ticket_to_buffer(
            &ticket,
            &layout,
            p_ticket,
            ticket_buf_size,
            pi_app_id,
            pi_steam_id,
            pi_signature,
            pcb_signature,
            app_id,
            "cached",
        ) };
    }

    // Forge from the source app's ticket. The forged ticket embeds the source
    // ticket's SteamID (usually the current user's, since the source app is owned by
    // whoever's logged in), so `GetSteamID` returning the real SteamID already
    // matches. Don't stamp `delegate_steamid` here — OpenSteamTool's
    // `IsAuthorizedPipe` is false past the DenuvoAuth window and its
    // GetSteamID handler falls through to the original.
    let forged = CUser::from_ticket_ext_data(this).and_then(|user| try_forge_ticket(user, app_id));
    if let Some(forged) = forged {
        let layout = TicketLayout {
            reported_size: forged.total_size,
            app_id_offset: forged.app_id_offset,
            steam_id_offset: forged.steam_id_offset,
            signature_offset: forged.signature_offset,
            signature_size: forged.signature_size,
        };
        return // SAFETY: the typed Steam function and arguments satisfy the active FFI callback contract.
unsafe { copy_ticket_to_buffer(
            &forged.data,
            &layout,
            p_ticket,
            ticket_buf_size,
            pi_app_id,
            pi_steam_id,
            pi_signature,
            pcb_signature,
            app_id,
            "forged",
        ) };
    }

    debug!(
        app_id,
        "ticket: no ticket available (no cache, no source for forge)"
    );
    0
}

/// Extract the individual SteamID embedded in a raw ownership ticket, using
/// the standard `TICKET_STEAMID_OFFSET` (byte 8, little-endian u64). Returns
/// `None` if the ticket is too short or does not hold a valid individual
/// SteamID64.
pub(crate) fn extract_steamid_from_ticket(ticket: &[u8]) -> Option<u64> {
    const STEAMID_OFFSET: usize = 8;
    let end = STEAMID_OFFSET.checked_add(8)?;
    let bytes: [u8; 8] = ticket.get(STEAMID_OFFSET..end)?.try_into().ok()?;
    let steam_id = u64::from_le_bytes(bytes);
    vapor_forge_features::identity::is_valid_individual_steam_id(steam_id).then_some(steam_id)
}

pub(crate) struct TicketLayout {
    pub reported_size: u32,
    pub app_id_offset: u32,
    pub steam_id_offset: u32,
    pub signature_offset: u32,
    pub signature_size: u32,
}

const SIGNATURE_SIZE_BYTES: u32 = 128;
const STEAM_ID_OFFSET: u32 = 8;
const APP_ID_OFFSET: u32 = 16;

/// Layout for a raw AppOwnershipTicket returned to us by Steam. Real Steam
/// tickets carry the signature offset as a little-endian u32 in the first four
/// bytes (SignedSize field); appId sits at the fixed header offset 16.
pub(crate) fn cached_ticket_layout(ticket: &[u8]) -> Option<TicketLayout> {
    let physical = u32::try_from(ticket.len()).ok()?;
    let header: [u8; 4] = ticket.get(..4)?.try_into().ok()?;
    let signature_offset = u32::from_le_bytes(header);
    if signature_offset.checked_add(SIGNATURE_SIZE_BYTES)? > physical {
        return None;
    }
    if APP_ID_OFFSET.checked_add(4)? > signature_offset {
        return None;
    }
    Some(TicketLayout {
        reported_size: physical,
        app_id_offset: APP_ID_OFFSET,
        steam_id_offset: STEAM_ID_OFFSET,
        signature_offset,
        signature_size: SIGNATURE_SIZE_BYTES,
    })
}

/// Copy ticket data into the output buffer, populate the offset pointers and
/// return the value Steam should see as the ticket size. Note that
/// `layout.reported_size` may be smaller than `ticket.len()` — the forge path
/// deliberately reports a size that excludes the extra appId inserted before
/// the signature, so the DRM's signature-coverage calculation lines up with
/// the source ticket's original signed span.
#[allow(clippy::too_many_arguments)] // Mirrors Steam's FFI output parameters.
/// # Safety
/// Every non-null output pointer must be valid and writable for its documented
/// value, and `p_ticket` must cover `buf_size` bytes.
pub(crate) unsafe fn copy_ticket_to_buffer(
    ticket: &[u8],
    layout: &TicketLayout,
    p_ticket: *mut u8,
    buf_size: u32,
    pi_app_id: *mut u32,
    pi_steam_id: *mut u32,
    pi_signature: *mut u32,
    pcb_signature: *mut u32,
    app_id: u32,
    source: &str,
) -> u32 {
    const STEAM_ID_END: usize = 16;
    let minimum_size = SIGNATURE_SIZE_BYTES as usize + 4;
    if p_ticket.is_null()
        || ticket.len() < minimum_size.max(STEAM_ID_END)
        || ticket.len() > buf_size as usize
    {
        return 0;
    }

    // SAFETY: p_ticket is a valid buffer of buf_size bytes, provided by Steam's caller.
    unsafe {
        std::ptr::copy_nonoverlapping(ticket.as_ptr(), p_ticket, ticket.len());
    }

    if !pi_app_id.is_null() {
        // SAFETY: pi_app_id is a valid pointer from Steam's caller.
        unsafe { *pi_app_id = layout.app_id_offset };
    }
    if !pi_steam_id.is_null() {
        // SAFETY: pi_steam_id is a valid pointer from Steam's caller.
        unsafe { *pi_steam_id = layout.steam_id_offset };
    }
    if !pi_signature.is_null() {
        // SAFETY: pi_signature is a valid pointer from Steam's caller.
        unsafe { *pi_signature = layout.signature_offset };
    }
    if !pcb_signature.is_null() {
        // SAFETY: pcb_signature is a valid pointer from Steam's caller.
        unsafe { *pcb_signature = layout.signature_size };
    }

    info!(
        app_id,
        physical = ticket.len(),
        reported = layout.reported_size,
        source,
        "ticket: provided to Steam"
    );
    layout.reported_size
}

/// Try to forge a ticket for `target_app_id` from the source app's ticket.
fn try_forge_ticket(
    user: CUser,
    target_app_id: u32,
) -> Option<vapor_forge_features::ticket::forge::ForgedTicket> {
    use vapor_forge_features::ticket::forge;

    let Some(source_data) = source_ticket(user) else {
        warn!(
            source_app_id = forge::SOURCE_APP_ID,
            "ticket: failed to acquire source ticket"
        );
        request_source_ticket(user);
        return None;
    };
    let forged = forge::forge_from_source(&source_data, target_app_id);
    if forged.is_some() {
        info!(target_app_id, "ticket: derived from source ticket");
    }
    forged
}

/// Return the forge source ticket, reading Steam's ticket cache until it
/// holds one.
fn source_ticket(user: CUser) -> Option<Vec<u8>> {
    if let Some(ticket) = SOURCE_TICKET
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
    {
        return Some(ticket);
    }
    let ticket = acquire_source_ticket(user)?;
    *SOURCE_TICKET.lock().unwrap_or_else(|e| e.into_inner()) = Some(ticket.clone());
    Some(ticket)
}

/// Ask Steam to fetch the source app's ticket. Steam does not always cache it on
/// its own, and `GetAppOwnershipTicketExtendedData` only reads the cache.
fn request_source_ticket(user: CUser) {
    // SAFETY: UPDATE_TICKET_DETOUR is set before the hook is enabled.
    let Some(original) = (unsafe {
        vapor_forge_hook_engine::original::original_detour(
            "BUpdateAppOwnershipTicket",
            std::ptr::addr_of!(UPDATE_TICKET_DETOUR),
        )
    }) else {
        return;
    };
    let Some(this) = user.update_ticket_this() else {
        return;
    };
    // SAFETY: `this` is the receiver BUpdateAppOwnershipTicket takes.
    let requested = unsafe {
        original(
            this,
            vapor_forge_features::ticket::forge::SOURCE_APP_ID,
            false,
        )
    };
    info!(
        source_app_id = vapor_forge_features::ticket::forge::SOURCE_APP_ID,
        requested, "ticket: requested source ticket"
    );
}

/// Acquire the source app's ticket by calling the original function directly.
fn acquire_source_ticket(user: CUser) -> Option<Vec<u8>> {
    const BUF_SIZE: u32 = 4096;
    let mut buf = vec![0u8; BUF_SIZE as usize];
    let mut app_id_off: u32 = 0;
    let mut steam_id_off: u32 = 0;
    let mut sig_off: u32 = 0;
    let mut sig_size: u32 = 0;

    // SAFETY: TICKET_EXT_DATA_DETOUR is set before the hook is enabled.
    let original = unsafe {
        vapor_forge_hook_engine::original::original_detour(
            "GetAppOwnershipTicketExtendedData",
            std::ptr::addr_of!(TICKET_EXT_DATA_DETOUR),
        )
    }?;
    let this = user.ticket_ext_data_this()?;
    // SAFETY: the trampoline holds the original function's relocated prologue.
    let size = unsafe {
        original(
            this,
            vapor_forge_features::ticket::forge::SOURCE_APP_ID,
            buf.as_mut_ptr(),
            BUF_SIZE,
            &mut app_id_off,
            &mut steam_id_off,
            &mut sig_off,
            &mut sig_size,
        )
    };

    if size == 0 {
        return None;
    }

    buf.truncate(size as usize);
    info!(
        source_app_id = vapor_forge_features::ticket::forge::SOURCE_APP_ID,
        size, "ticket: acquired source ticket"
    );
    Some(buf)
}

// ---------------------------------------------------------------------------
// Hook replacement functions: BUpdateAppOwnershipTicket
// ---------------------------------------------------------------------------

// Third arg is Steam's `bOnlyUpdateIfStale`: when true, skip the network
// round-trip if a fresh-enough ticket is already cached.
pub(crate) unsafe extern "C" fn hk_update_ticket(
    this: *mut c_void,
    app_id: u32,
    only_update_if_stale: bool,
) -> bool {
    let original = detour_or_return!("BUpdateAppOwnershipTicket", UPDATE_TICKET_DETOUR, false);
    if !crate::capability::is_ready(crate::capability::Capability::TicketOverrides) {
        // SAFETY: forwards Steam's untouched ticket update request.
        return unsafe { original(this, app_id, only_update_if_stale) };
    }
    // Always forward to the trampoline so Steam's internal ticket cache and
    // the forge source ticket both stay warm. For controlled apps that
    // don't have a cached ticket yet, clear `bOnlyUpdateIfStale` so the
    // trampoline actually re-fetches instead of no-oping.
    let cfg = config();
    let controlled =
        vapor_forge_features::apps::classify_app(&cfg, AppId(app_id)).requires_injected_ownership();
    if let Some(user) = CUser::from_update_ticket(this).filter(|_| controlled) {
        if source_ticket(user).is_none() {
            request_source_ticket(user);
        }
    }
    let only_update_if_stale = if controlled && !TICKET_CACHE.has_app_ticket(AppId(app_id)) {
        debug!(
            app_id,
            "ticket: BUpdateAppOwnershipTicket forcing full refresh for uncached controlled app"
        );
        false
    } else {
        only_update_if_stale
    };

    let result = // SAFETY: the typed Steam function and arguments satisfy the active FFI callback contract.
unsafe { original(this, app_id, only_update_if_stale) };
    if controlled {
        // Real update will report failure for apps we don't own; force success
        // upward so the game side keeps making progress.
        debug!(
            app_id,
            result, "ticket: BUpdateAppOwnershipTicket forwarded for controlled app"
        );
        true
    } else {
        result
    }
}

// ---------------------------------------------------------------------------
// Hook replacement functions: IsUserSubscribedAppInTicket
// ---------------------------------------------------------------------------

#[cfg(target_pointer_width = "32")]
pub(crate) unsafe extern "C" fn hk_is_subscribed_in_ticket(
    this: *mut c_void,
    steam_id_low: u32,
    steam_id_high: u32,
    game_id_ptr: *const u64,
    app_id: u32,
) -> i32 {
    let original = detour_or_return!(
        "IsUserSubscribedAppInTicket",
        IS_SUBSCRIBED_IN_TICKET_DETOUR,
        0
    );
    if !crate::capability::is_ready(crate::capability::Capability::TicketOverrides) {
        // SAFETY: forwards Steam's untouched subscription query.
        return unsafe { original(this, steam_id_low, steam_id_high, game_id_ptr, app_id) };
    }
    if is_controlled_unowned_ticket_app(app_id) {
        debug!(app_id, "ticket: IsUserSubscribedAppInTicket resolved");
        return USER_HAS_LICENSE_FOR_APP_RESULT_HAS_LICENSE;
    }

    // SAFETY: the typed original and unchanged callback arguments satisfy the
    // validated 32-bit subscription ABI.
    unsafe { original(this, steam_id_low, steam_id_high, game_id_ptr, app_id) }
}

#[cfg(target_pointer_width = "64")]
pub(crate) unsafe extern "C" fn hk_is_subscribed_in_ticket(
    this: *mut c_void,
    steam_id: u64,
    game_id_ptr: *const u64,
    app_id: u32,
) -> i32 {
    let original = detour_or_return!(
        "IsUserSubscribedAppInTicket",
        IS_SUBSCRIBED_IN_TICKET_DETOUR,
        0
    );
    if !crate::capability::is_ready(crate::capability::Capability::TicketOverrides) {
        // SAFETY: forwards Steam's untouched subscription query.
        return unsafe { original(this, steam_id, game_id_ptr, app_id) };
    }
    if is_controlled_unowned_ticket_app(app_id) {
        debug!(app_id, "ticket: IsUserSubscribedAppInTicket resolved");
        return USER_HAS_LICENSE_FOR_APP_RESULT_HAS_LICENSE;
    }

    /* SAFETY: the typed Steam function and arguments satisfy the active FFI callback contract. */
    unsafe { original(this, steam_id, game_id_ptr, app_id) }
}

fn is_controlled_unowned_ticket_app(app_id: u32) -> bool {
    let cfg = config();
    vapor_forge_features::apps::classify_app(&cfg, AppId(app_id)).requires_injected_ownership()
}

#[cfg(test)]
mod tests {
    use super::{cached_ticket_layout, copy_ticket_to_buffer, set_receivers, CUser};

    #[test]
    fn ticket_functions_get_their_own_receiver() {
        // GetAppOwnershipTicketExtendedData takes the IClientUser subobject,
        // BUpdateAppOwnershipTicket the CUser behind a thunk.
        set_receivers(0x1f90, 0);
        let cuser = 0x10_0000usize as *mut core::ffi::c_void;
        let subobject = cuser.wrapping_byte_add(0x1f90);
        let user = CUser::from_ticket_ext_data(subobject).unwrap();
        assert_eq!(user.update_ticket_this(), Some(cuser));
        assert_eq!(user.ticket_ext_data_this(), Some(subobject));
        let user = CUser::from_update_ticket(cuser).unwrap();
        assert_eq!(user.ticket_ext_data_this(), Some(subobject));
    }

    /// Build a plausible AppOwnershipTicket: 256-byte payload whose first four
    /// bytes carry the signature offset (128 = payload starts at 0, signature
    /// spans bytes 128..256).
    fn synthetic_ticket(size: usize, signature_offset: u32) -> Vec<u8> {
        let mut ticket = vec![0xAA; size];
        ticket[..4].copy_from_slice(&signature_offset.to_le_bytes());
        ticket
    }

    #[test]
    fn copy_ticket_rejects_short_ticket() {
        let ticket = vec![0xAA; 64];
        let layout = cached_ticket_layout(&synthetic_ticket(256, 128)).expect("layout");
        let mut output = vec![0u8; 256];
        assert_eq!(
            // SAFETY: output is a live writable Vec allocation and all optional
            // output pointers are null.
            unsafe {
                copy_ticket_to_buffer(
                    &ticket,
                    &layout,
                    output.as_mut_ptr(),
                    output.len() as u32,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    480,
                    "test",
                )
            },
            0
        );
    }

    #[test]
    fn copy_ticket_rejects_truncation_and_reports_valid_offsets() {
        let ticket = synthetic_ticket(256, 128);
        let layout = cached_ticket_layout(&ticket).expect("layout");
        let mut short_output = vec![0u8; 128];
        assert_eq!(
            // SAFETY: short_output is a live writable Vec allocation and all
            // optional output pointers are null.
            unsafe {
                copy_ticket_to_buffer(
                    &ticket,
                    &layout,
                    short_output.as_mut_ptr(),
                    short_output.len() as u32,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    480,
                    "test",
                )
            },
            0
        );

        let mut output = vec![0u8; ticket.len()];
        let (mut app, mut steam, mut signature, mut signature_size) = (0, 0, 0, 0);
        assert_eq!(
            // SAFETY: output and every scalar output pointer remain live and
            // writable for the duration of this call.
            unsafe {
                copy_ticket_to_buffer(
                    &ticket,
                    &layout,
                    output.as_mut_ptr(),
                    output.len() as u32,
                    &mut app,
                    &mut steam,
                    &mut signature,
                    &mut signature_size,
                    480,
                    "test",
                )
            },
            ticket.len() as u32
        );
        assert_eq!((app, steam, signature, signature_size), (16, 8, 128, 128));
        assert_eq!(output, ticket);
    }

    #[test]
    fn cached_layout_rejects_invalid_header() {
        assert!(cached_ticket_layout(&vec![0xAA; 256]).is_none());
    }

    #[test]
    fn extract_steamid_accepts_individual_and_rejects_invalid_values() {
        assert_eq!(super::extract_steamid_from_ticket(&[0u8; 15]), None);

        let mut ticket = vec![0u8; 32];
        assert_eq!(super::extract_steamid_from_ticket(&ticket), None);

        // Clan account type in the public universe.
        ticket[8..16].copy_from_slice(&103582791429521412u64.to_le_bytes());
        assert_eq!(super::extract_steamid_from_ticket(&ticket), None);

        let individual = 76561197960285355u64;
        ticket[8..16].copy_from_slice(&individual.to_le_bytes());
        assert_eq!(
            super::extract_steamid_from_ticket(&ticket),
            Some(individual)
        );
    }
}
