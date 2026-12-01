use std::collections::VecDeque;
use std::ffi::c_void;
use std::sync::Mutex;

use tracing::info;
use vapor_forge_features::inject_wake::InjectionSource;
use vapor_forge_features::{achievements, request_code, rich_presence};
use vapor_forge_packet_capture::{PacketChange, PacketDirection};
use vapor_forge_steam_native_abi::cnet_packet;

use super::router::{
    cloud_rpc_queue, prepare_recv_post_action, process_recv_frame, RecvFrameDecision,
    LOCAL_RESPONSES, PENDING,
};

/// Route one source's completed responses to the native injection dispatch. The
/// injection router calls this from the source's own completion point.
pub(crate) fn wake_source(source: InjectionSource) {
    match source {
        InjectionSource::Manifest => drain_manifest(),
        InjectionSource::Cloud => {
            drain_cloud();
            crate::ui::toast_bridge::request_pump();
        }
        InjectionSource::Achievements => drain_achievements(),
        InjectionSource::RichPresence => drain_rich_presence(),
    }
}

fn drain_manifest() {
    for entry in PENDING.drain_completed() {
        let response = request_code::build_response_packet(
            &entry.req_hdr_bytes,
            entry.job_id,
            entry.gid,
            entry.code,
        );
        info!(
            gid = entry.gid,
            job_id = entry.job_id,
            code = entry.code,
            "netpacket: queuing manifest response"
        );
        capture_injected(&response);
        crate::client::network::enqueue_injection_for_generation(
            response,
            entry.response_generation,
        );
    }
}

fn drain_cloud() {
    let Some(queue) = cloud_rpc_queue() else {
        return;
    };
    for response in queue.drain_completed() {
        // Cumulus upload responses contain bearer credentials and are not captured.
        crate::client::network::enqueue_cloud_injection(response);
    }
}

/// Drain locally-answered responses (privacy fallbacks, StoreStats, ownership
/// tickets). Called directly from `queue_local_response` (already in-crate).
pub(crate) fn drain_local() {
    for response in std::mem::take(&mut *LOCAL_RESPONSES.lock().unwrap()) {
        capture_injected(&response.packet);
        crate::client::network::enqueue_injection_for_generation(
            response.packet,
            response.generation,
        );
    }
}

fn drain_achievements() {
    for response in achievements::drain_offline_responses() {
        capture_injected(&response.packet);
        crate::client::network::enqueue_injection_for_generation(
            response.packet,
            response.generation,
        );
    }
}

fn drain_rich_presence() {
    if rich_presence::tracked_app().0 == 0 || !rich_presence::has_inject_pending() {
        return;
    }
    if rich_presence::take_inject_pending() {
        let app = rich_presence::tracked_app();
        match rich_presence::build_inject_packet(app) {
            Some(response) => {
                info!(app = app.0, "netpacket: queuing manufactured PersonaState");
                capture_injected(&response);
                crate::client::network::enqueue_injection(response);
            }
            // Re-arm without poking; the next real trigger retries.
            None => rich_presence::mark_inject_pending(),
        }
    }
}

fn capture_injected(response: &[u8]) {
    crate::packet_capture::capture(
        PacketDirection::Recv,
        response,
        PacketChange::Injected,
        None,
    );
}

pub(crate) fn queue_playtime_notification(
    packet: Vec<u8>,
    context: crate::client::playtime_downlink::RuntimeKey,
) {
    capture_injected(&packet);
    crate::client::network::enqueue_playtime_injection(packet, context);
}

/// Read and optionally rewrite an incoming packet before Steam processes it.
///
/// The returned guard owns replacement bytes and restores the original packet
/// fields when synchronous RecvPkt dispatch returns.
///
/// # Safety
/// `packet` must be null or a valid `CNetPacket` pointer of the build `layout`
/// was read from, and the guard must be dropped before the packet can be
/// released.
pub(crate) unsafe fn prepare_recv_packet(
    packet: *mut c_void,
    layout: cnet_packet::Layout,
) -> PreparedRecvPacket {
    if packet.is_null() {
        return PreparedRecvPacket::pass();
    }
    // SAFETY: packet is the non-null CNetPacket supplied by Steam.
    let p_data = unsafe { layout.data_slot(packet) };
    // SAFETY: packet is the same validated CNetPacket.
    let p_size = unsafe { layout.size_slot(packet) };
    // SAFETY: both slots point into the live CNetPacket.
    let data = unsafe { *p_data };
    // SAFETY: both slots point into the live CNetPacket.
    let size = unsafe { *p_size };
    if data.is_null() || size == 0 {
        return PreparedRecvPacket::pass();
    }

    // SAFETY: Steam's packet supplies a non-null data pointer and byte size.
    let bytes = unsafe { std::slice::from_raw_parts(data, size as usize) };
    let post_dispatch = RecvPostDispatch(prepare_recv_post_action(bytes));
    let decision = match process_recv_frame(bytes) {
        RecvFrameDecision::Pass => PreparedRecvDecision::Pass,
        RecvFrameDecision::Drop => PreparedRecvDecision::Drop,
        RecvFrameDecision::Rewrite(replacement) => {
            // SAFETY: caller guarantees packet remains live for the guard lifetime.
            PreparedRecvDecision::Rewrite(unsafe {
                PacketSwapGuard::new(packet, layout, replacement, SwapEnd::Restore)
            })
        }
        RecvFrameDecision::RewriteKept(replacement) => {
            // SAFETY: caller guarantees packet remains live for the guard lifetime.
            PreparedRecvDecision::Rewrite(unsafe {
                PacketSwapGuard::new(packet, layout, replacement, SwapEnd::Keep)
            })
        }
    };
    PreparedRecvPacket {
        decision,
        post_dispatch,
    }
}

pub(crate) struct PreparedRecvPacket {
    pub(crate) decision: PreparedRecvDecision,
    pub(crate) post_dispatch: RecvPostDispatch,
}

impl PreparedRecvPacket {
    fn pass() -> Self {
        Self {
            decision: PreparedRecvDecision::Pass,
            post_dispatch: RecvPostDispatch(None),
        }
    }
}

pub(crate) enum PreparedRecvDecision {
    Pass,
    Drop,
    Rewrite(PacketSwapGuard),
}

pub(crate) struct RecvPostDispatch(Option<super::router::RecvPostAction>);

impl RecvPostDispatch {
    pub(crate) fn complete(self) {
        if let Some(action) = self.0 {
            super::router::complete_recv_post_action(action);
        }
    }
}

/// What a [`PacketSwapGuard`] does when the dispatch it covers returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SwapEnd {
    /// Put Steam's original bytes back.
    Restore,
    /// Leave the replacement in place and keep its buffer alive in
    /// [`KEPT_REPLACEMENTS`]. Steam frees a packet through its owned-data
    /// field, not the data view, so the view may keep pointing at it.
    Keep,
}

/// Replacement buffers left in place by [`SwapEnd::Keep`]. Steam releases a
/// held packet well before this many later kept rewrites arrive.
const KEPT_REPLACEMENT_LIMIT: usize = 64;
static KEPT_REPLACEMENTS: Mutex<VecDeque<Box<[u8]>>> = Mutex::new(VecDeque::new());

pub(crate) struct PacketSwapGuard {
    p_data: *mut *mut u8,
    p_size: *mut u32,
    orig_data: *mut u8,
    orig_size: u32,
    end: SwapEnd,
    response: Option<Box<[u8]>>,
}

impl PacketSwapGuard {
    /// # Safety
    /// `packet` must be a valid `CNetPacket` pointer of the build `layout` was
    /// read from.
    unsafe fn new(
        packet: *mut c_void,
        layout: cnet_packet::Layout,
        response: Vec<u8>,
        end: SwapEnd,
    ) -> Self {
        // SAFETY: caller guarantees packet is a valid CNetPacket.
        let p_data = unsafe { layout.data_slot(packet) };
        // SAFETY: caller guarantees packet is a valid CNetPacket.
        let p_size = unsafe { layout.size_slot(packet) };
        // SAFETY: both slots point into the live packet.
        let orig_data = unsafe { *p_data };
        // SAFETY: both slots point into the live packet.
        let orig_size = unsafe { *p_size };

        let mut response = response.into_boxed_slice();
        // SAFETY: both slots point into the live packet and response stays owned.
        unsafe {
            *p_data = response.as_mut_ptr();
            *p_size = response.len() as u32;
        }
        Self {
            p_data,
            p_size,
            orig_data,
            orig_size,
            end,
            response: Some(response),
        }
    }
}

impl Drop for PacketSwapGuard {
    fn drop(&mut self) {
        match self.end {
            SwapEnd::Restore => {
                // SAFETY: the guard cannot outlive the packet callback that created it.
                unsafe {
                    *self.p_data = self.orig_data;
                    *self.p_size = self.orig_size;
                }
            }
            SwapEnd::Keep => {
                if let Some(response) = self.response.take() {
                    let mut kept = KEPT_REPLACEMENTS
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if kept.len() == KEPT_REPLACEMENT_LIMIT {
                        kept.pop_front();
                    }
                    kept.push_back(response);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_swap_guard_restores_steam_fields() {
        let mut packet_storage = [0usize; 8];
        let packet = packet_storage.as_mut_ptr().cast::<c_void>();
        let pointer = std::mem::size_of::<usize>();
        // Offsets away from the start, as some builds place them.
        let layout = cnet_packet::Layout::new(0, 2 * pointer, 3 * pointer, 4 * pointer).unwrap();
        let mut original = [1u8, 2, 3];
        // SAFETY: packet_storage is aligned and spans every slot of the layout.
        unsafe { layout.set_data(packet, original.as_mut_ptr(), original.len() as u32) };

        {
            // SAFETY: packet_storage remains live until the guard is dropped.
            let _guard =
                unsafe { PacketSwapGuard::new(packet, layout, vec![9, 8], SwapEnd::Restore) };
            // SAFETY: packet points to the same live test storage.
            let data = unsafe { *layout.data_slot(packet) };
            // SAFETY: packet points to the same live test storage.
            let size = unsafe { *layout.size_slot(packet) };
            assert_eq!(size, 2);
            // SAFETY: the guard owns two initialized replacement bytes.
            assert_eq!(unsafe { std::slice::from_raw_parts(data, 2) }, [9, 8]);
        }

        assert_eq!(
            // SAFETY: packet points to the same live test storage.
            unsafe { *layout.data_slot(packet) },
            original.as_mut_ptr()
        );
        // SAFETY: packet points to the same live test storage.
        assert_eq!(unsafe { *layout.size_slot(packet) }, 3);
        // Nothing outside the layout's slots was written.
        assert_eq!(packet_storage[1], 0);
    }

    #[test]
    fn packet_swap_guard_can_keep_the_replacement() {
        let mut packet_storage = [0usize; 8];
        let packet = packet_storage.as_mut_ptr().cast::<c_void>();
        let pointer = std::mem::size_of::<usize>();
        let layout = cnet_packet::Layout::new(0, 2 * pointer, 3 * pointer, 4 * pointer).unwrap();
        let mut original = [1u8, 2, 3];
        // SAFETY: packet_storage is aligned and spans every slot of the layout.
        unsafe { layout.set_data(packet, original.as_mut_ptr(), original.len() as u32) };

        // SAFETY: packet_storage remains live until the guard is dropped.
        drop(unsafe { PacketSwapGuard::new(packet, layout, vec![9, 8], SwapEnd::Keep) });

        // SAFETY: packet points to the same live test storage.
        let data = unsafe { *layout.data_slot(packet) };
        // SAFETY: packet points to the same live test storage.
        assert_eq!(unsafe { *layout.size_slot(packet) }, 2);
        // SAFETY: the kept replacement stays alive in KEPT_REPLACEMENTS.
        assert_eq!(unsafe { std::slice::from_raw_parts(data, 2) }, [9, 8]);
        assert!(KEPT_REPLACEMENTS
            .lock()
            .unwrap()
            .iter()
            .any(|kept| kept.as_ptr() == data.cast_const()));
    }
}
