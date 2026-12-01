use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

use tracing::{debug, info, warn};
use vapor_forge_config::AppId;

/// Thread-safe ticket cache.
///
/// - Forge source tickets: always memory-only.
/// - Delegate captured tickets: always persisted to disk.
/// - Other tickets: controlled by `persist` flag at store time.
pub struct TicketCache {
    cache_dir: Option<PathBuf>,
    app_tickets: Mutex<HashMap<AppId, Vec<u8>>>,
    enc_tickets: Mutex<HashMap<AppId, Vec<u8>>>,
}

impl TicketCache {
    pub fn new(cache_dir: Option<PathBuf>) -> Self {
        Self {
            cache_dir,
            app_tickets: Mutex::new(HashMap::new()),
            enc_tickets: Mutex::new(HashMap::new()),
        }
    }

    /// Whether we already have an app ticket cached (memory or disk).
    pub fn has_app_ticket(&self, app_id: AppId) -> bool {
        if self
            .app_tickets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&app_id)
        {
            return true;
        }
        self.load_from_disk(app_id, "ticket").is_some()
    }

    /// Get an app ticket. Priority: Lua-provided → memory cache → disk cache.
    pub fn get_app_ticket(
        &self,
        app_id: AppId,
        lua_tickets: &HashMap<AppId, Vec<u8>>,
    ) -> Option<Vec<u8>> {
        if let Some(t) = lua_tickets.get(&app_id) {
            debug!(app_id = app_id.0, "ticket: using Lua-provided app ticket");
            return Some(t.clone());
        }
        if let Some(t) = self
            .app_tickets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&app_id)
        {
            debug!(app_id = app_id.0, "ticket: using cached app ticket");
            return Some(t.clone());
        }
        if let Some(t) = self.load_from_disk(app_id, "ticket") {
            debug!(app_id = app_id.0, "ticket: loaded app ticket from disk");
            self.app_tickets
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(app_id, t.clone());
            return Some(t);
        }
        None
    }

    /// Get an encrypted app ticket. Priority: Lua-provided → memory cache → disk cache.
    pub fn get_enc_ticket(
        &self,
        app_id: AppId,
        lua_tickets: &HashMap<AppId, Vec<u8>>,
    ) -> Option<Vec<u8>> {
        if let Some(t) = lua_tickets.get(&app_id) {
            debug!(
                app_id = app_id.0,
                "ticket: using Lua-provided encrypted ticket"
            );
            return Some(t.clone());
        }
        if let Some(t) = self
            .enc_tickets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&app_id)
        {
            debug!(app_id = app_id.0, "ticket: using cached encrypted ticket");
            return Some(t.clone());
        }
        if let Some(t) = self.load_from_disk(app_id, "enc_ticket") {
            debug!(
                app_id = app_id.0,
                "ticket: loaded encrypted ticket from disk"
            );
            self.enc_tickets
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(app_id, t.clone());
            return Some(t);
        }
        None
    }

    /// Cache a ticket. `persist` = true writes to disk (for delegate tickets
    /// that must survive across account sessions).
    pub fn store_app_ticket(&self, app_id: AppId, data: Vec<u8>, persist: bool) {
        info!(
            app_id = app_id.0,
            size = data.len(),
            persist,
            "ticket: caching app ticket"
        );
        if persist {
            self.save_to_disk(app_id, "ticket", &data);
        }
        self.app_tickets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(app_id, data);
    }

    /// Cache an encrypted ticket. `persist` = true writes to disk.
    pub fn store_enc_ticket(&self, app_id: AppId, data: Vec<u8>, persist: bool) {
        info!(
            app_id = app_id.0,
            size = data.len(),
            persist,
            "ticket: caching encrypted ticket"
        );
        if persist {
            self.save_to_disk(app_id, "enc_ticket", &data);
        }
        self.enc_tickets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(app_id, data);
    }

    fn load_from_disk(&self, app_id: AppId, prefix: &str) -> Option<Vec<u8>> {
        let dir = self.cache_dir.as_ref()?;
        let path = dir.join(format!("{}_{}.bin", prefix, app_id.0));
        std::fs::read(&path).ok()
    }

    fn save_to_disk(&self, app_id: AppId, prefix: &str, data: &[u8]) {
        let Some(dir) = &self.cache_dir else { return };
        if let Err(error) = create_private_dir(dir) {
            warn!(%error, app_id = app_id.0, "ticket: cache directory setup failed");
            return;
        }
        let path = dir.join(format!("{}_{}.bin", prefix, app_id.0));
        if let Err(error) = write_private_file(&path, data) {
            warn!(%error, app_id = app_id.0, "ticket: disk cache write failed");
        }
    }
}

fn create_private_dir(path: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_private_file(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(data)
}

// ---------------------------------------------------------------------------
// Delegate mode: serve a cached ticket (from a previous owner session) during
// an initial request window, then switch to derived mode.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Auto-delegate: runtime-detected Denuvo apps
// ---------------------------------------------------------------------------

use std::collections::HashSet;

static AUTO_DELEGATE_APPS: Mutex<Option<HashSet<AppId>>> = Mutex::new(None);

/// Mark an app as auto-detected Denuvo. Subsequent `is_auto_delegate`
/// checks will return true for this app. Does not modify config.
pub fn add_auto_delegate(app_id: AppId) {
    let mut guard = AUTO_DELEGATE_APPS.lock().unwrap_or_else(|e| e.into_inner());
    guard.get_or_insert_with(HashSet::new).insert(app_id);
}

/// Check if an app was auto-detected as Denuvo at runtime.
pub fn is_auto_delegate(app_id: AppId) -> bool {
    AUTO_DELEGATE_APPS
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|s| s.contains(&app_id))
}

/// Clear auto-delegate for an app (e.g. on game exit).
pub fn remove_auto_delegate(app_id: AppId) {
    if let Some(set) = AUTO_DELEGATE_APPS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_mut()
    {
        set.remove(&app_id);
    }
}

// ---------------------------------------------------------------------------
// Delegate window
// ---------------------------------------------------------------------------

/// Number of ticket requests per app that get served from cache before we
/// switch over to forging with the current user's SteamID.
const DELEGATE_WINDOW_SIZE: u32 = 2;

/// Per-AppId count of ticket requests seen so far in delegate mode.
static DELEGATE_COUNTS: Mutex<Option<HashMap<AppId, u32>>> = Mutex::new(None);

/// Per-AppId SteamID that GetSteamID reports to that app while its delegate
/// window is active.
static DELEGATE_STEAMIDS: Mutex<Option<HashMap<AppId, u64>>> = Mutex::new(None);

/// Check if we're still in the delegate window for this app.
///
/// Each call counts as one request. Returns true (serve cached ticket) for
/// the first `DELEGATE_WINDOW_SIZE` calls, then false afterwards. Mirrors
/// OpenSteamTool's DenuvoAuth `IsAuthorizedPipe`: the window covers the
/// initial handshakes DRM cares about, then closes — after which
/// `GetSteamID` must stop reporting the borrowed identity so the rest of
/// the Steam session runs under the real user.
pub fn in_delegate_window(app_id: AppId) -> bool {
    let mut guard = DELEGATE_COUNTS.lock().unwrap_or_else(|e| e.into_inner());
    let counts = guard.get_or_insert_with(HashMap::new);
    let count = counts.entry(app_id).or_insert(0);
    *count += 1;
    let in_window = *count <= DELEGATE_WINDOW_SIZE;
    drop(guard);
    if !in_window {
        clear_delegate_steamid(app_id);
    }
    in_window
}

/// Reset the delegate window for an app. Called when the game exits
/// (observed via CMsgClientGamesPlayed no longer listing the app), so a
/// future relaunch gets a fresh delegate window.
pub fn reset_delegate_window(app_id: AppId) {
    if let Some(counts) = DELEGATE_COUNTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_mut()
    {
        counts.remove(&app_id);
    }
    clear_delegate_steamid(app_id);
}

/// Reset delegate windows and identities for apps no longer running.
pub fn reset_stopped_delegate_windows(now_playing: &[AppId]) {
    if let Some(counts) = DELEGATE_COUNTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_mut()
    {
        counts.retain(|app_id, _| now_playing.contains(app_id));
    }
    if let Some(ids) = DELEGATE_STEAMIDS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_mut()
    {
        ids.retain(|app_id, _| now_playing.contains(app_id));
    }
}

/// Set the SteamID that GetSteamID reports to `app_id` while its delegate
/// window is active.
pub fn set_delegate_steamid(app_id: AppId, steamid: u64) {
    DELEGATE_STEAMIDS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert_with(HashMap::new)
        .insert(app_id, steamid);
}

/// Get the delegate SteamID for `app_id` (0 = no delegate active).
pub fn delegate_steamid(app_id: AppId) -> u64 {
    DELEGATE_STEAMIDS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .and_then(|ids| ids.get(&app_id).copied())
        .unwrap_or(0)
}

/// Clear the delegate SteamID for `app_id` (called when its window closes or
/// the game exits).
pub fn clear_delegate_steamid(app_id: AppId) {
    if let Some(ids) = DELEGATE_STEAMIDS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_mut()
    {
        ids.remove(&app_id);
    }
}

/// Ticket forging: create a ticket for a target app from a source app's ticket.
pub mod forge {
    /// The source app whose ticket we clone from: Steamworks Common
    /// Redistributables, which every account owns.
    pub const SOURCE_APP_ID: u32 = 228980;

    /// Offset of the SteamID within a standard ownership ticket.
    const TICKET_STEAMID_OFFSET: usize = 8;

    /// Size of the RSA signature at the end of a ticket.
    const SIGNATURE_SIZE: usize = 128;

    /// A ticket derived from a source ticket for a different appId.
    pub struct ForgedTicket {
        /// The complete derived ticket data.
        pub data: Vec<u8>,
        /// Total ticket size (the data.len() value Steam should see).
        pub total_size: u32,
        /// Byte offset of the appId field within the derived ticket.
        pub app_id_offset: u32,
        /// Byte offset of the SteamID field within the derived ticket.
        pub steam_id_offset: u32,
        /// Byte offset where the signature begins.
        pub signature_offset: u32,
        /// Size of the signature in bytes.
        pub signature_size: u32,
    }

    /// Forge a ticket for `target_app_id` from a source ticket.
    ///
    /// Layout: `[signed_data] [target_app_id le32] [signature]`
    ///
    /// The target appId is inserted between the signed body and the signature.
    /// The reported `total_size` matches the source ticket length (not the
    /// physical buffer length), so the DRM's signature-coverage calculation
    /// still spans only the originally signed bytes.
    pub fn forge_from_source(source_ticket: &[u8], target_app_id: u32) -> Option<ForgedTicket> {
        if source_ticket.len() <= SIGNATURE_SIZE {
            return None;
        }
        let signed_size = source_ticket.len() - SIGNATURE_SIZE;

        let mut data = Vec::with_capacity(source_ticket.len() + 4);
        data.extend_from_slice(&source_ticket[..signed_size]);
        data.extend_from_slice(&target_app_id.to_le_bytes());
        data.extend_from_slice(&source_ticket[signed_size..]);

        let app_id_offset = signed_size as u32;
        let signature_offset = app_id_offset + 4;

        Some(ForgedTicket {
            total_size: source_ticket.len() as u32,
            app_id_offset,
            steam_id_offset: TICKET_STEAMID_OFFSET as u32,
            signature_offset,
            signature_size: SIGNATURE_SIZE as u32,
            data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    static DELEGATE_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn cache_stores_and_retrieves_app_ticket() {
        let cache = TicketCache::new(None);
        let ticket = vec![0xDE, 0xAD, 0xBE, 0xEF];
        cache.store_app_ticket(AppId(480), ticket.clone(), false);

        let empty_lua: HashMap<AppId, Vec<u8>> = HashMap::new();
        assert_eq!(cache.get_app_ticket(AppId(480), &empty_lua), Some(ticket));
        assert_eq!(cache.get_app_ticket(AppId(730), &empty_lua), None);
    }

    #[test]
    fn lua_tickets_take_priority() {
        let cache = TicketCache::new(None);
        cache.store_app_ticket(AppId(480), vec![0x01, 0x02], false);

        let mut lua: HashMap<AppId, Vec<u8>> = HashMap::new();
        lua.insert(AppId(480), vec![0xAA, 0xBB]);

        assert_eq!(
            cache.get_app_ticket(AppId(480), &lua),
            Some(vec![0xAA, 0xBB])
        );
    }

    #[test]
    fn persist_true_writes_to_disk() {
        let dir = std::env::temp_dir().join(format!("ticket-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cache = TicketCache::new(Some(dir.clone()));

        let ticket = vec![0x11, 0x22, 0x33, 0x44];
        cache.store_app_ticket(AppId(999), ticket.clone(), true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                std::fs::metadata(dir.join("ticket_999.bin"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }

        // Fresh cache (simulates restart) reads from disk
        let cache2 = TicketCache::new(Some(dir.clone()));
        let empty_lua: HashMap<AppId, Vec<u8>> = HashMap::new();
        assert_eq!(cache2.get_app_ticket(AppId(999), &empty_lua), Some(ticket));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_false_does_not_touch_disk() {
        let dir = std::env::temp_dir().join(format!("ticket-nodisk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cache = TicketCache::new(Some(dir.clone()));

        cache.store_app_ticket(AppId(480), vec![0xFF], false);

        assert!(!dir.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn forge_from_source_produces_valid_ticket() {
        // Create a test source ticket: 200 bytes of body + 128 bytes of signature
        let mut source = vec![0u8; 328];
        // Put some recognizable data
        for (i, b) in source.iter_mut().enumerate() {
            *b = (i & 0xFF) as u8;
        }

        let forged = forge::forge_from_source(&source, 480).expect("forge should succeed");

        // Physical buffer is 4 bytes larger (inserted appId) but the reported
        // size matches the source: the DRM's signature-coverage calculation
        // uses total_size - signature_size, and must stop at the original
        // signed span for the source ticket's signature to still verify.
        assert_eq!(forged.data.len(), 332);
        assert_eq!(forged.total_size, source.len() as u32);

        // The first 200 bytes (signed body) should be identical
        assert_eq!(&forged.data[..200], &source[..200]);

        // Bytes 200..204 should be appId 480 in little-endian
        assert_eq!(&forged.data[200..204], &480u32.to_le_bytes());

        // Bytes 204..332 should be the original signature (bytes 200..328)
        assert_eq!(&forged.data[204..332], &source[200..328]);

        assert_eq!(forged.app_id_offset, 200);
        assert_eq!(forged.signature_offset, 204);
        assert_eq!(forged.signature_size, 128);
        assert_eq!(forged.steam_id_offset, 8);
    }

    #[test]
    fn forge_rejects_too_small_ticket() {
        // Ticket smaller than signature size, cannot derive.
        let source = vec![0u8; 64];
        assert!(forge::forge_from_source(&source, 480).is_none());
    }

    #[test]
    fn enc_ticket_cache_works() {
        let cache = TicketCache::new(None);
        let ticket = vec![0xCA, 0xFE];
        cache.store_enc_ticket(AppId(480), ticket.clone(), false);

        let empty_lua: HashMap<AppId, Vec<u8>> = HashMap::new();
        assert_eq!(cache.get_enc_ticket(AppId(480), &empty_lua), Some(ticket));
        assert_eq!(cache.get_enc_ticket(AppId(730), &empty_lua), None);
    }

    // Delegate tests share process-global state, so the test lock serializes them.

    #[test]
    fn delegate_window_allows_first_n_requests_then_forges() {
        let _guard = DELEGATE_TEST_LOCK.lock().unwrap();
        let app = AppId(100_001);
        // First DELEGATE_WINDOW_SIZE (2) requests: still in window.
        assert!(in_delegate_window(app));
        assert!(in_delegate_window(app));
        // Third request: window closed.
        assert!(!in_delegate_window(app));
        assert!(!in_delegate_window(app));
    }

    #[test]
    fn delegate_window_is_independent_per_app() {
        let _guard = DELEGATE_TEST_LOCK.lock().unwrap();
        let app_a = AppId(100_002);
        let app_b = AppId(100_003);

        assert!(in_delegate_window(app_a));
        // app_b's window is unaffected by app_a's count.
        assert!(in_delegate_window(app_b));
        assert!(in_delegate_window(app_a));
        assert!(in_delegate_window(app_b));
        // Both windows close after their own 2 requests.
        assert!(!in_delegate_window(app_a));
        assert!(!in_delegate_window(app_b));
    }

    #[test]
    fn reset_delegate_window_restarts_the_count() {
        let _guard = DELEGATE_TEST_LOCK.lock().unwrap();
        let app = AppId(100_004);
        assert!(in_delegate_window(app));
        assert!(in_delegate_window(app));
        assert!(!in_delegate_window(app));

        reset_delegate_window(app);

        // Window reopened: first two requests are back in-window.
        assert!(in_delegate_window(app));
        assert!(in_delegate_window(app));
        assert!(!in_delegate_window(app));
    }

    #[test]
    fn delegate_steamid_set_get_clear() {
        let _guard = DELEGATE_TEST_LOCK.lock().unwrap();
        let app = AppId(100_006);
        set_delegate_steamid(app, 76561198000000001);
        assert_eq!(delegate_steamid(app), 76561198000000001);
        clear_delegate_steamid(app);
        assert_eq!(delegate_steamid(app), 0);
    }

    #[test]
    fn delegate_steamid_is_independent_per_app() {
        let _guard = DELEGATE_TEST_LOCK.lock().unwrap();
        let app_a = AppId(100_007);
        let app_b = AppId(100_008);
        reset_delegate_window(app_a);
        reset_delegate_window(app_b);
        set_delegate_steamid(app_a, 76561198000000003);
        set_delegate_steamid(app_b, 76561198000000004);
        assert_eq!(delegate_steamid(app_a), 76561198000000003);
        assert_eq!(delegate_steamid(app_b), 76561198000000004);

        // Closing one app's window leaves the other app's identity in place.
        assert!(in_delegate_window(app_a));
        assert!(in_delegate_window(app_a));
        assert!(!in_delegate_window(app_a));
        assert_eq!(delegate_steamid(app_a), 0);
        assert_eq!(delegate_steamid(app_b), 76561198000000004);

        reset_delegate_window(app_b);
        assert_eq!(delegate_steamid(app_b), 0);
    }

    #[test]
    fn delegate_window_closing_clears_steamid() {
        let _guard = DELEGATE_TEST_LOCK.lock().unwrap();
        let app = AppId(100_005);
        reset_delegate_window(app);
        assert!(in_delegate_window(app));
        assert!(in_delegate_window(app));
        set_delegate_steamid(app, 76561198000000002);
        // Window closes → GetSteamID must fall back to the real user, so the
        // delegate SteamID gets cleared (mirrors OpenSteamTool's DenuvoAuth
        // `IsAuthorizedPipe` returning false past the window).
        assert!(!in_delegate_window(app));
        assert_eq!(delegate_steamid(app), 0);
    }

    #[test]
    fn reset_stopped_delegate_windows_clears_only_stopped_apps() {
        let _guard = DELEGATE_TEST_LOCK.lock().unwrap();
        let active = AppId(100_009);
        let stopped = AppId(100_010);
        reset_delegate_window(active);
        reset_delegate_window(stopped);

        assert!(in_delegate_window(active));
        assert!(in_delegate_window(stopped));
        assert!(in_delegate_window(stopped));
        set_delegate_steamid(active, 76561198000000011);
        set_delegate_steamid(stopped, 76561198000000012);

        reset_stopped_delegate_windows(&[active]);

        assert_eq!(delegate_steamid(active), 76561198000000011);
        assert_eq!(delegate_steamid(stopped), 0);
        assert!(in_delegate_window(active));
        assert!(!in_delegate_window(active));
        assert!(in_delegate_window(stopped));
        assert!(in_delegate_window(stopped));
        assert!(!in_delegate_window(stopped));
    }
}
