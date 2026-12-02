//! AppAvatar: map a real AppId to another for networking so Steam's multiplayer
//! sees the avatar AppId in CMsgClientGamesPlayed.
//!
//! Priority order for lookups:
//!   1. Runtime map (flag-driven, set at process launch time)
//!   2. Static map  (config + lua setavatar)
//!   3. Wildcard    (static map key 0)
//!
//! The unsafe CConfigStore vtable call lives in the hooks crate, not here.
//! on_launch_app receives the already-read launch options string.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use tracing::{debug, info};
use vapor_forge_config::{AppAvatarRule, AppId};
use vapor_forge_steam_protocol::app_id_from_game_id;

// Runtime flag-driven mappings set for each process launch.
// Writes happen on Steam main thread; reads on IPC threads.
static RUNTIME_MAP: Mutex<Option<HashMap<AppId, AppId>>> = Mutex::new(None);
/// Set once a launch adds a runtime mapping, so lookups before that skip the
/// lock; GetAppID reaches them on every game IPC call.
static RUNTIME_MAP_USED: AtomicBool = AtomicBool::new(false);

/// Resolve the avatar AppId for a given real AppId.
/// Returns None if no mapping is configured.
pub fn get_avatar(app_id: AppId, static_map: &HashMap<AppId, AppId>) -> Option<AppId> {
    // 1. Runtime flag-driven map (per-launch).
    if RUNTIME_MAP_USED.load(Ordering::Acquire) {
        if let Some(map) = RUNTIME_MAP.lock().unwrap().as_ref() {
            if let Some(&avatar) = map.get(&app_id) {
                return Some(avatar);
            }
        }
    }
    // 2. Static map (config + lua).
    if let Some(&avatar) = static_map.get(&app_id) {
        return Some(avatar);
    }
    // 3. Wildcard: key AppId(0) applies to every app.
    if let Some(&avatar) = static_map.get(&AppId(0)) {
        return Some(avatar);
    }
    None
}

/// Rewrite CMsgClientGamesPlayed body: replace game_id for avatared apps.
/// Returns Some(new_body) if any game_id was changed, None otherwise.
pub fn rewrite_games_played(
    body_bytes: &[u8],
    static_map: &HashMap<AppId, AppId>,
) -> Option<Vec<u8>> {
    use prost::Message;
    let mut msg = vapor_forge_steam_protocol::CMsgClientGamesPlayed::decode(body_bytes).ok()?;
    let mut changed = false;
    for game in &mut msg.games_played {
        if let Some(gid) = game.game_id {
            let Some(app_id) = app_id_from_game_id(gid).map(AppId) else {
                continue;
            };
            if let Some(avatar) = get_avatar(app_id, static_map) {
                game.game_id = Some(avatar.0 as u64);
                changed = true;
                debug!(
                    real = app_id.0,
                    avatar = avatar.0,
                    "app-avatar: game_id rewritten"
                );
            }
        }
    }
    if changed {
        Some(msg.encode_to_vec())
    } else {
        None
    }
}

/// Called from the SpawnProcess hook after reading launch options.
///
/// Evaluates flag rules and updates the runtime map for this app.
/// The CConfigStore read is done in the hooks layer (unsafe territory);
/// launch_opts is passed in as a plain string.
pub fn on_launch_app(app_id: AppId, rules: &[AppAvatarRule], launch_opts: &str) {
    // Clear any previous runtime mapping for this app before re-evaluating.
    if let Some(map) = RUNTIME_MAP.lock().unwrap().as_mut() {
        map.remove(&app_id);
    }

    if rules.is_empty() {
        return;
    }

    let any_applicable = rules.iter().any(|r| {
        if !r.apps.is_empty() && !r.apps.contains(&app_id) {
            return false;
        }
        if r.exclude.contains(&app_id) {
            return false;
        }
        !r.flag.is_empty()
    });
    if !any_applicable {
        return;
    }

    // launch_opts may be empty if CConfigStore offset was not resolved.
    if launch_opts.is_empty() {
        return;
    }

    for rule in rules {
        if rule.flag.is_empty() {
            continue;
        }
        if !rule.apps.is_empty() && !rule.apps.contains(&app_id) {
            continue;
        }
        if rule.exclude.contains(&app_id) {
            continue;
        }
        if !crate::launch_options::flag_appears_in(launch_opts, &rule.flag) {
            continue;
        }

        RUNTIME_MAP
            .lock()
            .unwrap()
            .get_or_insert_with(HashMap::new)
            .insert(app_id, rule.avatar);
        RUNTIME_MAP_USED.store(true, Ordering::Release);
        info!(
            app = app_id.0,
            avatar = rule.avatar.0,
            flag = %rule.flag,
            "app-avatar: flag rule matched"
        );
        return;
    }
}

// Avatar AppId -> real AppId whose lobby (MMS) traffic or P2P signals were
// last sent under it. Inbound lobby messages and P2P signals carry the avatar
// AppId and are mapped back through this table.
static LOBBY_ROUTES: Mutex<Option<HashMap<AppId, AppId>>> = Mutex::new(None);

/// Field 1 of every CMsgClientMMS* body is `app_id`.
const LOBBY_APP_ID_FIELD: u64 = 1;
/// Field 3 of CMsgProtoBufHeader is `routing_appid`.
const HEADER_ROUTING_APP_ID_FIELD: u64 = 3;

/// A lobby message whose header and body were rewritten.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LobbyRewrite {
    pub header: Vec<u8>,
    pub body: Vec<u8>,
}

/// Rewrite an outgoing lobby (MMS) message so its body `app_id` and header
/// `routing_appid` carry the avatar AppId. Records the route used to map
/// replies back.
pub fn rewrite_lobby_send(
    header: &[u8],
    body: &[u8],
    static_map: &HashMap<AppId, AppId>,
) -> Option<LobbyRewrite> {
    let (app_id, _) = varint_field(body, LOBBY_APP_ID_FIELD)?;
    let real = AppId(u32::try_from(app_id).ok()?);
    let avatar = get_avatar(real, static_map)?;
    if avatar == real {
        return None;
    }
    let rewritten = rewrite_lobby_ids(header, body, real, avatar)?;
    let previous = LOBBY_ROUTES
        .lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .insert(avatar, real);
    if previous != Some(real) {
        info!(
            real = real.0,
            avatar = avatar.0,
            "app-avatar: lobby traffic mapped"
        );
    }
    Some(rewritten)
}

/// Field 3 of CMsgClientNetworkingCertRequest is `app_id`.
const CERT_REQUEST_APP_ID_FIELD: u64 = 3;

/// Rewrite an outgoing CMsgClientNetworkingCertRequest so the relay
/// certificate is issued for the avatar AppId. Steam refuses certificates for
/// AppIds the account does not own, which leaves avatared peers without a
/// relay connection.
pub fn rewrite_cert_request(body: &[u8], static_map: &HashMap<AppId, AppId>) -> Option<Vec<u8>> {
    let (app_id, _) = varint_field(body, CERT_REQUEST_APP_ID_FIELD)?;
    let real = AppId(u32::try_from(app_id).ok()?);
    let avatar = get_avatar(real, static_map)?;
    if avatar == real {
        return None;
    }
    info!(
        real = real.0,
        avatar = avatar.0,
        "app-avatar: relay certificate requested for avatar"
    );
    replace_varint_field(body, CERT_REQUEST_APP_ID_FIELD, u64::from(avatar.0))
}

/// `app_id` (3) and `app_id_secondary` (7) of CMsgClientP2PConnectionInfo;
/// CMsgClientP2PConnectionFailInfo carries `app_id` at 3 as well.
const P2P_APP_ID_FIELDS: [u64; 2] = [3, 7];

/// Rewrite an outgoing P2P signal (CMsgClientP2PConnectionInfo) so Steam
/// routes it under the avatar AppId, like the lobby it belongs to. Records the
/// route used to map incoming signals back.
pub fn rewrite_p2p_send(body: &[u8], static_map: &HashMap<AppId, AppId>) -> Option<Vec<u8>> {
    let (app_id, _) = varint_field(body, P2P_APP_ID_FIELDS[0])?;
    let real = AppId(u32::try_from(app_id).ok()?);
    let avatar = get_avatar(real, static_map)?;
    if avatar == real {
        return None;
    }
    let rewritten = replace_app_id_fields(body, &P2P_APP_ID_FIELDS, real, avatar)?;
    LOBBY_ROUTES
        .lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .insert(avatar, real);
    Some(rewritten)
}

/// Rewrite an incoming P2P signal or failure notice from the avatar AppId
/// back to the real AppId recorded for it.
pub fn rewrite_p2p_recv(body: &[u8]) -> Option<Vec<u8>> {
    let (app_id, _) = varint_field(body, P2P_APP_ID_FIELDS[0])?;
    let avatar = AppId(u32::try_from(app_id).ok()?);
    let real = LOBBY_ROUTES
        .lock()
        .unwrap()
        .as_ref()?
        .get(&avatar)
        .copied()?;
    replace_app_id_fields(body, &P2P_APP_ID_FIELDS, avatar, real)
}

/// Replace `from` with `to` in each listed varint field that holds `from`.
fn replace_app_id_fields(body: &[u8], fields: &[u64], from: AppId, to: AppId) -> Option<Vec<u8>> {
    let mut out = body.to_vec();
    let mut changed = false;
    for &field in fields {
        if matches!(varint_field(&out, field), Some((value, _)) if value == u64::from(from.0)) {
            out = replace_varint_field(&out, field, u64::from(to.0))?;
            changed = true;
        }
    }
    changed.then_some(out)
}

/// Rewrite an incoming lobby (MMS) message from the avatar AppId back to the
/// real AppId recorded by [`rewrite_lobby_send`].
pub fn rewrite_lobby_recv(header: &[u8], body: &[u8]) -> Option<LobbyRewrite> {
    let (app_id, _) = varint_field(body, LOBBY_APP_ID_FIELD)?;
    let avatar = AppId(u32::try_from(app_id).ok()?);
    let real = LOBBY_ROUTES
        .lock()
        .unwrap()
        .as_ref()?
        .get(&avatar)
        .copied()?;
    debug!(
        real = real.0,
        avatar = avatar.0,
        lobby = lobby_id(body),
        "app-avatar: lobby message mapped back"
    );
    rewrite_lobby_ids(header, body, avatar, real)
}

/// `steam_id_lobby` (fixed64 field 2) of a CMsgClientMMS* body.
fn lobby_id(body: &[u8]) -> Option<u64> {
    let mut offset = 0;
    while offset < body.len() {
        let (key, key_len) = read_varint(&body[offset..])?;
        offset += key_len;
        match key & 7 {
            0 => offset += read_varint(&body[offset..])?.1,
            1 => {
                let bytes = body.get(offset..offset.checked_add(8)?)?;
                if key >> 3 == 2 {
                    return Some(u64::from_le_bytes(bytes.try_into().ok()?));
                }
                offset += 8;
            }
            2 => {
                let (len, len_len) = read_varint(&body[offset..])?;
                offset = offset
                    .checked_add(len_len)?
                    .checked_add(usize::try_from(len).ok()?)?;
            }
            5 => offset = offset.checked_add(4)?,
            _ => return None,
        }
    }
    None
}

/// Replace `from` with `to` in the body `app_id` and, when it matches, in the
/// header `routing_appid`. Other bytes are kept as they are.
fn rewrite_lobby_ids(header: &[u8], body: &[u8], from: AppId, to: AppId) -> Option<LobbyRewrite> {
    let body = replace_varint_field(body, LOBBY_APP_ID_FIELD, u64::from(to.0))?;
    let header = match varint_field(header, HEADER_ROUTING_APP_ID_FIELD) {
        Some((routing, _)) if routing == u64::from(from.0) => {
            replace_varint_field(header, HEADER_ROUTING_APP_ID_FIELD, u64::from(to.0))?
        }
        _ => header.to_vec(),
    };
    Some(LobbyRewrite { header, body })
}

/// Route each avatar of a running app back to it before the app sends any
/// lobby or P2P traffic, so an invite or a connection a peer starts first
/// reaches it. A route a send recorded is kept.
pub fn route_playing_avatars(now_playing: &[AppId], static_map: &HashMap<AppId, AppId>) {
    let mut routes = LOBBY_ROUTES.lock().unwrap();
    for &real in now_playing {
        let Some(avatar) = get_avatar(real, static_map).filter(|&avatar| avatar != real) else {
            continue;
        };
        routes
            .get_or_insert_with(HashMap::new)
            .entry(avatar)
            .or_insert(real);
    }
}

/// Drop lobby routes whose real AppId is no longer being played.
pub fn forget_stopped_lobby_routes(now_playing: &[AppId]) {
    if let Some(routes) = LOBBY_ROUTES.lock().unwrap().as_mut() {
        routes.retain(|avatar, real| {
            let keep = now_playing.contains(real);
            if !keep {
                debug!(
                    real = real.0,
                    avatar = avatar.0,
                    "app-avatar: lobby route dropped"
                );
            }
            keep
        });
    }
}

/// Find the first top-level varint field `number`. Returns its value and the
/// byte range of the encoded value.
fn varint_field(data: &[u8], number: u64) -> Option<(u64, std::ops::Range<usize>)> {
    let body = data;
    let mut offset = 0;
    let mut found = None;
    while offset < body.len() {
        let (key, key_len) = read_varint(&body[offset..])?;
        offset += key_len;
        let field = key >> 3;
        match key & 7 {
            0 => {
                let (value, len) = read_varint(&body[offset..])?;
                if field == number && found.is_none() {
                    found = Some((value, offset..offset + len));
                }
                offset += len;
            }
            1 => offset = offset.checked_add(8)?,
            2 => {
                let (len, len_len) = read_varint(&body[offset..])?;
                offset = offset
                    .checked_add(len_len)?
                    .checked_add(usize::try_from(len).ok()?)?;
            }
            5 => offset = offset.checked_add(4)?,
            _ => return None,
        }
        if offset > body.len() {
            return None;
        }
    }
    found
}

fn replace_varint_field(data: &[u8], number: u64, value: u64) -> Option<Vec<u8>> {
    let (_, range) = varint_field(data, number)?;
    let mut out = Vec::with_capacity(data.len() + 5);
    out.extend_from_slice(&data[..range.start]);
    write_varint(&mut out, value);
    out.extend_from_slice(&data[range.end..]);
    Some(out)
}

fn read_varint(data: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for (index, byte) in data.iter().enumerate().take(10) {
        value |= u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            return Some((value, index + 1));
        }
    }
    None
}

fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    fn lobby_body(app_id: u32, lobby: u64, eresult: Option<u64>) -> Vec<u8> {
        let mut body = vec![0x08];
        write_varint(&mut body, u64::from(app_id));
        body.push(0x11);
        body.extend(lobby.to_le_bytes());
        if let Some(eresult) = eresult {
            body.push(0x18);
            write_varint(&mut body, eresult);
        }
        body.extend([0x22, 0x03, b'a', b'b', b'c']);
        body
    }

    // Lobby tests share LOBBY_ROUTES; hold this while one runs.
    static LOBBY_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn clear_lobby_routes() -> std::sync::MutexGuard<'static, ()> {
        let guard = LOBBY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *LOBBY_ROUTES.lock().unwrap() = None;
        guard
    }

    // Header with steamid (1, fixed64), routing_appid (3) and jobid_source (10).
    fn lobby_header(routing_app_id: Option<u32>) -> Vec<u8> {
        let mut header = vec![0x09];
        header.extend(76_561_198_000_000_001u64.to_le_bytes());
        if let Some(app_id) = routing_app_id {
            header.push(0x18);
            write_varint(&mut header, u64::from(app_id));
        }
        header.push(0x51);
        header.extend(42u64.to_le_bytes());
        header
    }

    #[test]
    fn a_running_app_receives_lobby_traffic_before_sending_any() {
        let _guard = clear_lobby_routes();
        let map = HashMap::from([(AppId(4_370_210), AppId(480))]);
        route_playing_avatars(&[AppId(4_370_210), AppId(570)], &map);

        let received =
            rewrite_lobby_recv(&lobby_header(Some(480)), &lobby_body(480, 7, None)).unwrap();
        assert_eq!(received.header, lobby_header(Some(4_370_210)));
        assert_eq!(received.body, lobby_body(4_370_210, 7, None));

        forget_stopped_lobby_routes(&[]);
        assert!(rewrite_lobby_recv(&lobby_header(Some(480)), &lobby_body(480, 7, None)).is_none());
    }

    #[test]
    fn lobby_traffic_round_trips_through_the_avatar() {
        let _guard = clear_lobby_routes();
        let map = HashMap::from([(AppId(4_370_210), AppId(480))]);

        let sent = rewrite_lobby_send(
            &lobby_header(Some(4_370_210)),
            &lobby_body(4_370_210, 7, None),
            &map,
        )
        .unwrap();
        assert_eq!(sent.header, lobby_header(Some(480)));
        assert_eq!(sent.body, lobby_body(480, 7, None));

        let received =
            rewrite_lobby_recv(&lobby_header(Some(480)), &lobby_body(480, 7, Some(1))).unwrap();
        assert_eq!(received.header, lobby_header(Some(4_370_210)));
        assert_eq!(received.body, lobby_body(4_370_210, 7, Some(1)));
    }

    #[test]
    fn header_without_matching_routing_app_id_is_kept() {
        let _guard = clear_lobby_routes();
        let map = HashMap::from([(AppId(4_370_210), AppId(480))]);

        let sent =
            rewrite_lobby_send(&lobby_header(None), &lobby_body(4_370_210, 7, None), &map).unwrap();
        assert_eq!(sent.header, lobby_header(None));

        let sent = rewrite_lobby_send(
            &lobby_header(Some(570)),
            &lobby_body(4_370_210, 7, None),
            &map,
        )
        .unwrap();
        assert_eq!(sent.header, lobby_header(Some(570)));
    }

    #[test]
    fn lobby_traffic_without_avatar_is_untouched() {
        let _guard = clear_lobby_routes();
        let map = HashMap::from([(AppId(1), AppId(480))]);
        let header = lobby_header(Some(4_370_210));
        assert_eq!(
            rewrite_lobby_send(&header, &lobby_body(4_370_210, 7, None), &map),
            None
        );
        assert_eq!(
            rewrite_lobby_recv(&header, &lobby_body(480, 7, Some(1))),
            None
        );
    }

    #[test]
    fn stopped_apps_lose_their_lobby_route() {
        let _guard = clear_lobby_routes();
        let map = HashMap::from([(AppId(4_370_210), AppId(480))]);
        let header = lobby_header(None);
        rewrite_lobby_send(&header, &lobby_body(4_370_210, 7, None), &map).unwrap();

        forget_stopped_lobby_routes(&[AppId(4_370_210)]);
        assert!(rewrite_lobby_recv(&header, &lobby_body(480, 7, Some(1))).is_some());

        forget_stopped_lobby_routes(&[]);
        assert_eq!(
            rewrite_lobby_recv(&header, &lobby_body(480, 7, Some(1))),
            None
        );
    }

    #[test]
    fn cert_request_moves_to_the_avatar() {
        let map = HashMap::from([(AppId(4_370_210), AppId(480))]);
        let mut body = vec![0x12, 0x03, 1, 2, 3, 0x18];
        write_varint(&mut body, 4_370_210);
        let mut expected = vec![0x12, 0x03, 1, 2, 3, 0x18];
        write_varint(&mut expected, 480);

        assert_eq!(rewrite_cert_request(&body, &map), Some(expected));
        assert_eq!(rewrite_cert_request(&body, &HashMap::new()), None);
    }

    #[test]
    fn p2p_signal_round_trips_through_the_avatar() {
        let _guard = clear_lobby_routes();
        let map = HashMap::from([(AppId(4_370_210), AppId(480))]);
        let signal = |app: u64, secondary: u64| {
            let mut body = vec![0x09];
            body.extend(7u64.to_le_bytes());
            body.push(0x18);
            write_varint(&mut body, app);
            body.extend([0x22, 0x02, 1, 2]);
            body.push(0x38);
            write_varint(&mut body, secondary);
            body
        };

        let sent = rewrite_p2p_send(&signal(4_370_210, 4_370_210), &map).unwrap();
        assert_eq!(sent, signal(480, 480));
        let received = rewrite_p2p_recv(&signal(480, 0)).unwrap();
        assert_eq!(received, signal(4_370_210, 0));
        assert_eq!(rewrite_p2p_send(&signal(570, 570), &map), None);
    }

    #[test]
    fn lobby_id_reads_field_two() {
        assert_eq!(lobby_id(&lobby_body(480, 7, Some(1))), Some(7));
        assert_eq!(lobby_id(&[0x08, 0x01]), None);
    }

    #[test]
    fn malformed_lobby_body_is_rejected() {
        assert_eq!(varint_field(&[0x08, 0x80], 1), None);
        assert_eq!(varint_field(&[0x22, 0x05, 1], 1), None);
        assert_eq!(varint_field(&[0x11, 1, 2], 1), None);
    }

    use vapor_forge_steam_protocol::{CMsgClientGamesPlayed, GamePlayed};

    #[test]
    fn get_avatar_wildcard() {
        // Wildcard AppId(0) should match any app not explicitly listed.
        let map = HashMap::from([(AppId(0), AppId(480))]);
        assert_eq!(get_avatar(AppId(12345), &map), Some(AppId(480)));
    }

    #[test]
    fn rewrite_games_played_extracts_app_id_from_cgameid() {
        let source = CMsgClientGamesPlayed {
            games_played: vec![GamePlayed {
                game_id: Some((2_u64 << 24) | 736_260),
                ..Default::default()
            }],
            ..Default::default()
        };
        let map = HashMap::from([(AppId(736_260), AppId(480))]);

        let rewritten = rewrite_games_played(&source.encode_to_vec(), &map).unwrap();
        let decoded = CMsgClientGamesPlayed::decode(rewritten.as_slice()).unwrap();

        assert_eq!(decoded.games_played[0].game_id, Some(480));
    }
}
