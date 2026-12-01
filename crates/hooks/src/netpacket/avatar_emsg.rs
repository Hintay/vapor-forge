//! CM messages that carry an AppId Steam routes or authorizes by, and that
//! follow an app's avatar: lobby (MMS) traffic, relay certificate requests
//! and P2P signaling.

const EMSG_MMS_FIRST: u32 = 6601;
const EMSG_MMS_LAST: u32 = 6627;
const EMSG_NETWORKING_CERT_REQUEST: u32 = 5621;
const EMSG_P2P_CONNECTION_INFO: u32 = 5434;
const EMSG_P2P_CONNECTION_FAIL_INFO: u32 = 5435;

/// Whether `emsg` is a lobby (CMsgClientMMS*) message.
pub(super) fn is_lobby(emsg: u32) -> bool {
    (EMSG_MMS_FIRST..=EMSG_MMS_LAST).contains(&emsg)
}

/// Whether `emsg` is a relay certificate request.
pub(super) fn is_cert_request(emsg: u32) -> bool {
    emsg == EMSG_NETWORKING_CERT_REQUEST
}

/// Whether `emsg` is a P2P signal or its failure notice.
pub(super) fn is_p2p_signal(emsg: u32) -> bool {
    emsg == EMSG_P2P_CONNECTION_INFO || emsg == EMSG_P2P_CONNECTION_FAIL_INFO
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_avatar_messages() {
        assert!(is_lobby(6601));
        assert!(is_lobby(6627));
        assert!(!is_lobby(6600));
        assert!(!is_lobby(6628));
        assert!(is_cert_request(5621));
        assert!(!is_cert_request(5622));
        assert!(is_p2p_signal(5434));
        assert!(is_p2p_signal(5435));
        assert!(!is_p2p_signal(5436));
    }
}
