//! The code each platform registers for its recipes to name.

use super::Vocabulary;
use crate::registry::PatternArchitecture;

/// The predicate holding for the functions the target's semantic validator
/// accepts.
pub const VALIDATED: &str = "validated";

/// The relation from `IClientUtils::SetAPICallResultWithoutPostingCallback`
/// to the other functions calling the result lookup it calls first, as
/// `CSteamEngine::SetAPICallResult` does before posting the completion.
pub const API_CALL_RESULT_POSTER: &str = "api_call_result_poster";

/// The relation from a function to the functions only its callers call, as
/// `CNetPacket::Alloc` is called only where the packet it returns is then
/// filled by `CNetPacket::Init`.
pub const COMPANION_CALLEE: &str = "companion_callee";

/// The predicates, relations and decoders ELF and Mach-O recipes may name.
pub const ITANIUM: Vocabulary = Vocabulary {
    predicates: &[VALIDATED],
    relations: &[API_CALL_RESULT_POSTER, COMPANION_CALLEE],
    decoders: &[],
};

/// The predicates, relations and decoders Windows recipes may name. Every
/// decoder yields a structure of several addresses or fields, never one
/// function address.
pub const WINDOWS: Vocabulary = Vocabulary {
    predicates: &[
        "depot_key_calls",
        "grow_vector_u32",
        "locking_account_lookup",
        "member_copy",
        "package_lookup",
        "packet_init_fields",
        "repeated_field_add",
        "site_license_rebuild",
    ],
    relations: &[
        API_CALL_RESULT_POSTER,
        "callee_given_this",
        "ticket_check_forward",
    ],
    decoders: &[
        ("app_info", 2),
        ("cloud_http", 1),
        ("current_app", 0),
        ("html_window", 0),
        ("native_delivery", 1),
        ("proxy_vtables", 0),
    ],
};

impl Vocabulary {
    /// What the recipes of `architecture` may name.
    pub const fn of(architecture: PatternArchitecture) -> &'static Self {
        match architecture {
            PatternArchitecture::Win64 => &WINDOWS,
            PatternArchitecture::X86
            | PatternArchitecture::X86_64
            | PatternArchitecture::MacosArm64
            | PatternArchitecture::LinuxArm64 => &ITANIUM,
        }
    }
}
