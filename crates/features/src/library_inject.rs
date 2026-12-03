//! Library injection: evaluate rules at SpawnProcess time and hand the
//! resolved paths to the BuildSpawnEnvBlock hook.
//!
//! Two injection modes:
//!   - Native library (.so on Linux, .dylib on macOS): written as the loader's
//!     preload variable (LD_PRELOAD, DYLD_INSERT_LIBRARIES)
//!   - Proton .dll (Linux only): written as LD_AUDIT (64-bit helper) +
//!     VAPOR_FORGE_INJECT_DLL
//!
//! The unsafe SetEnvString call lives in the hooks crate, not here.

use std::collections::HashMap;
use std::sync::Mutex;

use tracing::{debug, info};
use vapor_forge_config::{AppId, LibraryInjectEntry, LibraryInjectSection};

/// Resolved injection for a single game launch.
pub struct PendingInjection {
    pub native_libs: Vec<String>, // native library paths for the preload variable
    pub proton_dll: Option<String>, // .dll path for Proton helper
    /// Load the Proton helper with its loader fixes (see `LoaderFixSection`).
    pub loader_fix: bool,
    /// Windows DLL file names the Proton helper does not load (see
    /// `SkipDllsSection`).
    pub skip_dlls: Vec<String>,
    /// Keep Proton's Steam client bridge on (see `SteamClientSection`).
    pub steam_client: bool,
}

static PENDING: Mutex<Option<HashMap<AppId, PendingInjection>>> = Mutex::new(None);

/// Whether the section asks for the loader fixes on this launch: listed in
/// `apps` or carrying `flag`, and not excluded.
pub fn loader_fix_requested(
    section: &LibraryInjectSection,
    app_id: AppId,
    launch_opts: &str,
) -> bool {
    let fix = &section.loader_fix;
    selected(&fix.apps, &fix.exclude, &fix.flag, app_id, launch_opts)
}

/// The DLL names the section skips on this launch: empty unless listed in
/// `apps` or carrying `flag`, and not excluded.
fn skipped_dlls(section: &LibraryInjectSection, app_id: AppId, launch_opts: &str) -> Vec<String> {
    let skip = &section.skip_dlls;
    if selected(&skip.apps, &skip.exclude, &skip.flag, app_id, launch_opts) {
        skip.names.clone()
    } else {
        Vec::new()
    }
}

fn steam_client_requested(
    section: &LibraryInjectSection,
    app_id: AppId,
    launch_opts: &str,
) -> bool {
    let client = &section.steam_client;
    selected(
        &client.apps,
        &client.exclude,
        &client.flag,
        app_id,
        launch_opts,
    )
}

fn selected(
    apps: &[AppId],
    exclude: &[AppId],
    flag: &str,
    app_id: AppId,
    launch_opts: &str,
) -> bool {
    if exclude.contains(&app_id) {
        return false;
    }
    apps.contains(&app_id)
        || (!flag.is_empty() && crate::launch_options::flag_appears_in(launch_opts, flag))
}

/// Whether the section can produce any injection at all (fast path for hooks).
pub fn section_is_active(section: &LibraryInjectSection) -> bool {
    let skip = &section.skip_dlls;
    !section.libs.is_empty()
        || !section.loader_fix.apps.is_empty()
        || !section.loader_fix.flag.is_empty()
        || (!skip.names.is_empty() && (!skip.apps.is_empty() || !skip.flag.is_empty()))
        || !section.steam_client.apps.is_empty()
        || !section.steam_client.flag.is_empty()
}

/// Evaluate every rule of the section for an app launch.
pub fn on_launch_section(app_id: AppId, section: &LibraryInjectSection, launch_opts: &str) {
    // All of these concern Proton, which macOS has no use for.
    let proton = if cfg!(target_os = "macos") {
        ProtonWork::default()
    } else {
        ProtonWork {
            loader_fix: loader_fix_requested(section, app_id, launch_opts),
            skip_dlls: skipped_dlls(section, app_id, launch_opts),
            steam_client: steam_client_requested(section, app_id, launch_opts),
        }
    };
    evaluate(app_id, &section.libs, proton, launch_opts);
}

/// Proton-specific work requested for a launch.
#[derive(Default)]
struct ProtonWork {
    loader_fix: bool,
    skip_dlls: Vec<String>,
    steam_client: bool,
}

impl ProtonWork {
    fn is_empty(&self) -> bool {
        !self.loader_fix && self.skip_dlls.is_empty() && !self.steam_client
    }
}

/// Evaluate injection rules for an app launch.
/// `launch_opts` comes from CConfigStore (read in the hooks layer).
pub fn on_launch_app(app_id: AppId, libs: &[LibraryInjectEntry], launch_opts: &str) {
    evaluate(app_id, libs, ProtonWork::default(), launch_opts);
}

/// Whether `entry` applies to `app_id` launched with `launch_opts`: listed
/// (or no list), not excluded, and its flag present when it has one.
pub fn entry_applies(entry: &LibraryInjectEntry, app_id: AppId, launch_opts: &str) -> bool {
    (entry.apps.is_empty() || entry.apps.contains(&app_id))
        && !entry.exclude.contains(&app_id)
        && (entry.flag.is_empty()
            || (!launch_opts.is_empty()
                && crate::launch_options::flag_appears_in(launch_opts, &entry.flag)))
}

fn evaluate(app_id: AppId, libs: &[LibraryInjectEntry], proton: ProtonWork, launch_opts: &str) {
    // Clear any previous pending injection for this app before re-evaluating.
    if let Some(map) = PENDING.lock().unwrap().as_mut() {
        map.remove(&app_id);
    }

    let mut native_libs = Vec::new();
    let mut proton_dll: Option<String> = None;

    for lib in libs {
        if !entry_applies(lib, app_id, launch_opts) {
            continue;
        }

        if lib.path.ends_with(".dll") {
            if cfg!(target_os = "macos") {
                debug!(path = %lib.path, "library_inject: no Proton on macOS, skipping DLL");
            } else if proton_dll.is_none() {
                proton_dll = Some(lib.path.clone());
            } else {
                debug!(path = %lib.path, "library_inject: only one DLL per launch supported");
            }
        } else if is_native_library(&lib.path) {
            native_libs.push(lib.path.clone());
        } else {
            debug!(path = %lib.path, "library_inject: unrecognized extension, skipping");
        }
    }

    if !native_libs.is_empty() || proton_dll.is_some() || !proton.is_empty() {
        let native_count = native_libs.len();
        let has_dll = proton_dll.is_some();
        info!(
            app = app_id.0,
            native = native_count,
            dll = has_dll,
            loader_fix = proton.loader_fix,
            skip_dlls = ?proton.skip_dlls,
            steam_client = proton.steam_client,
            "library_inject: pending injection set"
        );
        PENDING
            .lock()
            .unwrap()
            .get_or_insert_with(HashMap::new)
            .insert(
                app_id,
                PendingInjection {
                    native_libs,
                    proton_dll,
                    loader_fix: proton.loader_fix,
                    skip_dlls: proton.skip_dlls,
                    steam_client: proton.steam_client,
                },
            );
    }
}

/// A library the platform's loader can preload.
fn is_native_library(path: &str) -> bool {
    if cfg!(target_os = "macos") {
        path.ends_with(".dylib")
    } else {
        path.ends_with(".so") || path.contains(".so.")
    }
}

/// Merge the native libraries into the preload value Steam is about to
/// write for the child process.
///
/// Steam composes that value from its own environment plus the overlay
/// renderers and writes it after BuildSpawnEnvBlock's callers have run, so a
/// value stored earlier in the map is lost. Our entries go first and keep
/// Steam's list, including its empty leading component, untouched.
pub fn merge_ld_preload(native_libs: &[String], steam_value: &str) -> String {
    let existing: Vec<&str> = steam_value.split(':').collect();
    let mut merged: Vec<&str> = native_libs
        .iter()
        .map(String::as_str)
        .filter(|lib| !lib.is_empty() && !existing.contains(lib))
        .collect();
    if merged.is_empty() {
        return steam_value.to_owned();
    }
    if !steam_value.is_empty() {
        merged.push(steam_value);
    }
    merged.join(":")
}

/// Get pending injection for an app and consume it.
pub fn take_pending(app_id: AppId) -> Option<PendingInjection> {
    PENDING
        .lock()
        .unwrap()
        .as_mut()
        .and_then(|map| map.remove(&app_id))
}

/// Check if any injections are pending (fast path).
pub fn has_pending() -> bool {
    PENDING
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|map| !map.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use vapor_forge_config::{LoaderFixSection, SkipDllsSection, SteamClientSection};

    fn entry(path: &str, flag: &str, apps: Vec<u32>, exclude: Vec<u32>) -> LibraryInjectEntry {
        LibraryInjectEntry {
            path: path.to_owned(),
            flag: flag.to_owned(),
            apps: apps.into_iter().map(AppId).collect(),
            exclude: exclude.into_iter().map(AppId).collect(),
        }
    }

    #[test]
    fn no_rules_means_no_pending() {
        let app = AppId(999001);
        on_launch_app(app, &[], "");
        assert!(take_pending(app).is_none());
    }

    /// A library the platform's loader preloads.
    #[cfg(not(target_os = "macos"))]
    const NATIVE: &str = "/opt/mylib.so";
    #[cfg(target_os = "macos")]
    const NATIVE: &str = "/opt/mylib.dylib";

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_keeps_dylibs_and_skips_linux_and_proton_entries() {
        let app = AppId(999013);
        let libs = vec![
            entry("/opt/a.dylib", "", vec![], vec![]),
            entry("/opt/b.so", "", vec![], vec![]),
            entry("/opt/c.dll", "", vec![], vec![]),
        ];
        on_launch_app(app, &libs, "");
        let p = take_pending(app).unwrap();
        assert_eq!(p.native_libs, vec!["/opt/a.dylib".to_owned()]);
        assert!(p.proton_dll.is_none());
        let fix = AppId(999106);
        on_launch_section(fix, &section(vec![fix.0], ""), "");
        assert!(take_pending(fix).is_none());
    }

    fn section(apps: Vec<u32>, flag: &str) -> LibraryInjectSection {
        section_with_exclude(apps, Vec::new(), flag)
    }

    fn section_with_exclude(apps: Vec<u32>, exclude: Vec<u32>, flag: &str) -> LibraryInjectSection {
        LibraryInjectSection {
            libs: Vec::new(),
            helper_path: String::new(),
            loader_fix: LoaderFixSection {
                apps: apps.into_iter().map(AppId).collect(),
                exclude: exclude.into_iter().map(AppId).collect(),
                flag: flag.to_owned(),
            },
            skip_dlls: SkipDllsSection::default(),
            steam_client: SteamClientSection::default(),
        }
    }

    fn proton_section(
        skip_dlls: SkipDllsSection,
        steam_client: SteamClientSection,
    ) -> LibraryInjectSection {
        LibraryInjectSection {
            libs: Vec::new(),
            helper_path: String::new(),
            loader_fix: LoaderFixSection::default(),
            skip_dlls,
            steam_client,
        }
    }

    fn skip(names: &[&str], apps: Vec<u32>, exclude: Vec<u32>, flag: &str) -> SkipDllsSection {
        SkipDllsSection {
            names: names.iter().map(|name| (*name).to_owned()).collect(),
            apps: apps.into_iter().map(AppId).collect(),
            exclude: exclude.into_iter().map(AppId).collect(),
            flag: flag.to_owned(),
        }
    }

    fn steam_client(apps: Vec<u32>, exclude: Vec<u32>, flag: &str) -> SteamClientSection {
        SteamClientSection {
            apps: apps.into_iter().map(AppId).collect(),
            exclude: exclude.into_iter().map(AppId).collect(),
            flag: flag.to_owned(),
        }
    }

    #[test]
    fn skip_dlls_without_names_is_inactive() {
        let section = proton_section(
            skip(&[], vec![999201], vec![], "-x"),
            SteamClientSection::default(),
        );
        assert!(!section_is_active(&section));
    }

    #[test]
    fn steam_client_alone_activates_the_section() {
        let by_app = proton_section(
            SkipDllsSection::default(),
            steam_client(vec![999205], vec![], ""),
        );
        assert!(section_is_active(&by_app));
        let by_flag = proton_section(
            SkipDllsSection::default(),
            steam_client(vec![], vec![], "-steamclient"),
        );
        assert!(section_is_active(&by_flag));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn skip_dlls_app_list_sets_pending_alone() {
        let app = AppId(999201);
        let section = proton_section(
            skip(&["coldloader.dll"], vec![app.0], vec![], ""),
            SteamClientSection::default(),
        );
        assert!(section_is_active(&section));
        on_launch_section(app, &section, "");
        let p = take_pending(app).unwrap();
        assert_eq!(p.skip_dlls, ["coldloader.dll"]);
        assert!(!p.steam_client);
        assert!(!p.loader_fix);
        assert!(p.native_libs.is_empty());
        assert!(p.proton_dll.is_none());
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn skip_dlls_flag_and_exclude() {
        let app = AppId(999202);
        let flagged = proton_section(
            skip(&["coldloader.dll"], vec![], vec![], "-steamclient"),
            SteamClientSection::default(),
        );
        on_launch_section(app, &flagged, "%command%");
        assert!(take_pending(app).is_none());
        on_launch_section(app, &flagged, "-steamclient %command%");
        assert_eq!(take_pending(app).unwrap().skip_dlls, ["coldloader.dll"]);
        let excluded = proton_section(
            skip(
                &["coldloader.dll"],
                vec![app.0],
                vec![app.0],
                "-steamclient",
            ),
            SteamClientSection::default(),
        );
        on_launch_section(app, &excluded, "-steamclient %command%");
        assert!(take_pending(app).is_none());
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn steam_client_is_selected_on_its_own() {
        let app = AppId(999203);
        let section = proton_section(
            skip(&["coldloader.dll"], vec![], vec![], "-skip"),
            steam_client(vec![], vec![], "-steamclient"),
        );
        assert!(section_is_active(&section));
        on_launch_section(app, &section, "-steamclient %command%");
        let p = take_pending(app).unwrap();
        assert!(p.steam_client);
        assert!(p.skip_dlls.is_empty());
        let excluded = proton_section(
            SkipDllsSection::default(),
            steam_client(vec![app.0], vec![app.0], ""),
        );
        on_launch_section(app, &excluded, "");
        assert!(take_pending(app).is_none());
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn one_flag_selects_both() {
        let app = AppId(999204);
        let section = proton_section(
            skip(&["coldloader.dll"], vec![], vec![], "-steamclient"),
            steam_client(vec![], vec![], "-steamclient"),
        );
        on_launch_section(app, &section, "-steamclient %command%");
        let p = take_pending(app).unwrap();
        assert!(p.steam_client);
        assert_eq!(p.skip_dlls, ["coldloader.dll"]);
    }

    #[test]
    fn loader_fix_exclude_wins_over_apps_and_flag() {
        let app = AppId(999105);
        let section = section_with_exclude(vec![app.0], vec![app.0], "-loaderfix");
        on_launch_section(app, &section, "-loaderfix %command%");
        assert!(take_pending(app).is_none());
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn loader_fix_app_list_sets_pending_without_libraries() {
        let app = AppId(999101);
        let section = section(vec![app.0], "");
        assert!(section_is_active(&section));
        on_launch_section(app, &section, "");
        let p = take_pending(app).unwrap();
        assert!(p.loader_fix);
        assert!(p.native_libs.is_empty());
        assert!(p.proton_dll.is_none());
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn loader_fix_flag_requires_the_launch_option() {
        let app = AppId(999102);
        let section = section(vec![], "-loaderfix");
        on_launch_section(app, &section, "PROTON_LOG=1 %command%");
        assert!(take_pending(app).is_none());
        on_launch_section(app, &section, "-loaderfix %command%");
        assert!(take_pending(app).unwrap().loader_fix);
    }

    #[test]
    fn merge_ld_preload_puts_our_libraries_before_steams() {
        let ours = vec!["/home/u/a.so".to_owned(), "/home/u/b.so".to_owned()];
        let steam =
            ":/steam/ubuntu12_32/gameoverlayrenderer.so:/steam/ubuntu12_64/gameoverlayrenderer.so";
        assert_eq!(
            merge_ld_preload(&ours, steam),
            format!("/home/u/a.so:/home/u/b.so:{steam}")
        );
        assert_eq!(merge_ld_preload(&ours, ""), "/home/u/a.so:/home/u/b.so");
    }

    #[test]
    fn merge_ld_preload_skips_duplicates_and_empty_entries() {
        let ours = vec!["/home/u/a.so".to_owned(), String::new()];
        assert_eq!(
            merge_ld_preload(&ours, "/x.so:/home/u/a.so"),
            "/x.so:/home/u/a.so"
        );
        assert_eq!(merge_ld_preload(&[], "/x.so"), "/x.so");
    }

    #[test]
    fn loader_fix_is_off_for_other_apps() {
        let app = AppId(999103);
        let section = section(vec![999104], "");
        on_launch_section(app, &section, "");
        assert!(take_pending(app).is_none());
        assert!(!section_is_active(&LibraryInjectSection::default()));
    }

    #[test]
    fn unconditional_so_sets_pending() {
        let app = AppId(999002);
        let libs = vec![entry(NATIVE, "", vec![], vec![])];
        on_launch_app(app, &libs, "");
        let p = take_pending(app).unwrap();
        assert_eq!(p.native_libs, vec![NATIVE.to_owned()]);
        assert!(p.proton_dll.is_none());
        assert!(take_pending(app).is_none());
    }

    #[test]
    fn app_filter_restricts() {
        let app = AppId(999003);
        let other = AppId(999004);
        let libs = vec![entry(NATIVE, "", vec![other.0], vec![])];
        on_launch_app(app, &libs, "");
        assert!(take_pending(app).is_none());
    }

    #[test]
    fn exclude_wins_over_apps() {
        let app = AppId(999005);
        let libs = vec![entry(NATIVE, "", vec![app.0], vec![app.0])];
        on_launch_app(app, &libs, "");
        assert!(take_pending(app).is_none());
    }

    #[test]
    fn flag_filter_requires_match() {
        let app = AppId(999006);
        let libs = vec![entry(NATIVE, "-onlinefix", vec![], vec![])];
        on_launch_app(app, &libs, "");
        assert!(take_pending(app).is_none());

        on_launch_app(app, &libs, "-onlinefix");
        let p = take_pending(app).unwrap();
        assert_eq!(p.native_libs, vec![NATIVE.to_owned()]);
    }

    #[test]
    fn non_so_non_dll_paths_are_skipped() {
        let app = AppId(999007);
        let libs = vec![entry("/opt/notalib.txt", "", vec![], vec![])];
        on_launch_app(app, &libs, "");
        assert!(take_pending(app).is_none());
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn versioned_so_paths_are_kept() {
        let app = AppId(999008);
        let libs = vec![entry("/opt/mylib.so.1.2", "", vec![], vec![])];
        on_launch_app(app, &libs, "");
        let p = take_pending(app).unwrap();
        assert_eq!(p.native_libs, vec!["/opt/mylib.so.1.2".to_owned()]);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn dll_path_sets_proton_dll() {
        let app = AppId(999011);
        let libs = vec![entry("/opt/mymod.dll", "", vec![], vec![])];
        on_launch_app(app, &libs, "");
        let p = take_pending(app).unwrap();
        assert!(p.native_libs.is_empty());
        assert_eq!(p.proton_dll.as_deref(), Some("/opt/mymod.dll"));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn mixed_so_and_dll() {
        let app = AppId(999012);
        let libs = vec![
            entry("/opt/a.so", "", vec![], vec![]),
            entry("/opt/b.dll", "", vec![], vec![]),
        ];
        on_launch_app(app, &libs, "");
        let p = take_pending(app).unwrap();
        assert_eq!(p.native_libs, vec!["/opt/a.so".to_owned()]);
        assert_eq!(p.proton_dll.as_deref(), Some("/opt/b.dll"));
    }

    #[test]
    fn has_pending_reflects_state() {
        let app = AppId(999010);
        let libs = vec![entry(NATIVE, "", vec![], vec![])];
        on_launch_app(app, &libs, "");
        assert!(has_pending());
        take_pending(app);
    }
}
