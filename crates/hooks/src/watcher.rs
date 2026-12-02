#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use tracing::{debug, info, warn};
use vapor_forge_config::RuntimeConfig;
use vapor_forge_scripting::{ManifestCodeProvider, RegistryHandle, ScriptRuntime};

use crate::client::install::RuntimeSnapshot;
use crate::platform::{DirEvent, DirWatcher, WatchId};

#[derive(Debug, Clone, Copy)]
enum LuaChange {
    Upsert,
    Remove,
}

/// What a batch of watcher events changed.
#[derive(Default)]
struct Changes {
    config: bool,
    lua: HashMap<PathBuf, LuaChange>,
    lua_order: Vec<PathBuf>,
    script_dirs: bool,
    /// Events were dropped, so any watched file may have changed.
    lost: bool,
}

impl Changes {
    fn any(&self) -> bool {
        self.config || !self.lua.is_empty() || self.script_dirs || self.lost
    }
}

#[derive(Default)]
struct WatchTarget {
    config_names: HashSet<OsString>,
    scripts: bool,
    script_dir_names: HashSet<OsString>,
}

#[derive(Default)]
struct WatchSet {
    paths: HashMap<PathBuf, WatchId>,
    dirs: HashMap<WatchId, PathBuf>,
    targets: HashMap<WatchId, WatchTarget>,
}

pub(crate) fn start(
    base_config_store: &'static ArcSwap<RuntimeConfig>,
    runtime_store: &'static ArcSwap<RuntimeSnapshot>,
    path: PathBuf,
) {
    std::thread::Builder::new()
        .name("config-script-watcher".into())
        .spawn(move || watch_loop(path, base_config_store, runtime_store))
        .ok();
}

fn watch_loop(
    path: PathBuf,
    base_config_store: &'static ArcSwap<RuntimeConfig>,
    runtime_store: &'static ArcSwap<RuntimeSnapshot>,
) {
    let mut watcher = match DirWatcher::new() {
        Ok(watcher) => watcher,
        Err(error) => {
            warn!(%error, "watcher: init failed");
            return;
        }
    };
    let mut watches = WatchSet::default();
    register_config_watch(&mut watcher, &mut watches, &path);
    refresh_script_watches(&mut watcher, &mut watches, &base_config_store.load());

    loop {
        let events = match watcher.wait() {
            Ok(events) => events,
            Err(error) => {
                warn!(%error, "watcher: wait failed");
                return;
            }
        };

        let mut changes = Changes::default();
        for event in &events {
            classify_event(&watches, event, &mut changes);
        }

        if changes.any() {
            std::thread::sleep(std::time::Duration::from_millis(50));
            match watcher.drain() {
                Ok(events) => {
                    for event in &events {
                        classify_event(&watches, event, &mut changes);
                    }
                }
                Err(error) => warn!(%error, "watcher: failed to drain debounced events"),
            }
            if changes.lost {
                warn!("watcher: change events were dropped, reloading config and Lua scripts");
                let reloaded = reload_config(&path, |base_config| {
                    publish_full_rebuild(
                        base_config,
                        base_config_store,
                        runtime_store,
                        "config and Lua scripts reloaded",
                    );
                });
                if !reloaded {
                    publish_full_rebuild(
                        (**base_config_store.load()).clone(),
                        base_config_store,
                        runtime_store,
                        "Lua scripts reloaded",
                    );
                }
                refresh_script_watches(&mut watcher, &mut watches, &base_config_store.load());
            } else if changes.config {
                if reload_config(&path, |base_config| {
                    publish_full_rebuild(
                        base_config,
                        base_config_store,
                        runtime_store,
                        "config and Lua scripts reloaded",
                    );
                }) {
                    refresh_script_watches(&mut watcher, &mut watches, &base_config_store.load());
                }
            } else {
                if changes.script_dirs {
                    refresh_script_watches(&mut watcher, &mut watches, &base_config_store.load());
                }
                if !changes.lua.is_empty() {
                    apply_lua_changes(
                        &changes.lua_order,
                        &changes.lua,
                        base_config_store,
                        runtime_store,
                    );
                }
            }
        }
    }
}

fn apply_lua_changes(
    order: &[PathBuf],
    changes: &HashMap<PathBuf, LuaChange>,
    base_config_store: &'static ArcSwap<RuntimeConfig>,
    runtime_store: &'static ArcSwap<RuntimeSnapshot>,
) {
    let snapshot = runtime_store.load();
    let Some(handle) = snapshot.script_registry.clone() else {
        // No live registry — fall back to full rebuild.
        publish_full_rebuild(
            (**base_config_store.load()).clone(),
            base_config_store,
            runtime_store,
            "Lua scripts reloaded",
        );
        return;
    };
    drop(snapshot);

    for path in order {
        match changes.get(path).copied().unwrap_or(LuaChange::Upsert) {
            LuaChange::Remove => {
                handle.unload_file(path);
                debug!(path = %path.display(), "watcher: unload lua");
            }
            LuaChange::Upsert => match std::fs::read_to_string(path) {
                Ok(source) => {
                    let errors = handle.parse_file(path, &source);
                    for error in errors {
                        warn!(path = %path.display(), %error, "watcher: lua parse error");
                    }
                    debug!(path = %path.display(), "watcher: parse lua");
                }
                Err(error) => {
                    warn!(path = %path.display(), %error, "watcher: lua file read failed");
                }
            },
        }
    }

    publish_incremental(&handle, base_config_store, runtime_store);
}

fn classify_event(watches: &WatchSet, event: &DirEvent, changes: &mut Changes) {
    let (watch, name, removed) = match event {
        DirEvent::Entry {
            watch,
            name,
            removed,
        } => (*watch, name.as_os_str(), *removed),
        DirEvent::Overflow => {
            changes.lost = true;
            return;
        }
    };
    let Some(target) = watches.targets.get(&watch) else {
        return;
    };
    if target.config_names.contains(name) {
        changes.config = true;
    }
    if target.scripts && Path::new(name).extension() == Some(OsStr::new("lua")) {
        let Some(dir) = watches.dirs.get(&watch) else {
            return;
        };
        let full = dir.join(name);
        let action = if removed {
            LuaChange::Remove
        } else {
            LuaChange::Upsert
        };
        if changes.lua.insert(full.clone(), action).is_none() {
            changes.lua_order.push(full);
        }
    }
    if target.script_dir_names.contains(name) {
        changes.script_dirs = true;
    }
}

fn register_config_watch(watcher: &mut DirWatcher, watches: &mut WatchSet, path: &Path) {
    let Some(filename) = path.file_name() else {
        return;
    };
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if let Some(wd) = add_watch(watcher, watches, dir) {
        watches
            .targets
            .entry(wd)
            .or_default()
            .config_names
            .insert(filename.to_owned());
        info!(path = %path.display(), "watcher: watching config");
    }
}

fn refresh_script_watches(
    watcher: &mut DirWatcher,
    watches: &mut WatchSet,
    config: &RuntimeConfig,
) {
    let desired = crate::client::install::build_script_dirs(config)
        .into_iter()
        .map(|dir| absolute_path(expand_dir(&dir)))
        .collect::<HashSet<_>>();
    refresh_script_watches_for_paths(watcher, watches, desired);
}

fn refresh_script_watches_for_paths(
    watcher: &mut DirWatcher,
    watches: &mut WatchSet,
    desired: impl IntoIterator<Item = PathBuf>,
) {
    for target in watches.targets.values_mut() {
        target.scripts = false;
        target.script_dir_names.clear();
    }

    for path in desired {
        if let Some((parent, name)) = script_watch_anchor(&path) {
            if let Some(wd) = add_watch(watcher, watches, &parent) {
                let inserted = watches
                    .targets
                    .entry(wd)
                    .or_default()
                    .script_dir_names
                    .insert(name);
                if inserted {
                    info!(path = %path.display(), parent = %parent.display(), "watcher: watching for Lua script directory");
                }
            }
        }

        if path.is_dir() {
            if let Some(wd) = add_watch(watcher, watches, &path) {
                let target = watches.targets.entry(wd).or_default();
                if !target.scripts {
                    info!(path = %path.display(), "watcher: watching Lua scripts");
                }
                target.scripts = true;
            }
        }
    }

    let stale = watches
        .targets
        .iter()
        .filter(|(_, target)| {
            !target.scripts && target.config_names.is_empty() && target.script_dir_names.is_empty()
        })
        .map(|(wd, _)| *wd)
        .collect::<Vec<_>>();
    for wd in stale {
        watcher.remove(wd);
        watches.targets.remove(&wd);
        watches.dirs.remove(&wd);
        watches.paths.retain(|_, existing| existing != &wd);
    }
}

fn absolute_path(path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        std::env::current_dir()
            .map(|current| current.join(&path))
            .unwrap_or(path)
    }
}

/// Return the nearest existing parent to watch and the next path component
/// whose creation or removal means script watches must be refreshed.
fn script_watch_anchor(path: &Path) -> Option<(PathBuf, OsString)> {
    let mut child = path.to_path_buf();
    loop {
        let parent = child.parent()?;
        if parent.is_dir() {
            return child
                .file_name()
                .map(|name| (parent.to_path_buf(), name.to_owned()));
        }
        child = parent.to_path_buf();
    }
}

fn add_watch(watcher: &mut DirWatcher, watches: &mut WatchSet, path: &Path) -> Option<WatchId> {
    if let Some(wd) = watches.paths.get(path) {
        return Some(*wd);
    }
    match watcher.add(path) {
        Ok(wd) => {
            watches.paths.insert(path.to_path_buf(), wd);
            watches.dirs.insert(wd, path.to_path_buf());
            watches.targets.entry(wd).or_default();
            Some(wd)
        }
        Err(error) => {
            warn!(%error, path = %path.display(), "watcher: add watch failed");
            None
        }
    }
}

fn expand_dir(dir: &str) -> PathBuf {
    vapor_forge_core::paths::expand_home(dir)
}

fn reload_config(path: &Path, publish: impl FnOnce(RuntimeConfig)) -> bool {
    match RuntimeConfig::load(path) {
        Ok(loaded) => {
            crate::client::install::warn_ignored_keys(path, &loaded.ignored);
            publish(loaded.config);
            true
        }
        Err(error) => {
            warn!(%error, "watcher: config reload failed, keeping previous runtime");
            false
        }
    }
}

fn publish_full_rebuild(
    base_config: RuntimeConfig,
    base_config_store: &'static ArcSwap<RuntimeConfig>,
    runtime_store: &'static ArcSwap<RuntimeSnapshot>,
    message: &'static str,
) {
    let (new_config, new_script_runtime) = crate::client::install::build_runtime(&base_config);
    finalize_snapshot(
        base_config,
        new_config,
        new_script_runtime,
        base_config_store,
        runtime_store,
        message,
    );
}

fn publish_incremental(
    handle: &RegistryHandle,
    base_config_store: &'static ArcSwap<RuntimeConfig>,
    runtime_store: &'static ArcSwap<RuntimeSnapshot>,
) {
    let base_config = (**base_config_store.load()).clone();
    let state = handle.snapshot_state();
    let (has_basic, has_extended) = handle.provider_functions();
    let manifest_code_provider = if has_basic || has_extended {
        // Force provider construction by re-running Manifest lookups through a
        // fresh dummy call: the persistent handle already carries the callback
        // set, so we only need to advertise availability upward.
        Some(ManifestCodeProvider::from(
            handle.clone(),
            has_basic,
            has_extended,
        ))
    } else {
        None
    };
    let new_config = crate::client::install::merge_script_apps(base_config.clone(), &state.apps);
    let new_script_runtime = ScriptRuntime {
        state,
        manifest_code_provider,
        registry: Some(handle.clone()),
    };
    finalize_snapshot(
        base_config,
        new_config,
        new_script_runtime,
        base_config_store,
        runtime_store,
        "Lua scripts reloaded",
    );
}

fn finalize_snapshot(
    base_config: RuntimeConfig,
    new_config: RuntimeConfig,
    new_script_runtime: ScriptRuntime,
    base_config_store: &'static ArcSwap<RuntimeConfig>,
    runtime_store: &'static ArcSwap<RuntimeSnapshot>,
    message: &'static str,
) {
    let new_script_state = &new_script_runtime.state;
    let inject_count = new_config.apps.inject().len();
    let dlc_count: usize = new_config
        .apps
        .inject()
        .iter()
        .map(|app| app.dlc.len())
        .sum();
    let controlled =
        vapor_forge_features::package::controlled_app_ids(&new_config, &new_script_state.apps);
    base_config_store.store(Arc::new(base_config));
    let snapshot = RuntimeSnapshot::new(new_config, new_script_runtime);
    let previous = runtime_store.load();
    let metadata_refreshes: Vec<_> = snapshot
        .purchase_time_app_ids()
        .into_iter()
        .filter(|&app_id| previous.purchase_time(app_id) != snapshot.purchase_time(app_id))
        .collect();
    let service_config = Arc::clone(&snapshot.config);
    runtime_store.store(Arc::new(snapshot));
    if let Some(queue) = crate::netpacket::cloud_rpc_queue() {
        queue.invalidate_local_gc();
    }
    crate::client::install::ensure_runtime_services_for_config(&service_config);
    crate::achievement_worker::notify_context_changed();
    crate::playtime_worker::notify_context_changed();
    crate::account_downlink_worker::notify_context_changed();
    crate::client::user_stats::notify_context_changed();
    crate::netpacket::notify_stats_context_changed();
    crate::client::package::queue_reload(controlled);
    crate::ui::install::queue_metadata_refreshes(metadata_refreshes);

    info!(inject = inject_count, dlc = dlc_count, message);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    fn unique_temp_dir() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "vapor-forge-watcher-{}-{nonce}",
            std::process::id()
        ))
    }

    /// Classify every change already observable, without waiting.
    ///
    /// Both backends see a change this thread just made as soon as the call that
    /// made it returns: inotify queues the event before the syscall returns, and the
    /// snapshot comparison reads the directory now. That makes draining the right
    /// way to assert an event did *not* happen.
    fn drain_flags(watcher: &mut DirWatcher, watches: &WatchSet) -> (bool, bool, bool) {
        let mut changes = Changes::default();
        for event in watcher.drain().expect("drain watched directories") {
            classify_event(watches, &event, &mut changes);
        }
        (changes.config, !changes.lua.is_empty(), changes.script_dirs)
    }

    /// Drain until an event this test is waiting for shows up, or the limit expires.
    ///
    /// Only a change made by another thread or process can be genuinely pending here,
    /// so the limit is a hang detector rather than a budget the happy path spends.
    fn wait_for_flags(watcher: &mut DirWatcher, watches: &WatchSet) -> (bool, bool, bool) {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let flags = drain_flags(watcher, watches);
            if flags.0 || flags.1 || flags.2 || Instant::now() >= deadline {
                return flags;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn notices_script_directory_created_after_watcher_startup() {
        let root = unique_temp_dir();
        fs::create_dir_all(&root).unwrap();
        let scripts = root.join("missing").join("lua");
        let mut watcher = DirWatcher::new().unwrap();
        let mut watches = WatchSet::default();

        refresh_script_watches_for_paths(&mut watcher, &mut watches, [scripts.clone()]);
        fs::create_dir_all(&scripts).unwrap();

        let (_, lua_changed, script_dirs_changed) = wait_for_flags(&mut watcher, &watches);
        assert!(!lua_changed);
        assert!(script_dirs_changed);

        refresh_script_watches_for_paths(&mut watcher, &mut watches, [scripts.clone()]);
        fs::write(scripts.join("736260.lua"), "addappid(736260)\n").unwrap();

        let (_, lua_changed, _) = wait_for_flags(&mut watcher, &watches);
        assert!(lua_changed);

        drop(watcher);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn dropped_events_mark_every_file_changed() {
        let watches = WatchSet::default();
        let mut changes = Changes::default();
        classify_event(&watches, &DirEvent::Overflow, &mut changes);
        assert!(changes.lost);
        assert!(changes.any());
    }

    #[test]
    fn config_reload_does_not_write_the_watched_file() {
        let root = unique_temp_dir();
        fs::create_dir_all(&root).unwrap();
        let path = root.join("config.toml");
        let contents = "[runtime]\ndiagnostics = true\n";
        fs::write(&path, contents).unwrap();

        let mut watcher = DirWatcher::new().unwrap();
        let mut watches = WatchSet::default();
        register_config_watch(&mut watcher, &mut watches, &path);

        let mut rebuilds = 0;
        assert!(reload_config(&path, |config| {
            assert!(config.runtime.diagnostics);
            rebuilds += 1;
        }));
        assert_eq!(rebuilds, 1);
        assert_eq!(fs::read_to_string(&path).unwrap(), contents);

        let (config_changed, lua_changed, script_dirs_changed) =
            drain_flags(&mut watcher, &watches);
        assert!(!config_changed);
        assert!(!lua_changed);
        assert!(!script_dirs_changed);

        drop(watcher);
        fs::remove_dir_all(root).unwrap();
    }
}
