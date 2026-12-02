use std::collections::{BTreeMap, BTreeSet};

use vapor_forge_core::Address;

use crate::targets::{is_steam_target_name, steam_target_display_name};
use crate::Result;

const MAX_PROC_MAPS_LINE_LEN: usize = 4096;
const MAX_PROC_MAPS_PATH_LEN: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ModuleRange {
    pub base: Address,
    pub end: Address,
    pub size: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessContext {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub exe: Option<String>,
    pub arch: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcMapsEntry {
    pub range: ModuleRange,
    pub permissions: String,
    pub file_offset: usize,
    pub path: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcMapsModuleInventory {
    pub name: String,
    pub path: String,
    pub entry_count: usize,
    pub range: ModuleRange,
    pub permissions: String,
}

#[derive(Clone, Copy, Debug)]
pub struct ProcessRangeQuery {
    pub address: usize,
    pub len: usize,
    pub read: Option<bool>,
    pub write: Option<bool>,
    pub execute: Option<bool>,
    pub file_backed: bool,
}

#[derive(Debug)]
struct ProcMapsModuleInventoryBuilder {
    name: String,
    path: String,
    entry_count: usize,
    lowest_base: usize,
    highest_end: usize,
    permissions: BTreeSet<String>,
}

pub fn current_process_context() -> ProcessContext {
    ProcessContext {
        pid: std::process::id(),
        ppid: read_parent_pid(),
        exe: std::env::current_exe()
            .ok()
            .map(|path| path.display().to_string()),
        arch: std::env::consts::ARCH,
    }
}

pub fn find_proc_self_maps_targets(max_entries: usize) -> Result<Vec<ProcMapsEntry>> {
    let maps = read_self_maps()?;
    Ok(find_proc_maps_targets_in_text(&maps, max_entries))
}

/// Whether one current-process range is wholly contained in a mapping with the
/// requested read/write/execute permissions.
pub fn current_process_range_has_permissions(
    address: usize,
    len: usize,
    read: bool,
    write: bool,
    execute: bool,
) -> Result<bool> {
    let maps = read_self_maps()?;
    Ok(maps.lines().filter_map(parse_proc_maps_entry).any(|entry| {
        range_is_contained_in_entry(&entry, address, len)
            && (!read || entry.permissions.as_bytes().first() == Some(&b'r'))
            && (!write || entry.permissions.as_bytes().get(1) == Some(&b'w'))
            && (!execute || entry.permissions.as_bytes().get(2) == Some(&b'x'))
    }))
}

/// Every mapping of this process, anonymous ones included.
pub fn read_self_maps_entries() -> Result<Vec<ProcMapsEntry>> {
    Ok(read_self_maps()?
        .lines()
        .filter_map(parse_proc_maps_entry)
        .collect())
}

/// End of the readable memory around `address`: the end of the readable
/// mapping that contains it, extended over adjacent readable mappings.
#[cfg(target_os = "macos")]
pub fn current_process_readable_end(address: usize) -> Result<Option<usize>> {
    Ok(crate::macos::readable_end(address))
}

/// End of the readable memory around `address`: the end of the readable
/// mapping that contains it, extended over adjacent readable mappings.
#[cfg(not(target_os = "macos"))]
pub fn current_process_readable_end(address: usize) -> Result<Option<usize>> {
    let maps = read_self_maps()?;
    Ok(readable_end_in_text(&maps, address))
}

#[cfg(any(not(target_os = "macos"), test))]
pub(crate) fn readable_end_in_text(maps: &str, address: usize) -> Option<usize> {
    let mut end: Option<usize> = None;
    for entry in maps.lines().filter_map(parse_proc_maps_entry) {
        let readable = entry.permissions.as_bytes().first() == Some(&b'r');
        match end {
            None if readable && entry.range.base.0 <= address && address < entry.range.end.0 => {
                end = Some(entry.range.end.0);
            }
            Some(current) if readable && entry.range.base.0 == current => {
                end = Some(entry.range.end.0);
            }
            Some(_) => break,
            None => {}
        }
    }
    end
}

/// Whether one current-process range is file-backed, readable module data and
/// cannot be modified or executed.
pub fn current_process_range_is_readonly_data(address: usize, len: usize) -> Result<bool> {
    let maps = read_self_maps()?;
    Ok(maps.lines().filter_map(parse_proc_maps_entry).any(|entry| {
        range_is_contained_in_entry(&entry, address, len)
            && entry.permissions.as_bytes().first() == Some(&b'r')
            && entry.permissions.as_bytes().get(1) != Some(&b'w')
            && entry.permissions.as_bytes().get(2) != Some(&b'x')
            && entry.path.starts_with('/')
    }))
}

/// Whether every query's range lies in one mapping with the asked access.
#[cfg(target_os = "macos")]
pub fn current_process_ranges_match(queries: &[ProcessRangeQuery]) -> Result<bool> {
    Ok(queries.iter().all(crate::macos::range_matches))
}

/// Whether every query's range lies in one mapping with the asked access,
/// checked against one `/proc/self/maps` snapshot.
#[cfg(not(target_os = "macos"))]
pub fn current_process_ranges_match(queries: &[ProcessRangeQuery]) -> Result<bool> {
    let maps = read_self_maps()?;
    Ok(ranges_match_in_text(&maps, queries))
}

#[cfg(any(not(target_os = "macos"), test))]
pub(crate) fn ranges_match_in_text(maps: &str, queries: &[ProcessRangeQuery]) -> bool {
    let entries = maps
        .lines()
        .filter_map(parse_proc_maps_entry)
        .collect::<Vec<_>>();
    queries.iter().all(|query| {
        entries.iter().any(|entry| {
            range_is_contained_in_entry(entry, query.address, query.len)
                && query.read.is_none_or(|expected| {
                    (entry.permissions.as_bytes().first() == Some(&b'r')) == expected
                })
                && query.write.is_none_or(|expected| {
                    (entry.permissions.as_bytes().get(1) == Some(&b'w')) == expected
                })
                && query.execute.is_none_or(|expected| {
                    (entry.permissions.as_bytes().get(2) == Some(&b'x')) == expected
                })
                && (!query.file_backed || entry.path.starts_with('/'))
        })
    })
}

pub fn summarize_proc_self_maps_targets(
    max_entries: usize,
) -> Result<Vec<ProcMapsModuleInventory>> {
    let maps = read_self_maps()?;
    Ok(summarize_proc_maps_targets_in_text(&maps, max_entries))
}

pub fn summarize_proc_maps_targets(entries: &[ProcMapsEntry]) -> Vec<ProcMapsModuleInventory> {
    let mut modules = BTreeMap::<String, ProcMapsModuleInventoryBuilder>::new();

    for entry in entries {
        let Some(name) = steam_target_display_name(&entry.path) else {
            continue;
        };

        modules
            .entry(entry.path.clone())
            .and_modify(|summary| {
                summary.entry_count += 1;
                summary.lowest_base = summary.lowest_base.min(entry.range.base.0);
                summary.highest_end = summary.highest_end.max(entry.range.end.0);
                summary.permissions.insert(entry.permissions.clone());
            })
            .or_insert_with(|| ProcMapsModuleInventoryBuilder {
                name: name.to_owned(),
                path: entry.path.clone(),
                entry_count: 1,
                lowest_base: entry.range.base.0,
                highest_end: entry.range.end.0,
                permissions: BTreeSet::from([entry.permissions.clone()]),
            });
    }

    modules
        .into_values()
        .map(ProcMapsModuleInventoryBuilder::finish)
        .collect()
}

/// Address-space snapshot of this process in `/proc/self/maps` line format.
#[cfg(target_os = "macos")]
pub fn read_self_maps() -> Result<String> {
    Ok(crate::macos::self_maps())
}

/// Address-space snapshot of this process in `/proc/self/maps` line format.
#[cfg(not(target_os = "macos"))]
pub fn read_self_maps() -> Result<String> {
    Ok(std::fs::read_to_string("/proc/self/maps")?)
}

#[cfg(target_os = "macos")]
fn read_parent_pid() -> Option<u32> {
    // SAFETY: getppid has no preconditions.
    Some(unsafe { libc::getppid() } as u32)
}

#[cfg(not(target_os = "macos"))]
fn read_parent_pid() -> Option<u32> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    parse_parent_pid_from_stat(&stat)
}

#[cfg(any(not(target_os = "macos"), test))]
pub(crate) fn parse_parent_pid_from_stat(stat: &str) -> Option<u32> {
    let after_comm = stat.rsplit_once(") ")?.1;
    after_comm.split_whitespace().nth(1)?.parse().ok()
}

/// Readable, non-executable address ranges of a loaded module, including the
/// anonymous mapping that immediately follows its last named segment.
///
/// That trailing mapping is the module's `.bss`, which `/proc/self/maps` leaves
/// unnamed. A range built only from named entries stops short of every
/// zero-initialised global, which is where a shared library keeps its pointer
/// slots.
pub fn find_proc_self_module_data(name: &str, max_entries: usize) -> Result<Vec<ModuleRange>> {
    let maps = read_self_maps()?;
    Ok(module_data_ranges_in_text(&maps, name, max_entries))
}

pub(crate) fn module_data_ranges_in_text(
    maps: &str,
    name: &str,
    max_entries: usize,
) -> Vec<ModuleRange> {
    let entries: Vec<ProcMapsEntry> = maps.lines().filter_map(parse_proc_maps_entry).collect();
    let named = entries
        .iter()
        .filter(|entry| entry.path.rsplit('/').next() == Some(name))
        .take(max_entries)
        .collect::<Vec<_>>();
    let Some(module_end) = named.iter().map(|entry| entry.range.end.0).max() else {
        return Vec::new();
    };
    let mut ranges: Vec<ModuleRange> = named
        .into_iter()
        .filter(|entry| is_readable_data(&entry.permissions))
        .map(|entry| entry.range)
        .collect();
    // Private anonymous mappings butted against the module, in order, are its
    // .bss. Stop at the first gap or named entry so a neighbouring module's
    // memory is never accepted.
    let mut end = module_end;
    while let Some(entry) = entries.iter().find(|entry| {
        entry.range.base.0 == end && entry.path.is_empty() && entry.permissions.starts_with("rw")
    }) {
        ranges.push(entry.range);
        end = entry.range.end.0;
    }
    ranges
}

fn is_readable_data(permissions: &str) -> bool {
    permissions.starts_with('r') && !permissions.contains('x')
}

pub(crate) fn find_proc_maps_targets_in_text(maps: &str, max_entries: usize) -> Vec<ProcMapsEntry> {
    maps.lines()
        .filter_map(parse_proc_maps_entry)
        .filter(|entry| is_steam_target_name(&entry.path))
        .take(max_entries)
        .collect()
}

pub(crate) fn summarize_proc_maps_targets_in_text(
    maps: &str,
    max_entries: usize,
) -> Vec<ProcMapsModuleInventory> {
    let entries = find_proc_maps_targets_in_text(maps, max_entries);
    summarize_proc_maps_targets(&entries)
}

pub(crate) fn parse_proc_maps_entry(line: &str) -> Option<ProcMapsEntry> {
    if line.len() > MAX_PROC_MAPS_LINE_LEN {
        return None;
    }

    let mut rest = line;
    let range = next_field(&mut rest)?;
    let permissions = next_field(&mut rest)?;
    if permissions.len() > 16 {
        return None;
    }

    let mut bounds = range.splitn(2, '-');
    let start = usize::from_str_radix(bounds.next()?, 16).ok()?;
    let end = usize::from_str_radix(bounds.next()?, 16).ok()?;

    let file_offset = usize::from_str_radix(next_field(&mut rest)?, 16).ok()?;

    for _ in 0..2 {
        next_field(&mut rest)?;
    }

    // Anonymous mappings have no path column; keeping them as empty-path entries
    // is what makes a module's .bss visible. The path is the rest of the line,
    // so one containing spaces stays whole.
    let path = rest.trim();
    if path.len() > MAX_PROC_MAPS_PATH_LEN {
        return None;
    }

    Some(ProcMapsEntry {
        range: ModuleRange {
            base: Address(start),
            end: Address(end),
            size: end.saturating_sub(start),
        },
        permissions: permissions.to_owned(),
        file_offset,
        path: path.to_owned(),
    })
}

/// Split the next whitespace-delimited field off the front of `rest`.
fn next_field<'a>(rest: &mut &'a str) -> Option<&'a str> {
    let trimmed = rest.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    let end = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
    *rest = &trimmed[end..];
    Some(&trimmed[..end])
}

pub(crate) fn range_is_contained_in_entry(
    entry: &ProcMapsEntry,
    address: usize,
    len: usize,
) -> bool {
    if len == 0 || address < entry.range.base.0 {
        return false;
    }
    let Some(end) = address.checked_add(len) else {
        return false;
    };
    end <= entry.range.end.0
}

impl ProcMapsModuleInventoryBuilder {
    fn finish(self) -> ProcMapsModuleInventory {
        ProcMapsModuleInventory {
            name: self.name,
            path: self.path,
            entry_count: self.entry_count,
            range: ModuleRange {
                base: Address(self.lowest_base),
                end: Address(self.highest_end),
                size: self.highest_end.saturating_sub(self.lowest_base),
            },
            permissions: join_permissions(&self.permissions),
        }
    }
}

fn join_permissions(permissions: &BTreeSet<String>) -> String {
    permissions
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(",")
}
