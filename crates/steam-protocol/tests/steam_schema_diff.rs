//! Differential test against Steam's own UserGameStats schema loader.
//!
//! `scripts/steam-schema-diff.sh` runs `steam_schema_dump` (which calls the
//! schema loader inside the real 32-bit steamclient.so) over a corpus of
//! `UserGameStatsSchema_<appid>.bin` files and writes one JSON file per schema.
//! This test parses the same bytes with this crate and compares the results.
//!
//! The corpus is Valve data and is never stored in this repository. Point
//! `STEAM_SCHEMA_DIFF_DIR` at a directory holding `corpus/*.bin` and
//! `steam/*.json`, then run:
//!
//! ```sh
//! STEAM_SCHEMA_DIFF_DIR=... cargo test -p vapor-forge-steam-protocol \
//!     --test steam_schema_diff -- --ignored --nocapture
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::Value;
use vapor_forge_steam_protocol::{parse_achievement_bit_mappings, parse_stat_mappings};

fn hex_bytes(value: &Value) -> Vec<u8> {
    let text = value.as_str().expect("hex string");
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex digit"))
        .collect()
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// What Steam derived from one schema file.
struct SteamView {
    /// Achievements from Steam's achievement table: (stat id, bit) -> name.
    achievements: BTreeMap<(u32, u32), Vec<u8>>,
    /// Accepted ordinary stats (types 1..3): stat id -> (name, type).
    stats: BTreeMap<u32, (Vec<u8>, i64)>,
    /// Accepted achievement stats (type 4) by stat id.
    achievement_stats: BTreeSet<u32>,
    /// (stat id, bit) slots Steam registered more than once, which happens
    /// when several stat keys read as the same id. They are not compared.
    collisions: BTreeSet<(u32, u32)>,
}

fn steam_view(json: &Value) -> SteamView {
    assert_eq!(
        json["init_ok"],
        Value::Bool(true),
        "Steam rejected the schema"
    );
    let mut achievements = BTreeMap::new();
    let mut collisions = BTreeSet::new();
    for achievement in json["achievements"].as_array().expect("achievements") {
        let key = (
            achievement["stat_id"].as_u64().unwrap() as u32,
            achievement["bit"].as_u64().unwrap() as u32,
        );
        if achievements
            .insert(key, hex_bytes(&achievement["name"]))
            .is_some()
        {
            collisions.insert(key);
        }
    }
    let mut stats = BTreeMap::new();
    let mut achievement_stats = BTreeSet::new();
    for stat in json["stats"].as_array().expect("stats") {
        if stat["accepted"] != Value::Bool(true) {
            continue;
        }
        let id = stat["id"].as_i64().unwrap() as u32;
        let steam_type = stat["steam_type"].as_i64().unwrap();
        if steam_type == 4 {
            achievement_stats.insert(id);
        } else {
            let name = stat.get("name").map(hex_bytes).unwrap_or_default();
            stats.insert(id, (name, steam_type));
        }
    }
    SteamView {
        achievements,
        stats,
        achievement_stats,
        collisions,
    }
}

/// Categories that are reported but do not fail the test because the parser
/// skips them on purpose.
const INFORMATIONAL: &[&str] = &[
    // Steam keeps achievements whose name is blank; the parser drops them
    // because a blank key cannot be matched to a stored achievement.
    "achievement_blank_name_skipped",
    // Several stat keys read as the same id (for example "abc" and "0"), so
    // one achievement slot was registered more than once.
    "achievement_slot_collision",
];

#[derive(Default)]
struct Report {
    /// Category -> examples ("appid: detail").
    mismatches: BTreeMap<&'static str, Vec<String>>,
    rows: Vec<String>,
}

impl Report {
    fn add(&mut self, category: &'static str, app: &str, detail: String) {
        self.mismatches
            .entry(category)
            .or_default()
            .push(format!("{app}: {detail}"));
    }
}

fn compare_file(app: &str, bytes: &[u8], steam: &SteamView, report: &mut Report) {
    let before: usize = report.mismatches.values().map(Vec::len).sum();
    let achievements = parse_achievement_bit_mappings(bytes);
    let stats = parse_stat_mappings(bytes);

    match &achievements {
        Ok(ours) => {
            let ours: BTreeMap<(u32, u32), Vec<u8>> = ours
                .iter()
                .map(|m| ((m.stat_id, m.achievement_bit), m.key.as_bytes().to_vec()))
                .collect();
            for key in &steam.collisions {
                report.add(
                    "achievement_slot_collision",
                    app,
                    format!("stat {} bit {} registered more than once", key.0, key.1),
                );
            }
            for (key, name) in &steam.achievements {
                if steam.collisions.contains(key) {
                    continue;
                }
                match ours.get(key) {
                    None if name.iter().all(u8::is_ascii_whitespace) => report.add(
                        "achievement_blank_name_skipped",
                        app,
                        format!("stat {} bit {} has a blank name", key.0, key.1),
                    ),
                    None => report.add(
                        "achievement_missing",
                        app,
                        format!("stat {} bit {} {:?}", key.0, key.1, lossy(name)),
                    ),
                    Some(our_name) if our_name != name => report.add(
                        "achievement_name_differs",
                        app,
                        format!(
                            "stat {} bit {}: steam {:?} ours {:?}",
                            key.0,
                            key.1,
                            lossy(name),
                            lossy(our_name)
                        ),
                    ),
                    Some(_) => {}
                }
            }
            for (key, name) in &ours {
                if !steam.achievements.contains_key(key) && !steam.collisions.contains(key) {
                    report.add(
                        "achievement_extra",
                        app,
                        format!("stat {} bit {} {:?}", key.0, key.1, lossy(name)),
                    );
                }
            }
        }
        Err(error) => report.add(
            "achievement_parse_error",
            app,
            format!(
                "{error:?}; Steam loaded {} achievements",
                steam.achievements.len()
            ),
        ),
    }

    match &stats {
        Ok(ours) => {
            let ours: BTreeMap<u32, (Vec<u8>, Option<i64>)> = ours
                .iter()
                .map(|m| (m.stat_id, (m.key.as_bytes().to_vec(), m.value_type)))
                .collect();
            for (id, (name, steam_type)) in &steam.stats {
                match ours.get(id) {
                    None => report.add(
                        "stat_missing",
                        app,
                        format!("stat {id} {:?} type {steam_type}", lossy(name)),
                    ),
                    Some((our_name, our_type)) => {
                        if our_name != name {
                            report.add(
                                "stat_name_differs",
                                app,
                                format!(
                                    "stat {id}: steam {:?} ours {:?}",
                                    lossy(name),
                                    lossy(our_name)
                                ),
                            );
                        }
                        match our_type {
                            None => report.add(
                                "stat_type_unresolved",
                                app,
                                format!("stat {id} {:?}: steam type {steam_type}", lossy(name)),
                            ),
                            Some(our_type) if our_type != steam_type => report.add(
                                "stat_type_differs",
                                app,
                                format!(
                                    "stat {id} {:?}: steam {steam_type} ours {our_type}",
                                    lossy(name)
                                ),
                            ),
                            Some(_) => {}
                        }
                    }
                }
            }
            for (id, (name, _)) in &ours {
                if !steam.stats.contains_key(id) {
                    let category = if steam.achievement_stats.contains(id) {
                        "stat_extra_achievement_stat"
                    } else {
                        "stat_extra"
                    };
                    report.add(category, app, format!("stat {id} {:?}", lossy(name)));
                }
            }
        }
        Err(error) => report.add(
            "stat_parse_error",
            app,
            format!("{error:?}; Steam loaded {} stats", steam.stats.len()),
        ),
    }

    let after: usize = report.mismatches.values().map(Vec::len).sum();
    report.rows.push(format!(
        "{app:>9} {:>6} {:>6} {:>6} {:>6} {:>6}",
        steam.stats.len(),
        stats.as_ref().map(Vec::len).unwrap_or(0),
        steam.achievements.len(),
        achievements.as_ref().map(Vec::len).unwrap_or(0),
        after - before
    ));
}

fn corpus_pairs(root: &Path) -> Vec<(String, PathBuf, PathBuf)> {
    let mut pairs = Vec::new();
    for entry in std::fs::read_dir(root.join("steam")).expect("steam/ JSON directory") {
        let path = entry.unwrap().path();
        let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
            continue;
        };
        let Some(app) = stem.strip_prefix("UserGameStatsSchema_") else {
            continue;
        };
        let bin = root.join("corpus").join(format!("{stem}.bin"));
        assert!(bin.exists(), "missing corpus file {}", bin.display());
        pairs.push((app.to_owned(), bin, path));
    }
    pairs.sort_by_key(|(app, _, _)| app.parse::<u64>().unwrap_or(u64::MAX));
    pairs
}

#[test]
#[ignore = "needs STEAM_SCHEMA_DIFF_DIR from scripts/steam-schema-diff.sh"]
fn schema_mappings_match_steam() {
    let root = PathBuf::from(
        std::env::var_os("STEAM_SCHEMA_DIFF_DIR").expect("STEAM_SCHEMA_DIFF_DIR is not set"),
    );
    let pairs = corpus_pairs(&root);
    assert!(!pairs.is_empty(), "no Steam JSON files found");

    let mut report = Report::default();
    for (app, bin, json) in &pairs {
        let bytes = std::fs::read(bin).unwrap();
        let json: Value = serde_json::from_slice(&std::fs::read(json).unwrap()).unwrap();
        compare_file(app, &bytes, &steam_view(&json), &mut report);
    }

    println!("steam-protocol vs steamclient.so");
    println!("    appid  stats   ours  achv.   ours  diffs");
    for row in &report.rows {
        println!("{row}");
    }
    for (category, examples) in &report.mismatches {
        let note = if INFORMATIONAL.contains(category) {
            " (informational)"
        } else {
            ""
        };
        println!("\n{category}{note}: {} mismatches", examples.len());
        for example in examples.iter().take(8) {
            println!("  {example}");
        }
    }
    let total: usize = report.mismatches.values().map(Vec::len).sum();
    let failing: usize = report
        .mismatches
        .iter()
        .filter(|(category, _)| !INFORMATIONAL.contains(category))
        .map(|(_, examples)| examples.len())
        .sum();
    println!(
        "\nfiles: {}, mismatches: {total} ({failing} failing)",
        pairs.len()
    );
    assert_eq!(failing, 0, "parser output differs from Steam");
}
