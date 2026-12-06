use crate::template::{parse_commented_section_header, CommentedSectionHeader, TEMPLATE_EXAMPLES};
use crate::{
    AppCategory, AppId, CloudBackendMode, ManifestProvider, ManifestResponseFormat, ManifestSource,
    RuntimeConfig, TicketCacheMode, UpdateChannel, CONFIG_TEMPLATE,
};

#[test]
fn parses_empty_config() {
    let config: RuntimeConfig = toml::from_str("").expect("empty config should parse");
    assert!(!config.has_any_inject_apps());
    assert!(config.should_bypass_sharing(AppId(480)));
    assert!(config.toast.enabled);
    assert!(config.toast.init);
    assert!(config.toast.update);
    assert_eq!(config.toast.update_channel, UpdateChannel::Release);
    assert_eq!(config.debug.control_api, cfg!(debug_assertions));
}

#[test]
fn parses_the_update_channel() {
    let config: RuntimeConfig = toml::from_str("[toast]\nupdate_channel = \"prerelease\"")
        .expect("pre-release channel should parse");
    assert_eq!(config.toast.update_channel, UpdateChannel::Prerelease);
    assert!(toml::from_str::<RuntimeConfig>("[toast]\nupdate_channel = \"nightly\"").is_err());
}

#[test]
fn ignores_and_reports_unknown_fields_in_every_config_table() {
    let cases = [
        ("root", "unknown = true"),
        ("runtime", "[runtime]\nunknown = true"),
        ("toast", "[toast]\nunknown = true"),
        ("debug", "[debug]\nunknown = true"),
        ("apps", "[apps]\nunknown = true"),
        ("apps.inject", "[[apps.inject]]\nid = 480\nunknown = true"),
        ("apps.shared", "[apps.shared]\nunknown = true"),
        ("cloud", "[cloud]\nunknown = true"),
        ("cloud.local", "[cloud.local]\nunknown = true"),
        (
            "cloud.local.syncthing",
            "[cloud.local.syncthing]\nunknown = true",
        ),
        ("cloud.cumulus", "[cloud.cumulus]\nunknown = true"),
        ("scripting", "[scripting]\nunknown = true"),
        ("achievements", "[achievements]\nunknown = true"),
        (
            "app_avatar.rules",
            "[[app_avatar.rules]]\nflag = \"-test\"\navatar = 480\nunknown = true",
        ),
        ("library_inject", "[library_inject]\nunknown = true"),
        (
            "library_inject.libs",
            "[[library_inject.libs]]\npath = \"/tmp/test.so\"\nunknown = true",
        ),
        ("ticket", "[ticket]\nunknown = true"),
        ("manifest", "[manifest]\nunknown = true"),
    ];

    for (name, text) in cases {
        let loaded = RuntimeConfig::parse(text)
            .unwrap_or_else(|error| panic!("{name} should parse: {error}"));
        let expected = if name == "root" {
            "unknown".to_owned()
        } else {
            format!("{name}.unknown")
        };
        // Array tables report their element index, e.g. `apps.inject.0.unknown`.
        let reported = loaded
            .ignored
            .iter()
            .map(|key| key.replace(".0.", "."))
            .collect::<Vec<_>>();
        assert_eq!(reported, [expected], "unexpected {name} report");
    }
}

#[test]
fn a_renamed_option_does_not_discard_the_config() {
    let loaded = RuntimeConfig::parse(
        "[runtime]\nlog_level = \"debug\"\npatterns_url = \"https://example.invalid/{arch}.toml\"\n",
    )
    .expect("a stale key should not reject the config");
    assert_eq!(loaded.config.runtime.log_level, "debug");
    assert_eq!(loaded.ignored, ["runtime.patterns_url"]);
}

#[test]
fn app_avatar_rejects_non_app_id_keys() {
    let error = toml::from_str::<RuntimeConfig>("[app_avatar]\nname = 480")
        .expect_err("app_avatar should reject unknown keys");

    assert!(error.to_string().contains("unknown field `name`"));
}

#[test]
fn steam_id_maps_app_ids_to_individual_steam_ids() {
    let config: RuntimeConfig =
        toml::from_str("[steam_id]\n480 = 76561202255233023\n").expect("steam_id should parse");

    assert_eq!(config.steam_id.get(AppId(480)), Some(76561202255233023));
    assert_eq!(config.steam_id.get(AppId(730)), None);
}

#[test]
fn steam_id_rejects_invalid_keys_and_values() {
    let cases = [
        (
            "[steam_id]\nname = 76561202255233023",
            "unknown field `name`",
        ),
        ("[steam_id]\n0 = 76561202255233023", "unknown field `0`"),
        ("[steam_id]\n480 = 0", "not an individual SteamID64"),
        // Clan account type in the public universe.
        (
            "[steam_id]\n480 = 103582791429521412",
            "not an individual SteamID64",
        ),
        ("[steam_id]\n480 = \"76561202255233023\"", "invalid type"),
    ];
    for (text, expected) in cases {
        let error = toml::from_str::<RuntimeConfig>(text)
            .expect_err(&format!("{text:?} should be rejected"));
        assert!(
            error.to_string().contains(expected),
            "unexpected error for {text:?}: {error}"
        );
    }
}

#[test]
fn template_parses_and_keeps_safe_defaults() {
    let config: RuntimeConfig = toml::from_str(CONFIG_TEMPLATE).expect("template should parse");
    assert_eq!(config.runtime.log_level, "info");
    assert!(!config.runtime.diagnostics);
    assert!(config.toast.enabled);
    assert!(config.toast.init);
    assert!(config.toast.update);
    assert!(config.apps.shared.enabled);
    assert!(!config.has_any_inject_apps());
    assert!(!config.cloud_enabled_for_controlled_apps());
    assert_eq!(config.cloud.backend, CloudBackendMode::Disabled);
    assert!(!config.cloud.local.syncthing.enabled);
    assert_eq!(config.cloud.local.syncthing.url, "http://127.0.0.1:8384");
    assert!(config.cloud.local.syncthing.api_key.is_empty());
    assert!(config.cloud.local.syncthing.folder_id.is_empty());
    assert_eq!(config.ticket.cache, TicketCacheMode::Disk);
    assert!(!config.ticket.auto_delegate);
    assert_eq!(
        config.manifest.providers,
        vec![
            ManifestSource::BuiltIn(ManifestProvider::Pool20770407),
            ManifestSource::BuiltIn(ManifestProvider::ManifestDex),
            ManifestSource::BuiltIn(ManifestProvider::OpenSteamTool),
            ManifestSource::BuiltIn(ManifestProvider::Wudrm),
            ManifestSource::BuiltIn(ManifestProvider::SteamRun),
        ]
    );
    assert_eq!(config.manifest.timeout_connect_ms, 5000);
    assert_eq!(config.manifest.timeout_ms, 15000);
    assert_eq!(config.manifest.min_interval_ms, 1000);
}

#[test]
fn manifest_custom_provider_takes_valve_shaped_urls() {
    // 20770407-style providers mint codes through licensed accounts and so
    // take Valve's own (depot, manifest) shape rather than the gid alone.
    let config = toml::from_str::<RuntimeConfig>(
        r#"
[manifest]
providers = [
    { name = "pool", url = "https://example.test/manifest/{depotId}/{gid}", min_interval_ms = 2000 },
    "manifestdex",
]
"#,
    )
    .expect("a depot-shaped custom provider should parse");

    let pool = &config.manifest.providers[0];
    assert!(pool.rejection().is_none());
    assert_eq!(
        pool.resolve_url(730, 731, 555),
        "https://example.test/manifest/731/555"
    );
    assert_eq!(
        pool.min_interval(config.manifest.min_interval_ms),
        std::time::Duration::from_millis(2000)
    );

    // Built-ins fall back to the section default.
    assert_eq!(
        config.manifest.providers[1].min_interval(config.manifest.min_interval_ms),
        std::time::Duration::from_millis(1000)
    );
}

#[test]
fn targets_url_default_is_identical_in_both_compiled_copies() {
    // Two literals ship in the binary and each wins in a different situation:
    // an existing config file without the key falls through to the serde
    // default, while a first run writes CONFIG_TEMPLATE and reads that back.
    // Nothing links them, so a one-sided edit would silently hand new and old
    // installs different hotfix sources.
    let from_serde = toml::from_str::<RuntimeConfig>("[runtime]\nlog_level = \"info\"\n")
        .expect("a config without targets_url should parse")
        .runtime
        .targets_url;
    let from_template = toml::from_str::<RuntimeConfig>(crate::CONFIG_TEMPLATE)
        .expect("the shipped template should parse")
        .runtime
        .targets_url;

    assert_eq!(
        from_serde, from_template,
        "res/config.default.toml and default_targets_url() have drifted apart"
    );
    assert_eq!(from_serde, RuntimeConfig::default().runtime.targets_url);
    assert!(from_serde.contains("{platform}"));
    assert!(from_serde.contains("{arch}"));
}

#[test]
fn manifest_rejects_unknown_providers() {
    let error =
        toml::from_str::<RuntimeConfig>("[manifest]\nproviders = [\"opensteamtool\", \"unknown\"]")
            .expect_err("unknown manifest provider should be rejected");

    assert!(error.to_string().contains("unknown variant `unknown`"));
}

#[test]
fn manifest_accepts_custom_providers_inline() {
    let config = toml::from_str::<RuntimeConfig>(
        r#"
[manifest]
providers = [
    "manifestdex",
    { name = "mirror", url = "https://my.mirror/{gid}", user_agent = "MyClient/1.0" },
    { name = "jsonsrc", url = "https://json.example/{gid}", format = "json", json_field = "code" },
]
"#,
    )
    .expect("custom providers should parse");

    assert_eq!(config.manifest.providers.len(), 3);
    assert_eq!(
        config.manifest.providers[0],
        ManifestSource::BuiltIn(ManifestProvider::ManifestDex)
    );

    let mirror = &config.manifest.providers[1];
    assert_eq!(mirror.name(), "mirror");
    assert_eq!(mirror.url_template(), "https://my.mirror/{gid}");
    assert_eq!(mirror.user_agent(), Some("MyClient/1.0"));
    assert_eq!(mirror.response_format(), ManifestResponseFormat::Plain);

    let json_source = &config.manifest.providers[2];
    assert_eq!(json_source.response_format(), ManifestResponseFormat::Json);
    assert_eq!(json_source.json_field(), Some("code"));

    assert!(config.manifest.rejections().is_empty());
}

#[test]
fn manifest_custom_providers_may_span_multiple_lines() {
    // Multi-line inline tables are a TOML 1.1 feature; the parser must keep
    // accepting them, because the documented custom-provider form relies on
    // one field per line staying readable and commentable.
    let config = toml::from_str::<RuntimeConfig>(
        r#"
[manifest]
providers = [
    "manifestdex",
    {
        name = "mirror",
        url = "https://my.mirror/{gid}",
        user_agent = "MyClient/1.0",
    },
]
"#,
    )
    .expect("multi-line inline tables should parse");

    assert_eq!(config.manifest.providers.len(), 2);
    assert_eq!(config.manifest.providers[1].name(), "mirror");
    assert_eq!(
        config.manifest.providers[1].user_agent(),
        Some("MyClient/1.0")
    );
    assert!(config.manifest.rejections().is_empty());
}

#[test]
fn manifest_custom_provider_reports_unknown_keys() {
    let loaded = RuntimeConfig::parse(
        r#"
[manifest]
providers = [{ name = "mirror", url = "https://x/{gid}", agent = "typo" }]
"#,
    )
    .expect("an unknown key should not reject the config");

    assert_eq!(loaded.ignored, ["manifest.providers.0.agent"]);
}

#[test]
fn manifest_rejections_name_malformed_custom_entries() {
    let config = toml::from_str::<RuntimeConfig>(
        r#"
[manifest]
providers = [
    { name = "nogid", url = "https://my.mirror/latest" },
    { name = "badscheme", url = "ftp://my.mirror/{gid}" },
    { name = "nofield", url = "https://x/{gid}", format = "json" },
    "manifestdex",
    { name = "manifestdex", url = "https://dup/{gid}" },
]
"#,
    )
    .expect("malformed entries still parse; they are rejected at use time");

    let rejections = config.manifest.rejections();
    assert_eq!(rejections.len(), 4, "{rejections:?}");
    assert!(rejections[0].contains("{gid}"));
    assert!(rejections[1].contains("http://"));
    assert!(rejections[2].contains("json_field"));
    assert!(rejections[3].contains("duplicate"));

    // A valid entry alongside broken ones is left usable.
    assert!(config.manifest.providers[3].rejection().is_none());
}

#[test]
fn template_example_metadata_matches_default_template() {
    let dry_run = RuntimeConfig::sync_default_template_dry_run(CONFIG_TEMPLATE)
        .expect("template dry-run should succeed");
    let expected = TEMPLATE_EXAMPLES
        .iter()
        .map(|example| (*example).to_owned())
        .collect::<Vec<_>>();

    assert!(!dry_run.changed);
    assert_eq!(dry_run.kept_commented_examples, expected);
    assert!(dry_run.pruned_commented_examples.is_empty());
}

#[test]
fn commented_section_header_is_not_runtime_config() {
    let config: RuntimeConfig =
        toml::from_str("#[debug]\n# control_api = false\n").expect("comment should parse");

    assert_eq!(config.debug.control_api, cfg!(debug_assertions));
    assert_eq!(
        parse_commented_section_header("#[debug]\n"),
        Some(CommentedSectionHeader {
            path: vec!["debug".to_owned()],
            array: false,
        })
    );
    assert_eq!(
        parse_commented_section_header("# [[apps.inject]]\n"),
        Some(CommentedSectionHeader {
            path: vec!["apps".to_owned(), "inject".to_owned()],
            array: true,
        })
    );
}

#[test]
fn write_default_template_does_not_overwrite() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock should be after epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vapor-forge-config-test-{}-{unique}",
        std::process::id()
    ));
    let path = dir.join("config.toml");

    RuntimeConfig::write_default_template(&path).expect("first write should create template");
    let err = RuntimeConfig::write_default_template(&path)
        .expect_err("second write must not overwrite existing config");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);

    let written = std::fs::read_to_string(&path).expect("template should be readable");
    assert!(written.contains("Vapor Forge configuration"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn debug_output_redacts_cloud_credentials() {
    let config: RuntimeConfig = toml::from_str(
        r#"
[cloud]
backend = "local"

[cloud.local]
path = "/tmp/cloud"

[cloud.local.syncthing]
enabled = true
api_key = "syncthing-secret"
folder_id = "saves"

[cloud.cumulus]
server_url = "https://example.invalid"
token = "cumulus-secret"
"#,
    )
    .unwrap();

    let output = format!("{config:#?}");
    assert!(!output.contains("syncthing-secret"));
    assert!(!output.contains("cumulus-secret"));
    assert_eq!(output.matches("[REDACTED]").count(), 2);
    assert!(output.contains("https://example.invalid"));
    assert!(output.contains("folder_id: \"saves\""));
}

#[test]
fn sync_default_template_adds_sorts_and_preserves_values() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock should be after epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vapor-forge-config-sync-test-{}-{unique}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir should be created");
    let path = dir.join("config.toml");
    std::fs::write(
        &path,
        r#"[ticket]
auto_delegate = true

[runtime]
diagnostics = true
"#,
    )
    .expect("test config should be written");

    assert!(RuntimeConfig::sync_default_template(&path).expect("sync should succeed"));
    let synced = std::fs::read_to_string(&path).expect("synced config should be readable");
    let config: RuntimeConfig = toml::from_str(&synced).expect("synced config should parse");

    assert!(config.runtime.diagnostics);
    assert!(config.ticket.auto_delegate);
    assert_eq!(config.ticket.cache, TicketCacheMode::Disk);
    assert!(synced.contains(r#"log_level = "info""#));
    assert!(synced.contains("[toast]"));
    assert!(synced.contains("[apps.shared]"));
    assert!(synced.contains("# [[apps.inject]]"));
    assert!(synced.contains("# [[library_inject.libs]]"));

    let runtime_pos = synced
        .find("[runtime]")
        .expect("runtime table should exist");
    let toast_pos = synced.find("[toast]").expect("toast table should exist");
    let apps_pos = synced
        .find("[apps.shared]")
        .expect("apps.shared table should exist");
    let cloud_pos = synced.find("[cloud]").expect("cloud table should exist");
    let ticket_pos = synced.find("[ticket]").expect("ticket table should exist");
    let manifest_pos = synced
        .find("[manifest]")
        .expect("manifest table should exist");
    let achievements_pos = synced
        .find("[achievements]")
        .expect("achievements table should exist");
    let scripting_pos = synced
        .find("[scripting]")
        .expect("scripting table should exist");
    assert!(runtime_pos < toast_pos);
    assert!(toast_pos < apps_pos);
    assert!(apps_pos < cloud_pos);
    assert!(cloud_pos < ticket_pos);
    assert!(ticket_pos < manifest_pos);

    let debug_example_pos = synced
        .find("# [debug]")
        .expect("debug example should exist");
    let runtime_example_pos = synced
        .find("targets_url =")
        .expect("targets_url should be a live default, not a commented example");
    let shared_example_pos = synced
        .find("# include")
        .expect("apps.shared example should exist");
    let app_example_pos = synced
        .find("# [[apps.inject]]")
        .expect("apps example should exist");
    let avatar_example_pos = synced
        .find("# [app_avatar]")
        .expect("app_avatar example should exist");
    let library_example_pos = synced
        .find("# [[library_inject.libs]]")
        .expect("library_inject example should exist");
    assert!(runtime_pos < runtime_example_pos);
    assert!(runtime_example_pos < toast_pos);
    assert!(apps_pos < shared_example_pos);
    assert!(shared_example_pos < cloud_pos);
    assert!(manifest_pos < achievements_pos);
    assert!(scripting_pos < debug_example_pos);
    assert!(debug_example_pos < app_example_pos);
    assert!(app_example_pos < avatar_example_pos);
    assert!(avatar_example_pos < library_example_pos);

    assert!(!RuntimeConfig::sync_default_template(&path).expect("second sync should succeed"));

    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn sync_default_template_preserves_uncommented_examples_as_config() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock should be after epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vapor-forge-config-edited-examples-test-{}-{unique}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir should be created");
    let path = dir.join("config.toml");
    std::fs::write(
        &path,
        r#"[runtime]
diagnostics = true

[debug]
control_api = false
"#,
    )
    .expect("test config should be written");

    assert!(RuntimeConfig::sync_default_template(&path).expect("sync should succeed"));
    let synced = std::fs::read_to_string(&path).expect("synced config should be readable");
    let config: RuntimeConfig = toml::from_str(&synced).expect("synced config should parse");

    assert!(config.runtime.diagnostics);
    assert!(!config.debug.control_api);
    assert!(synced.contains("[debug]"));
    assert!(!synced.contains("Development API socket"));
    assert!(!synced.contains("# [debug]"));
    assert!(!synced.contains("# control_api"));
    assert!(synced.contains("# [[apps.inject]]"));
    assert!(synced.contains("# [[library_inject.libs]]"));
    assert!(synced.contains("[toast]"));

    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn sync_default_template_dry_run_reports_changes() {
    let dry_run = RuntimeConfig::sync_default_template_dry_run(
        r#"[runtime]
diagnostics = true

[debug]
control_api = false
"#,
    )
    .expect("dry-run should succeed");

    assert!(dry_run.changed);
    assert!(dry_run
        .added_fields
        .contains(&"runtime.log_level".to_owned()));
    assert!(dry_run.added_fields.contains(&"toast.enabled".to_owned()));
    assert!(dry_run
        .kept_commented_examples
        .contains(&"[[apps.inject]]".to_owned()));
    assert!(dry_run
        .pruned_commented_examples
        .contains(&"[debug]".to_owned()));
    assert!(!dry_run.synced.contains("# [debug]"));
    let config: RuntimeConfig = toml::from_str(&dry_run.synced).expect("synced config parses");
    assert!(config.runtime.diagnostics);
    assert!(!config.debug.control_api);
}

#[test]
fn sync_default_template_prunes_examples_for_dotted_user_config() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock should be after epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vapor-forge-config-dotted-example-test-{}-{unique}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir should be created");
    let path = dir.join("config.toml");
    std::fs::write(&path, "debug.control_api = false\n").expect("test config should be written");

    assert!(RuntimeConfig::sync_default_template(&path).expect("sync should succeed"));
    let synced = std::fs::read_to_string(&path).expect("synced config should be readable");
    let config: RuntimeConfig = toml::from_str(&synced).expect("synced config should parse");

    assert!(!config.debug.control_api);
    assert!(synced.contains("debug.control_api = false"));
    assert!(!synced.contains("Development API socket"));
    assert!(!synced.contains("# [debug]"));

    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn steam_toasts_can_be_disabled() {
    let config: RuntimeConfig = toml::from_str(
        r#"
            [toast]
            enabled = false
            init = false
            "#,
    )
    .expect("parse");

    assert!(!config.toast.enabled);
    assert!(!config.toast.init);
}

#[test]
fn debug_control_api_can_be_disabled() {
    let config: RuntimeConfig = toml::from_str(
        r#"
            [debug]
            control_api = false
            "#,
    )
    .expect("parse");

    assert!(!config.debug.control_api);
}

#[test]
fn shared_enabled_by_default() {
    let config: RuntimeConfig = toml::from_str("").expect("parse");
    assert!(config.apps.shared.enabled);
    assert!(config.should_bypass_sharing(AppId(12345)));
}

#[test]
fn shared_include_restricts() {
    let config: RuntimeConfig = toml::from_str(
        r#"
            [apps.shared]
            include = [570, 730]
            "#,
    )
    .expect("parse");
    assert!(config.should_bypass_sharing(AppId(570)));
    assert!(config.should_bypass_sharing(AppId(730)));
    assert!(!config.should_bypass_sharing(AppId(480)));
}

#[test]
fn shared_exclude_blocks() {
    let config: RuntimeConfig = toml::from_str(
        r#"
            [apps.shared]
            exclude = [730]
            "#,
    )
    .expect("parse");
    assert!(config.should_bypass_sharing(AppId(570)));
    assert!(!config.should_bypass_sharing(AppId(730)));
}

#[test]
fn shared_can_be_disabled() {
    let config: RuntimeConfig = toml::from_str(
        r#"
            [apps.shared]
            enabled = false
            "#,
    )
    .expect("parse");
    assert!(!config.should_bypass_sharing(AppId(480)));
}

#[test]
fn parses_inject_with_dlc() {
    let config: RuntimeConfig = toml::from_str(
        r#"
            [[apps.inject]]
            id = 480
            dlc = [505730, 505740]

            [[apps.inject]]
            id = 730
            "#,
    )
    .expect("parse");

    assert_eq!(config.app_category(AppId(480)), Some(AppCategory::Inject));
    assert_eq!(config.app_category(AppId(730)), Some(AppCategory::Inject));
    assert_eq!(
        config.app_category(AppId(505730)),
        Some(AppCategory::InjectDlc { parent: AppId(480) })
    );
    assert_eq!(config.app_category(AppId(999)), None);
    assert!(config.is_controlled_app(AppId(480)));
    assert!(config.is_controlled_app(AppId(505730)));
    assert!(!config.is_controlled_app(AppId(999)));

    let all = config.inject_app_ids();
    assert_eq!(all.len(), 4);
}

#[test]
fn controlled_app_index_is_updated_after_inject_mutation() {
    let mut config = RuntimeConfig::default();
    assert!(!config.is_controlled_app(AppId(480)));

    config.apps.push_inject(crate::InjectApp {
        id: AppId(480),
        dlc: vec![AppId(505730)],
        ticket: Default::default(),
        purchase_time: 0,
    });

    assert_eq!(config.app_category(AppId(480)), Some(AppCategory::Inject));
    assert_eq!(
        config.app_category(AppId(505730)),
        Some(AppCategory::InjectDlc { parent: AppId(480) })
    );

    config.apps.extend_inject(vec![crate::InjectApp {
        id: AppId(730),
        dlc: vec![AppId(731), AppId(732)],
        ticket: Default::default(),
        purchase_time: 0,
    }]);

    assert!(config.is_controlled_app(AppId(730)));
    assert_eq!(
        config.app_category(AppId(732)),
        Some(AppCategory::InjectDlc { parent: AppId(730) })
    );
}

#[test]
fn cloud_defaults_to_disabled() {
    let config: RuntimeConfig = toml::from_str("").expect("parse");
    assert_eq!(config.cloud.backend, CloudBackendMode::Disabled);
    assert!(!config.cloud_enabled_for_controlled_apps());
    assert!(!config.local_cloud_configured());
    assert!(!config.cumulus_configured());
    assert_eq!(config.cloud.cumulus.timeout_connect_ms, 5000);
    assert_eq!(config.cloud.cumulus.timeout_ms, 15000);
}

#[test]
fn cumulus_configuration_enables_controlled_cloud() {
    let config: RuntimeConfig = toml::from_str(
        r#"
            [cloud]
            backend = "cumulus"

            [cloud.cumulus]
            server_url = "https://cloud.example.com/base"
            token = "device-token"
            timeout_connect_ms = 123
            timeout_ms = 456
            "#,
    )
    .expect("parse");

    assert!(config.cumulus_configured());
    assert!(config.cloud_enabled_for_controlled_apps());
    assert_eq!(config.cloud.cumulus.timeout_connect_ms, 123);
    assert_eq!(config.cloud.cumulus.timeout_ms, 456);
}

#[test]
fn local_configuration_enables_only_the_local_backend() {
    let config: RuntimeConfig = toml::from_str(
        r#"
            [cloud]
            backend = "local"

            [cloud.local]
            path = "/tmp/vapor-cloud"
            "#,
    )
    .expect("parse");

    assert!(config.local_cloud_configured());
    assert!(!config.cumulus_configured());
    assert!(config.cloud_enabled_for_controlled_apps());
    assert_eq!(config.cloud.local.path, "/tmp/vapor-cloud");
}

#[test]
fn dormant_backend_settings_do_not_enable_cloud() {
    let config: RuntimeConfig = toml::from_str(
        r#"
            [cloud.cumulus]
            server_url = "https://cloud.example.com/base"
            token = "device-token"
            "#,
    )
    .expect("parse");

    assert_eq!(config.cloud.backend, CloudBackendMode::Disabled);
    assert!(!config.cloud_enabled_for_controlled_apps());
    assert!(!config.cumulus_configured());
}

#[test]
fn ticket_defaults() {
    let config: RuntimeConfig = toml::from_str("").expect("parse");
    assert_eq!(config.ticket.cache, TicketCacheMode::Disk);
    assert!(!config.ticket.auto_delegate);
}

#[test]
fn ticket_session_cache_parses() {
    let config: RuntimeConfig = toml::from_str(
        r#"
            [ticket]
            cache = "session"
            "#,
    )
    .expect("parse");
    assert_eq!(config.ticket.cache, TicketCacheMode::Session);
}

#[test]
fn ticket_auto_delegate_parses() {
    let config: RuntimeConfig = toml::from_str(
        r#"
            [ticket]
            auto_delegate = true
            "#,
    )
    .expect("parse");
    assert!(config.ticket.auto_delegate);
}

#[test]
fn library_inject_defaults_to_empty() {
    let config: RuntimeConfig = toml::from_str("").expect("parse");
    assert!(config.library_inject.libs.is_empty());
}

#[test]
fn library_inject_parses_entries() {
    let config: RuntimeConfig = toml::from_str(
        r#"
            [[library_inject.libs]]
            path = "/home/user/mylib.so"
            flag = "-onlinefix"
            apps = [480]
            exclude = [730]
            "#,
    )
    .expect("parse");
    assert_eq!(config.library_inject.libs.len(), 1);
    let entry = &config.library_inject.libs[0];
    assert_eq!(entry.path, "/home/user/mylib.so");
    assert_eq!(entry.flag, "-onlinefix");
    assert_eq!(entry.apps, vec![AppId(480)]);
    assert_eq!(entry.exclude, vec![AppId(730)]);
}
