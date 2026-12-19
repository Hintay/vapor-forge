use std::collections::HashMap;
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use keyvalues_parser::Obj;
use serde::Serialize;
use sha2::{Digest, Sha256};
use zip::ZipArchive;

const CDN_BASE: &str = "https://client-update.akamai.steamstatic.com";
const MAX_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;
const MAX_PACKAGE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_EXTRACTED_FILE_BYTES: u64 = 512 * 1024 * 1024;

fn main() {
    if let Err(error) = run() {
        eprintln!("vapor-forge-steam-cdn-fetch: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args = Args::parse(std::env::args().skip(1))?;
    std::fs::create_dir_all(&args.out_dir)
        .map_err(|error| format!("create {} failed: {error}", args.out_dir.display()))?;

    let manifest_url = args.channel.manifest_url(args.platform);
    args.text_print(format_args!("manifest_url={manifest_url}"));
    let manifest_text = http_get_string(manifest_url, MAX_MANIFEST_BYTES)?;
    let manifest = Manifest::parse(&manifest_text)?;
    args.text_print(format_args!("channel={}", args.channel.name()));
    args.text_print(format_args!("version={}", manifest.version));

    if let Some(expected) = args.version.as_deref() {
        if manifest.version != expected {
            return Err(format!(
                "manifest version mismatch: expected {expected}, got {}",
                manifest.version
            ));
        }
    }

    let mut packages = Vec::new();
    for package in args.package_requests() {
        packages.push(fetch_package(&args, &manifest, package)?);
    }

    if args.format == OutputFormat::Json {
        let output = JsonOutput {
            manifest_url: manifest_url.to_owned(),
            channel: args.channel.name(),
            version: manifest.version,
            out_dir: args.out_dir.display().to_string(),
            packages,
        };
        let json = serde_json::to_string_pretty(&output)
            .map_err(|error| format!("serialize JSON failed: {error}"))?;
        println!("{json}");
    }

    Ok(())
}

#[derive(Clone, Copy)]
enum Channel {
    Public,
    PublicBeta,
}

impl Channel {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "public" | "stable" => Ok(Self::Public),
            "publicbeta" | "beta" => Ok(Self::PublicBeta),
            other => Err(format!("unsupported channel {other:?}")),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::PublicBeta => "publicbeta",
        }
    }

    fn manifest_url(self, platform: Platform) -> &'static str {
        match (self, platform) {
            (Self::Public, Platform::SteamRt64) => {
                "https://client-update.akamai.steamstatic.com/steam_client_steamrt64"
            }
            (Self::PublicBeta, Platform::SteamRt64) => {
                "https://client-update.akamai.steamstatic.com/steam_client_publicbeta_steamrt64"
            }
            (Self::Public, Platform::Ubuntu12) => {
                "https://client-update.akamai.steamstatic.com/steam_client_ubuntu12"
            }
            (Self::PublicBeta, Platform::Ubuntu12) => {
                "https://client-update.akamai.steamstatic.com/steam_client_publicbeta_ubuntu12"
            }
            (Self::Public, Platform::Osx) => {
                "https://client-update.akamai.steamstatic.com/steam_client_osx"
            }
            (Self::PublicBeta, Platform::Osx) => {
                "https://client-update.akamai.steamstatic.com/steam_client_publicbeta_osx"
            }
            (Self::Public, Platform::LinuxArm64) => {
                "https://client-update.akamai.steamstatic.com/steam_client_linuxarm64"
            }
            (Self::PublicBeta, Platform::LinuxArm64) => {
                "https://client-update.akamai.steamstatic.com/steam_client_publicbeta_linuxarm64"
            }
            (Self::Public, Platform::Win64) => {
                "https://client-update.akamai.steamstatic.com/steam_client_win64"
            }
            (Self::PublicBeta, Platform::Win64) => {
                "https://client-update.akamai.steamstatic.com/steam_client_publicbeta_win64"
            }
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Platform {
    SteamRt64,
    Ubuntu12,
    Osx,
    /// The native arm64 Linux client (`steamrtarm64/`).
    LinuxArm64,
    /// The 64-bit Windows client.
    Win64,
}

impl Platform {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "steamrt64" => Ok(Self::SteamRt64),
            "ubuntu12" => Ok(Self::Ubuntu12),
            "osx" | "macos" => Ok(Self::Osx),
            "linuxarm64" | "linux-arm64" => Ok(Self::LinuxArm64),
            "win64" | "windows" => Ok(Self::Win64),
            other => Err(format!("unsupported platform {other:?}")),
        }
    }
}

#[derive(Clone, Copy)]
enum Arch {
    X86,
    X64,
    Both,
}

impl Arch {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "x86" | "i386" | "i686" | "32" | "32bit" => Ok(Self::X86),
            "x64" | "x86_64" | "amd64" | "64" | "64bit" => Ok(Self::X64),
            "both" | "all" => Ok(Self::Both),
            other => Err(format!("unsupported arch {other:?}")),
        }
    }
}

#[derive(Clone, Copy)]
enum PackageKind {
    Ubuntu12,
    SteamRt,
    /// macOS `bins_client_osx`, which carries steamclient.dylib.
    OsxClient,
    /// macOS `bins_osx`, which carries steamui.dylib.
    OsxUi,
    /// `bins_linuxarm64_linuxarm64`, which carries the steamrtarm64 client.
    LinuxArm64,
    /// `bins_win64`, which carries steamclient64.dll and SteamUI.dll.
    Win64,
}

impl PackageKind {
    fn manifest_key(self, platform: Platform) -> &'static str {
        match (self, platform) {
            (Self::Ubuntu12, Platform::Ubuntu12) => "bins_ubuntu12",
            (Self::SteamRt, Platform::Ubuntu12) => "bins_steamrt_ubuntu12",
            (Self::Ubuntu12, Platform::SteamRt64) => "bins_steamrt64",
            (Self::SteamRt, Platform::SteamRt64) => "bins_steamrt_steamrt64",
            (Self::OsxClient, _) => "bins_client_osx",
            (Self::OsxUi, _) => "bins_osx",
            (Self::LinuxArm64, _) => "bins_linuxarm64_linuxarm64",
            (Self::Win64, _) => "bins_win64",
            (_, Platform::Osx | Platform::LinuxArm64 | Platform::Win64) => {
                unreachable!("x86 Linux packages are requested only for x86 platforms")
            }
        }
    }

    fn output_name(self) -> &'static str {
        match self {
            Self::Ubuntu12 => "ubuntu12",
            Self::SteamRt => "steamrt",
            Self::OsxClient | Self::OsxUi => "osx",
            Self::LinuxArm64 => "linuxarm64",
            Self::Win64 => "win64",
        }
    }
}

#[derive(Clone, Copy)]
struct PackageRequest {
    kind: PackageKind,
    library_roots: &'static [&'static str],
}

const ROOTS_UBUNTU12_32: &[&str] = &["ubuntu12_32"];
const ROOTS_STEAMRT64: &[&str] = &["steamrt64"];
const ROOTS_STEAMRT_BOTH: &[&str] = &["steamrt32", "steamrt64"];
const ROOTS_STEAMRTARM64: &[&str] = &["steamrtarm64"];
/// macOS and Windows packages hold their libraries at the archive root.
const ROOTS_ARCHIVE_ROOT: &[&str] = &[];

struct Args {
    channel: Channel,
    platform: Platform,
    arch: Option<Arch>,
    version: Option<String>,
    out_dir: PathBuf,
    keep_zip: bool,
    format: OutputFormat,
    libraries_only: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum OutputFormat {
    Text,
    Json,
}

impl Args {
    fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut channel = Channel::Public;
        let mut platform = Platform::SteamRt64;
        let mut arch = None;
        let mut version = None;
        let mut out_dir = std::env::temp_dir().join("vapor-steam-cdn");
        let mut keep_zip = true;
        let mut format = OutputFormat::Text;
        let mut libraries_only = false;
        let mut args = args.into_iter();

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--channel" => channel = Channel::parse(&next_value(&mut args, "--channel")?)?,
                "--platform" => platform = Platform::parse(&next_value(&mut args, "--platform")?)?,
                "--arch" => arch = Some(Arch::parse(&next_value(&mut args, "--arch")?)?),
                "--version" => version = Some(next_value(&mut args, "--version")?),
                "--out" => out_dir = PathBuf::from(next_value(&mut args, "--out")?),
                "--no-keep-zip" => keep_zip = false,
                "--libraries-only" => libraries_only = true,
                "--format" => {
                    let value = next_value(&mut args, "--format")?;
                    format = match value.as_str() {
                        "text" => OutputFormat::Text,
                        "json" => OutputFormat::Json,
                        other => return Err(format!("unsupported format {other:?}\n{}", usage())),
                    };
                }
                "-h" | "--help" => return Err(usage()),
                other => return Err(format!("unknown argument {other:?}\n{}", usage())),
            }
        }

        Ok(Self {
            channel,
            platform,
            arch,
            version,
            out_dir,
            keep_zip,
            format,
            libraries_only,
        })
    }

    fn package_requests(&self) -> Vec<PackageRequest> {
        let request = |kind, library_roots| PackageRequest {
            kind,
            library_roots,
        };

        if self.platform == Platform::Osx {
            return vec![
                request(PackageKind::OsxClient, ROOTS_ARCHIVE_ROOT),
                request(PackageKind::OsxUi, ROOTS_ARCHIVE_ROOT),
            ];
        }
        if self.platform == Platform::LinuxArm64 {
            return vec![request(PackageKind::LinuxArm64, ROOTS_STEAMRTARM64)];
        }
        if self.platform == Platform::Win64 {
            return vec![request(PackageKind::Win64, ROOTS_ARCHIVE_ROOT)];
        }
        match self.arch {
            None => match (self.platform, self.channel) {
                (Platform::SteamRt64, _) => vec![request(PackageKind::SteamRt, ROOTS_STEAMRT64)],
                (Platform::Ubuntu12, Channel::Public) => {
                    vec![request(PackageKind::Ubuntu12, ROOTS_UBUNTU12_32)]
                }
                (Platform::Ubuntu12, Channel::PublicBeta) => {
                    vec![request(PackageKind::SteamRt, ROOTS_STEAMRT_BOTH)]
                }
                (Platform::Osx | Platform::LinuxArm64 | Platform::Win64, _) => {
                    unreachable!("handled above")
                }
            },
            Some(Arch::X86) => vec![request(PackageKind::Ubuntu12, ROOTS_UBUNTU12_32)],
            Some(Arch::X64) => vec![request(PackageKind::SteamRt, ROOTS_STEAMRT64)],
            Some(Arch::Both) => vec![
                request(PackageKind::Ubuntu12, ROOTS_UBUNTU12_32),
                request(PackageKind::SteamRt, ROOTS_STEAMRT64),
            ],
        }
    }

    fn text_print(&self, args: std::fmt::Arguments<'_>) {
        if self.format == OutputFormat::Text {
            println!("{args}");
        }
    }
}

fn next_value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("{flag} requires a value\n{}", usage()))
}

fn usage() -> String {
    concat!(
        "usage: vapor-forge-steam-cdn-fetch ",
        "[--channel public|publicbeta] [--arch x86|x64|both] ",
        "[--platform steamrt64|ubuntu12|osx|linuxarm64|win64] ",
        "[--version MANIFEST_VERSION] [--out DIR] [--no-keep-zip] [--libraries-only] ",
        "[--format text|json]\n",
        "\n",
        "Defaults: --platform steamrt64 uses the current 64-bit client; ",
        "--platform ubuntu12 selects the legacy client (public: x86; publicbeta: steamrt32+steamrt64); ",
        "--platform osx fetches the universal macOS libraries; ",
        "--libraries-only reads just the client libraries through HTTP range requests, ",
        "checked by their zip CRC-32 instead of the package SHA-256; ",
        "--out $TMPDIR/vapor-steam-cdn"
    )
    .to_owned()
}

struct Manifest {
    version: String,
    packages: HashMap<String, PackageInfo>,
}

struct PackageInfo {
    file: String,
    size: u64,
    sha2: String,
}

#[derive(Serialize)]
struct JsonOutput {
    manifest_url: String,
    channel: &'static str,
    version: String,
    out_dir: String,
    packages: Vec<JsonPackage>,
}

#[derive(Serialize)]
struct JsonPackage {
    package: &'static str,
    url: String,
    size: u64,
    sha2: String,
    /// Absent when only the libraries were read.
    zip_path: Option<String>,
    reused_zip: bool,
    /// Absent when only the libraries were read: each is then checked by
    /// its zip CRC-32 instead.
    verified_sha2: Option<String>,
    /// Bytes fetched from the CDN.
    downloaded: u64,
    extracted: Vec<JsonExtractedFile>,
}

#[derive(Serialize)]
struct JsonExtractedFile {
    path: String,
    size: u64,
    modified: String,
}

impl Manifest {
    fn parse(text: &str) -> Result<Self, String> {
        let root_text = first_top_level_vdf(text)?;
        let parsed = keyvalues_parser::parse(root_text)
            .map_err(|error| format!("parse manifest failed: {error}"))?;
        let root = parsed
            .value
            .get_obj()
            .ok_or_else(|| "manifest root is not an object".to_owned())?;
        let version = obj_str(root, "version")
            .ok_or_else(|| "manifest missing version".to_owned())?
            .to_owned();
        let mut packages = HashMap::<String, PackageInfo>::new();

        for (section, values) in root.iter() {
            for value in values {
                let Some(fields) = value.get_obj() else {
                    continue;
                };
                if let Some(package) = PackageInfo::from_obj(section, fields)? {
                    packages.insert(section.to_string(), package);
                    break;
                }
            }
        }

        Ok(Self { version, packages })
    }
}

fn first_top_level_vdf(text: &str) -> Result<&str, String> {
    let bytes = text.as_bytes();
    let mut in_string = false;
    let mut escaped = false;
    let mut depth = 0usize;
    let mut saw_object = false;
    let mut index = 0usize;

    while index < bytes.len() {
        let byte = bytes[index];

        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            index += 1;
            continue;
        }

        if byte == b'/' && bytes.get(index + 1) == Some(&b'/') {
            index += 2;
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
            continue;
        }

        match byte {
            b'"' => in_string = true,
            b'{' => {
                depth += 1;
                saw_object = true;
            }
            b'}' => {
                if depth == 0 {
                    return Err("manifest has unmatched closing brace".to_owned());
                }
                depth -= 1;
                if depth == 0 && saw_object {
                    return Ok(&text[..=index]);
                }
            }
            _ => {}
        }

        index += 1;
    }

    if saw_object {
        Err("manifest root object is not closed".to_owned())
    } else {
        Err("manifest missing root object".to_owned())
    }
}

impl PackageInfo {
    fn from_obj(section: &str, fields: &Obj<'_>) -> Result<Option<Self>, String> {
        let Some(file) = obj_str(fields, "file") else {
            return Ok(None);
        };
        let Some(sha2) = obj_str(fields, "sha2") else {
            return Ok(None);
        };
        let size = obj_str(fields, "size")
            .ok_or_else(|| format!("package {section} missing size"))?
            .parse::<u64>()
            .map_err(|error| format!("package {section} has invalid size: {error}"))?;
        Ok(Some(Self {
            file: file.to_owned(),
            size,
            sha2: sha2.to_owned(),
        }))
    }
}

fn obj_str<'a>(obj: &'a Obj<'a>, key: &str) -> Option<&'a str> {
    obj.get(key)?.first()?.get_str()
}

fn fetch_package(
    args: &Args,
    manifest: &Manifest,
    request: PackageRequest,
) -> Result<JsonPackage, String> {
    let kind = request.kind;
    let key = kind.manifest_key(args.platform);
    let package = manifest
        .packages
        .get(key)
        .ok_or_else(|| format!("manifest missing package {key:?}"))?;
    let url = format!("{CDN_BASE}/{}", package.file);
    let zip_name = format!("{}_{}.zip", key, args.channel.name());
    let zip_path = args.out_dir.join(zip_name);
    args.text_print(format_args!("package={key}"));
    args.text_print(format_args!("package_url={url}"));
    args.text_print(format_args!("package_size={}", package.size));
    args.text_print(format_args!("package_sha2={}", package.sha2));
    args.text_print(format_args!("zip_path={}", zip_path.display()));

    if package.size > MAX_PACKAGE_BYTES {
        return Err(format!(
            "{key}: package too large: {} > {}",
            package.size, MAX_PACKAGE_BYTES
        ));
    }

    let output_dir = args
        .out_dir
        .join(format!("{}-{}", args.channel.name(), kind.output_name()));
    if args.libraries_only {
        let mut reader = RangeReader::new(&url, package.size);
        let extracted =
            extract_steam_libraries(args, request.library_roots, &mut reader, &output_dir)?;
        let downloaded = reader.downloaded;
        args.text_print(format_args!(
            "ranged_requests={} downloaded={downloaded}",
            reader.requests
        ));
        return Ok(JsonPackage {
            package: key,
            url,
            size: package.size,
            sha2: package.sha2.clone(),
            zip_path: None,
            reused_zip: false,
            verified_sha2: None,
            downloaded,
            extracted,
        });
    }

    let (reused_zip, bytes) = if let Some(bytes) = read_verified_existing_zip(&zip_path, package)? {
        args.text_print(format_args!("reuse_zip=true"));
        (true, bytes)
    } else {
        args.text_print(format_args!("reuse_zip=false"));
        (false, http_get_bytes(&url, package.size + 1)?)
    };
    if bytes.len() as u64 != package.size {
        return Err(format!(
            "{key}: downloaded size mismatch: expected {}, got {}",
            package.size,
            bytes.len()
        ));
    }
    let digest = sha256_hex(&bytes);
    if digest != package.sha2 {
        return Err(format!(
            "{key}: sha256 mismatch: expected {}, got {digest}",
            package.sha2
        ));
    }
    args.text_print(format_args!("verified_sha2={digest}"));

    if args.keep_zip {
        let mut file = File::create(&zip_path)
            .map_err(|error| format!("create {} failed: {error}", zip_path.display()))?;
        file.write_all(&bytes)
            .map_err(|error| format!("write {} failed: {error}", zip_path.display()))?;
    }

    let downloaded = if reused_zip { 0 } else { package.size };
    let extracted = extract_steam_libraries(
        args,
        request.library_roots,
        &mut Cursor::new(&bytes),
        &output_dir,
    )?;
    Ok(JsonPackage {
        package: key,
        url,
        size: package.size,
        sha2: package.sha2.clone(),
        zip_path: Some(zip_path.display().to_string()),
        reused_zip,
        verified_sha2: Some(digest),
        downloaded,
        extracted,
    })
}

/// A remote file read through HTTP range requests. A read past the windows
/// already fetched starts a small window; a read continuing the last window
/// doubles its size, so an entry's data comes in a few requests while the
/// archive's scattered headers cost little.
struct RangeReader<'a> {
    agent: ureq::Agent,
    url: &'a str,
    size: u64,
    position: u64,
    /// Recent windows, by start, the newest last.
    windows: Vec<(u64, Vec<u8>)>,
    requests: usize,
    downloaded: u64,
}

impl<'a> RangeReader<'a> {
    const FIRST_WINDOW: u64 = 4 * 1024;
    const MAX_WINDOW: u64 = 8 * 1024 * 1024;
    const KEPT_WINDOWS: usize = 4;

    fn new(url: &'a str, size: u64) -> Self {
        Self {
            agent: http_agent(),
            url,
            size,
            position: 0,
            windows: Vec::new(),
            requests: 0,
            downloaded: 0,
        }
    }

    /// The window holding `position`, fetched if needed.
    fn window(&mut self, position: u64, want: u64) -> Result<&(u64, Vec<u8>), String> {
        let holds = |(start, bytes): &(u64, Vec<u8>)| {
            (*start..start + bytes.len() as u64).contains(&position)
        };
        if let Some(index) = self.windows.iter().position(holds) {
            return Ok(&self.windows[index]);
        }
        let continued = self
            .windows
            .last()
            .filter(|(start, bytes)| start + bytes.len() as u64 == position)
            .map(|(_, bytes)| (2 * bytes.len() as u64).min(Self::MAX_WINDOW));
        let length = continued.unwrap_or(Self::FIRST_WINDOW).max(want);
        let end = position.saturating_add(length).min(self.size);
        let bytes = self.fetch(position, end)?;
        if self.windows.len() == Self::KEPT_WINDOWS {
            self.windows.remove(0);
        }
        self.windows.push((position, bytes));
        Ok(self.windows.last().expect("just pushed"))
    }

    fn fetch(&mut self, start: u64, end: u64) -> Result<Vec<u8>, String> {
        let range = format!("bytes={start}-{}", end - 1);
        let mut response = self
            .agent
            .get(self.url)
            .header("Range", &range)
            .call()
            .map_err(|error| format!("GET {} ({range}) failed: {error}", self.url))?;
        if response.status() != 206 {
            return Err(format!(
                "GET {} ({range}): status {}, not a partial response",
                self.url,
                response.status()
            ));
        }
        let expected = format!("bytes {start}-{}/{}", end - 1, self.size);
        let content_range = response
            .headers()
            .get("content-range")
            .and_then(|value| value.to_str().ok());
        if content_range != Some(expected.as_str()) {
            return Err(format!(
                "GET {} ({range}): content range {content_range:?}, expected {expected:?}",
                self.url
            ));
        }
        let bytes = response
            .body_mut()
            .with_config()
            .limit(end - start + 1)
            .read_to_vec()
            .map_err(|error| format!("read {} ({range}) failed: {error}", self.url))?;
        if bytes.len() as u64 != end - start {
            return Err(format!("GET {} ({range}): {} bytes", self.url, bytes.len()));
        }
        self.requests += 1;
        self.downloaded += bytes.len() as u64;
        Ok(bytes)
    }
}

impl Read for RangeReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() || self.position >= self.size {
            return Ok(0);
        }
        let position = self.position;
        let (start, bytes) = self
            .window(position, buf.len() as u64)
            .map_err(std::io::Error::other)?;
        let offset = (position - start) as usize;
        let count = buf.len().min(bytes.len() - offset);
        buf[..count].copy_from_slice(&bytes[offset..offset + count]);
        self.position += count as u64;
        Ok(count)
    }
}

impl Seek for RangeReader<'_> {
    fn seek(&mut self, from: SeekFrom) -> std::io::Result<u64> {
        let position = match from {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::End(delta) => self.size.checked_add_signed(delta),
            SeekFrom::Current(delta) => self.position.checked_add_signed(delta),
        };
        self.position = position.ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "seek before the start")
        })?;
        Ok(self.position)
    }
}

fn read_verified_existing_zip(
    zip_path: &Path,
    package: &PackageInfo,
) -> Result<Option<Vec<u8>>, String> {
    if !zip_path.exists() {
        return Ok(None);
    }
    let bytes = std::fs::read(zip_path)
        .map_err(|error| format!("read {} failed: {error}", zip_path.display()))?;
    if bytes.len() as u64 != package.size {
        return Ok(None);
    }
    if sha256_hex(&bytes) != package.sha2 {
        return Ok(None);
    }
    Ok(Some(bytes))
}

fn http_get_string(url: &str, limit: u64) -> Result<String, String> {
    http_agent()
        .get(url)
        .call()
        .map_err(|error| format!("GET {url} failed: {error}"))?
        .body_mut()
        .with_config()
        .limit(limit)
        .read_to_string()
        .map_err(|error| format!("read {url} failed: {error}"))
}

fn http_get_bytes(url: &str, limit: u64) -> Result<Vec<u8>, String> {
    http_agent()
        .get(url)
        .call()
        .map_err(|error| format!("GET {url} failed: {error}"))?
        .body_mut()
        .with_config()
        .limit(limit)
        .read_to_vec()
        .map_err(|error| format!("read {url} failed: {error}"))
}

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(20)))
        .timeout_global(Some(Duration::from_secs(300)))
        .build()
        .new_agent()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Extract the client libraries of `zip`. Entries are chosen by name before
/// any is read, so a ranged reader fetches only theirs; reading an entry to
/// its end checks its CRC-32.
fn extract_steam_libraries(
    args: &Args,
    library_roots: &[&str],
    zip: &mut (impl Read + Seek),
    output_dir: &Path,
) -> Result<Vec<JsonExtractedFile>, String> {
    let mut archive = ZipArchive::new(zip).map_err(|error| format!("open zip failed: {error}"))?;
    let mut extracted = 0usize;
    let mut files = Vec::new();

    let wanted: Vec<usize> = (0..archive.len())
        .filter(|&index| {
            archive
                .name_for_index(index)
                .is_some_and(|name| is_steam_library(library_roots, Path::new(name)))
        })
        .collect();
    for index in wanted {
        let mut file = archive
            .by_index(index)
            .map_err(|error| format!("read zip entry {index} failed: {error}"))?;
        let Some(enclosed_name) = file.enclosed_name() else {
            continue;
        };
        if !is_steam_library(library_roots, &enclosed_name) {
            continue;
        }

        let out_path = output_dir.join(&enclosed_name);
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("create {} failed: {error}", parent.display()))?;
        }
        let mut out = File::create(&out_path)
            .map_err(|error| format!("create {} failed: {error}", out_path.display()))?;
        // The declared size is the archive's own claim; the copy stops at
        // the limit whatever the entry says.
        let copied = std::io::copy(
            &mut std::io::Read::take(&mut file, MAX_EXTRACTED_FILE_BYTES + 1),
            &mut out,
        )
        .map_err(|error| format!("extract {} failed: {error}", out_path.display()))?;
        if copied > MAX_EXTRACTED_FILE_BYTES {
            drop(out);
            let _ = std::fs::remove_file(&out_path);
            return Err(format!(
                "{} is larger than {MAX_EXTRACTED_FILE_BYTES} bytes",
                out_path.display()
            ));
        }
        let modified = format!("{:?}", file.last_modified());
        args.text_print(format_args!(
            "extracted={} size={} modified={modified}",
            out_path.display(),
            file.size()
        ));
        files.push(JsonExtractedFile {
            path: out_path.display().to_string(),
            size: file.size(),
            modified,
        });
        extracted += 1;
    }

    if extracted == 0 {
        return Err("zip did not contain a Steam client library".to_owned());
    }

    Ok(files)
}

fn is_steam_library(library_roots: &[&str], path: &Path) -> bool {
    let name = path.file_name().and_then(|name| name.to_str());
    if library_roots.is_empty() {
        return path.components().count() == 1
            && name.is_some_and(|name| {
                matches!(
                    name,
                    "steamclient.dylib" | "steamui.dylib" | "steamclient64.dll" | "SteamUI.dll"
                )
            });
    }
    let Some(root) = path
        .components()
        .next()
        .and_then(|component| component.as_os_str().to_str())
    else {
        return false;
    };
    if !library_roots.contains(&root) {
        return false;
    }

    name.is_some_and(|name| name == "steamclient.so" || name == "steamui.so")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_parser_reads_nested_root() {
        let manifest = Manifest::parse(
            r#"
            "ubuntu12"
            {
                "version" "1783028805"
                // braces in comments should not end the root: { }
                "bins_steamrt_ubuntu12"
                {
                    "file" "bins_steamrt_ubuntu12.zip.hash"
                    "size" "42"
                    "sha2" "abc"
                }
            }
            "kvsign2"
            {
                "signed" "ignored"
            }
            "#,
        )
        .unwrap();

        let package = manifest.packages.get("bins_steamrt_ubuntu12").unwrap();
        assert_eq!(manifest.version, "1783028805");
        assert_eq!(package.file, "bins_steamrt_ubuntu12.zip.hash");
        assert_eq!(package.size, 42);
        assert_eq!(package.sha2, "abc");
    }

    #[test]
    fn steamrt_package_filters_to_64_bit_libraries() {
        assert!(is_steam_library(
            ROOTS_STEAMRT64,
            Path::new("steamrt64/steamclient.so")
        ));
        assert!(!is_steam_library(
            ROOTS_STEAMRT64,
            Path::new("steamrt32/steamclient.so")
        ));
    }

    #[test]
    fn current_channels_use_the_steamrt64_manifest_and_package() {
        for (channel, manifest) in [
            ("public", "steam_client_steamrt64"),
            ("publicbeta", "steam_client_publicbeta_steamrt64"),
        ] {
            let args = Args::parse(["--channel".to_owned(), channel.to_owned()]).unwrap();
            assert!(args.channel.manifest_url(args.platform).ends_with(manifest));
            let requests = args.package_requests();
            assert_eq!(requests.len(), 1);
            assert_eq!(
                requests[0].kind.manifest_key(args.platform),
                "bins_steamrt_steamrt64"
            );
            assert_eq!(requests[0].library_roots, ROOTS_STEAMRT64);
        }
    }

    #[test]
    fn current_manifest_selects_the_32_bit_companion_package() {
        let args = Args::parse(["--arch".to_owned(), "both".to_owned()]).unwrap();
        let requests = args.package_requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].kind.manifest_key(args.platform),
            "bins_steamrt64"
        );
        assert_eq!(requests[0].library_roots, ROOTS_UBUNTU12_32);
        assert_eq!(
            requests[1].kind.manifest_key(args.platform),
            "bins_steamrt_steamrt64"
        );
        assert_eq!(requests[1].library_roots, ROOTS_STEAMRT64);
    }

    #[test]
    fn legacy_publicbeta_defaults_to_both_steamrt_roots() {
        let args = Args::parse([
            "--channel".to_owned(),
            "publicbeta".to_owned(),
            "--platform".to_owned(),
            "ubuntu12".to_owned(),
        ])
        .unwrap();
        assert!(args
            .channel
            .manifest_url(args.platform)
            .ends_with("steam_client_publicbeta_ubuntu12"));
        let requests = args.package_requests();

        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].kind.manifest_key(args.platform),
            "bins_steamrt_ubuntu12"
        );
        assert_eq!(requests[0].library_roots, ROOTS_STEAMRT_BOTH);
    }

    #[test]
    fn legacy_both_architectures_select_both_packages() {
        let args = Args::parse([
            "--platform".to_owned(),
            "ubuntu12".to_owned(),
            "--arch".to_owned(),
            "both".to_owned(),
        ])
        .unwrap();
        let requests = args.package_requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].kind.manifest_key(args.platform),
            "bins_ubuntu12"
        );
        assert_eq!(requests[0].library_roots, ROOTS_UBUNTU12_32);
        assert_eq!(
            requests[1].kind.manifest_key(args.platform),
            "bins_steamrt_ubuntu12"
        );
        assert_eq!(requests[1].library_roots, ROOTS_STEAMRT64);
    }

    #[test]
    fn osx_fetches_both_root_level_libraries() {
        let args = Args::parse(["--platform".to_owned(), "osx".to_owned()]).unwrap();
        let keys = args
            .package_requests()
            .iter()
            .map(|request| request.kind.manifest_key(args.platform))
            .collect::<Vec<_>>();
        assert_eq!(keys, ["bins_client_osx", "bins_osx"]);
        assert!(args
            .channel
            .manifest_url(args.platform)
            .ends_with("/steam_client_osx"));
        assert!(is_steam_library(
            ROOTS_ARCHIVE_ROOT,
            Path::new("steamclient.dylib")
        ));
        assert!(!is_steam_library(
            ROOTS_ARCHIVE_ROOT,
            Path::new("Frameworks/steamclient.dylib")
        ));
        assert!(!is_steam_library(
            ROOTS_ARCHIVE_ROOT,
            Path::new("steamclient.so")
        ));
    }

    #[test]
    fn win64_fetches_the_64_bit_root_level_libraries() {
        let args = Args::parse(["--platform".to_owned(), "win64".to_owned()]).unwrap();
        let keys = args
            .package_requests()
            .iter()
            .map(|request| request.kind.manifest_key(args.platform))
            .collect::<Vec<_>>();
        assert_eq!(keys, ["bins_win64"]);
        assert!(args
            .channel
            .manifest_url(args.platform)
            .ends_with("/steam_client_win64"));
        assert!(is_steam_library(
            ROOTS_ARCHIVE_ROOT,
            Path::new("steamclient64.dll")
        ));
        assert!(is_steam_library(
            ROOTS_ARCHIVE_ROOT,
            Path::new("SteamUI.dll")
        ));
        assert!(!is_steam_library(
            ROOTS_ARCHIVE_ROOT,
            Path::new("steamclient.dll")
        ));
    }

    #[test]
    fn steamrt_both_roots_accepts_32_and_64_bit_libraries() {
        assert!(is_steam_library(
            ROOTS_STEAMRT_BOTH,
            Path::new("steamrt32/steamclient.so")
        ));
        assert!(is_steam_library(
            ROOTS_STEAMRT_BOTH,
            Path::new("steamrt64/steamui.so")
        ));
    }
}
