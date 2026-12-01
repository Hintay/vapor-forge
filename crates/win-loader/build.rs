//! Forward the documented `version.dll` exports to the system copy.

const EXPORTS: &[&str] = &[
    "GetFileVersionInfoA",
    "GetFileVersionInfoExA",
    "GetFileVersionInfoExW",
    "GetFileVersionInfoSizeA",
    "GetFileVersionInfoSizeExA",
    "GetFileVersionInfoSizeExW",
    "GetFileVersionInfoSizeW",
    "GetFileVersionInfoW",
    "VerFindFileA",
    "VerFindFileW",
    "VerInstallFileA",
    "VerInstallFileW",
    "VerLanguageNameA",
    "VerLanguageNameW",
    "VerQueryValueA",
    "VerQueryValueW",
];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    for name in EXPORTS {
        // A forwarder naming the full path avoids resolving back to this DLL,
        // which is the `version` module already loaded in the process.
        println!(
            "cargo:rustc-cdylib-link-arg=/EXPORT:{name}=C:\\Windows\\System32\\version.{name}"
        );
    }
}
